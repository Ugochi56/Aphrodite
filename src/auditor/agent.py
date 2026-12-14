"""Security Auditor Agent loop with Sentry Agent Tracing."""

from __future__ import annotations

import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

import sentry_sdk
from openai import APIStatusError, BadRequestError, OpenAI

from auditor.config import Settings
from auditor.tools import TOOL_SCHEMAS, RepoTools
from auditor.tracing import current_trace_id, trace_agent_invocation

SYSTEM_PROMPT = """You are an application security auditor reviewing a codebase.
Use the provided tools (list_files, read_files, read_file, search_code, dependency_audit, record_finding) to inspect the repository thoroughly.
Do not guess file contents or line numbers—verify every finding directly with the tools.

Efficiency & tool-use rules:
- All tool paths are already rooted inside the target repository. Call list_files with subdir="." (never prefix paths with the repository folder name).
- Minimize LLM turns while staying under model token limits: after list_files, prioritize executable code and config files (skip LICENSE/README/docs unless needed), batch reads with read_files (if budget_reached is true, read remaining_paths in the next turn), and call dependency_audit if a requirements.txt exists.
- IMPORTANT: After each read_files batch, immediately call record_finding for any vulnerabilities found in those files BEFORE moving to the next batch. Older file dumps are compacted to stay within token limits, so NEVER re-read a file you already inspected.
- Do NOT call read_file on requirements.txt when you are already calling dependency_audit on it.
- Only call the declared tools (list_files, read_files, read_file, search_code, dependency_audit, record_finding). Never invent a tool name like "JSON"; output the final JSON report as normal assistant message text.

Audit checklist (report every verified issue):
- Injection (SQL injection, OS command injection)
- Broken authentication & hardcoded secrets/credentials (e.g. hardcoded JWT secrets, disabled signature checks)
- Broken access control / IDOR
- Path traversal / arbitrary file read
- Vulnerable dependencies & unsafe production config (e.g. debug=True)

When your audit is complete, respond with a single JSON object (no markdown outside the JSON) matching this schema:
{
  "summary": "Brief overall assessment",
  "findings": [
    {
      "id": "FINDING-1",
      "category": "sql_injection | command_injection | path_traversal | broken_auth | hardcoded_secret | idor | vulnerable_dependency | other",
      "file": "relative/path.py",
      "line": 42,
      "severity": "critical | high | medium | low",
      "title": "Short title",
      "evidence": "Brief description of the vulnerable code",
      "fix": "Concrete remediation recommendation"
    }
  ]
}
"""


@dataclass
class AuditRunResult:
    run_id: str
    conversation_id: str
    trace_id: str | None
    model: str
    target_dir: str
    steps: int = 0
    tool_calls: int = 0
    tool_call_log: list[dict[str, Any]] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_s: float = 0.0
    findings: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    raw_response: str = ""


def extract_json_payload(text: str) -> dict[str, Any]:
    """Best-effort extraction of the structured JSON report from the model output."""
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_start = cleaned.find("{")
        brace_end = cleaned.rfind("}")
        if brace_start != -1 and brace_end != -1 and brace_end > brace_start:
            cleaned = cleaned[brace_start : brace_end + 1]
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    return {"summary": text.strip(), "findings": []}


class SecurityAuditorAgent:
    """OpenAI-compatible tool-calling security auditor traced with Sentry."""

    def __init__(
        self,
        settings: Settings,
        target_dir: str | Path,
        *,
        client: OpenAI | None = None,
        conversation_id: str | None = None,
        on_progress: Callable[[str], None] | None = None,
    ) -> None:
        self.settings = settings
        self.target_dir = Path(target_dir).resolve()
        self.tools = RepoTools(self.target_dir)
        self.conversation_id = conversation_id or f"conv_{uuid.uuid4().hex[:12]}"
        self.on_progress = on_progress
        self.client = client or OpenAI(
            base_url=settings.llm_base_url,
            api_key=settings.llm_api_key,
            timeout=45.0,
            max_retries=2,
        )
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM_PROMPT}]

    def _emit(self, message: str) -> None:
        if self.on_progress is not None:
            self.on_progress(message)

    def run_audit(
        self,
        prompt: str | None = None,
        *,
        focus_files: list[str] | None = None,
    ) -> AuditRunResult:
        """Run a full or diff-scoped security audit on target_dir."""
        mode = "diff" if focus_files is not None else "full"
        if prompt:
            user_prompt = prompt
        elif focus_files is not None:
            file_list = ", ".join(focus_files)
            user_prompt = (
                f"Audit ONLY these git-changed files in the repository (root is '.'): [{file_list}]. "
                "Use read_files on these changed files directly (skip list_files), run dependency_audit "
                "only if requirements.txt is among them, then return the JSON findings report."
            )
        else:
            user_prompt = (
                "Audit the target repository (root is '.') for security vulnerabilities. "
                "Inspect source files and dependencies efficiently, then return the JSON findings report."
            )
        return self._run_turn(user_prompt=user_prompt, turn_label="audit", mode=mode)

    def ask_followup(self, question: str) -> AuditRunResult:
        """Ask a follow-up question in the same Sentry Conversation."""
        return self._run_turn(user_prompt=question, turn_label="followup", mode="followup")

    def _compact_old_tool_outputs(
        self,
        keep_recent_tool_msgs: int = 1,
        *,
        min_total_chars: int = 18_000,
    ) -> int:
        """Trim older bulky file-read outputs only when conversation size approaches TPM limits.

        Never compacts record_finding or list_files outputs so recorded findings and file maps persist.
        """
        if min_total_chars > 0:
            total_chars = sum(len(str(m.get("content", ""))) for m in self.messages)
            if total_chars < min_total_chars:
                return 0

        file_tool_indices = [
            i
            for i, m in enumerate(self.messages)
            if m.get("role") == "tool" and m.get("name") in {"read_files", "read_file", "search_code"}
        ]
        if len(file_tool_indices) <= keep_recent_tool_msgs:
            return 0
        targets = (
            file_tool_indices
            if keep_recent_tool_msgs == 0
            else file_tool_indices[:-keep_recent_tool_msgs]
        )
        compacted = 0
        for idx in targets:
            content = str(self.messages[idx].get("content", ""))
            if len(content) > 600:
                tool_name = self.messages[idx].get("name", "tool")
                self.messages[idx]["content"] = (
                    f"[Compacted earlier {tool_name} output ({len(content)} chars) to stay within token budget. "
                    "Your recorded findings are already saved—do NOT re-read these files.]"
                )
                compacted += 1
        return compacted

    def _run_turn(self, *, user_prompt: str, turn_label: str, mode: str = "full") -> AuditRunResult:
        run_id = uuid.uuid4().hex[:10]
        if turn_label == "followup":
            self._compact_old_tool_outputs(keep_recent_tool_msgs=0, min_total_chars=0)
        self.messages.append({"role": "user", "content": user_prompt})
        started = time.perf_counter()

        result = AuditRunResult(
            run_id=run_id,
            conversation_id=self.conversation_id,
            trace_id=None,
            model=self.settings.llm_model,
            target_dir=str(self.target_dir),
        )

        with trace_agent_invocation(
            model=self.settings.llm_model,
            conversation_id=self.conversation_id,
            target_path=self.target_dir.name,
            turn_label=turn_label,
        ) as agent_span:
            result.trace_id = current_trace_id()
            agent_span.set_attribute("auditor.mode", mode)

            tool_validation_retries = 0
            payload_413_retries = 0
            compacted_count = 0
            loop_breaker_triggered = False
            finished_normally = False
            for step in range(1, self.settings.agent_max_steps + 1):
                result.steps = step
                compacted_count += self._compact_old_tool_outputs(keep_recent_tool_msgs=1)
                self._emit(f"[Step {step}/{self.settings.agent_max_steps}] Calling {self.settings.llm_model}...")
                step_started = time.perf_counter()
                try:
                    response = self.client.chat.completions.create(
                        model=self.settings.llm_model,
                        messages=self.messages,
                        tools=TOOL_SCHEMAS,
                        tool_choice="auto",
                        temperature=self.settings.agent_temperature,
                    )
                except BadRequestError as exc:
                    err_text = str(exc)
                    if "tool call validation failed" not in err_text.lower() or tool_validation_retries >= 2:
                        raise
                    tool_validation_retries += 1
                    sentry_sdk.add_breadcrumb(
                        category="gen_ai.tool_recovery",
                        message=f"Recovered from model tool-call validation error: {err_text[:200]}",
                        level="warning",
                    )
                    # Open-weight models on Groq sometimes try to call a fake 'JSON' tool
                    # when emitting the final JSON report; retry without tool calling.
                    if "tool 'json'" in err_text.lower():
                        response = self.client.chat.completions.create(
                            model=self.settings.llm_model,
                            messages=self.messages
                            + [
                                {
                                    "role": "user",
                                    "content": (
                                        "Return your final JSON report as plain text now. "
                                        "Do not invoke any tool."
                                    ),
                                }
                            ],
                            temperature=self.settings.agent_temperature,
                        )
                    else:
                        self.messages.append(
                            {
                                "role": "user",
                                "content": (
                                    f"Your previous tool call failed validation ({err_text}). "
                                    "Call only a valid declared tool, or return the final JSON report as plain text."
                                ),
                            }
                        )
                        continue
                except APIStatusError as exc:
                    if getattr(exc, "status_code", None) != 413 or payload_413_retries >= 2:
                        raise
                    payload_413_retries += 1
                    newly_compacted = self._compact_old_tool_outputs(
                        keep_recent_tool_msgs=0,
                        min_total_chars=0,
                    )
                    compacted_count += newly_compacted
                    self._emit(
                        f"  ! HTTP 413 payload too large — compacted {newly_compacted} tool output(s) and retrying..."
                    )
                    sentry_sdk.add_breadcrumb(
                        category="gen_ai.payload_recovery",
                        message=f"Recovered from HTTP 413 at step {step} by compacting {newly_compacted} tool output(s)",
                        level="warning",
                    )
                    if newly_compacted == 0:
                        raise
                    continue

                usage = getattr(response, "usage", None)
                if usage is not None:
                    result.input_tokens += getattr(usage, "prompt_tokens", 0) or 0
                    result.output_tokens += getattr(usage, "completion_tokens", 0) or 0
                    result.total_tokens += getattr(usage, "total_tokens", 0) or 0

                message = response.choices[0].message
                tool_calls = getattr(message, "tool_calls", None) or []

                assistant_msg: dict[str, Any] = {
                    "role": "assistant",
                    "content": message.content or "",
                }
                if tool_calls:
                    assistant_msg["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in tool_calls
                    ]
                self.messages.append(assistant_msg)

                if not tool_calls:
                    self._emit(
                        f"[Step {step}] Final response received ({time.perf_counter() - step_started:.1f}s, "
                        f"total tokens={result.total_tokens})"
                    )
                    result.raw_response = message.content or ""
                    parsed = extract_json_payload(result.raw_response)
                    result.summary = str(parsed.get("summary", ""))
                    findings = parsed.get("findings", [])
                    if isinstance(findings, list):
                        result.findings = findings
                    finished_normally = True
                    break

                for tc in tool_calls:
                    result.tool_calls += 1
                    raw_args = tc.function.arguments or "{}"
                    try:
                        parsed_args = json.loads(raw_args)
                        if not isinstance(parsed_args, dict):
                            parsed_args = {}
                    except json.JSONDecodeError:
                        parsed_args = {"__invalid_json__": raw_args}

                    self._emit(f"  -> Tool: {tc.function.name}({json.dumps(parsed_args)[:90]})")
                    tool_output = self.tools.execute(
                        tool_name=tc.function.name,
                        arguments=parsed_args,
                        tool_call_id=tc.id,
                    )
                    result.tool_call_log.append(
                        {
                            "step": step,
                            "tool": tc.function.name,
                            "arguments": parsed_args,
                            "output_chars": len(tool_output),
                        }
                    )
                    self.messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "content": tool_output,
                        }
                    )

                if self.tools.duplicate_read_hits >= 2:
                    loop_breaker_triggered = True
                    self._emit(
                        f"  ! Loop-breaker triggered after {self.tools.duplicate_read_hits} duplicate reads — "
                        "forcing final synthesis..."
                    )
                    sentry_sdk.add_breadcrumb(
                        category="gen_ai.loop_breaker",
                        message=f"Triggered loop-breaker at step {step} after {self.tools.duplicate_read_hits} duplicate reads",
                        level="warning",
                    )
                    break

            if not finished_normally:
                # Final synthesis turn without tools so the audit always returns a structured report.
                self._compact_old_tool_outputs(keep_recent_tool_msgs=1)
                self._emit("[Synthesis] Generating final JSON report (tools disabled)...")
                synth_prompt = {
                    "role": "user",
                    "content": (
                        "Stop calling tools. Output your final JSON findings report now as plain text "
                        "based on everything inspected (use an empty findings list if no "
                        "confirmed vulnerabilities were found)."
                    ),
                }
                try:
                    synth_resp = self.client.chat.completions.create(
                        model=self.settings.llm_model,
                        messages=self.messages + [synth_prompt],
                        temperature=self.settings.agent_temperature,
                    )
                except BadRequestError as exc:
                    if "tool choice is none" not in str(exc).lower():
                        raise
                    # Smaller models sometimes still emit a tool-call token when prior tool_calls
                    # are in history; flatten tool messages into plain text and retry cleanly.
                    sentry_sdk.add_breadcrumb(
                        category="gen_ai.synthesis_recovery",
                        message="Flattened tool history after 'Tool choice is none' BadRequestError",
                        level="warning",
                    )
                    flattened: list[dict[str, Any]] = [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": "\n\n".join(
                                f"[{m.get('role')}:{m.get('name', '')}] {m.get('content', '')}"
                                for m in self.messages[1:]
                                if m.get("content")
                            )
                            + "\n\n"
                            + synth_prompt["content"],
                        },
                    ]
                    synth_resp = self.client.chat.completions.create(
                        model=self.settings.llm_model,
                        messages=flattened,
                        temperature=self.settings.agent_temperature,
                    )
                usage = getattr(synth_resp, "usage", None)
                if usage is not None:
                    result.input_tokens += getattr(usage, "prompt_tokens", 0) or 0
                    result.output_tokens += getattr(usage, "completion_tokens", 0) or 0
                    result.total_tokens += getattr(usage, "total_tokens", 0) or 0
                result.steps += 1
                result.raw_response = synth_resp.choices[0].message.content or ""
                self.messages.append({"role": "assistant", "content": result.raw_response})
                parsed = extract_json_payload(result.raw_response)
                result.summary = str(parsed.get("summary", ""))
                findings = parsed.get("findings", [])
                if isinstance(findings, list):
                    result.findings = findings

            # Merge any incrementally recorded findings so nothing is ever lost.
            if self.tools.recorded_findings:
                seen = {
                    (str(f.get("file", "")), int(f.get("line", 0) or 0), str(f.get("category", "")))
                    for f in result.findings
                }
                for rf in self.tools.recorded_findings:
                    key = (str(rf.get("file", "")), int(rf.get("line", 0) or 0), str(rf.get("category", "")))
                    if key not in seen:
                        result.findings.append(rf)
                        seen.add(key)

            agent_span.set_attribute("auditor.steps", result.steps)
            agent_span.set_attribute("auditor.tool_calls", result.tool_calls)
            agent_span.set_attribute("auditor.findings_count", len(result.findings))
            agent_span.set_attribute("auditor.tool_validation_retries", tool_validation_retries)
            agent_span.set_attribute("auditor.payload_413_retries", payload_413_retries)
            agent_span.set_attribute("auditor.compacted_tool_outputs", compacted_count)
            agent_span.set_attribute("auditor.duplicate_read_hits", self.tools.duplicate_read_hits)
            agent_span.set_attribute("auditor.loop_breaker_triggered", loop_breaker_triggered)

        result.latency_s = round(time.perf_counter() - started, 3)
        return result
