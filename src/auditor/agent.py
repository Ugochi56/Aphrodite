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
from openai import BadRequestError, OpenAI

from auditor.config import Settings
from auditor.tools import TOOL_SCHEMAS, RepoTools
from auditor.tracing import current_trace_id, trace_agent_invocation

SYSTEM_PROMPT = """You are an application security auditor reviewing a small codebase.
Use the provided tools (list_files, read_files, read_file, search_code, dependency_audit) to inspect the repository thoroughly.
Do not guess file contents or line numbers—verify every finding directly with the tools.

Efficiency & tool-use rules:
- All tool paths are already rooted inside the target repository. Call list_files with subdir="." (never prefix paths with the repository folder name).
- Minimize LLM turns while staying under model token limits: after list_files, prioritize executable code and config files (skip LICENSE/README/docs unless needed), batch reads with read_files (if budget_reached is true, read remaining_paths in the next turn), and call dependency_audit if a requirements.txt exists.
- Do NOT call read_file on requirements.txt when you are already calling dependency_audit on it.
- Only call the declared tools (list_files, read_files, read_file, search_code, dependency_audit). Never invent a tool name like "JSON"; output the final JSON report as normal assistant message text.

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

    def run_audit(self, prompt: str | None = None) -> AuditRunResult:
        """Run a full security audit on target_dir."""
        user_prompt = prompt or (
            "Audit the target repository (root is '.') for security vulnerabilities. "
            "Inspect source files and dependencies efficiently, then return the JSON findings report."
        )
        return self._run_turn(user_prompt=user_prompt, turn_label="audit")

    def ask_followup(self, question: str) -> AuditRunResult:
        """Ask a follow-up question in the same Sentry Conversation."""
        return self._run_turn(user_prompt=question, turn_label="followup")

    def _compact_old_tool_outputs(self, keep_recent_tool_msgs: int = 2) -> int:
        """Trim older bulky tool outputs in conversation history to stay under TPM limits."""
        tool_indices = [i for i, m in enumerate(self.messages) if m.get("role") == "tool"]
        if len(tool_indices) <= keep_recent_tool_msgs:
            return 0
        compacted = 0
        for idx in tool_indices[:-keep_recent_tool_msgs]:
            content = str(self.messages[idx].get("content", ""))
            if len(content) > 600:
                tool_name = self.messages[idx].get("name", "tool")
                self.messages[idx]["content"] = (
                    f"[Compacted earlier {tool_name} output ({len(content)} chars) "
                    "to stay within token budget. Re-read specific lines with read_file if needed.]"
                )
                compacted += 1
        return compacted

    def _run_turn(self, *, user_prompt: str, turn_label: str) -> AuditRunResult:
        run_id = uuid.uuid4().hex[:10]
        if turn_label == "followup":
            self._compact_old_tool_outputs(keep_recent_tool_msgs=0)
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

            tool_validation_retries = 0
            compacted_count = 0
            for step in range(1, self.settings.agent_max_steps + 1):
                result.steps = step
                compacted_count += self._compact_old_tool_outputs(keep_recent_tool_msgs=2)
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
            else:
                result.summary = f"Reached max steps ({self.settings.agent_max_steps}) without final answer."

            agent_span.set_attribute("auditor.steps", result.steps)
            agent_span.set_attribute("auditor.tool_calls", result.tool_calls)
            agent_span.set_attribute("auditor.findings_count", len(result.findings))
            agent_span.set_attribute("auditor.tool_validation_retries", tool_validation_retries)
            agent_span.set_attribute("auditor.compacted_tool_outputs", compacted_count)

        result.latency_s = round(time.perf_counter() - started, 3)
        return result
