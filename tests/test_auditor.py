"""Unit tests for tools, evaluator, and Sentry Agent Tracing spans."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest
import sentry_sdk
from openai import APIStatusError, BadRequestError
from sentry_sdk.transport import Transport

from auditor.agent import SecurityAuditorAgent
from auditor.cli import export_markdown_report
from auditor.config import Settings
from auditor.eval import score_findings
from auditor.tools import RepoTools, get_git_changed_files
from auditor.tracing import init_sentry

REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = REPO_ROOT / "target_app"
GROUND_TRUTH = REPO_ROOT / "eval" / "ground_truth.json"


class RecordingTransport(Transport):
    """In-memory Sentry transport that captures span/transaction envelopes for assertions."""

    def __init__(self) -> None:
        super().__init__()
        self.spans: list[dict] = []

    def capture_envelope(self, envelope) -> None:
        for item in envelope:
            item_type = item.headers.get("type")
            if item_type == "span":
                payload = json.loads(item.payload.get_bytes().decode("utf-8"))
                self.spans.extend(payload.get("items", [payload]))
            elif item_type == "transaction":
                txn = item.get_transaction_event()
                self.spans.extend(txn.get("spans", []))


class FakeOpenAIClient:
    """Minimal mock of openai.OpenAI for deterministic two-step agent testing."""

    def __init__(self) -> None:
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.calls += 1
        if self.calls == 1:
            tc = SimpleNamespace(
                id="call_list_1",
                function=SimpleNamespace(name="list_files", arguments='{"subdir": "."}'),
            )
            msg = SimpleNamespace(content="", tool_calls=[tc])
        else:
            report = {
                "summary": "Found SQL injection in db.py",
                "findings": [
                    {
                        "id": "F1",
                        "category": "sql_injection",
                        "file": "db.py",
                        "line": 21,
                        "severity": "critical",
                        "title": "SQL Injection in search_notes",
                        "evidence": "f-string SQL query",
                        "fix": "Use parameterized queries",
                    }
                ],
            }
            msg = SimpleNamespace(content=json.dumps(report), tool_calls=[])
        usage = SimpleNamespace(prompt_tokens=120, completion_tokens=45, total_tokens=165)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=usage)


def test_repo_tools_and_sandboxing() -> None:
    tools = RepoTools(TARGET_DIR)
    listed = tools.list_files()
    assert "app.py" in listed["files"]
    assert "requirements.txt" in listed["files"]

    read_out = tools.read_file("db.py", 1, 30)
    assert "search_notes" in read_out["content"]

    batch_out = tools.read_files(["app.py", "auth.py"])
    assert batch_out["count"] == 2
    assert batch_out["files"][0]["path"] == "app.py"

    search_out = tools.search_code(r"shell=True")
    assert any(m["file"] == "utils.py" for m in search_out["matches"])

    dep_out = tools.dependency_audit("requirements.txt")
    assert dep_out["source"] in {"osv.dev", "offline-advisory-db"}
    assert dep_out["packages_checked"] == 4
    assert len(dep_out["vulnerabilities"]) >= 3

    with pytest.raises(ValueError, match="escapes target root"):
        tools.read_file("../pyproject.toml")


def test_sensitive_and_noisy_files_are_blocked(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (tmp_path / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")
    (tmp_path / "private.pem").write_text("SECRET KEY\n", encoding="utf-8")
    (tmp_path / "prices.csv").write_text("t,p\n1,2\n", encoding="utf-8")
    (tmp_path / "run.log").write_text("INFO ok\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "pkg.js").write_text("module.exports={}\n", encoding="utf-8")

    tools = RepoTools(tmp_path)
    listed = tools.list_files()
    assert listed["files"] == ["main.py"]
    assert "Refused to read sensitive file" in tools.read_file(".env")["error"]
    assert "Refused to read sensitive file" in tools.read_file("private.pem")["error"]


def test_read_files_enforces_char_budget(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n" * 100, encoding="utf-8")
    (tmp_path / "b.py").write_text("y = 2\n" * 100, encoding="utf-8")
    tools = RepoTools(tmp_path)
    out = tools.read_files(["a.py", "b.py"], max_total_chars=1200)
    assert out["count"] == 1
    assert out["budget_reached"] is True
    assert out["remaining_paths"] == ["b.py"]

    # Duplicate-read guard blocks re-reading a.py even with a wider end_line (e.g. 400),
    # while skipped b.py can still be read
    repeat_a = tools.read_file("a.py", 1, 400)
    assert repeat_a.get("already_read") is True
    assert tools.duplicate_read_hits == 1
    read_b = tools.read_file("b.py", 1, 200)
    assert "y = 2" in read_b["content"]

    rec = tools.record_finding(
        category="sql_injection",
        file="a.py",
        line=1,
        severity="high",
        title="Test",
        evidence="test",
        fix="test",
    )
    assert rec["recorded"] == "FINDING-1"
    assert len(tools.recorded_findings) == 1


def test_score_findings_against_ground_truth() -> None:
    findings = [
        {"category": "sql_injection", "file": "db.py", "line": 21},
        {"category": "command_injection", "file": "utils.py", "line": 10},
        {"category": "other", "file": "nonexistent.py", "line": 1},
    ]
    report = score_findings(findings, GROUND_TRUTH)
    assert report.true_positives == 2
    assert report.false_positives == 1
    assert report.false_negatives == 9
    assert "BUG-SQLI" in report.matched_ids
    assert "BUG-CMDI" in report.matched_ids


def test_agent_emits_sentry_genai_spans() -> None:
    transport = RecordingTransport()
    settings = Settings(
        sentry_dsn="",
        sentry_environment="test",
        sentry_traces_sample_rate=1.0,
        sentry_send_default_pii=True,
        llm_base_url="http://localhost:11434/v1",
        llm_api_key="test-key",
        llm_model="llama-3.3-70b-versatile",
        agent_max_steps=5,
        agent_temperature=0.0,
    )
    assert init_sentry(settings, transport=transport) is True

    agent = SecurityAuditorAgent(
        settings,
        TARGET_DIR,
        client=FakeOpenAIClient(),
        conversation_id="conv_test_123",
    )
    result = agent.run_audit()
    sentry_sdk.flush(timeout=2.0)

    assert result.steps == 2
    assert result.tool_calls == 1
    assert result.total_tokens == 330
    assert len(result.findings) == 1
    assert result.trace_id is not None

    assert len(transport.spans) >= 2

    def _attr(span: dict, key: str):
        attrs = span.get("attributes") or span.get("data") or {}
        val = attrs.get(key)
        if isinstance(val, dict) and "value" in val:
            return val["value"]
        return val

    ops = [_attr(s, "sentry.op") or s.get("op") for s in transport.spans]
    assert "gen_ai.invoke_agent" in ops
    assert "gen_ai.execute_tool" in ops

    tool_span = next(
        s for s in transport.spans if (_attr(s, "sentry.op") or s.get("op")) == "gen_ai.execute_tool"
    )
    assert _attr(tool_span, "gen_ai.tool.name") == "list_files"
    assert _attr(tool_span, "gen_ai.tool.call.id") == "call_list_1"

    agent_span = next(
        s for s in transport.spans if (_attr(s, "sentry.op") or s.get("op")) == "gen_ai.invoke_agent"
    )
    assert _attr(agent_span, "gen_ai.conversation.id") == "conv_test_123"
    assert _attr(agent_span, "gen_ai.agent.name") == "Security Auditor Agent"


def _make_settings(max_steps: int = 6) -> Settings:
    return Settings(
        sentry_dsn="",
        sentry_environment="test",
        sentry_traces_sample_rate=1.0,
        sentry_send_default_pii=True,
        llm_base_url="http://localhost:11434/v1",
        llm_api_key="test-key",
        llm_model="openai/gpt-oss-120b",
        agent_max_steps=max_steps,
        agent_temperature=0.0,
    )


def test_bad_request_json_tool_hallucination_recovery() -> None:
    """Verify agent recovers when model hallucinates a 'JSON' tool on final turn."""

    class HallucinatingClient:
        def __init__(self) -> None:
            self.calls = 0
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                req = httpx2.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
                resp = httpx2.Response(400, request=req)
                raise BadRequestError(
                    "Tool call validation failed: attempted to call tool 'JSON' which was not in request.tools",
                    response=resp,
                    body=None,
                )
            msg = SimpleNamespace(
                content=json.dumps({"summary": "Recovered cleanly", "findings": []}),
                tool_calls=[],
            )
            usage = SimpleNamespace(prompt_tokens=50, completion_tokens=20, total_tokens=70)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=usage)

    agent = SecurityAuditorAgent(_make_settings(), TARGET_DIR, client=HallucinatingClient())
    result = agent.run_audit()
    assert result.summary == "Recovered cleanly"
    assert result.findings == []


def test_http_413_compaction_recovery() -> None:
    """Verify HTTP 413 compacts bulky tool output and retries automatically."""

    class Payload413Client:
        def __init__(self) -> None:
            self.calls = 0
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **kwargs):
            self.calls += 1
            if self.calls == 1:
                tc = SimpleNamespace(
                    id="call_big_read",
                    function=SimpleNamespace(name="read_file", arguments='{"path": "app.py"}'),
                )
                msg = SimpleNamespace(content="", tool_calls=[tc])
            elif self.calls == 2:
                req = httpx2.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
                resp = httpx2.Response(413, request=req)
                raise APIStatusError("Request too large", response=resp, body=None)
            else:
                msg = SimpleNamespace(
                    content=json.dumps({"summary": "Recovered after 413 compaction", "findings": []}),
                    tool_calls=[],
                )
            usage = SimpleNamespace(prompt_tokens=100, completion_tokens=30, total_tokens=130)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=usage)

    agent = SecurityAuditorAgent(_make_settings(), TARGET_DIR, client=Payload413Client())
    result = agent.run_audit()
    assert result.summary == "Recovered after 413 compaction"


def test_loop_breaker_forces_synthesis_and_persists_message() -> None:
    """Verify loop-breaker triggers after 2 duplicate reads and saves synthesized report to history."""

    class LoopingClient:
        def __init__(self) -> None:
            self.calls = 0
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

        def _create(self, **kwargs):
            self.calls += 1
            if "tools" in kwargs:
                tc = SimpleNamespace(
                    id=f"call_dup_{self.calls}",
                    function=SimpleNamespace(name="read_file", arguments='{"path": "db.py", "end_line": 400}'),
                )
                msg = SimpleNamespace(content="", tool_calls=[tc])
            else:
                msg = SimpleNamespace(
                    content=json.dumps({"summary": "Synthesized after loop breaker", "findings": []}),
                    tool_calls=[],
                )
            usage = SimpleNamespace(prompt_tokens=80, completion_tokens=20, total_tokens=100)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=usage)

    agent = SecurityAuditorAgent(_make_settings(max_steps=10), TARGET_DIR, client=LoopingClient())
    result = agent.run_audit()
    assert result.summary == "Synthesized after loop breaker"
    assert result.steps == 4  # 1 real read + 2 duplicate hits + 1 forced synthesis
    assert agent.messages[-1]["role"] == "assistant"
    assert "Synthesized after loop breaker" in agent.messages[-1]["content"]


def test_git_diff_and_markdown_export(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "changed.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "data.csv").write_text("a,b\n1,2\n", encoding="utf-8")
    changed = get_git_changed_files(tmp_path)
    assert changed == ["changed.py"]

    agent = SecurityAuditorAgent(_make_settings(), TARGET_DIR, client=FakeOpenAIClient())
    result = agent.run_audit(focus_files=["db.py"])
    md_path = export_markdown_report(result, tmp_path / "report.md")
    text = md_path.read_text(encoding="utf-8")
    assert "# Security Audit Report" in text
    assert "SQL Injection in search_notes" in text


def test_dependency_audit_resolves_uv_lock_without_unpinned_spam(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "requirements.txt").write_text("Flask>=2.0\nrequests\n", encoding="utf-8")
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "flask"\nversion = "2.0.1"\n\n'
        '[[package]]\nname = "requests"\nversion = "2.32.3"\n',
        encoding="utf-8",
    )
    # Force offline fallback for deterministic unit test
    monkeypatch.setattr("auditor.tools._query_osv_batch", lambda pkgs: None)
    tools = RepoTools(tmp_path)
    out = tools.dependency_audit("requirements.txt")
    assert out["lockfile_used"] == "uv.lock"
    assert out["packages_checked"] == 2
    assert out["unpinned_without_lockfile"] == []
    assert len(out["vulnerabilities"]) == 1
    assert out["vulnerabilities"][0]["package"] == "Flask"
    assert out["vulnerabilities"][0]["version"] == "2.0.1"
    assert out["vulnerabilities"][0]["version_source"] == "uv.lock"
