# Aphrodite — Sentry-Traced AI Security Auditor Agent

**Aphrodite** is a Python AI security-auditing agent built for the **Sentry Agent Tracing Challenge (`#sentrychallenge`)**.
It audits codebases using an open-weight model (`openai/gpt-oss-120b` via Groq's OpenAI-compatible API) and instruments every agent loop, LLM call, tool execution, token count, and multi-turn triage conversation with **Sentry SDK v3 Agent Tracing**.

## Why This Exists

Terminal logs tell you *that* an agent was slow or failed. **Sentry Agent Tracing** tells you *why*.
Across two targets — a deliberately vulnerable 5-file Flask benchmark (`target_app/`) and a real 15-file Python trading app (`nexus_core_edition`) — Sentry traces exposed **6 real agent failures** that were invisible in standard CLI output:

1. **Broken Step 1 tool call** (`list_files(subdir="target_app")` → `Not a directory`).
2. **85% hidden latency (45.5s of 53.76s)** spent in silent Groq HTTP 429 rate-limit retries caused by a 1-file-per-turn loop.
3. **Missed vulnerabilities** (hardcoded `JWT_SECRET` and `debug=True`).
4. **Unhandled HTTP 400 crash (`PYTHON-2`)** when `openai/gpt-oss-120b` hallucinated a tool named `JSON`.
5. **Unhandled HTTP 413 crash (`PYTHON-4`)** when unbounded `read_files` batching hit Groq's 8,000 TPM limit on a real 15-file repo.
6. **Compaction amnesia loop (`308336ff3395...`)** where naive mid-turn compaction caused the agent to re-read `main.py` 3× across 15 steps (57,467 tokens / 5.75 minutes / 0 findings) — solved with a full-file duplicate-read guard and a loop-breaker with forced JSON synthesis.

---

## Verified Before / After Results

### Benchmark Target (`target_app/`, 5 files, 11 seeded vulnerabilities)

| Metric | Baseline (`fb1f45a5...`) | Fix 1 (`e04d3bd2...`) | Improvement |
|---|---:|---:|---:|
| **LLM Steps** | 9 | **4** | **−55.6%** |
| **Tool Calls** | 8 (1 broken, 1 redundant) | **3** (0 broken, 0 redundant) | **−62.5%** |
| **Sentry Spans** | 35 | **17** | **−51.4%** |
| **Input Tokens** | 14,194 | **7,123** | **−49.8%** |
| **Total Tokens** | 17,178 | **10,083** | **−41.3%** |
| **Latency** | 53.76s *(~45.5s hidden 429s)* | **11.60s** *(0 retries)* | **−78.4% (4.6× faster)** |
| **Bugs Found** | 9 / 11 (81.8% recall) | **11 / 11 (100% recall, 100% precision)** | **+2 bugs caught** |

### Real-World Scaling Target (`nexus_core_edition`, 15 files)

| Stage | Sentry Trace / Issue | Steps | Total Tokens | Latency | Outcome |
|---|---|---:|---:|---:|---|
| **Fix 1 (Unbounded batch)** | `PYTHON-4` | — | 10,106 req | Crash | HTTP 413 Request Too Large (>8,000 TPM) |
| **Fix 2 (Compaction amnesia)** | `308336ff3395...` | 15 | 57,467 | 345.2s *(5.75m)* | Infinite re-read loop, **0 findings** |
| **Fix 3 (`record_finding` + range cache)** | `508637720987...` | 15 | 38,479 *(−33.0%)* | 191.7s *(−44.5%)* | Model bypassed `(path, start, end)` cache by changing `end_line=200→400`, **0 findings** |
| **Fix 4 (Full-file guard + loop-breaker)** | `92294cf4938c...` | **11** | **29,449 (−48.8%)** | **77.3s (−77.6%, 4.5× faster)** | Loop-breaker fired on duplicate read #2 → **5 real findings** |

Full failure log: [experiments/FAILURE_LOG.md](experiments/FAILURE_LOG.md)

---

## Sentry Instrumentation Architecture

Aphrodite uses **`sentry-sdk` v3** unified spans (`sentry_sdk.start_span` + `OpenAIIntegration()` + `sentry_sdk.ai.set_conversation_id()`):

```text
ai.pipeline — security_auditor.audit
└── gen_ai.invoke_agent — invoke_agent Security Auditor Agent
    ├── gen_ai.chat — chat openai/gpt-oss-120b           (auto-instrumented + tokens/cost)
    │   └── http.client — POST .../chat/completions       (exposes 429 retries!)
    ├── gen_ai.execute_tool — execute_tool list_files
    ├── gen_ai.execute_tool — execute_tool read_files
    ├── gen_ai.execute_tool — execute_tool dependency_audit
    │   └── subprocess — pip-audit ...
    └── gen_ai.chat — chat openai/gpt-oss-120b           (final JSON synthesis)
```

Custom agent telemetry attached to `gen_ai.invoke_agent`:
- `gen_ai.conversation.id` (groups multi-turn `--interactive` follow-ups in **Explore → Agents → Conversations**)
- `auditor.steps`, `auditor.tool_calls`, `auditor.findings_count`
- `auditor.tool_validation_retries`, `auditor.compacted_tool_outputs`
- `auditor.duplicate_read_hits`, `auditor.loop_breaker_triggered`

---

## Quickstart

### 1. Install
```bash
uv sync --extra dev
```

### 2. Configure `.env`
```bash
cp .env.example .env
```
Fill in `SENTRY_DSN` (free Sentry Developer plan works out of the box), `LLM_BASE_URL`, `LLM_API_KEY`, and `LLM_MODEL`.

### 3. Verify Sentry Tracing (Zero LLM Cost)
```bash
uv run auditor smoke-trace target_app
```

### 4. Run a Traced Security Audit
```bash
# Benchmark against the seeded vulnerable app
uv run auditor audit target_app --label baseline

# Interactive multi-turn triage (groups all turns in Sentry Conversations)
uv run auditor audit target_app --label interactive-demo --interactive

# Audit any local repository (automatically skips .env, keys, node_modules, lockfiles)
uv run auditor audit /path/to/your/repo --label my-repo --ground-truth ""
```

### 5. Run Tests
```bash
uv run pytest -v
```

---

## Repository Structure

- `src/auditor/tracing.py` — Sentry SDK v3 init (`OpenAIIntegration`, `data_collection.gen_ai`), `gen_ai.invoke_agent`, `gen_ai.execute_tool`, and `set_conversation_id`.
- `src/auditor/tools.py` — Sandboxed `list_files`, token-budgeted `read_files`, `read_file` (with full-file duplicate-read guard), `search_code`, `dependency_audit`, and `record_finding`, plus secret/noisy-file guards.
- `src/auditor/agent.py` — Tool-calling audit loop with `BadRequestError` tool-hallucination recovery, history compaction, loop-breaker forced synthesis, and live progress output.
- `src/auditor/eval.py` — Precision/recall scorer against `eval/ground_truth.json` and JSONL run logger.
- `target_app/` — Deliberately vulnerable Flask demo app (do not deploy).
- `eval/ground_truth.json` — Ground-truth manifest for reproducible scoring.
- `experiments/FAILURE_LOG.md` — Complete log of real Sentry traces, root causes, fixes, and before/after metrics.
- `tests/test_auditor.py` — Unit tests verifying tools, secret guards, char-budget pagination, scorer, and Sentry v3 span emission.
