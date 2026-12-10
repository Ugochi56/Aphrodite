# Sentry Security Auditor Agent

A Python AI security-auditing agent built for the **Sentry Agent Tracing Challenge** (`#sentrychallenge`).
It audits a deliberately vulnerable demo app (`target_app/`) using an open-weight model over any OpenAI-compatible API, with full **Sentry Agent Tracing** (`gen_ai.invoke_agent`, `gen_ai.chat`, `gen_ai.execute_tool`, and `gen_ai.conversation.id` for multi-turn Conversations).

## Quickstart

1. Install dependencies:
   ```powershell
   uv sync --extra dev
   ```
2. Copy `.env.example` to `.env` and fill in your `SENTRY_DSN`, `LLM_BASE_URL`, `LLM_API_KEY`, and `LLM_MODEL`.
3. Verify your Sentry DSN with a zero-cost smoke trace:
   ```powershell
   uv run auditor smoke-trace target_app
   ```
4. Run your baseline audit (and save baseline screenshots from Sentry **Explore -> Agents** before fixing anything):
   ```powershell
   uv run auditor audit target_app --label baseline
   ```
5. Optional: run with `--interactive` to ask follow-up questions tied to the same Sentry Conversation (`gen_ai.conversation.id`).

## Layout

- `src/auditor/tracing.py` — Sentry SDK init (`OpenAIIntegration`) + `gen_ai.invoke_agent`, `gen_ai.execute_tool`, and `gen_ai.conversation.id` helpers.
- `src/auditor/tools.py` — Sandboxed `list_files`, `read_file`, `search_code`, and `dependency_audit` tools.
- `src/auditor/agent.py` — Tool-calling audit loop with token, step, and latency tracking.
- `src/auditor/eval.py` — Precision/recall scorer against `eval/ground_truth.json` and `experiments/runs.jsonl` logger.
- `target_app/` — Deliberately vulnerable Flask demo app with 6 seeded bugs.
- `experiments/FAILURE_LOG.md` — Template for tracking real failures and before/after numbers.
