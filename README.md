# Aphrodite

**A Sentry-traced AI security auditor for Python codebases and pull requests.**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Sentry SDK v3](https://img.shields.io/badge/Sentry-SDK%20v3%20Agent%20Tracing-362D59.svg)](https://docs.sentry.io/platforms/python/agent-tracing/)
[![Tests](https://img.shields.io/badge/tests-10%20passing-brightgreen.svg)](tests/test_auditor.py)

Aphrodite is a lightweight, open-source security-auditing agent built with Python, an OpenAI-compatible open-weight model (`openai/gpt-oss-120b` on Groq by default), and **Sentry SDK v3 Agent Tracing**. Point it at a local repository—or just your latest `git diff`—and it inspects source code and dependencies, reports verified findings with exact file/line fixes, and streams every model call, tool call, token count, and multi-turn triage conversation to Sentry.

Built for the **[DEV × Sentry Agent Tracing Challenge](https://dev.to/challenges/sentry-2026-12-02)** (`#devchallenge`, `#sentrychallenge`).

---

## Why This Project Exists

Terminal logs tell you *that* an AI agent was slow or failed. **Sentry Agent Tracing** tells you *why*.

Across three repositories—a deliberately vulnerable 5-file Flask benchmark (`target_app/`), a real 15-file Python app (`nexus_core_edition`), and a 60-file Python repo (`Hermes`)—plus a 3-way Groq open-weight model benchmark, Sentry traces exposed **10 real failures** that were invisible in CLI output:

- **Hidden rate-limit retries:** 85% of baseline runtime (`45.5s` of `53.76s`) was silent HTTP 429 backoff inside the OpenAI SDK, triggered by reading 1 file per turn.
- **Broken & hallucinated tool calls:** A Step 1 root-path bug (`list_files(subdir="target_app")`), an open-weight hallucinated `'JSON'` tool (`PYTHON-2`), and a `'Tool choice is none'` crash on 20B models.
- **Scaling cliffs:** Unbounded batching hit Groq's 8,000 TPM ceiling (`PYTHON-4`, HTTP 413), while naive mid-turn compaction caused **compaction amnesia**—a 5.75-minute, 57K-token loop re-reading `main.py` three times.
- **Smaller ≠ cheaper in agent loops:** On the same 11-bug benchmark, 6× smaller `gpt-oss-20b` burned **7.9× more tokens** and ran **42× slower** than `gpt-oss-120b`.

Every failure, trace ID, root cause, and fix is logged in [`experiments/FAILURE_LOG.md`](experiments/FAILURE_LOG.md).

---

## Verified Results

### 1. Benchmark Target (`target_app/`, 5 files, 11 seeded bugs)

| Metric | Baseline (`fb1f45a5...`) | After Fix 1 (`e04d3bd2...`) | Change |
|---|---:|---:|---:|
| **LLM Steps** | 9 | **4** | **−55.6%** |
| **Tool Calls** | 8 (1 broken, 1 redundant) | **3** (0 broken, 0 redundant) | **−62.5%** |
| **Sentry Spans** | 35 | **17** | **−51.4%** |
| **Input Tokens** | 14,194 | **7,123** | **−49.8%** |
| **Total Tokens** | 17,178 | **10,083** | **−41.3%** |
| **Latency** | 53.76s *(~45.5s hidden 429s)* | **11.60s** *(0 retries)* | **−78.4% (4.6× faster)** |
| **Recall / Precision** | 9/11 (81.8%) / 100% | **11/11 (100%) / 100%** | **+2 bugs caught** |

### 2. Real-World Scaling (`nexus_core_edition`, 15 files)

| Stage | Sentry Trace / Issue | Steps | Total Tokens | Latency | Outcome |
|---|---|---:|---:|---:|---|
| **Fix 1 (Unbounded batch)** | `PYTHON-4` | — | 10,106 req | Crash | HTTP 413 Request Too Large (>8,000 TPM) |
| **Fix 2 (Compaction amnesia)** | `308336ff3395...` | 15 | 57,467 | 345.2s *(5.75m)* | Infinite re-read loop, **0 findings** |
| **Fix 3 (`record_finding` + range cache)** | `508637720987...` | 15 | 38,479 *(−33.0%)* | 191.7s *(−44.5%)* | Bypassed cache via `end_line=200→400`, **0 findings** |
| **Fix 4 (Full-file guard + loop-breaker)** | `92294cf4938c...` | **11** | **29,449 (−48.8%)** | **77.3s (−77.6%, 4.5× faster)** | Loop-breaker fired on duplicate read #2 → **5 findings** |

### 3. Larger Real-Repo Audit (`Hermes`, 60 files)

| Stage | Sentry Trace | Dependency Source | Result |
|---|---|---|---|
| **Before (`hermes`)** | `279c516d7f75...` | `requirements.txt` regex fallback | 11 false `UNPINNED-DEP` warnings (ignored `uv.lock`); loop-breaker stopped duplicate `config/default.yaml` reads at Step 10 |
| **After (`hermes-osv`)** | `b95c025451cd...` | **`uv.lock` + live OSV.dev API** | **0 false findings**; all 11 locked packages checked live against PyPI CVEs (`0` vulns), `.csv` market data skipped cleanly, Markdown report exported |

### 4. Open-Weight Model Showdown (`target_app/`, 11 seeded bugs)

| Model (Groq) | Sentry Trace | Steps | Tools | Total Tokens | Latency | Precision | Recall | Trace Notes |
|---|---|---:|---:|---:|---:|---:|---:|---|
| **`openai/gpt-oss-120b`** | `e04d3bd25713...` | **4** | **3** | **10,083** | **11.6s** | **100%** | **100% (11/11)** | Clean batching, 0 retries |
| **`qwen/qwen3.8-27b`** | `8d71cedc3943...` | 7 | 9 | 17,787 | 66.1s | 77.8% | 63.6% (7/11) | Hit loop-breaker at Step 6; hallucinated `utils.py:15` |
| **`openai/gpt-oss-20b`** | `656567745f1c...` | 16 | 14 | 79,603 | 485.5s | **100%** | 54.5% (6/11) | Called `record_finding` 1-by-1; live **HTTP 413 self-healing** at Step 11 |

---

## Quickstart

You can run Aphrodite on **Windows (Command Prompt or PowerShell)**, **macOS**, or **Linux**.

### Prerequisites
- **Python 3.11+** — [python.org/downloads](https://www.python.org/downloads/)
- **Git** — required to clone the repo and use `--diff` mode
- **A Sentry DSN** — free Developer plan at [sentry.io](https://sentry.io/) (includes Agent Tracing; find your DSN under **Project Settings → Client Keys**)
- **An OpenAI-compatible LLM API key** — free key from [console.groq.com](https://console.groq.com/) (default), or OpenRouter / Together / local [Ollama](https://ollama.com/)

### Step 1: Clone the Repository
```bash
git clone https://github.com/Ugochi56/Aphrodite.git
cd Aphrodite
```

### Step 2: Create a Virtual Environment & Install

Pick **either** standard Python `venv` + `pip` (works everywhere out of the box) **or** `uv` (faster, manages `.venv` automatically).

#### Option A — Standard Python `venv` + `pip` (no extra tools needed)

**Windows (Command Prompt / `cmd.exe`):**
```cmd
python -m venv .venv
.venv\Scripts\activate.bat
pip install -e ".[dev]"
```

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

**macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

#### Option B — Using `uv` (optional, fastest)
Install `uv` if you don't have it yet ([docs.astral.sh/uv](https://docs.astral.sh/uv/getting-started/installation/)), then run:
```bash
uv sync --extra dev
```
*(With Option A and an activated `.venv`, run `auditor ...` and `pytest -v` directly. With Option B, prefix commands with `uv run`, e.g. `uv run auditor ...`.)*

### Step 3: Configure `.env`

Copy the template file:

| Shell | Command |
|---|---|
| **Windows (`cmd.exe`)** | `copy .env.example .env` |
| **Windows (PowerShell)** | `Copy-Item .env.example .env` |
| **macOS / Linux** | `cp .env.example .env` |

Open `.env` in any editor and set your keys:
```dotenv
SENTRY_DSN=https://your-key@o0.ingest.sentry.io/0
LLM_BASE_URL=https://api.groq.com/openai/v1
LLM_API_KEY=your-groq-api-key
LLM_MODEL=openai/gpt-oss-120b
```

### Step 4: Verify Your Setup (Zero LLM Cost)

1. Run the offline unit test suite (10 tests, no API keys required):
   ```bash
   pytest -v
   ```
2. Send a zero-cost smoke trace to confirm Sentry is receiving spans:
   ```bash
   auditor smoke-trace target_app
   ```
   Copy the printed `trace_id` into **Sentry → Explore → Traces** to see `security_auditor.smoke_trace` → `invoke_agent Security Auditor Agent` → `execute_tool list_files`.

---

## Usage

```bash
# 1. Audit the seeded 5-file benchmark app (auto-scores against eval/ground_truth.json)
auditor audit target_app --label baseline

# 2. Benchmark another model without editing .env
auditor audit target_app --model qwen/qwen3.8-27b --label qwen3.8-27b
auditor audit target_app --model openai/gpt-oss-20b --label gpt-oss-20b

# 3. Interactive multi-turn triage (groups all turns into one Sentry Conversation)
auditor audit target_app --label triage --interactive

# 4. Audit any local repository and export a PR-ready Markdown report
auditor audit /path/to/your/repo --label my-repo --ground-truth "" --export-md report.md

# 5. Fast PR / commit review: audit ONLY git-changed code files
auditor audit /path/to/your/repo --diff --label pr-check --ground-truth ""

# 6. Compare all logged runs side-by-side in the terminal
auditor compare
```
*(If using `uv`, prefix any command above with `uv run`.)*

---

## Architecture

### System Overview

```mermaid
%% Generated by https://gitdiagram.com/ugochi56/aphrodite
flowchart TD

subgraph group_entry_config["CLI and Configuration"]
  node_cli["Auditor CLI<br/>[cli.py]"]
  node_settings["Settings from Env<br/>[config.py]"]
end

subgraph group_agent_loop["Agent Loop"]
  node_agent["Security Auditor Agent<br/>[agent.py]"]
  node_llm_service["Groq LLM API"]
end

subgraph group_sandboxed_tools["Sandboxed Audit Tools"]
  node_repo_tools["Sandboxed Repo Tools<br/>[tools.py]"]
  node_dependency_audit["Dependency Audit<br/>[tools.py]"]
  node_osv["OSV.dev Batch API"]
end

subgraph group_observability_eval["Tracing and Evaluation"]
  node_tracing["Sentry Agent Tracing<br/>[tracing.py]"]
  node_sentry_service["Sentry Service"]
  node_eval_scorer["Precision Recall Scorer<br/>[eval.py]"]
  node_run_logger["Experiment Run Logger<br/>[eval.py]"]
  node_ground_truth["Ground Truth Manifest<br/>[ground_truth.json]"]
  node_experiment_log["Experiment Logs"]
end

subgraph group_benchmark_target["Benchmark Target App"]
  node_target_app["Vulnerable Flask App<br/>[app.py]"]
  node_target_auth["Auth Helpers<br/>[auth.py]"]
  node_target_db[("SQLite Data Layer<br/>[db.py]")]
end

node_operator(("Operator"))

node_operator -->|"runs audit"| node_cli
node_cli -->|"loads settings"| node_settings
node_cli -->|"runs agent"| node_agent
node_cli -->|"initializes tracing"| node_tracing
node_cli -->|"smoke-traces tools"| node_repo_tools
node_cli -->|"scores findings"| node_eval_scorer
node_cli -->|"logs run"| node_run_logger
node_agent -->|"calls chat"| node_llm_service
node_llm_service -->|"returns tool calls"| node_agent
node_agent -->|"executes tools"| node_repo_tools
node_agent -->|"traces invocation"| node_tracing
node_agent -->|"reads model config"| node_settings
node_repo_tools -->|"reads target files"| node_target_app
node_repo_tools -->|"traces execution"| node_tracing
node_dependency_audit -->|"queries CVEs"| node_osv
node_repo_tools -->|"delegates dependency audit"| node_dependency_audit
node_tracing -->|"sends spans"| node_sentry_service
node_tracing -->|"reads Sentry config"| node_settings
node_eval_scorer -->|"reads ground truth"| node_ground_truth
node_run_logger -->|"writes experiment log"| node_experiment_log
node_target_app -->|"imports auth"| node_target_auth
node_target_app -->|"imports db"| node_target_db

click node_cli "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/cli.py"
click node_settings "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/config.py"
click node_agent "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/agent.py"
click node_repo_tools "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/tools.py"
click node_dependency_audit "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/tools.py"
click node_tracing "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/tracing.py"
click node_eval_scorer "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/eval.py"
click node_run_logger "https://github.com/ugochi56/aphrodite/blob/main/src/auditor/eval.py"
click node_ground_truth "https://github.com/ugochi56/aphrodite/blob/main/eval/ground_truth.json"
click node_experiment_log "https://github.com/ugochi56/aphrodite/tree/main/experiments"
click node_target_app "https://github.com/ugochi56/aphrodite/blob/main/target_app/app.py"
click node_target_auth "https://github.com/ugochi56/aphrodite/blob/main/target_app/auth.py"
click node_target_db "https://github.com/ugochi56/aphrodite/blob/main/target_app/db.py"

classDef toneBlue fill:#dbeafe,stroke:#2563eb,stroke-width:1.5px,color:#172554
classDef toneAmber fill:#fef3c7,stroke:#d97706,stroke-width:1.5px,color:#78350f
classDef toneMint fill:#dcfce7,stroke:#16a34a,stroke-width:1.5px,color:#14532d
classDef toneRose fill:#ffe4e6,stroke:#e11d48,stroke-width:1.5px,color:#881337
classDef toneIndigo fill:#e0e7ff,stroke:#4f46e5,stroke-width:1.5px,color:#312e81
class node_cli,node_settings toneBlue
class node_agent,node_llm_service toneAmber
class node_repo_tools,node_dependency_audit,node_osv toneMint
class node_tracing,node_sentry_service,node_eval_scorer,node_run_logger,node_ground_truth,node_experiment_log toneRose
class node_target_app,node_target_auth,node_target_db,node_operator toneIndigo
```

### Sentry Span Hierarchy

Every run emits a unified **Sentry SDK v3** span tree visible in **Explore → Traces** (Waterfall & Agent Activity) and **Explore → Agents**:

```text
ai.pipeline — security_auditor.audit
└── gen_ai.invoke_agent — invoke_agent Security Auditor Agent
    ├── gen_ai.chat — chat openai/gpt-oss-120b           (auto-instrumented: tokens, cost, prompts)
    │   └── http.client — POST .../chat/completions       (exposes hidden HTTP 429 retries)
    ├── gen_ai.execute_tool — execute_tool list_files
    ├── gen_ai.execute_tool — execute_tool read_files
    ├── gen_ai.execute_tool — execute_tool dependency_audit
    │   └── http.client — POST https://api.osv.dev/v1/querybatch
    └── gen_ai.chat — chat openai/gpt-oss-120b           (final JSON synthesis)
```

Custom attributes attached to `gen_ai.invoke_agent`:
- `gen_ai.conversation.id` — groups multi-turn `--interactive` follow-ups in **Conversations**
- `auditor.mode` (`full` | `diff` | `followup`), `auditor.steps`, `auditor.tool_calls`, `auditor.findings_count`
- `auditor.tool_validation_retries`, `auditor.payload_413_retries`, `auditor.compacted_tool_outputs`
- `auditor.duplicate_read_hits`, `auditor.loop_breaker_triggered`

---

## Project Layout

| Path | Purpose |
|---|---|
| `src/auditor/tracing.py` | Sentry SDK v3 init (`OpenAIIntegration`, `data_collection.gen_ai`), `gen_ai.invoke_agent`, `gen_ai.execute_tool`, `set_conversation_id` |
| `src/auditor/tools.py` | Sandboxed `list_files`, token-budgeted `read_files`, `read_file` (full-file duplicate-read guard), `search_code`, `dependency_audit` (`uv.lock` + live OSV.dev batch API), `record_finding`, `--diff` helper, secret/data-file guards |
| `src/auditor/agent.py` | Tool-calling loop with HTTP 400 tool-hallucination recovery, self-healing HTTP 413 compaction retry, `18,000`-char compaction threshold, loop-breaker forced synthesis, and live progress |
| `src/auditor/cli.py` | CLI commands (`audit`, `smoke-trace`, `score`, `compare`) with `--model`, `--diff`, `--export-md`, `--interactive` |
| `src/auditor/eval.py` | Precision/recall scorer against `eval/ground_truth.json` and `experiments/runs.jsonl` logger |
| `target_app/` | Deliberately vulnerable 5-file Flask benchmark app (**do not deploy**) |
| `eval/ground_truth.json` | 11-vulnerability ground-truth manifest for reproducible scoring |
| `experiments/FAILURE_LOG.md` | Full log of all 10 traced failures, root causes, fixes, and before/after metrics |
| `tests/test_auditor.py` | 10 unit tests covering sandboxing, secret/data guards, char-budget pagination, HTTP 400/413 recovery, loop-breaker synthesis, `--diff`, Markdown export, `uv.lock` resolution, scorer, and Sentry v3 spans |

---

## Safety & Privacy

- Aphrodite is **read-only**—it never modifies target repositories or executes target code.
- Sensitive files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `*secret*.json`, `*credentials*.json`) and noisy directories/data (`node_modules/`, `.venv/`, `.git/`, lockfiles, `.csv`, `.log`) are blocked automatically so secrets never leave your machine or reach Sentry.
- `target_app/` is intentionally insecure for benchmarking—never deploy it.
