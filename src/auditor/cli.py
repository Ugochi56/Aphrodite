"""CLI entrypoint for running traced security audits and scoring results."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from auditor.agent import SecurityAuditorAgent
from auditor.config import Settings
from auditor.eval import log_experiment_run, score_findings
from auditor.tools import RepoTools
from auditor.tracing import current_trace_id, flush_sentry, init_sentry, trace_agent_invocation

console = Console()


def _print_result(result, score=None) -> None:
    console.print(f"\n[bold cyan]Run ID:[/bold cyan] {result.run_id}")
    console.print(f"[bold cyan]Conversation ID:[/bold cyan] {result.conversation_id}")
    console.print(f"[bold cyan]Sentry Trace ID:[/bold cyan] {result.trace_id or 'not configured'}")
    console.print(
        f"[bold cyan]Metrics:[/bold cyan] steps={result.steps} | tool_calls={result.tool_calls} | "
        f"tokens={result.total_tokens} (in={result.input_tokens}, out={result.output_tokens}) | "
        f"latency={result.latency_s}s"
    )

    if result.findings:
        table = Table(title="Security Findings")
        table.add_column("Severity", style="bold")
        table.add_column("Category")
        table.add_column("Location")
        table.add_column("Title")
        for f in result.findings:
            table.add_row(
                str(f.get("severity", "")),
                str(f.get("category", "")),
                f"{f.get('file', '?')}:{f.get('line', '?')}",
                str(f.get("title", "")),
            )
        console.print(table)
    else:
        console.print(f"\n[yellow]Summary / Response:[/yellow] {result.summary or result.raw_response}")

    if score is not None:
        console.print(
            f"\n[bold green]Score:[/bold green] TP={score.true_positives} FP={score.false_positives} "
            f"FN={score.false_negatives} | precision={score.precision} recall={score.recall}"
        )
        if score.missed_ids:
            console.print(f"[red]Missed seeded bugs:[/red] {', '.join(score.missed_ids)}")


def cmd_audit(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    if not settings.llm_api_key:
        console.print("[red]Error:[/red] LLM_API_KEY is not set. Copy .env.example to .env and fill it in.")
        return 1

    sentry_enabled = init_sentry(settings)
    if not sentry_enabled:
        console.print("[yellow]Warning:[/yellow] SENTRY_DSN is not set; running without Sentry upload.")

    agent = SecurityAuditorAgent(
        settings,
        args.target,
        on_progress=lambda msg: console.print(f"[dim]{msg}[/dim]"),
    )
    try:
        result = agent.run_audit()
        score = None
        if args.ground_truth and Path(args.ground_truth).is_file():
            score = score_findings(result.findings, args.ground_truth)

        saved_path = log_experiment_run(result, score=score, label=args.label)
        _print_result(result, score=score)
        console.print(f"[dim]Saved run to {saved_path}[/dim]")

        if args.interactive:
            console.print("\n[bold]Interactive follow-up mode[/bold] (same Sentry Conversation). Type 'exit' to quit.")
            while True:
                question = console.input("\n[bold green]Follow-up>[/bold green] ").strip()
                if not question or question.lower() in {"exit", "quit"}:
                    break
                followup = agent.ask_followup(question)
                console.print(f"\n[dim]Trace ID: {followup.trace_id} | tokens={followup.total_tokens} | latency={followup.latency_s}s[/dim]")
                console.print(followup.raw_response)
    finally:
        if sentry_enabled:
            flush_sentry()
    return 0


def cmd_smoke_trace(args: argparse.Namespace) -> int:
    """Send a minimal Sentry trace with one gen_ai.invoke_agent + one gen_ai.execute_tool span (no LLM cost)."""
    settings = Settings.from_env()
    if not init_sentry(settings):
        console.print("[red]Error:[/red] SENTRY_DSN is not set in .env.")
        return 1

    tools = RepoTools(args.target)
    with trace_agent_invocation(
        model=settings.llm_model,
        conversation_id="conv_smoke_test",
        target_path=Path(args.target).name,
        turn_label="smoke_trace",
    ):
        trace_id = current_trace_id()
        out = tools.execute("list_files", {"subdir": "."}, "call_smoke_1")

    flush_sentry()
    console.print(f"[green]Smoke trace flushed to Sentry.[/green] trace_id={trace_id}")
    console.print(f"Tool output preview: {out[:200]}")
    return 0


def cmd_score(args: argparse.Namespace) -> int:
    payload = json.loads(Path(args.findings_json).read_text(encoding="utf-8"))
    findings = payload.get("result", payload).get("findings", [])
    report = score_findings(findings, args.ground_truth)
    console.print_json(json.dumps(report.__dict__, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="auditor", description="Sentry-traced Security Auditor Agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run a traced security audit on a target directory")
    p_audit.add_argument("target", nargs="?", default="target_app", help="Target repository directory")
    p_audit.add_argument("--ground-truth", default="eval/ground_truth.json", help="Path to ground_truth.json")
    p_audit.add_argument("--label", default="baseline", help="Experiment label (e.g. baseline, fix-1)")
    p_audit.add_argument("--interactive", action="store_true", help="Enable multi-turn follow-up Q&A in the same Conversation")
    p_audit.set_defaults(func=cmd_audit)

    p_smoke = sub.add_parser("smoke-trace", help="Verify Sentry DSN with a zero-cost tool trace")
    p_smoke.add_argument("target", nargs="?", default="target_app")
    p_smoke.set_defaults(func=cmd_smoke_trace)

    p_score = sub.add_parser("score", help="Score a saved findings JSON file against ground truth")
    p_score.add_argument("findings_json")
    p_score.add_argument("--ground-truth", default="eval/ground_truth.json")
    p_score.set_defaults(func=cmd_score)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
