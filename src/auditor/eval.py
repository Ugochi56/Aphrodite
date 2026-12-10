"""Evaluation scorer and experiment run logger for before/after trace comparisons."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auditor.agent import AuditRunResult


@dataclass
class ScoreReport:
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    matched_ids: list[str]
    missed_ids: list[str]
    unmatched_findings: list[dict[str, Any]]


def _normalize_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./").lower()


def score_findings(
    findings: list[dict[str, Any]],
    ground_truth_path: str | Path,
) -> ScoreReport:
    """Score agent findings against a seeded ground_truth.json manifest."""
    truth = json.loads(Path(ground_truth_path).read_text(encoding="utf-8"))
    expected: list[dict[str, Any]] = truth.get("vulnerabilities", [])

    matched_expected: set[str] = set()
    unmatched_findings: list[dict[str, Any]] = []

    for finding in findings:
        f_file = _normalize_path(str(finding.get("file", "")))
        f_cat = str(finding.get("category", "")).strip().lower()
        try:
            f_line = int(finding.get("line", 0))
        except (TypeError, ValueError):
            f_line = 0

        hit_id: str | None = None
        for bug in expected:
            bug_id = bug["id"]
            if bug_id in matched_expected:
                continue
            b_file = _normalize_path(bug["file"])
            b_cat = bug["category"].strip().lower()
            line_min = int(bug.get("line_min", 1))
            line_max = int(bug.get("line_max", 10_000))

            file_match = f_file.endswith(b_file) or b_file.endswith(f_file)
            cat_match = f_cat == b_cat or b_cat in f_cat or f_cat in b_cat
            line_match = f_line == 0 or (line_min - 2 <= f_line <= line_max + 2)

            if file_match and line_match and (cat_match or b_cat == "other" or f_cat == "other"):
                hit_id = bug_id
                break

        if hit_id is not None:
            matched_expected.add(hit_id)
        else:
            unmatched_findings.append(finding)

    tp = len(matched_expected)
    fp = len(unmatched_findings)
    missed = [bug["id"] for bug in expected if bug["id"] not in matched_expected]
    fn = len(missed)

    precision = round(tp / (tp + fp), 3) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 3) if (tp + fn) else 0.0

    return ScoreReport(
        true_positives=tp,
        false_positives=fp,
        false_negatives=fn,
        precision=precision,
        recall=recall,
        matched_ids=sorted(matched_expected),
        missed_ids=missed,
        unmatched_findings=unmatched_findings,
    )


def log_experiment_run(
    result: AuditRunResult,
    score: ScoreReport | None = None,
    experiments_dir: str | Path = "experiments",
    label: str = "baseline",
) -> Path:
    """Persist full findings JSON and append a summary row to experiments/runs.jsonl."""
    exp_dir = Path(experiments_dir)
    exp_dir.mkdir(parents=True, exist_ok=True)

    findings_file = exp_dir / f"findings_{label}_{result.run_id}.json"
    findings_file.write_text(
        json.dumps(
            {
                "label": label,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "result": asdict(result),
                "score": asdict(score) if score else None,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    row = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "label": label,
        "run_id": result.run_id,
        "conversation_id": result.conversation_id,
        "trace_id": result.trace_id,
        "model": result.model,
        "steps": result.steps,
        "tool_calls": result.tool_calls,
        "input_tokens": result.input_tokens,
        "output_tokens": result.output_tokens,
        "total_tokens": result.total_tokens,
        "latency_s": result.latency_s,
        "findings_count": len(result.findings),
        "tp": score.true_positives if score else None,
        "fp": score.false_positives if score else None,
        "fn": score.false_negatives if score else None,
        "precision": score.precision if score else None,
        "recall": score.recall if score else None,
        "findings_file": str(findings_file).replace("\\", "/"),
    }
    runs_log = exp_dir / "runs.jsonl"
    with runs_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")

    return findings_file
