#!/usr/bin/env python3
"""B-line sweep: run every prepared case and publish the frozen-bucket summary.

Walks the prepared B-line case directories (`benchmark/b-line/cases/` for Juliet
and `benchmark/b-line/cases-cve/` for the real-CVE subset), invokes
`benchmark/b-line/tools/run_bline_case.py` once per case, and writes the B-line
report under `benchmark/b-line/summary/`:

* `summary.json` / `summary.md` -- repair rate, unsupported rate, unmeasured
  rate, the three cost components, verdict distribution, reject classification
  (certificate / cases / criteria:<ids>) and one row per case with
  `candidate_sha256` and `verdict_sha256`.
* per-case evidence directories live under `summary/cases/<case_id>/` (owned by
  this tool; the `cases/` corpus is read-only for this task).

Measurement rules are the frozen ones:

* `benchmark/protocol/metrics.md` (protocol v1: the verdict vocabulary and the
  "rejected is the only failure" rule);
* `benchmark/protocol/reconciliation-pr119.md` section 3 (B-line canonical
  buckets: verified / rejected / unsupported / unmeasured; `unmeasured =
  unverified + error + no_verdict`; **precision is not reported for B-line**;
  reject reasons are certificate / cases / criteria:<ids>; compile-stage
  failures carry no verdict and map to unmeasured with a stage diagnostic;
  cost is the three measured components, never one merged number).

Honesty rules enforced here:

* an `unsupported` case is single-listed with its reason and is never counted
  as a failure;
* a prepared case directory that cannot be loaded is a `corpus_error` and is
  excluded from every metric (never silently scored);
* a missing `cases-cve/` directory (or an expected CVE case that was never
  prepared) is listed as unsupported with an explicit reason, never invented;
* no number is estimated: cost components are reported as `null` when no case
  carries the measurement (e.g. `llm_tokens` on the offline-template path).

The macOS host never executes an ELF; every execution happens in the Lima guest
through `run_bline_case.py`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BLINE = ROOT / "benchmark" / "b-line"
TOOLS = BLINE / "tools"
DEFAULT_OUT = BLINE / "summary"
DEFAULT_NOW = "2026-12-13T00:00:00Z"
CASE_TOOL = TOOLS / "run_bline_case.py"
METRICS_DOC = ROOT / "benchmark" / "protocol" / "metrics.md"
RECONCILIATION_DOC = ROOT / "benchmark" / "protocol" / "reconciliation-pr119.md"

OUTCOMES = ("verified", "rejected", "unsupported", "unmeasured")
VERDICT_WORDS = (
    "verified_against_stated_criteria",
    "rejected",
    "unverified",
    "unsupported",
    "error",
    "verified",
    "no_verdict",
)


class SweepError(RuntimeError):
    """The sweep cannot produce an honest summary."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT))
    except ValueError:
        return str(path.resolve())


def fraction(numerator: int, denominator: int) -> dict:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": round(numerator / denominator, 6) if denominator else None,
    }


def write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def load_corpus_records(corpus_dir: Path) -> dict:
    """Load <corpus>/manifest.json records by case_id when the corpus owner wrote one."""
    path = corpus_dir / "manifest.json"
    if not path.is_file():
        return {"path": rel(path), "sha256": None, "records": {}, "counts": None}
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"path": rel(path), "sha256": sha256_file(path), "records": {}, "counts": None}
    records = {}
    if isinstance(document, dict):
        for record in document.get("records", []):
            if isinstance(record, dict) and isinstance(record.get("case_id"), str):
                records[record["case_id"]] = record
    return {
        "path": rel(path),
        "sha256": sha256_file(path),
        "records": records,
        "counts": document.get("counts") if isinstance(document, dict) else None,
    }


def _clean_md_reason(text: str) -> str:
    """Strip markdown decoration/numbering so a reason reads as plain prose."""
    reason = " ".join(text.split())
    reason = reason.replace("**", "").replace("@@", "")
    reason = reason.replace(chr(96), "").replace("\u2014", "-")
    while reason and reason[0].isdigit() and ". " in reason[:4]:
        reason = reason[reason.index(". ") + 2 :].strip()
    return reason[:600]


def _unsupported_md_reason(text: str) -> str | None:
    """Extract a compact reason from an unsupported.md record.

    Preference order: the frozen "**Status: unsupported - ...**" paragraph (the
    measured reason), then the "## Why unsupported" section, then the first
    paragraph after the title. Markdown decoration is stripped.
    """
    lines = text.splitlines()
    ticks = chr(96) * 3
    # 1) the Status paragraph (best source of the frozen reason)
    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped.startswith("**Status:"):
            continue
        paragraph = [stripped]
        for follow in lines[index + 1 :]:
            if not follow.strip():
                break
            if follow.strip().startswith("#"):
                break
            paragraph.append(follow.strip())
        joined = " ".join(paragraph)
        start = joined.find("**Status:")
        if start >= 0:
            joined = joined[start + len("**Status:") :]
        joined = re.sub(r"^[\s*]*unsupported[\s*]*", "", joined, flags=re.IGNORECASE)
        joined = joined.lstrip("*").lstrip(" \u2014\u2013-:;")
        cleaned = _clean_md_reason(joined)
        if cleaned:
            return cleaned
    # 2) the "## Why unsupported" section
    start = None
    for index, line in enumerate(lines):
        if line.strip().lower().startswith("## why unsupported"):
            start = index + 1
            break
    if start is None:
        for index, line in enumerate(lines):
            if line.startswith("# "):
                start = index + 1
                break
    if start is None:
        return None
    collected: list[str] = []
    for line in lines[start:]:
        stripped = line.strip()
        if stripped.startswith("##"):
            break
        if not stripped or stripped.startswith(("|", ticks)):
            continue
        collected.append(stripped)
        if sum(len(item) for item in collected) > 320:
            break
    if not collected:
        return None
    return _clean_md_reason(" ".join(collected))


def discover_cases(corpus_dir: Path, corpus: str) -> tuple[list[dict], list[dict]]:
    """Return (case entries, corpus_errors) for one corpus directory.

    Three kinds of directory are recognised:
    * runnable prepared case: vuln.elf + cases/cases.json
    * explicitly unsupported case: vuln.elf + unsupported.json (listed with its
      frozen reason and counted in the unsupported bucket, never run)
    * anything else: a corpus error (excluded from every metric, reported)
    """
    cases: list[dict] = []
    errors: list[dict] = []
    if not corpus_dir.is_dir():
        return cases, errors
    for child in sorted(corpus_dir.iterdir()):
        if not child.is_dir() or child.name.startswith(("_", ".")) or child.name in {"runner"}:
            continue
        has_elf = (child / "vuln.elf").is_file()
        has_cases = (child / "cases" / "cases.json").is_file()
        marker = None
        for name in ("unsupported.json", "unsupported.md"):
            if (child / name).is_file():
                marker = child / name
                break
        if has_elf and has_cases:
            cases.append(
                {"case_id": child.name, "corpus": corpus, "dir": rel(child), "kind": "runnable"}
            )
            continue
        if marker is not None:
            if marker.suffix == ".json":
                try:
                    document = json.loads(marker.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    document = {}
                reason = str(document.get("unsupported_reason") or "case marked unsupported")
            else:
                text = marker.read_text(encoding="utf-8", errors="replace")
                reason = _unsupported_md_reason(text) or "case marked unsupported"
            cases.append(
                {
                    "case_id": child.name,
                    "corpus": corpus,
                    "dir": rel(child),
                    "kind": "unsupported",
                    "reason": reason,
                    "unsupported_sha256": sha256_file(marker),
                    "vuln_elf_sha256": sha256_file(child / "vuln.elf") if has_elf else None,
                }
            )
            continue
        errors.append(
            {
                "case_id": child.name,
                "corpus": corpus,
                "dir": rel(child),
                "error": "missing " + ("vuln.elf" if not has_elf else "cases/cases.json"),
            }
        )
    return cases, errors


def run_one_case(entry: dict, ctx: dict) -> dict:
    """Run run_bline_case.py for one entry; return its case-result row."""
    case_id = entry["case_id"]
    if ctx.get("reuse_existing"):
        recorded = ctx["reuse_from"] / "cases" / case_id / "case-result.json"
        if recorded.is_file():
            row = json.loads(recorded.read_text(encoding="utf-8"))
            row["wall_seconds"] = 0.0
            row["corpus_error"] = False
            row["reused_from"] = rel(recorded)
            return row
        return {
            "case_id": case_id,
            "corpus": entry["corpus"],
            "outcome": "error",
            "stage": "reuse",
            "unmeasured_reason": "no recorded case-result to reuse at " + str(recorded),
            "evidence_dir": rel(recorded.parent),
            "cost": {
                "llm_tokens": None,
                "guest_seconds": 0.0,
                "rounds": 0,
                "retries": 0,
                "verification_calls": 0,
            },
            "input_sha256": {},
            "candidate_sha256": None,
            "verdict_sha256": None,
            "verdict": None,
            "defect_class": None,
            "cwe": None,
            "sanitizer": None,
            "errors": ["reuse row missing"],
            "wall_seconds": 0.0,
            "corpus_error": False,
        }
    out_dir = ctx["out"] / "cases" / case_id
    command = [
        str(sys.executable),
        str(CASE_TOOL),
        "--case-dir",
        str(ROOT / entry["dir"]),
        "--corpus",
        entry["corpus"],
        "--case-id",
        case_id,
        "--out",
        str(out_dir),
        "--stage-root",
        str(ctx["stage_root"]),
        "--run-id",
        ctx["run_id"],
        "--limactl",
        ctx["limactl"],
        "--vm",
        ctx["vm"],
        "--python",
        ctx["python"],
        "--now",
        ctx["now"],
        "--planner",
        ctx["planner"],
        "--sanitizer-mode",
        ctx["sanitizer_mode"],
        "--timeout",
        str(ctx["timeout"]),
        "--guest-timeout",
        str(ctx["guest_timeout"]),
    ]
    if ctx["skip_guest"]:
        command.append("--skip-guest")
    started = time.monotonic()
    try:
        proc = subprocess.run(
            command,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=ctx["case_timeout"],
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "case_id": case_id,
            "corpus": entry["corpus"],
            "outcome": "error",
            "stage": "timeout",
            "unmeasured_reason": "run_bline_case.py timed out after "
            + str(ctx["case_timeout"])
            + "s",
            "evidence_dir": rel(out_dir),
            "cost": {
                "llm_tokens": None,
                "guest_seconds": 0.0,
                "rounds": 0,
                "retries": 0,
                "verification_calls": 0,
            },
            "input_sha256": {},
            "candidate_sha256": None,
            "verdict_sha256": None,
            "verdict": None,
            "defect_class": None,
            "cwe": None,
            "sanitizer": None,
            "errors": ["case runner timed out"],
            "wall_seconds": round(time.monotonic() - started, 3),
            "corpus_error": False,
        }
    wall = round(time.monotonic() - started, 3)
    result_path = out_dir / "case-result.json"
    if not result_path.is_file():
        return {
            "case_id": case_id,
            "corpus": entry["corpus"],
            "outcome": "error",
            "stage": "runner",
            "unmeasured_reason": "run_bline_case.py wrote no case-result.json: "
            + (proc.stdout or proc.stderr or "")[-800:],
            "evidence_dir": rel(out_dir),
            "cost": {
                "llm_tokens": None,
                "guest_seconds": 0.0,
                "rounds": 0,
                "retries": 0,
                "verification_calls": 0,
            },
            "input_sha256": {},
            "candidate_sha256": None,
            "verdict_sha256": None,
            "verdict": None,
            "defect_class": None,
            "cwe": None,
            "sanitizer": None,
            "errors": ["case runner failed"],
            "wall_seconds": wall,
            "corpus_error": proc.returncode == 2 and "corpus_error" in (proc.stdout or ""),
        }
    row = json.loads(result_path.read_text(encoding="utf-8"))
    row["wall_seconds"] = wall
    row["corpus_error"] = False
    return row


def aggregate(rows: list[dict], corpus_errors: list[dict], ctx: dict) -> dict:
    total = len(rows)
    counts = {name: 0 for name in OUTCOMES}
    for row in rows:
        outcome = row.get("outcome")
        if outcome == "verified":
            counts["verified"] += 1
        elif outcome == "rejected":
            counts["rejected"] += 1
        elif outcome == "unsupported":
            counts["unsupported"] += 1
        else:
            counts["unmeasured"] += 1
    repair_rate = fraction(counts["verified"], total)
    unsupported_rate = fraction(counts["unsupported"], total)
    unmeasured_rate = fraction(counts["unmeasured"], total)

    verdict_distribution = {word: 0 for word in VERDICT_WORDS}
    for row in rows:
        word = row.get("verdict")
        if word in verdict_distribution:
            verdict_distribution[word] += 1
        else:
            verdict_distribution["no_verdict"] += 1

    rejected_classification: dict[str, int] = {
        "certificate": 0,
        "cases": 0,
        "criteria": 0,
        "compile": 0,
    }
    criteria_counts: dict[str, int] = {}
    for row in rows:
        if row.get("outcome") != "rejected":
            continue
        reason = str(row.get("rejected_reason") or "")
        if reason.startswith("criteria:"):
            key = "criteria"
            criteria_counts[reason] = criteria_counts.get(reason, 0) + 1
        elif reason in rejected_classification:
            key = reason
        else:
            key = "criteria"
            criteria_counts["criteria:" + (reason or "unknown")] = (
                criteria_counts.get("criteria:" + (reason or "unknown"), 0) + 1
            )
        rejected_classification[key] += 1

    cost_rows = [row for row in rows if isinstance(row.get("cost"), dict)]
    tokens_measured = [
        row["cost"]["llm_tokens"] for row in cost_rows if row["cost"].get("llm_tokens") is not None
    ]
    guest_measured = [
        row["cost"].get("guest_seconds")
        for row in cost_rows
        if row["cost"].get("guest_seconds") is not None
    ]
    rounds_measured = [
        row["cost"].get("rounds") for row in cost_rows if row["cost"].get("rounds") is not None
    ]

    def mean(values: list) -> float | None:
        return round(sum(values) / len(values), 3) if values else None

    tokens_total = (
        sum(int(item.get("total") or 0) for item in tokens_measured if isinstance(item, dict))
        if tokens_measured
        else None
    )
    cost = {
        "definition": (
            "per case: llm_tokens + guest_seconds + rounds; components reported "
            "separately, never merged into one fabricated number"
        ),
        "cases_total": total,
        "llm_tokens": {
            "measured_cases": len(tokens_measured),
            "unmeasured_cases": total - len(tokens_measured),
            "mean_per_case": mean(
                [
                    int(item.get("total") or 0) if isinstance(item, dict) else int(item)
                    for item in tokens_measured
                ]
            ),
            "total": tokens_total,
            "note": "null when no case made a real provider call; never estimated",
        },
        "guest_seconds": {
            "measured_cases": len(guest_measured),
            "mean_per_case": mean([float(value) for value in guest_measured]),
            "total": round(sum(float(value) for value in guest_measured), 3)
            if guest_measured
            else None,
        },
        "rounds": {
            "measured_cases": len(rounds_measured),
            "mean_per_case": mean([int(value) for value in rounds_measured]),
        },
        "retries": {
            "total": sum(int(row["cost"].get("retries") or 0) for row in cost_rows),
            "cases_with_retry": sum(
                1 for row in cost_rows if int(row["cost"].get("retries") or 0) > 0
            ),
        },
        "verification_calls_total": sum(
            int(row["cost"].get("verification_calls") or 0) for row in cost_rows
        ),
    }

    by_class: dict[str, dict] = {}
    for row in rows:
        key = str(row.get("defect_class") or "unknown")
        bucket = by_class.setdefault(
            key, {"cases": 0, "verified": 0, "rejected": 0, "unsupported": 0, "unmeasured": 0}
        )
        bucket["cases"] += 1
        outcome = row.get("outcome") if row.get("outcome") in OUTCOMES else "unmeasured"
        bucket[outcome] += 1
    unsupported_by_stage: dict[str, int] = {}
    for row in rows:
        if row.get("outcome") == "unsupported":
            stage = str(row.get("stage") or "unknown")
            unsupported_by_stage[stage] = unsupported_by_stage.get(stage, 0) + 1
    unsupported_reasons: dict[str, int] = {}
    for row in rows:
        if row.get("outcome") == "unsupported":
            reason = str(row.get("unsupported_reason") or row.get("reason") or "unspecified")
            unsupported_reasons[reason] = unsupported_reasons.get(reason, 0) + 1
    unmeasured_reasons: dict[str, int] = {}
    for row in rows:
        if row.get("outcome") in (None, "unverified", "error"):
            reason = str(row.get("unmeasured_reason") or row.get("stage") or "unspecified")
            unmeasured_reasons[reason] = unmeasured_reasons.get(reason, 0) + 1

    return {
        "buckets": {
            "total": total,
            "verified": counts["verified"],
            "rejected": counts["rejected"],
            "unsupported": counts["unsupported"],
            "unmeasured": counts["unmeasured"],
        },
        "repair_rate": {
            "definition": "verified / total (unsupported + unmeasured stay in the denominator)",
            **repair_rate,
        },
        "unsupported_rate": {
            "definition": "unsupported / total; single-listed, never a failure",
            **unsupported_rate,
        },
        "unmeasured_rate": {
            "definition": "unmeasured / total; unmeasured = unverified + error + no_verdict",
            **unmeasured_rate,
        },
        "precision": {
            "value": None,
            "reported": False,
            "reason": "precision is not reported for B-line (reconciliation-pr119 section 3.2)",
        },
        "cost": cost,
        "verdict_distribution": verdict_distribution,
        "rejected_classification": {
            "certificate": rejected_classification["certificate"],
            "cases": rejected_classification["cases"],
            "criteria": rejected_classification["criteria"],
            "compile": rejected_classification["compile"],
            "criteria_detail": criteria_counts,
        },
        "by_class": by_class,
        "unsupported_by_stage": unsupported_by_stage,
        "unsupported_reasons": unsupported_reasons,
        "unmeasured_reasons": unmeasured_reasons,
        "corpus_errors": corpus_errors,
        "corpus_error_count": len(corpus_errors),
    }


def write_summary_md(summary: dict, out: Path) -> str:
    metrics = summary["metrics"]
    run = summary["run"]
    lines: list[str] = []
    lines.append("# B-line benchmark sweep")
    lines.append("")
    lines.append("Frozen measurement rules: `benchmark/protocol/metrics.md` (protocol v1) +")
    lines.append("`benchmark/protocol/reconciliation-pr119.md` section 3 (B-line buckets).")
    lines.append("")
    lines.append("| run field | value |")
    lines.append("|---|---|")
    lines.append("| corpus roots | " + ", ".join(str(item) for item in run["corpus_roots"]) + " |")
    lines.append("| cases run | " + str(metrics["buckets"]["total"]) + " |")
    lines.append("| as_of (pinned) | " + str(run["as_of"]) + " |")
    lines.append("| git commit | " + str(run.get("git_commit")) + " |")
    lines.append(
        "| harness | " + str(run["harness"]["path"]) + " (" + str(run["harness"]["sha256"]) + ") |"
    )
    lines.append("| guest | " + json.dumps(run.get("guest"), sort_keys=True) + " |")
    lines.append("| sanitizer mode | " + str(run.get("sanitizer_mode")) + " |")
    lines.append("| planner | " + str(run.get("planner")) + " |")
    lines.append("| live provider | " + json.dumps(run.get("live_provider"), sort_keys=True) + " |")
    manifest = run.get("corpus_manifest") or {}
    lines.append(
        "| cases manifest | "
        + str(manifest.get("path"))
        + " ("
        + str(manifest.get("sha256"))
        + ") counts="
        + json.dumps(manifest.get("counts"), sort_keys=True)
        + " |"
    )
    lines.append("")
    lines.append("## Buckets")
    lines.append("")
    lines.append("| bucket | count | rate |")
    lines.append("|---|---|---|")
    buckets = metrics["buckets"]
    lines.append(
        "| verified | "
        + str(buckets["verified"])
        + " | "
        + str(metrics["repair_rate"]["value"])
        + " (repair_rate = "
        + str(metrics["repair_rate"]["numerator"])
        + "/"
        + str(metrics["repair_rate"]["denominator"])
        + ") |"
    )
    lines.append("| rejected | " + str(buckets["rejected"]) + " | failure count only; not a rate |")
    lines.append(
        "| unsupported | "
        + str(buckets["unsupported"])
        + " | unsupported_rate = "
        + str(metrics["unsupported_rate"]["value"])
        + " ("
        + str(metrics["unsupported_rate"]["numerator"])
        + "/"
        + str(metrics["unsupported_rate"]["denominator"])
        + ") |"
    )
    lines.append(
        "| unmeasured | "
        + str(buckets["unmeasured"])
        + " | unmeasured_rate = "
        + str(metrics["unmeasured_rate"]["value"])
        + " ("
        + str(metrics["unmeasured_rate"]["numerator"])
        + "/"
        + str(metrics["unmeasured_rate"]["denominator"])
        + ") |"
    )
    lines.append("")
    lines.append("Precision is **not reported** for B-line by protocol.")
    lines.append("")
    lines.append("## Cost (three components, never merged)")
    lines.append("")
    cost = metrics["cost"]
    lines.append("| component | measured cases | mean per case | total |")
    lines.append("|---|---|---|---|")
    lines.append(
        "| llm_tokens | "
        + str(cost["llm_tokens"]["measured_cases"])
        + " | "
        + str(cost["llm_tokens"]["mean_per_case"])
        + " | "
        + str(cost["llm_tokens"]["total"])
        + " |"
    )
    lines.append(
        "| guest_seconds | "
        + str(cost["guest_seconds"]["measured_cases"])
        + " | "
        + str(cost["guest_seconds"]["mean_per_case"])
        + " | "
        + str(cost["guest_seconds"]["total"])
        + " |"
    )
    lines.append(
        "| rounds | "
        + str(cost["rounds"]["measured_cases"])
        + " | "
        + str(cost["rounds"]["mean_per_case"])
        + " | - |"
    )
    lines.append("")
    lines.append("## Verdict distribution")
    lines.append("")
    lines.append("| verdict | count |")
    lines.append("|---|---|")
    for word, count in metrics["verdict_distribution"].items():
        lines.append("| " + word + " | " + str(count) + " |")
    lines.append("")
    lines.append("## Rejected classification (only outcome rejected)")
    lines.append("")
    lines.append("| category | count |")
    lines.append("|---|---|")
    lines.append("| certificate | " + str(metrics["rejected_classification"]["certificate"]) + " |")
    lines.append("| cases | " + str(metrics["rejected_classification"]["cases"]) + " |")
    lines.append("| criteria | " + str(metrics["rejected_classification"]["criteria"]) + " |")
    lines.append("| compile | " + str(metrics["rejected_classification"]["compile"]) + " |")
    lines.append("")
    if metrics["rejected_classification"]["criteria_detail"]:
        lines.append(
            "criteria detail: "
            + json.dumps(metrics["rejected_classification"]["criteria_detail"], sort_keys=True)
        )
        lines.append("")
    lines.append("## Unsupported (single-listed, never a failure)")
    lines.append("")
    if metrics["unsupported_reasons"]:
        for reason, count in sorted(metrics["unsupported_reasons"].items()):
            lines.append("- " + str(count) + "x " + reason)
    else:
        lines.append("- none")
    lines.append("")
    by_stage = metrics.get("unsupported_by_stage") or {}
    lines.append("")
    lines.append(
        "Breakdown by stage: "
        + (", ".join(str(k) + "=" + str(v) for k, v in sorted(by_stage.items())) or "none")
    )
    lines.append("")
    lines.append("## Unmeasured (unverified + error + no_verdict)")
    lines.append("")
    if metrics["unmeasured_reasons"]:
        for reason, count in sorted(metrics["unmeasured_reasons"].items()):
            lines.append("- " + str(count) + "x " + reason)
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Per-case results")
    lines.append("")
    lines.append(
        "| case | corpus | class | sanitizer | outcome | verdict | "
        "candidate_sha256 | verdict_sha256 | guest s |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for row in summary["cases"]:
        sanitizer = row.get("sanitizer") or {}
        lines.append(
            "| "
            + str(row.get("case_id"))
            + " | "
            + str(row.get("corpus"))
            + " | "
            + str(row.get("defect_class"))
            + " | "
            + str(sanitizer.get("status") or "-")
            + (":" + str(sanitizer.get("reason")) if sanitizer.get("reason") else "")
            + " | "
            + str(row.get("outcome"))
            + " | "
            + str(row.get("verdict") or "-")
            + " | "
            + str(row.get("candidate_sha256") or "-")
            + " | "
            + str(row.get("verdict_sha256") or "-")
            + " | "
            + str((row.get("cost") or {}).get("guest_seconds"))
            + " |"
        )
    lines.append("")
    lines.append("## Corpus errors (excluded from every metric, never silently dropped)")
    lines.append("")
    if summary["corpus_errors"]:
        for item in summary["corpus_errors"]:
            lines.append("- " + str(item.get("case_id")) + ": " + str(item.get("error")))
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Not prepared (single-listed, no prepared case; never counted)")
    lines.append("")
    if summary.get("not_prepared"):
        for item in summary["not_prepared"]:
            lines.append(
                "- "
                + str(item.get("corpus"))
                + " ("
                + str(item.get("dir"))
                + "): "
                + str(item.get("reason"))
            )
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    for limitation in summary["limitations"]:
        lines.append("- " + limitation)
    lines.append("")
    lines.append(
        "Generated by benchmark/b-line/tools/run_bline_sweep.py (sha256 "
        + str(run["harness"]["sweep_sha256"])
        + ")."
    )
    lines.append("")
    (out / "summary.md").write_text(chr(10).join(lines), encoding="utf-8")
    return chr(10).join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-root", type=Path, default=BLINE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--cases", default=None, help="comma-separated case ids")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--now", default=DEFAULT_NOW)
    parser.add_argument("--planner", choices=("auto", "live"), default="auto")
    parser.add_argument(
        "--sanitizer-mode",
        choices=("native-rebuild", "guest", "record", "off"),
        default="native-rebuild",
    )
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    parser.add_argument("--case-timeout", type=float, default=1800.0)
    parser.add_argument("--skip-guest", action="store_true")
    parser.add_argument(
        "--reuse-existing",
        action="store_true",
        help="aggregate recorded case-result.json rows instead of re-running cases",
    )
    parser.add_argument(
        "--reuse-from",
        type=Path,
        default=None,
        help="directory whose cases/<id>/case-result.json rows are reused (default: --out)",
    )
    parser.add_argument("--stage-root", type=Path, default=Path.home() / ".bline-stage")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args(argv)

    started = time.monotonic()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    run_id = args.run_id or ("run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    ctx = {
        "out": out,
        "stage_root": args.stage_root.resolve(),
        "run_id": run_id,
        "limactl": args.limactl,
        "vm": args.vm,
        "python": args.python,
        "now": args.now,
        "planner": args.planner,
        "sanitizer_mode": args.sanitizer_mode,
        "timeout": args.timeout,
        "guest_timeout": args.guest_timeout,
        "case_timeout": args.case_timeout,
        "skip_guest": bool(args.skip_guest),
        "reuse_existing": bool(args.reuse_existing),
        "reuse_from": (args.reuse_from or args.out).resolve(),
    }
    entries: list[dict] = []
    corpus_errors: list[dict] = []
    corpus_roots: list[str] = []
    not_prepared: list[dict] = []
    corpus_manifest: dict = {"path": None, "sha256": None, "counts": None, "records": {}}
    for corpus, subdir in (("juliet", "cases"), ("cve", "cases-cve")):
        directory = args.corpus_root.resolve() / subdir
        corpus_roots.append(rel(directory))
        if not directory.is_dir():
            not_prepared.append(
                {
                    "corpus": corpus,
                    "dir": rel(directory),
                    "reason": "no prepared case directory for this corpus yet; single-listed, "
                    "never counted as a case, a failure or a repair (reason: no prepared case)",
                }
            )
            continue
        if corpus == "juliet":
            corpus_manifest = load_corpus_records(directory)
        found, errors = discover_cases(directory, corpus)
        entries.extend(found)
        corpus_errors.extend(errors)

    if args.cases:
        wanted = {item.strip() for item in args.cases.split(",") if item.strip()}
        entries = [entry for entry in entries if entry["case_id"] in wanted]
    if args.limit is not None:
        if args.limit <= 0:
            raise SweepError("--limit must be a positive integer")
        entries = entries[: args.limit]
    if not entries:
        summary = {
            "schema_version": 1,
            "run": {
                "corpus_roots": corpus_roots,
                "as_of": args.now,
                "planner": args.planner,
                "sanitizer_mode": args.sanitizer_mode,
                "guest": {"required": not args.skip_guest, "vm": args.vm},
                "harness": {
                    "path": rel(CASE_TOOL),
                    "sha256": sha256_file(CASE_TOOL),
                    "sweep_sha256": sha256_file(Path(__file__).resolve()),
                },
            },
            "metrics": aggregate([], corpus_errors, ctx),
            "cases": [],
            "corpus_errors": corpus_errors,
            "corpus_manifest": {
                "path": corpus_manifest.get("path"),
                "sha256": corpus_manifest.get("sha256"),
                "counts": corpus_manifest.get("counts"),
            },
            "not_prepared": not_prepared,
            "limitations": ["No prepared B-line case was present; no metric was computed."],
        }
        write_json(out / "summary.json", summary)
        write_summary_md(summary, out)
        print(json.dumps({"status": "ok", "cases": 0, "corpus_errors": len(corpus_errors)}))
        return 0

    rows: list[dict] = []
    for index, entry in enumerate(entries, start=1):
        print(
            "[bline-sweep] " + str(index) + "/" + str(len(entries)) + " " + entry["case_id"],
            file=sys.stderr,
            flush=True,
        )
        if entry.get("kind") == "unsupported":
            record = corpus_manifest["records"].get(entry["case_id"]) or {}
            rows.append(
                {
                    "case_id": entry["case_id"],
                    "corpus": entry["corpus"],
                    "dir": entry["dir"],
                    "defect_class": record.get("defect_class"),
                    "cwe": record.get("engine_cwe"),
                    "parameterization": record.get("parameterization"),
                    "outcome": "unsupported",
                    "stage": "scope",
                    "unsupported_reason": entry.get("reason"),
                    "unmeasured_reason": None,
                    "rejected_reason": None,
                    "verdict": None,
                    "verdict_kind": None,
                    "candidate_sha256": None,
                    "verdict_sha256": None,
                    "input_sha256": {
                        "vuln.elf": entry.get("vuln_elf_sha256"),
                        "unsupported.json": entry.get("unsupported_sha256"),
                    },
                    "cost": {
                        "llm_tokens": None,
                        "guest_seconds": 0.0,
                        "rounds": 0,
                        "retries": 0,
                        "verification_calls": 0,
                    },
                    "sanitizer": None,
                    "evidence_dir": entry["dir"],
                    "errors": [],
                    "wall_seconds": 0.0,
                }
            )
            continue
        row = run_one_case(entry, ctx)
        if row.get("corpus_error"):
            corpus_errors.append(
                {
                    "case_id": entry["case_id"],
                    "corpus": entry["corpus"],
                    "dir": entry["dir"],
                    "error": str(row.get("unmeasured_reason") or "case could not be loaded"),
                }
            )
            continue
        rows.append(row)
    rows.sort(key=lambda item: str(item.get("case_id")))
    metrics = aggregate(rows, corpus_errors, ctx)
    git_commit = None
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode == 0:
            git_commit = proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        git_commit = None
    guest_info = None
    for row in rows:
        if row.get("guest"):
            guest_info = row["guest"]
            break
    live_provider = None
    for row in rows:
        planner = row.get("planner") or {}
        if isinstance(planner, dict) and planner.get("live") is not None:
            live_provider = planner["live"]
            break
    limitations = [
        "Scope: the prepared B-line external corpus only (selected Juliet cases + a "
        "prepared real-CVE subset). No claim about arbitrary binaries, whole-program "
        "correctness or other corpora follows.",
        "B-line precision is not reported: real-corpus cases do not carry the "
        "independent measured ground truth the protocol would require "
        "(reconciliation-pr119 section 3.2).",
        "verified means the frozen CaseSetV1 case-oracle accepted the candidate "
        "observations for this case set; it is not a proof of whole-program "
        "correctness or security.",
        "Sanitizer evidence provenance is recorded per case. On this aarch64 guest the "
        "native-x86_64 path cannot run real valgrind (measured), so the default "
        "fallback is a real native-aarch64 valgrind report of the same C source and "
        "trigger; the repair target stays the x86_64 ELF. Cloud x86_64 valgrind runs "
        "are the authoritative follow-up.",
        "unsupported cases are single-listed with their reasons and never counted as "
        "failures; compile-stage failures carry no verdict and land in unmeasured with "
        "a stage diagnostic.",
        "cost is reported as three measured components; llm_tokens is null when no real "
        "provider call produced a candidate (the offline deterministic-template path "
        "is never called a model repair).",
        "The macOS host never executes an ELF; execution happens only inside the Lima guest.",
    ]
    summary = {
        "schema_version": 1,
        "run": {
            "corpus_roots": corpus_roots,
            "as_of": args.now,
            "planner": args.planner,
            "sanitizer_mode": args.sanitizer_mode,
            "guest": guest_info or {"required": not args.skip_guest, "vm": args.vm, "info": None},
            "git_commit": git_commit,
            "harness": {
                "path": rel(CASE_TOOL),
                "sha256": sha256_file(CASE_TOOL),
                "sweep_path": rel(Path(__file__).resolve()),
                "sweep_sha256": sha256_file(Path(__file__).resolve()),
                "python": sys.version.split()[0],
            },
            "protocol": {
                "metrics_doc": rel(METRICS_DOC),
                "metrics_doc_sha256": sha256_file(METRICS_DOC) if METRICS_DOC.is_file() else None,
                "reconciliation_doc": rel(RECONCILIATION_DOC),
                "reconciliation_doc_sha256": sha256_file(RECONCILIATION_DOC)
                if RECONCILIATION_DOC.is_file()
                else None,
            },
            "live_provider": live_provider,
            "host_wall_seconds": round(time.monotonic() - started, 3),
            "cases_requested": len(entries),
            "corpus_manifest": {
                "path": corpus_manifest.get("path"),
                "sha256": corpus_manifest.get("sha256"),
                "counts": corpus_manifest.get("counts"),
            },
        },
        "metrics": metrics,
        "cases": rows,
        "corpus_errors": corpus_errors,
        "corpus_manifest": {
            "path": corpus_manifest.get("path"),
            "sha256": corpus_manifest.get("sha256"),
            "counts": corpus_manifest.get("counts"),
        },
        "not_prepared": not_prepared,
        "limitations": limitations,
    }
    write_json(out / "summary.json", summary)
    write_summary_md(summary, out)
    sums = []
    for name in ("summary.json", "summary.md"):
        path = out / name
        if path.is_file():
            sums.append(sha256_file(path) + "  " + name)
    (out / "SHA256SUMS").write_text(chr(10).join(sums) + chr(10), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "ok",
                "cases": metrics["buckets"]["total"],
                "verified": metrics["buckets"]["verified"],
                "rejected": metrics["buckets"]["rejected"],
                "unsupported": metrics["buckets"]["unsupported"],
                "unmeasured": metrics["buckets"]["unmeasured"],
                "repair_rate": metrics["repair_rate"]["value"],
                "unsupported_rate": metrics["unsupported_rate"]["value"],
                "unmeasured_rate": metrics["unmeasured_rate"]["value"],
                "summary_json": rel(out / "summary.json"),
                "summary_md": rel(out / "summary.md"),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
