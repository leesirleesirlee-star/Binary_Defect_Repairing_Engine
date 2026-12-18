"""P1-8 WS6 benchmark report aggregation over validated run records.

Builds a deterministic, source-bound aggregate report from one pre-registration
manifest and one or more recorded WS6 benchmark runs. Each run is first validated
by benchmark_run_record.validate_run_record; this module never executes a
benchmark/model/tool, never verifies declared outcomes, never checks run-set
completeness and never emits a verdict or capability claim.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

REPORT_SCHEMA = "BenchmarkReportV1"
REPORT_ID = "ws6-benchmark-report@1"
_FAILURE_BUCKETS_OPTIONAL = True


def _load_run_record_module():
    path = Path(__file__).with_name("benchmark_run_record.py")
    name = "_ws6_benchmark_run_record_for_report"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


_run_record = _load_run_record_module()
BenchmarkRunRecordError = _run_record.BenchmarkRunRecordError
validate_run_record = _run_record.validate_run_record


class BenchmarkReportError(ValueError):
    """Aggregate report refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sum_buckets(per_trial: dict[str, dict[str, Any]]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for row in per_trial.values():
        for name, count in row.get("failure_bucket_counts", {}).items():
            totals[name] = totals.get(name, 0) + int(count)
    return dict(sorted(totals.items()))


def build_benchmark_report(
    manifest: dict[str, Any],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate run records and aggregate their declared computed summaries."""

    if not isinstance(records, list) or not records:
        raise BenchmarkReportError("no_runs", "at least one run record is required")
    validations: list[dict[str, Any]] = []
    seen_run_ids: set[str] = set()
    run_ids: list[str] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise BenchmarkReportError("invalid_run_record", f"run {index} is not an object")
        try:
            validation = validate_run_record(manifest, record)
        except BenchmarkRunRecordError as exc:
            raise BenchmarkReportError(exc.code, str(exc)) from exc
        run_id = validation["run_id"]
        if run_id in seen_run_ids:
            raise BenchmarkReportError("duplicate_run_id", run_id)
        seen_run_ids.add(run_id)
        run_ids.append(run_id)
        validations.append(validation)

    preregistration_shas = {row["preregistration_sha256"] for row in validations}
    if len(preregistration_shas) != 1:
        raise BenchmarkReportError("preregistration_hash_mismatch", "runs bind different manifests")
    manifest_sha = preregistration_shas.pop()

    per_run: list[dict[str, Any]] = []
    total_outcomes: dict[str, int] = {}
    total_buckets: dict[str, int] = {}
    totals = {
        "case_report_count": 0,
        "verified_count": 0,
        "non_verified_count": 0,
        "false_accept_count": 0,
        "regression_count": 0,
        "token_cost": 0,
        "guest_cost": 0,
        "wall_time_seconds": 0.0,
        "human_review_minutes": 0.0,
    }
    for validation in validations:
        aggregate = validation["computed_summary"]["aggregate"]
        per_trial = validation["computed_summary"]["per_trial"]
        buckets = _sum_buckets(per_trial)
        per_run.append(
            {
                "run_id": validation["run_id"],
                "commit": validation["commit"],
                "model": dict(validation["model"]),
                "prompt_sha256": validation["prompt_sha256"],
                "toolchain_sha256": validation["toolchain_sha256"],
                "trial_count": validation["trial_count"],
                "case_count_per_trial": validation["case_count_per_trial"],
                "aggregate": dict(aggregate),
                "failure_bucket_counts": buckets,
                "validation_schema_version": validation["schema_version"],
            }
        )
        totals["case_report_count"] += aggregate["case_count"]
        totals["verified_count"] += aggregate["verified_count"]
        totals["non_verified_count"] += aggregate["non_verified_count"]
        totals["false_accept_count"] += aggregate["false_accept_count"]
        totals["regression_count"] += aggregate["regression_count"]
        totals["token_cost"] += aggregate["token_cost"]
        totals["guest_cost"] += aggregate["guest_cost"]
        totals["wall_time_seconds"] += aggregate["wall_time_seconds"]
        totals["human_review_minutes"] += aggregate["human_review_minutes"]
        for outcome, count in aggregate["outcome_counts"].items():
            total_outcomes[outcome] = total_outcomes.get(outcome, 0) + count
        for name, count in buckets.items():
            total_buckets[name] = total_buckets.get(name, 0) + count

    case_reports = totals["case_report_count"]

    def _rate(numerator: int) -> float:
        return round(numerator / case_reports, 6) if case_reports else 0.0

    def _per_verified(value: float) -> float | None:
        return round(value / totals["verified_count"], 6) if totals["verified_count"] else None

    aggregate_report = {
        "run_count": len(validations),
        **totals,
        "verified_rate": _rate(totals["verified_count"]),
        "non_verified_rate": _rate(totals["non_verified_count"]),
        "rejected_rate": _rate(total_outcomes.get("rejected", 0)),
        "not_run_rate": _rate(total_outcomes.get("not_run", 0)),
        "unsupported_rate": _rate(total_outcomes.get("unsupported", 0)),
        "uncertain_rate": _rate(total_outcomes.get("uncertain", 0)),
        "false_accept_rate": _rate(totals["false_accept_count"]),
        "regression_rate": _rate(totals["regression_count"]),
        "rates_denominator": "all_case_reports_including_rejected_unsupported_not_run_uncertain",
        "artifact_kind_rates": {
            "available": False,
            "binary_repair_verified_rate": None,
            "runtime_mitigation_verified_rate": None,
            "reason": "run record schema does not distinguish artifact kind; not computed",
        },
        "cost_per_verified": {
            "token_cost": _per_verified(totals["token_cost"]),
            "guest_cost": _per_verified(totals["guest_cost"]),
            "wall_time_seconds": _per_verified(totals["wall_time_seconds"]),
            "human_review_minutes": _per_verified(totals["human_review_minutes"]),
        },
        "outcome_counts": dict(sorted(total_outcomes.items())),
        "failure_bucket_counts": dict(sorted(total_buckets.items())),
        "wall_time_seconds": round(totals["wall_time_seconds"], 6),
        "human_review_minutes": round(totals["human_review_minutes"], 6),
    }
    return {
        "schema_version": REPORT_SCHEMA,
        "backend_id": REPORT_ID,
        "report_id": f"ws6-report-{manifest.get('preregistration_id', 'unknown')}",
        "preregistration": {
            "preregistration_id": manifest.get("preregistration_id"),
            "preregistration_sha256": manifest_sha,
            "tracks": list(manifest.get("tracks", [])),
            "trial_ids": list(manifest.get("trial_ids", [])),
            "case_count": len(manifest.get("cases", [])),
        },
        "run_count": len(validations),
        "run_ids": run_ids,
        "per_run": per_run,
        "aggregate": aggregate_report,
        "checks": {
            "all_runs_validated": True,
            "all_preregistration_hashes_match": True,
            "unique_run_ids": True,
            "manifest_hash_checked": True,
            "run_set_completeness_checked": False,
        },
        "claims": {
            "benchmark_executed_by_validator": False,
            "outcomes_independently_verified": False,
            "verdict_emitted": False,
            "general_capability_claimed": False,
            "holdout_isolation_verified": False,
            "run_set_completeness_claimed": False,
            "report_is_decision": False,
        },
        "limitations": [
            "Aggregate report only: no benchmark/model/tool execution, no oracle check of "
            "declared outcomes and no verified verdict is produced here.",
            "Runs are caller-supplied; missing or excluded runs are not detectable and no "
            "run-set completeness is claimed.",
            "Per-run and aggregate summaries sum declared case results; they do not "
            "establish statistical significance, generalisation, causality or readiness.",
            "Commit/model/prompt/toolchain hashes, costs and outcomes are declared fields; "
            "they are not independently verified against artifacts or execution evidence.",
            "No fixture/source paths are embedded; this report does not prove when holdout "
            "results were observed or that they were excluded from prompts/memory/tuning.",
        ],
    }
