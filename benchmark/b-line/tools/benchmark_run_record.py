"""P1-8 WS6 benchmark run-record validator.

Validates a recorded WS6 benchmark run against its pre-registration manifest:
manifest hash binding, run/model/prompt/toolchain metadata, trial coverage,
per-case split/track/outcome/cost fields, failure-bucket accounting and computed
metrics. It never executes a benchmark, model or tool, never verifies an outcome
against an oracle and never emits a verified verdict.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

PREREG_SCHEMA = "BenchmarkPreregistrationV1"
RUN_RECORD_SCHEMA = "BenchmarkRunRecordV1"
VALIDATION_SCHEMA = "BenchmarkRunRecordValidationV1"
RUN_RECORD_ID = "ws6-run-record@1"
OUTCOMES = ("verified", "rejected", "not_run", "unsupported", "uncertain")
SPLITS = ("train", "validation", "holdout")
TRACKS = ("frozen_site", "blind_localisation")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT = re.compile(r"^[0-9a-f]{7,40}$")
_RESULT_KEYS = {
    "case_id",
    "split",
    "track",
    "outcome",
    "false_accept",
    "regression",
    "localisation_rank",
    "token_cost",
    "wall_time_seconds",
    "guest_cost",
    "human_review_minutes",
}
_RECORD_KEYS = {
    "schema_version",
    "run_id",
    "preregistration_sha256",
    "commit",
    "model",
    "prompt_sha256",
    "toolchain_sha256",
    "trials",
}


class BenchmarkRunRecordError(ValueError):
    """WS6 run record refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _slug(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise BenchmarkRunRecordError(code, f"{field} invalid")
    return value


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise BenchmarkRunRecordError(code, f"{field} must be 64 lowercase hex")
    return value


def _nonneg_int(value: Any, field: str, code: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise BenchmarkRunRecordError(code, f"{field} must be a non-negative integer")
    return value


def _nonneg_number(value: Any, field: str, code: str) -> float:
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(value)
        or value < 0
    ):
        raise BenchmarkRunRecordError(code, f"{field} must be a non-negative finite number")
    return float(value)


def _parse_preregistration(
    manifest: Any,
) -> tuple[str, dict[str, dict[str, str]], list[str], list[str]]:
    if not isinstance(manifest, dict):
        raise BenchmarkRunRecordError("invalid_manifest", "manifest must be an object")
    if manifest.get("schema_version") != PREREG_SCHEMA:
        raise BenchmarkRunRecordError("invalid_manifest", "schema_version mismatch")
    for key in ("preregistration_id", "trial_ids", "cases", "failure_buckets", "tracks", "splits"):
        if key not in manifest:
            raise BenchmarkRunRecordError("invalid_manifest", f"missing {key}")
    _slug(manifest.get("preregistration_id"), "preregistration_id", "invalid_manifest")
    tracks = manifest.get("tracks")
    if not isinstance(tracks, list) or set(tracks) != set(TRACKS):
        raise BenchmarkRunRecordError("invalid_manifest", "tracks mismatch")
    trial_ids = manifest.get("trial_ids")
    if (
        not isinstance(trial_ids, list)
        or not trial_ids
        or any(not isinstance(t, str) or not _SLUG.match(t) for t in trial_ids)
        or len(set(trial_ids)) != len(trial_ids)
    ):
        raise BenchmarkRunRecordError("invalid_manifest", "trial_ids invalid")
    buckets = manifest.get("failure_buckets")
    if (
        not isinstance(buckets, list)
        or not buckets
        or any(not isinstance(b, str) or not _SLUG.match(b) for b in buckets)
        or len(set(buckets)) != len(buckets)
    ):
        raise BenchmarkRunRecordError("invalid_manifest", "failure_buckets invalid")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise BenchmarkRunRecordError("invalid_manifest", "cases must be non-empty")
    case_index: dict[str, dict[str, str]] = {}
    for entry in cases:
        if not isinstance(entry, dict) or set(entry) != {"case_id", "split", "track"}:
            raise BenchmarkRunRecordError("invalid_manifest", "case shape mismatch")
        case_id = _slug(entry.get("case_id"), "case_id", "invalid_manifest")
        if case_id in case_index:
            raise BenchmarkRunRecordError("invalid_manifest", f"duplicate case {case_id}")
        if entry.get("split") not in SPLITS or entry.get("track") not in TRACKS:
            raise BenchmarkRunRecordError("invalid_manifest", f"bad split/track for {case_id}")
        case_index[case_id] = {"split": entry["split"], "track": entry["track"]}
    splits = manifest.get("splits")
    if not isinstance(splits, dict) or set(splits) != set(SPLITS):
        raise BenchmarkRunRecordError("invalid_manifest", "splits mismatch")
    for split in SPLITS:
        if not isinstance(splits.get(split), list):
            raise BenchmarkRunRecordError("invalid_manifest", f"splits.{split} must be a list")
    manifest_sha = _sha256(
        (PREREG_SCHEMA + "\n").encode("utf-8") + _canonical(manifest).encode("utf-8")
    )
    return manifest_sha, case_index, list(trial_ids), list(buckets)


def _validate_result(result: Any, case_id: str, expected: dict[str, str]) -> dict[str, Any]:
    if not isinstance(result, dict) or set(result) != _RESULT_KEYS:
        raise BenchmarkRunRecordError("invalid_result", f"{case_id} shape mismatch")
    _slug(result.get("case_id"), "case_id", "invalid_result")
    if result.get("split") not in SPLITS:
        raise BenchmarkRunRecordError("invalid_result", f"{case_id}: split invalid")
    if result.get("track") not in TRACKS:
        raise BenchmarkRunRecordError("invalid_result", f"{case_id}: track invalid")
    if result["split"] != expected["split"]:
        raise BenchmarkRunRecordError("split_mismatch", case_id)
    if result["track"] != expected["track"]:
        raise BenchmarkRunRecordError("track_mismatch", case_id)
    outcome = result.get("outcome")
    if outcome not in OUTCOMES:
        raise BenchmarkRunRecordError("invalid_outcome", f"{case_id}: {outcome!r}")
    for key in ("false_accept", "regression"):
        if not isinstance(result.get(key), bool):
            raise BenchmarkRunRecordError("invalid_flag", f"{case_id}.{key}")
    rank = result.get("localisation_rank")
    if rank is not None and (not isinstance(rank, int) or isinstance(rank, bool) or rank < 1):
        raise BenchmarkRunRecordError("invalid_result", f"{case_id}.localisation_rank")
    _nonneg_int(result.get("token_cost"), f"{case_id}.token_cost", "invalid_cost")
    _nonneg_int(result.get("guest_cost"), f"{case_id}.guest_cost", "invalid_cost")
    _nonneg_number(result.get("wall_time_seconds"), f"{case_id}.wall_time_seconds", "invalid_cost")
    _nonneg_number(
        result.get("human_review_minutes"), f"{case_id}.human_review_minutes", "invalid_cost"
    )
    return result


def _summarise_trial(results: list[dict[str, Any]], buckets: dict[str, int]) -> dict[str, Any]:
    outcome_counts = {outcome: 0 for outcome in OUTCOMES}
    for result in results:
        outcome_counts[result["outcome"]] += 1
    case_count = len(results)
    verified = outcome_counts["verified"]
    return {
        "case_count": case_count,
        "verified_count": verified,
        "non_verified_count": case_count - verified,
        "verified_rate": round(verified / case_count, 6) if case_count else 0.0,
        "false_accept_count": sum(1 for r in results if r["false_accept"]),
        "regression_count": sum(1 for r in results if r["regression"]),
        "outcome_counts": outcome_counts,
        "failure_bucket_counts": dict(buckets),
        "token_cost": sum(r["token_cost"] for r in results),
        "guest_cost": sum(r["guest_cost"] for r in results),
        "wall_time_seconds": round(sum(r["wall_time_seconds"] for r in results), 6),
        "human_review_minutes": round(sum(r["human_review_minutes"] for r in results), 6),
    }


def validate_run_record(manifest: dict[str, Any], record: Any) -> dict[str, Any]:
    """Validate a recorded run against its pre-registration; return computed summary."""

    manifest_sha, case_index, trial_ids, bucket_names = _parse_preregistration(manifest)
    if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
        raise BenchmarkRunRecordError("invalid_record", "record keys mismatch")
    if record.get("schema_version") != RUN_RECORD_SCHEMA:
        raise BenchmarkRunRecordError("invalid_record", "schema_version mismatch")
    run_id = _slug(record.get("run_id"), "run_id", "invalid_record")
    if record.get("preregistration_sha256") != manifest_sha:
        raise BenchmarkRunRecordError("manifest_hash_mismatch", "preregistration_sha256 mismatch")
    commit = record.get("commit")
    if not isinstance(commit, str) or not _COMMIT.match(commit):
        raise BenchmarkRunRecordError("invalid_run_metadata", "commit must be 7-40 lowercase hex")
    model = record.get("model")
    if (
        not isinstance(model, dict)
        or set(model) != {"name", "revision"}
        or not isinstance(model.get("name"), str)
        or not model["name"].strip()
        or not isinstance(model.get("revision"), str)
        or not model["revision"].strip()
    ):
        raise BenchmarkRunRecordError("invalid_run_metadata", "model name/revision required")
    _hex64(record.get("prompt_sha256"), "prompt_sha256", "invalid_run_metadata")
    _hex64(record.get("toolchain_sha256"), "toolchain_sha256", "invalid_run_metadata")

    trials = record.get("trials")
    if not isinstance(trials, list) or not trials:
        raise BenchmarkRunRecordError("invalid_trial", "trials must be non-empty")
    seen_trials: set[str] = set()
    per_trial: dict[str, dict[str, Any]] = {}
    all_results: list[dict[str, Any]] = []
    for trial in trials:
        if not isinstance(trial, dict) or set(trial) != {
            "trial_id",
            "results",
            "failure_buckets",
        }:
            raise BenchmarkRunRecordError("invalid_trial", "trial shape mismatch")
        trial_id = _slug(trial.get("trial_id"), "trial_id", "invalid_trial")
        if trial_id in seen_trials:
            raise BenchmarkRunRecordError("duplicate_trial_id", trial_id)
        seen_trials.add(trial_id)
        if trial_id not in trial_ids:
            raise BenchmarkRunRecordError("trial_mismatch", f"undeclared trial {trial_id}")
        results = trial.get("results")
        if not isinstance(results, list) or not results:
            raise BenchmarkRunRecordError("invalid_trial", f"{trial_id}: results must be non-empty")
        buckets = trial.get("failure_buckets")
        if not isinstance(buckets, dict) or set(buckets) != set(bucket_names):
            raise BenchmarkRunRecordError("failure_bucket_mismatch", trial_id)
        for bucket in bucket_names:
            _nonneg_int(
                buckets.get(bucket),
                f"{trial_id}.failure_buckets.{bucket}",
                "failure_bucket_mismatch",
            )
        seen_cases: set[str] = set()
        clean_results: list[dict[str, Any]] = []
        for result in results:
            if not isinstance(result, dict) or "case_id" not in result:
                raise BenchmarkRunRecordError("invalid_result", "missing case_id")
            case_id = _slug(result.get("case_id"), "case_id", "invalid_result")
            if case_id in seen_cases:
                raise BenchmarkRunRecordError("duplicate_case_id", f"{trial_id}:{case_id}")
            if case_id not in case_index:
                raise BenchmarkRunRecordError("unknown_case_reference", case_id)
            seen_cases.add(case_id)
            clean_results.append(_validate_result(result, case_id, case_index[case_id]))
        missing = sorted(set(case_index) - seen_cases)
        if missing:
            raise BenchmarkRunRecordError("missing_case_result", ",".join(missing[:5]))
        non_verified = sum(1 for r in clean_results if r["outcome"] != "verified")
        if sum(buckets.values()) != non_verified:
            raise BenchmarkRunRecordError(
                "failure_bucket_count_mismatch",
                f"{trial_id}: bucket sum {sum(buckets.values())} != non-verified {non_verified}",
            )
        summary = _summarise_trial(clean_results, buckets)
        per_trial[trial_id] = summary
        all_results.extend(clean_results)

    missing_trials = sorted(set(trial_ids) - seen_trials)
    if missing_trials:
        raise BenchmarkRunRecordError("trial_mismatch", f"missing trials {missing_trials}")
    aggregate_outcomes = {outcome: 0 for outcome in OUTCOMES}
    for summary in per_trial.values():
        for outcome, count in summary["outcome_counts"].items():
            aggregate_outcomes[outcome] += count
    total_cases = sum(row["case_count"] for row in per_trial.values())
    total_verified = aggregate_outcomes["verified"]
    aggregate = {
        "case_count": total_cases,
        "verified_count": total_verified,
        "non_verified_count": total_cases - total_verified,
        "verified_rate": round(total_verified / total_cases, 6) if total_cases else 0.0,
        "false_accept_count": sum(row["false_accept_count"] for row in per_trial.values()),
        "regression_count": sum(row["regression_count"] for row in per_trial.values()),
        "outcome_counts": aggregate_outcomes,
        "token_cost": sum(row["token_cost"] for row in per_trial.values()),
        "guest_cost": sum(row["guest_cost"] for row in per_trial.values()),
        "wall_time_seconds": round(sum(row["wall_time_seconds"] for row in per_trial.values()), 6),
        "human_review_minutes": round(
            sum(row["human_review_minutes"] for row in per_trial.values()), 6
        ),
    }
    return {
        "schema_version": VALIDATION_SCHEMA,
        "backend_id": RUN_RECORD_ID,
        "run_id": run_id,
        "preregistration_id": manifest["preregistration_id"],
        "preregistration_sha256": manifest_sha,
        "commit": commit,
        "model": {"name": model["name"], "revision": model["revision"]},
        "prompt_sha256": record["prompt_sha256"],
        "toolchain_sha256": record["toolchain_sha256"],
        "trial_count": len(per_trial),
        "case_count_per_trial": len(case_index),
        "failure_buckets": sorted(bucket_names),
        "computed_summary": {"aggregate": aggregate, "per_trial": per_trial},
        "checks": {
            "manifest_hash_matches": True,
            "run_metadata_valid": True,
            "all_declared_trials_present": True,
            "all_cases_reported_once_per_trial": True,
            "split_and_track_match_manifest": True,
            "failure_buckets_complete_and_consistent": True,
            "costs_and_flags_valid": True,
        },
        "claims": {
            "benchmark_executed_by_validator": False,
            "outcomes_independently_verified": False,
            "verdict_emitted": False,
            "general_capability_claimed": False,
            "holdout_results_observed_by_validator": False,
        },
        "limitations": [
            "Record validation only: no model/benchmark/tool execution, no oracle check of "
            "declared outcomes and no verified verdict is produced here.",
            "Commit/model/prompt/toolchain hashes and per-case outcomes/costs are declared fields; "
            "they are not independently checked against artifacts or execution evidence.",
            "Computed summaries aggregate declared per-case results; they do not establish "
            "generalisation, causality or commercial readiness.",
            "No fixture/source paths are embedded; this record does not prove when holdout results "
            "were observed or that they were excluded from prompts/memory/tuning.",
        ],
    }
