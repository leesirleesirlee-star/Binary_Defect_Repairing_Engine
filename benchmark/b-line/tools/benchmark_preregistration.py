"""P1-8 WS6 benchmark pre-registration manifest and validator.

This first slice makes the WS6 effectiveness benchmark pre-registration
machine-checkable before any run. It validates declared tracks, splits, binary
and case identities, programme/family holdout isolation, trial count, budgets,
required metrics/baselines and sealed-holdout policy; it returns a hash-bound
record. It does not execute a benchmark, train a model, read hidden labels or
claim verified status.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PREREGISTRATION_SCHEMA_VERSION = "BenchmarkPreregistrationV1"
PREREGISTRATION_POC_ID = "ws6-preregistration@1"
PREREGISTRATION_RECORD_SCHEMA_VERSION = "BenchmarkPreregistrationRecordV1"
REQUIRED_TRACKS = frozenset({"frozen_site", "blind_localisation"})
REQUIRED_METRICS = frozenset(
    {
        "per_class_verified_rate",
        "macro_verified_rate",
        "case_denominator",
        "distinct_binary_denominator",
        "supported_count",
        "unsupported_count",
        "not_run_count",
        "false_accept_count",
        "regression_count",
        "localisation_rank",
        "strategy_novelty",
        "transfer",
        "token_cost",
        "wall_time",
        "guest_cost",
        "human_review_minutes",
    }
)
REQUIRED_BASELINES = frozenset(
    {"legacy_closed_template", "s1_direct_patch", "raw_llm_random", "manual"}
)
REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "preregistration_id",
        "preregistered_at",
        "tracks",
        "trials",
        "trial_ids",
        "budgets",
        "binaries",
        "cases",
        "splits",
        "metrics",
        "baselines",
        "failure_buckets",
        "holdout_policy",
    }
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


class BenchmarkPreregistrationError(ValueError):
    """WS6 pre-registration refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_nonempty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BenchmarkPreregistrationError("invalid_manifest", f"{field} required")
    return value


def _require_positive_int(value: Any, field: str, code: str = "invalid_budget") -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise BenchmarkPreregistrationError(code, f"{field} must be a positive integer")
    return value


def _unique_string_list(value: Any, field: str, code: str = "invalid_manifest") -> list[str]:
    if not isinstance(value, list) or not value:
        raise BenchmarkPreregistrationError(code, f"{field} must be a non-empty list")
    seen: set[str] = set()
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or not _SLUG.match(item):
            raise BenchmarkPreregistrationError(code, f"{field} contains invalid entry")
        if item in seen:
            raise BenchmarkPreregistrationError(code, f"{field} contains duplicate {item}")
        seen.add(item)
        out.append(item)
    return out


def validate_preregistration(manifest: Any) -> dict[str, Any]:
    """Validate a BenchmarkPreregistrationV1 document and return a record."""

    if not isinstance(manifest, dict):
        raise BenchmarkPreregistrationError("invalid_manifest", "manifest must be an object")
    if set(manifest) != REQUIRED_KEYS:
        raise BenchmarkPreregistrationError(
            "invalid_manifest", "manifest keys must match BenchmarkPreregistrationV1"
        )
    if manifest.get("schema_version") != PREREGISTRATION_SCHEMA_VERSION:
        raise BenchmarkPreregistrationError("invalid_schema", "schema_version mismatch")
    _require_nonempty_str(manifest.get("preregistration_id"), "preregistration_id")
    _require_nonempty_str(manifest.get("preregistered_at"), "preregistered_at")

    tracks = _unique_string_list(manifest.get("tracks"), "tracks", "invalid_tracks")
    if set(tracks) != REQUIRED_TRACKS:
        raise BenchmarkPreregistrationError(
            "invalid_tracks", "tracks must be exactly frozen_site and blind_localisation"
        )

    trials = manifest.get("trials")
    if not isinstance(trials, int) or isinstance(trials, bool) or trials < 2:
        raise BenchmarkPreregistrationError(
            "invalid_trials", "trials must be an integer >= 2 for multiple independent runs"
        )
    trial_ids = _unique_string_list(manifest.get("trial_ids"), "trial_ids")
    if len(trial_ids) != trials:
        raise BenchmarkPreregistrationError("invalid_trials", "trial_ids length must equal trials")

    budgets = manifest.get("budgets")
    if not isinstance(budgets, dict) or set(budgets) != {
        "attempts_per_case",
        "wall_time_seconds_per_case",
        "token_budget_per_case",
    }:
        raise BenchmarkPreregistrationError("invalid_budget", "budget keys mismatch")
    for key in ("attempts_per_case", "wall_time_seconds_per_case", "token_budget_per_case"):
        _require_positive_int(budgets.get(key), f"budgets.{key}")

    binaries = manifest.get("binaries")
    if not isinstance(binaries, list) or not binaries:
        raise BenchmarkPreregistrationError("invalid_binary", "binaries must be non-empty")
    binary_index: dict[str, dict[str, Any]] = {}
    for entry in binaries:
        if not isinstance(entry, dict) or set(entry) != {
            "binary_id",
            "sha256",
            "program",
            "family",
            "variant",
        }:
            raise BenchmarkPreregistrationError("invalid_binary", "binary entry shape mismatch")
        binary_id = _require_nonempty_str(entry.get("binary_id"), "binary_id")
        if binary_id in binary_index:
            raise BenchmarkPreregistrationError("duplicate_binary_id", binary_id)
        if not isinstance(entry.get("sha256"), str) or not _HEX64.match(entry["sha256"]):
            raise BenchmarkPreregistrationError("invalid_binary", f"{binary_id}: sha256")
        for key in ("program", "family", "variant"):
            _require_nonempty_str(entry.get(key), f"{binary_id}.{key}")
        binary_index[binary_id] = entry

    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise BenchmarkPreregistrationError("invalid_case", "cases must be non-empty")
    case_index: dict[str, dict[str, Any]] = {}
    for entry in cases:
        if not isinstance(entry, dict) or set(entry) != {"case_id", "binary_id", "track"}:
            raise BenchmarkPreregistrationError("invalid_case", "case entry shape mismatch")
        case_id = _require_nonempty_str(entry.get("case_id"), "case_id")
        if case_id in case_index:
            raise BenchmarkPreregistrationError("duplicate_case_id", case_id)
        binary_id = entry.get("binary_id")
        if binary_id not in binary_index:
            raise BenchmarkPreregistrationError("unknown_binary_reference", str(binary_id))
        if entry.get("track") not in REQUIRED_TRACKS:
            raise BenchmarkPreregistrationError("invalid_case", f"{case_id}: track")
        case_index[case_id] = entry

    splits = manifest.get("splits")
    if not isinstance(splits, dict) or set(splits) != {"train", "validation", "holdout"}:
        raise BenchmarkPreregistrationError("invalid_split", "splits keys mismatch")
    assigned: dict[str, str] = {}
    split_rows: dict[str, list[str]] = {}
    for split_name in ("train", "validation", "holdout"):
        case_ids = splits.get(split_name)
        if not isinstance(case_ids, list) or (split_name != "validation" and not case_ids):
            raise BenchmarkPreregistrationError("invalid_split", f"{split_name} must be a list")
        if split_name in ("train", "holdout") and not case_ids:
            raise BenchmarkPreregistrationError("invalid_split", f"{split_name} must be non-empty")
        for case_id in case_ids:
            if case_id not in case_index:
                raise BenchmarkPreregistrationError("unknown_case_reference", str(case_id))
            if case_id in assigned:
                raise BenchmarkPreregistrationError(
                    "duplicate_split_assignment", f"{case_id} in {assigned[case_id]}/{split_name}"
                )
            assigned[case_id] = split_name
        split_rows[split_name] = list(case_ids)
    unassigned = sorted(set(case_index) - set(assigned))
    if unassigned:
        raise BenchmarkPreregistrationError(
            "unassigned_case", f"cases missing from splits: {unassigned[:3]}"
        )

    train_validation = split_rows["train"] + split_rows["validation"]
    holdout = split_rows["holdout"]
    tv_binary_ids = {case_index[c]["binary_id"] for c in train_validation}
    tv_families = {binary_index[case_index[c]["binary_id"]]["family"] for c in train_validation}
    holdout_binary_ids = {case_index[c]["binary_id"] for c in holdout}
    holdout_families = {binary_index[case_index[c]["binary_id"]]["family"] for c in holdout}
    leak_binaries = sorted(holdout_binary_ids & tv_binary_ids)
    leak_families = sorted(holdout_families & tv_families)
    if leak_binaries or leak_families:
        raise BenchmarkPreregistrationError(
            "holdout_leakage",
            f"binaries={leak_binaries[:3]} families={leak_families[:3]}",
        )

    metrics = _unique_string_list(manifest.get("metrics"), "metrics", "invalid_metrics")
    if not REQUIRED_METRICS.issubset(metrics):
        missing = sorted(REQUIRED_METRICS - set(metrics))
        raise BenchmarkPreregistrationError("invalid_metrics", f"missing {missing}")

    baselines = _unique_string_list(manifest.get("baselines"), "baselines", "invalid_baselines")
    if not REQUIRED_BASELINES.issubset(baselines):
        missing = sorted(REQUIRED_BASELINES - set(baselines))
        raise BenchmarkPreregistrationError("invalid_baselines", f"missing {missing}")

    failure_buckets = _unique_string_list(
        manifest.get("failure_buckets"), "failure_buckets", "invalid_failure_buckets"
    )

    policy = manifest.get("holdout_policy")
    if not isinstance(policy, dict) or set(policy) != {
        "sealed",
        "enters_prompts_memory_feedback_or_tuning",
    }:
        raise BenchmarkPreregistrationError("holdout_not_sealed", "holdout_policy shape mismatch")
    if policy.get("sealed") is not True or (
        policy.get("enters_prompts_memory_feedback_or_tuning") is not False
    ):
        raise BenchmarkPreregistrationError(
            "holdout_not_sealed", "holdout must be sealed and excluded from prompts/memory/tuning"
        )

    manifest_sha = _sha256(
        (PREREGISTRATION_SCHEMA_VERSION + "\n").encode("utf-8")
        + json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    return {
        "schema_version": PREREGISTRATION_RECORD_SCHEMA_VERSION,
        "preregistration_id": manifest["preregistration_id"],
        "backend_id": PREREGISTRATION_POC_ID,
        "manifest_sha256": manifest_sha,
        "preregistered_at": manifest["preregistered_at"],
        "tracks": tracks,
        "trials": trials,
        "trial_ids": trial_ids,
        "budgets": dict(budgets),
        "binaries": {
            "count": len(binaries),
            "families": sorted({b["family"] for b in binaries}),
            "programs": sorted({b["program"] for b in binaries}),
        },
        "cases": {
            "count": len(cases),
            "by_track": {
                track: sum(1 for c in cases if c["track"] == track)
                for track in sorted(REQUIRED_TRACKS)
            },
        },
        "splits": {
            name: {
                "case_count": len(ids),
                "binary_ids": sorted({case_index[c]["binary_id"] for c in ids}),
                "families": sorted(
                    {binary_index[case_index[c]["binary_id"]]["family"] for c in ids}
                ),
            }
            for name, ids in split_rows.items()
        },
        "holdout_isolation": {
            "binary_ids": sorted(holdout_binary_ids),
            "families": sorted(holdout_families),
            "disjoint_from_train_and_validation": True,
            "sealed": True,
        },
        "metrics": metrics,
        "baselines": baselines,
        "failure_buckets": failure_buckets,
        "checks": {
            "manifest_schema_valid": True,
            "required_tracks_present": True,
            "multiple_independent_trials": True,
            "budgets_declared": True,
            "splits_assigned_once": True,
            "holdout_binary_and_family_disjoint": True,
            "holdout_sealed": True,
            "required_metrics_present": True,
            "required_baselines_present": True,
        },
        "claims": {
            "benchmark_executed": False,
            "verified_claim": False,
            "holdout_results_observed": False,
        },
        "limitations": [
            "Pre-registration validation only: no benchmark run, no model call, no hidden labels "
            "read and no holdout results observed in this slice.",
            "Declared binaries/cases/hashes and split assignments are validated for internal "
            "consistency and holdout isolation, not checked against an external corpus yet.",
            "Statistical comparisons and per-run evidence binding remain later WS6 work; this "
            "record does not claim verified/repair capability.",
            "No fixture/source paths are embedded; callers retain the original manifest and "
            "record hash for the eventual machine evidence index.",
        ],
    }
