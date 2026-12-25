"""Offline tests for scripts/evolve_v2_experiment.py (SE-06 V2 four-arm validator).

No provider, guest, network, subprocess, or provider key is used anywhere in
these tests or by the harness. All documents are synthetic test fixtures; they
are not a formal preregistration, capture or acceptance record.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts import evolve_v2_experiment as v2

FROZEN_AT = "2026-12-25T00:00:00Z"
UNLOCKED_AT = "2026-12-25T12:00:00Z"
EXPIRES_AT = "2026-12-26T12:00:00Z"
RUN_START = "2026-12-25T13:00:00Z"
RUN_END = "2026-12-25T13:05:00Z"


def _case_id_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def codes(errors: list[dict[str, str]]) -> set[str]:
    return {item["code"] for item in errors}


def make_cases() -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    cases: list[dict[str, Any]] = []
    split: dict[str, list[str]] = {"fit": [], "validation": [], "sealed_final_test": []}

    def add(case_id: str, family: str, defect_class: str, bucket: str) -> None:
        split[bucket].append(case_id)
        cases.append(
            {
                "case_id": case_id,
                "family": family,
                "defect_class": defect_class,
                "binary_sha256": _case_id_hash("binary:" + case_id),
                "license": "MIT",
            }
        )

    for index in range(20):
        add(
            f"sealed-stack-{index:02d}",
            "family-stack",
            "stack-buffer-overflow",
            "sealed_final_test",
        )
    for index in range(20):
        add(f"sealed-heap-{index:02d}", "family-heap", "heap-buffer-overflow", "sealed_final_test")
    for index in range(4):
        add(f"fit-format-{index:02d}", "family-format", "format-string", "fit")
    for index in range(4):
        add(f"validation-null-{index:02d}", "family-null", "null-deref", "validation")
    return cases, split


def make_prereg(
    *,
    status: str = "FROZEN",
    seeds: tuple[int, ...] = (11,),
    repetitions: int = 1,
) -> dict[str, Any]:
    cases, split = make_cases()
    prereg: dict[str, Any] = {
        "schema": v2.SCHEMA_PREREG,
        "status": status,
        "experiment_id": "se-06-v2-test-fixture",
        "protocol_baseline": v2.PROTOCOL_BASELINE,
        "prereg_version": 1,
        "supersedes_prereg_sha256": None,
        "arms": list(v2.ARM_ORDER),
        "analysis_plan": {
            "primary_endpoint": "verified_rate_micro",
            "secondary_endpoints": [
                "verified_rate_macro",
                "per_class_verified_rate",
                "localization_rate",
                "regression_severity",
                "cost_usd",
                "tokens",
                "guest_seconds",
                "retries",
                "distinct_binary_count",
            ],
            "baseline_arm": "A0",
            "confidence_level": 0.95,
        },
        "fixed": {
            "model": {
                "name": "model-x",
                "version": "v1",
                "temperature": 0.0,
                "top_p": 1.0,
            },
            "prompt": {"id": "prompt-v2", "sha256": "a" * 64},
            "provider": {
                "name": "provider-x",
                "api_base": "https://provider.invalid/v1",
                "request_timeout_seconds": 30.0,
            },
            "budget": {
                "max_tokens": 100000,
                "max_cost_usd": 1000.0,
                "max_guest_seconds": 100000.0,
            },
            "guest": {
                "backend": "lima-test",
                "image_sha256": "b" * 64,
                "runner_sha256": "c" * 64,
            },
            "oracle": {"profile": "oracle-v2", "sha256": "d" * 64},
            "engine_sha": "e" * 40,
            "case_sha": v2.case_sha256(cases, split),
            "seeds": list(seeds),
            "repetitions": repetitions,
            "stop_rules": {
                "max_provider_calls": 100000,
                "max_retries": 1000,
                "max_consecutive_failures": 1000,
                "stop_on_budget_exhausted": True,
                "stop_on_provider_error": True,
                "stop_on_regression": True,
            },
        },
        "cases": cases,
        "split": split,
        "custody": {
            "custodian": "M1",
            "storage": "sealed-store-v1",
            "sealed_manifest_sha256": v2.sealed_manifest_sha256(cases, split),
            "frozen_at": FROZEN_AT,
            "freeze_record_sha256": "f" * 64,
            "unlock_policy": "once_after_freeze",
            "access_log": [{"actor": "M1", "at": FROZEN_AT, "action": "seal"}],
        },
        "sealed_unlock_events": [],
    }
    return prereg


def add_unlock(
    prereg: dict[str, Any],
    *,
    event_id: str = "UNLOCK-1",
    unlocked_at: str = UNLOCKED_AT,
    expires_at: str = EXPIRES_AT,
    **overrides: Any,
) -> dict[str, Any]:
    event = {
        "event_id": event_id,
        "unlocked_at": unlocked_at,
        "actor": "M1",
        "authorization_ref": "comment:test-authorization",
        "frozen_prereg_sha256": v2.prereg_sha256(prereg),
        "sealed_manifest_sha256": prereg["custody"]["sealed_manifest_sha256"],
        "scope": "sealed_final_test",
        "reason": "sealed final evaluation after prereg freeze",
        "expires_at": expires_at,
    }
    event.update(overrides)
    prereg["sealed_unlock_events"].append(event)
    return event


def make_unlocked_prereg(**kwargs: Any) -> dict[str, Any]:
    prereg = make_prereg(**kwargs)
    add_unlock(prereg)
    return prereg


def rebind(prereg: dict[str, Any]) -> dict[str, Any]:
    cases = prereg["cases"]
    split = prereg["split"]
    prereg["fixed"]["case_sha"] = v2.case_sha256(cases, split)
    prereg["custody"]["sealed_manifest_sha256"] = v2.sealed_manifest_sha256(cases, split)
    for event in prereg["sealed_unlock_events"]:
        event["frozen_prereg_sha256"] = v2.prereg_sha256(prereg)
        event["sealed_manifest_sha256"] = prereg["custody"]["sealed_manifest_sha256"]
    return prereg


def make_case_results(prereg: dict[str, Any], split: str) -> list[dict[str, Any]]:
    case_map = {item["case_id"]: item for item in prereg["cases"]}
    results = []
    for case_id in prereg["split"][split]:
        case = case_map[case_id]
        results.append(
            {
                "case_id": case_id,
                "family": case["family"],
                "defect_class": case["defect_class"],
                "binary_sha256": case["binary_sha256"],
                "status": "verified",
                "localization": {"correct": True},
                "regression_severity": "none",
                "tokens": 10,
                "cost_usd": 0.25,
                "guest_seconds": 1.5,
                "provider_calls": 1,
                "retries": 0,
                "provider_error": False,
            }
        )
    return results


def sync_totals(run: dict[str, Any]) -> None:
    results = run["case_results"]
    totals = {
        "tokens": sum(item["tokens"] for item in results),
        "cost_usd": sum(item["cost_usd"] for item in results),
        "guest_seconds": sum(item["guest_seconds"] for item in results),
        "provider_calls": sum(item["provider_calls"] for item in results),
        "retries": sum(item["retries"] for item in results),
        "provider_errors": sum(1 for item in results if item["provider_error"]),
    }
    run["totals"] = totals
    if isinstance(run.get("provider"), dict):
        run["provider"]["request_ids"] = [
            f"{run['run_id']}-req-{index}" for index in range(totals["provider_calls"])
        ]


def make_run(
    prereg: dict[str, Any],
    arm: str,
    split: str,
    *,
    seed: int | None = None,
    repetition: int = 0,
    run_id: str | None = None,
    started_at: str = RUN_START,
    finished_at: str = RUN_END,
    sealed_unlock_event_id: Any = "__default__",
) -> dict[str, Any]:
    if seed is None:
        seed = prereg["fixed"]["seeds"][0]
    if run_id is None:
        run_id = f"{arm}-{split}-s{seed}-r{repetition}"
    if sealed_unlock_event_id == "__default__":
        if split == v2.SEALED_SPLIT and prereg["sealed_unlock_events"]:
            sealed_unlock_event_id = prereg["sealed_unlock_events"][0]["event_id"]
        else:
            sealed_unlock_event_id = None
    results = make_case_results(prereg, split)
    run: dict[str, Any] = {
        "schema": v2.SCHEMA_RUN,
        "experiment_id": prereg["experiment_id"],
        "prereg_sha256": v2.prereg_sha256(prereg),
        "run_id": run_id,
        "arm": arm,
        "split": split,
        "seed": seed,
        "repetition": repetition,
        "started_at": started_at,
        "finished_at": finished_at,
        "engine_sha": prereg["fixed"]["engine_sha"],
        "case_sha": prereg["fixed"]["case_sha"],
        "model": {
            "name": prereg["fixed"]["model"]["name"],
            "version": prereg["fixed"]["model"]["version"],
        },
        "provider": {
            "name": prereg["fixed"]["provider"]["name"],
            "api_base": prereg["fixed"]["provider"]["api_base"],
            "request_ids": [],
        },
        "sealed_unlock_event_id": sealed_unlock_event_id,
        "max_consecutive_failures": 0,
        "totals": {},
        "case_results": results,
    }
    sync_totals(run)
    return run


def make_runs(prereg: dict[str, Any]) -> list[dict[str, Any]]:
    runs = []
    for arm in v2.ARM_ORDER:
        for split in v2.SPLITS:
            for seed in prereg["fixed"]["seeds"]:
                for repetition in range(prereg["fixed"]["repetitions"]):
                    runs.append(make_run(prereg, arm, split, seed=seed, repetition=repetition))
    return runs


def run_for(runs: list[dict[str, Any]], arm: str, split: str) -> dict[str, Any]:
    return next(item for item in runs if item["arm"] == arm and item["split"] == split)


@pytest.fixture()
def valid_prereg() -> dict[str, Any]:
    return make_unlocked_prereg()


@pytest.fixture()
def valid_runs(valid_prereg: dict[str, Any]) -> list[dict[str, Any]]:
    return make_runs(valid_prereg)


# --- positive path / schema / metrics -------------------------------------


def test_valid_prereg_run_report_round_trip(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    assert v2.validate_prereg(valid_prereg) == []
    assert v2.validate_run(valid_prereg, valid_runs[0]) == []
    report = v2.build_report(valid_prereg, valid_runs)
    assert v2.validate_report(report, valid_prereg, runs=valid_runs) == []
    assert report["schema"] == v2.SCHEMA_REPORT
    assert report["prereg_sha256"] == v2.prereg_sha256(valid_prereg)
    assert sorted(report["arms"]) == list(v2.ARM_ORDER)
    assert report["denominator"] == {
        "total_cases": 48,
        "split_sizes": {"fit": 4, "validation": 4, "sealed_final_test": 40},
        "sealed_target": 40,
        "seeds": [11],
        "repetitions": 1,
        "run_count": 12,
        "families": ["family-format", "family-heap", "family-null", "family-stack"],
        "defect_classes": [
            "format-string",
            "heap-buffer-overflow",
            "null-deref",
            "stack-buffer-overflow",
        ],
        "distinct_binary_count": 48,
    }
    assert len(report["source_runs"]) == 12
    sealed = report["arms"]["A2"]["splits"]["sealed_final_test"]
    assert sealed["total"] == 40
    assert sealed["accounting"] == {
        "verified": 40,
        "unsupported": 0,
        "rejected": 0,
        "unmeasured": 0,
        "no_verdict": 0,
        "total": 40,
    }
    assert sealed["micro_verified_rate"] == 1.0
    assert sealed["macro_verified_rate"] == 1.0
    assert set(sealed["per_class"]) == {"heap-buffer-overflow", "stack-buffer-overflow"}
    assert sealed["per_class"]["stack-buffer-overflow"]["total"] == 20
    assert sealed["distinct_binary_count"] == 40
    assert sealed["regression_severity"] == {
        "counts": {"none": 40, "low": 0, "medium": 0, "high": 0, "critical": 0},
        "max": "none",
        "total_regressions": 0,
    }
    assert sealed["localization"] == {"correct": 40, "total": 40, "rate": 1.0}
    assert sealed["cost"]["tokens"] == 400
    assert sealed["cost"]["cost_usd"] == pytest.approx(10.0)
    assert sealed["cost"]["guest_seconds"] == pytest.approx(60.0)
    assert sealed["cost"]["retries"] == 0
    assert sealed["cost"]["provider_errors"] == 0
    assert sealed["cost"]["cost_per_verified_repair_usd"] == pytest.approx(0.25)
    ci = sealed["confidence_intervals"]
    assert ci["confidence_level"] == pytest.approx(0.95)
    assert 0.0 < ci["micro_verified"]["low"] <= 1.0
    assert ci["micro_verified"]["high"] == pytest.approx(1.0)
    assert ci["macro_verified"] == {"low": pytest.approx(1.0), "high": pytest.approx(1.0)}
    assert report["comparisons"]["A2"]["sealed_final_test"] == {
        "micro_verified_rate_delta": 0.0,
        "macro_verified_rate_delta": 0.0,
    }
    assert report["nonclaims"] == list(v2.REPORT_NONCLAIMS)


def test_repetitions_and_seeds_aggregate_all_runs() -> None:
    prereg = make_unlocked_prereg(seeds=(11, 12), repetitions=2)
    assert v2.validate_prereg(prereg) == []
    runs = make_runs(prereg)
    assert len(runs) == 4 * 3 * 2 * 2 == 48
    assert v2.validate_run(prereg, runs[-1]) == []
    report = v2.build_report(prereg, runs)
    assert v2.validate_report(report, prereg, runs=runs) == []
    assert report["denominator"]["seeds"] == [11, 12]
    assert report["denominator"]["repetitions"] == 2
    assert report["denominator"]["run_count"] == 48
    assert len(report["source_runs"]) == 48
    assert report["arms"]["A0"]["splits"]["sealed_final_test"]["total"] == 160
    assert report["arms"]["A0"]["splits"]["fit"]["total"] == 16
    assert report["arms"]["A0"]["overall"]["total"] == 192
    assert report["arms"]["A0"]["splits"]["sealed_final_test"]["cost"]["tokens"] == 1600


def test_metric_accounting_rates_regressions_localization_and_ci() -> None:
    prereg = make_unlocked_prereg()
    runs = make_runs(prereg)
    a2_sealed = run_for(runs, "A2", v2.SEALED_SPLIT)
    results = a2_sealed["case_results"]
    results[0]["status"] = "unsupported"
    results[1]["status"] = "rejected"
    results[2]["status"] = "unmeasured"
    results[3]["status"] = "no_verdict"
    results[4]["regression_severity"] = "high"
    results[5]["localization"] = {"correct": False}
    results[6]["tokens"] = 20
    results[6]["cost_usd"] = 0.75
    results[6]["guest_seconds"] = 3.5
    results[6]["retries"] = 1
    sync_totals(a2_sealed)
    report = v2.build_report(prereg, runs)
    assert v2.validate_report(report, prereg, runs=runs) == []
    sealed = report["arms"]["A2"]["splits"][v2.SEALED_SPLIT]
    assert sealed["total"] == 40
    assert sealed["accounting"] == {
        "verified": 36,
        "unsupported": 1,
        "rejected": 1,
        "unmeasured": 1,
        "no_verdict": 1,
        "total": 40,
    }
    assert sealed["micro_verified_rate"] == pytest.approx(36 / 40)
    assert sealed["per_class"]["stack-buffer-overflow"]["total"] == 20
    assert sealed["per_class"]["stack-buffer-overflow"]["accounting"]["verified"] == 16
    assert sealed["per_class"]["stack-buffer-overflow"]["verified_rate"] == pytest.approx(16 / 20)
    assert sealed["per_class"]["heap-buffer-overflow"]["verified_rate"] == pytest.approx(1.0)
    assert sealed["macro_verified_rate"] == pytest.approx((16 / 20 + 1.0) / 2)
    assert sealed["distinct_binary_count"] == 40
    assert sealed["regression_severity"] == {
        "counts": {"none": 39, "low": 0, "medium": 0, "high": 1, "critical": 0},
        "max": "high",
        "total_regressions": 1,
    }
    assert sealed["localization"] == {"correct": 39, "total": 40, "rate": pytest.approx(39 / 40)}
    assert sealed["cost"]["tokens"] == 410
    assert sealed["cost"]["cost_usd"] == pytest.approx(10.5)
    assert sealed["cost"]["guest_seconds"] == pytest.approx(62.0)
    assert sealed["cost"]["retries"] == 1
    assert sealed["cost"]["provider_errors"] == 0
    assert sealed["cost"]["cost_per_verified_repair_usd"] == pytest.approx(10.5 / 36)
    ci = sealed["confidence_intervals"]
    assert 0.0 <= ci["micro_verified"]["low"] <= sealed["micro_verified_rate"]
    assert sealed["micro_verified_rate"] <= ci["micro_verified"]["high"] <= 1.0
    assert 0.0 <= ci["macro_verified"]["low"] <= sealed["macro_verified_rate"]
    assert sealed["macro_verified_rate"] <= ci["macro_verified"]["high"] <= 1.0
    assert 0.0 <= ci["localization"]["low"] <= sealed["localization"]["rate"]
    assert sealed["localization"]["rate"] <= ci["localization"]["high"] <= 1.0
    assert set(ci["per_class_verified"]) == {"heap-buffer-overflow", "stack-buffer-overflow"}
    delta = report["comparisons"]["A2"][v2.SEALED_SPLIT]
    assert delta["micro_verified_rate_delta"] == pytest.approx(0.9 - 1.0)
    assert delta["macro_verified_rate_delta"] == pytest.approx(0.9 - 1.0)


def test_cost_per_verified_is_null_when_no_verified() -> None:
    prereg = make_unlocked_prereg()
    runs = make_runs(prereg)
    a2_sealed = run_for(runs, "A2", v2.SEALED_SPLIT)
    for item in a2_sealed["case_results"]:
        item["status"] = "unmeasured"
    sync_totals(a2_sealed)
    report = v2.build_report(prereg, runs)
    assert v2.validate_report(report, prereg, runs=runs) == []
    sealed = report["arms"]["A2"]["splits"][v2.SEALED_SPLIT]
    assert sealed["cost"]["cost_per_verified_repair_usd"] is None
    assert sealed["micro_verified_rate"] == 0.0


# --- prereg fail-closed checks --------------------------------------------


def test_prereg_requires_four_fixed_arms() -> None:
    prereg = make_prereg()
    prereg["arms"] = ["A0", "A1", "A2"]
    assert "arms_invalid" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["arms"] = ["A0", "A2", "A1", "A3"]
    assert "arms_invalid" in codes(v2.validate_prereg(prereg))


def test_protocol_baseline_and_immutable_version_fields() -> None:
    prereg = make_prereg()
    prereg["protocol_baseline"] = ""
    assert "invalid_type" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["prereg_version"] = 2
    assert "supersedes_required" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["supersedes_prereg_sha256"] = "1" * 64
    assert "supersedes_invalid" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["prereg_version"] = 2
    prereg["supersedes_prereg_sha256"] = "2" * 64
    assert v2.validate_prereg(prereg) == []


def test_prereg_requires_all_fixed_conditions() -> None:
    for key in v2.FIXED_FIELDS:
        prereg = make_prereg()
        del prereg["fixed"][key]
        assert "missing_field" in codes(v2.validate_prereg(prereg)), key
    prereg = make_prereg()
    del prereg["fixed"]["model"]["version"]
    assert "missing_field" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["engine_sha"] = "E" * 40
    assert "invalid_hex" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["case_sha"] = "0" * 64
    assert "case_sha_mismatch" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["seeds"] = [11, 11]
    assert "duplicate_item" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["repetitions"] = 0
    assert "out_of_range" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["stop_rules"]["stop_on_budget_exhausted"] = False
    assert "stop_rule_required_true" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["fixed"]["stop_rules"]["max_retries"] = -1
    assert "negative_value" in codes(v2.validate_prereg(prereg))


def test_prereg_minimum_scale_and_split_by_family() -> None:
    prereg = make_prereg()
    prereg["cases"] = [c for c in prereg["cases"] if c["case_id"] != "sealed-stack-19"]
    prereg["split"][v2.SEALED_SPLIT].remove("sealed-stack-19")
    rebind(prereg)
    assert "sealed_target_too_small" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    for case in prereg["cases"]:
        case["family"] = "family-one"
    rebind(prereg)
    assert "insufficient_families" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    for case in prereg["cases"]:
        case["defect_class"] = "one-class"
    rebind(prereg)
    assert "insufficient_classes" in codes(v2.validate_prereg(prereg))


def test_split_overlap_leakage_and_assignment() -> None:
    prereg = make_prereg()
    prereg["split"]["fit"].append(prereg["split"][v2.SEALED_SPLIT][0])
    found = codes(v2.validate_prereg(prereg))
    assert "split_overlap" in found and "split_leakage" in found
    prereg = make_prereg()
    prereg["split"]["fit"].append(prereg["split"]["fit"][0])
    assert "duplicate_case_in_split" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["split"]["validation"].append("unknown-case-id")
    assert "split_unknown_case" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["split"]["fit"].remove(prereg["split"]["fit"][0])
    assert "case_unassigned" in codes(v2.validate_prereg(prereg))


def test_family_and_binary_longitudinal_leakage_rejected() -> None:
    prereg = make_prereg()
    fit_id = prereg["split"]["fit"][0]
    sealed_family = next(
        case["family"]
        for case in prereg["cases"]
        if case["case_id"] == prereg["split"][v2.SEALED_SPLIT][0]
    )
    for case in prereg["cases"]:
        if case["case_id"] == fit_id:
            case["family"] = sealed_family
    rebind(prereg)
    assert "family_split_leakage" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    sealed_binary = next(
        case["binary_sha256"]
        for case in prereg["cases"]
        if case["case_id"] == prereg["split"][v2.SEALED_SPLIT][0]
    )
    for case in prereg["cases"]:
        if case["case_id"] == fit_id:
            case["binary_sha256"] = sealed_binary
    rebind(prereg)
    assert "binary_split_leakage" in codes(v2.validate_prereg(prereg))


def test_custody_record_and_sealed_manifest_binding() -> None:
    prereg = make_prereg()
    for key in v2.CUSTODY_FIELDS:
        broken = copy.deepcopy(prereg)
        del broken["custody"][key]
        assert "missing_field" in codes(v2.validate_prereg(broken)), key
    prereg = make_prereg()
    prereg["custody"]["access_log"] = []
    assert "invalid_type" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["custody"]["access_log"][0]["at"] = "not-a-time"
    assert "invalid_timestamp" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["custody"]["unlock_policy"] = "multi_use"
    assert "unsupported_value" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["custody"]["sealed_manifest_sha256"] = "0" * 64
    assert "sealed_manifest_sha256_mismatch" in codes(v2.validate_prereg(prereg))


def test_unlock_event_once_after_freeze_with_expiry() -> None:
    prereg = make_prereg()
    add_unlock(prereg, unlocked_at="2026-12-24T23:59:59Z")
    assert "unlock_before_freeze" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    add_unlock(prereg, expires_at=UNLOCKED_AT)
    assert "unlock_expiry_order" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    add_unlock(prereg)
    add_unlock(prereg, event_id="UNLOCK-2")
    assert "sealed_unlock_multiple" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    add_unlock(prereg, frozen_prereg_sha256="0" * 64)
    assert "unlocked_prereg_mismatch" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    add_unlock(prereg, scope="validation")
    assert "unsupported_value" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    add_unlock(prereg, reason="")
    assert "invalid_type" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg(status="DRAFT")
    add_unlock(prereg)
    assert "prereg_not_frozen" in codes(v2.validate_prereg(prereg))


def test_draft_prereg_valid_but_runs_require_frozen() -> None:
    prereg = make_prereg(status="DRAFT")
    assert v2.validate_prereg(prereg) == []
    run = make_run(prereg, "A0", "fit")
    assert "prereg_not_frozen" in codes(v2.validate_run(prereg, run))


# --- run record fail-closed checks ----------------------------------------


def test_missing_sealed_unlock_rejected(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    locked = copy.deepcopy(valid_prereg)
    locked["sealed_unlock_events"] = []
    sealed_run = make_run(locked, "A0", v2.SEALED_SPLIT)
    assert "sealed_unlock_missing" in codes(v2.validate_run(locked, sealed_run))
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(locked, valid_runs)
    assert "sealed_unlock_missing" in codes(exc.value.errors)


def test_sealed_run_timing_and_unexpected_unlock_reference(
    valid_prereg: dict[str, Any],
) -> None:
    early = make_run(
        valid_prereg,
        "A1",
        v2.SEALED_SPLIT,
        started_at="2026-12-25T11:00:00Z",
        finished_at="2026-12-25T11:05:00Z",
    )
    assert "sealed_run_before_unlock" in codes(v2.validate_run(valid_prereg, early))
    expired = make_run(
        valid_prereg,
        "A1",
        v2.SEALED_SPLIT,
        started_at="2026-12-26T13:00:00Z",
        finished_at="2026-12-26T13:05:00Z",
    )
    assert "sealed_unlock_expired" in codes(v2.validate_run(valid_prereg, expired))
    fit_with_unlock = make_run(valid_prereg, "A1", "fit", sealed_unlock_event_id="UNLOCK-1")
    assert "unexpected_sealed_unlock" in codes(v2.validate_run(valid_prereg, fit_with_unlock))
    pre_freeze = make_run(
        valid_prereg,
        "A0",
        "fit",
        started_at="2026-12-24T23:00:00Z",
        finished_at="2026-12-24T23:05:00Z",
    )
    assert "run_before_freeze" in codes(v2.validate_run(valid_prereg, pre_freeze))
    bad_order = make_run(valid_prereg, "A0", "fit", started_at=RUN_END, finished_at=RUN_START)
    assert "timestamp_order" in codes(v2.validate_run(valid_prereg, bad_order))
    naive = make_run(
        valid_prereg,
        "A0",
        "fit",
        started_at="2026-12-25T13:00:00",
        finished_at="2026-12-25T13:05:00",
    )
    assert "naive_timestamp" in codes(v2.validate_run(valid_prereg, naive))


def test_rerun_after_final_unlock_rejected(valid_prereg: dict[str, Any]) -> None:
    runs = make_runs(valid_prereg)
    duplicate = copy.deepcopy(run_for(runs, "A2", v2.SEALED_SPLIT))
    duplicate["run_id"] = "A2-sealed-extra"
    sync_totals(duplicate)
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(valid_prereg, runs + [duplicate])
    assert "sealed_rerun_after_final" in codes(exc.value.errors)
    duplicate_non_sealed = copy.deepcopy(run_for(runs, "A2", "fit"))
    duplicate_non_sealed["run_id"] = "A2-fit-extra"
    sync_totals(duplicate_non_sealed)
    with pytest.raises(v2.ExperimentValidationError) as exc2:
        v2.build_report(valid_prereg, runs + [duplicate_non_sealed])
    assert "duplicate_run" in codes(exc2.value.errors)


def test_seed_and_repetition_binding(valid_prereg: dict[str, Any]) -> None:
    bad_seed = make_run(valid_prereg, "A0", "fit", seed=999)
    assert "seed_not_preregistered" in codes(v2.validate_run(valid_prereg, bad_seed))
    bad_rep = make_run(valid_prereg, "A0", "fit", repetition=1)
    assert "repetition_out_of_range" in codes(v2.validate_run(valid_prereg, bad_rep))
    two = make_unlocked_prereg(seeds=(11, 12), repetitions=2)
    missing = [
        run
        for run in make_runs(two)
        if not (
            run["arm"] == "A0"
            and run["split"] == "fit"
            and run["seed"] == 12
            and run["repetition"] == 1
        )
    ]
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(two, missing)
    assert "baseline_missing" in codes(exc.value.errors)
    assert "arm_run_missing" in codes(exc.value.errors)


def test_denominator_drift_cherry_pick_leakage_and_metadata() -> None:
    prereg = make_unlocked_prereg()
    runs = make_runs(prereg)
    missing = copy.deepcopy(run_for(runs, "A0", v2.SEALED_SPLIT))
    missing["case_results"].pop()
    sync_totals(missing)
    assert "denominator_drift" in codes(v2.validate_run(prereg, missing))
    extra = copy.deepcopy(run_for(runs, "A0", v2.SEALED_SPLIT))
    extra["case_results"].append(copy.deepcopy(make_case_results(prereg, "fit")[0]))
    sync_totals(extra)
    assert "case_leakage" in codes(v2.validate_run(prereg, extra))
    duplicate = copy.deepcopy(run_for(runs, "A0", v2.SEALED_SPLIT))
    duplicate["case_results"].append(copy.deepcopy(duplicate["case_results"][0]))
    sync_totals(duplicate)
    assert "duplicate_case_result" in codes(v2.validate_run(prereg, duplicate))
    metadata = copy.deepcopy(run_for(runs, "A0", v2.SEALED_SPLIT))
    metadata["case_results"][0]["family"] = "family-other"
    assert "case_metadata_mismatch" in codes(v2.validate_run(prereg, metadata))
    unknown = copy.deepcopy(run_for(runs, "A0", "fit"))
    unknown["case_results"][0]["case_id"] = "unknown-case"
    assert "denominator_drift" in codes(v2.validate_run(prereg, unknown))


def test_case_sha_and_sealed_manifest_cherry_pick_rejected() -> None:
    prereg = make_prereg()
    prereg["cases"][0]["defect_class"] = "stack-buffer-overflow"  # already; use family change
    prereg["cases"][0]["family"] = "family-changed"
    found = codes(v2.validate_prereg(prereg))
    assert "case_sha_mismatch" in found
    assert "sealed_manifest_sha256_mismatch" in found
    prereg = make_prereg()
    prereg["cases"] = [c for c in prereg["cases"] if c["case_id"] != "sealed-stack-00"]
    prereg["split"][v2.SEALED_SPLIT].remove("sealed-stack-00")
    found = codes(v2.validate_prereg(prereg))
    assert "case_sha_mismatch" in found
    assert "sealed_manifest_sha256_mismatch" in found


def test_missing_provider_and_model_metadata_rejected(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    run = copy.deepcopy(valid_runs[0])
    del run["provider"]
    assert "provider_metadata_missing" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    del run["provider"]["name"]
    assert "provider_metadata_missing" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["provider"]["request_ids"] = []
    assert "provider_request_ids_mismatch" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["provider"]["name"] = "other-provider"
    assert "provider_mismatch" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    del run["model"]
    assert "model_metadata_missing" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["model"]["version"] = "v2"
    assert "model_mismatch" in codes(v2.validate_run(valid_prereg, run))


def test_non_finite_and_unsupported_values_rejected(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    run = copy.deepcopy(valid_runs[0])
    run["totals"]["cost_usd"] = float("nan")
    assert "non_finite" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["case_results"][0]["guest_seconds"] = float("inf")
    assert "non_finite" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["case_results"][0]["status"] = "maybe_verified"
    assert "unsupported_value" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["case_results"][0]["regression_severity"] = "catastrophic"
    assert "unsupported_value" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["arm"] = "A9"
    assert "unsupported_value" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["split"] = "tuning"
    assert "unsupported_value" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["schema"] = "old-schema"
    assert "unsupported_schema" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["case_results"][0]["tokens"] = True
    assert "invalid_type" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["extra"] = 1
    assert "unknown_field" in codes(v2.validate_run(valid_prereg, run))
    prereg = make_unlocked_prereg()
    prereg["analysis_plan"]["confidence_level"] = float("nan")
    assert "non_finite" in codes(v2.validate_prereg(prereg))


def test_budget_overflow_and_stop_rule_limits(valid_prereg: dict[str, Any]) -> None:
    prereg = make_unlocked_prereg()
    prereg["fixed"]["budget"] = {"max_tokens": 5, "max_cost_usd": 0.1, "max_guest_seconds": 0.5}
    rebind(prereg)
    run = make_run(prereg, "A0", "fit")
    found = codes(v2.validate_run(prereg, run))
    assert "budget_overflow" in found
    prereg = make_unlocked_prereg()
    prereg["fixed"]["stop_rules"] = {
        "max_provider_calls": 1,
        "max_retries": 0,
        "max_consecutive_failures": 1,
        "stop_on_budget_exhausted": True,
        "stop_on_provider_error": True,
        "stop_on_regression": True,
    }
    rebind(prereg)
    run = make_run(prereg, "A0", "fit")
    found = codes(v2.validate_run(prereg, run))
    assert "provider_call_limit_exceeded" in found
    prereg = make_unlocked_prereg()
    prereg["fixed"]["stop_rules"]["max_consecutive_failures"] = 1
    rebind(prereg)
    run = make_run(prereg, "A0", "fit")
    run["case_results"][0]["retries"] = 1
    run["case_results"][0]["provider_error"] = True
    sync_totals(run)
    run["max_consecutive_failures"] = 2
    found = codes(v2.validate_run(prereg, run))
    assert "retry_limit_exceeded" not in found  # prereg max_retries is 1000
    assert "provider_error_observed" in found
    assert "consecutive_failure_limit_exceeded" in found
    prereg = make_unlocked_prereg()
    prereg["fixed"]["stop_rules"]["max_retries"] = 0
    rebind(prereg)
    run = make_run(prereg, "A0", "fit")
    run["case_results"][0]["retries"] = 1
    sync_totals(run)
    assert "retry_limit_exceeded" in codes(v2.validate_run(prereg, run))


def test_aggregate_experiment_budget_overflow_rejected() -> None:
    prereg = make_unlocked_prereg()
    prereg["fixed"]["budget"] = {
        "max_tokens": 500,
        "max_cost_usd": 12.0,
        "max_guest_seconds": 100.0,
    }
    rebind(prereg)
    runs = make_runs(prereg)
    assert v2.validate_run(prereg, run_for(runs, "A0", v2.SEALED_SPLIT)) == []
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(prereg, runs)
    assert "budget_overflow" in codes(exc.value.errors)


def test_totals_must_match_case_results(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    run = copy.deepcopy(valid_runs[0])
    run["totals"]["tokens"] += 1
    assert "totals_mismatch" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["totals"]["cost_usd"] += 1.0
    assert "totals_mismatch" in codes(v2.validate_run(valid_prereg, run))
    run = copy.deepcopy(valid_runs[0])
    run["totals"]["provider_calls"] += 1
    assert "provider_request_ids_mismatch" in codes(v2.validate_run(valid_prereg, run))


def test_baseline_missing_and_report_incomplete(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    without_a0 = [run for run in valid_runs if run["arm"] != "A0"]
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(valid_prereg, without_a0)
    found = codes(exc.value.errors)
    assert "baseline_missing" in found
    assert "arm_run_missing" in found
    report = v2.build_report(valid_prereg, valid_runs)
    tampered = copy.deepcopy(report)
    del tampered["arms"]["A0"]
    assert "baseline_missing" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    del tampered["arms"]["A0"]["splits"]["fit"]
    found = codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    assert "baseline_missing" in found and "report_incomplete" in found
    tampered = copy.deepcopy(report)
    del tampered["arms"]["A1"]["splits"]["validation"]
    assert "report_incomplete" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["source_runs"].pop()
    assert "report_incomplete" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))


def test_report_tampering_is_fail_closed(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    report = v2.build_report(valid_prereg, valid_runs)
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["micro_verified_rate"] = 0.5
    assert "report_rate_mismatch" in codes(
        v2.validate_report(tampered, valid_prereg, runs=valid_runs)
    )
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["total"] = 5
    assert "denominator_drift" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["accounting"]["verified"] = 3
    found = codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    assert "report_inconsistent" in found or "report_rate_mismatch" in found
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["confidence_intervals"]["micro_verified"]["high"] = 0.5
    assert "report_ci_invalid" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["cost"]["cost_per_verified_repair_usd"] = 99.0
    assert "report_inconsistent" in codes(
        v2.validate_report(tampered, valid_prereg, runs=valid_runs)
    )
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["overall"]["total"] = 1
    assert "denominator_drift" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["denominator"]["sealed_target"] = 39
    assert "denominator_drift" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["nonclaims"] = ["fake acceptance"]
    assert "report_nonclaims_mismatch" in codes(
        v2.validate_report(tampered, valid_prereg, runs=valid_runs)
    )
    tampered = copy.deepcopy(report)
    tampered["comparisons"]["A2"]["sealed_final_test"]["micro_verified_rate_delta"] = 0.5
    assert "report_rate_mismatch" not in codes(
        v2.validate_report(tampered, valid_prereg, runs=valid_runs)
    )


def test_comparisons_must_match_report_arms(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    report = v2.build_report(valid_prereg, valid_runs)
    tampered = copy.deepcopy(report)
    tampered["comparisons"]["A2"]["sealed_final_test"]["micro_verified_rate_delta"] = 0.5
    assert "report_comparison_mismatch" in codes(
        v2.validate_report(tampered, valid_prereg, runs=valid_runs)
    )


def test_protocol_baseline_must_be_canonical_frozen_197_sha() -> None:
    good_values = (
        v2.PROTOCOL_BASELINE,
        v2.PROTOCOL_BASELINE_SHA256,
        "#197 PREREGISTRATION_V2_FROZEN.md SHA-256 " + v2.PROTOCOL_BASELINE_SHA256,
    )
    for good in good_values:
        prereg = make_prereg()
        prereg["protocol_baseline"] = good
        assert v2.validate_prereg(prereg) == [], good
    bad_values = (
        "fabricated noncanonical protocol",
        "#197 PREREGISTRATION_V2",
        "#197 PREREGISTRATION_V2_FROZEN.md",
        "0" * 64,
        "prefix " + v2.PROTOCOL_BASELINE_SHA256,
        "#197 PREREGISTRATION_V2 SHA-256 " + "0" * 64,
    )
    for bad in bad_values:
        prereg = make_prereg()
        prereg["protocol_baseline"] = bad
        found = codes(v2.validate_prereg(prereg))
        assert "protocol_baseline_mismatch" in found, (bad, found)
        assert v2.validate_run(prereg, make_run(prereg, "A0", "fit")) != []
        with pytest.raises(v2.ExperimentValidationError):
            v2.build_report(prereg, make_runs(prereg))


def test_validate_report_requires_raw_runs_and_rejects_forged_source_runs(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    report = v2.build_report(valid_prereg, valid_runs)
    # Raw run documents are required; structural-only self-consistency is not provenance.
    assert v2.validate_report(report, valid_prereg, runs=valid_runs) == []
    assert v2.validate_report(report, valid_prereg, raw_runs=valid_runs) == []
    found = codes(v2.validate_report(report, valid_prereg))
    assert "raw_runs_required" in found
    found = codes(v2.validate_report(report, valid_prereg, runs=[]))
    assert "invalid_type" in found

    # Forged source_runs hashes/run_ids are rejected against the real raw runs.
    forged = copy.deepcopy(report)
    for index, item in enumerate(forged["source_runs"]):
        item["sha256"] = "f" * 64
        item["run_id"] = f"forged-run-{index}"
    found = codes(v2.validate_report(forged, valid_prereg, runs=valid_runs))
    assert "source_run_mismatch" in found
    forged_sha = copy.deepcopy(report)
    forged_sha["source_runs"][0]["sha256"] = "e" * 64
    found = codes(v2.validate_report(forged_sha, valid_prereg, runs=valid_runs))
    assert "source_run_mismatch" in found
    forged_id = copy.deepcopy(report)
    forged_id["source_runs"][0]["run_id"] = "forged-run-id"
    found = codes(v2.validate_report(forged_id, valid_prereg, runs=valid_runs))
    assert "source_run_mismatch" in found
    # Forged key mapping: source run key not backed by a matching raw run; orphan raw run.
    forged_key = copy.deepcopy(report)
    forged_key["source_runs"][0]["repetition"] = 99
    found = codes(v2.validate_report(forged_key, valid_prereg, runs=valid_runs))
    assert "repetition_out_of_range" in found or "source_run_missing" in found
    # Missing raw run document for a report source run.
    subset = valid_runs[:-1]
    found = codes(v2.validate_report(report, valid_prereg, runs=subset))
    assert "source_run_missing" in found
    # Report omits a source_runs entry while raw runs still contain it -> orphan raw run.
    omitted = copy.deepcopy(report)
    omitted["source_runs"].pop()
    found = codes(v2.validate_report(omitted, valid_prereg, runs=valid_runs))
    assert "report_incomplete" in found and "source_run_orphan" in found
    # Extra/duplicate raw runs are rejected.
    duplicate = valid_runs + [copy.deepcopy(valid_runs[0])]
    found = codes(v2.validate_report(report, valid_prereg, runs=duplicate))
    assert "raw_runs_duplicate" in found
    # Mutated raw run: run validation fails and its hash no longer matches source_runs.
    bad_raw = copy.deepcopy(valid_runs)
    bad_raw[0]["totals"]["tokens"] += 1
    found = codes(v2.validate_report(report, valid_prereg, runs=bad_raw))
    assert "totals_mismatch" in found and "source_run_mismatch" in found

    # CLI validate-report requires raw runs and rejects forged source_runs.
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        prereg_path = root / "prereg.json"
        report_path = root / "report.json"
        runs_dir = root / "runs"
        runs_dir.mkdir()
        prereg_path.write_text(json.dumps(valid_prereg), encoding="utf-8")
        report_path.write_text(json.dumps(report), encoding="utf-8")
        for index, run in enumerate(valid_runs):
            (runs_dir / f"run-{index:02d}.json").write_text(json.dumps(run), encoding="utf-8")
        assert (
            v2.main(
                [
                    "validate-report",
                    "--prereg",
                    str(prereg_path),
                    "--report",
                    str(report_path),
                    "--runs",
                    str(runs_dir),
                ]
            )
            == 0
        )
        forged_path = root / "forged-report.json"
        forged_path.write_text(json.dumps(forged), encoding="utf-8")
        assert (
            v2.main(
                [
                    "validate-report",
                    "--prereg",
                    str(prereg_path),
                    "--report",
                    str(forged_path),
                    "--runs",
                    str(runs_dir),
                ]
            )
            == 1
        )
        assert (
            v2.main(
                [
                    "validate-report",
                    "--prereg",
                    str(prereg_path),
                    "--report",
                    str(forged_path),
                ]
            )
            == 2
        )


def test_no_network_provider_guest_or_key_access() -> None:
    import ast

    source = Path(v2.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {
        "__future__",
        "argparse",
        "hashlib",
        "json",
        "math",
        "re",
        "sys",
        "datetime",
        "pathlib",
        "statistics",
        "typing",
    }, imported
    for forbidden in (
        "urllib",
        "requests",
        "socket",
        "http.client",
        "os.environ",
        "getenv(",
        "GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "api_key",
    ):
        assert forbidden not in source, forbidden
    assert "No provider/guest run" in (v2.__doc__ or "")


def test_cli_validate_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    prereg = make_unlocked_prereg()
    runs = make_runs(prereg)
    prereg_path = tmp_path / "prereg.json"
    prereg_path.write_text(json.dumps(prereg), encoding="utf-8")
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    for index, run in enumerate(runs):
        (runs_dir / f"run-{index:02d}.json").write_text(json.dumps(run), encoding="utf-8")
    assert v2.main(["validate-prereg", "--prereg", str(prereg_path)]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert (
        v2.main(
            ["validate-run", "--prereg", str(prereg_path), "--run", str(runs_dir / "run-00.json")]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True
    report_path = tmp_path / "report.json"
    assert (
        v2.main(
            [
                "report",
                "--prereg",
                str(prereg_path),
                "--runs",
                str(runs_dir),
                "--out",
                str(report_path),
            ]
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["ok"] is True and summary["source_runs"] == 12
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert v2.validate_report(report, prereg, runs=runs) == []
    assert (
        v2.main(
            [
                "validate-report",
                "--prereg",
                str(prereg_path),
                "--report",
                str(report_path),
                "--runs",
                str(runs_dir),
            ]
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["ok"] is True
    broken = copy.deepcopy(prereg)
    broken["schema"] = "bad"
    broken_path = tmp_path / "broken.json"
    broken_path.write_text(json.dumps(broken), encoding="utf-8")
    assert v2.main(["validate-prereg", "--prereg", str(broken_path)]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert v2.main(["validate-prereg", "--prereg", str(bad_json)]) == 2
    assert v2.main(["validate-prereg", "--prereg", str(tmp_path / "missing.json")]) == 2


def test_cli_rejects_invalid_run_with_exit_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    prereg = make_unlocked_prereg()
    run = make_run(prereg, "A0", "fit")
    run["totals"]["tokens"] += 1
    prereg_path = tmp_path / "prereg.json"
    run_path = tmp_path / "run.json"
    prereg_path.write_text(json.dumps(prereg), encoding="utf-8")
    run_path.write_text(json.dumps(run), encoding="utf-8")
    assert v2.main(["validate-run", "--prereg", str(prereg_path), "--run", str(run_path)]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert "totals_mismatch" in codes(payload["errors"])


def test_schema_helpers_bind_cases_and_splits() -> None:
    cases, split = make_cases()
    first = v2.case_sha256(cases, split)
    assert len(first) == 64
    assert first == v2.case_sha256(copy.deepcopy(cases), copy.deepcopy(split))
    changed = copy.deepcopy(cases)
    changed[0]["binary_sha256"] = "0" * 64
    assert first != v2.case_sha256(changed, split)
    sealed_first = v2.sealed_manifest_sha256(cases, split)
    changed_split = copy.deepcopy(split)
    changed_split["fit"].append("extra-case")
    assert sealed_first == v2.sealed_manifest_sha256(cases, changed_split)
    changed_cases = copy.deepcopy(cases)
    changed_cases.append(
        {
            "case_id": "extra-sealed-case",
            "family": "family-extra",
            "defect_class": "stack-buffer-overflow",
            "binary_sha256": "0" * 64,
            "license": "MIT",
        }
    )
    changed_split["sealed_final_test"].append("extra-sealed-case")
    assert sealed_first != v2.sealed_manifest_sha256(changed_cases, changed_split)


def test_case_record_unknown_or_malformed_rejected() -> None:
    prereg = make_prereg()
    prereg["cases"][0]["extra"] = "x"
    assert "unknown_field" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    del prereg["cases"][0]["family"]
    assert "missing_field" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["cases"].append(copy.deepcopy(prereg["cases"][0]))
    assert "duplicate_case" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    del prereg["sealed_unlock_events"]
    assert "missing_field" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    del prereg["cases"][0]["license"]
    assert "missing_field" in codes(v2.validate_prereg(prereg))
    prereg = make_prereg()
    prereg["extra_top"] = "x"
    assert "unknown_field" in codes(v2.validate_prereg(prereg))


def test_duplicate_run_id_and_report_unknown_fields(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    duplicate = copy.deepcopy(run_for(valid_runs, "A0", "fit"))
    sync_totals(duplicate)
    duplicate["run_id"] = run_for(valid_runs, "A1", "fit")["run_id"]
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(valid_prereg, valid_runs + [duplicate])
    assert "duplicate_run_id" in codes(exc.value.errors)
    assert "duplicate_run" in codes(exc.value.errors)
    report = v2.build_report(valid_prereg, valid_runs)
    tampered = copy.deepcopy(report)
    tampered["unknown_report_key"] = 1
    assert "unknown_field" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
    tampered = copy.deepcopy(report)
    tampered["arms"]["A0"]["splits"]["fit"]["confidence_intervals"]["micro_verified"] = {
        "low": 0.5,
        "high": 0.4,
    }
    assert "report_ci_invalid" in codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
