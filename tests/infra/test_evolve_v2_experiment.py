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
TEST_EVOLVE_PROTOCOL_SHA256 = "1" * 64
TEST_CORPUS_MANIFEST_SHA256 = "2" * 64
SE00_PROTOCOL_FIXTURE_SHA256 = "b07cc40186ca146f53a8e42f111119d60bbc80c399d80c41f508b912f7cc2f54"
SE00_CORPUS_FIXTURE_SHA256 = "d7bdb1ab94043673d4cfe6f9ee7fcff30bdd6fe0bdb44be9d19d329346016cde"
SE00_UNLOCK_EVENT_FIXTURE_SHA256 = (
    "459c8317776f28ca6ac0ab91cc0a4fadde474c30c488d40265b478d9fe3629db"
)
SE00_FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
SE00_UNLOCK_EVENT_TIMESTAMP = "2026-12-24T00:00:00+08:00"
SE00_UNLOCK_EVENT_EXPIRY = "2026-12-26T00:00:00+08:00"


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
    evolve_protocol_sha256: str = TEST_EVOLVE_PROTOCOL_SHA256,
    corpus_manifest_sha256: str = TEST_CORPUS_MANIFEST_SHA256,
    cases: list[dict[str, Any]] | None = None,
    split: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    if cases is None and split is None:
        cases, split = make_cases()
    elif cases is None or split is None:
        raise ValueError("cases and split must be supplied together")
    prereg: dict[str, Any] = {
        "schema": v2.SCHEMA_PREREG,
        "status": status,
        "experiment_id": "se-06-v2-test-fixture",
        "protocol_baseline": v2.PROTOCOL_BASELINE,
        "evolve_protocol_sha256": evolve_protocol_sha256,
        "corpus_manifest_sha256": corpus_manifest_sha256,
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


def make_legacy_unlocked_prereg(**kwargs: Any) -> dict[str, Any]:
    prereg = make_prereg(**kwargs)
    for field in v2.BINDING_FIELDS:
        prereg.pop(field, None)
    prereg["schema"] = v2.LEGACY_SCHEMA_PREREG
    add_unlock(prereg)
    return prereg


def load_se00_valid_artifacts() -> tuple[dict[str, Any], dict[str, Any]]:
    protocol = json.loads(
        (SE00_FIXTURE_DIR / "se00_valid_protocol.json").read_text(encoding="utf-8")
    )
    manifest = json.loads(
        (SE00_FIXTURE_DIR / "se00_valid_corpus_manifest.json").read_text(encoding="utf-8")
    )
    return copy.deepcopy(protocol), copy.deepcopy(manifest)


def load_se00_valid_unlock_event() -> dict[str, Any]:
    event = json.loads(
        (SE00_FIXTURE_DIR / "se00_valid_unlock_event.json").read_text(encoding="utf-8")
    )
    return copy.deepcopy(event)


def seal_protocol_artifact(protocol: dict[str, Any]) -> dict[str, Any]:
    artifact = copy.deepcopy(protocol)
    artifact.pop("protocol_sha256", None)
    artifact["protocol_sha256"] = v2.se00_protocol_sha256(artifact)
    return artifact


def reseal_corpus_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    artifact = copy.deepcopy(manifest)
    cases = {case["case_id"]: case for case in artifact["cases"]}
    for split in v2.SPLITS:
        artifact["split_sha256"][split] = v2.se00_split_sha256(
            split, [cases[case_id] for case_id in artifact["splits"][split]]
        )
    for record in artifact["custody"]:
        record["split_sha256"] = artifact["split_sha256"][record["split"]]
    artifact.pop("manifest_sha256", None)
    artifact["manifest_sha256"] = v2.se00_corpus_manifest_sha256(artifact)
    return artifact


def make_artifact_prereg(
    protocol: dict[str, Any], manifest: dict[str, Any], **kwargs: Any
) -> dict[str, Any]:
    projection = v2.project_se00_corpus(manifest)
    parameters: dict[str, Any] = {
        "cases": projection["cases"],
        "split": projection["split"],
        "evolve_protocol_sha256": protocol["protocol_sha256"],
        "corpus_manifest_sha256": manifest["manifest_sha256"],
    }
    parameters.update(kwargs)
    return make_unlocked_prereg(**parameters)


def make_se00_unlock_event(manifest: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    custody = {record["split"]: record for record in manifest["custody"]}[v2.SEALED_SPLIT]
    event = {
        "schema_version": v2.SE00_UNLOCK_EVENT_SCHEMA_VERSION,
        "event_id": "se00-unlock-1",
        "split": v2.SEALED_SPLIT,
        "split_sha256": manifest["split_sha256"][v2.SEALED_SPLIT],
        "manifest_sha256": manifest["manifest_sha256"],
        "protocol_sha256": manifest["protocol_sha256"],
        "custody_person": custody["custody_person"],
        "access_log": [
            {
                "actor": custody["custody_person"],
                "action": "unlock",
                "reason": "synthetic test unlock",
                "timestamp": SE00_UNLOCK_EVENT_TIMESTAMP,
            }
        ],
        "reason": "synthetic test unlock",
        "timestamp": SE00_UNLOCK_EVENT_TIMESTAMP,
        "expiry": SE00_UNLOCK_EVENT_EXPIRY,
        "nonce": hashlib.sha256(b"synthetic-se00-unlock-nonce-1").hexdigest(),
    }
    event.update(overrides)
    return event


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
    legacy = prereg.get("schema") == v2.LEGACY_SCHEMA_PREREG
    run: dict[str, Any] = {
        "schema": v2.LEGACY_SCHEMA_RUN if legacy else v2.SCHEMA_RUN,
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
    if not legacy:
        run["evolve_protocol_sha256"] = prereg["evolve_protocol_sha256"]
        run["corpus_manifest_sha256"] = prereg["corpus_manifest_sha256"]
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


# --- SE-00 protocol/corpus SHA-256 binding (evolve-v2-*-v2) ---------------


def test_v2_binding_fields_required_formatted_and_propagated(
    valid_prereg: dict[str, Any], valid_runs: list[dict[str, Any]]
) -> None:
    assert valid_prereg["evolve_protocol_sha256"] == TEST_EVOLVE_PROTOCOL_SHA256
    assert valid_prereg["corpus_manifest_sha256"] == TEST_CORPUS_MANIFEST_SHA256
    report = v2.build_report(valid_prereg, valid_runs)
    assert report["schema"] == v2.SCHEMA_REPORT
    assert report["evolve_protocol_sha256"] == TEST_EVOLVE_PROTOCOL_SHA256
    assert report["corpus_manifest_sha256"] == TEST_CORPUS_MANIFEST_SHA256
    for run in valid_runs:
        assert run["schema"] == v2.SCHEMA_RUN
        assert run["evolve_protocol_sha256"] == TEST_EVOLVE_PROTOCOL_SHA256
        assert run["corpus_manifest_sha256"] == TEST_CORPUS_MANIFEST_SHA256
    for field in v2.BINDING_FIELDS:
        prereg = make_unlocked_prereg()
        del prereg[field]
        assert "missing_field" in codes(v2.validate_prereg(prereg)), field
        for bad in ("A" * 64, "1" * 63, "0x" + "0" * 62, None, 123):
            prereg = make_unlocked_prereg()
            prereg[field] = bad
            assert "invalid_hex" in codes(v2.validate_prereg(prereg)), (field, bad)
        run = copy.deepcopy(valid_runs[0])
        del run[field]
        assert "missing_field" in codes(v2.validate_run(valid_prereg, run)), field
        run = copy.deepcopy(valid_runs[0])
        run[field] = "0" * 64
        assert f"{field}_mismatch" in codes(v2.validate_run(valid_prereg, run)), field
        run = copy.deepcopy(valid_runs[0])
        run[field] = "not-a-sha"
        found = codes(v2.validate_run(valid_prereg, run))
        assert "invalid_hex" in found and f"{field}_mismatch" in found, field
        tampered = copy.deepcopy(report)
        del tampered[field]
        assert "missing_field" in codes(
            v2.validate_report(tampered, valid_prereg, runs=valid_runs)
        ), field
        tampered = copy.deepcopy(report)
        tampered[field] = "0" * 64
        assert f"{field}_mismatch" in codes(
            v2.validate_report(tampered, valid_prereg, runs=valid_runs)
        ), field
        tampered = copy.deepcopy(report)
        tampered[field] = "Z" * 64
        found = codes(v2.validate_report(tampered, valid_prereg, runs=valid_runs))
        assert "invalid_hex" in found and f"{field}_mismatch" in found, field
    bad_runs = copy.deepcopy(valid_runs)
    bad_runs[0]["corpus_manifest_sha256"] = "0" * 64
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(valid_prereg, bad_runs)
    assert "corpus_manifest_sha256_mismatch" in codes(exc.value.errors)
    bad_runs = copy.deepcopy(valid_runs)
    bad_runs[0]["evolve_protocol_sha256"] = "0" * 64
    with pytest.raises(v2.ExperimentValidationError) as exc:
        v2.build_report(valid_prereg, bad_runs)
    assert "evolve_protocol_sha256_mismatch" in codes(exc.value.errors)


def test_se00_canonical_protocol_and_corpus_artifacts_accepted() -> None:
    assert hashlib.sha256(
        (SE00_FIXTURE_DIR / "se00_valid_protocol.json").read_bytes()
    ).hexdigest() == ("d9a6475148368c2c913823bf9e058ec1ca6aa23e82c945a57a70e515b551968b")
    assert (
        hashlib.sha256(
            (SE00_FIXTURE_DIR / "se00_valid_corpus_manifest.json").read_bytes()
        ).hexdigest()
        == "42760b55ff30d84835c75c5f31e0b51abdd3ee6956030e3f0ebbe402fd79a481"
    )
    assert (
        hashlib.sha256((SE00_FIXTURE_DIR / "se00_valid_unlock_event.json").read_bytes()).hexdigest()
        == SE00_UNLOCK_EVENT_FIXTURE_SHA256
    )
    protocol, manifest = load_se00_valid_artifacts()
    assert protocol["protocol_sha256"] == SE00_PROTOCOL_FIXTURE_SHA256
    assert manifest["manifest_sha256"] == SE00_CORPUS_FIXTURE_SHA256
    assert v2.se00_protocol_sha256(protocol) == SE00_PROTOCOL_FIXTURE_SHA256
    assert v2.se00_corpus_manifest_sha256(manifest) == SE00_CORPUS_FIXTURE_SHA256
    assert v2.se00_protocol_errors(protocol) == []
    assert v2.se00_corpus_manifest_errors(manifest) == []
    assert v2.se00_protocol_chain_errors([protocol]) == []
    sealed_custody = {record["split"]: record for record in manifest["custody"]}[v2.SEALED_SPLIT]
    assert sealed_custody["access_log"], "sealed custody fixture access_log must be non-empty"
    projection = v2.project_se00_corpus(manifest)
    assert len(projection["cases"]) == 48
    assert {split: len(ids) for split, ids in projection["split"].items()} == {
        "fit": 4,
        "validation": 4,
        "sealed_final_test": 40,
    }
    prereg = make_artifact_prereg(protocol, manifest)
    assert v2.validate_prereg(prereg) == []
    assert (
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_protocol_chain=[protocol],
        )
        == []
    )
    unlock = load_se00_valid_unlock_event()
    assert unlock == make_se00_unlock_event(manifest)
    state = v2.Se00UnlockConsumptionState()
    assert v2.se00_unlock_events_errors(manifest, [unlock], now=UNLOCKED_AT, state=state) == []
    assert state.used_event_ids == ("se00-unlock-1",)
    assert state.used_nonces == (unlock["nonce"],)
    assert state.records and state.records[0]["manifest_sha256"] == manifest["manifest_sha256"]
    assert (
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_protocol_chain=[protocol],
            se00_unlock_events=[unlock],
            se00_unlock_now=UNLOCKED_AT,
            se00_unlock_state=v2.Se00UnlockConsumptionState(),
        )
        == []
    )
    runs = make_runs(prereg)
    report = v2.build_report(
        prereg,
        runs,
        se00_protocol=protocol,
        se00_corpus_manifest=manifest,
        se00_protocol_chain=[protocol],
        se00_unlock_events=[unlock],
        se00_unlock_now=UNLOCKED_AT,
        se00_unlock_state=v2.Se00UnlockConsumptionState(),
    )
    assert report["evolve_protocol_sha256"] == SE00_PROTOCOL_FIXTURE_SHA256
    assert report["corpus_manifest_sha256"] == SE00_CORPUS_FIXTURE_SHA256
    assert v2.validate_report(report, prereg, runs=runs) == []


def test_se00_binding_artifacts_fail_closed_on_tamper_and_projection() -> None:
    protocol, manifest = load_se00_valid_artifacts()
    prereg = make_artifact_prereg(protocol, manifest)
    assert "invalid_protocol" in codes(v2.validate_prereg(prereg, se00_protocol=[]))
    assert "invalid_manifest" in codes(v2.validate_prereg(prereg, se00_corpus_manifest=[]))
    bad_protocol_schema = copy.deepcopy(protocol)
    bad_protocol_schema["schema_version"] = "NotEvolutionProtocol"
    assert "invalid_schema" in codes(v2.validate_prereg(prereg, se00_protocol=bad_protocol_schema))
    bad_manifest_schema = copy.deepcopy(manifest)
    bad_manifest_schema["schema_version"] = "NotCorpusManifest"
    assert "invalid_schema" in codes(
        v2.validate_prereg(prereg, se00_corpus_manifest=bad_manifest_schema)
    )
    tampered_protocol = copy.deepcopy(protocol)
    tampered_protocol["protocol_id"] = "tampered-protocol"
    found = codes(v2.validate_prereg(prereg, se00_protocol=tampered_protocol))
    assert "protocol_hash_mismatch" in found
    assert "se00_protocol_binding_mismatch" in found
    other_protocol = seal_protocol_artifact({**protocol, "protocol_id": "other-protocol"})
    found = codes(v2.validate_prereg(prereg, se00_protocol=other_protocol))
    assert "se00_protocol_binding_mismatch" in found
    assert "protocol_hash_mismatch" not in found
    tampered_manifest = copy.deepcopy(manifest)
    tampered_manifest["corpus_id"] = "tampered-corpus"
    found = codes(v2.validate_prereg(prereg, se00_corpus_manifest=tampered_manifest))
    assert "manifest_hash_mismatch" in found
    assert "se00_corpus_manifest_binding_mismatch" in found
    stated_tampered = copy.deepcopy(manifest)
    stated_tampered["manifest_sha256"] = "f" * 64
    found = codes(v2.validate_prereg(prereg, se00_corpus_manifest=stated_tampered))
    assert "manifest_hash_mismatch" in found
    wrong_protocol_manifest = copy.deepcopy(manifest)
    wrong_protocol_manifest["protocol_sha256"] = "0" * 64
    wrong_protocol_manifest = reseal_corpus_manifest(wrong_protocol_manifest)
    wrong_protocol_prereg = make_artifact_prereg(protocol, manifest)
    wrong_protocol_prereg["corpus_manifest_sha256"] = wrong_protocol_manifest["manifest_sha256"]
    rebind(wrong_protocol_prereg)
    found = codes(
        v2.validate_prereg(wrong_protocol_prereg, se00_corpus_manifest=wrong_protocol_manifest)
    )
    assert "se00_manifest_protocol_mismatch" in found
    assert "se00_corpus_manifest_binding_mismatch" not in found
    altered_manifest = copy.deepcopy(manifest)
    altered_manifest["cases"][0]["license"] = "Apache-2.0"
    altered_manifest = reseal_corpus_manifest(altered_manifest)
    altered_prereg = make_artifact_prereg(
        protocol, manifest, corpus_manifest_sha256=altered_manifest["manifest_sha256"]
    )
    found = codes(v2.validate_prereg(altered_prereg, se00_corpus_manifest=altered_manifest))
    assert "se00_corpus_projection_mismatch" in found
    assert "se00_corpus_manifest_binding_mismatch" not in found
    swapped_manifest = copy.deepcopy(manifest)
    swapped_manifest["splits"]["fit"][0], swapped_manifest["splits"]["validation"][0] = (
        swapped_manifest["splits"]["validation"][0],
        swapped_manifest["splits"]["fit"][0],
    )
    swapped_manifest = reseal_corpus_manifest(swapped_manifest)
    swapped_prereg = make_artifact_prereg(
        protocol, manifest, corpus_manifest_sha256=swapped_manifest["manifest_sha256"]
    )
    swapped_errors = v2.validate_prereg(swapped_prereg, se00_corpus_manifest=swapped_manifest)
    assert "se00_corpus_projection_mismatch" in codes(swapped_errors)
    assert any(item.get("path", "").endswith(".splits") for item in swapped_errors)
    invalid_manifest = copy.deepcopy(manifest)
    del invalid_manifest["cases"][0]["binary_family_id"]
    found = codes(v2.validate_prereg(prereg, se00_corpus_manifest=invalid_manifest))
    assert "invalid_case" in found
    default_prereg = make_unlocked_prereg()
    found = codes(
        v2.validate_prereg(
            default_prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
        )
    )
    assert "se00_protocol_binding_mismatch" in found
    assert "se00_corpus_manifest_binding_mismatch" in found


def test_se00_fabricated_and_missing_keys_rejected() -> None:
    fabricated_protocol = {
        "schema_version": "EvolutionExperimentProtocolV2",
        "protocol_id": "synthetic-test-protocol",
        "protocol_version": 1,
        "status": "sealed",
        "supersedes": None,
        "approval_roles": ["M1", "M4", "Owner"],
    }
    assert "invalid_protocol" in codes(v2.se00_protocol_errors(fabricated_protocol))
    fabricated_manifest = {
        "schema_version": "EvolutionCorpusManifestV2",
        "protocol_sha256": "0" * 64,
        "cases": [],
        "splits": {},
    }
    assert "invalid_manifest" in codes(v2.se00_corpus_manifest_errors(fabricated_manifest))
    protocol, manifest = load_se00_valid_artifacts()
    for key in v2.SE00_PROTOCOL_KEYS:
        broken = copy.deepcopy(protocol)
        del broken[key]
        assert "invalid_protocol" in codes(v2.se00_protocol_errors(broken)), key
    extra_protocol = copy.deepcopy(protocol)
    extra_protocol["extra"] = "x"
    assert "invalid_protocol" in codes(v2.se00_protocol_errors(extra_protocol))
    extra_arm = copy.deepcopy(protocol)
    extra_arm["arms"][0]["extra"] = "x"
    assert "invalid_arm" in codes(v2.se00_protocol_errors(extra_arm))
    extra_metric = copy.deepcopy(protocol)
    extra_metric["metrics"]["extra"] = ["x"]
    assert "invalid_metrics" in codes(v2.se00_protocol_errors(extra_metric))
    for key in sorted(v2.SE00_MANIFEST_KEYS):
        broken = copy.deepcopy(manifest)
        del broken[key]
        assert "invalid_manifest" in codes(v2.se00_corpus_manifest_errors(broken)), key
    extra_manifest = copy.deepcopy(manifest)
    extra_manifest["extra"] = "x"
    assert "invalid_manifest" in codes(v2.se00_corpus_manifest_errors(extra_manifest))


def test_se00_protocol_canonical_field_rules() -> None:
    protocol, _ = load_se00_valid_artifacts()
    mutations = [
        ("invalid_schema", lambda p: p.update(schema_version="WrongProtocol")),
        ("invalid_protocol_version", lambda p: p.update(protocol_version=1)),
        ("invalid_protocol_id", lambda p: p.update(protocol_id="bad id")),
        ("invalid_baseline_document", lambda p: p.update(baseline_document_sha256="0" * 64)),
        ("invalid_supersedes", lambda p: p.update(supersedes="1" * 64)),
        ("invalid_status", lambda p: p.update(status="sealed")),
        ("invalid_approval_roles", lambda p: p.update(approval_roles=["M1", "Owner"])),
        ("invalid_arms", lambda p: p["arms"].__setitem__(0, copy.deepcopy(p["arms"][1]))),
        ("invalid_arm", lambda p: p["arms"][0].update(role="wrong")),
        ("invalid_fixed_controls", lambda p: p["fixed_controls"].update(repetitions=1)),
        ("invalid_metrics", lambda p: p["metrics"].update(primary=["other"])),
        ("invalid_minimum_data", lambda p: p["minimum_data"].update(sealed_final_test_cases=39)),
        ("invalid_budgets", lambda p: p["budgets"].update(attempts_per_case=0)),
        ("invalid_stop_rules", lambda p: p["stop_rules"].update(stop_on_false_accept=False)),
        (
            "invalid_evidence_policy",
            lambda p: p["evidence_policy"].update(cross_kind_aggregation_allowed=True),
        ),
        ("invalid_changes", lambda p: p.update(changes=["unexpected"])),
        ("invalid_claims", lambda p: p["claims"].update(experiment_run=True)),
    ]
    for expected_code, mutate in mutations:
        mutated = copy.deepcopy(protocol)
        mutate(mutated)
        assert expected_code in codes(v2.se00_protocol_errors(mutated)), expected_code
    missing_evidence = copy.deepcopy(protocol)
    missing_evidence["evidence_policy"]["separate_kinds"].pop()
    assert "invalid_evidence_policy" in codes(v2.se00_protocol_errors(missing_evidence))
    bad_hash = copy.deepcopy(protocol)
    bad_hash["protocol_sha256"] = "XYZ"
    assert "invalid_protocol_hash" in codes(v2.se00_protocol_errors(bad_hash))
    tampered = copy.deepcopy(protocol)
    tampered["protocol_id"] = "tampered"
    assert "protocol_hash_mismatch" in codes(v2.se00_protocol_errors(tampered))


def test_se00_corpus_canonical_field_rules() -> None:
    _, manifest = load_se00_valid_artifacts()
    mutations = [
        ("invalid_schema", lambda m: m.update(schema_version="WrongManifest")),
        ("invalid_corpus_id", lambda m: m.update(corpus_id="bad id")),
        ("invalid_protocol_sha256", lambda m: m.update(protocol_sha256="xyz")),
        ("invalid_manifest_hash", lambda m: m.update(manifest_sha256="xyz")),
        ("invalid_cases", lambda m: m["cases"].clear()),
        ("invalid_case", lambda m: m["cases"][0].pop("contract_sha256")),
        ("invalid_provenance", lambda m: m["cases"][0]["provenance"].pop("source_sha256")),
        (
            "invalid_support_status",
            lambda m: m["cases"][0].update(supported=True, unsupported_reason="unexpected"),
        ),
        ("duplicate_case_id", lambda m: m["cases"].append(copy.deepcopy(m["cases"][0]))),
        ("invalid_splits", lambda m: m["splits"].pop("validation")),
        (
            "duplicate_split_assignment",
            lambda m: m["splits"]["fit"].append(m["splits"]["fit"][0]),
        ),
        ("unknown_case_reference", lambda m: m["splits"]["fit"].append("ghost-case")),
        (
            "split_overlap",
            lambda m: m["splits"]["validation"].append(m["splits"]["fit"][0]),
        ),
        ("unassigned_case", lambda m: m["splits"]["fit"].pop()),
        ("invalid_split_hash", lambda m: m["split_sha256"].pop("fit")),
        ("split_hash_mismatch", lambda m: m["split_sha256"].update(fit="0" * 64)),
        ("invalid_custody", lambda m: m["custody"].pop()),
        (
            "duplicate_custody",
            lambda m: m["custody"].__setitem__(1, copy.deepcopy(m["custody"][0])),
        ),
        (
            "invalid_access_log",
            lambda m: m["custody"][0]["access_log"].append({"actor": "M1"}),
        ),
        ("invalid_timestamp", lambda m: m["custody"][0].update(timestamp="not-a-timestamp")),
        (
            "invalid_expiry",
            lambda m: m["custody"][0].update(expiry=m["custody"][0]["timestamp"]),
        ),
        ("manifest_hash_mismatch", lambda m: m.update(corpus_id="tampered-body")),
    ]
    for expected_code, mutate in mutations:
        mutated = copy.deepcopy(manifest)
        mutate(mutated)
        assert expected_code in codes(v2.se00_corpus_manifest_errors(mutated)), expected_code
    # Sealed custody access_log must be non-empty (#485 M1); resealing does not hide it.
    sealed_empty = copy.deepcopy(manifest)
    for record in sealed_empty["custody"]:
        if record["split"] == v2.SEALED_SPLIT:
            record["access_log"] = []
    assert "invalid_access_log" in codes(v2.se00_corpus_manifest_errors(sealed_empty))
    sealed_empty = reseal_corpus_manifest(sealed_empty)
    assert "invalid_access_log" in codes(v2.se00_corpus_manifest_errors(sealed_empty))
    # Optional explicit now enforces custody windows (#485 M1).
    assert "custody_not_yet_valid" in codes(
        v2.se00_corpus_manifest_errors(manifest, now="2000-01-01T00:00:00+00:00")
    )
    assert "custody_expired" in codes(
        v2.se00_corpus_manifest_errors(manifest, now="2099-01-01T00:00:00+00:00")
    )
    assert "invalid_now" in codes(v2.se00_corpus_manifest_errors(manifest, now="not-a-timestamp"))
    family_mismatch = copy.deepcopy(manifest)
    other = next(
        case
        for case in family_mismatch["cases"]
        if case["binary_family_id"] != family_mismatch["cases"][0]["binary_family_id"]
    )
    family_mismatch["cases"][0]["binary_sha256"] = other["binary_sha256"]
    assert "binary_family_mismatch" in codes(v2.se00_corpus_manifest_errors(family_mismatch))
    leaked = copy.deepcopy(manifest)
    fit_case = next(case for case in leaked["cases"] if case["binary_family_id"] == "family-format")
    sealed_case = next(
        case for case in leaked["cases"] if case["binary_family_id"] == "family-heap"
    )
    sealed_case["binary_sha256"] = fit_case["binary_sha256"]
    sealed_case["binary_family_id"] = fit_case["binary_family_id"]
    found = codes(v2.se00_corpus_manifest_errors(leaked))
    assert "binary_split_leakage" in found and "family_split_leakage" in found
    family_leak = copy.deepcopy(manifest)
    for case in family_leak["cases"]:
        if case["binary_family_id"] == "family-heap":
            case["binary_family_id"] = "family-format"
    found = codes(v2.se00_corpus_manifest_errors(family_leak))
    assert "family_split_leakage" in found and "binary_split_leakage" not in found
    extra_case = copy.deepcopy(manifest)
    extra_case["cases"][0]["extra"] = "x"
    assert "invalid_case" in codes(v2.se00_corpus_manifest_errors(extra_case))
    extra_custody = copy.deepcopy(manifest)
    extra_custody["custody"][0]["extra"] = "x"
    assert "invalid_custody" in codes(v2.se00_corpus_manifest_errors(extra_custody))
    extra_log = copy.deepcopy(manifest)
    extra_log["custody"][0]["access_log"] = [
        {
            "actor": "M1",
            "action": "seal",
            "reason": "synthetic test",
            "timestamp": extra_log["custody"][0]["timestamp"],
            "extra": "x",
        }
    ]
    assert "invalid_access_log" in codes(v2.se00_corpus_manifest_errors(extra_log))
    resealed = copy.deepcopy(manifest)
    resealed["cases"][0]["license"] = "Apache-2.0"
    resealed = reseal_corpus_manifest(resealed)
    assert v2.se00_corpus_manifest_errors(resealed) == []


def test_se00_protocol_chain_and_unlock_shape_rules() -> None:
    protocol, manifest = load_se00_valid_artifacts()
    prereg = make_artifact_prereg(protocol, manifest)
    successor = seal_protocol_artifact(
        {
            **copy.deepcopy(protocol),
            "protocol_version": 3,
            "supersedes": protocol["protocol_sha256"],
            "changes": ["synthetic successor for chain test"],
        }
    )
    assert v2.se00_protocol_errors(successor) == []
    assert v2.se00_protocol_chain_errors([protocol, successor]) == []
    assert v2.se00_protocol_chain_errors([protocol]) == []
    skipped = seal_protocol_artifact(
        {
            **copy.deepcopy(protocol),
            "protocol_version": 4,
            "supersedes": protocol["protocol_sha256"],
            "changes": ["skipped version"],
        }
    )
    assert "invalid_protocol_chain" in codes(v2.se00_protocol_chain_errors([protocol, skipped]))
    wrong_supersedes = seal_protocol_artifact(
        {
            **copy.deepcopy(protocol),
            "protocol_version": 3,
            "supersedes": "0" * 64,
            "changes": ["wrong supersedes"],
        }
    )
    assert "invalid_supersedes" in codes(
        v2.se00_protocol_chain_errors([protocol, wrong_supersedes])
    )
    changed_id = seal_protocol_artifact(
        {
            **copy.deepcopy(protocol),
            "protocol_version": 3,
            "protocol_id": "changed-protocol-id",
            "supersedes": protocol["protocol_sha256"],
            "changes": ["changed protocol id"],
        }
    )
    assert "invalid_protocol_chain" in codes(v2.se00_protocol_chain_errors([protocol, changed_id]))
    assert "duplicate_protocol_hash" in codes(
        v2.se00_protocol_chain_errors([protocol, copy.deepcopy(protocol)])
    )
    assert "invalid_protocol_chain" in codes(v2.se00_protocol_chain_errors([successor]))
    assert "invalid_protocol_chain" in codes(v2.se00_protocol_chain_errors([]))
    assert "invalid_protocol_chain" in codes(v2.se00_protocol_chain_errors("not-a-chain"))
    found = codes(
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_protocol_chain=[protocol, successor],
        )
    )
    assert "se00_protocol_binding_mismatch" in found
    valid_event = load_se00_valid_unlock_event()
    assert (
        v2.se00_unlock_events_errors(
            manifest, [valid_event], now=UNLOCKED_AT, state=v2.Se00UnlockConsumptionState()
        )
        == []
    )
    mutations = [
        ("unlock_split_forbidden", lambda e: e.update(split="fit")),
        ("unlock_custody_mismatch", lambda e: e.update(custody_person="someone-else")),
        ("invalid_access_log", lambda e: e.update(access_log=[])),
        ("invalid_unlock_event", lambda e: e.pop("reason")),
        ("invalid_unlock_event", lambda e: e.update(extra="x")),
        ("invalid_unlock_event", lambda e: e.update(nonce="abc")),
        (
            "invalid_unlock_event",
            lambda e: e.update(schema_version="EvolutionCorpusUnlockEventV1"),
        ),
        ("manifest_binding_mismatch", lambda e: e.update(manifest_sha256="0" * 64)),
        ("protocol_binding_mismatch", lambda e: e.update(protocol_sha256="0" * 64)),
        ("split_hash_mismatch", lambda e: e.update(split_sha256="0" * 64)),
        ("invalid_unlock_event", lambda e: e.update(split_sha256="not-a-sha")),
        (
            "invalid_access_log",
            lambda e: e["access_log"][0].update(timestamp="not-a-timestamp"),
        ),
        ("invalid_timestamp", lambda e: e.update(timestamp="not-a-timestamp")),
        ("invalid_expiry", lambda e: e.update(expiry=e["timestamp"])),
        (
            "unlock_before_custody",
            lambda e: e.update(timestamp="2000-01-01T00:00:00+00:00"),
        ),
        (
            "unlock_after_custody_expiry",
            lambda e: e.update(timestamp="2099-01-01T00:00:00+00:00"),
        ),
        ("unlock_expiry_exceeds_custody", lambda e: e.update(expiry="2099-01-01T00:00:00+00:00")),
        ("invalid_unlock_event", lambda e: e.update(event_id="bad id")),
    ]
    for expected_code, mutate in mutations:
        event = make_se00_unlock_event(manifest)
        mutate(event)
        state = v2.Se00UnlockConsumptionState()
        found = codes(v2.se00_unlock_events_errors(manifest, [event], now=UNLOCKED_AT, state=state))
        assert expected_code in found, (expected_code, found)
        assert state.used_event_ids == () and state.used_nonces == ()
    assert "duplicate_unlock" in codes(
        v2.se00_unlock_events_errors(
            manifest,
            [valid_event, copy.deepcopy(valid_event)],
            now=UNLOCKED_AT,
            state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert "invalid_unlock_event" in codes(
        v2.se00_unlock_events_errors(
            manifest, "not-a-list", now=UNLOCKED_AT, state=v2.Se00UnlockConsumptionState()
        )
    )
    # Explicit now and one-time consumption state are required for V2 events.
    assert "explicit_now_required" in codes(
        v2.se00_unlock_events_errors(manifest, [valid_event], state=v2.Se00UnlockConsumptionState())
    )
    assert "unlock_state_required" in codes(
        v2.se00_unlock_events_errors(manifest, [valid_event], now=UNLOCKED_AT)
    )
    assert "invalid_unlock_state" in codes(
        v2.se00_unlock_events_errors(
            manifest, [valid_event], now=UNLOCKED_AT, state={"bad": "shape"}
        )
    )
    assert "invalid_unlock_state" in codes(
        v2.se00_unlock_events_errors(manifest, [valid_event], now=UNLOCKED_AT, state=object())
    )
    # Custody window is enforced with now; event window follows manifest validation.
    assert "custody_not_yet_valid" in codes(
        v2.se00_unlock_events_errors(
            manifest,
            [valid_event],
            now="2000-01-01T00:00:00+00:00",
            state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert "custody_expired" in codes(
        v2.se00_unlock_events_errors(
            manifest,
            [valid_event],
            now="2099-01-01T00:00:00+00:00",
            state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert "unlock_not_yet_valid" in codes(
        v2.se00_unlock_events_errors(
            manifest,
            [valid_event],
            now="2026-12-23T12:00:00+08:00",
            state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert "unlock_expired" in codes(
        v2.se00_unlock_events_errors(
            manifest,
            [valid_event],
            now="2026-12-27T00:00:00+08:00",
            state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert (
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_unlock_events=[valid_event],
            se00_unlock_now=UNLOCKED_AT,
            se00_unlock_state=v2.Se00UnlockConsumptionState(),
        )
        == []
    )
    assert "explicit_now_required" in codes(
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_unlock_events=[valid_event],
            se00_unlock_state=v2.Se00UnlockConsumptionState(),
        )
    )
    assert "unlock_state_required" in codes(
        v2.validate_prereg(
            prereg,
            se00_protocol=protocol,
            se00_corpus_manifest=manifest,
            se00_unlock_events=[valid_event],
            se00_unlock_now=UNLOCKED_AT,
        )
    )
    assert "invalid_unlock_event" in codes(
        v2.validate_prereg(prereg, se00_unlock_events=[valid_event])
    )


def test_se00_unlock_v2_binding_replay_changed_manifest_legacy_and_empty_access_log() -> None:
    _, manifest = load_se00_valid_artifacts()
    event = load_se00_valid_unlock_event()
    assert set(event) == set(v2.SE00_UNLOCK_EVENT_KEYS)

    # Legacy 8-key unbound event (old fixture shape) is rejected fail-closed.
    legacy_event = {key: event[key] for key in v2.SE00_LEGACY_UNLOCK_EVENT_KEYS}
    assert len(legacy_event) == 8
    assert "legacy_unlock_event_missing_binding" in codes(
        v2.se00_unlock_events_errors(
            manifest, [legacy_event], now=UNLOCKED_AT, state=v2.Se00UnlockConsumptionState()
        )
    )

    # One-time consumption: replay, nonce replay, second event for same manifest/split.
    state = v2.Se00UnlockConsumptionState()
    assert v2.se00_unlock_events_errors(manifest, [event], now=UNLOCKED_AT, state=state) == []
    assert len(state.used_event_ids) == 1
    assert len(state.used_nonces) == 1
    assert len(state.records) == 1
    assert state.records[0]["event_id"] == event["event_id"]
    assert state.records[0]["manifest_sha256"] == manifest["manifest_sha256"]
    assert state.records[0]["protocol_sha256"] == manifest["protocol_sha256"]
    assert state.records[0]["split_sha256"] == manifest["split_sha256"][v2.SEALED_SPLIT]
    assert "unlock_event_replayed" in codes(
        v2.se00_unlock_events_errors(manifest, [event], now=UNLOCKED_AT, state=state)
    )
    same_nonce = make_se00_unlock_event(manifest, event_id="se00-unlock-2")
    assert "unlock_nonce_replayed" in codes(
        v2.se00_unlock_events_errors(manifest, [same_nonce], now=UNLOCKED_AT, state=state)
    )
    second_event = make_se00_unlock_event(manifest, event_id="se00-unlock-3", nonce="b" * 64)
    assert "sealed_already_unlocked" in codes(
        v2.se00_unlock_events_errors(manifest, [second_event], now=UNLOCKED_AT, state=state)
    )
    # Serialized/reloaded state still rejects replay.
    reloaded = v2.Se00UnlockConsumptionState.from_dict(state.to_dict())
    assert reloaded.to_dict() == state.to_dict()
    assert "unlock_event_replayed" in codes(
        v2.se00_unlock_events_errors(manifest, [event], now=UNLOCKED_AT, state=reloaded)
    )
    # Simplified used-markers mapping is accepted and updated in place.
    markers: dict[str, Any] = {"used_event_ids": [], "used_nonces": [], "records": []}
    fresh_event = make_se00_unlock_event(manifest, event_id="se00-unlock-4", nonce="c" * 64)
    assert (
        v2.se00_unlock_events_errors(manifest, [fresh_event], now=UNLOCKED_AT, state=markers) == []
    )
    assert markers["schema_version"] == v2.SE00_UNLOCK_CONSUMPTION_SCHEMA_VERSION
    assert markers["used_event_ids"] == ["se00-unlock-4"]
    assert markers["used_nonces"] == ["c" * 64]
    assert len(markers["records"]) == 1
    assert "unlock_event_replayed" in codes(
        v2.se00_unlock_events_errors(manifest, [fresh_event], now=UNLOCKED_AT, state=markers)
    )

    # Changed manifest (fit license change, resealed; sealed split hash unchanged).
    changed = copy.deepcopy(manifest)
    fit_case = next(
        case for case in changed["cases"] if case["case_id"] in changed["splits"]["fit"]
    )
    fit_case["license"] = "Apache-2.0"
    changed = reseal_corpus_manifest(changed)
    assert changed["manifest_sha256"] != manifest["manifest_sha256"]
    assert changed["split_sha256"][v2.SEALED_SPLIT] == manifest["split_sha256"][v2.SEALED_SPLIT]
    assert "manifest_binding_mismatch" in codes(
        v2.se00_unlock_events_errors(
            changed, [event], now=UNLOCKED_AT, state=v2.Se00UnlockConsumptionState()
        )
    )
    # Previously consumed state cannot unlock the changed manifest (same sealed split).
    changed_event = make_se00_unlock_event(changed, event_id="se00-unlock-5", nonce="d" * 64)
    old_state_reloaded = v2.Se00UnlockConsumptionState.from_dict(state.to_dict())
    assert "sealed_already_unlocked" in codes(
        v2.se00_unlock_events_errors(
            changed, [changed_event], now=UNLOCKED_AT, state=old_state_reloaded
        )
    )
    # A fresh state can consume the rebound changed-manifest event exactly once.
    fresh_state = v2.Se00UnlockConsumptionState()
    assert (
        v2.se00_unlock_events_errors(changed, [changed_event], now=UNLOCKED_AT, state=fresh_state)
        == []
    )
    assert "unlock_event_replayed" in codes(
        v2.se00_unlock_events_errors(changed, [changed_event], now=UNLOCKED_AT, state=fresh_state)
    )

    # Empty sealed custody access_log is rejected by manifest and unlock validation.
    empty_log = copy.deepcopy(manifest)
    sealed_record = {record["split"]: record for record in empty_log["custody"]}[v2.SEALED_SPLIT]
    sealed_record["access_log"] = []
    empty_log = reseal_corpus_manifest(empty_log)
    assert "invalid_access_log" in codes(v2.se00_corpus_manifest_errors(empty_log))
    empty_event = make_se00_unlock_event(empty_log)
    assert "invalid_access_log" in codes(
        v2.se00_unlock_events_errors(
            empty_log, [empty_event], now=UNLOCKED_AT, state=v2.Se00UnlockConsumptionState()
        )
    )


def test_legacy_v1_requires_explicit_opt_in() -> None:
    legacy = make_legacy_unlocked_prereg()
    assert legacy["schema"] == v2.LEGACY_SCHEMA_PREREG
    assert all(field not in legacy for field in v2.BINDING_FIELDS)
    assert "legacy_schema_unbound" in codes(v2.validate_prereg(legacy))
    assert v2.validate_prereg(legacy, allow_legacy=True) == []
    legacy_runs = make_runs(legacy)
    assert legacy_runs
    assert all(run["schema"] == v2.LEGACY_SCHEMA_RUN for run in legacy_runs)
    assert all(field not in legacy_runs[0] for field in v2.BINDING_FIELDS)
    assert "legacy_schema_unbound" in codes(v2.validate_run(legacy, legacy_runs[0]))
    assert v2.validate_run(legacy, legacy_runs[0], allow_legacy=True) == []
    report = v2.build_report(legacy, legacy_runs, allow_legacy=True)
    assert report["schema"] == v2.LEGACY_SCHEMA_REPORT
    assert all(field not in report for field in v2.BINDING_FIELDS)
    assert "legacy_schema_unbound" in codes(v2.validate_report(report, legacy, runs=legacy_runs))
    assert v2.validate_report(report, legacy, runs=legacy_runs, allow_legacy=True) == []
    # Legacy cannot bind/consume SE-00 canonical artifacts.
    protocol, _ = load_se00_valid_artifacts()
    assert "legacy_binding_not_applicable" in codes(
        v2.validate_prereg(legacy, allow_legacy=True, se00_protocol=protocol)
    )
    # Mixing v1 and v2 artifacts is rejected even with explicit legacy opt-in.
    v2_prereg = make_unlocked_prereg()
    v2_run = make_run(v2_prereg, "A0", "fit")
    found = codes(v2.validate_run(legacy, v2_run, allow_legacy=True))
    assert "unsupported_schema" in found and "unknown_field" in found
    found = codes(v2.validate_run(v2_prereg, legacy_runs[0], allow_legacy=True))
    assert "unsupported_schema" in found and "missing_field" in found
    v2_report = v2.build_report(v2_prereg, make_runs(v2_prereg))
    found = codes(v2.validate_report(v2_report, legacy, allow_legacy=True))
    assert "unsupported_schema" in found and "unknown_field" in found


def test_cli_binding_artifacts_and_legacy_opt_in(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    protocol, manifest = load_se00_valid_artifacts()
    prereg = make_artifact_prereg(protocol, manifest)
    runs = make_runs(prereg)
    protocol_path = tmp_path / "protocol.json"
    manifest_path = tmp_path / "manifest.json"
    chain_path = tmp_path / "protocol-chain.json"
    unlock_path = tmp_path / "unlock-event.json"
    prereg_path = tmp_path / "prereg.json"
    state_path = tmp_path / "unlock-state.json"
    protocol_path.write_text(json.dumps(protocol), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    chain_path.write_text(json.dumps([protocol]), encoding="utf-8")
    unlock = load_se00_valid_unlock_event()
    unlock_path.write_text(json.dumps(unlock), encoding="utf-8")
    prereg_path.write_text(json.dumps(prereg), encoding="utf-8")
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    for index, run in enumerate(runs):
        (runs_dir / f"run-{index:02d}.json").write_text(json.dumps(run), encoding="utf-8")
    binding_flags = [
        "--se00-protocol",
        str(protocol_path),
        "--se00-corpus-manifest",
        str(manifest_path),
        "--se00-protocol-chain",
        str(chain_path),
    ]
    unlock_flags = [
        *binding_flags,
        "--se00-unlock-event",
        str(unlock_path),
        "--se00-unlock-now",
        UNLOCKED_AT,
        "--se00-unlock-state",
        str(state_path),
    ]
    assert v2.main(["validate-prereg", "--prereg", str(prereg_path), *unlock_flags]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["ok"] is True
    assert summary["evolve_protocol_sha256"] == SE00_PROTOCOL_FIXTURE_SHA256
    assert summary["corpus_manifest_sha256"] == SE00_CORPUS_FIXTURE_SHA256
    persisted = json.loads(state_path.read_text(encoding="utf-8"))
    assert persisted["schema_version"] == v2.SE00_UNLOCK_CONSUMPTION_SCHEMA_VERSION
    assert persisted["used_event_ids"] == ["se00-unlock-1"]
    assert persisted["used_nonces"] == [unlock["nonce"]]
    assert persisted["records"][0]["manifest_sha256"] == manifest["manifest_sha256"]
    assert persisted["records"][0]["protocol_sha256"] == manifest["protocol_sha256"]
    assert persisted["records"][0]["split_sha256"] == manifest["split_sha256"][v2.SEALED_SPLIT]
    # Replay of the same V2 unlock event through the persisted state fails closed.
    assert v2.main(["validate-prereg", "--prereg", str(prereg_path), *unlock_flags]) == 1
    replay_errors = json.loads(capsys.readouterr().out)["errors"]
    assert "unlock_event_replayed" in codes(replay_errors)
    # Legacy 8-key unbound event is rejected on the CLI without consuming state.
    legacy_event = {key: unlock[key] for key in v2.SE00_LEGACY_UNLOCK_EVENT_KEYS}
    legacy_unlock_path = tmp_path / "legacy-unlock-event.json"
    legacy_unlock_path.write_text(json.dumps(legacy_event), encoding="utf-8")
    legacy_state_path = tmp_path / "legacy-state.json"
    assert (
        v2.main(
            [
                "validate-prereg",
                "--prereg",
                str(prereg_path),
                *binding_flags,
                "--se00-unlock-event",
                str(legacy_unlock_path),
                "--se00-unlock-now",
                UNLOCKED_AT,
                "--se00-unlock-state",
                str(legacy_state_path),
            ]
        )
        == 1
    )
    assert "legacy_unlock_event_missing_binding" in codes(
        json.loads(capsys.readouterr().out)["errors"]
    )
    assert not legacy_state_path.exists()
    # Missing explicit now/state is a validation failure for non-empty V2 events.
    assert (
        v2.main(
            [
                "validate-prereg",
                "--prereg",
                str(prereg_path),
                *binding_flags,
                "--se00-unlock-event",
                str(unlock_path),
            ]
        )
        == 1
    )
    missing_context = codes(json.loads(capsys.readouterr().out)["errors"])
    assert "explicit_now_required" in missing_context
    assert "unlock_state_required" in missing_context
    assert (
        v2.main(
            [
                "validate-run",
                "--prereg",
                str(prereg_path),
                "--run",
                str(runs_dir / "run-00.json"),
                *binding_flags,
            ]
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
                *binding_flags,
            ]
        )
        == 0
    )
    report_summary = json.loads(capsys.readouterr().out)
    assert report_summary["ok"] is True
    assert report_summary["evolve_protocol_sha256"] == SE00_PROTOCOL_FIXTURE_SHA256
    assert report_summary["corpus_manifest_sha256"] == SE00_CORPUS_FIXTURE_SHA256
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["evolve_protocol_sha256"] == SE00_PROTOCOL_FIXTURE_SHA256
    assert report["corpus_manifest_sha256"] == SE00_CORPUS_FIXTURE_SHA256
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
                *binding_flags,
            ]
        )
        == 0
    )
    capsys.readouterr()
    tampered_manifest = copy.deepcopy(manifest)
    tampered_manifest["corpus_id"] = "tampered"
    tampered_path = tmp_path / "tampered-manifest.json"
    tampered_path.write_text(json.dumps(tampered_manifest), encoding="utf-8")
    assert (
        v2.main(
            [
                "validate-prereg",
                "--prereg",
                str(prereg_path),
                "--se00-corpus-manifest",
                str(tampered_path),
            ]
        )
        == 1
    )
    errors = json.loads(capsys.readouterr().out)["errors"]
    assert "manifest_hash_mismatch" in codes(errors)
    tampered_protocol = copy.deepcopy(protocol)
    tampered_protocol["protocol_id"] = "tampered"
    tampered_protocol_path = tmp_path / "tampered-protocol.json"
    tampered_protocol_path.write_text(json.dumps(tampered_protocol), encoding="utf-8")
    assert (
        v2.main(
            [
                "validate-prereg",
                "--prereg",
                str(prereg_path),
                "--se00-protocol",
                str(tampered_protocol_path),
            ]
        )
        == 1
    )
    assert "protocol_hash_mismatch" in codes(json.loads(capsys.readouterr().out)["errors"])
    assert (
        v2.main(
            [
                "validate-prereg",
                "--prereg",
                str(prereg_path),
                "--se00-protocol",
                str(tmp_path / "missing.json"),
            ]
        )
        == 2
    )
    # Legacy v1 CLI requires explicit --allow-legacy-unbound.
    legacy = make_legacy_unlocked_prereg()
    legacy_runs = make_runs(legacy)
    legacy_path = tmp_path / "legacy-prereg.json"
    legacy_path.write_text(json.dumps(legacy), encoding="utf-8")
    legacy_runs_dir = tmp_path / "legacy-runs"
    legacy_runs_dir.mkdir()
    for index, run in enumerate(legacy_runs):
        (legacy_runs_dir / f"run-{index:02d}.json").write_text(json.dumps(run), encoding="utf-8")
    assert v2.main(["validate-prereg", "--prereg", str(legacy_path)]) == 1
    assert "legacy_schema_unbound" in codes(json.loads(capsys.readouterr().out)["errors"])
    assert v2.main(["validate-prereg", "--prereg", str(legacy_path), "--allow-legacy-unbound"]) == 0
    assert json.loads(capsys.readouterr().out)["schema"] == v2.LEGACY_SCHEMA_PREREG
    legacy_report_path = tmp_path / "legacy-report.json"
    assert (
        v2.main(
            [
                "report",
                "--prereg",
                str(legacy_path),
                "--runs",
                str(legacy_runs_dir),
                "--out",
                str(legacy_report_path),
                "--allow-legacy-unbound",
            ]
        )
        == 0
    )
    capsys.readouterr()
    legacy_report = json.loads(legacy_report_path.read_text(encoding="utf-8"))
    assert legacy_report["schema"] == v2.LEGACY_SCHEMA_REPORT
    assert all(field not in legacy_report for field in v2.BINDING_FIELDS)
    assert (
        v2.main(
            [
                "validate-report",
                "--prereg",
                str(legacy_path),
                "--report",
                str(legacy_report_path),
            ]
        )
        == 1
    )
    assert "legacy_schema_unbound" in codes(json.loads(capsys.readouterr().out)["errors"])
    assert (
        v2.main(
            [
                "validate-report",
                "--prereg",
                str(legacy_path),
                "--report",
                str(legacy_report_path),
                "--runs",
                str(legacy_runs_dir),
                "--allow-legacy-unbound",
            ]
        )
        == 0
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
        "copy",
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
