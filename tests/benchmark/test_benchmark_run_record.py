"""Tests for P1-8 WS6 benchmark run-record validator."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def _load():
    spec = importlib.util.spec_from_file_location(
        "benchmark_run_record_t", TOOLS / "benchmark_run_record.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _manifest() -> dict:
    return {
        "schema_version": mod.PREREG_SCHEMA,
        "preregistration_id": "ws6-2026-12-17-draft",
        "tracks": ["frozen_site", "blind_localisation"],
        "trial_ids": ["trial-1", "trial-2"],
        "cases": [
            {"case_id": "case-train-1", "split": "train", "track": "frozen_site"},
            {"case_id": "case-val-1", "split": "validation", "track": "blind_localisation"},
            {"case_id": "case-hold-1", "split": "holdout", "track": "frozen_site"},
        ],
        "splits": {
            "train": ["case-train-1"],
            "validation": ["case-val-1"],
            "holdout": ["case-hold-1"],
        },
        "failure_buckets": ["unsupported", "analysis_failure", "not_run"],
    }


def _prereg_hash(manifest: dict | None = None) -> str:
    body = manifest or _manifest()
    return mod._sha256(
        (mod.PREREG_SCHEMA + "\n").encode("utf-8") + mod._canonical(body).encode("utf-8")
    )


def _result(case_id: str, split: str, track: str, **overrides: object) -> dict:
    value = {
        "case_id": case_id,
        "split": split,
        "track": track,
        "outcome": "verified",
        "false_accept": False,
        "regression": False,
        "localisation_rank": 1,
        "token_cost": 100,
        "wall_time_seconds": 2.5,
        "guest_cost": 1,
        "human_review_minutes": 3.0,
    }
    value.update(overrides)
    return value


def _record() -> dict:
    return {
        "schema_version": mod.RUN_RECORD_SCHEMA,
        "run_id": "ws6-run-1",
        "preregistration_sha256": _prereg_hash(),
        "commit": "6e0f8e3",
        "model": {"name": "model-x", "revision": "rev-1"},
        "prompt_sha256": "a" * 64,
        "toolchain_sha256": "b" * 64,
        "trials": [
            {
                "trial_id": "trial-1",
                "results": [
                    _result("case-train-1", "train", "frozen_site"),
                    _result(
                        "case-val-1",
                        "validation",
                        "blind_localisation",
                        outcome="rejected",
                        localisation_rank=2,
                        token_cost=200,
                    ),
                    _result(
                        "case-hold-1",
                        "holdout",
                        "frozen_site",
                        outcome="not_run",
                        localisation_rank=None,
                        token_cost=0,
                        wall_time_seconds=0,
                        guest_cost=0,
                        human_review_minutes=0,
                    ),
                ],
                "failure_buckets": {
                    "unsupported": 0,
                    "analysis_failure": 1,
                    "not_run": 1,
                },
            },
            {
                "trial_id": "trial-2",
                "results": [
                    _result("case-train-1", "train", "frozen_site"),
                    _result(
                        "case-val-1",
                        "validation",
                        "blind_localisation",
                        false_accept=True,
                        localisation_rank=None,
                    ),
                    _result(
                        "case-hold-1",
                        "holdout",
                        "frozen_site",
                        outcome="unsupported",
                        localisation_rank=None,
                    ),
                ],
                "failure_buckets": {
                    "unsupported": 1,
                    "analysis_failure": 0,
                    "not_run": 0,
                },
            },
        ],
    }


def test_valid_run_record_computes_consistent_summary() -> None:
    manifest = _manifest()
    record = _record()
    result = mod.validate_run_record(manifest, record)
    assert result["schema_version"] == mod.VALIDATION_SCHEMA
    assert result["backend_id"] == "ws6-run-record@1"
    assert result["run_id"] == "ws6-run-1"
    assert result["preregistration_id"] == "ws6-2026-12-17-draft"
    assert result["preregistration_sha256"] == _prereg_hash()
    assert result["commit"] == "6e0f8e3"
    assert result["model"] == {"name": "model-x", "revision": "rev-1"}
    assert result["trial_count"] == 2
    assert result["case_count_per_trial"] == 3
    assert result["failure_buckets"] == ["analysis_failure", "not_run", "unsupported"]
    aggregate = result["computed_summary"]["aggregate"]
    assert aggregate["case_count"] == 6
    assert aggregate["verified_count"] == 3
    assert aggregate["non_verified_count"] == 3
    assert aggregate["verified_rate"] == 0.5
    assert aggregate["false_accept_count"] == 1
    assert aggregate["regression_count"] == 0
    assert aggregate["outcome_counts"] == {
        "verified": 3,
        "rejected": 1,
        "not_run": 1,
        "unsupported": 1,
        "uncertain": 0,
    }
    assert aggregate["token_cost"] == 600
    assert aggregate["guest_cost"] == 5
    assert aggregate["wall_time_seconds"] == 12.5
    assert aggregate["human_review_minutes"] == 15.0
    per_trial = result["computed_summary"]["per_trial"]
    assert per_trial["trial-1"]["verified_count"] == 1
    assert per_trial["trial-1"]["failure_bucket_counts"] == {
        "unsupported": 0,
        "analysis_failure": 1,
        "not_run": 1,
    }
    assert per_trial["trial-2"]["false_accept_count"] == 1
    assert result["checks"] and all(result["checks"].values())
    assert result["claims"] == {
        "benchmark_executed_by_validator": False,
        "outcomes_independently_verified": False,
        "verdict_emitted": False,
        "general_capability_claimed": False,
        "holdout_results_observed_by_validator": False,
    }
    assert result["limitations"]
    dumped = json.dumps(result)
    assert "fixtures/" not in dumped
    assert "benchmark/b-line" not in dumped
    assert mod.validate_run_record(copy.deepcopy(manifest), copy.deepcopy(record)) == result


def test_trial_case_and_split_refusals() -> None:
    manifest = _manifest()

    def expect(record: dict, code: str) -> None:
        with pytest.raises(mod.BenchmarkRunRecordError) as err:
            mod.validate_run_record(manifest, record)
        assert err.value.code == code

    bad = _record()
    bad["trials"] = bad["trials"][:1]
    expect(bad, "trial_mismatch")
    bad = _record()
    bad["trials"][1]["trial_id"] = "trial-1"
    expect(bad, "duplicate_trial_id")
    bad = _record()
    bad["trials"][1]["trial_id"] = "trial-3"
    expect(bad, "trial_mismatch")
    bad = _record()
    bad["trials"] = []
    expect(bad, "invalid_trial")

    bad = _record()
    bad["trials"][0]["results"].pop()
    expect(bad, "missing_case_result")
    bad = _record()
    bad["trials"][0]["results"].append(copy.deepcopy(bad["trials"][0]["results"][0]))
    expect(bad, "duplicate_case_id")
    bad = _record()
    bad["trials"][0]["results"][0]["case_id"] = "ghost"
    expect(bad, "unknown_case_reference")
    bad = _record()
    bad["trials"][0]["results"][0]["split"] = "validation"
    expect(bad, "split_mismatch")
    bad = _record()
    bad["trials"][0]["results"][0]["track"] = "blind_localisation"
    expect(bad, "track_mismatch")

    bad = _record()
    bad["trials"][0]["results"][0]["outcome"] = "maybe"
    expect(bad, "invalid_outcome")
    bad = _record()
    bad["trials"][0]["results"][0]["false_accept"] = 1
    expect(bad, "invalid_flag")
    bad = _record()
    bad["trials"][0]["results"][0]["localisation_rank"] = 0
    expect(bad, "invalid_result")
    bad = _record()
    bad["trials"][0]["results"][0]["token_cost"] = -1
    expect(bad, "invalid_cost")
    bad = _record()
    bad["trials"][0]["results"][0]["wall_time_seconds"] = -0.1
    expect(bad, "invalid_cost")
    bad = _record()
    bad["trials"][0]["results"][0]["extra"] = 1
    expect(bad, "invalid_result")


def test_failure_buckets_metadata_and_manifest_refusals() -> None:
    manifest = _manifest()

    def expect(record: dict, code: str) -> None:
        with pytest.raises(mod.BenchmarkRunRecordError) as err:
            mod.validate_run_record(manifest, record)
        assert err.value.code == code

    bad = _record()
    bad["trials"][0]["failure_buckets"].pop("unsupported")
    expect(bad, "failure_bucket_mismatch")
    bad = _record()
    bad["trials"][0]["failure_buckets"]["unsupported"] = -1
    expect(bad, "failure_bucket_mismatch")
    bad = _record()
    bad["trials"][0]["failure_buckets"]["unsupported"] = 1
    expect(bad, "failure_bucket_count_mismatch")

    bad = _record()
    bad["preregistration_sha256"] = "0" * 64
    expect(bad, "manifest_hash_mismatch")
    bad = _record()
    bad["commit"] = "XYZ"
    expect(bad, "invalid_run_metadata")
    bad = _record()
    del bad["commit"]
    expect(bad, "invalid_record")
    bad = _record()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_record")
    bad = _record()
    bad["model"] = {"name": "", "revision": "r"}
    expect(bad, "invalid_run_metadata")
    bad = _record()
    bad["prompt_sha256"] = "bad"
    expect(bad, "invalid_run_metadata")
    bad = _record()
    bad["toolchain_sha256"] = "bad"
    expect(bad, "invalid_run_metadata")
    bad = _record()
    bad["run_id"] = "bad id"
    expect(bad, "invalid_record")

    for mutate in (
        lambda m: m.pop("trial_ids"),
        lambda m: m.__setitem__("tracks", ["frozen_site"]),
        lambda m: m.__setitem__("failure_buckets", []),
        lambda m: m.__setitem__("cases", []),
        lambda m: m["cases"][0].__setitem__("split", "other"),
        lambda m: m.__setitem__("splits", {"train": []}),
    ):
        bad_manifest = _manifest()
        mutate(bad_manifest)
        with pytest.raises(mod.BenchmarkRunRecordError) as err:
            mod.validate_run_record(bad_manifest, _record())
        assert err.value.code == "invalid_manifest"
