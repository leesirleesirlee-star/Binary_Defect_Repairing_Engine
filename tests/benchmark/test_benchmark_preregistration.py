"""Tests for P1-8 WS6 benchmark pre-registration validator."""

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
        "benchmark_preregistration_t", TOOLS / "benchmark_preregistration.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _manifest() -> dict:
    return {
        "schema_version": mod.PREREGISTRATION_SCHEMA_VERSION,
        "preregistration_id": "ws6-2026-12-16-draft",
        "preregistered_at": "2026-12-16",
        "tracks": ["frozen_site", "blind_localisation"],
        "trials": 3,
        "trial_ids": ["trial-1", "trial-2", "trial-3"],
        "budgets": {
            "attempts_per_case": 3,
            "wall_time_seconds_per_case": 600,
            "token_budget_per_case": 50000,
        },
        "binaries": [
            {
                "binary_id": "bin-train-a",
                "sha256": "1" * 64,
                "program": "prog-a",
                "family": "fam-a",
                "variant": "v1",
            },
            {
                "binary_id": "bin-val-b",
                "sha256": "2" * 64,
                "program": "prog-b",
                "family": "fam-b",
                "variant": "v1",
            },
            {
                "binary_id": "bin-hold-c",
                "sha256": "3" * 64,
                "program": "prog-c",
                "family": "fam-c",
                "variant": "v1",
            },
        ],
        "cases": [
            {"case_id": "case-train-1", "binary_id": "bin-train-a", "track": "frozen_site"},
            {
                "case_id": "case-val-1",
                "binary_id": "bin-val-b",
                "track": "blind_localisation",
            },
            {"case_id": "case-hold-1", "binary_id": "bin-hold-c", "track": "frozen_site"},
        ],
        "splits": {
            "train": ["case-train-1"],
            "validation": ["case-val-1"],
            "holdout": ["case-hold-1"],
        },
        "metrics": sorted(mod.REQUIRED_METRICS),
        "baselines": sorted(mod.REQUIRED_BASELINES) + ["scribe"],
        "failure_buckets": [
            "unsupported",
            "analysis_failure",
            "localisation_miss",
            "candidate_rejected",
            "not_run",
            "timeout",
            "false_accept",
            "regression",
        ],
        "holdout_policy": {
            "sealed": True,
            "enters_prompts_memory_feedback_or_tuning": False,
        },
    }


def test_valid_preregistration_is_recorded_and_hash_bound() -> None:
    manifest = _manifest()
    record = mod.validate_preregistration(manifest)
    assert record["schema_version"] == mod.PREREGISTRATION_RECORD_SCHEMA_VERSION
    assert record["backend_id"] == mod.PREREGISTRATION_POC_ID
    assert record["preregistration_id"] == "ws6-2026-12-16-draft"
    assert record["manifest_sha256"] == mod._sha256(
        (mod.PREREGISTRATION_SCHEMA_VERSION + "\n").encode("utf-8")
        + json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
    )
    assert record["tracks"] == ["frozen_site", "blind_localisation"]
    assert record["trials"] == 3
    assert record["trial_ids"] == ["trial-1", "trial-2", "trial-3"]
    assert record["binaries"]["count"] == 3
    assert record["binaries"]["families"] == ["fam-a", "fam-b", "fam-c"]
    assert record["cases"]["count"] == 3
    assert record["cases"]["by_track"] == {
        "blind_localisation": 1,
        "frozen_site": 2,
    }
    assert record["splits"]["train"]["case_count"] == 1
    assert record["splits"]["validation"]["families"] == ["fam-b"]
    assert record["splits"]["holdout"]["families"] == ["fam-c"]
    assert record["holdout_isolation"] == {
        "binary_ids": ["bin-hold-c"],
        "families": ["fam-c"],
        "disjoint_from_train_and_validation": True,
        "sealed": True,
    }
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "benchmark_executed": False,
        "verified_claim": False,
        "holdout_results_observed": False,
    }
    assert "scribe" in record["baselines"]
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "benchmark/b-line" not in dumped
    assert "fixtures/" not in dumped
    again = mod.validate_preregistration(copy.deepcopy(manifest))
    assert again == record
    changed = copy.deepcopy(manifest)
    changed["budgets"]["attempts_per_case"] = 4
    assert mod.validate_preregistration(changed)["manifest_sha256"] != record["manifest_sha256"]


def test_holdout_leakage_and_split_assignment_fail_closed() -> None:
    def expect(manifest: dict, code: str) -> None:
        with pytest.raises(mod.BenchmarkPreregistrationError) as err:
            mod.validate_preregistration(manifest)
        assert err.value.code == code

    leaked_binary = _manifest()
    leaked_binary["cases"][2]["binary_id"] = "bin-train-a"
    expect(leaked_binary, "holdout_leakage")

    leaked_family = _manifest()
    leaked_family["binaries"][2]["family"] = "fam-b"
    expect(leaked_family, "holdout_leakage")

    duplicate = _manifest()
    duplicate["splits"]["holdout"].append("case-train-1")
    expect(duplicate, "duplicate_split_assignment")

    unassigned = _manifest()
    unassigned["splits"]["validation"] = []
    expect(unassigned, "unassigned_case")

    unknown_case = _manifest()
    unknown_case["splits"]["validation"] = ["ghost"]
    expect(unknown_case, "unknown_case_reference")

    empty_train = _manifest()
    empty_train["splits"]["train"] = []
    expect(empty_train, "invalid_split")

    empty_holdout = _manifest()
    empty_holdout["splits"]["holdout"] = []
    empty_holdout["cases"] = empty_holdout["cases"][:2]
    expect(empty_holdout, "invalid_split")

    unknown_binary = _manifest()
    unknown_binary["cases"][0]["binary_id"] = "ghost"
    expect(unknown_binary, "unknown_binary_reference")


def test_manifest_validation_fails_closed() -> None:
    def expect(manifest: dict, code: str) -> None:
        with pytest.raises(mod.BenchmarkPreregistrationError) as err:
            mod.validate_preregistration(manifest)
        assert err.value.code == code

    bad = _manifest()
    bad["schema_version"] = "OtherV9"
    expect(bad, "invalid_schema")

    bad = _manifest()
    bad["extra"] = True
    expect(bad, "invalid_manifest")

    bad = _manifest()
    bad["tracks"] = ["frozen_site"]
    expect(bad, "invalid_tracks")

    bad = _manifest()
    bad["trials"] = 1
    bad["trial_ids"] = ["trial-1"]
    expect(bad, "invalid_trials")

    bad = _manifest()
    bad["trial_ids"] = ["trial-1", "trial-2"]
    expect(bad, "invalid_trials")

    bad = _manifest()
    bad["budgets"]["token_budget_per_case"] = 0
    expect(bad, "invalid_budget")

    bad = _manifest()
    bad["binaries"][0]["sha256"] = "xyz"
    expect(bad, "invalid_binary")

    bad = _manifest()
    bad["binaries"][1]["binary_id"] = "bin-train-a"
    expect(bad, "duplicate_binary_id")

    bad = _manifest()
    bad["cases"][1]["case_id"] = "case-train-1"
    expect(bad, "duplicate_case_id")

    bad = _manifest()
    bad["cases"][0]["track"] = "other"
    expect(bad, "invalid_case")

    bad = _manifest()
    bad["metrics"] = [m for m in bad["metrics"] if m != "false_accept_count"]
    expect(bad, "invalid_metrics")

    bad = _manifest()
    bad["metrics"].append(bad["metrics"][0])
    expect(bad, "invalid_metrics")

    bad = _manifest()
    bad["baselines"] = [b for b in bad["baselines"] if b != "raw_llm_random"]
    expect(bad, "invalid_baselines")

    bad = _manifest()
    bad["failure_buckets"] = []
    expect(bad, "invalid_failure_buckets")

    bad = _manifest()
    bad["failure_buckets"].append("unsupported")
    expect(bad, "invalid_failure_buckets")

    bad = _manifest()
    bad["holdout_policy"]["sealed"] = False
    expect(bad, "holdout_not_sealed")

    bad = _manifest()
    bad["holdout_policy"]["enters_prompts_memory_feedback_or_tuning"] = True
    expect(bad, "holdout_not_sealed")
