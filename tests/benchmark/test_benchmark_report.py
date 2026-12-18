"""Tests for P1-8 WS6 aggregate benchmark report."""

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


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


mod = _load("benchmark_report_t", "benchmark_report.py")
rr = _load("benchmark_run_record_report_t", "benchmark_run_record.py")


def _manifest() -> dict:
    return {
        "schema_version": rr.PREREG_SCHEMA,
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
    return rr._sha256(
        (rr.PREREG_SCHEMA + "\n").encode("utf-8") + rr._canonical(body).encode("utf-8")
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


def _record(run_id: str = "ws6-run-1") -> dict:
    return {
        "schema_version": rr.RUN_RECORD_SCHEMA,
        "run_id": run_id,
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


def test_report_aggregates_validated_runs() -> None:
    manifest = _manifest()
    records = [_record("ws6-run-1"), _record("ws6-run-2")]
    report = mod.build_benchmark_report(manifest, records)
    assert report["schema_version"] == mod.REPORT_SCHEMA
    assert report["backend_id"] == mod.REPORT_ID
    assert report["report_id"] == "ws6-report-ws6-2026-12-17-draft"
    assert report["run_count"] == 2
    assert report["run_ids"] == ["ws6-run-1", "ws6-run-2"]
    assert report["preregistration"] == {
        "preregistration_id": "ws6-2026-12-17-draft",
        "preregistration_sha256": _prereg_hash(),
        "tracks": ["frozen_site", "blind_localisation"],
        "trial_ids": ["trial-1", "trial-2"],
        "case_count": 3,
    }
    assert len(report["per_run"]) == 2
    for row in report["per_run"]:
        assert row["run_id"] in ("ws6-run-1", "ws6-run-2")
        assert row["commit"] == "6e0f8e3"
        assert row["model"] == {"name": "model-x", "revision": "rev-1"}
        assert row["trial_count"] == 2
        assert row["case_count_per_trial"] == 3
        assert row["aggregate"]["case_count"] == 6
        assert row["aggregate"]["verified_count"] == 3
        assert row["aggregate"]["non_verified_count"] == 3
        assert row["aggregate"]["false_accept_count"] == 1
        assert row["aggregate"]["regression_count"] == 0
        assert row["failure_bucket_counts"] == {
            "analysis_failure": 1,
            "not_run": 1,
            "unsupported": 1,
        }
    agg = report["aggregate"]
    assert agg["run_count"] == 2
    assert agg["case_report_count"] == 12
    assert agg["verified_count"] == 6
    assert agg["non_verified_count"] == 6
    assert agg["verified_rate"] == 0.5
    assert agg["false_accept_count"] == 2
    assert agg["regression_count"] == 0
    assert agg["outcome_counts"] == {
        "not_run": 2,
        "rejected": 2,
        "uncertain": 0,
        "unsupported": 2,
        "verified": 6,
    }
    assert agg["failure_bucket_counts"] == {
        "analysis_failure": 2,
        "not_run": 2,
        "unsupported": 2,
    }
    assert agg["token_cost"] == 2 * (100 + 200 + 0 + 100 + 100 + 100)
    assert agg["wall_time_seconds"] == round(2 * (2.5 * 5 + 0), 6)
    assert report["checks"] == {
        "all_runs_validated": True,
        "all_preregistration_hashes_match": True,
        "unique_run_ids": True,
        "manifest_hash_checked": True,
        "run_set_completeness_checked": False,
    }
    assert report["claims"] == {
        "benchmark_executed_by_validator": False,
        "outcomes_independently_verified": False,
        "verdict_emitted": False,
        "general_capability_claimed": False,
        "holdout_isolation_verified": False,
        "run_set_completeness_claimed": False,
        "report_is_decision": False,
    }
    assert report["limitations"]
    dumped = json.dumps(report)
    assert "fixtures/" not in dumped
    assert "vuln.elf" not in dumped
    assert mod.build_benchmark_report(manifest, records) == report


def test_report_refusals_fail_closed() -> None:
    manifest = _manifest()
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report(manifest, [])
    assert err.value.code == "no_runs"
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report(manifest, ["not a record"])
    assert err.value.code == "invalid_run_record"
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report({}, [_record()])
    assert err.value.code == "invalid_manifest"
    records = [_record("same-run"), _record("same-run")]
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report(manifest, records)
    assert err.value.code == "duplicate_run_id"
    bad = copy.deepcopy(_record())
    bad["model"] = {}
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report(manifest, [bad])
    assert err.value.code == "invalid_run_metadata"
    bad_hash = copy.deepcopy(_record("ws6-run-bad"))
    bad_hash["preregistration_sha256"] = "c" * 64
    with pytest.raises(mod.BenchmarkReportError) as err:
        mod.build_benchmark_report(manifest, [bad_hash])
    assert err.value.code == "manifest_hash_mismatch"


def test_report_exposes_explicit_denominator_and_cost_rates() -> None:
    report = mod.build_benchmark_report(_manifest(), [_record(), _record("ws6-run-2")])
    agg = report["aggregate"]
    assert agg["rates_denominator"] == (
        "all_case_reports_including_rejected_unsupported_not_run_uncertain"
    )
    assert agg["case_report_count"] == 12
    assert agg["verified_rate"] == 0.5
    assert agg["non_verified_rate"] == 0.5
    assert agg["rejected_rate"] == round(2 / 12, 6)
    assert agg["not_run_rate"] == round(2 / 12, 6)
    assert agg["unsupported_rate"] == round(2 / 12, 6)
    assert agg["uncertain_rate"] == 0.0
    assert agg["false_accept_rate"] == round(2 / 12, 6)
    assert agg["regression_rate"] == 0.0
    assert agg["artifact_kind_rates"] == {
        "available": False,
        "binary_repair_verified_rate": None,
        "runtime_mitigation_verified_rate": None,
        "reason": "run record schema does not distinguish artifact kind; not computed",
    }
    assert agg["cost_per_verified"] == {
        "token_cost": 200.0,
        "guest_cost": round(10 / 6, 6),
        "wall_time_seconds": round(25 / 6, 6),
        "human_review_minutes": 5.0,
    }
