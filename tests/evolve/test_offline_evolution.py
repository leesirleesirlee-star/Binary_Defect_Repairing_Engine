"""Tests for P2-1 S4 offline evolution candidate/promotion records."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "pipeline" / "evolve" / "offline_evolution.py"


def _load():
    spec = importlib.util.spec_from_file_location("offline_evolution_t", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _baseline_descriptor() -> dict:
    return {
        "schema_version": mod.CANDIDATE_SCHEMA_VERSION,
        "candidate_id": "baseline",
        "kind": "baseline",
        "parent_id": "root",
        "content_sha256": "a" * 64,
        "content_byte_length": 100,
        "description": "frozen baseline configuration",
        "proposal_source": "human_proposal",
    }


def _candidate_descriptor() -> dict:
    return {
        "schema_version": mod.CANDIDATE_SCHEMA_VERSION,
        "candidate_id": "cand-prompt-1",
        "kind": "prompt",
        "parent_id": "baseline",
        "content_sha256": "b" * 64,
        "content_byte_length": 200,
        "description": "offline prompt candidate",
        "proposal_source": "system_proposal",
    }


def _baseline() -> dict:
    return mod.seal_candidate(_baseline_descriptor())


def _candidate() -> dict:
    return mod.seal_candidate(_candidate_descriptor(), lineage=[_baseline()])


def _baseline_eval_raw(
    *,
    regression_passed: int = 10,
    regression_failed: int = 0,
    holdout_verified: int = 10,
    false_accept: int = 1,
    regression_count: int = 1,
    regression_suite: str = "c" * 64,
    holdout_suite: str = "d" * 64,
    regression_cases: int = 10,
    holdout_cases: int = 20,
) -> dict:
    return {
        "schema_version": mod.EVALUATION_SCHEMA_VERSION,
        "evaluation_id": "eval-baseline",
        "candidate_id": "baseline",
        "candidate_sha256": _baseline()["candidate_sha256"],
        "offline_only": True,
        "model_generated_code_executed": False,
        "regression": {
            "suite_sha256": regression_suite,
            "case_count": regression_cases,
            "passed_count": regression_passed,
            "failed_count": regression_failed,
        },
        "sealed_holdout": {
            "suite_sha256": holdout_suite,
            "case_count": holdout_cases,
            "verified_count": holdout_verified,
            "false_accept_count": false_accept,
            "regression_count": regression_count,
            "token_cost": 1000,
            "wall_time_seconds": 12.5,
        },
    }


def _candidate_eval_raw(**overrides: object) -> dict:
    raw = _baseline_eval_raw()
    raw["evaluation_id"] = "eval-candidate"
    raw["candidate_id"] = "cand-prompt-1"
    raw["candidate_sha256"] = _candidate()["candidate_sha256"]
    raw["sealed_holdout"]["verified_count"] = 11
    raw.update(overrides)
    return raw


def _evaluation(candidate: dict, raw: dict) -> dict:
    return mod.record_offline_evaluation(candidate, raw)


def _decision(decision: str = "approve", **overrides: object) -> dict:
    value = {
        "schema_version": mod.DECISION_SCHEMA_VERSION,
        "approver_type": "human",
        "approver": "human:reviewer-1",
        "decision": decision,
        "rationale": "reviewed offline regression and sealed holdout comparison",
    }
    value.update(overrides)
    return value


def _flow(
    *,
    candidate_raw: dict | None = None,
    baseline_raw: dict | None = None,
    decision: dict | None = None,
) -> dict:
    candidate = _candidate()
    baseline = _baseline()
    current = _evaluation(candidate, candidate_raw or _candidate_eval_raw())
    base = _evaluation(baseline, baseline_raw or _baseline_eval_raw())
    return mod.promote_candidate(candidate, current, base, decision or _decision())


def test_human_approved_candidate_records_non_regression_and_rollback() -> None:
    record = _flow()
    assert record["schema_version"] == mod.PROMOTION_SCHEMA_VERSION
    assert record["backend_id"] == "s4-offline-evolution@1"
    assert record["candidate_id"] == "cand-prompt-1"
    assert record["candidate_kind"] == "prompt"
    assert record["promotion_status"] == "approved_for_human_apply"
    assert record["human_approval"] == {
        "approver_type": "human",
        "approver": "human:reviewer-1",
        "decision": "approve",
        "rationale": "reviewed offline regression and sealed holdout comparison",
    }
    non = record["non_regression"]
    assert non["regression_failed_count"] == 0
    assert non["regression_suite_passed"] is True
    assert non["verified_count"] == {"candidate": 11, "baseline": 10}
    assert non["verified_not_regressed"] is True
    assert non["false_accept_count"] == {"candidate": 1, "baseline": 1}
    assert non["false_accept_not_increased"] is True
    assert non["regression_count"] == {"candidate": 1, "baseline": 1}
    assert non["regression_not_increased"] is True
    assert record["checks"] and all(record["checks"].values())
    baseline = _baseline()
    assert record["rollback"] == {
        "target_candidate_id": "baseline",
        "target_candidate_sha256": baseline["candidate_sha256"],
        "target_evaluation_sha256": record["baseline_evaluation_sha256"],
    }
    assert record["claims"] == {
        "applied_to_main": False,
        "self_deployed": False,
        "model_generated_code_executed": False,
        "human_approval_declared": True,
        "human_approval_independently_attested": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert _flow() == record


def test_rejection_and_non_regression_refusals() -> None:
    rejected = _flow(decision=_decision("reject"))
    assert rejected["promotion_status"] == "rejected"
    assert rejected["rollback"] is None
    assert rejected["checks"]["rollback_target_recorded"] is False

    def expect(code: str, **kwargs: object) -> None:
        with pytest.raises(mod.OfflineEvolutionError) as err:
            _flow(**kwargs)
        assert err.value.code == code

    expect(
        "regression_suite_failed",
        candidate_raw=_candidate_eval_raw(
            regression={
                "suite_sha256": "c" * 64,
                "case_count": 10,
                "passed_count": 9,
                "failed_count": 1,
            }
        ),
    )
    expect(
        "holdout_verified_regressed",
        candidate_raw=_candidate_eval_raw(),
    ) if False else None
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["verified_count"] = 9
    expect("holdout_verified_regressed", candidate_raw=raw)
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["false_accept_count"] = 2
    expect("false_accept_regressed", candidate_raw=raw)
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["regression_count"] = 2
    expect("holdout_regressions_increased", candidate_raw=raw)
    raw = _candidate_eval_raw()
    raw["regression"]["suite_sha256"] = "e" * 64
    expect("suite_mismatch", candidate_raw=raw)
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["suite_sha256"] = "e" * 64
    expect("suite_mismatch", candidate_raw=raw)
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["case_count"] = 21
    expect("suite_mismatch", candidate_raw=raw)

    # A human rejection still records the comparison without authorizing promotion.
    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["verified_count"] = 1
    rejected_regressed = _flow(candidate_raw=raw, decision=_decision("reject"))
    assert rejected_regressed["promotion_status"] == "rejected"
    assert rejected_regressed["non_regression"]["verified_not_regressed"] is False


def test_candidate_lineage_and_human_approval_fail_closed() -> None:
    baseline = _baseline()
    candidate = _candidate()

    for kind in ("code", "source", "python", "verifier", "oracle", "contract"):
        bad = _candidate_descriptor()
        bad["kind"] = kind
        with pytest.raises(mod.OfflineEvolutionError) as err:
            mod.seal_candidate(bad, lineage=[baseline])
        assert err.value.code == "code_candidates_forbidden"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(_candidate_descriptor())
    assert err.value.code == "invalid_lineage"

    bad = _candidate_descriptor()
    bad["parent_id"] = "missing"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(bad, lineage=[baseline])
    assert err.value.code == "invalid_lineage"

    child = {
        "schema_version": mod.CANDIDATE_SCHEMA_VERSION,
        "candidate_id": "cand-skill-2",
        "kind": "skill",
        "parent_id": "cand-prompt-1",
        "content_sha256": "e" * 64,
        "content_byte_length": 50,
        "description": "skill child of prompt parent",
        "proposal_source": "system_proposal",
    }
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(child, lineage=[baseline, candidate])
    assert err.value.code == "kind_mismatch"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(_candidate_descriptor(), lineage=[baseline, baseline])
    assert err.value.code == "invalid_lineage"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(_candidate_descriptor(), lineage=[baseline, candidate])
    assert err.value.code == "candidate_already_exists"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(_baseline_descriptor(), lineage=[baseline])
    assert err.value.code == "candidate_already_exists"

    bad = _baseline_descriptor()
    bad["parent_id"] = "other"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(bad)
    assert err.value.code == "invalid_candidate"

    bad = _candidate_descriptor()
    bad["content_sha256"] = "bad"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(bad, lineage=[baseline])
    assert err.value.code == "invalid_candidate"

    bad = _candidate_descriptor()
    bad["schema_version"] = "Other"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(bad, lineage=[baseline])
    assert err.value.code == "invalid_candidate"

    bad = _candidate_descriptor()
    bad["proposal_source"] = "model"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.seal_candidate(bad, lineage=[baseline])
    assert err.value.code == "invalid_candidate"

    # Tampered sealed candidate/evaluation hashes fail closed.
    tampered = copy.deepcopy(candidate)
    tampered["description"] = "changed"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(tampered, _candidate_eval_raw())
    assert err.value.code == "candidate_hash_mismatch"

    baseline_eval = _evaluation(baseline, _baseline_eval_raw())
    candidate_eval = _evaluation(candidate, _candidate_eval_raw())
    tampered_eval = copy.deepcopy(candidate_eval)
    tampered_eval["sealed_holdout"]["verified_count"] = 20
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.promote_candidate(candidate, tampered_eval, baseline_eval, _decision())
    assert err.value.code == "evaluation_hash_mismatch"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.promote_candidate(baseline, baseline_eval, baseline_eval, _decision())
    assert err.value.code == "baseline_cannot_be_promoted"

    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.promote_candidate(candidate, candidate_eval, candidate_eval, _decision())
    assert err.value.code == "invalid_baseline"

    for bad_decision in (
        _decision(approver_type="system"),
        _decision(approver="system"),
        _decision(approver="model"),
        _decision("maybe"),
        _decision(rationale=" "),
        _decision(approver="bad id"),
        _decision(schema_version="Other"),
    ):
        with pytest.raises(mod.OfflineEvolutionError) as err:
            mod.promote_candidate(candidate, candidate_eval, baseline_eval, bad_decision)
        assert err.value.code in {"human_approval_required", "invalid_decision"}

    raw = _candidate_eval_raw()
    raw["offline_only"] = False
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "invalid_evaluation"

    raw = _candidate_eval_raw()
    raw["model_generated_code_executed"] = True
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "model_generated_code_executed"

    raw = _candidate_eval_raw()
    raw["candidate_id"] = "other"
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "candidate_mismatch"

    raw = _candidate_eval_raw()
    raw["regression"]["passed_count"] = 9
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "invalid_evaluation"

    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["verified_count"] = 21
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "invalid_evaluation"

    raw = _candidate_eval_raw()
    raw["sealed_holdout"]["token_cost"] = -1
    with pytest.raises(mod.OfflineEvolutionError) as err:
        mod.record_offline_evaluation(candidate, raw)
    assert err.value.code == "invalid_evaluation"
