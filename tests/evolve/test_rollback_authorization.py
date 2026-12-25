"""Tests for P2-1 rollback authorization record."""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "pipeline" / "evolve" / "rollback_authorization.py"


def _load():
    spec = importlib.util.spec_from_file_location("rollback_authorization_t", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = _load()


def _auth() -> dict:
    return {
        "schema_version": mod.AUTH_SCHEMA_VERSION,
        "rollback_id": "rollback-1",
        "from_candidate": {
            "candidate_id": "cand-prompt-1",
            "candidate_sha256": "a" * 64,
            "config_sha256": "b" * 64,
            "promotion_record_sha256": "c" * 64,
        },
        "to_baseline": {
            "candidate_id": "baseline",
            "candidate_sha256": "d" * 64,
            "evaluation_sha256": "e" * 64,
        },
        "reason": "post-promotion review found a regression",
        "approval": {"approver_type": "human", "approver": "human:reviewer-1"},
        "requested_at": "2026-12-17T00:00:00+08:00",
    }


def _sealed() -> dict:
    return mod.seal_rollback_authorization(_auth())


def _rehash(sealed: dict) -> dict:
    sealed["authorization_sha256"] = mod._auth_hash(sealed)
    return sealed


def test_valid_rollback_authorization_records_bindings() -> None:
    sealed = _sealed()
    assert sealed["authorization_sha256"] == mod._auth_hash(_auth())
    record = mod.validate_rollback_authorization(sealed)
    assert record["schema_version"] == mod.RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "s4-rollback-authorization@1"
    assert record["rollback_id"] == "rollback-1"
    assert record["authorization_sha256"] == sealed["authorization_sha256"]
    assert record["from_candidate"] == _auth()["from_candidate"]
    assert record["to_baseline"] == _auth()["to_baseline"]
    assert record["reason"] == _auth()["reason"]
    assert record["requested_at"] == _auth()["requested_at"]
    assert record["approval"] == {"approver_type": "human", "approver": "human:reviewer-1"}
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "rollback_applied": False,
        "autonomous_rollback": False,
        "service_availability_claimed": False,
        "human_authorization_declared": True,
        "human_authorization_independently_attested": False,
        "baseline_restoration_verified": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "benchmark/" not in dumped
    assert mod.validate_rollback_authorization(sealed) == record
    assert mod.seal_rollback_authorization(copy.deepcopy(_auth())) == sealed


def test_tamper_and_target_refusals_fail_closed() -> None:
    def expect(sealed: dict, code: str) -> None:
        with pytest.raises(mod.RollbackAuthorizationError) as err:
            mod.validate_rollback_authorization(sealed)
        assert err.value.code == code

    sealed = _sealed()
    tampered = copy.deepcopy(sealed)
    tampered["reason"] = "changed"
    expect(tampered, "authorization_hash_mismatch")

    tampered = copy.deepcopy(sealed)
    tampered["from_candidate"]["candidate_id"] = "baseline"
    _rehash(tampered)
    expect(tampered, "invalid_from_candidate")

    tampered = copy.deepcopy(sealed)
    tampered["to_baseline"]["candidate_id"] = "cand-1"
    _rehash(tampered)
    expect(tampered, "invalid_baseline_target")

    tampered = copy.deepcopy(sealed)
    tampered["to_baseline"]["candidate_sha256"] = "a" * 64
    _rehash(tampered)
    expect(tampered, "same_candidate")

    tampered = copy.deepcopy(sealed)
    tampered["to_baseline"]["evaluation_sha256"] = "bad"
    _rehash(tampered)
    expect(tampered, "invalid_baseline_target")

    tampered = copy.deepcopy(sealed)
    tampered["approval"] = {"approver_type": "system", "approver": "system"}
    _rehash(tampered)
    expect(tampered, "human_approval_required")

    tampered = copy.deepcopy(sealed)
    tampered["approval"] = {"approver_type": "human", "approver": "model"}
    _rehash(tampered)
    expect(tampered, "human_approval_required")

    tampered = copy.deepcopy(sealed)
    tampered["approval"]["extra"] = 1
    _rehash(tampered)
    expect(tampered, "invalid_approval")

    tampered = copy.deepcopy(sealed)
    tampered["reason"] = " "
    _rehash(tampered)
    expect(tampered, "invalid_reason")

    tampered = copy.deepcopy(sealed)
    tampered["requested_at"] = ""
    _rehash(tampered)
    expect(tampered, "invalid_requested_at")

    tampered = copy.deepcopy(sealed)
    tampered["from_candidate"]["config_sha256"] = "bad"
    _rehash(tampered)
    expect(tampered, "invalid_from_candidate")

    tampered = copy.deepcopy(sealed)
    tampered["schema_version"] = "Other"
    _rehash(tampered)
    expect(tampered, "invalid_authorization")

    tampered = copy.deepcopy(sealed)
    tampered["extra"] = 1
    expect(tampered, "invalid_authorization")

    tampered = copy.deepcopy(sealed)
    del tampered["authorization_sha256"]
    expect(tampered, "invalid_authorization")


def test_sealing_refusals_fail_closed() -> None:
    def expect(auth: dict, code: str) -> None:
        with pytest.raises(mod.RollbackAuthorizationError) as err:
            mod.seal_rollback_authorization(auth)
        assert err.value.code == code

    bad = _auth()
    bad["rollback_id"] = "bad id"
    expect(bad, "invalid_authorization")
    bad = _auth()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_authorization")
    bad = _auth()
    bad["extra"] = 1
    expect(bad, "invalid_authorization")
    bad = _auth()
    bad["from_candidate"]["candidate_id"] = "baseline"
    expect(bad, "invalid_from_candidate")
    bad = _auth()
    bad["from_candidate"]["candidate_sha256"] = "bad"
    expect(bad, "invalid_from_candidate")
    bad = _auth()
    bad["from_candidate"]["promotion_record_sha256"] = "bad"
    expect(bad, "invalid_from_candidate")
    bad = _auth()
    bad["to_baseline"]["candidate_id"] = "other"
    expect(bad, "invalid_baseline_target")
    bad = _auth()
    bad["to_baseline"]["candidate_sha256"] = "bad"
    expect(bad, "invalid_baseline_target")
    bad = _auth()
    bad["approval"] = {"approver_type": "human", "approver": "agent"}
    expect(bad, "human_approval_required")
    bad = _auth()
    bad["reason"] = ""
    expect(bad, "invalid_reason")
    bad = _auth()
    bad["requested_at"] = ""
    expect(bad, "invalid_requested_at")
