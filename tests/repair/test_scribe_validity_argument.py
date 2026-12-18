"""Tests for P1-4 Scribe validity-argument completeness/independence validator."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.repair.scribe_backend_poc import (
    SCRIBE_PLAN_SCHEMA_VERSION,
    SCRIBE_POC_ID,
    validate_scribe_rewrite,
)
from pipeline.repair.scribe_validity_argument import (
    ARGUMENT_SCHEMA_VERSION,
    VALIDATED_SCHEMA_VERSION,
    ScribeValidityError,
    validate_scribe_validity_argument,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _plan() -> dict:
    return {
        "schema_version": SCRIBE_PLAN_SCHEMA_VERSION,
        "backend_id": SCRIBE_POC_ID,
        "toolchain": {"name": "scribe-poc-toolchain", "version": "0.1.0"},
        "source_patch_sha256": "a" * 64,
        "decompiler_output_sha256": "b" * 64,
        "function_ranges": [
            {"name": "first", "start": "0x401100", "end": "0x401180"},
            {"name": "second", "start": "0x401180", "end": "0x401200"},
        ],
    }


def _record() -> dict:
    original = FIXTURE.read_bytes()
    candidate = bytearray(original)
    candidate[0x1100] = 0x90
    return validate_scribe_rewrite(original, bytes(candidate), _plan())


def _record_hash(record: dict) -> str:
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(("ScribeRewriteRecordV1\n" + canonical).encode("utf-8")).hexdigest()


def _argument(record: dict | None = None) -> dict:
    record = _record() if record is None else record
    return {
        "schema_version": ARGUMENT_SCHEMA_VERSION,
        "argument_id": "arg-1",
        "author": "repair:author-1",
        "rewrite_record_sha256": _record_hash(record),
        "source_sha256": record["source"]["sha256"],
        "candidate_sha256": record["candidate"]["sha256"],
        "plan_sha256": record["plan_sha256"],
        "behavior_proof": {
            "proof_sha256": "1" * 64,
            "verifier": "verify:verifier-1",
            "outcome": "pass",
        },
        "compliance_proof": {
            "proof_sha256": "2" * 64,
            "verifier": "verify:verifier-2",
            "outcome": "pass",
        },
        "scope": {
            "footprint_within_declared_functions": True,
            "same_size_in_place": True,
            "no_new_segments": True,
        },
        "assumptions": ["candidate is a same-size in-place rewrite", "oracle profile is frozen"],
        "limitations": ["proof hashes are declared, not verified by this validator"],
    }


def test_valid_argument_binds_record_and_two_independent_proofs() -> None:
    record = _record()
    argument = _argument(record)
    out = validate_scribe_validity_argument(record, argument)
    assert out["schema_version"] == VALIDATED_SCHEMA_VERSION
    assert out["backend_id"] == "scribe-validity-argument@1"
    assert out["argument_id"] == "arg-1"
    assert out["author"] == "repair:author-1"
    assert out["rewrite_record_sha256"] == _record_hash(record)
    assert out["source_sha256"] == record["source"]["sha256"]
    assert out["candidate_sha256"] == record["candidate"]["sha256"]
    assert out["plan_sha256"] == record["plan_sha256"]
    assert len(out["argument_sha256"]) == 64
    assert out["proofs"]["behavior"]["verifier"] == "verify:verifier-1"
    assert out["proofs"]["compliance"]["verifier"] == "verify:verifier-2"
    assert out["scope"] == {
        "footprint_within_declared_functions": True,
        "no_new_segments": True,
        "same_size_in_place": True,
    }
    assert out["checks"] and all(out["checks"].values())
    assert out["claims"] == {
        "argument_complete": True,
        "proofs_independently_verified": False,
        "candidate_bytes_revalidated": False,
        "candidate_executed": False,
        "verified": False,
        "general_capability_claimed": False,
    }
    assert out["limitations"]
    dumped = json.dumps(out)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    assert validate_scribe_validity_argument(_record(), _argument()) == out


def test_rewrite_record_and_binding_refusals_fail_closed() -> None:
    record = _record()
    argument = _argument(record)

    def expect(rec: object, arg: object, code: str) -> None:
        with pytest.raises(ScribeValidityError) as err:
            validate_scribe_validity_argument(rec, arg)
        assert err.value.code == code

    expect(None, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["schema_version"] = "Other"
    expect(bad, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["backend_id"] = "other"
    expect(bad, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["validity"]["verified"] = True
    expect(bad, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["validity"]["candidate_executed"] = True
    expect(bad, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["source"]["sha256"] = "bad"
    expect(bad, argument, "invalid_rewrite_record")
    bad = copy.deepcopy(record)
    bad["plan_sha256"] = "bad"
    expect(bad, argument, "invalid_rewrite_record")

    bad_arg = copy.deepcopy(argument)
    bad_arg["rewrite_record_sha256"] = "0" * 64
    expect(record, bad_arg, "invalid_binding")
    bad_arg = copy.deepcopy(argument)
    bad_arg["source_sha256"] = "0" * 64
    expect(record, bad_arg, "invalid_binding")
    bad_arg = copy.deepcopy(argument)
    bad_arg["candidate_sha256"] = "0" * 64
    expect(record, bad_arg, "invalid_binding")
    bad_arg = copy.deepcopy(argument)
    bad_arg["plan_sha256"] = "0" * 64
    expect(record, bad_arg, "invalid_binding")
    bad_arg = copy.deepcopy(argument)
    bad_arg["rewrite_record_sha256"] = "bad"
    expect(record, bad_arg, "invalid_argument")


def test_argument_proof_scope_and_list_refusals_fail_closed() -> None:
    record = _record()
    argument = _argument(record)

    def expect(arg: object, code: str, rec: dict | None = None) -> None:
        with pytest.raises(ScribeValidityError) as err:
            validate_scribe_validity_argument(record if rec is None else rec, arg)
        assert err.value.code == code

    bad = copy.deepcopy(argument)
    bad["extra"] = 1
    expect(bad, "invalid_argument")
    bad = copy.deepcopy(argument)
    bad["schema_version"] = "Other"
    expect(bad, "invalid_argument")
    bad = copy.deepcopy(argument)
    bad["argument_id"] = "bad id"
    expect(bad, "invalid_argument")
    bad = copy.deepcopy(argument)
    bad["author"] = "bad id"
    expect(bad, "invalid_argument")

    bad = copy.deepcopy(argument)
    bad["behavior_proof"]["proof_sha256"] = "bad"
    expect(bad, "invalid_proof")
    bad = copy.deepcopy(argument)
    bad["behavior_proof"]["outcome"] = "fail"
    expect(bad, "invalid_proof")
    bad = copy.deepcopy(argument)
    bad["behavior_proof"]["verifier"] = "system"
    expect(bad, "invalid_proof")
    bad = copy.deepcopy(argument)
    bad["compliance_proof"]["verifier"] = "model"
    expect(bad, "invalid_proof")
    bad = copy.deepcopy(argument)
    bad["behavior_proof"]["extra"] = 1
    expect(bad, "invalid_proof")
    bad = copy.deepcopy(argument)
    bad["behavior_proof"]["verifier"] = "repair:author-1"
    expect(bad, "self_verification")
    bad = copy.deepcopy(argument)
    bad["compliance_proof"]["verifier"] = "verify:verifier-1"
    expect(bad, "verifier_not_independent")
    bad = copy.deepcopy(argument)
    bad["compliance_proof"]["proof_sha256"] = "1" * 64
    expect(bad, "proofs_not_independent")

    bad = copy.deepcopy(argument)
    bad["scope"]["same_size_in_place"] = False
    expect(bad, "invalid_scope")
    bad = copy.deepcopy(argument)
    del bad["scope"]["no_new_segments"]
    expect(bad, "invalid_scope")
    bad = copy.deepcopy(argument)
    bad["scope"]["extra"] = True
    expect(bad, "invalid_scope")
    bad = copy.deepcopy(argument)
    bad["assumptions"] = []
    expect(bad, "invalid_argument")
    bad = copy.deepcopy(argument)
    bad["assumptions"] = ["ok", " "]
    expect(bad, "invalid_argument")
    bad = copy.deepcopy(argument)
    bad["limitations"] = "not a list"
    expect(bad, "invalid_argument")

    bad = copy.deepcopy(argument)
    bad["compliance_proof"] = {"proof_sha256": "2" * 64, "verifier": "verify:verifier-2"}
    expect(bad, "invalid_proof")
