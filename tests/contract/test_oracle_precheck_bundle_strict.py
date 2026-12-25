"""Strict OraclePrecheckBundleV1 validation tests (#453, module:contract)."""

from __future__ import annotations

import copy
import json

import pytest

from schemas import oracle_semantics
from schemas.contract_compiler import (
    CompilerBlocked,
    build_contract_freeze_v2,
    validate_oracle_precheck_bundle,
)
from tests.contract.policy_fixtures import NOW, TestTrustContext
from tests.contract.test_contract_compiler import _instantiate, _precheck

_PROFILE = oracle_semantics.get_normative_profile("OracleExitV1", 1)
_REQUIRED = oracle_semantics.required_checks(_PROFILE)
_NOT_CHECKED = oracle_semantics.not_checked_checks(_PROFILE)
_ATTESTATION_REF = "var/artifacts/sha256/" + "a" * 64


def _bundle(output):
    raw = _precheck(output)
    record = copy.deepcopy(raw["oracle_validation_record"])
    record["not_checked"] = list(_NOT_CHECKED)
    return {
        "schema_version": "OraclePrecheckBundleV1",
        "bundle_version": "1",
        "adapter_id": "test-only-m1-adapter",
        "adapter_version": "1",
        "original_observation": copy.deepcopy(raw["original_observation"]),
        "oracle_validation_record": record,
        "guest_provenance": {
            "guest_run_id": "test-only-guest-run-1",
            "attestation_ref": _ATTESTATION_REF,
            "verifier": {"verifier_id": "test-only-verifier", "verifier_version": "1"},
            "observed_at": "2026-12-21T00:00:00Z",
        },
        "required_checks": list(_REQUIRED),
        "not_checked": list(_NOT_CHECKED),
    }


def _freeze(output, precheck):
    return build_contract_freeze_v2(
        output,
        precheck,
        frozen_at="2026-12-21T00:00:00Z",
        trust_context=TestTrustContext(),
        now=NOW,
    )


def test_strict_bundle_validates_and_legacy_raw_pair_remains_compatible() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    assert validate_oracle_precheck_bundle(bundle, caseset=out["case_set_v3"]) == []
    freeze = _freeze(out, bundle)
    assert freeze["schema_version"] == "RepairContractFreezeV2"
    # Frozen V1/V2 freeze has no bundle/provenance binding and no full-verification claim.
    assert "oracle_precheck" not in freeze
    assert "verified" not in json.dumps(freeze)
    # Legacy raw observation+record remains accepted by the frozen V1/V2 compiler path.
    legacy = _freeze(out, _precheck(out))
    assert legacy["schema_version"] == "RepairContractFreezeV2"


def test_attestation_ref_safe_pattern_and_nonclaim() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    # CAS-shaped ref is syntax-only: contract validation never resolves or proves Guest execution.
    valid_but_absent = copy.deepcopy(bundle)
    valid_but_absent["guest_provenance"]["attestation_ref"] = (
        "var/artifacts/sha256/" + "b" * 64
    )
    assert validate_oracle_precheck_bundle(valid_but_absent) == []
    for bad_ref in ("not-a-hash-or-ref", "../../etc/passwd", "var/artifacts/sha256/../x"):
        bad = copy.deepcopy(bundle)
        bad["guest_provenance"]["attestation_ref"] = bad_ref
        errors = validate_oracle_precheck_bundle(bad)
        assert "oracle_invalid" in errors
        assert any("attestation_ref" in e or "schema:" in e for e in errors), errors
    missing_observation = copy.deepcopy(bundle)
    missing_observation.pop("original_observation")
    assert "oracle_invalid" in validate_oracle_precheck_bundle(missing_observation)
    missing_guest = copy.deepcopy(bundle)
    missing_guest.pop("guest_provenance")
    assert "oracle_invalid" in validate_oracle_precheck_bundle(missing_guest)


def test_required_checks_and_not_checked_bound_to_normative_profile() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    bad = copy.deepcopy(bundle)
    bad["required_checks"] = ["exit_code"]
    assert "oracle_bundle_required_checks_mismatch" in validate_oracle_precheck_bundle(bad)
    bad = copy.deepcopy(bundle)
    bad["not_checked"] = []
    assert "oracle_bundle_not_checked_mismatch" in validate_oracle_precheck_bundle(bad)
    bad = copy.deepcopy(bundle)
    bad["oracle_validation_record"]["required_checks"] = ["exit_code"]
    assert "oracle_record_required_checks_mismatch" in validate_oracle_precheck_bundle(bad)
    bad = copy.deepcopy(bundle)
    bad["oracle_validation_record"]["not_checked"] = [
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
    ]
    assert "oracle_record_not_checked_mismatch" in validate_oracle_precheck_bundle(bad)
    with pytest.raises(CompilerBlocked) as exc:
        _freeze(out, bad)
    assert "oracle_record_not_checked_mismatch" in exc.value.reason_codes


def test_guest_verifier_mismatch_and_not_run_unsupported() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    bad = copy.deepcopy(bundle)
    bad["guest_provenance"]["verifier"]["verifier_id"] = "someone-else"
    assert "oracle_guest_verifier_mismatch" in validate_oracle_precheck_bundle(bad)
    not_run = copy.deepcopy(bundle)
    not_run["oracle_validation_record"]["status"] = "not_run"
    not_run["oracle_validation_record"]["reason_codes"] = ["oracle_validation_missing"]
    errors = validate_oracle_precheck_bundle(not_run)
    assert "oracle_not_run" in errors
    with pytest.raises(CompilerBlocked) as exc:
        _freeze(out, not_run)
    assert "oracle_not_run" in exc.value.reason_codes
    unsupported = copy.deepcopy(bundle)
    unsupported["oracle_validation_record"]["status"] = "unsupported"
    unsupported["oracle_validation_record"]["reason_codes"] = ["oracle_unsupported_check"]
    unsupported["oracle_validation_record"]["unsupported_checks"] = ["exit_code"]
    assert "oracle_unsupported" in validate_oracle_precheck_bundle(unsupported)


def test_versioned_bundle_bypass_rejected_while_legacy_pair_stays_frozen() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    wrong_version = copy.deepcopy(bundle)
    wrong_version["schema_version"] = "OraclePrecheckBundleV2"
    assert "oracle_invalid" in validate_oracle_precheck_bundle(wrong_version)
    with pytest.raises(CompilerBlocked) as exc:
        _freeze(out, wrong_version)
    assert "oracle_precheck_bundle_required" in exc.value.reason_codes
    raw_pair = _precheck(out)
    versioned_pair = copy.deepcopy(raw_pair)
    versioned_pair["schema_version"] = "OraclePrecheckBundleV2"
    with pytest.raises(CompilerBlocked) as exc:
        _freeze(out, versioned_pair)
    assert "oracle_precheck_bundle_required" in exc.value.reason_codes
    wrong_bundle_version = copy.deepcopy(bundle)
    wrong_bundle_version["bundle_version"] = "2"
    assert "oracle_invalid" in validate_oracle_precheck_bundle(wrong_bundle_version)
    # Raw pair without version markers remains the frozen V1/V2 compatibility path.
    assert _freeze(out, raw_pair)["schema_version"] == "RepairContractFreezeV2"


def test_caseset_case_ids_expectations_and_results_bound() -> None:
    out = _instantiate()
    bundle = _bundle(out)
    assert validate_oracle_precheck_bundle(bundle, caseset=out["case_set_v3"]) == []
    changed = copy.deepcopy(bundle)
    changed["original_observation"]["cases"][0]["exit_code"] = 999
    errors = validate_oracle_precheck_bundle(changed, caseset=out["case_set_v3"])
    assert any(e.startswith("oracle_original_case_expectation_mismatch:") for e in errors)
    missing_case = copy.deepcopy(bundle)
    missing_case["original_observation"]["cases"].pop()
    errors = validate_oracle_precheck_bundle(missing_case, caseset=out["case_set_v3"])
    assert "oracle_original_case_ids_mismatch" in errors
    # A caseset with a different case id set must fail both observation and result id checks.
    smaller = copy.deepcopy(out["case_set_v3"])
    smaller["cases"] = smaller["cases"][:1]
    errors = validate_oracle_precheck_bundle(bundle, caseset=smaller)
    assert "oracle_original_case_ids_mismatch" in errors
    assert "oracle_case_results_ids_mismatch" in errors
