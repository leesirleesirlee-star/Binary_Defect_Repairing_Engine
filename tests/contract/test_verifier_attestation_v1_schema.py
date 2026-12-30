"""Contract tests for VerifierAttestationV1 schema + ADR-0021 (M1 round-18 revision)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "VerifierAttestationV1.schema.json"
EXAMPLE_PATH = ROOT / "schemas" / "examples" / "VerifierAttestationV1.example.json"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0021-verifier-attestation-v1-test-only-boundary.md"
SIGNED_BODY_SHA256 = "4e1295affb088da6496330ee93a1fbb2f2f09942274577c451e99475e38ffbb2"
FULL_CANONICAL_SHA256 = "ac5b7659ebb49453b451d7e55a20389f1964ef7bf0c9fc95b6554d3de26fd150"
SIGNED_FIELDS = (
    "schema_version",
    "kind",
    "issuer_id",
    "key_id",
    "issued_at",
    "valid_until",
    "revocation_ref",
    "verifier_version",
    "policy_version",
    "job_id",
    "run_id",
    "candidate_digest",
    "original_binary_digest",
    "contract_digest",
    "apply_intent_digest",
    "apply_manifest_digest",
    "case_digest",
    "oracle_digest",
    "strategy_digest",
    "result_digest",
    "evidence_digest",
    "environment_ref",
    "nonce",
)
BINDING_FIELDS = (
    "schema_version",
    "kind",
    "issuer_id",
    "key_id",
    "job_id",
    "run_id",
    "candidate_digest",
    "original_binary_digest",
    "contract_digest",
    "apply_intent_digest",
    "apply_manifest_digest",
    "case_digest",
    "oracle_digest",
    "strategy_digest",
    "result_digest",
    "evidence_digest",
    "environment_ref",
    "nonce",
    "verifier_version",
    "policy_version",
)
NEW_SIGNED_FIELDS = (
    "run_id",
    "apply_intent_digest",
    "apply_manifest_digest",
    "case_digest",
    "oracle_digest",
    "strategy_digest",
    "evidence_digest",
    "nonce",
)
DIGEST_FIELDS = (
    "candidate_digest",
    "original_binary_digest",
    "contract_digest",
    "apply_intent_digest",
    "apply_manifest_digest",
    "case_digest",
    "oracle_digest",
    "strategy_digest",
    "result_digest",
    "evidence_digest",
)


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _example() -> dict:
    return json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))


def _validator():
    schema = _schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _errors(doc: dict) -> list[str]:
    return [error.message for error in _validator().iter_errors(doc)]


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _signed_body(doc: dict) -> dict:
    return {key: value for key, value in doc.items() if key != "signature"}


def _semantic_errors(doc: dict, *, now: str) -> list[str]:
    """Checks JSON Schema cannot express: time window and expiry."""
    errors: list[str] = []
    issued = doc.get("issued_at", "")
    until = doc.get("valid_until", "")
    if issued and until and until <= issued:
        return ["valid_until_must_be_later_than_issued_at"]
    if until and now >= until:
        errors.append("attestation_expired")
    if issued and now < issued:
        errors.append("attestation_not_yet_valid")
    return errors


def _binding_errors(doc: dict, expected: dict) -> list[str]:
    """Fail-closed expected-binding check (job/run/hashes/scope/versions/nonce)."""
    return [
        f"binding_mismatch:{field}"
        for field in BINDING_FIELDS
        if doc.get(field) != expected.get(field)
    ]


def test_schema_is_valid_draft_2020_12_and_example_validates() -> None:
    validator = _validator()
    assert not list(validator.iter_errors(_example()))
    schema = _schema()
    assert schema["title"] == "VerifierAttestationV1"
    assert schema["properties"]["schema_version"]["const"] == "VerifierAttestationV1"
    assert schema["properties"]["kind"]["const"] == "verifier_attestation"
    assert schema["additionalProperties"] is False
    for field in NEW_SIGNED_FIELDS:
        assert field in schema["required"], field
        assert field in schema["properties"], field
    description = schema["description"].lower()
    for needle in (
        "test-only",
        "no production trust root",
        "fail-closed",
        "signed payload",
        "outer metadata",
    ):
        assert needle in description, needle


def test_unknown_version_and_unknown_or_authority_fields_rejected() -> None:
    doc = _example()
    doc["schema_version"] = "VerifierAttestationV2"
    assert _errors(doc)
    for field, value in (
        ("outer_metadata", {"transport": "x"}),
        ("trust_root", "prod-root"),
        ("private_key", "not-allowed"),
        ("verified_scope", "release"),
        ("signature_algorithm", "Ed25519"),
        ("kms_key_id", "kms-1"),
        ("verified", True),
        ("claims", {"production_trust_root": True}),
    ):
        bad = _example()
        bad[field] = value
        assert _errors(bad), field
    bad = _example()
    bad["kind"] = "production_attestation"
    assert _errors(bad)


@pytest.mark.parametrize("field", sorted(_example()))
def test_every_required_field_is_required(field: str) -> None:
    doc = _example()
    del doc[field]
    assert _errors(doc), field


@pytest.mark.parametrize("field", NEW_SIGNED_FIELDS)
def test_new_signed_fields_missing_and_wrong_shape_rejected(field: str) -> None:
    doc = _example()
    del doc[field]
    assert _errors(doc), field
    if field == "run_id":
        bad_values = ["run_short", "bad_2026-12-27_evolve_0001"]
    elif field == "nonce":
        bad_values = ["short", "x" * 129, "bad nonce", ""]
    else:
        bad_values = ["A" * 64, "a" * 63, "4444" * 16, "sha256:" + "a" * 64]
    for bad in bad_values:
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


@pytest.mark.parametrize("field", BINDING_FIELDS)
def test_wrong_binding_for_every_bound_field_is_detected(field: str) -> None:
    expected = _example()
    good = _example()
    assert _binding_errors(good, expected) == []
    forged = _example()
    if field in ("schema_version", "kind"):
        forged[field] = "VerifierAttestationV2" if field == "schema_version" else "other"
    elif field == "job_id":
        forged[field] = "tsk_fedcba9876543210"
    elif field == "run_id":
        forged[field] = "run_2026-12-27_evolve_9999"
    elif field in ("issuer_id", "key_id", "verifier_version", "policy_version", "environment_ref"):
        forged[field] = forged[field] + "-sub"
    elif field == "nonce":
        forged[field] = "n-2026-12-27-9999"
    else:
        forged[field] = hashlib.sha256(("forged:" + field).encode()).hexdigest()
    assert f"binding_mismatch:{field}" in _binding_errors(forged, expected)
    if field not in ("schema_version", "kind"):
        assert _errors(forged) == []
    assert _canonical(_signed_body(forged)) != _canonical(_signed_body(good))


@pytest.mark.parametrize("field", DIGEST_FIELDS)
def test_digest_fields_require_lowercase_sha256_and_reject_placeholders(field: str) -> None:
    for bad in ("A" * 64, "a" * 63, "a" * 65, "g" * 64, "sha256:" + "a" * 64, "", "4" * 64):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


@pytest.mark.parametrize(
    "value",
    ["2026-12-27 00:00:00Z", "2026-12-27T00:00:00", "2026-13-40T00:00:00Z", "not-a-time", ""],
)
def test_timestamps_must_be_rfc3339(value: str) -> None:
    for field in ("issued_at", "valid_until"):
        doc = _example()
        doc[field] = value
        assert _errors(doc), (field, value)


def test_job_env_issuer_key_version_nonce_and_signature_shapes() -> None:
    for field, bad in (
        ("job_id", "job_0123456789abcdef"),
        ("run_id", "bad_2026-12-27_evolve_0001"),
        ("environment_ref", "guest://bad env"),
        ("issuer_id", "Bad Issuer"),
        ("key_id", "bad key"),
        ("verifier_version", ""),
        ("policy_version", "bad policy"),
        ("nonce", ""),
        ("nonce", "1234567"),
        ("nonce", "x" * 129),
        ("nonce", "bad nonce"),
        ("signature", ""),
        ("signature", "short"),
        ("signature", "invalid signature with spaces!"),
    ):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


def test_revocation_ref_nullable_or_reference_and_outer_metadata_not_signed() -> None:
    doc = _example()
    doc["revocation_ref"] = None
    assert _errors(doc) == []
    doc = _example()
    doc["revocation_ref"] = "revocation://test.verifier.fixture/revocations/2026-12"
    assert _errors(doc) == []
    doc = _example()
    doc["revocation_list"] = []
    assert _errors(doc)
    doc = _example()
    doc["trust_root_policy_ref"] = "policy://test"
    assert _errors(doc)


def test_semantic_validity_window_and_expiry() -> None:
    doc = _example()
    assert _semantic_errors(doc, now="2026-12-27T00:00:00Z") == []
    assert _semantic_errors(doc, now="2027-01-27T00:00:00Z") == ["attestation_expired"]
    assert _semantic_errors(doc, now="2026-12-26T23:59:59Z") == ["attestation_not_yet_valid"]
    bad = copy.deepcopy(doc)
    bad["valid_until"] = bad["issued_at"]
    assert _semantic_errors(bad, now="2026-12-27T00:00:00Z") == [
        "valid_until_must_be_later_than_issued_at"
    ]


def test_canonical_signed_payload_vector_and_signature_not_covered() -> None:
    doc = _example()
    body = _signed_body(doc)
    assert tuple(sorted(body)) == tuple(sorted(SIGNED_FIELDS))
    assert "signature" not in body
    canonical = _canonical(body)
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == SIGNED_BODY_SHA256
    assert hashlib.sha256(_canonical(doc).encode("utf-8")).hexdigest() == FULL_CANONICAL_SHA256
    assert '"run_id":"run_2026-12-27_evolve_0001"' in canonical
    for field in (
        "apply_intent_digest",
        "apply_manifest_digest",
        "case_digest",
        "oracle_digest",
        "strategy_digest",
        "evidence_digest",
    ):
        assert f'"{field}":"' + doc[field] + '"' in canonical, field
    assert '"nonce":"n-2026-12-27-0001"' in canonical
    signed = _example()
    signed["signature"] = "A" * 64
    assert _canonical(_signed_body(signed)) == canonical
    for field in NEW_SIGNED_FIELDS:
        tampered = _example()
        if field == "run_id":
            tampered[field] = "run_2026-12-27_evolve_9999"
        elif field == "nonce":
            tampered[field] = "n-2026-12-27-9999"
        else:
            tampered[field] = hashlib.sha256(("tampered:" + field).encode()).hexdigest()
        assert _canonical(_signed_body(tampered)) != canonical, field
        assert _errors(tampered) == [], field
        assert _binding_errors(tampered, doc), field


def test_adr_records_test_only_boundary_signed_vs_outer_fail_closed_and_governance() -> None:
    assert ADR_PATH.is_file()
    adr = ADR_PATH.read_text(encoding="utf-8")
    for needle in (
        "ADR-0021",
        "test-only",
        "no production trust root",
        "signed",
        "outer metadata",
        "fail-closed",
        "P0-10",
        "VerifierAttestationV1",
        "run_id",
        "apply_intent_digest",
        "apply_manifest_digest",
        "case_digest",
        "oracle_digest",
        "strategy_digest",
        "evidence_digest",
        "nonce",
        "Owner/security",
        "does not create a production trust root",
    ):
        assert needle.lower() in adr.lower(), needle
    assert "VerifierAttestationV1.schema.json" in adr
    for removed in ("M" + str(i) for i in (3, 4, 5)):
        assert not re.search(r"\b" + removed + r"\b", adr), removed
