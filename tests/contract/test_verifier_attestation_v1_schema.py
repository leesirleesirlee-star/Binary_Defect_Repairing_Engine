"""Contract tests for VerifierAttestationV1 schema + ADR-0021 (test-only boundary)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "VerifierAttestationV1.schema.json"
EXAMPLE_PATH = ROOT / "schemas" / "examples" / "VerifierAttestationV1.example.json"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0021-verifier-attestation-v1-test-only-boundary.md"
SIGNED_BODY_SHA256 = "c7230910306dd1e0aa32ae50c0a0fe94fecf23c657101eb966d494be8d6da962"
FULL_CANONICAL_SHA256 = "7f8cf5619d77382b215627db06d894184111e2f649f132ec70d3b2dbf9d7b543"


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
    """Checks JSON Schema cannot express: time window, revocation/expiry, outer-claim rules."""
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


def test_schema_is_valid_draft_2020_12_and_example_validates() -> None:
    validator = _validator()
    assert not list(validator.iter_errors(_example()))
    schema = _schema()
    assert schema["title"] == "VerifierAttestationV1"
    assert schema["properties"]["schema_version"]["const"] == "VerifierAttestationV1"
    assert schema["properties"]["kind"]["const"] == "verifier_attestation"
    assert schema["additionalProperties"] is False
    assert "no production trust root" in schema["description"].lower()
    assert "test-only" in schema["description"].lower()
    assert "fail-closed" in schema["description"].lower()


def test_unknown_version_and_unknown_fields_rejected() -> None:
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


@pytest.mark.parametrize(
    "field",
    [
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
    ],
)
def test_digest_fields_require_lowercase_sha256(field: str) -> None:
    for bad in ("A" * 64, "a" * 63, "a" * 65, "g" * 64, "sha256:" + "a" * 64, ""):
        doc = _example()
        doc[field] = bad
        assert _errors(doc), (field, bad)


@pytest.mark.parametrize(
    "value",
    [
        "2026-12-26 12:00:00Z",
        "2026-12-26T12:00:00",
        "2026-13-40T12:00:00Z",
        "not-a-time",
        "",
    ],
)
def test_timestamps_must_be_rfc3339(value: str) -> None:
    for field in ("issued_at", "valid_until"):
        doc = _example()
        doc[field] = value
        assert _errors(doc), (field, value)


def test_job_env_issuer_key_version_and_signature_shapes() -> None:
    for field, bad in (
        ("job_id", "job_0123456789abcdef"),
        ("environment_ref", "guest://bad env"),
        ("issuer_id", "Bad Issuer"),
        ("key_id", "bad key"),
        ("verifier_version", ""),
        ("policy_version", "bad policy"),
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
    # outer envelope/metadata fields are not part of the signed schema
    doc["revocation_list"] = []
    assert _errors(doc)
    doc = _example()
    doc["trust_root_policy_ref"] = "policy://test"
    assert _errors(doc)


def test_semantic_validity_window_and_expiry() -> None:
    doc = _example()
    assert _semantic_errors(doc, now="2026-12-26T12:00:00Z") == []
    assert _semantic_errors(doc, now="2027-01-26T12:00:00Z") == ["attestation_expired"]
    assert _semantic_errors(doc, now="2026-12-26T11:59:59Z") == ["attestation_not_yet_valid"]
    bad = copy.deepcopy(doc)
    bad["valid_until"] = bad["issued_at"]
    assert _semantic_errors(bad, now="2026-12-26T12:00:00Z") == [
        "valid_until_must_be_later_than_issued_at"
    ]


def test_canonical_signed_payload_vector_and_signature_not_covered() -> None:
    doc = _example()
    body = _signed_body(doc)
    canonical = _canonical(body)
    # Fixed canonicalization example: signed payload = all fields except signature.
    assert canonical == (
        '{"candidate_digest":"' + "a" * 64 + '",'
        '"contract_digest":"' + "c" * 64 + '",'
        '"environment_ref":"guest:linux-x86_64:sha256:' + "e" * 64 + '",'
        '"issued_at":"2026-12-26T12:00:00Z",'
        '"issuer_id":"test.verifier.fixture",'
        '"job_id":"tsk_0123456789abcdef",'
        '"key_id":"test-key-2026-12",'
        '"kind":"verifier_attestation",'
        '"original_binary_digest":"' + "b" * 64 + '",'
        '"policy_version":"policy-test-1",'
        '"result_digest":"' + "d" * 64 + '",'
        '"revocation_ref":"revocation://test.verifier.fixture/revocations/2026-12",'
        '"schema_version":"VerifierAttestationV1",'
        '"valid_until":"2027-01-26T12:00:00Z",'
        '"verifier_version":"verifier-1.0.0"}'
    )
    assert hashlib.sha256(canonical.encode("utf-8")).hexdigest() == SIGNED_BODY_SHA256
    assert hashlib.sha256(_canonical(doc).encode("utf-8")).hexdigest() == FULL_CANONICAL_SHA256
    # Changing signature must not change the signed payload hash (outer/unsigned test).
    signed = _example()
    signed["signature"] = "A" * 64
    assert _canonical(_signed_body(signed)) == canonical
    # Changing any signed field must change the signed payload hash.
    tampered = _example()
    tampered["candidate_digest"] = "0" * 64
    assert _canonical(_signed_body(tampered)) != canonical
    assert _errors(tampered) == []


def test_adr_records_test_only_boundary_signed_vs_outer_and_fail_closed() -> None:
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
    ):
        assert needle.lower() in adr.lower(), needle
    assert "VerifierAttestationV1.schema.json" in adr
