"""Test-only VerifierAttestationV1 validator tests (offline, no production keys)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from scripts import evolve_verifier_attestation as att

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_PATH = ROOT / "schemas" / "examples" / "VerifierAttestationV1.example.json"
TEST_KEY = b"TEST-ONLY-HMAC-KEY-NOT-PRODUCTION-r13"
ISSUER = "test.verifier.fixture"
KEY_ID = "test-key-2026-12"
NOW = "2026-12-27T13:00:00Z"


def _valid_document() -> dict:
    example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    signed = att.test_only_sign_attestation(example, test_key=TEST_KEY)
    return signed


def _trusted(**overrides):
    entry = {"key": TEST_KEY, "issuer_id": ISSUER, "status": "active"}
    entry.update(overrides)
    return {KEY_ID: entry}


def _raw_call(document=None, **overrides):
    """Call the validator without injecting structural_only/expectations."""
    document = _valid_document() if document is None else document
    kwargs = {
        "trusted_keys": _trusted(),
        "revocation_snapshot": {"schema_version": 1, "revoked_key_ids": [], "revoked_issuers": []},
        "now": NOW,
        "signature_verifier": att.test_only_hmac_signature_verifier,
        "seen_attestation_digests": (),
    }
    kwargs.update(overrides)
    return att.validate_verifier_attestation(document, **kwargs)


_EXPECTATION_KEYS = {
    "expected_bindings",
    "expected_job_id",
    "expected_candidate_digest",
    "expected_original_binary_digest",
    "expected_contract_digest",
    "expected_result_digest",
    "structural_only",
}


def _call(document=None, **overrides):
    """Legacy helper: uses explicit structural_only unless expectations are tested."""
    if not any(key in overrides for key in _EXPECTATION_KEYS):
        overrides["structural_only"] = True
    return _raw_call(document, **overrides)


def test_canonicalization_domain_and_schema_example_vectors() -> None:
    example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    body = {key: value for key, value in example.items() if key != "signature"}
    raw_canonical = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    # ADR-0021 canonical vectors (pre-domain body / full document) are preserved.
    assert (
        hashlib.sha256(raw_canonical).hexdigest()
        == "4e1295affb088da6496330ee93a1fbb2f2f09942274577c451e99475e38ffbb2"
    )
    assert (
        att.attestation_full_document_digest(example)
        == "ac5b7659ebb49453b451d7e55a20389f1964ef7bf0c9fc95b6554d3de26fd150"
    )
    signing = att.attestation_signing_bytes(example)
    assert signing.startswith(b"bdre.verifier-attestation.v1\n")
    assert signing == att.DOMAIN + raw_canonical
    assert att.attestation_digest(example) == hashlib.sha256(signing).hexdigest()
    assert att.attestation_digest(example) != hashlib.sha256(raw_canonical).hexdigest()
    assert att.TEST_ONLY_ADAPTER_MARKER == "TEST_ONLY_HMAC_SHA256_NOT_PRODUCTION"


def test_valid_attestation_returns_valid_with_bound_digests_and_bindings() -> None:
    document = _valid_document()
    result = _call(
        document,
        expected_bindings={
            "job_id": document["job_id"],
            "candidate": document["candidate_digest"],
            "original": document["original_binary_digest"],
            "contract": document["contract_digest"],
            "result": document["result_digest"],
        },
    )
    assert result["status"] == "valid"
    assert result["valid"] is True
    assert result["reasons"] == []
    assert result["attestation_digest"] == att.attestation_digest(document)
    assert result["key_id"] == KEY_ID and result["issuer_id"] == ISSUER
    # Plain test-key trusted mapping (no metadata) also works with injected verifier.
    assert _call(document, trusted_keys={KEY_ID: TEST_KEY})["valid"] is True


def test_schema_and_caller_claim_fields_rejected() -> None:
    example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
    base = _valid_document()
    # Caller applied/verified/authority claims are rejected even with a valid signature.
    for field, value in (
        ("applied", True),
        ("verified", True),
        ("signed_by_verify", True),
        ("trust_root", "self"),
        ("private_key", "test"),
        ("verified_scope", "all"),
    ):
        tampered = copy.deepcopy(base)
        tampered[field] = value
        resigned = att.test_only_sign_attestation(
            {k: v for k, v in tampered.items() if k != "signature"}, test_key=TEST_KEY
        )
        result = _call(resigned)
        assert result["status"] == "invalid"
        assert any("forbidden" in reason or "schema" in reason for reason in result["reasons"])
    # Schema negatives: unknown/missing/uppercase digest/bad job/bad time/signature shape.
    mutations = [
        lambda d: d.update({"schema_version": "VerifierAttestationV0"}),
        lambda d: d.update({"kind": "other"}),
        lambda d: d.pop("job_id"),
        lambda d: d.update({"candidate_digest": "A" * 64}),
        lambda d: d.update({"job_id": "job-not-tsk"}),
        lambda d: d.update({"issued_at": "2026-12-26T12:00:00"}),
        lambda d: d.update({"signature": "short"}),
        lambda d: d.update({"extra": "x"}),
    ]
    for mutate in mutations:
        tampered = copy.deepcopy(base)
        mutate(tampered)
        result = _call(tampered)
        assert result["status"] == "invalid", result
        assert result["reasons"]
    # Schema file itself is loaded from the contract branch.
    assert att.SCHEMA_PATH.is_file()
    assert example["schema_version"] == "VerifierAttestationV1"


def test_missing_or_unavailable_trusted_keys_fail_closed() -> None:
    document = _valid_document()
    for keys in (None, {}, [], "not-a-mapping"):
        result = _call(document, trusted_keys=keys)
        assert result["status"] == "invalid"
        assert "trusted_keys_unavailable" in result["reasons"]
    # Unknown key id and issuer mismatch are unknown_issuer.
    unknown = _call(document, trusted_keys={"other-key": {"key": TEST_KEY, "issuer_id": ISSUER}})
    assert unknown["status"] == "unknown_issuer"
    assert "unknown_key_id" in unknown["reasons"]
    mismatch = _call(document, trusted_keys=_trusted(issuer_id="other.issuer"))
    assert mismatch["status"] == "unknown_issuer"
    assert "issuer_mismatch" in mismatch["reasons"]


def test_signature_tamper_and_verifier_unavailable_fail_closed() -> None:
    document = _valid_document()
    tampered = copy.deepcopy(document)
    tampered["signature"] = "A" * 64
    assert _call(tampered)["status"] == "invalid"
    assert "signature_invalid" in _call(tampered)["reasons"]
    # Wrong key material fails signature validation.
    wrong_key = _trusted(key=b"different-test-key")
    assert _call(document, trusted_keys=wrong_key)["status"] == "invalid"
    # Missing/non-callable/raising injected verifier fails closed.
    for verifier in (None, "not-callable"):
        result = _call(document, signature_verifier=verifier)
        assert result["status"] == "invalid"
        assert "signature_verifier_unavailable" in result["reasons"]

    def raising(*args, **kwargs):
        raise RuntimeError("boom")

    result = _call(document, signature_verifier=raising)
    assert result["status"] == "invalid"
    assert "signature_verifier_error" in result["reasons"]


def test_wrong_candidate_original_contract_result_binding_rejected() -> None:
    document = _valid_document()
    fields = (
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
        "job_id",
    )
    for field in fields:
        # Resign a tampered document: signature is valid, but expected binding rejects it.
        tampered = copy.deepcopy(document)
        tampered[field] = (
            hashlib.sha256(("tampered:" + field).encode()).hexdigest()
            if field.endswith("_digest")
            else "tsk_fedcba9876543210"
        )
        resigned = att.test_only_sign_attestation(
            {k: v for k, v in tampered.items() if k != "signature"}, test_key=TEST_KEY
        )
        result = _call(resigned, **{("expected_" + field): document[field]})
        assert result["status"] == "invalid", field
        assert any(reason.startswith("binding_mismatch:") for reason in result["reasons"])
        # Expected binding equal to original document rejects resigned tamper.
        expected_original = {field: document[field]}
        result = _call(resigned, expected_bindings=expected_original)
        assert result["status"] == "invalid"
        assert f"binding_mismatch:{field}" in result["reasons"]
    # Unknown expected binding key rejected.
    result = _call(document, expected_bindings={"unknown_binding": "x"})
    assert result["status"] == "invalid"
    assert any(reason.startswith("expected_bindings_unknown_field") for reason in result["reasons"])


def test_time_window_expired_not_yet_valid_and_invalid_windows() -> None:
    document = _valid_document()
    assert _call(document, now="2026-12-27T00:00:00Z")["status"] == "valid"
    assert _call(document, now="2027-01-26T23:59:59Z")["status"] == "valid"
    expired = _call(document, now="2027-01-28T00:00:00Z")
    assert expired["status"] == "expired" and "expired" in expired["reasons"]
    assert _call(document, now="2027-01-28T00:00:00Z")["status"] == "expired"
    not_yet = _call(document, now="2026-12-26T23:59:59Z")
    assert not_yet["status"] == "invalid" and "not_yet_valid" in not_yet["reasons"]
    assert _call(document, now=None)["status"] == "invalid"
    assert "now_required" in _call(document, now=None)["reasons"]
    # issued_at >= valid_until semantically invalid even if signature is valid.
    bad_window = copy.deepcopy(document)
    bad_window["valid_until"] = bad_window["issued_at"]
    resigned = att.test_only_sign_attestation(
        {k: v for k, v in bad_window.items() if k != "signature"}, test_key=TEST_KEY
    )
    assert _call(resigned)["status"] == "invalid"
    assert "invalid_validity_window" in _call(resigned)["reasons"]


def test_revocation_and_replay_fail_closed() -> None:
    document = _valid_document()
    digest = att.attestation_digest(document)
    for snapshot, reason in (
        ({"revoked_key_ids": [KEY_ID]}, "key_or_issuer_revoked"),
        ({"revoked_issuers": [ISSUER]}, "key_or_issuer_revoked"),
        ({"revoked_attestation_digests": [digest]}, "attestation_revoked"),
        ({"replayed_attestation_digests": [digest]}, "attestation_replayed"),
    ):
        result = _call(document, revocation_snapshot=snapshot)
        assert result["status"] == "revoked", snapshot
        assert reason in result["reasons"]
    replayed = _call(document, seen_attestation_digests=[digest])
    assert replayed["status"] == "revoked"
    assert "attestation_replayed" in replayed["reasons"]
    # Missing/malformed/unknown revocation snapshot fails closed.
    assert _call(document, revocation_snapshot=None)["status"] == "invalid"
    assert "revocation_snapshot_unavailable" in _call(document, revocation_snapshot=None)["reasons"]
    assert _call(document, revocation_snapshot=[])["status"] == "invalid"
    assert _call(document, revocation_snapshot={"unknown": []})["status"] == "invalid"
    assert (
        _call(document, revocation_snapshot={"revoked_key_ids": "not-a-list"})["status"]
        == "invalid"
    )
    # A key marked revoked in trusted keys is revoked even with empty snapshot.
    assert _call(document, trusted_keys=_trusted(revoked=True))["status"] == "revoked"


def test_key_rotation_and_key_validity_reject() -> None:
    document = _valid_document()
    for metadata, expected_status, reason in (
        ({"status": "rotated"}, "invalid", "key_rotated"),
        ({"rotated_to": "next-key"}, "invalid", "key_rotated"),
        ({"status": "retired"}, "invalid", "key_rotated"),
        ({"not_before": "2027-01-01T00:00:00Z"}, "invalid", "key_not_yet_valid"),
        ({"valid_until": "2026-12-27T12:30:00Z"}, "invalid", "key_expired"),
        ({"not_before": "bad-time"}, "invalid", "key_validity_invalid"),
    ):
        result = _call(document, trusted_keys=_trusted(**metadata))
        assert result["status"] == expected_status, metadata
        assert reason in result["reasons"], metadata


def test_new_23_field_signed_subject_and_expected_bindings() -> None:
    document = _valid_document()
    new_fields = (
        "run_id",
        "apply_intent_digest",
        "apply_manifest_digest",
        "case_digest",
        "oracle_digest",
        "strategy_digest",
        "evidence_digest",
        "nonce",
    )
    assert len(att._SIGNED_FIELDS) == 23
    assert set(new_fields).issubset(document)
    # Missing any new required field is rejected by the schema.
    for field in new_fields:
        missing = copy.deepcopy(document)
        missing.pop(field)
        result = _raw_call(missing, structural_only=True)
        assert result["status"] == "invalid", field
        assert any(reason.startswith("schema:") for reason in result["reasons"]), field
    # Expected bindings match/mismatch for each new signed subject field.
    expected_match = {field: document[field] for field in new_fields}
    result = _raw_call(document, expected_bindings=expected_match)
    assert result["status"] == "valid"
    assert result["binding_checked"] is True
    for field in new_fields:
        if field.endswith("_digest"):
            wrong = hashlib.sha256(("wrong:" + field).encode()).hexdigest()
        elif field == "nonce":
            wrong = "n-2026-12-27-wrong"
        else:
            wrong = "run_2026-12-27_wrong_0001"
        mismatch = _raw_call(document, expected_bindings={field: wrong})
        assert mismatch["status"] == "invalid", field
        assert f"binding_mismatch:{field}" in mismatch["reasons"]
        # Direct optional expected_* kwarg works and rejects mismatch.
        kwarg = "expected_" + field
        direct_match = _raw_call(document, **{kwarg: document[field]})
        assert direct_match["status"] == "valid", field
        direct_mismatch = _raw_call(document, **{kwarg: wrong})
        assert direct_mismatch["status"] == "invalid", field
        assert f"binding_mismatch:{field}" in direct_mismatch["reasons"]
    # Canonical signed body covers all 23 fields and excludes signature.
    body = {k: v for k, v in document.items() if k != "signature"}
    assert set(body) == set(att._SIGNED_FIELDS)
    signing = att.attestation_signing_bytes(document)
    assert (
        signing
        == att.DOMAIN
        + json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    )
    assert att.attestation_digest(document) == hashlib.sha256(signing).hexdigest()


def test_default_requires_expected_bindings_or_explicit_structural_only() -> None:
    document = _valid_document()
    # Default (no expectations, no structural_only) must NOT return valid.
    default = _raw_call(document)
    assert default["status"] == "invalid"
    assert default["valid"] is False
    assert "missing_expected_bindings" in default["reasons"]
    assert default["binding_checked"] is False
    assert default["structural_only"] is False
    # Empty expectations do not satisfy the requirement.
    empty = _raw_call(document, expected_bindings={})
    assert empty["status"] == "invalid"
    assert "missing_expected_bindings" in empty["reasons"]
    # Explicit structural_only opt-in is the only way to validate structurally.
    structural = _raw_call(document, structural_only=True)
    assert structural["status"] == "valid"
    assert structural["valid"] is True
    assert structural["reasons"] == []
    assert structural["structural_only"] is True
    assert structural["binding_checked"] is False
    # structural_only must be a boolean, and expectations still apply when supplied.
    assert _raw_call(document, structural_only="yes")["status"] == "invalid"
    assert "structural_only_invalid" in _raw_call(document, structural_only="yes")["reasons"]
    mismatch_with_structural = _raw_call(
        document, structural_only=True, expected_candidate_digest="0" * 64
    )
    assert mismatch_with_structural["status"] == "invalid"
    assert "binding_mismatch:candidate_digest" in mismatch_with_structural["reasons"]
    # now remains required in both modes.
    assert "now_required" in _raw_call(document, structural_only=True, now=None)["reasons"]
    assert (
        "now_required"
        in _raw_call(document, expected_job_id=document["job_id"], now=None)["reasons"]
    )
    # Explicit expected binding match returns valid with binding_checked=True.
    matched = _raw_call(
        document,
        expected_bindings={
            "job_id": document["job_id"],
            "candidate": document["candidate_digest"],
            "original": document["original_binary_digest"],
            "contract": document["contract_digest"],
            "result": document["result_digest"],
        },
    )
    assert matched["status"] == "valid"
    assert matched["binding_checked"] is True
    assert matched["structural_only"] is False
    direct = _raw_call(document, expected_candidate_digest=document["candidate_digest"])
    assert direct["status"] == "valid"
    assert direct["binding_checked"] is True
    # Explicit expected binding mismatch is invalid.
    for key, bad in (
        ("job_id", "tsk_0000000000000000"),
        ("candidate", "0" * 64),
        ("original", "0" * 64),
        ("contract", "0" * 64),
        ("result", "0" * 64),
    ):
        result = _raw_call(document, expected_bindings={key: bad})
        assert result["status"] == "invalid", key
        assert result["binding_checked"] is True
        assert any(reason.startswith("binding_mismatch:") for reason in result["reasons"])
