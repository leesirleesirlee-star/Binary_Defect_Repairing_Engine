#!/usr/bin/env python3
"""Test-only VerifierAttestationV1 canonicalization and fail-closed validation (M2-06).

TEST-ONLY BOUNDARY: this module is an offline, read-only contract/validation helper.
It does NOT implement a production trust root, production keys, KMS/HSM integration,
production signing or a production Verified/Release claim. The signature adapter is
an injected callable and the included adapter is explicitly TEST-ONLY (HMAC-SHA256
over test bytes; never production). P0-10 / D4 remain pending M1/M3 decisions.

Canonical signed payload: UTF-8 canonical JSON (sorted keys, compact separators) of
all VerifierAttestationV1 fields except signature, prefixed by the independent domain
string 'bdre.verifier-attestation.v1\n'. The schema's 15 signed fields are exactly
the schema properties minus signature; outer metadata is not signed and is not
accepted inside the document (additionalProperties:false).

validate_verifier_attestation returns:
  {"status": "valid"|"invalid"|"expired"|"revoked"|"unknown_issuer",
   "valid": bool, "reasons": [stable codes], "attestation_digest": str|None,
   "key_id": str|None, "issuer_id": str|None}
Never raises for malformed input; fails closed (invalid) on missing/unavailable
trusted keys, revocation snapshot, now, schema engine or signature verifier.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import re
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DOMAIN = b"bdre.verifier-attestation.v1\n"
TEST_ONLY_ADAPTER_MARKER = "TEST_ONLY_HMAC_SHA256_NOT_PRODUCTION"
SIGNATURE_ALGORITHM = "TEST_ONLY_HMAC_SHA256_NOT_PRODUCTION"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "VerifierAttestationV1.schema.json"
_SIGNATURE_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SIGNED_FIELDS = (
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
_ALLOWED_FIELDS = frozenset(_SIGNED_FIELDS) | {"signature"}
_FORBIDDEN_CALLER_CLAIMS = frozenset(
    {
        "applied",
        "verified",
        "signed_by_verify",
        "production",
        "trust_root",
        "private_key",
        "kms_key_id",
        "signature_algorithm",
        "verified_scope",
    }
)
_EXPECTED_BINDING_ALIASES = {
    "candidate": "candidate_digest",
    "candidate_digest": "candidate_digest",
    "original": "original_binary_digest",
    "original_binary": "original_binary_digest",
    "original_binary_digest": "original_binary_digest",
    "contract": "contract_digest",
    "contract_digest": "contract_digest",
    "result": "result_digest",
    "result_digest": "result_digest",
    "job_id": "job_id",
    "run_id": "run_id",
    "apply_intent": "apply_intent_digest",
    "apply_intent_digest": "apply_intent_digest",
    "apply_manifest": "apply_manifest_digest",
    "apply_manifest_digest": "apply_manifest_digest",
    "case": "case_digest",
    "case_digest": "case_digest",
    "oracle": "oracle_digest",
    "oracle_digest": "oracle_digest",
    "strategy": "strategy_digest",
    "strategy_digest": "strategy_digest",
    "evidence": "evidence_digest",
    "evidence_digest": "evidence_digest",
    "environment_ref": "environment_ref",
    "nonce": "nonce",
    "policy_version": "policy_version",
    "verifier_version": "verifier_version",
}
_REVOCATION_LIST_KEYS = (
    "revoked_key_ids",
    "revoked_issuers",
    "revoked_attestation_digests",
    "replayed_attestation_digests",
)


class AttestationError(ValueError):
    """Raised only by signing/canonicalization helpers on unusable input."""


def canonical_json(value: Any) -> bytes:
    """Canonical UTF-8 JSON: sorted keys, compact separators, no NaN."""
    try:
        text = json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        )
    except (TypeError, ValueError) as exc:
        raise AttestationError(f"not canonical JSON: {exc}") from exc
    return text.encode("utf-8")


def attestation_signing_bytes(document: Mapping[str, Any]) -> bytes:
    """Domain-separated canonical bytes of all signed fields (signature excluded)."""
    if not isinstance(document, Mapping):
        raise AttestationError("attestation must be an object")
    if "signature" in document:
        body = {key: value for key, value in document.items() if key != "signature"}
    else:
        body = dict(document)
    return DOMAIN + canonical_json(body)


def attestation_digest(document: Mapping[str, Any]) -> str:
    """SHA-256 of the domain-separated canonical signed bytes."""
    return hashlib.sha256(attestation_signing_bytes(document)).hexdigest()


def attestation_full_document_digest(document: Mapping[str, Any]) -> str:
    """SHA-256 of canonical JSON of the full document (convenience for tests/audit)."""
    if not isinstance(document, Mapping):
        raise AttestationError("attestation must be an object")
    return hashlib.sha256(canonical_json(dict(document))).hexdigest()


def _load_schema() -> dict[str, Any]:
    if not SCHEMA_PATH.is_file():
        raise AttestationError(f"schema unavailable: {SCHEMA_PATH}")
    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AttestationError(f"schema unreadable: {exc}") from exc
    if not isinstance(schema, dict):
        raise AttestationError("schema is not an object")
    return schema


def _schema_validation_reasons(document: Any) -> list[str]:
    try:
        from jsonschema import Draft202012Validator  # type: ignore
    except Exception:  # noqa: BLE001 - fail closed
        return ["jsonschema_unavailable"]
    try:
        schema = _load_schema()
        validator = Draft202012Validator(schema)
        errors = sorted(validator.iter_errors(document), key=lambda item: list(item.path))
    except Exception as exc:  # noqa: BLE001 - fail closed
        return [f"schema_validation_unavailable:{type(exc).__name__}"]
    reasons: list[str] = []
    for error in errors:
        path = ".".join(str(part) for part in error.path) or "$"
        reasons.append(f"schema:{path}:{error.validator}")
        if len(reasons) >= 16:
            break
    return reasons


def _parse_time(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        raise AttestationError(f"{label} is not RFC3339")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AttestationError(f"{label} must carry timezone")
    return parsed.astimezone(UTC)


def _now_utc(now: Any) -> datetime:
    if isinstance(now, datetime):
        if now.tzinfo is None or now.utcoffset() is None:
            raise AttestationError("now must be timezone-aware")
        return now.astimezone(UTC)
    if isinstance(now, str):
        return _parse_time(now, "now")
    raise AttestationError("now is required (RFC3339 string or aware datetime)")


def _key_material(entry: Any) -> bytes | None:
    if isinstance(entry, (bytes, bytearray)):
        return bytes(entry)
    if isinstance(entry, str):
        return entry.encode("utf-8")
    if isinstance(entry, Mapping):
        for key in ("key", "secret", "public_key", "test_key"):
            value = entry.get(key)
            if isinstance(value, (bytes, bytearray)):
                return bytes(value)
            if isinstance(value, str):
                return value.encode("utf-8")
    return None


def _key_issuer(entry: Any) -> str | None:
    if isinstance(entry, Mapping):
        issuer = entry.get("issuer_id", entry.get("issuer"))
        if isinstance(issuer, str) and issuer:
            return issuer
    return None


def _key_status(entry: Any) -> tuple[str, list[str]]:
    """Return (state active|revoked|rotated|expired|not_yet_valid, reasons)."""
    if not isinstance(entry, Mapping):
        return "active", []
    if entry.get("revoked") is True:
        return "revoked", ["key_revoked"]
    status = entry.get("status", "active")
    if isinstance(status, str) and status.lower() in ("revoked", "compromised"):
        return "revoked", ["key_status_revoked"]
    if (
        entry.get("rotated_to") is not None
        or entry.get("superseded_by") is not None
        or (
            isinstance(status, str)
            and status.lower() in ("rotated", "retired", "superseded", "disabled", "inactive")
        )
    ):
        return "rotated", ["key_rotated"]
    return "active", []


def _normalize_revocation_snapshot(snapshot: Any) -> tuple[dict[str, set[str]] | None, list[str]]:
    if snapshot is None:
        return None, ["revocation_snapshot_unavailable"]
    if not isinstance(snapshot, Mapping):
        return None, ["revocation_snapshot_invalid"]
    allowed = {
        "schema_version",
        "kind",
        "issued_at",
        "rebuilds",
        *list(_REVOCATION_LIST_KEYS),
        "reason",
    }
    unknown = sorted(set(snapshot) - allowed)
    if unknown:
        return None, ["revocation_snapshot_unknown_fields"]
    result: dict[str, set[str]] = {key: set() for key in _REVOCATION_LIST_KEYS}
    for key in _REVOCATION_LIST_KEYS:
        if key not in snapshot:
            continue
        values = snapshot[key]
        if not isinstance(values, list) or any(
            not isinstance(item, str) or not item for item in values
        ):
            return None, [f"revocation_snapshot_invalid:{key}"]
        result[key] = set(values)
    return result, []


def test_only_sign_attestation(
    document: Mapping[str, Any], *, test_key: bytes | str
) -> dict[str, Any]:
    """TEST-ONLY signer (HMAC-SHA256 over test bytes). Never use with production keys."""
    if not isinstance(document, Mapping):
        raise AttestationError("document must be an object")
    if not isinstance(test_key, (bytes, bytearray, str)):
        raise AttestationError("test_key must be test bytes/str")
    key_bytes = test_key.encode("utf-8") if isinstance(test_key, str) else bytes(test_key)
    signed = copy.deepcopy(dict(document))
    # Test-only helper: any existing signature (e.g. example placeholder) is replaced.
    signed.pop("signature", None)
    signed["signature"] = base64.urlsafe_b64encode(
        hmac.new(key_bytes, attestation_signing_bytes(signed), hashlib.sha256).digest()
    ).decode("ascii")
    return signed


def test_only_hmac_signature_verifier(signing_bytes: bytes, signature: str, key_entry: Any) -> bool:
    """TEST-ONLY signature verifier: HMAC-SHA256 with injected test key bytes.

    This is explicitly not a production Ed25519/KMS/HSM verifier. Production signature
    verification and trust-root/key custody remain P0-10 / M4 M1/M3 decisions.
    """
    material = _key_material(key_entry)
    if material is None or not isinstance(signature, str):
        return False
    try:
        expected = base64.urlsafe_b64encode(
            hmac.new(material, signing_bytes, hashlib.sha256).digest()
        ).decode("ascii")
    except Exception:  # noqa: BLE001
        return False
    return hmac.compare_digest(expected, signature)


def _expected_bindings_validate(
    document: Mapping[str, Any],
    *,
    expected_bindings: Any,
    expected_job_id: Any,
    expected_run_id: Any,
    expected_candidate_digest: Any,
    expected_original_binary_digest: Any,
    expected_contract_digest: Any,
    expected_apply_intent_digest: Any,
    expected_apply_manifest_digest: Any,
    expected_case_digest: Any,
    expected_oracle_digest: Any,
    expected_strategy_digest: Any,
    expected_result_digest: Any,
    expected_evidence_digest: Any,
    expected_nonce: Any,
) -> list[str]:
    reasons: list[str] = []
    expected: dict[str, Any] = {}
    if expected_bindings is not None:
        if not isinstance(expected_bindings, Mapping):
            return ["expected_bindings_invalid"]
        for key, value in expected_bindings.items():
            canonical = _EXPECTED_BINDING_ALIASES.get(key)
            if canonical is None:
                return [f"expected_bindings_unknown_field:{key}"]
            expected[canonical] = value
    direct = {
        "job_id": expected_job_id,
        "run_id": expected_run_id,
        "candidate_digest": expected_candidate_digest,
        "original_binary_digest": expected_original_binary_digest,
        "contract_digest": expected_contract_digest,
        "apply_intent_digest": expected_apply_intent_digest,
        "apply_manifest_digest": expected_apply_manifest_digest,
        "case_digest": expected_case_digest,
        "oracle_digest": expected_oracle_digest,
        "strategy_digest": expected_strategy_digest,
        "result_digest": expected_result_digest,
        "evidence_digest": expected_evidence_digest,
        "nonce": expected_nonce,
    }
    for field, value in direct.items():
        if value is not None:
            if field in expected and expected[field] != value:
                reasons.append(f"expected_bindings_conflict:{field}")
            expected[field] = value
    for field, value in expected.items():
        if not isinstance(value, str) or not value:
            reasons.append(f"expected_binding_invalid:{field}")
        elif document.get(field) != value:
            reasons.append(f"binding_mismatch:{field}")
    return reasons


def validate_verifier_attestation(
    document: Any,
    *,
    trusted_keys: Any,
    revocation_snapshot: Any,
    now: Any,
    signature_verifier: Any,
    expected_bindings: Any = None,
    expected_job_id: Any = None,
    expected_run_id: Any = None,
    expected_candidate_digest: Any = None,
    expected_original_binary_digest: Any = None,
    expected_contract_digest: Any = None,
    expected_apply_intent_digest: Any = None,
    expected_apply_manifest_digest: Any = None,
    expected_case_digest: Any = None,
    expected_oracle_digest: Any = None,
    expected_strategy_digest: Any = None,
    expected_result_digest: Any = None,
    expected_evidence_digest: Any = None,
    expected_nonce: Any = None,
    seen_attestation_digests: Iterable[str] | None = None,
    structural_only: bool = False,
) -> dict[str, Any]:
    """Validate VerifierAttestationV1 and return a fail-closed status object.

    Bindings are REQUIRED by default: callers must supply at least one explicit
    expected binding (expected_bindings or one of expected_job_id /
    expected_candidate_digest / expected_original_binary_digest /
    expected_contract_digest / expected_result_digest). Without expectations the
    result is invalid with reason missing_expected_bindings. structural_only=True
    is an explicit opt-in for structural/signature/time/revocation validation
    only (it still checks any expectations that are also supplied); it must never
    be used where a consumer relies on candidate/result binding.

    Order: schema/claims -> now required/timestamps -> trusted keys/issuer/key
    lifecycle -> signature -> expected bindings (or explicit structural_only) ->
    revocation/replay -> time window. Missing/unavailable schema, trusted keys,
    revocation snapshot, now, signature verifier or expectations fails closed.
    Caller claims such as applied/verified/signed_by_verify are rejected.
    """
    reasons: list[str] = []
    digest: str | None = None
    key_id: str | None = None
    issuer_id: str | None = None
    expected_binding_values = (
        expected_job_id,
        expected_run_id,
        expected_candidate_digest,
        expected_original_binary_digest,
        expected_contract_digest,
        expected_apply_intent_digest,
        expected_apply_manifest_digest,
        expected_case_digest,
        expected_oracle_digest,
        expected_strategy_digest,
        expected_result_digest,
        expected_evidence_digest,
        expected_nonce,
    )
    if expected_bindings is None:
        has_expected = any(value is not None for value in expected_binding_values)
    elif isinstance(expected_bindings, Mapping):
        has_expected = len(expected_bindings) > 0
    else:
        has_expected = True  # invalid non-mapping expectations handled below

    def finish(status: str) -> dict[str, Any]:
        unique = sorted(dict.fromkeys(reasons))
        return {
            "status": status,
            "valid": status == "valid",
            "reasons": unique,
            "attestation_digest": digest,
            "key_id": key_id,
            "issuer_id": issuer_id,
            "binding_checked": has_expected,
            "structural_only": structural_only is True,
        }

    if not isinstance(document, Mapping):
        reasons.append("document_not_object")
        return finish("invalid")
    try:
        digest = attestation_digest(document)
    except AttestationError:
        digest = None
    key_id = document.get("key_id") if isinstance(document.get("key_id"), str) else None
    issuer_id = document.get("issuer_id") if isinstance(document.get("issuer_id"), str) else None

    forbidden = sorted(set(document) & _FORBIDDEN_CALLER_CLAIMS)
    if forbidden:
        reasons.append("caller_claim_field_forbidden:" + ",".join(forbidden))
    unknown = sorted(set(document) - _ALLOWED_FIELDS - _FORBIDDEN_CALLER_CLAIMS)
    if unknown:
        reasons.append("unknown_fields:" + ",".join(unknown))
    reasons.extend(_schema_validation_reasons(document))
    if reasons:
        return finish("invalid")
    if not isinstance(structural_only, bool):
        reasons.append("structural_only_invalid")
        return finish("invalid")

    try:
        issued = _parse_time(document["issued_at"], "issued_at")
        valid_until = _parse_time(document["valid_until"], "valid_until")
    except AttestationError:
        reasons.append("timestamp_invalid")
        return finish("invalid")
    if valid_until <= issued:
        reasons.append("invalid_validity_window")
        return finish("invalid")
    try:
        now_dt = _now_utc(now)
    except AttestationError:
        reasons.append("now_required")
        return finish("invalid")

    if not isinstance(trusted_keys, Mapping) or not trusted_keys:
        reasons.append("trusted_keys_unavailable")
        return finish("invalid")
    entry = trusted_keys.get(key_id)
    if entry is None:
        reasons.append("unknown_key_id")
        return finish("unknown_issuer")
    key_issuer = _key_issuer(entry)
    if key_issuer is not None and key_issuer != issuer_id:
        reasons.append("issuer_mismatch")
        return finish("unknown_issuer")
    key_state, key_reasons = _key_status(entry)
    if key_state == "revoked":
        reasons.extend(key_reasons)
        return finish("revoked")
    if key_state == "rotated":
        reasons.extend(key_reasons)
        return finish("invalid")
    if isinstance(entry, Mapping):
        now_dt_for_key = now_dt
        key_not_before = entry.get("not_before", entry.get("valid_from"))
        key_not_after = entry.get("not_after", entry.get("valid_until"))
        if key_not_before is not None:
            try:
                if now_dt_for_key < _parse_time(key_not_before, "key.not_before"):
                    reasons.append("key_not_yet_valid")
                    return finish("invalid")
            except AttestationError:
                reasons.append("key_validity_invalid")
                return finish("invalid")
        if key_not_after is not None:
            try:
                if now_dt_for_key >= _parse_time(key_not_after, "key.not_after"):
                    reasons.append("key_expired")
                    return finish("invalid")
            except AttestationError:
                reasons.append("key_validity_invalid")
                return finish("invalid")

    if not callable(signature_verifier):
        reasons.append("signature_verifier_unavailable")
        return finish("invalid")
    try:
        signing = attestation_signing_bytes(document)
        verified = signature_verifier(signing, document.get("signature"), entry)
    except Exception:  # noqa: BLE001 - fail closed
        reasons.append("signature_verifier_error")
        return finish("invalid")
    if verified is not True:
        reasons.append("signature_invalid")
        return finish("invalid")

    if not structural_only and not has_expected:
        reasons.append("missing_expected_bindings")
        return finish("invalid")

    reasons.extend(
        _expected_bindings_validate(
            document,
            expected_bindings=expected_bindings,
            expected_job_id=expected_job_id,
            expected_run_id=expected_run_id,
            expected_candidate_digest=expected_candidate_digest,
            expected_original_binary_digest=expected_original_binary_digest,
            expected_contract_digest=expected_contract_digest,
            expected_apply_intent_digest=expected_apply_intent_digest,
            expected_apply_manifest_digest=expected_apply_manifest_digest,
            expected_case_digest=expected_case_digest,
            expected_oracle_digest=expected_oracle_digest,
            expected_strategy_digest=expected_strategy_digest,
            expected_result_digest=expected_result_digest,
            expected_evidence_digest=expected_evidence_digest,
            expected_nonce=expected_nonce,
        )
    )
    if reasons:
        return finish("invalid")

    revocations, rev_reasons = _normalize_revocation_snapshot(revocation_snapshot)
    if revocations is None:
        reasons.extend(rev_reasons)
        return finish("invalid")
    if key_id in revocations["revoked_key_ids"] or issuer_id in revocations["revoked_issuers"]:
        reasons.append("key_or_issuer_revoked")
        return finish("revoked")
    if digest in revocations["revoked_attestation_digests"]:
        reasons.append("attestation_revoked")
        return finish("revoked")
    seen_set: set[str] = set()
    if seen_attestation_digests is not None:
        if isinstance(seen_attestation_digests, (str, bytes)) or not isinstance(
            seen_attestation_digests, Iterable
        ):
            reasons.append("seen_attestation_digests_invalid")
            return finish("invalid")
        seen_set = set(seen_attestation_digests)
    if digest in revocations["replayed_attestation_digests"] or digest in seen_set:
        reasons.append("attestation_replayed")
        return finish("revoked")

    if now_dt < issued:
        reasons.append("not_yet_valid")
        return finish("invalid")
    if now_dt >= valid_until:
        reasons.append("expired")
        return finish("expired")
    return finish("valid")
