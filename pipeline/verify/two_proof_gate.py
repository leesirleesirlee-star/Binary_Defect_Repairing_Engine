"""Executable WS3 two-proof gate and verifier-side RepairJobOutcomeV2 claim writer.

This module is the M3 verify-side gate for generic S1 claims.  It independently
validates the frozen generic inputs, the independent compliance record and the
behaviour proof, then writes the verifier side of RepairJobOutcomeV2 and a
canonical VerifierVerdictRecordV1 whose deterministic hash is bound into
`claim.verdict_record_sha256`.

Invariants enforced here (Charter V2.0.1 3.4/3.5/7.1/7.9, Plan 37 P0-9):

* BehaviourProofV1 and ContractComplianceRecordV1 must bind the same frozen
  job/context/contract/case-set/strategy/original/candidate hashes; the
  behaviour proof additionally binds job_id/intake_mode/request_fingerprint,
  original_sha256, normative OracleExitV1 id/version/SHA-256, and the attested
  backend_id/attestation_level/attestation_sha256, and declares exit-code/signal/
  timeout scope with stdout/stderr/file-outputs/side-effects/differential in
  not_checked;
* all hashes are recomputed from actual artifact bytes (including a fresh
  independent run of the compliance checker over the candidate and manifest)
  instead of trusting status strings or engine self-reports;
* a state cannot be claimed `verified` without BOTH required proofs passed on
  the same frozen inputs, a valid independently recomputed oracle, a trusted
  guest attestation and a complete verifier verdict record + evidence bundle;
* missing proof => unverified / proof not_run; invalid or mismatched binding
  => unverified or uncertain (never verified, never candidate rejected);
* valid oracle + trusted bound proof failure => rejected; guest/verifier/
  infrastructure failure => uncertain/not_run; invalid or original-mismatched
  oracle => needs_requirements with ORACLE_INVALID and all candidate proofs
  not_run; unsupported required check => unsupported; budget exhaustion =>
  budget_exhausted;
* only Verify writes or signs the final claim (`writer="verify"`,
  `signed_by_verify=true`, non-null `verdict_record_sha256`); Jobs/GUI
  aggregation cannot upgrade or override it;
* guest attestation trust is delegated through an explicit attestation
  validator / record interface.  When the production `guest.attestation`
  module (delivered by #281) is present, the production hook
  `resolve_production_attestation_validator` returns the shared verify-side
  validator from `pipeline.verify.attestation` (real guest attestation
  primitives, HMAC key policy from config/env, pinned environment/freshness/
  record checks) and fails closed when the key/attestation is missing or
  invalid; callers may still inject an explicit `attestation_validator`;
* legacy VerdictV1 vocabulary is isolated and never mapped to verified here;
  callers must use the explicit contract mapper (wrapped as
  `map_legacy_verdict_to_outcome_v2`) which yields a legacy-labelled
  non-verified outcome.

No ELF is executed and no verdict is inferred from a caller-supplied status
string.  The module is deterministic for fixed inputs; optional signing is a
purpose-separated hook (`signing_purpose="verification"`) to be wired to
#286's Ed25519 verification key service.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.verify import contract_compliance
from schemas import outcome_semantics as osem
from schemas import ws2b0_semantics as wsem
from schemas.lifecycle_semantics import (
    contract_draft_sha256,
    contract_freeze_sha256,
    project_case_set_to_s1_cases,
    validate_case_set_semantics,
    validate_contract_draft_semantics,
    validate_contract_freeze_semantics,
)
from schemas.oracle_semantics import (
    ALL_CHECKS,
    canonical_json,
    case_set_execution_sha256,
    case_set_sha256,
    domain_sha256,
    get_normative_profile,
    not_checked_checks,
    oracle_profile_sha256,
    oracle_validation_record_sha256,
    recompute_oracle_validation,
    validate_oracle_profile,
)
from schemas.oracle_semantics import required_checks as oracle_required_checks

ROOT = Path(__file__).resolve().parents[2]
GATE_ID = "two_proof_gate@ws3-1"
RESULT_SCHEMA_VERSION = "TwoProofGateResultV1"
VERDICT_RECORD_SCHEMA_VERSION = "VerifierVerdictRecordV1"
VERDICT_RECORD_DOMAIN = "VerifierVerdictRecordV1"
OUTCOME_PROJECTION_DOMAIN = "VerifierVerdictRecordOutcomeProjectionV1"
BEHAVIOUR_PROOF_SCHEMA_VERSION = "BehaviourProofV1"
BEHAVIOUR_CHECKER_ID = "behaviour@ws2b-verify-1"
COMPLIANCE_RECORD_SCHEMA_VERSION = "ContractComplianceRecordV1"
COMPLIANCE_CHECKER_ID = contract_compliance.CHECKER_ID
ATTESTATION_SCHEMA_VERSION = "GuestAttestationV1"
ATTESTATION_LEVELS = ("config_record", "signed_runner_claim", "rooted_measurement")
DEFAULT_ALLOWED_ATTESTATION_LEVELS = ("config_record", "signed_runner_claim", "rooted_measurement")
SIGNING_PURPOSE = "verification"
SIGNING_ALGORITHM = "Ed25519"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
CONTEXT_SCHEMA_PATH = ROOT / "schemas/S1InputContextV1.schema.json"
STRATEGY_SCHEMA_PATH = ROOT / "schemas/StrategyArtifactV1.schema.json"
_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_CRITICAL_BEHAVIOUR_CHECKS = (
    "oracle_profile_scope_explicit",
    "inputs_independently_validated",
    "job_request_binding_recomputed",
    "guest_execution_completed",
    "guest_record_integrity",
    "guest_environment_attested",
    "guest_snapshots_independent",
    "guest_case_plan_recomputed",
    "guest_input_manifests_recomputed",
    "guest_attestation_structure_valid",
    "guest_attestation_hmac_valid",
    "guest_attestation_expected_environment_matches",
    "guest_attestation_freshness_valid",
    "guest_attestation_record_binding_matches",
    "guest_attestation_bindings_match_expected",
    "guest_attestation_backend_verified",
    "original_observations_integrity",
    "original_observations_structure",
    "candidate_observations_integrity",
    "candidate_observations_structure",
    "observations_cover_frozen_case_set_exactly_once",
    "observations_match_frozen_input_hashes",
    "candidate_cases_satisfy_exit_code_oracle",
)
_CANDIDATE_FAILURE_CHECK_PREFIX = "case:"
_CANDIDATE_FAILURE_CHECK_SUFFIXES = (
    ":candidate_no_timeout",
    ":candidate_no_signal",
    ":candidate_exit_code",
)
_PROOF_BINDING_FIELDS = (
    "context_sha256",
    "binary_sha256",
    "contract_sha256",
    "case_set_sha256",
    "strategy_sha256",
    "candidate_sha256",
)
_BEHAVIOUR_BINDING_FIELDS = _PROOF_BINDING_FIELDS + (
    "job_id",
    "intake_mode",
    "request_fingerprint",
    "original_sha256",
    "oracle_profile_id",
    "oracle_profile_version",
    "oracle_profile_sha256",
    "attestation_sha256",
    "attestation_level",
    "backend_id",
)
_S1_CONTEXT_REQUIRED = (
    "schema_version",
    "job_id",
    "intake_mode",
    "binary",
    "cases",
    "contract",
    "strategy",
    "execution",
    "provenance",
)
_BINDING_FIELDS = (
    "binary_sha256",
    "input_evidence_bundle_sha256",
    "contract_sha256",
    "contract_freeze_sha256",
    "requirements_draft_sha256",
    "verification_evidence_bundle_sha256",
    "case_set_sha256",
    "execution_case_set_sha256",
    "oracle_profile_sha256",
    "oracle_validation_record_sha256",
    "strategy_sha256",
    "candidate_sha256",
    "mitigation_artifact_sha256",
    "edit_manifest_sha256",
    "behaviour_proof_sha256",
    "compliance_proof_sha256",
    "backend_specific_proof_sha256",
    "capability_profile_sha256",
)


class TwoProofGateError(ValueError):
    """Fail-closed gate failure that must not be persisted as a verdict."""


class TwoProofGateInputError(TwoProofGateError):
    """The caller did not provide a well-formed frozen job/context."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA_RE.match(value))


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


_ORACLE_REASON_CODES = frozenset(
    {
        "oracle_valid",
        "oracle_invalid",
        "oracle_original_mismatch",
        "oracle_contradictory",
        "oracle_unsupported_check",
        "oracle_binding_mismatch",
        "oracle_validation_missing",
        "oracle_scope_insufficient",
        "input_integrity_failed",
        "infrastructure_failure",
    }
)


def _reason_codes(items: list[str]) -> list[str]:
    return _dedupe([code for code in items if code in osem.REASON_CODE_SET])


def _oracle_reason_codes(items: list[str]) -> list[str]:
    return _dedupe([code for code in items if code in _ORACLE_REASON_CODES])


def _schema_errors(doc: Any, schema_path: Path, label: str) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda error: list(error.path)
    )
    return [
        f"{label} at {'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in errors
    ]


def _read_optional_bytes(*sources: Any) -> tuple[bytes | None, str | None]:
    """Return (bytes, error) from bytes, path-like or None; first non-None wins."""
    for source in sources:
        if source is None:
            continue
        if isinstance(source, (bytes, bytearray)):
            return bytes(source), None
        try:
            path = Path(source)
            if not path.is_file():
                return None, f"file missing or not regular: {path}"
            return path.read_bytes(), None
        except (OSError, ValueError) as exc:
            return None, f"file unreadable: {exc}"
    return None, None


def _load_cas_artifact(root: Any, descriptor: Any, label: str) -> bytes:
    if not isinstance(descriptor, dict):
        raise ValueError(f"{label}: descriptor is not an object")
    sha = descriptor.get("sha256")
    ref = descriptor.get("artifact_ref")
    size = descriptor.get("size")
    if not _is_sha(sha):
        raise ValueError(f"{label}: sha256 is missing or malformed")
    if ref != ARTIFACT_PREFIX + sha:
        raise ValueError(f"{label}: artifact_ref does not bind its sha256")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ValueError(f"{label}: size is missing or invalid")
    if root is None:
        raise ValueError(f"{label}: artifact bytes and artifact_root are both missing")
    base = Path(root).resolve()
    current = base
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise ValueError(f"{label}: artifact path contains a symlink")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"{label}: artifact file is missing") from exc
    if resolved != base.joinpath("var", "artifacts", "sha256", sha):
        raise ValueError(f"{label}: artifact escapes the content-addressed store")
    if not resolved.is_file():
        raise ValueError(f"{label}: artifact is not a regular file")
    data = resolved.read_bytes()
    if len(data) != size:
        raise ValueError(f"{label}: actual size {len(data)} != declared size {size}")
    if _sha256(data) != sha:
        raise ValueError(f"{label}: actual SHA-256 != declared sha256")
    return data


def _parse_json_bytes(data: bytes, label: str) -> dict[str, Any]:
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{label}: JSON root must be an object")
    return doc


# ---------------------------------------------------------------------------
# Canonical verifier verdict record
# ---------------------------------------------------------------------------


def verifier_verdict_record_payload(record: dict[str, Any]) -> bytes:
    """Deterministic signing payload for one verifier verdict record."""
    return (VERDICT_RECORD_DOMAIN + "\n" + canonical_json(record)).encode("utf-8")


def verifier_verdict_record_sha256(record: dict[str, Any]) -> str:
    """SHA-256 domain hash of a canonical VerifierVerdictRecordV1."""
    return domain_sha256(VERDICT_RECORD_DOMAIN, record)


def _outcome_projection_sha256(outcome: dict[str, Any]) -> str:
    """Hash of the outcome projection with circular/shared fields normalised.

    `claim.verdict_record_sha256` is excluded because the record hash is
    computed from this projection; `bindings.verification_evidence_bundle_sha256`
    is excluded because the post-verification bundle is frozen after the
    verdict record and binds the record hash in the other direction.
    """
    projection = osem.canonical_clone(outcome)
    claim = projection.get("claim")
    if isinstance(claim, dict):
        claim["verdict_record_sha256"] = None
    bindings = projection.get("bindings")
    if isinstance(bindings, dict):
        bindings["verification_evidence_bundle_sha256"] = None
    return domain_sha256(OUTCOME_PROJECTION_DOMAIN, projection)


def build_verifier_verdict_record(
    outcome: dict[str, Any],
    *,
    verifier_id: str,
    verifier_version: str,
    guest_attestation_sha256: str | None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """Build the canonical record bound by `claim.verdict_record_sha256`."""
    claim = osem.canonical_clone(outcome["claim"])
    claim.pop("verdict_record_sha256", None)
    bindings = osem.canonical_clone(outcome["bindings"])
    bindings["verification_evidence_bundle_sha256"] = None
    record = {
        "schema_version": VERDICT_RECORD_SCHEMA_VERSION,
        "record_kind": "verifier_verdict",
        "gate": GATE_ID,
        "verifier": {
            "verifier_id": verifier_id,
            "verifier_version": verifier_version,
        },
        "job": osem.canonical_clone(outcome["job"]),
        "artifact_kind": outcome["artifact_kind"],
        "outcome_projection_sha256": _outcome_projection_sha256(outcome),
        "bindings": bindings,
        "verification": osem.canonical_clone(outcome["verification"]),
        "claim": claim,
        "guest_attestation_sha256": guest_attestation_sha256,
        "oracle_validation_record_sha256": outcome["bindings"].get(
            "oracle_validation_record_sha256"
        ),
        "issued_at": issued_at,
    }
    return record


def validate_verifier_verdict_record(
    record: Any,
    outcome: dict[str, Any] | None = None,
) -> list[str]:
    """Tightly validate one VerifierVerdictRecordV1 (and optional outcome)."""
    errors: list[str] = []
    if not isinstance(record, dict):
        return ["verdict_record_not_object"]
    if record.get("schema_version") != VERDICT_RECORD_SCHEMA_VERSION:
        errors.append("verdict_record_schema_version_invalid")
    if record.get("record_kind") != "verifier_verdict":
        errors.append("verdict_record_kind_invalid")
    if record.get("gate") != GATE_ID:
        errors.append("verdict_record_gate_invalid")
    verifier = record.get("verifier")
    if not isinstance(verifier, dict) or not all(
        isinstance(verifier.get(key), str) and verifier.get(key)
        for key in ("verifier_id", "verifier_version")
    ):
        errors.append("verdict_record_verifier_identity_invalid")
    if record.get("artifact_kind") != "binary_repair":
        errors.append("verdict_record_artifact_kind_invalid")
    if not _is_sha(record.get("outcome_projection_sha256")):
        errors.append("verdict_record_outcome_projection_hash_missing")
    bindings = record.get("bindings")
    if not isinstance(bindings, dict):
        errors.append("verdict_record_bindings_missing")
    else:
        for field in _BINDING_FIELDS:
            if field not in bindings:
                errors.append(f"verdict_record_binding_missing:{field}")
        if bindings.get("verification_evidence_bundle_sha256") is not None:
            errors.append("verdict_record_must_not_bind_post_verdict_bundle")
    claim = record.get("claim")
    if not isinstance(claim, dict):
        errors.append("verdict_record_claim_missing")
    else:
        if "verdict_record_sha256" in claim:
            errors.append("verdict_record_claim_must_not_embed_self_hash")
        if claim.get("writer") != "verify":
            errors.append("verdict_record_claim_writer_not_verify")
        if claim.get("signed_by_verify") is not True:
            errors.append("verdict_record_claim_not_signed_by_verify")
        if claim.get("status") not in (
            "verified",
            "rejected",
            "unverified",
            "unsupported",
            "not_run",
            "uncertain",
            "budget_exhausted",
            "needs_requirements",
        ):
            errors.append("verdict_record_claim_status_invalid")
    if not isinstance(record.get("verification"), dict):
        errors.append("verdict_record_verification_missing")
    if not isinstance(record.get("job"), dict):
        errors.append("verdict_record_job_missing")
    if record.get("guest_attestation_sha256") is not None and not _is_sha(
        record.get("guest_attestation_sha256")
    ):
        errors.append("verdict_record_attestation_hash_invalid")
    if record.get("oracle_validation_record_sha256") is not None and not _is_sha(
        record.get("oracle_validation_record_sha256")
    ):
        errors.append("verdict_record_oracle_record_hash_invalid")
    if record.get("issued_at") is not None and not isinstance(record.get("issued_at"), str):
        errors.append("verdict_record_issued_at_invalid")
    if outcome is None:
        return _dedupe(errors)
    if not isinstance(outcome, dict):
        return _dedupe(errors + ["outcome_not_object"])
    outcome_claim = outcome.get("claim")
    outcome_bindings = outcome.get("bindings")
    if not isinstance(outcome_claim, dict) or not isinstance(outcome_bindings, dict):
        return _dedupe(errors + ["outcome_domains_missing"])
    record_sha = verifier_verdict_record_sha256(record) if isinstance(record, dict) else None
    if outcome_claim.get("verdict_record_sha256") != record_sha:
        errors.append("verdict_record_hash_mismatch_with_claim")
    expected_claim = osem.canonical_clone(outcome_claim)
    expected_claim.pop("verdict_record_sha256", None)
    if claim != expected_claim:
        errors.append("verdict_record_claim_mismatch_with_outcome")
    expected_bindings = osem.canonical_clone(outcome_bindings)
    expected_bindings["verification_evidence_bundle_sha256"] = None
    if bindings != expected_bindings:
        errors.append("verdict_record_bindings_mismatch_with_outcome")
    if record.get("verification") != outcome.get("verification"):
        errors.append("verdict_record_verification_mismatch_with_outcome")
    if record.get("job") != outcome.get("job"):
        errors.append("verdict_record_job_mismatch_with_outcome")
    if record.get("artifact_kind") != outcome.get("artifact_kind"):
        errors.append("verdict_record_artifact_kind_mismatch_with_outcome")
    if record.get("outcome_projection_sha256") != _outcome_projection_sha256(outcome):
        errors.append("verdict_record_outcome_projection_mismatch")
    if record.get("oracle_validation_record_sha256") != outcome_bindings.get(
        "oracle_validation_record_sha256"
    ):
        errors.append("verdict_record_oracle_hash_mismatch_with_outcome")
    return _dedupe(errors)


def _validate_signature_metadata(
    signature: Any,
    *,
    record_sha256: str | None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(signature, dict):
        return ["signature_not_object"]
    for field in ("signer", "key_id"):
        if not isinstance(signature.get(field), str) or not signature.get(field):
            errors.append(f"signature_{field}_missing")
    if signature.get("signing_purpose") != SIGNING_PURPOSE:
        errors.append("signature_purpose_not_verification")
    if signature.get("algorithm") != SIGNING_ALGORITHM:
        errors.append("signature_algorithm_not_ed25519")
    if not _is_sha(signature.get("signature_sha256")):
        errors.append("signature_sha256_invalid")
    if signature.get("signed_record_sha256") != record_sha256:
        errors.append("signature_signed_record_sha256_mismatch")
    return errors


def validate_two_proof_outcome(
    outcome: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
    verdict_record: dict[str, Any] | None = None,
    signature: dict[str, Any] | None = None,
    signature_verifier: Callable[..., Any] | None = None,
    allow_jobs_aggregation: bool = False,
    require_signature: bool = False,
) -> list[str]:
    """Validate a persisted OutcomeV2 claim independently of the gate result.

    With the default `allow_jobs_aggregation=False`, every final claim must be
    verifier-written/signed with a matching canonical VerifierVerdictRecordV1;
    Jobs/GUI aggregation can never produce or upgrade a verified claim.
    """
    errors = osem.validate_outcome_semantics(outcome)
    if context is not None:
        errors.extend(osem.validate_outcome_against_context(outcome, context))
    if not isinstance(outcome, dict):
        return _dedupe(errors)
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    status = claim.get("status")
    writer = claim.get("writer")
    verdict_sha = claim.get("verdict_record_sha256")
    if status == "verified":
        if writer != "verify":
            errors.append("verified_requires_verify_writer")
        if claim.get("signed_by_verify") is not True:
            errors.append("verified_requires_signed_by_verify")
        if not _is_sha(verdict_sha):
            errors.append("verified_requires_verdict_record_sha256")
        if verdict_record is None:
            errors.append("verified_requires_verdict_record")
        else:
            errors.extend(validate_verifier_verdict_record(verdict_record, outcome))
    elif not allow_jobs_aggregation:
        if writer != "verify":
            errors.append("claim_writer_not_verify")
        if claim.get("signed_by_verify") is not True:
            errors.append("claim_not_signed_by_verify")
        if not _is_sha(verdict_sha):
            errors.append("verdict_record_missing")
        if verdict_record is None:
            errors.append("verdict_record_missing")
        else:
            errors.extend(validate_verifier_verdict_record(verdict_record, outcome))
    else:
        if writer == "verify":
            if claim.get("signed_by_verify") is not True or not _is_sha(verdict_sha):
                errors.append("verify_writer_requires_signature_and_verdict_hash")
            if verdict_record is None:
                errors.append("verdict_record_missing")
            else:
                errors.extend(validate_verifier_verdict_record(verdict_record, outcome))
        elif writer == "jobs":
            if claim.get("signed_by_verify") is not False:
                errors.append("jobs_writer_cannot_be_signed")
            if verdict_sha is not None:
                errors.append("jobs_writer_cannot_carry_verdict_hash")
            if status == "verified":
                errors.append("jobs_cannot_write_verified_claim")
        else:
            errors.append("claim_writer_invalid")
    mapped_from = outcome.get("mapped_from")
    if isinstance(mapped_from, dict) and mapped_from.get("source_schema") == "VerdictV1":
        if status == "verified" or claim.get("verification_label") is not None:
            errors.append("legacy_verdict_cannot_map_to_generic_verified")
    if signature is not None:
        errors.extend(_validate_signature_metadata(signature, record_sha256=verdict_sha))
        if signature_verifier is not None and isinstance(verdict_record, dict):
            try:
                payload = verifier_verdict_record_payload(verdict_record)
                result = signature_verifier(payload, signature)
                if isinstance(result, dict):
                    valid = result.get("valid") is True
                else:
                    valid = result is True
                if not valid:
                    errors.append("verification_signature_invalid")
            except Exception as exc:  # noqa: BLE001 - fail closed
                errors.append(f"verification_signature_verifier_failed:{type(exc).__name__}")
    elif require_signature:
        errors.append("verification_signature_missing")
    return _dedupe(errors)


def map_legacy_verdict_to_outcome_v2(
    verdict: dict[str, Any],
    *,
    job_id: str,
    request_fingerprint: str | None = None,
    lifecycle_state: str | None = None,
) -> dict[str, Any]:
    """Explicit legacy VerdictV1 -> OutcomeV2 mapping; never yields verified."""
    outcome = osem.map_legacy_verdict_v1_to_outcome_v2(
        verdict,
        job_id=job_id,
        request_fingerprint=request_fingerprint,
        lifecycle_state=lifecycle_state,
    )
    errors = osem.validate_outcome_semantics(outcome)
    if errors:
        raise TwoProofGateError("legacy mapping produced invalid outcome: " + "; ".join(errors))
    if outcome.get("claim", {}).get("status") == "verified":
        raise TwoProofGateError("legacy verdict must never map to a verified claim")
    return outcome


# ---------------------------------------------------------------------------
# Attestation interface
# ---------------------------------------------------------------------------


def guest_attestation_sha256(attestation: dict[str, Any]) -> str:
    """Canonical SHA-256 of a GuestAttestationV1 record."""
    return _sha256(canonical_json(attestation).encode("utf-8"))


def resolve_production_attestation_validator(
    *,
    key: bytes | str | None = None,
    expected_key_id: str | None = None,
    require_authentication: bool = True,
) -> Callable[..., dict[str, Any]] | None:
    """Resolve the shared verify-side production attestation validator.

    Uses `pipeline.verify.attestation` (the same real
    `guest.attestation.validate_attestation` primitives, HMAC key policy and
    pinned-environment/freshness checks as `pipeline.verify.behaviour`).  It
    returns None only when the `guest.attestation` module is unavailable;
    otherwise the returned validator fails closed when the trusted key or
    attestation is missing/invalid (#282).
    """
    from pipeline.verify import attestation as verify_attestation  # noqa: PLC0415

    return verify_attestation.make_gate_attestation_validator(
        key=key,
        expected_key_id=expected_key_id,
        require_authentication=require_authentication,
    )


def _parse_iso_z(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _ISO_Z_RE.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def _structural_attestation_errors(
    attestation: Any,
    *,
    expected_bindings: dict[str, Any],
    expected_environment: dict[str, Any] | None,
    now: datetime,
    max_age_seconds: int,
    allowed_levels: tuple[str, ...],
) -> list[str]:
    errors: list[str] = []
    if not isinstance(attestation, dict):
        return ["attestation_not_object"]
    if attestation.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        errors.append("attestation_schema_version_invalid")
    level = attestation.get("attestation_level")
    if level not in ATTESTATION_LEVELS:
        errors.append("attestation_level_invalid")
    elif level not in allowed_levels:
        errors.append("attestation_level_not_accepted")
    if not isinstance(attestation.get("trust_root"), str) or not attestation.get("trust_root"):
        errors.append("attestation_trust_root_missing")
    created_raw = attestation.get("created_at", attestation.get("issued_at"))
    created = _parse_iso_z(created_raw)
    if created is None:
        errors.append("attestation_created_at_invalid")
    else:
        if created > now:
            errors.append("attestation_issued_in_future")
        if (now - created).total_seconds() > max_age_seconds:
            errors.append("attestation_stale")
    expires = attestation.get("expires_at")
    if expires is not None:
        expires_dt = _parse_iso_z(expires)
        if expires_dt is None:
            errors.append("attestation_expires_at_invalid")
        elif expires_dt <= now:
            errors.append("attestation_stale")
    environment = attestation.get("environment")
    backend = attestation.get("guest_backend")
    if not isinstance(environment, dict):
        errors.append("attestation_environment_missing")
    else:
        for field in ("image_digest", "kernel", "runtime", "runner_version"):
            if not isinstance(environment.get(field), str) or not environment.get(field):
                errors.append(f"attestation_environment_{field}_missing")
        if environment.get("network_disabled") is not True:
            errors.append("attestation_network_not_disabled")
        if environment.get("credentials_isolated") is not True:
            errors.append("attestation_credentials_not_isolated")
        if environment.get("host_mounts") is not False:
            errors.append("attestation_host_mounts_present_or_unknown")
        if environment.get("process_isolation") != "cgroup_v2":
            errors.append("attestation_process_isolation_invalid")
        if "fresh_snapshot" in environment and environment.get("fresh_snapshot") is not True:
            errors.append("attestation_fresh_snapshot_false")
        if isinstance(backend, dict):
            for field in ("image_digest", "kernel", "runtime", "runner_version"):
                if backend.get(field) != environment.get(field):
                    errors.append(f"attestation_environment_backend_mismatch:{field}")
        if not isinstance(expected_environment, dict):
            errors.append("expected_guest_environment_missing")
        else:
            for field in ("image_digest", "kernel", "runtime", "runner_version"):
                if expected_environment.get(field) != environment.get(field):
                    errors.append(f"attestation_environment_mismatch:{field}")
    sessions = attestation.get("sessions")
    if not isinstance(sessions, dict):
        errors.append("attestation_sessions_missing")
    else:
        snapshot_ids: list[str] = []
        for side in ("original", "candidate"):
            session = sessions.get(side)
            if not isinstance(session, dict):
                errors.append(f"attestation_session_missing:{side}")
                continue
            snapshot_id = session.get("snapshot_id")
            if not isinstance(snapshot_id, str) or not snapshot_id:
                errors.append(f"attestation_snapshot_id_missing:{side}")
            else:
                snapshot_ids.append(snapshot_id)
            teardown = session.get("teardown")
            if not isinstance(teardown, dict) or teardown.get("confirmed") is not True:
                errors.append(f"attestation_teardown_unconfirmed:{side}")
        if len(snapshot_ids) == 2 and snapshot_ids[0] == snapshot_ids[1]:
            errors.append("attestation_snapshot_reused")
    bindings = attestation.get("bindings")
    if not isinstance(bindings, dict):
        errors.append("attestation_bindings_missing")
    else:
        required = (
            "context_sha256",
            "binary_sha256",
            "candidate_sha256",
            "environment_sha256",
            "case_plan_sha256",
            "runner_script_sha256",
            "input_manifest_sha256",
        )
        for field in required:
            if bindings.get(field) != expected_bindings.get(field):
                errors.append(f"attestation_binding_mismatch:{field}")
        if bindings.get("observations_sha256") != {
            "original": expected_bindings.get("original_observations_sha256"),
            "candidate": expected_bindings.get("candidate_observations_sha256"),
        }:
            errors.append("attestation_binding_mismatch:observations_sha256")
        for field in (
            "guest_record_sha256",
            "behaviour_proof_sha256",
            "job_id",
            "contract_sha256",
            "case_set_sha256",
            "strategy_sha256",
        ):
            if field in bindings and bindings.get(field) != expected_bindings.get(field):
                errors.append(f"attestation_binding_mismatch:{field}")
    return _dedupe(errors)


def _evaluate_attestation(
    *,
    attestation: Any,
    expected_bindings: dict[str, Any],
    expected_environment: dict[str, Any] | None,
    validator: Callable[..., Any] | None,
    now: datetime,
    max_age_seconds: int,
    allowed_levels: tuple[str, ...],
    checks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return {trusted, sha256, level, errors} without trusting self-reports."""
    if attestation is None:
        _check(checks, "guest_attestation_present", False, "attestation record missing")
        return {
            "trusted": False,
            "sha256": None,
            "level": None,
            "errors": ["guest_attestation_untrusted"],
        }
    if not isinstance(attestation, dict):
        _check(checks, "guest_attestation_structure_valid", False, "attestation not object")
        return {
            "trusted": False,
            "sha256": None,
            "level": None,
            "errors": ["guest_attestation_untrusted"],
        }
    structural_errors = _structural_attestation_errors(
        attestation,
        expected_bindings=expected_bindings,
        expected_environment=expected_environment,
        now=now,
        max_age_seconds=max_age_seconds,
        allowed_levels=allowed_levels,
    )
    _check(
        checks,
        "guest_attestation_structure_valid",
        not structural_errors,
        structural_errors[:6] if structural_errors else "structure/bindings/freshness",
    )
    sha = guest_attestation_sha256(attestation)
    _check(checks, "guest_attestation_binding_consistent", not structural_errors, sha[:16])
    if structural_errors:
        return {
            "trusted": False,
            "sha256": sha,
            "level": attestation.get("attestation_level"),
            "errors": ["guest_attestation_untrusted"],
        }
    if validator is None:
        _check(
            checks,
            "guest_attestation_validator_trusted",
            False,
            "no attestation validator configured",
        )
        return {
            "trusted": False,
            "sha256": sha,
            "level": attestation.get("attestation_level"),
            "errors": ["guest_attestation_untrusted"],
        }
    try:
        verdict = validator(
            attestation,
            bindings=expected_bindings,
            expected=expected_environment or {},
        )
    except Exception as exc:  # noqa: BLE001 - fail closed
        _check(
            checks,
            "guest_attestation_validator_trusted",
            False,
            f"validator failed: {type(exc).__name__}: {exc}"[:160],
        )
        return {
            "trusted": False,
            "sha256": sha,
            "level": attestation.get("attestation_level"),
            "errors": ["guest_attestation_untrusted"],
        }
    if not isinstance(verdict, dict):
        _check(
            checks,
            "guest_attestation_validator_trusted",
            False,
            "validator result is not an object",
        )
        return {
            "trusted": False,
            "sha256": sha,
            "level": attestation.get("attestation_level"),
            "errors": ["guest_attestation_untrusted"],
        }
    trusted = verdict.get("trusted") is True
    level = verdict.get("attestation_level", attestation.get("attestation_level"))
    if level != attestation.get("attestation_level") or level not in allowed_levels:
        trusted = False
    if verdict.get("attestation_sha256") is not None and (verdict.get("attestation_sha256") != sha):
        trusted = False
    if verdict.get("reason_codes"):
        trusted = False
    _check(
        checks,
        "guest_attestation_validator_trusted",
        trusted,
        verdict.get("errors") or verdict.get("reason_codes") or "trusted",
    )
    if not trusted:
        return {
            "trusted": False,
            "sha256": sha,
            "level": level,
            "errors": ["guest_attestation_untrusted"],
        }
    return {"trusted": True, "sha256": sha, "level": level, "errors": []}


# ---------------------------------------------------------------------------
# Proof record validation
# ---------------------------------------------------------------------------


def _proof_binding_errors(
    record: dict[str, Any],
    *,
    expected: dict[str, Any],
    fields: tuple[str, ...] = _PROOF_BINDING_FIELDS,
) -> list[str]:
    bindings = record.get("bindings")
    if not isinstance(bindings, dict):
        return ["bindings_missing"]
    errors: list[str] = []
    for field in fields:
        if bindings.get(field) != expected.get(field):
            errors.append(field)
    return errors


def _checked_failure_ids(checks: Any) -> set[str]:
    if not isinstance(checks, list):
        return set()
    return {
        item.get("id") for item in checks if isinstance(item, dict) and item.get("passed") is False
    }


def _evaluate_behaviour_proof(
    *,
    proof_bytes: bytes | None,
    proof_error: str | None,
    context: dict[str, Any],
    expected: dict[str, Any],
    candidate_expectations: dict[str, int],
    case_ids: list[str],
    oracle_valid: bool,
    checks: list[dict[str, Any]],
    attestation: dict[str, Any] | None,
) -> dict[str, Any]:
    """Independently validate one BehaviourProofV1 record."""
    if proof_bytes is None:
        _check(checks, "behaviour_proof_present", False, proof_error or "missing")
        return {
            "status": "not_run",
            "hash": None,
            "reasons": ["behaviour_missing"],
            "binding_error": False,
            "guest_failure": False,
            "trusted_failure": False,
            "record": None,
        }
    proof_sha = _sha256(proof_bytes)
    try:
        record = _parse_json_bytes(proof_bytes, "behaviour proof")
    except ValueError as exc:
        _check(checks, "behaviour_proof_structure_valid", False, str(exc)[:160])
        return {
            "status": "uncertain",
            "hash": proof_sha,
            "reasons": ["proof_binding_mismatch"],
            "binding_error": True,
            "guest_failure": False,
            "trusted_failure": False,
            "record": None,
        }
    structural: list[str] = []
    if record.get("schema_version") != BEHAVIOUR_PROOF_SCHEMA_VERSION:
        structural.append("schema_version")
    if record.get("checker") != BEHAVIOUR_CHECKER_ID:
        structural.append("checker")
    status = record.get("status")
    if status not in ("passed", "failed", "not_run"):
        structural.append("status")
    binding_errors = _proof_binding_errors(
        record, expected=expected, fields=_BEHAVIOUR_BINDING_FIELDS
    )
    if binding_errors:
        structural.extend(f"binding:{field}" for field in binding_errors)
    scope_errors: list[str] = []
    scope = record.get("scope")
    if not isinstance(scope, dict):
        scope_errors.append("scope_missing")
    else:
        expected_profile = {
            "oracle_profile_id": expected.get("oracle_profile_id"),
            "oracle_profile_version": expected.get("oracle_profile_version"),
            "oracle_profile_sha256": expected.get("oracle_profile_sha256"),
        }
        for field, value in expected_profile.items():
            if scope.get(field) != value:
                scope_errors.append(f"scope_{field}_mismatch")
        required_expected = expected.get("oracle_required_checks")
        not_checked_expected = expected.get("oracle_not_checked")
        if required_expected is not None and list(scope.get("required_checks") or []) != (
            list(required_expected)
        ):
            scope_errors.append("scope_required_checks_mismatch")
        if not_checked_expected is not None and list(scope.get("not_checked") or []) != (
            list(not_checked_expected)
        ):
            scope_errors.append("scope_not_checked_mismatch")
        for field, wanted in (
            ("oracle", "candidate_exit_code_only"),
            ("checks_candidate_exit_code", True),
            ("rejects_candidate_timeout", True),
            ("rejects_candidate_signal", True),
            ("checks_candidate_stdout", False),
            ("checks_candidate_stderr", False),
            ("stdout_stderr_recorded_only", True),
            ("general_equivalence", False),
        ):
            if scope.get(field) != wanted:
                scope_errors.append(f"scope_{field}_invalid")
        att_scope = scope.get("attestation")
        if status in ("passed", "failed"):
            if not (
                isinstance(att_scope, dict)
                and att_scope.get("required") is True
                and att_scope.get("verified") is True
            ):
                scope_errors.append("scope_attestation_not_verified")
            elif att_scope.get("attestation_sha256") != expected.get(
                "attestation_sha256"
            ) or att_scope.get("attestation_level") != expected.get("attestation_level"):
                scope_errors.append("scope_attestation_binding_mismatch")
    if scope_errors:
        structural.extend(scope_errors)
    proof_checks = record.get("checks")
    failed_ids = _checked_failure_ids(proof_checks)
    declared_failed = record.get("failed")
    failed_consistent = isinstance(declared_failed, list) and sorted(
        str(item) for item in declared_failed
    ) == sorted(failed_ids)
    if not failed_consistent:
        structural.append("failed_list_inconsistent")
    check_ids = (
        {item.get("id") for item in proof_checks or [] if isinstance(item, dict)}
        if isinstance(proof_checks, list)
        else set()
    )
    if status == "passed" and not _CRITICAL_BEHAVIOUR_CHECKS_SET <= check_ids:
        structural.append("missing_critical_checks")
    if status == "failed" and not failed_ids:
        structural.append("failed_without_failed_check")
    case_results = record.get("case_results")
    case_mismatch = False
    if status in ("passed", "failed") and isinstance(case_results, list):
        by_id = {}
        for item in case_results:
            if isinstance(item, dict) and isinstance(item.get("case_id"), str):
                by_id[item["case_id"]] = item
        if set(by_id) == set(case_ids) and len(by_id) == len(case_ids):
            for case_id in case_ids:
                item = by_id[case_id]
                expected_exit = candidate_expectations.get(case_id)
                if item.get("expected_exit_code") != expected_exit:
                    case_mismatch = True
                if status == "passed":
                    if item.get("candidate_timed_out") is not False:
                        case_mismatch = True
                    if item.get("candidate_signal") is not None:
                        case_mismatch = True
                    if item.get("candidate_exit_code") != expected_exit:
                        case_mismatch = True
                    if item.get("passed") is not True:
                        case_mismatch = True
            if case_mismatch:
                structural.append("case_results_contradict_passed_status")
            if status == "failed" and all(
                by_id[case_id].get("passed") is True for case_id in case_ids
            ):
                structural.append("failed_status_contradicts_case_results")
        else:
            structural.append("case_results_coverage_mismatch")
    elif status == "passed":
        structural.append("case_results_missing")
    _check(
        checks,
        "behaviour_proof_structure_valid",
        not structural,
        structural[:6] if structural else "structure/bindings/case-results",
    )
    if structural:
        return {
            "status": "uncertain",
            "hash": proof_sha,
            "reasons": ["proof_binding_mismatch"],
            "binding_error": True,
            "guest_failure": False,
            "trusted_failure": False,
            "record": record,
        }
    if status == "not_run":
        reasons_raw = (
            [r for r in (record.get("reasons") or []) if isinstance(r, str)]
            if isinstance(record.get("reasons"), list)
            else []
        )
        if any("unsupported_expectation" in r for r in reasons_raw):
            return {
                "status": "unsupported",
                "hash": None,
                "reasons": ["behaviour_unsupported"],
                "binding_error": False,
                "guest_failure": False,
                "trusted_failure": False,
                "record": record,
            }
        mapped: list[str] = []
        guest_failure = False
        if any("attestation" in r or "isolation" in r for r in reasons_raw):
            mapped.append("guest_attestation_untrusted")
            guest_failure = True
        if any(
            token in r
            for r in reasons_raw
            for token in ("guest_error", "cleanup", "guest_record", "snapshot")
        ):
            mapped.append(
                "infrastructure_failure"
                if any("guest_error" in r or "cleanup" in r for r in reasons_raw)
                else "guest_unavailable"
            )
            guest_failure = True
        if any("guest_backend_unavailable" in r for r in reasons_raw):
            mapped.append("guest_unavailable")
            guest_failure = True
        if any("input_invalid" in r or "input_missing" in r for r in reasons_raw):
            mapped.append("input_integrity_failed")
        if not mapped:
            mapped = ["behaviour_missing"]
        return {
            "status": "not_run",
            "hash": None,
            "reasons": list(dict.fromkeys(mapped)),
            "binding_error": False,
            "guest_failure": guest_failure,
            "trusted_failure": False,
            "record": record,
        }
    # Passed/failed: behaviour evidence is only trusted with a trusted attestation.
    att = attestation or {"trusted": False, "sha256": None, "level": None, "errors": []}
    if not att.get("trusted"):
        _check(
            checks,
            "behaviour_proof_attestation_trusted",
            False,
            att.get("errors") or ["guest_attestation_untrusted"],
        )
        return {
            "status": "uncertain",
            "hash": None,
            "reasons": ["guest_attestation_untrusted"],
            "binding_error": False,
            "guest_failure": True,
            "trusted_failure": False,
            "record": record,
        }
    _check(checks, "behaviour_proof_attestation_trusted", True, str(att.get("sha256", ""))[:16])
    if not oracle_valid:
        return {
            "status": "uncertain",
            "hash": proof_sha,
            "reasons": ["oracle_validation_missing"],
            "binding_error": False,
            "guest_failure": False,
            "trusted_failure": False,
            "record": record,
        }
    if status == "passed":
        return {
            "status": "passed",
            "hash": proof_sha,
            "reasons": [],
            "binding_error": False,
            "guest_failure": False,
            "trusted_failure": False,
            "record": record,
        }
    # Determine whether a failed proof is candidate evidence or infra/guest failure.
    prereq_ok = all(
        check_id in check_ids and check_id not in failed_ids
        for check_id in _CRITICAL_BEHAVIOUR_CHECKS
        if check_id != "candidate_cases_satisfy_exit_code_oracle"
    )
    candidate_only_failure = False
    if prereq_ok and failed_ids:
        candidate_only_failure = all(
            (check_id == "candidate_cases_satisfy_exit_code_oracle")
            or (
                isinstance(check_id, str)
                and check_id.startswith(_CANDIDATE_FAILURE_CHECK_PREFIX)
                and check_id.endswith(_CANDIDATE_FAILURE_CHECK_SUFFIXES)
            )
            for check_id in failed_ids
        )
    if candidate_only_failure:
        return {
            "status": "failed",
            "hash": proof_sha,
            "reasons": ["behaviour_failed"],
            "binding_error": False,
            "guest_failure": False,
            "trusted_failure": True,
            "record": record,
        }
    _check(checks, "behaviour_proof_failure_is_candidate_evidence", False, sorted(failed_ids)[:4])
    guest_checks = ("guest_execution_completed", "guest_record_integrity")
    reason = (
        "guest_unavailable"
        if any(check_id in failed_ids for check_id in guest_checks)
        else "infrastructure_failure"
    )
    return {
        "status": "uncertain",
        "hash": proof_sha,
        "reasons": [reason],
        "binding_error": False,
        "guest_failure": True,
        "trusted_failure": False,
        "record": record,
    }


def _evaluate_compliance_proof(
    *,
    record_bytes: bytes | None,
    record_error: str | None,
    context: dict[str, Any],
    expected: dict[str, Any],
    candidate_path: Path | None,
    manifest_path: Path | None,
    binary_bytes: bytes | None,
    contract_bytes: bytes | None,
    candidate_bytes: bytes | None,
    manifest_bytes: bytes | None,
    checks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Independently re-run compliance and cross-check the supplied record."""
    if record_bytes is None:
        _check(checks, "compliance_record_present", False, record_error or "missing")
        return {
            "status": "not_run",
            "hash": None,
            "reasons": ["compliance_missing"],
            "binding_error": False,
            "trusted_failure": False,
            "record": None,
        }
    record_sha = _sha256(record_bytes)
    try:
        record = _parse_json_bytes(record_bytes, "compliance record")
    except ValueError as exc:
        _check(checks, "compliance_record_structure_valid", False, str(exc)[:160])
        return {
            "status": "uncertain",
            "hash": record_sha,
            "reasons": ["proof_binding_mismatch"],
            "binding_error": True,
            "trusted_failure": False,
            "record": None,
        }
    structural: list[str] = []
    if record.get("schema_version") != COMPLIANCE_RECORD_SCHEMA_VERSION:
        structural.append("schema_version")
    if record.get("checker") != COMPLIANCE_CHECKER_ID:
        structural.append("checker")
    status = record.get("status")
    if status not in ("passed", "failed", "unsupported", "not_run"):
        structural.append("status")
    if not isinstance(record.get("compliant"), bool):
        structural.append("compliant_flag_missing")
    binding_errors = _proof_binding_errors(record, expected=expected)
    if binding_errors:
        structural.extend(f"binding:{field}" for field in binding_errors)
    record_bindings = record.get("bindings")
    if isinstance(record_bindings, dict) and expected.get("manifest_sha256") is not None:
        if record_bindings.get("manifest_sha256") != expected.get("manifest_sha256"):
            structural.append("binding:manifest_sha256")
    record_checks = record.get("checks")
    failed_ids = _checked_failure_ids(record_checks)
    declared_failed = record.get("failed")
    if not (
        isinstance(declared_failed, list)
        and sorted(str(item) for item in declared_failed) == sorted(failed_ids)
    ):
        structural.append("failed_list_inconsistent")
    if status == "passed" and (record.get("compliant") is not True or failed_ids):
        structural.append("passed_with_failed_checks")
    if status == "failed" and (record.get("compliant") is not False or not failed_ids):
        structural.append("failed_status_inconsistent")
    recomputed: dict[str, Any] | None = None
    recompute_error = ""
    recomputed_matches = False
    if (
        candidate_bytes is not None
        and manifest_bytes is not None
        and binary_bytes is not None
        and contract_bytes is not None
    ):
        try:
            import tempfile

            with tempfile.TemporaryDirectory(prefix="bdre-gate-compliance-") as tmp:
                tmp_root = Path(tmp)
                store = tmp_root / "var" / "artifacts" / "sha256"
                store.mkdir(parents=True)
                binary_sha = _sha256(binary_bytes)
                contract_sha = _sha256(contract_bytes)
                (store / binary_sha).write_bytes(binary_bytes)
                (store / contract_sha).write_bytes(contract_bytes)
                cand_file = tmp_root / "candidate.elf"
                man_file = tmp_root / "manifest.json"
                cand_file.write_bytes(candidate_bytes)
                man_file.write_bytes(manifest_bytes)
                recomputed = contract_compliance.check_candidate(
                    context=context,
                    candidate_path=cand_file,
                    manifest_path=man_file,
                    artifact_root=tmp_root,
                )
            recomputed_matches = canonical_json(recomputed) == canonical_json(record)
        except Exception as exc:  # noqa: BLE001
            recompute_error = f"{type(exc).__name__}: {exc}"[:160]
    else:
        recompute_error = "candidate/manifest/original/contract bytes unavailable"
    _check(
        checks,
        "compliance_record_structure_valid",
        not structural,
        structural[:6] if structural else "structure/bindings",
    )
    if structural:
        return {
            "status": "uncertain",
            "hash": record_sha,
            "reasons": ["proof_binding_mismatch"],
            "binding_error": True,
            "trusted_failure": False,
            "record": record,
        }
    _check(
        checks,
        "compliance_recomputed_from_artifacts",
        recomputed is not None and not recompute_error,
        recompute_error or (recomputed or {}).get("status", ""),
    )
    _check(
        checks,
        "compliance_record_matches_recomputation",
        recomputed_matches,
        "exact canonical record match",
    )
    if recomputed is None or not recomputed_matches:
        return {
            "status": "uncertain",
            "hash": record_sha,
            "reasons": [
                "proof_forgery_suspected" if recomputed is not None else "proof_binding_mismatch"
            ],
            "binding_error": True,
            "trusted_failure": False,
            "record": record,
        }
    recomputed_status = recomputed.get("status")
    if recomputed_status == "passed":
        return {
            "status": "passed",
            "hash": record_sha,
            "reasons": [],
            "binding_error": False,
            "trusted_failure": False,
            "record": record,
        }
    if recomputed_status == "failed":
        return {
            "status": "failed",
            "hash": record_sha,
            "reasons": ["compliance_failed"],
            "binding_error": False,
            "trusted_failure": True,
            "record": record,
        }
    if recomputed_status == "unsupported":
        return {
            "status": "unsupported",
            "hash": record_sha,
            "reasons": ["compliance_unsupported"],
            "binding_error": False,
            "trusted_failure": False,
            "record": record,
        }
    return {
        "status": "not_run",
        "hash": None,
        "reasons": ["compliance_missing"],
        "binding_error": False,
        "trusted_failure": False,
        "record": record,
    }


_CRITICAL_BEHAVIOUR_CHECKS_SET = frozenset(_CRITICAL_BEHAVIOUR_CHECKS)


# ---------------------------------------------------------------------------
# Outcome construction
# ---------------------------------------------------------------------------


def _base_bindings() -> dict[str, Any]:
    return {field: None for field in _BINDING_FIELDS}


def _empty_proofs() -> dict[str, dict[str, Any]]:
    return {
        "behaviour": {"required": True, "status": "not_run"},
        "compliance": {"required": True, "status": "not_run"},
        "backend_specific": {"required": False, "status": "not_run"},
    }


def _build_outcome(
    *,
    job_id: str,
    intake_mode: str,
    request_fingerprint: str | None,
    job_status: str,
    lifecycle_state: str,
    bindings: dict[str, Any],
    claim_status: str,
    claim_reasons: list[str],
    verification: dict[str, Any],
    proofs: dict[str, dict[str, Any]],
    finding_status: str | None = None,
    repair_status: str | None = None,
    verified_scope: dict[str, Any] | None = None,
    label: str | None = None,
) -> dict[str, Any]:
    if finding_status is None:
        if claim_status in ("verified", "rejected"):
            finding_status = "confirmed"
        elif claim_status == "needs_requirements":
            finding_status = "needs_requirements"
        elif claim_status == "unsupported":
            finding_status = "unsupported"
        else:
            finding_status = "hypothesis"
    if repair_status is None:
        if claim_status == "budget_exhausted":
            repair_status = "exhausted"
        elif claim_status in ("verified", "rejected"):
            repair_status = "candidate_generated"
        elif claim_status == "unsupported":
            repair_status = "blocked"
        elif claim_status == "needs_requirements":
            repair_status = (
                "candidate_generated" if bindings.get("candidate_sha256") else "not_started"
            )
        else:
            repair_status = (
                "candidate_generated" if bindings.get("candidate_sha256") else "not_started"
            )
    finding_reasons = (
        list(claim_reasons) if claim_status in ("needs_requirements", "unsupported") else []
    )
    return {
        "schema_version": "RepairJobOutcomeV2",
        "artifact_kind": "binary_repair",
        "job": {
            "job_id": job_id,
            "intake_mode": intake_mode,
            "request_fingerprint": request_fingerprint,
            "status": job_status,
            "lifecycle_state": lifecycle_state,
            "reason_codes": [],
        },
        "bindings": {field: bindings.get(field) for field in _BINDING_FIELDS},
        "finding": {
            "status": finding_status,
            "finding_id": None,
            "reason_codes": finding_reasons,
        },
        "repair": {"status": repair_status, "reason_codes": []},
        "verification": verification,
        "claim": {
            "status": claim_status,
            "reason_codes": claim_reasons,
            "verification_label": label,
            "verified_scope": verified_scope,
            "writer": "verify",
            "signed_by_verify": True,
            "verdict_record_sha256": None,
        },
        "release": {
            "status": "not_requested",
            "release_envelope_sha256": None,
            "reason_codes": [],
        },
        "mapped_from": None,
    }


def _verification_block(
    *,
    status: str,
    oracle_profile: dict[str, Any] | None,
    oracle_validation_status: str,
    oracle_reason_codes: list[str],
    required_checks: list[str],
    unsupported_checks: list[str],
    not_checked: list[str],
    proofs: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    return {
        "status": status,
        "oracle_profile": oracle_profile,
        "oracle_validation_status": oracle_validation_status,
        "oracle_validation_reason_codes": oracle_reason_codes,
        "required_checks": required_checks,
        "unsupported_checks": unsupported_checks,
        "not_checked": not_checked,
        "proofs": proofs,
    }


def _normalize_proofs_entries(
    behaviour: dict[str, Any] | None,
    compliance: dict[str, Any] | None,
) -> dict[str, dict[str, Any]]:
    proofs = _empty_proofs()
    if behaviour is not None:
        proofs["behaviour"]["status"] = behaviour
    if compliance is not None:
        proofs["compliance"]["status"] = compliance
    return proofs


def _proof_statuses_from(proofs: dict[str, dict[str, Any]]) -> tuple[str, str]:
    return proofs["behaviour"]["status"], proofs["compliance"]["status"]


def _apply_proof_hashes(
    bindings: dict[str, Any],
    proofs: dict[str, dict[str, Any]],
    behaviour_hash: str | None,
    compliance_hash: str | None,
) -> None:
    b_status = proofs["behaviour"]["status"]
    c_status = proofs["compliance"]["status"]
    if b_status == "not_run":
        bindings["behaviour_proof_sha256"] = None
    elif b_status in ("passed", "failed") and not _is_sha(behaviour_hash):
        bindings["behaviour_proof_sha256"] = None
    else:
        bindings["behaviour_proof_sha256"] = behaviour_hash
    if c_status == "not_run":
        bindings["compliance_proof_sha256"] = None
    elif c_status in ("passed", "failed") and not _is_sha(compliance_hash):
        bindings["compliance_proof_sha256"] = None
    else:
        bindings["compliance_proof_sha256"] = compliance_hash


def _build_validation_context(
    *,
    frozen_context: dict[str, Any],
    context_doc: dict[str, Any],
    outcome: dict[str, Any],
    record_sha: str | None,
    bundle: dict[str, Any] | None,
    bundle_sha: str | None,
    oracle_record: dict[str, Any] | None,
    binary_bytes: bytes | None,
    contract_bytes: bytes | None,
) -> dict[str, Any] | None:
    """Build the contract context used to self-check the produced outcome."""
    if not isinstance(frozen_context, dict) or contract_bytes is None:
        return None
    required_frozen = (
        "contract_freeze",
        "requirements_draft",
        "case_set",
        "oracle_profile",
        "original_observation",
    )
    if not all(isinstance(frozen_context.get(key), dict) for key in required_frozen):
        return None
    out: dict[str, Any] = {
        "job_id": outcome["job"]["job_id"],
        "intake_mode": outcome["job"]["intake_mode"],
        "artifact_kind": outcome["artifact_kind"],
        "request_fingerprint": outcome["job"]["request_fingerprint"],
        "binary_sha256": outcome["bindings"]["binary_sha256"],
        "contract": frozen_context.get("contract"),
        "contract_artifact_bytes": contract_bytes,
        "contract_freeze": frozen_context["contract_freeze"],
        "requirements_draft": frozen_context["requirements_draft"],
        "case_set": frozen_context["case_set"],
        "oracle_profile": frozen_context["oracle_profile"],
        "oracle_validation_record": oracle_record,
        "original_observation": frozen_context["original_observation"],
        "candidate_observation": frozen_context.get("candidate_observation"),
        "verifier_verdict_sha256": record_sha,
        "verification_evidence_bundle_sha256": bundle_sha,
        "verification_evidence_bundle": bundle,
    }
    if bundle is None:
        out.pop("verification_evidence_bundle", None)
    for key in (
        "strategy_sha256",
        "candidate_sha256",
        "edit_manifest_sha256",
        "behaviour_proof_sha256",
        "compliance_proof_sha256",
    ):
        value = outcome["bindings"].get(key)
        if value is not None:
            out[key] = value
    if outcome["bindings"].get("input_evidence_bundle_sha256") is not None:
        out["input_evidence_bundle_sha256"] = outcome["bindings"]["input_evidence_bundle_sha256"]
    if outcome["bindings"].get("capability_profile_sha256") is not None:
        out["capability_profile"] = frozen_context.get("capability_profile")
    return out


def _finalize_outcome(
    *,
    outcome: dict[str, Any],
    verifier_id: str,
    verifier_version: str,
    attestation_sha: str | None,
    issued_at: str | None,
    checks: list[dict[str, Any]],
    frozen_context: dict[str, Any],
    context_doc: dict[str, Any],
    oracle_record: dict[str, Any] | None,
    binary_bytes: bytes | None,
    contract_bytes: bytes | None,
    signer: Callable[..., Any] | None,
    require_signature: bool,
) -> dict[str, Any]:
    """Bind verdict record hash, build verified bundle, sign, validate."""
    signature: dict[str, Any] | None = None

    def _bind_record(outcome_doc: dict[str, Any]) -> tuple[dict[str, Any], str]:
        record = build_verifier_verdict_record(
            outcome_doc,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            guest_attestation_sha256=attestation_sha,
            issued_at=issued_at,
        )
        record_sha = verifier_verdict_record_sha256(record)
        outcome_doc["claim"]["verdict_record_sha256"] = record_sha
        return record, record_sha

    if outcome["claim"]["status"] == "verified":
        metadata = (
            frozen_context.get("evidence_metadata")
            if isinstance(frozen_context.get("evidence_metadata"), dict)
            else {}
        )
        guest_sha = attestation_sha
        toolchain_sha = frozen_context.get("toolchain_sha256", metadata.get("toolchain_sha256"))
        frozen_at = frozen_context.get("frozen_at", metadata.get("frozen_at"))
        analysis_sha = frozen_context.get(
            "analysis_facts_sha256", metadata.get("analysis_facts_sha256")
        )
        model_sha = frozen_context.get(
            "model_prompt_provenance_sha256", metadata.get("model_prompt_provenance_sha256")
        )
        bundle_possible = (
            _is_sha(guest_sha)
            and _is_sha(toolchain_sha)
            and isinstance(frozen_at, str)
            and bool(frozen_at)
        )
        if bundle_possible:
            outcome["bindings"]["verification_evidence_bundle_sha256"] = "0" * 64
            record, record_sha = _bind_record(outcome)
            sign_failure_reason: str | None = None
            if signer is not None:
                try:
                    payload = verifier_verdict_record_payload(record)
                    result = signer(payload, record_sha256=record_sha)
                    sign_errors = _validate_signature_metadata(result, record_sha256=record_sha)
                    if sign_errors:
                        sign_failure_reason = "claim_not_signed_by_verify"
                        _check(checks, "claim_signature_valid", False, sign_errors[:4])
                    else:
                        signature = result
                        _check(
                            checks,
                            "claim_signature_valid",
                            True,
                            str(result.get("key_id", ""))[:32],
                        )
                except Exception as exc:  # noqa: BLE001 - fail closed
                    sign_failure_reason = "claim_not_signed_by_verify"
                    _check(
                        checks,
                        "claim_signature_valid",
                        False,
                        f"signer failed: {type(exc).__name__}: {exc}"[:160],
                    )
            elif require_signature:
                sign_failure_reason = "claim_not_signed_by_verify"
                _check(
                    checks,
                    "claim_signature_valid",
                    False,
                    "signature required but no signer was injected",
                )
            if sign_failure_reason is not None:
                return _downgrade_verified(
                    outcome=outcome,
                    reason=sign_failure_reason,
                    verifier_id=verifier_id,
                    verifier_version=verifier_version,
                    attestation_sha=attestation_sha,
                    issued_at=issued_at,
                    checks=checks,
                    frozen_context=frozen_context,
                    context_doc=context_doc,
                    oracle_record=oracle_record,
                    binary_bytes=binary_bytes,
                    contract_bytes=contract_bytes,
                )
            try:
                bundle = osem.build_verification_evidence_bundle(
                    outcome,
                    guest_attestation_sha256=guest_sha,
                    toolchain_sha256=toolchain_sha,
                    analysis_facts_sha256=analysis_sha,
                    model_prompt_provenance_sha256=model_sha,
                    frozen_at=frozen_at,
                    verifier_id=verifier_id,
                    verifier_version=verifier_version,
                )
                bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
                outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
                bundle_errors = osem.validate_verification_evidence_bundle_semantics(
                    bundle,
                    outcome=outcome,
                )
                _check(
                    checks,
                    "verification_evidence_bundle_valid",
                    not bundle_errors,
                    bundle_errors[:4] if bundle_errors else bundle_sha[:16],
                )
                if bundle_errors:
                    raise TwoProofGateError("; ".join(bundle_errors[:4]))
            except Exception as exc:  # noqa: BLE001 - fail closed
                _check(checks, "verification_evidence_bundle_valid", False, str(exc)[:160])
                return _downgrade_verified(
                    outcome=outcome,
                    reason="evidence_bundle_missing",
                    verifier_id=verifier_id,
                    verifier_version=verifier_version,
                    attestation_sha=attestation_sha,
                    issued_at=issued_at,
                    checks=checks,
                    frozen_context=frozen_context,
                    context_doc=context_doc,
                    oracle_record=oracle_record,
                    binary_bytes=binary_bytes,
                    contract_bytes=contract_bytes,
                )
            return _validate_and_return(
                outcome=outcome,
                record=record,
                record_sha=record_sha,
                signature=signature,
                checks=checks,
                frozen_context=frozen_context,
                context_doc=context_doc,
                oracle_record=oracle_record,
                binary_bytes=binary_bytes,
                contract_bytes=contract_bytes,
                bundle=bundle,
            )
        else:
            _check(
                checks,
                "verification_evidence_bundle_inputs_present",
                False,
                "guest attestation/toolchain/frozen_at metadata missing",
            )
            return _downgrade_verified(
                outcome=outcome,
                reason="evidence_bundle_missing",
                verifier_id=verifier_id,
                verifier_version=verifier_version,
                attestation_sha=attestation_sha,
                issued_at=issued_at,
                checks=checks,
                frozen_context=frozen_context,
                context_doc=context_doc,
                oracle_record=oracle_record,
                binary_bytes=binary_bytes,
                contract_bytes=contract_bytes,
            )
    else:
        record, record_sha = _bind_record(outcome)
    return _validate_and_return(
        outcome=outcome,
        record=record,
        record_sha=record_sha,
        signature=signature,
        checks=checks,
        frozen_context=frozen_context,
        context_doc=context_doc,
        oracle_record=oracle_record,
        binary_bytes=binary_bytes,
        contract_bytes=contract_bytes,
        bundle=None,
    )


def _downgrade_verified(
    *,
    outcome: dict[str, Any],
    reason: str,
    verifier_id: str,
    verifier_version: str,
    attestation_sha: str | None,
    issued_at: str | None,
    checks: list[dict[str, Any]],
    frozen_context: dict[str, Any],
    context_doc: dict[str, Any],
    oracle_record: dict[str, Any] | None,
    binary_bytes: bytes | None,
    contract_bytes: bytes | None,
) -> dict[str, Any]:
    """Downgrade a verified candidate claim to an authority-gap unverified outcome."""
    downgraded = osem.canonical_clone(outcome)
    downgraded["claim"]["status"] = "unverified"
    downgraded["claim"]["reason_codes"] = ["candidate_generated", reason]
    downgraded["claim"]["verification_label"] = None
    downgraded["claim"]["verified_scope"] = None
    downgraded["bindings"]["verification_evidence_bundle_sha256"] = None
    downgraded["claim"]["verdict_record_sha256"] = None
    downgraded["finding"]["status"] = "hypothesis"
    downgraded["finding"]["reason_codes"] = []
    if downgraded["repair"]["status"] == "not_started":
        downgraded["repair"]["status"] = "candidate_generated"
    return _finalize_outcome(
        outcome=downgraded,
        verifier_id=verifier_id,
        verifier_version=verifier_version,
        attestation_sha=attestation_sha,
        issued_at=issued_at,
        checks=checks,
        frozen_context=frozen_context,
        context_doc=context_doc,
        oracle_record=oracle_record,
        binary_bytes=binary_bytes,
        contract_bytes=contract_bytes,
        signer=None,
        require_signature=False,
    )


def _validate_and_return(
    *,
    outcome: dict[str, Any],
    record: dict[str, Any],
    record_sha: str,
    signature: dict[str, Any] | None,
    checks: list[dict[str, Any]],
    frozen_context: dict[str, Any],
    context_doc: dict[str, Any],
    oracle_record: dict[str, Any] | None,
    binary_bytes: bytes | None,
    contract_bytes: bytes | None,
    bundle: dict[str, Any] | None,
) -> dict[str, Any]:
    semantic_errors = osem.validate_outcome_semantics(outcome)
    if semantic_errors:
        raise TwoProofGateError(
            "two-proof gate produced an invalid RepairJobOutcomeV2: "
            + "; ".join(semantic_errors[:8])
        )
    record_errors = validate_verifier_verdict_record(record, outcome)
    if record_errors:
        raise TwoProofGateError(
            "two-proof gate produced an invalid verdict record: " + "; ".join(record_errors[:8])
        )
    bundle_sha = None
    if outcome["claim"]["status"] == "verified":
        bundle_sha = outcome["bindings"].get("verification_evidence_bundle_sha256")
        if not _is_sha(bundle_sha) or not isinstance(bundle, dict):
            raise TwoProofGateError("verified outcome missing evidence bundle binding")
        bundle_errors = osem.validate_verification_evidence_bundle_semantics(
            bundle,
            outcome=outcome,
        )
        if bundle_errors:
            raise TwoProofGateError(
                "verified outcome failed bundle validation: " + "; ".join(bundle_errors[:8])
            )
    validation_context = _build_validation_context(
        frozen_context=frozen_context,
        context_doc=context_doc,
        outcome=outcome,
        record_sha=record_sha,
        bundle=bundle,
        bundle_sha=bundle_sha,
        oracle_record=oracle_record,
        binary_bytes=binary_bytes,
        contract_bytes=contract_bytes,
    )
    context_errors: list[str] = []
    if validation_context is not None:
        context_errors = osem.validate_outcome_against_context(outcome, validation_context)
        _check(
            checks,
            "contract_outcome_against_context_valid",
            not context_errors,
            context_errors[:6] if context_errors else "context recomputed cleanly",
        )
        if outcome["claim"]["status"] == "verified" and context_errors:
            raise TwoProofGateError(
                "verified outcome failed contract context validation: "
                + "; ".join(context_errors[:8])
            )
    return {
        "outcome": outcome,
        "verdict_record": record,
        "verdict_record_sha256": record_sha,
        "signature": signature,
        "evidence_bundle": bundle,
        "checks": checks,
        "context_errors": context_errors,
    }


# ---------------------------------------------------------------------------
# Two-proof gate entry point
# ---------------------------------------------------------------------------


def _parse_now(now: Any) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if isinstance(now, datetime):
        return now if now.tzinfo is not None else now.replace(tzinfo=UTC)
    parsed = _parse_iso_z(now)
    if parsed is None:
        raise TwoProofGateInputError("now must be an ISO-8601 UTC timestamp or datetime")
    return parsed


def _job_terminal_state(
    frozen: dict[str, Any],
    *,
    default: str = "completed",
) -> tuple[str, str]:
    status = frozen.get("job_status", default)
    lifecycle = frozen.get("lifecycle_state", status)
    allowed = {
        "queued": "queued",
        "running": "running",
        "completed": "completed",
        "failed": "failed",
        "cancelled": "cancelled",
    }
    if status not in allowed:
        raise TwoProofGateInputError("job_status is invalid")
    if lifecycle not in osem.LIFECYCLE_STATE_TO_STATUS:
        raise TwoProofGateInputError("lifecycle_state is invalid")
    if osem.LIFECYCLE_STATE_TO_STATUS[lifecycle] != status:
        raise TwoProofGateInputError("job_status does not match lifecycle_state")
    return status, lifecycle


def _trusted_failure_check(
    checks: list[dict[str, Any]],
    kind: str,
    record: dict[str, Any] | None,
) -> None:
    _check(
        checks,
        f"{kind}_proof_failure_is_trusted_candidate_evidence",
        True,
        "valid oracle, bound hash, trusted execution",
    )


def evaluate_two_proof_gate(
    *,
    context: dict[str, Any],
    frozen_context: dict[str, Any] | None = None,
    candidate_path: str | Path | None = None,
    candidate_bytes: bytes | None = None,
    edit_manifest_path: str | Path | None = None,
    edit_manifest_bytes: bytes | None = None,
    behaviour_proof_path: str | Path | None = None,
    behaviour_proof_bytes: bytes | None = None,
    compliance_record_path: str | Path | None = None,
    compliance_record_bytes: bytes | None = None,
    guest_attestation: Any = None,
    attestation_validator: Callable[..., Any] | None = None,
    attestation_verification_key: bytes | None = None,
    attestation_expected_key_id: str | None = None,
    require_attestation_authentication: bool = True,
    allowed_attestation_levels: tuple[str, ...] = DEFAULT_ALLOWED_ATTESTATION_LEVELS,
    max_attestation_age_seconds: int = 3600,
    signer: Callable[..., Any] | None = None,
    require_signature: bool = False,
    verifier_id: str = "verifier:m3-two-proof-gate",
    verifier_version: str = GATE_ID,
    validated_at: str | None = None,
    issued_at: str | None = None,
    now: Any = None,
    artifact_root: str | Path | None = None,
    budget_exhausted: bool = False,
    budget_reason: str | None = None,
    verifier_error: str | None = None,
) -> dict[str, Any]:
    """Independently evaluate the two-proof gate and emit a verifier-signed outcome."""
    checks: list[dict[str, Any]] = []
    if not isinstance(context, dict):
        raise TwoProofGateInputError("context must be an S1InputContextV1 object")
    schema_errors = _schema_errors(context, CONTEXT_SCHEMA_PATH, "context")
    semantic_errors = wsem.validate_input_context_semantics(context)
    _check(checks, "context_schema_valid", not schema_errors, schema_errors[:2])
    _check(checks, "context_semantics_valid", not semantic_errors, semantic_errors[:2])
    if schema_errors or semantic_errors:
        raise TwoProofGateInputError(
            "invalid S1InputContextV1: " + "; ".join((schema_errors + semantic_errors)[:4])
        )
    frozen = frozen_context if isinstance(frozen_context, dict) else {}
    frozen_validation = dict(frozen)
    artifact_errors: list[str] = []

    job_id = context["job_id"]
    intake_mode = context["intake_mode"]
    context_sha = wsem.context_sha(context)
    binary_desc = context["binary"]
    contract_desc = context["contract"]
    cases_block = context["cases"]
    strategy_desc = context["strategy"]
    job_status_default, lifecycle_default = _job_terminal_state(frozen)
    request_fingerprint = frozen.get(
        "request_fingerprint", context["provenance"].get("job_request_fingerprint")
    )
    if not _is_sha(request_fingerprint):
        artifact_errors.append("v2_binding_incomplete")
    if frozen.get("job_id") not in (None, job_id):
        artifact_errors.append("artifact_binding_mismatch")
    if frozen.get("intake_mode") not in (None, intake_mode):
        artifact_errors.append("artifact_binding_mismatch")
    ctx_fp = context["provenance"].get("job_request_fingerprint")
    if (
        frozen.get("request_fingerprint") is not None
        and ctx_fp is not None
        and (frozen.get("request_fingerprint") != ctx_fp)
    ):
        artifact_errors.append("artifact_binding_mismatch")
    if frozen.get("artifact_kind") not in (None, "binary_repair"):
        raise TwoProofGateInputError("two-proof gate supports artifact_kind=binary_repair only")

    # ---- resolve actual artifact bytes -----------------------------------
    root_value = artifact_root if artifact_root is not None else frozen.get("artifact_root")
    candidate_data, _cand_err = _read_optional_bytes(candidate_bytes, candidate_path)
    manifest_data, _man_err = _read_optional_bytes(edit_manifest_bytes, edit_manifest_path)
    behaviour_data, behaviour_err = _read_optional_bytes(
        behaviour_proof_bytes, behaviour_proof_path
    )
    compliance_data, compliance_err = _read_optional_bytes(
        compliance_record_bytes, compliance_record_path
    )

    def _frozen_bytes(
        *keys: str,
        descriptor: dict[str, Any],
        label: str,
    ) -> bytes | None:
        for key in keys:
            data, err = _read_optional_bytes(frozen.get(key))
            if data is not None:
                return data
            if err:
                return None
        if root_value is not None:
            try:
                return _load_cas_artifact(root_value, descriptor, label)
            except ValueError:
                return None
        return None

    binary_data = _frozen_bytes("binary_bytes", descriptor=binary_desc, label="binary")
    contract_data = _frozen_bytes(
        "contract_bytes",
        "contract_artifact_bytes",
        descriptor=contract_desc,
        label="contract",
    )
    strategy_desc_ok = isinstance(strategy_desc, dict)
    strategy_data = None
    if strategy_desc_ok:
        strategy_data = _frozen_bytes(
            "strategy_bytes",
            descriptor=strategy_desc,
            label="strategy",
        )
    binary_sha_actual = _sha256(binary_data) if binary_data is not None else None
    contract_sha_actual = _sha256(contract_data) if contract_data is not None else None
    strategy_sha_actual = _sha256(strategy_data) if strategy_data is not None else None
    candidate_sha = _sha256(candidate_data) if candidate_data is not None else None
    manifest_sha = _sha256(manifest_data) if manifest_data is not None else None
    behaviour_sha = _sha256(behaviour_data) if behaviour_data is not None else None

    binary_ok = binary_sha_actual is not None and binary_sha_actual == binary_desc["sha256"]
    contract_ok = contract_sha_actual is not None and (
        contract_sha_actual == contract_desc["sha256"]
    )
    strategy_expected_sha = strategy_desc.get("sha256") if strategy_desc_ok else None
    if strategy_desc_ok:
        strategy_ok = (
            strategy_sha_actual is not None and strategy_sha_actual == strategy_expected_sha
        )
    else:
        strategy_ok = False
    _check(
        checks,
        "original_binary_bytes_integrity",
        binary_ok,
        binary_sha_actual[:16] if binary_sha_actual else "binary bytes missing",
    )
    _check(
        checks,
        "contract_artifact_bytes_integrity",
        contract_ok,
        contract_sha_actual[:16] if contract_sha_actual else "contract bytes missing",
    )
    _check(
        checks,
        "strategy_artifact_bytes_integrity",
        strategy_ok,
        strategy_sha_actual[:16] if strategy_sha_actual else "strategy bytes missing",
    )
    if not binary_ok or not contract_ok or not strategy_ok:
        artifact_errors.append("artifact_binding_mismatch")

    contract_doc: dict[str, Any] | None = None
    if contract_data is not None:
        try:
            parsed = _parse_json_bytes(contract_data, "contract")
        except ValueError:
            artifact_errors.append("artifact_binding_mismatch")
            parsed = None
        if isinstance(parsed, dict):
            contract_doc = parsed
            if parsed.get("schema_version") != "RepairContractV1":
                artifact_errors.append("artifact_binding_mismatch")
            if wsem.validate_repair_contract_semantics(parsed):
                artifact_errors.append("artifact_binding_mismatch")
            for key in ("binary_sha256", "case_set_sha256", "contract_id", "defect_class"):
                if key in ("binary_sha256", "case_set_sha256"):
                    expected = (
                        binary_desc["sha256"]
                        if key == "binary_sha256"
                        else cases_block["case_set_sha256"]
                    )
                else:
                    expected = contract_desc.get(key)
                if parsed.get(key) != expected:
                    artifact_errors.append("artifact_binding_mismatch")
            provided_contract = frozen.get("contract")
            if isinstance(provided_contract, dict) and canonical_json(
                provided_contract
            ) != canonical_json(parsed):
                artifact_errors.append("artifact_binding_mismatch")
            frozen_validation["contract"] = parsed
    if contract_doc is None:
        artifact_errors.append("artifact_binding_mismatch")
    if strategy_data is not None:
        try:
            strategy_doc = _parse_json_bytes(strategy_data, "strategy")
            if not isinstance(strategy_doc, dict):
                artifact_errors.append("artifact_binding_mismatch")
            else:
                strategy_schema_errors = _schema_errors(
                    strategy_doc, STRATEGY_SCHEMA_PATH, "strategy"
                )
                version = strategy_doc.get("schema_version")
                if (
                    strategy_schema_errors
                    or not isinstance(version, int)
                    or isinstance(version, bool)
                    or version != 1
                ):
                    artifact_errors.append("artifact_binding_mismatch")
        except ValueError:
            artifact_errors.append("artifact_binding_mismatch")

    # ---- validate frozen V2 artifacts independent of manifest/proof claims
    freeze_doc = (
        frozen.get("contract_freeze") if isinstance(frozen.get("contract_freeze"), dict) else None
    )
    draft_doc = (
        frozen.get("requirements_draft")
        if isinstance(frozen.get("requirements_draft"), dict)
        else None
    )
    case_set_doc = frozen.get("case_set") if isinstance(frozen.get("case_set"), dict) else None
    profile_doc = (
        frozen.get("oracle_profile") if isinstance(frozen.get("oracle_profile"), dict) else None
    )
    original_obs = (
        frozen.get("original_observation")
        if isinstance(frozen.get("original_observation"), dict)
        else None
    )
    supplied_oracle_record = (
        frozen.get("oracle_validation_record")
        if isinstance(frozen.get("oracle_validation_record"), dict)
        else None
    )
    freeze_sha = contract_freeze_sha256(freeze_doc) if freeze_doc is not None else None
    draft_sha = contract_draft_sha256(draft_doc) if draft_doc is not None else None
    case_set_sha_full = None
    if case_set_doc is not None:
        try:
            case_set_sha_full = case_set_sha256(case_set_doc)
        except (TypeError, ValueError):
            case_set_sha_full = None
    profile_sha = None
    profile_norm: dict[str, Any] | None = None
    profile_errors: list[str] = []
    if profile_doc is not None:
        try:
            profile_sha = oracle_profile_sha256(profile_doc)
        except (TypeError, ValueError):
            profile_sha = None
        profile_errors = validate_oracle_profile(profile_doc, require_normative=True)
        if not profile_errors:
            try:
                profile_norm = get_normative_profile(
                    profile_doc["profile_id"], profile_doc["profile_version"]
                )
            except (KeyError, TypeError):
                profile_norm = None
                profile_errors = ["oracle_profile_unregistered"]
    required_checks = oracle_required_checks(profile_norm) if profile_norm else []
    not_checked = not_checked_checks(profile_norm) if profile_norm else list(ALL_CHECKS)
    execution_sha = None
    if case_set_doc is not None and profile_doc is not None:
        try:
            execution_sha = case_set_execution_sha256(case_set_doc, profile_doc)
        except (KeyError, TypeError, ValueError):
            execution_sha = None
    v2_errors: list[str] = []
    if freeze_doc is None:
        v2_errors.append("contract_freeze_missing")
    if draft_doc is None:
        v2_errors.append("requirements_draft_missing")
    if case_set_doc is None:
        v2_errors.append("case_set_missing")
    if profile_doc is None:
        v2_errors.append("oracle_profile_missing")
    if original_obs is None:
        v2_errors.append("original_observation_missing")
    if freeze_doc is not None and contract_doc is not None and contract_data is not None:
        v2_errors.extend(
            validate_contract_freeze_semantics(
                freeze_doc,
                contract_artifact_bytes=contract_data,
                contract=contract_doc,
                draft=draft_doc,
                case_set=case_set_doc,
                oracle_profile=profile_doc,
            )
        )
    if draft_doc is not None:
        v2_errors.extend(validate_contract_draft_semantics(draft_doc))
    if case_set_doc is not None:
        v2_errors.extend(
            validate_case_set_semantics(
                case_set_doc, oracle_profile=profile_doc, contract=contract_doc
            )
        )
    v2_errors.extend(profile_errors)
    if freeze_doc is not None:
        if freeze_doc.get("contract_sha256") != contract_sha_actual:
            v2_errors.append("artifact_binding_mismatch")
        if freeze_doc.get("binary_sha256") != binary_desc["sha256"]:
            v2_errors.append("artifact_binding_mismatch")
        if freeze_doc.get("case_set_sha256") != case_set_sha_full:
            v2_errors.append("artifact_binding_mismatch")
        if freeze_doc.get("execution_case_set_sha256") != cases_block["case_set_sha256"]:
            v2_errors.append("artifact_binding_mismatch")
        if isinstance(freeze_doc.get("requirements"), dict) and (
            freeze_doc["requirements"].get("draft_sha256") != draft_sha
        ):
            v2_errors.append("artifact_binding_mismatch")
        if isinstance(freeze_doc.get("oracle_profile"), dict) and (
            freeze_doc["oracle_profile"].get("profile_sha256") != profile_sha
        ):
            v2_errors.append("artifact_binding_mismatch")
    if draft_doc is not None:
        if draft_doc.get("binary_sha256") != binary_desc["sha256"] or (
            draft_doc.get("case_set_sha256") != case_set_sha_full
        ):
            v2_errors.append("artifact_binding_mismatch")
    if case_set_doc is not None:
        if case_set_doc.get("binary_sha256") != binary_desc["sha256"] or (
            execution_sha != cases_block["case_set_sha256"]
        ):
            v2_errors.append("artifact_binding_mismatch")
    if case_set_doc is not None and profile_doc is not None and profile_norm is not None:
        try:
            projection = project_case_set_to_s1_cases(case_set_doc, profile_doc)
        except Exception:  # noqa: BLE001 - fail closed
            v2_errors.append("artifact_binding_mismatch")
            projection = None
        if isinstance(projection, dict):
            if projection.get("case_set_sha256") != cases_block["case_set_sha256"]:
                v2_errors.append("artifact_binding_mismatch")
            projected_ids = sorted(projection.get("valid_case_ids", []))
            context_ids = sorted(cases_block.get("valid_case_ids", []))
            if projected_ids != context_ids:
                v2_errors.append("artifact_binding_mismatch")
    context_expected = {
        "contract_sha256": contract_desc["sha256"],
        "binary_sha256": binary_desc["sha256"],
        "case_set_sha256": cases_block["case_set_sha256"],
    }
    actual_context_hashes = {
        "contract_sha256": contract_sha_actual,
        "binary_sha256": binary_sha_actual,
        "case_set_sha256": execution_sha,
    }
    for key, expected in context_expected.items():
        if actual_context_hashes[key] is not None and actual_context_hashes[key] != expected:
            if "artifact_binding_mismatch" not in v2_errors:
                v2_errors.append("artifact_binding_mismatch")
    v2_errors = _dedupe(v2_errors)
    _check(checks, "v2_frozen_artifacts_valid", not v2_errors, v2_errors[:6])
    binding_v2_codes = {
        "artifact_binding_mismatch",
        "contract_freeze_missing",
        "requirements_draft_missing",
        "case_set_missing",
        "oracle_profile_missing",
        "original_observation_missing",
    }
    binding_v2_failed = bool(profile_errors) or any(
        error in binding_v2_codes for error in v2_errors
    )
    semantic_v2_errors: list[str] = []
    if v2_errors:
        if binding_v2_failed:
            artifact_errors.extend(v2_errors)
        else:
            semantic_v2_errors = list(v2_errors)

    # ---- oracle validation recomputation ---------------------------------
    recomputed_record: dict[str, Any] | None = None
    oracle_recompute_error = ""
    oracle_verifier_id = verifier_id
    oracle_verifier_version = verifier_version
    oracle_validated_at = (
        validated_at
        or (supplied_oracle_record.get("validated_at") if supplied_oracle_record else None)
        or frozen.get("validated_at")
        or issued_at
        or "1970-01-01T00:00:00Z"
    )
    if supplied_oracle_record is not None:
        supplied_verifier = supplied_oracle_record.get("verifier")
        if isinstance(supplied_verifier, dict):
            oracle_verifier_id = supplied_verifier.get("verifier_id", "?")
            oracle_verifier_version = supplied_verifier.get("verifier_version", "?")
    if (
        contract_doc is not None
        and case_set_doc is not None
        and profile_doc is not None
        and contract_sha_actual is not None
    ):
        try:
            recomputed_record = recompute_oracle_validation(
                profile_doc,
                contract_doc,
                case_set_doc,
                original_obs,
                contract_sha256=contract_sha_actual,
                contract_freeze_sha256=freeze_sha,
                job_request_fingerprint=request_fingerprint,
                verifier_id=str(oracle_verifier_id),
                verifier_version=str(oracle_verifier_version),
                validated_at=str(oracle_validated_at),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed
            oracle_recompute_error = f"{type(exc).__name__}: {exc}"[:160]
    else:
        oracle_recompute_error = "frozen artifacts incomplete for oracle recomputation"
    _check(
        checks,
        "oracle_validation_recomputed",
        recomputed_record is not None,
        oracle_recompute_error or (recomputed_record or {}).get("status", ""),
    )
    oracle_status = recomputed_record["status"] if recomputed_record is not None else "not_run"
    oracle_reasons = (
        list(recomputed_record.get("reason_codes", []))
        if recomputed_record is not None
        else ["oracle_validation_missing"]
    )
    # Case/expectation contradictions with a valid profile are an invalid Oracle
    # (needs_requirements ORACLE_INVALID), not a proof-binding failure.  Other
    # semantic frozen-input errors remain fail-closed binding failures.
    if semantic_v2_errors and oracle_status not in ("invalid", "unsupported"):
        artifact_errors.extend(semantic_v2_errors)
    supplied_record_matches = True
    if supplied_oracle_record is not None and recomputed_record is not None:
        supplied_record_matches = canonical_json(supplied_oracle_record) == canonical_json(
            recomputed_record
        )
    if supplied_oracle_record is not None and recomputed_record is not None:
        _check(
            checks,
            "oracle_validation_record_matches_recomputation",
            supplied_record_matches,
            "canonical record match",
        )
        if not supplied_record_matches and oracle_status != "invalid":
            artifact_errors.append("oracle_binding_mismatch")
    elif supplied_oracle_record is not None and recomputed_record is None:
        artifact_errors.append("oracle_binding_mismatch")

    # ---- outcome bindings -------------------------------------------------
    bindings = _base_bindings()
    bindings["binary_sha256"] = binary_sha_actual or binary_desc["sha256"]
    bindings["input_evidence_bundle_sha256"] = (
        frozen.get("input_evidence_bundle_sha256")
        if _is_sha(frozen.get("input_evidence_bundle_sha256"))
        else None
    )
    bindings["contract_sha256"] = contract_sha_actual or contract_desc["sha256"]
    bindings["contract_freeze_sha256"] = freeze_sha
    bindings["requirements_draft_sha256"] = draft_sha
    bindings["case_set_sha256"] = case_set_sha_full
    bindings["execution_case_set_sha256"] = execution_sha or cases_block["case_set_sha256"]
    bindings["oracle_profile_sha256"] = profile_sha
    bindings["strategy_sha256"] = strategy_sha_actual or strategy_expected_sha
    bindings["candidate_sha256"] = candidate_sha
    bindings["edit_manifest_sha256"] = manifest_sha
    capability_doc = frozen.get("capability_profile")
    capability_binding = None
    if capability_doc is not None:
        if (
            isinstance(capability_doc, dict)
            and isinstance(capability_doc.get("capability_id"), str)
            and capability_doc.get("capability_id")
            and isinstance(capability_doc.get("version"), str)
            and capability_doc.get("version")
            and _is_sha(capability_doc.get("sha256"))
        ):
            capability_binding = capability_doc["sha256"]
        else:
            artifact_errors.append("artifact_binding_mismatch")
    bindings["capability_profile_sha256"] = capability_binding
    artifact_errors = _dedupe(artifact_errors)

    # ---- branch selection -------------------------------------------------
    # Helpers to finalize one outcome from prepared domains.
    def _emit(
        *,
        claim_status: str,
        claim_reasons: list[str],
        verification_status: str,
        oracle_status_out: str,
        oracle_reasons_out: list[str],
        oracle_profile_out: dict[str, Any] | None,
        required_checks_out: list[str],
        unsupported_checks_out: list[str],
        not_checked_out: list[str],
        proofs_out: dict[str, dict[str, Any]],
        bindings_out: dict[str, Any],
        job_status: str = job_status_default,
        lifecycle_state: str = lifecycle_default,
        finding_status: str | None = None,
        repair_status: str | None = None,
        verified_scope: dict[str, Any] | None = None,
        label: str | None = None,
        attestation_sha: str | None = None,
    ) -> dict[str, Any]:
        verification = _verification_block(
            status=verification_status,
            oracle_profile=oracle_profile_out,
            oracle_validation_status=oracle_status_out,
            oracle_reason_codes=_oracle_reason_codes(oracle_reasons_out),
            required_checks=required_checks_out,
            unsupported_checks=unsupported_checks_out,
            not_checked=not_checked_out,
            proofs=proofs_out,
        )
        outcome = _build_outcome(
            job_id=job_id,
            intake_mode=intake_mode,
            request_fingerprint=request_fingerprint,
            job_status=job_status,
            lifecycle_state=lifecycle_state,
            bindings=bindings_out,
            claim_status=claim_status,
            claim_reasons=_reason_codes(claim_reasons),
            verification=verification,
            proofs=proofs_out,
            finding_status=finding_status,
            repair_status=repair_status,
            verified_scope=verified_scope,
            label=label,
        )
        finalized = _finalize_outcome(
            outcome=outcome,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            attestation_sha=attestation_sha,
            issued_at=issued_at,
            checks=checks,
            frozen_context=frozen_validation,
            context_doc=context,
            oracle_record=recomputed_record,
            binary_bytes=binary_data,
            contract_bytes=contract_data,
            signer=signer,
            require_signature=require_signature,
        )
        outcome_final = finalized["outcome"]
        return {
            "schema_version": RESULT_SCHEMA_VERSION,
            "gate": GATE_ID,
            "claim_status": outcome_final["claim"]["status"],
            "verification_status": outcome_final["verification"]["status"],
            "reason_codes": outcome_final["claim"]["reason_codes"],
            "outcome": outcome_final,
            "outcome_sha256": osem.outcome_sha256(outcome_final),
            "verdict_record": finalized["verdict_record"],
            "verdict_record_sha256": finalized["verdict_record_sha256"],
            "signature": finalized["signature"],
            "evidence_bundle": finalized["evidence_bundle"],
            "oracle_validation_record": recomputed_record,
            "checks": checks,
            "failed": [item["id"] for item in checks if not item["passed"]],
            "context_errors": finalized.get("context_errors", []),
            "contract_validation": {
                "outcome_semantics_valid": True,
                "against_context_valid": (
                    not finalized.get("context_errors", [])
                    if frozen_validation.get("contract_freeze") is not None
                    and contract_data is not None
                    else None
                ),
            },
        }

    def _oracle_profile_out() -> dict[str, Any] | None:
        if profile_doc is not None and profile_norm is not None:
            return {
                "profile_id": profile_norm["profile_id"],
                "profile_version": profile_norm["profile_version"],
            }
        return None

    # (1) Artifact/binding mismatch: fail closed, never verified/rejected.
    if artifact_errors:
        bindings_bad = dict(bindings)
        bindings_bad["verification_evidence_bundle_sha256"] = None
        bindings_bad["oracle_validation_record_sha256"] = None
        bindings_bad["behaviour_proof_sha256"] = None
        bindings_bad["compliance_proof_sha256"] = None
        profile_out = _oracle_profile_out()
        reasons = [code for code in artifact_errors if code in osem.REASON_CODE_SET]
        for fallback in ("artifact_binding_mismatch", "v2_binding_incomplete"):
            if fallback in reasons:
                break
        else:
            reasons.append("artifact_binding_mismatch")
        return _emit(
            claim_status="unverified",
            claim_reasons=reasons,
            verification_status="not_run",
            oracle_status_out="not_run",
            oracle_reasons_out=[],
            oracle_profile_out=profile_out,
            required_checks_out=required_checks if profile_out else [],
            unsupported_checks_out=[],
            not_checked_out=not_checked if profile_out else list(ALL_CHECKS),
            proofs_out=_normalize_proofs_entries("not_run", "not_run"),
            bindings_out=bindings_bad,
        )

    assert recomputed_record is not None
    oracle_record_hash = oracle_validation_record_sha256(recomputed_record)
    oracle_profile_binding = oracle_profile_sha256(profile_doc) if profile_doc else None

    # (2) Invalid oracle / original-observation mismatch => needs_requirements ORACLE_INVALID.
    if oracle_status == "invalid":
        bad_reasons = _reason_codes(list(oracle_reasons) + ["oracle_invalid"])
        if "oracle_invalid" not in bad_reasons:
            bad_reasons.append("oracle_invalid")
        bound = dict(bindings)
        bound["oracle_validation_record_sha256"] = oracle_record_hash
        bound["verification_evidence_bundle_sha256"] = None
        bound["behaviour_proof_sha256"] = None
        bound["compliance_proof_sha256"] = None
        return _emit(
            claim_status="needs_requirements",
            claim_reasons=bad_reasons,
            verification_status="not_run",
            oracle_status_out="invalid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=_normalize_proofs_entries("not_run", "not_run"),
            bindings_out=bound,
            repair_status=(
                "candidate_generated" if bound.get("candidate_sha256") else "not_started"
            ),
        )

    # (3) Oracle unsupported required check => unsupported.
    if oracle_status == "unsupported":
        unsupported_record_checks = (
            recomputed_record.get("unsupported_checks")
            if isinstance(recomputed_record.get("unsupported_checks"), list)
            else []
        )
        unsupported_record_checks = [
            check for check in unsupported_record_checks if check in required_checks
        ]
        bound = dict(bindings)
        bound["oracle_validation_record_sha256"] = oracle_record_hash
        bound["verification_evidence_bundle_sha256"] = None
        bound["behaviour_proof_sha256"] = None
        bound["compliance_proof_sha256"] = None
        return _emit(
            claim_status="unsupported",
            claim_reasons=["oracle_unsupported_check"],
            verification_status="unsupported",
            oracle_status_out="unsupported",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=unsupported_record_checks,
            not_checked_out=not_checked,
            proofs_out=_normalize_proofs_entries("not_run", "not_run"),
            bindings_out=bound,
        )

    # (4) Oracle validation not available => unverified.
    if oracle_status == "not_run":
        bound = dict(bindings)
        bound["oracle_validation_record_sha256"] = None
        bound["verification_evidence_bundle_sha256"] = None
        bound["behaviour_proof_sha256"] = None
        bound["compliance_proof_sha256"] = None
        reasons = _reason_codes(list(oracle_reasons) + ["behaviour_missing", "compliance_missing"])
        if not set(reasons) & osem.UNVERIFIED_REASONS:
            reasons.append("oracle_validation_missing")
        return _emit(
            claim_status="unverified",
            claim_reasons=reasons,
            verification_status="not_run",
            oracle_status_out="not_run",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=_normalize_proofs_entries("not_run", "not_run"),
            bindings_out=bound,
        )

    # Oracle is valid and all frozen artifacts are consistent from here on.
    bound_valid = dict(bindings)
    bound_valid["oracle_validation_record_sha256"] = oracle_record_hash
    bound_valid["verification_evidence_bundle_sha256"] = None

    # (5) Budget exhaustion => budget_exhausted.
    if budget_exhausted:
        budget_code = (
            budget_reason
            if budget_reason
            in {
                "budget_exhausted",
                "repair_budget_exhausted",
                "verification_budget_exhausted",
            }
            else "budget_exhausted"
        )
        return _emit(
            claim_status="budget_exhausted",
            claim_reasons=[budget_code],
            verification_status="not_run",
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=_normalize_proofs_entries("not_run", "not_run"),
            bindings_out=bound_valid,
        )

    # (6) Verifier/infrastructure failure => uncertain.
    if verifier_error is not None:
        error_code = (
            verifier_error
            if verifier_error
            in {
                "verifier_crash",
                "infrastructure_failure",
                "guest_unavailable",
            }
            else "verifier_crash"
        )
        uncertain_proofs = _normalize_proofs_entries("uncertain", "uncertain")
        return _emit(
            claim_status="uncertain",
            claim_reasons=[error_code, "verification_uncertain"],
            verification_status="uncertain",
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=uncertain_proofs,
            bindings_out=bound_valid,
            job_status="failed",
            lifecycle_state="failed",
        )

    # (7) Evaluate proof records with independent recomputation.
    oracle_expected_id = None
    oracle_expected_version = None
    oracle_expected_sha = None
    if profile_norm is not None:
        oracle_expected_id = profile_norm.get("profile_id")
        oracle_expected_version = profile_norm.get("profile_version")
    elif profile_doc is not None:
        oracle_expected_id = profile_doc.get("profile_id")
        oracle_expected_version = profile_doc.get("profile_version")
    if profile_doc is not None and oracle_expected_id is not None:
        try:
            oracle_expected_sha = oracle_profile_sha256(profile_doc)
        except (TypeError, ValueError):
            oracle_expected_sha = None
    attestation_expected_sha = (
        guest_attestation_sha256(guest_attestation) if isinstance(guest_attestation, dict) else None
    )
    attestation_expected_level = (
        guest_attestation.get("attestation_level") if isinstance(guest_attestation, dict) else None
    )
    att_backend = (
        guest_attestation.get("guest_backend") if isinstance(guest_attestation, dict) else None
    )
    attestation_expected_backend = (
        att_backend.get("backend_id") if isinstance(att_backend, dict) else None
    )
    expected_proof_bindings = {
        "context_sha256": context_sha,
        "binary_sha256": binary_sha_actual,
        "contract_sha256": contract_sha_actual,
        "case_set_sha256": execution_sha,
        "strategy_sha256": strategy_sha_actual,
        "candidate_sha256": candidate_sha,
        "manifest_sha256": manifest_sha,
        "job_id": job_id,
        "intake_mode": intake_mode,
        "request_fingerprint": request_fingerprint,
        "original_sha256": binary_sha_actual,
        "oracle_profile_id": oracle_expected_id,
        "oracle_profile_version": oracle_expected_version,
        "oracle_profile_sha256": oracle_expected_sha,
        "oracle_required_checks": required_checks,
        "oracle_not_checked": not_checked,
        "attestation_sha256": attestation_expected_sha,
        "attestation_level": attestation_expected_level,
        "backend_id": attestation_expected_backend,
    }
    proof_pre: dict[str, Any] | None = None
    if behaviour_data is not None:
        try:
            proof_pre = _parse_json_bytes(behaviour_data, "behaviour proof")
        except ValueError:
            proof_pre = None
    candidate_expectations: dict[str, int] = {}
    case_ids: list[str] = []
    for record in cases_block["records"]:
        case_ids.append(record["case_id"])
        expectation = record.get("expectation")
        exit_code = expectation.get("exit_code") if isinstance(expectation, dict) else None
        if isinstance(exit_code, int) and not isinstance(exit_code, bool):
            candidate_expectations[record["case_id"]] = exit_code
    proof_pre_bindings = (
        proof_pre.get("bindings")
        if isinstance(proof_pre, dict) and isinstance(proof_pre.get("bindings"), dict)
        else {}
    )
    expected_att_bindings = {
        "job_id": job_id,
        "context_sha256": context_sha,
        "binary_sha256": binary_sha_actual,
        "contract_sha256": contract_sha_actual,
        "case_set_sha256": execution_sha,
        "strategy_sha256": strategy_sha_actual,
        "candidate_sha256": candidate_sha,
        "behaviour_proof_sha256": behaviour_sha,
        "guest_record_sha256": proof_pre_bindings.get("guest_record_sha256"),
        "environment_sha256": proof_pre_bindings.get("environment_sha256"),
        "case_plan_sha256": proof_pre_bindings.get("case_plan_sha256"),
        "runner_script_sha256": proof_pre_bindings.get("runner_script_sha256"),
        "input_manifest_sha256": proof_pre_bindings.get("input_manifest_sha256"),
        "original_observations_sha256": proof_pre_bindings.get("original_observations_sha256"),
        "candidate_observations_sha256": proof_pre_bindings.get("candidate_observations_sha256"),
    }
    now_dt = _parse_now(now)
    validator = attestation_validator
    if validator is None:
        validator = resolve_production_attestation_validator(
            key=attestation_verification_key,
            expected_key_id=attestation_expected_key_id,
            require_authentication=require_attestation_authentication,
        )
    att_needed = isinstance(proof_pre, dict) and proof_pre.get("status") in ("passed", "failed")
    if att_needed:
        attestation_result = _evaluate_attestation(
            attestation=guest_attestation,
            expected_bindings=expected_att_bindings,
            expected_environment=(
                frozen.get("expected_guest_environment")
                if isinstance(frozen.get("expected_guest_environment"), dict)
                else None
            ),
            validator=validator,
            now=now_dt,
            max_age_seconds=max_attestation_age_seconds,
            allowed_levels=tuple(allowed_attestation_levels),
            checks=checks,
        )
    else:
        attestation_result = {"trusted": False, "sha256": None, "level": None, "errors": []}
    attestation_sha = attestation_result.get("sha256")

    attestation_failed = bool(att_needed and not attestation_result.get("trusted"))
    attestation_binding_only = False
    if (
        attestation_failed
        and isinstance(proof_pre, dict)
        and isinstance(proof_pre.get("bindings"), dict)
    ):
        mismatched = [
            field
            for field in _BEHAVIOUR_BINDING_FIELDS
            if proof_pre["bindings"].get(field) != expected_proof_bindings.get(field)
        ]
        attestation_binding_only = set(mismatched) <= {
            "attestation_sha256",
            "attestation_level",
            "backend_id",
        }
    behaviour_proof = _evaluate_behaviour_proof(
        proof_bytes=behaviour_data,
        proof_error=behaviour_err,
        context=context,
        expected=expected_proof_bindings,
        candidate_expectations=candidate_expectations,
        case_ids=case_ids,
        oracle_valid=True,
        checks=checks,
        attestation=attestation_result,
    )
    compliance_proof = _evaluate_compliance_proof(
        record_bytes=compliance_data,
        record_error=compliance_err,
        context=context,
        expected=expected_proof_bindings,
        candidate_path=None,
        manifest_path=None,
        binary_bytes=binary_data,
        contract_bytes=contract_data,
        candidate_bytes=candidate_data,
        manifest_bytes=manifest_data,
        checks=checks,
    )

    # (8) Proof binding errors => unverified/uncertain, never rejected/verified.
    # Exception: a missing/untrusted guest attestation is a guest/infrastructure
    # failure and must map to uncertain (never unverified rejection semantics)
    # even when its absence also causes attestation proof-binding mismatches.
    if (behaviour_proof["binding_error"] or compliance_proof["binding_error"]) and not (
        attestation_binding_only and not compliance_proof["binding_error"]
    ):
        b_status = (
            behaviour_proof["status"]
            if behaviour_proof["status"] in ("uncertain", "unsupported", "not_run")
            else "uncertain"
        )
        c_status = (
            compliance_proof["status"]
            if compliance_proof["status"] in ("uncertain", "unsupported", "not_run")
            else "uncertain"
        )
        proofs_bad = _normalize_proofs_entries(b_status, c_status)
        bound_bad = dict(bound_valid)
        _apply_proof_hashes(
            bound_bad, proofs_bad, behaviour_proof["hash"], compliance_proof["hash"]
        )
        derived = osem.derive_verification_status("binary_repair", "valid", proofs_bad, [])
        reasons = (
            ["proof_binding_mismatch"]
            + list(behaviour_proof["reasons"])
            + list(compliance_proof["reasons"])
        )
        if "proof_forgery_suspected" in reasons:
            pass
        return _emit(
            claim_status="unverified",
            claim_reasons=reasons,
            verification_status=derived,
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=proofs_bad,
            bindings_out=bound_bad,
            attestation_sha=attestation_sha,
        )

    # (9) Guest/attestation failure => uncertain (never verified, never rejected).
    guest_failure = (
        attestation_failed
        or behaviour_proof["guest_failure"]
        or behaviour_proof["status"] == "uncertain"
        or compliance_proof["status"] == "uncertain"
    )
    if guest_failure:
        b_status = "uncertain"
        c_status = compliance_proof["status"]
        if c_status not in ("passed", "not_run"):
            c_status = "uncertain"
        proofs_guest = _normalize_proofs_entries(b_status, c_status)
        bound_guest = dict(bound_valid)
        _apply_proof_hashes(
            bound_guest, proofs_guest, behaviour_proof["hash"], compliance_proof["hash"]
        )
        derived = osem.derive_verification_status("binary_repair", "valid", proofs_guest, [])
        if derived != "uncertain":
            proofs_guest = _normalize_proofs_entries("uncertain", "uncertain")
            bound_guest = dict(bound_valid)
            _apply_proof_hashes(
                bound_guest, proofs_guest, behaviour_proof["hash"], compliance_proof["hash"]
            )
            derived = "uncertain"
        reasons = _reason_codes(
            list(behaviour_proof["reasons"]) + list(compliance_proof["reasons"])
        )
        if attestation_failed and "guest_attestation_untrusted" not in reasons:
            reasons.append("guest_attestation_untrusted")
        if not set(reasons) & osem.UNCERTAIN_REASONS:
            reasons.append("guest_attestation_untrusted")
        return _emit(
            claim_status="uncertain",
            claim_reasons=_dedupe(reasons),
            verification_status="uncertain",
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=proofs_guest,
            bindings_out=bound_guest,
            job_status="failed",
            lifecycle_state="failed",
            attestation_sha=attestation_sha,
        )

    # (10) Trusted proof failures with a valid oracle => rejected.
    b_status = behaviour_proof["status"]
    c_status = compliance_proof["status"]
    if b_status == "failed" or c_status == "failed":
        proofs_failed = _normalize_proofs_entries(b_status, c_status)
        bound_failed = dict(bound_valid)
        _apply_proof_hashes(
            bound_failed, proofs_failed, behaviour_proof["hash"], compliance_proof["hash"]
        )
        failed_reasons = ["candidate_generated"] if bound_failed.get("candidate_sha256") else []
        if b_status == "failed":
            failed_reasons.append("behaviour_failed")
            _trusted_failure_check(checks, "behaviour", behaviour_proof["record"])
        if c_status == "failed":
            failed_reasons.append("compliance_failed")
            _trusted_failure_check(checks, "compliance", compliance_proof["record"])
        derived = osem.derive_verification_status("binary_repair", "valid", proofs_failed, [])
        if derived != "failed":
            raise TwoProofGateError("internal failure attribution mismatch")
        return _emit(
            claim_status="rejected",
            claim_reasons=_dedupe(failed_reasons),
            verification_status="failed",
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=proofs_failed,
            bindings_out=bound_failed,
            attestation_sha=attestation_sha,
        )

    # (11) Unsupported proof => unsupported.
    if b_status == "unsupported" or c_status == "unsupported":
        proofs_unsup = _normalize_proofs_entries(b_status, c_status)
        bound_unsup = dict(bound_valid)
        _apply_proof_hashes(
            bound_unsup, proofs_unsup, behaviour_proof["hash"], compliance_proof["hash"]
        )
        unsupported_reasons = []
        if b_status == "unsupported":
            unsupported_reasons.append("behaviour_unsupported")
        if c_status == "unsupported":
            unsupported_reasons.append("compliance_unsupported")
        derived = osem.derive_verification_status("binary_repair", "valid", proofs_unsup, [])
        if derived != "unsupported":
            raise TwoProofGateError("internal unsupported attribution mismatch")
        return _emit(
            claim_status="unsupported",
            claim_reasons=_dedupe(unsupported_reasons),
            verification_status="unsupported",
            oracle_status_out="valid",
            oracle_reasons_out=oracle_reasons,
            oracle_profile_out=_oracle_profile_out(),
            required_checks_out=required_checks,
            unsupported_checks_out=[],
            not_checked_out=not_checked,
            proofs_out=proofs_unsup,
            bindings_out=bound_unsup,
            attestation_sha=attestation_sha,
        )

    # (12) Both proofs passed => verified (subject to bundle + signature).
    if b_status == "passed" and c_status == "passed":
        if not attestation_result.get("trusted"):
            raise TwoProofGateError("passed behaviour proof without trusted attestation")
        proofs_passed = _normalize_proofs_entries("passed", "passed")
        bound_passed = dict(bound_valid)
        _apply_proof_hashes(
            bound_passed, proofs_passed, behaviour_proof["hash"], compliance_proof["hash"]
        )
        if profile_norm is None:
            raise TwoProofGateError("valid oracle without normative profile")
        excluded_criteria: list[str] = []
        if freeze_doc is not None and isinstance(freeze_doc.get("excluded_criteria"), list):
            excluded_criteria = [
                item["criterion"]
                for item in freeze_doc["excluded_criteria"]
                if isinstance(item, dict) and isinstance(item.get("criterion"), str)
            ]
        limitations = [
            f"Oracle profile {profile_norm['profile_id']} checks "
            f"{', '.join(required_checks)}; not checked: "
            f"{', '.join(not_checked) if not_checked else 'none'}."
        ]
        if excluded_criteria:
            limitations.append("Human-approved excluded criteria: " + ", ".join(excluded_criteria))
        verified_scope = {
            "scope_label": "VERIFIED within declared scope",
            "artifact_kind": "binary_repair",
            "capability_profile": capability_doc if capability_binding is not None else None,
            "contract_sha256": bound_passed["contract_sha256"],
            "contract_freeze_sha256": bound_passed["contract_freeze_sha256"],
            "case_set_sha256": bound_passed["case_set_sha256"],
            "execution_case_set_sha256": bound_passed["execution_case_set_sha256"],
            "oracle_profile": {
                "profile_id": profile_norm["profile_id"],
                "profile_version": profile_norm["profile_version"],
                "sha256": oracle_profile_binding,
            },
            "verification_profiles": ["behaviour", "compliance"],
            "required_checks": list(required_checks),
            "unsupported_checks": [],
            "not_checked": list(not_checked),
            "excluded_criteria": excluded_criteria,
            "limitations": limitations,
        }
        # Build a provisional verified outcome so finalize can bind record/bundle.
        provisional = _build_outcome(
            job_id=job_id,
            intake_mode=intake_mode,
            request_fingerprint=request_fingerprint,
            job_status=job_status_default,
            lifecycle_state=lifecycle_default,
            bindings=bound_passed,
            claim_status="verified",
            claim_reasons=["candidate_generated", "both_proofs_passed"],
            verification=_verification_block(
                status="passed",
                oracle_profile=_oracle_profile_out(),
                oracle_validation_status="valid",
                oracle_reason_codes=_oracle_reason_codes(oracle_reasons),
                required_checks=required_checks,
                unsupported_checks=[],
                not_checked=not_checked,
                proofs=proofs_passed,
            ),
            proofs=proofs_passed,
            verified_scope=verified_scope,
            label="BINARY_REPAIR_VERIFIED",
        )
        finalized = _finalize_outcome(
            outcome=provisional,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            attestation_sha=attestation_sha,
            issued_at=issued_at,
            checks=checks,
            frozen_context=frozen_validation,
            context_doc=context,
            oracle_record=recomputed_record,
            binary_bytes=binary_data,
            contract_bytes=contract_data,
            signer=signer,
            require_signature=require_signature,
        )
        outcome_final = finalized["outcome"]
        return {
            "schema_version": RESULT_SCHEMA_VERSION,
            "gate": GATE_ID,
            "claim_status": outcome_final["claim"]["status"],
            "verification_status": outcome_final["verification"]["status"],
            "reason_codes": outcome_final["claim"]["reason_codes"],
            "outcome": outcome_final,
            "outcome_sha256": osem.outcome_sha256(outcome_final),
            "verdict_record": finalized["verdict_record"],
            "verdict_record_sha256": finalized["verdict_record_sha256"],
            "signature": finalized["signature"],
            "evidence_bundle": finalized["evidence_bundle"],
            "oracle_validation_record": recomputed_record,
            "checks": checks,
            "failed": [item["id"] for item in checks if not item["passed"]],
            "context_errors": finalized.get("context_errors", []),
            "contract_validation": {
                "outcome_semantics_valid": True,
                "against_context_valid": (
                    not finalized.get("context_errors", [])
                    if frozen_validation.get("contract_freeze") is not None
                    and contract_data is not None
                    else None
                ),
            },
        }

    # (13) Missing/partial proofs with a valid oracle => unverified.
    proofs_missing = _normalize_proofs_entries(b_status, c_status)
    bound_missing = dict(bound_valid)
    _apply_proof_hashes(
        bound_missing, proofs_missing, behaviour_proof["hash"], compliance_proof["hash"]
    )
    derived = osem.derive_verification_status("binary_repair", "valid", proofs_missing, [])
    if derived not in ("not_run", "uncertain"):
        raise TwoProofGateError(f"internal missing-proof status mismatch: {derived}")
    reasons: list[str] = []
    if b_status == "not_run":
        reasons.extend(behaviour_proof["reasons"] or ["behaviour_missing"])
    if c_status == "not_run":
        reasons.extend(compliance_proof["reasons"] or ["compliance_missing"])
    reasons = _reason_codes(reasons)
    if not reasons:
        reasons = ["proof_missing"]
    if not set(reasons) & osem.UNVERIFIED_REASONS:
        reasons.append("behaviour_missing")
    return _emit(
        claim_status="unverified",
        claim_reasons=reasons,
        verification_status=derived,
        oracle_status_out="valid",
        oracle_reasons_out=oracle_reasons,
        oracle_profile_out=_oracle_profile_out(),
        required_checks_out=required_checks,
        unsupported_checks_out=[],
        not_checked_out=not_checked,
        proofs_out=proofs_missing,
        bindings_out=bound_missing,
        attestation_sha=attestation_sha,
    )
