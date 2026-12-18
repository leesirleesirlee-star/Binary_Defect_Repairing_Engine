"""Independent capability attestation verification (P1-1 follow-up, issue #300).

This module verifies a CapabilityAttestationV1 against a CapabilityProfileV1,
a pinned CapabilityTrustRootV1, immutable artifact files and an independent
evaluation evidence standard. It is a verification primitive only: it does not
change derive_capability_status or make a self-assembled profile SUPPORTED.
Wiring a verified attestation into the capability admission decision remains
separate future work; until then SUPPORTED stays unreachable and self-declared
profiles remain capped at EXPERIMENTAL.

Verification is fail-closed:
* the attestation names an independent issuer, independent verifier and
  independent evaluator; issuer/verifier/evaluator identities must be distinct;
* the Ed25519 signature covers a domain-separated canonical payload excluding
  the signature object, and the profile hash/id/version must match;
* the issuer key and a verifier key must be present and usable in the pinned
  trust root (active, correct role/identity, within not_before/not_after);
* every artifact path is safe and repository-relative under artifact_root,
  exists as a regular non-symlink file, and matches declared size and SHA-256;
* evaluation evidence separates development from held-out/sealed evaluation,
  records evaluator identity/independence, sealed commitment, denominator,
  failure list, excluded samples, per-sample results hash, at least two
  distinct binaries/environments and cross-environment/cross-sample results.

No private key handling or issuance is implemented here. Test keys are not a
production trust root; the trust root must be provisioned out of band.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from schemas.capability_semantics import capability_profile_sha256

ATTESTATION_SCHEMA_VERSION = "CapabilityAttestationV1"
TRUST_ROOT_SCHEMA_VERSION = "CapabilityTrustRootV1"
SIGNATURE_ALGORITHM = "ed25519"
ATTESTATION_SIGNING_DOMAIN = "CapabilityAttestationV1"
ISSUER_ROLE = "capability_attestation_issuer"
VERIFIER_ROLE = "capability_attestation_verifier"
MIN_HELD_OUT_BINARIES = 2
MIN_ENVIRONMENTS = 2
MIN_CROSS_SAMPLES = 2

_ATTESTATION_FIELDS = {
    "schema_version",
    "capability_id",
    "version",
    "profile_sha256",
    "issuer",
    "verifier",
    "evaluation",
    "artifacts",
    "signature",
    "known_limitations",
}
_PARTY_FIELDS = {"identity", "organization", "role"}
_EVALUATION_FIELDS = {
    "evaluator_id",
    "evaluator_organization",
    "evaluator_independence",
    "dataset_id",
    "dataset_split",
    "dataset_commitment_sha256",
    "development_suite_id",
    "development_test_count",
    "held_out_sample_count",
    "denominator",
    "failure_count",
    "failures",
    "excluded_count",
    "excluded_samples",
    "per_sample_results_sha256",
    "distinct_binaries",
    "environment_count",
    "cross_environment_results",
    "cross_sample_results",
    "claim_scope",
}
_CLAIM_SCOPE_FIELDS = {
    "format",
    "architecture",
    "environment",
    "defect_mechanisms",
    "repair_backends",
    "excluded_scope",
    "assumptions",
}
_ENV_RESULT_FIELDS = {
    "environment_id",
    "denominator",
    "passed",
    "failed",
    "not_run",
    "results_sha256",
}
_SAMPLE_RESULT_FIELDS = {
    "sample_group_id",
    "sample_count",
    "passed",
    "failed",
    "not_run",
    "results_sha256",
}
_ARTIFACT_FIELDS = {"artifact_id", "path", "sha256", "bytes", "media_type"}
_SIGNATURE_FIELDS = {
    "algorithm",
    "key_id",
    "signer",
    "signed_sha256",
    "signature_b64",
    "signed_at",
}
_TRUST_ROOT_FIELDS = {"schema_version", "keys"}
_TRUST_KEY_FIELDS = {
    "key_id",
    "public_key_b64",
    "identity",
    "organization",
    "roles",
    "status",
    "not_before",
    "not_after",
}
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$")


@dataclass(frozen=True)
class _TrustKey:
    key_id: str
    public_key: bytes
    identity: str
    organization: str
    roles: tuple[str, ...]
    status: str
    not_before: datetime
    not_after: datetime


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _parse_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _reference_time(now: str | None) -> tuple[datetime | None, str | None]:
    if now is None:
        return datetime.now(UTC), None
    parsed = _parse_timestamp(now)
    if parsed is None:
        return None, "invalid_reference_time:now"
    return parsed, None


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def attestation_signed_bytes(attestation: dict) -> bytes:
    """Return the domain-separated bytes covered by the attestation signature."""

    if not isinstance(attestation, dict):
        raise ValueError("attestation_not_object")
    unsigned = {key: value for key, value in attestation.items() if key != "signature"}
    return ATTESTATION_SIGNING_DOMAIN.encode("ascii") + b"\n" + _canonical_json(unsigned)


def attestation_signed_sha256(attestation: dict) -> str:
    """Return the SHA-256 of the signed attestation bytes."""

    return hashlib.sha256(attestation_signed_bytes(attestation)).hexdigest()


def _exact_fields(value: dict, required: set[str], label: str, errors: list[str]) -> None:
    for missing in sorted(required - set(value)):
        errors.append(f"missing_{label}_field:{missing}")
    for extra in sorted(set(value) - required):
        errors.append(f"unknown_{label}_field:{extra}")


def _party_errors(party: Any, *, role: str, label: str) -> tuple[list[str], str | None, str | None]:
    errors: list[str] = []
    if not isinstance(party, dict):
        return [f"invalid_{label}:not_an_object"], None, None
    _exact_fields(party, _PARTY_FIELDS, label, errors)
    identity = party.get("identity")
    organization = party.get("organization")
    if not _nonempty_str(identity):
        errors.append(f"{label}_identity_invalid")
        identity = None
    if not _nonempty_str(organization):
        errors.append(f"{label}_organization_invalid")
        organization = None
    if party.get("role") != role:
        errors.append(f"{label}_role_invalid")
    return errors, identity, organization


def _entry_list_errors(
    value: Any, *, label: str, count: Any, count_label: str
) -> tuple[list[str], list[dict] | None]:
    errors: list[str] = []
    if not isinstance(value, list):
        return [f"{label}_not_list"], None
    entries: list[dict] = []
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, dict):
            errors.append(f"{label}_entry_not_object")
            continue
        _exact_fields(entry, {"sample_id", "reason"}, f"{label}_entry", errors)
        sample_id = entry.get("sample_id")
        reason = entry.get("reason")
        if not _nonempty_str(sample_id):
            errors.append(f"{label}_entry_sample_id_invalid")
        elif sample_id in seen:
            errors.append(f"{label}_duplicate_sample_id:{sample_id}")
        else:
            seen.add(sample_id)
        if not _nonempty_str(reason):
            errors.append(f"{label}_entry_reason_invalid")
        entries.append(entry)
    if _is_int(count) and count >= 0 and count != len(value):
        errors.append(f"{count_label}_mismatch:{count}!={len(value)}")
    return errors, entries


def _cross_environment_errors(value: Any, *, expected_denominator: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, list):
        return ["cross_environment_results_not_list"]
    if len(value) < MIN_ENVIRONMENTS:
        errors.append("cross_environment_results_too_few")
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, dict):
            errors.append("cross_environment_entry_not_object")
            continue
        _exact_fields(entry, _ENV_RESULT_FIELDS, "cross_environment_entry", errors)
        env_id = entry.get("environment_id")
        if not _nonempty_str(env_id):
            errors.append("cross_environment_environment_id_invalid")
        elif env_id in seen:
            errors.append(f"cross_environment_duplicate_environment_id:{env_id}")
        else:
            seen.add(env_id)
        denominator = entry.get("denominator")
        passed = entry.get("passed")
        failed = entry.get("failed")
        not_run = entry.get("not_run")
        if not _is_int(denominator) or denominator < 1:
            errors.append("cross_environment_denominator_invalid")
        elif _is_int(expected_denominator) and denominator != expected_denominator:
            errors.append("cross_environment_denominator_mismatch")
        if not (_is_int(passed) and _is_int(failed) and _is_int(not_run)):
            errors.append("cross_environment_counts_invalid")
        elif passed < 0 or failed < 0 or not_run < 0:
            errors.append("cross_environment_counts_negative")
        elif _is_int(denominator) and passed + failed + not_run != denominator:
            errors.append("cross_environment_counts_do_not_sum_to_denominator")
        if not _is_sha(entry.get("results_sha256")):
            errors.append("cross_environment_results_sha256_invalid")
    return errors


def _cross_sample_errors(value: Any, *, expected_total: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(value, list):
        return ["cross_sample_results_not_list"]
    if len(value) < MIN_CROSS_SAMPLES:
        errors.append("cross_sample_results_too_few")
    seen: set[str] = set()
    total = 0
    total_valid = True
    for entry in value:
        if not isinstance(entry, dict):
            errors.append("cross_sample_entry_not_object")
            continue
        _exact_fields(entry, _SAMPLE_RESULT_FIELDS, "cross_sample_entry", errors)
        group_id = entry.get("sample_group_id")
        if not _nonempty_str(group_id):
            errors.append("cross_sample_group_id_invalid")
        elif group_id in seen:
            errors.append(f"cross_sample_duplicate_group_id:{group_id}")
        else:
            seen.add(group_id)
        count = entry.get("sample_count")
        passed = entry.get("passed")
        failed = entry.get("failed")
        not_run = entry.get("not_run")
        if not _is_int(count) or count < 1:
            errors.append("cross_sample_sample_count_invalid")
            total_valid = False
        else:
            total += count
        if not (_is_int(passed) and _is_int(failed) and _is_int(not_run)):
            errors.append("cross_sample_counts_invalid")
        elif passed < 0 or failed < 0 or not_run < 0:
            errors.append("cross_sample_counts_negative")
        elif _is_int(count) and passed + failed + not_run != count:
            errors.append("cross_sample_counts_do_not_sum_to_sample_count")
        if not _is_sha(entry.get("results_sha256")):
            errors.append("cross_sample_results_sha256_invalid")
    if total_valid and _is_int(expected_total) and total != expected_total:
        errors.append("cross_sample_counts_do_not_sum_to_held_out_total")
    return errors


def _claim_scope_errors(claim_scope: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(claim_scope, dict):
        return ["claim_scope_not_object"]
    _exact_fields(claim_scope, _CLAIM_SCOPE_FIELDS, "claim_scope", errors)
    for key in ("format", "architecture", "environment"):
        if not _nonempty_str(claim_scope.get(key)):
            errors.append(f"claim_scope_{key}_invalid")
    for key in ("defect_mechanisms", "repair_backends"):
        values = claim_scope.get(key)
        if (
            not isinstance(values, list)
            or not values
            or any(not _nonempty_str(item) for item in values)
            or len(set(values)) != len(values)
        ):
            errors.append(f"claim_scope_{key}_invalid")
    excluded = claim_scope.get("excluded_scope")
    if not isinstance(excluded, list) or any(not _nonempty_str(item) for item in excluded):
        errors.append("claim_scope_excluded_scope_invalid")
    assumptions = claim_scope.get("assumptions")
    if (
        not isinstance(assumptions, list)
        or not assumptions
        or any(not _nonempty_str(item) for item in assumptions)
    ):
        errors.append("claim_scope_assumptions_invalid")
    return errors


def _evaluation_errors(
    evaluation: Any,
    *,
    issuer_identity: str | None,
    verifier_identity: str | None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(evaluation, dict):
        return ["invalid_evaluation:not_object"]
    _exact_fields(evaluation, _EVALUATION_FIELDS, "evaluation", errors)
    evaluator_id = evaluation.get("evaluator_id")
    if not _nonempty_str(evaluator_id):
        errors.append("evaluator_id_invalid")
    elif evaluator_id in {issuer_identity, verifier_identity}:
        errors.append("evaluator_not_independent_of_issuer_or_verifier")
    if not _nonempty_str(evaluation.get("evaluator_organization")):
        errors.append("evaluator_organization_invalid")
    if evaluation.get("evaluator_independence") != "independent_of_profile_author":
        errors.append("evaluator_independence_invalid")
    dataset_id = evaluation.get("dataset_id")
    development_suite_id = evaluation.get("development_suite_id")
    if not _nonempty_str(dataset_id):
        errors.append("dataset_id_invalid")
    if not _nonempty_str(development_suite_id):
        errors.append("development_suite_id_invalid")
    if _nonempty_str(dataset_id) and _nonempty_str(development_suite_id):
        if dataset_id == development_suite_id:
            errors.append("development_suite_is_held_out_dataset")
    if evaluation.get("dataset_split") not in {"held_out", "sealed"}:
        errors.append("dataset_split_invalid")
    if not _is_sha(evaluation.get("dataset_commitment_sha256")):
        errors.append("dataset_commitment_sha256_invalid")
    development_count = evaluation.get("development_test_count")
    if not _is_int(development_count) or development_count < 1:
        errors.append("development_test_count_invalid")
    held_out_count = evaluation.get("held_out_sample_count")
    denominator = evaluation.get("denominator")
    if not _is_int(held_out_count) or held_out_count < 1:
        errors.append("held_out_sample_count_invalid")
    if not _is_int(denominator) or denominator < 1:
        errors.append("denominator_invalid")
    elif _is_int(held_out_count) and denominator != held_out_count:
        errors.append("denominator_mismatch")
    if not _is_sha(evaluation.get("per_sample_results_sha256")):
        errors.append("per_sample_results_sha256_invalid")
    distinct_binaries = evaluation.get("distinct_binaries")
    if not _is_int(distinct_binaries) or distinct_binaries < MIN_HELD_OUT_BINARIES:
        errors.append("distinct_binaries_below_minimum")
    environment_count = evaluation.get("environment_count")
    if not _is_int(environment_count) or environment_count < MIN_ENVIRONMENTS:
        errors.append("environment_count_below_minimum")
    if _is_int(environment_count):
        cross_env = evaluation.get("cross_environment_results")
        if isinstance(cross_env, list) and environment_count != len(cross_env):
            errors.append("environment_count_mismatch")
    failure_count = evaluation.get("failure_count")
    if not _is_int(failure_count) or failure_count < 0:
        errors.append("failure_count_invalid")
    excluded_count = evaluation.get("excluded_count")
    if not _is_int(excluded_count) or excluded_count < 0:
        errors.append("excluded_count_invalid")
    failures_errors, failures = _entry_list_errors(
        evaluation.get("failures"),
        label="failures",
        count=failure_count,
        count_label="failure_count",
    )
    errors.extend(failures_errors)
    excluded_errors, excluded = _entry_list_errors(
        evaluation.get("excluded_samples"),
        label="excluded_samples",
        count=excluded_count,
        count_label="excluded_count",
    )
    errors.extend(excluded_errors)
    if failures is not None and excluded is not None:
        failure_ids = {
            entry.get("sample_id") for entry in failures if isinstance(entry.get("sample_id"), str)
        }
        for entry in excluded:
            sample_id = entry.get("sample_id")
            if isinstance(sample_id, str) and sample_id in failure_ids:
                errors.append(f"excluded_sample_also_failed:{sample_id}")
    errors.extend(
        _cross_environment_errors(
            evaluation.get("cross_environment_results"),
            expected_denominator=held_out_count,
        )
    )
    errors.extend(
        _cross_sample_errors(
            evaluation.get("cross_sample_results"),
            expected_total=held_out_count,
        )
    )
    errors.extend(_claim_scope_errors(evaluation.get("claim_scope")))
    return errors


def _artifact_errors(artifacts: Any, *, artifact_root: str | Path | None) -> list[str]:
    errors: list[str] = []
    if not isinstance(artifacts, list):
        errors.append("artifacts_not_list")
        return errors
    if not artifacts:
        errors.append("artifacts_missing")
    root: Path | None = None
    if artifact_root is None:
        errors.append("artifact_root_required")
    else:
        root = Path(artifact_root)
        if not root.is_dir():
            errors.append("artifact_root_not_directory")
            root = None
        else:
            root = root.resolve()
    seen_ids: set[str] = set()
    seen_paths: set[str] = set()
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            errors.append("artifact_not_object")
            continue
        _exact_fields(artifact, _ARTIFACT_FIELDS, "artifact", errors)
        artifact_id = artifact.get("artifact_id")
        if not _nonempty_str(artifact_id):
            errors.append("artifact_id_invalid")
            artifact_id = None
        elif artifact_id in seen_ids:
            errors.append(f"duplicate_artifact_id:{artifact_id}")
        else:
            seen_ids.add(artifact_id)
        path_value = artifact.get("path")
        safe_path = False
        if not _nonempty_str(path_value):
            errors.append(f"artifact_path_invalid:{artifact_id or '?'}")
        else:
            relative = Path(path_value)
            if relative.is_absolute() or ".." in relative.parts or "\\" in path_value:
                errors.append(f"artifact_path_invalid:{artifact_id or '?'}")
            elif path_value in seen_paths:
                errors.append(f"duplicate_artifact_path:{path_value}")
            else:
                seen_paths.add(path_value)
                safe_path = True
        if not _is_sha(artifact.get("sha256")):
            errors.append(f"artifact_sha256_invalid:{artifact_id or '?'}")
        declared_bytes = artifact.get("bytes")
        if not _is_int(declared_bytes) or declared_bytes < 1:
            errors.append(f"artifact_bytes_invalid:{artifact_id or '?'}")
        if not _nonempty_str(artifact.get("media_type")):
            errors.append(f"artifact_media_type_invalid:{artifact_id or '?'}")
        if root is None or not safe_path or artifact_id is None:
            continue
        candidate = root / path_value
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root)
        except (OSError, ValueError):
            errors.append(f"artifact_path_escapes_root:{artifact_id}")
            continue
        current = root
        symlink_component: Path | None = None
        for part in Path(path_value).parts:
            current = current / part
            if current.is_symlink():
                symlink_component = current
                break
        if symlink_component is not None:
            errors.append(f"artifact_path_is_symlink:{artifact_id}")
            continue
        if not resolved.is_file():
            errors.append(f"artifact_missing:{artifact_id}")
            continue
        actual_bytes = resolved.stat().st_size
        if _is_int(declared_bytes) and actual_bytes != declared_bytes:
            errors.append(f"artifact_size_mismatch:{artifact_id}")
        actual_sha = hashlib.sha256(resolved.read_bytes()).hexdigest()
        if isinstance(artifact.get("sha256"), str) and actual_sha != artifact["sha256"]:
            errors.append(f"artifact_sha256_mismatch:{artifact_id}")
    return errors


def _trust_root_errors(trust_root: Any) -> tuple[list[str], dict[str, _TrustKey]]:
    errors: list[str] = []
    keys: dict[str, _TrustKey] = {}
    if trust_root is None:
        return ["trust_root_required"], keys
    if not isinstance(trust_root, dict):
        return ["invalid_trust_root:not_object"], keys
    _exact_fields(trust_root, _TRUST_ROOT_FIELDS, "trust_root", errors)
    if trust_root.get("schema_version") != TRUST_ROOT_SCHEMA_VERSION:
        errors.append("trust_root_schema_version_invalid")
    raw_keys = trust_root.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        errors.append("trust_root_keys_invalid")
        return errors, keys
    seen_public: set[bytes] = set()
    for raw in raw_keys:
        if not isinstance(raw, dict):
            errors.append("trust_root_key_not_object")
            continue
        _exact_fields(raw, _TRUST_KEY_FIELDS, "trust_root_key", errors)
        key_id = raw.get("key_id")
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
            errors.append("trust_root_key_id_invalid")
            key_id = None
        elif key_id in keys:
            errors.append(f"trust_root_duplicate_key_id:{key_id}")
            key_id = None
        public_bytes: bytes | None = None
        public_b64 = raw.get("public_key_b64")
        if not isinstance(public_b64, str):
            errors.append(f"trust_root_public_key_invalid:{key_id or '?'}")
        else:
            try:
                public_bytes = base64.b64decode(public_b64, validate=True)
            except (binascii.Error, ValueError):
                errors.append(f"trust_root_public_key_invalid:{key_id or '?'}")
            else:
                if len(public_bytes) != 32:
                    errors.append(f"trust_root_public_key_invalid:{key_id or '?'}")
                    public_bytes = None
                elif public_bytes in seen_public:
                    errors.append(f"trust_root_duplicate_public_key:{key_id or '?'}")
                    public_bytes = None
                else:
                    seen_public.add(public_bytes)
        identity = raw.get("identity")
        organization = raw.get("organization")
        if not _nonempty_str(identity):
            errors.append(f"trust_root_identity_invalid:{key_id or '?'}")
        if not _nonempty_str(organization):
            errors.append(f"trust_root_organization_invalid:{key_id or '?'}")
        roles = raw.get("roles")
        if (
            not isinstance(roles, list)
            or not roles
            or any(role not in {ISSUER_ROLE, VERIFIER_ROLE} for role in roles)
            or len(set(roles)) != len(roles)
        ):
            errors.append(f"trust_root_roles_invalid:{key_id or '?'}")
            roles = []
        status = raw.get("status")
        if status not in {"active", "retired", "revoked"}:
            errors.append(f"trust_root_status_invalid:{key_id or '?'}")
        not_before = _parse_timestamp(raw.get("not_before"))
        not_after = _parse_timestamp(raw.get("not_after"))
        if not_before is None:
            errors.append(f"trust_root_not_before_invalid:{key_id or '?'}")
        if not_after is None:
            errors.append(f"trust_root_not_after_invalid:{key_id or '?'}")
        if not_before is not None and not_after is not None and not_after <= not_before:
            errors.append(f"trust_root_key_window_invalid:{key_id or '?'}")
        if (
            key_id is not None
            and public_bytes is not None
            and _nonempty_str(identity)
            and _nonempty_str(organization)
            and not_before is not None
            and not_after is not None
        ):
            keys[key_id] = _TrustKey(
                key_id=key_id,
                public_key=public_bytes,
                identity=identity,
                organization=organization,
                roles=tuple(roles),
                status=str(status),
                not_before=not_before,
                not_after=not_after,
            )
    return errors, keys


def _key_window_errors(
    key: _TrustKey, *, now_dt: datetime | None, signed_at_dt: datetime | None
) -> list[str]:
    errors: list[str] = []
    if key.status != "active":
        errors.append(f"trust_key_not_active:{key.key_id}")
    if now_dt is not None:
        if now_dt < key.not_before:
            errors.append(f"trust_key_not_yet_valid:{key.key_id}")
        if now_dt >= key.not_after:
            errors.append(f"trust_key_expired:{key.key_id}")
    if signed_at_dt is not None:
        if signed_at_dt < key.not_before or signed_at_dt >= key.not_after:
            errors.append(f"signature_outside_key_window:{key.key_id}")
    return errors


def _signature_errors(
    attestation: dict,
    *,
    issuer_identity: str | None,
    verifier_identity: str | None,
    trust_root: Any,
    now: str | None,
) -> list[str]:
    errors: list[str] = []
    signature = attestation.get("signature")
    if not isinstance(signature, dict):
        errors.append("invalid_signature:not_an_object")
        signature = {}
    else:
        _exact_fields(signature, _SIGNATURE_FIELDS, "signature", errors)
    algorithm = signature.get("algorithm")
    if algorithm != SIGNATURE_ALGORITHM:
        errors.append("signature_algorithm_invalid")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
        errors.append("signature_key_id_invalid")
        key_id = None
    signer = signature.get("signer")
    if not _nonempty_str(signer):
        errors.append("signature_signer_invalid")
        signer = None
    if signer is not None and issuer_identity is not None and signer != issuer_identity:
        errors.append("signature_signer_not_issuer")
    signed_sha = signature.get("signed_sha256")
    if not _is_sha(signed_sha):
        errors.append("signature_signed_sha256_invalid")
    signature_bytes: bytes | None = None
    signature_b64 = signature.get("signature_b64")
    if not isinstance(signature_b64, str):
        errors.append("signature_b64_invalid")
    else:
        try:
            signature_bytes = base64.b64decode(signature_b64, validate=True)
        except (binascii.Error, ValueError):
            errors.append("signature_b64_invalid")
        else:
            if len(signature_bytes) != 64:
                errors.append("signature_b64_invalid")
                signature_bytes = None
    signed_at_dt = _parse_timestamp(signature.get("signed_at"))
    if signed_at_dt is None:
        errors.append("signature_signed_at_invalid")
    now_dt, now_error = _reference_time(now)
    if now_error is not None:
        errors.append(now_error)
    if signed_at_dt is not None and now_dt is not None and signed_at_dt > now_dt:
        errors.append("signature_in_future")

    root_errors, keys = _trust_root_errors(trust_root)
    errors.extend(root_errors)
    signing_key: _TrustKey | None = None
    if key_id is not None and key_id in keys:
        signing_key = keys[key_id]
        if issuer_identity is not None and signing_key.identity != issuer_identity:
            errors.append("signature_key_identity_mismatch")
        if ISSUER_ROLE not in signing_key.roles:
            errors.append(f"trust_key_role_missing:{key_id}")
        errors.extend(_key_window_errors(signing_key, now_dt=now_dt, signed_at_dt=signed_at_dt))
    elif key_id is not None and not root_errors:
        errors.append(f"trust_key_unknown:{key_id}")

    if verifier_identity is not None:
        verifier_keys = [
            key
            for key in keys.values()
            if key.identity == verifier_identity and VERIFIER_ROLE in key.roles
        ]
        if not verifier_keys:
            errors.append("verifier_not_in_trust_root")
        elif not any(
            key.status == "active"
            and now_dt is not None
            and key.not_before <= now_dt < key.not_after
            for key in verifier_keys
        ):
            errors.append("verifier_trust_key_unusable")

    try:
        expected_sha = attestation_signed_sha256(attestation)
    except (TypeError, ValueError, OverflowError):
        errors.append("attestation_payload_unavailable")
        expected_sha = None
    if isinstance(signed_sha, str) and expected_sha is not None and signed_sha != expected_sha:
        errors.append("signature_payload_hash_mismatch")
    if (
        signing_key is not None
        and signature_bytes is not None
        and expected_sha is not None
        and signed_sha == expected_sha
    ):
        try:
            public_key = Ed25519PublicKey.from_public_bytes(signing_key.public_key)
            public_key.verify(signature_bytes, attestation_signed_bytes(attestation))
        except (InvalidSignature, ValueError):
            errors.append("signature_verification_failed")
    return errors


def capability_attestation_errors(
    attestation: Any,
    profile: Any,
    *,
    artifact_root: str | Path | None = None,
    trust_root: Any = None,
    now: str | None = None,
) -> list[str]:
    """Return fail-closed verification errors for one capability attestation."""

    errors: list[str] = []
    if not isinstance(attestation, dict):
        return ["invalid_attestation:not_object"]
    _exact_fields(attestation, _ATTESTATION_FIELDS, "attestation", errors)
    if attestation.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
        errors.append("attestation_schema_version_invalid")
    capability_id = attestation.get("capability_id")
    version = attestation.get("version")
    profile_sha = attestation.get("profile_sha256")
    if not _nonempty_str(capability_id):
        errors.append("capability_id_invalid")
    if not _is_int(version) or version < 1:
        errors.append("version_invalid")
    if not _is_sha(profile_sha):
        errors.append("profile_sha256_invalid")
    if not isinstance(profile, dict):
        errors.append("profile_invalid:not_an_object")
    else:
        if capability_id != profile.get("capability_id"):
            errors.append("capability_id_mismatch")
        if version != profile.get("version"):
            errors.append("capability_version_mismatch")
        try:
            expected_profile_sha = capability_profile_sha256(profile)
        except (TypeError, ValueError, OverflowError):
            errors.append("profile_hash_unavailable")
        else:
            if isinstance(profile_sha, str) and profile_sha != expected_profile_sha:
                errors.append("profile_sha256_mismatch")

    issuer_errors, issuer_identity, _issuer_org = _party_errors(
        attestation.get("issuer"), role="independent_issuer", label="issuer"
    )
    errors.extend(issuer_errors)
    verifier_errors, verifier_identity, _verifier_org = _party_errors(
        attestation.get("verifier"),
        role="independent_verifier",
        label="verifier",
    )
    errors.extend(verifier_errors)
    if (
        issuer_identity is not None
        and verifier_identity is not None
        and issuer_identity == verifier_identity
    ):
        errors.append("issuer_verifier_not_distinct")

    errors.extend(
        _evaluation_errors(
            attestation.get("evaluation"),
            issuer_identity=issuer_identity,
            verifier_identity=verifier_identity,
        )
    )
    errors.extend(_artifact_errors(attestation.get("artifacts"), artifact_root=artifact_root))
    errors.extend(
        _signature_errors(
            attestation,
            issuer_identity=issuer_identity,
            verifier_identity=verifier_identity,
            trust_root=trust_root,
            now=now,
        )
    )
    limitations = attestation.get("known_limitations")
    if (
        not isinstance(limitations, list)
        or not limitations
        or any(not _nonempty_str(item) for item in limitations)
    ):
        errors.append("known_limitations_required")
    return _dedupe(errors)
