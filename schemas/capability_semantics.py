"""Reference semantics for CapabilityProfileV1 certification (ADR-0016, issue #300).

This module derives and validates capability support levels from a declaration,
hash-bound test evidence and certification/lifecycle fields. It does not read
files, execute candidates or trust a hand-written SUPPORTED status:

* revocation or revocation_reason => BLOCKED;
* expired valid_until or changed/missing dependency_versions => STALE;
* lifecycle checks use an explicit UTC reference time; when now is omitted the
  actual current UTC time is used. A missing or incomplete current dependency
  snapshot is fail-closed and can never verify a supported lifecycle;
* this slice is self-assembled only: a declared repair backend is at most
  EXPERIMENTAL. SUPPORTED is reserved for future independently signed and
  artifact-verified evidence bundles and is never derived here. A stored
  SUPPORTED status is rejected with supported_requires_independent_attestation;
* analysis-only declaration => ANALYSIS_ONLY; otherwise UNSUPPORTED.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from schemas.capability_ids import (
    ABI_IDS,
    ANALYSIS_TOOL_IDS,
    ARCHITECTURE_IDS,
    BITNESS_VALUES,
    CAPABILITY_DECLARATION_SCHEMA_VERSION,
    CAPABILITY_EVIDENCE_SCHEMA_VERSION,
    CAPABILITY_PROFILE_SCHEMA_VERSION,
    CERTIFICATION_RULE_VERSION,
    CERTIFICATION_TRIGGER_IDS,
    DEFECT_MECHANISM_IDS,
    DEPENDENCY_KEYS,
    ELF_TYPE_IDS,
    ENDIANNESS_IDS,
    EVIDENCE_REF_KINDS,
    FORMAT_IDS,
    GUEST_PROFILE_IDS,
    LINKAGE_IDS,
    ORACLE_PROFILE_IDS,
    OS_IDS,
    PROOF_TYPE_IDS,
    RELOCATION_IDS,
    REPAIR_BACKEND_IDS,
    REQUIRED_PROOF_TYPES,
    SITE_KIND_IDS,
    STRATEGY_ATOM_IDS,
    SUPPORT_LEVELS,
    TEST_KIND_IDS,
    TEST_STATUS_IDS,
)

CAPABILITY_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{2,127}$")
TEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
CWE_PATTERN = re.compile(r"^CWE-[0-9]+$")
REQUIRED_EVIDENCE_REF_KINDS = ("compliance_proof", "behaviour_proof")
SELF_DECLARED_MAX_STATUS = "EXPERIMENTAL"

# Complete normalized capability request shape shared by execution consumers.
CAPABILITY_REQUEST_ALLOWED_FIELDS: dict[str, set[str] | None] = {
    "format": None,
    "architecture": {"isa", "bitness", "endianness"},
    "environment": {"os", "abi", "loader", "runtime"},
    "binary_features": {"elf_type", "pie", "stripped", "relocation", "linkage"},
    "defect": {"mechanism", "site_kind", "cwe", "description"},
    "analysis": {"toolchain", "parser_version"},
    "repair": {"backend_id", "backend_version", "strategy_atoms"},
    "verification": {"verifier_id", "proof_types", "oracle_profile_ids"},
    "guest": {"profile_id", "guest_image_sha256"},
}
CAPABILITY_REQUEST_SCALAR_PATHS: tuple[tuple[str, ...], ...] = (
    ("format",),
    ("architecture", "isa"),
    ("architecture", "bitness"),
    ("architecture", "endianness"),
    ("environment", "os"),
    ("environment", "abi"),
    ("environment", "loader"),
    ("environment", "runtime"),
    ("binary_features", "elf_type"),
    ("binary_features", "pie"),
    ("binary_features", "stripped"),
    ("binary_features", "relocation"),
    ("binary_features", "linkage"),
    ("defect", "mechanism"),
    ("defect", "site_kind"),
    ("defect", "cwe"),
    ("defect", "description"),
    ("analysis", "parser_version"),
    ("repair", "backend_id"),
    ("repair", "backend_version"),
    ("verification", "verifier_id"),
    ("guest", "profile_id"),
    ("guest", "guest_image_sha256"),
)
CAPABILITY_REQUEST_LIST_PATHS: tuple[tuple[str, ...], ...] = (
    ("repair", "strategy_atoms"),
    ("verification", "proof_types"),
    ("verification", "oracle_profile_ids"),
)
CAPABILITY_REQUEST_TOOLCHAIN_PATH = ("analysis", "toolchain")
CAPABILITY_REQUEST_REQUIRED_SCALAR_PATHS: tuple[tuple[str, ...], ...] = (
    ("format",),
    ("architecture", "isa"),
    ("architecture", "bitness"),
    ("architecture", "endianness"),
    ("environment", "os"),
    ("environment", "abi"),
    ("binary_features", "elf_type"),
    ("binary_features", "pie"),
    ("binary_features", "stripped"),
    ("binary_features", "relocation"),
    ("binary_features", "linkage"),
    ("defect", "mechanism"),
    ("defect", "site_kind"),
    ("analysis", "parser_version"),
    ("repair", "backend_id"),
    ("repair", "backend_version"),
    ("verification", "verifier_id"),
    ("guest", "profile_id"),
    ("guest", "guest_image_sha256"),
)
CAPABILITY_REQUEST_REQUIRED_LIST_PATHS: tuple[tuple[str, ...], ...] = (
    ("repair", "strategy_atoms"),
    ("verification", "proof_types"),
    ("verification", "oracle_profile_ids"),
)
CAPABILITY_REQUEST_REQUIRED_LABELS: tuple[str, ...] = tuple(
    ".".join(path)
    for path in CAPABILITY_REQUEST_REQUIRED_SCALAR_PATHS
    + CAPABILITY_REQUEST_REQUIRED_LIST_PATHS
    + (CAPABILITY_REQUEST_TOOLCHAIN_PATH,)
)


def canonical_json(value: Any) -> str:
    """Canonical JSON used for capability profile hashing (sorted, compact)."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def capability_profile_sha256(profile: dict) -> str:
    """Domain-separated SHA-256 of a CapabilityProfileV1 document."""

    payload = ("CapabilityProfileV1\n" + canonical_json(profile)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PATTERN.fullmatch(value))


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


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
    """Resolve a UTC reference time; omitted now means the actual current UTC time.

    An explicit malformed timestamp is not silently ignored: lifecycle checks
    fail closed with invalid_reference_time:now.
    """

    if now is None:
        return datetime.now(UTC), None
    parsed = _parse_timestamp(now)
    if parsed is None:
        return None, "invalid_reference_time:now"
    return parsed, None


def _requires_dependency_snapshot(profile: dict) -> bool:
    """Whether lifecycle verification requires a complete dependency snapshot."""

    certification = profile.get("certification")
    if not isinstance(certification, dict):
        return False
    if certification.get("certified_at") or certification.get("valid_until"):
        return True
    version = certification.get("certification_version")
    if _is_int(version) and version >= 1:
        return True
    declared = certification.get("dependency_versions")
    return isinstance(declared, dict) and bool(declared)


def _unique_nonempty_strings(value: Any, allowed: tuple[str, ...]) -> bool:
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(item, str) and item in allowed for item in value)
        and len(set(value)) == len(value)
    )


def declaration_errors(declaration: dict) -> list[str]:
    """Return semantic errors for CapabilityDeclarationV1."""

    if not isinstance(declaration, dict):
        return ["invalid_declaration: declaration is not an object"]
    errors: list[str] = []
    if declaration.get("schema_version") != CAPABILITY_DECLARATION_SCHEMA_VERSION:
        errors.append("schema_version_mismatch: declaration")
    capability_id = declaration.get("capability_id")
    if not isinstance(capability_id, str) or not CAPABILITY_ID_PATTERN.fullmatch(capability_id):
        errors.append("invalid_capability_id")
    version = declaration.get("version")
    if not _is_int(version) or version < 1:
        errors.append("invalid_version")
    if declaration.get("format") not in FORMAT_IDS:
        errors.append("invalid_format")

    architecture = declaration.get("architecture")
    if not isinstance(architecture, dict):
        errors.append("invalid_architecture")
    else:
        if architecture.get("isa") not in ARCHITECTURE_IDS:
            errors.append("invalid_architecture_isa")
        if architecture.get("bitness") not in BITNESS_VALUES:
            errors.append("invalid_architecture_bitness")
        if architecture.get("endianness") not in ENDIANNESS_IDS:
            errors.append("invalid_architecture_endianness")

    environment = declaration.get("environment")
    if not isinstance(environment, dict):
        errors.append("invalid_environment")
    else:
        if environment.get("os") not in OS_IDS:
            errors.append("invalid_environment_os")
        if environment.get("abi") not in ABI_IDS:
            errors.append("invalid_environment_abi")
        for key in ("loader", "runtime"):
            if key in environment and not _nonempty_str(environment[key]):
                errors.append(f"invalid_environment_{key}")

    features = declaration.get("binary_features")
    if not isinstance(features, dict):
        errors.append("invalid_binary_features")
    else:
        if features.get("elf_type") not in ELF_TYPE_IDS:
            errors.append("invalid_binary_features_elf_type")
        for key in ("pie", "stripped"):
            if not isinstance(features.get(key), bool):
                errors.append(f"invalid_binary_features_{key}")
        if features.get("relocation") not in RELOCATION_IDS:
            errors.append("invalid_binary_features_relocation")
        if features.get("linkage") not in LINKAGE_IDS:
            errors.append("invalid_binary_features_linkage")

    defect = declaration.get("defect")
    if not isinstance(defect, dict):
        errors.append("invalid_defect")
    else:
        if defect.get("mechanism") not in DEFECT_MECHANISM_IDS:
            errors.append("invalid_defect_mechanism")
        if defect.get("site_kind") not in SITE_KIND_IDS:
            errors.append("invalid_defect_site_kind")
        if "cwe" in defect and not (
            isinstance(defect["cwe"], str) and CWE_PATTERN.fullmatch(defect["cwe"])
        ):
            errors.append("invalid_defect_cwe")
        if "description" in defect and not _nonempty_str(defect["description"]):
            errors.append("invalid_defect_description")

    analysis = declaration.get("analysis")
    if not isinstance(analysis, dict):
        errors.append("invalid_analysis")
    else:
        if not _nonempty_str(analysis.get("parser_version")):
            errors.append("invalid_analysis_parser_version")
        toolchain = analysis.get("toolchain")
        if not isinstance(toolchain, list):
            errors.append("invalid_analysis_toolchain")
        else:
            seen_tools: set[tuple[str, str]] = set()
            for entry in toolchain:
                if not isinstance(entry, dict):
                    errors.append("invalid_analysis_toolchain_entry")
                    continue
                tool_id = entry.get("tool_id")
                tool_version = entry.get("tool_version")
                if tool_id not in ANALYSIS_TOOL_IDS:
                    errors.append(f"invalid_analysis_tool_id:{tool_id}")
                if not _nonempty_str(tool_version):
                    errors.append(f"invalid_analysis_tool_version:{tool_id}")
                key = (str(tool_id), str(tool_version))
                if key in seen_tools:
                    errors.append(f"duplicate_analysis_tool:{tool_id}")
                seen_tools.add(key)

    repair = declaration.get("repair")
    if not isinstance(repair, dict):
        errors.append("invalid_repair")
    else:
        backend_id = repair.get("backend_id")
        backend_version = repair.get("backend_version")
        atoms = repair.get("strategy_atoms")
        if backend_id is None:
            if backend_version is not None:
                errors.append("repair_backend_version_without_backend")
            if not isinstance(atoms, list):
                errors.append("invalid_repair_strategy_atoms")
            elif atoms:
                errors.append("repair_strategy_atoms_without_backend")
        else:
            if backend_id not in REPAIR_BACKEND_IDS:
                errors.append(f"invalid_repair_backend_id:{backend_id}")
            if not _nonempty_str(backend_version):
                errors.append("invalid_repair_backend_version")
            if not _unique_nonempty_strings(atoms, STRATEGY_ATOM_IDS):
                errors.append("invalid_repair_strategy_atoms")

    verification = declaration.get("verification")
    if not isinstance(verification, dict):
        errors.append("invalid_verification")
    else:
        if not _nonempty_str(verification.get("verifier_id")):
            errors.append("invalid_verification_verifier_id")
        for field, allowed in (
            ("proof_types", PROOF_TYPE_IDS),
            ("oracle_profile_ids", ORACLE_PROFILE_IDS),
        ):
            value = verification.get(field)
            if (
                not isinstance(value, list)
                or any(item not in allowed for item in value)
                or len(set(value)) != len(value)
            ):
                errors.append(f"invalid_verification_{field}")

    guest = declaration.get("guest")
    if not isinstance(guest, dict):
        errors.append("invalid_guest")
    else:
        if guest.get("profile_id") not in GUEST_PROFILE_IDS:
            errors.append("invalid_guest_profile_id")
        if not _is_sha(guest.get("guest_image_sha256")):
            errors.append("invalid_guest_image_sha256")
    return errors


def evidence_errors(evidence: dict) -> list[str]:
    """Return semantic errors for CapabilityEvidenceV1."""

    if not isinstance(evidence, dict):
        return ["invalid_evidence: evidence is not an object"]
    errors: list[str] = []
    if evidence.get("schema_version") != CAPABILITY_EVIDENCE_SCHEMA_VERSION:
        errors.append("schema_version_mismatch: evidence")
    capability_id = evidence.get("capability_id")
    if not isinstance(capability_id, str) or not CAPABILITY_ID_PATTERN.fullmatch(capability_id):
        errors.append("invalid_evidence_capability_id")
    version = evidence.get("version")
    if not _is_int(version) or version < 1:
        errors.append("invalid_evidence_version")

    tests = evidence.get("tests")
    if not isinstance(tests, list):
        errors.append("invalid_evidence_tests")
        tests = []
    seen_tests: set[str] = set()
    for test in tests:
        if not isinstance(test, dict):
            errors.append("invalid_test_record")
            continue
        test_id = test.get("test_id")
        if not isinstance(test_id, str) or not TEST_ID_PATTERN.fullmatch(test_id):
            errors.append("invalid_test_id")
        elif test_id in seen_tests:
            errors.append(f"duplicate_test_id:{test_id}")
        else:
            seen_tests.add(test_id)
        if test.get("kind") not in TEST_KIND_IDS:
            errors.append(f"invalid_test_kind:{test_id}")
        if test.get("status") not in TEST_STATUS_IDS:
            errors.append(f"invalid_test_status:{test_id}")
        if not _nonempty_str(test.get("command")):
            errors.append(f"invalid_test_command:{test_id}")
        for hash_field in ("evidence_sha256", "run_record_sha256"):
            if not _is_sha(test.get(hash_field)):
                errors.append(f"invalid_test_{hash_field}:{test_id}")
        if "notes" in test and not isinstance(test["notes"], str):
            errors.append(f"invalid_test_notes:{test_id}")

    refs = evidence.get("evidence_refs")
    if not isinstance(refs, list):
        errors.append("invalid_evidence_refs")
        refs = []
    seen_refs: set[str] = set()
    for ref in refs:
        if not isinstance(ref, dict):
            errors.append("invalid_evidence_ref")
            continue
        ref_id = ref.get("ref_id")
        if not isinstance(ref_id, str) or not TEST_ID_PATTERN.fullmatch(ref_id):
            errors.append("invalid_evidence_ref_id")
        elif ref_id in seen_refs:
            errors.append(f"duplicate_evidence_ref_id:{ref_id}")
        else:
            seen_refs.add(ref_id)
        if ref.get("kind") not in EVIDENCE_REF_KINDS:
            errors.append(f"invalid_evidence_ref_kind:{ref_id}")
        if not _is_sha(ref.get("sha256")):
            errors.append(f"invalid_evidence_ref_sha256:{ref_id}")
        path = ref.get("path")
        if ref.get("kind") == "artifact":
            if not _nonempty_str(path):
                errors.append(f"missing_evidence_ref_path:{ref_id}")
            elif path.startswith("/") or ".." in path.split("/"):
                errors.append(f"invalid_evidence_ref_path:{ref_id}")
        elif "path" in ref and not _nonempty_str(path):
            errors.append(f"invalid_evidence_ref_path:{ref_id}")
    return errors


def _support_evidence_errors(declaration: dict, evidence: dict) -> list[str]:
    errors: list[str] = []
    tests = evidence.get("tests") if isinstance(evidence.get("tests"), list) else []
    by_kind: dict[str, list[dict]] = {kind: [] for kind in TEST_KIND_IDS}
    for test in tests:
        if isinstance(test, dict) and test.get("kind") in by_kind:
            by_kind[test["kind"]].append(test)
    for kind in TEST_KIND_IDS:
        if not by_kind[kind]:
            errors.append(f"missing_{kind}_test")
    for test in tests:
        if not isinstance(test, dict):
            errors.append("invalid_test_record")
            continue
        if test.get("status") != "passed":
            errors.append(f"test_not_passed:{test.get('test_id')}")
    refs = evidence.get("evidence_refs") if isinstance(evidence.get("evidence_refs"), list) else []
    if not refs:
        errors.append("missing_evidence_refs")
    ref_kinds = {ref.get("kind") for ref in refs if isinstance(ref, dict)}
    for kind in REQUIRED_EVIDENCE_REF_KINDS:
        if kind not in ref_kinds:
            errors.append(f"missing_{kind}_evidence")

    if not isinstance(declaration, dict):
        return errors
    analysis = declaration.get("analysis") if isinstance(declaration.get("analysis"), dict) else {}
    if not analysis.get("toolchain"):
        errors.append("missing_analysis_toolchain")
    repair = declaration.get("repair") if isinstance(declaration.get("repair"), dict) else {}
    if not repair.get("backend_id"):
        errors.append("missing_repair_backend")
    elif not repair.get("strategy_atoms"):
        errors.append("missing_strategy_atoms")
    verification = (
        declaration.get("verification") if isinstance(declaration.get("verification"), dict) else {}
    )
    proof_types = (
        verification.get("proof_types") if isinstance(verification.get("proof_types"), list) else []
    )
    for proof_type in REQUIRED_PROOF_TYPES:
        if proof_type not in proof_types:
            errors.append(f"missing_required_proof_type:{proof_type}")
    if not verification.get("oracle_profile_ids"):
        errors.append("missing_oracle_profile_ids")
    if not verification.get("verifier_id"):
        errors.append("missing_verifier_id")
    guest = declaration.get("guest") if isinstance(declaration.get("guest"), dict) else {}
    if not guest.get("profile_id"):
        errors.append("missing_guest_profile")
    if not _is_sha(guest.get("guest_image_sha256")):
        errors.append("invalid_guest_image_sha256")
    return errors


def _certification_complete_errors(certification: dict) -> list[str]:
    errors: list[str] = []
    version = certification.get("certification_version")
    if not _is_int(version) or version < 1:
        errors.append("invalid_certification_version")
    if certification.get("certification_rule_version") != CERTIFICATION_RULE_VERSION:
        errors.append("invalid_certification_rule_version")
    certified_at = _parse_timestamp(certification.get("certified_at"))
    valid_until = _parse_timestamp(certification.get("valid_until"))
    if certified_at is None or valid_until is None:
        errors.append("certification_dates_incomplete")
    elif valid_until <= certified_at:
        errors.append("valid_until_not_after_certified_at")
    triggers = certification.get("recertification_triggers")
    if not _unique_nonempty_strings(triggers, CERTIFICATION_TRIGGER_IDS):
        errors.append("invalid_recertification_triggers")
    dependencies = certification.get("dependency_versions")
    if not isinstance(dependencies, dict):
        errors.append("invalid_dependency_versions")
    else:
        for key in DEPENDENCY_KEYS:
            if not _nonempty_str(dependencies.get(key)):
                errors.append(f"missing_dependency_version:{key}")
    return errors


def dependency_changes(profile: dict, current_dependency_versions: dict) -> list[str]:
    """Return declared dependency keys whose current version differs or is missing."""

    if not isinstance(profile, dict) or not isinstance(current_dependency_versions, dict):
        return list(DEPENDENCY_KEYS)
    certification = profile.get("certification")
    if not isinstance(certification, dict):
        return list(DEPENDENCY_KEYS)
    declared = certification.get("dependency_versions")
    if not isinstance(declared, dict):
        return list(DEPENDENCY_KEYS)
    if not declared:
        return []
    changes: list[str] = []
    for key in DEPENDENCY_KEYS:
        if key not in declared or current_dependency_versions.get(key) != declared.get(key):
            changes.append(key)
    for key in current_dependency_versions:
        if key not in DEPENDENCY_KEYS and key not in changes:
            changes.append(key)
    return sorted(changes)


def derive_capability_status(
    profile: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> str:
    """Derive the support level from declaration, evidence and lifecycle.

    The derivation uses actual UTC when now is omitted and never returns
    SUPPORTED for self-assembled profiles. A missing or incomplete dependency
    snapshot yields STALE whenever lifecycle verification needs it.
    """

    if not isinstance(profile, dict):
        return "UNSUPPORTED"
    certification = (
        profile.get("certification") if isinstance(profile.get("certification"), dict) else {}
    )
    if certification.get("revoked_at") or certification.get("revocation_reason"):
        return "BLOCKED"
    now_dt, now_error = _reference_time(now)
    if now_error is not None or now_dt is None:
        return "STALE"
    certified_at = _parse_timestamp(certification.get("certified_at"))
    valid_until = _parse_timestamp(certification.get("valid_until"))
    if certified_at is not None and valid_until is not None and now_dt >= valid_until:
        return "STALE"
    if _requires_dependency_snapshot(profile):
        if not isinstance(current_dependency_versions, dict):
            return "STALE"
        for key in DEPENDENCY_KEYS:
            if not _nonempty_str(current_dependency_versions.get(key)):
                return "STALE"
        if dependency_changes(profile, current_dependency_versions):
            return "STALE"

    declaration = profile.get("declaration") if isinstance(profile.get("declaration"), dict) else {}
    repair = declaration.get("repair") if isinstance(declaration.get("repair"), dict) else {}
    analysis = declaration.get("analysis") if isinstance(declaration.get("analysis"), dict) else {}
    if repair.get("backend_id"):
        # Self-assembled evidence is untrusted; independent attestation is not
        # implemented in this slice, so SUPPORTED is unreachable.
        return SELF_DECLARED_MAX_STATUS
    if analysis.get("toolchain"):
        return "ANALYSIS_ONLY"
    return "UNSUPPORTED"


def capability_profile_errors(
    profile: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> list[str]:
    """Return semantic errors for CapabilityProfileV1; empty means valid."""

    if not isinstance(profile, dict):
        return ["invalid_profile: profile is not an object"]
    errors: list[str] = []
    effective_now, now_error = _reference_time(now)
    if now_error is not None:
        errors.append(now_error)
    if profile.get("schema_version") != CAPABILITY_PROFILE_SCHEMA_VERSION:
        errors.append("schema_version_mismatch: profile")
    capability_id = profile.get("capability_id")
    if not isinstance(capability_id, str) or not CAPABILITY_ID_PATTERN.fullmatch(capability_id):
        errors.append("invalid_capability_id")
    version = profile.get("version")
    if not _is_int(version) or version < 1:
        errors.append("invalid_version")

    declaration = profile.get("declaration")
    evidence = profile.get("evidence")
    if isinstance(declaration, dict):
        errors.extend(declaration_errors(declaration))
    else:
        errors.append("invalid_declaration")
    if isinstance(evidence, dict):
        errors.extend(evidence_errors(evidence))
    else:
        errors.append("invalid_evidence")
    if isinstance(declaration, dict) and isinstance(evidence, dict):
        if declaration.get("capability_id") != capability_id:
            errors.append("capability_id_mismatch: declaration")
        if evidence.get("capability_id") != capability_id:
            errors.append("capability_id_mismatch: evidence")
        if declaration.get("version") != version:
            errors.append("capability_version_mismatch: declaration")
        if evidence.get("version") != version:
            errors.append("capability_version_mismatch: evidence")

    limitations = profile.get("known_limitations")
    if (
        not isinstance(limitations, list)
        or not limitations
        or any(not _nonempty_str(item) for item in limitations)
    ):
        errors.append("known_limitations_required")

    certification = profile.get("certification")
    stored_status: Any = None
    if not isinstance(certification, dict):
        errors.append("invalid_certification")
    else:
        stored_status = certification.get("derived_status")
        if stored_status not in SUPPORT_LEVELS:
            errors.append("invalid_derived_status")
        cert_version = certification.get("certification_version")
        if not _is_int(cert_version) or cert_version < 0:
            errors.append("invalid_certification_version")
        if certification.get("certification_rule_version") != CERTIFICATION_RULE_VERSION:
            errors.append("invalid_certification_rule_version")
        for field in ("certified_at", "valid_until", "revoked_at"):
            value = certification.get(field)
            if value is not None and _parse_timestamp(value) is None:
                errors.append(f"invalid_timestamp:{field}")
        has_revoked_at = bool(certification.get("revoked_at"))
        has_reason = bool(certification.get("revocation_reason"))
        if has_revoked_at != has_reason:
            errors.append("revocation_fields_incomplete")
        has_certified_at = bool(certification.get("certified_at"))
        has_valid_until = bool(certification.get("valid_until"))
        if has_certified_at != has_valid_until:
            errors.append("certification_dates_incomplete")
        if _is_int(cert_version):
            if cert_version >= 1 and not (has_certified_at and has_valid_until):
                errors.append("certification_version_without_dates")
            if cert_version == 0 and (has_certified_at or has_valid_until):
                errors.append("certified_dates_without_version")
        certified_at = _parse_timestamp(certification.get("certified_at"))
        valid_until = _parse_timestamp(certification.get("valid_until"))
        if certified_at is not None and valid_until is not None:
            if valid_until <= certified_at:
                errors.append("valid_until_not_after_certified_at")
        now_dt = effective_now
        if now_dt is not None and certified_at is not None and certified_at > now_dt:
            errors.append("certification_in_future")
        triggers = certification.get("recertification_triggers")
        if not isinstance(triggers, list) or any(
            trigger not in CERTIFICATION_TRIGGER_IDS for trigger in triggers
        ):
            errors.append("invalid_recertification_trigger")
        elif len(set(triggers)) != len(triggers):
            errors.append("duplicate_recertification_trigger")
        dependencies = certification.get("dependency_versions")
        if not isinstance(dependencies, dict):
            errors.append("invalid_dependency_versions")
        else:
            for key, value in dependencies.items():
                if key not in DEPENDENCY_KEYS:
                    errors.append(f"invalid_dependency_key:{key}")
                if not _nonempty_str(value):
                    errors.append(f"invalid_dependency_version:{key}")
            if _requires_dependency_snapshot(profile) and dependencies:
                for key in DEPENDENCY_KEYS:
                    if not _nonempty_str(dependencies.get(key)):
                        errors.append(f"missing_dependency_version:{key}")

        requires_dependencies = _requires_dependency_snapshot(profile)
        if current_dependency_versions is None:
            if requires_dependencies:
                errors.append("dependency_versions_missing")
        elif not isinstance(current_dependency_versions, dict):
            errors.append("invalid_current_dependency_versions")
        elif requires_dependencies:
            for key in DEPENDENCY_KEYS:
                if not _nonempty_str(current_dependency_versions.get(key)):
                    errors.append(f"missing_current_dependency_version:{key}")
            for key in current_dependency_versions:
                if key not in DEPENDENCY_KEYS:
                    errors.append(f"invalid_current_dependency_key:{key}")

        if stored_status == "SUPPORTED":
            errors.append("supported_requires_independent_attestation")
            support_problems: list[str] = []
            if isinstance(declaration, dict) and isinstance(evidence, dict):
                support_problems.extend(_support_evidence_errors(declaration, evidence))
            support_problems.extend(_certification_complete_errors(certification))
            errors.extend(support_problems)
            if support_problems:
                errors.append("supported_requires_complete_evidence")

    derived = derive_capability_status(
        profile,
        now=now,
        current_dependency_versions=current_dependency_versions,
    )
    if stored_status in SUPPORT_LEVELS and stored_status != derived:
        errors.append(f"derived_status_mismatch: declared {stored_status} but derived {derived}")
        if stored_status == "SUPPORTED" and derived != "SUPPORTED":
            if "supported_requires_complete_evidence" not in errors:
                errors.append("supported_requires_complete_evidence")

    unique_errors: list[str] = []
    for error in errors:
        if error not in unique_errors:
            unique_errors.append(error)
    return unique_errors


def _request_get_path(data: Any, path: tuple[str, ...]) -> tuple[bool, Any]:
    current = data
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return False, None
        current = current[key]
    return True, current


def _request_dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def capability_request_errors(request: Any, *, require_complete_request: bool = True) -> list[str]:
    """Validate a capability request; execution callers keep the default strict mode.

    Missing required scope fields are reported as missing_scope_fields:<path>.
    Empty required lists are missing fields. Partial matching requires an
    explicit require_complete_request=False and is for display-only views.
    """

    if not isinstance(request, dict):
        errors = ["invalid_request:not_object"]
        if require_complete_request:
            errors.extend(
                f"missing_scope_fields:{label}" for label in CAPABILITY_REQUEST_REQUIRED_LABELS
            )
        return errors
    errors: list[str] = []
    for key, value in request.items():
        if key not in CAPABILITY_REQUEST_ALLOWED_FIELDS:
            errors.append(f"invalid_request:unknown_field:{key}")
            continue
        allowed = CAPABILITY_REQUEST_ALLOWED_FIELDS[key]
        if allowed is None:
            if not isinstance(value, str) or not value:
                errors.append(f"invalid_request:{key}_not_nonempty_string")
            continue
        if not isinstance(value, dict):
            errors.append(f"invalid_request:{key}_not_object")
            continue
        for nested_key in value:
            if nested_key not in allowed:
                errors.append(f"invalid_request:unknown_field:{key}.{nested_key}")
    for path in CAPABILITY_REQUEST_SCALAR_PATHS:
        present, value = _request_get_path(request, path)
        if not present or value is None:
            continue
        label = ".".join(path)
        if path[-1] in {"pie", "stripped"}:
            if not isinstance(value, bool):
                errors.append(f"invalid_request:{label}_not_boolean")
        elif path[-1] == "bitness":
            if not isinstance(value, int) or isinstance(value, bool):
                errors.append(f"invalid_request:{label}_not_integer")
        elif not isinstance(value, str):
            errors.append(f"invalid_request:{label}_not_string")
    for path in CAPABILITY_REQUEST_LIST_PATHS:
        present, value = _request_get_path(request, path)
        if not present or value is None:
            continue
        label = ".".join(path)
        if not isinstance(value, list):
            errors.append(f"invalid_request:{label}_not_list")
        elif any(not isinstance(item, str) or not item for item in value):
            errors.append(f"invalid_request:{label}_entry_not_nonempty_string")
    present, toolchain = _request_get_path(request, CAPABILITY_REQUEST_TOOLCHAIN_PATH)
    if present and toolchain is not None:
        if not isinstance(toolchain, list):
            errors.append("invalid_request:analysis.toolchain_not_list")
        else:
            for entry in toolchain:
                if not isinstance(entry, dict):
                    errors.append("invalid_request:analysis.toolchain_entry_not_object")
                    continue
                for key in entry:
                    if key not in {"tool_id", "tool_version"}:
                        errors.append(f"invalid_request:unknown_field:analysis.toolchain.{key}")
                for key in ("tool_id", "tool_version"):
                    if not isinstance(entry.get(key), str) or not entry.get(key):
                        errors.append(f"invalid_request:analysis.toolchain_entry_missing_{key}")
    if require_complete_request:
        for path in CAPABILITY_REQUEST_REQUIRED_SCALAR_PATHS:
            present, value = _request_get_path(request, path)
            if not present or value is None or (isinstance(value, str) and not value):
                errors.append(f"missing_scope_fields:{'.'.join(path)}")
        for path in CAPABILITY_REQUEST_REQUIRED_LIST_PATHS:
            present, value = _request_get_path(request, path)
            if not present or value is None or (isinstance(value, list) and not value):
                errors.append(f"missing_scope_fields:{'.'.join(path)}")
        present, toolchain = _request_get_path(request, CAPABILITY_REQUEST_TOOLCHAIN_PATH)
        if not present or toolchain is None or (isinstance(toolchain, list) and not toolchain):
            errors.append("missing_scope_fields:analysis.toolchain")
    return _request_dedupe(errors)


def capability_request_missing_fields(errors: list[str]) -> list[str]:
    """Extract the missing scope path labels from request errors."""

    return [error.split(":", 1)[1] for error in errors if error.startswith("missing_scope_fields:")]


def capability_request_scope_mismatches(profile: dict, request: dict) -> list[str]:
    """Return scope_mismatch reasons for declared fields present in the request."""

    if not isinstance(profile, dict) or not isinstance(request, dict):
        return []
    declaration = profile.get("declaration")
    if not isinstance(declaration, dict):
        return ["scope_mismatch:declaration"]
    mismatches: list[str] = []
    for path in CAPABILITY_REQUEST_SCALAR_PATHS:
        present, requested = _request_get_path(request, path)
        if not present or requested is None:
            continue
        declared_present, declared = _request_get_path(declaration, path)
        if not declared_present or declared != requested:
            mismatches.append("scope_mismatch:" + ".".join(path))
    for path in CAPABILITY_REQUEST_LIST_PATHS:
        present, requested = _request_get_path(request, path)
        if not present or requested is None:
            continue
        if not isinstance(requested, list):
            mismatches.append("scope_mismatch:" + ".".join(path))
            continue
        declared_present, declared = _request_get_path(declaration, path)
        declared_list = declared if declared_present and isinstance(declared, list) else []
        for item in requested:
            if item not in declared_list:
                mismatches.append("scope_mismatch:" + ".".join(path) + ":" + str(item))
    present, requested_toolchain = _request_get_path(request, CAPABILITY_REQUEST_TOOLCHAIN_PATH)
    if present and requested_toolchain is not None:
        if not isinstance(requested_toolchain, list):
            mismatches.append("scope_mismatch:analysis.toolchain")
        else:
            declared_present, declared_toolchain = _request_get_path(
                declaration, CAPABILITY_REQUEST_TOOLCHAIN_PATH
            )
            declared_entries = (
                declared_toolchain
                if declared_present and isinstance(declared_toolchain, list)
                else []
            )
            for entry in requested_toolchain:
                if not isinstance(entry, dict) or not any(
                    isinstance(declared_entry, dict)
                    and all(declared_entry.get(key) == value for key, value in entry.items())
                    for declared_entry in declared_entries
                ):
                    label = entry.get("tool_id", "?") if isinstance(entry, dict) else "?"
                    mismatches.append(f"scope_mismatch:analysis.toolchain:{label}")
    return _request_dedupe(mismatches)


def is_supported_within_scope(
    profile: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> bool:
    """Return True only for a valid profile whose derived status is SUPPORTED."""

    if capability_profile_errors(
        profile, now=now, current_dependency_versions=current_dependency_versions
    ):
        return False
    return (
        derive_capability_status(
            profile, now=now, current_dependency_versions=current_dependency_versions
        )
        == "SUPPORTED"
    )
