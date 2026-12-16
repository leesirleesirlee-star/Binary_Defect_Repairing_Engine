"""Capability-profile matching and support-matrix helpers (P1-1, issue #300).

This analysis-module slice consumes the contract-owned CapabilityProfileV1
(ADR-0016) and answers one fail-closed question: does an observed capability
request fall inside a certified SUPPORTED profile?

It does not duplicate contract semantics: derivation and validation are
delegated to schemas.capability_semantics. A request is supported only when:

* the profile passes capability_profile_errors (including derived status,
  evidence completeness, lifecycle and dependency versions);
* derive_capability_status is SUPPORTED;
* the request matches the declared scope (format/architecture/environment/
  binary features/defect/repair/verification/guest).

Unsupported, analysis-only, experimental, stale, blocked and invalid profiles
return supported=False with explicit reason codes; selection refuses ambiguity.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from schemas.capability_ids import CAPABILITY_PROFILE_SCHEMA_VERSION
from schemas.capability_semantics import (
    capability_profile_errors,
    capability_profile_sha256,
    derive_capability_status,
)

ALLOWED_REQUEST_FIELDS: dict[str, set[str] | None] = {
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

SCALAR_PATHS: tuple[tuple[str, ...], ...] = (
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

LIST_PATHS: tuple[tuple[str, ...], ...] = (
    ("repair", "strategy_atoms"),
    ("verification", "proof_types"),
    ("verification", "oracle_profile_ids"),
)

TOOLCHAIN_PATH = ("analysis", "toolchain")


class CapabilityRegistryError(ValueError):
    """A capability profile source could not be loaded fail-closed."""

    def __init__(self, code: str, detail: str = "", errors: list[str] | None = None) -> None:
        self.code = code
        self.detail = detail
        self.errors = errors or []
        super().__init__(f"{code}: {detail}" if detail else code)


def _dedupe(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _get_path(data: Any, path: tuple[str, ...]) -> tuple[bool, Any]:
    current = data
    for key in path:
        if not isinstance(current, dict) or key not in current:
            return False, None
        current = current[key]
    return True, current


def request_errors(request: Any) -> list[str]:
    """Return structural request errors; empty means the request is well formed."""

    if not isinstance(request, dict):
        return ["invalid_request:not_object"]
    errors: list[str] = []
    for key, value in request.items():
        if key not in ALLOWED_REQUEST_FIELDS:
            errors.append(f"invalid_request:unknown_field:{key}")
            continue
        allowed = ALLOWED_REQUEST_FIELDS[key]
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
    for path in LIST_PATHS:
        present, value = _get_path(request, path)
        if present and value is not None and not isinstance(value, list):
            errors.append(f"invalid_request:{'.'.join(path)}_not_list")
    present, toolchain = _get_path(request, TOOLCHAIN_PATH)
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
    return _dedupe(errors)


def scope_mismatches(profile: dict, request: dict) -> list[str]:
    """Return scope_mismatch reasons for declared fields that differ from the request."""

    if not isinstance(profile, dict) or not isinstance(request, dict):
        return []
    declaration = profile.get("declaration")
    if not isinstance(declaration, dict):
        return ["scope_mismatch:declaration"]
    mismatches: list[str] = []
    for path in SCALAR_PATHS:
        present, requested = _get_path(request, path)
        if not present or requested is None:
            continue
        declared_present, declared = _get_path(declaration, path)
        if not declared_present or declared != requested:
            mismatches.append("scope_mismatch:" + ".".join(path))
    for path in LIST_PATHS:
        present, requested = _get_path(request, path)
        if not present or requested is None:
            continue
        if not isinstance(requested, list):
            mismatches.append("scope_mismatch:" + ".".join(path))
            continue
        declared_present, declared = _get_path(declaration, path)
        declared_list = declared if declared_present and isinstance(declared, list) else []
        for item in requested:
            if item not in declared_list:
                mismatches.append("scope_mismatch:" + ".".join(path) + ":" + str(item))
    present, requested_toolchain = _get_path(request, TOOLCHAIN_PATH)
    if present and requested_toolchain is not None:
        if not isinstance(requested_toolchain, list):
            mismatches.append("scope_mismatch:analysis.toolchain")
        else:
            declared_present, declared_toolchain = _get_path(declaration, TOOLCHAIN_PATH)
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
    return _dedupe(mismatches)


def _status_reasons(status: str) -> list[str]:
    return {
        "SUPPORTED": [],
        "EXPERIMENTAL": ["status_experimental"],
        "ANALYSIS_ONLY": ["status_analysis_only"],
        "UNSUPPORTED": ["status_unsupported"],
        "BLOCKED": ["status_blocked"],
        "STALE": ["status_stale"],
    }.get(status, ["status_unknown"])


def _safe_profile_sha(profile: Any) -> str | None:
    try:
        return capability_profile_sha256(profile) if isinstance(profile, dict) else None
    except (TypeError, ValueError, OverflowError):
        return None


def evaluate_capability_support(
    profile: dict,
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Evaluate one request against one capability profile, fail closed."""

    derived = derive_capability_status(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    profile_errors = capability_profile_errors(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    request_problems = request_errors(request)
    mismatches = scope_mismatches(profile, request) if not request_problems else []
    reasons: list[str] = []
    reasons.extend(request_problems)
    reasons.extend(f"invalid_profile:{error}" for error in profile_errors)
    reasons.extend(_status_reasons(derived))
    reasons.extend(mismatches)
    certification = profile.get("certification") if isinstance(profile, dict) else None
    certification = certification if isinstance(certification, dict) else {}
    result = {
        "supported": derived == "SUPPORTED"
        and not profile_errors
        and not mismatches
        and not request_problems,
        "status": derived,
        "reasons": _dedupe(reasons),
        "scope_mismatches": mismatches,
        "profile_errors": profile_errors,
        "request_errors": request_problems,
        "capability_profile_sha256": _safe_profile_sha(profile),
        "valid_until": certification.get("valid_until"),
        "revoked_at": certification.get("revoked_at"),
        "certification_version": certification.get("certification_version"),
    }
    if isinstance(profile, dict):
        result["capability_id"] = profile.get("capability_id")
        result["version"] = profile.get("version")
    return result


def load_capability_profiles(
    paths: Iterable[str | Path],
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> list[dict]:
    """Load and validate CapabilityProfileV1 documents from files or directories.

    Directories scan *.json and skip non-profile JSON (for example schema
    examples of declaration/evidence). Explicitly named files must be
    CapabilityProfileV1 documents and valid at the supplied reference time.
    """

    explicit: list[tuple[Path, bool]] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            explicit.extend((item, False) for item in sorted(path.glob("*.json")))
        else:
            explicit.append((path, True))
    profiles: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for path, is_explicit in explicit:
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CapabilityRegistryError("unreadable_profile", f"{path.name}: {exc}") from exc
        if not isinstance(document, dict) or (
            document.get("schema_version") != CAPABILITY_PROFILE_SCHEMA_VERSION
        ):
            if is_explicit:
                raise CapabilityRegistryError("not_a_capability_profile", path.name)
            continue
        errors = capability_profile_errors(
            document, now=now, current_dependency_versions=current_dependency_versions
        )
        if errors:
            raise CapabilityRegistryError(
                "invalid_capability_profile", f"{path.name}: {errors[0]}", errors
            )
        key = (str(document.get("capability_id")), int(document.get("version", 0)))
        if key in seen:
            raise CapabilityRegistryError("duplicate_capability_profile", f"{key[0]}@{key[1]}")
        seen.add(key)
        profiles.append(document)
    return sorted(
        profiles, key=lambda item: (str(item.get("capability_id")), int(item.get("version", 0)))
    )


def _candidate_summary(result: dict) -> dict:
    return {
        "capability_id": result.get("capability_id"),
        "version": result.get("version"),
        "status": result.get("status"),
        "supported": result.get("supported"),
        "capability_profile_sha256": result.get("capability_profile_sha256"),
    }


def select_capability_profile(
    profiles: Iterable[dict],
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Select exactly one scope-matching valid capability profile, or fail closed."""

    request_problems = request_errors(request)
    if request_problems:
        return {
            "selected": None,
            "supported": False,
            "status": None,
            "reason": "invalid_request",
            "reasons": list(request_problems),
            "candidates": [],
        }
    evaluations: list[tuple[dict, dict]] = []
    for profile in profiles:
        evaluation = evaluate_capability_support(
            profile, request, now=now, current_dependency_versions=current_dependency_versions
        )
        if evaluation["scope_mismatches"]:
            continue
        evaluations.append((profile, evaluation))
    valid = [item for item in evaluations if not item[1]["profile_errors"]]
    invalid = [item for item in evaluations if item[1]["profile_errors"]]
    if not valid:
        if invalid:
            return {
                "selected": None,
                "supported": False,
                "status": None,
                "reason": "invalid_capability_profile",
                "reasons": _dedupe(
                    f"invalid_profile:{error}"
                    for _, evaluation in invalid
                    for error in evaluation["profile_errors"]
                ),
                "candidates": [_candidate_summary(evaluation) for _, evaluation in invalid],
            }
        return {
            "selected": None,
            "supported": False,
            "status": None,
            "reason": "no_capability_profile_match",
            "reasons": ["no_capability_profile_match"],
            "candidates": [],
        }
    if len(valid) > 1:
        return {
            "selected": None,
            "supported": False,
            "status": None,
            "reason": "ambiguous_capability_profiles",
            "reasons": ["ambiguous_capability_profiles"],
            "candidates": [_candidate_summary(evaluation) for _, evaluation in valid],
        }
    profile, evaluation = valid[0]
    result = dict(evaluation)
    result["selected"] = {
        "capability_id": profile.get("capability_id"),
        "version": profile.get("version"),
        "capability_profile_sha256": evaluation.get("capability_profile_sha256"),
    }
    result["reason"] = None
    result["candidates"] = [_candidate_summary(evaluation)]
    return result


def support_matrix(
    profiles: Iterable[dict],
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> list[dict]:
    """Return a compact per-profile support matrix row for API/GUI consumers."""

    rows: list[dict] = []
    for profile in profiles:
        evaluation = evaluate_capability_support(
            profile, {}, now=now, current_dependency_versions=current_dependency_versions
        )
        declaration = profile.get("declaration") if isinstance(profile, dict) else {}
        declaration = declaration if isinstance(declaration, dict) else {}
        evidence = profile.get("evidence") if isinstance(profile, dict) else {}
        evidence = evidence if isinstance(evidence, dict) else {}
        tests = evidence.get("tests") if isinstance(evidence.get("tests"), list) else []
        counts: dict[str, dict[str, int]] = {
            kind: {"total": 0, "passed": 0} for kind in ("positive", "negative", "attack")
        }
        for test in tests:
            if not isinstance(test, dict):
                continue
            kind = test.get("kind")
            if kind not in counts:
                continue
            counts[kind]["total"] += 1
            if test.get("status") == "passed":
                counts[kind]["passed"] += 1
        refs = (
            evidence.get("evidence_refs") if isinstance(evidence.get("evidence_refs"), list) else []
        )
        certification = profile.get("certification") if isinstance(profile, dict) else {}
        certification = certification if isinstance(certification, dict) else {}
        architecture = declaration.get("architecture") if isinstance(declaration, dict) else {}
        binary_features = (
            declaration.get("binary_features") if isinstance(declaration, dict) else {}
        )
        defect = declaration.get("defect") if isinstance(declaration, dict) else {}
        repair = declaration.get("repair") if isinstance(declaration, dict) else {}
        verification = declaration.get("verification") if isinstance(declaration, dict) else {}
        guest = declaration.get("guest") if isinstance(declaration, dict) else {}
        rows.append(
            {
                "capability_id": evaluation.get("capability_id"),
                "version": evaluation.get("version"),
                "capability_profile_sha256": evaluation.get("capability_profile_sha256"),
                "derived_status": evaluation.get("status"),
                "stored_status": certification.get("derived_status"),
                "supported": evaluation.get("supported"),
                "reasons": evaluation.get("reasons", []),
                "profile_errors": evaluation.get("profile_errors", []),
                "certification_version": evaluation.get("certification_version"),
                "valid_until": evaluation.get("valid_until"),
                "revoked_at": evaluation.get("revoked_at"),
                "known_limitations": profile.get("known_limitations", [])
                if isinstance(profile, dict)
                else [],
                "declaration_summary": {
                    "format": declaration.get("format"),
                    "architecture": architecture,
                    "elf_type": binary_features.get("elf_type")
                    if isinstance(binary_features, dict)
                    else None,
                    "pie": binary_features.get("pie")
                    if isinstance(binary_features, dict)
                    else None,
                    "stripped": binary_features.get("stripped")
                    if isinstance(binary_features, dict)
                    else None,
                    "defect_mechanism": defect.get("mechanism")
                    if isinstance(defect, dict)
                    else None,
                    "site_kind": defect.get("site_kind") if isinstance(defect, dict) else None,
                    "repair_backend_id": repair.get("backend_id")
                    if isinstance(repair, dict)
                    else None,
                    "proof_types": verification.get("proof_types")
                    if isinstance(verification, dict)
                    else [],
                    "oracle_profile_ids": verification.get("oracle_profile_ids")
                    if isinstance(verification, dict)
                    else [],
                    "guest_profile_id": guest.get("profile_id")
                    if isinstance(guest, dict)
                    else None,
                },
                "evidence_counts": counts,
                "evidence_ref_kinds": sorted(
                    {ref.get("kind") for ref in refs if isinstance(ref, dict)}
                ),
            }
        )
    return sorted(
        rows, key=lambda row: (str(row.get("capability_id")), int(row.get("version") or 0))
    )
