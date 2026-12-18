"""Evidence-derived capability certification workflow (P1-1, issue #300).

These helpers operationalise ADR-0016 lifecycle rules:

* certify_capability_profile builds a CapabilityProfileV1 from declaration +
  hash-bound evidence + lifecycle inputs and derives derived_status itself; the
  caller cannot hand-write SUPPORTED. In this slice self-assembled profiles are
  capped at EXPERIMENTAL; the reference time is the actual current UTC time when
  now is omitted (never certified_at), and a current dependency snapshot is
  required.
* refresh_capability_status recomputes STALE/BLOCKED after expiry, dependency
  change or revocation while leaving the original profile untouched; a missing
  or incomplete dependency snapshot fails closed.
* invalidation_reasons reports why a profile is no longer SUPPORTED; an omitted
  dependency snapshot is reported as dependency_versions_missing.
* revoke_capability_profile records revocation and recomputes BLOCKED.

All helpers fail closed with CapabilityCertificationError and validate the
resulting profile through schemas.capability_semantics.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from typing import Any

from schemas.capability_semantics import (
    capability_profile_errors,
    declaration_errors,
    dependency_changes,
    derive_capability_status,
    evidence_errors,
)


class CapabilityCertificationError(ValueError):
    """Capability certification/refresh/revocation could not be completed."""

    def __init__(self, code: str, detail: str = "", errors: list[str] | None = None) -> None:
        self.code = code
        self.detail = detail
        self.errors = errors or []
        super().__init__(f"{code}: {detail}" if detail else code)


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


def _raise_if_errors(context: str, errors: list[str]) -> None:
    if errors:
        raise CapabilityCertificationError(context, errors[0], errors)


def certify_capability_profile(
    declaration: dict,
    evidence: dict,
    *,
    known_limitations: list[str],
    certified_at: str,
    valid_until: str,
    dependency_versions: dict,
    recertification_triggers: list[str] | None = None,
    certification_version: int = 1,
    revoked_at: str | None = None,
    revocation_reason: str | None = None,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Build a validated profile whose derived_status is computed, not supplied."""

    _raise_if_errors("invalid_declaration", declaration_errors(declaration))
    _raise_if_errors("invalid_evidence", evidence_errors(evidence))
    if not isinstance(declaration, dict) or not isinstance(evidence, dict):
        raise CapabilityCertificationError("invalid_input", "declaration/evidence must be objects")
    if evidence.get("capability_id") != declaration.get("capability_id") or evidence.get(
        "version"
    ) != declaration.get("version"):
        raise CapabilityCertificationError(
            "capability_mismatch", "declaration and evidence identity differ"
        )
    if (
        not isinstance(known_limitations, list)
        or not known_limitations
        or any(not isinstance(item, str) or not item.strip() for item in known_limitations)
    ):
        raise CapabilityCertificationError(
            "invalid_known_limitations", "at least one non-empty limitation is required"
        )
    if not isinstance(certification_version, int) or isinstance(certification_version, bool):
        raise CapabilityCertificationError("invalid_certification", "certification_version")
    if not isinstance(dependency_versions, dict):
        raise CapabilityCertificationError("invalid_certification", "dependency_versions")
    if not isinstance(current_dependency_versions, dict):
        raise CapabilityCertificationError(
            "dependency_versions_missing",
            "current_dependency_versions is required to certify lifecycle status",
        )
    triggers = list(recertification_triggers) if recertification_triggers is not None else []
    profile = {
        "schema_version": "CapabilityProfileV1",
        "capability_id": declaration.get("capability_id"),
        "version": declaration.get("version"),
        "declaration": copy.deepcopy(declaration),
        "evidence": copy.deepcopy(evidence),
        "certification": {
            "certification_version": certification_version,
            "certification_rule_version": "CapabilityCertificationV1",
            "certified_at": certified_at,
            "valid_until": valid_until,
            "revoked_at": revoked_at,
            "revocation_reason": revocation_reason,
            "recertification_triggers": triggers,
            "dependency_versions": copy.deepcopy(dependency_versions),
            "derived_status": "UNSUPPORTED",
        },
        "known_limitations": list(known_limitations),
    }
    # Never default the reference time to certified_at: omitted now means the
    # actual current UTC time inside the contract semantics, so an old
    # certification window cannot be revived by omission.
    derived = derive_capability_status(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    profile["certification"]["derived_status"] = derived
    errors = capability_profile_errors(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    _raise_if_errors("invalid_capability_profile", errors)
    return profile


def refresh_capability_status(
    profile: dict,
    *,
    now: str,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Return a copy with derived_status recomputed (STALE/BLOCKED/SUPPORTED...)."""

    if not isinstance(profile, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "profile is not an object")
    if not isinstance(current_dependency_versions, dict):
        raise CapabilityCertificationError(
            "dependency_versions_missing",
            "current_dependency_versions is required to refresh lifecycle status",
        )
    refreshed = copy.deepcopy(profile)
    certification = refreshed.get("certification")
    if not isinstance(certification, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "certification missing")
    derived = derive_capability_status(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    certification["derived_status"] = derived
    errors = capability_profile_errors(
        refreshed, now=now, current_dependency_versions=current_dependency_versions
    )
    _raise_if_errors("invalid_capability_profile", errors)
    return refreshed


def invalidation_reasons(
    profile: dict,
    *,
    now: str,
    current_dependency_versions: dict | None = None,
) -> list[str]:
    """Return why the profile is invalidated: revoked/expired/dependency_changed."""

    if not isinstance(profile, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "profile is not an object")
    certification = profile.get("certification")
    if not isinstance(certification, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "certification missing")
    if certification.get("revoked_at") or certification.get("revocation_reason"):
        return ["revoked"]
    now_dt = _parse_timestamp(now)
    if now_dt is None:
        raise CapabilityCertificationError("invalid_reference_time", "now must be ISO-8601")
    reasons: list[str] = []
    valid_until = _parse_timestamp(certification.get("valid_until"))
    if valid_until is not None and now_dt >= valid_until:
        reasons.append("certification_expired")
    if not isinstance(current_dependency_versions, dict):
        reasons.append("dependency_versions_missing")
    else:
        for key in dependency_changes(profile, current_dependency_versions):
            reasons.append(f"dependency_changed:{key}")
    return reasons


def revoke_capability_profile(
    profile: dict,
    *,
    revoked_at: str,
    revocation_reason: str,
    now: str,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Return a copy with revocation recorded and derived_status BLOCKED."""

    if not isinstance(profile, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "profile is not an object")
    if not isinstance(revocation_reason, str) or not revocation_reason.strip():
        raise CapabilityCertificationError("invalid_revocation", "revocation_reason is required")
    if _parse_timestamp(revoked_at) is None:
        raise CapabilityCertificationError("invalid_revocation", "revoked_at must be ISO-8601")
    if not isinstance(current_dependency_versions, dict):
        raise CapabilityCertificationError(
            "dependency_versions_missing",
            "current_dependency_versions is required to revoke lifecycle status",
        )
    revoked = copy.deepcopy(profile)
    certification = revoked.get("certification")
    if not isinstance(certification, dict):
        raise CapabilityCertificationError("invalid_capability_profile", "certification missing")
    certification["revoked_at"] = revoked_at
    certification["revocation_reason"] = revocation_reason
    derived = derive_capability_status(
        revoked, now=now, current_dependency_versions=current_dependency_versions
    )
    certification["derived_status"] = derived
    errors = capability_profile_errors(
        revoked, now=now, current_dependency_versions=current_dependency_versions
    )
    _raise_if_errors("invalid_capability_profile", errors)
    return revoked
