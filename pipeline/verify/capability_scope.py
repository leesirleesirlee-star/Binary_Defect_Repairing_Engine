"""Verifier-side capability scope binding helpers (P1-1, issue #300).

OutcomeV2 already carries verified_scope.capability_profile (capability_id,
version string, sha256) and bindings.capability_profile_sha256. This module
adapts a contract-validated CapabilityProfileV1 (ADR-0016) to that scope
representation and validates an outcome binding against the profile fail-closed.

CapabilityProfileV1.version is an integer; OutcomeV2 represents the scope
version as a string, so this adapter serialises str(version). The adapter never
writes a verified claim itself and never changes the verifier's sole-writer
rule.

In this P1-1 slice self-assembled profiles are capped at EXPERIMENTAL by the
contract, so no binding can be verified as SUPPORTED. Binding helpers still
enforce the complete request, lifecycle and dependency-snapshot requirements so
missing scope fields, omitted/expired lifecycle context and forged profiles all
fail closed.
"""

from __future__ import annotations

from schemas.capability_ids import CAPABILITY_PROFILE_SCHEMA_VERSION
from schemas.capability_semantics import (
    capability_profile_errors,
    capability_profile_sha256,
    capability_request_errors,
    capability_request_missing_fields,
    capability_request_scope_mismatches,
    derive_capability_status,
)

SCOPE_FIELDS = ("capability_id", "version", "sha256")


class CapabilityScopeError(ValueError):
    """A capability profile cannot be turned into a verified capability scope."""

    def __init__(self, code: str, detail: str = "", errors: list[str] | None = None) -> None:
        self.code = code
        self.detail = detail
        self.errors = errors or []
        super().__init__(f"{code}: {detail}" if detail else code)


def _dedupe(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _is_sha(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _request_errors(
    profile: object,
    request: object,
    *,
    require_complete_request: bool,
) -> list[str]:
    request_problems = capability_request_errors(
        request, require_complete_request=require_complete_request
    )
    if request_problems:
        return request_problems
    if isinstance(profile, dict):
        return capability_request_scope_mismatches(profile, request)
    return []


def capability_scope_from_profile(
    profile: dict,
    *,
    request: dict | None = None,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    require_supported: bool = True,
    require_complete_request: bool = True,
) -> dict:
    """Build the OutcomeV2 verified_scope.capability_profile shape from a profile.

    Execution callers must supply a complete normalized request and a current
    dependency snapshot. Omitted now uses the actual current UTC time. Raises
    CapabilityScopeError when the profile/request fails contract semantics or
    when require_supported is true and the derived status is not SUPPORTED.
    """

    if not isinstance(profile, dict):
        raise CapabilityScopeError("invalid_capability_profile", "profile is not an object")
    if not isinstance(current_dependency_versions, dict):
        raise CapabilityScopeError(
            "dependency_versions_missing",
            "current_dependency_versions is required for capability binding",
            ["dependency_versions_missing"],
        )
    request_problems = capability_request_errors(
        request, require_complete_request=require_complete_request
    )
    if request_problems:
        missing = capability_request_missing_fields(request_problems)
        code = "missing_scope_fields" if missing else "invalid_capability_request"
        raise CapabilityScopeError(code, request_problems[0], request_problems)
    mismatches = capability_request_scope_mismatches(profile, request)
    if mismatches:
        raise CapabilityScopeError("capability_scope_mismatch", mismatches[0], mismatches)
    errors = capability_profile_errors(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    if errors:
        raise CapabilityScopeError("invalid_capability_profile", errors[0], errors)
    derived = derive_capability_status(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    if require_supported and derived != "SUPPORTED":
        raise CapabilityScopeError(
            "capability_not_supported",
            f"derived status is {derived}",
            [f"capability_not_supported:{derived}", "independent_verification_required"],
        )
    return {
        "capability_id": profile.get("capability_id"),
        "version": str(profile.get("version")),
        "sha256": capability_profile_sha256(profile),
    }


def validate_capability_scope(
    scope: object,
    profile: dict,
    *,
    request: dict | None = None,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    require_supported: bool = True,
    require_complete_request: bool = True,
) -> list[str]:
    """Return errors for a request/scope that does not match the profile, fail closed."""

    errors: list[str] = []
    dependency_provided = isinstance(current_dependency_versions, dict)
    if not dependency_provided:
        errors.append("dependency_versions_missing")
    request_problems = _request_errors(
        profile, request, require_complete_request=require_complete_request
    )
    errors.extend(request_problems)
    if not isinstance(profile, dict):
        errors.append("capability_profile_invalid:profile is not an object")
        return _dedupe(errors)
    profile_errors = capability_profile_errors(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    errors.extend(f"capability_profile_invalid:{error}" for error in profile_errors)
    derived = derive_capability_status(
        profile, now=now, current_dependency_versions=current_dependency_versions
    )
    if require_supported and derived != "SUPPORTED":
        errors.append(f"capability_not_supported:{derived}")
        errors.append("independent_verification_required")
    if not isinstance(scope, dict):
        errors.append("capability_scope_invalid:not_an_object")
        return _dedupe(errors)
    expected = {
        "capability_id": profile.get("capability_id"),
        "version": str(profile.get("version")),
        "sha256": capability_profile_sha256(profile),
    }
    for field in SCOPE_FIELDS:
        if field not in scope:
            errors.append(f"capability_scope_missing_field:{field}")
    if scope.get("capability_id") != expected["capability_id"]:
        errors.append("capability_scope_id_mismatch")
    if scope.get("version") != expected["version"]:
        errors.append("capability_scope_version_mismatch")
    if scope.get("sha256") != expected["sha256"]:
        errors.append("capability_scope_sha256_mismatch")
    for field in sorted(set(scope) - set(SCOPE_FIELDS)):
        errors.append(f"capability_scope_unknown_field:{field}")
    return _dedupe(errors)


def verify_outcome_capability_binding(
    outcome: object,
    profile: dict,
    *,
    request: dict | None = None,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    require_supported: bool = True,
    require_complete_request: bool = True,
) -> list[str]:
    """Validate OutcomeV2 capability binding + scope against a profile and request.

    This helper does not replace full OutcomeV2 semantic validation; it is the
    capability-profile-specific binding check used by verifier assembly/tests.
    Missing request scope fields, omitted dependency snapshots, missing
    binding/scope, a mismatched hash/id/version, an invalid profile or a
    non-SUPPORTED profile all produce errors (fail closed).
    """

    if not isinstance(outcome, dict):
        return ["outcome_invalid"]
    errors: list[str] = []
    bindings = outcome.get("bindings")
    claim = outcome.get("claim")
    if not isinstance(bindings, dict):
        errors.append("outcome_bindings_invalid")
        bindings = {}
    if not isinstance(claim, dict):
        errors.append("outcome_claim_invalid")
        claim = {}
    binding = bindings.get("capability_profile_sha256")
    if not _is_sha(binding):
        errors.append("outcome_capability_binding_missing_or_invalid")
    verified_scope = claim.get("verified_scope")
    scope = None
    if not isinstance(verified_scope, dict):
        errors.append("outcome_verified_scope_invalid")
    else:
        scope = verified_scope.get("capability_profile")
    if scope is None:
        errors.append("outcome_capability_scope_missing")
    else:
        errors.extend(
            validate_capability_scope(
                scope,
                profile,
                request=request,
                now=now,
                current_dependency_versions=current_dependency_versions,
                require_supported=require_supported,
                require_complete_request=require_complete_request,
            )
        )
    if (
        isinstance(profile, dict)
        and profile.get("schema_version") == CAPABILITY_PROFILE_SCHEMA_VERSION
    ):
        expected = capability_profile_sha256(profile)
        if isinstance(binding, str) and binding != expected:
            errors.append("outcome_capability_binding_mismatch")
        if (
            isinstance(scope, dict)
            and isinstance(scope.get("sha256"), str)
            and scope["sha256"] != expected
        ):
            errors.append("outcome_capability_scope_hash_mismatch")
    return _dedupe(errors)
