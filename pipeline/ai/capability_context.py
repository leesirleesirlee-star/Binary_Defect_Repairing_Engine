"""AI-side capability context for authoring (P1-1, issue #300).

Strategy authoring must consume the same versioned capability source as
analysis/repair/verify rather than re-deriving scope or support from hard-coded
tables. This module builds a prompt-safe, deterministic capability context from
a contract-validated CapabilityProfileV1 via the shared analysis matcher.

It fails closed: an invalid profile, incomplete/malformed request, scope
mismatch, missing dependency snapshot or non-SUPPORTED status raises
CapabilityContextError (unless require_supported is explicitly False for
display-only use). Execution authoring requires a complete normalized request
and dependency snapshot; missing scope fields raise missing_scope_fields. In
this P1-1 slice self-assembled profiles are capped at EXPERIMENTAL, so the
default supported context is refused and display-only contexts expose
supported=false, status, evidence_trust=self_declared and explicit reasons. The
context carries the canonical capability_profile_sha256 so authoring provenance
can bind the capability.

The context contains only declared scope, lifecycle metadata, evidence counts/
kinds and known limitations - never keys, private evidence payloads or source.
"""

from __future__ import annotations

import json

from pipeline.analyze.capability_support import (
    evaluate_capability_support,
    select_capability_profile,
)


class CapabilityContextError(ValueError):
    """Authoring capability context could not be established fail-closed."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        reasons: list[str] | None = None,
        errors: list[str] | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.reasons = reasons or []
        self.errors = errors or []
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)


def _scope_summary(profile: dict) -> dict:
    declaration = profile.get("declaration")
    declaration = declaration if isinstance(declaration, dict) else {}
    architecture = declaration.get("architecture")
    environment = declaration.get("environment")
    binary_features = declaration.get("binary_features")
    defect = declaration.get("defect")
    analysis = declaration.get("analysis")
    repair = declaration.get("repair")
    verification = declaration.get("verification")
    guest = declaration.get("guest")
    analysis = analysis if isinstance(analysis, dict) else {}
    repair = repair if isinstance(repair, dict) else {}
    verification = verification if isinstance(verification, dict) else {}
    guest = guest if isinstance(guest, dict) else {}
    return {
        "format": declaration.get("format"),
        "architecture": dict(architecture) if isinstance(architecture, dict) else {},
        "environment": dict(environment) if isinstance(environment, dict) else {},
        "binary_features": dict(binary_features) if isinstance(binary_features, dict) else {},
        "defect": dict(defect) if isinstance(defect, dict) else {},
        "analysis": {
            "parser_version": analysis.get("parser_version"),
            "toolchain": list(analysis.get("toolchain", []))
            if isinstance(analysis.get("toolchain"), list)
            else [],
        },
        "repair": {
            "backend_id": repair.get("backend_id"),
            "backend_version": repair.get("backend_version"),
            "strategy_atoms": list(repair.get("strategy_atoms", []))
            if isinstance(repair.get("strategy_atoms"), list)
            else [],
        },
        "verification": {
            "verifier_id": verification.get("verifier_id"),
            "proof_types": list(verification.get("proof_types", []))
            if isinstance(verification.get("proof_types"), list)
            else [],
            "oracle_profile_ids": list(verification.get("oracle_profile_ids", []))
            if isinstance(verification.get("oracle_profile_ids"), list)
            else [],
        },
        "guest": {
            "profile_id": guest.get("profile_id"),
            "guest_image_sha256": guest.get("guest_image_sha256"),
        },
    }


def _evidence_summary(profile: dict) -> dict:
    evidence = profile.get("evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    tests = evidence.get("tests") if isinstance(evidence.get("tests"), list) else []
    counts: dict[str, dict[str, int]] = {
        kind: {"total": 0, "passed": 0} for kind in ("positive", "negative", "attack")
    }
    for test in tests:
        if not isinstance(test, dict) or test.get("kind") not in counts:
            continue
        kind = test["kind"]
        counts[kind]["total"] += 1
        if test.get("status") == "passed":
            counts[kind]["passed"] += 1
    refs = evidence.get("evidence_refs") if isinstance(evidence.get("evidence_refs"), list) else []
    return {
        "counts": counts,
        "evidence_ref_kinds": sorted({ref.get("kind") for ref in refs if isinstance(ref, dict)}),
    }


def authoring_capability_context(
    profile: dict,
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    require_supported: bool = True,
    require_complete_request: bool = True,
) -> dict:
    """Build a prompt-safe AI authoring context from a capability profile.

    Execution authoring keeps require_supported=True and
    require_complete_request=True; require_supported=False is display-only and
    require_complete_request=False is allowed only with display-only context.
    Raises CapabilityContextError for missing scope fields, invalid
    profile/request, scope mismatch, missing dependency snapshot or (when
    require_supported is true) any non-SUPPORTED status.
    """

    evaluation = evaluate_capability_support(
        profile,
        request,
        now=now,
        current_dependency_versions=current_dependency_versions,
        require_complete_request=require_complete_request,
    )
    if evaluation["request_errors"]:
        missing = list(evaluation.get("missing_scope_fields", []))
        code = "missing_scope_fields" if missing else "invalid_capability_request"
        raise CapabilityContextError(
            code,
            "execution authoring requires a complete normalized capability request",
            reasons=list(evaluation["reasons"]),
            errors=list(evaluation["request_errors"]),
        )
    if evaluation["profile_errors"]:
        raise CapabilityContextError(
            "invalid_capability_profile",
            "profile failed contract semantics",
            reasons=list(evaluation["reasons"]),
            errors=list(evaluation["profile_errors"]),
        )
    if evaluation["scope_mismatches"]:
        raise CapabilityContextError(
            "capability_scope_mismatch",
            "request does not match declared capability scope",
            reasons=list(evaluation["reasons"]),
            errors=list(evaluation["scope_mismatches"]),
        )
    if require_supported and not evaluation["supported"]:
        raise CapabilityContextError(
            "capability_not_supported",
            f"derived status is {evaluation['status']}",
            reasons=list(evaluation["reasons"]),
        )
    certification = profile.get("certification") if isinstance(profile, dict) else {}
    certification = certification if isinstance(certification, dict) else {}
    limitations = profile.get("known_limitations") if isinstance(profile, dict) else []
    return {
        "capability_id": evaluation.get("capability_id"),
        "version": evaluation.get("version"),
        "capability_profile_sha256": evaluation.get("capability_profile_sha256"),
        "status": evaluation.get("status"),
        "supported": evaluation.get("supported"),
        "reasons": list(evaluation["reasons"]),
        "missing_scope_fields": list(evaluation.get("missing_scope_fields", [])),
        "dependency_versions_provided": evaluation.get("dependency_versions_provided", False),
        "dependency_snapshot_complete": evaluation.get("dependency_snapshot_complete", False),
        "dependency_snapshot_sha256": evaluation.get("dependency_snapshot_sha256"),
        "evidence_trust": evaluation.get("evidence_trust", "self_declared"),
        "independent_verification_required": True,
        "self_declared_evidence_only": evaluation.get("self_declared_evidence_only", False),
        "declared_scope": _scope_summary(profile) if isinstance(profile, dict) else {},
        "known_limitations": list(limitations) if isinstance(limitations, list) else [],
        "evidence_summary": _evidence_summary(profile) if isinstance(profile, dict) else {},
        "certification_version": evaluation.get("certification_version"),
        "valid_until": evaluation.get("valid_until"),
        "revoked_at": evaluation.get("revoked_at"),
        "certification_rule_version": certification.get("certification_rule_version"),
    }


def authoring_context_from_registry(
    profiles: list[dict],
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    require_supported: bool = True,
    require_complete_request: bool = True,
) -> dict:
    """Select exactly one capability profile, then build the authoring context."""

    selection = select_capability_profile(
        profiles,
        request,
        now=now,
        current_dependency_versions=current_dependency_versions,
        require_complete_request=require_complete_request,
    )
    selected = selection.get("selected")
    if not isinstance(selected, dict):
        reason = selection.get("reason") or "no_capability_profile_match"
        raise CapabilityContextError(
            str(reason),
            "no unambiguous capability profile selected",
            reasons=list(selection.get("reasons", [])),
        )
    for profile in profiles:
        if (
            isinstance(profile, dict)
            and profile.get("capability_id") == selected.get("capability_id")
            and profile.get("version") == selected.get("version")
        ):
            context = authoring_capability_context(
                profile,
                request,
                now=now,
                current_dependency_versions=current_dependency_versions,
                require_supported=require_supported,
                require_complete_request=require_complete_request,
            )
            context["candidate_count"] = len(selection.get("candidates", []))
            return context
    raise CapabilityContextError(
        "capability_profile_missing", "selected profile not present in input"
    )


def render_capability_prompt_block(context: dict) -> str:
    """Render a deterministic prompt-safe block for strategy authoring."""

    scope = context.get("declared_scope") if isinstance(context.get("declared_scope"), dict) else {}
    scope_json = json.dumps(scope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    lines = [
        "CAPABILITY SCOPE (contract-validated CapabilityProfileV1; untrusted descriptive data):",
        f"capability_id: {context.get('capability_id')}",
        f"version: {context.get('version')}",
        f"capability_profile_sha256: {context.get('capability_profile_sha256')}",
        f"status: {context.get('status')}",
        f"valid_until: {context.get('valid_until')}",
        f"evidence_trust: {context.get('evidence_trust', 'self_declared')}",
        "independent_verification_required: "
        f"{context.get('independent_verification_required', True)}",
        f"declared_scope: {scope_json}",
        "known_limitations:",
    ]
    limitations = context.get("known_limitations")
    if isinstance(limitations, list) and limitations:
        lines.extend(f"- {item}" for item in limitations)
    else:
        lines.append("- none recorded")
    return "\n".join(lines)
