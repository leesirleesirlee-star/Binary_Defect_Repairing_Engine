"""Repair-side capability gate (P1-1, issue #300).

This module consumes the contract-owned CapabilityProfileV1 through the shared
analysis matcher (pipeline.analyze.capability_support), so repair does not
duplicate scope/status derivation rules.

A repair capability is allowed only when:
* the shared evaluation returns supported=True (valid profile, derived
  SUPPORTED, complete normalized request, complete dependency snapshot and
  request scope matching the declaration);
* the declaration carries a repair backend id, backend version and non-empty
  strategy atoms.

In this P1-1 slice self-assembled profiles are capped at EXPERIMENTAL, so the
gate denies every self-declared profile with explicit reasons; it never turns
a partial request or an omitted lifecycle snapshot into an allow. The gate is
fail closed: disallowed decisions carry explicit reasons, and
require_repair_capability raises CapabilityGateError instead of returning a
weaker result. The decision returns the declared backend id/version and atoms
for binding the repair path to the capability profile.
"""

from __future__ import annotations

from pipeline.analyze.capability_support import evaluate_capability_support


class CapabilityGateError(ValueError):
    """Repair capability gate denied a request."""

    def __init__(self, decision: dict) -> None:
        self.decision = decision
        self.reasons = list(decision.get("reasons", []))
        reason_text = ", ".join(self.reasons) or "unsupported"
        super().__init__(f"repair_capability_denied: {reason_text}")


def _declaration(profile: object) -> dict:
    if not isinstance(profile, dict):
        return {}
    declaration = profile.get("declaration")
    return declaration if isinstance(declaration, dict) else {}


def _repair_backend(profile: object) -> tuple[str | None, str | None, list[str]]:
    declaration = _declaration(profile)
    repair = declaration.get("repair")
    if not isinstance(repair, dict):
        return None, None, []
    backend_id = repair.get("backend_id")
    backend_version = repair.get("backend_version")
    atoms = repair.get("strategy_atoms")
    return (
        backend_id if isinstance(backend_id, str) and backend_id else None,
        backend_version if isinstance(backend_version, str) and backend_version else None,
        [atom for atom in atoms if isinstance(atom, str)] if isinstance(atoms, list) else [],
    )


def evaluate_repair_capability(
    profile: dict,
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Return a fail-closed repair capability decision for one request."""

    evaluation = evaluate_capability_support(
        profile, request, now=now, current_dependency_versions=current_dependency_versions
    )
    backend_id, backend_version, strategy_atoms = _repair_backend(profile)
    reasons = list(evaluation["reasons"])
    if backend_id is None or not backend_version or not strategy_atoms:
        if "repair_backend_missing" not in reasons:
            reasons.append("repair_backend_missing")
    allowed = bool(evaluation["supported"] and backend_id and backend_version and strategy_atoms)
    decision = dict(evaluation)
    decision.update(
        {
            "allowed": allowed,
            "reasons": reasons,
            "backend_id": backend_id,
            "backend_version": backend_version,
            "strategy_atoms": strategy_atoms,
        }
    )
    return decision


def require_repair_capability(
    profile: dict,
    request: dict,
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
) -> dict:
    """Return the repair capability decision, or raise CapabilityGateError."""

    decision = evaluate_repair_capability(
        profile, request, now=now, current_dependency_versions=current_dependency_versions
    )
    if not decision["allowed"]:
        raise CapabilityGateError(decision)
    return decision
