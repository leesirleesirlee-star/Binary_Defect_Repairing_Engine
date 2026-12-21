"""P2 (#132): independent critic agent + critic-before-gate wrapper.

The critic is a second pair of eyes that sanity-checks a proposal *before*
it spends a falsification-gate cycle:

- Structural review (deterministic, no model involved): a proposal that is
  malformed against the proposal schema is rejected here for free, without
  consulting the judge.
- Relevance review (injected judge): a well-formed but irrelevant proposal
  (for example a hypothesis the recorded sweep does not support) is
  rejected by the judge's structured verdict.

Role separation (the point of the critic):

- The proposer module's writer (P0-B) *authors* hypotheses.
- The critic's judge (:data:`CriticJudge`) *reviews* them. These are
  independent agent contexts: a production loop injects two different
  LLM-backed callables -- separate sessions and separate system prompts --
  and tests inject stubs. This module never imports the proposer module,
  never calls its writer, and never constructs a provider: calling
  :func:`critique` without a judge is a TypeError, so the path is opt-in
  and fail-closed.
- The critic is read-only: the judge receives a deep copy of the proposal,
  so even a hostile judge cannot mutate the caller's document.

The critic outputs a structured verdict ({ok, reason, stage}); it never
writes the ledger and never runs the gate. :func:`review_before_gate` is
the ordering guarantee: the gate callable is invoked only after an ok
verdict, so a rejected proposal provably costs zero gate cycles.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pipeline.evolve.gate import EvolveError, GateResult

SCHEMA_VERSION = 1

# The critic re-checks the proposal shape independently instead of importing
# the proposer's validator: an independent reviewer must not share the
# author's code path (role separation, #132).
_HYPOTHESIS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


@dataclass
class CriticVerdict:
    """Structured critic decision: ok/reject, a reason, and the deciding stage."""

    ok: bool
    reason: str
    stage: str  # "structure" (deterministic) or "judge" (injected reviewer)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "reason": self.reason, "stage": self.stage}


CriticJudge = Callable[[dict[str, Any]], dict[str, Any]]


def _structural_reject(proposal: Any) -> str | None:
    """Return the rejection reason when the proposal is malformed, else None."""
    if not isinstance(proposal, dict):
        return "malformed proposal: not an object"
    if proposal.get("schema_version") != SCHEMA_VERSION:
        return (
            "malformed proposal: unsupported schema_version "
            f"{proposal.get('schema_version')!r}"
        )
    proposal_id = proposal.get("proposal_id")
    if not isinstance(proposal_id, str) or not proposal_id:
        return "malformed proposal: proposal_id is missing or not a string"
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list):
        return "malformed proposal: hypotheses is not a list"
    if not hypotheses:
        return "irrelevant proposal: no hypotheses, nothing for the gate to falsify"
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            return f"malformed proposal: hypotheses[{index}] is not an object"
        hypothesis_id = hypothesis.get("id")
        if not isinstance(hypothesis_id, str) or not _HYPOTHESIS_ID.fullmatch(hypothesis_id):
            return f"malformed proposal: hypotheses[{index}] has an invalid id"
        for field in ("defect_class", "precondition", "behavior_change"):
            value = hypothesis.get(field)
            if not isinstance(value, str) or not value:
                return f"malformed proposal: hypotheses[{index}] has an invalid {field}"
        evidence = hypothesis.get("evidence") or []
        if not isinstance(evidence, list) or not all(
            isinstance(item, str) for item in evidence
        ):
            return f"malformed proposal: hypotheses[{index}] has invalid evidence"
    return None


def _validate_judge_output(raw: Any) -> tuple[bool, str]:
    """Validate the judge's structured verdict; malformed output fails closed."""
    if not isinstance(raw, dict):
        raise EvolveError("critic judge did not return an object")
    ok = raw.get("ok")
    if not isinstance(ok, bool):
        raise EvolveError("critic judge verdict has no bool ok")
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason:
        raise EvolveError("critic judge verdict has no non-empty reason")
    return ok, reason


def critique(proposal: dict[str, Any], *, judge: CriticJudge) -> CriticVerdict:
    """Review one proposal; malformed proposals are rejected without the judge.

    The judge receives a deep copy of the proposal, so the critic is
    read-only with respect to the caller's document.
    """
    structural = _structural_reject(proposal)
    if structural is not None:
        return CriticVerdict(ok=False, reason=structural, stage="structure")
    snapshot = copy.deepcopy(proposal)
    ok, reason = _validate_judge_output(judge(snapshot))
    return CriticVerdict(ok=ok, reason=reason, stage="judge")


@dataclass
class ReviewOutcome:
    """Critic-before-gate result: the verdict plus the gate result, or None."""

    critic: CriticVerdict
    gate: GateResult | None  # None iff the critic rejected before the gate ran

    def as_dict(self) -> dict[str, Any]:
        return {
            "critic": self.critic.as_dict(),
            "gate_reached": self.gate is not None,
            "gate": self.gate.as_dict() if self.gate is not None else None,
        }


def review_before_gate(
    proposal: dict[str, Any],
    *,
    judge: CriticJudge,
    gate: Callable[..., GateResult],
    **gate_kwargs: Any,
) -> ReviewOutcome:
    """Run the critic first and the gate second.

    The gate callable is invoked only after an ok verdict: a proposal the
    critic rejects provably costs zero gate cycles.
    """
    verdict = critique(proposal, judge=judge)
    if not verdict.ok:
        return ReviewOutcome(critic=verdict, gate=None)
    return ReviewOutcome(critic=verdict, gate=gate(**gate_kwargs))


def offline_permissive_judge(proposal: dict[str, Any]) -> dict[str, Any]:
    """Deterministic placeholder judge that accepts every well-formed proposal.

    This is not a real reviewer: it exists so offline wiring tests can run
    without a provider. Production loops must inject an independent
    LLM-backed judge instead; nothing gates on this verdict unless the
    caller explicitly chooses it.
    """
    return {
        "ok": True,
        "reason": (
            "offline placeholder critic accepts without review; production loops "
            "must inject an independent LLM-backed judge"
        ),
    }
