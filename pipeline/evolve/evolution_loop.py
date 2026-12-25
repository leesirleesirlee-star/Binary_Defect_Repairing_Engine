"""SE-03: deterministic evolution loop (propose -> critic -> merge -> gate -> ledger).

This module is the single production wiring of the independent critic and the
merge helper into the held-out gate. It adds no new ledger authority:

* proposer.propose() authors a proposal (or the caller passes a proposal);
* critic.critique_recorded() reviews it with a non-permissive JudgeSpec and
  produces a per-proposal record with judge identity/version/prompt hash and
  input/output hashes. The judge only sees the proposal and recorded fit
  evidence, never sealed/held-out gate data;
* merge_hypotheses() clusters/deduplicates/archives and records source ids,
  evidence union and failure-signature hash;
* the deterministic gate callable (evaluate_gate by default) evaluates the
  merged active skills; critic approval never replaces the gate/verifier;
* gate.apply_gate()/gate.record_rejection() are the only ledger writers. This
  module never constructs or mutates a ledger directly, and merge.py never
  writes one.

Rejected proposals (critic/merge/conflict) are retained in a new immutable
ledger revision via gate.record_rejection with reason/payload/revision and the
critic record. Gate-rejected proposals are retained by gate.apply_gate in
history with gate reasons, payload, critic record and revision. Only a gate
acceptance can make a merged skill active.

The offline permissive judge is demo-only: the live loop rejects it by
identity/version unless the caller explicitly opts into the demo path with
allow_offline_demo_judge=True (and uses the exact OFFLINE_DEMO_JUDGE_SPEC).
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Sequence
from typing import Any

from pipeline.evolve.critic import (
    OFFLINE_DEMO_JUDGE_SPEC,
    PRODUCTION_JUDGE_ID,
    PRODUCTION_JUDGE_PROMPT_SHA256,
    PRODUCTION_JUDGE_SPEC,
    PRODUCTION_JUDGE_VERSION,
    JudgeSpec,
    canonical_sha256,
    critique_recorded,
    derive_hypothesis_scopes,
    offline_permissive_judge,
    sealed_key_path,
    strict_deterministic_judge,
)
from pipeline.evolve.gate import (
    EvolveError,
    GateResult,
    apply_gate,
    evaluate_gate,
    record_rejection,
)
from pipeline.evolve.merge import failure_signature, merge_hypotheses
from pipeline.evolve.proposer import HypothesisWriter, extract_failures, propose

SCHEMA_VERSION = 1
_OFFLINE_MARKERS = ("offline", "permissive", "demo")
_GATE_CALLABLE = Callable[..., GateResult]


def fit_evidence_from_sweep(sweep: dict[str, Any]) -> dict[str, Any]:
    """Derive recorded fit evidence (discovery failures only) from a sweep.

    This deliberately contains only recorded failing cases and their input
    digests; sealed/held-out gate suites are never part of fit evidence.
    """
    failures = extract_failures(sweep)
    sweep_id = sweep.get("corpus_id", "")
    if not isinstance(sweep_id, str):
        raise EvolveError("sweep corpus_id is not a string")
    return {
        "schema_version": SCHEMA_VERSION,
        "sweep_id": sweep_id,
        "failures": [failure.as_dict() for failure in failures],
    }


def _validate_judge_fields(spec: JudgeSpec) -> None:
    if not isinstance(spec.judge_id, str) or not spec.judge_id.strip():
        raise EvolveError("judge_id must be a non-empty string")
    if not isinstance(spec.judge_version, str) or not spec.judge_version.strip():
        raise EvolveError("judge_version must be a non-empty string")
    prompt = spec.prompt_sha256
    if not isinstance(prompt, str) or len(prompt) != 64 or any(
        char not in "0123456789abcdef" for char in prompt
    ):
        raise EvolveError("prompt_sha256 must be a 64-hex string")
    if not callable(spec.judge):
        raise EvolveError("judge callable is missing")


def _is_offline_identity(spec: JudgeSpec) -> bool:
    callable_name = getattr(spec.judge, "__name__", "")
    tokens = " ".join(
        (spec.judge_id, spec.judge_version, callable_name)
    ).lower()
    return spec.demo_only or any(marker in tokens for marker in _OFFLINE_MARKERS)


def resolve_judge(
    judge_spec: JudgeSpec | Callable[..., dict[str, Any]] | None,
    *,
    allow_offline_demo_judge: bool = False,
) -> tuple[JudgeSpec, bool]:
    """Resolve/normalize the judge and enforce non-permissive live defaults.

    Returns (spec, demo_only). The live path rejects the offline permissive
    judge by callable identity and by judge_id/version; only the exact
    OFFLINE_DEMO_JUDGE_SPEC is reachable when allow_offline_demo_judge=True.
    """
    spec = judge_spec
    if spec is None:
        return PRODUCTION_JUDGE_SPEC, False
    if not isinstance(spec, JudgeSpec):
        if spec is offline_permissive_judge:
            spec = OFFLINE_DEMO_JUDGE_SPEC
        elif spec is strict_deterministic_judge:
            spec = PRODUCTION_JUDGE_SPEC
        else:
            raise EvolveError(
                "judge must be a JudgeSpec with identity/version/prompt hash, "
                "or the explicit offline demo judge"
            )
    _validate_judge_fields(spec)
    if spec is OFFLINE_DEMO_JUDGE_SPEC or _is_offline_identity(spec):
        if spec != OFFLINE_DEMO_JUDGE_SPEC:
            raise EvolveError(
                "offline/permissive judge identity/version mismatch; only the "
                "explicit OFFLINE_DEMO_JUDGE_SPEC is permitted for demo mode"
            )
        if not allow_offline_demo_judge:
            raise EvolveError(
                "offline_permissive_judge is demo-only and cannot be used on the "
                "live path; inject a non-permissive JudgeSpec or pass "
                "allow_offline_demo_judge=True for an explicit demo run"
            )
        return OFFLINE_DEMO_JUDGE_SPEC, True
    if spec.judge is strict_deterministic_judge:
        if spec != PRODUCTION_JUDGE_SPEC:
            raise EvolveError(
                "production judge identity/version/prompt mismatch; use "
                "PRODUCTION_JUDGE_SPEC unchanged"
            )
        return PRODUCTION_JUDGE_SPEC, False
    if spec.judge_id == PRODUCTION_JUDGE_ID:
        if (
            spec.judge_version != PRODUCTION_JUDGE_VERSION
            or spec.prompt_sha256 != PRODUCTION_JUDGE_PROMPT_SHA256
        ):
            raise EvolveError(
                "production judge identity/version/prompt mismatch"
            )
        raise EvolveError(
            "production judge identity requires the built-in "
            "strict_deterministic_judge callable"
        )
    return spec, False


def _fit_evidence_guard(fit_evidence: Any) -> None:
    path = sealed_key_path(fit_evidence)
    if path is not None:
        raise EvolveError(
            f"critic fit evidence may not include sealed/held-out data: {path}"
        )


def _active_conflicts(
    ledger: dict[str, Any], active_skills: list[dict[str, Any]]
) -> list[str]:
    active = ledger.get("active_skills", [])
    if not isinstance(active, list):
        raise EvolveError("ledger active_skills is not a list")
    active_ids: set[str] = set()
    active_signatures: set[str] = set()
    for row in active:
        if not isinstance(row, dict):
            raise EvolveError("ledger active skill is not an object")
        skill_id = row.get("id")
        if isinstance(skill_id, str) and skill_id:
            active_ids.add(skill_id)
        signature = row.get("failure_signature")
        if not isinstance(signature, str) or not signature:
            try:
                signature = failure_signature(row)
            except EvolveError:
                signature = None
        if signature:
            active_signatures.add(signature)
    reasons: list[str] = []
    for skill in active_skills:
        skill_id = skill.get("id")
        if skill_id in active_ids:
            reasons.append(f"duplicate active skill id {skill_id!r}")
        signature = skill.get("failure_signature")
        if isinstance(signature, str) and signature in active_signatures:
            reasons.append(
                f"conflicting active failure signature {signature!r} for skill {skill_id!r}"
            )
    return reasons


def _base_result(
    *,
    proposal: dict[str, Any],
    proposal_sha256: str,
    judge_spec: JudgeSpec,
    demo_only: bool,
    record: dict[str, Any],
    ledger: dict[str, Any],
    stages: list[str],
    decision: dict[str, Any],
    accepted: bool,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": proposal.get("proposal_id"),
        "proposal_sha256": proposal_sha256,
        "accepted": accepted,
        "stages": list(stages),
        "judge": {
            "judge_id": judge_spec.judge_id,
            "judge_version": judge_spec.judge_version,
            "prompt_sha256": judge_spec.prompt_sha256,
            "mode": record["mode"],
        },
        "demo_only": demo_only,
        "fit_evidence_sha256": record["fit_evidence_sha256"],
        "critic_records": [record],
        "decisions": [decision],
        "revision": int(ledger.get("revision", 0)),
        "ledger": ledger,
    }
    if extra:
        result.update(extra)
    return result


def _scoped_hypotheses(
    proposal: dict[str, Any], fit_evidence: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """Attach recorded binary/contract scope to hypotheses before merge."""
    scopes = derive_hypothesis_scopes(proposal, fit_evidence)
    rows: list[dict[str, Any]] = []
    for hypothesis in proposal["hypotheses"]:
        row = copy.deepcopy(hypothesis)
        scope = scopes.get(row.get("id"))
        if scope is None:
            raise EvolveError("cannot attach missing hypothesis scope")
        row["binary_sha256"] = scope["binary_sha256"]
        row["contract_sha256"] = scope["contract_sha256"]
        rows.append(row)
    return rows

def _pre_gate_result(
    *,
    status: str,
    proposal: dict[str, Any],
    proposal_sha256: str,
    fit_evidence: dict[str, Any] | None,
    fit_evidence_sha256: str,
    judge_spec: JudgeSpec,
    demo_only: bool,
    record: dict[str, Any],
    merged: dict[str, Any] | None,
    merge_record: dict[str, Any],
    base_ledger_revision: int,
    merge_called: bool,
    rejected: bool,
    gate_proposal: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
    reason: str | None = None,
    reasons: list[str] | None = None,
) -> dict[str, Any]:
    """Build a JSON-serializable SE-03B pre-gate/gate-deferred result.

    The shape matches the pre-gate contract consumed by the SE-01B gate bridge:
    stages are exactly ["propose", "critic", "merge"], gate_deferred=true,
    gate_called=false, and no gate output, gate inputs or ledger object is
    included. This function does not call gate/apply_gate/record_rejection or
    mutate any ledger.
    """
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "proposal_id": proposal.get("proposal_id"),
        "proposal_sha256": proposal_sha256,
        "fit_evidence_sha256": fit_evidence_sha256,
        "proposal": copy.deepcopy(proposal),
        "fit_evidence": copy.deepcopy(fit_evidence),
        "critic_records": [copy.deepcopy(record)],
        "merged": copy.deepcopy(merged) if merged is not None else None,
        "merge_record": copy.deepcopy(merge_record),
        "stages": ["propose", "critic", "merge"],
        "gate_deferred": True,
        "gate_called": False,
        "merge_called": merge_called,
        "accepted": False,
        "rejected": rejected,
        "ledger_written": False,
        "base_ledger_revision": int(base_ledger_revision),
        "judge": {
            "judge_id": judge_spec.judge_id,
            "judge_version": judge_spec.judge_version,
            "prompt_sha256": judge_spec.prompt_sha256,
            "mode": record["mode"],
        },
        "demo_only": demo_only,
    }
    if gate_proposal is not None:
        result["gate_proposal"] = copy.deepcopy(gate_proposal)
    if provenance is not None:
        result["provenance"] = copy.deepcopy(provenance)
    if participation is not None:
        result["participation"] = copy.deepcopy(participation)
    if reason is not None:
        result["reason"] = reason
    if reasons is not None:
        result["reasons"] = list(reasons)
    return result


def _merge_record(
    *,
    called: bool,
    ok: bool,
    reason: str | None = None,
    merged: dict[str, Any] | None = None,
) -> dict[str, Any]:
    record: dict[str, Any] = {"called": called, "ok": ok}
    if reason is not None:
        record["reason"] = reason
    if merged is not None:
        skills = [skill for skill in merged.get("skills", []) if isinstance(skill, dict)]
        record["merged_sha256"] = canonical_sha256(merged)
        record["stats"] = copy.deepcopy(merged.get("stats"))
        record["active_skill_ids"] = sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") == "active"
        )
        record["archived_skill_ids"] = sorted(
            str(skill.get("id")) for skill in skills if skill.get("status") != "active"
        )
    return record


def _run_pre_gate(
    *,
    ledger: dict[str, Any],
    heldout_id: str,
    gate_kwargs: dict[str, Any] | None,
    proposal: dict[str, Any] | None,
    sweep: dict[str, Any] | None,
    writer: HypothesisWriter | None,
    fit_evidence: dict[str, Any] | None,
    judge_spec: JudgeSpec | Callable[..., dict[str, Any]] | None,
    allow_offline_demo_judge: bool,
    repaired_cases: dict[str, bool] | list[str] | set[str] | None,
    participation: dict[str, Any] | None,
) -> dict[str, Any]:
    """SE-03B pre-gate mode: propose -> critic -> merge only; never gate/ledger."""
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    if not isinstance(heldout_id, str) or not heldout_id:
        raise EvolveError("heldout_id must be a non-empty string")
    if gate_kwargs not in (None, {}):
        raise EvolveError(
            "gate_kwargs are not allowed in gate-deferred mode; gate inputs must "
            "not enter the pre-gate result"
        )
    base_revision = int(ledger["revision"])
    if proposal is not None and (sweep is not None or writer is not None):
        raise EvolveError("pass either proposal or sweep+writer, not both")
    if proposal is None:
        if sweep is None or writer is None:
            raise EvolveError("proposal or sweep+writer is required")
        proposal = propose(sweep, writer=writer)
        if fit_evidence is None:
            fit_evidence = fit_evidence_from_sweep(sweep)
    if not isinstance(proposal, dict):
        raise EvolveError("proposal must be an object")
    _fit_evidence_guard(fit_evidence)
    resolved_judge, demo_only = resolve_judge(
        judge_spec, allow_offline_demo_judge=allow_offline_demo_judge
    )
    proposal_sha256 = canonical_sha256(proposal)
    fit_evidence_sha256 = canonical_sha256(fit_evidence)
    verdict, critic_record = critique_recorded(
        proposal, judge_spec=resolved_judge, fit_evidence=fit_evidence
    )
    record = critic_record.as_dict()
    if not verdict.ok:
        merge_record = _merge_record(
            called=False, ok=False, reason="critic rejected; merge skipped"
        )
        return _pre_gate_result(
            status="critic_rejected",
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            fit_evidence=fit_evidence,
            fit_evidence_sha256=fit_evidence_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            merged=None,
            merge_record=merge_record,
            base_ledger_revision=base_revision,
            merge_called=False,
            rejected=True,
            reason=verdict.reason,
            reasons=[verdict.reason],
            participation=participation,
        )
    try:
        scoped_hypotheses = _scoped_hypotheses(proposal, fit_evidence)
    except EvolveError as error:
        reason = f"recorded scope unavailable: {error}"
        return _pre_gate_result(
            status="critic_rejected",
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            fit_evidence=fit_evidence,
            fit_evidence_sha256=fit_evidence_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            merged=None,
            merge_record=_merge_record(
                called=False, ok=False, reason="scope unavailable; merge skipped"
            ),
            base_ledger_revision=base_revision,
            merge_called=False,
            rejected=True,
            reason=reason,
            reasons=[reason],
            participation=participation,
        )
    try:
        merged = merge_hypotheses(scoped_hypotheses, repaired_cases=repaired_cases)
    except EvolveError as error:
        reason = f"merge failed closed: {error}"
        return _pre_gate_result(
            status="merge_rejected",
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            fit_evidence=fit_evidence,
            fit_evidence_sha256=fit_evidence_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            merged=None,
            merge_record=_merge_record(called=True, ok=False, reason=reason),
            base_ledger_revision=base_revision,
            merge_called=True,
            rejected=True,
            reason=reason,
            reasons=[reason],
            participation=participation,
        )
    if not isinstance(merged, dict) or not isinstance(merged.get("skills"), list):
        raise EvolveError("merge_hypotheses returned an invalid document")
    skills = [skill for skill in merged["skills"] if isinstance(skill, dict)]
    active_merged = [skill for skill in skills if skill.get("status") == "active"]
    if not active_merged:
        reason = "no active merged skills remain (all archived or empty); gate not reached"
        return _pre_gate_result(
            status="merge_rejected",
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            fit_evidence=fit_evidence,
            fit_evidence_sha256=fit_evidence_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            merged=merged,
            merge_record=_merge_record(called=True, ok=False, reason=reason, merged=merged),
            base_ledger_revision=base_revision,
            merge_called=True,
            rejected=True,
            reason=reason,
            reasons=[reason],
            participation=participation,
        )
    conflict_reasons = _active_conflicts(ledger, active_merged)
    if conflict_reasons:
        reason = "conflict with active skills: " + "; ".join(conflict_reasons)
        return _pre_gate_result(
            status="conflict",
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            fit_evidence=fit_evidence,
            fit_evidence_sha256=fit_evidence_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            merged=merged,
            merge_record=_merge_record(called=True, ok=False, reason=reason, merged=merged),
            base_ledger_revision=base_revision,
            merge_called=True,
            rejected=True,
            reason=reason,
            reasons=[reason],
            participation=participation,
        )
    routes = proposal.get("routes", [])
    if not isinstance(routes, list):
        routes = []
    gate_proposal = {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": "merged-"
        + canonical_sha256(
            {"proposal_sha256": proposal_sha256, "skills": active_merged}
        )[:16],
        "hypotheses": copy.deepcopy(active_merged),
        "routes": copy.deepcopy(routes),
    }
    source_ids = sorted(
        {source for skill in skills for source in (skill.get("source_ids") or [])}
    )
    evidence_union = sorted(
        {item for skill in skills for item in (skill.get("evidence") or [])}
    )
    signature_map = {
        str(skill.get("id")): str(skill.get("signature_sha256")) for skill in skills
    }
    active_ids = sorted(str(skill.get("id")) for skill in active_merged)
    archived_ids = sorted(
        str(skill.get("id")) for skill in skills if skill.get("status") != "active"
    )
    merged_sha256 = canonical_sha256(merged)
    provenance = {
        "proposal_sha256": proposal_sha256,
        "fit_evidence_sha256": fit_evidence_sha256,
        "merged_sha256": merged_sha256,
        "gate_proposal_sha256": canonical_sha256(gate_proposal),
        "gate_proposal_id": gate_proposal["proposal_id"],
        "source_ids": source_ids,
        "evidence_union": evidence_union,
        "signature_sha256": signature_map,
        "skill_signature_sha256": signature_map,
        "active_skill_ids": active_ids,
        "archived_skill_ids": archived_ids,
    }
    merge_record = _merge_record(called=True, ok=True, merged=merged)
    return _pre_gate_result(
        status="pre_gate_ready",
        proposal=proposal,
        proposal_sha256=proposal_sha256,
        fit_evidence=fit_evidence,
        fit_evidence_sha256=fit_evidence_sha256,
        judge_spec=resolved_judge,
        demo_only=demo_only,
        record=record,
        merged=merged,
        merge_record=merge_record,
        base_ledger_revision=base_revision,
        merge_called=True,
        rejected=False,
        gate_proposal=gate_proposal,
        provenance=provenance,
        participation=participation,
    )


def run_evolution_loop(
    *,
    ledger: dict[str, Any],
    heldout_id: str,
    gate_kwargs: dict[str, Any] | None = None,
    proposal: dict[str, Any] | None = None,
    sweep: dict[str, Any] | None = None,
    writer: HypothesisWriter | None = None,
    fit_evidence: dict[str, Any] | None = None,
    judge_spec: JudgeSpec | Callable[..., dict[str, Any]] | None = None,
    allow_offline_demo_judge: bool = False,
    gate: _GATE_CALLABLE = evaluate_gate,
    repaired_cases: dict[str, bool] | list[str] | set[str] | None = None,
    participation: dict[str, Any] | None = None,
    cost: float | None = None,
    cost_budget: float | None = None,
    skill_costs: dict[str, float] | None = None,
    gate_deferred: bool = False,
    pre_gate: bool = False,
) -> dict[str, Any]:
    """Run one deterministic loop: propose -> critic -> merge -> gate -> ledger.

    Only gate.apply_gate()/gate.record_rejection() write ledger revisions. The
    critic judge receives only the proposal and fit evidence; gate_kwargs
    (which may carry sealed/held-out suites) are passed only to the gate
    callable after the critic approves and after merging. Critic approval does
    not replace the gate/verifier: gate rejection is retained and creates no
    active skill.
    """
    if gate_deferred or pre_gate:
        return _run_pre_gate(
            ledger=ledger,
            heldout_id=heldout_id,
            gate_kwargs=gate_kwargs,
            proposal=proposal,
            sweep=sweep,
            writer=writer,
            fit_evidence=fit_evidence,
            judge_spec=judge_spec,
            allow_offline_demo_judge=allow_offline_demo_judge,
            repaired_cases=repaired_cases,
            participation=participation,
        )
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    if not isinstance(heldout_id, str) or not heldout_id:
        raise EvolveError("heldout_id must be a non-empty string")
    if gate_kwargs is None:
        gate_kwargs = {}
    if not isinstance(gate_kwargs, dict):
        raise EvolveError("gate_kwargs must be an object")
    if proposal is not None and (sweep is not None or writer is not None):
        raise EvolveError("pass either proposal or sweep+writer, not both")
    if proposal is None:
        if sweep is None or writer is None:
            raise EvolveError("proposal or sweep+writer is required")
        proposal = propose(sweep, writer=writer)
        if fit_evidence is None:
            fit_evidence = fit_evidence_from_sweep(sweep)
    if not isinstance(proposal, dict):
        raise EvolveError("proposal must be an object")
    _fit_evidence_guard(fit_evidence)
    resolved_judge, demo_only = resolve_judge(
        judge_spec, allow_offline_demo_judge=allow_offline_demo_judge
    )
    proposal_sha256 = canonical_sha256(proposal)
    verdict, critic_record = critique_recorded(
        proposal, judge_spec=resolved_judge, fit_evidence=fit_evidence
    )
    record = critic_record.as_dict()

    if not verdict.ok:
        decision_base = {
            "stage": "critic",
            "accepted": False,
            "reason": verdict.reason,
            "reasons": [verdict.reason],
            "payload": copy.deepcopy(proposal),
            "payload_sha256": proposal_sha256,
            "critic_record_id": record["record_id"],
        }
        new_ledger = record_rejection(
            ledger,
            stage="critic",
            reasons=[verdict.reason],
            payload=proposal,
            heldout_id=heldout_id,
            critic_record=record,
        )
        decision = {
            **decision_base,
            "revision": new_ledger["revision"],
        }
        return _base_result(
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            ledger=new_ledger,
            stages=["critic", "ledger"],
            decision=decision,
            accepted=False,
            extra={
                "gate_called": False,
                "merge_called": False,
                "ledger_changed": True,
            },
        )

    # Critic approved: derive recorded binary/contract scope, then merge.
    try:
        scoped_hypotheses = _scoped_hypotheses(proposal, fit_evidence)
        merged = merge_hypotheses(scoped_hypotheses, repaired_cases=repaired_cases)
    except EvolveError as error:
        reason = f"merge failed closed: {error}"
        new_ledger = record_rejection(
            ledger,
            stage="merge",
            reasons=[reason],
            payload=proposal,
            heldout_id=heldout_id,
            critic_record=record,
        )
        decision = {
            "stage": "merge",
            "accepted": False,
            "reason": reason,
            "reasons": [reason],
            "payload": copy.deepcopy(proposal),
            "payload_sha256": proposal_sha256,
            "critic_record_id": record["record_id"],
            "revision": new_ledger["revision"],
        }
        return _base_result(
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            ledger=new_ledger,
            stages=["critic", "merge", "ledger"],
            decision=decision,
            accepted=False,
            extra={
                "gate_called": False,
                "merge_called": True,
                "ledger_changed": True,
                "merged": None,
            },
        )
    if not isinstance(merged, dict) or not isinstance(merged.get("skills"), list):
        raise EvolveError("merge_hypotheses returned an invalid document")
    active_merged = [
        skill
        for skill in merged["skills"]
        if isinstance(skill, dict) and skill.get("status") == "active"
    ]
    if not active_merged:
        reason = "no active merged skills remain (all archived or empty); gate not reached"
        payload = {"proposal": proposal, "merged": merged}
        new_ledger = record_rejection(
            ledger,
            stage="merge",
            reasons=[reason],
            payload=payload,
            heldout_id=heldout_id,
            critic_record=record,
        )
        decision = {
            "stage": "merge",
            "accepted": False,
            "reason": reason,
            "reasons": [reason],
            "payload": copy.deepcopy(payload),
            "payload_sha256": canonical_sha256(payload),
            "critic_record_id": record["record_id"],
            "revision": new_ledger["revision"],
        }
        return _base_result(
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            ledger=new_ledger,
            stages=["critic", "merge", "ledger"],
            decision=decision,
            accepted=False,
            extra={
                "gate_called": False,
                "merge_called": True,
                "ledger_changed": True,
                "merged": merged,
            },
        )
    conflict_reasons = _active_conflicts(ledger, active_merged)
    if conflict_reasons:
        reason = "conflict with active skills: " + "; ".join(conflict_reasons)
        payload = {"proposal": proposal, "merged": merged}
        new_ledger = record_rejection(
            ledger,
            stage="conflict",
            reasons=[reason],
            payload=payload,
            heldout_id=heldout_id,
            critic_record=record,
        )
        decision = {
            "stage": "conflict",
            "accepted": False,
            "reason": reason,
            "reasons": [reason],
            "payload": copy.deepcopy(payload),
            "payload_sha256": canonical_sha256(payload),
            "critic_record_id": record["record_id"],
            "revision": new_ledger["revision"],
        }
        return _base_result(
            proposal=proposal,
            proposal_sha256=proposal_sha256,
            judge_spec=resolved_judge,
            demo_only=demo_only,
            record=record,
            ledger=new_ledger,
            stages=["critic", "merge", "conflict", "ledger"],
            decision=decision,
            accepted=False,
            extra={
                "gate_called": False,
                "merge_called": True,
                "ledger_changed": True,
                "merged": merged,
            },
        )

    routes = proposal.get("routes", [])
    if not isinstance(routes, list):
        routes = []
    gate_proposal = {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": "merged-"
        + canonical_sha256({"proposal_sha256": proposal_sha256, "skills": active_merged})[:16],
        "hypotheses": copy.deepcopy(active_merged),
        "routes": copy.deepcopy(routes),
    }
    gate_decision_context = {
        "stage": "gate",
        "payload": copy.deepcopy(gate_proposal),
        "critic_record": copy.deepcopy(record),
        "source_proposal_sha256": proposal_sha256,
        "merged_stats": copy.deepcopy(merged.get("stats")),
    }
    gate_result = gate(**gate_kwargs)
    if not isinstance(gate_result, GateResult):
        raise EvolveError("gate callable did not return a GateResult")
    new_ledger = apply_gate(
        ledger,
        gate=gate_result,
        proposal=gate_proposal,
        heldout_id=heldout_id,
        participation=participation,
        cost=cost,
        cost_budget=cost_budget,
        skill_costs=skill_costs,
        decision=gate_decision_context,
    )
    history = new_ledger.get("history", [])
    history_entry = history[-1] if isinstance(history, list) and history else {}
    decision = {
        "stage": "gate",
        "accepted": gate_result.accepted,
        "reason": (
            "gate accepted"
            if gate_result.accepted
            else "; ".join(gate_result.reasons) or "gate rejected"
        ),
        "reasons": list(gate_result.reasons),
        "payload": copy.deepcopy(gate_proposal),
        "payload_sha256": canonical_sha256(gate_proposal),
        "critic_record_id": record["record_id"],
        "revision": new_ledger["revision"],
        "source_proposal_sha256": proposal_sha256,
        "gate": gate_result.as_dict(),
        "retired": copy.deepcopy(history_entry.get("retired", [])),
        "accepted_changes": copy.deepcopy(history_entry.get("accepted_changes")),
    }
    return _base_result(
        proposal=proposal,
        proposal_sha256=proposal_sha256,
        judge_spec=resolved_judge,
        demo_only=demo_only,
        record=record,
        ledger=new_ledger,
        stages=["critic", "merge", "gate", "ledger"],
        decision=decision,
        accepted=gate_result.accepted,
        extra={
            "gate_called": True,
            "merge_called": True,
            "ledger_changed": True,
            "merged": merged,
            "gate_proposal": gate_proposal,
            "gate": gate_result.as_dict(),
        },
    )


def run_evolution_batch(
    *,
    ledger: dict[str, Any],
    heldout_id: str,
    gate_kwargs: dict[str, Any] | None = None,
    proposals: Sequence[dict[str, Any]] | None = None,
    sweep: dict[str, Any] | None = None,
    writer: HypothesisWriter | None = None,
    fit_evidence: dict[str, Any] | None = None,
    judge_spec: JudgeSpec | Callable[..., dict[str, Any]] | None = None,
    allow_offline_demo_judge: bool = False,
    gate: _GATE_CALLABLE = evaluate_gate,
    repaired_cases: dict[str, bool] | list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Run the deterministic loop for every proposal; every proposal gets a record.

    Critic/merge/gate rejections are retained as immutable ledger revisions;
    only gate acceptances add active skills. Proposals are processed in the
    given order; the original ledger is never mutated.
    """
    if proposals is None:
        if sweep is None or writer is None:
            raise EvolveError("proposals or sweep+writer is required")
        proposals = [propose(sweep, writer=writer)]
        if fit_evidence is None:
            fit_evidence = fit_evidence_from_sweep(sweep)
    if not isinstance(proposals, Sequence) or isinstance(proposals, (str, bytes)):
        raise EvolveError("proposals must be a sequence")
    current = copy.deepcopy(ledger)
    records: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    accepted_count = 0
    for proposal in proposals:
        result = run_evolution_loop(
            ledger=current,
            heldout_id=heldout_id,
            gate_kwargs=gate_kwargs,
            proposal=proposal,
            fit_evidence=fit_evidence,
            judge_spec=judge_spec,
            allow_offline_demo_judge=allow_offline_demo_judge,
            gate=gate,
            repaired_cases=repaired_cases,
        )
        current = result["ledger"]
        records.extend(result["critic_records"])
        decisions.extend(result["decisions"])
        results.append(
            {
                "proposal_id": result["proposal_id"],
                "accepted": result["accepted"],
                "stages": result["stages"],
                "revision": result["revision"],
            }
        )
        if result["accepted"]:
            accepted_count += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "ledger": current,
        "revision": int(current.get("revision", 0)),
        "accepted_count": accepted_count,
        "critic_records": records,
        "decisions": decisions,
        "results": results,
    }


def run_evolution_pregate(**kwargs: Any) -> dict[str, Any]:
    """Convenience wrapper for SE-03B pre-gate mode (gate_deferred=True).

    Validates/records propose -> critic -> merge and returns the contract result
    consumed by the SE-01B gate bridge; it never calls gate/apply_gate or writes
    a ledger. The caller must run the gate through the bridge/verifier.
    """
    kwargs.pop("pre_gate", None)
    kwargs["gate_deferred"] = True
    return run_evolution_loop(**kwargs)


def retire_skill(
    ledger: dict[str, Any],
    *,
    skill_id: str,
    reason: str,
    heldout_id: str = "rollback",
) -> dict[str, Any]:
    """Retire/rollback an active skill via a new immutable ledger revision.

    Delegates the write to gate.apply_gate with a rejected GateResult; the
    skill moves from active_skills to retired_skills with retired_revision,
    the old ledger is untouched, and history retains reason/payload/revision.
    """
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    if not isinstance(skill_id, str) or not skill_id:
        raise EvolveError("skill_id must be a non-empty string")
    if not isinstance(reason, str) or not reason.strip():
        raise EvolveError("rollback reason must be a non-empty string")
    if not isinstance(heldout_id, str) or not heldout_id:
        raise EvolveError("heldout_id must be a non-empty string")
    active = ledger.get("active_skills", [])
    if not isinstance(active, list):
        raise EvolveError("ledger active_skills is not a list")
    matches = [
        row
        for row in active
        if isinstance(row, dict) and row.get("id") == skill_id
    ]
    if not matches:
        raise EvolveError(f"skill {skill_id!r} is not active and cannot be retired")
    existing = matches[0]
    hypothesis = {
        "id": skill_id,
        "defect_class": existing.get("defect_class", "unknown"),
        "precondition": existing.get("precondition", "rollback"),
        "behavior_change": existing.get("behavior_change", "rollback"),
        "evidence": existing.get("evidence", [])
        if isinstance(existing.get("evidence"), list)
        else [],
    }
    rollback_id = "rollback-" + canonical_sha256(
        {"skill_id": skill_id, "revision": int(ledger["revision"]), "reason": reason}
    )[:16]
    proposal = {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": rollback_id,
        "hypotheses": [hypothesis],
    }
    gate_result = GateResult(
        accepted=False,
        baseline_rate=0.0,
        candidate_rate=0.0,
        reasons=[f"rollback: {reason}"],
    )
    decision = {
        "stage": "rollback",
        "skill_id": skill_id,
        "reason": reason,
        "payload": copy.deepcopy(proposal),
    }
    new_ledger = apply_gate(
        ledger,
        gate=gate_result,
        proposal=proposal,
        heldout_id=heldout_id,
        decision=decision,
    )
    still_active = [
        row
        for row in new_ledger.get("active_skills", [])
        if isinstance(row, dict) and row.get("id") == skill_id
    ]
    retired = [
        row
        for row in new_ledger.get("retired_skills", [])
        if isinstance(row, dict) and row.get("id") == skill_id
    ]
    if still_active or not retired:
        raise EvolveError("rollback failed to retire the active skill")
    return {
        "schema_version": SCHEMA_VERSION,
        "skill_id": skill_id,
        "reason": reason,
        "retired": True,
        "ledger": new_ledger,
        "revision": int(new_ledger["revision"]),
        "old_ledger_revision": int(ledger["revision"]),
        "decision": {
            **decision,
            "accepted": False,
            "reasons": [f"rollback: {reason}"],
            "revision": int(new_ledger["revision"]),
        },
    }


def rollback_skill(
    ledger: dict[str, Any],
    *,
    skill_id: str,
    reason: str,
    heldout_id: str = "rollback",
) -> dict[str, Any]:
    """Alias for retire_skill: rollback via a new immutable ledger revision."""
    return retire_skill(
        ledger, skill_id=skill_id, reason=reason, heldout_id=heldout_id
    )
