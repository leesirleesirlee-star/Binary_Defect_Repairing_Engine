"""Held-out-gated self-improvement: falsification gate, mandatory cases, ledger.

Design constraints (from the captain's review):

- The engine may grow a skill library (attention points / routing rows) only
  when a held-out suite shows no regression and the repair rate does not
  decrease.
- The held-out suite is never visible to the sweep/proposal loop. Any overlap
  between sweep case ids and held-out ids is a contamination error.
- A failed gate rejects the proposal; an active skill that later fails a gate
  is retired (library governance, not append-only drift).
- These functions are deterministic: they consume recorded results, not model
  self-reports.

P1 (#131) governance additions, all additive and opt-in:

- Per-skill health: participation records map each held-out case to the skills
  injected into its candidate run; merge_participation() records them in the
  ledger under "participation" and on each active skill as "participated_cases".
  Without a call, nothing changes.
- Regression attribution: on a rejected gate with regressions,
  attribute_regressions() blames the skills the participation records name for
  the regressed cases. Only attributed skills retire; unrelated skills stay
  active. Unattributed regressions fall back to today's conservative
  proposal-cohort retirement and are annotated explicitly.
- Cost dimension: evaluate_gate() may additionally require cost <= cost_budget
  (rate >= baseline AND cost within budget to accept). apply_gate() records
  per-skill costs from skill_costs. Ledgers or skills without cost fields are
  treated as unmeasured and annotated in "costs_unmeasured" - never silently
  treated as zero.

P3 (#139, #143) additions, all additive and opt-in (off by default):

- Evidence-size gate (#139): with evidence_mode=True the bare rate comparison
  is joined by a per-defect-class paired effect-size test. Per-case paired
  diffs (candidate - baseline, each in {0, 1}) feed a Cliff's-delta-style
  point estimate (positives - negatives) / n and a deterministic percentile
  bootstrap CI (random.Random(seed), seed and replicate count recorded). A
  class whose CI lower bound is below -eps violates the non-inferiority bound
  and rejects the gate. Classes below min_sample_per_class are reported as
  not_applicable and never guessed from.
- Minimum-improvement rule (#143): optional min_improvement_cases (>= 1 case)
  and/or min_improvement_rate (rate gain, in (0, 1]) reject a proposal with
  reason "no measurable improvement" when the candidate gains fewer cases or
  less rate than required (a no-op candidate==baseline is therefore rejected).
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from dataclasses import dataclass, field
from typing import Any

SCHEMA_VERSION = 1


class EvolveError(Exception):
    """Raised when the sweep/held-out/proposal documents are malformed."""


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _case_map(document: dict[str, Any], label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(document, dict) or not isinstance(document.get("cases"), list):
        raise EvolveError(f"{label} has no cases list")
    result: dict[str, dict[str, Any]] = {}
    for case in document["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str):
            raise EvolveError(f"{label} case has no id")
        if case["id"] in result:
            raise EvolveError(f"{label} duplicate case id {case['id']!r}")
        result[case["id"]] = case
    if not result:
        raise EvolveError(f"{label} is empty")
    return result


def _rate(cases: dict[str, dict[str, Any]], ids: list[str]) -> float:
    if not ids:
        return 0.0
    repaired = sum(1 for case_id in ids if cases[case_id].get("repaired") is True)
    return round(repaired / len(ids), 6)


def _measure(name: str, value: Any) -> float | None:
    """Validate one opt-in cost/budget measurement (P1, #131).

    None means "unmeasured" and is passed through; a bool, a non-number, an
    infinite value or a negative value raises :class:`EvolveError` so a bad
    measurement can never silently flip the gate.
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvolveError(f"{name} is not a number")
    try:
        finite = math.isfinite(float(value))
    except (OverflowError, ValueError):
        finite = False
    if not finite:
        raise EvolveError(f"{name} is not finite")
    if value < 0:
        raise EvolveError(f"{name} is negative")
    return float(value)


def _normalize_participation(
    participation: Any,
) -> dict[str, dict[str, Any]]:
    """Validate and normalize a participation observation (P1, #131).

    The accepted shape maps held-out case ids to ``{"skills": [skill_id, ...]}``
    records describing which evolve skills were injected into that case's
    candidate run. Normalization keeps the skills list sorted and unique; a
    malformed record raises :class:`EvolveError` (fail closed).
    """
    if not isinstance(participation, dict):
        raise EvolveError("participation is not an object")
    normalized: dict[str, dict[str, Any]] = {}
    for case_id in sorted(participation):
        if not isinstance(case_id, str) or not case_id:
            raise EvolveError("participation case id is not a non-empty string")
        record = participation[case_id]
        if not isinstance(record, dict):
            raise EvolveError(f"participation record for {case_id!r} is not an object")
        skills = record.get("skills", [])
        if not isinstance(skills, list) or not all(
            isinstance(skill_id, str) and skill_id for skill_id in skills
        ):
            raise EvolveError(
                f"participation record for {case_id!r} has an invalid skills list"
            )
        normalized[case_id] = {"skills": sorted(set(skills))}
    return normalized


def attribute_regressions(
    regressions: list[str] | None,
    participation: dict[str, Any] | None,
) -> tuple[dict[str, list[str]], list[str]]:
    """Attribute regressed held-out cases to the skills injected into them.

    ``regressions`` are the gate's held-out case ids; ``participation`` maps
    each candidate-run case id to ``{"skills": [skill_id, ...]}``. A regressed
    case is attributed to every skill its participation record names; a
    regressed case without a participation record (or with an empty skills
    list) is *unattributed* and returned explicitly, never silently assigned.

    Returns ``(attributed, unattributed)`` where attributed maps skill id to
    the sorted regressed case ids it was injected into. With
    ``participation=None`` every regression is unattributed.
    """
    regressed = sorted(set(regressions or []))
    if participation is None:
        return {}, regressed
    normalized = _normalize_participation(participation)
    attributed: dict[str, list[str]] = {}
    unattributed: list[str] = []
    for case_id in regressed:
        record = normalized.get(case_id)
        if record is None or not record["skills"]:
            unattributed.append(case_id)
            continue
        for skill_id in record["skills"]:
            attributed.setdefault(skill_id, []).append(case_id)
    return attributed, unattributed


@dataclass
class GateResult:
    accepted: bool
    baseline_rate: float
    candidate_rate: float
    regressions: list[str] = field(default_factory=list)
    missing_candidate: list[str] = field(default_factory=list)
    mandatory_failed: list[str] = field(default_factory=list)
    contaminated: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    # P1 (#131): opt-in cost dimension. None/False when the caller does not
    # measure cost, so every legacy field and the legacy as_dict() payload
    # stay byte-identical for callers that do not pass cost/cost_budget.
    cost: float | None = None
    cost_budget: float | None = None
    cost_exceeded: bool = False
    cost_measured: bool = False
    # P3 (#139): paired effect-size evidence report, only present when
    # evidence_mode was enabled. None keeps the legacy payload byte-identical.
    evidence: dict[str, Any] | None = None
    # P3 (#143): minimum-improvement report, only present when the rule was
    # enabled. None keeps the legacy payload byte-identical.
    min_improvement: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "accepted": self.accepted,
            "baseline_rate": self.baseline_rate,
            "candidate_rate": self.candidate_rate,
            "regressions": list(self.regressions),
            "missing_candidate": list(self.missing_candidate),
            "mandatory_failed": list(self.mandatory_failed),
            "contaminated": list(self.contaminated),
            "reasons": list(self.reasons),
        }
        if self.cost is not None or self.cost_budget is not None:
            payload["cost"] = self.cost
            payload["cost_budget"] = self.cost_budget
            payload["cost_exceeded"] = self.cost_exceeded
            payload["cost_measured"] = self.cost_measured
        if self.evidence is not None:
            payload["evidence"] = self.evidence
        if self.min_improvement is not None:
            payload["min_improvement"] = self.min_improvement
        return payload


def extract_mandatory_cases(sweep: dict[str, Any]) -> list[dict[str, Any]]:
    """Turn sweep failures into fail-to-pass mandatory cases (L1).

    When the sweep case records the raw input (``argv`` / ``stdin``), it is
    copied into the mandatory record so the reproducer stays runnable
    (additive keys for P0-A, #129). Hash-only sweeps keep the pre-evolve
    record shape; a malformed raw input raises :class:`EvolveError`.
    """
    cases = _case_map(sweep, "sweep")
    seen: set[str] = set()
    mandatory: list[dict[str, Any]] = []
    for case_id, case in sorted(cases.items()):
        if case.get("result") not in ("rejected", "unsupported", "crashed"):
            continue
        input_sha = case.get("input_sha256")
        if not isinstance(input_sha, str) or not input_sha:
            raise EvolveError(f"sweep failure {case_id!r} has no input_sha256")
        if input_sha in seen:
            continue
        seen.add(input_sha)
        raw_input: dict[str, Any] = {}
        argv = case.get("argv")
        if argv is not None:
            if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                raise EvolveError(f"sweep failure {case_id!r} argv is not a string list")
            raw_input["argv"] = list(argv)
        stdin = case.get("stdin")
        if stdin is not None:
            if not isinstance(stdin, str):
                raise EvolveError(f"sweep failure {case_id!r} stdin is not a string")
            raw_input["stdin"] = stdin
        record: dict[str, Any] = {
            "id": "mandatory-" + case_id,
            "from_sweep_case": case_id,
            "defect_class": case.get("defect_class"),
            "input_sha256": input_sha,
            "kind": "fail_to_pass",
            "reason": case.get("result"),
        }
        record.update(raw_input)
        mandatory.append(record)
    return mandatory


def _paired_case_diffs(
    base: dict[str, dict[str, Any]],
    cand: dict[str, dict[str, Any]],
    heldout_ids: list[str],
) -> dict[str, int]:
    """Per-case paired diffs: candidate - baseline, each outcome in {0, 1}.

    Cases the candidate is missing are skipped: the legacy missing-case
    reason already rejects those, and a fabricated -1 diff would double
    count them. The diffs are therefore only ever drawn from both maps.
    """
    diffs: dict[str, int] = {}
    for case_id in heldout_ids:
        if case_id not in cand:
            continue
        before = 1 if base[case_id].get("repaired") is True else 0
        after = 1 if cand[case_id].get("repaired") is True else 0
        diffs[case_id] = after - before
    return diffs


def _cliff_delta_paired(diffs: list[int]) -> float:
    """Cliff's-delta-style paired point estimate: (positives - negatives) / n.

    For paired outcomes the rank-based Cliff's delta reduces to the mean of
    the sign of the pairwise difference, i.e. (#improved - #regressed) / n,
    which lies in [-1, +1]. Rounded to 6 decimals for stable reporting.
    """
    n = len(diffs)
    if not n:
        return 0.0
    positive = sum(1 for diff in diffs if diff > 0)
    negative = sum(1 for diff in diffs if diff < 0)
    return round((positive - negative) / n, 6)


def _bootstrap_ci_paired(
    diffs: list[int],
    *,
    replicates: int,
    seed: int,
    alpha: float,
) -> tuple[float, float]:
    """Deterministic percentile bootstrap CI of the paired Cliff's delta.

    Resamples the paired diffs with replacement using random.Random(seed)
    (CPython's Mersenne Twister, stable across releases), so identical
    inputs, seed and replicate count reproduce the exact CI. The bounds are
    the floor((alpha/2)*(B-1)) and ceil((1-alpha/2)*(B-1)) order statistics
    of the B resampled deltas.
    """
    rng = random.Random(seed)
    n = len(diffs)
    deltas: list[float] = []
    for _ in range(replicates):
        sample = [diffs[rng.randrange(n)] for _ in range(n)]
        deltas.append(_cliff_delta_paired(sample))
    deltas.sort()
    lower = deltas[math.floor((alpha / 2) * (replicates - 1))]
    upper = deltas[math.ceil((1 - alpha / 2) * (replicates - 1))]
    return lower, upper


def _evaluate_evidence(
    base: dict[str, dict[str, Any]],
    cand: dict[str, dict[str, Any]],
    held: dict[str, dict[str, Any]],
    heldout_ids: list[str],
    *,
    min_sample: int,
    eps: float,
    alpha: float,
    replicates: int,
    seed: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Per-class paired effect-size evidence (P3, #139).

    Groups the paired diffs by the held-out cases' defect_class (missing
    class -> "__unclassified__"). A class with fewer than min_sample cases
    is reported not_applicable and never evaluated; every evaluated class
    gets a Cliff's-delta point estimate plus a seeded bootstrap CI, and a
    class whose CI lower bound is below -eps is a non-inferiority
    violation. Returns (report, violations).
    """
    diffs = _paired_case_diffs(base, cand, heldout_ids)
    grouped: dict[str, list[int]] = {}
    for case_id in heldout_ids:
        if case_id not in diffs:
            continue
        case = held.get(case_id, {})
        label = case.get("defect_class")
        key = str(label) if label is not None else "__unclassified__"
        grouped.setdefault(key, []).append(diffs[case_id])
    evaluated: dict[str, dict[str, Any]] = {}
    not_applicable: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    for class_key in sorted(grouped):
        class_diffs = grouped[class_key]
        n = len(class_diffs)
        if n < min_sample:
            not_applicable.append(
                {"defect_class": class_key, "n": n, "min_sample": min_sample}
            )
            continue
        delta = _cliff_delta_paired(class_diffs)
        lower, upper = _bootstrap_ci_paired(
            class_diffs, replicates=replicates, seed=seed, alpha=alpha
        )
        record: dict[str, Any] = {
            "n": n,
            "positive_diffs": sum(1 for diff in class_diffs if diff > 0),
            "negative_diffs": sum(1 for diff in class_diffs if diff < 0),
            "delta": delta,
            "ci_lower": lower,
            "ci_upper": upper,
        }
        evaluated[class_key] = record
        if lower < -eps:
            violations.append(dict(record, defect_class=class_key))
    verdict = "violated" if violations else "not_applicable" if not evaluated else "pass"
    report: dict[str, Any] = {
        "mode": "paired-effect-size",
        "verdict": verdict,
        "min_sample_per_class": min_sample,
        "eps": eps,
        "alpha": alpha,
        "bootstrap_replicates": replicates,
        "bootstrap_seed": seed,
        "classes": evaluated,
        "not_applicable_classes": not_applicable,
    }
    return report, violations

def evaluate_gate(
    *,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    heldout: dict[str, Any],
    sweep: dict[str, Any],
    mandatory: list[dict[str, Any]],
    mandatory_results: dict[str, bool] | None = None,
    cost: float | None = None,
    cost_budget: float | None = None,
    evidence_mode: bool = False,
    min_sample_per_class: int = 4,
    non_inferiority_eps: float = 0.2,
    ci_alpha: float = 0.05,
    bootstrap_replicates: int = 2000,
    bootstrap_seed: int = 139,
    min_improvement_cases: int | None = None,
    min_improvement_rate: float | None = None,
) -> GateResult:
    """Falsification gate: no regression, no rate drop, mandatory cases pass.

    P1 (#131) adds an opt-in cost dimension: when both ``cost`` and
    ``cost_budget`` are provided, the gate additionally requires
    ``cost <= cost_budget`` to accept. Either value omitted means the cost is
    unmeasured: no constraint is applied and the legacy acceptance behavior
    is byte-identical.

    P3 (#139) evidence-size gate: with ``evidence_mode=True`` the gate
    additionally runs a per-defect-class paired effect-size test
    (Cliff's-delta-style point estimate over per-case paired diffs plus a
    deterministic seeded percentile bootstrap CI). A class whose CI lower
    bound is below ``-non_inferiority_eps`` rejects the gate; classes
    with fewer than ``min_sample_per_class`` cases are reported
    not_applicable and never guessed from. The seed and replicate count are
    recorded in the result.

    P3 (#143) minimum-improvement rule: ``min_improvement_cases``
    (positive int) and/or ``min_improvement_rate`` (rate gain in (0, 1])
    reject with reason "no measurable improvement" when the candidate gains
    fewer repaired cases or less rate than required, so a no-op
    (candidate == baseline) proposal can never pass.

    Every new parameter defaults off/None; without them the result and its
    as_dict() payload stay byte-identical to the pre-P3 gate.
    """
    measured_cost = _measure("cost", cost)
    measured_budget = _measure("cost_budget", cost_budget)
    cost_measured = measured_cost is not None and measured_budget is not None
    cost_exceeded = bool(cost_measured and measured_cost > measured_budget)
    if evidence_mode:
        if (
            isinstance(min_sample_per_class, bool)
            or not isinstance(min_sample_per_class, int)
            or min_sample_per_class < 1
        ):
            raise EvolveError("min_sample_per_class must be a positive int")
        if (
            isinstance(non_inferiority_eps, bool)
            or not isinstance(non_inferiority_eps, (int, float))
            or not math.isfinite(float(non_inferiority_eps))
            or not 0 <= non_inferiority_eps <= 1
        ):
            raise EvolveError("non_inferiority_eps must be in [0, 1]")
        if (
            isinstance(ci_alpha, bool)
            or not isinstance(ci_alpha, (int, float))
            or not math.isfinite(float(ci_alpha))
            or not 0 < ci_alpha < 1
        ):
            raise EvolveError("ci_alpha must be in (0, 1)")
        if (
            isinstance(bootstrap_replicates, bool)
            or not isinstance(bootstrap_replicates, int)
            or bootstrap_replicates < 1
        ):
            raise EvolveError("bootstrap_replicates must be a positive int")
        if isinstance(bootstrap_seed, bool) or not isinstance(bootstrap_seed, int):
            raise EvolveError("bootstrap_seed must be an int")
    if min_improvement_cases is not None and (
        isinstance(min_improvement_cases, bool)
        or not isinstance(min_improvement_cases, int)
        or min_improvement_cases < 1
    ):
        raise EvolveError("min_improvement_cases must be a positive int or None")
    if min_improvement_rate is not None and (
        isinstance(min_improvement_rate, bool)
        or not isinstance(min_improvement_rate, (int, float))
        or not math.isfinite(float(min_improvement_rate))
        or not 0 < min_improvement_rate <= 1
    ):
        raise EvolveError("min_improvement_rate must be in (0, 1] or None")
    base = _case_map(baseline, "baseline")
    cand = _case_map(candidate, "candidate")
    held = _case_map(heldout, "heldout")
    swept = _case_map(sweep, "sweep")
    heldout_ids = sorted(held)
    sweep_ids = set(swept)

    contaminated = sorted(set(heldout_ids) & sweep_ids)
    if contaminated:
        return GateResult(
            accepted=False,
            baseline_rate=0.0,
            candidate_rate=0.0,
            contaminated=contaminated,
            reasons=["held-out cases leaked into the sweep; gate refuses"],
            cost=measured_cost,
            cost_budget=measured_budget,
            cost_exceeded=cost_exceeded,
            cost_measured=cost_measured,
        )

    missing = [case_id for case_id in heldout_ids if case_id not in cand]
    missing_baseline = [case_id for case_id in heldout_ids if case_id not in base]
    if missing_baseline:
        raise EvolveError(
            "baseline is missing held-out cases: " + ", ".join(missing_baseline)
        )
    regressions = [
        case_id
        for case_id in heldout_ids
        if base.get(case_id, {}).get("repaired") is True
        and cand.get(case_id, {}).get("repaired") is not True
    ]
    baseline_rate = _rate(base, heldout_ids)
    candidate_rate = (
        _rate(cand, heldout_ids) if all(case_id in cand for case_id in heldout_ids) else 0.0
    )
    results = mandatory_results or {}
    mandatory_failed = [
        str(case.get("id"))
        for case in mandatory
        if results.get(str(case.get("id"))) is not True
    ]
    evidence_report: dict[str, Any] | None = None
    evidence_violations: list[dict[str, Any]] = []
    if evidence_mode:
        evidence_report, evidence_violations = _evaluate_evidence(
            base,
            cand,
            held,
            heldout_ids,
            min_sample=min_sample_per_class,
            eps=non_inferiority_eps,
            alpha=ci_alpha,
            replicates=bootstrap_replicates,
            seed=bootstrap_seed,
        )
    min_improvement_report: dict[str, Any] | None = None
    min_improvement_satisfied = True
    if min_improvement_cases is not None or min_improvement_rate is not None:
        gained = sum(
            1
            for case_id in heldout_ids
            if base.get(case_id, {}).get("repaired") is not True
            and cand.get(case_id, {}).get("repaired") is True
        )
        rate_delta = round(candidate_rate - baseline_rate, 6)
        min_improvement_satisfied = (
            (min_improvement_cases is None or gained >= min_improvement_cases)
            and (min_improvement_rate is None or rate_delta >= min_improvement_rate)
        )
        min_improvement_report = {
            "required_cases": min_improvement_cases,
            "required_rate": min_improvement_rate,
            "gained_cases": gained,
            "rate_delta": rate_delta,
            "satisfied": min_improvement_satisfied,
        }
    reasons: list[str] = []
    if missing:
        reasons.append("candidate is missing held-out cases: " + ", ".join(missing))
    if regressions:
        reasons.append("candidate regressed on held-out cases: " + ", ".join(regressions))
    if candidate_rate < baseline_rate:
        reasons.append(f"repair rate dropped: {baseline_rate:.4f} -> {candidate_rate:.4f}")
    if mandatory_failed:
        reasons.append(
            "mandatory fail-to-pass cases failed: " + ", ".join(mandatory_failed)
        )
    if cost_exceeded:
        reasons.append(f"cost exceeded budget: {measured_cost} > {measured_budget}")
    for violation in evidence_violations:
        reasons.append(
            f"class {violation['defect_class']} failed the non-inferiority bound: "
            f"Cliff's delta {violation['delta']:.4f}, bootstrap CI lower "
            f"{violation['ci_lower']:.4f} < -{non_inferiority_eps} "
            f"(n={violation['n']})"
        )
    if not min_improvement_satisfied:
        reasons.append("no measurable improvement")
    return GateResult(
        accepted=not reasons,
        baseline_rate=baseline_rate,
        candidate_rate=candidate_rate,
        regressions=regressions,
        missing_candidate=missing,
        mandatory_failed=mandatory_failed,
        reasons=reasons,
        cost=measured_cost,
        cost_budget=measured_budget,
        cost_exceeded=cost_exceeded,
        cost_measured=cost_measured,
        evidence=evidence_report,
        min_improvement=min_improvement_report,
    )


def new_ledger(name: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ledger_id": name,
        "revision": 0,
        "active_skills": [],
        "routes": [],
        "retired_skills": [],
        "history": [],
    }


def apply_gate(
    ledger: dict[str, Any],
    *,
    gate: GateResult,
    proposal: dict[str, Any],
    heldout_id: str,
    participation: dict[str, Any] | None = None,
    cost: float | None = None,
    cost_budget: float | None = None,
    skill_costs: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Apply an accepted proposal, or record the rejection/retirement.

    Every P1 (#131) parameter is additive and opt-in; when all of them are
    omitted the returned ledger is byte-identical to the pre-P1 ledger:

    - ``participation`` (case id -> {"skills": [...]}) records the skills
      injected into each candidate run, merges per-skill health into the
      ledger, and - on a rejected gate with regressions - attributes the
      regressions to the skills injected into the regressed cases. Only
      attributed skills retire; unrelated skills stay active. A regressed
      case without a participation record is unattributed and,
      conservatively, the proposal cohort also retires (today's behavior)
      with the unattributed cases annotated in the entry.
    - ``cost``/``cost_budget`` mirror the gate's cost dimension;
      ``skill_costs`` maps proposal skill ids to their measured cost.
      Ledgers or skills that carry no cost field are treated as unmeasured
      and annotated in ``costs_unmeasured`` - never silently treated as
      zero.
    """
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    measured_cost = _measure("cost", cost if cost is not None else gate.cost)
    measured_budget = _measure(
        "cost_budget", cost_budget if cost_budget is not None else gate.cost_budget
    )
    measured_skill_costs: dict[str, float] | None = None
    if skill_costs is not None:
        if not isinstance(skill_costs, dict):
            raise EvolveError("skill_costs is not an object")
        measured_skill_costs = {}
        for skill_id, value in skill_costs.items():
            if not isinstance(skill_id, str) or not skill_id:
                raise EvolveError("skill_costs keys must be non-empty strings")
            measured = _measure(f"skill_costs[{skill_id!r}]", value)
            if measured is None:
                raise EvolveError(
                    f"skill_costs[{skill_id!r}] must be a number, not null"
                )
            measured_skill_costs[skill_id] = measured
    participation_norm = (
        _normalize_participation(participation) if participation is not None else None
    )
    hypotheses = proposal.get("hypotheses", [])
    hypothesis_ids = [skill.get("id") for skill in hypotheses]
    cost_tracking = (
        measured_cost is not None
        or measured_budget is not None
        or measured_skill_costs is not None
    )
    next_ledger = json.loads(json.dumps(ledger))
    next_ledger["revision"] = int(ledger["revision"]) + 1
    entry: dict[str, Any] = {
        "revision": next_ledger["revision"],
        "heldout_id": heldout_id,
        "accepted": gate.accepted,
        "baseline_rate": gate.baseline_rate,
        "candidate_rate": gate.candidate_rate,
        "gate": gate.as_dict(),
        "proposal_sha256": _sha256_json(proposal),
        "reasons": list(gate.reasons),
    }
    if cost_tracking:
        entry["cost"] = measured_cost
        entry["cost_budget"] = measured_budget
        entry["cost_measured"] = (
            measured_cost is not None and measured_budget is not None
        )
        if measured_skill_costs is not None:
            entry["skill_costs"] = {
                skill_id: measured_skill_costs[skill_id]
                for skill_id in sorted(measured_skill_costs)
            }
    if participation_norm is not None:
        entry["participation"] = participation_norm

    def skill_has_measured_cost(skill_id: Any) -> bool:
        return any(
            isinstance(active, dict)
            and active.get("id") == skill_id
            and active.get("cost") is not None
            for active in next_ledger["active_skills"]
        )

    if gate.accepted:
        for skill in hypotheses:
            skill_entry: dict[str, Any] = {
                "id": skill.get("id"),
                "defect_class": skill.get("defect_class"),
                "precondition": skill.get("precondition"),
                "behavior_change": skill.get("behavior_change"),
                "status": "active",
                "added_revision": next_ledger["revision"],
            }
            if cost_tracking:
                skill_id = skill.get("id")
                skill_entry["cost"] = (
                    measured_skill_costs.get(skill_id)
                    if measured_skill_costs is not None
                    else None
                )
                skill_entry["cost_measured"] = (
                    measured_skill_costs is not None
                    and skill_id in measured_skill_costs
                )
            next_ledger["active_skills"].append(skill_entry)
        for route in proposal.get("routes", []):
            next_ledger["routes"].append(
                {"route": route, "added_revision": next_ledger["revision"]}
            )
        entry["accepted_changes"] = {
            "hypotheses": list(hypothesis_ids),
            "routes": [
                route.get("defect_class") for route in proposal.get("routes", [])
            ],
        }
    elif participation_norm is not None and gate.regressions:
        attributed, unattributed = attribute_regressions(
            gate.regressions, participation_norm
        )
        retire_order = [skill_id for skill_id in sorted(attributed)]
        cohort_ids = [
            skill.get("id") for skill in hypotheses
        ] if unattributed else []
        retire_order += [
            skill_id for skill_id in cohort_ids if skill_id not in set(retire_order)
        ]
        retired_now: list[Any] = []
        for skill_id in retire_order:
            existing = [
                active
                for active in next_ledger["active_skills"]
                if isinstance(active, dict) and active.get("id") == skill_id
            ]
            if not existing:
                continue
            next_ledger["active_skills"] = [
                active
                for active in next_ledger["active_skills"]
                if not (isinstance(active, dict) and active.get("id") == skill_id)
            ]
            for retired in existing:
                retired["status"] = "retired"
                retired["retired_revision"] = next_ledger["revision"]
                next_ledger["retired_skills"].append(retired)
            retired_now.append(skill_id)
        entry["retired"] = retired_now
        entry["attribution"] = {
            "skills": {
                skill_id: sorted(attributed[skill_id])
                for skill_id in sorted(attributed)
            },
            "unattributed_regressions": unattributed,
        }
    else:
        for skill in hypotheses:
            existing = [
                active
                for active in next_ledger["active_skills"]
                if active.get("id") == skill.get("id")
            ]
            if existing:
                next_ledger["active_skills"] = [
                    active
                    for active in next_ledger["active_skills"]
                    if active.get("id") != skill.get("id")
                ]
                for retired in existing:
                    retired["status"] = "retired"
                    retired["retired_revision"] = next_ledger["revision"]
                    next_ledger["retired_skills"].append(retired)
        entry["retired"] = [
            skill.get("id")
            for skill in hypotheses
            if any(
                entry_skill.get("id") == skill.get("id")
                for entry_skill in next_ledger["retired_skills"]
            )
        ]
    if participation_norm is not None:
        # Merge after the branch so newly accepted skills also carry their
        # trial participation; rejected-run observations stay in the rows.
        next_ledger = merge_participation(
            next_ledger, participation_norm, revision=next_ledger["revision"]
        )
    if cost_tracking:
        unmeasured = [
            skill_id
            for skill_id in sorted({str(skill_id) for skill_id in hypothesis_ids})
            if skill_id not in (measured_skill_costs or {})
            and not skill_has_measured_cost(skill_id)
        ]
        if unmeasured:
            entry["costs_unmeasured"] = unmeasured
    next_ledger["history"].append(entry)
    return next_ledger


def merge_participation(
    ledger: dict[str, Any],
    participation: dict[str, Any],
    *,
    revision: int | None = None,
) -> dict[str, Any]:
    """Merge per-skill participation records into the ledger (P1, #131).

    Opt-in and additive: without a call nothing changes, and an empty
    participation document is a no-op, so pre-P1 ledgers stay byte-identical.
    Each observation becomes a {"skill_id", "case_id", "recorded_revision"}
    row under ledger["participation"] (created on first use) and every active
    skill that participated gains a sorted "participated_cases" list.
    """
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    normalized = _normalize_participation(participation)
    next_ledger = json.loads(json.dumps(ledger))
    if not normalized:
        return next_ledger
    if revision is None:
        revision = int(next_ledger["revision"])
    else:
        revision = int(revision)
    active = next_ledger.get("active_skills")
    if active is not None and not isinstance(active, list):
        raise EvolveError("ledger active_skills is not a list")
    by_skill: dict[str, set[str]] = {}
    for case_id, record in sorted(normalized.items()):
        for skill_id in record["skills"]:
            by_skill.setdefault(skill_id, set()).add(case_id)
    rows = next_ledger.setdefault("participation", [])
    if not isinstance(rows, list):
        raise EvolveError("ledger participation is not a list")
    existing_rows = {
        (row.get("skill_id"), row.get("case_id"), row.get("recorded_revision"))
        for row in rows
        if isinstance(row, dict)
    }
    for skill_id in sorted(by_skill):
        for case_id in sorted(by_skill[skill_id]):
            row_key = (skill_id, case_id, revision)
            if row_key in existing_rows:
                continue
            rows.append(
                {"skill_id": skill_id, "case_id": case_id, "recorded_revision": revision}
            )
            existing_rows.add(row_key)
    if active:
        for skill in active:
            if not isinstance(skill, dict):
                continue
            skill_id = skill.get("id")
            if not isinstance(skill_id, str) or skill_id not in by_skill:
                continue
            cases = skill.setdefault("participated_cases", [])
            if not isinstance(cases, list):
                raise EvolveError(
                    f"skill {skill_id!r} participated_cases is not a list"
                )
            skill["participated_cases"] = sorted(set(cases) | by_skill[skill_id])
    return next_ledger

def growth_curve(ledger: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "revision": entry["revision"],
            "accepted": entry["accepted"],
            "baseline_rate": entry["baseline_rate"],
            "candidate_rate": entry["candidate_rate"],
        }
        for entry in ledger.get("history", [])
    ]
