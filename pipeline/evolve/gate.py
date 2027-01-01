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
- Per-class gate deltas (#140): per_class_eps / per_class_min_sample override
  the global non-inferiority bound and minimum sample per defect class. Any
  class whose CI lower bound drops below its own -eps rejects the gate and is
  named in the reason; classes below their own minimum sample are reported
  not_applicable and never guessed from. The flat per-class delta table is
  exposed as GateResult.per_class_deltas.

P4 (#142) dual holdout + Goodhart-gap rotation, all additive and opt-in
(off by default):

- Measurement holdout: ``measurement_ids`` / ``measurement_rate`` describe
  the held-out suite the gate never sees. Any measurement id appearing in
  the gate inputs (heldout / sweep / mandatory) refuses the gate
  immediately (measurement contamination, reported under
  GateResult.measurement_contaminated). A provided measurement_rate is
  recorded on the GateResult, on each ledger history entry (with gate_rate
  == candidate_rate) and on growth_curve rows.
- Goodhart-gap rotation: gap = candidate_rate - measurement_rate above
  ``goodhart_threshold`` (default DEFAULT_GOODHART_THRESHOLD) refuses the
  gate and deterministically rotates the GATE holdout against
  ``reserve_ids`` via rotate_gate_holdout() (default
  DEFAULT_HOLDOUT_ROTATION_COUNT case per rotation: the count-smallest
  sorted gate ids leave, the count-smallest sorted reserve ids enter).
- Manifest binding: pipeline.evolve.manifest.bind_holdouts() /
  verify_holdout_binding() hash-bind the two holdouts and the reserve in
  a corpus manifest; see that module for the documented field layout.
"""

from __future__ import annotations

import copy
import json
import math
import random
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pipeline.evolve import ledger_contract as canonical_ledger

SCHEMA_VERSION = 1


class EvolveError(Exception):
    """Raised when the sweep/held-out/proposal documents are malformed."""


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


# P4 (#142): Goodhart-gap tripwire. A caller that supplies the recorded
# measurement-holdout rate enables the gap check; above
# DEFAULT_GOODHART_THRESHOLD the gate refuses and rotates the GATE holdout
# against the reserve pool. The default is deliberately documented; loops
# with a smaller measurement suite should pass a tighter goodhart_threshold.
DEFAULT_GOODHART_THRESHOLD = 0.15

# P4 (#142): deterministic rotation size: each triggered rotation swaps
# exactly this many cases (the count-smallest sorted gate ids leave the
# gate holdout, the count-smallest sorted reserve ids enter it).
DEFAULT_HOLDOUT_ROTATION_COUNT = 1


def _normalize_id_list(value: Any, name: str) -> list[str]:
    """Validate a holdout/reserve id list: unique non-empty strings, sorted."""
    if not isinstance(value, list):
        raise EvolveError(f"{name} must be a list of non-empty strings")
    if not all(isinstance(item, str) and item for item in value):
        raise EvolveError(f"{name} entries must be non-empty strings")
    if len(set(value)) != len(value):
        raise EvolveError(f"{name} has duplicate ids")
    return sorted(value)


def rotate_gate_holdout(
    gate_ids: list[str],
    reserve_ids: list[str],
    *,
    count: int = DEFAULT_HOLDOUT_ROTATION_COUNT,
) -> dict[str, list[str]]:
    """Deterministically rotate ``count`` cases between the gate holdout
    and the reserve pool (P4, #142).

    Rule: both id lists are sorted; the ``count`` smallest gate ids leave
    the gate holdout into the reserve, and the ``count`` smallest reserve
    ids enter the gate holdout. Identical inputs always produce identical
    outputs, so a triggered rotation is reproducible from the ledger.

    Returns the rotated sets plus the audit lists:
    {"gate_holdout_ids", "reserve_ids", "rotated_out", "rotated_in",
    "count"}.
    """
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise EvolveError("rotation count must be a positive int")
    gate = _normalize_id_list(gate_ids, "gate_ids")
    reserve = _normalize_id_list(reserve_ids, "reserve_ids")
    if set(gate) & set(reserve):
        raise EvolveError("gate_ids and reserve_ids overlap")
    if not reserve:
        raise EvolveError("cannot rotate: reserve pool is empty")
    if count > len(gate) or count > len(reserve):
        raise EvolveError(
            f"cannot rotate {count} cases: gate has {len(gate)}, reserve has {len(reserve)}"
        )
    rotated_out = gate[:count]
    rotated_in = reserve[:count]
    return {
        "gate_holdout_ids": sorted(gate[count:] + rotated_in),
        "reserve_ids": sorted(reserve[count:] + rotated_out),
        "rotated_out": rotated_out,
        "rotated_in": rotated_in,
        "count": count,
    }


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
            raise EvolveError(f"participation record for {case_id!r} has an invalid skills list")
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
    # P3 (#140): flat per-class delta table, present only when per_class_eps
    # or per_class_min_sample is provided. None keeps the #139/#143 payloads
    # byte-identical.
    per_class_deltas: dict[str, dict[str, Any]] | None = None
    # P4 (#142): dual-holdout metrics, None keeps the legacy payload
    # byte-identical.
    measurement_rate: float | None = None
    measurement_contaminated: list[str] | None = None
    goodhart: dict[str, Any] | None = None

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
        if self.per_class_deltas is not None:
            payload["per_class_deltas"] = self.per_class_deltas
        if self.measurement_rate is not None:
            payload["measurement_rate"] = self.measurement_rate
        if self.measurement_contaminated is not None:
            payload["measurement_contaminated"] = self.measurement_contaminated
        if self.goodhart is not None:
            payload["goodhart"] = self.goodhart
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


def _normalize_per_class_eps(value: Any) -> dict[str, float]:
    """Validate and normalize the per-class eps overrides (P3, #140)."""
    if not isinstance(value, dict):
        raise EvolveError("per_class_eps is not an object")
    normalized: dict[str, float] = {}
    for class_key in sorted(value):
        if not isinstance(class_key, str) or not class_key:
            raise EvolveError("per_class_eps keys must be non-empty strings")
        eps = value[class_key]
        if (
            isinstance(eps, bool)
            or not isinstance(eps, (int, float))
            or not math.isfinite(float(eps))
            or not 0 <= eps <= 1
        ):
            raise EvolveError(f"per_class_eps[{class_key!r}] must be in [0, 1]")
        normalized[class_key] = float(eps)
    return normalized


def _normalize_per_class_min_sample(value: Any) -> dict[str, int]:
    """Validate and normalize the per-class minimum samples (P3, #140)."""
    if not isinstance(value, dict):
        raise EvolveError("per_class_min_sample is not an object")
    normalized: dict[str, int] = {}
    for class_key in sorted(value):
        if not isinstance(class_key, str) or not class_key:
            raise EvolveError("per_class_min_sample keys must be non-empty strings")
        min_sample = value[class_key]
        if isinstance(min_sample, bool) or not isinstance(min_sample, int) or min_sample < 1:
            raise EvolveError(f"per_class_min_sample[{class_key!r}] must be a positive int")
        normalized[class_key] = min_sample
    return normalized


def _per_class_delta_table(
    report: dict[str, Any],
    violations: list[dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Flat per-class delta table for GateResult.per_class_deltas (P3, #140).

    Evaluated classes carry the same fields as the evidence report plus a
    verdict ("pass" or "violated"); not_applicable classes carry the sample
    facts with null effect columns and verdict "not_applicable".
    """
    violated_classes = {violation["defect_class"] for violation in violations}
    table: dict[str, dict[str, Any]] = {}
    for class_key, record in report["classes"].items():
        table[class_key] = dict(
            record,
            verdict="violated" if class_key in violated_classes else "pass",
        )
    for item in report["not_applicable_classes"]:
        table[item["defect_class"]] = {
            "n": item["n"],
            "positive_diffs": None,
            "negative_diffs": None,
            "delta": None,
            "ci_lower": None,
            "ci_upper": None,
            "eps": item.get("eps"),
            "min_sample": item["min_sample"],
            "verdict": "not_applicable",
        }
    return table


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
    per_class_eps: dict[str, float] | None = None,
    per_class_min_sample: dict[str, int] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Per-class paired effect-size evidence (P3, #139 / #140).

    Groups the paired diffs by the held-out cases' defect_class (missing
    class -> "__unclassified__"). A class with fewer than its minimum sample
    cases is reported not_applicable and never evaluated; every evaluated
    class gets a Cliff's-delta point estimate plus a seeded bootstrap CI, and
    a class whose CI lower bound is below its -eps is a non-inferiority
    violation. With per-class overrides (#140) each class resolves its own
    eps/min_sample (falling back to the global values) and the class records,
    violations and not_applicable rows carry the effective values.
    Returns (report, violations).
    """
    per_class = per_class_eps is not None or per_class_min_sample is not None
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
        class_min = (per_class_min_sample or {}).get(class_key, min_sample)
        class_eps = (per_class_eps or {}).get(class_key, eps)
        if n < class_min:
            item: dict[str, Any] = {
                "defect_class": class_key,
                "n": n,
                "min_sample": class_min,
            }
            if per_class:
                item["eps"] = class_eps
            not_applicable.append(item)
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
        if per_class:
            record["eps"] = class_eps
            record["min_sample"] = class_min
        evaluated[class_key] = record
        if lower < -class_eps:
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
    if per_class_eps is not None:
        report["eps_class"] = dict(per_class_eps)
    if per_class_min_sample is not None:
        report["min_sample_class"] = dict(per_class_min_sample)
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
    per_class_eps: dict[str, float] | None = None,
    per_class_min_sample: dict[str, int] | None = None,
    min_improvement_cases: int | None = None,
    min_improvement_rate: float | None = None,
    measurement_ids: list[str] | None = None,
    measurement_rate: float | None = None,
    goodhart_threshold: float | None = None,
    reserve_ids: list[str] | None = None,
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

    P3 (#140) per-class gate deltas: ``per_class_eps`` (defect_class ->
    eps in [0, 1]) and ``per_class_min_sample`` (defect_class -> positive
    int) override the global ``non_inferiority_eps`` /
    ``min_sample_per_class`` per class. Any class whose CI lower bound is
    below its own -eps is named in the rejection reason; classes below their
    own minimum sample are reported not_applicable and never guessed from.
    Providing either map switches the per-class delta table on
    (GateResult.per_class_deltas plus per-class eps/min_sample rows in the
    evidence report); classes without an override use the global defaults,
    and the #139/#143 behavior stays byte-identical when no map is passed.

    P4 (#142) dual holdout + Goodhart-gap rotation: ``measurement_ids`` and
    ``measurement_rate`` describe the measurement hold-out (the suite the
    gate never sees). A measurement id appearing in the gate inputs
    (heldout / sweep / mandatory) refuses the gate immediately
    (measurement contamination). When ``measurement_rate`` is provided the
    gap ``candidate_rate - measurement_rate`` is checked against
    ``goodhart_threshold`` (default DEFAULT_GOODHART_THRESHOLD); above the
    threshold the gate refuses and deterministically rotates the GATE
    holdout against ``reserve_ids`` (default
    DEFAULT_HOLDOUT_ROTATION_COUNT case per rotation, see
    rotate_gate_holdout()). A triggered rotation is reported under
    GateResult.goodhart; without reserve ids the gate still refuses and
    the report carries rotated=False.

    Every new parameter defaults off/None; without them the result and its
    as_dict() payload stay byte-identical to the pre-P3 gate.
    """
    measured_cost = _measure("cost", cost)
    measured_budget = _measure("cost_budget", cost_budget)
    cost_measured = measured_cost is not None and measured_budget is not None
    cost_exceeded = bool(cost_measured and measured_cost > measured_budget)
    per_class_eps_norm = (
        _normalize_per_class_eps(per_class_eps) if per_class_eps is not None else None
    )
    per_class_min_sample_norm = (
        _normalize_per_class_min_sample(per_class_min_sample)
        if per_class_min_sample is not None
        else None
    )
    per_class_enabled = per_class_eps_norm is not None or per_class_min_sample_norm is not None
    evidence_enabled = evidence_mode or per_class_enabled
    if evidence_enabled:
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
    measured_measurement_rate: float | None = None
    if measurement_rate is not None:
        if (
            isinstance(measurement_rate, bool)
            or not isinstance(measurement_rate, (int, float))
            or not math.isfinite(float(measurement_rate))
            or not 0 <= measurement_rate <= 1
        ):
            raise EvolveError("measurement_rate must be in [0, 1] or None")
        measured_measurement_rate = float(measurement_rate)
    if goodhart_threshold is not None and (
        isinstance(goodhart_threshold, bool)
        or not isinstance(goodhart_threshold, (int, float))
        or not math.isfinite(float(goodhart_threshold))
        or not 0 <= goodhart_threshold <= 1
    ):
        raise EvolveError("goodhart_threshold must be in [0, 1] or None")
    measurement_norm = (
        _normalize_id_list(measurement_ids, "measurement_ids")
        if measurement_ids is not None
        else None
    )
    reserve_norm = (
        _normalize_id_list(reserve_ids, "reserve_ids") if reserve_ids is not None else None
    )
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

    mandatory_id_values: set[str] = set()
    for case in mandatory:
        if not isinstance(case, dict):
            continue
        for key in ("id", "from_sweep_case"):
            value = case.get(key)
            if isinstance(value, str) and value:
                mandatory_id_values.add(value)
    measurement_leaks = sorted(
        set(measurement_norm or []) & (set(heldout_ids) | sweep_ids | mandatory_id_values)
    )
    if measurement_leaks:
        return GateResult(
            accepted=False,
            baseline_rate=0.0,
            candidate_rate=0.0,
            reasons=[
                "measurement hold-out cases leaked into gate inputs: "
                + ", ".join(measurement_leaks)
            ],
            measurement_rate=measured_measurement_rate,
            measurement_contaminated=measurement_leaks,
            cost=measured_cost,
            cost_budget=measured_budget,
            cost_exceeded=cost_exceeded,
            cost_measured=cost_measured,
        )

    missing = [case_id for case_id in heldout_ids if case_id not in cand]
    missing_baseline = [case_id for case_id in heldout_ids if case_id not in base]
    if missing_baseline:
        raise EvolveError("baseline is missing held-out cases: " + ", ".join(missing_baseline))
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
        str(case.get("id")) for case in mandatory if results.get(str(case.get("id"))) is not True
    ]
    evidence_report: dict[str, Any] | None = None
    evidence_violations: list[dict[str, Any]] = []
    per_class_deltas: dict[str, dict[str, Any]] | None = None
    if evidence_enabled:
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
            per_class_eps=per_class_eps_norm,
            per_class_min_sample=per_class_min_sample_norm,
        )
        if per_class_enabled:
            per_class_deltas = _per_class_delta_table(evidence_report, evidence_violations)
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
            min_improvement_cases is None or gained >= min_improvement_cases
        ) and (min_improvement_rate is None or rate_delta >= min_improvement_rate)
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
        reasons.append("mandatory fail-to-pass cases failed: " + ", ".join(mandatory_failed))
    if cost_exceeded:
        reasons.append(f"cost exceeded budget: {measured_cost} > {measured_budget}")
    for violation in evidence_violations:
        if per_class_enabled:
            reasons.append(
                f"class {violation['defect_class']} failed the per-class "
                f"non-inferiority bound: Cliff's delta {violation['delta']:.4f}, "
                f"bootstrap CI lower {violation['ci_lower']:.4f} < "
                f"-eps_class {violation['eps']} (n={violation['n']})"
            )
        else:
            reasons.append(
                f"class {violation['defect_class']} failed the non-inferiority bound: "
                f"Cliff's delta {violation['delta']:.4f}, bootstrap CI lower "
                f"{violation['ci_lower']:.4f} < -{non_inferiority_eps} "
                f"(n={violation['n']})"
            )
    if not min_improvement_satisfied:
        reasons.append("no measurable improvement")
    goodhart_report: dict[str, Any] | None = None
    if measured_measurement_rate is not None:
        gap = round(candidate_rate - measured_measurement_rate, 6)
        threshold = (
            DEFAULT_GOODHART_THRESHOLD if goodhart_threshold is None else float(goodhart_threshold)
        )
        if gap > threshold:
            rotated = False
            rotated_in: list[str] = []
            rotated_out: list[str] = []
            new_gate_ids = list(heldout_ids)
            new_reserve_ids = list(reserve_norm or [])
            if reserve_norm:
                rotation = rotate_gate_holdout(heldout_ids, reserve_norm)
                rotated = True
                rotated_in = rotation["rotated_in"]
                rotated_out = rotation["rotated_out"]
                new_gate_ids = rotation["gate_holdout_ids"]
                new_reserve_ids = rotation["reserve_ids"]
            goodhart_report = {
                "gap": gap,
                "threshold": threshold,
                "rotated": rotated,
                "rotated_in": rotated_in,
                "rotated_out": rotated_out,
                "gate_holdout_ids": new_gate_ids,
                "reserve_ids": new_reserve_ids,
            }
            reasons.append(
                f"goodhart gap {gap:.4f} exceeds threshold {threshold}; "
                + ("gate holdout rotated" if rotated else "rotation unavailable: no reserve ids")
            )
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
        per_class_deltas=per_class_deltas,
        measurement_rate=measured_measurement_rate,
        goodhart=goodhart_report,
    )


def _validate_canonical_critic(record: dict[str, Any], *, require_approved: bool) -> None:
    """Validate one critic record through canonical CriticRecordV1 (approved only when required)."""
    try:
        canonical_ledger.validate_critic_record(record, require_approved=require_approved)
    except canonical_ledger.CanonicalContractError as exc:
        raise EvolveError(f"{exc.code}: {exc.detail}") from exc


# P1/P4 additive #484 keys that may appear on *rejected* gate history entries.
# Canonical GateHistoryEntryV1 (approved #504) accepts these on accepted gate
# entries but its rejected-entry schema predates these #484 extensions.
REJECTED_GATE_EXTENSION_KEYS = frozenset(
    {
        "cost",
        "cost_budget",
        "cost_measured",
        "skill_costs",
        "costs_unmeasured",
        "gate_rate",
        "measurement_rate",
        "goodhart",
    }
)

# Explicit non-production boundaries: these #484 legacy/demo-only forms are
# NOT canonical production authority and are never counted as canonically
# validated whole-ledger production ledgers. They are isolated and explicit:
#   - legacy_direct_accepted_without_decision_or_critic: a single fresh direct
#     apply_gate() acceptance with no decision/critic record. It is retained
#     ONLY as an explicit read-only/non-production/test construction marked by
#     top-level legacy_direct_test_only=True; any later write/mutation on it
#     fails closed, raw canonical validation and every production path reject it.
#     A production-compatible ledger with an accepted entry lacking
#     decision/critic (no explicit marker) fails closed and is never
#     reclassified as this legacy test boundary.
#   - demo_only_accepted: a fresh/all-demo ledger made only of accepted demo
#     gate entries (explicit allow_offline_demo_judge path, critic mode "demo",
#     no cost/P4/rejected rows). It is non-production and cannot receive
#     production/cost/P4/rejected-gate writes; raw canonical validation rejects it.
#   - mixed production/demo/legacy entries fail closed; a demo or legacy entry
#     never reclassifies a production ledger or disables canonical validation.
# Historical legacy unscoped active rows (BOTH binary_sha256 and contract_sha256
# absent) are NOT a separate validation boundary: they stay on the production
# path and canonical validate_gate_ledger (allow_legacy_unscoped) handles them.
# Partial/invalid scope (only one field, blank/invalid/mismatched scope, etc.)
# stays on the production path so canonical validate_gate_ledger rejects it
# (legacy_unscoped_skill / invalid_scope / invalid_skill); never retained.
LEGACY_DIRECT_TEST_ONLY = "legacy_direct_test_only"
CANONICAL_LEDGER_PRODUCTION = "production_compatible"
CANONICAL_LEDGER_DEMO_ONLY = "demo_only_accepted"
CANONICAL_LEDGER_LEGACY_DIRECT = "legacy_direct_accepted_without_decision_or_critic"
# Kept for external imports/tests compatibility; never returned as a boundary.
CANONICAL_LEDGER_LEGACY_UNSCOPED = "legacy_unscoped_active_skills"
CANONICAL_LEDGER_MIXED = "mixed_production_demo_or_legacy"
CANONICAL_LEDGER_HISTORICAL_DEMO = "historical_demo_replay"
CANONICAL_LEDGER_INVALID_SHAPE = "invalid_ledger_shape"


def _critic_record_is_demoish(record: Any) -> bool:
    if not isinstance(record, dict):
        return False
    if record.get("mode") == "demo":
        return True
    judge_id = record.get("judge_id")
    if isinstance(judge_id, str):
        lowered = judge_id.lower()
        if any(marker in lowered for marker in ("offline", "permissive", "demo")):
            return True
    return False


def _entry_demo_marker(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    if _critic_record_is_demoish(entry.get("critic_record")):
        return True
    decision = entry.get("decision")
    return isinstance(decision, dict) and _critic_record_is_demoish(decision.get("critic_record"))


def _ledger_is_fresh(ledger: Any) -> bool:
    """True only for an untouched revision-0 ledger with no rows/routes/history."""
    if not isinstance(ledger, dict) or ledger.get("revision") != 0:
        return False
    if ledger.get("history") not in (None, []):
        return False
    for key in ("active_skills", "retired_skills", "revoked_skills", "routes"):
        if ledger.get(key) not in (None, []):
            return False
    return True


def _canonical_ledger_validation_boundary(ledger: dict[str, Any]) -> str:
    """Classify the exact whole-ledger validation boundary for a produced ledger.

    Production-compatible ledgers (including canonical-valid historical unscoped
    active rows and partial/invalid scope, which canonical validation itself must
    reject) MUST get canonical validate_gate_ledger on a projection (only known
    rejected-gate extension keys stripped). Demo-only and read-only legacy-direct
    constructions are explicit non-production boundaries with their own closed
    validation above; mixed/invalid shapes fail closed.
    """
    if not isinstance(ledger, dict):
        return CANONICAL_LEDGER_INVALID_SHAPE
    history = ledger.get("history")
    revision = ledger.get("revision")
    if not isinstance(history, list) or not isinstance(revision, int) or isinstance(revision, bool):
        return CANONICAL_LEDGER_INVALID_SHAPE
    for entry in history:
        if not isinstance(entry, dict):
            return CANONICAL_LEDGER_INVALID_SHAPE
    for key in ("active_skills", "retired_skills", "revoked_skills"):
        if key in ledger:
            rows = ledger[key]
            if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
                return CANONICAL_LEDGER_INVALID_SHAPE

    # Explicit historical-demo replay path (scripts/evolve_history_demo.py):
    # a dedicated non-production ledger_id whose only shape is a fresh direct
    # legacy accepted entry, optionally followed by one direct rejected gate
    # entry (no decision/critic, no cost/P4). It is never canonical production
    # authority, cannot receive production/canonical/cost/P4 accepted writes,
    # and is read-only after the rejected replay entry.
    legacy_marker = ledger.get(LEGACY_DIRECT_TEST_ONLY)
    if legacy_marker is not None and legacy_marker is not True:
        return CANONICAL_LEDGER_INVALID_SHAPE
    if ledger.get("ledger_id") == "self-improve-demo" and legacy_marker is not True:
        if len(history) == 0 and revision == 0:
            # Fresh construction is only admitted through apply_gate's narrow
            # historical-demo guard; any non-historical shape fails closed.
            return CANONICAL_LEDGER_PRODUCTION
        if len(history) in (1, 2) and revision == len(history):
            valid_historical = True
            for index, entry in enumerate(history):
                if _entry_demo_marker(entry):
                    valid_historical = False
                if isinstance(entry.get("decision"), dict) or isinstance(
                    entry.get("critic_record"), dict
                ):
                    valid_historical = False
                if set(entry) & set(REJECTED_GATE_EXTENSION_KEYS):
                    valid_historical = False
                gate_obj = entry.get("gate")
                if isinstance(gate_obj, dict) and set(gate_obj) & {
                    "cost",
                    "cost_budget",
                    "cost_measured",
                    "measurement_rate",
                    "goodhart",
                    "gate_rate",
                }:
                    valid_historical = False
                if index == 0:
                    if not (entry.get("accepted") is True and "gate" in entry):
                        valid_historical = False
                elif not (entry.get("accepted") is False and "gate" in entry):
                    valid_historical = False
            if valid_historical:
                return CANONICAL_LEDGER_HISTORICAL_DEMO
        # Production/other uses of the historical-demo ledger id are refused;
        # only the exact closed direct+rejected read-only shape is carve-out.
        return CANONICAL_LEDGER_MIXED

    demo_entries = 0
    demo_incomplete = 0
    production_accepted = 0
    legacy_direct = 0
    legacy_direct_partial = 0
    missing_provenance = 0
    non_demo_entries = 0
    for entry in history:
        demo = _entry_demo_marker(entry)
        accepted_gate = entry.get("accepted") is True and "gate" in entry
        has_decision = isinstance(entry.get("decision"), dict)
        has_critic = isinstance(entry.get("critic_record"), dict)
        if demo:
            demo_entries += 1
            if not (accepted_gate and has_decision and has_critic):
                demo_incomplete += 1
        elif accepted_gate:
            if has_decision and has_critic:
                production_accepted += 1
            elif not has_decision and not has_critic:
                if legacy_marker is True:
                    legacy_direct += 1
                else:
                    # No explicit legacy test marker: a production-compatible
                    # accepted entry lacking decision/critic is malformed and
                    # must fail canonical validation; it is never reclassified
                    # as a legacy boundary.
                    missing_provenance += 1
            else:
                # Accepted entry with only one of decision/critic is malformed
                # partial metadata, never an explicit legacy construction.
                legacy_direct_partial += 1
        else:
            non_demo_entries += 1

    if demo_entries:
        if (
            demo_incomplete
            or legacy_direct
            or legacy_direct_partial
            or production_accepted
            or non_demo_entries
            or missing_provenance
            or legacy_marker is True
        ):
            return CANONICAL_LEDGER_MIXED
        return CANONICAL_LEDGER_DEMO_ONLY

    if legacy_marker is True:
        if (
            legacy_direct
            and not (
                production_accepted
                or legacy_direct_partial
                or non_demo_entries
                or missing_provenance
            )
            and revision == 1
            and len(history) == 1
            and ledger.get("ledger_id") != "self-improve-demo"
        ):
            return CANONICAL_LEDGER_LEGACY_DIRECT
        return CANONICAL_LEDGER_MIXED
    if legacy_direct_partial:
        return CANONICAL_LEDGER_MIXED
    if missing_provenance:
        if production_accepted or non_demo_entries or legacy_direct or legacy_direct_partial:
            return CANONICAL_LEDGER_MIXED
        # Production-compatible validation path: canonical validation will
        # reject the accepted entry lacking decision/payload/critic.
        return CANONICAL_LEDGER_PRODUCTION
    # No demo/legacy markers: production-compatible validation path. This
    # includes canonical-valid historical unscoped rows (both scope fields
    # absent) and partial/invalid scope so canonical validation rejects the latter.
    return CANONICAL_LEDGER_PRODUCTION


def _canonical_ledger_validation_applicable(ledger: dict[str, Any]) -> bool:
    """True iff production-compatible; canonical whole-ledger validation is required."""
    return _canonical_ledger_validation_boundary(ledger) == CANONICAL_LEDGER_PRODUCTION


def _canonical_ledger_projection(ledger: dict[str, Any]) -> dict[str, Any]:
    """Deep-copy ledger stripping ONLY known rejected-gate P1/P4 extension keys.

    Unknown keys are deliberately retained so canonical validation fails closed
    on them; accepted gate entries are not stripped.
    """
    projection = copy.deepcopy(ledger)
    for entry in projection.get("history", []):
        if isinstance(entry, dict) and entry.get("accepted") is False and "gate" in entry:
            for key in REJECTED_GATE_EXTENSION_KEYS:
                entry.pop(key, None)
            # gate.as_dict() embeds the same P4 goodhart report; canonical
            # hidden scan rejects its legitimate gate_holdout_ids key, so the
            # known goodhart extension is also stripped from the rejected gate
            # object (validated locally by _validate_rejected_gate_extensions).
            if isinstance(entry.get("gate"), dict):
                entry["gate"].pop("goodhart", None)
    return projection


def _validate_rejected_gate_extensions(ledger: dict[str, Any]) -> None:
    """Locally validate the known additive extensions stripped from rejected gate rows."""
    for index, entry in enumerate(ledger.get("history", [])):
        if not (isinstance(entry, dict) and entry.get("accepted") is False and "gate" in entry):
            continue
        present = {key: entry[key] for key in REJECTED_GATE_EXTENSION_KEYS if key in entry}
        if not present:
            continue
        # Hidden-truth policy still applies to extension payloads even though
        # they are stripped from the canonical projection. The P4 goodhart
        # rotation report legitimately contains holdout/reserve id lists; its
        # fixed key allowlist and value shapes are validated locally below, and
        # any unknown key (including hidden markers) fails closed.
        scan_payload = {key: value for key, value in present.items() if key != "goodhart"}
        try:
            canonical_ledger.scan_hidden_truth(
                scan_payload, mode="opaque", path=f"history[{index}].rejected_gate_extensions"
            )
        except canonical_ledger.CanonicalContractError as exc:
            raise EvolveError(f"{exc.code}: {exc.detail}") from exc
        for key, value in present.items():
            if key in ("cost", "cost_budget"):
                _measure(key, value)
            elif key == "cost_measured":
                if type(value) is not bool:
                    raise EvolveError("cost_measured must be boolean")
            elif key == "skill_costs":
                if not isinstance(value, dict):
                    raise EvolveError("skill_costs must be an object")
                for skill_id, measured in value.items():
                    if not isinstance(skill_id, str) or not skill_id:
                        raise EvolveError("skill_costs keys must be non-empty strings")
                    amount = _measure(f"skill_costs[{skill_id!r}]", measured)
                    if amount is None:
                        raise EvolveError("skill_costs values must be numbers, not null")
            elif key == "costs_unmeasured":
                if not isinstance(value, list) or not all(
                    isinstance(item, str) and item for item in value
                ):
                    raise EvolveError("costs_unmeasured must be a list of non-empty strings")
            elif key in ("gate_rate", "measurement_rate"):
                if value is not None and (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(float(value))
                    or not 0 <= float(value) <= 1
                ):
                    raise EvolveError(f"rejected gate extension {key} must be a rate in [0, 1]")
            elif key == "goodhart":
                allowed_goodhart = {
                    "gap",
                    "threshold",
                    "rotated",
                    "rotated_in",
                    "rotated_out",
                    "gate_holdout_ids",
                    "reserve_ids",
                }
                if not isinstance(value, dict):
                    raise EvolveError("rejected gate extension goodhart must be an object")
                unknown_goodhart = sorted(set(value) - allowed_goodhart)
                if unknown_goodhart:
                    raise EvolveError(
                        "rejected gate extension goodhart has unexpected keys: "
                        + ", ".join(unknown_goodhart)
                    )
                for rate_key in ("gap", "threshold"):
                    rate = value.get(rate_key)
                    if (
                        isinstance(rate, bool)
                        or not isinstance(rate, (int, float))
                        or not math.isfinite(float(rate))
                    ):
                        raise EvolveError(
                            f"rejected gate extension goodhart.{rate_key} must be a number"
                        )
                if type(value.get("rotated")) is not bool:
                    raise EvolveError("rejected gate extension goodhart.rotated must be boolean")
                for list_key in (
                    "rotated_in",
                    "rotated_out",
                    "gate_holdout_ids",
                    "reserve_ids",
                ):
                    items = value.get(list_key)
                    if not isinstance(items, list) or not all(
                        isinstance(item, str) and item for item in items
                    ):
                        raise EvolveError(
                            f"rejected gate extension goodhart.{list_key} must be a string list"
                        )


def _validate_rejected_gate_decisions(ledger: dict[str, Any]) -> None:
    """Enforce canonical decision/evidence/source-binding invariants on rejected gate rows.

    Canonical #504 rejected-entry validation checks decision.payload/critic equality
    but does not validate decision.stage/allowed keys/evidence hashes/source binding.
    #484 records decisions on rejected gate rows, so mirror the canonical accepted
    decision+evidence invariants here using canonical helpers (no local second
    evidence validator); all other fields still go through canonical validate_gate_ledger.
    """
    for index, entry in enumerate(ledger.get("history", [])):
        if not (
            isinstance(entry, dict)
            and entry.get("accepted") is False
            and "gate" in entry
            and "decision" in entry
        ):
            continue
        decision = entry.get("decision")
        if not isinstance(decision, dict):
            raise EvolveError(
                "invalid_history_entry", f"history[{index}].decision must be an object"
            )
        label = f"history[{index}].decision"
        stage = decision.get("stage")
        # #484 explicit retire/rollback decisions carry a known skill_id
        # extension; every other unknown decision key fails closed. Regular
        # rejected-gate decisions must use stage gate.
        allowed_decision = set(canonical_ledger._DECISION_ALLOWED)
        if stage in ("rollback", "retire"):
            allowed_decision.add("skill_id")
        unknown = sorted(set(decision) - allowed_decision)
        if unknown:
            raise EvolveError(
                "invalid_decision", f"{label} has unexpected keys: " + ", ".join(unknown)
            )
        if stage in ("rollback", "retire"):
            skill_id = decision.get("skill_id")
            if not isinstance(skill_id, str) or not skill_id:
                raise EvolveError("invalid_decision", f"{label}.skill_id must be non-empty string")
        elif "stage" in decision and stage != "gate":
            raise EvolveError("invalid_decision", f"{label}.stage must be gate")
        if "accepted" in decision and decision["accepted"] is not False:
            raise EvolveError(
                "decision_accepted_mismatch", f"{label}.accepted must be false for rejected gate"
            )
        if "revision" in decision and decision["revision"] != entry.get("revision"):
            raise EvolveError("invalid_decision", f"{label}.revision mismatch")
        if "gate" in decision and decision["gate"] != entry.get("gate"):
            raise EvolveError("invalid_decision", f"{label}.gate differs from entry gate")
        if "payload" in decision:
            if not isinstance(decision["payload"], dict):
                raise EvolveError("invalid_decision", f"{label}.payload must be an object")
            if "payload" in entry and decision["payload"] != entry["payload"]:
                raise EvolveError(
                    "decision_payload_mismatch", f"{label}.payload differs from entry"
                )
            if "payload_sha256" in decision and (
                canonical_ledger.gate_proposal_sha256(decision["payload"])
                != decision["payload_sha256"]
            ):
                raise EvolveError("invalid_decision", f"{label}.payload_sha256 mismatch")
        elif "payload_sha256" in decision:
            raise EvolveError("invalid_decision", f"{label}.payload_sha256 without payload")
        critic = entry.get("critic_record")
        decision_critic = decision.get("critic_record")
        if decision_critic is not None:
            if critic is not None and decision_critic != critic:
                raise EvolveError(
                    "decision_critic_mismatch", f"{label}.critic_record differs from entry"
                )
            if critic is None:
                critic = decision_critic
        if "critic_record_id" in decision:
            if (
                not isinstance(critic, dict)
                or critic.get("record_id") != decision["critic_record_id"]
            ):
                raise EvolveError(
                    "invalid_decision", f"{label}.critic_record_id does not bind critic_record"
                )
        if "critic_record_sha256" in decision:
            if (
                not isinstance(critic, dict)
                or canonical_ledger.critic_record_envelope_sha256(critic)
                != decision["critic_record_sha256"]
            ):
                raise EvolveError(
                    "invalid_decision",
                    f"{label}.critic_record_sha256 does not bind critic_record",
                )
        if "source_proposal_sha256" in decision:
            if (
                not isinstance(critic, dict)
                or critic.get("proposal_sha256") != decision["source_proposal_sha256"]
            ):
                raise EvolveError(
                    "invalid_decision",
                    f"{label}.source_proposal_sha256 does not bind critic proposal",
                )
        if "accepted_changes" in decision and decision["accepted_changes"] != entry.get(
            "accepted_changes"
        ):
            raise EvolveError("invalid_decision", f"{label}.accepted_changes mismatch")
        binding = critic.get("critic_source_binding") if isinstance(critic, dict) else None
        if "critic_source_binding" in decision:
            if not isinstance(binding, dict) or decision["critic_source_binding"] != binding:
                raise EvolveError(
                    "invalid_decision", f"{label}.critic_source_binding does not bind critic"
                )
        if "hash_domains" in decision:
            if not isinstance(binding, dict):
                raise EvolveError(
                    "invalid_decision", f"{label}.hash_domains without source binding"
                )
            expected_domains = {
                "critic_record_body_sha256": binding["critic_record_body_sha256"],
                "critic_record_envelope_sha256": binding["critic_record_envelope_sha256"],
                "gate_proposal_sha256": binding["gate_proposal_sha256"],
                "gate_history_entry_sha256": binding["gate_history_entry_sha256"],
            }
            if decision["hash_domains"] != expected_domains:
                raise EvolveError("invalid_decision", f"{label}.hash_domains mismatch")
        if "evidence" in decision:
            if not isinstance(critic, dict):
                raise EvolveError("invalid_decision", f"{label}.evidence requires critic_record")
            payload = entry.get("payload")
            entry_payload_hash = (
                canonical_ledger.gate_proposal_sha256(payload)
                if isinstance(payload, dict)
                else entry.get("proposal_sha256")
            )
            try:
                canonical_ledger._validate_decision_evidence(
                    decision,
                    critic,
                    label,
                    entry_proposal_sha256=entry["proposal_sha256"],
                    entry_payload_sha256=entry_payload_hash,
                    entry_gate_sha256=canonical_ledger._sha256_json(entry["gate"]),
                )
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc


def _validate_active_scope_bindings(ledger: dict[str, Any]) -> None:
    """Bind complete active-skill scope to the accepted payload scope (actual target)."""
    accepted_hypotheses: dict[str, list[dict[str, Any]]] = {}
    history = ledger.get("history")
    if isinstance(history, list):
        for entry in history:
            if not (isinstance(entry, dict) and entry.get("accepted") is True and "gate" in entry):
                continue
            payload = entry.get("payload")
            if not isinstance(payload, dict):
                continue
            hypotheses = payload.get("hypotheses")
            if not isinstance(hypotheses, list):
                continue
            for hypothesis in hypotheses:
                if isinstance(hypothesis, dict) and isinstance(hypothesis.get("id"), str):
                    accepted_hypotheses.setdefault(hypothesis["id"], []).append(hypothesis)
    if not accepted_hypotheses:
        # Legacy direct construction has no accepted payload/decision to bind;
        # its active skills are still scope-validated by _validate_skill_row.
        return
    active = ledger.get("active_skills")
    if not isinstance(active, list):
        return
    for row in active:
        if not isinstance(row, dict):
            continue
        has_binary = "binary_sha256" in row
        has_contract = "contract_sha256" in row
        # Historical legacy unscoped active rows (both fields absent) are
        # canonical-valid and have no scope to bind.
        if not has_binary and not has_contract:
            continue
        if not (has_binary and has_contract):
            raise EvolveError(
                "legacy_unscoped_skill",
                f"active skill {row.get('id')!r} has partial scope",
            )
        skill_id = row.get("id")
        matches: list[dict[str, Any]] = []
        if isinstance(skill_id, str):
            matches.extend(accepted_hypotheses.get(skill_id, []))
        if not matches and isinstance(row.get("source_ids"), list):
            for source_id in row["source_ids"]:
                if isinstance(source_id, str):
                    matches.extend(accepted_hypotheses.get(source_id, []))
        if not matches:
            raise EvolveError(
                "active_skill_scope_mismatch",
                f"active skill {skill_id!r} scope is not bound to an accepted payload hypothesis",
            )
        if not any(
            isinstance(hypothesis.get("binary_sha256"), str)
            and isinstance(hypothesis.get("contract_sha256"), str)
            and hypothesis.get("binary_sha256") == row.get("binary_sha256")
            and hypothesis.get("contract_sha256") == row.get("contract_sha256")
            for hypothesis in matches
        ):
            raise EvolveError(
                "active_skill_scope_mismatch",
                f"active skill {skill_id!r} scope does not match accepted payload scope",
            )


def _validate_nonproduction_accepted_ledger(ledger: dict[str, Any], *, demo: bool) -> None:
    """Explicit closed validation for fresh/read-only non-production boundary ledgers."""
    code = "invalid_demo_ledger" if demo else "invalid_legacy_direct_ledger"
    if not isinstance(ledger, dict):
        raise EvolveError(code, "ledger must be an object")
    if not demo:
        if ledger.get(LEGACY_DIRECT_TEST_ONLY) is not True:
            raise EvolveError(
                code,
                "legacy direct read-only ledger requires explicit "
                "legacy_direct_test_only marker",
            )
        allowed_top = set(canonical_ledger._LEDGER_TOP_ALLOWED) | {LEGACY_DIRECT_TEST_ONLY}
    else:
        if LEGACY_DIRECT_TEST_ONLY in ledger:
            raise EvolveError(code, "demo ledger cannot carry legacy direct marker")
        allowed_top = set(canonical_ledger._LEDGER_TOP_ALLOWED)
    unknown_top = sorted(set(ledger) - allowed_top)
    if unknown_top:
        raise EvolveError(code, f"ledger has unexpected keys: {', '.join(unknown_top)}")
    history = ledger.get("history")
    revision = ledger.get("revision")
    if not isinstance(history, list) or not history:
        raise EvolveError(code, "non-production ledger requires one or more accepted entries")
    if not isinstance(revision, int) or isinstance(revision, bool) or revision != len(history):
        raise EvolveError(code, "history revisions must be contiguous 1..revision")
    if ledger.get("retired_skills"):
        raise EvolveError(code, "non-production read-only ledger cannot have retired skills")
    if ledger.get("revoked_skills"):
        raise EvolveError(code, "non-production read-only ledger cannot have revoked skills")

    allowed_entry_keys = set(canonical_ledger._ACCEPTED_ENTRY_REQUIRED) | set(
        canonical_ledger._ACCEPTED_ENTRY_OPTIONAL
    )
    approved: dict[int, set[str]] = {}
    for index, entry in enumerate(history):
        label = f"history[{index}]"
        if not isinstance(entry, dict):
            raise EvolveError(code, f"{label} must be an object")
        entry_revision = entry.get("revision")
        if (
            type(entry_revision) is not int
            or entry_revision != index + 1
            or entry.get("accepted") is not True
            or "gate" not in entry
        ):
            raise EvolveError(code, f"{label} must be a contiguous accepted gate entry")
        unknown = sorted(set(entry) - allowed_entry_keys)
        if unknown:
            raise EvolveError(code, f"{label} has unexpected keys: {', '.join(unknown)}")
        if not isinstance(entry.get("heldout_id"), str) or not entry["heldout_id"]:
            raise EvolveError(code, f"{label}.heldout_id must be a non-empty string")
        gate = entry.get("gate")
        if not isinstance(gate, dict) or gate.get("accepted") is not True:
            raise EvolveError(code, f"{label}.gate must be an accepted gate object")
        for rate_key in ("baseline_rate", "candidate_rate"):
            entry_rate = entry.get(rate_key)
            gate_rate = gate.get(rate_key)
            if (
                isinstance(entry_rate, bool)
                or not isinstance(entry_rate, (int, float))
                or not math.isfinite(float(entry_rate))
                or not 0 <= float(entry_rate) <= 1
                or entry_rate != gate_rate
            ):
                raise EvolveError(code, f"{label}.{rate_key} invalid or != gate rate")
        if not isinstance(gate.get("reasons"), list) or not all(
            isinstance(reason, str) for reason in gate["reasons"]
        ):
            raise EvolveError(code, f"{label}.gate.reasons must be strings")
        if not isinstance(entry.get("reasons"), list) or not all(
            isinstance(reason, str) for reason in entry["reasons"]
        ):
            raise EvolveError(code, f"{label}.reasons must be strings")
        has_payload = "payload" in entry
        payload = entry.get("payload") if has_payload else None
        if has_payload and not isinstance(payload, dict):
            raise EvolveError(code, f"{label}.payload must be an object")
        proposal_sha = entry.get("proposal_sha256")
        if has_payload:
            if not isinstance(
                proposal_sha, str
            ) or proposal_sha != canonical_ledger.gate_proposal_sha256(payload):
                raise EvolveError(code, f"{label}.proposal_sha256 does not bind payload")
        elif (
            not isinstance(proposal_sha, str)
            or len(proposal_sha) != 64
            or any(char not in "0123456789abcdef" for char in proposal_sha)
        ):
            raise EvolveError(code, f"{label}.proposal_sha256 must be 64 lowercase hex")
        accepted_changes = entry.get("accepted_changes")
        if not isinstance(accepted_changes, dict):
            raise EvolveError(code, f"{label}.accepted_changes must be an object")
        hypotheses = accepted_changes.get("hypotheses")
        if (
            not isinstance(hypotheses, list)
            or not all(isinstance(item, str) and item for item in hypotheses)
            or len(set(hypotheses)) != len(hypotheses)
        ):
            raise EvolveError(code, f"{label}.accepted_changes.hypotheses invalid")
        if has_payload:
            payload_hypotheses = payload.get("hypotheses")
            if not isinstance(payload_hypotheses, list) or not all(
                isinstance(item, dict) for item in payload_hypotheses
            ):
                raise EvolveError(code, f"{label}.payload.hypotheses must be objects")
            if [item.get("id") for item in payload_hypotheses] != hypotheses:
                raise EvolveError(code, f"{label}.accepted_changes.hypotheses mismatch payload")
        if "routes" in accepted_changes and not isinstance(accepted_changes["routes"], list):
            raise EvolveError(code, f"{label}.accepted_changes.routes must be a list")
        if "retired" in entry and entry["retired"]:
            raise EvolveError(
                code, f"{label}.retired must be empty for non-production construction"
            )

        if demo:
            if set(entry) & set(REJECTED_GATE_EXTENSION_KEYS):
                raise EvolveError(code, f"{label} demo entry cannot carry cost/P4 extensions")
            if set(gate) & {
                "cost",
                "cost_budget",
                "cost_measured",
                "measurement_rate",
                "goodhart",
                "gate_rate",
            }:
                raise EvolveError(code, f"{label}.gate demo entry cannot carry cost/P4 fields")
            critic = entry.get("critic_record")
            if not isinstance(critic, dict):
                raise EvolveError(code, f"{label}.critic_record must be an object")
            try:
                canonical_ledger.validate_critic_record(critic, require_approved=False)
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            if critic.get("mode") != "demo" or not _critic_record_is_demoish(critic):
                raise EvolveError(code, f"{label} demo entry critic must be demo mode")
            decision = entry.get("decision")
            if not isinstance(decision, dict):
                raise EvolveError(code, f"{label}.decision must be an object")
            unknown_decision = sorted(set(decision) - set(canonical_ledger._DECISION_ALLOWED))
            if unknown_decision:
                raise EvolveError(
                    "invalid_decision",
                    f"{label}.decision has unexpected keys: {', '.join(unknown_decision)}",
                )
            if decision.get("stage") != "gate":
                raise EvolveError("missing_decision_stage", f"{label}.decision.stage must be gate")
            if "accepted" in decision and decision["accepted"] is not True:
                raise EvolveError(
                    "decision_accepted_mismatch",
                    f"{label}.decision.accepted must be true for accepted entry",
                )
            if has_payload and decision.get("payload") != payload:
                raise EvolveError("decision_payload_mismatch", f"{label}.decision.payload mismatch")
            if not has_payload and "payload" in decision:
                raise EvolveError(
                    "decision_payload_mismatch", f"{label}.decision.payload without entry payload"
                )
            if "payload_sha256" in decision and decision["payload_sha256"] != proposal_sha:
                raise EvolveError(
                    "decision_payload_sha256_mismatch",
                    f"{label}.decision.payload_sha256 mismatch",
                )
            if decision.get("critic_record") != critic:
                raise EvolveError(
                    "decision_critic_mismatch",
                    f"{label}.decision.critic_record mismatch",
                )
            if "critic_record_id" in decision and decision["critic_record_id"] != critic.get(
                "record_id"
            ):
                raise EvolveError(
                    "decision_critic_record_id_mismatch",
                    f"{label}.decision.critic_record_id mismatch",
                )
            if "critic_record_sha256" in decision and decision[
                "critic_record_sha256"
            ] != canonical_ledger.critic_record_envelope_sha256(critic):
                raise EvolveError(
                    "decision_critic_record_sha256_mismatch",
                    f"{label}.decision.critic_record_sha256 mismatch",
                )
            if decision.get("source_proposal_sha256") != critic.get("proposal_sha256"):
                raise EvolveError(
                    "decision_source_proposal_mismatch",
                    f"{label}.decision.source_proposal_sha256 mismatch",
                )
            if "revision" in decision and decision["revision"] != entry_revision:
                raise EvolveError(
                    "decision_revision_mismatch", f"{label}.decision.revision mismatch"
                )
            if "gate" in decision and decision["gate"] != gate:
                raise EvolveError("decision_gate_mismatch", f"{label}.decision.gate mismatch")
            if "accepted_changes" in decision and decision["accepted_changes"] != accepted_changes:
                raise EvolveError(
                    "decision_accepted_changes_mismatch",
                    f"{label}.decision.accepted_changes mismatch",
                )
            if "evidence" in decision:
                crit_proposal = critic.get("proposal_sha256")
                try:
                    canonical_ledger._validate_decision_evidence(
                        decision,
                        critic,
                        f"{label}.decision",
                        entry_proposal_sha256=proposal_sha,
                        entry_payload_sha256=proposal_sha,
                        entry_gate_sha256=canonical_ledger._sha256_json(gate),
                    )
                except canonical_ledger.CanonicalContractError as exc:
                    raise EvolveError(f"{exc.code}: {exc.detail}") from exc
                if not isinstance(crit_proposal, str):
                    raise EvolveError(code, f"{label} critic proposal hash missing")
            for key in ("payload", "critic_record", "decision"):
                try:
                    canonical_ledger.scan_hidden_truth(
                        entry[key], mode="opaque", path=f"{label}.{key}"
                    )
                except canonical_ledger.CanonicalContractError as exc:
                    raise EvolveError(f"{exc.code}: {exc.detail}") from exc
        elif "decision" in entry or "critic_record" in entry:
            raise EvolveError(code, f"{label} legacy direct entry must not carry decision/critic")
        approved[entry_revision] = set(hypotheses)

    active = ledger.get("active_skills") or []
    if not isinstance(active, list):
        raise EvolveError(code, "active_skills must be a list")
    active_ids: set[str] = set()
    for idx, row in enumerate(active):
        if not isinstance(row, dict):
            raise EvolveError(code, f"active_skills[{idx}] must be an object")
        label = f"ledger.active_skills[{idx}]"
        if demo:
            try:
                checked = canonical_ledger._validate_skill_row(
                    row,
                    label=label,
                    require_active_scope=True,
                    allow_legacy_unscoped=False,
                )
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            skill_id = checked["id"]
            added_revision = checked["added_revision"]
            if "cost" in checked or "cost_measured" in checked:
                raise EvolveError(code, "demo active skill cannot carry cost fields")
        else:
            # Legacy direct acceptance existed before F3 scope enforcement and
            # canonical skill-shape strictness; preserve it only as explicit
            # read-only non-production construction. Scope must still be
            # complete/valid and partial/invalid scope fails closed; unknown
            # marker keys/hidden truth fail closed.
            allowed_legacy_skill_keys = set(canonical_ledger._SKILL_ALLOWED) | {
                "participated_cases"
            }
            unknown_skill = sorted(set(row) - allowed_legacy_skill_keys)
            if unknown_skill:
                raise EvolveError(
                    "invalid_skill",
                    f"{label} has unknown keys: {', '.join(unknown_skill)}",
                )
            try:
                canonical_ledger.scan_hidden_truth(row, mode="derived", path=label)
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            skill_id = row.get("id")
            if not isinstance(skill_id, str) or not skill_id:
                raise EvolveError("invalid_skill", f"{label}.id must be a non-empty string")
            if not isinstance(row.get("defect_class"), str) or not row["defect_class"]:
                raise EvolveError(
                    "invalid_skill", f"{label}.defect_class must be a non-empty string"
                )
            if row.get("status") != "active":
                raise EvolveError("invalid_skill", f"{label}.status must be active")
            added_revision = row.get("added_revision")
            if type(added_revision) is not int or added_revision < 1:
                raise EvolveError(
                    "invalid_skill", f"{label}.added_revision must be an integer >= 1"
                )
            if "binary_sha256" not in row or "contract_sha256" not in row:
                raise EvolveError(
                    "legacy_unscoped_skill",
                    f"{label} requires complete recorded binary_sha256/contract_sha256 scope",
                )
            try:
                canonical_ledger.validate_gate_scope(
                    {
                        "binary_sha256": row.get("binary_sha256"),
                        "contract_sha256": row.get("contract_sha256"),
                        "defect_class": row.get("defect_class"),
                    }
                )
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            if "participated_cases" in row:
                cases = row["participated_cases"]
                if (
                    not isinstance(cases, list)
                    or not all(isinstance(item, str) and item for item in cases)
                    or len(set(cases)) != len(cases)
                ):
                    raise EvolveError(
                        "invalid_skill",
                        f"{label}.participated_cases must be unique non-empty strings",
                    )
        if skill_id in active_ids:
            raise EvolveError(code, f"duplicate active skill {skill_id}")
        active_ids.add(skill_id)
        approved_ids = approved.get(added_revision, set())
        if skill_id not in approved_ids:
            raise EvolveError(
                code,
                f"active skill {skill_id} is not approved by its added_revision",
            )
    if "routes" in ledger and not isinstance(ledger["routes"], list):
        raise EvolveError(code, "routes must be a list")
    _validate_active_scope_bindings(ledger)


def _validate_demo_ledger(ledger: dict[str, Any]) -> None:
    _validate_nonproduction_accepted_ledger(ledger, demo=True)


def _validate_legacy_direct_ledger(ledger: dict[str, Any]) -> None:
    _validate_nonproduction_accepted_ledger(ledger, demo=False)


def _validate_historical_demo_ledger(ledger: dict[str, Any]) -> None:
    """Closed non-production validation of the explicit historical-demo replay path."""
    code = "invalid_historical_demo_ledger"
    if not isinstance(ledger, dict) or ledger.get("ledger_id") != "self-improve-demo":
        raise EvolveError(code, "historical demo replay requires ledger_id self-improve-demo")
    unknown_top = sorted(set(ledger) - set(canonical_ledger._LEDGER_TOP_ALLOWED))
    if unknown_top:
        raise EvolveError(code, f"ledger has unexpected keys: {', '.join(unknown_top)}")
    history = ledger.get("history")
    revision = ledger.get("revision")
    if not isinstance(history, list) or len(history) not in (1, 2):
        raise EvolveError(
            code, "historical demo requires one accepted and optional one rejected entry"
        )
    if not isinstance(revision, int) or isinstance(revision, bool) or revision != len(history):
        raise EvolveError(code, "historical demo history revisions must match ledger revision")
    allowed_entry_keys = set(canonical_ledger._ACCEPTED_ENTRY_REQUIRED) | set(
        canonical_ledger._ACCEPTED_ENTRY_OPTIONAL
    )
    first = history[0]
    if not isinstance(first, dict):
        raise EvolveError(code, "history[0] must be an object")
    if (
        first.get("revision") != 1
        or first.get("accepted") is not True
        or "gate" not in first
        or "decision" in first
        or "critic_record" in first
    ):
        raise EvolveError(code, "history[0] must be direct accepted legacy entry")
    unknown_first = sorted(set(first) - allowed_entry_keys)
    if unknown_first:
        raise EvolveError(code, f"history[0] has unexpected keys: {', '.join(unknown_first)}")
    if set(first) & set(REJECTED_GATE_EXTENSION_KEYS):
        raise EvolveError(code, "historical demo cannot carry cost/P4 extensions")
    gate0 = first.get("gate")
    if not isinstance(gate0, dict) or gate0.get("accepted") is not True:
        raise EvolveError(code, "history[0].gate must be accepted")
    if set(gate0) & {
        "cost",
        "cost_budget",
        "cost_measured",
        "measurement_rate",
        "goodhart",
        "gate_rate",
    }:
        raise EvolveError(code, "historical demo cannot carry cost/P4 gate fields")
    for rate_key in ("baseline_rate", "candidate_rate"):
        entry_rate = first.get(rate_key)
        gate_rate = gate0.get(rate_key)
        if (
            isinstance(entry_rate, bool)
            or not isinstance(entry_rate, (int, float))
            or not math.isfinite(float(entry_rate))
            or not 0 <= float(entry_rate) <= 1
            or entry_rate != gate_rate
        ):
            raise EvolveError(code, f"history[0].{rate_key} invalid or != gate rate")
    if not isinstance(first.get("heldout_id"), str) or not first["heldout_id"]:
        raise EvolveError(code, "history[0].heldout_id invalid")
    if not isinstance(first.get("reasons"), list) or not all(
        isinstance(item, str) for item in first["reasons"]
    ):
        raise EvolveError(code, "history[0].reasons invalid")
    proposal_sha = first.get("proposal_sha256")
    if (
        not isinstance(proposal_sha, str)
        or len(proposal_sha) != 64
        or any(char not in "0123456789abcdef" for char in proposal_sha)
    ):
        raise EvolveError(code, "history[0].proposal_sha256 invalid")
    if "payload" in first:
        payload = first["payload"]
        if not isinstance(payload, dict) or proposal_sha != canonical_ledger.gate_proposal_sha256(
            payload
        ):
            raise EvolveError(code, "history[0].payload does not bind proposal_sha256")
    accepted_changes = first.get("accepted_changes")
    if not isinstance(accepted_changes, dict):
        raise EvolveError(code, "history[0].accepted_changes invalid")
    hypotheses = accepted_changes.get("hypotheses")
    if (
        not isinstance(hypotheses, list)
        or not all(isinstance(item, str) and item for item in hypotheses)
        or len(set(hypotheses)) != len(hypotheses)
    ):
        raise EvolveError(code, "history[0].accepted_changes.hypotheses invalid")
    if len(history) == 2:
        second = history[1]
        if not isinstance(second, dict):
            raise EvolveError(code, "history[1] must be an object")
        if "decision" in second or "critic_record" in second:
            raise EvolveError(code, "history[1] rejected replay must not carry decision/critic")
        if set(second) & set(REJECTED_GATE_EXTENSION_KEYS):
            raise EvolveError(code, "history[1] historical demo cannot carry cost/P4 extensions")
        gate1 = second.get("gate")
        if isinstance(gate1, dict) and set(gate1) & {
            "cost",
            "cost_budget",
            "cost_measured",
            "measurement_rate",
            "goodhart",
            "gate_rate",
        }:
            raise EvolveError(code, "history[1] historical demo cannot carry cost/P4 gate fields")
        try:
            canonical_ledger.validate_gate_history_entry(second, index=1, ledger_revision=2)
        except canonical_ledger.CanonicalContractError as exc:
            raise EvolveError(f"{exc.code}: {exc.detail}") from exc
    active_ids: set[str] = set()
    for list_key, expected_status in (("active_skills", "active"), ("retired_skills", None)):
        rows = ledger.get(list_key) or []
        if not isinstance(rows, list):
            raise EvolveError(code, f"{list_key} must be a list")
        for idx, row in enumerate(rows):
            label = f"ledger.{list_key}[{idx}]"
            if not isinstance(row, dict):
                raise EvolveError(code, f"{label} must be an object")
            unknown_skill = sorted(set(row) - set(canonical_ledger._SKILL_ALLOWED))
            if unknown_skill:
                raise EvolveError(code, f"{label} has unexpected keys: {', '.join(unknown_skill)}")
            try:
                canonical_ledger.scan_hidden_truth(row, mode="derived", path=label)
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            skill_id = row.get("id")
            if not isinstance(skill_id, str) or not skill_id:
                raise EvolveError(code, f"{label}.id invalid")
            for skill_field in ("defect_class", "precondition", "behavior_change"):
                if not isinstance(row.get(skill_field), str) or not row[skill_field]:
                    raise EvolveError(code, f"{label}.{skill_field} invalid")
            if expected_status is None:
                if row.get("status") not in ("retired", "revoked"):
                    raise EvolveError(code, f"{label}.status must be retired/revoked")
            elif row.get("status") != expected_status:
                raise EvolveError(code, f"{label}.status must be active")
            if row.get("added_revision") != 1:
                raise EvolveError(code, f"{label}.added_revision must be 1")
            if "binary_sha256" not in row or "contract_sha256" not in row:
                raise EvolveError(
                    "legacy_unscoped_skill",
                    f"{label} requires complete recorded binary_sha256/contract_sha256 scope",
                )
            try:
                canonical_ledger.validate_gate_scope(
                    {
                        "binary_sha256": row.get("binary_sha256"),
                        "contract_sha256": row.get("contract_sha256"),
                        "defect_class": row.get("defect_class"),
                    }
                )
            except canonical_ledger.CanonicalContractError as exc:
                raise EvolveError(f"{exc.code}: {exc.detail}") from exc
            if skill_id not in hypotheses:
                raise EvolveError(code, f"{label}.id not approved by revision 1")
            if skill_id in active_ids:
                raise EvolveError(code, f"duplicate historical demo skill {skill_id}")
            active_ids.add(skill_id)


def _validate_produced_ledger_canonical(ledger: dict[str, Any]) -> None:
    """Enforce whole-ledger validation at the ledger's explicit boundary.

    Production-compatible ledgers always run canonical validate_gate_ledger on
    the projection (only known rejected-gate extension keys stripped); canonical
    handles historical unscoped rows and rejects partial/invalid scope. Explicit
    demo/legacy-direct read-only boundaries get closed non-production structural
    validation (never canonical production authority); mixed/invalid shapes fail
    closed. No boundary disables validation for a production ledger.
    """
    boundary = _canonical_ledger_validation_boundary(ledger)
    if boundary == CANONICAL_LEDGER_INVALID_SHAPE:
        raise EvolveError(
            "invalid_ledger",
            "produced ledger is neither canonical-validatable nor an explicit legacy/demo boundary",
        )
    if boundary == CANONICAL_LEDGER_MIXED:
        raise EvolveError(
            "mixed_nonproduction_ledger",
            "produced ledger mixes production, demo, or legacy-direct entries; fail closed",
        )
    if boundary == CANONICAL_LEDGER_LEGACY_DIRECT:
        _validate_legacy_direct_ledger(ledger)
        return
    if boundary == CANONICAL_LEDGER_HISTORICAL_DEMO:
        _validate_historical_demo_ledger(ledger)
        return
    if boundary == CANONICAL_LEDGER_DEMO_ONLY:
        _validate_demo_ledger(ledger)
        return
    # P1 participated_cases (Option b residual): canonical #504 rejects it on
    # active/retired skill rows and accepts minimal revoked_skills rows; the
    # production boundary additionally fails closed on any participated_cases
    # in revoked_skills too, without stripping or projecting it away. It is
    # never accepted as canonical production P1 active health.
    for collection in ("active_skills", "retired_skills", "revoked_skills"):
        rows = ledger.get(collection)
        if isinstance(rows, list):
            for index, row in enumerate(rows):
                if isinstance(row, dict) and "participated_cases" in row:
                    raise EvolveError(
                        "invalid_skill",
                        f"ledger.{collection}[{index}].participated_cases is not supported by "
                        "canonical production validation (P1 production active health unsupported)",
                    )
    _validate_rejected_gate_extensions(ledger)
    _validate_rejected_gate_decisions(ledger)
    projection = _canonical_ledger_projection(ledger)
    try:
        canonical_ledger.validate_gate_ledger(projection)
    except canonical_ledger.CanonicalContractError as exc:
        raise EvolveError(f"{exc.code}: {exc.detail}") from exc
    _validate_active_scope_bindings(ledger)


def _provenance_fields(skill: dict[str, Any]) -> dict[str, Any]:
    """Validate optional merge provenance fields without changing legacy rows."""
    out: dict[str, Any] = {}
    if "source_ids" in skill:
        value = skill["source_ids"]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise EvolveError("skill source_ids must be a list of non-empty strings")
        out["source_ids"] = sorted(set(value))
    if "evidence" in skill:
        value = skill["evidence"]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise EvolveError("skill evidence must be a list of non-empty strings")
        out["evidence"] = sorted(set(value))
    if "failure_signature" in skill:
        value = skill["failure_signature"]
        if not isinstance(value, str) or not value:
            raise EvolveError("skill failure_signature must be a non-empty string")
        out["failure_signature"] = value
    if "signature_sha256" in skill:
        value = skill["signature_sha256"]
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
        ):
            raise EvolveError("skill signature_sha256 must be a 64-hex string")
        out["signature_sha256"] = value
    if "support" in skill:
        value = skill["support"]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise EvolveError("skill support must be a positive integer")
        out["support"] = value
    if "behavior_change_variants" in skill:
        value = skill["behavior_change_variants"]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise EvolveError("skill behavior_change_variants must be a list of strings")
        out["behavior_change_variants"] = sorted(set(value))
    # Scope presence/validity is enforced canonically by _require_skill_scope;
    # propagate the already-validated recorded scope without re-validating locally.
    for scope_field in ("binary_sha256", "contract_sha256"):
        if scope_field in skill:
            out[scope_field] = skill[scope_field]
    return out


def _require_skill_scope(skill: dict[str, Any]) -> None:
    """Accepted active skills must carry canonical GateScopeV1 binary/contract scope (F3)."""
    skill_id = skill.get("id")
    try:
        canonical_ledger.validate_gate_scope(
            {
                "binary_sha256": skill.get("binary_sha256"),
                "contract_sha256": skill.get("contract_sha256"),
                "defect_class": skill.get("defect_class"),
            }
        )
    except canonical_ledger.CanonicalContractError as exc:
        raise EvolveError(
            f"active skill {skill_id!r} requires valid binary_sha256 and contract_sha256 scope"
        ) from exc


def record_rejection(
    ledger: dict[str, Any],
    *,
    stage: str,
    reasons: list[str] | str,
    payload: Any,
    heldout_id: str = "critic",
    critic_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one retained critic/merge rejection as a new immutable revision.

    The gate module remains the sole ledger writer. This helper records a
    fail-closed rejection that never reached gate evaluation: it advances the
    revision, appends history with reason/payload/revision (plus the critic
    record when supplied), and does not touch active/retired/routes. The input
    ledger is never mutated; callers must use the returned ledger.
    """
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    boundary = _canonical_ledger_validation_boundary(ledger)
    if boundary == CANONICAL_LEDGER_INVALID_SHAPE:
        raise EvolveError("invalid_ledger", "rejection target ledger shape invalid")
    if boundary == CANONICAL_LEDGER_MIXED:
        raise EvolveError("mixed_nonproduction_ledger", "rejection target mixes ledger boundaries")
    if boundary == CANONICAL_LEDGER_LEGACY_DIRECT:
        raise EvolveError(
            "legacy_direct_read_only",
            "legacy direct acceptance is read-only/non-production; no further writes",
        )
    if boundary == CANONICAL_LEDGER_HISTORICAL_DEMO:
        raise EvolveError(
            "historical_demo_read_only",
            "historical demo replay ledger is read-only non-production",
        )
    if boundary == CANONICAL_LEDGER_DEMO_ONLY:
        raise EvolveError(
            "demo_ledger_production_write_forbidden",
            "demo-only ledger cannot receive rejected-gate/record-rejection writes",
        )
    if isinstance(critic_record, dict) and _critic_record_is_demoish(critic_record):
        raise EvolveError(
            "demo_rejection_forbidden",
            "demo critic rejection cannot be written to a production ledger",
        )
    if not isinstance(stage, str) or not stage:
        raise EvolveError("rejection stage must be a non-empty string")
    normalized = [reasons] if isinstance(reasons, str) else reasons
    if (
        not isinstance(normalized, list)
        or not normalized
        or not all(isinstance(item, str) and item for item in normalized)
    ):
        raise EvolveError("rejection reasons must be non-empty strings")
    try:
        payload_copy = json.loads(json.dumps(payload, ensure_ascii=False))
    except (TypeError, ValueError) as error:
        raise EvolveError("rejection payload is not JSON-serializable") from error
    record_copy = None
    if critic_record is not None:
        if not isinstance(critic_record, dict):
            raise EvolveError("critic_record must be an object")
        try:
            record_copy = json.loads(json.dumps(critic_record, ensure_ascii=False))
        except (TypeError, ValueError) as error:
            raise EvolveError("critic_record is not JSON-serializable") from error
    next_ledger = json.loads(json.dumps(ledger))
    next_ledger["revision"] = int(ledger["revision"]) + 1
    entry: dict[str, Any] = {
        "revision": next_ledger["revision"],
        "heldout_id": heldout_id,
        "accepted": False,
        "stage": stage,
        "reasons": list(normalized),
        "baseline_rate": None,
        "candidate_rate": None,
        "proposal_sha256": canonical_ledger.gate_proposal_sha256(payload_copy),
        "payload": payload_copy,
    }
    if record_copy is not None:
        _validate_canonical_critic(record_copy, require_approved=False)
        entry["critic_record"] = record_copy
    next_ledger.setdefault("history", []).append(entry)
    _validate_produced_ledger_canonical(next_ledger)
    return next_ledger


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
    decision: dict[str, Any] | None = None,
    decision_builder: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Apply an accepted proposal, or record the rejection/retirement.

    Every P1 (#131) parameter is additive and opt-in. Gate-only accepted
    writes without decision/critic/decision_builder on a fresh ledger are
    retained only as explicit non-production legacy read-only test
    construction (top-level legacy_direct_test_only=True); production-compatible
    ledgers and the live orchestrator require a real production CriticRecord
    (Option A, #484 M1 decision 8275790194). P1 details:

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
    decision_copy: dict[str, Any] | None = None
    if decision is not None:
        if not isinstance(decision, dict):
            raise EvolveError("decision must be an object")
        try:
            decision_copy = json.loads(json.dumps(decision, ensure_ascii=False))
        except (TypeError, ValueError) as error:
            raise EvolveError("decision is not JSON-serializable") from error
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
                raise EvolveError(f"skill_costs[{skill_id!r}] must be a number, not null")
            measured_skill_costs[skill_id] = measured
    participation_norm = (
        _normalize_participation(participation) if participation is not None else None
    )
    hypotheses = proposal.get("hypotheses", [])
    hypothesis_ids = [skill.get("id") for skill in hypotheses]
    cost_tracking = (
        measured_cost is not None or measured_budget is not None or measured_skill_costs is not None
    )
    boundary = _canonical_ledger_validation_boundary(ledger)
    if boundary == CANONICAL_LEDGER_INVALID_SHAPE:
        raise EvolveError("invalid_ledger", "gate target ledger shape invalid")
    if boundary == CANONICAL_LEDGER_MIXED:
        raise EvolveError(
            "mixed_nonproduction_ledger", "gate target mixes production/demo/legacy entries"
        )
    if boundary == CANONICAL_LEDGER_LEGACY_DIRECT:
        raise EvolveError(
            "legacy_direct_read_only",
            "legacy direct acceptance is read-only/non-production; no further writes",
        )
    if decision_builder is not None and not gate.accepted:
        raise EvolveError(
            "decision_builder_requires_accepted_gate",
            "decision_builder is only valid for an accepted gate",
        )
    legacy_direct = False
    if boundary == CANONICAL_LEDGER_HISTORICAL_DEMO:
        history = ledger.get("history") or []
        if (
            len(history) != 1
            or gate.accepted
            or decision_copy is not None
            or decision_builder is not None
            or cost_tracking
            or gate.measurement_rate is not None
            or gate.goodhart is not None
        ):
            raise EvolveError(
                "historical_demo_read_only",
                "historical demo replay ledger is read-only; only one direct rejected "
                "replay write is allowed",
            )
    demo_decision = isinstance(decision_copy, dict) and _critic_record_is_demoish(
        decision_copy.get("critic_record")
    )
    has_decision_critic = isinstance(decision_copy, dict) and isinstance(
        decision_copy.get("critic_record"), dict
    )
    gate_has_p4 = gate.measurement_rate is not None or gate.goodhart is not None
    fresh = _ledger_is_fresh(ledger)
    demo_ledger_id = ledger.get("ledger_id") == "self-improve-demo"
    # Historical demo id: only the exact closed direct accepted + optional
    # rejected read-only replay shape is allowed (fresh direct accepted first
    # entry or existing historical boundary replay). Production, decision,
    # critic, cost/P4, participation and decision_builder writes are forbidden.
    if demo_ledger_id and boundary != CANONICAL_LEDGER_HISTORICAL_DEMO:
        if not fresh:
            raise EvolveError(
                "historical_demo_production_forbidden",
                "self-improve-demo ledger is a closed non-production read-only replay "
                "shape; production path refused",
            )
        if (
            not gate.accepted
            or decision_copy is not None
            or decision_builder is not None
            or cost_tracking
            or gate_has_p4
            or participation_norm is not None
        ):
            raise EvolveError(
                "historical_demo_production_forbidden",
                "fresh self-improve-demo ledger only permits the closed direct accepted "
                "historical replay shape; production/decision/critic/cost/P4/participation "
                "forbidden",
            )
    if boundary == CANONICAL_LEDGER_DEMO_ONLY:
        if not (demo_decision and has_decision_critic):
            raise EvolveError(
                "demo_ledger_production_write_forbidden",
                "demo-only ledger accepts only demo-mode accepted gate writes",
            )
        if not gate.accepted or cost_tracking or gate_has_p4:
            raise EvolveError(
                "demo_ledger_production_write_forbidden",
                "demo-only ledger cannot receive rejection/cost/P4 writes",
            )
    elif demo_decision:
        if not fresh:
            raise EvolveError(
                "demo_mode_production_ledger_forbidden",
                "demo mode cannot write to a production ledger; use a fresh/demo-only ledger",
            )
        if not gate.accepted or cost_tracking or gate_has_p4:
            raise EvolveError(
                "demo_output_production_or_cost_p4_forbidden",
                "demo mode cannot produce rejection/cost/P4 output",
            )
    elif gate.accepted:
        if fresh:
            if decision_copy is not None and not has_decision_critic:
                raise EvolveError("invalid_decision", "accepted decision requires critic_record")
            if decision_copy is None and decision_builder is None:
                # No pending exemption: only an explicit fresh non-production
                # legacy read-only test construction is retained, marked below.
                # The default live orchestrator never takes this path (it
                # requires a real production CriticRecord and decision_builder).
                legacy_direct = not demo_ledger_id
        elif not has_decision_critic:
            if decision_copy is None and decision_builder is not None:
                pass
            else:
                raise EvolveError(
                    "legacy_direct_production_mixing_forbidden",
                    "legacy direct acceptance cannot be mixed into a production ledger; "
                    "no pending provenance exemption exists",
                )
    next_ledger = json.loads(json.dumps(ledger))
    next_ledger["revision"] = int(ledger["revision"]) + 1
    if legacy_direct:
        next_ledger[LEGACY_DIRECT_TEST_ONLY] = True
    entry: dict[str, Any] = {
        "revision": next_ledger["revision"],
        "heldout_id": heldout_id,
        "accepted": gate.accepted,
        "baseline_rate": gate.baseline_rate,
        "candidate_rate": gate.candidate_rate,
        "gate": gate.as_dict(),
        "proposal_sha256": canonical_ledger.gate_proposal_sha256(proposal),
        "reasons": list(gate.reasons),
    }
    if gate.measurement_rate is not None:
        entry["gate_rate"] = gate.candidate_rate
        entry["measurement_rate"] = gate.measurement_rate
    if gate.goodhart is not None:
        entry["goodhart"] = gate.goodhart
    if cost_tracking:
        entry["cost"] = measured_cost
        entry["cost_budget"] = measured_budget
        entry["cost_measured"] = measured_cost is not None and measured_budget is not None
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
            _require_skill_scope(skill)
            skill_entry.update(_provenance_fields(skill))
            if cost_tracking:
                skill_id = skill.get("id")
                skill_entry["cost"] = (
                    measured_skill_costs.get(skill_id) if measured_skill_costs is not None else None
                )
                skill_entry["cost_measured"] = (
                    measured_skill_costs is not None and skill_id in measured_skill_costs
                )
            next_ledger["active_skills"].append(skill_entry)
        for route in proposal.get("routes", []):
            next_ledger["routes"].append(
                {"route": route, "added_revision": next_ledger["revision"]}
            )
        entry["accepted_changes"] = {
            "hypotheses": list(hypothesis_ids),
            "routes": [route.get("defect_class") for route in proposal.get("routes", [])],
        }
    elif participation_norm is not None and gate.regressions:
        attributed, unattributed = attribute_regressions(gate.regressions, participation_norm)
        retire_order = [skill_id for skill_id in sorted(attributed)]
        cohort_ids = [skill.get("id") for skill in hypotheses] if unattributed else []
        retire_order += [skill_id for skill_id in cohort_ids if skill_id not in set(retire_order)]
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
            "skills": {skill_id: sorted(attributed[skill_id]) for skill_id in sorted(attributed)},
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
    if decision_builder is not None:
        if decision is not None:
            raise EvolveError(
                "invalid_decision", "decision and decision_builder are mutually exclusive"
            )
        entry_core = copy.deepcopy(entry)
        entry_core["payload"] = copy.deepcopy(proposal)
        built = decision_builder(entry_core)
        if not isinstance(built, dict):
            raise EvolveError("invalid_decision", "decision_builder must return an object")
        try:
            decision_copy = json.loads(json.dumps(built, ensure_ascii=False))
        except (TypeError, ValueError) as error:
            raise EvolveError("decision is not JSON-serializable") from error
    if decision_copy is not None:
        entry["decision"] = decision_copy
        if "payload" in decision_copy:
            entry["payload"] = decision_copy["payload"]
        if "critic_record" in decision_copy:
            entry["critic_record"] = decision_copy["critic_record"]
    critic_record = entry.get("critic_record")
    historical_demo_direct = (
        demo_ledger_id and decision_copy is None and decision_builder is None
    )
    if (
        gate.accepted
        and not isinstance(critic_record, dict)
        and not historical_demo_direct
        and not legacy_direct
    ):
        raise EvolveError(
            "invalid_decision", "accepted gate requires a canonical critic_record"
        )
    if isinstance(critic_record, dict):
        require_approved = bool(gate.accepted and critic_record.get("mode") != "demo")
        _validate_canonical_critic(critic_record, require_approved=require_approved)
    next_ledger["history"].append(entry)
    _validate_produced_ledger_canonical(next_ledger)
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
            rows.append({"skill_id": skill_id, "case_id": case_id, "recorded_revision": revision})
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
                raise EvolveError(f"skill {skill_id!r} participated_cases is not a list")
            skill["participated_cases"] = sorted(set(cases) | by_skill[skill_id])
    return next_ledger


def growth_curve(ledger: dict[str, Any]) -> list[dict[str, Any]]:
    """Per-revision rates; dual-holdout revisions also expose both rates.

    Legacy entries keep their exact four fields. An entry that recorded a
    measurement rate (P4, #142) additionally exposes gate_rate (the gate
    hold-out candidate rate) and measurement_rate.
    """
    curve: list[dict[str, Any]] = []
    for entry in ledger.get("history", []):
        row: dict[str, Any] = {
            "revision": entry["revision"],
            "accepted": entry["accepted"],
            "baseline_rate": entry.get("baseline_rate"),
            "candidate_rate": entry.get("candidate_rate"),
        }
        if "measurement_rate" in entry:
            row["gate_rate"] = entry.get("gate_rate", entry["candidate_rate"])
            row["measurement_rate"] = entry["measurement_rate"]
        curve.append(row)
    return curve
