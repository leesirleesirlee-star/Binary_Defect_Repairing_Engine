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
"""

from __future__ import annotations

import hashlib
import json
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

    def as_dict(self) -> dict[str, Any]:
        return {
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


def evaluate_gate(
    *,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    heldout: dict[str, Any],
    sweep: dict[str, Any],
    mandatory: list[dict[str, Any]],
    mandatory_results: dict[str, bool] | None = None,
) -> GateResult:
    """Falsification gate: no regression, no rate drop, mandatory cases pass."""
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
    return GateResult(
        accepted=not reasons,
        baseline_rate=baseline_rate,
        candidate_rate=candidate_rate,
        regressions=regressions,
        missing_candidate=missing,
        mandatory_failed=mandatory_failed,
        reasons=reasons,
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
) -> dict[str, Any]:
    """Apply an accepted proposal, or record the rejection/retirement."""
    if not isinstance(ledger, dict) or "revision" not in ledger:
        raise EvolveError("invalid ledger")
    next_ledger = json.loads(json.dumps(ledger))
    next_ledger["revision"] = int(ledger["revision"]) + 1
    entry = {
        "revision": next_ledger["revision"],
        "heldout_id": heldout_id,
        "accepted": gate.accepted,
        "baseline_rate": gate.baseline_rate,
        "candidate_rate": gate.candidate_rate,
        "gate": gate.as_dict(),
        "proposal_sha256": _sha256_json(proposal),
        "reasons": list(gate.reasons),
    }
    if gate.accepted:
        for skill in proposal.get("hypotheses", []):
            next_ledger["active_skills"].append(
                {
                    "id": skill.get("id"),
                    "defect_class": skill.get("defect_class"),
                    "precondition": skill.get("precondition"),
                    "behavior_change": skill.get("behavior_change"),
                    "status": "active",
                    "added_revision": next_ledger["revision"],
                }
            )
        for route in proposal.get("routes", []):
            next_ledger["routes"].append(
                {"route": route, "added_revision": next_ledger["revision"]}
            )
        entry["accepted_changes"] = {
            "hypotheses": [skill.get("id") for skill in proposal.get("hypotheses", [])],
            "routes": [
                route.get("defect_class") for route in proposal.get("routes", [])
            ],
        }
    else:
        for skill in proposal.get("hypotheses", []):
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
            for skill in proposal.get("hypotheses", [])
            if any(
                entry_skill.get("id") == skill.get("id")
                for entry_skill in next_ledger["retired_skills"]
            )
        ]
    next_ledger["history"].append(entry)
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
