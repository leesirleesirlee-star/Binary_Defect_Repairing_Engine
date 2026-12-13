"""P0-A (#129): wire accepted ledger skills and mandatory cases into the repair path.

Both wirings are opt-in and default off, so an empty ledger or a disabled
flag leaves today's repair-pipeline output byte for byte:

- :func:`assemble_expert_prompt` routes the ledger's active skills by the
  finding's defect class and injects them as attention points into the
  expert prompt (pipeline.ai.prompt.build_prompt_from_sanitizer, additive
  attention_points parameter, M4 review).
- :func:`probe_cases_for` and :func:`assemble_probe_set` turn mandatory
  fail-to-pass cases into runnable probe rows that
  pipeline.verify.case_oracle.verify_cases_only judges (additive
  probe_cases parameter, M3 review). The verifier remains the only
  authority; :func:`mandatory_results_from_verdict` maps its rows back to
  the gate's mandatory_results format.
- P2 (#132): the assembled prompt enforces a runtime injection budget
  (DEFAULT_MAX_ATTENTION_POINTS, configurable per call); routed attention
  points are truncated deterministically and the overflow is recorded as
  skipped rows, never injected silently.

A mandatory case without a runnable input raises :class:`EvolveError`: the
wiring never skips a reproducer silently.

P1 (#131) adds the participation record structure for per-skill health:
:func:`injected_skill_ids_for` names the skills a prompt run actually
injects (after the P2 injection budget), and :func:`record_participation`
merges an observation into a caller-owned participation log. Recording is
opt-in: nothing in the default path records participation, so the
assembled prompt stays byte-identical without a ledger.
"""

from __future__ import annotations

import json
from typing import Any

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve.gate import EvolveError


def active_skills_for(ledger: dict[str, Any], defect_class: str) -> list[dict[str, Any]]:
    """Return the ledger's active skills routed to one defect class, sorted by id."""
    if not isinstance(ledger, dict) or not isinstance(ledger.get("active_skills"), list):
        raise EvolveError("invalid ledger")
    routed = [
        skill
        for skill in ledger["active_skills"]
        if isinstance(skill, dict)
        and skill.get("status") == "active"
        and skill.get("defect_class") == defect_class
    ]
    return sorted(routed, key=lambda skill: str(skill.get("id") or ""))


def attention_points_for(
    ledger: dict[str, Any], defect_class: str
) -> list[dict[str, Any]]:
    """Map the routed active skills to prompt attention points (deterministic order)."""
    points: list[dict[str, Any]] = []
    for skill in active_skills_for(ledger, defect_class):
        points.append(
            {
                "skill_id": skill.get("id"),
                "defect_class": skill.get("defect_class"),
                "precondition": skill.get("precondition"),
                "behavior_change": skill.get("behavior_change"),
            }
        )
    return points


# P2 (#132): runtime injection budget. At most this many active-skill
# attention points are injected into any assembled expert prompt, capping
# token growth as the ledger accumulates skills. Configurable per call via
# assemble_expert_prompt(max_attention_points=...); overflows are truncated
# deterministically (sorted-by-skill-id order, the same order injection
# uses) and recorded in skipped rows instead of being dropped silently.
DEFAULT_MAX_ATTENTION_POINTS = 5


def budgeted_attention_points(
    ledger: dict[str, Any],
    defect_class: str,
    *,
    max_points: int | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split the routed attention points by the per-prompt injection budget.

    None selects DEFAULT_MAX_ATTENTION_POINTS. Points are ordered exactly
    as attention_points_for orders them (sorted by skill id); the first
    max_points are injected and every overflow point is returned as a
    skipped record carrying a skip reason. Skipped rows are audit metadata
    (skill_id/defect_class/reason) and never re-enter the prompt text.
    """
    limit = DEFAULT_MAX_ATTENTION_POINTS if max_points is None else max_points
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise EvolveError(
            f"invalid injection budget: {limit!r} (expected a non-negative int or None)"
        )
    points = attention_points_for(ledger, defect_class)
    if len(points) <= limit:
        return points, []
    skipped = [
        {
            "skill_id": point.get("skill_id"),
            "defect_class": point.get("defect_class"),
            "skip_reason": (
                f"injection budget exceeded: at most {limit} attention points per prompt"
            ),
        }
        for point in points[limit:]
    ]
    return points[:limit], skipped


def injected_skill_ids_for(
    ledger: dict[str, Any],
    defect_class: str,
    *,
    max_points: int | None = None,
) -> list[str]:
    """Return the ids of the skills a prompt run actually injects.

    These are exactly the skills whose attention points reach the prompt:
    :func:`budgeted_attention_points` applies the same injection budget as
    :func:`assemble_expert_prompt`, so a skill skipped by the budget is
    never reported as participating. Use with :func:`record_participation`
    to build the participation log the gate's regression attribution
    consumes.
    """
    if not isinstance(defect_class, str):
        raise EvolveError("defect_class is not a string")
    injected, _skipped = budgeted_attention_points(
        ledger, defect_class, max_points=max_points
    )
    return [str(point.get("skill_id")) for point in injected]


def participation_entry(skill_ids: list[str]) -> dict[str, Any]:
    """Normalize one injection observation: {"skills": [sorted unique ids]}.

    This is the record shape the gate's ``participation`` parameter and
    :func:`pipeline.evolve.gate.attribute_regressions` consume.
    """
    if not isinstance(skill_ids, list) or not all(
        isinstance(skill_id, str) and skill_id for skill_id in skill_ids
    ):
        raise EvolveError("injected skill ids are not a non-empty string list")
    return {"skills": sorted(set(skill_ids))}


def record_participation(
    log: dict[str, Any],
    case_id: str,
    skill_ids: list[str],
) -> None:
    """Merge one injection observation into a caller-owned log (opt-in).

    ``log`` maps case ids to :func:`participation_entry` records. The caller
    passes the log to :func:`pipeline.evolve.gate.apply_gate` as the
    ``participation`` argument; nothing in the default repair path records
    participation, so today's pipeline output is untouched unless the
    evolve loop opts in. Merging keeps the skills list sorted and unique.
    """
    if not isinstance(case_id, str) or not case_id:
        raise EvolveError("participation case id is not a non-empty string")
    entry = participation_entry(skill_ids)
    existing = log.get(case_id)
    if existing is None:
        log[case_id] = entry
        return
    if not isinstance(existing, dict) or not isinstance(existing.get("skills"), list):
        raise EvolveError(f"participation log entry for {case_id!r} is malformed")
    merged = sorted(set(existing["skills"]) | set(entry["skills"]))
    existing["skills"] = merged

def assemble_expert_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    ledger: dict[str, Any] | None = None,
    enabled: bool = False,
    max_attention_points: int | None = None,
) -> dict:
    """Assemble the expert prompt, optionally with ledger attention points.

    With enabled=False (the default) or ledger=None the prompt is
    byte-identical to :func:`build_prompt_from_sanitizer` without the evolve
    wiring. An empty ledger produces an empty attention-point list, so the
    prompt is byte-identical as well.

    max_attention_points (P2, #132; M4 review) is an additive, opt-in
    injection budget: at most this many active-skill attention points are
    injected per prompt (default DEFAULT_MAX_ATTENTION_POINTS). The routed
    points are truncated deterministically and the overflow is recorded
    under "evolve_skipped_attention_points" in the returned dict; the
    model never sees it. With enabled=False or ledger=None the budget is
    irrelevant and the prompt stays byte-identical to today's builder.
    """
    if not enabled or ledger is None:
        return build_prompt_from_sanitizer(finding, view, cases, localisation)
    defect_class = finding.get("defect_class") if isinstance(finding, dict) else None
    points: list[dict[str, Any]]
    skipped: list[dict[str, Any]]
    if isinstance(defect_class, str):
        points, skipped = budgeted_attention_points(
            ledger, defect_class, max_points=max_attention_points
        )
    else:
        points, skipped = [], []
    prompt = build_prompt_from_sanitizer(
        finding, view, cases, localisation, attention_points=points
    )
    if skipped:
        prompt["evolve_skipped_attention_points"] = skipped
    return prompt


def probe_cases_for(
    mandatory: list[dict[str, Any]],
    *,
    sweep: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build runnable fail-to-pass probe rows for the mandatory cases (L1).

    The raw input comes from the mandatory record itself (kept by
    extract_mandatory_cases) or falls back to the sweep case it names.
    A case without a resolvable argv raises :class:`EvolveError`: a
    reproducer can never be skipped silently.
    """
    if not isinstance(mandatory, list):
        raise EvolveError("mandatory is not a list")
    sweep_cases: dict[str, dict[str, Any]] = {}
    if sweep is not None:
        if not isinstance(sweep, dict) or not isinstance(sweep.get("cases"), list):
            raise EvolveError("sweep has no cases list")
        for case in sweep["cases"]:
            if isinstance(case, dict) and isinstance(case.get("id"), str):
                sweep_cases[case["id"]] = case
    rows: list[dict[str, Any]] = []
    for case in mandatory:
        if not isinstance(case, dict):
            raise EvolveError("mandatory case is not an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise EvolveError("mandatory case has no id")
        argv = case.get("argv")
        stdin = case.get("stdin")
        source = sweep_cases.get(str(case.get("from_sweep_case") or ""))
        if argv is None and source is not None:
            argv = source.get("argv")
        if stdin is None and source is not None:
            stdin = source.get("stdin")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise EvolveError(
                f"mandatory case {case_id!r} has no runnable argv input; "
                "the probe set can never be assembled silently"
            )
        if stdin is not None and not isinstance(stdin, str):
            raise EvolveError(f"mandatory case {case_id!r} stdin is not a string")
        row: dict[str, Any] = {
            "id": case_id,
            "kind": "poc",
            "argv": list(argv),
            "expected_original": {},
            "expected_candidate": {},
            "fail_to_pass": True,
            "from_sweep_case": case.get("from_sweep_case"),
            "defect_class": case.get("defect_class"),
            "reason": case.get("reason"),
        }
        if stdin is not None:
            row["stdin"] = stdin
        rows.append(row)
    return rows


def assemble_probe_set(
    cases_doc: dict[str, Any],
    mandatory: list[dict[str, Any]],
    *,
    sweep: dict[str, Any] | None = None,
    enabled: bool = False,
) -> dict[str, Any]:
    """Return the probe case set: the corpus cases plus mandatory probe rows.

    With enabled=False (the default) or no mandatory cases the returned
    document equals the input document (byte-identical JSON), so the frozen
    corpus stays untouched until the evolve loop opts in. A probe-row id
    colliding with a corpus case raises :class:`EvolveError`.
    """
    if not isinstance(cases_doc, dict) or not isinstance(cases_doc.get("cases"), list):
        raise EvolveError("cases document has no cases list")
    merged = json.loads(json.dumps(cases_doc))
    if not enabled or not mandatory:
        return merged
    rows = probe_cases_for(mandatory, sweep=sweep)
    existing = {case.get("id") for case in merged["cases"] if isinstance(case, dict)}
    for row in rows:
        if row["id"] in existing:
            raise EvolveError(
                f"probe case id {row['id']!r} collides with a corpus case"
            )
        merged["cases"].append(row)
    return merged


def mandatory_results_from_verdict(verdict: dict[str, Any]) -> dict[str, bool]:
    """Map the verifier's fail-to-pass probe rows to gate-format results.

    Only the verifier's rows are read: a row the verifier could not reach
    (not_run) maps to False and therefore fails the gate.
    """
    if not isinstance(verdict, dict) or not isinstance(verdict.get("cases"), list):
        raise EvolveError("verdict has no cases list")
    results: dict[str, bool] = {}
    for row in verdict["cases"]:
        if not isinstance(row, dict) or row.get("fail_to_pass") is not True:
            continue
        row_id = row.get("id")
        if isinstance(row_id, str):
            results[row_id] = row.get("status") == "pass"
    return results
