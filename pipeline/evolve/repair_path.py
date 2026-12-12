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

A mandatory case without a runnable input raises :class:`EvolveError`: the
wiring never skips a reproducer silently.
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


def assemble_expert_prompt(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    ledger: dict[str, Any] | None = None,
    enabled: bool = False,
) -> dict:
    """Assemble the expert prompt, optionally with ledger attention points.

    With enabled=False (the default) or ledger=None the prompt is
    byte-identical to :func:`build_prompt_from_sanitizer` without the evolve
    wiring. An empty ledger produces an empty attention-point list, so the
    prompt is byte-identical as well.
    """
    if not enabled or ledger is None:
        return build_prompt_from_sanitizer(finding, view, cases, localisation)
    defect_class = finding.get("defect_class") if isinstance(finding, dict) else None
    points = (
        attention_points_for(ledger, defect_class)
        if isinstance(defect_class, str)
        else []
    )
    return build_prompt_from_sanitizer(
        finding, view, cases, localisation, attention_points=points
    )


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
