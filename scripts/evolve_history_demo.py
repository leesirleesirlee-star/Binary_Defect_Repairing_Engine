#!/usr/bin/env python3
"""Historical replay demo for the self-improvement gate (demo-only, not live).

This script is physically separate from the live gate CLI in
scripts/self_improve.py. It replays the committed 2026-12-12 historical
backfill (baseline 5/7 -> candidate 7/7, then a deliberate regression that is
rejected and retires the skill). Its mandatory results are explicitly an
all-true historical replay mapping, valid only for this replay; it is NOT a
live verifier result, NOT a verifier evidence file, and MUST NOT be used as a
default or fallback by the live gate.

The demo reads the committed evidence read-only and writes only to an explicit
separate output directory (never inside the committed evidence directory and
never to the live default var/evolve root). Output is marked
mode=replayed-historical-backfill, demo_only=true, live_cli_eligible=false.

Scope handling (D1, dual-base): the live gate in #484+ requires canonical
recorded binary_sha256/contract_sha256 scope on every accepted hypothesis. The
historical 2026-12-12 backfill does not record that scope and must not be
rewritten or fabricated. run_demo always performs a shared preflight scope
validation before any gate evaluation/application, then lets the installed gate
decide: on gates enforcing recorded scope (#484+), the gate's missing-scope
EvolveError is caught and re-raised as an explicit
historical_demo_missing_recorded_scope error (including the #484 substring
"requires valid binary_sha256 and contract_sha256" and the not-rewritten note)
before any ledger, summary or other output is written; on older gates that
still accept unscoped demo proposals (e.g. #489), the historical replay keeps
its previous success behavior. The committed evidence is only ever read.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.evolve.gate import (  # noqa: E402
    EvolveError,
    apply_gate,
    evaluate_gate,
    extract_mandatory_cases,
    growth_curve,
    new_ledger,
)

DEFAULT_EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"
DEFAULT_DEMO_OUT = ROOT / "var" / "evolve-history-demo"
DEMO_MODE = "replayed-historical-backfill"
SCOPE_HEX = re.compile("^[0-9a-f]{64}$")
SCOPE_FIELDS = ("binary_sha256", "contract_sha256")


def _evidence_label(evidence_dir: Path) -> str:
    """Return a stable display label for an evidence directory (never raises)."""
    try:
        resolved = Path(evidence_dir).resolve()
        try:
            return resolved.relative_to(ROOT).as_posix()
        except ValueError:
            return str(evidence_dir)
    except OSError:
        return str(evidence_dir)


def _missing_scope_message(label: str, proposal_label: str) -> str:
    return (
        f"historical_demo_missing_recorded_scope: {label} {proposal_label} has no "
        "recorded binary_sha256/contract_sha256; live gate requires recorded scope "
        "and requires valid binary_sha256 and contract_sha256; historical evidence "
        "is not rewritten"
    )


def _invalid_scope_message(label: str, proposal_label: str, detail: str) -> str:
    return (
        f"historical_demo_invalid_recorded_scope: {label} {proposal_label} {detail}; "
        "live gate requires valid binary_sha256 and contract_sha256; canonical 64-hex "
        "scope required; historical evidence is not rewritten"
    )


def recorded_proposal_scope_issue(
    proposal: Any,
    *,
    evidence_dir: Path,
    proposal_label: str = "proposal",
) -> str | None:
    """Shared preflight scope inspection; returns an explicit issue or None.

    This helper never fabricates or rewrites scope and never raises on scope
    issues. run_demo always calls it before gate evaluation/application. On
    gates enforcing recorded scope, the caught gate error is rewritten using the
    explicit missing-scope message; on older gates that accept unscoped demo
    proposals the historical replay remains available. Direct callers that want
    a fail-closed preflight can use require_recorded_proposal_scope.
    """
    label = _evidence_label(evidence_dir)
    if not isinstance(proposal, dict):
        return _invalid_scope_message(label, proposal_label, "is not an object")
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list) or not hypotheses:
        return _invalid_scope_message(
            label,
            proposal_label,
            "has no hypotheses with recorded binary_sha256/contract_sha256",
        )
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            return _invalid_scope_message(
                label, proposal_label, f"hypothesis[{index}] is not an object"
            )
        hypothesis_id = hypothesis.get("id", f"[{index}]")
        values = [hypothesis.get(field) for field in SCOPE_FIELDS]
        if any(value is None for value in values):
            return _missing_scope_message(label, proposal_label)
        for field, value in zip(SCOPE_FIELDS, values, strict=True):
            if not isinstance(value, str) or not SCOPE_HEX.fullmatch(value):
                return _invalid_scope_message(
                    label,
                    proposal_label,
                    f"hypothesis {hypothesis_id!r} has invalid {field}",
                )
    return None


def require_recorded_proposal_scope(
    proposal: Any,
    *,
    evidence_dir: Path,
    proposal_label: str = "proposal",
) -> None:
    """Fail-closed wrapper around recorded_proposal_scope_issue."""
    issue = recorded_proposal_scope_issue(
        proposal, evidence_dir=evidence_dir, proposal_label=proposal_label
    )
    if issue is not None:
        raise EvolveError(issue)


def _is_recorded_scope_error(message: str) -> bool:
    lowered = message.lower()
    return (
        "requires valid binary_sha256 and contract_sha256" in lowered
        or "recorded binary_sha256/contract_sha256" in lowered
        or "missing recorded scope" in lowered
        or (
            "binary_sha256" in lowered
            and "contract_sha256" in lowered
            and "scope" in lowered
            and "record" in lowered
        )
    )


def _apply_demo_gate(
    ledger: dict[str, Any],
    *,
    gate: Any,
    proposal: Any,
    heldout_id: str,
    evidence_dir: Path,
    proposal_label: str,
    scope_issue: str | None,
) -> dict[str, Any]:
    """Apply one demo gate; rewrite a recorded-scope gate error explicitly.

    Older gates accept the unscoped historical proposal and keep the replay
    working (the old tests/evolve demo test). Gates enforcing #484 F3 scope
    raise EvolveError; we re-raise an explicit message containing both
    historical_demo_missing_recorded_scope and the #484 substring, before any
    output file is written.
    """
    try:
        return apply_gate(
            ledger,
            gate=gate,
            proposal=proposal,
            heldout_id=heldout_id,
        )
    except EvolveError as exc:
        if not _is_recorded_scope_error(str(exc)):
            raise
        label = _evidence_label(evidence_dir)
        if scope_issue is not None and scope_issue.startswith(
            "historical_demo_missing_recorded_scope"
        ):
            explicit = scope_issue
        else:
            explicit = _missing_scope_message(label, proposal_label)
        raise EvolveError(explicit) from exc


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def _demo_output_path(evidence_dir: Path, out_dir: Path | None) -> Path:
    evidence = evidence_dir.resolve()
    output = (out_dir if out_dir is not None else DEFAULT_DEMO_OUT).resolve()
    if output == evidence or evidence in output.parents:
        raise EvolveError(
            "demo_output_inside_committed_evidence: choose a separate --out path outside "
            + str(evidence)
        )
    live_root = (ROOT / "var" / "evolve").resolve()
    if output == live_root:
        raise EvolveError(
            "demo_output_is_live_root: choose a separate --out path (for example "
            "var/evolve/history-demo), never the live gate output root"
        )
    return output


def run_demo(evidence_dir: Path = DEFAULT_EVIDENCE, out_dir: Path | None = None) -> dict[str, Any]:
    """Replay the historical backfill into a separate demo output path."""
    evidence = Path(evidence_dir)
    out = _demo_output_path(evidence, out_dir)
    heldout = _load(evidence / "heldout.json")
    baseline = _load(evidence / "baseline.json")
    candidate = _load(evidence / "candidate.json")
    regression_candidate = _load(evidence / "candidate-regressive.json")
    sweep = _load(evidence / "sweep.json")
    proposal = _load(evidence / "proposal.json")
    regressive = _load(evidence / "proposal-regressive.json")
    # Shared preflight scope inspection BEFORE any gate evaluation/application
    # or write. Historical evidence is read-only and never rewritten/fabricated.
    # On #484+ gates apply_gate rejects unscoped hypotheses and the error is
    # rewritten explicitly below; on older gates the historical replay stays
    # available (dual-base compatibility).
    proposal_scope_issue = recorded_proposal_scope_issue(
        proposal, evidence_dir=evidence, proposal_label="proposal"
    )
    regressive_scope_issue = recorded_proposal_scope_issue(
        regressive, evidence_dir=evidence, proposal_label="proposal-regressive"
    )
    mandatory = extract_mandatory_cases(sweep)
    # Demo-only explicit historical replay mapping: every mandatory case in
    # this committed 2026-12-12 backfill is replayed as passing. This is
    # intentionally confined to this separate demo module and is never read
    # by scripts/self_improve.py's live gate path.
    demo_only_mandatory_results = {str(case["id"]): True for case in mandatory}

    accepted_gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=demo_only_mandatory_results,
    )
    if not accepted_gate.accepted:
        raise SystemExit(
            "demo gate was expected to accept the historical backfill: "
            + "; ".join(accepted_gate.reasons)
        )

    ledger = new_ledger("self-improve-demo")
    ledger = _apply_demo_gate(
        ledger,
        gate=accepted_gate,
        proposal=proposal,
        heldout_id=str(heldout.get("heldout_id")),
        evidence_dir=evidence,
        proposal_label="proposal",
        scope_issue=proposal_scope_issue,
    )

    rejected_gate = evaluate_gate(
        baseline=candidate,
        candidate=regression_candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=demo_only_mandatory_results,
    )
    if rejected_gate.accepted:
        raise SystemExit("demo gate was expected to reject the regressive proposal")
    ledger = _apply_demo_gate(
        ledger,
        gate=rejected_gate,
        proposal=regressive,
        heldout_id=str(heldout.get("heldout_id")),
        evidence_dir=evidence,
        proposal_label="proposal-regressive",
        scope_issue=regressive_scope_issue,
    )

    curve = growth_curve(ledger)
    summary = {
        "schema_version": 1,
        "mode": DEMO_MODE,
        "demo_only": True,
        "live_cli_eligible": False,
        "mandatory_results_source": "demo-only-all-true-historical-replay",
        "heldout_id": heldout.get("heldout_id"),
        "heldout_cases": len(heldout.get("cases", [])),
        "mandatory_cases": mandatory,
        "accepted_gate": accepted_gate.as_dict(),
        "rejected_gate": rejected_gate.as_dict(),
        "ledger_revision": ledger["revision"],
        "active_skills": [skill["id"] for skill in ledger["active_skills"]],
        "routes": [route["route"].get("defect_class") for route in ledger["routes"]],
        "retired_skills": [skill["id"] for skill in ledger["retired_skills"]],
        "growth_curve": curve,
        "notes": [
            "The demo replays the historical addition of CWE-125 and CWE-415 "
            "to the seven-class local set.",
            "The held-out suite is stored separately and is never read by the "
            "sweep ingestion path.",
            "The gate is deterministic and uses the verifier's recorded results, "
            "not model self-reports.",
            "Demo-only replay: mandatory results are an explicit all-true "
            "historical mapping confined to this separate script; they are not "
            "live verifier evidence and never a live default.",
            "This is infrastructure for grounded self-improvement, not a claim "
            "of autonomous model self-training.",
        ],
    }
    _dump(out / "gate-result.json", summary)
    _dump(out / "ledger.json", ledger)
    _dump(out / "growth-curve.json", curve)
    lines = [
        "# Self-improvement loop: gate result (offline replay)",
        "",
        "Mode: **replayed historical backfill**, demo-only; not a live autonomous model loop.",
        "This output is NOT live gate evidence and is not eligible for live acceptance.",
        "",
        "| revision | accepted | held-out repair rate |",
        "|---|---|---|",
    ]
    for row in curve:
        lines.append(
            f"| {row['revision']} | {row['accepted']} | "
            f"{row['baseline_rate']:.4f} -> {row['candidate_rate']:.4f} |"
        )
    lines += [
        "",
        "- accepted skills: " + (", ".join(summary["active_skills"]) or "(none)"),
        "- routes: " + (", ".join(summary["routes"]) or "(none)"),
        "- retired after the regressive proposal: "
        + (", ".join(summary["retired_skills"]) or "(none)"),
        "",
        "The accepted gate is the historical 7-class backfill (5/7 -> 7/7 on the",
        "held-out seven-class suite). The second gate is a deliberate regressive",
        "proposal and is rejected/retired by the same code path.",
        "",
        "Reproduce the demo (separate output path required): "
        "python scripts/evolve_history_demo.py --out <separate-demo-dir>",
    ]
    (out / "summary.md").write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", default=str(DEFAULT_EVIDENCE))
    parser.add_argument(
        "--out",
        required=True,
        help="separate demo output directory (never committed evidence or live var/evolve root)",
    )
    args = parser.parse_args(argv)
    try:
        summary = run_demo(Path(args.evidence), Path(args.out))
        print(
            json.dumps(
                {
                    "status": "ok",
                    "mode": summary["mode"],
                    "demo_only": True,
                    "live_cli_eligible": False,
                    "ledger_revision": summary["ledger_revision"],
                    "growth_curve": summary["growth_curve"],
                },
                indent=2,
            )
        )
        return 0
    except (OSError, json.JSONDecodeError, EvolveError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
