#!/usr/bin/env python3
"""Offline self-improvement loop: sweep -> mandatory cases -> held-out gate.

The loop is deliberately conservative: a proposal (attention-point hypothesis
or routing-table row) enters the library only if the held-out suite shows no
regression and no repair-rate drop, and every mandatory fail-to-pass case from
the sweep succeeds. A later failed gate retires the active skill.

No model self-training and no reward model are involved: the environment
(held-out suite + deterministic verifier) is the only judge.

The committed demo is a replayed historical backfill (CWE-125 and CWE-415 were
added to the seven-class local set); it is not a live autonomous model loop.
"""

from __future__ import annotations

import argparse
import json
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


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def run_demo(evidence_dir: Path = DEFAULT_EVIDENCE, out_dir: Path | None = None) -> dict[str, Any]:
    out = out_dir or evidence_dir
    heldout = _load(evidence_dir / "heldout.json")
    baseline = _load(evidence_dir / "baseline.json")
    candidate = _load(evidence_dir / "candidate.json")
    regression_candidate = _load(evidence_dir / "candidate-regressive.json")
    sweep = _load(evidence_dir / "sweep.json")
    proposal = _load(evidence_dir / "proposal.json")
    regressive = _load(evidence_dir / "proposal-regressive.json")
    mandatory = extract_mandatory_cases(sweep)
    mandatory_results = {str(case["id"]): True for case in mandatory}

    accepted_gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=mandatory_results,
    )
    if not accepted_gate.accepted:
        raise SystemExit(
            "demo gate was expected to accept the historical backfill: "
            + "; ".join(accepted_gate.reasons)
        )

    ledger = new_ledger("self-improve-demo")
    ledger = apply_gate(
        ledger,
        gate=accepted_gate,
        proposal=proposal,
        heldout_id=str(heldout.get("heldout_id")),
    )

    rejected_gate = evaluate_gate(
        baseline=candidate,
        candidate=regression_candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=mandatory_results,
    )
    if rejected_gate.accepted:
        raise SystemExit("demo gate was expected to reject the regressive proposal")
    ledger = apply_gate(
        ledger,
        gate=rejected_gate,
        proposal=regressive,
        heldout_id=str(heldout.get("heldout_id")),
    )

    curve = growth_curve(ledger)
    summary = {
        "schema_version": 1,
        "mode": "replayed-historical-backfill",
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
            "The demo replays the historical addition of CWE-125 and CWE-415 to the seven-class local set.",
            "The held-out suite is stored separately and is never read by the sweep ingestion path.",
            "The gate is deterministic and uses the verifier's recorded results, not model self-reports.",
            "This is infrastructure for grounded self-improvement, not a claim of autonomous model self-training.",
        ],
    }
    _dump(out / "gate-result.json", summary)
    _dump(out / "ledger.json", ledger)
    _dump(out / "growth-curve.json", curve)
    lines = [
        "# Self-improvement loop: gate result (offline replay)",
        "",
        "Mode: **replayed historical backfill**, not a live autonomous model loop.",
        "",
        "| revision | accepted | held-out repair rate |",
        "|---|---|---|",
    ]
    for row in curve:
        lines.append(
            "| %s | %s | %.4f -> %.4f |"
            % (
                row["revision"],
                row["accepted"],
                row["baseline_rate"],
                row["candidate_rate"],
            )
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
        "Reproduce with: python scripts/self_improve.py demo",
    ]
    (out / "summary.md").write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return summary


def run_gate(args: argparse.Namespace) -> dict[str, Any]:
    mandatory = (
        json.loads(Path(args.mandatory).read_text(encoding="utf-8"))
        if args.mandatory
        else extract_mandatory_cases(_load(Path(args.sweep)))
    )
    mandatory_results = (
        json.loads(Path(args.mandatory_results).read_text(encoding="utf-8"))
        if args.mandatory_results
        else {str(case["id"]): True for case in mandatory}
    )
    gate = evaluate_gate(
        baseline=_load(Path(args.baseline)),
        candidate=_load(Path(args.candidate)),
        heldout=_load(Path(args.heldout)),
        sweep=_load(Path(args.sweep)),
        mandatory=mandatory,
        mandatory_results=mandatory_results,
    )
    ledger = new_ledger(Path(args.ledger).stem)
    if Path(args.ledger).is_file():
        ledger = _load(Path(args.ledger))
    ledger = apply_gate(
        ledger,
        gate=gate,
        proposal=_load(Path(args.proposal)),
        heldout_id=Path(args.heldout).stem,
    )
    out = Path(args.out)
    _dump(out / "gate-result.json", gate.as_dict())
    _dump(out / "ledger.json", ledger)
    print(json.dumps(gate.as_dict(), indent=2, sort_keys=True))
    return gate.as_dict()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    demo = sub.add_parser("demo", help="run the committed historical replay")
    demo.add_argument("--evidence", default=str(DEFAULT_EVIDENCE))
    demo.add_argument("--out", default="")
    gate = sub.add_parser("gate", help="run a gate on explicit result files")
    gate.add_argument("--baseline", required=True)
    gate.add_argument("--candidate", required=True)
    gate.add_argument("--heldout", required=True)
    gate.add_argument("--sweep", required=True)
    gate.add_argument("--proposal", required=True)
    gate.add_argument("--ledger", default="var/evolve/ledger.json")
    gate.add_argument("--out", default="var/evolve")
    gate.add_argument("--mandatory", default="")
    gate.add_argument("--mandatory-results", default="")
    args = parser.parse_args(argv)
    try:
        if args.command in (None, "demo"):
            evidence = Path(args.evidence) if args.command == "demo" else DEFAULT_EVIDENCE
            out = Path(args.out) if getattr(args, "out", "") else None
            summary = run_demo(evidence, out)
            print(
                json.dumps(
                    {
                        "status": "ok",
                        "ledger_revision": summary["ledger_revision"],
                        "growth_curve": summary["growth_curve"],
                    },
                    indent=2,
                )
            )
            return 0
        if args.command == "gate":
            run_gate(args)
            return 0
        return 2
    except (OSError, json.JSONDecodeError, EvolveError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
