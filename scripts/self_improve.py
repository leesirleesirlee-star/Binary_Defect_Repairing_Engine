#!/usr/bin/env python3
"""Live self-improvement gate CLI: hardened inputs + single orchestrator.

The live path is scripts/evolve_gate_orchestrator.py: it validates baseline,
candidate, heldout, sweep, validation and sealed manifests; derives mandatory
cases from sweep/prereg; requires mandatory verifier results from a verifier
evidence file (case id / candidate hash / verdict SHA); requires denominator
accounting; evaluates the gate; and lets the gate write the ledger (the sole
live ledger writer). Missing or malformed verifier evidence is never treated as
success.

The historical replayed-historical-backfill demo is physically separate in
scripts/evolve_history_demo.py. It is not a live default and cannot be used as
live verifier evidence. run_demo below is retained only as an import
compatibility shim for existing replay tests; it delegates to
scripts.evolve_history_demo.run_demo and its shared recorded-scope preflight.
On gates enforcing #484 recorded scope, historical evidence without
binary_sha256/contract_sha256 raises the explicit
historical_demo_missing_recorded_scope error with no output written; on older
gates that accept unscoped demo proposals the historical replay keeps its
previous behavior.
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

from pipeline.evolve.gate import EvolveError  # noqa: E402
from scripts.evolve_gate_orchestrator import (  # noqa: E402
    add_gate_arguments,
    run_gate_from_args,
)

DEFAULT_EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12"


def _validate_mandatory_results(
    mandatory: list[dict[str, Any]],
    recorded_results: Any,
) -> dict[str, bool]:
    """Legacy a-priori boolean helper retained from #483 for compatibility.

    Live gate execution no longer accepts caller-supplied mandatory boolean
    mappings; it requires raw-artifact-bound verifier evidence through the
    orchestrator. This helper keeps the #483 fail-closed checks for explicit
    boolean maps and is not a live evidence path.

    WARNING (#483 standalone caveat): PR #483 at its own head still exposes
    --mandatory/--mandatory-results and can be bypassed with --mandatory [];
    do not merge/use #483 standalone. This #489 live path always derives
    mandatory cases from sweep failures (or an identical prereg binding) and
    rejects the legacy flags via argparse. #483 must merge with #489 (or be
    rebased onto it) so the live CLI is the hardened one.
    """
    if not isinstance(mandatory, list):
        raise EvolveError("mandatory cases must be a list")
    mandatory_ids: list[str] = []
    for row in mandatory:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
            raise EvolveError("every mandatory case must have a non-empty string id")
        mandatory_ids.append(row["id"])
    if len(set(mandatory_ids)) != len(mandatory_ids):
        raise EvolveError("mandatory case IDs must be unique")

    if recorded_results is None:
        if mandatory_ids:
            raise EvolveError(
                "mandatory_results_required: provide explicit verifier results for "
                + ", ".join(sorted(mandatory_ids))
            )
        return {}
    if not isinstance(recorded_results, dict):
        raise EvolveError("mandatory results must be a JSON object mapping case IDs to booleans")
    if not all(isinstance(key, str) and key for key in recorded_results):
        raise EvolveError("mandatory result keys must be non-empty case ID strings")
    if not all(type(value) is bool for value in recorded_results.values()):
        raise EvolveError("mandatory result values must be booleans from verifier evidence")

    expected = set(mandatory_ids)
    supplied = set(recorded_results)
    missing = sorted(expected - supplied)
    extra = sorted(supplied - expected)
    if missing or extra:
        details = []
        if missing:
            details.append("missing=" + ",".join(missing))
        if extra:
            details.append("unexpected=" + ",".join(extra))
        raise EvolveError("mandatory result coverage mismatch: " + "; ".join(details))
    return {case_id: recorded_results[case_id] for case_id in mandatory_ids}


def run_gate(args: argparse.Namespace) -> dict[str, Any]:
    """Run the live hardened gate through the single orchestrator."""
    return run_gate_from_args(args)


def run_demo(evidence_dir: Path = DEFAULT_EVIDENCE, out_dir: Path | None = None) -> dict[str, Any]:
    """Compatibility shim; historical replay lives in evolve_history_demo.

    The delegated run_demo performs the shared fail-closed recorded-scope
    preflight (require_recorded_proposal_scope) before any gate/ledger write,
    so historical evidence without recorded binary_sha256/contract_sha256 scope
    raises EvolveError here too, with no output written.
    """
    from scripts.evolve_history_demo import run_demo as _run_demo

    return _run_demo(evidence_dir=evidence_dir, out_dir=out_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    gate = sub.add_parser(
        "gate",
        help="run the live hardened gate (requires --verifier-evidence, --validation, --sealed)",
    )
    add_gate_arguments(gate)
    sub.add_parser("demo", help="disabled; historical replay is a separate script")
    args = parser.parse_args(argv)
    try:
        if args.command == "gate":
            gate_payload = run_gate(args)
            print(json.dumps(gate_payload, indent=2, sort_keys=True))
            return 0
        if args.command == "demo":
            print(
                json.dumps(
                    {
                        "status": "error",
                        "reason": "demo_moved: historical replay is not part of the live CLI; "
                        "run scripts/evolve_history_demo.py --out <separate-demo-dir>",
                    }
                )
            )
            return 2
        return 2
    except (OSError, EvolveError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
