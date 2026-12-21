"""Apply a model-authored FixPlanV3 and report the candidate identity.

Host-side only: compiles plan + finding into a candidate and an EditManifestV2;
never executes an ELF. The guest workflow runs the candidate afterwards.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from pipeline.repair.apply_plan import apply_guard_plan
from scripts.research_boundary import (
    ResearchBoundaryError,
    ensure_research_output_path,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--finding", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    try:
        out_dir = ensure_research_output_path(root, args.out)
    except ResearchBoundaryError as exc:
        print(json.dumps({"status": "error", "error": exc.code}))
        return 2

    result = apply_guard_plan(args.fixture, args.plan, args.finding, out_dir)
    summary = {
        "fixture_id": args.fixture.name,
        "plan_sha256": hashlib.sha256(args.plan.read_bytes()).hexdigest(),
        "finding_sha256": hashlib.sha256(args.finding.read_bytes()).hexdigest(),
        "candidate_sha256": result.get("candidate_sha256"),
        "manifest_file_sha256": result.get("manifest_file_sha256"),
        "fixture_unchanged": result.get("fixture_unchanged"),
        "executed_on_host": result.get("executed_on_host"),
    }
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "apply-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
