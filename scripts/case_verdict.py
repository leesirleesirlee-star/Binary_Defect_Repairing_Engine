#!/usr/bin/env python3
"""Run the case-only oracle prototype against two observation files.

Exit codes: 0 verified, 1 rejected, 2 unverified or malformed input.
This does not change the V0-V5 verdict; it demonstrates issue #102.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.case_oracle import CaseOracleError, verify_cases_only  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", required=True)
    parser.add_argument("--original", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    try:
        cases = json.loads(Path(args.cases).read_text(encoding="utf-8"))
        original = json.loads(Path(args.original).read_text(encoding="utf-8"))
        candidate = json.loads(Path(args.candidate).read_text(encoding="utf-8"))
        result = verify_cases_only(cases, original, candidate)
    except (OSError, json.JSONDecodeError, CaseOracleError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
    print(
        json.dumps(
            {
                "fixture_id": result["fixture_id"],
                "criteria_source": result["criteria_source"],
                "verdict": result["verdict"],
                "result_sha256": result["result_sha256"],
                "failed_cases": [
                    case["id"] for case in result["cases"] if case["status"] != "pass"
                ],
            },
            indent=2,
        )
    )
    if result["verdict"] == "verified":
        return 0
    if result["verdict"] == "rejected":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
