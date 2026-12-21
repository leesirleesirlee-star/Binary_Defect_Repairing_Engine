"""CLI: run the three-attempt G2 audit against the frozen fixture.

Reads ``DEEPSEEK_API_KEY`` and ``DEEPSEEK_MODEL`` from the host process
environment. Raw responses are written under ``docs/audit/raw/`` (key never
included); a summary line is printed per run. ``--summary-out`` writes a
machine-readable live summary; ``--model`` and ``--base-url`` pin the transport.

The legacy mode takes only ``--fixture-dir`` and audits the frozen v1 fixture.
When the fixture's contract is a ContractV2, the audit builds the FindingV2 from
the frozen contract and manifest with deterministic analysis, unless an explicit
``--finding`` file is given. The v2 summary additionally records ``defect_class``;
the three-run/no-cherry-picking behaviour is identical.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from pipeline.analyze import build_disassembly_view
from pipeline.audit.harness import run_audit

# Frozen v1 PoC: 64 'A' bytes; the original is observed to die with SIGSEGV.
_POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}


def _load_v2_poc(fixture_dir: Path, manifest: dict) -> dict:
    """Read the manifest's PoC input; its observed output is ``not_run`` here.

    Only ``poc.path`` is read, never ``cases/cases.json``: the model sees the PoC
    input but not the valid/invalid corpus. A path that escapes the fixture
    directory or points into build-only material is refused.
    """
    entry = manifest.get("poc") if isinstance(manifest, dict) else None
    relative = entry.get("path") if isinstance(entry, dict) else None
    if not isinstance(relative, str) or not relative:
        raise ValueError("fixture manifest has no poc.path")
    root = fixture_dir.resolve()
    poc_path = (root / relative).resolve()
    if not poc_path.is_relative_to(root):
        raise ValueError("poc.path escapes the fixture directory")
    if "build" in poc_path.relative_to(root).parts:
        raise ValueError("poc.path points into build-only material")
    return {
        "input": poc_path.read_text(encoding="utf-8"),
        "observed_output": {"status": "not_run"},
    }


def _load_v2_finding(
    contract: dict,
    manifest: dict,
    view: dict,
    finding_path: Path | None,
) -> dict:
    """Return a FindingV2: the explicit file, or deterministic analysis of it."""
    if finding_path is not None:
        return json.loads(finding_path.read_text(encoding="utf-8"))
    # Imported lazily so the legacy audit path never imports class detection.
    from pipeline.analyze.detect import build_finding as build_class_finding

    return build_class_finding(view, contract, manifest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", required=True, type=Path)
    parser.add_argument("--finding", type=Path, default=None)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--raw-dir", type=Path, default=Path("docs/audit/raw"))
    parser.add_argument("--summary-out", type=Path, default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--base-url", default=None)
    parser.add_argument(
        "--plan-schema-version", type=int, choices=(1, 2, 3), default=None
    )
    args = parser.parse_args(argv)

    root = args.fixture_dir
    contract_bytes = (root / "contract.json").read_bytes()
    contract = json.loads(contract_bytes.decode("utf-8"))
    contract_sha256 = hashlib.sha256(contract_bytes).hexdigest()

    version = args.plan_schema_version
    if version is None:
        version = 2 if contract.get("schema_version") == 2 else 1
    is_v2 = version >= 2

    manifest: dict | None = None
    poc = _POC
    if is_v2:
        manifest = json.loads(
            (root / "fixture-manifest.json").read_text(encoding="utf-8")
        )
        poc = _load_v2_poc(root, manifest)

    view = build_disassembly_view(root / "vuln.elf")

    finding: dict | None = None
    if version == 2:
        assert manifest is not None  # narrowed by the branch above
        finding = _load_v2_finding(contract, manifest, view, args.finding)
    elif version == 3:
        if args.finding is None:
            raise SystemExit("--plan-schema-version 3 requires --finding (a FindingV3)")
        finding = json.loads(args.finding.read_text(encoding="utf-8"))

    audit_kwargs: dict = {
        "runs": args.runs,
        "model": args.model,
        "base_url": args.base_url,
        "contract_sha256": contract_sha256,
        "fixture_id": contract.get("fixture_id"),
    }
    if version >= 2:
        audit_kwargs["finding"] = finding
        audit_kwargs["plan_schema_version"] = version
    records = run_audit(contract, view, poc, **audit_kwargs)

    raw = args.raw_dir
    raw.mkdir(parents=True, exist_ok=True)
    for rec in records:
        out = raw / f"run-{rec['run_index']}.json"
        out.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
        usage = rec.get("usage") or {}
        tokens = usage.get("total_tokens")
        sha = rec.get("plan_sha256") or "(none)"
        print(
            f"run {rec['run_index']}: schema_valid={rec['schema_valid']} "
            f"model={rec['model']} total_tokens={tokens} sha256={sha[:12]}"
        )
    print(f"raw records -> {raw.resolve()}")

    if args.summary_out is not None:
        summary = {
            "model": args.model or os.environ.get("DEEPSEEK_MODEL"),
            "prompt_sha256": records[0]["prompt_sha256"] if records else None,
            "contract_sha256": contract_sha256,
            "runs": [
                {
                    "run_index": rec["run_index"],
                    "schema_valid": rec["schema_valid"],
                    "plan_sha256": rec["plan_sha256"],
                    "plan": rec["plan"],
                    "usage": rec["usage"],
                }
                for rec in records
            ],
        }
        if is_v2:
            summary["defect_class"] = contract.get("defect_class")
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"summary -> {args.summary_out.resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
