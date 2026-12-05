#!/usr/bin/env python3
"""Run the offline multi-class chain for every registered fixture.

For each fixture the script executes the real pipeline CLIs:

1. ``pipeline.analyze``   -> ``disassembly.json`` + ``finding.json``
2. a deterministic ``FixPlanV2`` built from the frozen contract and finding
3. ``pipeline.repair.apply_plan`` -> ``candidate.elf`` + ``edit-manifest.json``
4. ``pipeline.verify.verdict``    -> ``verdict.json``

The plan here is a **template**, not a model output: it selects the fixture's
declared default primitive and its frozen parameters. It exists so the class
chain can be demonstrated and re-run without a provider key. A real run uses the
audited ``FixPlanV2`` stored under ``docs/audit/``.

The verifier has no guest observations on this host, so the expected verdict for
the multi-class fixtures is ``unverified`` with the dynamic criteria ``not_run``
and the static certificate passing. A static pass is never reported as a repair
proof. No ELF is executed by this script.

Usage::

    python scripts/demo_multiclass.py
    python scripts/demo_multiclass.py --fixtures null-deref-01
    python scripts/demo_multiclass.py --observations null-deref-01=var/obs.json

``stack-overflow-01`` keeps its signed G3/G4 evidence and is not re-run here;
the generic verifier only accepts the multi-class (v2) documents.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures"
DEFAULT_OUT = ROOT / "var" / "demo-multiclass"
PLAN_MODEL = {
    "provider": "deterministic-template",
    "name": "demo-template-v1",
    "prompt_sha256": hashlib.sha256(b"demo-multiclass-template-v1").hexdigest(),
}
PRIMITIVE_PARAMETERS = {
    "length_guard": ("capacity_bytes",),
    "null_guard": ("capacity_bytes",),
    "format_literalize": ("literal_format",),
    "bypass_call": (),
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run(command: list[str], *, allow: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess:
    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if result.returncode not in allow:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"{result.stdout}\n{result.stderr}"
        )
    return result


def _registry() -> dict[str, dict]:
    payload = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    return {entry["fixture_id"]: entry for entry in payload["fixtures"]}


def _parameters(contract: dict) -> dict:
    """Return the frozen parameters of a multi-class (v2) contract."""
    return dict(contract["stated_criteria"]["parameters"])


def _primitive_parameters(primitive: str, parameters: dict) -> dict:
    if primitive == "length_guard":
        return {"capacity_bytes": parameters["capacity_bytes"]}
    if primitive == "null_guard":
        return {"pointer_register": "rdi"}
    if primitive == "format_literalize":
        return {"literal_format": parameters.get("literal_format", "%s")}
    return {}


def build_plan(
    fixture_id: str,
    entry: dict,
    contract: dict,
    manifest: dict,
    finding: dict,
    contract_bytes: bytes,
) -> dict:
    """Build one deterministic ``FixPlanV2`` from frozen metadata."""
    primitive = manifest["repair"]["default_primitive"]
    parameters = _parameters(contract)
    site = manifest["defect_site"]
    criteria = contract["stated_criteria"]
    coverage = [
        {"criterion": "invalid_response", "how": f"{primitive} enforces the frozen response"},
        {"criterion": "valid_behavior", "how": "the valid path tail-jumps to the original callee"},
    ]
    for key in ("capacity_bytes", "max_valid_input_bytes"):
        if key in parameters:
            coverage.append({"criterion": key, "how": f"frozen parameter {key}={parameters[key]}"})
    return {
        "schema_version": 2,
        "plan_id": f"demo-{fixture_id}",
        "fixture_id": fixture_id,
        "defect_class": entry["defect_class"],
        "cwe": entry["cwe"],
        "contract_sha256": _sha256(contract_bytes),
        "model": PLAN_MODEL,
        "diagnosis": {
            "function": finding["function"],
            "address": finding["address"],
            "instruction": finding["instruction"],
            "cwe": finding["cwe"],
            "confidence": 1.0,
            "evidence": list(finding["evidence"]),
        },
        "root_cause": contract.get("diagnostic_hypothesis", {}).get(
            "statement", criteria["forbidden_behavior"]
        ),
        "primitive": {
            "name": primitive,
            "site_address": site["address"],
            "parameters": _primitive_parameters(primitive, parameters),
        },
        "stub_sketch": {
            "language": "asm",
            "source": f"{primitive} generated by pipeline.repair.stubs",
            "estimated_size_bytes": 128,
        },
        "valid_path": criteria["valid_behavior"],
        "invalid_path": criteria["invalid_response"],
        "stated_criteria_coverage": coverage,
        "assumptions": [
            "Linux x86-64 non-PIE, as frozen by the fixture contract.",
            "The candidate is built but not executed on this host.",
        ],
        "uncertainties": [
            "No guest observation on this host; dynamic criteria are not_run.",
        ],
        "verification_proposal": [
            "V0 identity, V1 structure and the V4 static certificate offline",
            "guest observations for V2/V3 when a Linux guest is available",
        ],
    }


def _verify_command(
    fixture: Path, artifacts: Path, verdict: Path, observations: Path | None
) -> list[str]:
    command = [
        sys.executable,
        "-m",
        "pipeline.verify.verdict",
        "--fixture-dir",
        str(fixture),
        "--contract",
        str(fixture / "contract.json"),
        "--cases",
        str(fixture / "cases" / "cases.json"),
        "--manifest",
        str(artifacts / "edit-manifest.json"),
        "--original-elf",
        str(fixture / "vuln.elf"),
        "--candidate-elf",
        str(artifacts / "candidate.elf"),
        "--out",
        str(verdict),
    ]
    if observations is not None:
        command.extend(["--observations", str(observations)])
    return command


def run_fixture(
    fixture_id: str,
    entry: dict,
    out_root: Path,
    observations: Path | None,
) -> dict:
    """Run one fixture through the offline chain and return a summary row."""
    fixture = FIXTURES / fixture_id
    out = out_root / fixture_id
    analysis_dir = out / "analysis"
    artifacts = out / "artifacts"
    if out.exists():
        # The apply CLI refuses to overwrite artifacts; a re-run starts clean.
        shutil.rmtree(out)
    analysis_dir.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(parents=True, exist_ok=True)

    _run(
        [
            sys.executable,
            "-m",
            "pipeline.analyze",
            "--fixture-dir",
            str(fixture),
            "--out-dir",
            str(analysis_dir),
        ]
    )
    finding = json.loads((analysis_dir / "finding.json").read_text(encoding="utf-8"))
    contract_bytes = (fixture / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    plan = build_plan(fixture_id, entry, contract, manifest, finding, contract_bytes)
    plan_path = out / "plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")

    _run(
        [
            sys.executable,
            "-m",
            "pipeline.repair.apply_plan",
            "--fixture-dir",
            str(fixture),
            "--plan",
            str(plan_path),
            "--out-dir",
            str(artifacts),
            "--now",
            "2026-12-03T00:00:00Z",
        ]
    )
    verdict_path = out / "verdict.json"
    result = _run(
        _verify_command(fixture, artifacts, verdict_path, observations),
        allow=(0, 1),
    )
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    edit_manifest = json.loads(
        (artifacts / "edit-manifest.json").read_text(encoding="utf-8")
    )
    statuses = {row["id"]: row["status"] for row in verdict["criteria"]}
    return {
        "fixture_id": fixture_id,
        "defect_class": entry["defect_class"],
        "cwe": entry["cwe"],
        "site": manifest["defect_site"]["address"],
        "primitive": plan["primitive"]["name"],
        "candidate_sha256": _sha256((artifacts / "candidate.elf").read_bytes()),
        "edits": len(edit_manifest["edits"]),
        "verdict": verdict["verdict"],
        "criteria": statuses,
        "verify_exit": result.returncode,
        "evidence": entry["evidence"],
    }


def _print_table(rows: list[dict]) -> None:
    header = f"{'fixture':<20} {'class':<26} {'primitive':<18} {'verdict':<12} V0 V1 V2 V3 V4"
    print(header)
    print("-" * len(header))
    short = {"pass": "P", "fail": "F", "not_run": "-"}
    for row in rows:
        statuses = row["criteria"]
        marks = " ".join(
            short.get(statuses.get(name, "not_run"), "?")
            for name in (
                "V0-identity",
                "V1-structure",
                "V2-valid-behaviour",
                "V3-invalid-response",
                "V4-static-certificate",
            )
        )
        print(
            f"{row['fixture_id']:<20} {row['defect_class']:<26} "
            f"{row['primitive']:<18} {row['verdict']:<12} {marks}"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", help="comma-separated fixture ids")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--observations",
        action="append",
        default=[],
        metavar="FIXTURE=PATH",
        help="guest observation file for one fixture (repeatable)",
    )
    args = parser.parse_args(argv)

    registry = _registry()
    if args.fixtures:
        selected = [name.strip() for name in args.fixtures.split(",") if name.strip()]
    else:
        selected = [name for name in registry if name != "stack-overflow-01"]
    observations = {}
    for item in args.observations:
        name, _, path = item.partition("=")
        observations[name.strip()] = Path(path.strip()).resolve()

    rows: list[dict] = []
    failures: list[str] = []
    for fixture_id in selected:
        if fixture_id not in registry:
            failures.append(f"{fixture_id}: not in fixtures/registry.json")
            continue
        try:
            row = run_fixture(
                fixture_id,
                registry[fixture_id],
                args.out,
                observations.get(fixture_id),
            )
        except Exception as exc:  # noqa: BLE001 - reported, not swallowed
            failures.append(f"{fixture_id}: {exc}")
            continue
        rows.append(row)

    print()
    _print_table(rows)
    summary = {
        "generated_by": "scripts/demo_multiclass.py",
        "note": (
            "Deterministic template plans, not model output. No guest observation "
            "exists on this host, so dynamic criteria are not_run."
        ),
        "rows": rows,
        "failures": failures,
    }
    (args.out / "summary.json").parent.mkdir(parents=True, exist_ok=True)
    (args.out / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    if failures:
        print("\nfailures:")
        for failure in failures:
            print(f"  - {failure}")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
