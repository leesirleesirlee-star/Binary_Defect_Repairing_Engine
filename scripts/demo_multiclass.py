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

A fixture whose manifest declares ``dsl_site_guard`` (the guard-DSL route of
ADR 0007) instead exercises the ``FixPlanV3`` action path: the guard body is a
human-authored template committed in ``fixtures/<id>/cases/template-guard.json``
and is compiled by ``pipeline.repair.apply_plan.apply_guard_plan``. That template
is **not** model output either, and no provider is called; it exists so the V3
path can be re-run offline. A live run replaces it with a provider-authored plan.

The verifier has no guest observations on this host, so the expected verdict for
the multi-class fixtures is ``unverified`` with the dynamic criteria ``not_run``
and the static certificate passing. A static pass is never reported as a repair
proof. No ELF is executed by this script. This is a legacy demonstration entry,
not an acceptance Gate: ``summary.json`` records ``legacy_demo=true``,
``acceptance_gate=false``, ``model_output=false`` and
``verification_scope="legacy_template_only"``; there is no Guest or dynamic
behaviour proof.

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
#: The dsl_site_guard path is driven by a **human-authored** template, never by
#: a provider. The model block says so explicitly so no reader mistakes the
#: demo plan for AI output.
HUMAN_TEMPLATE_MODEL = {
    "provider": "human-authored-template",
    "name": "over-read-guard-template-v1",
    "prompt_sha256": hashlib.sha256(
        b"demo-multiclass human-authored dsl_site_guard template, not model output"
    ).hexdigest(),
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


def default_fixture_ids(registry: dict[str, dict]) -> list[str]:
    """The repairable non-stack fixtures used by the offline demo default.

    Analysis-only entries have no ``repair`` block/primitive and must not be
    sent through this repair demo.  Stack-overflow-01 stays a signed replay and
    is excluded from the default list, as before.
    """
    return [
        name
        for name, entry in registry.items()
        if name != "stack-overflow-01" and bool(entry.get("primitives"))
    ]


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


def _view_sha256(view: dict) -> str:
    """Hash the deterministic disassembly view exactly as the analyzer does."""
    return hashlib.sha256(json.dumps(view, sort_keys=True).encode("utf-8")).hexdigest()


def build_template_plan(
    fixture_id: str,
    entry: dict,
    contract: dict,
    manifest: dict,
    finding: dict,
    template: dict,
    contract_bytes: bytes,
) -> dict:
    """Build the demo FixPlanV3 for a dsl_site_guard fixture.

    The guard body comes from the human-authored template committed in
    fixtures/<id>/cases/template-guard.json. The plan model block and assumptions
    label it as a human template, not model output; the engine compiles it with
    pipeline.repair.apply_plan.apply_guard_plan.
    """
    criteria = contract["stated_criteria"]
    parameters = _parameters(contract)
    coverage = [
        {
            "criterion": "forbidden_behavior: " + criteria["forbidden_behavior"],
            "how": (
                "the guard scans the whole frozen capacity before the call; a buffer "
                "without a NUL inside it falls through to the engine-owned reject path"
            ),
        },
        {
            "criterion": "invalid_response: " + criteria["invalid_response"],
            "how": (
                "reject is engine-owned: it writes the contract message to fd 2 and "
                "exits with status 1"
            ),
        },
        {
            "criterion": "valid_behavior: " + criteria["valid_behavior"],
            "how": (
                "a NUL inside the capacity short-circuits the scan and tail-jumps to "
                "the original callee, leaving the valid path unchanged"
            ),
        },
    ]
    for key in ("capacity_bytes", "max_valid_input_bytes", "invalid_threshold_bytes"):
        if key in parameters:
            coverage.append(
                {"criterion": key, "how": f"frozen parameter {key}={parameters[key]}"}
            )
    return {
        "schema_version": 3,
        "plan_id": f"plan-template-{fixture_id}",
        "fixture_id": fixture_id,
        "defect_class": contract["defect_class"],
        "cwe": contract["cwe"],
        "contract_sha256": _sha256(contract_bytes),
        "model": dict(HUMAN_TEMPLATE_MODEL),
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
        "action": "site_guard",
        "guard": {
            "language": "asm",
            "source": template["guard_source"],
            "estimated_size_bytes": 128,
        },
        "roles_used": list(template["roles_used"]),
        "accept": "tail_jump_site_target",
        "reject": {
            "message_criterion": criteria["invalid_response"],
            "exit_code": 1,
        },
        "valid_path": criteria["valid_behavior"],
        "invalid_path": criteria["invalid_response"],
        "stated_criteria_coverage": coverage,
        "assumptions": [
            (
                "The guard source is a human-authored template committed in "
                "cases/template-guard.json; it is not model output and no provider "
                "was called."
            ),
            (
                "The destination role at the site is rdi, as declared by the template "
                "and the finding."
            ),
            (
                "The engine substitutes the roles and capacity parameter, compiles "
                "the guard into the reserved R-X range and writes one 5-byte redirect "
                "at the site."
            ),
        ],
        "uncertainties": [
            "No guest observation exists on this host, so V2/V3 are not_run.",
            (
                "The static certificate proves guard shape and effects, never "
                "semantic correctness."
            ),
        ],
        "verification_proposal": [
            "V0 identity, V1 structure and the V4 static certificate offline",
            "guest observations for V2/V3 when a Linux guest is available",
        ],
    }


def build_template_finding(
    fixture_id: str,
    contract: dict,
    finding: dict,
    template: dict,
    view: dict,
) -> dict:
    """Build the FindingV3 role binding for a dsl_site_guard demo plan."""
    return {
        "schema_version": 3,
        "fixture_id": fixture_id,
        "defect_class": contract["defect_class"],
        "cwe": contract["cwe"],
        "function": finding["function"],
        "address": finding["address"],
        "instruction": finding["instruction"],
        "confidence": 1.0,
        "status": "confirmed_by_analysis",
        "evidence": list(finding["evidence"]),
        "view_sha256": _view_sha256(view),
        "class_evidence": list(finding["class_evidence"]),
        "roles": dict(template["roles"]),
        "notes": (
            "Role binding from the frozen human-authored template; the site was "
            "located deterministically by pipeline.analyze, not a verdict."
        ),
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
    primitive = manifest["repair"]["default_primitive"]
    plan_path = out / "plan.json"
    apply_command = [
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
    plan_format = 2
    if primitive == "dsl_site_guard":
        # The guard-DSL route takes a human-authored FixPlanV3 + FindingV3: the
        # template is committed in cases/template-guard.json, not generated by a
        # provider. The CLI dispatches to apply_guard_plan when --finding is given.
        template = json.loads(
            (fixture / "cases" / "template-guard.json").read_text(encoding="utf-8")
        )
        view = json.loads((analysis_dir / "disassembly.json").read_text(encoding="utf-8"))
        plan = build_template_plan(
            fixture_id, entry, contract, manifest, finding, template, contract_bytes
        )
        finding_v3 = build_template_finding(fixture_id, contract, finding, template, view)
        plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        finding_path = out / "finding-v3.json"
        finding_path.write_text(
            json.dumps(finding_v3, indent=2) + "\n", encoding="utf-8"
        )
        apply_command.extend(["--finding", str(finding_path)])
        plan_format = 3
    else:
        plan = build_plan(fixture_id, entry, contract, manifest, finding, contract_bytes)
        plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    _run(apply_command)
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
    row = {
        "fixture_id": fixture_id,
        "defect_class": entry["defect_class"],
        "cwe": entry["cwe"],
        "site": manifest["defect_site"]["address"],
        "primitive": primitive,
        "candidate_sha256": _sha256((artifacts / "candidate.elf").read_bytes()),
        "edits": len(edit_manifest["edits"]),
        "verdict": verdict["verdict"],
        "criteria": statuses,
        "verify_exit": result.returncode,
        "evidence": entry["evidence"],
    }
    if plan_format == 3:
        # Distinguish the human-authored template run from the V2 template runs;
        # it is still not model output and still not a dynamic proof.
        row["plan_format"] = "FixPlanV3"
        row["plan_source"] = "human-authored-template (not AI output)"
    return row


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
        selected = default_fixture_ids(registry)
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
        "legacy_demo": True,
        "acceptance_gate": False,
        "model_output": False,
        "verification_scope": "legacy_template_only",
        "note": (
            "Deterministic template plans, not model output. dsl_site_guard "
            "fixtures use a human-authored FixPlanV3 guard template, which is also "
            "not AI output. No guest observation exists on this host, so dynamic "
            "criteria are not_run."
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
