#!/usr/bin/env python3
"""Blind candidate sampling prototype (M1 architecture step 4).

Given a plan runner that authors a FixPlanV3 block, draw N independent samples,
drop invalid/duplicate plans, and select a deterministic best candidate without
any reflection loop. The library is provider-agnostic; the CLI mock mode uses
the human template on a dsl_site_guard fixture so it can run offline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCHEMA_VERSION = 1


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def plan_key(plan: dict[str, Any]) -> str:
    """Deduplicate on the repair content, not on volatile fields."""
    stripped = {
        "defect_class": plan.get("defect_class"),
        "action": plan.get("action"),
        "primitive": plan.get("primitive"),
        "guard": plan.get("guard"),
        "accept": plan.get("accept"),
        "reject": plan.get("reject"),
    }
    return _sha256_json(stripped)


def sample_plans(
    runner: Callable[[int], dict[str, Any]],
    samples: int,
) -> dict[str, Any]:
    """Draw independent samples and return a deterministic sampling report."""
    if samples < 1:
        raise ValueError("samples must be positive")
    records: list[dict[str, Any]] = []
    unique: dict[str, dict[str, Any]] = {}
    for index in range(samples):
        try:
            record = runner(index)
        except Exception as exc:  # the sampler records provider failures, it does not retry
            records.append({"index": index, "schema_valid": False, "error": str(exc)})
            continue
        schema_valid = bool(record.get("schema_valid"))
        plan = record.get("plan")
        entry = {
            "index": index,
            "schema_valid": schema_valid,
            "model": record.get("model"),
            "prompt_sha256": record.get("prompt_sha256"),
            "plan_sha256": _sha256_json(plan) if isinstance(plan, dict) else None,
            "error": record.get("error"),
        }
        records.append(entry)
        if schema_valid and isinstance(plan, dict):
            unique.setdefault(plan_key(plan), plan)
    selected_key = sorted(unique)[0] if unique else None
    selected = unique.get(selected_key) if selected_key else None
    report = {
        "schema_version": SCHEMA_VERSION,
        "samples": samples,
        "schema_valid_samples": sum(1 for record in records if record["schema_valid"]),
        "unique_plans": len(unique),
        "selected_plan_sha256": _sha256_json(selected) if selected else None,
        "selected_plan": selected,
        "records": records,
        "method": "blind independent sampling; no reflection loop",
        "limitations": [
            "The report samples the model; it does not execute candidates.",
            "Selection is deterministic ordering of deduplicated schema-valid plans.",
            "Compile/verifier checks remain the authority before any use.",
        ],
    }
    report["report_sha256"] = _sha256_json(report)
    return report


def _load_key() -> str:
    from scripts.run_auto import _load_key as run_auto_key

    return run_auto_key(argparse.Namespace(key_file=None))


def _live_runner(args: argparse.Namespace) -> Callable[[int], dict[str, Any]]:
    from pipeline.ai.provider import run_plan
    from pipeline.analyze import build_disassembly_view
    from scripts.run_auto import _finding_v3, _load_key

    fixture = Path(args.fixture).resolve()
    fixture_id = fixture.name
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    crash = json.loads(Path(args.crash_context).read_text(encoding="utf-8"))
    view = build_disassembly_view(fixture / "vuln.elf")
    from pipeline.analyze.localise import localise_crash
    from pipeline.analyze.roles import derive_roles

    localised = localise_crash((fixture / "vuln.elf").read_bytes(), crash)
    site = int(localised["primary_call_site"], 16)
    target = localised["primary_target_symbol"]
    roles = derive_roles(target)
    finding = _finding_v3(fixture_id, contract, manifest, view, site, target, roles)
    poc = {
        "input": (fixture / manifest["poc"]["path"]).read_text(encoding="utf-8"),
        "observed_output": {"status": "not_run"},
    }
    contract_sha = hashlib.sha256((fixture / "contract.json").read_bytes()).hexdigest()
    api_key = _load_key()

    def runner(index: int) -> dict[str, Any]:
        return run_plan(
            contract,
            view,
            poc,
            api_key=api_key,
            model=args.model,
            contract_sha256=contract_sha,
            fixture_id=fixture_id,
            finding=finding,
            plan_schema_version=3,
        )

    return runner


def _mock_runner(args: argparse.Namespace) -> Callable[[int], dict[str, Any]]:
    """Offline demo: reuse the human template as a deterministic sample source."""
    from pipeline.analyze import build_disassembly_view
    from pipeline.analyze.localise import localise_crash
    from pipeline.analyze.roles import derive_roles
    from scripts.run_auto import (
        _build_template_plan,
        _finding_v3,
        _template_guard,
    )

    fixture = Path(args.fixture).resolve()
    fixture_id = fixture.name
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    view = build_disassembly_view(fixture / "vuln.elf")
    crash = json.loads(Path(args.crash_context).read_text(encoding="utf-8"))
    localised = localise_crash((fixture / "vuln.elf").read_bytes(), crash)
    site = int(localised["primary_call_site"], 16)
    target = localised["primary_target_symbol"]
    roles = derive_roles(target)
    finding = _finding_v3(fixture_id, contract, manifest, view, site, target, roles)
    guard_source, roles_used = _template_guard(fixture, contract)
    contract_sha = hashlib.sha256((fixture / "contract.json").read_bytes()).hexdigest()
    plan = _build_template_plan(
        fixture_id, contract, contract_sha, finding, guard_source, roles_used
    )

    def runner(index: int) -> dict[str, Any]:
        return {
            "schema_valid": True,
            "plan": plan,
            "model": "human-template-mock",
            "prompt_sha256": "0" * 64,
        }

    return runner


def main(argv: list[str] | None = None) -> int:
    from scripts.run_auto import _load_key  # noqa: F401  (early ImportError is useful)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--crash-context", required=True)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--planner", choices=("mock", "live"), default="mock")
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    runner = _live_runner(args) if args.planner == "live" else _mock_runner(args)
    report = sample_plans(runner, args.samples)
    if args.out:
        Path(args.out).write_text(
            json.dumps(report, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
    print(
        json.dumps(
            {
                "samples": report["samples"],
                "schema_valid_samples": report["schema_valid_samples"],
                "unique_plans": report["unique_plans"],
                "selected_plan_sha256": report["selected_plan_sha256"],
                "report_sha256": report["report_sha256"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
