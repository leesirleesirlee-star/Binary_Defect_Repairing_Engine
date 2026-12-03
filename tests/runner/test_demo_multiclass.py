"""Tests for the offline multi-class demo.

The demo is the reproducible artifact that shows one command running analysis,
repair and verification for several classes. These tests check its plan shape and
one full CLI run; the remaining coverage lives in the module tests.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SCHEMAS = ROOT / "schemas"
MULTICLASS = ("heap-overflow-01", "null-deref-01", "use-after-free-01", "format-string-01")


def _registry() -> dict[str, dict]:
    payload = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    return {entry["fixture_id"]: entry for entry in payload["fixtures"]}


def _plan(fixture_id: str) -> dict:
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        from demo_multiclass import build_plan
    finally:
        sys.path.pop(0)
    fixture = FIXTURES / fixture_id
    contract_bytes = (fixture / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    finding = {
        "function": "handle",
        "address": manifest["defect_site"]["address"],
        "instruction": "call " + manifest["defect_site"]["target"],
        "cwe": contract["cwe"],
        "evidence": ["fixture test evidence"],
    }
    return build_plan(
        fixture_id, _registry()[fixture_id], contract, manifest, finding, contract_bytes
    )


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_demo_plan_validates_and_selects_the_frozen_primitive(fixture_id: str) -> None:
    contract = json.loads((FIXTURES / fixture_id / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads(
        (FIXTURES / fixture_id / "fixture-manifest.json").read_text(encoding="utf-8")
    )
    plan = _plan(fixture_id)
    schema = json.loads((SCHEMAS / "FixPlanV2.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(plan)
    assert plan["primitive"]["name"] in contract["allowed_edits"]["primitives"]
    assert plan["primitive"]["name"] == manifest["repair"]["default_primitive"]
    assert plan["primitive"]["site_address"] == manifest["defect_site"]["address"]
    assert plan["defect_class"] == contract["defect_class"]
    assert plan["cwe"] == contract["cwe"]


def test_demo_cli_runs_one_fixture_end_to_end() -> None:
    out = ROOT / "var" / f"demo-test-{uuid.uuid4().hex[:8]}"
    try:
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "demo_multiclass.py"),
                "--fixtures",
                "null-deref-01",
                "--out",
                str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
        assert summary["failures"] == []
        row = summary["rows"][0]
        assert row["fixture_id"] == "null-deref-01"
        assert row["primitive"] == "null_guard"
        assert row["verdict"] == "unverified"
        assert row["criteria"]["V0-identity"] == "pass"
        assert row["criteria"]["V1-structure"] == "pass"
        assert row["criteria"]["V4-static-certificate"] == "pass"
        assert row["criteria"]["V2-valid-behaviour"] == "not_run"
        assert row["criteria"]["V3-invalid-response"] == "not_run"
    finally:
        shutil.rmtree(out, ignore_errors=True)
