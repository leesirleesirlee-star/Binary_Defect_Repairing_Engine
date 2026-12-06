"""End-to-end C0 test: model-authored guard -> candidate -> generic certificate -> verdict."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from pipeline.repair.apply_plan import apply_guard
from pipeline.repair.plan_v2 import load_fixture
from pipeline.verify.multiclass import MulticlassInputs, verify_candidate

FIXTURE = "fixtures/null-deref-01"
GUARD = "test {destination}, {destination}\njnz .valid\n"
ROLES = {"destination": "rdi", "source": "rsi"}

ROOT = Path("var") / "dsl-itest"


def _fresh(name: str) -> Path:
    directory = ROOT / name
    if directory.exists():
        shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def test_apply_guard_writes_dsl_manifest() -> None:
    out = _fresh("guard")
    result = apply_guard(FIXTURE, GUARD, ROLES, out)
    assert result["candidate_written"] is True
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "dsl_site_guard"
    assert manifest["guard"]["source"] == GUARD
    assert manifest["guard"]["roles"] == ROLES
    assert manifest["stub"]["code_size"] > 0


def test_dsl_guard_verifies_unverified_without_observations() -> None:
    out = _fresh("verify")
    apply_guard(FIXTURE, GUARD, ROLES, out)
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = (out / "candidate.elf").read_bytes()
    fixture = load_fixture(FIXTURE)
    inputs = MulticlassInputs(
        contract=fixture.contract,
        cases=json.loads(
            (fixture.fixture_dir / "cases" / "cases.json").read_text(encoding="utf-8")
        ),
        manifest=manifest,
        fixture_manifest=fixture.manifest,
        original_bytes=fixture.elf_path.read_bytes(),
        candidate_bytes=candidate,
        contract_sha256=fixture.contract_sha256,
        observations=None,
    )
    verdict = verify_candidate(inputs)
    # No guest observations -> static-only -> unverified (V0/V1/V4 pass, V2/V3 not_run).
    assert verdict["verdict"] == "unverified"
