"""End-to-end C0 test: model-authored guard -> candidate -> generic certificate -> verdict."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from pipeline.repair.apply_plan import apply_guard, apply_guard_plan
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


def _plan_and_finding(tmp_path: Path) -> tuple[Path, Path]:
    fixture = load_fixture(FIXTURE)
    site = f"0x{fixture.site_vaddr:x}"
    plan = {
        "schema_version": 3,
        "plan_id": "plan-null-guard-v3-e2e",
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "contract_sha256": fixture.contract_sha256,
        "model": {
            "provider": "test",
            "name": "handwritten-v3",
            "prompt_sha256": "1" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": site,
            "instruction": "call at the frozen defect site",
            "cwe": fixture.cwe,
            "confidence": 0.9,
            "evidence": ["fixture manifest and finding"],
        },
        "root_cause": "a NULL destination reaches the copy call",
        "action": "site_guard",
        "guard": {
            "language": "asm",
            "source": GUARD,
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination"],
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "a non-NULL destination reaches the original call target",
        "invalid_path": "NULL writes the contract message and exits 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "reject path"}
        ],
        "assumptions": [],
        "uncertainties": ["guest observations are not available on this host"],
        "verification_proposal": ["run the PoC in the guest"],
    }
    finding = {
        "schema_version": 3,
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "function": "handle",
        "address": site,
        "instruction": "call at the frozen defect site",
        "confidence": 0.9,
        "status": "confirmed_by_analysis",
        "evidence": ["fixture manifest and analysis"],
        "view_sha256": "2" * 64,
        "class_evidence": [{"label": "null-destination", "value": "rdi"}],
        "roles": {"destination": "rdi", "source": "rsi"},
    }
    plan_path = tmp_path / "plan-v3.json"
    finding_path = tmp_path / "finding-v3.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    finding_path.write_text(json.dumps(finding), encoding="utf-8")
    return plan_path, finding_path


def test_fixplan_v3_to_candidate_and_manifest(tmp_path: Path) -> None:
    """A FixPlanV3 + FindingV3 drives the compiler end to end."""
    plan_path, finding_path = _plan_and_finding(tmp_path)
    out = tmp_path / "artifacts"
    result = apply_guard_plan(FIXTURE, plan_path, finding_path, out)

    # The G5 record's null_guard candidate is the byte-identity oracle.  The
    # fixture correction (issue #104, revision 2) moves the site to 0x401432 and
    # therefore changes the candidate hash; the G5 record records the new one.
    assert result["candidate_sha256"] == (
        "293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769"
    )
    assert result["candidate_written"] is True
    assert result["fixture_unchanged"] is True
    assert result["verdict"] is None
    assert result["executed_on_host"] is False

    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "dsl_site_guard"
    assert manifest["plan_id"] == "plan-null-guard-v3-e2e"
    assert manifest["guard"] == {"source": GUARD, "roles": {"destination": "rdi"}}
    assert manifest["preview"]["candidate_sha256_if_applied"] == result["candidate_sha256"]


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
