"""Tests for the explicit V3-guard -> legacy EditManifestV1 adapter (#356/#357)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.legacy_v1.guard_plan_adapter import (
    AdapterError,
    build_legacy_plan,
    convert_and_apply,
)
from pipeline.repair.apply_plan import apply_guard_plan

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01"
GUARD_SOURCE = (
    "xor eax, eax\n.scan:\n  cmp byte ptr [{source}+rax], 0\n  je .valid\n"
    "  inc eax\n  cmp eax, 32\n  jb .scan\n  jmp .reject"
)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _finding() -> dict:
    return {
        "schema_version": 3,
        "fixture_id": "stack-overflow-01",
        "defect_class": "stack-buffer-overflow",
        "cwe": "CWE-121",
        "function": "handle",
        "address": "0x401194",
        "instruction": "call strcpy@plt",
        "confidence": 0.95,
        "status": "confirmed_by_analysis",
        "evidence": ["frozen fixture call site"],
        "class_evidence": [
            {"label": "class", "value": "stack-buffer-overflow"},
            {"label": "capacity_bytes", "value": "32"},
        ],
        "roles": {"destination": "rdi", "source": "rsi"},
        "view_sha256": "0" * 64,
        "notes": "synthetic test finding",
    }


def _plan(contract_sha: str) -> dict:
    return {
        "schema_version": 3,
        "plan_id": "stack-adapter-test",
        "fixture_id": "stack-overflow-01",
        "defect_class": "stack-buffer-overflow",
        "cwe": "CWE-121",
        "contract_sha256": contract_sha,
        "model": {
            "provider": "deepseek",
            "name": "test-model",
            "prompt_sha256": "a" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": "0x401194",
            "instruction": "call strcpy@plt",
            "cwe": "CWE-121",
            "confidence": 0.95,
            "evidence": ["live AI guard plan"],
        },
        "root_cause": "stack buffer overflow at the strcpy call site",
        "action": "site_guard",
        "roles_used": ["destination", "source"],
        "accept": "tail_jump_site_target",
        "reject": {
            "message_criterion": "write invalid_stderr to fd 2 and exit 1",
            "exit_code": 1,
        },
        "valid_path": "valid path preserved",
        "invalid_path": "invalid path rejected",
        "guard": {
            "language": "asm",
            "source": GUARD_SOURCE,
            "estimated_size_bytes": 24,
            "reject": "terminate",
        },
        "stated_criteria_coverage": [
            {"criterion": "frozen cases", "how": "guard rejects over-capacity input"}
        ],
        "assumptions": ["fixture frozen"],
        "uncertainties": [],
        "verification_proposal": ["independent verifier on cloud"],
    }


def _make_v2(tmp_path: Path) -> tuple[Path, Path, dict]:
    contract_sha = _sha(FIXTURE / "contract.json")
    finding_path = tmp_path / "finding.json"
    finding_path.write_text(json.dumps(_finding(), indent=2) + "\n", encoding="utf-8")
    plan_path = tmp_path / "live-plan.json"
    plan_path.write_text(json.dumps(_plan(contract_sha), indent=2) + "\n", encoding="utf-8")
    v2 = tmp_path / "v2"
    apply_guard_plan(FIXTURE, plan_path, finding_path, v2)
    manifest_path = v2 / "edit-manifest.json"
    candidate_path = v2 / "candidate.elf"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    return manifest_path, candidate_path, manifest


def test_conversion_preserves_candidate_and_emits_legacy_manifest(tmp_path: Path) -> None:
    manifest_path, candidate_path, v2_manifest = _make_v2(tmp_path)
    plan_path = tmp_path / "live-plan.json"
    contract_sha = _sha(FIXTURE / "contract.json")
    legacy = build_legacy_plan(
        live_plan=json.loads(plan_path.read_text(encoding="utf-8")),
        v2_manifest=v2_manifest,
        contract_sha256=contract_sha,
        fixture_id="stack-overflow-01",
    )
    assert legacy["schema_version"] == 1
    assert [edit["kind"] for edit in legacy["edits"]] == [
        "redirect_call",
        "guard_stub",
        "data",
    ]
    record = convert_and_apply(
        fixture_dir=FIXTURE,
        live_plan_path=plan_path,
        v2_manifest_path=manifest_path,
        v2_candidate_path=candidate_path,
        out_dir=tmp_path / "legacy",
        now="2026-12-18T00:00:00Z",
    )
    assert record["candidates_match"] is True
    assert record["fixture_unchanged"] is True
    assert record["candidate_sha256"] == _sha(candidate_path)
    legacy_manifest = json.loads(
        (tmp_path / "legacy" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    assert legacy_manifest["schema_version"] == 1
    assert legacy_manifest["manifest_kind"] == "EditManifestV1"
    assert _sha(FIXTURE / "vuln.elf") == record["original_sha256"]


def test_adapter_fails_closed_on_contract_or_candidate_mismatch(tmp_path: Path) -> None:
    manifest_path, candidate_path, v2_manifest = _make_v2(tmp_path)
    plan_path = tmp_path / "live-plan.json"
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    bad_plan = dict(plan)
    bad_plan["contract_sha256"] = "0" * 64
    with pytest.raises(AdapterError, match="contract_sha256"):
        build_legacy_plan(
            live_plan=bad_plan,
            v2_manifest=v2_manifest,
            contract_sha256=_sha(FIXTURE / "contract.json"),
            fixture_id="stack-overflow-01",
        )
    candidate_path.write_bytes(candidate_path.read_bytes() + b"tampered")
    with pytest.raises(AdapterError, match="candidate sha256 does not match"):
        convert_and_apply(
            fixture_dir=FIXTURE,
            live_plan_path=plan_path,
            v2_manifest_path=manifest_path,
            v2_candidate_path=candidate_path,
            out_dir=tmp_path / "legacy-bad",
        )


def test_adapter_rejects_unknown_manifest_version(tmp_path: Path) -> None:
    manifest_path, candidate_path, v2_manifest = _make_v2(tmp_path)
    plan_path = tmp_path / "live-plan.json"
    bad_manifest = dict(v2_manifest)
    bad_manifest["schema_version"] = 99
    bad_path = tmp_path / "bad-manifest.json"
    bad_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
    with pytest.raises(AdapterError, match="schema_version"):
        convert_and_apply(
            fixture_dir=FIXTURE,
            live_plan_path=plan_path,
            v2_manifest_path=bad_path,
            v2_candidate_path=candidate_path,
            out_dir=tmp_path / "legacy-bad-version",
        )
