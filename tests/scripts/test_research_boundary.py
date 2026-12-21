"""P0-09-3 tests: research/evidence script execution boundary guards."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scripts.research_boundary import (
    ResearchBoundaryError,
    ensure_research_output_path,
    research_marker,
)

ROOT = Path(__file__).resolve().parents[2]


def test_research_marker_is_explicitly_non_formal() -> None:
    marker = research_marker()
    assert marker == {
        "artifact_use": "research_only",
        "research_only": True,
        "formal_verified": False,
        "release_authorized": False,
    }


def test_formal_output_roots_are_rejected(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    for relative in (
        "var/artifacts/tsk_0123456789abcdef",
        "var/tasks/tsk_0123456789abcdef.json",
        "var/events/tsk_0123456789abcdef.jsonl",
        "var/outcomes/outcome.json",
    ):
        with pytest.raises(ResearchBoundaryError) as error:
            ensure_research_output_path(root, root / relative)
        assert error.value.code == "research_output_inside_formal_root"
    # Symlink into formal artifacts must also be rejected.
    (root / "var" / "artifacts").mkdir(parents=True)
    link = root / "var" / "research-link"
    link.symlink_to(root / "var" / "artifacts")
    with pytest.raises(ResearchBoundaryError):
        ensure_research_output_path(root, link / "tsk_0123456789abcdef")
    # Research directories and external temp output remain allowed.
    allowed = root / "var" / "run-auto" / "case-1"
    assert ensure_research_output_path(root, allowed) == allowed.resolve()
    outside = tmp_path / "outside"
    assert ensure_research_output_path(root, outside) == outside.resolve()


def test_live_evidence_refuses_formal_output_root(tmp_path: Path, capsys) -> None:
    from scripts import live_evidence

    root = Path(__file__).resolve().parents[2]
    out = root / "var" / "artifacts" / "tsk_0123456789abcdef"
    fixture = tmp_path / "fixture"
    fixture.mkdir()
    plan = tmp_path / "plan.json"
    finding = tmp_path / "finding.json"
    plan.write_text("{}")
    finding.write_text("{}")
    rc = live_evidence.main(
        [
            "--fixture",
            str(fixture),
            "--plan",
            str(plan),
            "--finding",
            str(finding),
            "--out",
            str(out),
        ]
    )
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["error"] == "research_output_inside_formal_root"
    assert not out.exists()


def test_run_auto_refuses_formal_output_root(capsys) -> None:
    from scripts import run_auto

    root = Path(__file__).resolve().parents[2]
    out = root / "var" / "artifacts" / "tsk_0123456789abcdef"
    rc = run_auto.main(
        [
            "--fixture",
            "fixtures/stack-overflow-01",
            "--crash-context",
            "does-not-exist.json",
            "--out",
            str(out),
        ]
    )
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["error"] == "research_output_inside_formal_root"
    assert not (out / "auto-report.json").exists()


def test_evolve_refuses_formal_output_root(capsys) -> None:
    from scripts import evolve_corpus_run

    root = Path(__file__).resolve().parents[2]
    formal = root / "var" / "artifacts" / "tsk_0123456789abcdef"
    rc = evolve_corpus_run.main(["--out", str(formal)])
    assert rc == 2
    assert json.loads(capsys.readouterr().out)["error"] == "research_output_inside_formal_root"
    assert not (formal / "ledger.json").exists()


def test_formal_consumers_do_not_reference_research_outputs() -> None:
    formal_sources = [
        ROOT / "app" / "workspaces.py",
        ROOT / "pipeline" / "jobs" / "__main__.py",
        ROOT / "pipeline" / "verify" / "two_proof_gate.py",
    ]
    forbidden_tokens = (
        "var/run-auto",
        "auto-report.json",
        "apply-summary.json",
        "var/corpus-run",
        "research_only",
        "artifact_use",
    )
    for path in formal_sources:
        text = path.read_text(encoding="utf-8")
        for token in forbidden_tokens:
            assert token not in text, (path, token)
    for schema_name in (
        "RepairJobOutcomeV2.schema.json",
        "RepairVerificationEvidenceBundleV1.schema.json",
        "RepairReleaseEnvelopeV1.schema.json",
    ):
        schema = json.loads((ROOT / "schemas" / schema_name).read_text(encoding="utf-8"))
        properties = set((schema.get("properties") or {}).keys())
        forbidden = {
            "research_only",
            "artifact_use",
            "formal_verified",
            "release_authorized",
        }
        assert not (properties & forbidden)
        if schema.get("additionalProperties") is not None:
            assert schema["additionalProperties"] is False


def test_research_boundary_module_has_no_pipeline_imports() -> None:
    text = (ROOT / "scripts" / "research_boundary.py").read_text(encoding="utf-8")
    assert "pipeline." not in text
    assert "import pipeline" not in text
