"""Fail-closed legacy acceptance entry tests (module:infra, 2026-12-24)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts import accept_local, demo_multiclass, evaluate_suite, formal_verify

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DOC = ROOT / "docs" / "acceptance" / "legacy-acceptance-entry-audit-2026-12-24.md"
README = ROOT / "README.md"
CLOUD_WORKFLOW = ROOT / ".github" / "workflows" / "cloud-acceptance.yml"
GUEST_WORKFLOW = ROOT / ".github" / "workflows" / "guest-evidence.yml"
EXPECTED_WORKFLOW_HASHES = {
    "cloud-acceptance.yml": "ea8bf1b8b757ba61dc894a90822a4774ed49de0423f497a15dd57ceaab1225b7",
    "guest-evidence.yml": "e5917a778227024b8c6d7a55c38764c6f7005a53d3762797ef5e5a2654d20a75",
}
FIXTURE = "heap-overflow-01"
CLEAN_REPO = {"commit": "a" * 40, "branch": "test", "dirty": False}


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _set_clean_repo(replay: accept_local.Replay) -> None:
    replay.environment["repo"] = dict(CLEAN_REPO)


def _pass_kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "selected": [FIXTURE],
        "unsupported_fixtures": [],
        "evidence_errors": [],
        "evidence_complete": True,
        "matrix_complete": True,
        "hashes_valid": True,
        "failures": [],
        "skips": [],
        "skip_guest": False,
        "dirty": False,
        "guest_status": "ok",
        "guest_expected": True,
        "guest_fixtures_verified": True,
    }
    base.update(overrides)
    return base


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, "PASS"),
        ({"skip_guest": True, "guest_expected": False, "guest_status": "not_run"}, "INCOMPLETE"),
        ({"dirty": True}, "INCOMPLETE"),
        ({"skips": [{"step": "offline", "message": "skipped"}]}, "INCOMPLETE"),
        ({"failures": [{"step": "guest", "message": "failed"}]}, "FAIL"),
        ({"guest_status": "failed"}, "FAIL"),
        ({"guest_fixtures_verified": False}, "FAIL"),
        ({"guest_expected": False, "guest_status": "not_run"}, "NOT_RUN"),
        ({"selected": []}, "UNSUPPORTED"),
        ({"unsupported_fixtures": ["juliet-cwe190-overflow-01"]}, "UNSUPPORTED"),
        ({"evidence_errors": ["missing verdict"]}, "INVALID_EVIDENCE"),
        ({"evidence_complete": False}, "INVALID_EVIDENCE"),
        ({"matrix_complete": False}, "INVALID_EVIDENCE"),
        ({"hashes_valid": False}, "INVALID_EVIDENCE"),
        # Precedence: invalid evidence beats dirty/guest failure; unsupported beats
        # incomplete selection; failure beats dirty.
        ({"evidence_complete": False, "dirty": True}, "INVALID_EVIDENCE"),
        ({"unsupported_fixtures": ["bad"], "dirty": True}, "UNSUPPORTED"),
        ({"failures": ["x"], "dirty": True}, "FAIL"),
    ],
)
def test_result_status_decision_table(overrides: dict[str, Any], expected: str) -> None:
    status = accept_local.decide_result_status(**_pass_kwargs(**overrides))
    assert status == expected
    assert status in accept_local.RESULT_STATUSES
    assert accept_local.result_exit_code(status) == accept_local.EXIT_CODES[status]
    assert (status == "PASS") == (accept_local.result_exit_code(status) == 0)


def _skip_guest_stub(self: accept_local.Replay) -> None:
    _set_clean_repo(self)
    self.guest = {"status": "not_run", "reason": "--skip-guest"}
    self.skip("guest", "guest execution skipped by --skip-guest")


def test_skip_guest_is_incomplete_exit3_without_pass(monkeypatch, tmp_path, capsys) -> None:
    monkeypatch.setattr(accept_local.Replay, "execute", _skip_guest_stub)
    out = tmp_path / "skip-guest"
    rc = accept_local.main(["--skip-guest", "--out-dir", str(out)])
    captured = capsys.readouterr()
    assert rc == 3
    assert "INCOMPLETE" in captured.out
    assert "PASS" not in captured.out
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["schema_version"] == 2
    assert summary["result_status"] == "INCOMPLETE"
    assert summary["exit_code"] == 3
    assert summary["legacy_only"] is True
    assert summary["gate_eligible"] is False
    assert summary["status"] != "pass"
    assert summary["run_id"] == summary["mode"]["run_id"]
    assert summary["environment"]["repo"]["dirty"] is False
    assert summary["evidence_summary"]["guest_expected"] is False
    md = (out / "summary.md").read_text(encoding="utf-8")
    assert "INCOMPLETE" in md
    assert "gate_eligible=false" in md


def test_default_out_dir_is_unique_untracked_under_artifacts() -> None:
    assert accept_local.DEFAULT_OUT_DIR == ROOT / "artifacts" / "acceptance" / "legacy-local"
    parser = accept_local._build_parser()
    args_a = parser.parse_args(["--skip-guest"])
    args_b = parser.parse_args(["--skip-guest"])
    replay_a = accept_local.Replay(args_a)
    replay_b = accept_local.Replay(args_b)
    assert replay_a.run_id != replay_b.run_id
    assert replay_a.out_dir.parent == accept_local.DEFAULT_OUT_DIR
    assert replay_a.out_dir.name == replay_a.run_id
    assert replay_b.out_dir.parent == accept_local.DEFAULT_OUT_DIR
    assert replay_b.out_dir.name == replay_b.run_id
    assert replay_a.out_dir != replay_b.out_dir
    assert not replay_a.out_dir.exists()
    assert not replay_b.out_dir.exists()
    assert (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines().count("artifacts/") == 1


def test_reject_existing_nonempty_out_dir_without_overwrite(tmp_path, capsys) -> None:
    out = tmp_path / "nonempty"
    out.mkdir()
    old = out / "old-evidence.txt"
    old.write_text("do not overwrite", encoding="utf-8")
    rc = accept_local.main(["--skip-guest", "--out-dir", str(out)])
    err = capsys.readouterr().err
    assert rc == 2
    assert "refusing to overwrite" in err
    assert old.read_text(encoding="utf-8") == "do not overwrite"
    assert not (out / "summary.json").exists()
    assert sorted(path.name for path in out.iterdir()) == ["old-evidence.txt"]


def test_reject_repo_root_and_historical_evidence_out_dirs(tmp_path, monkeypatch, capsys) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("no run may start for a rejected out-dir")

    monkeypatch.setattr(accept_local.Replay, "execute", forbidden)
    for target, expected_message in (
        (ROOT, "repository root"),
        (ROOT / "docs" / "plan" / "evidence" / "new-local-run", "historical evidence"),
        (ROOT / "docs" / "evidence" / "new-local-run", "historical evidence"),
    ):
        rc = accept_local.main(["--skip-guest", "--out-dir", str(target)])
        assert rc == 2
        assert expected_message in capsys.readouterr().err
    assert not (ROOT / "docs" / "plan" / "evidence" / "new-local-run").exists()
    assert not (ROOT / "docs" / "evidence" / "new-local-run").exists()
    assert not (tmp_path / "unused").exists()


def test_reproduction_records_actual_args_not_always_all(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(accept_local.Replay, "execute", _skip_guest_stub)
    out = tmp_path / "actual-args"
    argv = ["--fixtures", FIXTURE, "--skip-guest", "--out-dir", str(out), "--quiet"]
    rc = accept_local.main(argv)
    assert rc == 3
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["mode"]["argv"] == argv
    assert summary["mode"]["selected_fixtures"] == [FIXTURE]
    assert summary["mode"]["fixtures"] == [FIXTURE]
    assert summary["mode"]["out_dir"] == str(out.resolve())
    assert summary["mode"]["out_dir_source"] == "explicit"
    reproduction = summary["reproduction"]
    assert reproduction["argv"] == argv
    assert reproduction["selected_fixtures"] == [FIXTURE]
    assert "--fixtures heap-overflow-01" in reproduction["command"]
    assert "--skip-guest" in reproduction["command"]
    assert "--all" not in reproduction["command"]
    assert "--all" not in reproduction["skip_guest_command"]
    assert "--fixtures heap-overflow-01" in reproduction["skip_guest_command"]


def test_dirty_worktree_is_never_pass(monkeypatch, tmp_path, capsys) -> None:
    def dirty_execute(self: accept_local.Replay) -> None:
        self.environment["repo"] = {**CLEAN_REPO, "dirty": True, "dirty_files": [" M README.md"]}
        self.guest = {"status": "not_run", "reason": "stub"}

    monkeypatch.setattr(accept_local.Replay, "execute", dirty_execute)
    out = tmp_path / "dirty"
    rc = accept_local.main(["--fixtures", "stack-overflow-01", "--out-dir", str(out)])
    captured = capsys.readouterr()
    assert rc == 3
    assert "PASS" not in captured.out
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["result_status"] == "INCOMPLETE"
    assert summary["exit_code"] == 3
    assert summary["environment"]["repo"]["dirty"] is True
    assert any("working tree was dirty" in item for item in summary["uncovered"])


def test_guest_failed_or_verdict_not_verified_is_fail_exit1(monkeypatch, tmp_path, capsys) -> None:
    def failed_execute(self: accept_local.Replay) -> None:
        _set_clean_repo(self)
        self.guest = {
            "status": "failed",
            "reason": "stub guest failure",
            "fixtures": {
                FIXTURE: {"fixture": FIXTURE, "status": "rejected", "verdict": "rejected"}
            },
        }
        self.failures.append({"step": "guest", "message": "verdict is rejected"})

    monkeypatch.setattr(accept_local.Replay, "execute", failed_execute)
    out = tmp_path / "guest-failed"
    rc = accept_local.main(["--fixtures", FIXTURE, "--out-dir", str(out)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "PASS" not in captured.out
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["result_status"] == "FAIL"
    assert summary["exit_code"] == 1
    assert summary["evidence_summary"]["guest_all_fixtures_verified"] is False


def test_invalid_evidence_is_nonzero_and_not_pass(monkeypatch, tmp_path, capsys) -> None:
    def missing_evidence_execute(self: accept_local.Replay) -> None:
        _set_clean_repo(self)
        self.guest = {
            "status": "ok",
            "fixtures": {
                FIXTURE: {
                    "fixture": FIXTURE,
                    "status": "verified",
                    "verdict": accept_local.VERIFIED,
                }
            },
        }

    monkeypatch.setattr(accept_local.Replay, "execute", missing_evidence_execute)
    out = tmp_path / "invalid-evidence"
    rc = accept_local.main(["--fixtures", FIXTURE, "--out-dir", str(out), "--quiet"])
    captured = capsys.readouterr()
    assert rc == 5
    assert "PASS" not in captured.out
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["result_status"] == "INVALID_EVIDENCE"
    assert summary["exit_code"] == 5
    assert summary["evidence_summary"]["evidence_complete"] is False
    assert summary["evidence_summary"]["missing_evidence"]


def test_corrupt_registry_is_invalid_evidence(monkeypatch, tmp_path, capsys) -> None:
    bad_registry = tmp_path / "registry.json"
    bad_registry.write_text("{not-json", encoding="utf-8")
    monkeypatch.setattr(accept_local, "REGISTRY_PATH", bad_registry)

    def clean_env(self: accept_local.Replay) -> None:
        _set_clean_repo(self)

    def forbidden_execute(self: accept_local.Replay) -> None:
        raise AssertionError("execute must not run with a corrupt registry")

    monkeypatch.setattr(accept_local.Replay, "collect_environment", clean_env)
    monkeypatch.setattr(accept_local.Replay, "execute", forbidden_execute)
    out = tmp_path / "corrupt-registry"
    rc = accept_local.main(["--out-dir", str(out), "--quiet"])
    assert rc == 5
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["result_status"] == "INVALID_EVIDENCE"
    assert summary["evidence_summary"]["evidence_errors"]
    assert "PASS" not in capsys.readouterr().out


@pytest.mark.parametrize("bad_fixture", ["juliet-cwe190-overflow-01", "no-such-fixture"])
def test_unsupported_fixture_selection_is_unsupported_nonzero(
    monkeypatch, tmp_path, capsys, bad_fixture: str
) -> None:
    def clean_env(self: accept_local.Replay) -> None:
        _set_clean_repo(self)

    def forbidden_execute(self: accept_local.Replay) -> None:
        raise AssertionError("execute must not run for an unsupported fixture selection")

    monkeypatch.setattr(accept_local.Replay, "collect_environment", clean_env)
    monkeypatch.setattr(accept_local.Replay, "execute", forbidden_execute)
    out = tmp_path / "unsupported"
    rc = accept_local.main(["--fixtures", bad_fixture, "--out-dir", str(out)])
    captured = capsys.readouterr()
    assert rc == 4
    assert "PASS" not in captured.out
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["result_status"] == "UNSUPPORTED"
    assert summary["exit_code"] == 4
    assert summary["mode"]["unsupported_fixtures"] == [bad_fixture]
    assert summary["evidence_summary"]["evidence_complete"] is True


def _pass_execute(self: accept_local.Replay) -> None:
    _set_clean_repo(self)
    evidence_dir = self.out_dir / FIXTURE
    evidence_dir.mkdir(parents=True, exist_ok=True)
    original_bytes = (json.dumps({"cases": []}) + "\n").encode("utf-8")
    candidate_bytes = (json.dumps({"cases": []}) + "\n").encode("utf-8")
    (evidence_dir / "original.json").write_bytes(original_bytes)
    (evidence_dir / "candidate.json").write_bytes(candidate_bytes)
    candidate_sha = "c" * 64
    verdict_doc = {
        "verdict": accept_local.VERIFIED,
        "candidate_sha256": candidate_sha,
        "criteria": [{"id": "V0-identity", "status": "pass"}],
    }
    (evidence_dir / "verdict.json").write_text(
        json.dumps(verdict_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    verdict_sha = accept_local._verdict_sha(verdict_doc)
    assert verdict_sha is not None
    info = {
        "fixture": FIXTURE,
        "status": "verified",
        "verdict": accept_local.VERIFIED,
        "verdict_sha256": verdict_sha,
        "candidate_sha256": candidate_sha,
        "observation_original_sha256": hashlib.sha256(original_bytes).hexdigest(),
        "observation_candidate_sha256": hashlib.sha256(candidate_bytes).hexdigest(),
    }
    self.guest = {"status": "ok", "fixtures": {FIXTURE: info}}
    self.matrix.append(
        self._matrix_row(FIXTURE, FIXTURE, verdict_doc, verdict_sha, "local-lima-guest", False)
    )


def test_pass_requires_verified_clean_complete_evidence(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(accept_local.Replay, "execute", _pass_execute)
    out = tmp_path / "pass-run"
    rc = accept_local.main(["--fixtures", FIXTURE, "--out-dir", str(out), "--quiet"])
    assert rc == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["schema_version"] == 2
    assert summary["result_status"] == "PASS"
    assert summary["exit_code"] == 0
    assert summary["legacy_only"] is True
    assert summary["gate_eligible"] is False
    evidence = summary["evidence_summary"]
    assert evidence["evidence_complete"] is True
    assert evidence["matrix_complete"] is True
    assert evidence["all_hashes_valid"] is True
    assert evidence["guest_all_fixtures_verified"] is True
    assert evidence["hashes_checked"] >= 4
    assert evidence["hashes_valid"] == evidence["hashes_checked"]
    assert evidence["required_files"]
    assert all(artifact["sha256"] in json.dumps(summary) for artifact in summary["artifacts"])


def test_demo_summary_declares_legacy_non_gate_metadata(monkeypatch, tmp_path) -> None:
    def fake_run_fixture(fixture_id, entry, out, observation=None):
        return {
            "fixture_id": fixture_id,
            "defect_class": "null-pointer-dereference",
            "verdict": "unverified",
            "primitive": "null_guard",
            "criteria": {"V0-identity": "pass", "V2-valid-behaviour": "not_run"},
        }

    monkeypatch.setattr(demo_multiclass, "run_fixture", fake_run_fixture)
    out = tmp_path / "demo"
    rc = demo_multiclass.main(["--fixtures", "null-deref-01", "--out", str(out)])
    assert rc == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    assert summary["legacy_demo"] is True
    assert summary["acceptance_gate"] is False
    assert summary["model_output"] is False
    assert summary["verification_scope"] == "legacy_template_only"
    assert summary["failures"] == []
    assert summary["rows"][0]["verdict"] == "unverified"
    assert "Deterministic template plans, not model output" in summary["note"]


def test_evaluate_suite_skips_analysis_only_and_is_non_gate(tmp_path) -> None:
    rc = evaluate_suite.main(["--out", str(tmp_path)])
    assert rc == 0
    snapshot = json.loads(
        (tmp_path / "suite-2026-12-12.json").read_text(encoding="utf-8")
    )
    fixtures = {row["fixture_id"] for row in snapshot["fixtures"]}
    assert len(fixtures) == 7
    assert "juliet-cwe190-overflow-01" not in fixtures
    assert "juliet-cwe369-divide-01" not in fixtures
    assert set(snapshot["skipped_fixtures"]) == {
        "juliet-cwe190-overflow-01",
        "juliet-cwe369-divide-01",
    }
    summary = (tmp_path / "suite-2026-12-12.md").read_text(encoding="utf-8")
    assert "NOT general acceptance and NOT a Gate" in summary
    assert "juliet-cwe190-overflow-01" in summary


def test_formal_verify_summary_is_legacy_guard_level_not_gate(tmp_path) -> None:
    rc = formal_verify.main(["--out", str(tmp_path)])
    assert rc == 0
    certificates = json.loads((tmp_path / "certificates.json").read_text(encoding="utf-8"))
    assert len(certificates) == 7
    assert all(cert["status"] == "proved" for cert in certificates)
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    for token in (
        "legacy guard-level certificates only",
        "NOT general acceptance",
        "NOT a Gate",
        "no dynamic behaviour proof",
        "Exit 0 only means",
        "7/7 certificates proved.",
        "juliet-cwe190-overflow-01",
        "juliet-cwe369-divide-01",
    ):
        assert token in summary, token


def test_formal_verify_exit_nonzero_when_certificate_not_proved(
    monkeypatch, tmp_path
) -> None:
    def fake_certificate(fixture_id: str, entry: dict) -> dict:
        return {
            "fixture_id": fixture_id,
            "defect_class": entry.get("defect_class"),
            "method": "bounded_smt",
            "status": "failed",
            "certificate_sha256": "0" * 64,
        }

    monkeypatch.setattr(formal_verify, "_certificate", fake_certificate)
    rc = formal_verify.main(["--out", str(tmp_path)])
    assert rc == 1
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "0/7 certificates proved." in summary
    assert "NOT a Gate" in summary


def test_audit_doc_and_workflows_static_checks() -> None:
    assert CLOUD_WORKFLOW.is_file() and GUEST_WORKFLOW.is_file()
    assert _sha(CLOUD_WORKFLOW) == EXPECTED_WORKFLOW_HASHES["cloud-acceptance.yml"]
    assert _sha(GUEST_WORKFLOW) == EXPECTED_WORKFLOW_HASHES["guest-evidence.yml"]
    guest_text = GUEST_WORKFLOW.read_text(encoding="utf-8")
    assert "|| true" in guest_text
    cloud_text = CLOUD_WORKFLOW.read_text(encoding="utf-8")
    assert "tests/cloud" in cloud_text

    doc = AUDIT_DOC.read_text(encoding="utf-8")
    for token in (
        "scripts/accept_local.py",
        "scripts/demo_multiclass.py",
        "scripts/formal_verify.py",
        ".github/workflows/cloud-acceptance.yml",
        ".github/workflows/guest-evidence.yml",
        "scripts/ws2d_acceptance.py",
        "scripts/localise_demo.py",
        "scripts/run_benchmark.py",
        "scripts/case_verdict.py",
        "scripts/evaluate_suite.py",
        "scripts/evidence_release.py",
        "|| true",
        "Owner/M1",
        "legacy_only",
        "gate_eligible",
        "--skip-guest",
        "docs/plan/evidence/local-2026-12-12",
        "--all",
        "no workflow files changed",
        "NOT general acceptance",
        "#454",
        "NOT_RUN",
        "remediation proposal",
    ):
        assert token in doc, token

    readme = README.read_text(encoding="utf-8")
    for token in (
        "accept_local.py",
        "not a gate",
        "artifacts/acceptance/legacy-local",
        "INCOMPLETE",
        "exit 3",
        "guest-evidence.yml",
        "|| true",
        "Owner/M1",
        "demo_multiclass.py",
        "formal_verify.py",
        "#454",
        "NOT_RUN",
        "legacy_template_only",
    ):
        assert token in readme, token
