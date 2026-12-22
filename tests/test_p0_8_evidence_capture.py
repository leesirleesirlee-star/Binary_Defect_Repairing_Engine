"""Tests for P0-8 evidence capture provenance (module:infra)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from scripts.p0_8_clean_main_acceptance import main
from scripts.p0_8_evidence_capture import CaptureError, build_manifest
from tests.test_p0_8_clean_main_acceptance import _args, _junit, _make_repo


def _snapshot(tmp_path: Path, repo: Path, head: str, junit_dir: Path, **overrides) -> Path:
    snap = tmp_path / "capture"
    (snap / "files" / "junit").mkdir(parents=True)
    files = []
    for path in sorted(junit_dir.glob("*.xml")):
        rel = "files/junit/" + path.name
        shutil.copy2(path, snap / rel)
        files.append({"artifact_id": 1, "path": rel})
    artifacts = [
        {
            "id": 1,
            "name": "test-results",
            "size_in_bytes": 123,
            "digest": "sha256:" + "0" * 64,
            "archive_download_url": "https://example.invalid/artifacts/1",
        }
    ]
    workflow = {
        "repository": "leesirleesirlee-star/Binary_Defect_Repairing_Engine",
        "run_id": 12345,
        "run_attempt": 1,
        "run_url": "https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/actions/runs/12345",
        "workflow_name": "ci",
        "event": "push",
        "ref": "refs/heads/main",
        "head_sha": head,
        "status": "completed",
        "conclusion": "success",
    }
    workflow.update(overrides.get("workflow", {}))
    jobs = [
        {
            "id": 101,
            "name": "test",
            "status": "completed",
            "conclusion": "success",
            "html_url": "https://example.invalid/job/101",
        },
        {
            "id": 102,
            "name": "modules",
            "status": "completed",
            "conclusion": "success",
            "html_url": "https://example.invalid/job/102",
        },
    ]
    jobs = overrides.get("jobs", jobs)
    (snap / "workflow_run.json").write_text(json.dumps(workflow), encoding="utf-8")
    (snap / "jobs.json").write_text(json.dumps({"jobs": jobs}), encoding="utf-8")
    (snap / "artifacts.json").write_text(json.dumps({"artifacts": artifacts}), encoding="utf-8")
    files_doc = overrides.get("files", files)
    (snap / "files.json").write_text(json.dumps(files_doc), encoding="utf-8")
    build_manifest(snap)
    return snap


def _run_capture(repo, base, head, junit_dir, snap, capsys):
    code = main(
        _args(
            repo,
            base,
            head,
            junit_dir,
            capture_manifest=str(snap / "capture-manifest.json"),
            capture_root=str(snap),
        )
    )
    payload = json.loads(capsys.readouterr().out)
    return code, payload


def test_verified_capture_provenance_and_frozen_never_upgraded(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    rows = [
        (f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)
    ]
    junit_dir = _junit(tmp_path, rows)
    snap = _snapshot(tmp_path, repo, head, junit_dir)
    code, report = _run_capture(repo, base, head, junit_dir, snap, capsys)
    assert code == 0
    assert report["schema_version"] == "p0-8-clean-main-acceptance-v2"
    prov = report["provenance"]
    assert prov["state"] == "verified_capture_manifest"
    assert prov["official_observed"] is True
    assert prov["workflow"]["head_sha"] == head
    assert prov["workflow"]["run_id"] == 12345
    assert prov["required_jobs"]["test"]["conclusion"] == "success"
    assert len(prov["capture_manifest_sha256"]) == 64
    assert prov["errors"] == []
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    assert report["frozen_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}


def test_missing_capture_is_untrusted_not_official(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    rows = [
        (f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)
    ]
    junit_dir = _junit(tmp_path, rows)
    code = main(_args(repo, base, head, junit_dir))
    report = json.loads(capsys.readouterr().out)
    assert code == 0
    assert report["provenance"]["state"] == "untrusted_observed_input"
    assert report["provenance"]["official_observed"] is False
    assert report["provenance"]["errors"] == ["capture_manifest_missing"]
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"


def test_bad_capture_is_rejected_untrusted(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    rows = [
        (f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)
    ]
    junit_dir = _junit(tmp_path, rows)
    cases = [
        ({"workflow": {"event": "pull_request"}}, "workflow_event_not_push"),
        ({"workflow": {"ref": "refs/heads/feature"}}, "workflow_ref_not_main"),
        ({"workflow": {"head_sha": "1" * 40}}, "candidate_head_mismatch"),
        ({"workflow": {"conclusion": "failure"}}, "workflow_not_successful"),
        (
            {
                "jobs": [
                    {
                        "id": 101,
                        "name": "test",
                        "status": "completed",
                        "conclusion": "failure",
                        "html_url": "https://example.invalid/job/101",
                    }
                ]
            },
            "required_job_missing:modules",
        ),
    ]
    for idx, (overrides, expected) in enumerate(cases):
        case_dir = tmp_path / f"case{idx}"
        case_dir.mkdir()
        snap = _snapshot(case_dir, repo, head, junit_dir, **overrides)
        code, report = _run_capture(repo, base, head, junit_dir, snap, capsys)
        assert code == 3, expected
        assert report["provenance"]["state"] == "untrusted_observed_input"
        assert report["provenance"]["official_observed"] is False
        assert any(expected in err for err in report["provenance"]["errors"]), report["provenance"][
            "errors"
        ]
        assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"


def test_file_hash_manifest_tamper_and_extra_file_rejected(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    rows = [
        (f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)
    ]
    junit_dir = _junit(tmp_path, rows)
    # file tamper after capture
    snap = _snapshot(tmp_path, repo, head, junit_dir)
    target = next((snap / "files" / "junit").glob("*.xml"))
    target.write_text(target.read_text() + "\n<!-- tampered -->", encoding="utf-8")
    code, report = _run_capture(repo, base, head, junit_dir, snap, capsys)
    assert code == 3
    assert any("sha256" in e for e in report["provenance"]["errors"])
    # manifest tamper
    snap2 = _snapshot(tmp_path / "m", repo, head, junit_dir)
    manifest = json.loads((snap2 / "capture-manifest.json").read_text())
    manifest["repository"] = "attacker/repo"
    (snap2 / "capture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    code, report = _run_capture(repo, base, head, junit_dir, snap2, capsys)
    assert code == 3
    assert any("manifest" in e for e in report["provenance"]["errors"])
    # extra unlisted file in files/
    snap3 = _snapshot(tmp_path / "x", repo, head, junit_dir)
    (snap3 / "files" / "extra.txt").write_text("extra", encoding="utf-8")
    code, report = _run_capture(repo, base, head, junit_dir, snap3, capsys)
    assert code == 3
    assert any("extra_file_in_bundle" in e for e in report["provenance"]["errors"])


def test_builder_validation_and_determinism(tmp_path):
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(
        tmp_path,
        [(f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)],
    )
    snap = _snapshot(tmp_path, repo, head, junit_dir)
    first = json.loads((snap / "capture-manifest.json").read_text())
    assert first["schema_version"] == "p0-8-evidence-capture-v1"
    # missing artifact reference / traversal / candidate mismatch
    case = tmp_path / "bad"
    (case / "files").mkdir(parents=True)
    (case / "files" / "a.txt").write_text("a", encoding="utf-8")
    wf = {
        "repository": "leesirleesirlee-star/Binary_Defect_Repairing_Engine",
        "run_id": 1,
        "run_attempt": 1,
        "run_url": "https://example.invalid/run/1",
        "workflow_name": "ci",
        "event": "push",
        "ref": "refs/heads/main",
        "head_sha": head,
        "status": "completed",
        "conclusion": "success",
    }
    (case / "workflow_run.json").write_text(json.dumps(wf), encoding="utf-8")
    (case / "jobs.json").write_text(
        json.dumps(
            {
                "jobs": [
                    {
                        "id": 1,
                        "name": "test",
                        "status": "completed",
                        "conclusion": "success",
                        "html_url": "https://example.invalid/j/1",
                    },
                    {
                        "id": 2,
                        "name": "modules",
                        "status": "completed",
                        "conclusion": "success",
                        "html_url": "https://example.invalid/j/2",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    (case / "artifacts.json").write_text(
        json.dumps(
            {
                "artifacts": [
                    {
                        "id": 1,
                        "name": "a",
                        "size_in_bytes": 1,
                        "digest": "sha256:" + "0" * 64,
                        "archive_download_url": "https://example.invalid/a/1",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (case / "files.json").write_text(
        json.dumps([{"artifact_id": 1, "path": "files/a.txt"}]), encoding="utf-8"
    )
    with pytest.raises(CaptureError):
        build_manifest(case, candidate_head="0" * 40)
    (case / "files.json").write_text(
        json.dumps([{"artifact_id": 1, "path": "../a.txt"}]), encoding="utf-8"
    )
    with pytest.raises(CaptureError):
        build_manifest(case)
