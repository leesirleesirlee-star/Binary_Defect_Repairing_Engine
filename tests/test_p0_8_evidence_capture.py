"""Tests for P0-8 evidence capture provenance v2 (offline local vs GitHub API)."""

from __future__ import annotations

import io
import json
import shutil
import stat
import zipfile
from pathlib import Path

import pytest

from scripts.p0_8_capture_models import (
    CAPTURE_SCHEMA,
    EXPECTED_API_BASE,
    EXPECTED_REPOSITORY,
    CaptureError,
    sha256_bytes,
)
from scripts.p0_8_clean_main_acceptance import main
from scripts.p0_8_evidence_capture import build_manifest, validate_capture_bundle
from scripts.p0_8_github_capture import capture_run
from tests.test_p0_8_clean_main_acceptance import _args, _junit, _make_repo

CURRENT_MAIN_SHA = "dd6bc071ea53e41655a2b101689dbd044362df0a"
CURRENT_MAIN_PUSH_RUN_ID = 51604096640
REPO_ROOT = Path(__file__).resolve().parents[1]


def _nodes():
    return [
        (f"tests/sample/test_p0_8_fixture.py::test_case_{i:02d}", "passed") for i in range(1, 37)
    ]


def _jb(doc) -> bytes:
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def _make_zip(entries: dict[str, bytes], symlink_name: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink_name:
            info = zipfile.ZipInfo(symlink_name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "target")
    return buf.getvalue()


class FakeGitHub:
    def __init__(self, head: str, zip_data: bytes | None = None, run_id: int = 777):
        self.head = head
        self.run_id = run_id
        self.zip_data = (
            zip_data if zip_data is not None else _make_zip({"junit/run.xml": b"<testsuite/>"})
        )
        self.requests: list[str] = []
        self.repo = {"id": 555, "full_name": EXPECTED_REPOSITORY}
        self.run = {
            "id": run_id,
            "run_attempt": 1,
            "workflow_id": 42,
            "event": "push",
            "head_branch": "main",
            "head_sha": head,
            "status": "completed",
            "conclusion": "success",
            "html_url": (
                "https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/"
                f"actions/runs/{run_id}"
            ),
            "repository": {"id": 555, "full_name": EXPECTED_REPOSITORY},
        }
        self.jobs = [
            {
                "id": 101,
                "name": "test",
                "run_id": self.run_id,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
                "html_url": "https://example.invalid/job/101",
            },
            {
                "id": 102,
                "name": "modules",
                "run_id": self.run_id,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
                "html_url": "https://example.invalid/job/102",
            },
        ]
        self.artifacts = [
            {
                "id": 201,
                "name": "test-results",
                "size_in_bytes": len(self.zip_data),
                "digest": "sha256:" + sha256_bytes(self.zip_data),
                "expired": False,
                "archive_download_url": EXPECTED_API_BASE
                + "/repos/"
                + EXPECTED_REPOSITORY
                + "/actions/artifacts/201/zip",
                "workflow_run": {
                    "id": self.run_id,
                    "head_sha": head,
                    "head_branch": "main",
                },
            }
        ]
        self.main_ref = {"object": {"sha": head}}
        self.jobs_pages = None
        self.jobs_total = None
        self.raw_override: dict[str, bytes] = {}

    def get_bytes(self, path: str, accept: str = "application/vnd.github+json") -> bytes:
        del accept
        self.requests.append(path)
        if path in self.raw_override:
            return self.raw_override[path]
        repo = "/repos/" + EXPECTED_REPOSITORY
        run_path = f"{repo}/actions/runs/{self.run_id}"
        jobs_path = run_path + "/jobs?per_page=100&page="
        artifacts_path = run_path + "/artifacts?per_page=100&page="
        if path == repo:
            return _jb(self.repo)
        if path == run_path:
            return _jb(self.run)
        if path == jobs_path + "1":
            jobs = self.jobs_pages[0] if self.jobs_pages is not None else self.jobs
            return _jb(
                {
                    "total_count": self.jobs_total if self.jobs_total is not None else len(jobs),
                    "jobs": jobs,
                }
            )
        if path == jobs_path + "2":
            jobs = self.jobs_pages[1] if self.jobs_pages is not None else []
            return _jb(
                {
                    "total_count": self.jobs_total
                    if self.jobs_total is not None
                    else len(self.jobs),
                    "jobs": jobs,
                }
            )
        if path == artifacts_path + "1":
            return _jb({"total_count": len(self.artifacts), "artifacts": self.artifacts})
        if path == artifacts_path + "2":
            return _jb({"total_count": len(self.artifacts), "artifacts": []})
        if path == repo + "/actions/artifacts/201/zip":
            return self.zip_data
        if path == repo + "/git/ref/heads/main":
            return _jb(self.main_ref)
        raise CaptureError("unexpected_path:" + path)


def _capture(tmp_path, head, client=None, **kwargs):
    client = client or FakeGitHub(head)
    out = tmp_path / "capture"
    manifest = capture_run(client, run_id=777, expected_head=head, out_dir=out, **kwargs)
    return out, manifest


def _agg(repo, base, head, junit_dir, snap, capsys):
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
    return code, json.loads(capsys.readouterr().out)


def test_offline_local_builder_is_only_locally_consistent(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, _nodes())
    snap = tmp_path / "offline"
    (snap / "files").mkdir(parents=True)
    shutil.copy2(next(junit_dir.glob("*.xml")), snap / "files" / "run.xml")
    (snap / "workflow_run.json").write_text(
        json.dumps(
            {
                "repository": EXPECTED_REPOSITORY,
                "run_id": 777,
                "event": "push",
                "ref": "refs/heads/main",
                "head_sha": head,
                "status": "completed",
                "conclusion": "success",
            }
        ),
        encoding="utf-8",
    )
    (snap / "jobs.json").write_text(
        json.dumps(
            {
                "jobs": [
                    {"id": 1, "name": "test", "status": "completed", "conclusion": "success"},
                    {"id": 2, "name": "modules", "status": "completed", "conclusion": "success"},
                ]
            }
        ),
        encoding="utf-8",
    )
    (snap / "artifacts.json").write_text(
        json.dumps(
            {
                "artifacts": [
                    {
                        "id": 1,
                        "name": "x",
                        "size_in_bytes": 1,
                        "digest": "sha256:" + "0" * 64,
                        "archive_download_url": "https://example.invalid/artifacts/1",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (snap / "files.json").write_text(
        json.dumps([{"artifact_id": 1, "path": "files/run.xml"}]), encoding="utf-8"
    )
    manifest = build_manifest(snap)
    assert (
        manifest["schema_version"] == CAPTURE_SCHEMA
        and manifest["capture_method"] == "offline_local"
    )
    result = validate_capture_bundle(snap / "capture-manifest.json", snap, head)
    assert (
        result["ok"] is True
        and result["state"] == "locally_consistent"
        and result["official_observed"] is False
    )
    code, report = _agg(repo, base, head, junit_dir, snap, capsys)
    assert code == 3 and report["provenance"]["state"] == "locally_consistent"
    assert (
        report["provenance"]["official_observed"] is False
        and report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    )
    assert report["frozen_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}


def test_api_capture_verified_and_frozen_not_upgraded(tmp_path, capsys):
    repo, base, head = _make_repo(tmp_path)
    junit_dir = _junit(tmp_path, _nodes())
    snap, manifest = _capture(tmp_path, head, token="SECRET-TOKEN")
    assert manifest["capture_method"] == "github_api" and "SECRET-TOKEN" not in json.dumps(manifest)
    result = validate_capture_bundle(snap / "capture-manifest.json", snap, head)
    assert (
        result["ok"] is True
        and result["state"] == "api_capture_verified"
        and result["official_observed"] is True
    )
    assert result["attestation"] == "not_available_pending_P0-10"
    code, report = _agg(repo, base, head, junit_dir, snap, capsys)
    assert code in (0, 1), code
    assert (
        report["provenance"]["state"] == "api_capture_verified"
        and report["provenance"]["official_observed"] is True
    )
    assert report["provenance"]["attestation"] == "not_available_pending_P0-10"
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    assert report["frozen_counts"] == {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}


@pytest.mark.parametrize(
    "field,value,error",
    [
        ("event", "pull_request", "run_event_not_push"),
        ("head_branch", "feature", "run_head_branch_not_main"),
        ("head_sha", "1" * 40, "run_head_sha_mismatch"),
        ("conclusion", "failure", "run_not_successful"),
        ("workflow_id", None, "workflow_id_invalid"),
    ],
)
def test_api_capture_rejects_run_binding_attacks(tmp_path, field, value, error):
    head = "a" * 40
    c = FakeGitHub(head)
    c.run[field] = value
    with pytest.raises(CaptureError, match=error):
        capture_run(c, run_id=777, expected_head=head, out_dir=tmp_path / "cap")


def test_api_capture_rejects_jobs_artifacts_pagination_and_main_move(tmp_path):
    head = "a" * 40
    cases = []
    c = FakeGitHub(head)
    c.jobs[0]["conclusion"] = "failure"
    cases.append((c, "required_job_not_success", "cap1"))
    c = FakeGitHub(head)
    c.jobs.append(dict(c.jobs[0], id=103))
    cases.append((c, "required_job_count_invalid", "cap2"))
    c = FakeGitHub(head)
    c.jobs[0]["run_attempt"] = 2
    cases.append((c, "job_run_attempt_mismatch", "cap3"))
    c = FakeGitHub(head)
    c.artifacts[0]["expired"] = True
    cases.append((c, "artifact_expired", "cap4"))
    c = FakeGitHub(head)
    c.artifacts[0]["workflow_run"]["id"] = 778
    cases.append((c, "artifact_run_binding_mismatch", "cap5"))
    c = FakeGitHub(head)
    c.artifacts[0]["archive_download_url"] = "https://example.invalid/artifacts/201.zip"
    cases.append((c, "artifact_archive_url_invalid", "cap6"))
    c = FakeGitHub(head)
    c.artifacts[0]["digest"] = "sha256:" + "0" * 64
    cases.append((c, "artifact_digest_mismatch", "cap7"))
    c = FakeGitHub(head)
    c.main_ref = {"object": {"sha": "2" * 40}}
    cases.append((c, "main_moved_during_capture", "cap8"))
    c = FakeGitHub(head)
    c.repo["id"] = 999
    cases.append((c, "run_repository_id_mismatch", "cap9"))
    for client, error, name in cases:
        with pytest.raises(CaptureError, match=error):
            capture_run(client, run_id=777, expected_head=head, out_dir=tmp_path / name)
    # pagination happy: required jobs on page 2
    c = FakeGitHub(head)
    c.jobs_pages = [
        [
            {
                "id": 900 + i,
                "name": "filler",
                "run_id": 777,
                "run_attempt": 1,
                "status": "completed",
                "conclusion": "success",
                "html_url": "https://example.invalid/f",
            }
            for i in range(100)
        ],
        c.jobs,
    ]
    c.jobs_total = 102
    m = capture_run(c, run_id=777, expected_head=head, out_dir=tmp_path / "cap_ok")
    assert len(m["jobs"]) == 102 and (tmp_path / "cap_ok" / "raw" / "api" / "jobs-2.json").is_file()
    # pagination omission: total says 102 but page 2 empty
    c = FakeGitHub(head)
    c.jobs_pages = [c.jobs, []]
    c.jobs_total = 102
    with pytest.raises(CaptureError, match="jobs_pagination_incomplete"):
        capture_run(c, run_id=777, expected_head=head, out_dir=tmp_path / "cap10")


def test_zip_safety(tmp_path):
    head = "a" * 40
    for idx, (zip_data, match) in enumerate(
        [
            (_make_zip({"../evil.txt": b"x"}), "artifact_zip_path_invalid"),
            (_make_zip({"/abs.txt": b"x"}), "artifact_zip_path_invalid"),
            (_make_zip({"a.txt": b"x"}, symlink_name="link.txt"), "artifact_zip_symlink"),
        ]
    ):
        c = FakeGitHub(head, zip_data=zip_data)
        c.artifacts[0]["digest"] = "sha256:" + sha256_bytes(zip_data)
        c.artifacts[0]["size_in_bytes"] = len(zip_data)
        with pytest.raises(CaptureError, match=match):
            capture_run(c, run_id=777, expected_head=head, out_dir=tmp_path / ("z" + str(idx)))


def test_post_capture_tampering_is_untrusted(tmp_path):
    head = "a" * 40
    snap, _ = _capture(tmp_path, head)
    target = next((snap / "files").rglob("*.xml"))
    target.write_text(target.read_text() + " ", encoding="utf-8")
    result = validate_capture_bundle(snap / "capture-manifest.json", snap, head)
    assert result["state"] == "untrusted_observed_input" and result["official_observed"] is False
    snap2, _ = _capture(tmp_path / "s2", head)
    (snap2 / "files" / "extra.txt").write_text("extra", encoding="utf-8")
    result2 = validate_capture_bundle(snap2 / "capture-manifest.json", snap2, head)
    assert result2["state"] == "untrusted_observed_input" and any(
        "extra_file_in_bundle" in e for e in result2["errors"]
    )
    snap3, _ = _capture(tmp_path / "s3", head)
    mpath = snap3 / "capture-manifest.json"
    doc = json.loads(mpath.read_text())
    doc["capture"]["tool_version"] = "tampered"
    mpath.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    result3 = validate_capture_bundle(mpath, snap3, head)
    assert (
        result3["state"] == "untrusted_observed_input"
        and "capture_manifest_sha256_mismatch" in result3["errors"]
    )
    snap4, _ = _capture(tmp_path / "s4", head)
    raw = snap4 / "raw" / "api" / "run.json"
    raw.write_bytes(raw.read_bytes() + b" ")
    result4 = validate_capture_bundle(snap4 / "capture-manifest.json", snap4, head)
    assert result4["state"] == "untrusted_observed_input" and any(
        "sha256sums" in e or "raw" in e for e in result4["errors"]
    )


def test_current_main_run_51604096640_modules_skipped_and_pr_run_rejected(tmp_path):
    """Current main push run 51604096640 (test success / modules skipped) cannot be captured."""
    head = CURRENT_MAIN_SHA
    client = FakeGitHub(head, run_id=CURRENT_MAIN_PUSH_RUN_ID)
    client.jobs[1]["conclusion"] = "skipped"
    with pytest.raises(CaptureError, match="required_job_not_success"):
        capture_run(
            client,
            run_id=CURRENT_MAIN_PUSH_RUN_ID,
            expected_head=head,
            out_dir=tmp_path / "current-main-modules-skipped",
        )

    pr = FakeGitHub(head, run_id=CURRENT_MAIN_PUSH_RUN_ID)
    pr.run.update(
        {
            "event": "pull_request",
            "head_branch": "feature/pr-454",
            "pull_requests": [{"number": 454}],
        }
    )
    with pytest.raises(CaptureError, match="run_event_not_push"):
        capture_run(
            pr,
            run_id=CURRENT_MAIN_PUSH_RUN_ID,
            expected_head=head,
            out_dir=tmp_path / "current-main-pr-run",
        )

    dispatch = FakeGitHub(head, run_id=CURRENT_MAIN_PUSH_RUN_ID)
    dispatch.run["event"] = "workflow_dispatch"
    with pytest.raises(CaptureError, match="run_event_not_push"):
        capture_run(
            dispatch,
            run_id=CURRENT_MAIN_PUSH_RUN_ID,
            expected_head=head,
            out_dir=tmp_path / "current-main-dispatch",
        )

    preflight = json.loads(
        (REPO_ROOT / "docs" / "acceptance" / "p0-8-main-capture-preflight.json").read_text(
            encoding="utf-8"
        )
    )
    assert preflight["main_sha_expected"] == CURRENT_MAIN_SHA
    assert str(CURRENT_MAIN_PUSH_RUN_ID) in preflight["blocker"]["detail"]
