"""Unit tests for the read-only/offline P0-8 main capture validator (PA-6).

All fixtures are synthetic and created under tmp_path; no network, GitHub,
pytest execution or repository writes are used. Passing validation is structural
only and never claims a real P0-8 main capture.
"""

from __future__ import annotations

import io
import json
import socket
import zipfile
from pathlib import Path
from typing import Any

import pytest

from scripts.p0_8_capture_models import (
    CAPTURE_SCHEMA,
    CAPTURE_TOOL_VERSION,
    EXPECTED_API_BASE,
    EXPECTED_REPOSITORY,
    canonical_json,
    sha256_bytes,
    sha256_file,
)
from scripts.verify_p0_8_main_capture import (
    JUNIT_ARTIFACT_NAME,
    JUNIT_FILE_NAME,
    MODULE_SCOPE_ARTIFACT_NAME,
    MODULE_SCOPE_FILE_NAME,
    OUTPUT_SCHEMA,
    REQUIRED_WORKFLOW_NAME,
    REQUIRED_WORKFLOW_PATH,
    main,
    verify_main_capture,
)

MAIN_SHA = "a" * 40
OTHER_SHA = "b" * 40
RUN_ID = 777
RUN_ATTEMPT = 1
WORKFLOW_ID = 42
REPO_ID = 555
JUNIT_ARTIFACT_ID = 201
MODULE_SCOPE_ARTIFACT_ID = 202

JUNIT_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<testsuites><testsuite name="pytest" tests="1">'
    b'<testcase classname="tests.sample.test_example" name="test_one"/>'
    b"</testsuite></testsuites>\n"
)
MODULE_SCOPE = (
    json.dumps(
        {
            "base": "0" * 40,
            "declared_module": None,
            "touched_modules": ["infra"],
            "files": [
                {
                    "path": "scripts/verify_p0_8_main_capture.py",
                    "module": "infra",
                    "owner": "@huajinyao",
                }
            ],
            "errors": [],
        },
        sort_keys=True,
    )
    + "\n"
).encode("utf-8")


def _zip(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class SyntheticMainCapture:
    """Builds a self-consistent synthetic GitHub API main capture bundle."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.repo: dict[str, Any] = {"id": REPO_ID, "full_name": EXPECTED_REPOSITORY}
        self.run: dict[str, Any] = {
            "id": RUN_ID,
            "run_attempt": RUN_ATTEMPT,
            "workflow_id": WORKFLOW_ID,
            "name": REQUIRED_WORKFLOW_NAME,
            "path": REQUIRED_WORKFLOW_PATH,
            "event": "push",
            "head_branch": "main",
            "head_sha": MAIN_SHA,
            "status": "completed",
            "conclusion": "success",
            "html_url": f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{RUN_ID}",
            "repository": {"id": REPO_ID, "full_name": EXPECTED_REPOSITORY},
            "pull_requests": [],
        }
        self.manifest_run: dict[str, Any] = {
            key: self.run[key]
            for key in (
                "id",
                "run_attempt",
                "workflow_id",
                "event",
                "head_branch",
                "head_sha",
                "status",
                "conclusion",
                "html_url",
            )
        }
        self.jobs: list[dict[str, Any]] = [
            self._job(101, "test"),
            self._job(102, "modules"),
        ]
        self.manifest_jobs: list[dict[str, Any]] | None = None
        self.main_ref: dict[str, Any] = {
            "ref": "refs/heads/main",
            "object": {"sha": MAIN_SHA, "type": "commit"},
        }
        self.zips: dict[int, bytes] = {
            JUNIT_ARTIFACT_ID: _zip({JUNIT_FILE_NAME: JUNIT_XML}),
            MODULE_SCOPE_ARTIFACT_ID: _zip({MODULE_SCOPE_FILE_NAME: MODULE_SCOPE}),
        }
        self.extracted: dict[int, dict[str, bytes]] = {
            JUNIT_ARTIFACT_ID: {JUNIT_FILE_NAME: JUNIT_XML},
            MODULE_SCOPE_ARTIFACT_ID: {MODULE_SCOPE_FILE_NAME: MODULE_SCOPE},
        }
        self.artifacts: list[dict[str, Any]] = [
            self._artifact(JUNIT_ARTIFACT_ID, JUNIT_ARTIFACT_NAME),
            self._artifact(MODULE_SCOPE_ARTIFACT_ID, MODULE_SCOPE_ARTIFACT_NAME),
        ]
        self.manifest_artifact_ids: list[int] = [
            JUNIT_ARTIFACT_ID,
            MODULE_SCOPE_ARTIFACT_ID,
        ]
        self.manifest_artifact_overrides: dict[int, dict[str, Any]] = {}
        self.capture_method = "github_api"
        self.include_manifest = True

    @staticmethod
    def _job(job_id: int, name: str) -> dict[str, Any]:
        return {
            "id": job_id,
            "name": name,
            "run_id": RUN_ID,
            "run_attempt": RUN_ATTEMPT,
            "head_sha": MAIN_SHA,
            "workflow_name": REQUIRED_WORKFLOW_NAME,
            "status": "completed",
            "conclusion": "success",
            "html_url": (
                f"https://github.com/{EXPECTED_REPOSITORY}/actions/runs/{RUN_ID}/job/{job_id}"
            ),
        }

    def _artifact(self, artifact_id: int, name: str) -> dict[str, Any]:
        data = self.zips[artifact_id]
        return {
            "id": artifact_id,
            "name": name,
            "size_in_bytes": len(data),
            "digest": "sha256:" + sha256_bytes(data),
            "expired": False,
            "expires_at": "2099-01-01T00:00:00Z",
            "archive_download_url": (
                EXPECTED_API_BASE
                + "/repos/"
                + EXPECTED_REPOSITORY
                + "/actions/artifacts/"
                + str(artifact_id)
                + "/zip"
            ),
            "workflow_run": {
                "id": RUN_ID,
                "head_sha": MAIN_SHA,
                "head_branch": "main",
            },
        }

    def set_main_sha(self, sha: str) -> None:
        self.run["head_sha"] = sha
        self.manifest_run["head_sha"] = sha
        for job in self.jobs:
            job["head_sha"] = sha
        for artifact in self.artifacts:
            artifact["workflow_run"]["head_sha"] = sha
        self.main_ref["object"]["sha"] = sha

    def remove_job(self, name: str) -> None:
        self.jobs = [job for job in self.jobs if job["name"] != name]
        if self.manifest_jobs is not None:
            self.manifest_jobs = [job for job in self.manifest_jobs if job["name"] != name]

    def replace_artifact_content(self, artifact_id: int, files: dict[str, bytes]) -> None:
        self.zips[artifact_id] = _zip(files)
        self.extracted[artifact_id] = dict(files)
        data = self.zips[artifact_id]
        for artifact in self.artifacts:
            if artifact["id"] == artifact_id:
                artifact["size_in_bytes"] = len(data)
                artifact["digest"] = "sha256:" + sha256_bytes(data)

    def build(self) -> Path:
        root = self.root
        raw_dir = root / "raw" / "api"
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_files: dict[str, bytes] = {}
        raw_docs = {
            "repo.json": self.repo,
            "run.json": self.run,
            "jobs-1.json": {"total_count": len(self.jobs), "jobs": self.jobs},
            "artifacts-1.json": {
                "total_count": len(self.artifacts),
                "artifacts": self.artifacts,
            },
            "main-ref.json": self.main_ref,
        }
        for name, document in raw_docs.items():
            data = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
            raw_files[name] = data
            (raw_dir / name).write_bytes(data)
        for artifact in self.artifacts:
            artifact_id = artifact["id"]
            data = self.zips[artifact_id]
            raw_name = "artifact-" + str(artifact_id) + ".zip"
            raw_files[raw_name] = data
            (raw_dir / raw_name).write_bytes(data)
        file_entries: list[dict[str, Any]] = []
        for artifact_id in sorted(self.extracted):
            for name in sorted(self.extracted[artifact_id]):
                data = self.extracted[artifact_id][name]
                relative = f"files/artifact-{artifact_id}/{name}"
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                file_entries.append(
                    {
                        "artifact_id": artifact_id,
                        "path": relative,
                        "bytes": len(data),
                        "sha256": sha256_bytes(data),
                    }
                )
        manifest_jobs = (
            self.manifest_jobs
            if self.manifest_jobs is not None
            else [
                {
                    "id": job["id"],
                    "name": job["name"],
                    "status": job["status"],
                    "conclusion": job["conclusion"],
                    "run_attempt": job["run_attempt"],
                    "html_url": job["html_url"],
                }
                for job in self.jobs
            ]
        )
        manifest_artifacts: list[dict[str, Any]] = []
        for artifact in self.artifacts:
            if artifact["id"] not in self.manifest_artifact_ids:
                continue
            item = {
                "id": artifact["id"],
                "name": artifact["name"],
                "size_in_bytes": artifact["size_in_bytes"],
                "digest": artifact["digest"],
                "expired": artifact["expired"],
                "archive_download_url": artifact["archive_download_url"],
                "workflow_run_id": self.manifest_run["id"],
                "head_sha": self.manifest_run["head_sha"],
            }
            item.update(self.manifest_artifact_overrides.get(artifact["id"], {}))
            manifest_artifacts.append(item)
        raw_responses = [
            {
                "path": "raw/api/" + name,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
            for name, data in raw_files.items()
        ]
        manifest: dict[str, Any] = {
            "schema_version": CAPTURE_SCHEMA,
            "capture_method": self.capture_method,
            "repository": {
                "id": self.repo["id"],
                "full_name": self.repo["full_name"],
            },
            "workflow_run": self.manifest_run,
            "required_contexts": ["test", "modules"],
            "jobs": manifest_jobs,
            "artifacts": manifest_artifacts,
            "files": file_entries,
            "raw_responses": raw_responses,
            "capture": {
                "api_base": EXPECTED_API_BASE if self.capture_method == "github_api" else None,
                "captured_at_utc": "2026-12-24T00:00:00Z",
                "tool_version": CAPTURE_TOOL_VERSION,
                "repository_id": self.repo["id"] if self.capture_method == "github_api" else None,
            },
        }
        manifest["manifest_sha256"] = sha256_bytes(canonical_json(manifest).encode("utf-8"))
        manifest_path = root / "capture-manifest.json"
        sums_path = root / "SHA256SUMS"
        if self.include_manifest:
            manifest_path.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            lines = [f"{sha256_file(manifest_path)}  capture-manifest.json"]
            for item in raw_responses:
                lines.append(f"{item['sha256']}  {item['path']}")
            for item in file_entries:
                lines.append(f"{item['sha256']}  {item['path']}")
            sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        else:
            for path in (manifest_path, sums_path):
                if path.exists():
                    path.unlink()
        return root


def _build(tmp_path: Path, name: str = "capture") -> tuple[SyntheticMainCapture, Path]:
    fixture = SyntheticMainCapture(tmp_path / name)
    return fixture, fixture.build()


def _verify(root: Path, **kwargs: Any) -> dict[str, Any]:
    params: dict[str, Any] = {
        "expected_main_sha": MAIN_SHA,
        "expected_run_id": RUN_ID,
    }
    params.update(kwargs)
    return verify_main_capture(root, **params)


def _snapshot(root: Path) -> dict[str, tuple[int, str]]:
    return {
        path.relative_to(root).as_posix(): (path.stat().st_size, sha256_file(path))
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_valid_synthetic_main_capture_is_structurally_valid(tmp_path: Path) -> None:
    _fixture, root = _build(tmp_path)
    report = _verify(root)
    assert report["schema_version"] == OUTPUT_SCHEMA
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["baseline_errors"] == []
    assert all(report["checks"].values()), report["checks"]
    observed = report["observed"]
    assert observed["run"]["id"] == RUN_ID
    assert observed["run"]["run_attempt"] == RUN_ATTEMPT
    assert observed["run"]["workflow_id"] == WORKFLOW_ID
    assert observed["run"]["workflow_name"] == REQUIRED_WORKFLOW_NAME
    assert observed["run"]["workflow_path"] == REQUIRED_WORKFLOW_PATH
    assert observed["run"]["event"] == "push"
    assert observed["run"]["head_branch"] == "main"
    assert observed["run"]["head_sha"] == MAIN_SHA
    assert observed["run"]["conclusion"] == "success"
    assert observed["run"]["main_ref_sha"] == MAIN_SHA
    junit = observed["artifacts"]["junit"]
    assert junit["present"] is True
    assert junit["name"] == JUNIT_ARTIFACT_NAME
    assert junit["id"] == JUNIT_ARTIFACT_ID
    assert junit["expired"] is False
    assert junit["digest"].startswith("sha256:")
    module_scope = observed["artifacts"]["module_scope"]
    assert module_scope["present"] is True
    assert module_scope["name"] == MODULE_SCOPE_ARTIFACT_NAME
    assert module_scope["id"] == MODULE_SCOPE_ARTIFACT_ID
    assert report["expected"] == {
        "main_sha": MAIN_SHA,
        "run_id": RUN_ID,
        "workflow_name": REQUIRED_WORKFLOW_NAME,
        "workflow_path": REQUIRED_WORKFLOW_PATH,
    }
    provenance = report["provenance"]
    assert provenance["capture_method"] == "github_api"
    assert provenance["provenance_state"] == "structural_validation_only_not_real_capture"
    assert provenance["capture_manifest_sha256"] == sha256_file(
        root / "capture-manifest.json"
    )
    assert provenance["attestation"] == "not_available_pending_P0-10"


def test_valid_result_is_structural_only_and_never_claims_real_capture(
    tmp_path: Path,
) -> None:
    _fixture, root = _build(tmp_path)
    report = _verify(root)
    assert report["structural_only"] is True
    assert report["real_capture_claimed"] is False
    assert report["official_capture_claimed"] is False
    assert report["p0_8_acceptance_claimed"] is False
    assert report["workflow_scope_blocked"] is True
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    assert report["provenance"]["workflow_scope_blocked"] is True
    assert "blocked" in report["provenance"]["note"]
    assert report["provenance"]["provenance_state"] != "api_capture_verified"
    assert any("not a real P0-8 main capture" in item for item in report["non_claims"])


def test_validator_is_read_only_offline_and_deterministic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _fixture, root = _build(tmp_path)
    before = _snapshot(root)

    def deny_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("validator must not touch the network")

    monkeypatch.setattr(socket, "socket", deny_network)
    monkeypatch.setattr(socket, "create_connection", deny_network)
    code = main(
        [
            "--capture-dir",
            str(root),
            "--expected-main-sha",
            MAIN_SHA,
            "--expected-run-id",
            str(RUN_ID),
        ]
    )
    first = capsys.readouterr().out
    report = json.loads(first)
    assert code == 0
    assert report["ok"] is True
    assert _snapshot(root) == before
    assert socket.socket is deny_network
    second = json.dumps(_verify(root), indent=2, sort_keys=True) + "\n"
    assert second == first
    assert _snapshot(root) == before


def test_validator_source_has_no_network_write_or_subprocess_imports() -> None:
    import ast

    source = Path(__file__).resolve().parents[2] / "scripts" / "verify_p0_8_main_capture.py"
    text = source.read_text(encoding="utf-8")
    tree = ast.parse(text)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported.isdisjoint(
        {"urllib", "requests", "http", "socket", "subprocess", "urllib3", "httpx"}
    ), imported
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func)
            assert name not in {"open", "write", "remove", "unlink", "mkdir", "rename"}, name
            assert not name.endswith((".write_text", ".write_bytes", ".touch", ".unlink")), name
    for token in (".write_text(", ".write_bytes(", "os.system", "subprocess.run"):
        assert token not in text, token


def _mutate_pr_run(fixture: SyntheticMainCapture) -> None:
    fixture.run.update(
        {
            "event": "pull_request",
            "head_branch": "feature/pr-42",
            "pull_requests": [{"number": 42}],
        }
    )


def _mutate_wrong_sha(fixture: SyntheticMainCapture) -> None:
    fixture.set_main_sha(OTHER_SHA)


def _mutate_missing_test(fixture: SyntheticMainCapture) -> None:
    fixture.remove_job("test")


def _mutate_missing_modules(fixture: SyntheticMainCapture) -> None:
    fixture.remove_job("modules")


def _mutate_missing_artifact(fixture: SyntheticMainCapture) -> None:
    fixture.manifest_artifact_ids = [MODULE_SCOPE_ARTIFACT_ID]


def _mutate_expired_artifact(fixture: SyntheticMainCapture) -> None:
    fixture.artifacts[0]["expired"] = True
    fixture.artifacts[0]["expires_at"] = "2000-01-01T00:00:00Z"


def _mutate_tampered_artifact(fixture: SyntheticMainCapture) -> None:
    fixture.zips[JUNIT_ARTIFACT_ID] = _zip(
        {JUNIT_FILE_NAME: JUNIT_XML + b"<!--tampered artifact-->\n"}
    )


def _mutate_wrong_event(fixture: SyntheticMainCapture) -> None:
    fixture.run["event"] = "workflow_dispatch"
    fixture.manifest_run["event"] = "workflow_dispatch"


def _mutate_duplicate_mapping(fixture: SyntheticMainCapture) -> None:
    fixture.artifacts[1]["workflow_run"]["head_sha"] = OTHER_SHA


def _mutate_missing_manifest(fixture: SyntheticMainCapture) -> None:
    fixture.include_manifest = False


TEN_FAILURE_CLASSES = [
    ("pr_run_impersonating_main_run", _mutate_pr_run, "pr_run_impersonation"),
    ("wrong_main_sha", _mutate_wrong_sha, "main_sha_mismatch"),
    ("missing_test", _mutate_missing_test, "required_job_missing:test"),
    ("missing_modules", _mutate_missing_modules, "required_job_missing:modules"),
    (
        "missing_artifact",
        _mutate_missing_artifact,
        "required_artifact_missing:" + JUNIT_ARTIFACT_NAME,
    ),
    ("expired_artifact", _mutate_expired_artifact, "artifact_expired"),
    ("tampered_artifact", _mutate_tampered_artifact, "tampered_artifact"),
    ("wrong_workflow_event", _mutate_wrong_event, "workflow_event_not_push"),
    ("duplicate_run_mapping", _mutate_duplicate_mapping, "duplicate_run_mapping"),
    ("missing_manifest", _mutate_missing_manifest, "manifest_missing"),
]


@pytest.mark.parametrize(
    ("case", "mutate", "expected_error"),
    TEN_FAILURE_CLASSES,
    ids=[item[0] for item in TEN_FAILURE_CLASSES],
)
def test_rejects_ten_required_failure_classes(
    tmp_path: Path,
    case: str,
    mutate: Any,
    expected_error: str,
) -> None:
    fixture = SyntheticMainCapture(tmp_path / case)
    mutate(fixture)
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert any(
        error == expected_error or error.startswith(expected_error + ":")
        for error in report["errors"]
    ), (case, expected_error, report["errors"])
    assert report["acceptance_decision"] == "NOT_ACCEPTED_M1_PENDING"
    assert report["real_capture_claimed"] is False


def test_rejects_wrong_expected_sha_and_wrong_expected_run_id(tmp_path: Path) -> None:
    _fixture, root = _build(tmp_path)
    wrong_sha = _verify(root, expected_main_sha=OTHER_SHA)
    assert wrong_sha["ok"] is False
    assert any(
        error in wrong_sha["errors"]
        for error in ("main_sha_mismatch", "candidate_head_mismatch")
    )
    assert wrong_sha["checks"]["exact_main_sha"] is False
    wrong_run = _verify(root, expected_run_id=RUN_ID + 1)
    assert wrong_run["ok"] is False
    assert "run_id_mismatch" in wrong_run["errors"]
    assert wrong_run["checks"]["run_id"] is False


def test_rejects_required_workflow_mismatch(tmp_path: Path) -> None:
    fixture, _root = _build(tmp_path)
    fixture.run["name"] = "ci"
    fixture.run["path"] = ".github/workflows/ci.yml"
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "required_workflow_mismatch" in report["errors"]
    assert report["checks"]["required_workflow"] is False


def test_rejects_offline_local_provenance_as_not_main_capture(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "offline")
    fixture.capture_method = "offline_local"
    fixture.repo = {"id": None, "full_name": EXPECTED_REPOSITORY}
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "provenance_not_api_capture" in report["errors"]
    assert report["checks"]["provenance_api_capture"] is False
    assert report["provenance"]["capture_method"] == "offline_local"


def test_rejects_missing_modules_artifact_and_duplicate_artifacts(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "missing-modules-artifact")
    fixture.manifest_artifact_ids = [JUNIT_ARTIFACT_ID]
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert any(
        error == "required_artifact_missing:" + MODULE_SCOPE_ARTIFACT_NAME
        for error in report["errors"]
    )
    assert report["checks"]["module_scope_artifact"] is False

    duplicate = SyntheticMainCapture(tmp_path / "duplicate-artifact")
    duplicate.artifacts.append(
        {
            **duplicate.artifacts[0],
            "workflow_run": dict(duplicate.artifacts[0]["workflow_run"]),
        }
    )
    root2 = duplicate.build()
    report2 = _verify(root2)
    assert report2["ok"] is False
    assert "required_artifact_duplicate:" + JUNIT_ARTIFACT_NAME in report2["errors"]


def test_rejects_raw_only_expired_artifact_even_if_manifest_claims_unexpired(
    tmp_path: Path,
) -> None:
    fixture = SyntheticMainCapture(tmp_path / "raw-expired")
    fixture.artifacts[0]["expired"] = True
    fixture.artifacts[0]["expires_at"] = "2000-01-01T00:00:00Z"
    fixture.manifest_artifact_overrides[JUNIT_ARTIFACT_ID] = {"expired": False}
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "artifact_expired:" + JUNIT_ARTIFACT_NAME in report["errors"]
    assert report["checks"]["artifact_not_expired"] is False


def test_rejects_tampered_extracted_artifact_content(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "tampered-extracted")
    fixture.extracted[JUNIT_ARTIFACT_ID][JUNIT_FILE_NAME] = (
        JUNIT_XML.replace(b"test_one", b"test_tampered")
    )
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "tampered_artifact:" + JUNIT_ARTIFACT_NAME in report["errors"]
    assert report["checks"]["artifact_digest"] is False


@pytest.mark.parametrize(
    ("case", "replace_files", "expected"),
    [
        (
            "missing-junit",
            {"notes.txt": b"not junit\n"},
            "junit_artifact_invalid:missing_" + JUNIT_FILE_NAME,
        ),
        (
            "malformed-junit",
            {JUNIT_FILE_NAME: b"<testsuite><testcase>"},
            "junit_artifact_invalid:xml_invalid",
        ),
        (
            "junit-without-testcase",
            {JUNIT_FILE_NAME: b'<testsuite name="empty"></testsuite>'},
            "junit_artifact_invalid:no_testcases",
        ),
        (
            "junit-dtd",
            {
                JUNIT_FILE_NAME: (
                    b'<!DOCTYPE testsuite [<!ENTITY x "y">]><testsuite><testcase/></testsuite>'
                )
            },
            "junit_artifact_invalid:dtd_or_entity_rejected",
        ),
    ],
)
def test_rejects_invalid_junit_artifact_content(
    tmp_path: Path, case: str, replace_files: dict[str, bytes], expected: str
) -> None:
    fixture = SyntheticMainCapture(tmp_path / case)
    fixture.replace_artifact_content(JUNIT_ARTIFACT_ID, replace_files)
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert expected in report["errors"], report["errors"]
    assert report["checks"]["junit_artifact"] is False


@pytest.mark.parametrize(
    ("case", "replace_files", "expected"),
    [
        (
            "missing-module-scope",
            {"notes.txt": b"not a module scope\n"},
            "module_scope_artifact_invalid:missing_" + MODULE_SCOPE_FILE_NAME,
        ),
        (
            "scope-errors",
            {
                MODULE_SCOPE_FILE_NAME: json.dumps(
                    {
                        "touched_modules": ["infra"],
                        "files": [],
                        "errors": ["unowned file"],
                    }
                ).encode("utf-8")
            },
            "module_scope_artifact_invalid:scope_errors_present",
        ),
        (
            "empty-touched-modules",
            {
                MODULE_SCOPE_FILE_NAME: json.dumps(
                    {"touched_modules": [], "files": [], "errors": []}
                ).encode("utf-8")
            },
            "module_scope_artifact_invalid:touched_modules_invalid",
        ),
        (
            "invalid-json",
            {MODULE_SCOPE_FILE_NAME: b"{not json"},
            "module_scope_artifact_invalid:json_invalid",
        ),
    ],
)
def test_rejects_invalid_module_scope_artifact_content(
    tmp_path: Path, case: str, replace_files: dict[str, bytes], expected: str
) -> None:
    fixture = SyntheticMainCapture(tmp_path / case)
    fixture.replace_artifact_content(MODULE_SCOPE_ARTIFACT_ID, replace_files)
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert expected in report["errors"], report["errors"]
    assert report["checks"]["module_scope_artifact"] is False


def test_rejects_failed_raw_test_job_even_when_manifest_claims_success(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "raw-failed-test")
    fixture.jobs[0]["conclusion"] = "failure"
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "required_job_not_success:test" in report["errors"]
    assert report["checks"]["test_job_success"] is False


def test_rejects_job_run_mapping_and_sha_mismatch(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "job-bindings")
    fixture.jobs[0]["run_id"] = RUN_ID + 1
    fixture.jobs[0]["head_sha"] = OTHER_SHA
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert "job_run_id_mismatch:test" in report["errors"]
    assert "job_head_sha_mismatch:test" in report["errors"]
    assert "duplicate_run_mapping" in report["errors"]


def test_rejects_missing_or_tampered_manifest_provenance(tmp_path: Path) -> None:
    _fixture, root = _build(tmp_path / "clean")
    (root / "SHA256SUMS").unlink()
    report = _verify(root)
    assert report["ok"] is False
    assert "sha256sums_missing" in report["errors"]
    assert "provenance_invalid" in report["errors"]
    assert report["checks"]["baseline_integrity"] is False

    malformed = SyntheticMainCapture(tmp_path / "malformed-manifest")
    malformed_root = malformed.build()
    (malformed_root / "capture-manifest.json").write_text("{not json", encoding="utf-8")
    bad = _verify(malformed_root)
    assert bad["ok"] is False
    assert "manifest_invalid" in bad["errors"]
    assert bad["checks"]["manifest_present"] is True
    assert bad["checks"]["baseline_integrity"] is False


def test_missing_manifest_report_is_minimal_and_failed(tmp_path: Path) -> None:
    fixture = SyntheticMainCapture(tmp_path / "no-manifest")
    fixture.include_manifest = False
    root = fixture.build()
    report = _verify(root)
    assert report["ok"] is False
    assert report["errors"] == ["manifest_missing"]
    assert report["checks"]["manifest_present"] is False
    assert report["checks"]["baseline_integrity"] is False
    assert not any(report["checks"].values())
    assert report["provenance"]["capture_manifest_sha256"] is None


def test_cli_exit_codes_and_stdout_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _fixture, root = _build(tmp_path / "cli-valid")
    code = main(
        [
            "--capture-dir",
            str(root),
            "--expected-main-sha",
            MAIN_SHA,
            "--expected-run-id",
            str(RUN_ID),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert json.loads(captured.out)["ok"] is True
    assert captured.err == ""

    bad = SyntheticMainCapture(tmp_path / "cli-bad")
    _mutate_tampered_artifact(bad)
    bad_root = bad.build()
    code = main(
        ["--capture-dir", str(bad_root), "--expected-main-sha", MAIN_SHA]
    )
    captured = capsys.readouterr()
    assert code == 1
    rejected = json.loads(captured.out)
    assert rejected["ok"] is False
    assert "tampered_artifact:" + JUNIT_ARTIFACT_NAME in rejected["errors"]

    code = main(["--capture-dir", str(root), "--expected-main-sha", "not-a-sha"])
    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert json.loads(captured.err)["error"] == "main_capture_input_error"
    assert "expected_main_sha_invalid" in captured.err

    code = main(
        ["--capture-dir", str(tmp_path / "does-not-exist"), "--expected-main-sha", MAIN_SHA]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "capture_dir_missing" in captured.err

    fixture = SyntheticMainCapture(tmp_path / "cli-no-manifest")
    fixture.include_manifest = False
    no_manifest_root = fixture.build()
    code = main(
        ["--capture-dir", str(no_manifest_root), "--expected-main-sha", MAIN_SHA]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert json.loads(captured.out)["errors"] == ["manifest_missing"]
