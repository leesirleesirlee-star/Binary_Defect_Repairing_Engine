"""Validation for P0-8 evidence capture v2 (offline aggregator trust boundary)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from scripts.p0_8_capture_models import (
    CAPTURE_SCHEMA,
    CAPTURE_TOOL_VERSION,
    DIGEST_RE,
    EXPECTED_API_BASE,
    EXPECTED_REPOSITORY,
    HEX40,
    HEX64,
    REQUIRED_CONTEXTS,
    REQUIRED_RAW_RESPONSES,
    CaptureError,
    canonical_json,
    parse_json_bytes,
    safe_rel,
    sha256_bytes,
    sha256_file,
)

ARCHIVE_URL_RE = re.compile(
    r"^https://api\.github\.com/repos/([^/]+/[^/]+)/actions/artifacts/(\d+)/zip$"
)


def _keys(value: Any, expected: set[str], label: str, errors: list[str]) -> bool:
    if not isinstance(value, dict) or set(value) != expected:
        errors.append(label + "_keys_invalid")
        return False
    return True


def _sha256sums(
    root: Path, manifest_path: Path, listed_files: set[str], raw_files: set[str], errors: list[str]
) -> None:
    sums_path = root / "SHA256SUMS"
    listed: dict[str, str] = {}
    if not sums_path.is_file():
        errors.append("sha256sums_missing")
        return
    for line in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        if "  " not in line:
            errors.append("sha256sums_malformed")
            continue
        digest, rel = line.split("  ", 1)
        if not HEX64.fullmatch(digest) or rel in listed:
            errors.append("sha256sums_entry_invalid")
            continue
        listed[rel] = digest
        path = (root / rel).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            errors.append("sha256sums_path_escape")
            continue
        if not path.is_file() or path.is_symlink() or sha256_file(path) != digest:
            errors.append("sha256sums_hash_mismatch:" + rel)
    manifest_rel = manifest_path.relative_to(root).as_posix()
    if manifest_rel not in listed or listed.get(manifest_rel) != sha256_file(manifest_path):
        errors.append("manifest_sha256sums_mismatch")
    for rel in listed_files | raw_files:
        if rel not in listed:
            errors.append("file_not_in_sha256sums:" + rel)
    for sub in ("files", "raw/api"):
        base = root / sub
        if not base.is_dir():
            continue
        for actual in base.rglob("*"):
            if actual.is_symlink():
                errors.append("extra_symlink_in_bundle")
            elif actual.is_file():
                rel = actual.relative_to(root).as_posix()
                allowed = listed_files if sub == "files" else raw_files
                if rel not in allowed:
                    errors.append("extra_file_in_bundle:" + rel)


def validate_capture_bundle(
    manifest_path: Path,
    capture_root: Path,
    candidate_head: str,
    *,
    expected_repository: str = EXPECTED_REPOSITORY,
) -> dict[str, Any]:
    errors: list[str] = []
    result: dict[str, Any] = {
        "state": "untrusted_observed_input",
        "ok": False,
        "errors": errors,
        "official_observed": False,
        "attestation": "not_available_pending_P0-10",
    }
    try:
        root = capture_root.resolve()
        manifest_path = manifest_path.resolve()
        manifest_path.relative_to(root)
        manifest = parse_json_bytes(manifest_path.read_bytes(), "capture_manifest")
    except (CaptureError, OSError, ValueError) as exc:
        errors.append("capture_manifest_unreadable_or_outside_root:" + str(exc))
        return result
    top = {
        "schema_version",
        "capture_method",
        "repository",
        "workflow_run",
        "required_contexts",
        "jobs",
        "artifacts",
        "files",
        "raw_responses",
        "capture",
        "manifest_sha256",
    }
    if not _keys(manifest, top, "capture_manifest", errors):
        return result
    if manifest["schema_version"] != CAPTURE_SCHEMA:
        errors.append("capture_schema_invalid")
        return result
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if not isinstance(manifest["manifest_sha256"], str) or manifest[
        "manifest_sha256"
    ] != sha256_bytes(canonical_json(body).encode("utf-8")):
        errors.append("capture_manifest_sha256_mismatch")
    method = manifest["capture_method"]
    if method not in ("offline_local", "github_api"):
        errors.append("capture_method_invalid")
    repository = manifest["repository"]
    repo_ok = _keys(repository, {"id", "full_name"}, "repository", errors)
    if repo_ok:
        if repository["full_name"] != expected_repository:
            errors.append("repository_identity_mismatch")
        if method == "github_api":
            if type(repository["id"]) is not int or repository["id"] <= 0:
                errors.append("repository_id_invalid")
        elif repository["id"] is not None:
            errors.append("offline_repository_id_must_be_null")
    run = manifest["workflow_run"]
    run_keys = {
        "id",
        "run_attempt",
        "workflow_id",
        "event",
        "head_branch",
        "head_sha",
        "status",
        "conclusion",
        "html_url",
    }
    run_ok = _keys(run, run_keys, "workflow_run", errors)
    if run_ok:
        if not HEX40.fullmatch(str(run["head_sha"])) or run["head_sha"] != candidate_head:
            errors.append("candidate_head_mismatch")
        if run["event"] != "push":
            errors.append("workflow_event_not_push")
        if run["head_branch"] != "main":
            errors.append("workflow_head_branch_not_main")
        if run["status"] != "completed" or run["conclusion"] != "success":
            errors.append("workflow_not_successful")
        for key in ("id", "run_attempt", "workflow_id"):
            if type(run[key]) is not int or run[key] <= 0:
                errors.append("workflow_" + key + "_invalid")
        if method == "github_api" and not isinstance(run["html_url"], str):
            errors.append("workflow_html_url_invalid")
    if manifest["required_contexts"] != list(REQUIRED_CONTEXTS):
        errors.append("required_contexts_invalid")
    attempt = run.get("run_attempt") if isinstance(run, dict) else None
    run_id = run.get("id") if isinstance(run, dict) else None
    jobs = manifest["jobs"]
    job_names: dict[str, int] = {}
    if not isinstance(jobs, list):
        errors.append("jobs_invalid")
    else:
        seen_job_ids: set[int] = set()
        for job in jobs:
            jkeys = {"id", "name", "status", "conclusion", "run_attempt", "html_url"}
            if not _keys(job, jkeys, "job", errors):
                continue
            if type(job["id"]) is not int or job["id"] <= 0 or job["id"] in seen_job_ids:
                errors.append("job_id_invalid")
            seen_job_ids.add(job["id"])
            if run_ok and job["run_attempt"] != attempt:
                errors.append("job_run_attempt_mismatch")
            job_names[job["name"]] = job_names.get(job["name"], 0) + 1
            if job["name"] in REQUIRED_CONTEXTS and (
                job["status"] != "completed" or job["conclusion"] != "success"
            ):
                errors.append("required_job_not_success:" + job["name"])
        for ctx in REQUIRED_CONTEXTS:
            if job_names.get(ctx, 0) == 0:
                errors.append("required_job_missing:" + ctx)
            elif job_names[ctx] > 1:
                errors.append("required_job_duplicate:" + ctx)
    artifacts = manifest["artifacts"]
    artifact_ids: set[int] = set()
    if not isinstance(artifacts, list):
        errors.append("artifacts_invalid")
    else:
        for art in artifacts:
            akeys = {
                "id",
                "name",
                "size_in_bytes",
                "digest",
                "expired",
                "archive_download_url",
                "workflow_run_id",
                "head_sha",
            }
            if not _keys(art, akeys, "artifact", errors):
                continue
            if type(art["id"]) is not int or art["id"] <= 0 or art["id"] in artifact_ids:
                errors.append("artifact_id_invalid")
            artifact_ids.add(art["id"])
            if art["expired"] is not False:
                errors.append("artifact_expired")
            if not DIGEST_RE.fullmatch(str(art["digest"])):
                errors.append("artifact_digest_invalid")
            if run_ok and (art["workflow_run_id"] != run_id or art["head_sha"] != run["head_sha"]):
                errors.append("artifact_run_binding_mismatch")
            if method == "github_api":
                match = ARCHIVE_URL_RE.fullmatch(str(art["archive_download_url"]))
                if (
                    not match
                    or match.group(1) != expected_repository
                    or int(match.group(2)) != art["id"]
                ):
                    errors.append("artifact_archive_url_invalid")
    files = manifest["files"]
    listed_files: set[str] = set()
    if not isinstance(files, list):
        errors.append("files_invalid")
    else:
        for item in files:
            if not _keys(item, {"artifact_id", "path", "bytes", "sha256"}, "file", errors):
                continue
            try:
                rel = safe_rel(item["path"], "file_path")
            except CaptureError:
                errors.append("file_path_invalid")
                continue
            if not rel.startswith("files/") or rel in listed_files:
                errors.append("file_path_invalid_or_duplicate")
                continue
            listed_files.add(rel)
            if item["artifact_id"] is not None and item["artifact_id"] not in artifact_ids:
                errors.append("file_artifact_missing")
            path = (root / rel).resolve()
            try:
                path.relative_to(root)
            except ValueError:
                errors.append("file_path_escape")
                continue
            if not path.is_file() or path.is_symlink():
                errors.append("file_missing_or_symlink")
                continue
            if (
                type(item["bytes"]) is not int
                or path.stat().st_size != item["bytes"]
                or sha256_file(path) != item["sha256"]
            ):
                errors.append("file_hash_or_size_mismatch:" + rel)
            if not HEX64.fullmatch(str(item["sha256"])):
                errors.append("file_sha256_invalid")
    raw = manifest["raw_responses"]
    listed_raw: set[str] = set()
    raw_paths: set[str] = set()
    if not isinstance(raw, list):
        errors.append("raw_responses_invalid")
    else:
        for item in raw:
            if not _keys(item, {"path", "bytes", "sha256"}, "raw_response", errors):
                continue
            try:
                rel = safe_rel(item["path"], "raw_path")
            except CaptureError:
                errors.append("raw_path_invalid")
                continue
            if not rel.startswith("raw/api/") or rel in listed_raw:
                errors.append("raw_path_invalid_or_duplicate")
                continue
            listed_raw.add(rel)
            raw_paths.add(rel)
            path = (root / rel).resolve()
            if not path.is_file() or path.is_symlink():
                errors.append("raw_missing_or_symlink:" + rel)
                continue
            if (
                type(item["bytes"]) is not int
                or path.stat().st_size != item["bytes"]
                or sha256_file(path) != item["sha256"]
            ):
                errors.append("raw_hash_or_size_mismatch:" + rel)
    capture = manifest["capture"]
    if _keys(
        capture, {"api_base", "captured_at_utc", "tool_version", "repository_id"}, "capture", errors
    ):
        if method == "github_api":
            if capture["api_base"] != EXPECTED_API_BASE:
                errors.append("api_base_invalid")
            if not isinstance(capture["captured_at_utc"], str) or not capture["captured_at_utc"]:
                errors.append("captured_at_invalid")
            if capture["tool_version"] != CAPTURE_TOOL_VERSION:
                errors.append("capture_tool_version_mismatch")
            if (
                repo_ok
                and type(repository["id"]) is int
                and capture["repository_id"] != repository["id"]
            ):
                errors.append("capture_repository_id_mismatch")
            if not set(REQUIRED_RAW_RESPONSES).issubset(raw_paths):
                errors.append("required_raw_responses_missing")
        else:
            if capture["api_base"] is not None:
                errors.append("offline_api_base_must_be_null")
            if not isinstance(capture["captured_at_utc"], str) or not capture["captured_at_utc"]:
                errors.append("captured_at_invalid")
            if not isinstance(capture["tool_version"], str) or not capture["tool_version"]:
                errors.append("capture_tool_version_invalid")
            if capture["repository_id"] is not None:
                errors.append("offline_capture_repository_id_must_be_null")
    _sha256sums(root, manifest_path, listed_files, listed_raw, errors)
    if errors:
        result["errors"] = sorted(set(errors))
        return result
    result.update(
        {
            "state": "api_capture_verified" if method == "github_api" else "locally_consistent",
            "ok": True,
            "official_observed": method == "github_api",
            "capture_method": method,
            "api_base": capture["api_base"],
            "repository_id": repository["id"],
            "workflow_id": run["workflow_id"],
            "capture_manifest_sha256": sha256_file(manifest_path),
            "workflow": {
                "run_id": run["id"],
                "run_attempt": run["run_attempt"],
                "workflow_id": run["workflow_id"],
                "head_sha": run["head_sha"],
                "event": run["event"],
                "head_branch": run["head_branch"],
            },
            "required_jobs": {
                ctx: {
                    "id": next(j["id"] for j in jobs if j["name"] == ctx),
                    "conclusion": "success",
                }
                for ctx in REQUIRED_CONTEXTS
            },
            "artifacts_count": len(artifacts),
            "files_count": len(files),
            "attestation": "not_available_pending_P0-10",
        }
    )
    return result
