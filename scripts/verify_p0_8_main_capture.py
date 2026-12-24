#!/usr/bin/env python3
"""Read-only/offline verifier for a synthetic or future P0-8 main capture (PA-6).

Validates a P0-8 capture directory produced by the existing capture tooling
(scripts/p0_8_evidence_capture.py / p0_8_github_capture.py) against the #454
main-capture contract:

* GitHub API capture provenance and a valid capture manifest/SHA256SUMS bundle;
* a main push workflow run (`event=push`, `head_branch=main`) at the exact
  expected main SHA;
* the required `p0-8-evidence` workflow (`.github/workflows/p0-8-evidence.yml`);
* exactly one successful `test` job and one successful `modules` job;
* the `p0-8-evidence-test` artifact containing a valid JUnit XML file and the
  `p0-8-evidence-modules` artifact containing a valid `module-scope.json`;
* artifact digest/size binding to the raw artifact zip, artifact expiry, run ID
  / attempt / workflow bindings, and unique run mapping;
* no PR run impersonating a main run, no duplicate run mapping.

This tool is strictly read-only and offline: it never imports a network client,
never calls GitHub, never runs tests/git/subprocesses and never writes files or
mutates the capture directory. It only prints a JSON report to stdout.

SUCCESS IS STRUCTURAL ONLY. Passing this validator never claims a real P0-8
main capture, `api_capture_verified`, trusted attestation, P0-8/clean-main
acceptance, Release or M1 approval. The #454 workflow scope remains blocked:
`.github/workflows/p0-8-evidence.yml` is not present on main and M2 cannot land
it; a real main push run with the required artifacts does not exist yet.
"""

from __future__ import annotations

import argparse
import io
import json
import stat
import sys
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.p0_8_capture_models import (  # noqa: E402
    EXPECTED_API_BASE,
    EXPECTED_REPOSITORY,
    HEX40,
    MAX_ZIP_ENTRIES,
    CaptureError,
    safe_rel,
    sha256_bytes,
    sha256_file,
)
from scripts.p0_8_capture_validation import validate_capture_bundle  # noqa: E402

OUTPUT_SCHEMA = "p0-8-main-capture-verification-v1"
REQUIRED_WORKFLOW_NAME = "p0-8-evidence"
REQUIRED_WORKFLOW_PATH = ".github/workflows/p0-8-evidence.yml"
JUNIT_ARTIFACT_NAME = "p0-8-evidence-test"
MODULE_SCOPE_ARTIFACT_NAME = "p0-8-evidence-modules"
JUNIT_FILE_NAME = "junit.xml"
MODULE_SCOPE_FILE_NAME = "module-scope.json"
REQUIRED_CONTEXTS = ("test", "modules")
MAX_ZIP_FILE_BYTES = 64 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 256 * 1024 * 1024
MAX_ZIP_RATIO = 100.0
VALIDATION_NOTE = (
    "Structural validation only. No network/GitHub access, no GitHub writes and "
    "no file writes were performed. No real P0-8 main capture, api_capture_verified, "
    "trusted attestation, P0-8 acceptance, Release or M1 approval is claimed. "
    "#454 workflow scope remains blocked; .github/workflows/p0-8-evidence.yml is "
    "not on main."
)


class InputError(ValueError):
    """CLI/input error (exit code 2), distinct from a rejected capture."""


def _parse_iso_utc(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp_missing")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp_timezone_missing")
    return parsed.astimezone(UTC)


def _read_json(path: Path, code: str, errors: list[str]) -> Any | None:
    if not path.is_file() or path.is_symlink():
        errors.append(code)
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        errors.append(code)
        return None


def _zip_entries(data: bytes) -> dict[str, bytes]:
    """Read zip entries in memory with path/encryption/symlink/bomb checks."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ValueError("zip_invalid") from exc
    infos = archive.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise ValueError("zip_too_many_entries")
    entries: dict[str, bytes] = {}
    total = 0
    for info in infos:
        if info.flag_bits & 0x1:
            raise ValueError("zip_encrypted")
        name = info.filename.rstrip("/") if info.is_dir() else info.filename
        try:
            rel = safe_rel(name, "zip_entry")
        except CaptureError as exc:
            raise ValueError("zip_path_invalid") from exc
        mode = (info.external_attr >> 16) & 0o170000
        if stat.S_ISLNK(mode):
            raise ValueError("zip_symlink")
        if info.is_dir():
            continue
        if rel in entries:
            raise ValueError("zip_duplicate_entry")
        if info.file_size > MAX_ZIP_FILE_BYTES:
            raise ValueError("zip_file_too_large")
        if (
            info.compress_size > 0
            and info.file_size > 0
            and (info.file_size / info.compress_size) > MAX_ZIP_RATIO
        ):
            raise ValueError("zip_ratio_too_high")
        total += info.file_size
        if total > MAX_ZIP_TOTAL_BYTES:
            raise ValueError("zip_total_too_large")
        content = archive.read(info)
        if len(content) > MAX_ZIP_FILE_BYTES:
            raise ValueError("zip_file_too_large")
        entries[rel] = content
    return entries


def _validate_junit(data: bytes) -> tuple[bool, str]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False, "encoding_invalid"
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return False, "dtd_or_entity_rejected"
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return False, "xml_invalid"
    tag = root.tag.split("}")[-1]
    if tag not in {"testsuites", "testsuite"}:
        return False, "root_not_junit"
    cases = [node for node in root.iter() if node.tag.split("}")[-1] == "testcase"]
    if not cases:
        return False, "no_testcases"
    return True, ""


def _validate_module_scope(data: bytes) -> tuple[bool, str]:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False, "json_invalid"
    if not isinstance(document, dict):
        return False, "not_object"
    scope_errors = document.get("errors")
    if not isinstance(scope_errors, list):
        return False, "errors_field_invalid"
    if scope_errors:
        return False, "scope_errors_present"
    touched = document.get("touched_modules")
    if (
        not isinstance(touched, list)
        or not touched
        or not all(isinstance(item, str) and item for item in touched)
    ):
        return False, "touched_modules_invalid"
    rows = document.get("files")
    if not isinstance(rows, list):
        return False, "files_invalid"
    for row in rows:
        if not isinstance(row, dict):
            return False, "file_row_invalid"
        if not isinstance(row.get("path"), str) or not row["path"]:
            return False, "file_row_invalid"
        if not isinstance(row.get("module"), str) or not row["module"]:
            return False, "file_row_invalid"
        if not isinstance(row.get("owner"), str) or not row["owner"]:
            return False, "file_row_invalid"
    declared = document.get("declared_module")
    if declared is not None and not isinstance(declared, str):
        return False, "declared_module_invalid"
    base = document.get("base")
    if base is not None and not isinstance(base, str):
        return False, "base_invalid"
    return True, ""


def _has_error(errors: list[str], needle: str) -> bool:
    return any(item == needle or item.startswith(needle + ":") for item in errors)


def _build_checks(
    errors: list[str], *, manifest_present: bool, baseline_ok: bool, method: Any
) -> dict[str, bool]:
    basename = "p0-8-evidence-test"
    modname = "p0-8-evidence-modules"

    def absent(name: str) -> bool:
        return _has_error(errors, "required_artifact_missing:" + name) or _has_error(
            errors, "raw_artifact_missing:" + name
        )

    return {
        "manifest_present": manifest_present,
        "baseline_integrity": manifest_present and baseline_ok,
        "provenance_api_capture": manifest_present
        and method == "github_api"
        and not _has_error(errors, "provenance_not_api_capture")
        and not _has_error(errors, "provenance_invalid"),
        "main_push_event": manifest_present
        and not any(
            code in errors
            for code in (
                "pr_run_impersonation",
                "workflow_event_not_push",
                "workflow_head_branch_not_main",
                "workflow_not_successful",
            )
        ),
        "exact_main_sha": manifest_present
        and not any(
            _has_error(errors, code)
            for code in (
                "main_sha_mismatch",
                "candidate_head_mismatch",
                "job_head_sha_mismatch",
            )
        ),
        "required_workflow": manifest_present
        and not _has_error(errors, "required_workflow_mismatch")
        and not _has_error(errors, "job_workflow_name_mismatch"),
        "test_job_success": manifest_present
        and not any(
            code in errors
            for code in (
                "required_job_missing:test",
                "required_job_not_success:test",
                "required_job_duplicate:test",
            )
        ),
        "modules_job_success": manifest_present
        and not any(
            code in errors
            for code in (
                "required_job_missing:modules",
                "required_job_not_success:modules",
                "required_job_duplicate:modules",
            )
        ),
        "junit_artifact": manifest_present
        and not absent(basename)
        and not _has_error(errors, "junit_artifact_invalid")
        and not _has_error(errors, "required_artifact_duplicate:" + basename),
        "module_scope_artifact": manifest_present
        and not absent(modname)
        and not _has_error(errors, "module_scope_artifact_invalid")
        and not _has_error(errors, "required_artifact_duplicate:" + modname),
        "artifact_digest": manifest_present
        and not any(
            _has_error(errors, code)
            for code in (
                "tampered_artifact",
                "artifact_digest_mismatch",
                "artifact_digest_invalid",
                "artifact_size_mismatch",
            )
        ),
        "run_id": manifest_present
        and not any(
            _has_error(errors, code)
            for code in (
                "run_id_mismatch",
                "run_attempt_mismatch",
                "workflow_id_mismatch",
                "job_run_id_mismatch",
                "job_run_attempt_mismatch",
            )
        ),
        "artifact_not_expired": manifest_present
        and not _has_error(errors, "artifact_expired")
        and not _has_error(errors, "artifact_expiry_invalid"),
        "unique_run_mapping": manifest_present
        and not _has_error(errors, "duplicate_run_mapping"),
    }


def _build_report(
    *,
    expected_main_sha: str,
    expected_run_id: int | None,
    expected_workflow: str,
    expected_workflow_path: str,
    manifest_sha256: str | None,
    manifest_present: bool,
    baseline_ok: bool,
    baseline_errors: list[str],
    method: Any,
    observed_run: dict[str, Any],
    observed_artifacts: dict[str, Any],
    errors: list[str],
) -> dict[str, Any]:
    sorted_errors = sorted(set(errors))
    checks = _build_checks(
        sorted_errors,
        manifest_present=manifest_present,
        baseline_ok=baseline_ok,
        method=method,
    )
    ok = bool(manifest_present and baseline_ok and not sorted_errors)
    return {
        "schema_version": OUTPUT_SCHEMA,
        "ok": ok,
        "errors": sorted_errors,
        "baseline_errors": sorted(set(baseline_errors)),
        "checks": checks,
        "expected": {
            "main_sha": expected_main_sha,
            "run_id": expected_run_id,
            "workflow_name": expected_workflow,
            "workflow_path": expected_workflow_path,
        },
        "observed": {
            "run": observed_run,
            "artifacts": observed_artifacts,
        },
        "provenance": {
            "capture_method": method,
            "capture_manifest_sha256": manifest_sha256,
            "provenance_state": "structural_validation_only_not_real_capture",
            "attestation": "not_available_pending_P0-10",
            "workflow_scope_blocked": True,
            "note": VALIDATION_NOTE,
        },
        "structural_only": True,
        "real_capture_claimed": False,
        "official_capture_claimed": False,
        "p0_8_acceptance_claimed": False,
        "workflow_scope_blocked": True,
        "acceptance_decision": "NOT_ACCEPTED_M1_PENDING",
        "non_claims": [
            "Structural validation only; not a real P0-8 main capture.",
            "No network/GitHub access, no GitHub writes, no file writes.",
            "No api_capture_verified, official capture or trusted attestation claim.",
            "#454 workflow scope remains blocked: p0-8-evidence is not on main.",
            "No P0-8/clean-main acceptance, Release or M1 approval is claimed.",
        ],
    }


def _load_raw_docs(
    root: Path, errors: list[str]
) -> tuple[
    dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], dict[str, Any]
]:
    raw_dir = root / "raw" / "api"
    raw_run = _read_json(raw_dir / "run.json", "raw_run_invalid", errors)
    raw_jobs_doc = _read_json(raw_dir / "jobs-1.json", "raw_jobs_invalid", errors)
    raw_artifacts_doc = _read_json(
        raw_dir / "artifacts-1.json", "raw_artifacts_invalid", errors
    )
    raw_repo = _read_json(raw_dir / "repo.json", "raw_repo_invalid", errors)
    raw_main_ref = _read_json(raw_dir / "main-ref.json", "raw_main_ref_invalid", errors)
    run = raw_run if isinstance(raw_run, dict) else {}
    jobs = (
        raw_jobs_doc.get("jobs")
        if isinstance(raw_jobs_doc, dict) and isinstance(raw_jobs_doc.get("jobs"), list)
        else []
    )
    artifacts = (
        raw_artifacts_doc.get("artifacts")
        if isinstance(raw_artifacts_doc, dict)
        and isinstance(raw_artifacts_doc.get("artifacts"), list)
        else []
    )
    repo = raw_repo if isinstance(raw_repo, dict) else {}
    main_ref = raw_main_ref if isinstance(raw_main_ref, dict) else {}
    return (
        run,
        [item for item in jobs if isinstance(item, dict)],
        [item for item in artifacts if isinstance(item, dict)],
        repo,
        main_ref,
    )


def verify_main_capture(
    capture_dir: str | Path,
    *,
    expected_main_sha: str,
    expected_run_id: int | None = None,
    expected_workflow: str = REQUIRED_WORKFLOW_NAME,
    expected_workflow_path: str = REQUIRED_WORKFLOW_PATH,
    now: str | None = None,
    manifest_path: str | Path | None = None,
    capture_root: str | Path | None = None,
) -> dict[str, Any]:
    """Validate one P0-8 main capture bundle read-only; never claims real capture."""
    if not isinstance(expected_main_sha, str) or not HEX40.fullmatch(expected_main_sha):
        raise InputError("expected_main_sha_invalid")
    if expected_run_id is not None and (
        type(expected_run_id) is not int or expected_run_id <= 0
    ):
        raise InputError("expected_run_id_invalid")
    if not isinstance(expected_workflow, str) or not expected_workflow:
        raise InputError("expected_workflow_invalid")
    if not isinstance(expected_workflow_path, str) or not expected_workflow_path:
        raise InputError("expected_workflow_path_invalid")
    try:
        now_dt = _parse_iso_utc(now) if now is not None else datetime.now(UTC)
    except ValueError as exc:
        raise InputError("now_invalid") from exc

    root = Path(capture_root if capture_root is not None else capture_dir).resolve()
    if not root.is_dir():
        raise InputError("capture_dir_missing")
    manifest_file = (
        Path(manifest_path).resolve()
        if manifest_path is not None
        else root / "capture-manifest.json"
    )
    errors: list[str] = []
    baseline_errors: list[str] = []
    observed_run: dict[str, Any] = {}
    observed_artifacts: dict[str, Any] = {
        "junit": {"name": JUNIT_ARTIFACT_NAME, "present": False},
        "module_scope": {"name": MODULE_SCOPE_ARTIFACT_NAME, "present": False},
    }
    if not manifest_file.is_file() or manifest_file.is_symlink():
        errors.append("manifest_missing")
        return _build_report(
            expected_main_sha=expected_main_sha,
            expected_run_id=expected_run_id,
            expected_workflow=expected_workflow,
            expected_workflow_path=expected_workflow_path,
            manifest_sha256=None,
            manifest_present=False,
            baseline_ok=False,
            baseline_errors=[],
            method=None,
            observed_run=observed_run,
            observed_artifacts=observed_artifacts,
            errors=errors,
        )
    manifest_sha256 = sha256_file(manifest_file)
    manifest = _read_json(manifest_file, "manifest_invalid", errors)
    baseline = validate_capture_bundle(manifest_file, root, expected_main_sha)
    baseline_ok = bool(baseline.get("ok"))
    baseline_errors = [str(item) for item in (baseline.get("errors") or [])]
    if not baseline_ok:
        errors.extend(baseline_errors)
    if not isinstance(manifest, dict):
        errors.append("provenance_invalid")
        return _build_report(
            expected_main_sha=expected_main_sha,
            expected_run_id=expected_run_id,
            expected_workflow=expected_workflow,
            expected_workflow_path=expected_workflow_path,
            manifest_sha256=manifest_sha256,
            manifest_present=True,
            baseline_ok=baseline_ok,
            baseline_errors=baseline_errors,
            method=None,
            observed_run=observed_run,
            observed_artifacts=observed_artifacts,
            errors=errors,
        )
    method = manifest.get("capture_method")
    if method != "github_api":
        errors.append("provenance_not_api_capture")
    for err in baseline_errors:
        if err.startswith(
            (
                "capture_manifest",
                "capture_schema",
                "capture_keys",
                "capture_method",
                "capture_html",
                "capture_",
                "manifest_sha256sums",
                "sha256sums_",
                "repository_",
            )
        ):
            errors.append("provenance_invalid")
            break
    m_run = manifest.get("workflow_run") if isinstance(manifest.get("workflow_run"), dict) else {}
    m_jobs = manifest.get("jobs") if isinstance(manifest.get("jobs"), list) else []
    m_artifacts = manifest.get("artifacts") if isinstance(manifest.get("artifacts"), list) else []
    m_files = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    m_run_id = m_run.get("id")
    m_run_attempt = m_run.get("run_attempt")
    m_workflow_id = m_run.get("workflow_id")
    m_head = m_run.get("head_sha")
    m_event = m_run.get("event")
    m_branch = m_run.get("head_branch")
    if type(m_run_id) is not int or m_run_id <= 0:
        errors.append("run_id_mismatch")
    if type(m_run_attempt) is not int or m_run_attempt <= 0:
        errors.append("run_attempt_mismatch")
    if type(m_workflow_id) is not int or m_workflow_id <= 0:
        errors.append("workflow_id_mismatch")
    if expected_run_id is not None and m_run_id != expected_run_id:
        errors.append("run_id_mismatch")
    if m_head != expected_main_sha:
        errors.append("main_sha_mismatch")
    if m_event != "push":
        errors.append("workflow_event_not_push")
    if m_branch != "main":
        errors.append("workflow_head_branch_not_main")

    raw_run, raw_jobs, raw_artifacts, raw_repo, raw_main_ref = _load_raw_docs(root, errors)
    raw_event = raw_run.get("event")
    raw_branch = raw_run.get("head_branch")
    raw_pull_requests = raw_run.get("pull_requests")
    if (
        raw_event in {"pull_request", "pull_request_target"}
        or (isinstance(raw_pull_requests, list) and raw_pull_requests)
        or (isinstance(raw_branch, str) and raw_branch.startswith("pull/"))
    ):
        errors.append("pr_run_impersonation")
    elif raw_event != "push":
        errors.append("workflow_event_not_push")
    if raw_branch != "main":
        errors.append("workflow_head_branch_not_main")
    if raw_run.get("status") != "completed" or raw_run.get("conclusion") != "success":
        errors.append("workflow_not_successful")
    if raw_run.get("name") != expected_workflow or raw_run.get("path") != expected_workflow_path:
        errors.append("required_workflow_mismatch")
    if raw_run.get("id") != m_run_id:
        errors.append("run_id_mismatch")
    if raw_run.get("run_attempt") != m_run_attempt:
        errors.append("run_attempt_mismatch")
    if raw_run.get("workflow_id") != m_workflow_id:
        errors.append("workflow_id_mismatch")
    if raw_run.get("head_sha") != expected_main_sha:
        errors.append("main_sha_mismatch")
    main_ref_sha = (
        raw_main_ref.get("object", {}).get("sha")
        if isinstance(raw_main_ref.get("object"), dict)
        else None
    )
    if main_ref_sha != expected_main_sha:
        errors.append("main_sha_mismatch")
    if raw_repo.get("full_name") != EXPECTED_REPOSITORY:
        errors.append("provenance_invalid")
    if isinstance(raw_main_ref.get("ref"), str) and raw_main_ref["ref"] != "refs/heads/main":
        errors.append("main_sha_mismatch")
    observed_run = {
        "id": raw_run.get("id", m_run_id),
        "run_attempt": raw_run.get("run_attempt", m_run_attempt),
        "workflow_id": raw_run.get("workflow_id", m_workflow_id),
        "workflow_name": raw_run.get("name"),
        "workflow_path": raw_run.get("path"),
        "event": raw_event,
        "head_branch": raw_branch,
        "head_sha": raw_run.get("head_sha"),
        "conclusion": raw_run.get("conclusion"),
        "main_ref_sha": main_ref_sha,
    }

    # Required test/modules jobs.
    def _index_jobs(jobs: list[Any]) -> dict[str, list[dict[str, Any]]]:
        indexed: dict[str, list[dict[str, Any]]] = {}
        for item in jobs:
            if isinstance(item, dict):
                indexed.setdefault(str(item.get("name")), []).append(item)
        return indexed

    manifest_job_index = _index_jobs(m_jobs)
    raw_job_index = _index_jobs(raw_jobs)
    for context in REQUIRED_CONTEXTS:
        manifest_items = manifest_job_index.get(context, [])
        raw_items = raw_job_index.get(context, [])
        if not manifest_items or not raw_items:
            errors.append("required_job_missing:" + context)
        if len(manifest_items) > 1 or len(raw_items) > 1:
            errors.append("required_job_duplicate:" + context)
        for job in manifest_items + raw_items:
            if job.get("status") != "completed" or job.get("conclusion") != "success":
                errors.append("required_job_not_success:" + context)
        for job in raw_items:
            if job.get("run_id") != m_run_id:
                errors.append("job_run_id_mismatch:" + context)
            if job.get("run_attempt") != m_run_attempt:
                errors.append("job_run_attempt_mismatch:" + context)
            if job.get("head_sha") != expected_main_sha:
                errors.append("job_head_sha_mismatch:" + context)
            if job.get("workflow_name") != expected_workflow:
                errors.append("job_workflow_name_mismatch:" + context)

    # Run mapping consistency across manifest, raw run, raw jobs and raw artifacts.
    run_map: dict[str, set[str]] = {}

    def _map_run(run_id: Any, head_sha: Any) -> None:
        if run_id is None:
            return
        run_map.setdefault(str(run_id), set()).add(str(head_sha))

    _map_run(m_run_id, m_head)
    _map_run(raw_run.get("id"), raw_run.get("head_sha"))
    for job in raw_jobs:
        _map_run(job.get("run_id"), job.get("head_sha"))
    for artifact in raw_artifacts:
        bind = (
            artifact.get("workflow_run")
            if isinstance(artifact.get("workflow_run"), dict)
            else {}
        )
        _map_run(bind.get("id"), bind.get("head_sha"))
    for artifact in m_artifacts:
        if isinstance(artifact, dict):
            _map_run(artifact.get("workflow_run_id"), artifact.get("head_sha"))
    if any(len(values) > 1 for values in run_map.values()):
        errors.append("duplicate_run_mapping")
    if any(key != str(m_run_id) for key in run_map):
        errors.append("duplicate_run_mapping")

    # Required artifacts: JUnit and module scope.
    manifest_art_index: dict[str, list[dict[str, Any]]] = {}
    for item in m_artifacts:
        if isinstance(item, dict):
            manifest_art_index.setdefault(str(item.get("name")), []).append(item)
    raw_art_index: dict[str, list[dict[str, Any]]] = {}
    for item in raw_artifacts:
        raw_art_index.setdefault(str(item.get("name")), []).append(item)

    def _artifact_summary(item: dict[str, Any]) -> dict[str, Any]:
        return {
            "present": True,
            "id": item.get("id"),
            "name": item.get("name"),
            "digest": item.get("digest"),
            "expired": item.get("expired"),
            "expires_at": item.get("expires_at"),
        }

    for key, artifact_name in (
        ("junit", JUNIT_ARTIFACT_NAME),
        ("module_scope", MODULE_SCOPE_ARTIFACT_NAME),
    ):
        manifest_items = manifest_art_index.get(artifact_name, [])
        raw_items = raw_art_index.get(artifact_name, [])
        if not manifest_items or not raw_items:
            errors.append("required_artifact_missing:" + artifact_name)
            if not raw_items:
                errors.append("raw_artifact_missing:" + artifact_name)
            continue
        if len(manifest_items) > 1 or len(raw_items) > 1:
            errors.append("required_artifact_duplicate:" + artifact_name)
        m_art = manifest_items[0]
        r_art = raw_items[0]
        observed_artifacts[key] = _artifact_summary(r_art)
        if m_art.get("id") != r_art.get("id"):
            errors.append("artifact_identity_mismatch:" + artifact_name)
            errors.append("tampered_artifact:" + artifact_name)
        artifact_id = r_art.get("id")
        if type(artifact_id) is not int or artifact_id <= 0:
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_id_invalid:" + artifact_name)
            continue
        m_digest = m_art.get("digest")
        r_digest = r_art.get("digest")
        if (
            not isinstance(r_digest, str)
            or not r_digest.startswith("sha256:")
            or len(r_digest) != 71
        ):
            errors.append("artifact_digest_invalid:" + artifact_name)
        if m_digest != r_digest:
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_digest_mismatch:" + artifact_name)
        if r_art.get("expired") is not False or m_art.get("expired") is not False:
            errors.append("artifact_expired:" + artifact_name)
        try:
            expires_at = _parse_iso_utc(r_art.get("expires_at"))
        except ValueError:
            errors.append("artifact_expiry_invalid:" + artifact_name)
        else:
            if expires_at <= now_dt:
                errors.append("artifact_expired:" + artifact_name)
        if isinstance(m_art.get("expires_at"), str):
            try:
                manifest_expires = _parse_iso_utc(m_art["expires_at"])
            except ValueError:
                errors.append("artifact_expiry_invalid:" + artifact_name)
            else:
                if manifest_expires <= now_dt:
                    errors.append("artifact_expired:" + artifact_name)
        raw_bind = (
            r_art.get("workflow_run") if isinstance(r_art.get("workflow_run"), dict) else {}
        )
        if (
            raw_bind.get("id") != m_run_id
            or raw_bind.get("head_sha") != expected_main_sha
            or raw_bind.get("head_branch") != "main"
            or m_art.get("workflow_run_id") != m_run_id
            or m_art.get("head_sha") != expected_main_sha
        ):
            errors.append("artifact_run_binding_mismatch:" + artifact_name)
        expected_url = (
            EXPECTED_API_BASE
            + "/repos/"
            + EXPECTED_REPOSITORY
            + "/actions/artifacts/"
            + str(artifact_id)
            + "/zip"
        )
        if r_art.get("archive_download_url") != expected_url:
            errors.append("artifact_archive_url_invalid:" + artifact_name)
        zip_path = root / "raw" / "api" / ("artifact-" + str(artifact_id) + ".zip")
        if not zip_path.is_file() or zip_path.is_symlink():
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_zip_missing:" + artifact_name)
            continue
        zip_bytes = zip_path.read_bytes()
        actual_digest = "sha256:" + sha256_bytes(zip_bytes)
        if actual_digest != r_digest or actual_digest != m_digest:
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_digest_mismatch:" + artifact_name)
        if (
            r_art.get("size_in_bytes") != len(zip_bytes)
            or m_art.get("size_in_bytes") != len(zip_bytes)
        ):
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_size_mismatch:" + artifact_name)
        try:
            zip_entries = _zip_entries(zip_bytes)
        except ValueError as exc:
            errors.append("tampered_artifact:" + artifact_name)
            errors.append("artifact_zip_invalid:" + artifact_name + ":" + str(exc))
            continue
        expected_entries: dict[str, dict[str, Any]] = {}
        prefix = "files/artifact-" + str(artifact_id) + "/"
        for item in m_files:
            if not isinstance(item, dict) or item.get("artifact_id") != artifact_id:
                continue
            path = item.get("path")
            if not isinstance(path, str) or not path.startswith(prefix):
                errors.append("tampered_artifact:" + artifact_name)
                continue
            expected_entries[path[len(prefix) :]] = item
        if set(zip_entries) != set(expected_entries):
            errors.append("tampered_artifact:" + artifact_name)
        else:
            for rel, content in zip_entries.items():
                item = expected_entries[rel]
                if item.get("sha256") != sha256_bytes(content) or item.get("bytes") != len(content):
                    errors.append("tampered_artifact:" + artifact_name)
        if key == "junit":
            junit_entries = [
                rel for rel in zip_entries if rel.split("/")[-1] == JUNIT_FILE_NAME
            ]
            if not junit_entries:
                errors.append("junit_artifact_invalid:missing_" + JUNIT_FILE_NAME)
            else:
                valid, reason = _validate_junit(zip_entries[junit_entries[0]])
                if not valid:
                    errors.append("junit_artifact_invalid:" + reason)
        else:
            scope_entries = [
                rel for rel in zip_entries if rel.split("/")[-1] == MODULE_SCOPE_FILE_NAME
            ]
            if not scope_entries:
                errors.append(
                    "module_scope_artifact_invalid:missing_" + MODULE_SCOPE_FILE_NAME
                )
            else:
                valid, reason = _validate_module_scope(zip_entries[scope_entries[0]])
                if not valid:
                    errors.append("module_scope_artifact_invalid:" + reason)

    for artifact in raw_artifacts:
        bind = (
            artifact.get("workflow_run")
            if isinstance(artifact.get("workflow_run"), dict)
            else {}
        )
        if (
            bind.get("id") != m_run_id
            or bind.get("head_sha") != expected_main_sha
            or bind.get("head_branch") != "main"
        ):
            errors.append("artifact_run_binding_mismatch:" + str(artifact.get("name")))
    if (
        not isinstance(raw_run.get("html_url"), str)
        or "/actions/runs/" not in str(raw_run.get("html_url"))
    ):
        errors.append("workflow_html_url_invalid")
    return _build_report(
        expected_main_sha=expected_main_sha,
        expected_run_id=expected_run_id,
        expected_workflow=expected_workflow,
        expected_workflow_path=expected_workflow_path,
        manifest_sha256=manifest_sha256,
        manifest_present=True,
        baseline_ok=baseline_ok,
        baseline_errors=baseline_errors,
        method=method,
        observed_run=observed_run,
        observed_artifacts=observed_artifacts,
        errors=errors,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only/offline structural verifier for a synthetic or future P0-8 "
            "main capture bundle. Success never claims a real P0-8 capture."
        )
    )
    parser.add_argument("--capture-dir", help="capture bundle root directory")
    parser.add_argument(
        "--manifest", help="capture manifest path (default: DIR/capture-manifest.json)"
    )
    parser.add_argument(
        "--capture-root", help="capture root when --manifest is outside --capture-dir"
    )
    parser.add_argument(
        "--expected-main-sha",
        "--candidate-head",
        dest="expected_main_sha",
        required=True,
        help="exact 40-hex main SHA the captured run must match",
    )
    parser.add_argument(
        "--expected-run-id",
        "--run-id",
        dest="expected_run_id",
        type=int,
        help="expected workflow run ID (optional; consistency is always checked)",
    )
    parser.add_argument("--expected-workflow", default=REQUIRED_WORKFLOW_NAME)
    parser.add_argument("--expected-workflow-path", default=REQUIRED_WORKFLOW_PATH)
    parser.add_argument("--now", help="ISO-8601 UTC timestamp for expiry checks (tests)")
    args = parser.parse_args(argv)
    try:
        if args.manifest and not args.capture_dir and not args.capture_root:
            raise InputError("capture_root_required_with_manifest")
        if not args.capture_dir and not args.manifest:
            raise InputError("capture_dir_or_manifest_required")
        root = Path(args.capture_dir) if args.capture_dir else Path(args.capture_root or ".")
        report = verify_main_capture(
            root,
            expected_main_sha=args.expected_main_sha,
            expected_run_id=args.expected_run_id,
            expected_workflow=args.expected_workflow,
            expected_workflow_path=args.expected_workflow_path,
            now=args.now,
            manifest_path=args.manifest,
            capture_root=args.capture_root,
        )
    except InputError as exc:
        print(
            json.dumps(
                {"error": "main_capture_input_error", "detail": str(exc)},
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
