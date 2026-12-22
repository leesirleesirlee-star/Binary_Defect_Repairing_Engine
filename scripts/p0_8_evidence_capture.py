"""Offline P0-8 evidence capture manifest builder/validator (module:infra)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

CAPTURE_SCHEMA = "p0-8-evidence-capture-v1"
EXPECTED_REPOSITORY = "leesirleesirlee-star/Binary_Defect_Repairing_Engine"
REQUIRED_CONTEXTS = ("test", "modules")
HEX40 = __import__("re").compile(r"^[0-9a-f]{40}$")
HEX64 = __import__("re").compile(r"^[0-9a-f]{64}$")


class CaptureError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha256_bytes(data: bytes) -> str:
    return __import__("hashlib").sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    import hashlib

    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path, label: str) -> Any:
    if not path.is_file():
        raise CaptureError(label + "_missing")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CaptureError(label + "_invalid") from exc


def _safe_rel(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value.startswith("/") or "\\" in value:
        raise CaptureError(label + "_invalid")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CaptureError(label + "_invalid")
    return value


def _job_dict(job: Any) -> dict[str, Any]:
    if not isinstance(job, dict):
        raise CaptureError("job_invalid")
    required = ("id", "name", "status", "conclusion", "html_url")
    if any(k not in job for k in required):
        raise CaptureError("job_fields_missing")
    return {k: job[k] for k in required}


def build_manifest(snapshot_dir: Path, *, candidate_head: str | None = None) -> dict[str, Any]:
    root = snapshot_dir.resolve()
    run = _load_json(root / "workflow_run.json", "workflow_run")
    jobs_doc = _load_json(root / "jobs.json", "jobs")
    artifacts_doc = _load_json(root / "artifacts.json", "artifacts")
    files_doc = _load_json(root / "files.json", "files")
    if not isinstance(run, dict):
        raise CaptureError("workflow_run_invalid")
    jobs = jobs_doc.get("jobs") if isinstance(jobs_doc, dict) else jobs_doc
    artifacts = artifacts_doc.get("artifacts") if isinstance(artifacts_doc, dict) else artifacts_doc
    if (
        not isinstance(jobs, list)
        or not isinstance(artifacts, list)
        or not isinstance(files_doc, list)
    ):
        raise CaptureError("snapshot_lists_invalid")
    workflow = {
        key: run.get(key)
        for key in (
            "run_id",
            "run_attempt",
            "run_url",
            "workflow_name",
            "event",
            "ref",
            "head_sha",
            "status",
            "conclusion",
        )
    }
    if candidate_head is not None and workflow["head_sha"] != candidate_head:
        raise CaptureError("candidate_head_mismatch")
    manifest_artifacts = []
    artifact_ids = set()
    for item in artifacts:
        if not isinstance(item, dict):
            raise CaptureError("artifact_invalid")
        for key in ("id", "name", "size_in_bytes", "digest", "archive_download_url"):
            if key not in item:
                raise CaptureError("artifact_fields_missing")
        if item["id"] in artifact_ids:
            raise CaptureError("artifact_duplicate_id")
        artifact_ids.add(item["id"])
        manifest_artifacts.append(
            {k: item[k] for k in ("id", "name", "size_in_bytes", "digest", "archive_download_url")}
        )
    manifest_files = []
    seen_paths = set()
    referenced_artifacts = set()
    for entry in files_doc:
        if not isinstance(entry, dict):
            raise CaptureError("file_entry_invalid")
        rel = _safe_rel(entry.get("path"), "file_path")
        if not rel.startswith("files/"):
            raise CaptureError("file_path_outside_files")
        if rel in seen_paths:
            raise CaptureError("file_duplicate")
        seen_paths.add(rel)
        artifact_id = entry.get("artifact_id")
        if artifact_id is not None and artifact_id not in artifact_ids:
            raise CaptureError("file_artifact_missing")
        if artifact_id is not None:
            referenced_artifacts.add(artifact_id)
        path = (root / rel).resolve()
        try:
            path.relative_to(root)
        except ValueError as exc:
            raise CaptureError("file_path_escape") from exc
        if not path.is_file() or path.is_symlink():
            raise CaptureError("file_missing_or_symlink")
        manifest_files.append(
            {
                "artifact_id": artifact_id,
                "path": rel,
                "bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )
    if referenced_artifacts != artifact_ids:
        raise CaptureError("artifact_without_files")
    manifest = {
        "schema_version": CAPTURE_SCHEMA,
        "repository": run.get("repository"),
        "candidate_head": workflow["head_sha"],
        "workflow": workflow,
        "required_contexts": list(REQUIRED_CONTEXTS),
        "jobs": [_job_dict(j) for j in jobs],
        "artifacts": manifest_artifacts,
        "files": manifest_files,
    }
    manifest["manifest_sha256"] = _sha256_bytes(canonical_json(manifest).encode("utf-8"))
    (root / "capture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [f"{_sha256_file(root / 'capture-manifest.json')}  capture-manifest.json"]
    for item in manifest_files:
        lines.append(f"{item['sha256']}  {item['path']}")
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def validate_capture_bundle(
    manifest_path: Path,
    capture_root: Path,
    candidate_head: str,
    *,
    expected_repository: str = EXPECTED_REPOSITORY,
) -> dict[str, Any]:
    errors: list[str] = []
    root = capture_root.resolve()
    result: dict[str, Any] = {
        "state": "untrusted_observed_input",
        "ok": False,
        "errors": errors,
        "official_observed": False,
    }
    try:
        manifest_path = manifest_path.resolve()
        manifest_path.relative_to(root)
        manifest = _load_json(manifest_path, "capture_manifest")
    except (CaptureError, ValueError) as exc:
        errors.append("capture_manifest_unreadable_or_outside_root:" + str(exc))
        return result
    if not isinstance(manifest, dict):
        errors.append("capture_manifest_not_object")
        return result
    needed = {
        "schema_version",
        "repository",
        "candidate_head",
        "workflow",
        "required_contexts",
        "jobs",
        "artifacts",
        "files",
        "manifest_sha256",
    }
    if set(manifest) != needed:
        errors.append("capture_manifest_keys_invalid")
        return result
    recorded_hash = manifest.get("manifest_sha256")
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if not isinstance(recorded_hash, str) or recorded_hash != _sha256_bytes(
        canonical_json(body).encode("utf-8")
    ):
        errors.append("capture_manifest_sha256_mismatch")
    if manifest.get("schema_version") != CAPTURE_SCHEMA:
        errors.append("capture_schema_invalid")
    if manifest.get("repository") != expected_repository:
        errors.append("repository_identity_mismatch")
    if manifest.get("candidate_head") != candidate_head or not HEX40.fullmatch(str(candidate_head)):
        errors.append("candidate_head_mismatch")
    workflow = manifest.get("workflow")
    if not isinstance(workflow, dict):
        errors.append("workflow_invalid")
    else:
        if workflow.get("event") != "push":
            errors.append("workflow_event_not_push")
        if workflow.get("ref") != "refs/heads/main":
            errors.append("workflow_ref_not_main")
        if workflow.get("status") != "completed" or workflow.get("conclusion") != "success":
            errors.append("workflow_not_successful")
        if workflow.get("head_sha") != candidate_head or not HEX40.fullmatch(
            str(workflow.get("head_sha"))
        ):
            errors.append("workflow_head_sha_mismatch")
        if (
            type(workflow.get("run_id")) is not int
            or workflow["run_id"] <= 0
            or type(workflow.get("run_attempt")) is not int
            or workflow["run_attempt"] <= 0
        ):
            errors.append("workflow_run_identity_invalid")
        if (
            not isinstance(workflow.get("workflow_name"), str)
            or not workflow["workflow_name"]
            or not isinstance(workflow.get("run_url"), str)
            or not workflow["run_url"]
        ):
            errors.append("workflow_metadata_invalid")
    if manifest.get("required_contexts") != list(REQUIRED_CONTEXTS):
        errors.append("required_contexts_invalid")
    jobs = manifest.get("jobs")
    job_names: dict[str, dict[str, Any]] = {}
    if not isinstance(jobs, list):
        errors.append("jobs_invalid")
    else:
        seen_ids = set()
        for job in jobs:
            if not isinstance(job, dict) or set(job) != {
                "id",
                "name",
                "status",
                "conclusion",
                "html_url",
            }:
                errors.append("job_shape_invalid")
                continue
            if job["id"] in seen_ids or type(job["id"]) is not int:
                errors.append("job_id_invalid")
            seen_ids.add(job["id"])
            if job["name"] in job_names:
                errors.append("job_duplicate_name")
            job_names[job["name"]] = job
        for ctx in REQUIRED_CONTEXTS:
            job = job_names.get(ctx)
            if job is None:
                errors.append("required_job_missing:" + ctx)
            elif job.get("status") != "completed" or job.get("conclusion") != "success":
                errors.append("required_job_not_success:" + ctx)
    artifacts = manifest.get("artifacts")
    artifact_ids: set[int] = set()
    if not isinstance(artifacts, list):
        errors.append("artifacts_invalid")
    else:
        for item in artifacts:
            if not isinstance(item, dict) or set(item) != {
                "id",
                "name",
                "size_in_bytes",
                "digest",
                "archive_download_url",
            }:
                errors.append("artifact_shape_invalid")
                continue
            if type(item["id"]) is not int or item["id"] in artifact_ids:
                errors.append("artifact_id_invalid")
            artifact_ids.add(item["id"])
    files = manifest.get("files")
    file_paths: set[str] = set()
    if not isinstance(files, list):
        errors.append("files_invalid")
    else:
        for item in files:
            if not isinstance(item, dict) or set(item) != {
                "artifact_id",
                "path",
                "bytes",
                "sha256",
            }:
                errors.append("file_shape_invalid")
                continue
            try:
                rel = _safe_rel(item["path"], "file_path")
            except CaptureError:
                errors.append("file_path_invalid")
                continue
            if not rel.startswith("files/") or rel in file_paths:
                errors.append("file_path_invalid_or_duplicate")
                continue
            file_paths.add(rel)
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
            if type(item["bytes"]) is not int or path.stat().st_size != item["bytes"]:
                errors.append("file_size_mismatch")
            if not HEX64.fullmatch(str(item["sha256"])) or _sha256_file(path) != item["sha256"]:
                errors.append("file_sha256_mismatch")
    # SHA256SUMS must cover manifest + files and no unlisted files under files/
    sums_path = root / "SHA256SUMS"
    listed: dict[str, str] = {}
    if not sums_path.is_file():
        errors.append("sha256sums_missing")
    else:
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
            if not path.is_file() or path.is_symlink() or _sha256_file(path) != digest:
                errors.append("sha256sums_hash_mismatch:" + rel)
        manifest_rel = manifest_path.relative_to(root).as_posix()
        if manifest_rel not in listed:
            errors.append("manifest_not_in_sha256sums")
        if listed.get(manifest_rel) != _sha256_file(manifest_path):
            errors.append("manifest_sha256sums_mismatch")
        for rel in file_paths:
            if rel not in listed:
                errors.append("file_not_in_sha256sums:" + rel)
        files_dir = root / "files"
        if files_dir.is_dir():
            for actual in files_dir.rglob("*"):
                if actual.is_symlink():
                    errors.append("extra_symlink_in_files")
                elif actual.is_file():
                    rel = actual.relative_to(root).as_posix()
                    if rel not in file_paths:
                        errors.append("extra_file_in_bundle:" + rel)
    if errors:
        result["errors"] = sorted(set(errors))
        return result
    result.update(
        {
            "state": "verified_capture_manifest",
            "ok": True,
            "official_observed": True,
            "capture_manifest_sha256": _sha256_file(manifest_path),
            "workflow": {
                "run_id": workflow.get("run_id"),
                "run_attempt": workflow.get("run_attempt"),
                "head_sha": workflow.get("head_sha"),
                "event": workflow.get("event"),
                "ref": workflow.get("ref"),
            },
            "required_jobs": {
                ctx: {"id": job_names[ctx]["id"], "conclusion": job_names[ctx]["conclusion"]}
                for ctx in REQUIRED_CONTEXTS
            },
            "artifacts_count": len(artifacts),
            "files_count": len(files),
        }
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline P0-8 evidence capture manifest tool")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--snapshot-dir", required=True)
    b.add_argument("--candidate-head")
    b.add_argument("--out")
    v = sub.add_parser("validate")
    v.add_argument("--manifest", required=True)
    v.add_argument("--capture-root", required=True)
    v.add_argument("--candidate-head", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_manifest(Path(args.snapshot_dir), candidate_head=args.candidate_head)
            text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            sys.stdout.write(text)
            return 0
        result = validate_capture_bundle(
            Path(args.manifest), Path(args.capture_root), args.candidate_head
        )
        sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
        return 0 if result["ok"] else 3
    except CaptureError as exc:
        print(json.dumps({"error": "capture_error", "detail": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
