"""P0-8 evidence capture CLI entry: offline build, validate, and GitHub API capture."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from scripts.p0_8_capture_models import (
    CAPTURE_SCHEMA,
    CAPTURE_TOOL_VERSION,
    EXPECTED_REPOSITORY,
    CaptureError,
    canonical_json,
    safe_rel,
    sha256_bytes,
    sha256_file,
)
from scripts.p0_8_capture_validation import validate_capture_bundle
from scripts.p0_8_github_capture import UrllibGitHubClient, capture_run

__all__ = [
    "CAPTURE_SCHEMA",
    "CaptureError",
    "EXPECTED_REPOSITORY",
    "build_manifest",
    "validate_capture_bundle",
    "main",
]


def _read_json(path: Path, label: str) -> Any:
    if not path.is_file():
        raise CaptureError(label + "_missing")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CaptureError(label + "_invalid") from exc


def build_manifest(snapshot_dir: Path, *, candidate_head: str | None = None) -> dict[str, Any]:
    """Build an OFFLINE locally-consistent v2 manifest (never official provenance)."""
    root = Path(snapshot_dir).resolve()
    run = _read_json(root / "workflow_run.json", "workflow_run")
    jobs_doc = _read_json(root / "jobs.json", "jobs")
    artifacts_doc = _read_json(root / "artifacts.json", "artifacts")
    files_doc = _read_json(root / "files.json", "files")
    if (
        not isinstance(run, dict)
        or not isinstance(jobs_doc, (dict, list))
        or not isinstance(artifacts_doc, (dict, list))
        or not isinstance(files_doc, list)
    ):
        raise CaptureError("snapshot_document_invalid")
    jobs = jobs_doc.get("jobs") if isinstance(jobs_doc, dict) else jobs_doc
    artifacts = artifacts_doc.get("artifacts") if isinstance(artifacts_doc, dict) else artifacts_doc
    if not isinstance(jobs, list) or not isinstance(artifacts, list):
        raise CaptureError("snapshot_lists_invalid")
    repo_raw = run.get("repository")
    full_name = repo_raw.get("full_name") if isinstance(repo_raw, dict) else repo_raw
    if not isinstance(full_name, str) or not full_name:
        raise CaptureError("repository_missing")
    head_sha = run.get("head_sha")
    if candidate_head is not None and head_sha != candidate_head:
        raise CaptureError("candidate_head_mismatch")
    run_id = run.get("run_id")
    attempt = run.get("run_attempt", 1)
    workflow = {
        "id": run_id,
        "run_attempt": attempt,
        "workflow_id": run.get("workflow_id", 1),
        "event": run.get("event"),
        "head_branch": run.get(
            "head_branch", "main" if run.get("ref") == "refs/heads/main" else None
        ),
        "head_sha": head_sha,
        "status": run.get("status"),
        "conclusion": run.get("conclusion"),
        "html_url": run.get("html_url", "https://example.invalid/run/" + str(run_id)),
    }
    manifest_artifacts = []
    artifact_ids: set[int] = set()
    for item in artifacts:
        if not isinstance(item, dict):
            raise CaptureError("artifact_invalid")
        for key in ("id", "name", "size_in_bytes", "digest"):
            if key not in item:
                raise CaptureError("artifact_fields_missing")
        artifact_id = item["id"]
        if type(artifact_id) is not int or artifact_id in artifact_ids:
            raise CaptureError("artifact_id_invalid")
        artifact_ids.add(artifact_id)
        manifest_artifacts.append(
            {
                "id": artifact_id,
                "name": item["name"],
                "size_in_bytes": item["size_in_bytes"],
                "digest": item["digest"],
                "expired": bool(item.get("expired", False)),
                "archive_download_url": item.get(
                    "archive_download_url", "https://example.invalid/artifacts/" + str(artifact_id)
                ),
                "workflow_run_id": item.get("workflow_run_id", run_id),
                "head_sha": item.get("head_sha", head_sha),
            }
        )
    manifest_files = []
    seen_paths: set[str] = set()
    for entry in files_doc:
        if not isinstance(entry, dict):
            raise CaptureError("file_entry_invalid")
        rel = safe_rel(entry.get("path"), "file_path")
        if not rel.startswith("files/") or rel in seen_paths:
            raise CaptureError("file_path_invalid_or_duplicate")
        seen_paths.add(rel)
        artifact_id = entry.get("artifact_id")
        if artifact_id is not None and artifact_id not in artifact_ids:
            raise CaptureError("file_artifact_missing")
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
                "sha256": sha256_file(path),
            }
        )
    manifest_jobs = []
    for job in jobs:
        if not isinstance(job, dict):
            raise CaptureError("job_invalid")
        for key in ("id", "name", "status", "conclusion"):
            if key not in job:
                raise CaptureError("job_fields_missing")
        manifest_jobs.append(
            {
                "id": job["id"],
                "name": job["name"],
                "status": job["status"],
                "conclusion": job["conclusion"],
                "run_attempt": job.get("run_attempt", attempt),
                "html_url": job.get("html_url", "https://example.invalid/job/" + str(job["id"])),
            }
        )
    manifest: dict[str, Any] = {
        "schema_version": CAPTURE_SCHEMA,
        "capture_method": "offline_local",
        "repository": {"id": None, "full_name": full_name},
        "workflow_run": workflow,
        "required_contexts": ["test", "modules"],
        "jobs": manifest_jobs,
        "artifacts": manifest_artifacts,
        "files": manifest_files,
        "raw_responses": [],
        "capture": {
            "api_base": None,
            "captured_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool_version": CAPTURE_TOOL_VERSION,
            "repository_id": None,
        },
    }
    manifest["manifest_sha256"] = sha256_bytes(canonical_json(manifest).encode("utf-8"))
    (root / "capture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [f"{sha256_file(root / 'capture-manifest.json')}  capture-manifest.json"]
    for item in manifest_files:
        lines.append(f"{item['sha256']}  {item['path']}")
    (root / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline/local P0-8 evidence capture tool (non-production)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--snapshot-dir", required=True)
    b.add_argument("--candidate-head")
    b.add_argument("--out")
    v = sub.add_parser("validate")
    v.add_argument("--manifest", required=True)
    v.add_argument("--capture-root", required=True)
    v.add_argument("--candidate-head", required=True)
    c = sub.add_parser("capture")
    c.add_argument("--run-id", type=int, required=True)
    c.add_argument("--expected-head", required=True)
    c.add_argument("--out-dir", required=True)
    c.add_argument("--repository", default=EXPECTED_REPOSITORY)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_manifest(Path(args.snapshot_dir), candidate_head=args.candidate_head)
            text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            sys.stdout.write(text)
            return 0
        if args.command == "validate":
            result = validate_capture_bundle(
                Path(args.manifest), Path(args.capture_root), args.candidate_head
            )
            sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
            return 0 if result["ok"] else 3
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        client = UrllibGitHubClient(token)
        manifest = capture_run(
            client,
            repository=args.repository,
            run_id=args.run_id,
            expected_head=args.expected_head,
            out_dir=Path(args.out_dir),
        )
        sys.stdout.write(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        return 0
    except CaptureError as exc:
        print(json.dumps({"error": "capture_error", "detail": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
