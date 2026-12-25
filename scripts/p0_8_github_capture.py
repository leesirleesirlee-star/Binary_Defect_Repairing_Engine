"""Real GitHub API capture for P0-8 evidence (module:infra, read-only GET)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from scripts.p0_8_capture_models import (
    CAPTURE_SCHEMA,
    CAPTURE_TOOL_VERSION,
    EXPECTED_API_BASE,
    EXPECTED_REPOSITORY,
    HEX40,
    REQUIRED_CONTEXTS,
    CaptureError,
    canonical_json,
    extract_zip_safely,
    parse_json_bytes,
    sha256_bytes,
    sha256_file,
)


class CaptureClient(Protocol):
    def get_bytes(self, path: str, accept: str) -> bytes: ...


class UrllibGitHubClient:
    """Read-only GitHub REST client with a fixed API base and no token logging."""

    def __init__(self, token: str | None = None, *, timeout: float = 40.0) -> None:
        self._token = token
        self._timeout = timeout

    def get_bytes(self, path: str, accept: str = "application/vnd.github+json") -> bytes:
        if not path.startswith("/") or "://" in path or ".." in path.split("?")[0].split("/"):
            raise CaptureError("api_path_invalid")
        headers = {"Accept": accept, "User-Agent": "bdre-p0-8-capture"}
        if self._token:
            headers["Authorization"] = "Bearer " + self._token
        request = urllib.request.Request(EXPECTED_API_BASE + path, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            raise CaptureError("github_api_http_" + str(exc.code)) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise CaptureError("github_api_unreachable") from exc


def _get_json(
    client: CaptureClient,
    path: str,
    raw_dir: Path,
    raw_name: str,
    raw_responses: list[dict[str, Any]],
) -> Any:
    data = client.get_bytes(path, "application/vnd.github+json")
    rel = "raw/api/" + raw_name
    target = raw_dir / raw_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    raw_responses.append({"path": rel, "bytes": len(data), "sha256": sha256_bytes(data)})
    return parse_json_bytes(data, raw_name)


def _paged(
    client: CaptureClient,
    path_base: str,
    raw_dir: Path,
    raw_prefix: str,
    raw_responses: list[dict[str, Any]],
    key: str,
) -> tuple[list[Any], list[bytes]]:
    items: list[Any] = []
    pages: list[bytes] = []
    total_count: int | None = None
    for page in range(1, 51):
        sep = "&" if "?" in path_base else "?"
        path = path_base + sep + "per_page=100&page=" + str(page)
        raw_name = raw_prefix + "-" + str(page) + ".json"
        data = client.get_bytes(path, "application/vnd.github+json")
        (raw_dir / raw_name).parent.mkdir(parents=True, exist_ok=True)
        (raw_dir / raw_name).write_bytes(data)
        raw_responses.append(
            {"path": "raw/api/" + raw_name, "bytes": len(data), "sha256": sha256_bytes(data)}
        )
        pages.append(data)
        doc = parse_json_bytes(data, raw_name)
        if not isinstance(doc, dict) or not isinstance(doc.get(key), list):
            raise CaptureError("api_" + key + "_invalid")
        if isinstance(doc.get("total_count"), int):
            if total_count is None:
                total_count = doc["total_count"]
            elif total_count != doc["total_count"]:
                raise CaptureError("api_" + key + "_total_count_changed")
        items.extend(doc[key])
        if len(doc[key]) < 100:
            break
    else:
        raise CaptureError("api_" + key + "_pagination_limit")
    if total_count is not None and total_count != len(items):
        raise CaptureError("api_" + key + "_pagination_incomplete")
    return items, pages


def capture_run(
    client: CaptureClient,
    *,
    repository: str = EXPECTED_REPOSITORY,
    run_id: int,
    expected_head: str,
    out_dir: Path,
    token: str | None = None,
) -> dict[str, Any]:
    """Capture one official main CI run; no test execution and no writes outside out_dir."""
    del token  # never persisted/logged; client owns authorization
    if not isinstance(repository, str) or repository.count("/") != 1:
        raise CaptureError("repository_invalid")
    if type(run_id) is not int or run_id <= 0:
        raise CaptureError("run_id_invalid")
    if not HEX40.fullmatch(str(expected_head)):
        raise CaptureError("expected_head_invalid")
    out = Path(out_dir)
    if out.exists() and any(out.iterdir()):
        raise CaptureError("output_dir_not_empty")
    out.mkdir(parents=True, exist_ok=True)
    raw_dir = out / "raw" / "api"
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_responses: list[dict[str, Any]] = []
    repo_path = "/repos/" + repository
    repo = _get_json(client, repo_path, raw_dir, "repo.json", raw_responses)
    if (
        not isinstance(repo, dict)
        or repo.get("full_name") != repository
        or type(repo.get("id")) is not int
    ):
        raise CaptureError("repository_identity_invalid")
    repo_id = repo["id"]
    run_path = repo_path + "/actions/runs/" + str(run_id)
    run = _get_json(client, run_path, raw_dir, "run.json", raw_responses)
    if not isinstance(run, dict):
        raise CaptureError("run_invalid")
    if run.get("id") != run_id:
        raise CaptureError("run_id_mismatch")
    run_repo = run.get("repository")
    if isinstance(run_repo, dict) and run_repo.get("id") != repo_id:
        raise CaptureError("run_repository_id_mismatch")
    if not isinstance(run.get("run_attempt"), int) or run["run_attempt"] <= 0:
        raise CaptureError("run_attempt_invalid")
    if not isinstance(run.get("workflow_id"), int) or run["workflow_id"] <= 0:
        raise CaptureError("workflow_id_invalid")
    if run.get("event") != "push":
        raise CaptureError("run_event_not_push")
    if run.get("head_branch") != "main":
        raise CaptureError("run_head_branch_not_main")
    if run.get("head_sha") != expected_head:
        raise CaptureError("run_head_sha_mismatch")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        raise CaptureError("run_not_successful")
    html_url = run.get("html_url")
    if not isinstance(html_url, str) or not html_url:
        raise CaptureError("run_html_url_invalid")
    jobs, _ = _paged(client, run_path + "/jobs", raw_dir, "jobs", raw_responses, "jobs")
    manifest_jobs = []
    seen_job_ids: set[int] = set()
    names: dict[str, int] = {}
    for job in jobs:
        if not isinstance(job, dict):
            raise CaptureError("job_invalid")
        if job.get("run_id") != run_id or job.get("run_attempt") != run["run_attempt"]:
            raise CaptureError("job_run_attempt_mismatch")
        if type(job.get("id")) is not int or job["id"] <= 0 or job["id"] in seen_job_ids:
            raise CaptureError("job_id_invalid")
        seen_job_ids.add(job["id"])
        if not isinstance(job.get("name"), str):
            raise CaptureError("job_name_invalid")
        names[job["name"]] = names.get(job["name"], 0) + 1
        manifest_jobs.append(
            {
                "id": job["id"],
                "name": job["name"],
                "status": job.get("status"),
                "conclusion": job.get("conclusion"),
                "run_attempt": job.get("run_attempt"),
                "html_url": job.get("html_url"),
            }
        )
    for ctx in REQUIRED_CONTEXTS:
        if names.get(ctx, 0) != 1:
            raise CaptureError("required_job_count_invalid:" + ctx)
        job = next(j for j in manifest_jobs if j["name"] == ctx)
        if job["status"] != "completed" or job["conclusion"] != "success":
            raise CaptureError("required_job_not_success:" + ctx)
    artifacts, _ = _paged(
        client, run_path + "/artifacts", raw_dir, "artifacts", raw_responses, "artifacts"
    )
    manifest_artifacts = []
    files: list[dict[str, Any]] = []
    for art in artifacts:
        if not isinstance(art, dict):
            raise CaptureError("artifact_invalid")
        if type(art.get("id")) is not int or art["id"] <= 0:
            raise CaptureError("artifact_id_invalid")
        if art.get("expired") is not False:
            raise CaptureError("artifact_expired")
        digest = art.get("digest")
        if not isinstance(digest, str) or not digest.startswith("sha256:") or len(digest) != 71:
            raise CaptureError("artifact_digest_invalid")
        bind = art.get("workflow_run")
        if (
            not isinstance(bind, dict)
            or bind.get("id") != run_id
            or bind.get("head_sha") != expected_head
            or bind.get("head_branch") != "main"
        ):
            raise CaptureError("artifact_run_binding_mismatch")
        archive_url = (
            EXPECTED_API_BASE
            + "/repos/"
            + repository
            + "/actions/artifacts/"
            + str(art["id"])
            + "/zip"
        )
        if art.get("archive_download_url") != archive_url:
            raise CaptureError("artifact_archive_url_invalid")
        zip_path = repo_path + "/actions/artifacts/" + str(art["id"]) + "/zip"
        zip_data = client.get_bytes(zip_path, "application/octet-stream")
        raw_name = "artifact-" + str(art["id"]) + ".zip"
        (raw_dir / raw_name).write_bytes(zip_data)
        raw_responses.append(
            {
                "path": "raw/api/" + raw_name,
                "bytes": len(zip_data),
                "sha256": sha256_bytes(zip_data),
            }
        )
        if sha256_bytes(zip_data) != digest.split(":", 1)[1]:
            raise CaptureError("artifact_digest_mismatch:" + str(art["id"]))
        if isinstance(art.get("size_in_bytes"), int) and art["size_in_bytes"] != len(zip_data):
            raise CaptureError("artifact_size_mismatch:" + str(art["id"]))
        extracted = extract_zip_safely(zip_data, art["id"], out / "files")
        for entry in extracted:
            files.append(
                {
                    "artifact_id": art["id"],
                    "path": entry["path"],
                    "bytes": entry["bytes"],
                    "sha256": entry["sha256"],
                }
            )
        manifest_artifacts.append(
            {
                "id": art["id"],
                "name": art.get("name"),
                "size_in_bytes": len(zip_data),
                "digest": digest,
                "expired": False,
                "archive_download_url": archive_url,
                "workflow_run_id": run_id,
                "head_sha": expected_head,
            }
        )
    if not manifest_artifacts:
        raise CaptureError("artifacts_missing")
    main_ref_path = repo_path + "/git/ref/heads/main"
    main_ref = _get_json(client, main_ref_path, raw_dir, "main-ref.json", raw_responses)
    main_sha = main_ref.get("object", {}).get("sha") if isinstance(main_ref, dict) else None
    if main_sha != expected_head:
        raise CaptureError("main_moved_during_capture")
    manifest: dict[str, Any] = {
        "schema_version": CAPTURE_SCHEMA,
        "capture_method": "github_api",
        "repository": {"id": repo_id, "full_name": repository},
        "workflow_run": {
            "id": run_id,
            "run_attempt": run["run_attempt"],
            "workflow_id": run["workflow_id"],
            "event": run["event"],
            "head_branch": run["head_branch"],
            "head_sha": run["head_sha"],
            "status": run["status"],
            "conclusion": run["conclusion"],
            "html_url": html_url,
        },
        "required_contexts": list(REQUIRED_CONTEXTS),
        "jobs": manifest_jobs,
        "artifacts": manifest_artifacts,
        "files": files,
        "raw_responses": raw_responses,
        "capture": {
            "api_base": EXPECTED_API_BASE,
            "captured_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tool_version": CAPTURE_TOOL_VERSION,
            "repository_id": repo_id,
        },
    }
    manifest["manifest_sha256"] = sha256_bytes(canonical_json(manifest).encode("utf-8"))
    (out / "capture-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [f"{sha256_file(out / 'capture-manifest.json')}  capture-manifest.json"]
    for item in raw_responses:
        lines.append(f"{item['sha256']}  {item['path']}")
    for item in files:
        lines.append(f"{item['sha256']}  {item['path']}")
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return manifest
