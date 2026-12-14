#!/usr/bin/env python3
"""GitHub Actions bridge for the console's "cloud run" button.

This script owns every network call. The GUI data layer (`app/cloud.py`) only
spawns it as a child process, so `app/*.py` keeps its no-network invariant.

Design (2026-12-14):
- the fine-grained token has Contents:write but not Actions:write, so
  `workflow_dispatch` is unavailable (HTTP 403). A branch push is the trigger:
  create `demo/e2e-gui-<task>-<ts>` from a known demo base with the task's
  candidate + manifest, and `demo-e2e.yml` runs on that push.
- `status` polls the workflow run; `collect` downloads the artifact and copies
  the observations/verdict into `var/artifacts/<task>/` for the console.

Usage:
    python scripts/github_cloud.py submit --task-id tsk_... --fixture null-deref-01 \
        --candidate var/artifacts/tsk_.../candidate.elf \
        --manifest var/artifacts/tsk_.../edit-manifest.json
    python scripts/github_cloud.py status --branch demo/e2e-gui-...
    python scripts/github_cloud.py collect --run-id 123 --task-id tsk_...
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPO = "leesirleesirlee-star/Binary_Defect_Repairing_Engine"
DEFAULT_BASE = "demo/e2e-null-live2-2026-12-14"
DEFAULT_WORKFLOW = "demo-e2e"
ARTIFACT_NAME = "demo-evidence"
TOKEN_FILE = ROOT / "var" / "github.token"
CA_CANDIDATES = (
    ROOT.parent / ".tmp" / "ca-bundle.crt",
    Path("D:/Binary_Repair_redesign/.tmp/ca-bundle.crt"),
)


def repo() -> str:
    return (os.environ.get("BINARYREPAIR_GITHUB_REPO") or DEFAULT_REPO).strip()


def token() -> str:
    configured = (os.environ.get("BINARYREPAIR_GITHUB_TOKEN") or "").strip()
    if configured:
        return configured
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def context() -> ssl.SSLContext:
    override = (os.environ.get("BINARYREPAIR_CA_BUNDLE") or "").strip()
    candidates = ([Path(override)] if override else []) + list(CA_CANDIDATES)
    for candidate in candidates:
        if candidate.is_file():
            return ssl.create_default_context(cafile=str(candidate))
    return ssl.create_default_context()


CTX = context()


def api(method: str, path: str, payload: dict | None = None) -> dict:
    bearer = token()
    if not bearer:
        raise SystemExit("no GitHub token: set BINARYREPAIR_GITHUB_TOKEN or var/github.token")
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request("https://api.github.com" + path, data=data, method=method)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("X-GitHub-Api-Version", "2022-11-28")
    request.add_header("User-Agent", "binaryrepair-console")
    request.add_header("Authorization", "Bearer " + bearer)
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, context=CTX, timeout=40) as response:
            raw = response.read()
            return json.loads(raw or b"{}")
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:400]
        raise SystemExit(f"GitHub HTTP {error.code} on {method} {path}: {detail}") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise SystemExit(f"GitHub network error on {method} {path}: {error}") from error


def _blob(content: bytes) -> str:
    return api("POST", f"/repos/{repo()}/git/blobs",
               {"content": base64.b64encode(content).decode("ascii"),
                "encoding": "base64"})["sha"]


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def submit(task_id: str, fixture: str, candidate: Path, manifest: Path,
           base: str, schema: int = 2) -> dict:
    candidate_bytes = candidate.read_bytes()
    manifest_bytes = manifest.read_bytes()
    base_ref = api("GET", f"/repos/{repo()}/git/ref/heads/{base}")
    base_sha = base_ref["object"]["sha"]
    base_commit = api("GET", f"/repos/{repo()}/git/commits/{base_sha}")
    base_tree = base_commit["tree"]["sha"]

    branch = "demo/e2e-gui-" + task_id.replace("tsk_", "")[:8] + "-" + time.strftime("%H%M%S")
    request = {
        "fixture": fixture,
        "schema": int(schema),
        "candidate": "demo-assets/candidate.elf",
        "manifest": "demo-assets/edit-manifest.json",
        "candidate_sha256": _sha256(candidate_bytes),
        "produced_by": "console cloud-run button (task " + task_id + ")",
        "produced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    entries = [
        {"path": "demo-assets/candidate.elf", "mode": "100644", "type": "blob",
         "sha": _blob(candidate_bytes)},
        {"path": "demo-assets/edit-manifest.json", "mode": "100644", "type": "blob",
         "sha": _blob(manifest_bytes)},
        {"path": "demo-assets/request.json", "mode": "100644", "type": "blob",
         "sha": _blob((json.dumps(request, indent=2) + "\n").encode("utf-8"))},
    ]
    tree = api("POST", f"/repos/{repo()}/git/trees",
               {"base_tree": base_tree, "tree": entries})
    commit = api("POST", f"/repos/{repo()}/git/commits", {
        "message": "demo(cloud-run): " + task_id,
        "tree": tree["sha"],
        "parents": [base_sha],
    })
    api("POST", f"/repos/{repo()}/git/refs",
        {"ref": "refs/heads/" + branch, "sha": commit["sha"]})
    return {"branch": branch, "commit_sha": commit["sha"], "base": base}


def runs_for(branch: str) -> list[dict]:
    data = api("GET", f"/repos/{repo()}/actions/runs?branch={urllib.parse.quote(branch)}&per_page=20")
    rows = data.get("workflow_runs") or []
    return [row for row in rows
            if row.get("name") == DEFAULT_WORKFLOW or row.get("path", "").endswith("demo-e2e.yml")]


def status(branch: str) -> dict:
    rows = runs_for(branch)
    if not rows:
        return {"found": False, "branch": branch, "status": "queued", "run_id": None}
    row = sorted(rows, key=lambda item: item.get("created_at") or "", reverse=True)[0]
    return {
        "found": True,
        "branch": branch,
        "run_id": row.get("id"),
        "status": row.get("status"),
        "conclusion": row.get("conclusion"),
        "html_url": row.get("html_url"),
        "created_at": row.get("created_at"),
        "head_sha": row.get("head_sha"),
    }


class _NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def _download_artifact(artifact_id: int) -> bytes:
    request = urllib.request.Request(
        f"https://api.github.com/repos/{repo()}/actions/artifacts/{artifact_id}/zip")
    request.add_header("Authorization", "Bearer " + token())
    request.add_header("User-Agent", "binaryrepair-console")
    opener = urllib.request.build_opener(_NoAuthRedirect())
    try:
        with opener.open(request, timeout=60) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code not in (301, 302, 303, 307, 308):
            raise SystemExit(f"artifact download HTTP {error.code}") from error
        location = error.headers["Location"]
        second = urllib.request.Request(location)
        second.add_header("User-Agent", "binaryrepair-console")
        with urllib.request.urlopen(second, context=CTX, timeout=120) as response:
            return response.read()


def collect(run_id: int, task_id: str) -> dict:
    artifacts = api("GET", f"/repos/{repo()}/actions/runs/{run_id}/artifacts").get("artifacts") or []
    chosen = next((item for item in artifacts if item.get("name") == ARTIFACT_NAME), None)
    if chosen is None:
        raise SystemExit("the run uploaded no " + ARTIFACT_NAME + " artifact")
    blob = _download_artifact(int(chosen["id"]))
    artifact_dir = ROOT / "var" / "artifacts" / task_id
    artifact_dir.mkdir(parents=True, exist_ok=True)
    cloud_dir = artifact_dir / "cloud"
    cloud_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        archive.extractall(cloud_dir)
    copied = []
    for name in ("observations-candidate.json", "verdict.json",
                 "observations-original.json", "environment.txt"):
        source = cloud_dir / name
        if source.is_file():
            target = artifact_dir / name
            target.write_bytes(source.read_bytes())
            copied.append(name)
    verdict = None
    verdict_path = artifact_dir / "verdict.json"
    if verdict_path.is_file():
        try:
            verdict = json.loads(verdict_path.read_text(encoding="utf-8")).get("verdict")
        except (OSError, ValueError):
            verdict = None
    return {"run_id": run_id, "artifact_id": chosen["id"], "files": copied, "verdict": verdict}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    submit_parser = sub.add_parser("submit")
    submit_parser.add_argument("--task-id", required=True)
    submit_parser.add_argument("--fixture", required=True)
    submit_parser.add_argument("--candidate", required=True, type=Path)
    submit_parser.add_argument("--manifest", required=True, type=Path)
    submit_parser.add_argument("--base", default=os.environ.get("BINARYREPAIR_CLOUD_BASE", DEFAULT_BASE))
    submit_parser.add_argument("--schema", type=int, default=2)

    status_parser = sub.add_parser("status")
    status_parser.add_argument("--branch", required=True)

    collect_parser = sub.add_parser("collect")
    collect_parser.add_argument("--run-id", required=True, type=int)
    collect_parser.add_argument("--task-id", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "submit":
        value = submit(args.task_id, args.fixture, args.candidate, args.manifest,
                       args.base, args.schema)
    elif args.cmd == "status":
        value = status(args.branch)
    else:
        value = collect(args.run_id, args.task_id)
    print(json.dumps(value, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
