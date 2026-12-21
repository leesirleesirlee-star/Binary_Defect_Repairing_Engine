#!/usr/bin/env python3
"""Read-only GitHub interface CLI + one guarded self-evolution publish action.

The network calls live in this script, not in app/, so the GUI data layer stays
network-free (tests/app/test_read_only_boundary.py). The token is read from the
BINARYREPAIR_GITHUB_TOKEN environment variable or the gitignored var/github.token
file and is never printed. Read commands are GET only; the single write action is
publish evolve, which creates a branch + report file + pull request.

Usage:
    python scripts/github_interface.py status
    python scripts/github_interface.py repo
    python scripts/github_interface.py commits --limit 10
    python scripts/github_interface.py pulls --state open
    python scripts/github_interface.py publish-evolve --title T --body B \
        --file-path docs/plan/evidence/evolve-report.md --file-content-file R \
        --branch evolve/report-<ts>

Prints one JSON value to stdout; errors go to stderr with exit code 1.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TOKEN_FILE = ROOT / "var" / "github.token"
DEFAULT_REPO = "leesirleesirlee-star/Binary_Defect_Repairing_Engine"
API = "https://api.github.com"
TIMEOUT_S = 20


class GitHubError(Exception):
    pass


def token() -> str | None:
    configured = os.environ.get("BINARYREPAIR_GITHUB_TOKEN", "").strip()
    if configured:
        return configured
    try:
        return TOKEN_FILE.read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def slug() -> str:
    return (os.environ.get("BINARYREPAIR_GITHUB_REPO") or DEFAULT_REPO).strip()


def request(method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "binaryrepair-console"}
    bearer = token()
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    data = json.dumps(payload).encode() if payload is not None else None
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as response:
            return json.loads(response.read().decode() or "{}")
    except urllib.error.HTTPError as error:
        raise GitHubError("http_" + str(error.code) + ": " + error.read().decode()[:200]) from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise GitHubError("network: " + str(error)[:200]) from error


def status() -> dict[str, Any]:
    # M1 review: never send any token characters; only configured + repo.
    return {"configured": bool(token()), "repo": slug()}


def repo() -> dict[str, Any]:
    data = request("GET", "/repos/" + slug())
    return {
        "full_name": data.get("full_name"),
        "default_branch": data.get("default_branch"),
        "description": data.get("description"),
        "stars": data.get("stargazers_count"),
        "open_issues": data.get("open_issues_count"),
        "private": data.get("private"),
        "html_url": data.get("html_url"),
        "updated_at": data.get("updated_at"),
    }


def commits(limit: int) -> list[dict[str, Any]]:
    count = max(1, min(int(limit), 30))
    data = request("GET", "/repos/" + slug() + "/commits?per_page=" + str(count))
    rows = []
    for item in data if isinstance(data, list) else []:
        commit = item.get("commit") if isinstance(item, dict) else {}
        commit = commit if isinstance(commit, dict) else {}
        author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
        message = str(commit.get("message") or "").splitlines()
        rows.append(
            {
                "sha": str(item.get("sha") or "")[:12],
                "message": (message[0] if message else "")[:160],
                "author": author.get("name"),
                "date": author.get("date"),
            }
        )
    return rows


def pulls(state: str) -> list[dict[str, Any]]:
    state = state if state in ("open", "closed", "all") else "open"
    data = request("GET", "/repos/" + slug() + "/pulls?state=" + state + "&per_page=20")
    rows = []
    for item in data if isinstance(data, list) else []:
        user = item.get("user") if isinstance(item.get("user"), dict) else {}
        rows.append(
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "state": item.get("state"),
                "draft": bool(item.get("draft")),
                "user": user.get("login"),
                "html_url": item.get("html_url"),
            }
        )
    return rows


def publish_evolve(
    title: str,
    body: str,
    file_path: str,
    file_content: str,
    branch: str | None = None,
    revision: int | None = None,
) -> dict[str, Any]:
    """Guard the only write action: create a branch + report file + pull request.

    Idempotent: the branch is deterministic per ledger revision, and an existing
    open PR for that branch is returned with created=False instead of a duplicate.
    """
    if not branch and revision is not None:
        branch = "evolve/report-rev" + str(revision)
    branch = branch or ("evolve/report-" + time.strftime("%Y%m%d-%H%M%S"))
    owner = slug().split("/")[0]
    existing = request("GET", "/repos/" + slug() + "/pulls?state=open&head=" + owner + ":" + branch)
    if isinstance(existing, list) and existing:
        first = existing[0]
        return {
            "number": first.get("number"),
            "html_url": first.get("html_url"),
            "branch": branch,
            "created": False,
        }
    base_ref = request("GET", "/repos/" + slug() + "/git/ref/heads/main")
    base_sha = base_ref["object"]["sha"]
    base_commit = request("GET", "/repos/" + slug() + "/git/commits/" + base_sha)
    base_tree = base_commit["tree"]["sha"]
    blob = request(
        "POST", "/repos/" + slug() + "/git/blobs", {"content": file_content, "encoding": "utf-8"}
    )
    entry = {"path": file_path, "mode": "100644", "type": "blob", "sha": blob["sha"]}
    tree = request(
        "POST", "/repos/" + slug() + "/git/trees", {"base_tree": base_tree, "tree": [entry]}
    )
    commit = request(
        "POST",
        "/repos/" + slug() + "/git/commits",
        {"message": title, "tree": tree["sha"], "parents": [base_sha]},
    )
    request(
        "POST",
        "/repos/" + slug() + "/git/refs",
        {"ref": "refs/heads/" + branch, "sha": commit["sha"]},
    )
    pull = request(
        "POST",
        "/repos/" + slug() + "/pulls",
        {"title": title, "head": branch, "base": "main", "body": body},
    )
    return {
        "number": pull.get("number"),
        "html_url": pull.get("html_url"),
        "branch": branch,
        "created": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only GitHub interface")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("repo")
    commits_parser = sub.add_parser("commits")
    commits_parser.add_argument("--limit", type=int, default=10)
    pulls_parser = sub.add_parser("pulls")
    pulls_parser.add_argument("--state", default="open")
    publish = sub.add_parser("publish-evolve")
    publish.add_argument("--title", required=True)
    publish.add_argument("--body", required=True)
    publish.add_argument("--file-path", required=True)
    publish.add_argument("--file-content-file", required=True)
    publish.add_argument("--branch", default="")
    publish.add_argument("--revision", type=int, default=None)
    args = parser.parse_args(argv)
    try:
        if args.cmd == "status":
            value: Any = status()
        elif args.cmd == "repo":
            value = repo()
        elif args.cmd == "commits":
            value = commits(args.limit)
        elif args.cmd == "pulls":
            value = pulls(args.state)
        else:
            content = Path(args.file_content_file).read_text(encoding="utf-8")
            value = publish_evolve(
                args.title, args.body, args.file_path, content, args.branch or None, args.revision
            )
    except (GitHubError, OSError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(value, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
