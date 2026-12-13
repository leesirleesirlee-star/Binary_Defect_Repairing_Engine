#!/usr/bin/env python3
"""Read-only GitHub interface CLI for the console.

The network call lives in this script, not in app/, so the GUI data layer stays
network-free (tests/app/test_read_only_boundary.py). The token is read from the
BINARYREPAIR_GITHUB_TOKEN environment variable or the gitignored var/github.token
file and is never printed. Every call is a read-only GET against api.github.com.

Usage:
    python scripts/github_interface.py status
    python scripts/github_interface.py repo
    python scripts/github_interface.py commits --limit 10
    python scripts/github_interface.py pulls --state open

Prints one JSON value to stdout; errors go to stderr with exit code 1.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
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


def masked(value: str | None) -> str | None:
    if not value:
        return None
    return "*" * max(0, len(value) - 4) + value[-4:]


def get(path: str) -> Any:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "binaryrepair-console"}
    bearer = token()
    if bearer:
        headers["Authorization"] = "Bearer " + bearer
    request = urllib.request.Request(API + path, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_S) as response:
            return json.loads(response.read().decode())
    except urllib.error.HTTPError as error:
        raise GitHubError("http_" + str(error.code) + ": " + error.read().decode()[:200]) from error
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise GitHubError("network: " + str(error)[:200]) from error


def status() -> dict[str, Any]:
    return {"configured": bool(token()), "repo": slug(), "token": masked(token())}


def repo() -> dict[str, Any]:
    data = get("/repos/" + slug())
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
    data = get("/repos/" + slug() + "/commits?per_page=" + str(count))
    rows = []
    for item in data if isinstance(data, list) else []:
        commit = item.get("commit") if isinstance(item, dict) else {}
        commit = commit if isinstance(commit, dict) else {}
        author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
        message = str(commit.get("message") or "").splitlines()
        rows.append({
            "sha": str(item.get("sha") or "")[:12],
            "message": (message[0] if message else "")[:160],
            "author": author.get("name"),
            "date": author.get("date"),
        })
    return rows


def pulls(state: str) -> list[dict[str, Any]]:
    state = state if state in ("open", "closed", "all") else "open"
    data = get("/repos/" + slug() + "/pulls?state=" + state + "&per_page=20")
    rows = []
    for item in data if isinstance(data, list) else []:
        user = item.get("user") if isinstance(item.get("user"), dict) else {}
        rows.append({
            "number": item.get("number"),
            "title": item.get("title"),
            "state": item.get("state"),
            "draft": bool(item.get("draft")),
            "user": user.get("login"),
            "html_url": item.get("html_url"),
        })
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only GitHub interface")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    sub.add_parser("repo")
    commits_parser = sub.add_parser("commits")
    commits_parser.add_argument("--limit", type=int, default=10)
    pulls_parser = sub.add_parser("pulls")
    pulls_parser.add_argument("--state", default="open")
    args = parser.parse_args(argv)
    try:
        if args.cmd == "status":
            value = status()
        elif args.cmd == "repo":
            value = repo()
        elif args.cmd == "commits":
            value = commits(args.limit)
        else:
            value = pulls(args.state)
    except GitHubError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(value, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
