#!/usr/bin/env python3
"""Enforce the author-conditional M3/M1 code-owner approval rule (#348).

Exclusive verification/guest/fixture-test paths require:
- an APPROVED review on the exact current head by M3 (@chenfanaichifan) for
  every PR not authored by M3;
- an APPROVED review on the exact current head by M1 (@leesirleesirlee-star)
  when the PR author is M3 (GitHub disallows self-approval and CODEOWNERS
  cannot be conditional on the author).

The check runs in the required modules CI job, fails closed on missing event
context or GitHub API errors, and never fetches or prints credentials.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any

# GitHub pull-request file paths are repository-relative (no leading slash).
EXCLUSIVE_PREFIXES = (
    "pipeline/verify/",
    "tests/verify/",
    "guest/",
    "tests/guest/",
    "fixtures/",
    "tests/fixture/",
    # Governance control plane: the approval checker, its tests, workflow and
    # CODEOWNERS must not be weakened by the PR they are judging.
    ".github/workflows/",
)
EXCLUSIVE_FILES = frozenset(
    {
        ".github/CODEOWNERS",
        "scripts/check_governance_approvals.py",
        "tests/scripts/test_check_governance_approvals.py",
    }
)
M1_LOGIN = "leesirleesirlee-star"
M3_LOGIN = "chenfanaichifan"
EFFECTIVE_REVIEW_STATES = ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
API_TIMEOUT_SECONDS = 20
MAX_PAGES = 20


def exclusive_changed_files(files: Iterable[str]) -> list[str]:
    """Return sorted changed files under an M3-exclusive path or exact file."""
    return sorted(
        {
            path
            for path in files
            if path.startswith(EXCLUSIVE_PREFIXES) or path in EXCLUSIVE_FILES
        }
    )


def required_approver(author_login: str) -> str:
    """Return the required exclusive-path approver for the PR author."""
    return M1_LOGIN if author_login == M3_LOGIN else M3_LOGIN


def effective_review_states(
    reviews: Iterable[dict[str, Any]],
) -> dict[str, tuple[str, str | None]]:
    """Return each reviewer's latest effective non-comment review state."""
    latest: dict[str, tuple[str, str | None]] = {}
    ordered = sorted(
        reviews,
        key=lambda review: (
            review.get("submitted_at") or "",
            review.get("id") or 0,
        ),
    )
    for review in ordered:
        user = (review.get("user") or {}).get("login")
        state = review.get("state")
        if not user or state not in EFFECTIVE_REVIEW_STATES:
            continue
        latest[user] = (state, review.get("commit_id"))
    return latest


def governance_errors(
    *,
    author_login: str,
    head_sha: str,
    files: Iterable[str],
    reviews: Iterable[dict[str, Any]],
) -> list[str]:
    """Return fail-closed approval errors for exclusive-path changes."""
    exclusive = exclusive_changed_files(files)
    if not exclusive:
        return []
    approver = required_approver(author_login)
    latest = effective_review_states(reviews)
    state, commit = latest.get(approver, ("", None))
    if state == "APPROVED" and commit == head_sha and approver != author_login:
        return []
    role = (
        "m1_alternate_for_m3_author"
        if approver == M1_LOGIN
        else "m3_primary_code_owner"
    )
    return [
        "exclusive_paths_changed:" + ",".join(exclusive),
        "missing_" + role + "_approval_on_current_head:" + approver,
    ]


def _api_get(url: str, token: str) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "User-Agent": "bdre-governance-check",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=API_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


def _paginate(url: str, token: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for page in range(1, MAX_PAGES + 1):
        separator = "&" if "?" in url else "?"
        payload = _api_get(
            url + separator + "per_page=100&page=" + str(page),
            token,
        )
        if not isinstance(payload, list):
            raise ValueError("expected a JSON list from the GitHub API")
        results.extend(item for item in payload if isinstance(item, dict))
        if len(payload) < 100:
            return results
    raise ValueError("GitHub API pagination limit exceeded")


def check_pull_request(
    event_path: str,
    *,
    token: str,
    repo: str,
    api_url: str = "https://api.github.com",
) -> list[str]:
    """Fetch PR files/reviews from the event context and evaluate the rule."""
    try:
        payload = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return ["event_unreadable:" + type(exc).__name__]
    pull_request = payload.get("pull_request") or {}
    number = pull_request.get("number") or payload.get("number")
    event_author = (pull_request.get("user") or {}).get("login")
    event_head = (pull_request.get("head") or {}).get("sha")
    if not isinstance(number, int) or not event_author or not event_head or not repo:
        return ["event_missing_pull_request_context"]
    base = api_url.rstrip("/") + "/repos/" + repo
    metadata_url = base + "/pulls/" + str(number)
    try:
        # Read the PR's current head/author from GitHub instead of trusting only
        # the event payload: a review event can race with a new push.
        metadata = _api_get(metadata_url, token)
        if not isinstance(metadata, dict):
            raise ValueError("PR metadata response is not an object")
        author = (metadata.get("user") or {}).get("login")
        head = (metadata.get("head") or {}).get("sha")
        if not author or not isinstance(head, str) or not head:
            return ["github_api_missing_pull_request_context"]
        files = _paginate(base + "/pulls/" + str(number) + "/files", token)
        reviews = _paginate(base + "/pulls/" + str(number) + "/reviews", token)
        # Re-read metadata after fetching files/reviews: if a push landed while
        # we were reading, fail closed rather than mixing heads/review snapshots.
        metadata_after = _api_get(metadata_url, token)
        if not isinstance(metadata_after, dict):
            raise ValueError("PR metadata response is not an object")
        later_author = (metadata_after.get("user") or {}).get("login")
        later_head = (metadata_after.get("head") or {}).get("sha")
        if later_head != head:
            return ["pull_request_head_changed_during_check"]
        if later_author != author:
            return ["pull_request_author_changed_during_check"]
    except Exception as exc:  # fail closed on any API/transport error
        return ["github_api_error:" + type(exc).__name__]
    return governance_errors(
        author_login=author,
        head_sha=head,
        files=[str(item.get("filename") or "") for item in files],
        reviews=reviews,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check author-conditional M3/M1 approvals for exclusive paths."
    )
    parser.add_argument(
        "--event-path",
        default=os.environ.get("GITHUB_EVENT_PATH", ""),
        help="GitHub pull_request event payload path (default: GITHUB_EVENT_PATH).",
    )
    args = parser.parse_args(argv)
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not args.event_path or not token or not repo:
        print(
            "governance approval check: missing event path/token/repository; "
            "failing closed",
            file=sys.stderr,
        )
        return 2
    errors = check_pull_request(args.event_path, token=token, repo=repo)
    if errors:
        print("governance approval check failed:")
        for error in errors:
            print(" - " + error)
        return 1
    print("governance approval check OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
