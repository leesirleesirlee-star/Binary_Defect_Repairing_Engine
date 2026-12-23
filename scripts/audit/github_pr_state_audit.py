#!/usr/bin/env python3
"""Read-only GitHub PR state audit (schema github-pr-state-audit-v1).

This script is an evidence collector, not a gate. It reads public repository
state from https://api.github.com with GET requests only, records what the API
actually returned, and marks missing data as UNKNOWN instead of guessing.
It never writes to GitHub, never reads token files, and never prints a token.
The token, when present, comes only from the GH_TOKEN or GITHUB_TOKEN
environment variable.

Key semantics (also documented in docs/evidence/github-pr-state/2026-12-24/audit.md):

* approval: only a real APPROVED review submitted on the PR's current head
  SHA by a member of the approval pool (modules.json: M1/M3/M4/M5) counts.
  COMMENTED, DISMISSED, CHANGES_REQUESTED, old-head approvals, review comments
  or issue comments, CI success and merged state never count. A later
  CHANGES_REQUESTED/DISMISSED review from the same reviewer overrides that
  reviewer's approval.
* CI: check runs named "test" and "modules" on the current head SHA are
  grouped by Actions workflow run id (parsed from the check-run URL). The
  most recent group that contains both checks is used; if no group has both,
  the most recent group with either check is used and the missing check is
  UNKNOWN. Missing checks are UNKNOWN, never "success".
* mergeability: read from GET /pulls/{n}; a null/"unknown" mergeable_state is
  recorded as UNKNOWN.
* accepted: always false. This is a read-only snapshot, not an acceptance.

Usage:
    python scripts/audit/github_pr_state_audit.py \
        --repo owner/name --out snapshot.json --pr 414 --pr 448
    python scripts/audit/github_pr_state_audit.py --repo owner/name
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener, getproxies_environment

SCHEMA = "github-pr-state-audit-v1"
API_URL = "https://api.github.com"
DEFAULT_REPO = "leesirleesirlee-star/Binary_Defect_Repairing_Engine"
DEFAULT_BRANCH = "main"
UNKNOWN = "UNKNOWN"
APPROVAL_POOL = (
    "leesirleesirlee-star",
    "chenfanaichifan",
    "hxw64",
    "lyz200807",
)
MODULE_LABEL_PREFIX = "module:"
TOKEN_ENV_VARS = ("GH_TOKEN", "GITHUB_TOKEN")
USER_AGENT = "bdre-pr-state-audit/1 (read-only)"
CHECK_NAMES = ("test", "modules")
DECISIVE_REVIEW_STATES = ("APPROVED", "CHANGES_REQUESTED", "DISMISSED")
SELF_SUPERSEDED_LABELS = (
    "status:superseded",
    "superseded",
    "status:obsolete",
    "obsolete",
)
SELF_SUPERSEDED_TITLE_RE = re.compile(r"\b(superseded|obsolete)\b", re.IGNORECASE)
SUCCESSOR_REF_RE = re.compile(
    r"\b(?:successor|supersedes?|superseding|replaces?|replacing)"
    r"\s+(?:(?:for|of|from|to)\s+)?#(\d+)\b",
    re.IGNORECASE,
)
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
RUN_ID_RE = re.compile(r"/actions/runs/(\d+)")

# Honor standard *_proxy environment variables only. Python's default urllib
# opening also reads OS-level proxy settings (on macOS the system proxy), which
# can stall read-only API requests even when direct egress works; the audit
# tool is deliberately explicit about transport instead.
_OPENER = build_opener(ProxyHandler(getproxies_environment()))


def urlopen(request: Request, timeout: float = 20.0) -> Any:
    """Open a GET request; tests monkeypatch this module-level function."""
    return _OPENER.open(request, timeout=timeout)


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def token_from_env(environ: Mapping[str, str] | None = None) -> str | None:
    """Return a token from GH_TOKEN or GITHUB_TOKEN only; never from files."""
    env = os.environ if environ is None else environ
    for name in TOKEN_ENV_VARS:
        value = (env.get(name) or "").strip()
        if value:
            return value
    return None


def redact(text: object, token: str | None) -> str:
    value = str(text)
    if token:
        value = value.replace(token, "[REDACTED]")
    return value


class GitHubAuditError(Exception):
    """Sanitized GitHub API/transport failure."""

    kind = "api_error"

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class RateLimitError(GitHubAuditError):
    """GitHub rate limit or abuse limit hit; the run must stop, not guess."""

    kind = "rate_limited"


class GitHubClient:
    """Minimal read-only GitHub REST client (GET only)."""

    def __init__(
        self,
        repo: str,
        token: str | None = None,
        *,
        api_url: str = API_URL,
        timeout: float = 20.0,
    ) -> None:
        if not REPO_RE.fullmatch(repo):
            raise ValueError("invalid repo; expected owner/name")
        self.repo = repo
        self.token = token
        self.api_url = api_url.rstrip("/")
        self.timeout = float(timeout)
        self.request_count = 0
        self._counter_lock = threading.Lock()

    def _url(self, path: str, params: Mapping[str, Any] | None = None) -> str:
        url = self.api_url + path
        if params:
            url = url + "?" + urlencode({k: v for k, v in params.items() if v is not None})
        return url

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": USER_AGENT,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        return headers

    def get(self, path: str, params: Mapping[str, Any] | None = None) -> Any:
        url = self._url(path, params)
        request = Request(url, headers=self._headers(), method="GET")
        with self._counter_lock:
            self.request_count += 1
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read()
        except HTTPError as exc:
            code = int(exc.code)
            remaining = None
            try:
                remaining = exc.headers.get("X-RateLimit-Remaining") if exc.headers else None
            except Exception:  # pragma: no cover - defensive header access
                remaining = None
            message = ""
            try:
                body = exc.read()
                parsed = json.loads(body.decode("utf-8", "replace")) if body else {}
                if isinstance(parsed, dict):
                    message = str(parsed.get("message") or "")
            except Exception:
                message = ""
            message = redact(message[:200], self.token)
            rate_limited = code == 429 or (
                code == 403 and (remaining == "0" or "rate limit" in message.lower())
            )
            if rate_limited:
                raise RateLimitError(
                    f"github_rate_limited: http_{code}: {message}", status=code
                ) from exc
            raise GitHubAuditError(
                f"github_api_error: http_{code}: {message or 'request failed'}", status=code
            ) from exc
        except (URLError, OSError) as exc:
            raise GitHubAuditError(
                "github_network_error: " + redact(str(exc), self.token)[:200]
            ) from exc
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeDecodeError) as exc:
            raise GitHubAuditError(
                "github_invalid_json: " + redact(str(exc), self.token)[:200]
            ) from exc

    def get_list(
        self,
        path: str,
        params: Mapping[str, Any] | None = None,
        *,
        per_page: int = 100,
        max_pages: int = 100,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Fetch every page of a list endpoint. Returns (items, truncated)."""
        items: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            query = dict(params or {})
            query.update({"per_page": per_page, "page": page})
            data = self.get(path, query)
            if not isinstance(data, list):
                raise GitHubAuditError("unexpected_response: expected list at " + path)
            items.extend(item for item in data if isinstance(item, dict))
            if len(data) < per_page:
                return items, False
        return items, True

    def get_check_runs(self, sha: str, *, max_pages: int = 20) -> list[dict[str, Any]]:
        """Fetch every check run for a commit (filter=all, all pages)."""
        items: list[dict[str, Any]] = []
        for page in range(1, max_pages + 1):
            data = self.get(
                f"/repos/{self.repo}/commits/{sha}/check-runs",
                {"filter": "all", "per_page": 100, "page": page},
            )
            if not isinstance(data, dict):
                raise GitHubAuditError("unexpected_response: expected check-runs object")
            runs = data.get("check_runs")
            if not isinstance(runs, list):
                raise GitHubAuditError("unexpected_response: missing check_runs")
            items.extend(run for run in runs if isinstance(run, dict))
            total = data.get("total_count")
            if len(runs) < 100 or (isinstance(total, int) and len(items) >= total):
                return items
        return items


def label_names(raw_labels: object) -> list[str]:
    names: set[str] = set()
    if isinstance(raw_labels, list):
        for label in raw_labels:
            if isinstance(label, dict):
                name = label.get("name")
            else:
                name = label
            if isinstance(name, str) and name:
                names.add(name)
    return sorted(names)


def module_labels_from(labels: Iterable[str]) -> list[str]:
    return sorted({name for name in labels if name.startswith(MODULE_LABEL_PREFIX)})


def superseded_markers(labels: Iterable[str], title: str) -> list[str]:
    """Explicit self-markers that say an open PR is superseded/obsolete."""
    markers: set[str] = set()
    for name in labels:
        if name.lower() in SELF_SUPERSEDED_LABELS:
            markers.add("label:" + name)
    if title and SELF_SUPERSEDED_TITLE_RE.search(title):
        markers.add("title:superseded-marker")
    return sorted(markers)


def successor_refs(title: str) -> list[int]:
    """PR numbers a title claims to supersede/replace (marker-based only)."""
    return sorted({int(match) for match in SUCCESSOR_REF_RE.findall(title or "")})


def run_id_from_url(url: object) -> int | None:
    if not isinstance(url, str):
        return None
    match = RUN_ID_RE.search(url)
    return int(match.group(1)) if match else None


def check_outcome(check: Mapping[str, Any] | None) -> str:
    """Map a check run to success/failure/pending/UNKNOWN-style outcome."""
    if not check:
        return UNKNOWN
    status = str(check.get("status") or "").lower()
    if status != "completed":
        return "pending"
    conclusion = check.get("conclusion")
    if not conclusion:
        return UNKNOWN
    return str(conclusion).lower()


def _latest_key(check: Mapping[str, Any]) -> tuple[str, int]:
    started = check.get("started_at") or check.get("completed_at") or ""
    try:
        check_id = int(check.get("id") or 0)
    except (TypeError, ValueError):
        check_id = 0
    return (str(started), check_id)


def empty_ci() -> dict[str, Any]:
    return {
        "test": UNKNOWN,
        "modules": UNKNOWN,
        "run_id": None,
        "head_sha": None,
        "url": None,
        "status": UNKNOWN,
        "conclusion": UNKNOWN,
        "run_ids": {"test": None, "modules": None},
    }


def build_ci(repo: str, check_runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Select the CI evidence for test+modules from check runs on the head SHA."""
    relevant = [run for run in check_runs if run.get("name") in CHECK_NAMES]
    if not relevant:
        return empty_ci()

    groups: dict[int | None, list[dict[str, Any]]] = {}
    for run in relevant:
        run_id = run_id_from_url(run.get("details_url")) or run_id_from_url(run.get("html_url"))
        groups.setdefault(run_id, []).append(run)

    def group_rank(run_id: int | None) -> tuple[int, int, int, str, int, int]:
        checks = groups[run_id]
        names = {str(check.get("name")) for check in checks}
        has_both = 1 if all(name in names for name in CHECK_NAMES) else 0
        has_test = 1 if "test" in names else 0
        has_modules = 1 if "modules" in names else 0
        latest = max(_latest_key(check) for check in checks)
        return (has_both, has_test, has_modules, latest[0], latest[1], int(run_id or 0))

    chosen_id = max(groups, key=group_rank)
    chosen = groups[chosen_id]
    selected: dict[str, dict[str, Any] | None] = {}
    for name in CHECK_NAMES:
        candidates = [check for check in chosen if check.get("name") == name]
        selected[name] = max(candidates, key=_latest_key) if candidates else None

    test_outcome = check_outcome(selected["test"])
    modules_outcome = check_outcome(selected["modules"])
    chosen_checks = [check for check in selected.values() if check]
    run_ids = {
        name: (
            run_id_from_url(selected[name].get("details_url"))
            or run_id_from_url(selected[name].get("html_url"))
        )
        if selected[name]
        else None
        for name in CHECK_NAMES
    }
    parsed_ids = {value for value in run_ids.values() if value is not None}
    run_id: int | None = None
    if len(parsed_ids) == 1:
        run_id = next(iter(parsed_ids))
    elif parsed_ids:
        run_id = next((run_ids[name] for name in CHECK_NAMES if run_ids[name] is not None), None)

    statuses = {str(check.get("status") or "").lower() for check in chosen_checks}
    statuses.discard("")
    if not statuses:
        status = UNKNOWN
    elif statuses == {"completed"}:
        status = "completed"
    elif "in_progress" in statuses:
        status = "in_progress"
    elif statuses & {"queued", "waiting", "pending", "requested"}:
        status = "queued"
    else:
        status = sorted(statuses)[0]

    outcomes = (test_outcome, modules_outcome)
    if UNKNOWN in outcomes:
        conclusion = UNKNOWN
    elif "pending" in outcomes:
        conclusion = "pending"
    elif all(outcome == "success" for outcome in outcomes):
        conclusion = "success"
    elif any(outcome not in ("success", "neutral", "skipped") for outcome in outcomes):
        conclusion = "failure"
    else:
        conclusion = "neutral"

    first_head = None
    for name in CHECK_NAMES:
        if selected[name] and selected[name].get("head_sha"):
            first_head = selected[name].get("head_sha")
            break
    url = (
        f"https://github.com/{repo}/actions/runs/{run_id}"
        if run_id is not None
        else (chosen_checks[0].get("html_url") if chosen_checks else None)
    )
    return {
        "test": test_outcome,
        "modules": modules_outcome,
        "run_id": run_id,
        "head_sha": first_head,
        "url": url,
        "status": status,
        "conclusion": conclusion,
        "run_ids": run_ids,
    }


def ci_unknown_fields(ci: Mapping[str, Any], *, failed: bool = False) -> list[str]:
    if failed:
        return ["ci"]
    fields: list[str] = []
    for name in CHECK_NAMES:
        if ci.get(name) == UNKNOWN:
            fields.append("ci." + name)
    if ci.get("run_id") is None:
        fields.append("ci.run_id")
    if ci.get("head_sha") is None:
        fields.append("ci.head_sha")
    if ci.get("url") is None:
        fields.append("ci.url")
    if ci.get("status") == UNKNOWN:
        fields.append("ci.status")
    if ci.get("conclusion") == UNKNOWN:
        fields.append("ci.conclusion")
    return fields


def analyze_reviews(
    raw_reviews: list[dict[str, Any]], head_sha: str
) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """Return (formal_reviews, approval_eligible, eligible_reviewers)."""
    reviews: list[dict[str, Any]] = []
    for raw in raw_reviews:
        user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
        reviewer = user.get("login")
        commit_id = raw.get("commit_id")
        state = str(raw.get("state") or UNKNOWN).upper()
        review_id = raw.get("id")
        reviews.append(
            {
                "id": review_id if isinstance(review_id, int) else None,
                "reviewer": reviewer if isinstance(reviewer, str) else None,
                "state": state,
                "commit_id": commit_id if isinstance(commit_id, str) and commit_id else None,
                "matches_head": bool(commit_id) and commit_id == head_sha,
                "reviewer_in_approval_pool": reviewer in APPROVAL_POOL,
                "submitted_at": raw.get("submitted_at"),
            }
        )

    # Latest decisive review per reviewer (COMMENTED/PENDING do not override).
    latest_decisive: dict[str | None, dict[str, Any]] = {}
    for index, review in enumerate(reviews):
        if review["state"] not in DECISIVE_REVIEW_STATES:
            continue
        key = (
            str(review["submitted_at"] or ""),
            review["id"] if isinstance(review["id"], int) else 0,
            index,
        )
        reviewer = review["reviewer"]
        current = latest_decisive.get(reviewer)
        if current is None:
            latest_decisive[reviewer] = review
            continue
        current_key = (
            str(current["submitted_at"] or ""),
            current["id"] if isinstance(current["id"], int) else 0,
        )
        if key[:2] > current_key:
            latest_decisive[reviewer] = review

    def active_approval(reviewer: str | None) -> dict[str, Any] | None:
        latest = latest_decisive.get(reviewer)
        if latest is None:
            return None
        if (
            latest["state"] == "APPROVED"
            and latest["matches_head"]
            and latest["reviewer_in_approval_pool"]
        ):
            return latest
        return None

    for review in reviews:
        reason: str | None = None
        if review["state"] != "APPROVED":
            reason = "not_approved_state"
        elif not review["commit_id"]:
            reason = "missing_commit_id"
        elif not review["matches_head"]:
            reason = "old_head"
        elif not review["reviewer_in_approval_pool"]:
            reason = "outside_approval_pool"
        else:
            active = active_approval(review["reviewer"])
            if active is None:
                reason = "overridden_by_later_review"
            elif active is not review:
                reason = "not_latest_approval"
        review["approval_eligible"] = reason is None
        review["eligibility_reason"] = reason or "eligible"

    eligible_reviewers = sorted(
        {
            review["reviewer"]
            for review in reviews
            if review["approval_eligible"] and review["reviewer"]
        }
    )
    approval_eligible = bool(eligible_reviewers)
    return reviews, approval_eligible, eligible_reviewers


def _audit_pr(
    client: GitHubClient,
    number: int,
    raw: dict[str, Any],
    open_meta: Mapping[int, dict[str, Any]],
    main_sha: str,
    default_branch: str,
    *,
    fetch_files: bool,
) -> dict[str, Any]:
    repo = client.repo
    unknown: list[str] = []

    detail: dict[str, Any] | None = None
    try:
        fetched = client.get(f"/repos/{repo}/pulls/{number}")
        if isinstance(fetched, dict):
            detail = fetched
        else:
            unknown.append("pull_detail")
    except RateLimitError:
        raise
    except GitHubAuditError:
        unknown.append("pull_detail")
    src = detail if detail is not None else raw

    head = src.get("head") if isinstance(src.get("head"), dict) else {}
    base = src.get("base") if isinstance(src.get("base"), dict) else {}
    raw_head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
    raw_base = raw.get("base") if isinstance(raw.get("base"), dict) else {}

    head_sha = head.get("sha") or raw_head.get("sha")
    if not isinstance(head_sha, str) or not head_sha:
        head_sha = UNKNOWN
        unknown.append("head_sha")
    head_ref = head.get("ref") or raw_head.get("ref")
    if not isinstance(head_ref, str) or not head_ref:
        head_ref = UNKNOWN
        unknown.append("head_ref")
    base_ref = base.get("ref") or raw_base.get("ref")
    if not isinstance(base_ref, str) or not base_ref:
        base_ref = UNKNOWN
        unknown.append("base_ref")
    base_sha = base.get("sha") or raw_base.get("sha")
    if not isinstance(base_sha, str) or not base_sha:
        base_sha = UNKNOWN
        unknown.append("base_sha")

    title = src.get("title") if isinstance(src.get("title"), str) else ""
    if not title:
        unknown.append("title")
    state = src.get("state") if isinstance(src.get("state"), str) else UNKNOWN
    if state == UNKNOWN:
        unknown.append("state")
    draft = bool(src.get("draft"))
    labels = label_names(src.get("labels"))
    module_labels = module_labels_from(labels)
    module_label = module_labels[0] if len(module_labels) == 1 else None

    raw_mergeable_state = src.get("mergeable_state")
    mergeable_state = (
        str(raw_mergeable_state).strip().lower()
        if isinstance(raw_mergeable_state, str) and raw_mergeable_state.strip()
        else ""
    )
    if not mergeable_state or mergeable_state == "unknown":
        mergeable_state = UNKNOWN
        unknown.append("mergeable_state")

    # Stack parent: base_ref matches another open PR's head ref.
    stack_parent_pr: int | None = None
    stack_parent_head_ref: str | None = None
    stack_parent_head_sha: str | None = None
    if base_ref not in (default_branch, UNKNOWN):
        candidates = sorted(
            meta["number"]
            for meta in open_meta.values()
            if meta.get("head_ref") == base_ref and meta["number"] != number
        )
        if candidates:
            stack_parent_pr = candidates[0]
            stack_parent_head_ref = base_ref
            stack_parent_head_sha = open_meta[candidates[0]].get("head_sha") or None

    # Superseded markers: explicit label/title marker on self, or a newer open
    # PR whose title says it is the successor of this PR number.
    self_markers = superseded_markers(labels, title)
    superseded_by = sorted(
        {
            meta["number"]
            for meta in open_meta.values()
            if meta["number"] != number and number in successor_refs(meta.get("title", ""))
        }
    )
    superseded = bool(self_markers or superseded_by)

    # Files and additions/deletions.
    file_items: list[dict[str, Any]] = []
    files: list[str] | None = None
    if fetch_files:
        try:
            fetched_files, files_truncated = client.get_list(
                f"/repos/{repo}/pulls/{number}/files", max_pages=20
            )
            file_items = fetched_files
            files = sorted(
                str(item.get("filename"))
                for item in file_items
                if isinstance(item.get("filename"), str) and item.get("filename")
            )
            if files_truncated:
                unknown.append("files_truncated")
        except RateLimitError:
            raise
        except GitHubAuditError:
            unknown.append("files")
            files = None

    additions = src.get("additions") if isinstance(src.get("additions"), int) else None
    deletions = src.get("deletions") if isinstance(src.get("deletions"), int) else None
    if additions is None and files is not None:
        additions = sum(
            int(item.get("additions") or 0)
            for item in file_items
            if isinstance(item.get("additions"), int)
        )
    if deletions is None and files is not None:
        deletions = sum(
            int(item.get("deletions") or 0)
            for item in file_items
            if isinstance(item.get("deletions"), int)
        )
    if additions is None:
        unknown.append("additions")
    if deletions is None:
        unknown.append("deletions")

    # Commits (paginated).
    commits: dict[str, Any] = {"count": None, "head_commit_sha": None, "head_matches": None}
    try:
        commit_items, commits_truncated = client.get_list(
            f"/repos/{repo}/pulls/{number}/commits", max_pages=20
        )
        last_sha = commit_items[-1].get("sha") if commit_items else None
        commits = {
            "count": len(commit_items),
            "head_commit_sha": last_sha if isinstance(last_sha, str) else None,
            "head_matches": bool(last_sha) and last_sha == head_sha,
            "truncated": commits_truncated,
        }
        if commits_truncated:
            unknown.append("commits_truncated")
    except RateLimitError:
        raise
    except GitHubAuditError:
        unknown.append("commits")

    # Reviews (formal reviews only; bodies are never recorded).
    formal_reviews: list[dict[str, Any]] = []
    approval_eligible = False
    eligible_reviewers: list[str] = []
    try:
        reviews_raw, reviews_truncated = client.get_list(
            f"/repos/{repo}/pulls/{number}/reviews", max_pages=20
        )
        formal_reviews, approval_eligible, eligible_reviewers = analyze_reviews(
            reviews_raw, head_sha
        )
        if reviews_truncated:
            unknown.append("reviews_truncated")
            approval_eligible = False
            eligible_reviewers = []
    except RateLimitError:
        raise
    except GitHubAuditError:
        unknown.append("formal_reviews")

    # Requested reviewers.
    requested_reviewers: list[str] = []
    try:
        requested = client.get(f"/repos/{repo}/pulls/{number}/requested_reviewers")
        users = requested.get("users") if isinstance(requested, dict) else []
        requested_reviewers = sorted(
            str(user.get("login"))
            for user in (users if isinstance(users, list) else [])
            if isinstance(user, dict) and isinstance(user.get("login"), str) and user.get("login")
        )
    except RateLimitError:
        raise
    except GitHubAuditError:
        unknown.append("requested_reviewers")

    # CI: check runs on the current head SHA.
    check_runs: list[dict[str, Any]] = []
    ci_failed = False
    if head_sha != UNKNOWN:
        try:
            check_runs = client.get_check_runs(head_sha)
        except RateLimitError:
            raise
        except GitHubAuditError:
            ci_failed = True
    ci = build_ci(repo, check_runs) if not ci_failed else empty_ci()
    unknown.extend(ci_unknown_fields(ci, failed=ci_failed))

    return {
        "number": number,
        "title": title,
        "state": state,
        "draft": draft,
        "head_ref": head_ref,
        "head_sha": head_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "labels": labels,
        "module_label": module_label,
        "module_labels": module_labels,
        "files_fetched": fetch_files,
        "files": files,
        "file_count": len(files) if files is not None else None,
        "additions": additions,
        "deletions": deletions,
        "commits": commits,
        "ci": ci,
        "formal_reviews": formal_reviews,
        "approval_eligible": approval_eligible,
        "eligible_reviewers": eligible_reviewers,
        "requested_reviewers": requested_reviewers,
        "mergeable_state": mergeable_state,
        "stack_parent_pr": stack_parent_pr,
        "stack_parent_head_ref": stack_parent_head_ref,
        "stack_parent_head_sha": stack_parent_head_sha,
        "superseded": superseded,
        "superseded_by": superseded_by,
        "superseded_markers": self_markers,
        "unknown_fields": sorted(set(unknown)),
        "accepted": False,
    }


def build_snapshot(
    repo: str,
    *,
    prs: Iterable[int] | None = None,
    client: GitHubClient | None = None,
    token: str | None = None,
    fetch_files: bool = True,
    generated_at: str | None = None,
    default_branch: str = DEFAULT_BRANCH,
    workers: int = 1,
) -> dict[str, Any]:
    """Collect a read-only snapshot. Missing data becomes UNKNOWN.

    workers>1 fetches selected PRs concurrently (bounded); results are still
    assembled and sorted deterministically by PR number.
    """
    if client is None:
        client = GitHubClient(repo, token=token if token is not None else token_from_env())
    requested = sorted({int(number) for number in (prs or [])})
    if any(number <= 0 for number in requested):
        raise ValueError("--pr numbers must be positive integers")

    open_prs, open_truncated = client.get_list(
        f"/repos/{repo}/pulls",
        {"state": "open", "sort": "created", "direction": "asc"},
        max_pages=100,
    )
    open_raw: dict[int, dict[str, Any]] = {}
    open_meta: dict[int, dict[str, Any]] = {}
    for raw in open_prs:
        try:
            number = int(raw.get("number"))
        except (TypeError, ValueError):
            continue
        head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
        open_raw[number] = raw
        open_meta[number] = {
            "number": number,
            "title": raw.get("title") if isinstance(raw.get("title"), str) else "",
            "head_ref": head.get("ref") if isinstance(head.get("ref"), str) else UNKNOWN,
            "head_sha": head.get("sha") if isinstance(head.get("sha"), str) else UNKNOWN,
        }
    open_numbers = sorted(open_meta)
    selected_numbers = (
        sorted(set(requested) & set(open_numbers)) if requested else open_numbers
    )
    missing_prs = sorted(set(requested) - set(open_numbers)) if requested else []

    top_unknown: list[str] = []
    if open_truncated:
        top_unknown.append("open_prs_truncated")
    if missing_prs:
        top_unknown.append("missing_prs")

    main_sha = UNKNOWN
    try:
        ref = client.get(f"/repos/{repo}/git/ref/heads/{default_branch}")
        obj = ref.get("object") if isinstance(ref, dict) else None
        sha = obj.get("sha") if isinstance(obj, dict) else None
        if isinstance(sha, str) and sha:
            main_sha = sha
        else:
            top_unknown.append("main_sha")
    except RateLimitError:
        raise
    except GitHubAuditError:
        top_unknown.append("main_sha")

    worker_count = max(1, min(int(workers), 16))
    if worker_count > 1 and len(selected_numbers) > 1:
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            audited = list(
                pool.map(
                    lambda number: _audit_pr(
                        client,
                        number,
                        open_raw[number],
                        open_meta,
                        main_sha,
                        default_branch,
                        fetch_files=fetch_files,
                    ),
                    selected_numbers,
                )
            )
    else:
        audited = [
            _audit_pr(
                client,
                number,
                open_raw[number],
                open_meta,
                main_sha,
                default_branch,
                fetch_files=fetch_files,
            )
            for number in selected_numbers
        ]

    return {
        "schema": SCHEMA,
        "generated_at": generated_at or utc_now(),
        "repo": repo,
        "default_branch": default_branch,
        "main_sha": main_sha,
        "open_pr_count": len(open_numbers),
        "pr_count": len(audited),
        "requested_prs": requested,
        "missing_prs": missing_prs,
        "approval_pool": list(APPROVAL_POOL),
        "source": {
            "api": client.api_url,
            "read_only": True,
            "authenticated": bool(client.token),
            "requests": client.request_count,
        },
        "prs": audited,
        "unknown_fields": sorted(set(top_unknown)),
        "accepted": False,
    }


def audit_repo(
    repo: str = DEFAULT_REPO,
    *,
    prs: Iterable[int] | None = None,
    fetch_files: bool = True,
    generated_at: str | None = None,
    timeout: float = 20.0,
    workers: int = 1,
) -> dict[str, Any]:
    """Convenience entry point used by pr_dag.py --live."""
    client = GitHubClient(repo, token=token_from_env(), timeout=timeout)
    return build_snapshot(
        repo,
        prs=prs,
        client=client,
        fetch_files=fetch_files,
        generated_at=generated_at,
        workers=workers,
    )


def parse_pr_args(values: Iterable[str] | None) -> list[int]:
    numbers: set[int] = set()
    for value in values or []:
        for part in str(value).split(","):
            part = part.strip()
            if not part:
                continue
            if not part.isdigit() or int(part) <= 0:
                raise ValueError(f"invalid --pr value: {value!r}")
            numbers.add(int(part))
    return sorted(numbers)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only GitHub PR state audit")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repository owner/name")
    parser.add_argument("--out", default=None, help="output JSON path (stdout when omitted)")
    parser.add_argument(
        "--pr",
        action="append",
        default=[],
        help="PR number to include; repeatable and/or comma-separated",
    )
    parser.add_argument(
        "--no-files",
        action="store_true",
        help="skip the PR files endpoint (files=null, additions/deletions from PR detail)",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout seconds")
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="bounded concurrent PR fetch workers (1-16; default 1)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    token = token_from_env()
    try:
        prs = parse_pr_args(args.pr)
        client = GitHubClient(args.repo, token=token, timeout=args.timeout)
        snapshot = build_snapshot(
            args.repo,
            prs=prs,
            client=client,
            fetch_files=not args.no_files,
            workers=args.workers,
        )
        text = json.dumps(snapshot, indent=2, sort_keys=True) + "\n"
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    except (GitHubAuditError, ValueError) as exc:
        payload = {
            "error": {
                "kind": getattr(exc, "kind", "error"),
                "message": redact(str(exc), token),
            }
        }
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
