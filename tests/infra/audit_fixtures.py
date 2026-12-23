"""Offline fixtures and fake GitHub transport for audit-foundation tests.

No network access: FakeAPI replaces the module-level urlopen used by
scripts/audit/github_pr_state_audit.py and records every request so tests can
assert GET-only behavior and token headers.
"""

from __future__ import annotations

import copy
import io
import json
import re
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

HEAD = "a" * 40
OLD_HEAD = "1" * 40
BASE = "b" * 40
MAIN = "c" * 40
OTHER_HEAD = "d" * 40
POOL = "leesirleesirlee-star"
M2 = "huajinyao"
OUTSIDER = "random-user"
TOKEN = "ghp_FAKE_TOKEN_should_never_leak_0123456789"
REPO = "o/r"
API_ROOT = "https://api.github.com"
DEFAULT_CI = {
    "test": "success",
    "modules": "success",
    "run_id": 900,
    "head_sha": HEAD,
    "url": "https://github.com/o/r/actions/runs/900",
    "status": "completed",
    "conclusion": "success",
    "run_ids": {"test": 900, "modules": 900},
}


def check_run(
    name: str,
    *,
    conclusion: str | None = "success",
    status: str = "completed",
    run_id: int = 900,
    check_id: int = 1,
    head_sha: str = HEAD,
    started_at: str = "2026-12-23T01:00:00Z",
) -> dict[str, Any]:
    url = f"https://github.com/{REPO}/actions/runs/{run_id}/job/{check_id}"
    return {
        "id": check_id,
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "head_sha": head_sha,
        "started_at": started_at,
        "completed_at": started_at if status == "completed" else None,
        "html_url": url,
        "details_url": url,
    }


def review(
    reviewer: str,
    state: str,
    commit_id: str | None = HEAD,
    *,
    review_id: int = 1,
    submitted_at: str = "2026-12-23T00:00:00Z",
    body: str = "review body must not leak",
) -> dict[str, Any]:
    return {
        "id": review_id,
        "user": {"login": reviewer},
        "state": state,
        "commit_id": commit_id,
        "submitted_at": submitted_at,
        "body": body,
    }


class FakeResponse:
    def __init__(self, payload: Any, headers: dict[str, str] | None = None) -> None:
        if isinstance(payload, bytes):
            self._payload = payload
        else:
            self._payload = json.dumps(payload).encode("utf-8")
        self.headers = headers or {}

    def read(self) -> bytes:
        return self._payload

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class FakeAPI:
    """Minimal faithful fake of the GitHub REST endpoints used by the audit."""

    def __init__(self, repo: str = REPO) -> None:
        self.repo = repo
        self.requests: list[dict[str, Any]] = []
        self.main_sha: str | None = MAIN
        self.prs: list[dict[str, Any]] = []
        self.details: dict[int, dict[str, Any]] = {}
        self.reviews: dict[int, list[dict[str, Any]]] = {}
        self.commits: dict[int, list[dict[str, Any]]] = {}
        self.files: dict[int, list[dict[str, Any]]] = {}
        self.requested: dict[int, list[str]] = {}
        self.check_runs: dict[str, list[dict[str, Any]]] = {}
        self.failures: list[tuple[str, int, str | None]] = []

    def fail(self, pattern: str, code: int, message: str | None = None) -> None:
        """Fail matching paths; exact path, or a suffix pattern ending with '*'."""
        self.failures.append((pattern, code, message))

    def add_pr(
        self,
        number: int,
        *,
        title: str | None = None,
        state: str = "open",
        draft: bool = False,
        base_ref: str = "main",
        base_sha: str = MAIN,
        head_ref: str | None = None,
        head_sha: str | None = None,
        labels: tuple[str, ...] = ("module:infra",),
        mergeable_state: str | None = "clean",
        additions: int = 1,
        deletions: int = 0,
    ) -> dict[str, Any]:
        item: dict[str, Any] = {
            "number": number,
            "title": title or f"fix: PR {number}",
            "state": state,
            "draft": draft,
            "labels": [{"name": name} for name in labels],
            "head": {"ref": head_ref or f"feat/pr-{number}", "sha": head_sha or HEAD},
            "base": {"ref": base_ref, "sha": base_sha},
        }
        self.prs.append(item)
        detail = copy.deepcopy(item)
        detail.update(
            {
                "mergeable_state": mergeable_state,
                "additions": additions,
                "deletions": deletions,
                "changed_files": 1,
            }
        )
        self.details[number] = detail
        return item

    def set_checks(self, head_sha: str, runs: list[dict[str, Any]]) -> None:
        self.check_runs[head_sha] = runs

    def set_reviews(self, number: int, reviews: list[dict[str, Any]]) -> None:
        self.reviews[number] = reviews

    def set_files(self, number: int, files: list[dict[str, Any]]) -> None:
        self.files[number] = files

    def set_commits(self, number: int, commits: list[dict[str, Any]]) -> None:
        self.commits[number] = commits

    def set_requested(self, number: int, logins: list[str]) -> None:
        self.requested[number] = logins

    @staticmethod
    def _paginate(items: list[Any], query: dict[str, str]) -> list[Any]:
        try:
            page = int(query.get("page", "1"))
        except ValueError:
            page = 1
        try:
            per_page = int(query.get("per_page", "100"))
        except ValueError:
            per_page = 100
        start = max(0, (page - 1) * per_page)
        return items[start : start + per_page]

    def __call__(self, request: Any, timeout: float = 20.0) -> FakeResponse:
        method = request.get_method()
        url = request.full_url
        parsed = urlsplit(url)
        self.requests.append(
            {
                "method": method,
                "url": url,
                "authorization": request.get_header("Authorization"),
            }
        )
        if parsed.netloc != "api.github.com":
            raise AssertionError("unexpected API host: " + parsed.netloc)
        if method != "GET":
            raise AssertionError("non-GET request: " + method)
        path = parsed.path
        query = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
        for pattern, code, message in self.failures:
            matched = path.endswith(pattern[1:]) if pattern.startswith("*") else path == pattern
            if not matched:
                continue
            headers = {"X-RateLimit-Remaining": "0"} if code in (403, 429) else {}
            if message is None:
                message = "API rate limit exceeded" if code in (403, 429) else f"error {code}"
            body = json.dumps({"message": message}).encode("utf-8")
            raise HTTPError(url, code, "error", headers, io.BytesIO(body))

        prefix = f"/repos/{self.repo}"
        if path == prefix + "/pulls":
            if query.get("state", "open") != "open":
                return FakeResponse([])
            return FakeResponse(self._paginate(self.prs, query))
        if path.startswith(prefix + "/git/ref/heads/"):
            if self.main_sha is None:
                return FakeResponse({"object": {}})
            return FakeResponse({"object": {"sha": self.main_sha}})
        match = re.match(
            r"^"
            + re.escape(prefix)
            + r"/pulls/(\d+)(?:/(reviews|commits|files|requested_reviewers))?$",
            path,
        )
        if match:
            number = int(match.group(1))
            suffix = match.group(2)
            if suffix is None:
                if number in self.details:
                    return FakeResponse(copy.deepcopy(self.details[number]))
                for item in self.prs:
                    if item["number"] == number:
                        detail = copy.deepcopy(item)
                        detail.update(
                            {"mergeable_state": "clean", "additions": 0, "deletions": 0}
                        )
                        return FakeResponse(detail)
                return FakeResponse({"message": "Not Found"})
            if suffix == "reviews":
                return FakeResponse(self._paginate(self.reviews.get(number, []), query))
            if suffix == "commits":
                items = self.commits.get(number)
                if items is None:
                    head_sha = HEAD
                    for item in self.prs:
                        if item["number"] == number:
                            head_sha = item["head"]["sha"]
                            break
                    items = [{"sha": head_sha}]
                return FakeResponse(self._paginate(items, query))
            if suffix == "files":
                items = self.files.get(number, [{"filename": "scripts/x.py"}])
                return FakeResponse(self._paginate(items, query))
            return FakeResponse(
                {
                    "users": [{"login": login} for login in self.requested.get(number, [])],
                    "teams": [],
                }
            )
        match = re.match(r"^" + re.escape(prefix) + r"/commits/([0-9a-f]+)/check-runs$", path)
        if match:
            runs = self.check_runs.get(match.group(1), [])
            page_items = self._paginate(runs, query)
            return FakeResponse({"total_count": len(runs), "check_runs": page_items})
        raise AssertionError("unexpected GitHub API path: " + path)


def snapshot_pr(
    number: int,
    *,
    title: str | None = None,
    state: str = "open",
    draft: bool = False,
    base_ref: str = "main",
    base_sha: str | None = MAIN,
    head_ref: str | None = None,
    head_sha: str | None = HEAD,
    labels: tuple[str, ...] = ("module:infra",),
    module_label: str | None = None,
    module_labels: list[str] | None = None,
    ci: Any = "default",
    formal_reviews: list[dict[str, Any]] | None = None,
    approval_eligible: bool | None = None,
    requested_reviewers: list[str] | None = None,
    mergeable_state: str = "blocked",
    stack_parent_pr: int | None = None,
    stack_parent_head_sha: str | None = None,
    superseded: bool | None = None,
    superseded_by: list[int] | None = None,
    superseded_markers: list[str] | None = None,
    unknown_fields: list[str] | None = None,
    merged: bool = False,
    merged_at: str | None = None,
) -> dict[str, Any]:
    """Build one snapshot PR entry (mirrors github-pr-state-audit-v1)."""
    resolved_labels = sorted(labels)
    if module_labels is None:
        module_labels = [label for label in resolved_labels if label.startswith("module:")]
    if module_label is None and len(module_labels) == 1:
        module_label = module_labels[0]
    if ci == "default":
        ci_value: Any = copy.deepcopy(DEFAULT_CI)
    else:
        ci_value = ci
    pr: dict[str, Any] = {
        "number": number,
        "title": title or f"fix: PR {number}",
        "state": state,
        "draft": draft,
        "head_ref": head_ref or f"feat/pr-{number}",
        "head_sha": head_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "labels": resolved_labels,
        "module_label": module_label,
        "module_labels": module_labels,
        "files_fetched": True,
        "files": ["scripts/x.py"],
        "file_count": 1,
        "additions": 1,
        "deletions": 0,
        "commits": {
            "count": 1,
            "head_commit_sha": head_sha,
            "head_matches": True,
            "truncated": False,
        },
        "ci": ci_value,
        "formal_reviews": formal_reviews if formal_reviews is not None else [],
        "approval_eligible": bool(approval_eligible),
        "eligible_reviewers": [],
        "requested_reviewers": list(requested_reviewers or []),
        "mergeable_state": mergeable_state,
        "stack_parent_pr": stack_parent_pr,
        "stack_parent_head_ref": None,
        "stack_parent_head_sha": stack_parent_head_sha,
        "superseded_by": list(superseded_by or []),
        "superseded_markers": list(superseded_markers or []),
        "unknown_fields": sorted(unknown_fields or []),
        "accepted": False,
    }
    if superseded is not None:
        pr["superseded"] = bool(superseded)
    if merged:
        pr["merged"] = True
    if merged_at is not None:
        pr["merged_at"] = merged_at
    return pr


def make_snapshot(
    prs: list[dict[str, Any]],
    *,
    repo: str = REPO,
    main_sha: str | None = MAIN,
    open_pr_count: int | None = None,
    unknown_fields: list[str] | None = None,
    generated_at: str = "2026-12-23T00:00:00Z",
) -> dict[str, Any]:
    return {
        "schema": "github-pr-state-audit-v1",
        "generated_at": generated_at,
        "repo": repo,
        "default_branch": "main",
        "main_sha": main_sha,
        "open_pr_count": len(prs) if open_pr_count is None else open_pr_count,
        "pr_count": len(prs),
        "requested_prs": [],
        "missing_prs": [],
        "approval_pool": [POOL, "chenfanaichifan", "hxw64", "lyz200807"],
        "source": {"api": API_ROOT, "read_only": True, "authenticated": False, "requests": 0},
        "prs": prs,
        "unknown_fields": sorted(unknown_fields or []),
        "accepted": False,
    }
