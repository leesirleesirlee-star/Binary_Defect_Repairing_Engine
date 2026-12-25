"""Offline fixtures and fake GitHub transport for audit-foundation tests.

No network access: FakeAPI replaces the module-level urlopen used by
scripts/audit/github_pr_state_audit.py and records every request so tests can
assert GET-only behavior and token headers.
"""

from __future__ import annotations

import copy
import fnmatch
import io
import json
import re
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from scripts.audit import github_pr_state_audit as audit_module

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
DEFAULT_GOVERNANCE = {
    "branch_protection": {
        "status": "UNKNOWN",
        "source": "GET /repos/o/r/branches/main/protection",
        "reason": "api_error:404",
        "required_approving_review_count": None,
        "dismiss_stale_reviews": None,
        "require_code_owner_reviews": None,
        "required_status_checks": None,
        "enforce_admins": None,
    },
    "rulesets": {
        "status": "AVAILABLE",
        "source": "GET /repos/o/r/rulesets",
        "reason": None,
        "count": 1,
        "rulesets": [
            {
                "id": 27712309,
                "name": "protect-main",
                "target": "branch",
                "enforcement": "active",
                "details": "AVAILABLE",
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": True,
                "require_code_owner_review": True,
                "require_last_push_approval": False,
                "required_status_checks": ["modules", "test"],
                "strict_required_status_checks_policy": True,
                "allowed_merge_methods": ["squash"],
                "include_refs": ["refs/heads/main"],
            }
        ],
    },
    "changes_codeowners": False,
    "changes_rulesets": False,
    "changes_approval_pool": False,
    "changes_branch_protection": False,
    "note": "fixture governance",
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
        self.issues: list[dict[str, Any]] = []
        self.failures: list[tuple[str, int, str | None]] = []
        # Refresh additions: compare status map, governance probes.
        self.compare: dict[str, dict[str, Any]] = {}
        self.branch_protection: dict[str, Any] | None = None
        self.rulesets: list[dict[str, Any]] = []
        self.ruleset_details: dict[int, dict[str, Any]] = {}

    def fail(self, pattern: str, code: int, message: str | None = None) -> None:
        """Fail matching paths: exact path, suffix, or fnmatch pattern with '*'."""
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
        author: str = "huajinyao",
        merged: bool | None = None,
        merged_at: str | None = None,
        closed_at: str | None = None,
        merge_commit_sha: str | None = None,
    ) -> dict[str, Any]:
        is_merged = bool(merged) or state == "merged"
        api_state = "closed" if (state == "closed" or is_merged) else state
        if merged_at is None and is_merged:
            merged_at = "2026-12-24T12:00:00Z"
        item: dict[str, Any] = {
            "number": number,
            "title": title or f"fix: PR {number}",
            "state": api_state,
            "draft": draft,
            "user": {"login": author},
            "labels": [{"name": name} for name in labels],
            "head": {"ref": head_ref or f"feat/pr-{number}", "sha": head_sha or HEAD},
            "base": {"ref": base_ref, "sha": base_sha},
            "merged": is_merged,
            "merged_at": merged_at,
            "closed_at": closed_at if closed_at is not None else merged_at,
            "merge_commit_sha": merge_commit_sha
            if merge_commit_sha is not None
            else ("e" * 40 if is_merged else None),
            "created_at": "2026-12-23T00:00:00Z",
            "updated_at": "2026-12-24T00:00:00Z",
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

    def add_issue(
        self,
        number: int,
        *,
        title: str | None = None,
        author: str = "huajinyao",
        labels: tuple[str, ...] = (),
        state: str = "open",
        body: str = "issue body must not leak",
    ) -> dict[str, Any]:
        item: dict[str, Any] = {
            "number": number,
            "title": title or f"issue {number}",
            "state": state,
            "user": {"login": author},
            "labels": [{"name": name} for name in labels],
            "created_at": "2026-12-23T00:00:00Z",
            "updated_at": "2026-12-24T00:00:00Z",
            "body": body,
        }
        self.issues.append(item)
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

    def set_compare(self, base_sha: str, **payload: Any) -> None:
        self.compare[base_sha] = payload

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

    def _raise(self, url: str, code: int, message: str | None) -> None:
        if message is None:
            message = "API rate limit exceeded" if code in (403, 429) else f"error {code}"
        rate_limited = code == 429 or (code == 403 and "rate limit" in message.lower())
        headers = {"X-RateLimit-Remaining": "0"} if rate_limited else {}
        body = json.dumps({"message": message}).encode("utf-8")
        raise HTTPError(url, code, "error", headers, io.BytesIO(body))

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
            if "*" in pattern or "?" in pattern:
                matched = fnmatch.fnmatch(path, pattern)
            else:
                matched = path == pattern or path.endswith(pattern)
            if matched:
                self._raise(url, code, message)

        prefix = f"/repos/{self.repo}"
        if path == prefix + "/pulls":
            wanted = query.get("state", "open")
            if wanted == "open":
                items = [item for item in self.prs if item.get("state") not in ("closed", "merged")]
            elif wanted == "closed":
                items = [item for item in self.prs if item.get("state") in ("closed", "merged")]
            else:
                items = list(self.prs)
            return FakeResponse(self._paginate(items, query))
        if path == prefix + "/issues":
            wanted = query.get("state", "open")
            items = [item for item in self.issues if item.get("state", "open") == wanted]
            return FakeResponse(self._paginate(items, query))
        if path.startswith(prefix + "/git/ref/heads/"):
            if self.main_sha is None:
                return FakeResponse({"object": {}})
            return FakeResponse({"object": {"sha": self.main_sha}})
        match = re.match(
            r"^" + re.escape(prefix) + r"/compare/([0-9a-fA-F]+)\.\.\.([0-9a-fA-F]+)$", path
        )
        if match:
            base_sha = match.group(1)
            if base_sha == self.main_sha:
                return FakeResponse({"status": "identical", "ahead_by": 0, "behind_by": 0})
            if base_sha in self.compare:
                return FakeResponse(copy.deepcopy(self.compare[base_sha]))
            return FakeResponse({"status": "diverged", "ahead_by": 1, "behind_by": 1})
        match = re.match(r"^" + re.escape(prefix) + r"/branches/[^/]+/protection$", path)
        if match:
            if self.branch_protection is None:
                self._raise(url, 404, "Not Found")
            return FakeResponse(copy.deepcopy(self.branch_protection))
        if path == prefix + "/rulesets":
            return FakeResponse(copy.deepcopy(self.rulesets))
        match = re.match(r"^" + re.escape(prefix) + r"/rulesets/(\d+)$", path)
        if match:
            ruleset_id = int(match.group(1))
            return FakeResponse(
                copy.deepcopy(self.ruleset_details.get(ruleset_id, {"id": ruleset_id, "rules": []}))
            )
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
    author: str = "huajinyao",
    state: str = "open",
    draft: bool = False,
    base_ref: str = "main",
    base_sha: str | None = MAIN,
    base_ancestry: str | None = None,
    base_ancestry_provider: str = "github_compare",
    base_ancestry_detail: dict[str, Any] | None = None,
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
    stack: dict[str, Any] | None = None,
    superseded: bool | None = None,
    superseded_by: list[int] | None = None,
    superseded_markers: list[str] | None = None,
    unknown_fields: list[str] | None = None,
    merged: bool = False,
    merged_at: str | None = None,
    generated_at: str = "2026-12-23T00:00:00Z",
    main_sha: str = MAIN,
    d03_overlay: dict[str, Any] | None = None,
    d03_register_entries: list[dict[str, Any]] | None = None,
    d03_register_status: str = "NOT_PROVIDED",
    d03_status_meta: dict[str, Any] | None = None,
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
    formal = formal_reviews if formal_reviews is not None else []
    if approval_eligible is None:
        effective_approval = any(
            isinstance(item, dict) and item.get("approval_eligible") is True for item in formal
        )
    else:
        effective_approval = bool(approval_eligible)
    if base_ancestry is None:
        base_ancestry = "CURRENT" if base_sha == main_sha else "UNKNOWN"
    if base_ancestry_detail is None:
        base_ancestry_detail = {
            "base_sha": base_sha,
            "main_sha": main_sha,
            "ahead_by": None,
            "behind_by": None,
            "reason": None if base_ancestry != "UNKNOWN" else "fixture_unknown",
        }
    if stack is None:
        if base_ref == "main":
            stack = {
                "parent_pr": None,
                "parent_head_ref": None,
                "parent_head_sha": None,
                "child_base_sha": base_sha or "UNKNOWN",
                "matches": None,
                "status": "NOT_STACKED",
                "reason": None,
            }
        elif stack_parent_pr is None:
            stack = {
                "parent_pr": None,
                "parent_head_ref": base_ref,
                "parent_head_sha": None,
                "child_base_sha": base_sha or "UNKNOWN",
                "matches": None,
                "status": "BROKEN",
                "reason": "dangling_base_ref",
            }
        else:
            if stack_parent_head_sha and base_sha:
                matches: bool | None = stack_parent_head_sha == base_sha
                status = "OK" if matches else "BROKEN"
            else:
                matches = None
                status = "UNKNOWN"
            stack = {
                "parent_pr": stack_parent_pr,
                "parent_head_ref": base_ref,
                "parent_head_sha": stack_parent_head_sha,
                "child_base_sha": base_sha or "UNKNOWN",
                "matches": matches,
                "status": status,
                "reason": (
                    None
                    if status == "OK"
                    else (
                        "child_base_sha_not_parent_head_sha"
                        if status == "BROKEN"
                        else "missing_head_or_base_sha"
                    )
                ),
            }
    if d03_overlay is None:
        d03_overlay = audit_module.build_d03_overlay(
            pr_number=number,
            head_sha=head_sha or "UNKNOWN",
            approval_eligible=effective_approval,
            formal_reviews=formal,
            author=author,
            labels=resolved_labels,
            generated_at=generated_at,
            register_entries=list(d03_register_entries or []),
            register_status=d03_register_status,
            status_meta=d03_status_meta,
        )
    effective_eligible = sorted(
        {
            str(review.get("reviewer"))
            for review in formal
            if isinstance(review, dict)
            and review.get("approval_eligible") is True
            and isinstance(review.get("reviewer"), str)
            and review.get("reviewer")
        }
    )
    review_summary = audit_module.summarize_reviews(
        formal, effective_approval, effective_eligible
    )
    pr: dict[str, Any] = {
        "number": number,
        "title": title or f"fix: PR {number}",
        "author": author,
        "state": state,
        "draft": draft,
        "head_ref": head_ref or f"feat/pr-{number}",
        "head_sha": head_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "base_ancestry": base_ancestry,
        "base_ancestry_provider": base_ancestry_provider,
        "base_ancestry_detail": base_ancestry_detail,
        "stack": stack,
        "d03_overlay": d03_overlay,
        "labels": resolved_labels,
        "priority": audit_module.priority_level(resolved_labels),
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
        "formal_reviews": formal,
        "review_summary": review_summary,
        "approval_eligible": effective_approval,
        "eligible_reviewers": effective_eligible,
        "requested_reviewers": list(requested_reviewers or []),
        "mergeable_state": mergeable_state,
        "stack_parent_pr": stack.get("parent_pr"),
        "stack_parent_head_ref": stack.get("parent_head_ref"),
        "stack_parent_head_sha": stack.get("parent_head_sha"),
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
    collector_cutoff_at: str | None = None,
    snapshot_is_complete: bool | None = None,
    snapshot_is_point_in_time: bool = True,
    post_snapshot_changes_unknown: bool = True,
    d03_status: dict[str, Any] | None = None,
    issues: list[dict[str, Any]] | None = None,
    pr_classification: dict[str, Any] | None = None,
    closed_pr_count: int | str = 0,
    merged_pr_count: int | str = 0,
    closed_unmerged_pr_count: int | str = 0,
) -> dict[str, Any]:
    open_count = len(prs) if open_pr_count is None else open_pr_count
    issue_records = list(issues or [])
    unknown = sorted(unknown_fields or [])
    if snapshot_is_complete is None:
        snapshot_is_complete = (
            open_count == len(prs)
            and not any(
                field in unknown
                for field in (
                    "open_prs_truncated",
                    "missing_prs",
                    "open_prs",
                    "open_issues",
                    "closed_prs",
                    "open_issues_truncated",
                    "closed_prs_truncated",
                )
            )
        )
    if pr_classification is None:
        pr_classification = {
            "open": open_count,
            "merged": merged_pr_count,
            "closed_unmerged": closed_unmerged_pr_count,
            "closed_total": 0
            if isinstance(merged_pr_count, str) or isinstance(closed_unmerged_pr_count, str)
            else merged_pr_count + closed_unmerged_pr_count,
            "total": open_count if isinstance(merged_pr_count, int) else "UNKNOWN",
            "tracked": {},
            "merged_prs": [],
            "closed_unmerged_prs": [],
        }
    ancestry_counts = {state: 0 for state in audit_module.ANCESTRY_STATES}
    for pr in prs:
        classification = pr.get("base_ancestry")
        ancestry_counts[classification if classification in ancestry_counts else "UNKNOWN"] += 1
    d03_block: dict[str, Any] = {
        "source": audit_module.D03_SOURCE,
        "effective": audit_module.D03_EFFECTIVE,
        "expiry": audit_module.D03_EXPIRY,
        "expiry_rule": audit_module.D03_EXPIRY_RULE,
        "exception_register": {
            "status": "NOT_PROVIDED",
            "source": None,
            "entries": 0,
            "reason": None,
        },
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
    }
    if d03_status:
        d03_block.update(d03_status)
    return {
        "schema": "github-pr-state-audit-v1",
        "generated_at": generated_at,
        "collector_cutoff_at": collector_cutoff_at or generated_at,
        "snapshot_is_point_in_time": snapshot_is_point_in_time,
        "post_snapshot_changes_unknown": post_snapshot_changes_unknown,
        "repo": repo,
        "default_branch": "main",
        "main_sha": main_sha,
        "open_pr_count": open_count,
        "pr_count": len(prs),
        "open_issue_count": len(issue_records),
        "issue_count": len(issue_records),
        "closed_pr_count": closed_pr_count,
        "merged_pr_count": merged_pr_count,
        "closed_unmerged_pr_count": closed_unmerged_pr_count,
        "requested_prs": [],
        "tracked_prs": [],
        "missing_prs": [],
        "requested_open_prs": [],
        "requested_merged_prs": [],
        "requested_closed_unmerged_prs": [],
        "priority_counts": audit_module.priority_counts(prs),
        "label_counts": audit_module.item_label_counts(prs),
        "issue_priority_counts": audit_module.priority_counts(issue_records),
        "issue_label_counts": audit_module.item_label_counts(issue_records),
        "issues": issue_records,
        "pr_classification": pr_classification,
        "review_summary": audit_module.aggregate_review_summary(prs),
        "approval_pool": [POOL, "chenfanaichifan", "hxw64", "lyz200807"],
        "snapshot_is_complete": snapshot_is_complete,
        "ancestry": {"provider": "injected", "counts": ancestry_counts},
        "d03": d03_block,
        "governance": None,
        "source": {"api": API_ROOT, "read_only": True, "authenticated": False, "requests": 0},
        "prs": prs,
        "unknown_fields": unknown,
        "accepted": False,
    }
