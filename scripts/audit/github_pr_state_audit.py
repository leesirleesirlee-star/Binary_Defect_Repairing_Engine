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
* ancestry: base_sha vs main_sha is classified CURRENT/BEHIND/AHEAD/DIVERGED/
  UNKNOWN with true ancestry (GitHub compare API, read-only local git, or an
  injectable provider); compare/API failures become UNKNOWN, never guessed.
* stack: checked separately from ancestry: child.base_sha == parent.head_sha
  (OK/BROKEN/UNKNOWN/NOT_STACKED); dangling bases are BROKEN.
* D-03 overlay: formal_codeowner_approval, operational_review_requirement,
  d03_critical_exception (scope), d03_expiry, m1_exact_head_review,
  d03_exception_registered, d03_marker_present, d03_register_entry_present,
  d03_registration_source, d03_status_source, d03_last_confirmed_at,
  d03_revocation_status, d03_early_return_status are derived read-only from
  formal current-head reviews, the D-03 (#459) record and an optional D-03-EX
  register; no CODEOWNERS/ruleset/approval-pool change.
  d03_exception_registered is true ONLY for an authoritative register match on
  PR number AND exact current head SHA. A register with no match gives false;
  no usable register gives UNKNOWN; a marker label alone (d03_marker_present)
  never makes it true. Revocation, early return, status source and
  last-confirmed time are UNKNOWN unless an authoritative d03_status source is
  supplied; they are never inferred from wall clock (wall clock only bounds the
  record window).
* governance: read-only probes of branch protection and rulesets; failures
  are UNKNOWN (never guessed) and never mutate CODEOWNERS/rulesets/pool.
* freshness/cutoff: snapshots are point-in-time. generated_at is when
  collection started; collector_cutoff_at is when observation ended;
  snapshot_is_point_in_time=true and post_snapshot_changes_unknown=true (state
  after the cutoff is not observed). The collector records the PR head the API
  returned at the cutoff and never chases its own PR's commit SHA.
  --freshness-from BASELINE embeds an overlay (generated_at,
  collector_cutoff_at, snapshot_age, main_sha, open_pr_count,
  snapshot_is_complete, stale_snapshot, PR/head/review/CI diffs) comparing
  BASELINE to this snapshot.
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
import subprocess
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
GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

# D-03 temporary exception (#459): read-only overlay constants. Nothing here
# changes CODEOWNERS, rulesets, the approval pool or branch protection.
M1_LOGIN = "leesirleesirlee-star"
M2_LOGIN = "huajinyao"
SECOND_REVIEWER_LOGINS = ("chenfanaichifan", "hxw64", "lyz200807")
CRITICAL_PRIORITY_LABELS = ("priority:P0", "priority:critical", "critical")
PRIORITY_LABELS = ("priority:P0", "priority:P1", "priority:P2")
PRIORITY_LEVELS = ("P0", "P1", "P2")
D03_EFFECTIVE = "2026-12-23T00:00:00+08:00"
D03_EXPIRY = "2026-12-31T23:59:59+08:00"
D03_EXPIRY_RULE = "earlier of M4 return or 2026-12-31 23:59:59 SGT; revocable by project owner"
D03_SOURCE = "D-03 temporary exception (#459, ACTIVE from 2026-12-23; revocable)"
D03_EX_LABELS = ("d03-ex", "d03-ex-registered", "d03:ex")
D03_REGISTRATION_SOURCES = ("register", "register_no_match", "marker_only", "none", UNKNOWN)
D03_REVOCATION_VALUES = ("ACTIVE", "REVOKED")
D03_EARLY_RETURN_VALUES = ("RETURNED", "NOT_RETURNED")
D03_STATUS_FIELDS = (
    "d03_status_source",
    "d03_last_confirmed_at",
    "d03_revocation_status",
    "d03_early_return_status",
)
ANCESTRY_STATES = ("CURRENT", "BEHIND", "AHEAD", "DIVERGED", "UNKNOWN")
COMPARE_STATUS_MAP = {
    "identical": "CURRENT",
    "ahead": "BEHIND",
    "behind": "AHEAD",
    "diverged": "DIVERGED",
}

# Honor standard *_proxy environment variables only. Python's default urllib
# opening also reads OS-level proxy settings (on macOS the system proxy), which
# can stall read-only API requests even when direct egress works; the audit
# tool is deliberately explicit about transport instead.
_OPENER = build_opener(ProxyHandler(getproxies_environment()))


def urlopen(request: Request, timeout: float = 20.0) -> Any:
    """Open a GET request; tests monkeypatch this module-level function."""
    return _OPENER.open(request, timeout=timeout)


def is_fatal_api_error(exc: BaseException) -> bool:
    """Rate limits and 401/403 auth/permission failures abort; other API errors degrade."""
    if isinstance(exc, RateLimitError):
        return True
    return isinstance(exc, GitHubAuditError) and getattr(exc, "status", None) in (401, 403)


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


def is_valid_sha(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value != UNKNOWN


def parse_iso_datetime(value: object) -> datetime | None:
    """Parse an ISO-8601 timestamp (Z or offset) to an aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_age(seconds: int | None) -> str:
    if seconds is None:
        return UNKNOWN
    remaining = max(0, int(seconds))
    days, remaining = divmod(remaining, 86400)
    hours, remaining = divmod(remaining, 3600)
    minutes, secs = divmod(remaining, 60)
    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if days or hours:
        parts.append(f"{hours:02d}h" if days else f"{hours}h")
    parts.append(f"{minutes:02d}m")
    parts.append(f"{secs:02d}s")
    return " ".join(parts)


def _int_or_none(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _bool_or_none(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


# ---------------------------------------------------------------------------
# Ancestry classification (CURRENT/BEHIND/AHEAD/DIVERGED/UNKNOWN)
# ---------------------------------------------------------------------------


def _ancestry_unknown(reason: object, provider: str = "unknown") -> dict[str, Any]:
    return {
        "classification": "UNKNOWN",
        "provider": provider,
        "ahead_by": None,
        "behind_by": None,
        "reason": str(reason)[:200],
    }


def normalize_ancestry_result(raw: object, provider_name: str = "injected") -> dict[str, Any]:
    """Normalize an injected provider result to the ancestry record shape."""
    if isinstance(raw, str):
        classification = raw.upper()
        if classification not in ANCESTRY_STATES:
            return _ancestry_unknown("invalid_classification:" + raw[:60], provider_name)
        return {
            "classification": classification,
            "provider": provider_name,
            "ahead_by": None,
            "behind_by": None,
            "reason": None,
        }
    if isinstance(raw, Mapping):
        classification = str(raw.get("classification") or raw.get("status") or "").upper()
        if classification not in ANCESTRY_STATES:
            return _ancestry_unknown(
                str(raw.get("reason") or "invalid_classification"),
                str(raw.get("provider") or provider_name),
            )
        return {
            "classification": classification,
            "provider": str(raw.get("provider") or provider_name),
            "ahead_by": _int_or_none(raw.get("ahead_by")),
            "behind_by": _int_or_none(raw.get("behind_by")),
            "reason": raw.get("reason") if isinstance(raw.get("reason"), str) else None,
        }
    return _ancestry_unknown("provider_returned_none", provider_name)


class GitHubCompareAncestryProvider:
    """True ancestry via GET /repos/{repo}/compare/{base}...{main} (cached).

    Compare orientation is base...main: status "ahead" means main is ahead of
    base (base is BEHIND main), "behind" means main is behind base (base is
    AHEAD of main), "diverged" means both sides have unique commits. The
    compare API's ahead_by is the number of commits in main not in base;
    behind_by is the number of commits in base not in main.
    """

    name = "github_compare"

    def __init__(self, client: GitHubClient) -> None:
        self.client = client
        self._cache: dict[tuple[str, str], dict[str, Any]] = {}
        self._lock = threading.Lock()

    def classify(self, base_sha: str, main_sha: str) -> dict[str, Any]:
        if not is_valid_sha(base_sha) or not is_valid_sha(main_sha):
            return _ancestry_unknown("missing_base_or_main_sha", self.name)
        if base_sha == main_sha:
            return {
                "classification": "CURRENT",
                "provider": self.name,
                "ahead_by": 0,
                "behind_by": 0,
                "reason": None,
            }
        key = (base_sha, main_sha)
        with self._lock:
            cached = self._cache.get(key)
        if cached is not None:
            return dict(cached)
        try:
            data = self.client.get(f"/repos/{self.client.repo}/compare/{base_sha}...{main_sha}")
        except GitHubAuditError as exc:
            result = _ancestry_unknown(
                f"{exc.kind}:{getattr(exc, 'status', None) or 'no_status'}", self.name
            )
        else:
            status = ""
            ahead_by: int | None = None
            behind_by: int | None = None
            if isinstance(data, Mapping):
                status = str(data.get("status") or "").lower()
                ahead_by = _int_or_none(data.get("ahead_by"))
                behind_by = _int_or_none(data.get("behind_by"))
            classification = COMPARE_STATUS_MAP.get(status, "UNKNOWN")
            result = {
                "classification": classification,
                "provider": self.name,
                "ahead_by": ahead_by,
                "behind_by": behind_by,
                "reason": None
                if classification != "UNKNOWN"
                else "unexpected_compare_status:" + (status or "missing"),
            }
        with self._lock:
            self._cache[key] = result
        return dict(result)


class LocalGitAncestryProvider:
    """True ancestry via read-only local git (rev-list --left-right --count).

    No fetch, checkout or write is performed. Missing local objects or git
    errors yield UNKNOWN (use AutoAncestryProvider to fall back to compare).
    """

    name = "local_git"

    def __init__(
        self,
        repo_root: str | Path | None = None,
        *,
        git_bin: str = "git",
        timeout: float = 10.0,
    ) -> None:
        self.repo_root = (
            Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
        )
        self.git_bin = git_bin
        self.timeout = timeout
        self._shallow: bool | None = None

    def _is_shallow(self) -> bool | None:
        """A shallow clone truncates history, so rev-list counts are not true ancestry."""
        if self._shallow is not None:
            return self._shallow
        try:
            completed = subprocess.run(
                [
                    self.git_bin,
                    "-C",
                    str(self.repo_root),
                    "rev-parse",
                    "--is-shallow-repository",
                ],
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if completed.returncode != 0:
            return None
        self._shallow = completed.stdout.strip().lower() == "true"
        return self._shallow

    def classify(self, base_sha: str, main_sha: str) -> dict[str, Any]:
        if not is_valid_sha(base_sha) or not is_valid_sha(main_sha):
            return _ancestry_unknown("missing_base_or_main_sha", self.name)
        if not GIT_SHA_RE.fullmatch(base_sha) or not GIT_SHA_RE.fullmatch(main_sha):
            return _ancestry_unknown("invalid_sha_format", self.name)
        if base_sha == main_sha:
            return {
                "classification": "CURRENT",
                "provider": self.name,
                "ahead_by": 0,
                "behind_by": 0,
                "reason": None,
            }
        shallow = self._is_shallow()
        if shallow is True:
            return _ancestry_unknown("shallow_repository", self.name)
        if shallow is None:
            return _ancestry_unknown("shallow_check_failed", self.name)
        command = [
            self.git_bin,
            "-C",
            str(self.repo_root),
            "rev-list",
            "--left-right",
            "--count",
            f"{base_sha}...{main_sha}",
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return _ancestry_unknown("git_error:" + type(exc).__name__, self.name)
        if completed.returncode != 0:
            return _ancestry_unknown("git_missing_object_or_error", self.name)
        parts = completed.stdout.split()
        try:
            left, right = int(parts[0]), int(parts[1])
        except (IndexError, ValueError):
            return _ancestry_unknown("git_unexpected_output", self.name)
        # left = commits reachable from base only (behind_by); right = main only.
        if left == 0 and right == 0:
            classification = "CURRENT"
        elif left == 0:
            classification = "BEHIND"
        elif right == 0:
            classification = "AHEAD"
        else:
            classification = "DIVERGED"
        return {
            "classification": classification,
            "provider": self.name,
            "ahead_by": right,
            "behind_by": left,
            "reason": None,
        }


class AutoAncestryProvider:
    """Try local git first, then fall back to GitHub compare on UNKNOWN."""

    name = "auto"

    def __init__(
        self, local: LocalGitAncestryProvider, remote: GitHubCompareAncestryProvider
    ) -> None:
        self.local = local
        self.remote = remote

    def classify(self, base_sha: str, main_sha: str) -> dict[str, Any]:
        local_result = self.local.classify(base_sha, main_sha)
        if local_result["classification"] != "UNKNOWN":
            return local_result
        remote_result = self.remote.classify(base_sha, main_sha)
        if remote_result["classification"] != "UNKNOWN":
            return remote_result
        return _ancestry_unknown(
            "local_and_github_unknown:"
            + str(local_result.get("reason"))
            + ";"
            + str(remote_result.get("reason")),
            self.name,
        )


def make_ancestry_provider(
    name: str | None,
    client: GitHubClient,
    local_git_root: str | Path | None = None,
) -> Any:
    """Build the configured ancestry provider (github | local-git | auto)."""
    selected = (name or "github").strip().lower()
    if selected == "github":
        return GitHubCompareAncestryProvider(client)
    if selected == "local-git":
        return LocalGitAncestryProvider(local_git_root)
    if selected == "auto":
        return AutoAncestryProvider(
            LocalGitAncestryProvider(local_git_root), GitHubCompareAncestryProvider(client)
        )
    if selected == "none":
        return None
    raise ValueError("unknown ancestry provider: " + str(name))


def resolve_ancestry(
    provider: Any, base_sha: str, main_sha: str
) -> dict[str, Any]:
    """Run an injectable provider; provider failures become UNKNOWN, never a guess."""
    if not is_valid_sha(base_sha) or not is_valid_sha(main_sha):
        return _ancestry_unknown("missing_base_or_main_sha")
    if provider is None:
        return _ancestry_unknown("no_ancestry_provider")
    provider_name = str(getattr(provider, "name", "injected"))
    try:
        if hasattr(provider, "classify"):
            raw = provider.classify(base_sha, main_sha)
        elif callable(provider):
            raw = provider(base_sha, main_sha)
        else:
            return _ancestry_unknown("invalid_provider", provider_name)
    except GitHubAuditError as exc:
        return _ancestry_unknown(
            f"{exc.kind}:{getattr(exc, 'status', None) or 'no_status'}", provider_name
        )
    except Exception as exc:  # noqa: BLE001 - provider failure must become UNKNOWN
        return _ancestry_unknown("provider_error:" + type(exc).__name__, provider_name)
    return normalize_ancestry_result(raw, provider_name)


# ---------------------------------------------------------------------------
# D-03 overlay (derived, read-only; no CODEOWNERS/ruleset/approval-pool change)
# ---------------------------------------------------------------------------


def _d03_active(generated_at: object) -> bool | str:
    """Record-window scope: effective <= generated_at <= expiry (wall clock window only)."""
    start = parse_iso_datetime(D03_EFFECTIVE)
    end = parse_iso_datetime(D03_EXPIRY)
    moment = parse_iso_datetime(generated_at)
    if start is None or end is None or moment is None:
        return UNKNOWN
    return start <= moment <= end


def _normalize_d03_status(raw: object = None) -> dict[str, str]:
    """Normalize optional authoritative D-03 status metadata; absent values are UNKNOWN."""
    meta: dict[str, str] = {
        "source": UNKNOWN,
        "last_confirmed_at": UNKNOWN,
        "revocation_status": UNKNOWN,
        "early_return_status": UNKNOWN,
    }
    if not isinstance(raw, Mapping):
        return meta
    source = raw.get("source")
    if isinstance(source, str) and source.strip():
        meta["source"] = source.strip()
    confirmed = raw.get("last_confirmed_at")
    if isinstance(confirmed, str) and parse_iso_datetime(confirmed) is not None:
        meta["last_confirmed_at"] = confirmed.strip()
    revocation = raw.get("revocation_status")
    if isinstance(revocation, str) and revocation.upper() in D03_REVOCATION_VALUES:
        meta["revocation_status"] = revocation.upper()
    early = raw.get("early_return_status")
    if isinstance(early, str) and early.upper() in D03_EARLY_RETURN_VALUES:
        meta["early_return_status"] = early.upper()
    return meta


def _d03_status(
    generated_at: object, status_meta: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """D-03 status/revocation/early-return facts.

    Revocation and early return are never inferred from wall clock: without an
    authoritative status source they stay UNKNOWN. d03_active is the record
    window scope unless an authoritative source reports REVOKED or RETURNED.
    Expiry still ends the scope at the record expiry timestamp.
    """
    meta = _normalize_d03_status(status_meta)
    window = _d03_active(generated_at)
    if meta["revocation_status"] == "REVOKED" or meta["early_return_status"] == "RETURNED":
        active: bool | str = False
    else:
        active = window
    return {
        "active": active,
        "status_source": meta["source"],
        "last_confirmed_at": meta["last_confirmed_at"],
        "revocation_status": meta["revocation_status"],
        "early_return_status": meta["early_return_status"],
    }


def load_d03_register(
    source: object = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Load an optional D-03-EX register. Missing/unreadable data is UNKNOWN, not false.

    A register JSON object may also carry authoritative status metadata under
    "d03_status": {"source", "last_confirmed_at", "revocation_status",
    "early_return_status"}; without it those fields stay UNKNOWN.
    """
    info: dict[str, Any] = {
        "status": "NOT_PROVIDED",
        "source": None,
        "entries": 0,
        "reason": None,
        "d03_status": _normalize_d03_status(None),
    }
    if source is None:
        return [], info
    entries: list[dict[str, Any]] = []
    raw_status: object = None
    if isinstance(source, (list, tuple)):
        raw_entries: object = list(source)
        info["status"] = "AVAILABLE"
    else:
        path = Path(str(source))
        info["source"] = str(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            info["status"] = "UNAVAILABLE"
            info["reason"] = str(exc)[:160]
            return [], info
        if isinstance(data, Mapping):
            raw_entries = data.get("entries", data.get("exceptions"))
            raw_status = data.get("d03_status")
        else:
            raw_entries = data
        if not isinstance(raw_entries, list):
            info["status"] = "UNAVAILABLE"
            info["reason"] = "unsupported_register_shape"
            return [], info
        info["status"] = "AVAILABLE"
        info["d03_status"] = _normalize_d03_status(raw_status)
    if not isinstance(raw_entries, list):
        info["status"] = "UNAVAILABLE"
        info["reason"] = "unsupported_register_shape"
        return [], info
    for item in raw_entries:
        if not isinstance(item, Mapping):
            continue
        number = item.get("pr")
        head = item.get("head_sha")
        ex_id = item.get("d03_ex_id", item.get("id"))
        if (
            isinstance(number, int)
            and not isinstance(number, bool)
            and isinstance(head, str)
            and isinstance(ex_id, str)
        ):
            entries.append({"pr": number, "head_sha": head, "d03_ex_id": ex_id})
    info["entries"] = len(entries)
    return entries, info


def build_d03_overlay(
    *,
    pr_number: int,
    head_sha: str,
    approval_eligible: bool,
    formal_reviews: list[dict[str, Any]],
    author: str,
    labels: list[str],
    generated_at: str,
    register_entries: list[dict[str, Any]],
    register_status: str,
    status_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Derived D-03 overlay for one PR. Never changes governance state.

    d03_exception_registered is true ONLY for an authoritative D-03-EX register
    match on this PR number AND exact current head SHA. A marker label alone is
    recorded in d03_marker_present but never makes registration true. With a
    register available and no match the answer is false; with no (usable)
    register it is UNKNOWN. Revocation/early-return are UNKNOWN unless an
    authoritative status source says otherwise; wall clock expiry only bounds
    the record window and never infers early return or revocation.
    """
    status = _d03_status(generated_at, status_meta)
    active = status["active"]
    label_lookup = {label.lower() for label in labels}
    critical = any(label.lower() in label_lookup for label in CRITICAL_PRIORITY_LABELS)
    author_known = isinstance(author, str) and bool(author) and author != UNKNOWN
    m1_review = any(
        isinstance(review, Mapping)
        and review.get("reviewer") == M1_LOGIN
        and review.get("approval_eligible") is True
        for review in formal_reviews
    )
    second_reviewer = any(
        isinstance(review, Mapping)
        and review.get("reviewer") in SECOND_REVIEWER_LOGINS
        and review.get("approval_eligible") is True
        for review in formal_reviews
    )

    marker_labels = sorted(label for label in labels if label.lower() in D03_EX_LABELS)
    marker_present = bool(marker_labels)
    register_available = register_status == "AVAILABLE"
    matches = [
        entry
        for entry in register_entries
        if entry.get("pr") == pr_number and entry.get("head_sha") == head_sha
    ]
    registered: bool | str
    register_entry_present: bool | str
    registration_source: str
    exception_id: str | None = None
    if register_available:
        register_entry_present = bool(matches)
        registered = bool(matches)
        registration_source = "register" if matches else "register_no_match"
        if matches:
            exception_id = str(matches[0].get("d03_ex_id"))
    else:
        # No usable register: registration stays UNKNOWN. A marker label is
        # recorded as marker_only evidence but is never authoritative.
        register_entry_present = UNKNOWN
        registered = UNKNOWN
        if register_status == "UNAVAILABLE":
            registration_source = "marker_only" if marker_present else UNKNOWN
        else:
            registration_source = "marker_only" if marker_present else "none"

    critical_exception: bool | str
    if active is not True:
        critical_exception = False
    elif not author_known:
        critical_exception = UNKNOWN
    elif critical and author == M2_LOGIN and not second_reviewer:
        critical_exception = True
    else:
        critical_exception = False

    requirement: str
    if active == UNKNOWN or not author_known:
        requirement = UNKNOWN
    elif active is True and critical and author == M2_LOGIN:
        requirement = "m1_exact_head_formal_approval"
    elif author in APPROVAL_POOL:
        requirement = "non_author_approval_pool_formal_approval"
    else:
        requirement = "any_approval_pool_formal_approval"

    return {
        "formal_codeowner_approval": bool(approval_eligible),
        "operational_review_requirement": requirement,
        "d03_critical_exception": critical_exception,
        "d03_expiry": D03_EXPIRY,
        "m1_exact_head_review": m1_review,
        "d03_exception_registered": registered,
        "d03_exception_id": exception_id,
        "d03_marker_present": marker_present,
        "d03_register_entry_present": register_entry_present,
        "d03_registration_source": registration_source,
        "d03_status_source": status["status_source"],
        "d03_last_confirmed_at": status["last_confirmed_at"],
        "d03_revocation_status": status["revocation_status"],
        "d03_early_return_status": status["early_return_status"],
        "d03_active": active,
        "d03_expiry_rule": D03_EXPIRY_RULE,
        "author": author if author_known else UNKNOWN,
        "is_critical_p0": critical,
        "second_reviewer_approval": second_reviewer,
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
    }


def build_d03_metadata(
    register_info: Mapping[str, Any],
    generated_at: str,
    status_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    status = _d03_status(generated_at, status_meta)
    return {
        "source": D03_SOURCE,
        "effective": D03_EFFECTIVE,
        "expiry": D03_EXPIRY,
        "expiry_rule": D03_EXPIRY_RULE,
        "m2_author": M2_LOGIN,
        "m1_reviewer": M1_LOGIN,
        "second_reviewer_logins": list(SECOND_REVIEWER_LOGINS),
        "approval_pool": list(APPROVAL_POOL),
        "critical_priority_labels": list(CRITICAL_PRIORITY_LABELS),
        "d03_active_at_snapshot": status["active"],
        "d03_status_source": status["status_source"],
        "d03_last_confirmed_at": status["last_confirmed_at"],
        "d03_revocation_status": status["revocation_status"],
        "d03_early_return_status": status["early_return_status"],
        "status_authority": register_info.get("source")
        if status["status_source"] != UNKNOWN
        else None,
        "exception_register": dict(register_info),
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
        "revocation_observable": status["revocation_status"] != UNKNOWN,
        "early_return_observable": status["early_return_status"] != UNKNOWN,
        "note": (
            "Derived read-only overlay only; does not change CODEOWNERS, rulesets, "
            "approval pool, branch protection or ADR-0019. D-03 expiry is the earlier "
            "of M4 return or 2026-12-31 23:59:59 SGT. Revocation, early return and "
            "status confirmation are UNKNOWN unless an authoritative status source "
            "is supplied; they are never inferred from wall clock."
        ),
    }


# ---------------------------------------------------------------------------
# Stack edge check (child.base_sha == parent.head_sha), separate from ancestry
# ---------------------------------------------------------------------------


def build_stack_info(
    number: int,
    base_ref: object,
    base_sha: object,
    open_meta: Mapping[int, Mapping[str, Any]],
    default_branch: str,
) -> dict[str, Any]:
    child_base = base_sha if isinstance(base_sha, str) and base_sha else UNKNOWN
    empty = {
        "parent_pr": None,
        "parent_head_ref": None,
        "parent_head_sha": None,
        "child_base_sha": child_base,
        "matches": None,
        "status": "NOT_STACKED",
        "reason": None,
    }
    if base_ref == default_branch:
        return empty
    if not isinstance(base_ref, str) or not base_ref or base_ref == UNKNOWN:
        return {**empty, "status": "UNKNOWN", "reason": "base_ref_unknown"}
    candidates = sorted(
        int(meta["number"])
        for meta in open_meta.values()
        if meta.get("head_ref") == base_ref and int(meta["number"]) != number
    )
    if not candidates:
        return {
            **empty,
            "parent_head_ref": base_ref,
            "status": "BROKEN",
            "reason": "dangling_base_ref",
        }
    parent = candidates[0]
    parent_head = open_meta[parent].get("head_sha")
    if not is_valid_sha(parent_head) or not is_valid_sha(base_sha):
        return {
            **empty,
            "parent_pr": parent,
            "parent_head_ref": base_ref,
            "parent_head_sha": parent_head if is_valid_sha(parent_head) else None,
            "status": "UNKNOWN",
            "reason": "missing_head_or_base_sha",
        }
    matches = base_sha == parent_head
    return {
        "parent_pr": parent,
        "parent_head_ref": base_ref,
        "parent_head_sha": parent_head,
        "child_base_sha": base_sha,
        "matches": matches,
        "status": "OK" if matches else "BROKEN",
        "reason": None if matches else "child_base_sha_not_parent_head_sha",
    }


# ---------------------------------------------------------------------------
# Governance probes (branch protection + rulesets); failures become UNKNOWN
# ---------------------------------------------------------------------------


def _parse_ruleset_rules(rules: object) -> dict[str, Any]:
    parsed: dict[str, Any] = {
        "required_approving_review_count": None,
        "dismiss_stale_reviews_on_push": None,
        "require_code_owner_review": None,
        "require_last_push_approval": None,
        "required_status_checks": [],
        "strict_required_status_checks_policy": None,
        "allowed_merge_methods": [],
    }
    if not isinstance(rules, list):
        return parsed
    for rule in rules:
        if not isinstance(rule, Mapping):
            continue
        rule_type = rule.get("type")
        params = rule.get("parameters") if isinstance(rule.get("parameters"), Mapping) else {}
        if rule_type == "pull_request":
            parsed["required_approving_review_count"] = _int_or_none(
                params.get("required_approving_review_count")
            )
            parsed["dismiss_stale_reviews_on_push"] = _bool_or_none(
                params.get("dismiss_stale_reviews_on_push")
            )
            parsed["require_code_owner_review"] = _bool_or_none(
                params.get("require_code_owner_review")
            )
            parsed["require_last_push_approval"] = _bool_or_none(
                params.get("require_last_push_approval")
            )
            methods = params.get("allowed_merge_methods")
            if isinstance(methods, list):
                parsed["allowed_merge_methods"] = sorted(str(item) for item in methods)
        elif rule_type == "required_status_checks":
            checks = params.get("required_status_checks")
            contexts: set[str] = set()
            if isinstance(checks, list):
                for check in checks:
                    if isinstance(check, Mapping) and check.get("context"):
                        contexts.add(str(check["context"]))
                    elif isinstance(check, str):
                        contexts.add(check)
            parsed["required_status_checks"] = sorted(contexts)
            parsed["strict_required_status_checks_policy"] = _bool_or_none(
                params.get("strict_required_status_checks_policy")
            )
    return parsed


def _probe_branch_protection(
    client: GitHubClient, repo: str, default_branch: str
) -> dict[str, Any]:
    source = f"GET /repos/{repo}/branches/{default_branch}/protection"
    base = {
        "status": "UNKNOWN",
        "source": source,
        "reason": None,
        "required_approving_review_count": None,
        "dismiss_stale_reviews": None,
        "require_code_owner_reviews": None,
        "required_status_checks": None,
        "enforce_admins": None,
    }
    try:
        data = client.get(f"/repos/{repo}/branches/{default_branch}/protection")
    except GitHubAuditError as exc:
        reason = f"{exc.kind}:{getattr(exc, 'status', None) or 'no_status'}"
        return {**base, "reason": reason}
    if not isinstance(data, Mapping):
        return {**base, "reason": "unexpected_response"}
    reviews = data.get("required_pull_request_reviews")
    reviews = reviews if isinstance(reviews, Mapping) else None
    checks = data.get("required_status_checks")
    checks = checks if isinstance(checks, Mapping) else None
    enforce = data.get("enforce_admins")
    enforce = enforce if isinstance(enforce, Mapping) else None
    contexts: list[str] = []
    if checks and isinstance(checks.get("contexts"), list):
        contexts = sorted(str(item) for item in checks["contexts"] if isinstance(item, str))
    return {
        "status": "AVAILABLE",
        "source": source,
        "reason": None,
        "required_approving_review_count": (
            _int_or_none(reviews.get("required_approving_review_count")) if reviews else None
        ),
        "dismiss_stale_reviews": (
            _bool_or_none(reviews.get("dismiss_stale_reviews")) if reviews else None
        ),
        "require_code_owner_reviews": (
            _bool_or_none(reviews.get("require_code_owner_reviews")) if reviews else None
        ),
        "required_status_checks": (
            {"contexts": contexts, "strict": _bool_or_none(checks.get("strict"))}
            if checks
            else None
        ),
        "enforce_admins": _bool_or_none(enforce.get("enabled")) if enforce else None,
    }


def _probe_rulesets(client: GitHubClient, repo: str) -> dict[str, Any]:
    source = f"GET /repos/{repo}/rulesets"
    base: dict[str, Any] = {
        "status": "UNKNOWN",
        "source": source,
        "reason": None,
        "count": None,
        "rulesets": [],
    }
    try:
        data = client.get(f"/repos/{repo}/rulesets")
    except GitHubAuditError as exc:
        reason = f"{exc.kind}:{getattr(exc, 'status', None) or 'no_status'}"
        return {**base, "reason": reason}
    if not isinstance(data, list):
        return {**base, "reason": "unexpected_response"}
    rulesets: list[dict[str, Any]] = []
    for item in data[:20]:
        if not isinstance(item, Mapping):
            continue
        ruleset_id = item.get("id")
        summary: dict[str, Any] = {
            "id": ruleset_id,
            "name": item.get("name"),
            "target": item.get("target"),
            "enforcement": item.get("enforcement"),
            "details": "UNKNOWN",
        }
        if isinstance(ruleset_id, int):
            try:
                detail = client.get(f"/repos/{repo}/rulesets/{ruleset_id}")
            except GitHubAuditError:
                detail = None
            if isinstance(detail, Mapping):
                summary["details"] = "AVAILABLE"
                summary.update(_parse_ruleset_rules(detail.get("rules")))
                conditions = detail.get("conditions")
                conditions = conditions if isinstance(conditions, Mapping) else {}
                ref_name = conditions.get("ref_name")
                ref_name = ref_name if isinstance(ref_name, Mapping) else {}
                include = ref_name.get("include")
                summary["include_refs"] = (
                    sorted(str(ref) for ref in include if isinstance(ref, str))
                    if isinstance(include, list)
                    else []
                )
        rulesets.append(summary)
    return {
        "status": "AVAILABLE",
        "source": source,
        "reason": None,
        "count": len(rulesets),
        "rulesets": rulesets,
    }


def build_governance(client: GitHubClient, repo: str, default_branch: str) -> dict[str, Any]:
    """Read-only governance probe; never changes CODEOWNERS/rulesets/pool."""
    return {
        "branch_protection": _probe_branch_protection(client, repo, default_branch),
        "rulesets": _probe_rulesets(client, repo),
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
        "note": (
            "Read-only governance probe; failures are UNKNOWN. Never changes "
            "CODEOWNERS, rulesets, approval pool or branch protection."
        ),
    }


def skipped_governance() -> dict[str, Any]:
    return {
        "branch_protection": {
            "status": "NOT_FETCHED",
            "source": None,
            "reason": "governance probe disabled",
        },
        "rulesets": {
            "status": "NOT_FETCHED",
            "source": None,
            "reason": "governance probe disabled",
            "count": None,
            "rulesets": [],
        },
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
        "note": "Governance probe skipped by --no-governance; status NOT_FETCHED.",
    }


# ---------------------------------------------------------------------------
# Freshness overlay (snapshot vs newer snapshot or live state)
# ---------------------------------------------------------------------------


def snapshot_is_complete(snapshot: Mapping[str, Any]) -> bool:
    """True when the snapshot covers every open PR and declares no truncation."""
    prs = snapshot.get("prs")
    open_count = snapshot.get("open_pr_count")
    pr_count = snapshot.get("pr_count")
    if (
        not isinstance(prs, list)
        or not isinstance(open_count, int)
        or not isinstance(pr_count, int)
    ):
        return False
    if open_count != len(prs) or pr_count != len(prs):
        return False
    unknown = snapshot.get("unknown_fields") or []
    if isinstance(unknown, list) and (
        "open_prs_truncated" in unknown or "missing_prs" in unknown
    ):
        return False
    if snapshot.get("missing_prs"):
        return False
    requested = snapshot.get("requested_prs")
    if isinstance(requested, list) and requested and len(prs) != open_count:
        return False
    return True


def load_snapshot_json(path: str | Path) -> tuple[dict[str, Any], str]:
    target = Path(path)
    raw = target.read_bytes()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"snapshot is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise ValueError("snapshot schema must be " + SCHEMA)
    return data, str(target)


def _review_projection(pr: Mapping[str, Any]) -> dict[str, Any]:
    raw_reviews = pr.get("formal_reviews")
    reviews = (
        [item for item in raw_reviews if isinstance(item, Mapping)]
        if isinstance(raw_reviews, list)
        else []
    )
    eligible = sorted(
        {
            str(review.get("reviewer"))
            for review in reviews
            if review.get("approval_eligible") is True and review.get("reviewer")
        }
    )
    digest = sorted(
        f"{review.get('reviewer')}|{review.get('state')}|{review.get('commit_id')}|"
        f"{bool(review.get('approval_eligible'))}"
        for review in reviews
    )
    return {
        "approval_eligible": pr.get("approval_eligible") is True,
        "eligible_reviewers": eligible,
        "formal_review_count": len(reviews),
        "review_digest": digest,
    }


def _ci_projection(pr: Mapping[str, Any]) -> dict[str, Any]:
    ci = pr.get("ci") if isinstance(pr.get("ci"), Mapping) else {}
    fields = ("test", "modules", "run_id", "head_sha", "url", "status", "conclusion")
    return {field: ci.get(field) for field in fields}


def _pr_numbers(snapshot: Mapping[str, Any]) -> dict[int, Mapping[str, Any]]:
    result: dict[int, Mapping[str, Any]] = {}
    prs = snapshot.get("prs")
    if isinstance(prs, list):
        for pr in prs:
            if isinstance(pr, Mapping):
                number = pr.get("number")
                if isinstance(number, int) and not isinstance(number, bool) and number > 0:
                    result.setdefault(number, pr)
    return result


def build_freshness_overlay(
    baseline: Mapping[str, Any],
    current: Mapping[str, Any],
    *,
    checked_at: str | None = None,
    max_age_seconds: int = 3600,
    source: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    """Compare a baseline snapshot with a newer snapshot (or live snapshot).

    generated_at is the baseline snapshot time; collector_cutoff_at is the
    baseline observation cutoff; snapshot_age is its age at checked_at (the
    newer snapshot's collector_cutoff_at/generated_at unless supplied). Diffs
    list added/removed PRs and per-PR head/base/review/CI changes. A snapshot is
    point-in-time and changes after its cutoff are unknown.
    """
    if not isinstance(baseline, Mapping) or baseline.get("schema") != SCHEMA:
        raise ValueError("freshness baseline must be a " + SCHEMA + " snapshot")
    if not isinstance(current, Mapping) or current.get("schema") != SCHEMA:
        raise ValueError("freshness current must be a " + SCHEMA + " snapshot")
    checked = (
        checked_at
        or current.get("collector_cutoff_at")
        or current.get("generated_at")
        or utc_now()
    )
    base_cutoff = (
        baseline.get("collector_cutoff_at")
        or baseline.get("generated_at")
        or UNKNOWN
    )
    base_dt = parse_iso_datetime(baseline.get("generated_at"))
    check_dt = parse_iso_datetime(checked)
    unknown_fields: list[str] = []
    age: int | None = None
    if base_dt is not None and check_dt is not None:
        age = max(0, int((check_dt - base_dt).total_seconds()))
    else:
        unknown_fields.append("snapshot_age")
    age_exceeded = age is not None and age > int(max_age_seconds)

    base_complete = snapshot_is_complete(baseline)
    cur_complete = snapshot_is_complete(current)
    base_prs = _pr_numbers(baseline)
    cur_prs = _pr_numbers(current)
    added = sorted(set(cur_prs) - set(base_prs))
    removed = sorted(set(base_prs) - set(cur_prs))

    entries: list[dict[str, Any]] = []
    counts = {
        "prs_added": len(added),
        "prs_removed": len(removed),
        "prs_changed": 0,
        "head_sha_changed": 0,
        "base_changed": 0,
        "review_changed": 0,
        "ci_changed": 0,
    }
    for number in sorted(set(base_prs) | set(cur_prs)):
        old_pr = base_prs.get(number)
        new_pr = cur_prs.get(number)
        if old_pr is None:
            entries.append(
                {
                    "number": number,
                    "change": "added",
                    "changed": True,
                    "head": {"snapshot": None, "current": new_pr.get("head_sha"), "changed": True},
                    "base": {
                        "snapshot": None,
                        "current": {"ref": new_pr.get("base_ref"), "sha": new_pr.get("base_sha")},
                        "changed": True,
                    },
                    "review": {
                        "snapshot": None,
                        "current": _review_projection(new_pr),
                        "changed": True,
                    },
                    "ci": {"snapshot": None, "current": _ci_projection(new_pr), "changed": True},
                }
            )
            continue
        if new_pr is None:
            entries.append(
                {
                    "number": number,
                    "change": "removed",
                    "changed": True,
                    "head": {"snapshot": old_pr.get("head_sha"), "current": None, "changed": True},
                    "base": {
                        "snapshot": {"ref": old_pr.get("base_ref"), "sha": old_pr.get("base_sha")},
                        "current": None,
                        "changed": True,
                    },
                    "review": {
                        "snapshot": _review_projection(old_pr),
                        "current": None,
                        "changed": True,
                    },
                    "ci": {"snapshot": _ci_projection(old_pr), "current": None, "changed": True},
                }
            )
            continue
        head_changed = old_pr.get("head_sha") != new_pr.get("head_sha")
        old_base = {"ref": old_pr.get("base_ref"), "sha": old_pr.get("base_sha")}
        new_base = {"ref": new_pr.get("base_ref"), "sha": new_pr.get("base_sha")}
        base_changed = old_base != new_base
        old_review = _review_projection(old_pr)
        new_review = _review_projection(new_pr)
        review_changed = old_review != new_review
        old_ci = _ci_projection(old_pr)
        new_ci = _ci_projection(new_pr)
        ci_changed = old_ci != new_ci
        changed = head_changed or base_changed or review_changed or ci_changed
        counts["head_sha_changed"] += int(head_changed)
        counts["base_changed"] += int(base_changed)
        counts["review_changed"] += int(review_changed)
        counts["ci_changed"] += int(ci_changed)
        if not changed:
            continue
        counts["prs_changed"] += 1
        entries.append(
            {
                "number": number,
                "change": "changed",
                "changed": True,
                "head": {
                    "snapshot": old_pr.get("head_sha"),
                    "current": new_pr.get("head_sha"),
                    "changed": head_changed,
                },
                "base": {"snapshot": old_base, "current": new_base, "changed": base_changed},
                "review": {
                    "snapshot": old_review,
                    "current": new_review,
                    "changed": review_changed,
                },
                "ci": {"snapshot": old_ci, "current": new_ci, "changed": ci_changed},
            }
        )

    main_sha_changed = baseline.get("main_sha") != current.get("main_sha")
    open_count_changed = baseline.get("open_pr_count") != current.get("open_pr_count")
    reasons: list[str] = []
    if not base_complete:
        reasons.append("snapshot_incomplete")
    if main_sha_changed:
        reasons.append("main_sha_changed")
    if open_count_changed:
        reasons.append("open_pr_count_changed")
    if added:
        reasons.append("prs_added")
    if removed:
        reasons.append("prs_removed")
    if counts["head_sha_changed"]:
        reasons.append("pr_head_changed")
    if counts["base_changed"]:
        reasons.append("pr_base_changed")
    if counts["review_changed"]:
        reasons.append("pr_review_changed")
    if counts["ci_changed"]:
        reasons.append("pr_ci_changed")
    if age_exceeded:
        reasons.append("age_exceeded")
    stale = bool(reasons)
    return {
        "status": "STALE" if stale else "FRESH",
        "generated_at": baseline.get("generated_at"),
        "collector_cutoff_at": base_cutoff,
        "snapshot_is_point_in_time": baseline.get("snapshot_is_point_in_time", True)
        if isinstance(baseline.get("snapshot_is_point_in_time"), bool)
        else True,
        "post_snapshot_changes_unknown": True,
        "checked_at": checked,
        "snapshot_age": age if age is not None else UNKNOWN,
        "snapshot_age_seconds": age,
        "snapshot_age_human": format_age(age),
        "max_age_seconds": int(max_age_seconds),
        "age_exceeded": age_exceeded,
        "main_sha": {
            "snapshot": baseline.get("main_sha"),
            "current": current.get("main_sha"),
            "changed": main_sha_changed,
        },
        "open_pr_count": {
            "snapshot": baseline.get("open_pr_count"),
            "current": current.get("open_pr_count"),
            "changed": open_count_changed,
        },
        "snapshot_is_complete": base_complete,
        "current_is_complete": cur_complete,
        "stale_snapshot": stale,
        "stale_reasons": sorted(reasons),
        "diffs": {
            "open_prs_added": added,
            "open_prs_removed": removed,
            "prs": entries,
            "counts": counts,
        },
        "unknown_fields": sorted(set(unknown_fields)),
        "source": {
            "baseline": (source or {}).get("baseline"),
            "current": (source or {}).get("current"),
        },
    }


def unknown_freshness(
    reason: object,
    *,
    baseline: Mapping[str, Any] | None = None,
    checked_at: str | None = None,
    max_age_seconds: int = 3600,
    source: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    """Freshness overlay when comparison inputs could not be obtained."""
    base = baseline if isinstance(baseline, Mapping) else {}
    base_cutoff = (
        base.get("collector_cutoff_at") or base.get("generated_at") or UNKNOWN
        if base
        else UNKNOWN
    )
    point_in_time: object = (
        base.get("snapshot_is_point_in_time", True) if base else UNKNOWN
    )
    return {
        "status": UNKNOWN,
        "generated_at": base.get("generated_at"),
        "collector_cutoff_at": base_cutoff,
        "snapshot_is_point_in_time": point_in_time
        if isinstance(point_in_time, bool)
        else UNKNOWN,
        "post_snapshot_changes_unknown": True,
        "checked_at": checked_at or utc_now(),
        "snapshot_age": UNKNOWN,
        "snapshot_age_seconds": None,
        "snapshot_age_human": UNKNOWN,
        "max_age_seconds": int(max_age_seconds),
        "age_exceeded": UNKNOWN,
        "main_sha": {"snapshot": base.get("main_sha"), "current": UNKNOWN, "changed": UNKNOWN},
        "open_pr_count": {
            "snapshot": base.get("open_pr_count"),
            "current": UNKNOWN,
            "changed": UNKNOWN,
        },
        "snapshot_is_complete": snapshot_is_complete(base) if base else UNKNOWN,
        "current_is_complete": UNKNOWN,
        "stale_snapshot": UNKNOWN,
        "stale_reasons": [],
        "diffs": UNKNOWN,
        "unknown_fields": ["freshness"],
        "reason": str(reason)[:200],
        "source": {
            "baseline": (source or {}).get("baseline"),
            "current": (source or {}).get("current"),
        },
    }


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


def raw_label_counts(raw_items: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Count normalized label names on raw API items (labels may be dicts or strings)."""
    counts: dict[str, int] = {}
    for raw in raw_items:
        if not isinstance(raw, Mapping):
            continue
        for label in label_names(raw.get("labels")):
            counts[label] = counts.get(label, 0) + 1
    return dict(sorted(counts.items()))


def item_label_counts(items: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Count labels on already-normalized records with a labels list."""
    counts: dict[str, int] = {}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        labels = item.get("labels") if isinstance(item.get("labels"), list) else []
        for label in labels:
            if isinstance(label, str) and label:
                counts[label] = counts.get(label, 0) + 1
    return dict(sorted(counts.items()))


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


def priority_level(labels: Iterable[str]) -> str | None:
    """Return P0/P1/P2 for the first priority label present (P0 dominates), else None."""
    names = {str(label) for label in labels}
    for level in PRIORITY_LEVELS:
        if "priority:" + level in names:
            return level
    return None


def priority_counts(items: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """Count items by priority label (one bucket per item; unlabeled kept explicit)."""
    counts = {"P0": 0, "P1": 0, "P2": 0, "unlabeled": 0}
    for item in items:
        if not isinstance(item, Mapping):
            continue
        labels = item.get("labels") if isinstance(item.get("labels"), list) else []
        level = priority_level(str(label) for label in labels)
        counts[level or "unlabeled"] += 1
    return counts


def summarize_reviews(
    formal_reviews: Iterable[Mapping[str, Any]],
    approval_eligible: bool,
    eligible_reviewers: Iterable[str],
) -> dict[str, Any]:
    """Summarize current-head approvals vs old-head approvals vs comment reviews."""
    reviews = [review for review in formal_reviews if isinstance(review, Mapping)]
    eligible = sorted({str(reviewer) for reviewer in eligible_reviewers if reviewer})

    def reviewers(predicate: Any) -> list[str]:
        return sorted(
            {
                str(review.get("reviewer"))
                for review in reviews
                if isinstance(review.get("reviewer"), str)
                and review.get("reviewer")
                and predicate(review)
            }
        )

    current = reviewers(
        lambda review: review.get("state") == "APPROVED" and review.get("matches_head") is True
    )
    old = reviewers(
        lambda review: review.get("state") == "APPROVED" and review.get("matches_head") is False
    )
    old_pool = reviewers(
        lambda review: review.get("state") == "APPROVED"
        and review.get("matches_head") is False
        and review.get("reviewer_in_approval_pool") is True
    )
    return {
        "total_review_records": len(reviews),
        "formal_review_count": sum(
            1 for review in reviews if review.get("state") in DECISIVE_REVIEW_STATES
        ),
        "comment_count": sum(1 for review in reviews if review.get("state") == "COMMENTED"),
        "pending_count": sum(1 for review in reviews if review.get("state") == "PENDING"),
        "current_head_approvals": current,
        "current_head_pool_approvals": eligible,
        "old_head_approvals": old,
        "old_head_pool_approvals": old_pool,
        "comment_reviewers": reviewers(lambda review: review.get("state") == "COMMENTED"),
        "changes_requested": reviewers(lambda review: review.get("state") == "CHANGES_REQUESTED"),
        "dismissed": reviewers(lambda review: review.get("state") == "DISMISSED"),
        "approval_eligible": bool(approval_eligible),
        "eligible_reviewers": eligible,
    }


def aggregate_review_summary(prs: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate current-head/old-head/comment review counts across audited PRs."""
    result: dict[str, Any] = {
        "prs_with_formal_reviews": [],
        "prs_with_comment_reviews": [],
        "prs_with_current_head_approvals": [],
        "prs_with_current_head_pool_approvals": [],
        "prs_with_old_head_approvals": [],
        "current_head_pool_approval_prs": [],
        "old_head_approval_prs": [],
        "comment_review_prs": [],
        "formal_review_records": 0,
        "comment_review_records": 0,
    }
    for pr in prs:
        if not isinstance(pr, Mapping):
            continue
        summary = pr.get("review_summary") if isinstance(pr.get("review_summary"), Mapping) else {}
        number = pr.get("number")
        if not isinstance(number, int):
            continue
        if summary.get("formal_review_count"):
            result["prs_with_formal_reviews"].append(number)
        if summary.get("comment_count"):
            result["prs_with_comment_reviews"].append(number)
        if summary.get("current_head_approvals"):
            result["prs_with_current_head_approvals"].append(number)
        if summary.get("current_head_pool_approvals"):
            result["prs_with_current_head_pool_approvals"].append(number)
            result["current_head_pool_approval_prs"].append(number)
        if summary.get("old_head_approvals"):
            result["prs_with_old_head_approvals"].append(number)
            result["old_head_approval_prs"].append(number)
        if summary.get("comment_count"):
            result["comment_review_prs"].append(number)
        result["formal_review_records"] += int(summary.get("formal_review_count") or 0)
        result["comment_review_records"] += int(summary.get("comment_count") or 0)
    for key, value in list(result.items()):
        if isinstance(value, list):
            result[key] = sorted(set(value))
    return result


def audit_issue(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """Compact sanitized open-issue record (no body/comments/text payloads)."""
    try:
        number = int(raw.get("number"))
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    author = user.get("login") if isinstance(user.get("login"), str) else None
    labels = label_names(raw.get("labels"))
    title = raw.get("title") if isinstance(raw.get("title"), str) else ""
    state = raw.get("state") if isinstance(raw.get("state"), str) else UNKNOWN
    return {
        "number": number,
        "title": title,
        "author": author,
        "state": state,
        "labels": labels,
        "priority": priority_level(labels),
        "module_labels": module_labels_from(labels),
        "type_labels": sorted(label for label in labels if label.startswith("type:")),
        "created_at": raw.get("created_at") if isinstance(raw.get("created_at"), str) else None,
        "updated_at": raw.get("updated_at") if isinstance(raw.get("updated_at"), str) else None,
        "accepted": False,
    }


def classify_closed_pr(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """Compact classification record for a closed PR (merged vs closed-unmerged)."""
    try:
        number = int(raw.get("number"))
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
    base = raw.get("base") if isinstance(raw.get("base"), dict) else {}
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    labels = label_names(raw.get("labels"))
    merged = bool(raw.get("merged_at"))
    return {
        "number": number,
        "title": raw.get("title") if isinstance(raw.get("title"), str) else "",
        "author": user.get("login") if isinstance(user.get("login"), str) else None,
        "state": "merged" if merged else "closed",
        "classification": "merged" if merged else "closed_unmerged",
        "merged": merged,
        "merged_at": raw.get("merged_at") if isinstance(raw.get("merged_at"), str) else None,
        "closed_at": raw.get("closed_at") if isinstance(raw.get("closed_at"), str) else None,
        "merge_commit_sha": raw.get("merge_commit_sha")
        if isinstance(raw.get("merge_commit_sha"), str)
        else None,
        "head_sha": head.get("sha") if isinstance(head.get("sha"), str) else None,
        "base_ref": base.get("ref") if isinstance(base.get("ref"), str) else None,
        "base_sha": base.get("sha") if isinstance(base.get("sha"), str) else None,
        "labels": labels,
        "priority": priority_level(labels),
        "module_labels": module_labels_from(labels),
        "created_at": raw.get("created_at") if isinstance(raw.get("created_at"), str) else None,
        "updated_at": raw.get("updated_at") if isinstance(raw.get("updated_at"), str) else None,
        "accepted": False,
    }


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
        "skipped": [],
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
        "skipped": sorted(
            name
            for name, outcome in zip(CHECK_NAMES, outcomes, strict=True)
            if outcome == "skipped"
        ),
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
    ancestry_provider: Any = None,
    d03_context: Mapping[str, Any] | None = None,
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
    user = src.get("user") if isinstance(src.get("user"), dict) else {}
    raw_user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    author = user.get("login") or raw_user.get("login")
    if not isinstance(author, str) or not author:
        author = UNKNOWN
        unknown.append("author")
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

    # Stack edge is checked separately from ancestry: child.base_sha == parent.head_sha.
    stack = build_stack_info(number, base_ref, base_sha, open_meta, default_branch)
    stack_parent_pr = stack["parent_pr"]
    stack_parent_head_ref = stack["parent_head_ref"]
    stack_parent_head_sha = stack["parent_head_sha"]
    if stack["status"] == "UNKNOWN":
        unknown.append("stack")

    # True ancestry classification of base_sha relative to current main_sha.
    ancestry = resolve_ancestry(ancestry_provider, base_sha, main_sha)
    if ancestry["classification"] == "UNKNOWN":
        unknown.append("base_ancestry")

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

    context = d03_context or {}
    review_summary = summarize_reviews(
        formal_reviews, approval_eligible, eligible_reviewers
    )
    d03_overlay = build_d03_overlay(
        pr_number=number,
        head_sha=head_sha,
        approval_eligible=approval_eligible,
        formal_reviews=formal_reviews,
        author=author,
        labels=labels,
        generated_at=str(context.get("generated_at") or ""),
        register_entries=list(context.get("register_entries") or []),
        register_status=str(context.get("register_status") or "NOT_PROVIDED"),
        status_meta=context.get("status_meta")
        if isinstance(context.get("status_meta"), Mapping)
        else None,
    )

    return {
        "number": number,
        "title": title,
        "author": author,
        "state": state,
        "draft": draft,
        "head_ref": head_ref,
        "head_sha": head_sha,
        "base_ref": base_ref,
        "base_sha": base_sha,
        "base_ancestry": ancestry["classification"],
        "base_ancestry_provider": ancestry["provider"],
        "base_ancestry_detail": {
            "base_sha": base_sha,
            "main_sha": main_sha,
            "ahead_by": ancestry["ahead_by"],
            "behind_by": ancestry["behind_by"],
            "reason": ancestry["reason"],
        },
        "stack": stack,
        "d03_overlay": d03_overlay,
        "labels": labels,
        "priority": priority_level(labels),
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
        "review_summary": review_summary,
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
    tracked_prs: Iterable[int] | None = None,
    client: GitHubClient | None = None,
    token: str | None = None,
    fetch_files: bool = True,
    generated_at: str | None = None,
    cutoff_at: str | None = None,
    default_branch: str = DEFAULT_BRANCH,
    workers: int = 1,
    ancestry_provider: Any = None,
    local_git_root: str | Path | None = None,
    d03_register: object = None,
    fetch_governance: bool = True,
) -> dict[str, Any]:
    """Collect a read-only snapshot. Missing data becomes UNKNOWN.

    workers>1 fetches selected PRs concurrently (bounded); results are still
    assembled and sorted deterministically by PR number. ancestry_provider is
    injectable (object with classify(), callable, or github|local-git|auto).

    --pr selects/filters audited PRs (requested subset); --tracked-pr records a
    tracked set in pr_classification (open/merged/closed_unmerged/missing/UNKNOWN)
    without filtering the full open-PR audit. Open issues, merged PRs and
    closed-unmerged PRs are collected as compact sanitized records; API failure
    on those list endpoints becomes UNKNOWN/INCOMPLETE (never a guessed zero).

    The snapshot is point-in-time: generated_at is when collection started and
    collector_cutoff_at is when observation ended (defaults to generated_at for
    deterministic fixtures, or the completion time in live runs). Changes after
    the cutoff are unknown (post_snapshot_changes_unknown=true). The collector
    never fetches local HEAD or chases its own PR's commit SHA.
    """
    if client is None:
        client = GitHubClient(repo, token=token if token is not None else token_from_env())
    requested = sorted({int(number) for number in (prs or [])})
    tracked = sorted({int(number) for number in (tracked_prs or [])})
    if any(number <= 0 for number in requested + tracked):
        raise ValueError("--pr numbers must be positive integers")

    generated_value = generated_at or utc_now()
    if ancestry_provider is None or isinstance(ancestry_provider, str):
        provider: Any = make_ancestry_provider(ancestry_provider, client, local_git_root)
    else:
        provider = ancestry_provider
    provider_label = str(getattr(provider, "name", "injected" if callable(provider) else "unknown"))
    register_entries, register_info = load_d03_register(d03_register)
    status_meta = (
        register_info.get("d03_status")
        if isinstance(register_info.get("d03_status"), Mapping)
        else _normalize_d03_status(None)
    )
    d03_context = {
        "generated_at": generated_value,
        "register_entries": register_entries,
        "register_status": register_info["status"],
        "status_meta": status_meta,
    }

    open_prs: list[dict[str, Any]] = []
    open_truncated = False
    open_prs_failed = False
    try:
        open_prs, open_truncated = client.get_list(
            f"/repos/{repo}/pulls",
            {"state": "open", "sort": "created", "direction": "asc"},
            max_pages=100,
        )
    except RateLimitError:
        raise
    except GitHubAuditError as exc:
        if is_fatal_api_error(exc):
            raise
        open_prs_failed = True
    open_raw: dict[int, dict[str, Any]] = {}
    open_meta: dict[int, dict[str, Any]] = {}
    for raw in open_prs:
        try:
            number = int(raw.get("number"))
        except (TypeError, ValueError):
            continue
        head = raw.get("head") if isinstance(raw.get("head"), dict) else {}
        base = raw.get("base") if isinstance(raw.get("base"), dict) else {}
        open_raw[number] = raw
        open_meta[number] = {
            "number": number,
            "title": raw.get("title") if isinstance(raw.get("title"), str) else "",
            "head_ref": head.get("ref") if isinstance(head.get("ref"), str) else UNKNOWN,
            "head_sha": head.get("sha") if isinstance(head.get("sha"), str) else UNKNOWN,
            "base_ref": base.get("ref") if isinstance(base.get("ref"), str) else UNKNOWN,
            "base_sha": base.get("sha") if isinstance(base.get("sha"), str) else UNKNOWN,
        }
    open_numbers = sorted(open_meta)
    open_ok = not open_prs_failed
    selected_numbers = (
        sorted(set(requested) & set(open_numbers)) if requested else open_numbers
    )

    # Open issues (the issues endpoint also returns PRs; skip those). Compact
    # sanitized records only: no body, comments or raw text payloads.
    issues_raw: list[dict[str, Any]] = []
    issues_truncated = False
    open_issues_failed = False
    try:
        issues_raw, issues_truncated = client.get_list(
            f"/repos/{repo}/issues",
            {"state": "open", "sort": "created", "direction": "asc"},
            max_pages=100,
        )
    except RateLimitError:
        raise
    except GitHubAuditError as exc:
        if is_fatal_api_error(exc):
            raise
        open_issues_failed = True
    issue_records: list[dict[str, Any]] = []
    for raw in issues_raw:
        if not isinstance(raw, Mapping) or "pull_request" in raw:
            continue
        record = audit_issue(raw)
        if record is not None:
            issue_records.append(record)
    issue_records.sort(key=lambda item: item["number"])
    issues_ok = not open_issues_failed

    # Closed PRs: merged vs closed-unmerged classification (all closed PRs).
    closed_raw: list[dict[str, Any]] = []
    closed_truncated = False
    closed_prs_failed = False
    try:
        closed_raw, closed_truncated = client.get_list(
            f"/repos/{repo}/pulls",
            {"state": "closed", "sort": "created", "direction": "asc"},
            max_pages=100,
        )
    except RateLimitError:
        raise
    except GitHubAuditError as exc:
        if is_fatal_api_error(exc):
            raise
        closed_prs_failed = True
    closed_records: list[dict[str, Any]] = []
    for raw in closed_raw:
        if not isinstance(raw, Mapping):
            continue
        record = classify_closed_pr(raw)
        if record is not None:
            closed_records.append(record)
    closed_records.sort(key=lambda item: item["number"])
    closed_ok = not closed_prs_failed
    closed_map = {record["number"]: record for record in closed_records}
    merged_records = [record for record in closed_records if record["merged"]]
    closed_unmerged_records = [record for record in closed_records if not record["merged"]]

    tracked_set = sorted(set(tracked) | set(requested))
    tracked_classification: dict[str, Any] = {}
    for number in tracked_set:
        if number in open_meta:
            meta = open_meta[number]
            tracked_classification[str(number)] = {
                "number": number,
                "classification": "open",
                "api_state": "open",
                "head_sha": meta.get("head_sha"),
                "base_ref": meta.get("base_ref"),
                "base_sha": meta.get("base_sha"),
                "merged_at": None,
                "merge_commit_sha": None,
            }
        elif number in closed_map:
            record = closed_map[number]
            tracked_classification[str(number)] = {
                "number": number,
                "classification": record["classification"],
                "api_state": record["state"],
                "head_sha": record.get("head_sha"),
                "base_ref": record.get("base_ref"),
                "base_sha": record.get("base_sha"),
                "merged_at": record.get("merged_at"),
                "merge_commit_sha": record.get("merge_commit_sha"),
            }
        elif open_ok and closed_ok:
            tracked_classification[str(number)] = {
                "number": number,
                "classification": "missing",
                "api_state": UNKNOWN,
                "head_sha": None,
                "base_ref": None,
                "base_sha": None,
                "merged_at": None,
                "merge_commit_sha": None,
            }
        else:
            tracked_classification[str(number)] = {
                "number": number,
                "classification": UNKNOWN,
                "api_state": UNKNOWN,
                "head_sha": None,
                "base_ref": None,
                "base_sha": None,
                "merged_at": None,
                "merge_commit_sha": None,
            }

    if open_ok and closed_ok:
        missing_prs = sorted(set(requested) - set(open_numbers) - set(closed_map))
    else:
        missing_prs = []
    requested_open_prs = sorted(set(requested) & set(open_numbers))
    requested_merged_prs = sorted(
        number for number in requested if number in closed_map and closed_map[number]["merged"]
    )
    requested_closed_unmerged_prs = sorted(
        number
        for number in requested
        if number in closed_map and not closed_map[number]["merged"]
    )

    open_priority_counts: dict[str, int] | str = UNKNOWN
    if open_ok:
        priority_result = {"P0": 0, "P1": 0, "P2": 0, "unlabeled": 0}
        for raw in open_raw.values():
            level = priority_level(label_names(raw.get("labels")))
            priority_result[level or "unlabeled"] += 1
        open_priority_counts = priority_result

    top_unknown: list[str] = []
    if open_prs_failed:
        top_unknown.append("open_prs")
    if open_truncated:
        top_unknown.append("open_prs_truncated")
    if open_issues_failed:
        top_unknown.append("open_issues")
    if issues_truncated:
        top_unknown.append("open_issues_truncated")
    if closed_prs_failed:
        top_unknown.append("closed_prs")
    if closed_truncated:
        top_unknown.append("closed_prs_truncated")
    if missing_prs:
        top_unknown.append("missing_prs")
    if register_info["status"] != "AVAILABLE":
        top_unknown.append("d03_exception_register")
    if any(
        not isinstance(status_meta.get(key), str) or status_meta.get(key) == UNKNOWN
        for key in ("source", "last_confirmed_at", "revocation_status", "early_return_status")
    ):
        top_unknown.append("d03_status")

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

    governance = (
        build_governance(client, repo, default_branch)
        if fetch_governance
        else skipped_governance()
    )
    if governance["branch_protection"].get("status") == "UNKNOWN":
        top_unknown.append("branch_protection")
    if governance["rulesets"].get("status") == "UNKNOWN":
        top_unknown.append("rulesets")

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
                        ancestry_provider=provider,
                        d03_context=d03_context,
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
                ancestry_provider=provider,
                d03_context=d03_context,
            )
            for number in selected_numbers
        ]

    # The open-list snapshot is taken at collection start; a PR push during
    # collection can make the pull-detail head/base newer. For open PRs, record
    # the audited detail observation in tracked classification (never mix the
    # older list metadata into the point-in-time row).
    audited_by_number = {pr["number"]: pr for pr in audited}
    for number in tracked_set:
        audited_pr = audited_by_number.get(number)
        if audited_pr is None:
            continue
        tracked_classification[str(number)] = {
            "number": number,
            "classification": "open",
            "api_state": "open",
            "head_sha": audited_pr.get("head_sha"),
            "base_ref": audited_pr.get("base_ref"),
            "base_sha": audited_pr.get("base_sha"),
            "merged_at": None,
            "merge_commit_sha": None,
        }

    ancestry_counts = {state: 0 for state in ANCESTRY_STATES}
    for audited_pr in audited:
        classification = audited_pr.get("base_ancestry")
        ancestry_counts[classification if classification in ancestry_counts else "UNKNOWN"] += 1
    complete = (
        open_ok
        and closed_ok
        and issues_ok
        and not open_truncated
        and not closed_truncated
        and not issues_truncated
        and not missing_prs
        and len(audited) == len(open_numbers)
    )

    cutoff_value = (
        cutoff_at
        if cutoff_at is not None
        else (generated_at if generated_at is not None else utc_now())
    )
    return {
        "schema": SCHEMA,
        "generated_at": generated_value,
        "collector_cutoff_at": cutoff_value,
        "snapshot_is_point_in_time": True,
        "post_snapshot_changes_unknown": True,
        "repo": repo,
        "default_branch": default_branch,
        "main_sha": main_sha,
        "open_pr_count": len(open_numbers) if open_ok else UNKNOWN,
        "pr_count": len(audited),
        "open_issue_count": len(issue_records) if issues_ok else UNKNOWN,
        "issue_count": len(issue_records) if issues_ok else UNKNOWN,
        "closed_pr_count": len(closed_records) if closed_ok else UNKNOWN,
        "merged_pr_count": len(merged_records) if closed_ok else UNKNOWN,
        "closed_unmerged_pr_count": len(closed_unmerged_records) if closed_ok else UNKNOWN,
        "requested_prs": requested,
        "tracked_prs": tracked_set,
        "missing_prs": missing_prs,
        "requested_open_prs": requested_open_prs,
        "requested_merged_prs": requested_merged_prs,
        "requested_closed_unmerged_prs": requested_closed_unmerged_prs,
        "priority_counts": open_priority_counts,
        "label_counts": raw_label_counts(open_raw.values()) if open_ok else UNKNOWN,
        "issue_priority_counts": priority_counts(issue_records) if issues_ok else UNKNOWN,
        "issue_label_counts": item_label_counts(issue_records) if issues_ok else UNKNOWN,
        "issues": issue_records,
        "pr_classification": {
            "open": len(open_numbers) if open_ok else UNKNOWN,
            "merged": len(merged_records) if closed_ok else UNKNOWN,
            "closed_unmerged": len(closed_unmerged_records) if closed_ok else UNKNOWN,
            "closed_total": len(closed_records) if closed_ok else UNKNOWN,
            "total": (len(open_numbers) + len(closed_records))
            if (open_ok and closed_ok)
            else UNKNOWN,
            "tracked": tracked_classification,
            "merged_prs": merged_records,
            "closed_unmerged_prs": closed_unmerged_records,
        },
        "review_summary": aggregate_review_summary(audited),
        "approval_pool": list(APPROVAL_POOL),
        "snapshot_is_complete": complete,
        "ancestry": {"provider": provider_label, "counts": ancestry_counts},
        "d03": build_d03_metadata(register_info, generated_value, status_meta),
        "governance": governance,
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
    tracked_prs: Iterable[int] | None = None,
    fetch_files: bool = True,
    generated_at: str | None = None,
    cutoff_at: str | None = None,
    timeout: float = 20.0,
    workers: int = 1,
    ancestry_provider: Any = None,
    local_git_root: str | Path | None = None,
    d03_register: object = None,
    fetch_governance: bool = True,
) -> dict[str, Any]:
    """Convenience entry point used by pr_dag.py / repo_hygiene_auditor.py --live."""
    client = GitHubClient(repo, token=token_from_env(), timeout=timeout)
    return build_snapshot(
        repo,
        prs=prs,
        tracked_prs=tracked_prs,
        client=client,
        fetch_files=fetch_files,
        generated_at=generated_at,
        cutoff_at=cutoff_at,
        workers=workers,
        ancestry_provider=ancestry_provider,
        local_git_root=local_git_root,
        d03_register=d03_register,
        fetch_governance=fetch_governance,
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
        "--tracked-pr",
        action="append",
        default=[],
        help="PR numbers to classify in pr_classification (open/merged/closed_unmerged/"
        "missing/UNKNOWN) without filtering the open-PR audit; repeatable/comma-separated",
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
    parser.add_argument(
        "--ancestry-provider",
        choices=("github", "local-git", "auto", "none"),
        default="github",
        help="ancestry provider: GitHub compare API (default), read-only local git, "
        "auto (local git then compare), or none (UNKNOWN)",
    )
    parser.add_argument(
        "--local-git-root",
        default=None,
        help="repository root for --ancestry-provider local-git/auto (default: repo root)",
    )
    parser.add_argument(
        "--d03-register",
        default=None,
        help="optional D-03-EX register JSON; without it "
        "d03_exception_registered is UNKNOWN, never guessed",
    )
    parser.add_argument(
        "--no-governance",
        action="store_true",
        help="skip the optional branch-protection/ruleset probes (status NOT_FETCHED)",
    )
    parser.add_argument(
        "--freshness-from",
        default=None,
        help="baseline snapshot path; embed freshness overlay baseline -> this snapshot",
    )
    parser.add_argument(
        "--freshness-max-age",
        type=int,
        default=3600,
        help="snapshot age seconds after which a freshness overlay is stale",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    token = token_from_env()
    try:
        prs = parse_pr_args(args.pr)
        tracked_prs = parse_pr_args(args.tracked_pr)
        client = GitHubClient(args.repo, token=token, timeout=args.timeout)
        snapshot = build_snapshot(
            args.repo,
            prs=prs,
            tracked_prs=tracked_prs,
            client=client,
            fetch_files=not args.no_files,
            workers=args.workers,
            ancestry_provider=args.ancestry_provider,
            local_git_root=args.local_git_root,
            d03_register=args.d03_register,
            fetch_governance=not args.no_governance,
        )
        if args.freshness_from:
            baseline, baseline_path = load_snapshot_json(args.freshness_from)
            snapshot["freshness"] = build_freshness_overlay(
                baseline,
                snapshot,
                checked_at=snapshot.get("collector_cutoff_at")
                or snapshot.get("generated_at"),
                max_age_seconds=args.freshness_max_age,
                source={"baseline": baseline_path, "current": args.out},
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
    except (GitHubAuditError, ValueError, OSError) as exc:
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
