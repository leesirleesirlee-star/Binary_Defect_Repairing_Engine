"""Offline tests for the PA-1 refresh: ancestry, D-03 overlay, freshness and governance.

No live network: FakeAPI replaces the module-level urlopen and asserts GET-only.
Ancestry has three tested providers: injected, GitHub compare (fake API) and
read-only local git (a temporary local git repository).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from scripts.audit import github_pr_state_audit as audit
from scripts.audit import pr_dag
from scripts.audit import repo_hygiene_auditor as hygiene
from tests.infra.audit_fixtures import (
    HEAD,
    MAIN,
    OLD_HEAD,
    POOL,
    REPO,
    FakeAPI,
    check_run,
    make_snapshot,
    review,
    snapshot_pr,
)

H1 = "2" * 40
H2 = "3" * 40
H3 = "4" * 40
H4 = "5" * 40
H5 = "6" * 40
H6 = "7" * 40
MAIN2 = "8" * 40
STALE = "9" * 40


def _forbidden_urlopen(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("live network call attempted in offline test")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(audit, "urlopen", _forbidden_urlopen)


@pytest.fixture
def api(monkeypatch: pytest.MonkeyPatch) -> FakeAPI:
    fake = FakeAPI()
    monkeypatch.setattr(audit, "urlopen", fake)
    return fake


def build(api: FakeAPI, **kwargs: Any) -> dict[str, Any]:
    client = audit.GitHubClient(REPO, token=None)
    kwargs.setdefault("generated_at", "2026-12-24T00:00:00Z")
    kwargs.setdefault("fetch_files", False)
    kwargs.setdefault("fetch_governance", False)
    return audit.build_snapshot(REPO, client=client, **kwargs)


class FakeAncestryProvider:
    name = "injected"

    def __init__(self, mapping: dict[str, Any]) -> None:
        self.mapping = mapping
        self.calls: list[tuple[str, str]] = []

    def classify(self, base_sha: str, main_sha: str) -> Any:
        self.calls.append((base_sha, main_sha))
        return self.mapping.get(base_sha, "UNKNOWN")


# ---------------------------------------------------------------------------
# Ancestry: 5 states via injectable provider, GitHub compare, local git
# ---------------------------------------------------------------------------


def test_injectable_ancestry_provider_five_states(api: FakeAPI) -> None:
    bases = [H1, H2, H3, H4, H5]
    for index, base_sha in enumerate(bases, 1):
        api.add_pr(index, base_sha=base_sha)
    mapping = {
        H1: {"classification": "CURRENT", "ahead_by": 0, "behind_by": 0},
        H2: {"classification": "BEHIND", "ahead_by": 4, "behind_by": 0},
        H3: {"classification": "AHEAD", "ahead_by": 0, "behind_by": 2},
        H4: {"classification": "DIVERGED", "ahead_by": 3, "behind_by": 5},
        H5: {"classification": "UNKNOWN", "reason": "compare_timeout"},
    }
    provider = FakeAncestryProvider(mapping)
    snapshot = build(api, ancestry_provider=provider)
    assert provider.calls == [(base_sha, MAIN) for base_sha in bases]
    assert [pr["base_ancestry"] for pr in snapshot["prs"]] == [
        "CURRENT",
        "BEHIND",
        "AHEAD",
        "DIVERGED",
        "UNKNOWN",
    ]
    assert {pr["base_ancestry_provider"] for pr in snapshot["prs"]} == {"injected"}
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    assert by_number[2]["base_ancestry_detail"]["ahead_by"] == 4
    assert by_number[3]["base_ancestry_detail"]["behind_by"] == 2
    assert by_number[5]["base_ancestry_detail"]["reason"] == "compare_timeout"
    assert "base_ancestry" in by_number[5]["unknown_fields"]
    assert "base_ancestry" not in by_number[1]["unknown_fields"]
    assert snapshot["ancestry"] == {
        "provider": "injected",
        "counts": {"CURRENT": 1, "BEHIND": 1, "AHEAD": 1, "DIVERGED": 1, "UNKNOWN": 1},
    }
    assert snapshot["snapshot_is_complete"] is True
    assert snapshot["accepted"] is False
    # The injected provider replaces the compare API; no compare requests were made.
    assert not any("/compare/" in request["url"] for request in api.requests)


def test_callable_ancestry_provider_and_provider_failure(api: FakeAPI) -> None:
    api.add_pr(1, base_sha=H1)
    api.add_pr(2, base_sha=H2)
    api.add_pr(3, base_sha=H3)

    def provider(base_sha: str, main_sha: str) -> str:
        if base_sha == H1:
            return "BEHIND"
        if base_sha == H2:
            raise RuntimeError("provider blew up")
        return "not-a-state"

    snapshot = build(api, ancestry_provider=provider)
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    assert by_number[1]["base_ancestry"] == "BEHIND"
    assert by_number[2]["base_ancestry"] == "UNKNOWN"
    assert by_number[2]["base_ancestry_detail"]["reason"] == "provider_error:RuntimeError"
    assert by_number[3]["base_ancestry"] == "UNKNOWN"
    assert "base_ancestry" in by_number[2]["unknown_fields"]
    assert snapshot["accepted"] is False


def test_github_compare_provider_status_mapping(api: FakeAPI) -> None:
    api.set_compare(H1, status="ahead", ahead_by=5, behind_by=0)
    api.set_compare(H2, status="behind", ahead_by=0, behind_by=2)
    api.set_compare(H3, status="diverged", ahead_by=3, behind_by=4)
    api.set_compare(H4, status="weird", ahead_by=0, behind_by=0)
    client = audit.GitHubClient(REPO, token=None)
    provider = audit.GitHubCompareAncestryProvider(client)
    assert provider.classify(MAIN, MAIN)["classification"] == "CURRENT"
    assert provider.classify(H1, MAIN)["classification"] == "BEHIND"
    assert provider.classify(H1, MAIN)["ahead_by"] == 5
    assert provider.classify(H2, MAIN)["classification"] == "AHEAD"
    assert provider.classify(H2, MAIN)["behind_by"] == 2
    assert provider.classify(H3, MAIN)["classification"] == "DIVERGED"
    unknown = provider.classify(H4, MAIN)
    assert unknown["classification"] == "UNKNOWN"
    assert "unexpected_compare_status:weird" in unknown["reason"]
    # Cached: classifying the same base twice makes only one compare request.
    compare_requests = [
        request for request in api.requests if "/compare/" in request["url"]
    ]
    assert len(compare_requests) == 4
    assert all(request["method"] == "GET" for request in api.requests)
    # Equal SHAs short-circuit without a compare API request.
    assert sum("/compare/" in request["url"] for request in api.requests) == 4


def test_compare_failure_becomes_unknown_never_guessed(api: FakeAPI) -> None:
    api.add_pr(1, base_sha=H1)
    api.add_pr(2, base_sha=H2)
    api.set_compare(H2, status="ahead", ahead_by=1, behind_by=0)
    api.fail("*/compare/*", 500)
    snapshot = build(api, ancestry_provider="github")
    assert [pr["base_ancestry"] for pr in snapshot["prs"]] == ["UNKNOWN", "UNKNOWN"]
    for pr in snapshot["prs"]:
        assert pr["base_ancestry_provider"] == "github_compare"
        assert pr["base_ancestry_detail"]["reason"] == "api_error:500"
        assert "base_ancestry" in pr["unknown_fields"]
        assert pr["accepted"] is False
    assert snapshot["ancestry"]["counts"]["UNKNOWN"] == 2
    assert snapshot["accepted"] is False


def test_auto_provider_prefers_local_git_then_compare(api: FakeAPI, tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git binary not available")
    c0, c1 = _make_git_repo(tmp_path, "auto")
    api.main_sha = c1
    api.add_pr(1, base_sha=c0)
    api.add_pr(2, base_sha=STALE)
    api.set_compare(STALE, status="ahead", ahead_by=7, behind_by=0)
    snapshot = build(
        api,
        ancestry_provider="auto",
        local_git_root=tmp_path / "auto",
        fetch_governance=False,
    )
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    assert by_number[1]["base_ancestry"] == "BEHIND"
    assert by_number[1]["base_ancestry_provider"] == "local_git"
    # STALE is not in the local repository, so auto falls back to compare.
    assert by_number[2]["base_ancestry"] == "BEHIND"
    assert by_number[2]["base_ancestry_provider"] == "github_compare"
    compare_paths = [
        urlsplit(request["url"]).path
        for request in api.requests
        if "/compare/" in request["url"]
    ]
    assert len(compare_paths) == 1
    assert snapshot["accepted"] is False


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        "GIT_AUTHOR_NAME": "Audit Test",
        "GIT_AUTHOR_EMAIL": "audit@example.invalid",
        "GIT_COMMITTER_NAME": "Audit Test",
        "GIT_COMMITTER_EMAIL": "audit@example.invalid",
        "GIT_CONFIG_NOSYSTEM": "1",
        "HOME": str(repo.parent),
    }
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.stdout.strip()


def _make_git_repo(tmp_path: Path, name: str) -> tuple[str, str]:
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "Audit Test")
    _git(repo, "config", "user.email", "audit@example.invalid")
    (repo / "file.txt").write_text("c0", encoding="utf-8")
    _git(repo, "add", "file.txt")
    _git(repo, "commit", "-q", "-m", "c0")
    c0 = _git(repo, "rev-parse", "HEAD")
    (repo / "file.txt").write_text("c1", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "c1")
    c1 = _git(repo, "rev-parse", "HEAD")
    # Branch with a commit on top of c1 -> AHEAD of main (c1).
    _git(repo, "checkout", "-q", "-b", "ahead-branch")
    (repo / "ahead.txt").write_text("a2", encoding="utf-8")
    _git(repo, "add", "ahead.txt")
    _git(repo, "commit", "-q", "-m", "a2")
    # Branch from c0 with a different commit -> DIVERGED from main (c1).
    _git(repo, "checkout", "-q", "-b", "diverged-branch", c0)
    (repo / "diverged.txt").write_text("d1", encoding="utf-8")
    _git(repo, "add", "diverged.txt")
    _git(repo, "commit", "-q", "-m", "d1")
    _git(repo, "checkout", "-q", "main")
    return c0, c1


def test_local_git_provider_rejects_shallow_clone(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git binary not available")
    c0, c1 = _make_git_repo(tmp_path, "source")
    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{tmp_path / 'source'}", str(shallow))
    provider = audit.LocalGitAncestryProvider(shallow)
    # A shallow clone truncates history; even though c0 is missing, the honest
    # answer is UNKNOWN (shallow), never a false DIVERGED.
    result = provider.classify(c0, c1)
    assert result["classification"] == "UNKNOWN"
    assert result["reason"] == "shallow_repository"
    # Equal SHAs are still certain.
    assert provider.classify(c1, c1)["classification"] == "CURRENT"


def test_auto_provider_falls_back_to_compare_for_shallow_clone(
    api: FakeAPI, tmp_path: Path
) -> None:
    if shutil.which("git") is None:
        pytest.skip("git binary not available")
    c0, c1 = _make_git_repo(tmp_path, "auto-source")
    shallow = tmp_path / "auto-shallow"
    _git(
        tmp_path,
        "clone",
        "-q",
        "--depth",
        "1",
        f"file://{tmp_path / 'auto-source'}",
        str(shallow),
    )
    api.main_sha = c1
    api.add_pr(1, base_sha=c0)
    api.set_compare(c0, status="ahead", ahead_by=1, behind_by=0)
    snapshot = build(api, ancestry_provider="auto", local_git_root=shallow)
    pr = snapshot["prs"][0]
    assert pr["base_ancestry"] == "BEHIND"
    assert pr["base_ancestry_provider"] == "github_compare"
    assert any("/compare/" in request["url"] for request in api.requests)


def test_local_git_provider_five_states(tmp_path: Path) -> None:
    if shutil.which("git") is None:
        pytest.skip("git binary not available")
    c0, c1 = _make_git_repo(tmp_path, "states")
    ahead = _git(tmp_path / "states", "rev-parse", "ahead-branch")
    diverged = _git(tmp_path / "states", "rev-parse", "diverged-branch")
    provider = audit.LocalGitAncestryProvider(tmp_path / "states")
    assert provider.classify(c1, c1)["classification"] == "CURRENT"
    behind = provider.classify(c0, c1)
    assert behind["classification"] == "BEHIND"
    assert behind["ahead_by"] == 1
    assert behind["behind_by"] == 0
    ahead_result = provider.classify(ahead, c1)
    assert ahead_result["classification"] == "AHEAD"
    assert ahead_result["behind_by"] == 1
    diverged_result = provider.classify(diverged, c1)
    assert diverged_result["classification"] == "DIVERGED"
    assert diverged_result["ahead_by"] == 1
    assert diverged_result["behind_by"] == 1
    missing = provider.classify("f" * 40, c1)
    assert missing["classification"] == "UNKNOWN"
    assert missing["reason"] == "git_missing_object_or_error"
    # Read-only: the repository worktree is untouched.
    assert not (tmp_path / "states" / "untracked.txt").exists()
    assert provider.name == "local_git"


# ---------------------------------------------------------------------------
# D-03 overlay and governance probes
# ---------------------------------------------------------------------------


def test_d03_overlay_fields_and_scope(api: FakeAPI) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.add_pr(2, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.set_reviews(2, [review(POOL, "APPROVED", HEAD, review_id=1)])
    api.add_pr(3, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.set_reviews(
        3,
        [
            review(POOL, "APPROVED", HEAD, review_id=1),
            review("hxw64", "APPROVED", HEAD, review_id=2),
        ],
    )
    api.add_pr(4, labels=("module:infra", "priority:P0"), author="leesirleesirlee-star")
    api.add_pr(5, labels=("module:infra", "priority:P1"), author="huajinyao")
    api.add_pr(6, labels=("module:infra", "priority:P0"), author="")
    api.add_pr(7, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.set_reviews(7, [review(POOL, "APPROVED", OLD_HEAD, review_id=1)])
    snapshot = build(api, generated_at="2026-12-24T00:00:00Z")
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    overlay = {number: pr["d03_overlay"] for number, pr in by_number.items()}

    assert overlay[1]["formal_codeowner_approval"] is False
    assert overlay[1]["operational_review_requirement"] == "m1_exact_head_formal_approval"
    assert overlay[1]["d03_critical_exception"] is True
    assert overlay[1]["d03_expiry"] == "2026-12-31T23:59:59+08:00"
    assert overlay[1]["m1_exact_head_review"] is False
    assert overlay[1]["d03_exception_registered"] == "UNKNOWN"
    assert overlay[1]["d03_active"] is True
    assert overlay[1]["d03_marker_present"] is False
    assert overlay[1]["d03_register_entry_present"] == "UNKNOWN"
    assert overlay[1]["d03_registration_source"] == "none"
    assert overlay[1]["d03_exception_id"] is None
    for field in (
        "d03_status_source",
        "d03_last_confirmed_at",
        "d03_revocation_status",
        "d03_early_return_status",
    ):
        assert overlay[1][field] == "UNKNOWN"

    assert overlay[2]["formal_codeowner_approval"] is True
    assert overlay[2]["m1_exact_head_review"] is True
    assert overlay[2]["d03_critical_exception"] is True
    assert overlay[2]["operational_review_requirement"] == "m1_exact_head_formal_approval"
    assert overlay[2]["second_reviewer_approval"] is False

    # A second independent pool reviewer fills the Critical gap.
    assert overlay[3]["formal_codeowner_approval"] is True
    assert overlay[3]["m1_exact_head_review"] is True
    assert overlay[3]["second_reviewer_approval"] is True
    assert overlay[3]["d03_critical_exception"] is False

    # M1-authored PRs are outside D-03: non-author pool approval is required.
    assert overlay[4]["operational_review_requirement"] == (
        "non_author_approval_pool_formal_approval"
    )
    assert overlay[4]["d03_critical_exception"] is False

    # P0 is what makes M2-authored PRs Critical under the D-03 overlay.
    assert overlay[5]["operational_review_requirement"] == "any_approval_pool_formal_approval"
    assert overlay[5]["d03_critical_exception"] is False

    assert "author" in by_number[6]["unknown_fields"]
    assert overlay[6]["operational_review_requirement"] == "UNKNOWN"
    assert overlay[6]["d03_critical_exception"] == "UNKNOWN"

    # M1 approval on an old head is not an exact-head review.
    assert overlay[7]["formal_codeowner_approval"] is False
    assert overlay[7]["m1_exact_head_review"] is False
    assert overlay[7]["d03_critical_exception"] is True

    for item in overlay.values():
        assert item["changes_codeowners"] is False
        assert item["changes_rulesets"] is False
        assert item["changes_approval_pool"] is False
        assert item["changes_branch_protection"] is False
    assert snapshot["d03"]["changes_codeowners"] is False
    assert snapshot["d03"]["changes_rulesets"] is False
    assert snapshot["d03"]["changes_approval_pool"] is False
    assert snapshot["d03"]["changes_branch_protection"] is False
    assert snapshot["d03"]["d03_active_at_snapshot"] is True
    assert snapshot["d03"]["exception_register"]["status"] == "NOT_PROVIDED"
    assert "d03_exception_register" in snapshot["unknown_fields"]
    assert "d03_status" in snapshot["unknown_fields"]
    assert snapshot["d03"]["d03_status_source"] == "UNKNOWN"
    assert snapshot["d03"]["d03_revocation_status"] == "UNKNOWN"
    assert snapshot["d03"]["d03_early_return_status"] == "UNKNOWN"
    assert snapshot["d03"]["d03_last_confirmed_at"] == "UNKNOWN"
    assert snapshot["governance"] == {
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


def test_d03_exception_register_and_markers(api: FakeAPI, tmp_path: Path) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.add_pr(2, labels=("module:infra", "priority:P0"), author="huajinyao")
    api.add_pr(3, labels=("module:infra", "priority:P0", "d03-ex"), author="huajinyao")
    entries = [{"d03_ex_id": "D-03-EX-01", "pr": 1, "head_sha": HEAD}]
    snapshot = build(api, d03_register=entries)
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    o1 = by_number[1]["d03_overlay"]
    assert o1["d03_exception_registered"] is True
    assert o1["d03_exception_id"] == "D-03-EX-01"
    assert o1["d03_register_entry_present"] is True
    assert o1["d03_registration_source"] == "register"
    assert o1["d03_marker_present"] is False
    o2 = by_number[2]["d03_overlay"]
    assert o2["d03_exception_registered"] is False
    assert o2["d03_exception_id"] is None
    assert o2["d03_register_entry_present"] is False
    assert o2["d03_registration_source"] == "register_no_match"
    o3 = by_number[3]["d03_overlay"]
    # A marker label alone never makes registration true.
    assert o3["d03_marker_present"] is True
    assert o3["d03_exception_registered"] is False
    assert o3["d03_register_entry_present"] is False
    assert o3["d03_registration_source"] == "register_no_match"
    assert o3["d03_exception_id"] is None
    assert snapshot["d03"]["exception_register"]["status"] == "AVAILABLE"
    assert snapshot["d03"]["exception_register"]["entries"] == 1
    assert snapshot["d03"]["d03_status_source"] == "UNKNOWN"
    assert snapshot["d03"]["d03_revocation_status"] == "UNKNOWN"
    assert "d03_exception_register" not in snapshot["unknown_fields"]
    assert "d03_status" in snapshot["unknown_fields"]

    # Without a register: registered UNKNOWN (never true), source none /
    # marker_only; a marker label is evidence only, not an authoritative match.
    no_register = build(api)
    nr = {pr["number"]: pr for pr in no_register["prs"]}
    assert nr[1]["d03_overlay"]["d03_exception_registered"] == "UNKNOWN"
    assert nr[1]["d03_overlay"]["d03_register_entry_present"] == "UNKNOWN"
    assert nr[1]["d03_overlay"]["d03_registration_source"] == "none"
    assert nr[1]["d03_overlay"]["d03_marker_present"] is False
    assert nr[1]["d03_overlay"]["d03_exception_id"] is None
    assert nr[3]["d03_overlay"]["d03_marker_present"] is True
    assert nr[3]["d03_overlay"]["d03_exception_registered"] == "UNKNOWN"
    assert nr[3]["d03_overlay"]["d03_register_entry_present"] == "UNKNOWN"
    assert nr[3]["d03_overlay"]["d03_registration_source"] == "marker_only"
    assert nr[3]["d03_overlay"]["d03_exception_id"] is None
    assert "d03_exception_register" in no_register["unknown_fields"]
    assert "d03_status" in no_register["unknown_fields"]

    # A register file is read; a head mismatch is not registered (False).
    register_path = tmp_path / "d03-ex.json"
    register_path.write_text(
        json.dumps({"entries": [{"d03_ex_id": "D-03-EX-02", "pr": 2, "head_sha": OLD_HEAD}]}),
        encoding="utf-8",
    )
    file_snapshot = build(api, d03_register=register_path)
    file_by = {pr["number"]: pr for pr in file_snapshot["prs"]}
    o2f = file_by[2]["d03_overlay"]
    assert o2f["d03_exception_registered"] is False
    assert o2f["d03_register_entry_present"] is False
    assert o2f["d03_registration_source"] == "register_no_match"
    assert o2f["d03_exception_id"] is None
    assert file_snapshot["d03"]["exception_register"]["source"] == str(register_path)
    assert "d03_exception_register" not in file_snapshot["unknown_fields"]

    # Unreadable register: UNKNOWN, never guessed False.
    bad_path = tmp_path / "bad-register.json"
    bad_path.write_text("not json", encoding="utf-8")
    bad_snapshot = build(api, d03_register=bad_path)
    bad_by = {pr["number"]: pr for pr in bad_snapshot["prs"]}
    assert bad_by[1]["d03_overlay"]["d03_exception_registered"] == "UNKNOWN"
    assert bad_by[1]["d03_overlay"]["d03_register_entry_present"] == "UNKNOWN"
    assert bad_by[1]["d03_overlay"]["d03_registration_source"] == "UNKNOWN"
    assert bad_by[3]["d03_overlay"]["d03_registration_source"] == "marker_only"
    assert bad_snapshot["d03"]["exception_register"]["status"] == "UNAVAILABLE"
    assert "d03_exception_register" in bad_snapshot["unknown_fields"]
    assert bad_snapshot["accepted"] is False


def test_d03_status_fields_and_authoritative_source(api: FakeAPI, tmp_path: Path) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"), author="huajinyao")
    # No authoritative source: status, revocation and early-return are UNKNOWN
    # and are never inferred from wall clock.
    default = build(api, generated_at="2026-12-24T00:00:00Z")
    overlay = default["prs"][0]["d03_overlay"]
    status_fields = (
        "d03_status_source",
        "d03_last_confirmed_at",
        "d03_revocation_status",
        "d03_early_return_status",
    )
    for field in status_fields:
        assert overlay[field] == "UNKNOWN"
        assert default["d03"][field] == "UNKNOWN"
    assert default["d03"]["status_authority"] is None
    assert default["d03"]["revocation_observable"] is False
    assert default["d03"]["early_return_observable"] is False
    assert overlay["d03_active"] is True
    assert overlay["d03_critical_exception"] is True
    assert "d03_status" in default["unknown_fields"]

    # After the record expiry the window scope is False, but revocation/early
    # return remain UNKNOWN (not inferred from wall clock).
    after_expiry = build(api, generated_at="2027-01-01T00:00:00Z")
    expired = after_expiry["prs"][0]["d03_overlay"]
    for field in status_fields:
        assert expired[field] == "UNKNOWN"
    assert "d03_status" in after_expiry["unknown_fields"]
    assert expired["d03_active"] is False
    assert expired["d03_critical_exception"] is False

    status = {
        "source": "issue_459_status_comment",
        "last_confirmed_at": "2026-12-24T00:00:00Z",
        "revocation_status": "ACTIVE",
        "early_return_status": "NOT_RETURNED",
    }
    register_path = tmp_path / "register-status.json"
    register_path.write_text(
        json.dumps(
            {
                "entries": [{"d03_ex_id": "D-03-EX-01", "pr": 1, "head_sha": HEAD}],
                "d03_status": status,
            }
        ),
        encoding="utf-8",
    )
    with_status = build(
        api, d03_register=register_path, generated_at="2026-12-24T01:00:00Z"
    )
    ov = with_status["prs"][0]["d03_overlay"]
    assert ov["d03_status_source"] == "issue_459_status_comment"
    assert ov["d03_last_confirmed_at"] == "2026-12-24T00:00:00Z"
    assert ov["d03_revocation_status"] == "ACTIVE"
    assert ov["d03_early_return_status"] == "NOT_RETURNED"
    assert ov["d03_active"] is True
    assert ov["d03_critical_exception"] is True
    assert with_status["d03"]["status_authority"] == str(register_path)
    assert with_status["d03"]["revocation_observable"] is True
    assert with_status["d03"]["early_return_observable"] is True
    assert "d03_status" not in with_status["unknown_fields"]
    assert with_status["d03"]["exception_register"]["d03_status"] == {
        "source": "issue_459_status_comment",
        "last_confirmed_at": "2026-12-24T00:00:00Z",
        "revocation_status": "ACTIVE",
        "early_return_status": "NOT_RETURNED",
    }

    # Authoritative revocation / early return ends the exception scope even
    # inside the wall-clock window.
    for key, value in (("revocation_status", "REVOKED"), ("early_return_status", "RETURNED")):
        meta = dict(status)
        meta[key] = value
        register_path.write_text(
            json.dumps({"entries": [], "d03_status": meta}), encoding="utf-8"
        )
        ended = build(api, d03_register=register_path, generated_at="2026-12-24T01:00:00Z")
        eo = ended["prs"][0]["d03_overlay"]
        assert eo["d03_active"] is False
        assert eo["d03_critical_exception"] is False
        assert eo["operational_review_requirement"] == "any_approval_pool_formal_approval"
        assert ended["d03"]["d03_active_at_snapshot"] is False


def test_d03_overlay_expires_after_expiry(api: FakeAPI) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"), author="huajinyao")
    snapshot = build(api, generated_at="2027-01-01T00:00:00Z")
    pr = snapshot["prs"][0]
    overlay = pr["d03_overlay"]
    assert snapshot["d03"]["d03_active_at_snapshot"] is False
    assert overlay["d03_active"] is False
    assert overlay["d03_critical_exception"] is False
    assert overlay["operational_review_requirement"] == "any_approval_pool_formal_approval"
    # Wall-clock expiry never infers revocation or early return.
    assert overlay["d03_revocation_status"] == "UNKNOWN"
    assert overlay["d03_early_return_status"] == "UNKNOWN"
    assert overlay["d03_status_source"] == "UNKNOWN"
    assert overlay["d03_last_confirmed_at"] == "UNKNOWN"


def test_governance_ruleset_available_and_branch_protection_unknown(api: FakeAPI) -> None:
    api.add_pr(1)
    api.rulesets = [
        {
            "id": 27712309,
            "name": "protect-main",
            "target": "branch",
            "enforcement": "active",
        }
    ]
    api.ruleset_details[27712309] = {
        "id": 27712309,
        "name": "protect-main",
        "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
        "rules": [
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 1,
                    "dismiss_stale_reviews_on_push": True,
                    "require_code_owner_review": True,
                    "require_last_push_approval": False,
                    "allowed_merge_methods": ["squash"],
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [
                        {"context": "test"},
                        {"context": "modules"},
                    ],
                },
            },
            {"type": "non_fast_forward"},
            {"type": "deletion"},
        ],
    }
    snapshot = build(api, fetch_governance=True)
    governance = snapshot["governance"]
    assert governance["branch_protection"]["status"] == "UNKNOWN"
    assert governance["branch_protection"]["reason"] == "api_error:404"
    assert "branch_protection" in snapshot["unknown_fields"]
    assert "rulesets" not in snapshot["unknown_fields"]
    rulesets = governance["rulesets"]
    assert rulesets["status"] == "AVAILABLE"
    assert rulesets["count"] == 1
    ruleset = rulesets["rulesets"][0]
    assert ruleset["name"] == "protect-main"
    assert ruleset["details"] == "AVAILABLE"
    assert ruleset["required_approving_review_count"] == 1
    assert ruleset["dismiss_stale_reviews_on_push"] is True
    assert ruleset["require_code_owner_review"] is True
    assert ruleset["required_status_checks"] == ["modules", "test"]
    assert ruleset["strict_required_status_checks_policy"] is True
    assert ruleset["allowed_merge_methods"] == ["squash"]
    assert ruleset["include_refs"] == ["refs/heads/main"]
    assert snapshot["accepted"] is False
    assert {request["method"] for request in api.requests} == {"GET"}

    # Ruleset probe failure is UNKNOWN, not a guess and not a crash.
    api.fail("*/rulesets", 403, "Resource not accessible by integration")
    failed = build(api, fetch_governance=True)
    assert failed["governance"]["rulesets"]["status"] == "UNKNOWN"
    assert failed["governance"]["rulesets"]["reason"] == "api_error:403"
    assert "rulesets" in failed["unknown_fields"]
    assert failed["accepted"] is False


def test_branch_protection_available_is_parsed(api: FakeAPI) -> None:
    api.add_pr(1)
    api.branch_protection = {
        "required_pull_request_reviews": {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews": True,
            "require_code_owner_reviews": True,
        },
        "required_status_checks": {"contexts": ["test", "modules"], "strict": True},
        "enforce_admins": {"enabled": True},
    }
    snapshot = build(api, fetch_governance=True)
    protection = snapshot["governance"]["branch_protection"]
    assert protection["status"] == "AVAILABLE"
    assert protection["required_approving_review_count"] == 1
    assert protection["dismiss_stale_reviews"] is True
    assert protection["require_code_owner_reviews"] is True
    assert protection["required_status_checks"] == {
        "contexts": ["modules", "test"],
        "strict": True,
    }
    assert protection["enforce_admins"] is True
    assert "branch_protection" not in snapshot["unknown_fields"]
    # D-03 overlay and governance probes never mutate CODEOWNERS/rulesets/pool.
    assert snapshot["governance"]["changes_codeowners"] is False
    assert snapshot["governance"]["changes_rulesets"] is False
    assert snapshot["governance"]["changes_approval_pool"] is False


# ---------------------------------------------------------------------------
# Freshness overlay
# ---------------------------------------------------------------------------


def _freshness_baseline() -> dict[str, Any]:
    return make_snapshot(
        [
            snapshot_pr(
                1,
                title="fix: one (#1)",
                head_sha=H1,
                base_sha=MAIN,
                base_ancestry="CURRENT",
            ),
            snapshot_pr(
                2,
                title="fix: two (#2)",
                head_sha=H2,
                base_sha=MAIN,
                base_ancestry="CURRENT",
            ),
            snapshot_pr(
                3,
                title="fix: three (#3)",
                head_sha=H3,
                base_sha=MAIN,
                base_ancestry="CURRENT",
            ),
        ],
        generated_at="2026-12-24T02:54:56Z",
    )


def _freshness_current() -> dict[str, Any]:
    return make_snapshot(
        [
            snapshot_pr(
                1,
                title="fix: one (#1)",
                head_sha=H4,
                base_sha=H5,
                base_ancestry="BEHIND",
                mergeable_state="blocked",
                formal_reviews=[
                    {
                        "id": 1,
                        "reviewer": POOL,
                        "state": "APPROVED",
                        "commit_id": H4,
                        "matches_head": True,
                        "reviewer_in_approval_pool": True,
                        "approval_eligible": True,
                        "eligibility_reason": "eligible",
                    }
                ],
                approval_eligible=True,
                ci={
                    "test": "success",
                    "modules": "failure",
                    "run_id": 901,
                    "head_sha": H4,
                    "url": "https://github.com/o/r/actions/runs/901",
                    "status": "completed",
                    "conclusion": "failure",
                },
            ),
            snapshot_pr(
                2,
                title="fix: two (#2)",
                head_sha=H2,
                base_sha=MAIN,
                base_ancestry="CURRENT",
            ),
            snapshot_pr(
                4,
                title="fix: four (#4)",
                head_sha=H5,
                base_sha=MAIN,
                base_ancestry="CURRENT",
            ),
        ],
        main_sha=MAIN2,
        generated_at="2026-12-24T10:40:00Z",
    )


def test_freshness_overlay_old_to_new_diffs() -> None:
    baseline = _freshness_baseline()
    current = _freshness_current()
    overlay = audit.build_freshness_overlay(
        baseline,
        current,
        checked_at="2026-12-24T10:40:00Z",
        max_age_seconds=3600,
        source={"baseline": "old.json", "current": "new.json"},
    )
    assert overlay["status"] == "STALE"
    assert overlay["generated_at"] == "2026-12-24T02:54:56Z"
    assert overlay["collector_cutoff_at"] == "2026-12-24T02:54:56Z"
    assert overlay["snapshot_is_point_in_time"] is True
    assert overlay["post_snapshot_changes_unknown"] is True
    assert overlay["checked_at"] == "2026-12-24T10:40:00Z"
    assert overlay["snapshot_age"] == 7 * 3600 + 45 * 60 + 4
    assert overlay["snapshot_age_human"] == "7h 45m 04s"
    assert overlay["max_age_seconds"] == 3600
    assert overlay["age_exceeded"] is True
    assert overlay["main_sha"] == {
        "snapshot": MAIN,
        "current": MAIN2,
        "changed": True,
    }
    assert overlay["open_pr_count"] == {
        "snapshot": 3,
        "current": 3,
        "changed": False,
    }
    assert overlay["snapshot_is_complete"] is True
    assert overlay["current_is_complete"] is True
    assert overlay["stale_snapshot"] is True
    assert set(overlay["stale_reasons"]) == {
        "age_exceeded",
        "main_sha_changed",
        "prs_added",
        "prs_removed",
        "pr_head_changed",
        "pr_base_changed",
        "pr_review_changed",
        "pr_ci_changed",
    }
    diffs = overlay["diffs"]
    assert diffs["open_prs_added"] == [4]
    assert diffs["open_prs_removed"] == [3]
    assert diffs["counts"] == {
        "prs_added": 1,
        "prs_removed": 1,
        "prs_changed": 1,
        "head_sha_changed": 1,
        "base_changed": 1,
        "review_changed": 1,
        "ci_changed": 1,
    }
    entries = {entry["number"]: entry for entry in diffs["prs"]}
    assert sorted(entries) == [1, 3, 4]
    changed = entries[1]
    assert changed["change"] == "changed"
    assert changed["head"] == {"snapshot": H1, "current": H4, "changed": True}
    assert changed["base"]["changed"] is True
    assert changed["base"]["snapshot"] == {"ref": "main", "sha": MAIN}
    assert changed["base"]["current"] == {"ref": "main", "sha": H5}
    assert changed["review"]["changed"] is True
    assert changed["review"]["snapshot"]["approval_eligible"] is False
    assert changed["review"]["current"]["approval_eligible"] is True
    assert changed["ci"]["changed"] is True
    assert changed["ci"]["snapshot"]["run_id"] == 900
    assert changed["ci"]["current"]["run_id"] == 901
    assert entries[3]["change"] == "removed"
    assert entries[4]["change"] == "added"
    assert entries[4]["head"]["current"] == H5
    assert overlay["source"] == {"baseline": "old.json", "current": "new.json"}
    assert overlay["unknown_fields"] == []


def test_freshness_fresh_threshold_incomplete_and_unknown() -> None:
    baseline = _freshness_baseline()
    same = _freshness_baseline()
    fresh = audit.build_freshness_overlay(
        baseline,
        same,
        checked_at="2026-12-24T02:55:56Z",
        max_age_seconds=3600,
    )
    assert fresh["status"] == "FRESH"
    assert fresh["stale_snapshot"] is False
    assert fresh["stale_reasons"] == []
    assert fresh["snapshot_age"] == 60
    assert fresh["age_exceeded"] is False
    assert fresh["diffs"]["prs"] == []
    assert fresh["diffs"]["open_prs_added"] == []
    assert fresh["diffs"]["open_prs_removed"] == []
    assert fresh["diffs"]["counts"]["prs_changed"] == 0
    assert fresh["main_sha"]["changed"] is False
    assert fresh["open_pr_count"]["changed"] is False

    old = audit.build_freshness_overlay(
        baseline,
        same,
        checked_at="2026-12-24T03:55:00Z",
        max_age_seconds=3600,
    )
    assert old["status"] == "STALE"
    assert old["snapshot_age"] == 3604
    assert old["age_exceeded"] is True
    assert old["stale_reasons"] == ["age_exceeded"]
    assert old["diffs"]["prs"] == []

    incomplete = make_snapshot(
        [snapshot_pr(1, title="fix: one (#1)", head_sha=H1, base_ancestry="CURRENT")],
        open_pr_count=5,
        generated_at="2026-12-24T02:54:56Z",
    )
    assert audit.snapshot_is_complete(baseline) is True
    assert audit.snapshot_is_complete(incomplete) is False
    incomplete_overlay = audit.build_freshness_overlay(
        incomplete,
        incomplete,
        checked_at="2026-12-24T02:55:56Z",
    )
    assert incomplete_overlay["snapshot_is_complete"] is False
    assert incomplete_overlay["stale_snapshot"] is True
    assert "snapshot_incomplete" in incomplete_overlay["stale_reasons"]

    open_count_changed = make_snapshot(
        _freshness_current()["prs"],
        main_sha=MAIN2,
        generated_at="2026-12-24T10:40:00Z",
    )
    count_overlay = audit.build_freshness_overlay(
        baseline,
        open_count_changed,
        checked_at="2026-12-24T10:40:00Z",
        max_age_seconds=10**9,
    )
    assert count_overlay["open_pr_count"]["changed"] is False
    assert count_overlay["diffs"]["counts"]["prs_added"] == 1
    assert count_overlay["diffs"]["counts"]["prs_removed"] == 1

    unknown = audit.unknown_freshness(
        "api_error:500",
        baseline=baseline,
        checked_at="2026-12-24T10:40:00Z",
        source={"baseline": "old.json", "current": "live"},
    )
    assert unknown["status"] == "UNKNOWN"
    assert unknown["stale_snapshot"] == "UNKNOWN"
    assert unknown["diffs"] == "UNKNOWN"
    assert unknown["snapshot_age"] == "UNKNOWN"
    assert unknown["collector_cutoff_at"] == "2026-12-24T02:54:56Z"
    assert unknown["snapshot_is_point_in_time"] is True
    assert unknown["post_snapshot_changes_unknown"] is True
    assert unknown["reason"] == "api_error:500"
    assert unknown["unknown_fields"] == ["freshness"]

    with pytest.raises(ValueError):
        audit.build_freshness_overlay({}, {})
    with pytest.raises(ValueError):
        audit.build_freshness_overlay(baseline, {"schema": "wrong"})


def test_collector_cutoff_and_point_in_time_fields(
    api: FakeAPI, tmp_path: Path
) -> None:
    api.add_pr(1, title="fix: one (#1)")
    snapshot = build(
        api,
        generated_at="2026-12-24T00:00:00Z",
        cutoff_at="2026-12-24T00:00:07Z",
    )
    assert snapshot["generated_at"] == "2026-12-24T00:00:00Z"
    assert snapshot["collector_cutoff_at"] == "2026-12-24T00:00:07Z"
    assert snapshot["snapshot_is_point_in_time"] is True
    assert snapshot["post_snapshot_changes_unknown"] is True

    # Deterministic fixture default: cutoff == generated_at.
    assert _freshness_baseline()["collector_cutoff_at"] == "2026-12-24T02:54:56Z"

    # Default checked_at uses the newer snapshot's collector_cutoff_at.
    baseline = _freshness_baseline()
    current = _freshness_current()
    current["generated_at"] = "2026-12-24T10:40:00Z"
    current["collector_cutoff_at"] = "2026-12-24T10:45:00Z"
    auto = audit.build_freshness_overlay(baseline, current, max_age_seconds=10**9)
    assert auto["checked_at"] == "2026-12-24T10:45:00Z"
    assert auto["collector_cutoff_at"] == "2026-12-24T02:54:56Z"
    assert auto["snapshot_age"] == 7 * 3600 + 50 * 60 + 4

    # Live CLI run: cutoff is recorded at completion; freshness checked_at uses it.
    baseline_path = tmp_path / "base.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    out = tmp_path / "live.json"
    code = audit.main(
        [
            "--repo",
            REPO,
            "--no-files",
            "--no-governance",
            "--freshness-from",
            str(baseline_path),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    live = json.loads(out.read_text(encoding="utf-8"))
    assert live["generated_at"] <= live["collector_cutoff_at"]
    assert live["snapshot_is_point_in_time"] is True
    assert live["post_snapshot_changes_unknown"] is True
    assert live["freshness"]["checked_at"] == live["collector_cutoff_at"]
    assert live["freshness"]["collector_cutoff_at"] == baseline["collector_cutoff_at"]
    assert live["freshness"]["post_snapshot_changes_unknown"] is True
    # The collector records the API head at cutoff and never chases local HEAD:
    # a #465-style self PR with a different API head stays at the API value.
    assert live["prs"][0]["head_sha"] == HEAD
    assert live["prs"][0]["number"] == 1
    paths = [urlsplit(request["url"]).path for request in api.requests]
    assert not any("/git/ref/heads/feat/" in path for path in paths)
    assert not any(path.endswith("/commits/" + HEAD) for path in paths)

    # DAG and hygiene propagate cutoff/point-in-time fields.
    dag = pr_dag.build_dag(live, source="live")
    assert dag["collector_cutoff_at"] == live["collector_cutoff_at"]
    assert dag["snapshot_is_point_in_time"] is True
    assert dag["post_snapshot_changes_unknown"] is True
    assert dag["freshness"]["collector_cutoff_at"] == baseline["collector_cutoff_at"]
    assert dag["freshness"]["checked_at"] == live["collector_cutoff_at"]
    report = hygiene.audit_hygiene(live)
    assert report["snapshot"]["collector_cutoff_at"] == live["collector_cutoff_at"]
    assert report["snapshot"]["snapshot_is_point_in_time"] is True
    assert report["snapshot"]["post_snapshot_changes_unknown"] is True
    markdown = pr_dag.render_markdown(dag)
    assert "collector_cutoff_at" in markdown
    assert "snapshot_is_point_in_time" in markdown
    assert "post_snapshot_changes_unknown" in markdown


def test_snapshot_is_complete_rules() -> None:
    full = _freshness_baseline()
    assert audit.snapshot_is_complete(full) is True
    subset = make_snapshot(
        [snapshot_pr(1, title="fix: one (#1)", base_ancestry="CURRENT")],
        open_pr_count=5,
    )
    assert audit.snapshot_is_complete(subset) is False
    truncated = _freshness_baseline()
    truncated["unknown_fields"] = ["open_prs_truncated"]
    assert audit.snapshot_is_complete(truncated) is False
    missing = _freshness_baseline()
    missing["missing_prs"] = [99]
    assert audit.snapshot_is_complete(missing) is False
    assert audit.snapshot_is_complete({}) is False


def test_freshness_embedded_in_snapshot_cli(api: FakeAPI, tmp_path: Path) -> None:
    baseline = _freshness_baseline()
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    api.add_pr(1, title="fix: one (#1)", head_sha=H4)
    out = tmp_path / "snapshot.json"
    code = audit.main(
        [
            "--repo",
            REPO,
            "--no-files",
            "--no-governance",
            "--freshness-from",
            str(baseline_path),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    snapshot = json.loads(out.read_text(encoding="utf-8"))
    overlay = snapshot["freshness"]
    assert overlay["status"] == "STALE"
    assert overlay["generated_at"] == "2026-12-24T02:54:56Z"
    assert overlay["open_pr_count"] == {"snapshot": 3, "current": 1, "changed": True}
    assert overlay["diffs"]["open_prs_added"] == []
    assert overlay["diffs"]["open_prs_removed"] == [2, 3]
    assert overlay["diffs"]["counts"]["prs_changed"] == 1
    assert overlay["snapshot_age"] != "UNKNOWN"
    assert snapshot["generated_at"] != overlay["generated_at"]
    assert snapshot["accepted"] is False
    assert "d03_exception_register" in snapshot["unknown_fields"]
    # No governance probe with --no-governance.
    assert snapshot["governance"]["branch_protection"]["status"] == "NOT_FETCHED"


# ---------------------------------------------------------------------------
# DAG and hygiene freshness overlays
# ---------------------------------------------------------------------------


def test_dag_snapshot_with_freshness_from(tmp_path: Path) -> None:
    baseline_path = tmp_path / "base.json"
    newer_path = tmp_path / "newer.json"
    baseline_path.write_text(json.dumps(_freshness_baseline()), encoding="utf-8")
    newer_path.write_text(json.dumps(_freshness_current()), encoding="utf-8")
    out = tmp_path / "dag.json"
    md = tmp_path / "dag.md"
    code = pr_dag.main(
        [
            "--snapshot",
            str(newer_path),
            "--freshness-from",
            str(baseline_path),
            "--out",
            str(out),
            "--md",
            str(md),
        ]
    )
    assert code == 0
    dag = json.loads(out.read_text(encoding="utf-8"))
    assert [node["number"] for node in dag["nodes"]] == [1, 2, 4]
    overlay = dag["freshness"]
    assert overlay["status"] == "STALE"
    assert overlay["stale_snapshot"] is True
    assert overlay["generated_at"] == "2026-12-24T02:54:56Z"
    assert overlay["checked_at"] == "2026-12-24T10:40:00Z"
    assert overlay["open_pr_count"] == {"snapshot": 3, "current": 3, "changed": False}
    assert overlay["diffs"]["open_prs_added"] == [4]
    assert overlay["diffs"]["open_prs_removed"] == [3]
    assert overlay["source"] == {
        "baseline": str(baseline_path),
        "current": str(newer_path),
    }
    markdown = md.read_text(encoding="utf-8")
    assert "## Freshness overlay" in markdown
    assert "Status: `STALE`" in markdown
    assert "PRs added: #4; PRs removed: #3" in markdown
    node1 = {node["number"]: node for node in dag["nodes"]}[1]
    assert node1["base_ancestry"] == "BEHIND"
    assert node1["flags"]["base_behind_main"] is True
    assert node1["d03_overlay"]["formal_codeowner_approval"] is True
    assert node1["d03_overlay"]["m1_exact_head_review"] is True
    assert dag["accepted"] is False


def test_dag_propagates_embedded_freshness(tmp_path: Path) -> None:
    snapshot = _freshness_baseline()
    overlay = audit.build_freshness_overlay(
        _freshness_baseline(),
        _freshness_current(),
        checked_at="2026-12-24T10:40:00Z",
    )
    snapshot["freshness"] = overlay
    path = tmp_path / "snap.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    out = tmp_path / "dag.json"
    assert pr_dag.main(["--snapshot", str(path), "--out", str(out)]) == 0
    dag = json.loads(out.read_text(encoding="utf-8"))
    assert dag["freshness"]["status"] == "STALE"
    assert dag["freshness"]["stale_snapshot"] is True


def test_dag_live_with_baseline_freshness(
    api: FakeAPI, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline_path = tmp_path / "base.json"
    baseline_path.write_text(json.dumps(_freshness_baseline()), encoding="utf-8")
    api.add_pr(1, title="fix: one (#1)", head_sha=H4, author="huajinyao")
    api.set_checks(
        HEAD,
        [
            check_run("test", run_id=900, check_id=1, head_sha=HEAD),
            check_run("modules", run_id=900, check_id=2, head_sha=HEAD),
        ],
    )
    out = tmp_path / "dag.json"
    code = pr_dag.main(
        [
            "--live",
            "--snapshot",
            str(baseline_path),
            "--repo",
            REPO,
            "--no-files",
            "--no-governance",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    dag = json.loads(out.read_text(encoding="utf-8"))
    assert dag["source"]["kind"] == "live"
    assert [node["number"] for node in dag["nodes"]] == [1]
    overlay = dag["freshness"]
    assert overlay["status"] == "STALE"
    assert overlay["source"] == {"baseline": str(baseline_path), "current": "live"}
    assert overlay["diffs"]["open_prs_added"] == []
    assert overlay["diffs"]["open_prs_removed"] == [2, 3]
    assert overlay["diffs"]["counts"]["prs_changed"] == 1
    assert {request["method"] for request in api.requests} == {"GET"}
    assert "wrote" in capsys.readouterr().err


def test_hygiene_freshness_baseline_and_live_and_unknown() -> None:
    current = _freshness_current()
    baseline = _freshness_baseline()

    baseline_report = hygiene.audit_hygiene(
        current,
        snapshot_path="current.json",
        freshness_baseline=baseline,
        freshness_baseline_path="old.json",
        generated_at="2026-12-24T11:00:00Z",
    )
    overlay = baseline_report["freshness"]
    assert baseline_report["freshness_mode"] == "baseline_to_snapshot"
    assert overlay["status"] == "STALE"
    assert overlay["generated_at"] == "2026-12-24T02:54:56Z"
    assert overlay["stale_snapshot"] is True
    assert overlay["diffs"]["open_prs_added"] == [4]
    assert baseline_report["summary"]["freshness_status"] == "STALE"
    assert baseline_report["summary"]["stale_snapshot"] is True
    # Staleness of the baseline is informational; the audited snapshot is not
    # flagged stale here (no --live comparison).
    assert "stale_snapshot" not in {
        issue["check"] for issue in baseline_report["issues"]
    }
    baseline_groups = {
        entry["group"]: entry for entry in baseline_report["finding_groups"]
    }
    assert baseline_groups["freshness"]["count"] == 0

    def live_later() -> dict[str, Any]:
        live = _freshness_current()
        live["generated_at"] = "2026-12-24T12:00:00Z"
        live["collector_cutoff_at"] = "2026-12-24T12:00:00Z"
        return live

    live_same = hygiene.audit_hygiene(
        current,
        snapshot_path="current.json",
        live_provider=live_later,
        generated_at="2026-12-24T12:05:00Z",
    )
    assert live_same["freshness_mode"] == "snapshot_to_live"
    assert live_same["freshness"]["status"] == "STALE"  # age > 1h vs live generated_at
    assert live_same["freshness"]["snapshot_age"] == 80 * 60
    assert live_same["freshness"]["stale_reasons"] == ["age_exceeded"]
    checks = [issue["check"] for issue in live_same["issues"]]
    assert checks.count("stale_snapshot") == 1
    stale_issue = next(
        issue for issue in live_same["issues"] if issue["check"] == "stale_snapshot"
    )
    assert stale_issue["group"] == "freshness"
    assert stale_issue["disposition"] == "FRESHNESS"

    fresh_live = hygiene.audit_hygiene(
        current,
        snapshot_path="current.json",
        live_provider=live_later,
        freshness_max_age_seconds=10**9,
        generated_at="2026-12-24T12:05:00Z",
    )
    assert fresh_live["freshness"]["status"] == "FRESH"
    assert fresh_live["freshness"]["stale_snapshot"] is False
    assert "stale_snapshot" not in {issue["check"] for issue in fresh_live["issues"]}

    def failing_provider() -> dict[str, Any]:
        raise audit.GitHubAuditError("github_rate_limited: http_403: rate limit")

    failed = hygiene.audit_hygiene(
        current,
        snapshot_path="current.json",
        live_provider=failing_provider,
        generated_at="2026-12-24T11:00:00Z",
    )
    assert failed["freshness"]["status"] == "UNKNOWN"
    assert failed["freshness"]["stale_snapshot"] == "UNKNOWN"
    assert failed["summary"]["freshness_status"] == "UNKNOWN"
    assert failed["summary"]["stale_snapshot"] == "UNKNOWN"
    assert "freshness_unknown" in {issue["check"] for issue in failed["issues"]}
    assert "freshness:UNKNOWN" in failed["unknowns"]
    assert "freshness:unknown" not in failed["unknowns"]


def test_hygiene_d03_overlay_summary_and_cli_live(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    current = _freshness_current()
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps(current), encoding="utf-8")
    out = tmp_path / "hygiene.json"
    live = _freshness_current()
    live["generated_at"] = "2026-12-24T11:00:00Z"
    monkeypatch.setattr(hygiene, "audit_repo", lambda *args, **kwargs: live)
    code = hygiene.main(
        [
            "--snapshot",
            str(snapshot_path),
            "--live",
            "--freshness-max-age",
            "1000000",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["freshness_mode"] == "snapshot_to_live"
    assert report["freshness"]["status"] == "FRESH"
    assert report["summary"]["freshness_status"] == "FRESH"
    assert report["summary"]["stale_snapshot"] is False
    assert report["freshness"]["collector_cutoff_at"] == "2026-12-24T10:40:00Z"
    assert report["freshness"]["snapshot_is_point_in_time"] is True
    assert report["freshness"]["post_snapshot_changes_unknown"] is True
    assert report["snapshot"]["collector_cutoff_at"] == "2026-12-24T10:40:00Z"
    assert report["snapshot"]["snapshot_is_point_in_time"] is True
    assert report["snapshot"]["post_snapshot_changes_unknown"] is True
    d03 = report["d03_overlay_summary"]
    assert d03["status"] == "AVAILABLE"
    assert d03["prs_with_overlay"] == 3
    assert d03["formal_codeowner_approval"] == 1
    assert d03["m1_exact_head_review"] == 1
    assert d03["d03_critical_exception"] == {"true": 0, "false": 3, "UNKNOWN": 0}
    assert d03["d03_exception_registered"] == {"true": 0, "false": 0, "UNKNOWN": 3}
    assert d03["d03_marker_present_true"] == 0
    assert d03["d03_register_entry_present"] == {"true": 0, "false": 0, "UNKNOWN": 3}
    assert d03["d03_registration_source"] == {"none": 3}
    assert d03["d03_exception_registered_true_requires_register"] is True
    assert d03["operational_review_requirement"] == {
        "any_approval_pool_formal_approval": 3,
    }
    assert d03["d03_status_source"] == "UNKNOWN"
    assert d03["d03_last_confirmed_at"] == "UNKNOWN"
    assert d03["d03_revocation_status"] == "UNKNOWN"
    assert d03["d03_early_return_status"] == "UNKNOWN"
    assert d03["d03_status_authority"] is None
    assert d03["changes_codeowners"] is False
    assert d03["changes_rulesets"] is False
    assert d03["changes_approval_pool"] is False
    assert d03["d03_expiry"] == "2026-12-31T23:59:59+08:00"
    assert "freshness" in {entry["group"] for entry in report["finding_groups"]}
    assert "wrote" in capsys.readouterr().err

    # --live and --freshness-baseline together is a usage error.
    assert (
        hygiene.main(
            [
                "--snapshot",
                str(snapshot_path),
                "--live",
                "--freshness-baseline",
                str(snapshot_path),
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_hygiene_freshness_baseline_cli(tmp_path: Path) -> None:
    old_path = tmp_path / "old.json"
    current_path = tmp_path / "current.json"
    old_path.write_text(json.dumps(_freshness_baseline()), encoding="utf-8")
    current_path.write_text(json.dumps(_freshness_current()), encoding="utf-8")
    out = tmp_path / "hygiene.json"
    assert (
        hygiene.main(
            [
                "--snapshot",
                str(current_path),
                "--freshness-baseline",
                str(old_path),
                "--out",
                str(out),
            ]
        )
        == 0
    )
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["freshness_mode"] == "baseline_to_snapshot"
    overlay = report["freshness"]
    assert overlay["status"] == "STALE"
    assert overlay["diffs"]["open_prs_added"] == [4]
    assert overlay["diffs"]["open_prs_removed"] == [3]
    assert overlay["source"] == {
        "baseline": str(old_path),
        "current": str(current_path),
    }
    assert report["summary"]["freshness_status"] == "STALE"
    assert report["accepted"] is False


# ---------------------------------------------------------------------------
# GET-only across the refreshed endpoint surface
# ---------------------------------------------------------------------------


def test_refresh_surface_is_get_only(api: FakeAPI) -> None:
    api.add_pr(1, base_sha=H1)
    api.add_pr(2, base_sha=H1)
    api.set_compare(H1, status="ahead", ahead_by=3, behind_by=0)
    api.rulesets = [{"id": 1, "name": "protect-main", "target": "branch", "enforcement": "active"}]
    api.ruleset_details[1] = {"id": 1, "rules": []}
    api.branch_protection = {
        "required_pull_request_reviews": {"required_approving_review_count": 1},
        "required_status_checks": {"contexts": ["test", "modules"], "strict": True},
        "enforce_admins": {"enabled": False},
    }
    snapshot = build(api, fetch_governance=True, ancestry_provider="github")
    assert snapshot["accepted"] is False
    assert snapshot["governance"]["rulesets"]["status"] == "AVAILABLE"
    assert snapshot["governance"]["branch_protection"]["status"] == "AVAILABLE"
    assert {pr["base_ancestry"] for pr in snapshot["prs"]} == {"BEHIND"}
    paths = [urlsplit(request["url"]).path for request in api.requests]
    # Distinct base SHAs are compared once even with two PRs sharing a base.
    compare_requests = [path for path in paths if "/compare/" in path]
    assert len(compare_requests) == 1
    assert any(path.endswith("/rulesets") for path in paths)
    assert any(path.endswith("/rulesets/1") for path in paths)
    assert any(path.endswith("/branches/main/protection") for path in paths)
    assert {request["method"] for request in api.requests} == {"GET"}
    assert all(request["url"].startswith("https://api.github.com/") for request in api.requests)
    # No governance/ruleset/CODEOWNERS write endpoint was called.
    assert not any(
        any(word in path for word in ("/rulesets/", "/protection"))
        and request["method"] != "GET"
        for request, path in zip(api.requests, paths, strict=True)
    )
