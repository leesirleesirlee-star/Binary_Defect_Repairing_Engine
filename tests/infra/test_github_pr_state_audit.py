"""Offline tests for scripts/audit/github_pr_state_audit.py (no live network)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from scripts.audit import github_pr_state_audit as audit
from tests.infra.audit_fixtures import (
    API_ROOT,
    BASE,
    HEAD,
    M2,
    MAIN,
    OLD_HEAD,
    OTHER_HEAD,
    OUTSIDER,
    POOL,
    REPO,
    TOKEN,
    FakeAPI,
    check_run,
    review,
)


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
    kwargs.setdefault("generated_at", "2026-12-23T00:00:00Z")
    return audit.build_snapshot(REPO, client=client, **kwargs)


def successful_checks(api: FakeAPI, head_sha: str = HEAD, run_id: int = 900) -> None:
    api.set_checks(
        head_sha,
        [
            check_run("test", run_id=run_id, check_id=1, head_sha=head_sha),
            check_run("modules", run_id=run_id, check_id=2, head_sha=head_sha),
        ],
    )


def assert_accepted_false(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "accepted":
                assert item is False
            assert_accepted_false(item)
    elif isinstance(value, list):
        for item in value:
            assert_accepted_false(item)


def test_current_head_pool_approval_counts(api: FakeAPI) -> None:
    api.add_pr(1)
    successful_checks(api)
    api.set_reviews(1, [review(POOL, "APPROVED", HEAD, review_id=10)])
    snapshot = build(api)
    pr = snapshot["prs"][0]
    assert pr["approval_eligible"] is True
    assert pr["eligible_reviewers"] == [POOL]
    entry = pr["formal_reviews"][0]
    assert entry["reviewer"] == POOL
    assert entry["state"] == "APPROVED"
    assert entry["commit_id"] == HEAD
    assert entry["matches_head"] is True
    assert entry["approval_eligible"] is True
    assert entry["eligibility_reason"] == "eligible"
    assert pr["accepted"] is False
    assert snapshot["accepted"] is False


def test_old_head_approved_not_counted(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(1, [review(POOL, "APPROVED", OLD_HEAD, review_id=11)])
    snapshot = build(api)
    pr = snapshot["prs"][0]
    assert pr["approval_eligible"] is False
    assert pr["eligible_reviewers"] == []
    entry = pr["formal_reviews"][0]
    assert entry["state"] == "APPROVED"
    assert entry["commit_id"] == OLD_HEAD
    assert entry["matches_head"] is False
    assert entry["approval_eligible"] is False
    assert entry["eligibility_reason"] == "old_head"


def test_commented_dismissed_and_changes_requested_never_count(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(POOL, "COMMENTED", HEAD, review_id=1, body="APPROVED LGTM - comment only"),
            review(POOL, "DISMISSED", HEAD, review_id=2),
            review(POOL, "CHANGES_REQUESTED", HEAD, review_id=3),
            review(OUTSIDER, "COMMENTED", HEAD, review_id=4, body="approved by comment"),
        ],
    )
    snapshot = build(api)
    pr = snapshot["prs"][0]
    assert pr["approval_eligible"] is False
    assert pr["eligible_reviewers"] == []
    by_id = {entry["id"]: entry for entry in pr["formal_reviews"]}
    for review_id in (1, 2, 3, 4):
        assert by_id[review_id]["approval_eligible"] is False
    assert by_id[1]["eligibility_reason"] == "not_approved_state"
    assert by_id[2]["eligibility_reason"] == "not_approved_state"
    assert by_id[3]["eligibility_reason"] == "not_approved_state"
    dumped = json.dumps(snapshot)
    assert "APPROVED LGTM" not in dumped
    assert "approved by comment" not in dumped
    assert "review body must not leak" not in dumped


def test_comment_based_approval_cannot_be_inferred(api: FakeAPI) -> None:
    # Only a COMMENTED review exists; the snapshot fetches no issue comments and
    # must not infer approval from review/comment text.
    api.add_pr(1)
    api.set_reviews(
        1, [review(POOL, "COMMENTED", HEAD, body="LGTM, approved, ship it")]
    )
    snapshot = build(api)
    pr = snapshot["prs"][0]
    assert pr["approval_eligible"] is False
    assert pr["eligible_reviewers"] == []
    assert json.dumps(snapshot).count("APPROVED") == 0


def test_approval_by_non_pool_reviewer_not_counted(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(M2, "APPROVED", HEAD, review_id=1),
            review(OUTSIDER, "APPROVED", HEAD, review_id=2),
        ],
    )
    pr = build(api)["prs"][0]
    assert pr["approval_eligible"] is False
    assert pr["eligible_reviewers"] == []
    assert all(
        entry["eligibility_reason"] == "outside_approval_pool"
        for entry in pr["formal_reviews"]
    )
    assert all(entry["reviewer_in_approval_pool"] is False for entry in pr["formal_reviews"])


def test_later_changes_requested_overrides_earlier_approval(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(POOL, "APPROVED", HEAD, review_id=1, submitted_at="2026-12-23T01:00:00Z"),
            review(
                POOL,
                "CHANGES_REQUESTED",
                HEAD,
                review_id=2,
                submitted_at="2026-12-23T02:00:00Z",
            ),
        ],
    )
    pr = build(api)["prs"][0]
    assert pr["approval_eligible"] is False
    by_id = {entry["id"]: entry for entry in pr["formal_reviews"]}
    assert by_id[1]["approval_eligible"] is False
    assert by_id[1]["eligibility_reason"] == "overridden_by_later_review"
    assert by_id[2]["approval_eligible"] is False


def test_reapproval_after_changes_requested_counts_latest_only(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(POOL, "APPROVED", HEAD, review_id=1, submitted_at="2026-12-23T01:00:00Z"),
            review(
                POOL,
                "CHANGES_REQUESTED",
                HEAD,
                review_id=2,
                submitted_at="2026-12-23T02:00:00Z",
            ),
            review(POOL, "APPROVED", HEAD, review_id=3, submitted_at="2026-12-23T03:00:00Z"),
        ],
    )
    pr = build(api)["prs"][0]
    assert pr["approval_eligible"] is True
    by_id = {entry["id"]: entry for entry in pr["formal_reviews"]}
    assert by_id[1]["approval_eligible"] is False
    assert by_id[1]["eligibility_reason"] == "not_latest_approval"
    assert by_id[2]["approval_eligible"] is False
    assert by_id[3]["approval_eligible"] is True
    assert pr["eligible_reviewers"] == [POOL]


def test_commented_after_approval_does_not_override(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(POOL, "APPROVED", HEAD, review_id=1, submitted_at="2026-12-23T01:00:00Z"),
            review(POOL, "COMMENTED", HEAD, review_id=2, submitted_at="2026-12-23T02:00:00Z"),
        ],
    )
    pr = build(api)["prs"][0]
    assert pr["approval_eligible"] is True
    by_id = {entry["id"]: entry for entry in pr["formal_reviews"]}
    assert by_id[1]["approval_eligible"] is True
    assert by_id[2]["approval_eligible"] is False
    assert by_id[2]["eligibility_reason"] == "not_approved_state"


def test_old_head_pool_approval_not_counted_when_new_commit_pushed(api: FakeAPI) -> None:
    api.add_pr(1, head_sha=OTHER_HEAD)
    api.set_reviews(1, [review(POOL, "APPROVED", HEAD, review_id=1)])
    pr = build(api)["prs"][0]
    assert pr["head_sha"] == OTHER_HEAD
    assert pr["approval_eligible"] is False
    assert pr["formal_reviews"][0]["matches_head"] is False
    assert pr["formal_reviews"][0]["eligibility_reason"] == "old_head"


def test_missing_checks_are_unknown(api: FakeAPI) -> None:
    api.add_pr(1)
    pr = build(api)["prs"][0]
    ci = pr["ci"]
    assert ci["test"] == "UNKNOWN"
    assert ci["modules"] == "UNKNOWN"
    assert ci["run_id"] is None
    assert ci["head_sha"] is None
    assert ci["url"] is None
    assert ci["status"] == "UNKNOWN"
    assert ci["conclusion"] == "UNKNOWN"
    for field in ("ci.test", "ci.modules", "ci.run_id", "ci.conclusion"):
        assert field in pr["unknown_fields"]
    assert pr["accepted"] is False


def test_check_runs_api_failure_is_unknown(api: FakeAPI) -> None:
    api.add_pr(1)
    api.fail("*/check-runs", 500)
    pr = build(api)["prs"][0]
    assert pr["ci"]["test"] == "UNKNOWN"
    assert pr["ci"]["modules"] == "UNKNOWN"
    assert "ci" in pr["unknown_fields"]
    assert pr["accepted"] is False


def test_push_run_without_modules_leaves_modules_unknown(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_checks(HEAD, [check_run("test", run_id=700, check_id=1, head_sha=HEAD)])
    pr = build(api)["prs"][0]
    assert pr["ci"]["test"] == "success"
    assert pr["ci"]["modules"] == "UNKNOWN"
    assert pr["ci"]["run_id"] == 700
    assert pr["ci"]["url"] == f"https://github.com/{REPO}/actions/runs/700"
    assert pr["ci"]["conclusion"] == "UNKNOWN"
    assert "ci.modules" in pr["unknown_fields"]
    assert "ci.conclusion" in pr["unknown_fields"]


def test_ci_prefers_run_containing_both_checks(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_checks(
        HEAD,
        [
            check_run(
                "test", run_id=700, check_id=1, head_sha=HEAD, started_at="2026-12-23T02:00:00Z"
            ),
            check_run(
                "test", run_id=800, check_id=2, head_sha=HEAD, started_at="2026-12-23T01:00:00Z"
            ),
            check_run(
                "modules",
                run_id=800,
                check_id=3,
                head_sha=HEAD,
                started_at="2026-12-23T01:00:01Z",
            ),
        ],
    )
    pr = build(api)["prs"][0]
    ci = pr["ci"]
    assert ci["test"] == "success"
    assert ci["modules"] == "success"
    assert ci["run_id"] == 800
    assert ci["run_ids"] == {"test": 800, "modules": 800}
    assert ci["head_sha"] == HEAD
    assert ci["status"] == "completed"
    assert ci["conclusion"] == "success"
    assert "ci.run_id" not in pr["unknown_fields"]


def test_ci_failure_pending_and_head_mismatch_reported(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_checks(
        HEAD,
        [
            check_run(
                "test",
                conclusion="failure",
                run_id=800,
                check_id=2,
                head_sha=HEAD,
                started_at="2026-12-23T01:00:00Z",
            ),
            check_run(
                "modules",
                run_id=800,
                check_id=3,
                head_sha=HEAD,
                started_at="2026-12-23T01:00:01Z",
            ),
        ],
    )
    ci = build(api)["prs"][0]["ci"]
    assert ci["test"] == "failure"
    assert ci["modules"] == "success"
    assert ci["status"] == "completed"
    assert ci["conclusion"] == "failure"

    api.set_checks(
        HEAD,
        [
            check_run(
                "test",
                status="in_progress",
                conclusion=None,
                run_id=801,
                check_id=4,
                head_sha=HEAD,
            ),
            check_run(
                "modules",
                status="in_progress",
                conclusion=None,
                run_id=801,
                check_id=5,
                head_sha=HEAD,
            ),
        ],
    )
    ci = build(api)["prs"][0]["ci"]
    assert ci["test"] == "pending"
    assert ci["modules"] == "pending"
    assert ci["status"] == "in_progress"
    assert ci["conclusion"] == "pending"


def test_ci_head_sha_is_reported_from_check_run(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_checks(
        HEAD,
        [
            check_run("test", run_id=900, check_id=1, head_sha=OLD_HEAD),
            check_run("modules", run_id=900, check_id=2, head_sha=OLD_HEAD),
        ],
    )
    ci = build(api)["prs"][0]["ci"]
    assert ci["test"] == "success"
    assert ci["head_sha"] == OLD_HEAD


def test_pagination_fetches_all_open_pages(api: FakeAPI) -> None:
    for number in range(1, 101):
        api.add_pr(number)
    api.add_pr(101, base_ref="feat/pr-1", base_sha=HEAD)
    snapshot = build(api, fetch_files=False)
    assert snapshot["open_pr_count"] == 101
    assert len(snapshot["prs"]) == 101
    assert [pr["number"] for pr in snapshot["prs"]] == list(range(1, 102))
    list_requests = [
        request
        for request in api.requests
        if urlsplit(request["url"]).path == f"/repos/{REPO}/pulls"
        and "state=open" in request["url"]
    ]
    assert len(list_requests) == 2
    assert "page=1" in list_requests[0]["url"]
    assert "page=2" in list_requests[1]["url"]
    last = snapshot["prs"][-1]
    assert last["number"] == 101
    assert last["stack_parent_pr"] == 1


def test_stack_parent_and_main_edges(api: FakeAPI) -> None:
    api.add_pr(1, head_ref="feat/root", head_sha=HEAD, base_ref="main", base_sha=BASE)
    api.add_pr(
        2,
        head_ref="feat/child",
        head_sha=OTHER_HEAD,
        base_ref="feat/root",
        base_sha=HEAD,
    )
    snapshot = build(api, fetch_files=False)
    pr1, pr2 = snapshot["prs"]
    assert pr1["stack_parent_pr"] is None
    assert pr2["stack_parent_pr"] == 1
    assert pr2["stack_parent_head_ref"] == "feat/root"
    assert pr2["stack_parent_head_sha"] == HEAD


def test_pr_selection_and_missing_prs(api: FakeAPI) -> None:
    api.add_pr(1, head_ref="feat/root")
    api.add_pr(2, base_ref="feat/root", base_sha=HEAD)
    api.add_pr(3)
    snapshot = build(api, prs=[2, 99], fetch_files=False)
    assert snapshot["open_pr_count"] == 3
    assert [pr["number"] for pr in snapshot["prs"]] == [2]
    assert snapshot["requested_prs"] == [2, 99]
    assert snapshot["missing_prs"] == [99]
    assert "missing_prs" in snapshot["unknown_fields"]
    assert snapshot["prs"][0]["stack_parent_pr"] == 1


def test_files_additions_and_module_labels(api: FakeAPI) -> None:
    api.add_pr(1, labels=("module:infra", "type:fix"), additions=3, deletions=1)
    api.set_files(
        1,
        [
            {"filename": "z.py", "additions": 2, "deletions": 1},
            {"filename": "a.py", "additions": 1, "deletions": 0},
        ],
    )
    pr = build(api)["prs"][0]
    assert pr["files"] == ["a.py", "z.py"]
    assert pr["file_count"] == 2
    assert pr["additions"] == 3
    assert pr["deletions"] == 1
    assert pr["module_label"] == "module:infra"
    assert pr["module_labels"] == ["module:infra"]
    assert pr["labels"] == ["module:infra", "type:fix"]

    api.add_pr(2, labels=("module:jobs", "module:gui"))
    pr2 = build(api)["prs"][1]
    assert pr2["module_label"] is None
    assert pr2["module_labels"] == ["module:gui", "module:jobs"]


def test_no_files_mode(api: FakeAPI) -> None:
    api.add_pr(1, additions=7, deletions=2)
    pr = build(api, fetch_files=False)["prs"][0]
    assert pr["files"] is None
    assert pr["files_fetched"] is False
    assert pr["file_count"] is None
    assert pr["additions"] == 7
    assert pr["deletions"] == 2
    assert "files" not in pr["unknown_fields"]


def test_commits_and_requested_reviewers(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_commits(1, [{"sha": "0" * 40}, {"sha": HEAD}])
    api.set_requested(1, ["hxw64", "chenfanaichifan"])
    pr = build(api)["prs"][0]
    assert pr["commits"]["count"] == 2
    assert pr["commits"]["head_commit_sha"] == HEAD
    assert pr["commits"]["head_matches"] is True
    assert pr["requested_reviewers"] == ["chenfanaichifan", "hxw64"]


def test_superseded_markers(api: FakeAPI) -> None:
    api.add_pr(1, title="fix: old thing")
    api.add_pr(2, title="fix: routing successor for #1")
    api.add_pr(3, labels=("module:infra", "status:superseded"))
    api.add_pr(4, title="chore: superseded widget")
    prs = {pr["number"]: pr for pr in build(api, fetch_files=False)["prs"]}
    assert prs[1]["superseded"] is True
    assert prs[1]["superseded_by"] == [2]
    assert prs[1]["superseded_markers"] == []
    assert prs[2]["superseded"] is False
    assert prs[3]["superseded"] is True
    assert prs[3]["superseded_markers"] == ["label:status:superseded"]
    assert prs[4]["superseded"] is True
    assert prs[4]["superseded_markers"] == ["title:superseded-marker"]


def test_mergeable_state_unknown_when_missing_or_unknown(api: FakeAPI) -> None:
    api.add_pr(1, mergeable_state=None)
    api.add_pr(2, mergeable_state="unknown")
    api.add_pr(3, mergeable_state="behind")
    prs = {pr["number"]: pr for pr in build(api, fetch_files=False)["prs"]}
    assert prs[1]["mergeable_state"] == "UNKNOWN"
    assert "mergeable_state" in prs[1]["unknown_fields"]
    assert prs[2]["mergeable_state"] == "UNKNOWN"
    assert "mergeable_state" in prs[2]["unknown_fields"]
    assert prs[3]["mergeable_state"] == "behind"
    assert "mergeable_state" not in prs[3]["unknown_fields"]


def test_subresource_api_errors_degrade_to_unknown(api: FakeAPI) -> None:
    api.add_pr(1, mergeable_state="blocked")
    api.set_reviews(1, [review(POOL, "APPROVED", HEAD)])
    api.fail("*/pulls/1/reviews", 500)
    api.fail("*/pulls/1/commits", 500)
    api.fail("*/pulls/1/files", 500)
    api.fail("*/pulls/1/requested_reviewers", 500)
    api.fail("*/check-runs", 500)
    pr = build(api)["prs"][0]
    assert pr["formal_reviews"] == []
    assert pr["approval_eligible"] is False
    assert pr["commits"]["count"] is None
    assert pr["files"] is None
    assert pr["requested_reviewers"] == []
    assert pr["mergeable_state"] == "blocked"
    assert pr["ci"]["test"] == "UNKNOWN"
    for field in (
        "formal_reviews",
        "commits",
        "files",
        "requested_reviewers",
        "ci",
    ):
        assert field in pr["unknown_fields"]
    assert pr["accepted"] is False


def test_pull_detail_failure_falls_back_to_list_item(api: FakeAPI) -> None:
    api.add_pr(1, title="fix: fallback (#1)", labels=("module:jobs",))
    api.fail(f"/repos/{REPO}/pulls/1", 500)
    pr = build(api, fetch_files=False)["prs"][0]
    assert pr["title"] == "fix: fallback (#1)"
    assert pr["module_label"] == "module:jobs"
    assert pr["mergeable_state"] == "UNKNOWN"
    assert "pull_detail" in pr["unknown_fields"]
    assert "mergeable_state" in pr["unknown_fields"]


def test_accepted_is_always_false_even_when_green(api: FakeAPI) -> None:
    api.add_pr(1)
    successful_checks(api)
    api.set_reviews(1, [review(POOL, "APPROVED", HEAD)])
    snapshot = build(api)
    assert_accepted_false(snapshot)
    assert snapshot["prs"][0]["approval_eligible"] is True
    assert snapshot["prs"][0]["ci"]["conclusion"] == "success"
    assert snapshot["accepted"] is False
    assert snapshot["prs"][0]["accepted"] is False


def test_only_get_requests_to_github_api(api: FakeAPI) -> None:
    api.add_pr(1)
    build(api)
    assert api.requests
    assert {request["method"] for request in api.requests} == {"GET"}
    for request in api.requests:
        assert request["url"].startswith(API_ROOT + f"/repos/{REPO}/")


def test_token_from_env_only(monkeypatch: pytest.MonkeyPatch) -> None:
    assert audit.token_from_env({}) is None
    assert audit.token_from_env({"BINARYREPAIR_GITHUB_TOKEN": "x"}) is None
    assert audit.token_from_env({"GITHUB_TOKEN": " b "}) == "b"
    assert audit.token_from_env({"GH_TOKEN": "a", "GITHUB_TOKEN": "b"}) == "a"
    assert audit.TOKEN_ENV_VARS == ("GH_TOKEN", "GITHUB_TOKEN")


def test_token_sent_in_header_and_never_leaked_to_output(
    api: FakeAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("GH_TOKEN", TOKEN)
    api.add_pr(1)
    out = tmp_path / "snapshot.json"
    code = audit.main(["--repo", REPO, "--no-files", "--out", str(out)])
    assert code == 0
    assert api.requests[0]["authorization"] == "Bearer " + TOKEN
    text = out.read_text(encoding="utf-8")
    assert TOKEN not in text
    snapshot = json.loads(text)
    assert snapshot["source"]["authenticated"] is True
    assert snapshot["schema"] == "github-pr-state-audit-v1"


def test_github_token_env_is_used_when_gh_token_absent(
    api: FakeAPI, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    monkeypatch.setenv("BINARYREPAIR_GITHUB_TOKEN", "not-used-token")
    api.add_pr(1)
    snapshot = audit.build_snapshot(REPO, fetch_files=False)
    assert snapshot["source"]["authenticated"] is True
    assert all(
        request["authorization"] == "Bearer " + TOKEN for request in api.requests
    )
    assert all("not-used-token" not in (request["authorization"] or "") for request in api.requests)


def test_error_message_redacts_token(
    api: FakeAPI, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("GH_TOKEN", TOKEN)
    api.fail(f"/repos/{REPO}/pulls", 401, f"Bad credentials for token {TOKEN}")
    code = audit.main(["--repo", REPO])
    assert code == 1
    captured = capsys.readouterr()
    assert TOKEN not in captured.err
    assert TOKEN not in captured.out
    assert "[REDACTED]" in captured.err
    payload = json.loads(captured.err)
    assert payload["error"]["kind"] == "api_error"


def test_rate_limit_aborts_without_partial_output(
    api: FakeAPI, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    api.add_pr(1)
    api.fail(f"/repos/{REPO}/pulls", 403, "API rate limit exceeded for 1.2.3.4")
    out = tmp_path / "snapshot.json"
    code = audit.main(["--repo", REPO, "--out", str(out)])
    assert code == 1
    assert not out.exists()
    captured = capsys.readouterr()
    payload = json.loads(captured.err)
    assert payload["error"]["kind"] == "rate_limited"
    assert "rate" in payload["error"]["message"].lower()


def test_rate_limit_on_subresource_aborts_instead_of_unknown(api: FakeAPI) -> None:
    api.add_pr(1)
    api.fail("*/check-runs", 403, "API rate limit exceeded")
    with pytest.raises(audit.RateLimitError):
        build(api)


def test_cli_stdout_json(api: FakeAPI, capsys: pytest.CaptureFixture[str]) -> None:
    api.add_pr(1)
    successful_checks(api)
    code = audit.main(["--repo", REPO, "--pr", "1", "--no-files"])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    payload = json.loads(captured.out)
    assert payload["schema"] == "github-pr-state-audit-v1"
    assert payload["open_pr_count"] == 1
    assert payload["prs"][0]["number"] == 1
    assert payload["accepted"] is False
    assert payload["prs"][0]["ci"]["test"] == "success"


def test_parallel_workers_match_serial_output(api: FakeAPI) -> None:
    for number in range(1, 6):
        api.add_pr(number, base_ref="main", base_sha=MAIN)
    api.set_reviews(1, [review(POOL, "APPROVED", HEAD)])
    serial = build(api, fetch_files=False, workers=1)
    parallel = build(api, fetch_files=False, workers=4)
    serial["source"]["requests"] = 0
    parallel["source"]["requests"] = 0
    assert json.dumps(serial, sort_keys=True) == json.dumps(parallel, sort_keys=True)
    assert [pr["number"] for pr in parallel["prs"]] == [1, 2, 3, 4, 5]
    assert parallel["prs"][0]["approval_eligible"] is True


def test_cli_workers_flag(api: FakeAPI, tmp_path: Path) -> None:
    for number in range(1, 4):
        api.add_pr(number)
    out = tmp_path / "snapshot.json"
    code = audit.main(
        ["--repo", REPO, "--no-files", "--workers", "3", "--out", str(out)]
    )
    assert code == 0
    snapshot = json.loads(out.read_text(encoding="utf-8"))
    assert [pr["number"] for pr in snapshot["prs"]] == [1, 2, 3]
    assert {request["method"] for request in api.requests} == {"GET"}


def test_repo_validation_rejects_bad_slug(api: FakeAPI) -> None:
    with pytest.raises(ValueError):
        audit.GitHubClient("not-a-slug")
    with pytest.raises(ValueError):
        audit.GitHubClient("owner/name/extra")
