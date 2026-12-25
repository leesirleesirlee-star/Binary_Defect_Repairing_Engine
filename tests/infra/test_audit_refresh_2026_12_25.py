"""Offline tests for the 2026-12-25 audit refresh extensions (#465).

Covers open issues, priority/label counts, merged/closed-unmerged classification,
current-head vs old-head/comment review summaries, skipped-vs-success CI, and
API-failure UNKNOWN/INCOMPLETE behavior. No live network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scripts.audit import github_pr_state_audit as audit
from scripts.audit import pr_dag
from scripts.audit import repo_hygiene_auditor as hygiene
from tests.infra.audit_fixtures import (
    HEAD,
    OLD_HEAD,
    OTHER_HEAD,
    OUTSIDER,
    POOL,
    REPO,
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
    kwargs.setdefault("generated_at", "2026-12-25T00:00:00Z")
    return audit.build_snapshot(REPO, client=client, **kwargs)


def _assert_accepted_false(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "accepted":
                assert item is False
            _assert_accepted_false(item)
    elif isinstance(value, list):
        for item in value:
            _assert_accepted_false(item)


def test_priority_label_counts_and_unlabeled(api: FakeAPI) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"))
    api.add_pr(2, labels=("module:infra", "priority:P1"))
    api.add_pr(3, labels=("module:infra", "priority:P2"))
    api.add_pr(4, labels=("module:infra",))
    snapshot = build(api)
    assert snapshot["priority_counts"] == {"P0": 1, "P1": 1, "P2": 1, "unlabeled": 1}
    assert snapshot["label_counts"] == {
        "module:infra": 4,
        "priority:P0": 1,
        "priority:P1": 1,
        "priority:P2": 1,
    }
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}
    assert by_number[1]["priority"] == "P0"
    assert by_number[2]["priority"] == "P1"
    assert by_number[3]["priority"] == "P2"
    assert by_number[4]["priority"] is None
    assert snapshot["open_pr_count"] == 4
    assert snapshot["snapshot_is_complete"] is True
    _assert_accepted_false(snapshot)


def test_open_issues_are_audited_and_prs_are_filtered(api: FakeAPI) -> None:
    api.add_pr(1)
    api.add_issue(
        10,
        title="P0-09 tracking issue",
        author="leesirleesirlee-star",
        labels=("priority:P0", "module:contract", "type:design"),
        body="issue body must not leak",
    )
    api.add_issue(11, labels=("priority:P2",), body="issue body must not leak")
    api.add_issue(12, labels=(), body="issue body must not leak")
    # The GitHub issues endpoint also returns PRs; they must not be counted as issues.
    api.issues.append(
        {
            "number": 1,
            "title": "PR 1",
            "state": "open",
            "user": {"login": "huajinyao"},
            "labels": [],
            "body": "pr body must not leak",
            "pull_request": {"url": "https://api.github.com/repos/o/r/pulls/1"},
        }
    )
    snapshot = build(api)
    assert snapshot["open_pr_count"] == 1
    assert snapshot["open_issue_count"] == 3
    assert snapshot["issue_count"] == 3
    assert [issue["number"] for issue in snapshot["issues"]] == [10, 11, 12]
    assert snapshot["issue_priority_counts"] == {"P0": 1, "P1": 0, "P2": 1, "unlabeled": 1}
    assert snapshot["issue_label_counts"] == {
        "module:contract": 1,
        "priority:P0": 1,
        "priority:P2": 1,
        "type:design": 1,
    }
    first = snapshot["issues"][0]
    assert first["author"] == "leesirleesirlee-star"
    assert first["priority"] == "P0"
    assert first["module_labels"] == ["module:contract"]
    assert first["type_labels"] == ["type:design"]
    assert first["accepted"] is False
    assert "body" not in first
    dumped = json.dumps(snapshot)
    assert "issue body must not leak" not in dumped
    assert "pr body must not leak" not in dumped
    assert snapshot["snapshot_is_complete"] is True
    _assert_accepted_false(snapshot)


def test_merged_and_closed_unmerged_classification_and_tracked(api: FakeAPI) -> None:
    api.add_pr(1, labels=("priority:P0",))
    api.add_pr(
        2,
        state="merged",
        labels=("priority:P0",),
        merged=True,
        merged_at="2026-12-24T14:17:47Z",
        merge_commit_sha="c" * 40,
    )
    api.add_pr(
        3,
        state="closed",
        labels=("priority:P1",),
        merged=False,
        closed_at="2026-12-20T00:00:00Z",
    )
    snapshot = build(api, tracked_prs=[1, 2, 3, 4])
    classification = snapshot["pr_classification"]
    assert classification["open"] == 1
    assert classification["merged"] == 1
    assert classification["closed_unmerged"] == 1
    assert classification["closed_total"] == 2
    assert classification["total"] == 3
    tracked = classification["tracked"]
    assert tracked["1"]["classification"] == "open"
    assert tracked["2"]["classification"] == "merged"
    assert tracked["2"]["merged_at"] == "2026-12-24T14:17:47Z"
    assert tracked["2"]["merge_commit_sha"] == "c" * 40
    assert tracked["2"]["head_sha"] == HEAD
    assert tracked["3"]["classification"] == "closed_unmerged"
    assert tracked["3"]["merged_at"] is None
    assert tracked["4"]["classification"] == "missing"
    assert snapshot["missing_prs"] == []
    assert snapshot["tracked_prs"] == [1, 2, 3, 4]
    assert [record["number"] for record in classification["merged_prs"]] == [2]
    assert [record["number"] for record in classification["closed_unmerged_prs"]] == [3]
    assert snapshot["closed_pr_count"] == 2
    assert snapshot["merged_pr_count"] == 1
    assert snapshot["closed_unmerged_pr_count"] == 1
    assert [pr["number"] for pr in snapshot["prs"]] == [1]
    assert snapshot["snapshot_is_complete"] is True
    _assert_accepted_false(snapshot)

    # Requested subset: closed/merged requests are classified, not audited as open
    # and not treated as missing; a requested PR absent from both lists is missing.
    requested = build(api, prs=[1, 2, 3, 4])
    assert requested["requested_open_prs"] == [1]
    assert requested["requested_merged_prs"] == [2]
    assert requested["requested_closed_unmerged_prs"] == [3]
    assert requested["missing_prs"] == [4]
    assert [pr["number"] for pr in requested["prs"]] == [1]
    assert requested["snapshot_is_complete"] is False
    assert "missing_prs" in requested["unknown_fields"]


def test_review_summary_current_head_old_head_and_comment(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_reviews(
        1,
        [
            review(POOL, "APPROVED", HEAD, review_id=1),
            review(OUTSIDER, "COMMENTED", HEAD, review_id=2, body="comment only"),
        ],
    )
    api.add_pr(2)
    api.set_reviews(
        2,
        [
            review(POOL, "APPROVED", OLD_HEAD, review_id=3),
            review(POOL, "COMMENTED", HEAD, review_id=4, body="comment only"),
        ],
    )
    api.add_pr(3)
    api.set_reviews(
        3,
        [review(POOL, "COMMENTED", HEAD, review_id=5, body="LGTM APPROVED by comment")],
    )
    snapshot = build(api)
    by_number = {pr["number"]: pr for pr in snapshot["prs"]}

    first = by_number[1]
    assert first["approval_eligible"] is True
    assert first["review_summary"]["formal_review_count"] == 1
    assert first["review_summary"]["comment_count"] == 1
    assert first["review_summary"]["current_head_approvals"] == [POOL]
    assert first["review_summary"]["current_head_pool_approvals"] == [POOL]
    assert first["review_summary"]["old_head_approvals"] == []
    assert first["review_summary"]["comment_reviewers"] == [OUTSIDER]

    second = by_number[2]
    assert second["approval_eligible"] is False
    assert second["review_summary"]["formal_review_count"] == 1
    assert second["review_summary"]["current_head_approvals"] == []
    assert second["review_summary"]["old_head_approvals"] == [POOL]
    assert second["review_summary"]["old_head_pool_approvals"] == [POOL]
    assert second["review_summary"]["comment_count"] == 1

    third = by_number[3]
    assert third["approval_eligible"] is False
    assert third["review_summary"]["formal_review_count"] == 0
    assert third["review_summary"]["current_head_approvals"] == []
    assert third["review_summary"]["comment_count"] == 1
    assert third["review_summary"]["comment_reviewers"] == [POOL]
    assert "LGTM APPROVED" not in json.dumps(snapshot)

    aggregate = snapshot["review_summary"]
    assert aggregate["formal_review_records"] == 2
    assert aggregate["comment_review_records"] == 3
    assert aggregate["prs_with_formal_reviews"] == [1, 2]
    assert aggregate["prs_with_comment_reviews"] == [1, 2, 3]
    assert aggregate["current_head_pool_approval_prs"] == [1]
    assert aggregate["old_head_approval_prs"] == [2]
    assert aggregate["comment_review_prs"] == [1, 2, 3]
    _assert_accepted_false(snapshot)


def test_skipped_ci_is_not_success(api: FakeAPI) -> None:
    api.add_pr(1)
    api.set_checks(
        HEAD,
        [
            check_run("test", conclusion="skipped", run_id=910, check_id=1),
            check_run("modules", conclusion="success", run_id=910, check_id=2),
        ],
    )
    snapshot = build(api)
    pr = snapshot["prs"][0]
    assert pr["ci"]["test"] == "skipped"
    assert pr["ci"]["skipped"] == ["test"]
    assert pr["ci"]["modules"] == "success"
    assert pr["ci"]["conclusion"] == "neutral"
    assert pr["ci"]["conclusion"] != "success"

    report = hygiene.audit_hygiene(snapshot)
    ci_issues = [
        issue
        for issue in report["issues"]
        if issue["check"] == "ci_not_success" and issue["pr"] == 1
    ]
    assert ci_issues, "skipped check must be reported as not successful"
    assert "test=skipped" in ci_issues[0]["message"]
    assert ci_issues[0]["severity"] == "high"
    assert ci_issues[0]["security_defect"] is False

    dag = pr_dag.build_dag(snapshot)
    assert dag["summary"]["ci_test_success_count"] == 0
    assert dag["summary"]["ci_modules_success_count"] == 1
    assert dag["nodes"][0]["ci"]["test"] == "skipped"
    _assert_accepted_false(snapshot)
    _assert_accepted_false(dag)
    _assert_accepted_false(report)


def test_open_issue_list_failure_is_unknown_incomplete(api: FakeAPI) -> None:
    api.add_pr(1)
    api.fail(f"/repos/{REPO}/issues", 500)
    snapshot = build(api)
    assert snapshot["open_issue_count"] == "UNKNOWN"
    assert snapshot["issue_count"] == "UNKNOWN"
    assert snapshot["issues"] == []
    assert snapshot["issue_priority_counts"] == "UNKNOWN"
    assert "open_issues" in snapshot["unknown_fields"]
    assert snapshot["snapshot_is_complete"] is False
    assert snapshot["open_pr_count"] == 1
    assert snapshot["pr_count"] == 1
    assert snapshot["prs"][0]["number"] == 1
    assert snapshot["accepted"] is False
    _assert_accepted_false(snapshot)


def test_closed_pr_list_failure_is_unknown_incomplete(api: FakeAPI) -> None:
    api.add_pr(1)
    api.fail(f"/repos/{REPO}/pulls", 500)
    snapshot = build(api)
    assert snapshot["open_pr_count"] == "UNKNOWN"
    assert snapshot["closed_pr_count"] == "UNKNOWN"
    assert snapshot["merged_pr_count"] == "UNKNOWN"
    assert snapshot["closed_unmerged_pr_count"] == "UNKNOWN"
    assert snapshot["prs"] == []
    assert snapshot["pr_classification"]["open"] == "UNKNOWN"
    assert snapshot["pr_classification"]["merged"] == "UNKNOWN"
    assert "open_prs" in snapshot["unknown_fields"]
    assert "closed_prs" in snapshot["unknown_fields"]
    assert snapshot["snapshot_is_complete"] is False
    assert snapshot["accepted"] is False
    _assert_accepted_false(snapshot)


def test_tracked_pr_classification_unknown_on_api_failure(api: FakeAPI) -> None:
    api.add_pr(1)
    api.fail(f"/repos/{REPO}/pulls", 500)
    snapshot = build(api, tracked_prs=[1, 2])
    tracked = snapshot["pr_classification"]["tracked"]
    assert tracked["1"]["classification"] == "UNKNOWN"
    assert tracked["2"]["classification"] == "UNKNOWN"
    assert snapshot["missing_prs"] == []
    assert snapshot["snapshot_is_complete"] is False


def test_dag_and_hygiene_propagate_refresh_summary(api: FakeAPI) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"))
    api.add_pr(2, labels=("module:infra", "priority:P2"))
    api.add_pr(
        3,
        state="merged",
        labels=("module:infra", "priority:P1"),
        merged=True,
        merge_commit_sha="c" * 40,
    )
    api.add_pr(4, state="closed", labels=("module:infra",), merged=False)
    api.add_issue(10, labels=("priority:P1", "module:infra"), title="open issue")
    snapshot = build(api, tracked_prs=[1, 2, 3, 4, 5])
    dag = pr_dag.build_dag(snapshot)
    assert dag["open_issue_count"] == 1
    assert dag["issue_count"] == 1
    assert dag["priority_counts"] == {"P0": 1, "P1": 0, "P2": 1, "unlabeled": 0}
    assert dag["pr_classification"]["merged"] == 1
    assert dag["pr_classification"]["closed_unmerged"] == 1
    assert dag["summary"]["classification_counts"]["open"] == 2
    assert dag["summary"]["classification_counts"]["merged"] == 1
    assert dag["summary"]["classification_counts"]["closed_unmerged"] == 1
    assert dag["summary"]["open_issue_count"] == 1
    assert dag["review_summary"] == snapshot["review_summary"]
    markdown = pr_dag.render_markdown(dag)
    assert "classification open / merged / closed_unmerged" in markdown
    assert "PR priorities P0 / P1 / P2 / unlabeled" in markdown

    report = hygiene.audit_hygiene(snapshot)
    assert report["snapshot"]["open_issue_count"] == 1
    assert report["snapshot"]["issue_count"] == 1
    assert report["snapshot"]["closed_pr_count"] == 2
    assert report["snapshot"]["merged_pr_count"] == 1
    assert report["snapshot"]["closed_unmerged_pr_count"] == 1
    assert report["snapshot"]["priority_counts"] == {"P0": 1, "P1": 0, "P2": 1, "unlabeled": 0}
    state = report["pr_state_summary"]
    assert state["open_pr_count"] == 2
    assert state["open_issue_count"] == 1
    assert state["pr_classification"]["open"] == 2
    assert state["pr_classification"]["merged"] == 1
    assert state["pr_classification"]["closed_unmerged"] == 1
    assert state["pr_classification"]["tracked"]["5"]["classification"] == "missing"
    assert state["review_summary"] == snapshot["review_summary"]
    assert report["summary"]["open_issue_count"] == 1
    assert report["summary"]["pr_classification"]["merged"] == 1
    assert report["accepted"] is False
    _assert_accepted_false(dag)
    _assert_accepted_false(report)


def test_tracked_open_pr_uses_audited_detail_head_over_list_metadata(api: FakeAPI) -> None:
    api.add_pr(1, head_sha=HEAD)
    # Simulate a push during collection: open-list head remains HEAD, pull detail
    # (and exact-head CI) moved to OTHER_HEAD.
    api.details[1]["head"]["sha"] = OTHER_HEAD
    api.set_checks(
        OTHER_HEAD,
        [
            check_run("test", run_id=920, check_id=1, head_sha=OTHER_HEAD),
            check_run("modules", run_id=920, check_id=2, head_sha=OTHER_HEAD),
        ],
    )
    snapshot = build(api, tracked_prs=[1])
    assert snapshot["prs"][0]["head_sha"] == OTHER_HEAD
    tracked = snapshot["pr_classification"]["tracked"]["1"]
    assert tracked["classification"] == "open"
    assert tracked["head_sha"] == OTHER_HEAD
    assert snapshot["prs"][0]["ci"]["head_sha"] == OTHER_HEAD
    assert snapshot["snapshot_is_complete"] is True


def test_cli_tracked_pr_and_issue_fetch(
    api: FakeAPI, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    api.add_pr(1, labels=("module:infra", "priority:P0"))
    api.add_pr(2, state="merged", labels=("priority:P0",), merged=True)
    api.add_issue(10, labels=("priority:P1",))
    monkeypatch.setattr(audit, "urlopen", api)
    out = tmp_path / "snapshot.json"
    code = audit.main(
        [
            "--repo",
            REPO,
            "--no-files",
            "--no-governance",
            "--tracked-pr",
            "1,2,3",
            "--out",
            str(out),
        ]
    )
    assert code == 0
    snapshot = json.loads(out.read_text(encoding="utf-8"))
    assert snapshot["tracked_prs"] == [1, 2, 3]
    assert snapshot["tracked_prs"] != snapshot["requested_prs"]
    assert snapshot["requested_prs"] == []
    tracked = snapshot["pr_classification"]["tracked"]
    assert tracked["1"]["classification"] == "open"
    assert tracked["2"]["classification"] == "merged"
    assert tracked["3"]["classification"] == "missing"
    assert snapshot["open_pr_count"] == 1
    assert snapshot["open_issue_count"] == 1
    assert snapshot["priority_counts"] == {"P0": 1, "P1": 0, "P2": 0, "unlabeled": 0}
    assert snapshot["missing_prs"] == []
    assert snapshot["snapshot_is_complete"] is True
    assert snapshot["accepted"] is False
