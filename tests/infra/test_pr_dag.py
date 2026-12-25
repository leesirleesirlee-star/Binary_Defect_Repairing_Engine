"""Offline tests for scripts/audit/pr_dag.py (no live network)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from scripts.audit import github_pr_state_audit as audit
from scripts.audit import pr_dag
from tests.infra.audit_fixtures import (
    HEAD,
    MAIN,
    OLD_HEAD,
    POOL,
    REPO,
    FakeAPI,
    check_run,
    make_snapshot,
    snapshot_pr,
)

H1 = "2" * 40
H2 = "3" * 40
H3 = "4" * 40
H4 = "5" * 40
STALE = "6" * 40


def _forbidden_urlopen(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("live network call attempted in offline test")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(audit, "urlopen", _forbidden_urlopen)


def node_by_number(dag: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {node["number"]: node for node in dag["nodes"]}


def edge_tuples(dag: dict[str, Any]) -> list[tuple[str, Any, int]]:
    return [(edge["kind"], edge["from"], edge["to"]) for edge in dag["edges"]]


def test_stack_and_main_edges_sorted() -> None:
    pr1 = snapshot_pr(
        1,
        base_ref="main",
        base_sha=MAIN,
        base_ancestry="CURRENT",
        head_ref="feat/1",
        head_sha=H1,
    )
    pr2 = snapshot_pr(
        2,
        base_ref="feat/1",
        base_sha=H1,
        base_ancestry="DIVERGED",
        head_ref="feat/2",
        head_sha=H2,
        stack_parent_pr=1,
        stack_parent_head_sha=H1,
    )
    pr3 = snapshot_pr(
        3,
        base_ref="feat/2",
        base_sha=H2,
        base_ancestry="DIVERGED",
        head_ref="feat/3",
        head_sha=H3,
        stack_parent_pr=2,
        stack_parent_head_sha=H2,
    )
    dag = pr_dag.build_dag(make_snapshot([pr3, pr1, pr2]))
    assert dag["schema"] == "pr-dag-v1"
    assert dag["accepted"] is False
    assert [node["number"] for node in dag["nodes"]] == [1, 2, 3]
    assert edge_tuples(dag) == [("main", "main", 1), ("stack", 1, 2), ("stack", 2, 3)]
    main_edge, stack_edge1, stack_edge2 = dag["edges"]
    assert main_edge["matches_main"] is True
    assert main_edge["main_sha"] == MAIN
    assert main_edge["to_base_sha"] == MAIN
    assert stack_edge1["from_head_sha"] == H1
    assert stack_edge1["to_base_sha"] == H1
    assert stack_edge1["head_matches"] is True
    assert stack_edge1["parent_in_snapshot"] is True
    assert stack_edge1["broken"] is False
    assert stack_edge1["stack_status"] == "OK"
    assert stack_edge2["head_matches"] is True
    nodes = node_by_number(dag)
    assert nodes[1]["stack_parent_pr"] is None
    assert nodes[2]["stack_parent_pr"] == 1
    assert nodes[3]["stack_parent_pr"] == 2
    assert nodes[1]["base_ancestry"] == "CURRENT"
    assert nodes[2]["base_ancestry"] == "DIVERGED"
    assert nodes[1]["stack"]["status"] == "NOT_STACKED"
    assert nodes[2]["stack"]["status"] == "OK"
    for node in dag["nodes"]:
        assert node["flags"] == {
            "base_behind_main": False,
            "base_ahead_of_main": False,
            "base_diverged_from_main": node["number"] in (2, 3),
            "broken_stack": False,
            "superseded": False,
            "merged": False,
        }
        assert node["review"]["approval_eligible"] is False
    summary = dag["summary"]
    assert summary["pr_count"] == 3
    assert summary["open_count"] == 3
    assert summary["main_edge_count"] == 1
    assert summary["stack_edge_count"] == 2
    assert summary["flag_counts"] == {
        "base_behind_main": 0,
        "base_ahead_of_main": 0,
        "base_diverged_from_main": 2,
        "broken_stack": 0,
        "superseded": 0,
        "merged": 0,
    }
    assert summary["ancestry_counts"] == {
        "CURRENT": 1,
        "BEHIND": 0,
        "AHEAD": 0,
        "DIVERGED": 2,
        "UNKNOWN": 0,
    }
    assert summary["stack_status_counts"] == {
        "NOT_STACKED": 1,
        "OK": 2,
        "BROKEN": 0,
        "UNKNOWN": 0,
    }
    assert summary["approval_eligible_count"] == 0
    assert summary["ci_test_success_count"] == 3


def test_true_ancestry_states_and_no_inheritance() -> None:
    pr1 = snapshot_pr(
        1,
        base_sha=OLD_HEAD,
        base_ancestry="BEHIND",
        head_ref="feat/root",
        head_sha=H1,
    )
    pr2 = snapshot_pr(
        2,
        base_ref="feat/root",
        base_sha=H1,
        base_ancestry="DIVERGED",
        head_ref="feat/child",
        head_sha=H2,
        stack_parent_pr=1,
        stack_parent_head_sha=H1,
    )
    pr3 = snapshot_pr(
        3, base_sha=MAIN, base_ancestry="CURRENT", head_ref="feat/pr-3", head_sha=H3
    )
    pr4 = snapshot_pr(
        4,
        base_ref="feat/pr-3",
        base_sha=H3,
        base_ancestry="AHEAD",
        head_ref="feat/pr-4",
        head_sha=H4,
        stack_parent_pr=3,
        stack_parent_head_sha=H3,
    )
    pr5 = snapshot_pr(5, base_sha=None, base_ancestry="UNKNOWN")
    dag = pr_dag.build_dag(make_snapshot([pr1, pr2, pr3, pr4, pr5]))
    nodes = node_by_number(dag)
    # True ancestry is reported per PR; stacked children do not inherit the
    # root's BEHIND state (that is checked separately via the stack edge).
    assert nodes[1]["base_ancestry"] == "BEHIND"
    assert nodes[1]["flags"]["base_behind_main"] is True
    assert nodes[2]["base_ancestry"] == "DIVERGED"
    assert nodes[2]["flags"]["base_behind_main"] is False
    assert nodes[2]["flags"]["base_diverged_from_main"] is True
    assert nodes[3]["base_ancestry"] == "CURRENT"
    assert nodes[4]["base_ancestry"] == "AHEAD"
    assert nodes[4]["flags"]["base_ahead_of_main"] is True
    assert nodes[5]["base_ancestry"] == "UNKNOWN"
    assert nodes[5]["flags"]["base_behind_main"] is False
    assert "base_ancestry" in nodes[5]["unknown_fields"]
    edges = {(edge["kind"], edge["from"], edge["to"]): edge for edge in dag["edges"]}
    assert edges[("main", "main", 1)]["matches_main"] is False
    assert edges[("main", "main", 1)]["ancestry"] == "BEHIND"
    assert edges[("main", "main", 3)]["matches_main"] is True
    assert edges[("main", "main", 3)]["ancestry"] == "CURRENT"
    assert edges[("main", "main", 5)]["matches_main"] is None
    assert edges[("main", "main", 5)]["ancestry"] == "UNKNOWN"
    assert edges[("main", "main", 5)]["to_base_sha"] is None
    assert edges[("stack", 1, 2)]["stack_status"] == "OK"
    assert edges[("stack", 3, 4)]["stack_status"] == "OK"
    summary = dag["summary"]
    assert summary["ancestry_counts"] == {
        "CURRENT": 1,
        "BEHIND": 1,
        "AHEAD": 1,
        "DIVERGED": 1,
        "UNKNOWN": 1,
    }
    assert summary["flag_counts"]["base_behind_main"] == 1
    assert summary["flag_counts"]["base_ahead_of_main"] == 1
    assert summary["flag_counts"]["base_diverged_from_main"] == 1


def test_broken_stack_dangling_and_mismatched_parent() -> None:
    dangling = snapshot_pr(
        1,
        base_ref="feat/missing",
        base_sha=STALE,
        base_ancestry="DIVERGED",
        head_ref="feat/1",
        head_sha=H1,
    )
    mismatched = snapshot_pr(
        2,
        base_ref="feat/1",
        base_sha=STALE,
        base_ancestry="DIVERGED",
        head_ref="feat/2",
        head_sha=H2,
        stack_parent_pr=1,
        stack_parent_head_sha=H1,
    )
    matched = snapshot_pr(
        3,
        base_ref="feat/2",
        base_sha=H2,
        base_ancestry="DIVERGED",
        head_ref="feat/3",
        head_sha=H3,
        stack_parent_pr=2,
        stack_parent_head_sha=H2,
    )
    dag = pr_dag.build_dag(make_snapshot([dangling, mismatched, matched]))
    nodes = node_by_number(dag)
    assert nodes[1]["stack_parent_pr"] is None
    assert nodes[1]["stack"]["status"] == "BROKEN"
    assert nodes[1]["stack"]["reason"] == "dangling_base_ref"
    assert nodes[1]["flags"]["broken_stack"] is True
    assert nodes[2]["stack_parent_pr"] == 1
    assert nodes[2]["stack"]["status"] == "BROKEN"
    assert nodes[2]["stack"]["reason"] == "child_base_sha_not_parent_head_sha"
    assert nodes[2]["flags"]["broken_stack"] is True
    assert nodes[3]["stack_parent_pr"] == 2
    assert nodes[3]["stack"]["status"] == "OK"
    assert nodes[3]["flags"]["broken_stack"] is False
    # The dangling base has no stack edge; mismatched and matched have edges.
    assert edge_tuples(dag) == [("stack", 1, 2), ("stack", 2, 3)]
    edges = {(edge["from"], edge["to"]): edge for edge in dag["edges"]}
    assert edges[(1, 2)]["head_matches"] is False
    assert edges[(1, 2)]["broken"] is True
    assert edges[(1, 2)]["stack_status"] == "BROKEN"
    assert edges[(2, 3)]["head_matches"] is True
    assert edges[(2, 3)]["broken"] is False
    assert nodes[1]["flags"]["base_behind_main"] is False
    assert "base_ancestry" not in nodes[1]["unknown_fields"]
    assert dag["summary"]["flag_counts"]["broken_stack"] == 2
    assert dag["summary"]["stack_status_counts"]["BROKEN"] == 2


def test_broken_stack_with_parent_outside_snapshot() -> None:
    parent_sha = "9" * 40
    mismatch = snapshot_pr(
        5,
        base_ref="feat/root",
        base_sha=STALE,
        base_ancestry="DIVERGED",
        stack_parent_pr=9,
        stack_parent_head_sha=parent_sha,
        head_sha=H4,
    )
    matching = snapshot_pr(
        6,
        base_ref="feat/root",
        base_sha=parent_sha,
        base_ancestry="DIVERGED",
        stack_parent_pr=9,
        stack_parent_head_sha=parent_sha,
        head_sha=H4,
    )
    dag = pr_dag.build_dag(make_snapshot([mismatch, matching]))
    nodes = node_by_number(dag)
    assert nodes[5]["stack_parent_pr"] == 9
    assert nodes[5]["flags"]["broken_stack"] is True
    assert nodes[6]["stack_parent_pr"] == 9
    assert nodes[6]["flags"]["broken_stack"] is False
    edges = {(edge["from"], edge["to"]): edge for edge in dag["edges"]}
    assert edges[(9, 5)]["parent_in_snapshot"] is False
    assert edges[(9, 5)]["from_head_sha"] == parent_sha
    assert edges[(9, 5)]["head_matches"] is False
    assert edges[(9, 5)]["broken"] is True
    assert edges[(9, 6)]["head_matches"] is True
    assert edges[(9, 6)]["broken"] is False
    assert nodes[5]["base_ancestry"] == "DIVERGED"
    assert "base_ancestry" not in nodes[5]["unknown_fields"]
    assert "base_ancestry" not in nodes[6]["unknown_fields"]


def test_superseded_and_merged_flags() -> None:
    pr1 = snapshot_pr(1, title="fix: routing successor for #2")
    pr2 = snapshot_pr(2, title="fix: old thing (#99)")
    pr3 = snapshot_pr(3, title="fix: old", labels=("module:infra", "status:superseded"))
    pr4 = snapshot_pr(4, title="chore: superseded widget")
    pr5 = snapshot_pr(5, title="fix: merged (#5)", state="merged")
    pr6 = snapshot_pr(
        6,
        title="fix: merged via merged_at (#6)",
        state="closed",
        merged_at="2026-12-23T00:00:00Z",
    )
    pr7 = snapshot_pr(7, title="fix: open (#7)")
    dag = pr_dag.build_dag(make_snapshot([pr1, pr2, pr3, pr4, pr5, pr6, pr7]))
    nodes = node_by_number(dag)
    assert nodes[1]["flags"]["superseded"] is False
    assert nodes[2]["flags"]["superseded"] is True
    assert nodes[3]["flags"]["superseded"] is True
    assert nodes[4]["flags"]["superseded"] is True
    assert nodes[5]["flags"]["superseded"] is False
    assert nodes[5]["flags"]["merged"] is True
    assert nodes[6]["flags"]["merged"] is True
    assert nodes[7]["flags"]["merged"] is False
    assert dag["summary"]["flag_counts"]["superseded"] == 3
    assert dag["summary"]["flag_counts"]["merged"] == 2
    assert dag["summary"]["merged_count"] == 2
    assert dag["summary"]["open_count"] == 5


def test_superseded_uses_precomputed_snapshot_marker() -> None:
    pr = snapshot_pr(
        8, title="fix: no marker", superseded=True, superseded_by=[9], superseded_markers=[]
    )
    dag = pr_dag.build_dag(make_snapshot([pr]))
    assert node_by_number(dag)[8]["flags"]["superseded"] is True


def test_approval_counts_only_formal_approved_reviews() -> None:
    commented = snapshot_pr(
        1,
        title="fix: comment only (#1)",
        approval_eligible=True,
        formal_reviews=[
            {
                "reviewer": POOL,
                "state": "COMMENTED",
                "commit_id": HEAD,
                "matches_head": True,
                "approval_eligible": False,
            }
        ],
    )
    approved = snapshot_pr(
        2,
        title="fix: approved (#2)",
        approval_eligible=True,
        formal_reviews=[
            {
                "reviewer": POOL,
                "state": "APPROVED",
                "commit_id": HEAD,
                "matches_head": True,
                "approval_eligible": True,
            }
        ],
    )
    old_head = snapshot_pr(
        3,
        title="fix: old head (#3)",
        approval_eligible=True,
        formal_reviews=[
            {
                "reviewer": POOL,
                "state": "APPROVED",
                "commit_id": OLD_HEAD,
                "matches_head": False,
                "approval_eligible": False,
            }
        ],
    )
    fallback = snapshot_pr(4, title="fix: fallback (#4)", approval_eligible=True)
    del fallback["formal_reviews"]
    dag = pr_dag.build_dag(make_snapshot([commented, approved, old_head, fallback]))
    nodes = node_by_number(dag)
    assert nodes[1]["review"]["approval_eligible"] is False
    assert nodes[1]["review"]["formal_review_count"] == 1
    assert nodes[2]["review"]["approval_eligible"] is True
    assert nodes[2]["review"]["eligible_reviewers"] == [POOL]
    assert nodes[3]["review"]["approval_eligible"] is False
    assert nodes[4]["review"]["approval_eligible"] is True
    assert dag["summary"]["approval_eligible_count"] == 2


def test_missing_ci_is_unknown() -> None:
    missing = snapshot_pr(1, title="fix: no ci (#1)", ci=None)
    partial = snapshot_pr(
        2,
        title="fix: partial ci (#2)",
        ci={
            "test": "success",
            "modules": "UNKNOWN",
            "run_id": None,
            "head_sha": HEAD,
            "url": None,
            "status": "UNKNOWN",
            "conclusion": "UNKNOWN",
        },
    )
    dag = pr_dag.build_dag(make_snapshot([missing, partial]))
    nodes = node_by_number(dag)
    ci1 = nodes[1]["ci"]
    assert ci1["test"] == "UNKNOWN"
    assert ci1["modules"] == "UNKNOWN"
    assert ci1["run_id"] is None
    assert ci1["url"] is None
    assert "ci" in nodes[1]["unknown_fields"]
    assert "ci.test" in nodes[1]["unknown_fields"]
    assert "ci.modules" in nodes[1]["unknown_fields"]
    assert nodes[2]["ci"]["test"] == "success"
    assert nodes[2]["ci"]["modules"] == "UNKNOWN"
    assert "ci.run_id" in nodes[2]["unknown_fields"]
    assert dag["summary"]["ci_incomplete_count"] == 2
    assert dag["summary"]["ci_test_success_count"] == 1


def test_dag_output_is_deterministic() -> None:
    prs = [
        snapshot_pr(
            3,
            title="fix: three (#3)",
            base_ref="feat/pr-2",
            base_sha=H2,
            base_ancestry="DIVERGED",
            head_ref="feat/pr-3",
            head_sha=H3,
            stack_parent_pr=2,
            stack_parent_head_sha=H2,
        ),
        snapshot_pr(
            1,
            title="fix: one (#1)",
            base_sha=STALE,
            base_ancestry="BEHIND",
            head_ref="feat/pr-1",
            head_sha=H1,
        ),
        snapshot_pr(
            2,
            title="fix: two (#2)",
            base_ref="feat/pr-1",
            base_sha=H1,
            base_ancestry="DIVERGED",
            head_ref="feat/pr-2",
            head_sha=H2,
            stack_parent_pr=1,
            stack_parent_head_sha=H1,
        ),
    ]
    snapshot_a = make_snapshot(prs)
    snapshot_b = make_snapshot([prs[2], prs[0], prs[1]])
    dag_a = pr_dag.build_dag(snapshot_a, source="snap.json", snapshot_sha256="0" * 64)
    dag_b = pr_dag.build_dag(snapshot_b, source="snap.json", snapshot_sha256="0" * 64)
    assert pr_dag.render_json(dag_a) == pr_dag.render_json(dag_b)
    assert pr_dag.render_markdown(dag_a) == pr_dag.render_markdown(dag_b)
    markdown = pr_dag.render_markdown(dag_a)
    assert markdown.startswith("# PR DAG (pr-dag-v1)\n")
    assert "## Nodes (sorted by PR number)" in markdown
    assert "## Edges (sorted)" in markdown
    row1 = "| 1 | module:infra"
    row2 = "| 2 | module:infra"
    row3 = "| 3 | module:infra"
    assert row1 in markdown
    assert markdown.index(row1) < markdown.index(row2) < markdown.index(row3)
    assert "stack | 1 | 2 | yes" in markdown
    assert "base_behind_main" in markdown


def test_cli_snapshot_writes_json_and_markdown(tmp_path: Path) -> None:
    snapshot = make_snapshot(
        [
            snapshot_pr(1, title="fix: one (#1)", head_sha=H1, head_ref="feat/1"),
            snapshot_pr(
                2,
                title="fix: two (#2)",
                base_ref="feat/1",
                base_sha=STALE,
                head_sha=H2,
                head_ref="feat/2",
                mergeable_state="blocked",
            ),
        ]
    )
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
    out = tmp_path / "dag.json"
    md = tmp_path / "dag.md"
    code = pr_dag.main(["--snapshot", str(snapshot_path), "--out", str(out), "--md", str(md)])
    assert code == 0
    expected_sha = hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
    dag = json.loads(out.read_text(encoding="utf-8"))
    assert dag["schema"] == "pr-dag-v1"
    assert dag["source"] == {"kind": "snapshot", "path": str(snapshot_path), "sha256": expected_sha}
    assert dag["generated_at"] == "2026-12-23T00:00:00Z"
    assert dag["accepted"] is False
    assert [node["number"] for node in dag["nodes"]] == [1, 2]
    assert node_by_number(dag)[2]["flags"]["broken_stack"] is True
    markdown = md.read_text(encoding="utf-8")
    assert "# PR DAG (pr-dag-v1)" in markdown
    assert str(expected_sha) in markdown
    assert "broken_stack" in markdown
    first_json = out.read_bytes()
    first_md = md.read_bytes()
    assert pr_dag.main(["--snapshot", str(snapshot_path), "--out", str(out), "--md", str(md)]) == 0
    assert out.read_bytes() == first_json
    assert md.read_bytes() == first_md


def test_cli_live_uses_fake_http(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeAPI()
    fake.add_pr(1, title="fix: live (#1)")
    fake.set_checks(
        HEAD,
        [
            check_run("test", run_id=900, check_id=1, head_sha=HEAD),
            check_run("modules", run_id=900, check_id=2, head_sha=HEAD),
        ],
    )
    fake.set_reviews(1, [])
    monkeypatch.setattr(audit, "urlopen", fake)
    out = tmp_path / "dag.json"
    md = tmp_path / "dag.md"
    code = pr_dag.main(
        [
            "--live",
            "--repo",
            REPO,
            "--pr",
            "1",
            "--no-files",
            "--out",
            str(out),
            "--md",
            str(md),
        ]
    )
    assert code == 0
    dag = json.loads(out.read_text(encoding="utf-8"))
    assert dag["source"]["kind"] == "live"
    assert dag["repo"] == REPO
    node = dag["nodes"][0]
    assert node["number"] == 1
    assert node["ci"]["test"] == "success"
    assert node["ci"]["modules"] == "success"
    assert node["review"]["approval_eligible"] is False
    assert node["flags"]["base_behind_main"] is False
    assert {request["method"] for request in fake.requests} == {"GET"}
    assert "wrote" in capsys.readouterr().err


def test_cli_live_rate_limit_error_is_sanitized(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeAPI()
    fake.fail(f"/repos/{REPO}/pulls", 403, "API rate limit exceeded")
    monkeypatch.setattr(audit, "urlopen", fake)
    out = tmp_path / "dag.json"
    code = pr_dag.main(["--live", "--repo", REPO, "--out", str(out)])
    assert code == 1
    assert not out.exists()
    payload = json.loads(capsys.readouterr().err)
    assert payload["error"]["kind"] == "rate_limited"


def test_cli_usage_errors_and_bad_snapshot(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert pr_dag.main([]) == 2
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps({"schema": "wrong"}), encoding="utf-8")
    assert pr_dag.main(["--snapshot", str(snapshot_path)]) == 1
    assert pr_dag.main(["--snapshot", str(tmp_path / "missing.json")]) == 1
    assert pr_dag.main(["--snapshot", str(snapshot_path), "--live"]) == 1
    # Two live baselines is a usage error.
    assert (
        pr_dag.main(
            [
                "--live",
                "--snapshot",
                str(snapshot_path),
                "--freshness-from",
                str(snapshot_path),
            ]
        )
        == 2
    )
    payload = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert payload["error"]["kind"] == "usage"
