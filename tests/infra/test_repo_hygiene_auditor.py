"""Offline tests for scripts/audit/repo_hygiene_auditor.py (no live network)."""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from scripts.audit import github_pr_state_audit as audit
from scripts.audit import pr_dag
from scripts.audit import repo_hygiene_auditor as hygiene
from tests.infra.audit_fixtures import (
    HEAD,
    M2,
    MAIN,
    OLD_HEAD,
    POOL,
    REPO,
    make_snapshot,
    snapshot_pr,
)

STALE = "6" * 40
UNKNOWN_HEAD = "UNKNOWN"


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def formal_review(
    reviewer: str,
    state: str,
    commit_id: str | None,
    *,
    approval_eligible: bool = False,
    in_pool: bool = True,
    reason: str | None = None,
) -> dict[str, Any]:
    if reason is None:
        if approval_eligible:
            reason = "eligible"
        elif state != "APPROVED":
            reason = "not_approved_state"
        elif commit_id is None:
            reason = "missing_commit_id"
        elif commit_id != HEAD:
            reason = "old_head"
        elif not in_pool:
            reason = "outside_approval_pool"
        else:
            reason = "overridden_by_later_review"
    return {
        "id": 1,
        "reviewer": reviewer,
        "state": state,
        "commit_id": commit_id,
        "matches_head": bool(commit_id) and commit_id == HEAD,
        "reviewer_in_approval_pool": in_pool,
        "approval_eligible": approval_eligible,
        "eligibility_reason": reason,
        "submitted_at": "2026-12-23T00:00:00Z",
    }


def checks_for(report: dict[str, Any], pr: int) -> list[str]:
    return sorted(issue["check"] for issue in report["issues"] if issue["pr"] == pr)


def issue_checks(report: dict[str, Any]) -> Counter[str]:
    return Counter(issue["check"] for issue in report["issues"])


def _forbidden_urlopen(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("live network call attempted in offline test")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit, "urlopen", _forbidden_urlopen)
    monkeypatch.setattr(pr_dag, "audit_repo", _forbidden_urlopen)


def build_hygiene_snapshot() -> dict[str, Any]:
    prs = [
        snapshot_pr(
            1,
            title="fix: stale base (#901)",
            base_sha=OLD_HEAD,
            base_ancestry="BEHIND",
            mergeable_state="behind",
            formal_reviews=[
                formal_review(POOL, "APPROVED", OLD_HEAD, reason="old_head")
            ],
        ),
        snapshot_pr(
            2,
            title="fix: broken stack without issue ref",
            base_ref="feat/missing",
            base_sha=STALE,
            base_ancestry="DIVERGED",
            ci=None,
        ),
        snapshot_pr(
            3,
            title="fix: ci head mismatch (#903)",
            ci={
                "test": "success",
                "modules": "success",
                "run_id": 5,
                "head_sha": OLD_HEAD,
                "url": "https://github.com/o/r/actions/runs/5",
                "status": "completed",
                "conclusion": "success",
            },
        ),
        snapshot_pr(
            4,
            title="fix: successor for #5",
            labels=("module:infra", "module:jobs"),
            ci={
                "test": "failure",
                "modules": "success",
                "run_id": 6,
                "head_sha": HEAD,
                "url": "https://github.com/o/r/actions/runs/6",
                "status": "completed",
                "conclusion": "failure",
            },
        ),
        snapshot_pr(5, title="fix: superseded open (#905)"),
        snapshot_pr(
            6,
            title="fix: comment and dismissed (#906)",
            formal_reviews=[
                formal_review(POOL, "COMMENTED", HEAD),
                formal_review(POOL, "DISMISSED", HEAD),
            ],
        ),
        snapshot_pr(
            7,
            title="fix: outside pool approval (#907)",
            formal_reviews=[
                formal_review(
                    M2,
                    "APPROVED",
                    HEAD,
                    in_pool=False,
                    reason="outside_approval_pool",
                )
            ],
        ),
        snapshot_pr(
            8,
            title="fix: eligible approval (#908)",
            formal_reviews=[
                formal_review(POOL, "APPROVED", HEAD, approval_eligible=True)
            ],
        ),
        snapshot_pr(9, title="fix: missing module label (#909)", labels=()),
        snapshot_pr(
            10,
            title="fix: pending ci (#910)",
            ci={
                "test": "pending",
                "modules": "pending",
                "run_id": 7,
                "head_sha": HEAD,
                "url": None,
                "status": "in_progress",
                "conclusion": "pending",
            },
        ),
        snapshot_pr(11, title="fix: dirty merge (#911)", mergeable_state="dirty"),
        snapshot_pr(
            12,
            title="fix: stale stack edge (#912)",
            base_ref="feat/pr-5",
            base_sha=STALE,
            base_ancestry="DIVERGED",
            stack_parent_pr=5,
            stack_parent_head_sha=HEAD,
        ),
        snapshot_pr(
            14,
            title="fix: superseded label (#914)",
            labels=("module:infra", "status:superseded"),
        ),
        snapshot_pr(
            15,
            title="fix: approval overridden (#915)",
            formal_reviews=[
                formal_review(
                    POOL,
                    "APPROVED",
                    HEAD,
                    reason="overridden_by_later_review",
                )
            ],
        ),
    ]
    return make_snapshot(prs)


def test_hygiene_reports_pr_state_issues() -> None:
    snapshot = build_hygiene_snapshot()
    report = hygiene.audit_hygiene(snapshot, generated_at="2026-12-24T00:00:00Z")
    assert report["schema"] == "repo-hygiene-audit-v1"
    assert report["accepted"] is False
    assert report["policy"] == {
        "report_only": True,
        "auto_fix": False,
        "auto_approve": False,
        "auto_merge": False,
        "auto_label": False,
        "accepted": False,
    }
    assert checks_for(report, 1) == ["base_behind_main", "behind_main", "review_on_old_head"]
    assert checks_for(report, 2) == ["broken_stack", "ci_unknown", "issue_mapping_missing"]
    assert checks_for(report, 3) == ["ci_head_mismatch"]
    assert checks_for(report, 4) == [
        "ci_not_success",
        "module_label_multiple",
        "pr_cross_reference",
    ]
    assert checks_for(report, 5) == ["superseded_open"]
    assert checks_for(report, 6) == []
    assert checks_for(report, 7) == ["review_outside_approval_pool"]
    assert checks_for(report, 8) == []
    assert checks_for(report, 9) == ["module_label_missing"]
    assert checks_for(report, 10) == ["ci_pending"]
    assert checks_for(report, 11) == ["merge_conflict"]
    assert checks_for(report, 12) == ["broken_stack"]
    assert checks_for(report, 14) == ["superseded_open"]
    assert checks_for(report, 15) == ["approval_overridden"]

    expected = Counter(
        {
            "base_behind_main": 1,
            "behind_main": 1,
            "review_on_old_head": 1,
            "broken_stack": 2,
            "ci_unknown": 1,
            "issue_mapping_missing": 1,
            "ci_head_mismatch": 1,
            "ci_not_success": 1,
            "module_label_multiple": 1,
            "pr_cross_reference": 1,
            "superseded_open": 2,
            "review_outside_approval_pool": 1,
            "module_label_missing": 1,
            "ci_pending": 1,
            "merge_conflict": 1,
            "approval_overridden": 1,
        }
    )
    assert issue_checks(report) == expected
    summary = report["summary"]
    assert summary["issues_total"] == 18
    assert summary["prs_audited"] == 14
    assert summary["by_severity"] == {"high": 4, "medium": 12, "low": 1, "info": 1}
    assert summary["by_check"] == dict(sorted(expected.items()))
    assert [issue["id"] for issue in report["issues"]] == [
        f"HYG-{index:04d}" for index in range(1, 19)
    ]
    assert [issue["pr"] for issue in report["issues"]][:3] == [1, 1, 1]
    assert "pr#2:ci" in report["unknowns"]
    assert "pr#2:ci.test" in report["unknowns"]
    assert "pr#10:ci.url" in report["unknowns"]
    # Finding groups: CI signals are explicitly not security defects; stale
    # reviews are not counted; low mapping notes, actionable stacks and
    # superseded suggestions are separated.
    groups = {entry["group"]: entry for entry in report["finding_groups"]}
    assert groups["actionable_stack"]["count"] == 2
    assert groups["actionable_stack"]["disposition"] == "ACTIONABLE"
    assert groups["actionable_stack"]["security_defect"] is False
    assert groups["ci_signal_not_security_defect"]["count"] == 3
    assert groups["ci_signal_not_security_defect"]["disposition"] == "NOT_A_SECURITY_DEFECT"
    assert groups["ci_signal_not_security_defect"]["security_defect"] is False
    assert groups["stale_review"]["count"] == 3
    assert groups["stale_review"]["disposition"] == "NOT_COUNTED_REQUEST_EXACT_HEAD_REVIEW"
    assert groups["mapping_low"]["count"] == 1
    assert groups["mapping_low"]["disposition"] == "LOW_INFORMATIONAL"
    assert groups["superseded_suggestion"]["count"] == 2
    assert groups["superseded_suggestion"]["disposition"] == "SUGGESTION_ONLY"
    assert groups["label_hygiene"]["count"] == 2
    assert groups["cross_reference_info"]["count"] == 1
    assert summary["group_counts"] == {
        "actionable_stack": 2,
        "actionable_base": 3,
        "ci_signal_not_security_defect": 3,
        "ci_evidence": 1,
        "stale_review": 3,
        "mapping_low": 1,
        "superseded_suggestion": 2,
        "label_hygiene": 2,
        "evidence_integrity": 0,
        "docs_links": 0,
        "freshness": 0,
        "cross_reference_info": 1,
        "other": 0,
    }
    assert summary["security_defect_findings"] == 0
    assert summary["freshness_status"] is None
    assert summary["stale_snapshot"] is None
    assert report["freshness"] is None
    assert report["freshness_mode"] is None
    ci_issue = next(
        issue for issue in report["issues"] if issue["check"] == "ci_not_success"
    )
    assert ci_issue["group"] == "ci_signal_not_security_defect"
    assert ci_issue["disposition"] == "NOT_A_SECURITY_DEFECT"
    assert ci_issue["security_defect"] is False
    mapping_issue = next(
        issue for issue in report["issues"] if issue["check"] == "issue_mapping_missing"
    )
    assert mapping_issue["severity"] == "low"
    assert mapping_issue["group"] == "mapping_low"
    old_head = next(
        issue for issue in report["issues"] if issue["check"] == "review_on_old_head"
    )
    assert old_head["severity"] == "high"
    assert old_head["evidence"]["commit_id"] == OLD_HEAD
    assert old_head["evidence"]["head_sha"] == HEAD
    assert old_head["evidence"]["approval_eligible"] is False


def test_hygiene_is_deterministic() -> None:
    snapshot = build_hygiene_snapshot()
    report_a = hygiene.audit_hygiene(snapshot, generated_at="2026-12-24T00:00:00Z")
    report_b = hygiene.audit_hygiene(snapshot, generated_at="2026-12-24T00:00:00Z")
    assert json.dumps(report_a, sort_keys=True) == json.dumps(report_b, sort_keys=True)
    keys = [
        (
            issue["pr"] if isinstance(issue["pr"], int) else -1,
            issue["check"],
            issue["ref"] or "",
        )
        for issue in report_a["issues"]
    ]
    assert keys == sorted(keys)


def test_hygiene_sha256sums_checks(tmp_path: Path) -> None:
    a_text = "alpha"
    b_text = "beta"
    (tmp_path / "a.txt").write_text(a_text, encoding="utf-8")
    (tmp_path / "b.txt").write_text(b_text, encoding="utf-8")
    sums = tmp_path / "SHA256SUMS"
    lines = [
        f"{sha256_text(a_text)}  a.txt",
        f"{'0' * 64}  b.txt",
        f"{'1' * 64}  missing.txt",
        f"{sha256_text(a_text)}  a.txt",
        f"{'2' * 64}  ../escape.txt",
        "not-a-hash  a.txt",
    ]
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    snapshot = make_snapshot([])
    report = hygiene.audit_hygiene(
        snapshot,
        sha256sums_paths=[sums],
        generated_at="2026-12-24T00:00:00Z",
    )
    counts = issue_checks(report)
    assert counts == Counter(
        {
            "sha256_mismatch": 1,
            "missing_evidence_ref": 1,
            "duplicate_evidence_ref": 1,
            "evidence_path_escape": 1,
            "evidence_entry_malformed": 1,
        }
    )
    summary = report["summary"]
    assert summary["evidence_refs_checked"] == 2
    assert summary["sha256_entries_checked"] == 2
    assert summary["sha256_mismatches"] == 1
    record = report["inputs"]["sha256sums"][0]
    assert record["path"] == str(sums)
    assert record["sha256"] == hashlib.sha256(sums.read_bytes()).hexdigest()
    assert record["entries"] == 5
    mismatch = next(issue for issue in report["issues"] if issue["check"] == "sha256_mismatch")
    assert mismatch["severity"] == "high"
    assert mismatch["ref"] == "b.txt"
    assert mismatch["evidence"]["expected"] == "0" * 64
    assert mismatch["evidence"]["actual"] == sha256_text(b_text)

    good = tmp_path / "good"
    good.mkdir()
    (good / "good.txt").write_text("good", encoding="utf-8")
    good_sums = good / "SHA256SUMS"
    good_sums.write_text(f"{sha256_text('good')}  good.txt\n", encoding="utf-8")
    clean = hygiene.audit_hygiene(
        snapshot,
        sha256sums_paths=[good_sums],
        generated_at="2026-12-24T00:00:00Z",
    )
    assert clean["issues"] == []
    assert clean["summary"]["sha256_entries_checked"] == 1
    assert clean["summary"]["sha256_mismatches"] == 0

    missing = hygiene.audit_hygiene(
        snapshot,
        sha256sums_paths=[tmp_path / "nope" / "SHA256SUMS"],
        generated_at="2026-12-24T00:00:00Z",
    )
    assert issue_checks(missing) == Counter({"evidence_source_unreadable": 1})
    assert missing["inputs"]["sha256sums"][0]["sha256"] is None


def test_hygiene_manifest_checks(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    snap_text = "snapshot-bytes"
    notes_text = "notes"
    unhashed_text = "unhashed"
    extra_text = "extra"
    (evidence / "snap.json").write_text(snap_text, encoding="utf-8")
    (evidence / "notes.md").write_text(notes_text, encoding="utf-8")
    (evidence / "unhashed.txt").write_text(unhashed_text, encoding="utf-8")
    (evidence / "extra.txt").write_text(extra_text, encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "base_dir": "evidence",
                "files": [
                    {
                        "path": "snap.json",
                        "sha256": sha256_text(snap_text),
                        "prs": [1, 99],
                    },
                    {"path": "notes.md", "sha256": "0" * 64, "pr": 2},
                    {"path": "missing.txt", "sha256": "1" * 64},
                    {"path": "unhashed.txt"},
                    "snap.json",
                    {"path": "../escape.txt", "sha256": "2" * 64},
                    {"sha256": "3" * 64},
                    {
                        "path": "extra.txt",
                        "sha256": sha256_text(extra_text),
                        "pr": "abc",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    snapshot = make_snapshot(
        [
            snapshot_pr(1, title="fix: mapped one (#901)"),
            snapshot_pr(2, title="fix: mapped two (#902)"),
        ]
    )
    report = hygiene.audit_hygiene(
        snapshot,
        manifest_paths=[manifest],
        generated_at="2026-12-24T00:00:00Z",
    )
    counts = issue_checks(report)
    assert counts == Counter(
        {
            "mapping_pr_missing": 1,
            "sha256_mismatch": 1,
            "missing_evidence_ref": 1,
            "evidence_ref_unhashed": 1,
            "duplicate_evidence_ref": 1,
            "evidence_path_escape": 1,
            "evidence_entry_malformed": 1,
            "manifest_mapping_invalid": 1,
        }
    )
    assert report["summary"]["evidence_refs_checked"] == 4
    assert report["summary"]["sha256_entries_checked"] == 3
    assert report["summary"]["sha256_mismatches"] == 1
    record = report["inputs"]["manifests"][0]
    assert record["sha256"] == hashlib.sha256(manifest.read_bytes()).hexdigest()
    assert record["base_dir"] == "evidence"
    assert record["entries"] == 8
    assert record["checked"] == 4
    mapping_issue = next(
        issue for issue in report["issues"] if issue["check"] == "mapping_pr_missing"
    )
    assert mapping_issue["ref"] == "snap.json"
    assert mapping_issue["evidence"]["pr"] == 99
    assert mapping_issue["severity"] == "medium"


def test_hygiene_manifest_shapes_and_errors(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "snap.json").write_text("snap", encoding="utf-8")
    list_manifest = evidence / "list-manifest.json"
    list_manifest.write_text(
        json.dumps(
            [
                {"path": "snap.json", "sha256": sha256_text("snap"), "pr": 1},
                "snap.json",
            ]
        ),
        encoding="utf-8",
    )
    snapshot = make_snapshot([snapshot_pr(1, title="fix: mapped (#901)")])
    report = hygiene.audit_hygiene(
        snapshot, manifest_paths=[list_manifest], generated_at="2026-12-24T00:00:00Z"
    )
    assert issue_checks(report) == Counter({"duplicate_evidence_ref": 1})
    record = report["inputs"]["manifests"][0]
    assert record["base_dir"] == "."
    assert record["entries"] == 2
    assert record["checked"] == 1

    # Dict manifest without base_dir: refs resolve relative to the manifest dir.
    (evidence / "dict-manifest.json").write_text(
        json.dumps(
            {
                "files": [
                    {"path": "snap.json", "sha256": sha256_text("snap"), "pr": 1}
                ]
            }
        ),
        encoding="utf-8",
    )
    dict_report = hygiene.audit_hygiene(
        snapshot,
        manifest_paths=[evidence / "dict-manifest.json"],
        generated_at="2026-12-24T00:00:00Z",
    )
    assert dict_report["issues"] == []
    assert dict_report["inputs"]["manifests"][0]["base_dir"] == "."
    assert dict_report["inputs"]["manifests"][0]["checked"] == 1

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("not json", encoding="utf-8")
    bad_shape = tmp_path / "shape.json"
    bad_shape.write_text(json.dumps({"foo": 1}), encoding="utf-8")
    escape_base = tmp_path / "escape.json"
    escape_base.write_text(
        json.dumps({"base_dir": "../outside", "files": ["x"]}), encoding="utf-8"
    )
    report = hygiene.audit_hygiene(
        snapshot,
        manifest_paths=[
            bad_json,
            bad_shape,
            escape_base,
            tmp_path / "missing-manifest.json",
        ],
        generated_at="2026-12-24T00:00:00Z",
    )
    assert issue_checks(report) == Counter({"manifest_unreadable": 4})


def test_hygiene_docs_broken_links_bounded(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "b.md").write_text("# B\n", encoding="utf-8")
    (docs / "my file.md").write_text("# spaced\n", encoding="utf-8")
    (docs / "sub").mkdir()
    (docs / "a.md").write_text(
        "\n".join(
            [
                "# A",
                "[ok](b.md)",
                "[broken](missing.md)",
                "[external](https://example.com/x)",
                "[anchor](#section)",
                "[abs](/abs/path)",
                "[dir](sub)",
                '[title](b.md "Title")',
                "[angle](<my file.md>)",
                "![img](missing.png)",
                "`[inline](nope2.md)`",
                "```",
                "[fenced](nope.md)",
                "```",
                "[encoded](my%20file.md)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    report = hygiene.audit_hygiene(
        make_snapshot([]),
        docs_root=docs,
        generated_at="2026-12-24T00:00:00Z",
    )
    assert issue_checks(report) == Counter({"broken_doc_link": 2})
    info = report["inputs"]["docs"]
    assert info["files_total"] == 3
    assert info["files_scanned"] == 3
    assert info["links_checked"] == 7
    assert info["files_truncated"] is False
    assert info["links_truncated"] is False
    broken = sorted(issue["evidence"]["target"] for issue in report["issues"])
    assert broken == ["missing.md", "missing.png"]
    refs = sorted(issue["ref"] for issue in report["issues"])
    assert any(ref.endswith(":3") for ref in refs)
    assert any(ref.endswith(":10") for ref in refs)
    assert all(issue["check"] == "broken_doc_link" for issue in report["issues"])
    assert all(issue["severity"] == "medium" for issue in report["issues"])


def test_hygiene_docs_bounds_and_missing_root(tmp_path: Path) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    for name in ("a.md", "b.md", "c.md", "d.md"):
        (docs / name).write_text("[ok](a.md)\n", encoding="utf-8")
    report = hygiene.audit_hygiene(
        make_snapshot([]),
        docs_root=docs,
        max_doc_files=2,
        generated_at="2026-12-24T00:00:00Z",
    )
    info = report["inputs"]["docs"]
    assert info["files_total"] == 4
    assert info["files_scanned"] == 2
    assert info["files_truncated"] is True
    assert "docs:files_truncated" in report["unknowns"]
    assert report["issues"] == []

    link_docs = tmp_path / "linkdocs"
    link_docs.mkdir()
    (link_docs / "target.md").write_text("# T\n", encoding="utf-8")
    (link_docs / "a.md").write_text(
        "[one](target.md) [two](target.md) [three](target.md)\n", encoding="utf-8"
    )
    report = hygiene.audit_hygiene(
        make_snapshot([]),
        docs_root=link_docs,
        max_links_per_file=1,
        generated_at="2026-12-24T00:00:00Z",
    )
    info = report["inputs"]["docs"]
    assert info["links_checked"] == 1
    assert info["links_truncated"] is True
    assert "docs:links_truncated" in report["unknowns"]
    assert report["issues"] == []

    missing = hygiene.audit_hygiene(
        make_snapshot([]),
        docs_root=tmp_path / "no-docs",
        generated_at="2026-12-24T00:00:00Z",
    )
    assert issue_checks(missing) == Counter({"docs_root_unreadable": 1})
    assert missing["inputs"]["docs"]["files_total"] == 0


def test_hygiene_unknowns_and_prs_subset() -> None:
    snapshot = make_snapshot(
        [snapshot_pr(1, title="fix: subset (#1)", ci=None, unknown_fields=["ci.test"])],
        open_pr_count=5,
        unknown_fields=["main_sha"],
        main_sha=None,
    )
    report = hygiene.audit_hygiene(snapshot, generated_at="2026-12-24T00:00:00Z")
    assert "snapshot:prs_subset" in report["unknowns"]
    assert "snapshot:main_sha" in report["unknowns"]
    assert "pr#1:ci" in report["unknowns"]
    assert "pr#1:ci.test" in report["unknowns"]
    assert report["summary"]["unknown_count"] == len(report["unknowns"])
    assert report["summary"]["prs_audited"] == 1
    assert "prs_subset" not in issue_checks(report)


def test_hygiene_cli_and_report_only_no_side_effects(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = make_snapshot(
        [
            snapshot_pr(
                1,
                title="fix: cli sample (#1)",
                formal_reviews=[formal_review(POOL, "APPROVED", OLD_HEAD, reason="old_head")],
            )
        ]
    )
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    payload = evidence / "payload.txt"
    payload.write_text("payload", encoding="utf-8")
    sums = evidence / "SHA256SUMS"
    sums.write_text(f"{sha256_text('payload')}  payload.txt\n", encoding="utf-8")
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "a.md").write_text("[broken](missing.md)\n", encoding="utf-8")
    before = {
        "snapshot": snapshot_path.read_bytes(),
        "payload": payload.read_bytes(),
        "sums": sums.read_bytes(),
        "docs": (docs / "a.md").read_bytes(),
    }
    out = tmp_path / "hygiene.json"
    code = hygiene.main(
        [
            "--snapshot",
            str(snapshot_path),
            "--sha256sums",
            str(sums),
            "--docs-root",
            str(docs),
            "--out",
            str(out),
        ]
    )
    assert code == 0
    assert "wrote" in capsys.readouterr().err
    report = json.loads(out.read_text(encoding="utf-8"))
    assert report["schema"] == "repo-hygiene-audit-v1"
    assert report["accepted"] is False
    assert report["policy"]["report_only"] is True
    assert report["snapshot"]["sha256"] == hashlib.sha256(snapshot_path.read_bytes()).hexdigest()
    assert report["snapshot"]["path"] == str(snapshot_path)
    assert report["inputs"]["sha256sums"][0]["sha256"] == hashlib.sha256(
        sums.read_bytes()
    ).hexdigest()
    assert issue_checks(report) == Counter({"review_on_old_head": 1, "broken_doc_link": 1})
    # Report-only: no input file is modified or created by the auditor.
    assert snapshot_path.read_bytes() == before["snapshot"]
    assert payload.read_bytes() == before["payload"]
    assert sums.read_bytes() == before["sums"]
    assert (docs / "a.md").read_bytes() == before["docs"]
    assert sorted(path.name for path in evidence.iterdir()) == ["SHA256SUMS", "payload.txt"]
    assert sorted(path.name for path in docs.iterdir()) == ["a.md"]


def test_hygiene_cli_errors_and_schema_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
    assert hygiene.main(["--snapshot", str(bad)]) == 1
    payload = json.loads(capsys.readouterr().err)
    assert payload["error"]["kind"] == "hygiene_audit_error"
    assert "schema" in payload["error"]["message"]
    assert hygiene.main(["--snapshot", str(tmp_path / "missing.json")]) == 1
    capsys.readouterr()
    with pytest.raises(ValueError):
        hygiene.audit_hygiene({"schema": "nope"})  # type: ignore[arg-type]
    with pytest.raises(SystemExit):
        hygiene.main([])


def test_hygiene_unknown_head_is_not_guessed() -> None:
    snapshot = make_snapshot(
        [
            snapshot_pr(
                1,
                title="fix: unknown head (#921)",
                head_sha=None,
                formal_reviews=[
                    formal_review(POOL, "APPROVED", HEAD, reason="old_head")
                ],
            ),
            snapshot_pr(
                2,
                title="fix: unknown head ci (#922)",
                head_sha=UNKNOWN_HEAD,
                ci={
                    "test": "success",
                    "modules": "success",
                    "run_id": 5,
                    "head_sha": HEAD,
                    "url": "https://github.com/o/r/actions/runs/5",
                    "status": "completed",
                    "conclusion": "success",
                },
            ),
        ]
    )
    report = hygiene.audit_hygiene(snapshot, generated_at="2026-12-24T00:00:00Z")
    # Missing head is UNKNOWN: it is not treated as an old head and CI is not
    # compared against a guessed head.
    assert "review_on_old_head" not in issue_checks(report)
    assert checks_for(report, 1) == ["review_head_unknown"]
    assert checks_for(report, 2) == []
    assert "pr#1:review_head_unknown" not in report["unknowns"]


def test_hygiene_snapshot_repo_metadata() -> None:
    snapshot = make_snapshot([snapshot_pr(1, title="fix: meta (#1)")])
    report = hygiene.audit_hygiene(
        snapshot,
        snapshot_path="snap.json",
        snapshot_sha256="0" * 64,
        generated_at="2026-12-24T00:00:00Z",
    )
    assert report["snapshot"]["repo"] == REPO
    assert report["snapshot"]["main_sha"] == MAIN
    assert report["snapshot"]["open_pr_count"] == 1
    assert report["snapshot"]["pr_count"] == 1
    assert report["snapshot"]["accepted"] is False
    assert report["inputs"]["docs"] is None
    assert report["issues"] == []
    assert report["summary"]["issues_total"] == 0
