#!/usr/bin/env python3
"""Deterministic PR DAG builder (schema pr-dag-v1).

Reads a github-pr-state-audit-v1 snapshot (or collects a live snapshot with
--live) and emits a sorted JSON DAG plus optional Markdown.

Edges:
  * stack: the PR base_ref matches another open PR's head_ref; the edge is
    checked separately from ancestry (child.base_sha == parent.head_sha).
  * main:  the PR base_ref is the default branch (main).

Per-node ancestry is the true base-vs-main classification recorded in the
snapshot (CURRENT/BEHIND/AHEAD/DIVERGED/UNKNOWN); legacy snapshots without the
field are UNKNOWN and are never guessed. Flags per node:
  * base_behind_main / base_ahead_of_main / base_diverged_from_main: true when
    base_ancestry is BEHIND / AHEAD / DIVERGED.
  * broken_stack: base_ref is not main and either no open PR head matches it
    (dangling base) or base_sha differs from the parent head_sha.
  * superseded: explicit snapshot/self marker or another open PR title naming
    this PR as its successor; suggestion only.
  * merged: state is merged or merged_at/merged is set (open snapshots: false).
Undecidable cases stay false and are listed in unknown_fields.

Freshness/cutoff: snapshots are point-in-time (generated_at =
collector_cutoff_at in deterministic fixtures; collector_cutoff_at is the
observation cutoff in live runs). snapshot_is_point_in_time=true and
post_snapshot_changes_unknown=true are propagated from the snapshot. The
collector records the API head at the cutoff and never chases its own PR's
commit SHA. When the snapshot embeds a freshness block it is propagated;
--freshness-from PATH compares a baseline snapshot to the audited snapshot;
--live --snapshot BASELINE compares that baseline to the live snapshot; --live
alone has no baseline overlay.

Usage:
    python scripts/audit/pr_dag.py --snapshot snapshot.json --out dag.json --md dag.md
    python scripts/audit/pr_dag.py --snapshot base.json --freshness-from newer.json \
        --out dag.json --md dag.md
    python scripts/audit/pr_dag.py --live --repo owner/name --pr 414 --out dag.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.audit.github_pr_state_audit import (  # noqa: E402
    ANCESTRY_STATES,
    DEFAULT_BRANCH,
    DEFAULT_REPO,
    UNKNOWN,
    GitHubAuditError,
    audit_repo,
    build_freshness_overlay,
    parse_pr_args,
    redact,
    successor_refs,
    superseded_markers,
    token_from_env,
    utc_now,
)

SCHEMA = "pr-dag-v1"
FLAG_NAMES = (
    "base_behind_main",
    "base_ahead_of_main",
    "base_diverged_from_main",
    "broken_stack",
    "superseded",
    "merged",
)
CI_FIELDS = ("test", "modules", "run_id", "head_sha", "url", "status", "conclusion")
STACK_STATUSES = ("NOT_STACKED", "OK", "BROKEN", "UNKNOWN")


def valid_sha(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value != UNKNOWN


def short_sha(value: object) -> str:
    return value[:12] if valid_sha(value) else UNKNOWN


def load_snapshot(path: str | Path) -> tuple[dict[str, Any], str, str]:
    """Load a snapshot file; return (snapshot, path, sha256)."""
    target = Path(path)
    raw = target.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(f"snapshot is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema") != "github-pr-state-audit-v1":
        raise ValueError("snapshot schema must be github-pr-state-audit-v1")
    return data, str(target), digest


def _pr_number(pr: dict[str, Any]) -> int | None:
    try:
        number = int(pr.get("number"))
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _node_superseded(
    pr: dict[str, Any], derived_superseded_by: Mapping[int, list[int]]
) -> bool:
    snapshot_by = pr.get("superseded_by")
    superseded_by: list[Any] = list(snapshot_by) if isinstance(snapshot_by, list) else []
    try:
        number = int(pr.get("number"))
    except (TypeError, ValueError):
        number = 0
    superseded_by = sorted({*superseded_by, *derived_superseded_by.get(number, [])})
    if isinstance(pr.get("superseded"), bool):
        return bool(pr["superseded"]) or bool(superseded_by)
    labels = pr.get("labels") if isinstance(pr.get("labels"), list) else []
    markers = superseded_markers(
        [str(label) for label in labels if isinstance(label, str)],
        str(pr.get("title") or ""),
    )
    return bool(markers or superseded_by)


def _node_review(pr: dict[str, Any]) -> dict[str, Any]:
    if "formal_reviews" in pr:
        raw_reviews = pr.get("formal_reviews") if isinstance(pr.get("formal_reviews"), list) else []
        formal = [review for review in raw_reviews if isinstance(review, dict)]
        eligible = sorted(
            {
                str(review.get("reviewer"))
                for review in formal
                if review.get("approval_eligible") is True and review.get("reviewer")
            }
        )
        approval = bool(eligible)
    else:
        formal = []
        approval = pr.get("approval_eligible") is True
        raw_eligible = pr.get("eligible_reviewers")
        eligible = (
            sorted(str(item) for item in raw_eligible if isinstance(item, str))
            if isinstance(raw_eligible, list)
            else []
        )
    raw_requested = pr.get("requested_reviewers")
    requested = (
        sorted(str(item) for item in raw_requested if isinstance(item, str))
        if isinstance(raw_requested, list)
        else []
    )
    return {
        "approval_eligible": approval,
        "eligible_reviewers": eligible,
        "formal_review_count": len(formal),
        "requested_reviewers": requested,
    }


def _node_ci(pr: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    unknown: list[str] = []
    raw = pr.get("ci")
    if not isinstance(raw, dict):
        unknown.append("ci")
        raw = {}
    ci: dict[str, Any] = {}
    for field in CI_FIELDS:
        value = raw.get(field)
        if field in ("test", "modules", "status", "conclusion"):
            ci[field] = str(value) if isinstance(value, str) and value else UNKNOWN
            if ci[field] == UNKNOWN:
                unknown.append("ci." + field)
        else:
            ci[field] = value if isinstance(value, (int, str)) else None
            if ci[field] is None:
                unknown.append("ci." + field)
    return ci, unknown


def _node_ancestry(pr: dict[str, Any]) -> tuple[str, str, dict[str, Any]]:
    classification = pr.get("base_ancestry")
    if classification not in ANCESTRY_STATES:
        classification = UNKNOWN
    raw_detail = (
        pr.get("base_ancestry_detail")
        if isinstance(pr.get("base_ancestry_detail"), Mapping)
        else {}
    )
    ahead = raw_detail.get("ahead_by")
    behind = raw_detail.get("behind_by")
    detail = {
        "base_sha": raw_detail.get("base_sha", pr.get("base_sha")),
        "main_sha": raw_detail.get("main_sha"),
        "ahead_by": ahead
        if isinstance(ahead, int) and not isinstance(ahead, bool)
        else None,
        "behind_by": behind
        if isinstance(behind, int) and not isinstance(behind, bool)
        else None,
        "reason": raw_detail.get("reason")
        if isinstance(raw_detail.get("reason"), str)
        else (None if classification != UNKNOWN else "snapshot_missing_ancestry"),
    }
    provider = (
        pr.get("base_ancestry_provider")
        if isinstance(pr.get("base_ancestry_provider"), str)
        else "unknown"
    )
    return str(classification), provider, detail


def _node_stack(
    pr: dict[str, Any],
    default_branch: str,
    head_sha_by_number: Mapping[int, object],
    head_ref_to_number: Mapping[str, int],
) -> dict[str, Any]:
    raw = pr.get("stack")
    base_ref = pr.get("base_ref")
    base_sha = pr.get("base_sha")
    child_base = base_sha if isinstance(base_sha, str) and base_sha else UNKNOWN
    if isinstance(raw, Mapping) and raw.get("status") in STACK_STATUSES:
        parent = raw.get("parent_pr")
        parent = (
            parent
            if isinstance(parent, int) and not isinstance(parent, bool) and parent > 0
            else None
        )
        parent_head = raw.get("parent_head_sha")
        parent_head = parent_head if valid_sha(parent_head) else None
        matches = raw.get("matches")
        matches = matches if isinstance(matches, bool) else None
        return {
            "parent_pr": parent,
            "parent_head_ref": raw.get("parent_head_ref")
            if isinstance(raw.get("parent_head_ref"), str)
            else None,
            "parent_head_sha": parent_head,
            "child_base_sha": raw.get("child_base_sha")
            if isinstance(raw.get("child_base_sha"), str)
            else child_base,
            "matches": matches,
            "status": str(raw.get("status")),
            "reason": raw.get("reason") if isinstance(raw.get("reason"), str) else None,
        }

    # Legacy fallback for snapshots produced before the stack block existed.
    empty: dict[str, Any] = {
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
    parent = pr.get("stack_parent_pr")
    if not (isinstance(parent, int) and not isinstance(parent, bool) and parent > 0):
        parent = head_ref_to_number.get(base_ref)
    if parent is None:
        return {
            **empty,
            "parent_head_ref": base_ref,
            "status": "BROKEN",
            "reason": "dangling_base_ref",
        }
    parent_head = pr.get("stack_parent_head_sha")
    if valid_sha(head_sha_by_number.get(parent)):
        parent_head = head_sha_by_number[parent]
    if not valid_sha(parent_head) or not valid_sha(base_sha):
        return {
            **empty,
            "parent_pr": parent,
            "parent_head_ref": base_ref,
            "parent_head_sha": parent_head if valid_sha(parent_head) else None,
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


def _node_d03(pr: dict[str, Any]) -> dict[str, Any] | None:
    raw = pr.get("d03_overlay")
    return dict(raw) if isinstance(raw, Mapping) else None


def build_dag(
    snapshot: dict[str, Any],
    *,
    source: str | None = None,
    snapshot_sha256: str | None = None,
    generated_at: str | None = None,
    freshness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a sorted pr-dag-v1 document from a snapshot dict."""
    if not isinstance(snapshot, dict) or snapshot.get("schema") != "github-pr-state-audit-v1":
        raise ValueError("snapshot schema must be github-pr-state-audit-v1")
    repo = str(snapshot.get("repo") or UNKNOWN)
    main_sha = snapshot.get("main_sha") if isinstance(snapshot.get("main_sha"), str) else UNKNOWN
    if not main_sha:
        main_sha = UNKNOWN
    default_branch = str(snapshot.get("default_branch") or DEFAULT_BRANCH)

    raw_prs = snapshot.get("prs") if isinstance(snapshot.get("prs"), list) else []
    pr_by_number: dict[int, dict[str, Any]] = {}
    for pr in raw_prs:
        if not isinstance(pr, dict):
            continue
        number = _pr_number(pr)
        if number is None:
            continue
        pr_by_number.setdefault(number, pr)
    numbers = sorted(pr_by_number)

    # Derive successor markers from sibling titles when the snapshot did not
    # precompute superseded_by (the audit snapshot does precompute it).
    derived_superseded_by: dict[int, list[int]] = {}
    for number in numbers:
        title = str(pr_by_number[number].get("title") or "")
        for target in successor_refs(title):
            if target in pr_by_number and target != number:
                derived_superseded_by.setdefault(target, []).append(number)
    for target in list(derived_superseded_by):
        derived_superseded_by[target] = sorted(set(derived_superseded_by[target]))

    head_sha_by_number = {
        number: pr_by_number[number].get("head_sha") for number in numbers
    }
    head_ref_to_number: dict[str, int] = {}
    for number in numbers:
        pr = pr_by_number[number]
        head_ref = pr.get("head_ref")
        state = str(pr.get("state") or "open").lower()
        if (
            isinstance(head_ref, str)
            and head_ref
            and head_ref != UNKNOWN
            and state not in ("merged", "closed")
        ):
            head_ref_to_number.setdefault(head_ref, number)

    nodes: list[dict[str, Any]] = []
    for number in numbers:
        pr = pr_by_number[number]
        state = str(pr.get("state") or UNKNOWN)
        state_lower = state.lower()
        merged = (
            bool(pr.get("merged"))
            or bool(pr.get("merged_at"))
            or state_lower == "merged"
        )
        superseded = _node_superseded(pr, derived_superseded_by)
        stack = _node_stack(pr, default_branch, head_sha_by_number, head_ref_to_number)
        ancestry, ancestry_provider, ancestry_detail = _node_ancestry(pr)
        ci, unknown = _node_ci(pr)
        unknown.extend(
            item for item in (pr.get("unknown_fields") or []) if isinstance(item, str)
        )
        if ancestry == UNKNOWN:
            unknown.append("base_ancestry")
        if stack["status"] == "UNKNOWN":
            unknown.append("stack")
        flags = {
            "base_behind_main": ancestry == "BEHIND",
            "base_ahead_of_main": ancestry == "AHEAD",
            "base_diverged_from_main": ancestry == "DIVERGED",
            "broken_stack": stack["status"] == "BROKEN",
            "superseded": superseded,
            "merged": merged,
        }

        labels = pr.get("labels") if isinstance(pr.get("labels"), list) else []
        raw_module_labels = pr.get("module_labels")
        candidate_labels = raw_module_labels if isinstance(raw_module_labels, list) else labels
        module_labels = sorted(
            {
                str(label)
                for label in candidate_labels
                if isinstance(label, str) and label.startswith("module:")
            }
        )
        module = pr.get("module_label")
        if not isinstance(module, str) or not module:
            module = module_labels[0] if len(module_labels) == 1 else None

        nodes.append(
            {
                "number": number,
                "title": str(pr.get("title") or ""),
                "author": pr.get("author") if isinstance(pr.get("author"), str) else UNKNOWN,
                "module": module,
                "module_labels": module_labels,
                "head_ref": pr.get("head_ref") if isinstance(pr.get("head_ref"), str) else UNKNOWN,
                "head_sha": pr.get("head_sha") if valid_sha(pr.get("head_sha")) else None,
                "base_ref": pr.get("base_ref")
                if isinstance(pr.get("base_ref"), str) and pr.get("base_ref")
                else UNKNOWN,
                "base_sha": pr.get("base_sha") if valid_sha(pr.get("base_sha")) else None,
                "base_ancestry": ancestry,
                "base_ancestry_provider": ancestry_provider,
                "base_ancestry_detail": ancestry_detail,
                "stack": stack,
                "stack_parent_pr": stack["parent_pr"],
                "d03_overlay": _node_d03(pr),
                "state": state,
                "draft": bool(pr.get("draft")),
                "mergeable_state": (
                    str(pr.get("mergeable_state"))
                    if isinstance(pr.get("mergeable_state"), str) and pr.get("mergeable_state")
                    else UNKNOWN
                ),
                "ci": ci,
                "review": _node_review(pr),
                "flags": flags,
                "unknown_fields": sorted(set(unknown)),
            }
        )

    edges: list[dict[str, Any]] = []
    node_by_number = {node["number"]: node for node in nodes}
    for node in nodes:
        number = node["number"]
        pr = pr_by_number[number]
        base_ref = pr.get("base_ref")
        base_sha = pr.get("base_sha")
        stack = node["stack"]
        if base_ref == default_branch:
            matches: bool | None = None
            if valid_sha(base_sha) and valid_sha(main_sha):
                matches = base_sha == main_sha
            edges.append(
                {
                    "kind": "main",
                    "from": "main",
                    "to": number,
                    "main_sha": main_sha if valid_sha(main_sha) else None,
                    "to_base_sha": base_sha if valid_sha(base_sha) else None,
                    "matches_main": matches,
                    "ancestry": node["base_ancestry"],
                }
            )
        elif stack["parent_pr"] is not None:
            parent = stack["parent_pr"]
            parent_head: object = stack["parent_head_sha"]
            if parent in node_by_number and valid_sha(node_by_number[parent].get("head_sha")):
                parent_head = node_by_number[parent].get("head_sha")
            matches = None
            if valid_sha(parent_head) and valid_sha(base_sha):
                matches = parent_head == base_sha
            edges.append(
                {
                    "kind": "stack",
                    "from": parent,
                    "to": number,
                    "from_head_sha": parent_head if valid_sha(parent_head) else None,
                    "to_base_sha": base_sha if valid_sha(base_sha) else None,
                    "head_matches": matches,
                    "parent_in_snapshot": parent in node_by_number,
                    "broken": stack["status"] == "BROKEN",
                    "stack_status": stack["status"],
                }
            )
    edges.sort(
        key=lambda edge: (
            0 if edge["kind"] == "main" else 1,
            edge["from"] if isinstance(edge["from"], int) else -1,
            int(edge["to"]),
        )
    )

    flag_counts = {
        flag: sum(1 for node in nodes if node["flags"][flag]) for flag in FLAG_NAMES
    }
    ancestry_counts = {state: 0 for state in ANCESTRY_STATES}
    for node in nodes:
        ancestry_counts[node["base_ancestry"]] += 1
    stack_status_counts = {status: 0 for status in STACK_STATUSES}
    for node in nodes:
        stack_status_counts[node["stack"]["status"]] += 1
    d03_counts = {
        "formal_codeowner_approval": 0,
        "m1_exact_head_review": 0,
        "d03_critical_exception": 0,
        "d03_exception_registered_true": 0,
        "d03_exception_registered_false": 0,
        "d03_exception_registered_unknown": 0,
        "d03_marker_present_true": 0,
        "d03_register_entry_present_true": 0,
        "d03_register_entry_present_false": 0,
        "d03_register_entry_present_unknown": 0,
        "d03_overlay_missing": 0,
    }
    for node in nodes:
        overlay = node.get("d03_overlay")
        if not isinstance(overlay, Mapping):
            d03_counts["d03_overlay_missing"] += 1
            continue
        if overlay.get("formal_codeowner_approval") is True:
            d03_counts["formal_codeowner_approval"] += 1
        if overlay.get("m1_exact_head_review") is True:
            d03_counts["m1_exact_head_review"] += 1
        if overlay.get("d03_critical_exception") is True:
            d03_counts["d03_critical_exception"] += 1
        registered = overlay.get("d03_exception_registered")
        if registered is True:
            d03_counts["d03_exception_registered_true"] += 1
        elif registered is False:
            d03_counts["d03_exception_registered_false"] += 1
        else:
            d03_counts["d03_exception_registered_unknown"] += 1
        if overlay.get("d03_marker_present") is True:
            d03_counts["d03_marker_present_true"] += 1
        entry_present = overlay.get("d03_register_entry_present")
        if entry_present is True:
            d03_counts["d03_register_entry_present_true"] += 1
        elif entry_present is False:
            d03_counts["d03_register_entry_present_false"] += 1
        else:
            d03_counts["d03_register_entry_present_unknown"] += 1
    summary = {
        "pr_count": len(nodes),
        "open_count": sum(1 for node in nodes if node["state"].lower() == "open"),
        "draft_count": sum(1 for node in nodes if node["draft"]),
        "merged_count": flag_counts["merged"],
        "stack_edge_count": sum(1 for edge in edges if edge["kind"] == "stack"),
        "main_edge_count": sum(1 for edge in edges if edge["kind"] == "main"),
        "ancestry_counts": ancestry_counts,
        "stack_status_counts": stack_status_counts,
        "flag_counts": flag_counts,
        "approval_eligible_count": sum(
            1 for node in nodes if node["review"]["approval_eligible"]
        ),
        "ci_test_success_count": sum(1 for node in nodes if node["ci"]["test"] == "success"),
        "ci_modules_success_count": sum(
            1 for node in nodes if node["ci"]["modules"] == "success"
        ),
        "ci_incomplete_count": sum(
            1
            for node in nodes
            if node["ci"]["test"] == UNKNOWN or node["ci"]["modules"] == UNKNOWN
        ),
        "d03_counts": d03_counts,
        "unknown_field_count": sum(len(node["unknown_fields"]) for node in nodes),
    }

    top_unknown = sorted(
        {
            str(item)
            for item in (snapshot.get("unknown_fields") or [])
            if isinstance(item, str)
        }
        | ({"main_sha"} if not valid_sha(main_sha) else set())
    )

    if source == "live":
        source_info = {"kind": "live", "path": None, "sha256": snapshot_sha256}
    elif source:
        source_info = {"kind": "snapshot", "path": source, "sha256": snapshot_sha256}
    else:
        source_info = {"kind": "memory", "path": None, "sha256": snapshot_sha256}

    freshness_value = freshness
    if freshness_value is None and isinstance(snapshot.get("freshness"), Mapping):
        freshness_value = dict(snapshot["freshness"])
    classification_value = (
        dict(snapshot["pr_classification"])
        if isinstance(snapshot.get("pr_classification"), Mapping)
        else None
    )
    priority_value = snapshot.get("priority_counts", UNKNOWN)
    issue_priority_value = snapshot.get("issue_priority_counts", UNKNOWN)
    review_summary_value = snapshot.get("review_summary", UNKNOWN)
    summary["classification_counts"] = (
        {
            "open": classification_value.get("open", UNKNOWN),
            "merged": classification_value.get("merged", UNKNOWN),
            "closed_unmerged": classification_value.get("closed_unmerged", UNKNOWN),
            "closed_total": classification_value.get("closed_total", UNKNOWN),
            "total": classification_value.get("total", UNKNOWN),
        }
        if classification_value
        else UNKNOWN
    )
    summary["open_issue_count"] = snapshot.get("open_issue_count", UNKNOWN)
    summary["issue_count"] = snapshot.get("issue_count", UNKNOWN)
    summary["priority_counts"] = priority_value
    summary["issue_priority_counts"] = issue_priority_value

    return {
        "schema": SCHEMA,
        "generated_at": generated_at
        or (snapshot.get("generated_at") if isinstance(snapshot.get("generated_at"), str) else None)
        or utc_now(),
        "collector_cutoff_at": snapshot.get("collector_cutoff_at")
        or (
            snapshot.get("generated_at")
            if isinstance(snapshot.get("generated_at"), str)
            else None
        ),
        "snapshot_is_point_in_time": snapshot.get("snapshot_is_point_in_time", True)
        if isinstance(snapshot.get("snapshot_is_point_in_time"), bool)
        else True,
        "post_snapshot_changes_unknown": snapshot.get("post_snapshot_changes_unknown", True)
        if isinstance(snapshot.get("post_snapshot_changes_unknown"), bool)
        else True,
        "repo": repo,
        "main_sha": main_sha,
        "default_branch": default_branch,
        "source": source_info,
        "ancestry": snapshot.get("ancestry")
        if isinstance(snapshot.get("ancestry"), Mapping)
        else {"provider": None, "counts": ancestry_counts},
        "d03": snapshot.get("d03") if isinstance(snapshot.get("d03"), Mapping) else None,
        "governance": snapshot.get("governance")
        if isinstance(snapshot.get("governance"), Mapping)
        else None,
        "freshness": freshness_value,
        "pr_classification": classification_value,
        "open_issue_count": snapshot.get("open_issue_count", UNKNOWN),
        "issue_count": snapshot.get("issue_count", UNKNOWN),
        "priority_counts": priority_value,
        "issue_priority_counts": issue_priority_value,
        "review_summary": review_summary_value,
        "nodes": nodes,
        "edges": edges,
        "summary": summary,
        "unknown_fields": top_unknown,
        "accepted": False,
    }


def render_json(dag: dict[str, Any]) -> str:
    return json.dumps(dag, indent=2, sort_keys=True) + "\n"


def _stack_text(stack: Mapping[str, Any]) -> str:
    status = str(stack.get("status") or UNKNOWN)
    parent = stack.get("parent_pr")
    if status == "NOT_STACKED":
        return "-"
    if isinstance(parent, int):
        return f"{status} -> #{parent}"
    if status == "BROKEN":
        return "BROKEN (dangling)"
    return status


def _freshness_lines(freshness: Mapping[str, Any]) -> list[str]:
    lines = [
        "",
        "## Freshness overlay",
        "",
        f"- Status: `{freshness.get('status')}` "
        f"(stale_snapshot=`{freshness.get('stale_snapshot')}`)",
        f"- Baseline generated_at: `{freshness.get('generated_at')}`; collector_cutoff_at: "
        f"`{freshness.get('collector_cutoff_at')}`; checked_at: "
        f"`{freshness.get('checked_at')}`",
        f"- snapshot_is_point_in_time=`{freshness.get('snapshot_is_point_in_time')}`; "
        f"post_snapshot_changes_unknown=`{freshness.get('post_snapshot_changes_unknown')}`",
        f"- Snapshot age: `{freshness.get('snapshot_age')}` seconds "
        f"({freshness.get('snapshot_age_human')}); max_age_seconds="
        f"`{freshness.get('max_age_seconds')}`; age_exceeded=`{freshness.get('age_exceeded')}`",
    ]
    main_sha = freshness.get("main_sha") if isinstance(freshness.get("main_sha"), Mapping) else {}
    open_pr_count = (
        freshness.get("open_pr_count")
        if isinstance(freshness.get("open_pr_count"), Mapping)
        else {}
    )
    lines.append(
        f"- main_sha: snapshot=`{main_sha.get('snapshot')}` current=`{main_sha.get('current')}` "
        f"changed=`{main_sha.get('changed')}`"
    )
    lines.append(
        f"- open_pr_count: snapshot=`{open_pr_count.get('snapshot')}` "
        f"current=`{open_pr_count.get('current')}` changed=`{open_pr_count.get('changed')}`"
    )
    lines.append(
        f"- snapshot_is_complete=`{freshness.get('snapshot_is_complete')}`; "
        f"current_is_complete=`{freshness.get('current_is_complete')}`"
    )
    reasons = freshness.get("stale_reasons") or []
    lines.append("- stale_reasons: " + (", ".join(str(item) for item in reasons) or "none"))
    diffs = freshness.get("diffs")
    if isinstance(diffs, Mapping):
        counts = diffs.get("counts") if isinstance(diffs.get("counts"), Mapping) else {}
        lines.append(
            "- diff counts: "
            + ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
        )
        added = diffs.get("open_prs_added") or []
        removed = diffs.get("open_prs_removed") or []
        lines.append(
            "- PRs added: "
            + (", ".join(f"#{item}" for item in added) if added else "none")
            + "; PRs removed: "
            + (", ".join(f"#{item}" for item in removed) if removed else "none")
        )
        changed = [
            entry
            for entry in (diffs.get("prs") or [])
            if isinstance(entry, Mapping) and entry.get("change") == "changed"
        ]
        if changed:
            lines.append("- Changed PRs:")
            for entry in changed:
                parts = []
                for key in ("head", "base", "review", "ci"):
                    block = entry.get(key)
                    if isinstance(block, Mapping) and block.get("changed") is True:
                        parts.append(key)
                lines.append(
                    f"  - #{entry.get('number')}: " + (", ".join(parts) or "changed")
                )
        else:
            lines.append("- Changed PRs: none")
    else:
        lines.append(f"- diffs: `{diffs}`")
    source = freshness.get("source") if isinstance(freshness.get("source"), Mapping) else {}
    lines.append(
        f"- source: baseline=`{source.get('baseline')}` current=`{source.get('current')}`"
    )
    return lines


def render_markdown(dag: dict[str, Any]) -> str:
    summary = dag["summary"]
    flag_counts = summary["flag_counts"]
    ancestry_counts = summary["ancestry_counts"]
    stack_counts = summary["stack_status_counts"]
    d03_counts = summary["d03_counts"]
    source = dag.get("source") or {}
    classification_counts = (
        summary.get("classification_counts")
        if isinstance(summary.get("classification_counts"), Mapping)
        else {}
    )
    priority_counts_value = (
        summary.get("priority_counts")
        if isinstance(summary.get("priority_counts"), Mapping)
        else {}
    )
    lines: list[str] = [
        "# PR DAG (pr-dag-v1)",
        "",
        f"- Repository: `{dag['repo']}`",
        f"- Main SHA: `{dag['main_sha']}`",
        f"- Generated at: `{dag['generated_at']}` (snapshot time); collector_cutoff_at: "
        f"`{dag.get('collector_cutoff_at')}`; snapshot_is_point_in_time="
        f"`{dag.get('snapshot_is_point_in_time')}`; post_snapshot_changes_unknown="
        f"`{dag.get('post_snapshot_changes_unknown')}`",
        f"- Source: `{source.get('kind')}` path=`{source.get('path')}` "
        f"sha256=`{source.get('sha256')}`",
        f"- PR classification counts: `{summary.get('classification_counts')}`",
        f"- Open issues / PR priority counts: `{summary.get('open_issue_count')}` / "
        f"`{summary.get('priority_counts')}`",
        "- Report-only: accepted=false; this document never approves, merges or labels a PR.",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| PRs | {summary['pr_count']} |",
        f"| Open | {summary['open_count']} |",
        f"| Draft | {summary['draft_count']} |",
        f"| Merged | {summary['merged_count']} |",
        f"| Stack edges | {summary['stack_edge_count']} |",
        f"| Main edges | {summary['main_edge_count']} |",
        f"| Approval eligible | {summary['approval_eligible_count']} |",
        f"| CI test success | {summary['ci_test_success_count']} |",
        f"| CI modules success | {summary['ci_modules_success_count']} |",
        f"| CI incomplete (UNKNOWN) | {summary['ci_incomplete_count']} |",
        f"| base_behind_main (BEHIND) | {flag_counts['base_behind_main']} |",
        f"| base_ahead_of_main (AHEAD) | {flag_counts['base_ahead_of_main']} |",
        f"| base_diverged_from_main (DIVERGED) | {flag_counts['base_diverged_from_main']} |",
        f"| broken_stack | {flag_counts['broken_stack']} |",
        f"| superseded (suggestion only) | {flag_counts['superseded']} |",
        f"| merged (flag) | {flag_counts['merged']} |",
        f"| classification open / merged / closed_unmerged | "
        f"{classification_counts.get('open', UNKNOWN)} / "
        f"{classification_counts.get('merged', UNKNOWN)} / "
        f"{classification_counts.get('closed_unmerged', UNKNOWN)} |",
        f"| open issues | {summary.get('open_issue_count')} |",
        f"| PR priorities P0 / P1 / P2 / unlabeled | "
        f"{priority_counts_value.get('P0', UNKNOWN)} / "
        f"{priority_counts_value.get('P1', UNKNOWN)} / "
        f"{priority_counts_value.get('P2', UNKNOWN)} / "
        f"{priority_counts_value.get('unlabeled', UNKNOWN)} |",
        f"| ancestry CURRENT / BEHIND / AHEAD / DIVERGED / UNKNOWN | "
        f"{ancestry_counts['CURRENT']} / {ancestry_counts['BEHIND']} / "
        f"{ancestry_counts['AHEAD']} / {ancestry_counts['DIVERGED']} / "
        f"{ancestry_counts['UNKNOWN']} |",
        f"| stack NOT_STACKED / OK / BROKEN / UNKNOWN | "
        f"{stack_counts['NOT_STACKED']} / {stack_counts['OK']} / "
        f"{stack_counts['BROKEN']} / {stack_counts['UNKNOWN']} |",
        f"| D-03 formal_codeowner_approval / m1_exact_head_review | "
        f"{d03_counts['formal_codeowner_approval']} / {d03_counts['m1_exact_head_review']} |",
        f"| D-03 d03_critical_exception | {d03_counts['d03_critical_exception']} |",
        f"| D-03 exception_registered true/false/UNKNOWN | "
        f"{d03_counts['d03_exception_registered_true']} / "
        f"{d03_counts['d03_exception_registered_false']} / "
        f"{d03_counts['d03_exception_registered_unknown']} |",
        f"| D-03 marker_present / register_entry_present true/false/UNKNOWN | "
        f"{d03_counts['d03_marker_present_true']} / "
        f"{d03_counts['d03_register_entry_present_true']} / "
        f"{d03_counts['d03_register_entry_present_false']} / "
        f"{d03_counts['d03_register_entry_present_unknown']} |",
        "",
        "## Nodes (sorted by PR number)",
        "",
        "| PR | Module | Head | Base | Ancestry | Stack | State | CI test | CI modules | "
        "Approval | Mergeable | Flags |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for node in dag["nodes"]:
        flags = [name for name, value in node["flags"].items() if value]
        review = node["review"]
        approval = (
            "eligible: " + ", ".join(review["eligible_reviewers"])
            if review["approval_eligible"]
            else "no"
        )
        state = node["state"] + (" (draft)" if node["draft"] else "")
        lines.append(
            "| "
            + " | ".join(
                [
                    str(node["number"]),
                    (node["module"] or "none").replace("|", "/"),
                    short_sha(node["head_sha"]),
                    str(node["base_ref"]),
                    str(node["base_ancestry"]),
                    _stack_text(node["stack"]),
                    state,
                    str(node["ci"]["test"]),
                    str(node["ci"]["modules"]),
                    approval,
                    str(node["mergeable_state"]),
                    ", ".join(flags) or "-",
                ]
            )
            + " |"
        )
    lines += [
        "",
        "## Edges (sorted)",
        "",
        "| Kind | From | To | Head matches | Ancestry | Detail |",
        "|---|---|---|---|---|---|",
    ]
    for edge in dag["edges"]:
        if edge["kind"] == "main":
            matches = edge.get("matches_main")
            detail = (
                f"base_sha={short_sha(edge.get('to_base_sha'))} "
                f"main_sha={short_sha(edge.get('main_sha'))}"
            )
            matches_text = "n/a" if matches is None else ("yes" if matches else "no")
            ancestry_text = str(edge.get("ancestry"))
        else:
            matches = edge.get("head_matches")
            detail = (
                f"parent_head={short_sha(edge.get('from_head_sha'))} "
                f"base_sha={short_sha(edge.get('to_base_sha'))} "
                f"parent_in_snapshot={edge.get('parent_in_snapshot')} "
                f"broken={edge.get('broken')} status={edge.get('stack_status')}"
            )
            matches_text = "UNKNOWN" if matches is None else ("yes" if matches else "no")
            ancestry_text = "-"
        lines.append(
            f"| {edge['kind']} | {edge['from']} | {edge['to']} | {matches_text} | "
            f"{ancestry_text} | {detail} |"
        )
    if not dag["edges"]:
        lines.append("| - | - | - | - | - | - |")
    freshness = dag.get("freshness")
    if isinstance(freshness, Mapping):
        lines += _freshness_lines(freshness)
    lines += ["", "## Unknown fields", ""]
    any_unknown = False
    for node in dag["nodes"]:
        if node["unknown_fields"]:
            any_unknown = True
            lines.append(f"- PR #{node['number']}: " + ", ".join(node["unknown_fields"]))
    for item in dag.get("unknown_fields") or []:
        any_unknown = True
        lines.append(f"- top-level: {item}")
    if not any_unknown:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build a pr-dag-v1 DAG from a snapshot")
    parser.add_argument("--snapshot", default=None, help="github-pr-state-audit-v1 JSON path")
    parser.add_argument(
        "--live",
        action="store_true",
        help="collect a live snapshot (with --snapshot PATH, take PATH as the freshness baseline)",
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="repository owner/name (live)")
    parser.add_argument(
        "--pr",
        action="append",
        default=[],
        help="PR number for --live; repeatable and/or comma-separated",
    )
    parser.add_argument("--no-files", action="store_true", help="skip PR files in --live mode")
    parser.add_argument(
        "--freshness-from",
        default=None,
        help="baseline snapshot path for snapshot mode; overlay baseline -> audited snapshot",
    )
    parser.add_argument(
        "--freshness-max-age",
        type=int,
        default=3600,
        help="snapshot age seconds after which a freshness overlay is stale",
    )
    parser.add_argument(
        "--ancestry-provider",
        choices=("github", "local-git", "auto", "none"),
        default="github",
        help="ancestry provider for --live (default github compare API)",
    )
    parser.add_argument("--local-git-root", default=None, help="repo root for local-git/auto")
    parser.add_argument("--d03-register", default=None, help="optional D-03-EX register JSON")
    parser.add_argument(
        "--no-governance",
        action="store_true",
        help="skip branch-protection/ruleset probes in --live mode",
    )
    parser.add_argument("--out", default=None, help="JSON output path (stdout when omitted)")
    parser.add_argument("--md", default=None, help="Markdown output path")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout seconds")
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="bounded concurrent PR fetch workers for --live (1-16; default 1)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    token = token_from_env()
    try:
        if not args.live and args.snapshot is None:
            print(
                json.dumps(
                    {"error": {"kind": "usage", "message": "pass --snapshot or --live"}}
                ),
                file=sys.stderr,
            )
            return 2
        if args.live and args.snapshot is not None and args.freshness_from is not None:
            print(
                json.dumps(
                    {
                        "error": {
                            "kind": "usage",
                            "message": "use --snapshot or --freshness-from as the live baseline, "
                            "not both",
                        }
                    }
                ),
                file=sys.stderr,
            )
            return 2
        if args.live:
            baseline = None
            baseline_path: str | None = None
            baseline_arg = args.snapshot or args.freshness_from
            if baseline_arg is not None:
                baseline, baseline_path, _ = load_snapshot(baseline_arg)
            prs = parse_pr_args(args.pr)
            live_snapshot = audit_repo(
                args.repo,
                prs=prs,
                fetch_files=not args.no_files,
                timeout=args.timeout,
                workers=args.workers,
                ancestry_provider=args.ancestry_provider,
                local_git_root=args.local_git_root,
                d03_register=args.d03_register,
                fetch_governance=not args.no_governance,
            )
            freshness: dict[str, Any] | None = None
            if baseline is not None:
                freshness = build_freshness_overlay(
                    baseline,
                    live_snapshot,
                    checked_at=live_snapshot.get("collector_cutoff_at")
                    or live_snapshot.get("generated_at")
                    or utc_now(),
                    max_age_seconds=args.freshness_max_age,
                    source={"baseline": baseline_path, "current": "live"},
                )
            elif isinstance(live_snapshot.get("freshness"), Mapping):
                freshness = dict(live_snapshot["freshness"])
            dag = build_dag(live_snapshot, source="live", freshness=freshness)
        else:
            snapshot, source_path, snapshot_sha = load_snapshot(args.snapshot)
            freshness = None
            if args.freshness_from:
                baseline, baseline_path, _ = load_snapshot(args.freshness_from)
                freshness = build_freshness_overlay(
                    baseline,
                    snapshot,
                    checked_at=snapshot.get("collector_cutoff_at")
                    or snapshot.get("generated_at"),
                    max_age_seconds=args.freshness_max_age,
                    source={"baseline": baseline_path, "current": source_path},
                )
            elif isinstance(snapshot.get("freshness"), Mapping):
                freshness = dict(snapshot["freshness"])
            dag = build_dag(
                snapshot,
                source=source_path,
                snapshot_sha256=snapshot_sha,
                freshness=freshness,
            )
        text = render_json(dag)
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        if args.md:
            md = Path(args.md)
            md.parent.mkdir(parents=True, exist_ok=True)
            md.write_text(render_markdown(dag), encoding="utf-8")
            print(f"wrote {md}", file=sys.stderr)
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
