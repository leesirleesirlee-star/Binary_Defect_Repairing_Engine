#!/usr/bin/env python3
"""Deterministic PR DAG builder (schema pr-dag-v1).

Reads a github-pr-state-audit-v1 snapshot (or collects a live snapshot with
--live) and emits a sorted JSON DAG plus optional Markdown.

Edges:
  * stack: the PR base_ref matches another open PR's head_ref.
  * main:  the PR base_ref is the default branch (main).

Flags per node (all false when data is missing and cannot be decided; the
undecidable flag is then listed in unknown_fields, never guessed):
  * base_behind_main: the PR is based on main (or inherits from its stack
    root) and the recorded base_sha differs from the current main_sha.
  * broken_stack: base_ref is not main and either no open PR head matches it
    (dangling base) or base_sha differs from the parent PR head_sha.
  * superseded: explicit snapshot/self marker (label/title) or another open PR
    whose title says it is the successor of this PR number.
  * merged: state is merged or merged_at/merged is set (open snapshots: false).

Usage:
    python scripts/audit/pr_dag.py --snapshot snapshot.json --out dag.json --md dag.md
    python scripts/audit/pr_dag.py --live --repo owner/name --pr 414 --pr 448 \
        --out dag.json --md dag.md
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
    DEFAULT_BRANCH,
    DEFAULT_REPO,
    UNKNOWN,
    GitHubAuditError,
    audit_repo,
    parse_pr_args,
    redact,
    successor_refs,
    superseded_markers,
    token_from_env,
    utc_now,
)

SCHEMA = "pr-dag-v1"
FLAG_NAMES = ("base_behind_main", "broken_stack", "superseded", "merged")
CI_FIELDS = ("test", "modules", "run_id", "head_sha", "url", "status", "conclusion")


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


def build_dag(
    snapshot: dict[str, Any],
    *,
    source: str | None = None,
    snapshot_sha256: str | None = None,
    generated_at: str | None = None,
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

    # Fallback stack-parent lookup for snapshots without stack_parent_pr.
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

    parent_map: dict[int, int | None] = {}
    for number in numbers:
        pr = pr_by_number[number]
        base_ref = pr.get("base_ref")
        if "stack_parent_pr" in pr:
            raw_parent = pr.get("stack_parent_pr")
            parent = raw_parent if isinstance(raw_parent, int) and raw_parent > 0 else None
            if parent is None and base_ref not in (default_branch, None, UNKNOWN) and isinstance(
                base_ref, str
            ):
                parent = head_ref_to_number.get(base_ref)
        elif base_ref == default_branch or not isinstance(base_ref, str) or base_ref == UNKNOWN:
            parent = None
        else:
            parent = head_ref_to_number.get(base_ref)
        parent_map[number] = parent

    behind_memo: dict[int, bool | None] = {}

    def compute_behind(number: int, seen: frozenset[int]) -> bool | None:
        if number in behind_memo:
            return behind_memo[number]
        if number in seen:
            return None
        pr = pr_by_number[number]
        base_ref = pr.get("base_ref")
        base_sha = pr.get("base_sha")
        if base_ref == default_branch:
            if valid_sha(base_sha) and valid_sha(main_sha):
                result: bool | None = base_sha != main_sha
            else:
                result = None
        else:
            parent = parent_map.get(number)
            if parent is None or parent not in pr_by_number:
                result = None
            else:
                result = compute_behind(parent, seen | {number})
        behind_memo[number] = result
        return result

    nodes: list[dict[str, Any]] = []
    node_flags: dict[int, dict[str, bool]] = {}
    for number in numbers:
        pr = pr_by_number[number]
        base_ref = pr.get("base_ref")
        base_sha = pr.get("base_sha")
        state = str(pr.get("state") or UNKNOWN)
        state_lower = state.lower()
        merged = (
            bool(pr.get("merged"))
            or bool(pr.get("merged_at"))
            or state_lower == "merged"
        )
        superseded = _node_superseded(pr, derived_superseded_by)
        parent = parent_map.get(number)
        ci, unknown = _node_ci(pr)
        unknown.extend(
            item
            for item in (pr.get("unknown_fields") or [])
            if isinstance(item, str)
        )

        behind = compute_behind(number, frozenset())
        if behind is None:
            unknown.append("base_behind_main")

        broken: bool | None
        if base_ref == default_branch:
            broken = False
        elif not isinstance(base_ref, str) or not base_ref or base_ref == UNKNOWN:
            broken = None
        elif parent is None:
            broken = True
        else:
            if parent in pr_by_number:
                parent_head = pr_by_number[parent].get("head_sha")
            else:
                parent_head = pr.get("stack_parent_head_sha")
            if valid_sha(base_sha) and valid_sha(parent_head):
                broken = base_sha != parent_head
            else:
                broken = None
        if broken is None:
            unknown.append("broken_stack")

        flags = {
            "base_behind_main": bool(behind),
            "broken_stack": bool(broken),
            "superseded": superseded,
            "merged": merged,
        }
        node_flags[number] = flags

        labels = pr.get("labels") if isinstance(pr.get("labels"), list) else []
        raw_module_labels = pr.get("module_labels")
        if isinstance(raw_module_labels, list):
            candidate_labels = raw_module_labels
        else:
            candidate_labels = labels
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
                "module": module,
                "module_labels": module_labels,
                "head_ref": pr.get("head_ref") if isinstance(pr.get("head_ref"), str) else UNKNOWN,
                "head_sha": pr.get("head_sha") if valid_sha(pr.get("head_sha")) else None,
                "base_ref": base_ref if isinstance(base_ref, str) and base_ref else UNKNOWN,
                "base_sha": base_sha if valid_sha(base_sha) else None,
                "state": state,
                "draft": bool(pr.get("draft")),
                "mergeable_state": (
                    str(pr.get("mergeable_state"))
                    if isinstance(pr.get("mergeable_state"), str) and pr.get("mergeable_state")
                    else UNKNOWN
                ),
                "ci": ci,
                "review": _node_review(pr),
                "stack_parent_pr": parent,
                "flags": flags,
                "unknown_fields": sorted(set(unknown)),
            }
        )

    edges: list[dict[str, Any]] = []
    for node in nodes:
        number = node["number"]
        pr = pr_by_number[number]
        base_ref = pr.get("base_ref")
        base_sha = pr.get("base_sha")
        flags = node_flags[number]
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
                }
            )
        elif node["stack_parent_pr"] is not None:
            parent = node["stack_parent_pr"]
            parent_head: object
            if parent in pr_by_number:
                parent_head = pr_by_number[parent].get("head_sha")
            else:
                parent_head = pr.get("stack_parent_head_sha")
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
                    "parent_in_snapshot": parent in pr_by_number,
                    "broken": flags["broken_stack"],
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
    summary = {
        "pr_count": len(nodes),
        "open_count": sum(1 for node in nodes if node["state"].lower() == "open"),
        "draft_count": sum(1 for node in nodes if node["draft"]),
        "merged_count": flag_counts["merged"],
        "stack_edge_count": sum(1 for edge in edges if edge["kind"] == "stack"),
        "main_edge_count": sum(1 for edge in edges if edge["kind"] == "main"),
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

    return {
        "schema": SCHEMA,
        "generated_at": generated_at
        or (snapshot.get("generated_at") if isinstance(snapshot.get("generated_at"), str) else None)
        or utc_now(),
        "repo": repo,
        "main_sha": main_sha,
        "default_branch": default_branch,
        "source": source_info,
        "nodes": nodes,
        "edges": edges,
        "summary": summary,
        "unknown_fields": top_unknown,
        "accepted": False,
    }


def render_json(dag: dict[str, Any]) -> str:
    return json.dumps(dag, indent=2, sort_keys=True) + "\n"


def render_markdown(dag: dict[str, Any]) -> str:
    summary = dag["summary"]
    flag_counts = summary["flag_counts"]
    source = dag.get("source") or {}
    lines: list[str] = [
        "# PR DAG (pr-dag-v1)",
        "",
        f"- Repository: `{dag['repo']}`",
        f"- Main SHA: `{dag['main_sha']}`",
        f"- Generated at: `{dag['generated_at']}` (snapshot time)",
        f"- Source: `{source.get('kind')}` path=`{source.get('path')}` "
        f"sha256=`{source.get('sha256')}`",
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
        f"| base_behind_main | {flag_counts['base_behind_main']} |",
        f"| broken_stack | {flag_counts['broken_stack']} |",
        f"| superseded | {flag_counts['superseded']} |",
        f"| merged (flag) | {flag_counts['merged']} |",
        "",
        "## Nodes (sorted by PR number)",
        "",
        "| PR | Module | Head | Base | Base SHA | State | CI test | CI modules | "
        "Approval | Mergeable | Flags |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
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
                    short_sha(node["base_sha"]),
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
        "| Kind | From | To | Head matches | Detail |",
        "|---|---|---|---|---|",
    ]
    for edge in dag["edges"]:
        if edge["kind"] == "main":
            matches = edge.get("matches_main")
            detail = (
                f"base_sha={short_sha(edge.get('to_base_sha'))} "
                f"main_sha={short_sha(edge.get('main_sha'))}"
            )
            matches_text = "n/a" if matches is None else ("yes" if matches else "no")
        else:
            matches = edge.get("head_matches")
            detail = (
                f"parent_head={short_sha(edge.get('from_head_sha'))} "
                f"base_sha={short_sha(edge.get('to_base_sha'))} "
                f"parent_in_snapshot={edge.get('parent_in_snapshot')} broken={edge.get('broken')}"
            )
            matches_text = "UNKNOWN" if matches is None else ("yes" if matches else "no")
        lines.append(
            f"| {edge['kind']} | {edge['from']} | {edge['to']} | {matches_text} | {detail} |"
        )
    if not dag["edges"]:
        lines.append("| - | - | - | - | - |")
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
    parser.add_argument("--live", action="store_true", help="collect a live snapshot first")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="repository owner/name (live)")
    parser.add_argument(
        "--pr",
        action="append",
        default=[],
        help="PR number for --live; repeatable and/or comma-separated",
    )
    parser.add_argument("--no-files", action="store_true", help="skip PR files in --live mode")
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
    if (args.snapshot is None) == (not args.live):
        print(
            json.dumps(
                {"error": {"kind": "usage", "message": "pass exactly one of --snapshot or --live"}}
            ),
            file=sys.stderr,
        )
        return 2
    token = token_from_env()
    try:
        if args.live:
            prs = parse_pr_args(args.pr)
            snapshot = audit_repo(
                args.repo,
                prs=prs,
                fetch_files=not args.no_files,
                timeout=args.timeout,
                workers=args.workers,
            )
            dag = build_dag(snapshot, source="live")
        else:
            snapshot, source_path, snapshot_sha = load_snapshot(args.snapshot)
            dag = build_dag(snapshot, source=source_path, snapshot_sha256=snapshot_sha)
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
