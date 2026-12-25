#!/usr/bin/env python3
"""Report-only repository hygiene auditor (schema repo-hygiene-audit-v1).

Reads a github-pr-state-audit-v1 snapshot plus optional evidence manifests and
SHA256SUMS files and emits a read-only hygiene report. It never fixes, edits,
approves, merges or labels anything; accepted is always false and the policy
block records the report-only flags.

Checks (each issue carries a finding group, disposition and
security_defect=false; CI signals are explicitly NOT security defects):
  * PR state: true ancestry base_behind_main / base_ahead_of_main /
    base_diverged_from_main / base_ancestry_unknown, mergeable behind_main /
    merge_conflict, separate stack edge broken_stack / stack_unknown,
    superseded_open (suggestion only), module label hygiene, issue/PR mapping.
  * CI: ci_unknown (missing test/modules on head -> UNKNOWN, never success),
    ci_head_mismatch, ci_not_success, ci_pending.
  * Reviews: review_on_old_head (APPROVED on an older commit; not counted),
    review_commit_unknown, review_outside_approval_pool, approval_overridden,
    review_head_unknown. COMMENTED/DISMISSED reviews are history, not approvals.
  * Evidence: missing_evidence_ref, duplicate_evidence_ref, sha256_mismatch,
    evidence_entry_malformed, evidence_path_escape, evidence_source_unreadable,
    manifest_unreadable, evidence_base_missing, evidence_ref_unhashed,
    mapping_pr_missing, manifest_mapping_invalid.
  * Docs (optional, bounded): broken_doc_link for relative Markdown links
    under --docs-root.
  * Freshness overlay (optional): --freshness-baseline PATH adds baseline ->
    audited snapshot diffs; --live fetches a read-only live snapshot (injectable
    provider for tests) and adds audited snapshot -> live diffs plus
    stale_snapshot / freshness_unknown issues. Failures become UNKNOWN.
  * D-03 overlay summary: report-only counts of formal_codeowner_approval,
    m1_exact_head_review, d03_critical_exception and d03_exception_registered
    from the snapshot; no CODEOWNERS/ruleset/approval-pool change.

Evidence manifest format (--manifest PATH): JSON object with "files" (or
"evidence") list, or a top-level list. Each entry is a path string or an
object {"path": rel, "sha256": hex?, "pr": int?, "prs": [int]?}. Paths are
relative to the manifest's directory (or its optional safe relative
"base_dir"). SHA256SUMS uses the standard "<64hex>  <relpath>" format with
paths relative to the SHA256SUMS file's directory.

Usage:
    python scripts/audit/repo_hygiene_auditor.py --snapshot snapshot.json \
        --sha256sums docs/evidence/.../SHA256SUMS \
        --manifest docs/evidence/.../evidence-manifest.json \
        --docs-root docs --out hygiene.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.audit.github_pr_state_audit import (  # noqa: E402
    ANCESTRY_STATES,
    DEFAULT_REPO,
    UNKNOWN,
    audit_repo,
    build_freshness_overlay,
    redact,
    unknown_freshness,
    utc_now,
)
from scripts.audit.pr_dag import build_dag, load_snapshot  # noqa: E402

SCHEMA = "repo-hygiene-audit-v1"
SEVERITIES = ("high", "medium", "low", "info")
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HASH_REF_RE = re.compile(r"#(\d+)")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(?:<([^>]+)>|([^\s)]+))(?:\s+[^)]*)?\)")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
INLINE_CODE_RE = re.compile(r"`[^`]*`")

# Finding groups: every issue carries group/disposition/security_defect so the
# report distinguishes actionable stack/evidence defects from CI signals,
# stale-review hygiene, low-severity mapping notes and superseded suggestions.
FINDING_GROUPS: dict[str, dict[str, Any]] = {
    "actionable_stack": {
        "checks": ("broken_stack",),
        "disposition": "ACTIONABLE",
        "security_defect": False,
        "note": "Stack edge defect (child.base_sha != parent.head_sha or dangling base): "
        "rebase/update the child base or fix base_ref; not a security judgement.",
    },
    "actionable_base": {
        "checks": (
            "base_behind_main",
            "base_ahead_of_main",
            "base_diverged_from_main",
            "base_ancestry_unknown",
            "stack_unknown",
            "merge_conflict",
            "behind_main",
        ),
        "disposition": "ACTIONABLE",
        "security_defect": False,
        "note": "Base/mergeability hygiene from true ancestry or GitHub mergeable_state: "
        "rebase/update base or resolve conflicts; not a security judgement.",
    },
    "ci_signal_not_security_defect": {
        "checks": ("ci_not_success", "ci_pending", "ci_unknown"),
        "disposition": "NOT_A_SECURITY_DEFECT",
        "security_defect": False,
        "note": "CI status is a CI signal, not a security defect. Failing/pending/missing "
        "CI must be fixed or rerun; missing CI is never treated as success.",
    },
    "ci_evidence": {
        "checks": ("ci_head_mismatch",),
        "disposition": "ACTIONABLE_EVIDENCE",
        "security_defect": False,
        "note": "CI evidence is bound to a different head; rerun test+modules on the "
        "current head.",
    },
    "stale_review": {
        "checks": (
            "review_on_old_head",
            "review_outside_approval_pool",
            "approval_overridden",
            "review_commit_unknown",
            "review_head_unknown",
        ),
        "disposition": "NOT_COUNTED_REQUEST_EXACT_HEAD_REVIEW",
        "security_defect": False,
        "note": "Old-head/outside-pool/overridden/unbound reviews are not counted; "
        "request a current-head formal APPROVED review from the approval pool.",
    },
    "mapping_low": {
        "checks": (
            "issue_mapping_missing",
            "manifest_mapping_invalid",
            "mapping_pr_missing",
        ),
        "disposition": "LOW_INFORMATIONAL",
        "security_defect": False,
        "note": "Low-severity issue/PR mapping hygiene; informational only.",
    },
    "superseded_suggestion": {
        "checks": ("superseded_open",),
        "disposition": "SUGGESTION_ONLY",
        "security_defect": False,
        "note": "Marker-based superseded suggestion only; this audit takes no "
        "close/merge/label action.",
    },
    "label_hygiene": {
        "checks": ("module_label_missing", "module_label_multiple"),
        "disposition": "ACTIONABLE_LOW",
        "security_defect": False,
        "note": "PR label hygiene: exactly one module:* label is required for module "
        "scope checks.",
    },
    "evidence_integrity": {
        "checks": (
            "missing_evidence_ref",
            "duplicate_evidence_ref",
            "sha256_mismatch",
            "evidence_entry_malformed",
            "evidence_path_escape",
            "evidence_source_unreadable",
            "manifest_unreadable",
            "evidence_base_missing",
            "evidence_ref_unhashed",
        ),
        "disposition": "ACTIONABLE_EVIDENCE",
        "security_defect": False,
        "note": "Evidence hash/path integrity findings; fix the manifest/SHA256SUMS or files.",
    },
    "docs_links": {
        "checks": ("broken_doc_link", "docs_root_unreadable"),
        "disposition": "ACTIONABLE_LOW",
        "security_defect": False,
        "note": "Docs link hygiene; relative Markdown targets must exist.",
    },
    "freshness": {
        "checks": ("stale_snapshot", "freshness_unknown"),
        "disposition": "FRESHNESS",
        "security_defect": False,
        "note": "Snapshot freshness overlay: stale or unknown relative to live state; "
        "refresh the snapshot before relying on it.",
    },
    "cross_reference_info": {
        "checks": ("pr_cross_reference",),
        "disposition": "INFORMATIONAL",
        "security_defect": False,
        "note": "Informational PR title cross-reference to another open PR.",
    },
    "other": {
        "checks": (),
        "disposition": "OTHER",
        "security_defect": False,
        "note": "Unclassified check.",
    },
}
FINDING_GROUP_ORDER = tuple(FINDING_GROUPS)
CHECK_TO_GROUP = {
    check: group_id
    for group_id, spec in FINDING_GROUPS.items()
    for check in spec["checks"]
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def short_sha(value: object) -> str:
    if isinstance(value, str) and value and value != UNKNOWN:
        return value[:12]
    return UNKNOWN


def valid_sha(value: object) -> bool:
    return isinstance(value, str) and bool(value) and value != UNKNOWN


def ref_key(ref: str) -> str:
    """Normalized comparison key for a relative ref (for duplicate detection)."""
    if is_safe_rel(ref):
        return Path(ref).as_posix()
    return ref


def is_safe_rel(ref: object) -> bool:
    if not isinstance(ref, str) or not ref or "\x00" in ref:
        return False
    if ref.startswith(("/", "\\")) or "\\" in ref:
        return False
    parts = Path(ref).parts
    if not parts or ".." in parts or ":" in parts[0]:
        return False
    return ref not in (".",)


def resolve_ref(base: Path, ref: str) -> tuple[Path | None, str | None]:
    """Resolve a relative ref inside base; returns (path, error_reason)."""
    if not is_safe_rel(ref):
        return None, "unsafe_path"
    if not base.is_dir():
        return None, "base_missing"
    base_resolved = base.resolve()
    target = base.joinpath(*Path(ref).parts)
    try:
        resolved = target.resolve()
    except OSError:
        return None, "resolve_error"
    if resolved != base_resolved and base_resolved not in resolved.parents:
        return None, "path_escape"
    if not resolved.is_file():
        return None, "missing"
    return resolved, None


class IssueCollector:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def add(
        self,
        check: str,
        severity: str,
        message: str,
        *,
        pr: int | None = None,
        ref: str | None = None,
        evidence: Mapping[str, Any] | None = None,
    ) -> None:
        if severity not in SEVERITIES:
            raise ValueError("unknown severity: " + str(severity))
        self.items.append(
            {
                "check": check,
                "severity": severity,
                "pr": pr,
                "ref": ref,
                "message": message,
                "evidence": dict(evidence or {}),
            }
        )


def _pr_open_numbers(snapshot: Mapping[str, Any]) -> set[int]:
    numbers: set[int] = set()
    prs = snapshot.get("prs")
    if isinstance(prs, list):
        for pr in prs:
            if isinstance(pr, dict) and isinstance(pr.get("number"), int):
                numbers.add(int(pr["number"]))
    return numbers


def _pr_evidence_numbers(snapshot: Mapping[str, Any]) -> set[int]:
    """PR numbers the evidence may legitimately map: audited open + classified closed."""
    numbers = _pr_open_numbers(snapshot)
    classification = snapshot.get("pr_classification")
    if isinstance(classification, Mapping):
        tracked = classification.get("tracked")
        if isinstance(tracked, Mapping):
            for raw in tracked.values():
                if isinstance(raw, Mapping) and raw.get("classification") in (
                    "merged",
                    "closed_unmerged",
                ):
                    number = raw.get("number")
                    if isinstance(number, int) and not isinstance(number, bool) and number > 0:
                        numbers.add(number)
        for key in ("merged_prs", "closed_unmerged_prs"):
            records = classification.get(key)
            if isinstance(records, list):
                for record in records:
                    if isinstance(record, Mapping):
                        number = record.get("number")
                        if isinstance(number, int) and not isinstance(number, bool) and number > 0:
                            numbers.add(number)
    return numbers


def audit_pr_state(
    snapshot: Mapping[str, Any],
    dag: Mapping[str, Any],
    issues: IssueCollector,
    unknowns: set[str],
) -> None:
    prs_raw = snapshot.get("prs") if isinstance(snapshot.get("prs"), list) else []
    prs = sorted(
        [pr for pr in prs_raw if isinstance(pr, dict)],
        key=lambda pr: int(pr.get("number") or 0),
    )
    open_numbers = _pr_open_numbers(snapshot)
    nodes = {
        int(node["number"]): node
        for node in dag.get("nodes", [])
        if isinstance(node, dict) and isinstance(node.get("number"), int)
    }
    main_sha = snapshot.get("main_sha") if isinstance(snapshot.get("main_sha"), str) else UNKNOWN

    for pr in prs:
        number = pr.get("number")
        if not isinstance(number, int) or number <= 0:
            continue
        node = nodes.get(number)
        flags = node["flags"] if isinstance(node, dict) else {}
        base_ref = pr.get("base_ref")
        base_sha = pr.get("base_sha")
        head_sha = pr.get("head_sha")
        state = str(pr.get("state") or "")
        head_known = valid_sha(head_sha)

        # Base ancestry: true classification recorded by the snapshot collector.
        ancestry = pr.get("base_ancestry")
        if ancestry not in ANCESTRY_STATES:
            ancestry = UNKNOWN
        raw_detail = (
            pr.get("base_ancestry_detail")
            if isinstance(pr.get("base_ancestry_detail"), Mapping)
            else {}
        )
        default_branch = (
            snapshot.get("default_branch")
            if isinstance(snapshot.get("default_branch"), str)
            else "main"
        )
        base_ref_is_main = base_ref == default_branch
        ancestry_evidence = {
            "base_ref": base_ref,
            "base_sha": base_sha,
            "main_sha": main_sha,
            "base_ancestry": ancestry,
            "base_ancestry_provider": pr.get("base_ancestry_provider"),
            "ahead_by": raw_detail.get("ahead_by"),
            "behind_by": raw_detail.get("behind_by"),
            "reason": raw_detail.get("reason"),
        }
        if ancestry == UNKNOWN:
            issues.add(
                "base_ancestry_unknown",
                MEDIUM,
                "base ancestry vs main is UNKNOWN (compare/API failure or missing data); "
                "base currency is not guessed",
                pr=number,
                ref=str(base_ref),
                evidence=ancestry_evidence,
            )
        elif base_ref_is_main and ancestry in ("BEHIND", "AHEAD", "DIVERGED"):
            check_by_ancestry = {
                "BEHIND": ("base_behind_main", "behind"),
                "AHEAD": ("base_ahead_of_main", "ahead of"),
                "DIVERGED": ("base_diverged_from_main", "diverged from"),
            }
            check, label = check_by_ancestry[ancestry]
            issues.add(
                check,
                MEDIUM,
                f"base {base_ref} is {label} current main: base_sha={short_sha(base_sha)} "
                f"main_sha={short_sha(main_sha)} (ancestry={ancestry}, "
                f"ahead_by={raw_detail.get('ahead_by')}, behind_by={raw_detail.get('behind_by')}, "
                f"provider={pr.get('base_ancestry_provider')})",
                pr=number,
                ref=str(base_ref),
                evidence=ancestry_evidence,
            )
        mergeable_state = str(pr.get("mergeable_state") or UNKNOWN).lower()
        if mergeable_state == "behind":
            issues.add(
                "behind_main",
                MEDIUM,
                "GitHub mergeable_state is 'behind' (head branch is behind its base)",
                pr=number,
                ref="mergeable_state",
                evidence={"mergeable_state": mergeable_state},
            )
        if mergeable_state == "dirty":
            issues.add(
                "merge_conflict",
                HIGH,
                "GitHub mergeable_state is 'dirty' (merge conflict)",
                pr=number,
                ref="mergeable_state",
                evidence={"mergeable_state": mergeable_state},
            )
        # Stack edge is checked separately from ancestry: child.base_sha == parent.head_sha.
        stack = pr.get("stack") if isinstance(pr.get("stack"), Mapping) else {}
        stack_status = stack.get("status") if isinstance(stack.get("status"), str) else UNKNOWN
        stack_parent = (
            stack.get("parent_pr")
            if isinstance(stack.get("parent_pr"), int)
            and not isinstance(stack.get("parent_pr"), bool)
            else None
        )
        stack_evidence = {
            "base_ref": base_ref,
            "base_sha": base_sha,
            "stack_parent_pr": stack_parent,
            "stack_parent_head_sha": stack.get("parent_head_sha"),
            "stack_status": stack_status,
            "reason": stack.get("reason"),
        }
        if stack_status == "BROKEN":
            if stack_parent is not None:
                parent_head = stack.get("parent_head_sha")
                if not parent_head:
                    for other in prs:
                        if other.get("number") == stack_parent:
                            parent_head = other.get("head_sha")
                            break
                message = (
                    f"stack base_sha {short_sha(base_sha)} does not match parent PR "
                    f"#{stack_parent} head_sha {short_sha(parent_head)}"
                    if parent_head
                    else f"stack parent PR #{stack_parent} head SHA is UNKNOWN; edge cannot "
                    "be verified"
                )
                ref = f"pr#{stack_parent}"
            else:
                message = (
                    f"base_ref {base_ref} does not match any open PR head ref "
                    "(dangling stack base)"
                )
                ref = str(base_ref)
            issues.add(
                "broken_stack",
                MEDIUM,
                message,
                pr=number,
                ref=ref,
                evidence=stack_evidence,
            )
        elif stack_status == "UNKNOWN":
            issues.add(
                "stack_unknown",
                MEDIUM,
                "stack edge state is UNKNOWN (" + str(stack.get("reason")) + "); "
                "child.base_sha == parent.head_sha cannot be verified",
                pr=number,
                ref=str(stack_parent if stack_parent is not None else base_ref),
                evidence=stack_evidence,
            )

        # CI state on the current head.
        ci = pr.get("ci") if isinstance(pr.get("ci"), dict) else {}
        test = str(ci.get("test") or UNKNOWN)
        modules = str(ci.get("modules") or UNKNOWN)
        ci_head = ci.get("head_sha")
        unknown_fields = [
            field for field in (pr.get("unknown_fields") or []) if isinstance(field, str)
        ]
        missing = [
            name for name, value in (("test", test), ("modules", modules)) if value == UNKNOWN
        ]
        if missing:
            issues.add(
                "ci_unknown",
                MEDIUM,
                "CI checks missing on current head (" + ", ".join(missing) + "); "
                "state UNKNOWN, never treated as success",
                pr=number,
                ref=",".join(missing),
                evidence={
                    "test": test,
                    "modules": modules,
                    "ci_head_sha": ci_head,
                    "head_sha": head_sha,
                    "unknown_fields": [
                        field for field in unknown_fields if field.startswith("ci")
                    ],
                },
            )
        if valid_sha(ci_head) and head_known:
            if ci_head != head_sha:
                issues.add(
                    "ci_head_mismatch",
                    HIGH,
                    f"CI head_sha {short_sha(ci_head)} does not match PR head_sha "
                    f"{short_sha(head_sha)}; CI evidence is for another head",
                    pr=number,
                    ref="ci.head_sha",
                    evidence={"ci_head_sha": ci_head, "head_sha": head_sha},
                )
        pending: list[str] = []
        failing: list[str] = []
        for name, value in (("test", test), ("modules", modules)):
            if value == UNKNOWN:
                continue
            if value == "pending":
                pending.append(name)
            elif value != "success":
                failing.append(f"{name}={value}")
        if failing:
            issues.add(
                "ci_not_success",
                HIGH,
                "CI checks not successful: " + ", ".join(failing),
                pr=number,
                ref=",".join(item.split("=")[0] for item in failing),
                evidence={"test": test, "modules": modules, "ci_head_sha": ci_head},
            )
        if pending:
            issues.add(
                "ci_pending",
                MEDIUM,
                "CI checks still pending: " + ", ".join(pending),
                pr=number,
                ref=",".join(pending),
                evidence={"test": test, "modules": modules, "status": ci.get("status")},
            )

        # Formal reviews: only real APPROVED on the current head from the pool count.
        for review in pr.get("formal_reviews") or []:
            if not isinstance(review, dict):
                continue
            review_state = str(review.get("state") or UNKNOWN)
            reviewer = str(review.get("reviewer") or UNKNOWN)
            commit_id = review.get("commit_id")
            if review_state != "APPROVED":
                continue
            if not commit_id:
                issues.add(
                    "review_commit_unknown",
                    MEDIUM,
                    f"APPROVED review by {reviewer} has no commit_id; it cannot be bound "
                    "to the current head",
                    pr=number,
                    ref=reviewer,
                    evidence={"state": review_state, "commit_id": commit_id, "head_sha": head_sha},
                )
            elif not head_known:
                issues.add(
                    "review_head_unknown",
                    MEDIUM,
                    f"APPROVED review by {reviewer} cannot be bound because the PR head SHA "
                    "is UNKNOWN; approval is not counted",
                    pr=number,
                    ref=reviewer,
                    evidence={"state": review_state, "commit_id": commit_id, "head_sha": head_sha},
                )
            elif commit_id != head_sha:
                issues.add(
                    "review_on_old_head",
                    HIGH,
                    f"APPROVED review by {reviewer} is on old head {short_sha(commit_id)}; "
                    f"current head is {short_sha(head_sha)}; not counted",
                    pr=number,
                    ref=reviewer,
                    evidence={
                        "state": review_state,
                        "commit_id": commit_id,
                        "head_sha": head_sha,
                        "approval_eligible": review.get("approval_eligible"),
                    },
                )
            elif review.get("reviewer_in_approval_pool") is False:
                issues.add(
                    "review_outside_approval_pool",
                    MEDIUM,
                    f"APPROVED review by {reviewer} is not from the approval pool "
                    "M1/M3/M4/M5; not counted",
                    pr=number,
                    ref=reviewer,
                    evidence={
                        "state": review_state,
                        "commit_id": commit_id,
                        "reviewer_in_approval_pool": False,
                    },
                )
            elif review.get("approval_eligible") is not True:
                issues.add(
                    "approval_overridden",
                    MEDIUM,
                    f"APPROVED review by {reviewer} is not the latest decisive review "
                    "(a later review overrides it); not counted",
                    pr=number,
                    ref=reviewer,
                    evidence={
                        "state": review_state,
                        "reason": review.get("eligibility_reason"),
                    },
                )

        # Module label hygiene.
        raw_labels = pr.get("module_labels")
        if isinstance(raw_labels, list):
            module_labels = [str(item) for item in raw_labels if isinstance(item, str)]
        else:
            labels = pr.get("labels") if isinstance(pr.get("labels"), list) else []
            module_labels = sorted(
                str(item)
                for item in labels
                if isinstance(item, str) and item.startswith("module:")
            )
        if not module_labels:
            issues.add(
                "module_label_missing",
                MEDIUM,
                "PR has no module:* label",
                pr=number,
                ref="labels",
                evidence={"labels": pr.get("labels") or []},
            )
        elif len(module_labels) > 1:
            issues.add(
                "module_label_multiple",
                MEDIUM,
                "PR has multiple module labels: " + ", ".join(module_labels),
                pr=number,
                ref=",".join(module_labels),
                evidence={"module_labels": module_labels},
            )

        # Superseded markers on a still-open PR.
        if flags.get("superseded") and state.lower() in ("open", ""):
            superseded_by = sorted(
                int(item) for item in (pr.get("superseded_by") or []) if isinstance(item, int)
            )
            markers = sorted(
                str(item) for item in (pr.get("superseded_markers") or []) if isinstance(item, str)
            )
            parts: list[str] = []
            if superseded_by:
                parts.append(
                    "superseded by open PR(s) " + ", ".join(f"#{item}" for item in superseded_by)
                )
            if markers:
                parts.append("markers " + ", ".join(markers))
            issues.add(
                "superseded_open",
                MEDIUM,
                "open PR is marked superseded (" + "; ".join(parts) + "); report-only, "
                "no close/merge/label action is taken",
                pr=number,
                ref=",".join(f"#{item}" for item in superseded_by) or "title/label-marker",
                evidence={"superseded_by": superseded_by, "superseded_markers": markers},
            )

        # Issue/PR mapping from the PR title.
        title = str(pr.get("title") or "")
        refs = sorted({int(match) for match in HASH_REF_RE.findall(title)})
        if not refs:
            issues.add(
                "issue_mapping_missing",
                LOW,
                "PR title has no #<number> issue/PR reference; mapping cannot be verified "
                "from the snapshot",
                pr=number,
                ref="title",
                evidence={"title": title},
            )
        else:
            # A title may reference an issue or another PR; the PR's own number is
            # not a cross-reference to itself.
            open_refs = sorted(
                ref for ref in refs if ref in open_numbers and ref != number
            )
            if open_refs:
                issues.add(
                    "pr_cross_reference",
                    INFO,
                    "PR title references open PR(s): "
                    + ", ".join(f"#{ref}" for ref in open_refs),
                    pr=number,
                    ref=",".join(f"#{ref}" for ref in open_refs),
                    evidence={"title_refs": refs, "open_pr_refs": open_refs},
                )


def audit_sha256sums(
    path: Path,
    issues: IssueCollector,
    counters: dict[str, int],
) -> dict[str, Any]:
    record: dict[str, Any] = {"path": str(path), "sha256": None, "kind": "sha256sums", "entries": 0}
    if not path.is_file():
        issues.add(
            "evidence_source_unreadable",
            HIGH,
            "SHA256SUMS file is missing or not a regular file",
            ref=str(path),
        )
        return record
    record["sha256"] = sha256_file(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        issues.add(
            "evidence_source_unreadable",
            HIGH,
            f"cannot read SHA256SUMS: {exc}",
            ref=str(path),
        )
        return record
    base = path.parent
    if not base.is_dir():
        issues.add(
            "evidence_base_missing",
            HIGH,
            "SHA256SUMS directory is missing",
            ref=str(path),
        )
        return record
    seen: set[str] = set()
    entries = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2 or not HEX64_RE.fullmatch(parts[0].lower()):
            issues.add(
                "evidence_entry_malformed",
                MEDIUM,
                f"malformed SHA256SUMS line {lineno}",
                ref=f"{path}:{lineno}",
                evidence={"line": stripped[:120]},
            )
            continue
        expected = parts[0].lower()
        rel = parts[1].strip()
        if rel.startswith("*"):
            rel = rel[1:]
        entries += 1
        key = ref_key(rel)
        if key in seen:
            issues.add(
                "duplicate_evidence_ref",
                MEDIUM,
                f"duplicate SHA256SUMS entry for {rel}",
                ref=f"{path}:{lineno}",
                evidence={"path": rel},
            )
            continue
        seen.add(key)
        target, error = resolve_ref(base, rel)
        if error == "missing" or error == "base_missing":
            issues.add(
                "missing_evidence_ref",
                HIGH,
                f"SHA256SUMS entry points to missing file: {rel}",
                ref=f"{path}:{lineno}",
                evidence={"path": rel},
            )
            continue
        if error is not None:
            issues.add(
                "evidence_path_escape",
                HIGH,
                f"SHA256SUMS entry rejected ({error}): {rel}",
                ref=f"{path}:{lineno}",
                evidence={"path": rel, "reason": error},
            )
            continue
        assert target is not None
        counters["evidence_refs_checked"] += 1
        counters["sha256_entries_checked"] += 1
        actual = sha256_file(target)
        if actual != expected:
            counters["sha256_mismatches"] += 1
            issues.add(
                "sha256_mismatch",
                HIGH,
                f"sha256 mismatch for {rel}: expected {expected} actual {actual}",
                ref=rel,
                evidence={"path": rel, "expected": expected, "actual": actual},
            )
    record["entries"] = entries
    return record


def _manifest_entries(data: Any) -> tuple[list[Any] | None, str, str | None]:
    """Parse manifest JSON shapes; returns (entries, base_dir, error)."""
    base_dir = "."
    if isinstance(data, list):
        return data, base_dir, None
    if isinstance(data, dict):
        raw_base = data.get("base_dir", ".")
        if not isinstance(raw_base, str) or (raw_base != "." and not is_safe_rel(raw_base)):
            return None, base_dir, "base_dir"
        base_dir = raw_base
        if isinstance(data.get("files"), list):
            return data["files"], base_dir, None
        if isinstance(data.get("evidence"), list):
            return data["evidence"], base_dir, None
        if "path" in data:
            return [data], base_dir, None
        return None, base_dir, "entries"
    return None, base_dir, "entries"


def audit_manifest(
    path: Path,
    open_numbers: set[int],
    issues: IssueCollector,
    counters: dict[str, int],
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "path": str(path),
        "sha256": None,
        "kind": "manifest",
        "base_dir": None,
        "entries": 0,
        "checked": 0,
    }
    if not path.is_file():
        issues.add(
            "manifest_unreadable",
            HIGH,
            "evidence manifest is missing or not a regular file",
            ref=str(path),
        )
        return record
    record["sha256"] = sha256_file(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        issues.add(
            "manifest_unreadable",
            HIGH,
            f"evidence manifest is not readable JSON: {exc}",
            ref=str(path),
        )
        return record
    entries, base_dir, error = _manifest_entries(data)
    record["base_dir"] = base_dir
    if error is not None or entries is None:
        issues.add(
            "manifest_unreadable",
            HIGH,
            f"evidence manifest has an unsupported shape ({error or 'entries'})",
            ref=str(path),
        )
        return record
    base = path.parent / base_dir
    if not base.is_dir():
        issues.add(
            "evidence_base_missing",
            HIGH,
            "evidence manifest base directory is missing: " + str(base),
            ref=str(path),
        )
        return record
    seen: set[str] = set()
    record["entries"] = len(entries)
    for index, raw_entry in enumerate(entries):
        if isinstance(raw_entry, str):
            entry: dict[str, Any] = {"path": raw_entry}
        elif isinstance(raw_entry, dict):
            entry = raw_entry
        else:
            issues.add(
                "evidence_entry_malformed",
                MEDIUM,
                f"manifest entry {index} is not a path string or object",
                ref=f"{path}:{index}",
            )
            continue
        ref = entry.get("path")
        if not isinstance(ref, str) or not ref:
            issues.add(
                "evidence_entry_malformed",
                MEDIUM,
                f"manifest entry {index} is missing a path string",
                ref=f"{path}:{index}",
            )
            continue
        key = ref_key(ref)
        if key in seen:
            issues.add(
                "duplicate_evidence_ref",
                MEDIUM,
                f"duplicate manifest entry for {ref}",
                ref=f"{path}:{index}",
                evidence={"path": ref},
            )
            continue
        seen.add(key)

        # Optional PR mapping fields (pr or prs).
        raw_prs: list[Any] = []
        if "pr" in entry:
            raw_prs.append(entry.get("pr"))
        if "prs" in entry:
            value = entry.get("prs")
            if isinstance(value, list):
                raw_prs.extend(value)
            else:
                raw_prs.append(value)
        for raw_pr in raw_prs:
            if not isinstance(raw_pr, int) or isinstance(raw_pr, bool) or raw_pr <= 0:
                issues.add(
                    "manifest_mapping_invalid",
                    LOW,
                    f"manifest entry {ref} has a non-integer pr/prs mapping: {raw_pr!r}",
                    ref=f"{path}:{index}",
                    evidence={"path": ref, "pr": raw_pr},
                )
            elif raw_pr not in open_numbers:
                issues.add(
                    "mapping_pr_missing",
                    MEDIUM,
                    f"manifest entry {ref} maps to PR #{raw_pr}, which is neither an open PR "
                    "nor a classified merged/closed-unmerged PR in the snapshot",
                    ref=ref,
                    evidence={"path": ref, "pr": raw_pr},
                )

        target, resolve_error = resolve_ref(base, ref)
        if resolve_error == "missing" or resolve_error == "base_missing":
            issues.add(
                "missing_evidence_ref",
                HIGH,
                f"evidence manifest ref is missing: {ref}",
                ref=f"{path}:{index}",
                evidence={"path": ref},
            )
            continue
        if resolve_error is not None:
            issues.add(
                "evidence_path_escape",
                HIGH,
                f"evidence manifest ref rejected ({resolve_error}): {ref}",
                ref=f"{path}:{index}",
                evidence={"path": ref, "reason": resolve_error},
            )
            continue
        assert target is not None
        counters["evidence_refs_checked"] += 1
        record["checked"] += 1
        expected = entry.get("sha256")
        if expected is None:
            issues.add(
                "evidence_ref_unhashed",
                LOW,
                f"evidence manifest ref has no sha256 (existence checked only): {ref}",
                ref=f"{path}:{index}",
                evidence={"path": ref},
            )
            continue
        if not isinstance(expected, str) or not HEX64_RE.fullmatch(expected.lower()):
            issues.add(
                "evidence_entry_malformed",
                MEDIUM,
                f"evidence manifest ref has a malformed sha256: {ref}",
                ref=f"{path}:{index}",
                evidence={"path": ref, "sha256": expected},
            )
            continue
        counters["sha256_entries_checked"] += 1
        actual = sha256_file(target)
        if actual != expected.lower():
            counters["sha256_mismatches"] += 1
            issues.add(
                "sha256_mismatch",
                HIGH,
                f"sha256 mismatch for manifest ref {ref}: expected {expected.lower()} "
                f"actual {actual}",
                ref=ref,
                evidence={"path": ref, "expected": expected.lower(), "actual": actual},
            )
    return record


def audit_docs_links(
    docs_root: Path,
    issues: IssueCollector,
    unknowns: set[str],
    *,
    max_doc_files: int = 300,
    max_links_per_file: int = 200,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "root": str(docs_root),
        "files_total": 0,
        "files_scanned": 0,
        "links_checked": 0,
        "files_truncated": False,
        "links_truncated": False,
    }
    if not docs_root.is_dir():
        issues.add(
            "docs_root_unreadable",
            MEDIUM,
            "docs root is missing or not a directory: " + str(docs_root),
            ref=str(docs_root),
        )
        return info
    md_files = sorted(path for path in docs_root.rglob("*.md") if path.is_file())
    info["files_total"] = len(md_files)
    limit_files = max(0, int(max_doc_files))
    limit_links = max(0, int(max_links_per_file))
    if len(md_files) > limit_files:
        info["files_truncated"] = True
        unknowns.add("docs:files_truncated")
        md_files = md_files[:limit_files]

    for md_file in md_files:
        info["files_scanned"] += 1
        try:
            lines = md_file.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            unknowns.add(f"docs:unreadable:{md_file}")
            continue
        in_fence = False
        file_links = 0
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            cleaned = INLINE_CODE_RE.sub("", line)
            for match in LINK_RE.finditer(cleaned):
                target = match.group(1) or match.group(2)
                if not target:
                    continue
                target = target.strip()
                if not target or target.startswith("#") or target.startswith("//"):
                    continue
                if target.startswith("/") or SCHEME_RE.match(target):
                    continue
                if "{" in target or "}" in target:
                    continue
                path_part = target.split("#", 1)[0].split("?", 1)[0]
                if not path_part:
                    continue
                if file_links >= limit_links:
                    info["links_truncated"] = True
                    unknowns.add("docs:links_truncated")
                    break
                file_links += 1
                info["links_checked"] += 1
                decoded = unquote(path_part)
                resolved = (md_file.parent / decoded).resolve()
                if not resolved.exists():
                    issues.add(
                        "broken_doc_link",
                        MEDIUM,
                        f"broken relative Markdown link in {md_file}:{lineno}: {target}",
                        ref=f"{md_file}:{lineno}",
                        evidence={
                            "source": str(md_file),
                            "line": lineno,
                            "target": target,
                            "resolved": str(resolved),
                        },
                    )
            else:
                continue
            if file_links >= limit_links:
                break
    return info


def summarize_d03_overlay(
    prs: list[dict[str, Any]], snapshot: Mapping[str, Any]
) -> dict[str, Any]:
    """Summarize the read-only D-03 overlay already computed in the snapshot."""
    overlays = [
        pr.get("d03_overlay") for pr in prs if isinstance(pr.get("d03_overlay"), Mapping)
    ]
    if not overlays:
        return {
            "status": "UNAVAILABLE",
            "note": "snapshot has no d03_overlay fields (legacy snapshot)",
        }
    requirements = Counter(
        str(item.get("operational_review_requirement")) for item in overlays
    )
    registered = Counter(
        "UNKNOWN"
        if item.get("d03_exception_registered") not in (True, False)
        else ("true" if item.get("d03_exception_registered") else "false")
        for item in overlays
    )
    critical_exception = Counter(
        "UNKNOWN"
        if item.get("d03_critical_exception") not in (True, False)
        else ("true" if item.get("d03_critical_exception") else "false")
        for item in overlays
    )
    register_entry_present = Counter(
        "UNKNOWN"
        if item.get("d03_register_entry_present") not in (True, False)
        else ("true" if item.get("d03_register_entry_present") else "false")
        for item in overlays
    )
    registration_source = Counter(
        str(item.get("d03_registration_source")) for item in overlays
    )
    d03_meta = snapshot.get("d03") if isinstance(snapshot.get("d03"), Mapping) else {}
    return {
        "status": "AVAILABLE",
        "prs_with_overlay": len(overlays),
        "formal_codeowner_approval": sum(
            1 for item in overlays if item.get("formal_codeowner_approval") is True
        ),
        "m1_exact_head_review": sum(
            1 for item in overlays if item.get("m1_exact_head_review") is True
        ),
        "d03_critical_exception": {
            "true": critical_exception["true"],
            "false": critical_exception["false"],
            "UNKNOWN": critical_exception["UNKNOWN"],
        },
        "d03_exception_registered": {
            "true": registered["true"],
            "false": registered["false"],
            "UNKNOWN": registered["UNKNOWN"],
        },
        "d03_critical_exception_true": critical_exception["true"],
        "d03_marker_present_true": sum(
            1 for item in overlays if item.get("d03_marker_present") is True
        ),
        "d03_register_entry_present": {
            "true": register_entry_present["true"],
            "false": register_entry_present["false"],
            "UNKNOWN": register_entry_present["UNKNOWN"],
        },
        "d03_registration_source": dict(sorted(registration_source.items())),
        "d03_exception_registered_true_requires_register": True,
        "operational_review_requirement": dict(sorted(requirements.items())),
        "d03_active_at_snapshot": d03_meta.get(
            "d03_active_at_snapshot", overlays[0].get("d03_active")
        ),
        "d03_status_source": d03_meta.get(
            "d03_status_source", overlays[0].get("d03_status_source")
        ),
        "d03_last_confirmed_at": d03_meta.get(
            "d03_last_confirmed_at", overlays[0].get("d03_last_confirmed_at")
        ),
        "d03_revocation_status": d03_meta.get(
            "d03_revocation_status", overlays[0].get("d03_revocation_status")
        ),
        "d03_early_return_status": d03_meta.get(
            "d03_early_return_status", overlays[0].get("d03_early_return_status")
        ),
        "d03_status_authority": d03_meta.get("status_authority"),
        "d03_expiry": d03_meta.get("expiry", overlays[0].get("d03_expiry")),
        "d03_expiry_rule": d03_meta.get("expiry_rule", overlays[0].get("d03_expiry_rule")),
        "changes_codeowners": False,
        "changes_rulesets": False,
        "changes_approval_pool": False,
        "changes_branch_protection": False,
        "note": "Derived read-only D-03 overlay summary; no CODEOWNERS/ruleset/"
        "approval-pool/branch-protection change.",
    }


def audit_hygiene(
    snapshot: Mapping[str, Any],
    *,
    snapshot_path: str | None = None,
    snapshot_sha256: str | None = None,
    sha256sums_paths: Iterable[str | Path] = (),
    manifest_paths: Iterable[str | Path] = (),
    docs_root: str | Path | None = None,
    max_doc_files: int = 300,
    max_links_per_file: int = 200,
    generated_at: str | None = None,
    freshness_baseline: Mapping[str, Any] | None = None,
    freshness_baseline_path: str | None = None,
    live_provider: Any = None,
    freshness_max_age_seconds: int = 3600,
) -> dict[str, Any]:
    """Build a report-only repo-hygiene-audit-v1 document.

    freshness_baseline (offline) compares that baseline to the audited snapshot.
    live_provider (injectable callable returning a snapshot) compares the audited
    snapshot to live state; failures become a freshness UNKNOWN overlay, never a
    crash or a guess.
    """
    if not isinstance(snapshot, Mapping) or snapshot.get("schema") != "github-pr-state-audit-v1":
        raise ValueError("snapshot schema must be github-pr-state-audit-v1")
    snapshot_dict = dict(snapshot)
    dag = build_dag(snapshot_dict)
    issues = IssueCollector()
    unknowns: set[str] = set()
    counters = {
        "evidence_refs_checked": 0,
        "sha256_entries_checked": 0,
        "sha256_mismatches": 0,
    }

    audit_pr_state(snapshot_dict, dag, issues, unknowns)
    open_numbers = _pr_evidence_numbers(snapshot_dict)
    prs = [pr for pr in snapshot_dict.get("prs", []) if isinstance(pr, dict)]
    open_pr_count = snapshot_dict.get("open_pr_count")
    if isinstance(open_pr_count, int) and open_pr_count != len(prs):
        unknowns.add("snapshot:prs_subset")
    for field in snapshot_dict.get("unknown_fields") or []:
        if isinstance(field, str):
            unknowns.add("snapshot:" + field)
    for field in dag.get("unknown_fields") or []:
        if isinstance(field, str):
            unknowns.add("snapshot:" + field)
    for node in dag.get("nodes", []):
        if not isinstance(node, dict):
            continue
        for field in node.get("unknown_fields") or []:
            if isinstance(field, str):
                unknowns.add(f"pr#{node.get('number')}:{field}")

    sha_inputs = [
        audit_sha256sums(Path(path), issues, counters) for path in sha256sums_paths
    ]
    manifest_inputs = [
        audit_manifest(Path(path), open_numbers, issues, counters)
        for path in manifest_paths
    ]
    docs_info: dict[str, Any] | None = None
    if docs_root is not None:
        docs_info = audit_docs_links(
            Path(docs_root),
            issues,
            unknowns,
            max_doc_files=max_doc_files,
            max_links_per_file=max_links_per_file,
        )

    freshness: dict[str, Any] | None = None
    freshness_mode: str | None = None
    if freshness_baseline is not None:
        freshness_mode = "baseline_to_snapshot"
        try:
            freshness = build_freshness_overlay(
                freshness_baseline,
                snapshot_dict,
                checked_at=snapshot_dict.get("collector_cutoff_at")
                or snapshot_dict.get("generated_at"),
                max_age_seconds=freshness_max_age_seconds,
                source={"baseline": freshness_baseline_path, "current": snapshot_path},
            )
        except ValueError as exc:
            freshness = unknown_freshness(
                str(exc),
                baseline=freshness_baseline,
                checked_at=snapshot_dict.get("collector_cutoff_at")
                or snapshot_dict.get("generated_at"),
                max_age_seconds=freshness_max_age_seconds,
                source={"baseline": freshness_baseline_path, "current": snapshot_path},
            )
        if freshness.get("status") == UNKNOWN:
            issues.add(
                "freshness_unknown",
                MEDIUM,
                "freshness baseline could not be compared: "
                + str(freshness.get("reason") or "unknown"),
                ref="freshness",
                evidence={"mode": freshness_mode, "reason": freshness.get("reason")},
            )
    elif live_provider is not None:
        freshness_mode = "snapshot_to_live"
        try:
            live_snapshot = live_provider()
            if not isinstance(live_snapshot, Mapping):
                raise ValueError("live provider did not return a snapshot")
            freshness = build_freshness_overlay(
                snapshot_dict,
                live_snapshot,
                checked_at=live_snapshot.get("collector_cutoff_at")
                or live_snapshot.get("generated_at")
                or utc_now(),
                max_age_seconds=freshness_max_age_seconds,
                source={"baseline": snapshot_path, "current": "live"},
            )
        except Exception as exc:  # noqa: BLE001 - API/provider failure becomes UNKNOWN
            reason = redact(str(exc), None)[:200] or type(exc).__name__
            freshness = unknown_freshness(
                reason,
                baseline=snapshot_dict,
                max_age_seconds=freshness_max_age_seconds,
                source={"baseline": snapshot_path, "current": "live"},
            )
            issues.add(
                "freshness_unknown",
                MEDIUM,
                "live freshness check failed; snapshot freshness is UNKNOWN: " + reason,
                ref="freshness",
                evidence={"mode": freshness_mode, "reason": reason},
            )
        else:
            if freshness.get("status") == UNKNOWN:
                issues.add(
                    "freshness_unknown",
                    MEDIUM,
                    "freshness overlay is UNKNOWN: " + str(freshness.get("reason") or "unknown"),
                    ref="freshness",
                    evidence={"mode": freshness_mode, "reason": freshness.get("reason")},
                )
            elif freshness.get("stale_snapshot") is True:
                issues.add(
                    "stale_snapshot",
                    MEDIUM,
                    "audited snapshot is stale relative to live state: "
                    + ", ".join(str(item) for item in freshness.get("stale_reasons") or []),
                    ref="snapshot",
                    evidence={
                        "mode": freshness_mode,
                        "stale_reasons": freshness.get("stale_reasons"),
                        "snapshot_age": freshness.get("snapshot_age"),
                        "checked_at": freshness.get("checked_at"),
                    },
                )
    if freshness is not None:
        for field in freshness.get("unknown_fields") or []:
            if isinstance(field, str):
                unknowns.add("freshness:" + field)
        if freshness.get("status") == UNKNOWN:
            unknowns.add("freshness:UNKNOWN")

    sorted_issues = sorted(
        issues.items,
        key=lambda item: (
            item["pr"] if isinstance(item["pr"], int) else -1,
            item["check"],
            item["ref"] or "",
            item["message"],
            json.dumps(item["evidence"], sort_keys=True),
        ),
    )
    final_issues: list[dict[str, Any]] = []
    for index, item in enumerate(sorted_issues, 1):
        group_id = CHECK_TO_GROUP.get(item["check"], "other")
        group = FINDING_GROUPS[group_id]
        final_issues.append(
            {
                "id": f"HYG-{index:04d}",
                "check": item["check"],
                "group": group_id,
                "disposition": group["disposition"],
                "security_defect": bool(group["security_defect"]),
                "severity": item["severity"],
                "pr": item["pr"],
                "ref": item["ref"],
                "message": item["message"],
                "evidence": item["evidence"],
            }
        )

    check_counts = Counter(issue["check"] for issue in final_issues)
    mapped_checks = set(CHECK_TO_GROUP)
    finding_groups: list[dict[str, Any]] = []
    for group_id in FINDING_GROUP_ORDER:
        spec = FINDING_GROUPS[group_id]
        if group_id == "other":
            other_by_check = {
                check: count
                for check, count in sorted(check_counts.items())
                if check not in mapped_checks
            }
            group_by_check = other_by_check
            group_count = sum(other_by_check.values())
        else:
            group_by_check = {
                check: check_counts.get(check, 0)
                for check in spec["checks"]
                if check_counts.get(check, 0)
            }
            group_count = sum(group_by_check.values())
        finding_groups.append(
            {
                "group": group_id,
                "count": group_count,
                "by_check": group_by_check,
                "disposition": spec["disposition"],
                "security_defect": bool(spec["security_defect"]),
                "note": spec["note"],
            }
        )
    group_counts = {entry["group"]: entry["count"] for entry in finding_groups}

    by_severity = {severity: 0 for severity in SEVERITIES}
    for issue in final_issues:
        by_severity[issue["severity"]] += 1
    by_check = dict(sorted(check_counts.items()))
    d03_summary = summarize_d03_overlay(prs, snapshot_dict)
    raw_classification = (
        snapshot_dict.get("pr_classification")
        if isinstance(snapshot_dict.get("pr_classification"), Mapping)
        else None
    )
    classification_summary: object = UNKNOWN
    if raw_classification is not None:
        classification_summary = {
            "open": raw_classification.get("open", UNKNOWN),
            "merged": raw_classification.get("merged", UNKNOWN),
            "closed_unmerged": raw_classification.get("closed_unmerged", UNKNOWN),
            "closed_total": raw_classification.get("closed_total", UNKNOWN),
            "total": raw_classification.get("total", UNKNOWN),
            "tracked": dict(raw_classification.get("tracked") or {})
            if isinstance(raw_classification.get("tracked"), Mapping)
            else {},
        }
    pr_state_summary = {
        "open_pr_count": open_pr_count,
        "open_issue_count": snapshot_dict.get("open_issue_count", UNKNOWN),
        "issue_count": snapshot_dict.get("issue_count", UNKNOWN),
        "priority_counts": snapshot_dict.get("priority_counts", UNKNOWN),
        "issue_priority_counts": snapshot_dict.get("issue_priority_counts", UNKNOWN),
        "pr_classification": classification_summary,
        "review_summary": snapshot_dict.get("review_summary", UNKNOWN),
    }
    summary = {
        "issues_total": len(final_issues),
        "by_severity": by_severity,
        "by_check": by_check,
        "group_counts": group_counts,
        "security_defect_findings": sum(
            1 for issue in final_issues if issue.get("security_defect") is True
        ),
        "prs_audited": len(prs),
        "open_issue_count": snapshot_dict.get("open_issue_count", UNKNOWN),
        "issue_count": snapshot_dict.get("issue_count", UNKNOWN),
        "pr_classification": classification_summary,
        "priority_counts": snapshot_dict.get("priority_counts", UNKNOWN),
        "evidence_refs_checked": counters["evidence_refs_checked"],
        "sha256_entries_checked": counters["sha256_entries_checked"],
        "sha256_mismatches": counters["sha256_mismatches"],
        "docs_files_scanned": docs_info["files_scanned"] if docs_info else 0,
        "docs_links_checked": docs_info["links_checked"] if docs_info else 0,
        "freshness_status": freshness.get("status")
        if isinstance(freshness, Mapping)
        else None,
        "stale_snapshot": freshness.get("stale_snapshot")
        if isinstance(freshness, Mapping)
        else None,
        "unknown_count": len(unknowns),
    }

    return {
        "schema": SCHEMA,
        "generated_at": generated_at or utc_now(),
        "snapshot": {
            "path": snapshot_path,
            "sha256": snapshot_sha256,
            "schema": snapshot_dict.get("schema"),
            "repo": snapshot_dict.get("repo"),
            "main_sha": snapshot_dict.get("main_sha"),
            "generated_at": snapshot_dict.get("generated_at"),
            "collector_cutoff_at": snapshot_dict.get("collector_cutoff_at")
            or snapshot_dict.get("generated_at"),
            "snapshot_is_point_in_time": snapshot_dict.get(
                "snapshot_is_point_in_time", True
            ),
            "post_snapshot_changes_unknown": snapshot_dict.get(
                "post_snapshot_changes_unknown", True
            ),
            "open_pr_count": open_pr_count,
            "pr_count": len(prs),
            "open_issue_count": snapshot_dict.get("open_issue_count", UNKNOWN),
            "issue_count": snapshot_dict.get("issue_count", UNKNOWN),
            "closed_pr_count": snapshot_dict.get("closed_pr_count", UNKNOWN),
            "merged_pr_count": snapshot_dict.get("merged_pr_count", UNKNOWN),
            "closed_unmerged_pr_count": snapshot_dict.get(
                "closed_unmerged_pr_count", UNKNOWN
            ),
            "priority_counts": snapshot_dict.get("priority_counts", UNKNOWN),
            "issue_priority_counts": snapshot_dict.get("issue_priority_counts", UNKNOWN),
            "accepted": snapshot_dict.get("accepted"),
        },
        "inputs": {
            "sha256sums": sha_inputs,
            "manifests": manifest_inputs,
            "docs": docs_info,
        },
        "policy": {
            "report_only": True,
            "auto_fix": False,
            "auto_approve": False,
            "auto_merge": False,
            "auto_label": False,
            "accepted": False,
        },
        "finding_groups": finding_groups,
        "d03_overlay_summary": d03_summary,
        "pr_state_summary": pr_state_summary,
        "freshness": freshness,
        "freshness_mode": freshness_mode,
        "summary": summary,
        "issues": final_issues,
        "unknowns": sorted(unknowns),
        "accepted": False,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Report-only repository hygiene audit")
    parser.add_argument("--snapshot", required=True, help="github-pr-state-audit-v1 JSON path")
    parser.add_argument(
        "--sha256sums",
        action="append",
        default=[],
        help="SHA256SUMS path; repeatable (paths relative to the SHA256SUMS directory)",
    )
    parser.add_argument(
        "--manifest",
        action="append",
        default=[],
        help="evidence manifest JSON path; repeatable",
    )
    parser.add_argument("--docs-root", default=None, help="optional docs root for link checks")
    parser.add_argument("--max-doc-files", type=int, default=300, help="docs file scan bound")
    parser.add_argument(
        "--max-links-per-file", type=int, default=200, help="per-file link scan bound"
    )
    parser.add_argument(
        "--freshness-baseline",
        default=None,
        help="offline baseline snapshot path; add freshness overlay baseline -> audited snapshot",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="fetch a live read-only snapshot and add freshness overlay audited snapshot -> live",
    )
    parser.add_argument(
        "--freshness-max-age",
        type=int,
        default=3600,
        help="snapshot age seconds after which a freshness overlay is stale",
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help="repository owner/name for --live")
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
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout seconds")
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="bounded concurrent PR fetch workers for --live (1-16; default 1)",
    )
    parser.add_argument("--out", default=None, help="output JSON path (stdout when omitted)")
    return parser.parse_args(argv)


def _make_live_provider(args: argparse.Namespace):
    def provider() -> dict[str, Any]:
        return audit_repo(
            args.repo,
            fetch_files=True,
            timeout=args.timeout,
            workers=args.workers,
            ancestry_provider=args.ancestry_provider,
            local_git_root=args.local_git_root,
            d03_register=args.d03_register,
            fetch_governance=not args.no_governance,
        )

    return provider


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.live and args.freshness_baseline is not None:
            print(
                json.dumps(
                    {
                        "error": {
                            "kind": "usage",
                            "message": "use --live or --freshness-baseline, not both",
                        }
                    }
                ),
                file=sys.stderr,
            )
            return 2
        snapshot, snapshot_path, snapshot_sha = load_snapshot(args.snapshot)
        baseline: dict[str, Any] | None = None
        baseline_path: str | None = None
        if args.freshness_baseline is not None:
            baseline, baseline_path, _ = load_snapshot(args.freshness_baseline)
        live_provider = _make_live_provider(args) if args.live else None
        report = audit_hygiene(
            snapshot,
            snapshot_path=snapshot_path,
            snapshot_sha256=snapshot_sha,
            sha256sums_paths=args.sha256sums,
            manifest_paths=args.manifest,
            docs_root=args.docs_root,
            max_doc_files=args.max_doc_files,
            max_links_per_file=args.max_links_per_file,
            freshness_baseline=baseline,
            freshness_baseline_path=baseline_path,
            live_provider=live_provider,
            freshness_max_age_seconds=args.freshness_max_age,
        )
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.out:
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(text, encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return 0
    except (OSError, ValueError) as exc:
        payload = {"error": {"kind": "hygiene_audit_error", "message": str(exc)[:300]}}
        print(json.dumps(payload, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
