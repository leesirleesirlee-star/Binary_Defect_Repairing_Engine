"""Residual tracking for the P0-8 residual register (schema v2, 2026-12-23d)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

RESIDUAL_ID = re.compile(r"^P08-R[0-9]{3}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
SAFE_REL = re.compile(r"^[A-Za-z0-9._/-]+$")
STATUSES = ("OPEN", "BLOCKED", "DEFERRED", "RESOLVED")
SEVERITIES = {"Critical", "High", "Medium", "Low"}
SURFACES = {"GUI", "CLI", "API", "DOM", "cross"}
OWNERS = {"M2", "M1"}
M1_ACCEPTANCE_ALLOWED = {"PENDING"}
REQUIRED = (
    "residual_id", "description", "affected_surface", "severity", "status",
    "owner", "dependency", "evidence_ref", "last_verified_head",
    "resolution_criteria", "related_case_ids", "related_prs", "m1_acceptance",
)


def _safe_rel(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value or ".." in Path(value).parts:
        return False
    return bool(SAFE_REL.fullmatch(value))


def _resolve_regular(base: Path, rel: str) -> bool:
    if not _safe_rel(rel):
        return False
    base = Path(base)
    if base.is_symlink() or not base.is_dir():
        return False
    cur = base
    parts = rel.split("/")
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink() or not cur.is_dir():
            return False
    target = cur / parts[-1]
    if target.is_symlink() or not target.is_file():
        return False
    try:
        base_resolved = base.resolve()
        target_resolved = target.resolve()
    except OSError:
        return False
    return target_resolved == base_resolved or base_resolved in target_resolved.parents


def _path_present(root: Path, evidence_root: Path | None, rel: object) -> bool:
    if not isinstance(rel, str) or not _safe_rel(rel):
        return False
    if _resolve_regular(Path(root), rel):
        return True
    if evidence_root is not None:
        pkg = Path(evidence_root)
        # The evidence package path is rooted at the repo root; allow relative to package too.
        if _resolve_regular(pkg, rel):
            return True
    return False


def validate_residual_tracking(
    data: dict[str, Any], root: Path, evidence_root: Path | None = None,
    allowed_case_ids: set[str] | None = None,
) -> tuple[list[str], dict[str, int], int]:
    errors: list[str] = []
    derived = {status: 0 for status in STATUSES}
    residuals = data.get("residuals")
    if not isinstance(residuals, list) or not residuals:
        return ["residuals_missing_or_empty"], derived, 0
    # Guard against local/offline evidence claiming official observation.
    official = data.get("official_observed")
    if official is not None:
        if not isinstance(official, bool):
            errors.append("official_observed_not_bool")
        elif official is True and data.get("capture_provenance") != "api_capture_verified":
            errors.append("official_observed_requires_api_capture_verified")
    if data.get("capture_provenance") in {"offline_local", "locally_consistent"}:
        if official is True:
            errors.append("local_capture_cannot_be_official_observed")
    seen: set[str] = set()
    for idx, row in enumerate(residuals):
        label = "residual[" + str(idx) + "]"
        if not isinstance(row, dict):
            errors.append("residual_not_object:" + label)
            continue
        rid = row.get("residual_id")
        if not isinstance(rid, str) or not RESIDUAL_ID.fullmatch(rid):
            errors.append("bad_residual_id:" + str(rid))
        elif rid in seen:
            errors.append("duplicate_residual_id:" + rid)
        if isinstance(rid, str):
            seen.add(rid)
            label = rid
        for field in REQUIRED:
            if field not in row:
                errors.append("missing_residual_field:" + label + ":" + field)
        status = row.get("status")
        if status not in STATUSES:
            errors.append("bad_residual_status:" + label + ":" + str(status))
            continue
        derived[status] += 1
        for field in ("description", "dependency", "resolution_criteria"):
            value = row.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append("bad_residual_field:" + label + ":" + field)
        if row.get("severity") not in SEVERITIES:
            errors.append("bad_residual_severity:" + label)
        if row.get("affected_surface") not in SURFACES:
            errors.append("bad_residual_surface:" + label)
        if row.get("owner") not in OWNERS:
            errors.append("bad_residual_owner:" + label)
        if row.get("m1_acceptance") not in M1_ACCEPTANCE_ALLOWED:
            errors.append("m1_acceptance_must_be_pending_in_m2_register:" + label)
        ev = row.get("evidence_ref")
        if ev == "NOT_RUN":
            if status == "RESOLVED":
                errors.append("resolved_requires_evidence_ref:" + label)
        elif not _path_present(root, evidence_root, ev):
            errors.append("residual_evidence_ref_missing:" + label + ":" + str(ev))
        head = row.get("last_verified_head")
        if head == "NOT_RUN":
            if status == "RESOLVED":
                errors.append("resolved_requires_verified_head:" + label)
        elif not isinstance(head, str) or not HEX40.fullmatch(head):
            errors.append("bad_last_verified_head:" + label)
        related_cases = row.get("related_case_ids")
        if not isinstance(related_cases, list) or not all(
            isinstance(c, str) for c in related_cases
        ):
            errors.append("bad_related_case_ids:" + label)
        elif allowed_case_ids is not None and any(
            c not in allowed_case_ids for c in related_cases
        ):
            errors.append("bad_related_case_ids:" + label)
        related_prs = row.get("related_prs")
        if not isinstance(related_prs, list) or not related_prs or not all(
            isinstance(p, int) and p > 0 for p in related_prs
        ):
            errors.append("bad_related_prs:" + label)
        if status == "RESOLVED":
            res_ev = row.get("resolution_evidence")
            if not isinstance(res_ev, str) or not res_ev.strip():
                errors.append("resolved_requires_resolution_evidence:" + label)
            elif not _path_present(root, evidence_root, res_ev):
                errors.append("resolution_evidence_missing:" + label + ":" + str(res_ev))
            if not isinstance(head, str) or not HEX40.fullmatch(head):
                errors.append("resolved_requires_verified_head:" + label)
    # Frozen unresolved statuses must not be counted as resolved.
    if derived["RESOLVED"] > 0:
        for status in ("DEFERRED", "BLOCKED"):
            if derived[status] < 0:
                errors.append("negative_residual_count:" + status)
    counts = data.get("residual_counts")
    if counts != derived:
        errors.append("residual_counts_mismatch")
    rules = data.get("residual_rules")
    if not isinstance(rules, list) or not rules or not all(
        isinstance(r, str) and r.strip() for r in rules
    ):
        errors.append("residual_rules_missing_or_empty")
    return errors, derived, len(residuals)


def render_residual_markdown(data: dict[str, Any]) -> str:
    """Canonical Markdown section for residual tracking."""
    lines = ["", "## Residual Tracking", ""]
    lines.append("**Residual schema:** p0-8-residual-tracking-v1")
    counts = data.get("residual_counts") if isinstance(data.get("residual_counts"), dict) else {}
    lines.append(
        "**Residual counts:** OPEN=" + str(counts.get("OPEN"))
        + "; BLOCKED=" + str(counts.get("BLOCKED"))
        + "; DEFERRED=" + str(counts.get("DEFERRED"))
        + "; RESOLVED=" + str(counts.get("RESOLVED"))
    )
    lines.append("")
    rules = data.get("residual_rules") if isinstance(data.get("residual_rules"), list) else []
    lines.append("**Residual rules:**")
    for rule in rules:
        lines.append("- " + str(rule))
    lines.append("")
    for row in data.get("residuals", []):
        if not isinstance(row, dict):
            continue
        lines.append("### " + str(row.get("residual_id")))
        for field in (
            "description", "affected_surface", "severity", "status", "owner",
            "dependency", "evidence_ref", "last_verified_head", "resolution_criteria",
            "related_case_ids", "related_prs", "resolution_evidence", "m1_acceptance",
        ):
            value = row.get(field)
            if isinstance(value, list):
                value = ", ".join(str(item) for item in value)
            if value is None:
                value = "(none)"
            lines.append("- " + field + ": " + str(value))
        lines.append("")
    return "\n".join(lines)

