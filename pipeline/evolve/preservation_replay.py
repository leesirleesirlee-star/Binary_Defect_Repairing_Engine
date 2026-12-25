"""P2-1 S4 preservation-replay record validation (research only).

Plan 44 P2-1 requires preservation replay: previously passing tasks, new
mechanism cases and boundary/negative cases are re-run against a frozen
baseline so a candidate cannot gain a headline score by silently losing old
capabilities. This module validates a declared preservation-replay record,
computes lost/new capabilities with explicit denominators and never grants
promotion; human approval remains separate.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

PRESERVATION_REPLAY_SCHEMA_VERSION = "PreservationReplayV1"
PRESERVATION_REPLAY_RECORD_SCHEMA_VERSION = "PreservationReplayRecordV1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_CATEGORIES = {"historical_passed", "new_mechanisms", "boundary_negative"}
_STATUSES = {"pass", "fail", "not_run", "unsupported", "uncertain", "budget_exhausted"}
_CASE_KEYS = {"case_id", "baseline_status", "candidate_status", "evidence_sha256"}
_REQUIRED = {
    "schema_version",
    "replay_id",
    "baseline_id",
    "candidate_id",
    "candidate_sha256",
    "frozen_baseline_sha256",
    "replay_set_sha256",
    "same_budget",
    "categories",
}


class PreservationReplayError(ValueError):
    """Stable fail-closed error for preservation-replay validation."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _keys(value: Any, expected: set[str], code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise PreservationReplayError("invalid_record", "expected object")
    got = set(value)
    if got != expected:
        raise PreservationReplayError(
            code, f"missing={sorted(expected - got)} extra={sorted(got - expected)}"
        )
    return value


def _hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise PreservationReplayError("invalid_hash", field)
    return value


def _text(value: Any, field: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PreservationReplayError("invalid_field", field)
    if pattern is not None and not pattern.fullmatch(value):
        raise PreservationReplayError("invalid_slug", field)
    return value


def _validate_cases(value: Any, category: str) -> list[dict[str, str]]:
    if not isinstance(value, list) or not value:
        raise PreservationReplayError("missing_category_cases", category)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for idx, raw in enumerate(value):
        item = _keys(raw, _CASE_KEYS, "invalid_case")
        case_id = _text(item["case_id"], f"{category}[{idx}].case_id")
        if case_id in seen:
            raise PreservationReplayError("duplicate_case_id", case_id)
        seen.add(case_id)
        baseline = item["baseline_status"]
        candidate = item["candidate_status"]
        if baseline not in _STATUSES:
            raise PreservationReplayError("invalid_status", f"baseline:{baseline}")
        if candidate not in _STATUSES:
            raise PreservationReplayError("invalid_status", f"candidate:{candidate}")
        out.append(
            {
                "case_id": case_id,
                "baseline_status": baseline,
                "candidate_status": candidate,
                "evidence_sha256": _hex(
                    item["evidence_sha256"], f"{category}[{idx}].evidence_sha256"
                ),
            }
        )
    return out


def validate_preservation_replay(record: Any) -> dict[str, Any]:
    """Validate a preservation-replay record; compute lost/new capabilities."""
    p = _keys(record, _REQUIRED, "invalid_record")
    if p["schema_version"] != PRESERVATION_REPLAY_SCHEMA_VERSION:
        raise PreservationReplayError("unsupported_schema", str(p["schema_version"]))
    if p["same_budget"] is not True:
        raise PreservationReplayError("budget_mismatch", "same_budget must be true")
    replay_id = _text(p["replay_id"], "replay_id", _SLUG)
    baseline_id = _text(p["baseline_id"], "baseline_id", _SLUG)
    candidate_id = _text(p["candidate_id"], "candidate_id", _SLUG)
    if candidate_id == baseline_id:
        raise PreservationReplayError("candidate_equals_baseline", "candidate_id")
    candidate_sha = _hex(p["candidate_sha256"], "candidate_sha256")
    frozen_sha = _hex(p["frozen_baseline_sha256"], "frozen_baseline_sha256")
    replay_set_sha = _hex(p["replay_set_sha256"], "replay_set_sha256")
    if candidate_sha == frozen_sha:
        raise PreservationReplayError("candidate_equals_baseline", "sha256")
    cats = _keys(p["categories"], _CATEGORIES, "invalid_categories")
    normalized_categories = {
        name: _validate_cases(cats[name], name) for name in sorted(_CATEGORIES)
    }
    all_cases = [c for name in sorted(_CATEGORIES) for c in normalized_categories[name]]
    seen: set[str] = set()
    for c in all_cases:
        if c["case_id"] in seen:
            raise PreservationReplayError("duplicate_case_id", c["case_id"])
        seen.add(c["case_id"])

    lost: list[dict[str, str]] = []
    gained: list[dict[str, str]] = []
    preserved: list[str] = []
    unchanged_not_pass: list[str] = []
    for c in all_cases:
        b, k = c["baseline_status"], c["candidate_status"]
        if b == "pass" and k != "pass":
            lost.append(c)
        elif b != "pass" and k == "pass":
            gained.append(c)
        elif b == "pass" and k == "pass":
            preserved.append(c["case_id"])
        else:
            unchanged_not_pass.append(c["case_id"])

    normalized = {
        "schema_version": PRESERVATION_REPLAY_SCHEMA_VERSION,
        "replay_id": replay_id,
        "baseline_id": baseline_id,
        "candidate_id": candidate_id,
        "candidate_sha256": candidate_sha,
        "frozen_baseline_sha256": frozen_sha,
        "replay_set_sha256": replay_set_sha,
        "same_budget": True,
        "categories": normalized_categories,
    }
    replay_sha = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": PRESERVATION_REPLAY_RECORD_SCHEMA_VERSION,
        "replay_sha256": replay_sha,
        "replay_id": replay_id,
        "baseline_id": baseline_id,
        "candidate_id": candidate_id,
        "preservation_ok": len(lost) == 0,
        "promotion_authorized": False,
        "human_review_required": True,
        "counts": {
            "total": len(all_cases),
            "preserved": len(preserved),
            "lost": len(lost),
            "gained": len(gained),
            "unchanged_not_pass": len(unchanged_not_pass),
            "by_category": {name: len(normalized_categories[name]) for name in sorted(_CATEGORIES)},
        },
        "lost_capabilities": lost,
        "gained_capabilities": gained,
        "preserved_case_ids": preserved,
        "unchanged_not_pass_case_ids": unchanged_not_pass,
        "checks": [
            "schema_fields_exact",
            "same_budget_declared",
            "all_three_categories_present",
            "case_ids_globally_unique",
            "statuses_in_closed_enum",
            "lost_capabilities_recorded",
            "denominators_explicit",
        ],
        "limitations": [
            "Record validation and calculation only; no benchmark execution or "
            "evidence-byte verification.",
            "preservation_ok means no baseline-pass case became non-pass in the declared "
            "replay set; it does not authorize promotion or prove production safety.",
            "Human approval and rollback verification remain separate; "
            "promotion_authorized is always false here.",
        ],
    }
