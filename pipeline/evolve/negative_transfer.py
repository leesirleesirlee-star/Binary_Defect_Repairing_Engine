"""P1-7 S3 negative-transfer evaluation validator (research only).

Plan 44 P1-7 requires applicability judgement and negative-transfer evaluation
for experience memory. This module validates a declared source-vs-target
evaluation record, applies the baseline fallback on applicability mismatch and
derives POSITIVE_TRANSFER / NEGATIVE_TRANSFER / NO_EFFECT / INCONCLUSIVE with
explicit denominators. It does not execute cases, verify evidence bytes, read
hidden truth or authorize promotion.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

NEGATIVE_TRANSFER_SCHEMA_VERSION = "NegativeTransferEvalV1"
NEGATIVE_TRANSFER_RECORD_SCHEMA_VERSION = "NegativeTransferEvalRecordV1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_STATUSES = {"pass", "fail", "not_run", "unsupported", "uncertain", "budget_exhausted"}
_DOMAINS = {"source", "target"}
_TOP_KEYS = {
    "schema_version",
    "evaluation_id",
    "experience_id",
    "experience_sha256",
    "baseline_id",
    "baseline_sha256",
    "source_domain",
    "target_domain",
    "frozen_eval_set_sha256",
    "same_budget",
    "applicability_policy",
    "cases",
}
_POLICY_KEYS = {"predicate_sha256", "exact_match_required", "fallback_on_mismatch"}
_CASE_KEYS = {
    "case_id",
    "domain",
    "applicability_checked",
    "baseline_outcome",
    "memory_outcome",
    "evidence_sha256",
}


class NegativeTransferError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _keys(value: Any, expected: set[str], code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise NegativeTransferError("invalid_record", "expected object")
    got = set(value)
    if got != expected:
        raise NegativeTransferError(
            code, f"missing={sorted(expected - got)} extra={sorted(got - expected)}"
        )
    return value


def _hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise NegativeTransferError("invalid_hash", field)
    return value


def _text(value: Any, field: str, pattern: re.Pattern[str] | None = None) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NegativeTransferError("invalid_field", field)
    if pattern is not None and not pattern.fullmatch(value):
        raise NegativeTransferError("invalid_slug", field)
    return value


def _validate_case(raw: Any, idx: int, fallback_baseline: bool) -> dict[str, Any]:
    item = _keys(raw, _CASE_KEYS, "invalid_case")
    case_id = _text(item["case_id"], f"cases[{idx}].case_id")
    domain = item["domain"]
    if domain not in _DOMAINS:
        raise NegativeTransferError("invalid_domain", str(domain))
    checked = item["applicability_checked"]
    if not isinstance(checked, bool):
        raise NegativeTransferError("invalid_field", f"cases[{idx}].applicability_checked")
    baseline = item["baseline_outcome"]
    memory = item["memory_outcome"]
    if baseline not in _STATUSES:
        raise NegativeTransferError("invalid_status", f"baseline:{baseline}")
    if memory not in _STATUSES:
        raise NegativeTransferError("invalid_status", f"memory:{memory}")
    if not checked:
        if not fallback_baseline:
            raise NegativeTransferError("applicability_unchecked", case_id)
        memory = baseline
    return {
        "case_id": case_id,
        "domain": domain,
        "applicability_checked": checked,
        "baseline_outcome": baseline,
        "memory_outcome": memory,
        "evidence_sha256": _hex(item["evidence_sha256"], f"cases[{idx}].evidence_sha256"),
    }


def validate_negative_transfer(record: Any) -> dict[str, Any]:
    """Validate source/target evaluation and derive bounded transfer status."""
    p = _keys(record, _TOP_KEYS, "invalid_record")
    if p["schema_version"] != NEGATIVE_TRANSFER_SCHEMA_VERSION:
        raise NegativeTransferError("unsupported_schema", str(p["schema_version"]))
    if p["same_budget"] is not True:
        raise NegativeTransferError("budget_mismatch", "same_budget must be true")
    source = _text(p["source_domain"], "source_domain")
    target = _text(p["target_domain"], "target_domain")
    if source == target:
        raise NegativeTransferError("same_domain", "source and target must differ")
    experience_id = _text(p["experience_id"], "experience_id", _SLUG)
    baseline_id = _text(p["baseline_id"], "baseline_id", _SLUG)
    experience_sha = _hex(p["experience_sha256"], "experience_sha256")
    baseline_sha = _hex(p["baseline_sha256"], "baseline_sha256")
    if experience_sha == baseline_sha:
        raise NegativeTransferError("artifact_mismatch", "experience equals baseline")
    eval_set_sha = _hex(p["frozen_eval_set_sha256"], "frozen_eval_set_sha256")
    policy = _keys(p["applicability_policy"], _POLICY_KEYS, "invalid_applicability_policy")
    _hex(policy["predicate_sha256"], "applicability_policy.predicate_sha256")
    if policy["exact_match_required"] is not True:
        raise NegativeTransferError("exact_match_required", "applicability policy")
    if policy["fallback_on_mismatch"] != "baseline":
        raise NegativeTransferError("fallback_not_baseline", "applicability policy")
    raw_cases = p["cases"]
    if not isinstance(raw_cases, list) or not raw_cases:
        raise NegativeTransferError("missing_cases", "cases")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    domains_present: set[str] = set()
    for idx, raw in enumerate(raw_cases):
        case = _validate_case(raw, idx, True)
        if case["case_id"] in seen:
            raise NegativeTransferError("duplicate_case_id", case["case_id"])
        seen.add(case["case_id"])
        domains_present.add(case["domain"])
        cases.append(case)
    if domains_present != _DOMAINS:
        raise NegativeTransferError("missing_domain_cases", "both source and target required")

    def summarize(domain: str) -> dict[str, Any]:
        rows = [c for c in cases if c["domain"] == domain]
        gained = [
            c for c in rows if c["baseline_outcome"] != "pass" and c["memory_outcome"] == "pass"
        ]
        lost = [
            c for c in rows if c["baseline_outcome"] == "pass" and c["memory_outcome"] != "pass"
        ]
        inconclusive = [
            c
            for c in rows
            if c["baseline_outcome"] in {"not_run", "uncertain", "budget_exhausted"}
            or c["memory_outcome"] in {"not_run", "uncertain", "budget_exhausted"}
        ]
        return {
            "total": len(rows),
            "gained": len(gained),
            "lost": len(lost),
            "inconclusive": len(inconclusive),
            "gained_case_ids": [c["case_id"] for c in gained],
            "lost_case_ids": [c["case_id"] for c in lost],
        }

    s = summarize("source")
    t = summarize("target")
    if t["lost"] > 0:
        status = "NEGATIVE_TRANSFER"
    elif t["inconclusive"] > 0:
        status = "INCONCLUSIVE"
    elif t["gained"] > 0:
        status = "POSITIVE_TRANSFER"
    else:
        status = "NO_EFFECT"
    normalized = {
        "schema_version": NEGATIVE_TRANSFER_SCHEMA_VERSION,
        "evaluation_id": _text(p["evaluation_id"], "evaluation_id", _SLUG),
        "experience_id": experience_id,
        "experience_sha256": experience_sha,
        "baseline_id": baseline_id,
        "baseline_sha256": baseline_sha,
        "source_domain": source,
        "target_domain": target,
        "frozen_eval_set_sha256": eval_set_sha,
        "same_budget": True,
        "applicability_policy": {
            "predicate_sha256": policy["predicate_sha256"],
            "exact_match_required": True,
            "fallback_on_mismatch": "baseline",
        },
        "cases": cases,
    }
    record_sha = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": NEGATIVE_TRANSFER_RECORD_SCHEMA_VERSION,
        "record_sha256": record_sha,
        "evaluation_id": normalized["evaluation_id"],
        "experience_id": experience_id,
        "transfer_status": status,
        "promotion_authorized": False,
        "human_review_required": True,
        "source": s,
        "target": t,
        "counts": {
            "total": len(cases),
            "source": s["total"],
            "target": t["total"],
            "unchecked_fallback": sum(1 for c in cases if not c["applicability_checked"]),
        },
        "checks": [
            "schema_fields_exact",
            "same_budget_declared",
            "source_and_target_distinct",
            "exact_match_required_and_baseline_fallback",
            "both_domains_present",
            "case_ids_globally_unique",
            "unchecked_applicability_falls_back_to_baseline",
            "target_harm_checked_before_gain",
            "denominators_explicit",
        ],
        "limitations": [
            "Record validation/calculation only; no cases are executed and evidence "
            "bytes are not verified.",
            "NEGATIVE_TRANSFER is bounded to target-domain baseline-pass cases "
            "becoming non-pass in the declared record.",
            "Promotion/rollback approval remains separate; promotion_authorized is always false.",
        ],
    }
