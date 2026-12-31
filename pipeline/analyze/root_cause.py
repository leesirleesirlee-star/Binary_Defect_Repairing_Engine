"""P1-5 unknown-vulnerability root-cause hypothesis evidence model and review.

This research-only slice defines an evidence-bound root-cause hypothesis contract
for unknown-defect discovery: a static site-facts record, evidence items with
provenance hashes, explicit falsification conditions, and competing hypotheses.
The reviewer checks references, falsifiability and ambiguity and ranks candidates
heuristically; it does not execute anything, read hidden truth, confirm a root
cause, propose an edit or emit a verified verdict.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

SITE_SCHEMA_VERSION = "RootCauseSiteFactsV1"
REVIEW_SCHEMA_VERSION = "RootCauseHypothesisReviewV1"
REVIEW_BACKEND_ID = "root-cause-hypothesis-review@1"
ALLOWED_SITE_KINDS = frozenset({"call", "branch", "format", "memory_access"})
ALLOWED_MECHANISMS = frozenset(
    {
        "out_of_bounds_access",
        "unbounded_copy",
        "null_or_invalid_pointer",
        "uncontrolled_format",
        "integer_overflow",
        "use_after_free",
        "logic_error",
        "unknown",
    }
)
ALLOWED_EVIDENCE_KINDS = frozenset(
    {
        "site_instruction_fact",
        "instruction_semantics",
        "contract_criterion",
        "control_flow_fact",
        "crash_observation",
        "sanitizer_observation",
        "oracle_result",
        "differential_observation",
        "negative_test",
    }
)
BEHAVIOURAL_EVIDENCE_KINDS = frozenset(
    {
        "crash_observation",
        "sanitizer_observation",
        "oracle_result",
        "differential_observation",
        "negative_test",
    }
)
ALLOWED_SOURCE_KINDS = frozenset(
    {"static_fact", "contract_binding", "behaviour_observation", "oracle_result"}
)
MECHANISM_OPEN_QUESTIONS: dict[str, list[str]] = {
    "out_of_bounds_access": [
        "Can the address computed at the site exceed the referenced object's bounds on some input?",
        "Does an independent guard/compliance rule constrain the index or access size "
        "on every path?",
    ],
    "unbounded_copy": [
        "Can the copy length exceed the destination capacity on some path?",
        "Does an independent bound check constrain the length before the copy?",
    ],
    "null_or_invalid_pointer": [
        "Can the pointer be null or invalid on a reachable path at the site?",
        "Does an independent operation/check prove non-null validity before the use?",
    ],
    "uncontrolled_format": [
        "Is the format argument attacker-controlled and non-constant?",
        "Is there an independent check that fixes or validates the format string?",
    ],
    "integer_overflow": [
        "Can the size/index arithmetic overflow before allocation or indexing?",
        "Does an independent check bound the operands before the arithmetic?",
    ],
    "use_after_free": [
        "Can the referenced object be freed on a path before this use?",
        "Is lifetime proven by an independent ownership/lifetime rule?",
    ],
    "logic_error": [
        "What branch/condition evidence shows the intended invariant is violated?",
        "What independent test would distinguish a logic error from the alternatives?",
    ],
    "unknown": [
        "What binary/behaviour evidence would distinguish this mechanism from "
        "alternative hypotheses?",
        "What falsification test is required before this hypothesis can be considered?",
    ],
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX_ADDR = re.compile(r"^0x[0-9a-f]+$")
_UNSIGNED_HEX = re.compile(r"^[0-9a-f]+$")
_SITE_KEYS = {
    "schema_version",
    "binary",
    "site_vaddr",
    "site_kind",
    "mnemonic",
    "op_str",
    "instruction_bytes",
    "function_start",
    "function_end",
    "hidden_truth_used",
}
_EVIDENCE_KEYS = {"evidence_id", "kind", "source_kind", "summary", "artifact_sha256"}
_HYPOTHESIS_KEYS = {
    "hypothesis_id",
    "mechanism",
    "site_vaddr",
    "supporting_evidence_ids",
    "counter_evidence_ids",
    "falsification_conditions",
}


class RootCauseError(ValueError):
    """Root-cause hypothesis review refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex_address(value: Any, field: str, code: str) -> int:
    if not isinstance(value, str) or not _HEX_ADDR.match(value):
        raise RootCauseError(code, f"{field} must be 0x-prefixed lowercase hex")
    parsed = int(value, 16)
    if parsed <= 0:
        raise RootCauseError(code, f"{field} must be positive")
    return parsed


def _validate_site_facts(site_facts: Any) -> dict[str, Any]:
    if not isinstance(site_facts, dict) or set(site_facts) != _SITE_KEYS:
        raise RootCauseError("invalid_site_facts", "site_facts keys mismatch")
    if site_facts.get("schema_version") != SITE_SCHEMA_VERSION:
        raise RootCauseError("invalid_site_facts", "site_facts schema_version mismatch")
    if site_facts.get("hidden_truth_used") is not False:
        raise RootCauseError("hidden_truth_forbidden", "site_facts.hidden_truth_used must be false")
    binary = site_facts.get("binary")
    if (
        not isinstance(binary, dict)
        or set(binary) != {"sha256", "byte_length"}
        or not isinstance(binary.get("sha256"), str)
        or not _HEX64.match(binary["sha256"])
        or not isinstance(binary.get("byte_length"), int)
        or isinstance(binary.get("byte_length"), bool)
        or binary["byte_length"] <= 0
    ):
        raise RootCauseError("invalid_site_facts", "binary hash/length invalid")
    site_vaddr = _hex_address(site_facts.get("site_vaddr"), "site_vaddr", "invalid_site_facts")
    if site_facts.get("site_kind") not in ALLOWED_SITE_KINDS:
        raise RootCauseError("invalid_site_facts", "site_kind invalid")
    mnemonic = site_facts.get("mnemonic")
    if not isinstance(mnemonic, str) or not mnemonic.strip():
        raise RootCauseError("invalid_site_facts", "mnemonic required")
    if not isinstance(site_facts.get("op_str"), str):
        raise RootCauseError("invalid_site_facts", "op_str must be a string")
    raw_bytes = site_facts.get("instruction_bytes")
    if (
        not isinstance(raw_bytes, str)
        or not raw_bytes
        or len(raw_bytes) % 2
        or not _UNSIGNED_HEX.match(raw_bytes)
    ):
        raise RootCauseError("invalid_site_facts", "instruction_bytes must be lowercase hex")
    instruction = bytes.fromhex(raw_bytes)
    if not instruction:
        raise RootCauseError("invalid_site_facts", "instruction_bytes empty")
    function_start = _hex_address(
        site_facts.get("function_start"), "function_start", "invalid_site_facts"
    )
    function_end = _hex_address(
        site_facts.get("function_end"), "function_end", "invalid_site_facts"
    )
    if function_end <= function_start:
        raise RootCauseError("invalid_site_facts", "function range invalid")
    if not (function_start <= site_vaddr < function_end):
        raise RootCauseError("invalid_site_facts", "site outside function range")
    if site_vaddr + len(instruction) > function_end:
        raise RootCauseError("invalid_site_facts", "instruction crosses function end")
    return site_facts


def _validate_evidence(evidence: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(evidence, list) or not evidence:
        raise RootCauseError("invalid_evidence", "evidence must be a non-empty list")
    index: dict[str, dict[str, Any]] = {}
    for item in evidence:
        if not isinstance(item, dict) or set(item) != _EVIDENCE_KEYS:
            raise RootCauseError("invalid_evidence", "evidence entry shape mismatch")
        evidence_id = item.get("evidence_id")
        if not isinstance(evidence_id, str) or not _SLUG.match(evidence_id):
            raise RootCauseError("invalid_evidence", "evidence_id invalid")
        if evidence_id in index:
            raise RootCauseError("duplicate_evidence_id", evidence_id)
        if item.get("kind") not in ALLOWED_EVIDENCE_KINDS:
            raise RootCauseError("invalid_evidence", f"{evidence_id}: kind invalid")
        if item.get("source_kind") not in ALLOWED_SOURCE_KINDS:
            raise RootCauseError("invalid_evidence", f"{evidence_id}: source_kind invalid")
        if not isinstance(item.get("summary"), str) or not item["summary"].strip():
            raise RootCauseError("invalid_evidence", f"{evidence_id}: summary required")
        if not isinstance(item.get("artifact_sha256"), str) or not _HEX64.match(
            item["artifact_sha256"]
        ):
            raise RootCauseError("invalid_evidence", f"{evidence_id}: artifact hash invalid")
        index[evidence_id] = item
    return index


def _evidence_refs(
    item: dict[str, Any],
    field: str,
    hypothesis_id: str,
    evidence_index: dict[str, dict[str, Any]],
    *,
    nonempty: bool,
) -> list[str]:
    value = item.get(field)
    if not isinstance(value, list) or (nonempty and not value):
        raise RootCauseError("invalid_hypothesis", f"{hypothesis_id}: {field} invalid")
    if any(not isinstance(ref, str) or ref not in evidence_index for ref in value):
        raise RootCauseError("unknown_evidence_reference", f"{hypothesis_id}: {field}")
    if len(set(value)) != len(value):
        raise RootCauseError("invalid_hypothesis", f"{hypothesis_id}: {field} duplicate")
    return list(value)


def _validate_hypotheses(
    hypotheses: Any, site_vaddr: str, evidence_index: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    if not isinstance(hypotheses, list) or not hypotheses:
        raise RootCauseError("no_hypotheses", "hypotheses must be a non-empty list")
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for item in hypotheses:
        if not isinstance(item, dict) or set(item) != _HYPOTHESIS_KEYS:
            raise RootCauseError("invalid_hypothesis", "hypothesis shape mismatch")
        hypothesis_id = item.get("hypothesis_id")
        if not isinstance(hypothesis_id, str) or not _SLUG.match(hypothesis_id):
            raise RootCauseError("invalid_hypothesis", "hypothesis_id invalid")
        if hypothesis_id in seen:
            raise RootCauseError("duplicate_hypothesis_id", hypothesis_id)
        seen.add(hypothesis_id)
        if item.get("mechanism") not in ALLOWED_MECHANISMS:
            raise RootCauseError("unknown_mechanism", str(item.get("mechanism")))
        _hex_address(item.get("site_vaddr"), "site_vaddr", "invalid_hypothesis")
        if item.get("site_vaddr") != site_vaddr:
            raise RootCauseError("site_mismatch", hypothesis_id)

        supporting = _evidence_refs(
            item,
            "supporting_evidence_ids",
            hypothesis_id,
            evidence_index,
            nonempty=True,
        )
        counter = _evidence_refs(
            item,
            "counter_evidence_ids",
            hypothesis_id,
            evidence_index,
            nonempty=False,
        )
        if set(supporting) & set(counter):
            raise RootCauseError("contradictory_evidence_reference", hypothesis_id)
        conditions = item.get("falsification_conditions")
        if (
            not isinstance(conditions, list)
            or not conditions
            or any(not isinstance(c, str) or not c.strip() for c in conditions)
            or len(set(conditions)) != len(conditions)
        ):
            raise RootCauseError("missing_falsification_conditions", hypothesis_id)
        clean.append(item)
    return clean


def review_root_cause_hypotheses(
    *,
    site_facts: dict[str, Any],
    evidence: list[dict[str, Any]],
    hypotheses: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validate evidence-bound hypotheses and rank them as unverified candidates."""

    site = _validate_site_facts(site_facts)
    evidence_index = _validate_evidence(evidence)
    clean = _validate_hypotheses(hypotheses, site["site_vaddr"], evidence_index)

    assessments: list[dict[str, Any]] = []
    for item in clean:
        support = [evidence_index[ref] for ref in item["supporting_evidence_ids"]]
        counter = [evidence_index[ref] for ref in item["counter_evidence_ids"]]
        behavioural = [e for e in support if e["kind"] in BEHAVIOURAL_EVIDENCE_KINDS]
        static = [e for e in support if e["kind"] not in BEHAVIOURAL_EVIDENCE_KINDS]
        tier = "behavioural_or_oracle" if behavioural else "static_only"
        if counter:
            status = "weakened_by_counter_evidence"
        elif behavioural:
            status = "behaviourally_supported_hypothesis"
        else:
            status = "static_hypothesis_only"
        assessments.append(
            {
                "hypothesis_id": item["hypothesis_id"],
                "mechanism": item["mechanism"],
                "site_vaddr": item["site_vaddr"],
                "supporting_evidence_ids": list(item["supporting_evidence_ids"]),
                "counter_evidence_ids": list(item["counter_evidence_ids"]),
                "supporting_count": len(support),
                "counter_count": len(counter),
                "static_support_count": len(static),
                "behavioural_or_oracle_support_count": len(behavioural),
                "evidence_tier": tier,
                "assessment_status": status,
                "falsification_conditions": list(item["falsification_conditions"]),
                "open_questions": list(MECHANISM_OPEN_QUESTIONS[item["mechanism"]]),
                "verified": False,
                "root_cause_confirmed": False,
                "requires_independent_verification": True,
            }
        )

    def rank_key(row: dict[str, Any]) -> tuple[int, int, int, int, str]:
        counter_present = 1 if row["counter_count"] else 0
        tier_rank = 0 if row["evidence_tier"] == "behavioural_or_oracle" else 1
        return (
            counter_present,
            tier_rank,
            -row["supporting_count"],
            row["counter_count"],
            row["hypothesis_id"],
        )

    ordered = sorted(assessments, key=rank_key)
    active_ids = [row["hypothesis_id"] for row in ordered if row["counter_count"] == 0]
    weakened_ids = [row["hypothesis_id"] for row in ordered if row["counter_count"] != 0]

    return {
        "schema_version": REVIEW_SCHEMA_VERSION,
        "backend_id": REVIEW_BACKEND_ID,
        "site": {
            "binary": dict(site["binary"]),
            "site_vaddr": site["site_vaddr"],
            "site_kind": site["site_kind"],
            "mnemonic": site["mnemonic"],
            "op_str": site["op_str"],
            "instruction_bytes": site["instruction_bytes"],
            "function_start": site["function_start"],
            "function_end": site["function_end"],
        },
        "evidence": {
            "count": len(evidence_index),
            "ids": sorted(evidence_index),
            "by_source_kind": {
                kind: sum(1 for item in evidence_index.values() if item["source_kind"] == kind)
                for kind in sorted(ALLOWED_SOURCE_KINDS)
            },
        },
        "hypothesis_count": len(ordered),
        "assessments": ordered,
        "ranking": {
            "ordered_hypothesis_ids": [row["hypothesis_id"] for row in ordered],
            "basis": "counter-evidence absence, behavioural/oracle tier, supporting count, "
            "counter count, hypothesis id (heuristic ordering, not proof)",
        },
        "ambiguity": {
            "active_hypothesis_ids": active_ids,
            "weakened_hypothesis_ids": weakened_ids,
            "multiple_active_candidates": len(active_ids) > 1,
            "requires_discriminating_evidence": len(active_ids) > 1,
        },
        "checks": {
            "site_facts_schema_valid": True,
            "hidden_truth_not_used": True,
            "evidence_ids_unique": True,
            "hypotheses_unique": True,
            "all_evidence_references_known": True,
            "support_counter_disjoint": True,
            "falsification_conditions_declared": True,
        },
        "claims": {
            "root_cause_confirmed": False,
            "hypothesis_verified": False,
            "candidate_executed": False,
            "hidden_truth_used": False,
            "edit_proposed": False,
        },
        "limitations": [
            "Research-only hypothesis review: hypotheses and evidence are caller-supplied "
            "records; this slice does not discover hypotheses from raw binary bytes or run "
            "behavioural/oracle experiments.",
            "Assessment/ranking is a heuristic over declared evidence tiers and counts, not "
            "probabilistic confidence, causality or a root-cause confirmation.",
            "Falsification conditions are declared but not executed or proven here; an "
            "independent capability/contract/two-proof gate must validate any eventual repair.",
            "No hidden truth or source/fixture paths are read or embedded; no candidate is "
            "executed and no verified verdict is emitted.",
        ],
    }
