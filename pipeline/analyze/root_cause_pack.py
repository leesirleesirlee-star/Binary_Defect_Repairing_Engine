"""P1-5 follow-up: provenance-checked evidence pack for root-cause hypotheses.

Validates a RootCauseEvidencePackV1 before hypotheses are reviewed: every
evidence item must reference a declared artifact hash whose artifact kind
matches the evidence source kind, and static/contract evidence cannot claim a
behavioural/oracle source while behavioural/oracle evidence cannot claim a
static/contract source. It performs no execution, artifact reading, hidden-truth
access or root-cause confirmation; artifact hashes and contents are declared.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pipeline.analyze.root_cause import (
    ALLOWED_EVIDENCE_KINDS,
    ALLOWED_SOURCE_KINDS,
    RootCauseError,
    review_root_cause_hypotheses,
)

PACK_SCHEMA_VERSION = "RootCauseEvidencePackV1"
PACK_RECORD_SCHEMA_VERSION = "RootCauseEvidencePackRecordV1"
PACK_BACKEND_ID = "root-cause-evidence-pack@1"
_PACK_KEYS = {"schema_version", "case_id", "artifacts", "evidence", "policy"}
_ARTIFACT_KEYS = {"artifact_id", "sha256", "kind"}
_EVIDENCE_KEYS = {"evidence_id", "kind", "source_kind", "summary", "artifact_sha256"}
_POLICY_KEYS = {"hidden_truth_used"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_EVIDENCE_SOURCE_KINDS: dict[str, frozenset[str]] = {
    "site_instruction_fact": frozenset({"static_fact"}),
    "instruction_semantics": frozenset({"static_fact"}),
    "control_flow_fact": frozenset({"static_fact"}),
    "contract_criterion": frozenset({"contract_binding"}),
    "crash_observation": frozenset({"behaviour_observation"}),
    "sanitizer_observation": frozenset({"behaviour_observation"}),
    "oracle_result": frozenset({"oracle_result"}),
    "differential_observation": frozenset({"behaviour_observation", "oracle_result"}),
    "negative_test": frozenset({"behaviour_observation", "oracle_result"}),
}


class RootCausePackError(ValueError):
    """Root-cause evidence pack refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _slug(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise RootCausePackError(code, f"{field} invalid")
    return value


def validate_evidence_pack(pack: Any) -> dict[str, Any]:
    """Validate artifact-backed evidence and return a normalized pack record."""

    if not isinstance(pack, dict) or set(pack) != _PACK_KEYS:
        raise RootCausePackError("invalid_pack", "pack keys mismatch")
    if pack.get("schema_version") != PACK_SCHEMA_VERSION:
        raise RootCausePackError("invalid_pack", "schema_version mismatch")
    case_id = _slug(pack.get("case_id"), "case_id", "invalid_pack")
    policy = pack.get("policy")
    if not isinstance(policy, dict) or set(policy) != _POLICY_KEYS:
        raise RootCausePackError("invalid_policy", "policy shape mismatch")
    if policy.get("hidden_truth_used") is not False:
        raise RootCausePackError("hidden_truth_forbidden", "hidden_truth_used must be false")

    artifacts = pack.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise RootCausePackError("invalid_artifacts", "artifacts must be non-empty")
    artifact_index: dict[str, dict[str, str]] = {}
    for item in artifacts:
        if not isinstance(item, dict) or set(item) != _ARTIFACT_KEYS:
            raise RootCausePackError("invalid_artifacts", "artifact shape mismatch")
        artifact_id = _slug(item.get("artifact_id"), "artifact_id", "invalid_artifacts")
        if artifact_id in artifact_index:
            raise RootCausePackError("duplicate_artifact_id", artifact_id)
        sha = item.get("sha256")
        if not isinstance(sha, str) or not _HEX64.match(sha):
            raise RootCausePackError("invalid_artifacts", f"{artifact_id}: sha256 invalid")
        kind = item.get("kind")
        if kind not in ALLOWED_SOURCE_KINDS:
            raise RootCausePackError("invalid_artifacts", f"{artifact_id}: kind invalid")
        artifact_index[artifact_id] = {"artifact_id": artifact_id, "sha256": sha, "kind": kind}

    evidence = pack.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise RootCausePackError("invalid_evidence", "evidence must be non-empty")
    seen_ids: set[str] = set()
    clean_evidence: list[dict[str, str]] = []
    static_count = 0
    behavioural_count = 0
    for item in evidence:
        if not isinstance(item, dict) or set(item) != _EVIDENCE_KEYS:
            raise RootCausePackError("invalid_evidence", "evidence entry shape mismatch")
        evidence_id = _slug(item.get("evidence_id"), "evidence_id", "invalid_evidence")
        if evidence_id in seen_ids:
            raise RootCausePackError("duplicate_evidence_id", evidence_id)
        seen_ids.add(evidence_id)
        kind = item.get("kind")
        if kind not in ALLOWED_EVIDENCE_KINDS:
            raise RootCausePackError("invalid_evidence", f"{evidence_id}: kind invalid")
        source_kind = item.get("source_kind")
        if source_kind not in ALLOWED_SOURCE_KINDS:
            raise RootCausePackError("invalid_evidence", f"{evidence_id}: source_kind invalid")
        if source_kind not in _EVIDENCE_SOURCE_KINDS[kind]:
            raise RootCausePackError(
                "source_kind_mismatch", f"{evidence_id}: {kind} cannot use {source_kind}"
            )
        summary = item.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            raise RootCausePackError("invalid_evidence", f"{evidence_id}: summary required")
        artifact_sha = item.get("artifact_sha256")
        if not isinstance(artifact_sha, str) or not _HEX64.match(artifact_sha):
            raise RootCausePackError("invalid_evidence", f"{evidence_id}: artifact hash invalid")
        matching = [
            artifact for artifact in artifact_index.values() if artifact["sha256"] == artifact_sha
        ]
        if not matching:
            raise RootCausePackError(
                "unknown_artifact", f"{evidence_id}: artifact hash not declared"
            )
        if not any(artifact["kind"] == source_kind for artifact in matching):
            raise RootCausePackError(
                "artifact_kind_mismatch",
                f"{evidence_id}: artifact kind does not match source_kind {source_kind}",
            )
        clean_evidence.append(
            {
                "evidence_id": evidence_id,
                "kind": kind,
                "source_kind": source_kind,
                "summary": summary,
                "artifact_sha256": artifact_sha,
            }
        )
        if source_kind in {"static_fact", "contract_binding"}:
            static_count += 1
        else:
            behavioural_count += 1

    normalized_pack = {
        "schema_version": PACK_SCHEMA_VERSION,
        "case_id": case_id,
        "artifacts": sorted(artifact_index.values(), key=lambda row: row["artifact_id"]),
        "evidence": clean_evidence,
        "policy": {"hidden_truth_used": False},
    }
    pack_sha = _sha256(
        (PACK_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(normalized_pack).encode("utf-8")
    )
    return {
        "schema_version": PACK_RECORD_SCHEMA_VERSION,
        "backend_id": PACK_BACKEND_ID,
        "case_id": case_id,
        "pack_sha256": pack_sha,
        "artifacts": normalized_pack["artifacts"],
        "evidence": clean_evidence,
        "tiers": {
            "static_or_contract": static_count,
            "behavioural_or_oracle": behavioural_count,
        },
        "checks": {
            "pack_schema_valid": True,
            "artifact_ids_unique_and_hashes_valid": True,
            "evidence_kind_source_kind_paired": True,
            "evidence_artifacts_declared_and_kind_matching": True,
            "hidden_truth_used_false": True,
        },
        "claims": {
            "hidden_truth_used": False,
            "artifact_bytes_read": False,
            "candidate_executed": False,
            "evidence_independently_verified": False,
            "root_cause_confirmed": False,
        },
        "limitations": [
            "Provenance/pairing validation only: artifact bytes are not read and artifact hashes, "
            "evidence summaries and source kinds are declared inputs.",
            "Evidence tiers are evidence-kind tiers, not proof strength or root-cause "
            "confirmation; the reviewed hypotheses remain unverified candidates.",
            "No hidden truth, execution, edit proposal or verdict; review still requires the "
            "independent evidence-bound hypothesis gate and later verification.",
        ],
    }


def review_pack_with_hypotheses(pack: Any, site_facts: Any, hypotheses: Any) -> dict[str, Any]:
    """Validate an evidence pack, then pass its evidence to the P1-5 reviewer."""

    record = validate_evidence_pack(pack)
    try:
        review = review_root_cause_hypotheses(
            site_facts=site_facts,
            evidence=record["evidence"],
            hypotheses=hypotheses,
        )
    except RootCauseError as exc:
        raise RootCausePackError(exc.code, str(exc)) from exc
    return {"pack": record, "review": review}
