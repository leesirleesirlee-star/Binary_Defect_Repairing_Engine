"""Canonicalization and hashing for RepairJobV1 (ADR-0012 section 2.8).

All hashes are lowercase hex SHA-256 of UTF-8 bytes:
    <domain prefix> + LF + canonical_json(object)

Canonical JSON v1: UTF-8, object keys sorted lexicographically, compact
separators ("," and ":"), arrays in semantic order, integers as JSON integers,
no floats/NaN. The normative vectors live in
schemas/examples/RepairJobV1-canonical-vectors.json.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

CANONICALIZATION_VERSION = "RepairJobCanonicalV1"
CASE_CANONICAL_PREFIX = "RepairCaseCanonicalV1"
CASE_SET_PREFIX = "RepairCaseSetV1"
CASE_BUNDLE_PREFIX = "RepairCaseBundleV1"
EVIDENCE_BUNDLE_PREFIX = "RepairEvidenceBundleV1"
REQUEST_FINGERPRINT_PREFIX = "RepairJobRequestV1"
REQUEST_FINGERPRINT_FIELDS = (
    "binary_sha256",
    "case_bundle_sha256",
    "evidence_bundle_sha256",
    "contract_sha256",
    "repair_backend",
    "execution_backend",
    "backend_params",
    "admission_policy_version",
)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _sha_domain(prefix: str, value: Any) -> str:
    return sha256_hex(prefix + "\n" + canonical_json(value))


def canonical_case(case: dict[str, Any]) -> dict[str, Any]:
    """Extract the canonical case object from a valid case record/object."""
    source = case.get("input") if isinstance(case.get("input"), dict) else {}
    expectation = case.get("expectation") if isinstance(case.get("expectation"), dict) else {}
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": [str(item) for item in (source.get("argv") or [])],
            "stdin_artifact_ref": source.get("stdin_artifact_ref"),
            "stdin_sha256": source.get("stdin_sha256"),
            "env": dict(source.get("env") or {}),
        },
        "expectation": {"exit_code": expectation.get("exit_code")},
    }


def case_canonical_sha(case: dict[str, Any]) -> str:
    return _sha_domain(CASE_CANONICAL_PREFIX, canonical_case(case))


def case_set_sha(cases: list[dict[str, Any]]) -> str:
    """Hash valid canonical cases sorted by case_id (invalid never enter)."""
    ordered = sorted(
        (canonical_case(item) for item in cases),
        key=lambda item: item["case_id"],
    )
    return _sha_domain(
        CASE_SET_PREFIX,
        {"schema_version": CASE_SET_PREFIX, "cases": ordered},
    )


def bundle_record(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get("raw_artifact")
    raw_artifact = (
        {
            "artifact_ref": raw.get("artifact_ref"),
            "size": raw.get("size"),
            "sha256": raw.get("sha256"),
        }
        if isinstance(raw, dict)
        else None
    )
    return {
        "case_id": record["case_id"],
        "kind": record["kind"],
        "validation_status": record["validation_status"],
        "reason_code": record.get("reason_code"),
        "raw_artifact": raw_artifact,
        "raw_sha256": record.get("raw_sha256"),
        "canonical_sha256": record.get("canonical_sha256"),
    }


def case_bundle_sha(records: list[dict[str, Any]]) -> str:
    ordered = sorted(
        (bundle_record(item) for item in records),
        key=lambda item: (
            item["case_id"],
            item["raw_sha256"] or "",
            item["canonical_sha256"] or "",
        ),
    )
    return _sha_domain(
        CASE_BUNDLE_PREFIX,
        {"schema_version": CASE_BUNDLE_PREFIX, "cases": ordered},
    )


def evidence_bundle_sha(records: list[dict[str, Any]]) -> str:
    """Hash the evidence bundle (sorted by evidence_id, sha256, artifact_ref)."""
    items = [
        {
            "evidence_id": item.get("evidence_id"),
            "kind": item.get("kind"),
            "artifact_ref": item.get("artifact_ref"),
            "size": item.get("size"),
            "sha256": item.get("sha256"),
        }
        for item in records
    ]
    items.sort(
        key=lambda item: (
            str(item["evidence_id"] or ""),
            str(item["sha256"] or ""),
            str(item["artifact_ref"] or ""),
        )
    )
    return _sha_domain(
        EVIDENCE_BUNDLE_PREFIX,
        {"schema_version": EVIDENCE_BUNDLE_PREFIX, "evidence": items},
    )


def normalize_backend_params(params: Any) -> dict[str, Any]:
    """Omitted/None and explicit {} both normalize to {} before hashing."""
    return dict(params) if isinstance(params, dict) else {}


def request_fingerprint(request: dict[str, Any]) -> str:
    normalized = dict(request)
    normalized["backend_params"] = normalize_backend_params(normalized.get("backend_params"))
    return _sha_domain(
        REQUEST_FINGERPRINT_PREFIX,
        {field: normalized.get(field) for field in REQUEST_FINGERPRINT_FIELDS},
    )
