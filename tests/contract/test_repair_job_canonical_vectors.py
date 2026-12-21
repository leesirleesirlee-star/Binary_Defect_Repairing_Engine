"""Canonicalization test vectors for ADR-0012 (RepairJobV1 section 2.8)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VECTORS_PATH = ROOT / "schemas" / "examples" / "RepairJobV1-canonical-vectors.json"


def _canon(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _case_obj(case: dict) -> dict:
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": list(case["input"]["argv"]),
            "stdin_artifact_ref": case["input"]["stdin_artifact_ref"],
            "stdin_sha256": case["input"]["stdin_sha256"],
            "env": dict(case["input"]["env"]),
        },
        "expectation": {"exit_code": case["expectation"]["exit_code"]},
    }


def _case_canonical_sha(case: dict) -> str:
    return _sha("RepairCaseCanonicalV1\n" + _canon(_case_obj(case)))


def _case_set_sha(cases: list[dict]) -> str:
    ordered = sorted((_case_obj(c) for c in cases), key=lambda x: x["case_id"])
    return _sha(
        "RepairCaseSetV1\n" + _canon({"schema_version": "RepairCaseSetV1", "cases": ordered})
    )


def _bundle_record(record: dict) -> dict:
    return {
        "case_id": record["case_id"],
        "kind": record["kind"],
        "validation_status": record["validation_status"],
        "reason_code": record["reason_code"],
        "raw_artifact": dict(record["raw_artifact"]),
        "raw_sha256": record["raw_sha256"],
        "canonical_sha256": record["canonical_sha256"],
    }


def _case_bundle_sha(records: list[dict]) -> str:
    ordered = sorted(
        (_bundle_record(r) for r in records),
        key=lambda x: (x["case_id"], x["raw_sha256"], x["canonical_sha256"] or ""),
    )
    return _sha(
        "RepairCaseBundleV1\n" + _canon({"schema_version": "RepairCaseBundleV1", "cases": ordered})
    )


def _request_sha(request: dict) -> str:
    normalized = dict(request)
    # omitted and explicit empty backend_params normalize to {} before hashing
    normalized["backend_params"] = normalized.get("backend_params") or {}
    fields = [
        "binary_sha256",
        "case_bundle_sha256",
        "evidence_bundle_sha256",
        "contract_sha256",
        "repair_backend",
        "execution_backend",
        "backend_params",
        "admission_policy_version",
    ]
    return _sha("RepairJobRequestV1\n" + _canon({k: normalized[k] for k in fields}))


def _vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_case_canonical_vectors() -> None:
    vectors = _vectors()
    assert vectors["canonicalization_version"] == "RepairJobCanonicalV1"
    for item in vectors["case_canonical"]:
        case = item["case"]
        assert case["canonical_sha256"] == item["canonical_sha256"]
        assert _case_canonical_sha(case) == item["canonical_sha256"]


def test_case_set_hash_binds_stdin_content() -> None:
    vectors = _vectors()
    base = vectors["case_set"]["base"]
    added = vectors["case_set"]["stdin_added"]
    changed = vectors["case_set"]["stdin_changed_same_ref"]
    assert _case_set_sha(base["cases"]) == base["expected_sha256"]
    assert _case_set_sha(added["cases"]) == added["expected_sha256"]
    assert _case_set_sha(changed["cases"]) == changed["expected_sha256"]
    # adding stdin content changes the hash
    assert base["expected_sha256"] != added["expected_sha256"]
    # changing ONLY stdin content (same artifact_ref, same everything else)
    # changes the hash: stdin_sha256 is part of the canonical case object
    assert added["expected_sha256"] != changed["expected_sha256"]
    added_cases = json.loads(json.dumps(added["cases"]))
    changed_cases = json.loads(json.dumps(changed["cases"]))
    assert added_cases[0]["case_id"] == changed_cases[0]["case_id"]
    for field in ("kind", "expectation"):
        assert added_cases[0][field] == changed_cases[0][field]
    for key in ("argv", "stdin_artifact_ref", "env"):
        assert added_cases[0]["input"][key] == changed_cases[0]["input"][key]
    assert added_cases[0]["input"]["stdin_sha256"] != changed_cases[0]["input"]["stdin_sha256"]


def test_case_bundle_hash_includes_invalid_records() -> None:
    vectors = _vectors()
    bundle = vectors["case_bundle"]
    assert _case_bundle_sha(bundle["records"]) == bundle["expected_sha256"]
    statuses = {r["validation_status"] for r in bundle["records"]}
    assert statuses == {"valid", "invalid"}
    # invalid records stay in the bundle with raw artifact hash and null
    # canonical hash, but never enter the case set
    invalid = [r for r in bundle["records"] if r["validation_status"] == "invalid"]
    assert invalid and all(r["canonical_sha256"] is None for r in invalid)
    assert all(r["raw_sha256"] == r["raw_artifact"]["sha256"] for r in bundle["records"])
    valid_cases = [r for r in bundle["records"] if r["validation_status"] == "valid"]
    set_sha = _case_set_sha(valid_cases)
    assert set_sha == vectors["case_set"]["base"]["expected_sha256"]
    # changing an invalid record changes only the bundle hash, not the set hash
    mutated = json.loads(json.dumps(bundle["records"]))
    for rec in mutated:
        if rec["validation_status"] == "invalid":
            rec["reason_code"] = "duplicate_case_id"
            rec["raw_sha256"] = "9" * 64
            rec["raw_artifact"]["sha256"] = "9" * 64
    assert _case_bundle_sha(mutated) != bundle["expected_sha256"]
    mutated_valid = [r for r in mutated if r["validation_status"] == "valid"]
    assert _case_set_sha(mutated_valid) == set_sha


def test_request_fingerprint_binds_both_backends() -> None:
    vectors = _vectors()
    base = vectors["request_fingerprint"]["base"]
    other = vectors["request_fingerprint"]["different_execution_backend"]
    assert _request_sha(base["request"]) == base["expected_sha256"]
    assert _request_sha(other["request"]) == other["expected_sha256"]
    assert base["expected_sha256"] != other["expected_sha256"]
    assert base["request"]["repair_backend"] == "s1"
    assert base["request"]["execution_backend"] == "github-linux"
    assert other["request"]["execution_backend"] == "managed-sandbox"
    # changing only repair_backend must also change the fingerprint
    mutated = json.loads(json.dumps(base["request"]))
    mutated["repair_backend"] = "s2"
    assert _request_sha(mutated) != base["expected_sha256"]
    # backend_params omitted == explicit {} (normalized) and both are hashed
    omitted = vectors["request_fingerprint"]["backend_params_omitted"]
    empty = vectors["request_fingerprint"]["backend_params_empty"]
    assert "backend_params" not in omitted["request"]
    assert empty["request"]["backend_params"] == {}
    assert _request_sha(omitted["request"]) == omitted["expected_sha256"]
    assert _request_sha(empty["request"]) == empty["expected_sha256"]
    assert omitted["expected_sha256"] == empty["expected_sha256"]
    assert omitted["expected_sha256"] != base["expected_sha256"]


def _evidence_bundle_sha(records: list[dict]) -> str:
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
    return _sha(
        "RepairEvidenceBundleV1\n"
        + _canon({"schema_version": "RepairEvidenceBundleV1", "evidence": items})
    )


def test_evidence_bundle_hash_and_fingerprint_vectors() -> None:
    vectors = _vectors()
    evidence = vectors["evidence_bundle"]
    assert _evidence_bundle_sha([]) == evidence["empty_expected_sha256"]
    assert _evidence_bundle_sha(evidence["records"]) == evidence["expected_sha256"]
    req = vectors["request_fingerprint"]
    base = req["base"]
    changed = req["evidence_changed"]
    assert base["request"]["evidence_bundle_sha256"] == evidence["empty_expected_sha256"]
    assert changed["request"]["evidence_bundle_sha256"] == evidence["expected_sha256"]
    assert _request_sha(base["request"]) == base["expected_sha256"]
    assert _request_sha(changed["request"]) == changed["expected_sha256"]
    assert base["expected_sha256"] != changed["expected_sha256"]
