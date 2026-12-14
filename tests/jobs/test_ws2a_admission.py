"""WS2a RepairJobV1 admission, canonicalization and integrity tests (jobs)."""

from __future__ import annotations

import json
import struct
from pathlib import Path

import jsonschema
import pytest

from pipeline.jobs import admission, canonical

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "RepairJobV1.schema.json"
VECTORS_PATH = ROOT / "schemas" / "examples" / "RepairJobV1-canonical-vectors.json"


def minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0,
                       64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def descriptor(
    case_id: str, kind: str, argv: list[str], exit_code: int | None = 0,
) -> dict:
    return {
        "case_id": case_id,
        "kind": kind,
        "input": {"argv": argv, "env": {}},
        "expectation": {"exit_code": exit_code},
    }


def case_file(item: dict | bytes, index: int) -> dict:
    raw = item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")
    sha = canonical.sha256_hex(raw)
    return {
        "bytes": raw,
        "artifact_ref": f"var/artifacts/sha256/{sha}",
        "sha256": sha,
    }


def canonical_case_from_descriptor(item: dict) -> dict:
    return {
        "case_id": item["case_id"],
        "kind": item["kind"],
        "input": {
            "argv": list(item["input"]["argv"]),
            "stdin_artifact_ref": item["input"].get("stdin_artifact_ref"),
            "stdin_sha256": item["input"].get("stdin_sha256"),
            "env": dict(item["input"].get("env") or {}),
        },
        "expectation": {"exit_code": item["expectation"]["exit_code"]},
    }


def contract_bytes(elf: bytes, set_sha: str) -> bytes:
    return json.dumps({
        "schema_version": "ContractV2",
        "binary_sha256": canonical.sha256_hex(elf),
        "case_set_sha256": set_sha,
    }).encode("utf-8")


def contract_file(raw: bytes) -> dict:
    sha = canonical.sha256_hex(raw)
    return {
        "bytes": raw,
        "artifact_ref": f"var/artifacts/sha256/{sha}",
        "sha256": sha,
    }


def build(
    cases: list[dict | bytes],
    *,
    elf: bytes | None = None,
    contract: str = "bound",
    request: dict | None = None,
    job_id: str = "tsk_0123456789abcdef",
    evidence: list[dict] | None = None,
):
    elf = minimal_elf() if elf is None else elf
    binary_sha = canonical.sha256_hex(elf)
    files = [case_file(item, index) for index, item in enumerate(cases, 1)]
    valid_descriptors = [
        item for item in cases
        if isinstance(item, dict)
        and isinstance(item.get("input"), dict)
        and isinstance(item["input"].get("argv"), list)
        and isinstance(item.get("expectation"), dict)
        and "exit_code" in item["expectation"]
    ]
    set_sha = canonical.case_set_sha(
        [canonical_case_from_descriptor(item) for item in valid_descriptors])
    if contract == "bound":
        raw = contract_bytes(elf, set_sha)
        contract_input = contract_file(raw)
    elif contract == "missing":
        contract_input = None
    elif contract == "bad_shape":
        raw = json.dumps({"schema_version": "ContractV2"}).encode("utf-8")
        contract_input = contract_file(raw)
    elif contract == "wrong_binary":
        raw = contract_bytes(b"other-binary", set_sha)
        contract_input = contract_file(raw)
    elif contract == "wrong_case_set":
        raw = contract_bytes(elf, "f" * 64)
        contract_input = contract_file(raw)
    else:
        raise ValueError(contract)
    return admission.build_general_job(
        job_id=job_id,
        binary_bytes=elf,
        original_name="sample.bin",
        binary_ref=f"var/artifacts/sha256/{binary_sha}",
        case_files=files,
        evidence_files=evidence,
        contract_file=contract_input,
        request=request,
    )


def schema_errors(job: dict) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(job)]


def test_canonical_vectors_match_production_helpers() -> None:
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    for item in vectors["case_canonical"]:
        assert canonical.case_canonical_sha(item["case"]) == item["canonical_sha256"]
    for name in ("base", "stdin_added", "stdin_changed_same_ref"):
        vector = vectors["case_set"][name]
        assert canonical.case_set_sha(vector["cases"]) == vector["expected_sha256"]
    bundle = vectors["case_bundle"]
    assert canonical.case_bundle_sha(bundle["records"]) == bundle["expected_sha256"]
    req = vectors["request_fingerprint"]
    base_req = req["base"]
    assert canonical.request_fingerprint(base_req["request"]) == base_req["expected_sha256"]
    other_backend = req["different_execution_backend"]
    assert (
        canonical.request_fingerprint(other_backend["request"])
        == other_backend["expected_sha256"]
    )
    omitted = req["backend_params_omitted"]
    empty = req["backend_params_empty"]
    assert canonical.request_fingerprint(omitted["request"]) == omitted["expected_sha256"]
    assert canonical.request_fingerprint(empty["request"]) == empty["expected_sha256"]
    assert omitted["expected_sha256"] == empty["expected_sha256"]


def test_general_accepted_job_is_traceable_and_never_verified() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"]),
             descriptor("case-002", "invalid_poc", ["sample", "A" * 64], 1)]
    job = build(cases)
    assert schema_errors(job) == []
    assert job["intake_mode"] == "general_upload"
    assert "fixture_id" not in job and "legacy_catalog_ref" not in job
    assert job["admission"] == {
        "status": "accepted", "reason_codes": [],
        "policy_version": "RepairJobAdmissionV1",
    }
    assert job["execution"] == {"status": "not_started"}
    assert job["proofs"] == {
        "behaviour": {"status": "not_run"},
        "compliance": {"status": "not_run"},
    }
    assert "verified" not in json.dumps(job)
    prov = job["provenance"]
    assert prov["binary_sha256"] == job["binary"]["sha256"]
    assert prov["case_bundle_sha256"] == job["cases"]["case_bundle_sha256"]
    assert prov["case_set_sha256"] == job["cases"]["case_set_sha256"]
    assert prov["contract_sha256"] == job["contract"]["sha256"]
    assert job["contract"]["binary_sha256"] == job["binary"]["sha256"]
    assert job["contract"]["case_set_sha256"] == job["cases"]["case_set_sha256"]
    # identical inputs produce identical fingerprint even for a different job id
    other = build(cases, job_id="tsk_fedcba9876543210")
    assert other["provenance"]["request_fingerprint"] == prov["request_fingerprint"]
    assert other["cases"]["case_bundle_sha256"] == job["cases"]["case_bundle_sha256"]


def test_missing_and_invalid_contract_are_analysis_only() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    missing = build(cases, contract="missing")
    assert schema_errors(missing) == []
    assert missing["admission"]["status"] == "analysis_only"
    assert missing["admission"]["reason_codes"] == ["contract_missing"]
    bad = build(cases, contract="bad_shape")
    assert schema_errors(bad) == []
    assert bad["admission"]["status"] == "analysis_only"
    assert bad["admission"]["reason_codes"] == ["contract_invalid"]
    assert bad["contract"] is None


def test_contract_binding_mismatches_are_analysis_only() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    for mode in ("wrong_binary", "wrong_case_set"):
        job = build(cases, contract=mode)
        assert schema_errors(job) == []
        assert job["admission"]["status"] == "analysis_only"
        assert job["admission"]["reason_codes"] == ["contract_binding_mismatch"]
        assert job["contract"] is not None


def test_invalid_elf_and_unsupported_elf_states() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    invalid = build(cases, elf=b"not-an-elf")
    assert schema_errors(invalid) == []
    assert invalid["admission"]["status"] == "invalid"
    assert invalid["admission"]["reason_codes"] == ["elf_unparseable"]
    pie = build(cases, elf=minimal_elf(etype=3))
    assert schema_errors(pie) == []
    assert pie["admission"]["status"] == "unsupported"
    assert pie["admission"]["reason_codes"] == ["elf_unsupported_type"]
    arm = build(cases, elf=minimal_elf(machine=183))
    assert arm["admission"]["status"] == "unsupported"
    assert "elf_unsupported_machine" in arm["admission"]["reason_codes"]


def test_mixed_valid_and_invalid_cases_are_preserved() -> None:
    cases = [
        descriptor("case-001", "valid_regression", ["sample", "A"]),
        descriptor("case-002", "invalid_poc", ["sample", "A" * 64], 1),
        b"{not valid json",
        {"case_id": "case-004", "kind": "valid_regression",
         "input": {"argv": ["sample", "B"]}, "expectation": {"exit_code": 0}},
    ]
    job = build(cases)
    assert schema_errors(job) == []
    assert job["admission"]["status"] == "accepted"
    records = job["cases"]["records"]
    assert len(records) == 4
    assert job["cases"]["valid_case_ids"] == ["case-001", "case-002", "case-004"]
    assert len(job["cases"]["invalid_case_ids"]) == 1
    invalid = [r for r in records if r["validation_status"] == "invalid"]
    assert invalid and invalid[0]["canonical_sha256"] is None
    assert invalid[0]["reason_code"] == "case_invalid_format"
    assert invalid[0]["raw_sha256"] == invalid[0]["raw_artifact"]["sha256"]
    # invalid record is in the bundle hash but not in the contract-scoped set
    bundle = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert bundle  # vectors loaded in other tests; structural sanity only
    valid_cases = [r for r in records if r["validation_status"] == "valid"]
    assert canonical.case_set_sha(valid_cases) == job["cases"]["case_set_sha256"]
    assert job["cases"]["case_bundle_sha256"] != job["cases"]["case_set_sha256"]


def test_all_invalid_or_no_cases_are_analysis_only() -> None:
    job = build([b"{not json", b"[]"])
    assert schema_errors(job) == []
    assert job["admission"]["status"] == "analysis_only"
    assert job["admission"]["reason_codes"] == ["no_valid_cases"]
    assert len(job["cases"]["invalid_case_ids"]) == 2
    job2 = build([])
    assert job2["admission"]["status"] == "analysis_only"
    assert job2["admission"]["reason_codes"] == ["no_cases"]


def test_duplicate_case_ids_and_orthogonal_kind_validation() -> None:
    dup = [descriptor("case-dup", "valid_regression", ["sample", "A"]),
           descriptor("case-dup", "valid_regression", ["sample", "B"])]
    job = build(dup)
    assert job["admission"]["status"] == "analysis_only"
    assert job["admission"]["reason_codes"] == ["no_valid_cases"]
    records = job["cases"]["records"]
    assert len(records) == 2
    assert all(r["validation_status"] == "invalid" for r in records)
    assert all(r["reason_code"] == "duplicate_case_id" for r in records)
    assert all(r["canonical_sha256"] is None for r in records)
    # invalid_poc + valid is normal and accepted; malformed invalid_poc is invalid
    good = descriptor("case-poc", "invalid_poc", ["sample", "A" * 64], 1)
    malformed = {"case_id": "case-bad-poc", "kind": "invalid_poc",
                 "input": {"argv": "not-a-list"}, "expectation": {"exit_code": 1}}
    mixed = build([descriptor("case-ok", "valid_regression", ["sample", "A"]),
                   good, malformed])
    assert mixed["admission"]["status"] == "accepted"
    bad_record = next(r for r in mixed["cases"]["records"]
                      if r["case_id"] == "case-bad-poc")
    assert bad_record["kind"] == "invalid_poc"
    assert bad_record["validation_status"] == "invalid"
    assert bad_record["canonical_sha256"] is None


def test_backend_unknown_or_placeholder_is_never_accepted() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    for request in (
        {"repair_backend": "s1", "execution_backend": "managed-sandbox"},
        {"repair_backend": "s1", "execution_backend": "private-sandbox"},
        {"repair_backend": "s1", "execution_backend": "unknown-box"},
        {"repair_backend": "s2", "execution_backend": "github-linux"},
    ):
        job = build(cases, request=request)
        assert schema_errors(job) == []
        assert job["admission"]["status"] == "unsupported", request
        assert job["admission"]["status"] != "accepted"
        assert job["admission"]["reason_codes"]
    ok = build(cases, request={"repair_backend": "s1",
                               "execution_backend": "github-linux"})
    assert ok["admission"]["status"] == "accepted"


def test_backend_params_normalization_and_request_errors() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    base = build(cases)
    empty = build(cases, request={"repair_backend": "s1",
                                  "execution_backend": "github-linux",
                                  "backend_params": {}})
    assert (base["provenance"]["request_fingerprint"]
            == empty["provenance"]["request_fingerprint"])
    with_params = build(cases, request={
        "repair_backend": "s1", "execution_backend": "github-linux",
        "backend_params": {"planner": "s1"}})
    assert (with_params["provenance"]["request_fingerprint"]
            != base["provenance"]["request_fingerprint"])
    with pytest.raises(admission.AdmissionInputError):
        build(cases, request={"repair_backend": "s1",
                              "execution_backend": "github-linux",
                              "backend_params": []})
    with pytest.raises(admission.AdmissionInputError):
        build(cases, request={"repair_backend": 123,
                              "execution_backend": "github-linux"})


def test_evidence_refs_are_preserved() -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    raw = b"sanitizer log"
    sha = canonical.sha256_hex(raw)
    evidence = [{"evidence_id": "ev-001", "kind": "sanitizer_evidence",
                 "bytes": raw, "artifact_ref": f"var/artifacts/sha256/{sha}",
                 "sha256": sha}]
    job = build(cases, evidence=evidence)
    assert schema_errors(job) == []
    assert job["evidence"] == [{
        "evidence_id": "ev-001", "kind": "sanitizer_evidence",
        "artifact_ref": f"var/artifacts/sha256/{sha}", "size": len(raw),
        "sha256": sha}]


def test_verify_artifact_integrity_fails_closed(tmp_path: Path) -> None:
    cases = [descriptor("case-001", "valid_regression", ["sample", "A"])]
    elf = minimal_elf()
    binary_sha = canonical.sha256_hex(elf)
    (tmp_path / "var" / "artifacts" / "sha256").mkdir(parents=True)
    binary_path = tmp_path / "var" / "artifacts" / "sha256" / binary_sha
    binary_path.write_bytes(elf)
    job = build(cases)
    # rewrite artifact refs to tmp root and materialize cases/contract blobs
    job["binary"]["artifact_ref"] = f"var/artifacts/sha256/{binary_sha}"
    for record in job["cases"]["records"]:
        raw = record["raw_artifact"]
        p = tmp_path / raw["artifact_ref"]
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(json.dumps(
            next(c for c in cases if c["case_id"] == record["case_id"])).encode())
        assert canonical.sha256_hex(p.read_bytes()) == raw["sha256"]
    contract = job["contract"]
    cpath = tmp_path / contract["artifact_ref"]
    cpath.parent.mkdir(parents=True, exist_ok=True)
    cpath.write_bytes(contract_bytes(elf, job["cases"]["case_set_sha256"]))
    assert admission.verify_artifact_integrity(job, tmp_path) == []
    binary_path.write_bytes(b"mutated")
    errors = admission.verify_artifact_integrity(job, tmp_path)
    assert any("binary" in e and "sha256 mismatch" in e for e in errors)
    binary_path.write_bytes(elf)
    cpath.unlink()
    errors = admission.verify_artifact_integrity(job, tmp_path)
    assert any("contract" in e and "missing artifact" in e for e in errors)


def test_legacy_adapter_job_is_labelled_and_bounded() -> None:
    elf = minimal_elf()
    binary_sha = canonical.sha256_hex(elf)
    oracle = json.dumps({"valid": [""], "invalid": ["A" * 64]}).encode()
    file_sha = canonical.sha256_hex(oracle)
    contract = json.dumps({"schema_version": "ContractV2",
                           "binary_sha256": binary_sha}).encode()
    contract_sha = canonical.sha256_hex(contract)
    job = admission.build_legacy_job(
        job_id="tsk_aaaaaaaaaaaaaaaa",
        fixture_id="stack-overflow-01",
        binary_bytes=elf,
        original_name="vuln.elf",
        binary_ref=f"var/artifacts/sha256/{binary_sha}",
        case_files=[{"name": "cases.json", "bytes": oracle,
                     "artifact_ref": f"var/artifacts/sha256/{file_sha}",
                     "sha256": file_sha, "format": "json"}],
        contract_bytes=contract,
        contract_ref=f"var/artifacts/sha256/{contract_sha}",
        contract_schema="ContractV2",
        legacy_analysis_status="ok",
    )
    assert schema_errors(job) == []
    assert job["intake_mode"] == "legacy_fixture_demo"
    assert job["legacy_catalog_ref"] == "stack-overflow-01"
    assert job["admission"]["status"] == "accepted"
    # PoC cases are valid, parseable inputs: invalid_case_ids is only for
    # structurally invalid records (kind and validation_status are orthogonal).
    assert job["cases"]["valid_case_ids"] == ["case-001", "case-002"]
    assert job["cases"]["invalid_case_ids"] == []
    assert job["cases"]["records"][0]["kind"] == "valid_regression"
    assert job["cases"]["records"][1]["kind"] == "invalid_poc"
    no_finding = admission.build_legacy_job(
        job_id="tsk_bbbbbbbbbbbbbbbb",
        fixture_id="stack-overflow-01",
        binary_bytes=elf,
        original_name="vuln.elf",
        binary_ref=f"var/artifacts/sha256/{binary_sha}",
        case_files=[{"name": "cases.json", "bytes": oracle,
                     "artifact_ref": f"var/artifacts/sha256/{file_sha}",
                     "sha256": file_sha, "format": "json"}],
        contract_bytes=contract,
        contract_ref=f"var/artifacts/sha256/{contract_sha}",
        contract_schema="ContractV2",
        legacy_analysis_status="no_supported_finding",
    )
    assert schema_errors(no_finding) == []
    assert no_finding["admission"]["status"] == "unsupported"
    assert no_finding["admission"]["reason_codes"] == ["analysis_no_supported_finding"]
