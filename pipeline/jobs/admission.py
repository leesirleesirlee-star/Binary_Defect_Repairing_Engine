"""RepairJobV1 admission construction and integrity checks (WS2a, ADR-0012).

Jobs owns admission policy, canonical hashes/fingerprints and artifact
references. ELF facts come from the analysis boundary (pipeline.analyze.
elf_facts). No repair, verification or guest execution happens here; accepted
never means executed or verified and proofs stay not_run in WS2a.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from pipeline.analyze.elf_facts import analyze_elf_facts, classify_elf
from pipeline.jobs import backends, canonical

ADMISSION_POLICY_VERSION = "RepairJobAdmissionV1"
ANALYZER_VERSION = "elfstatic-1"
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_STDIN_REF = re.compile(r"^\S+$")
_KINDS = ("valid_regression", "invalid_poc")
_EVIDENCE_KINDS = ("crash_evidence", "sanitizer_evidence", "other")
_LEGACY_POC_MARKERS = ("poc", "invalid", "crash", "error")


class AdmissionInputError(ValueError):
    """Transport-shape request error (e.g. missing/ill-typed backend field)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


def _case_id_for(index: int, parsed: Any) -> str:
    if isinstance(parsed, dict) and isinstance(parsed.get("case_id"), str):
        candidate = parsed["case_id"].strip()
        if candidate:
            return candidate
    return f"case-malformed-{index:03d}"


def _invalid_record(
    *,
    case_id: str,
    kind: str,
    raw_artifact: dict[str, Any],
    raw_sha256: str,
    reason_code: str,
) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "kind": kind if kind in _KINDS else "valid_regression",
        "validation_status": "invalid",
        "reason_code": reason_code,
        "raw_artifact": raw_artifact,
        "raw_sha256": raw_sha256,
        "canonical_sha256": None,
        "input": {
            "argv": [],
            "stdin_artifact_ref": None,
            "stdin_sha256": None,
            "env": {},
        },
        "expectation": {"exit_code": None},
    }


def _parse_structured_case(
    *,
    index: int,
    raw_bytes: bytes,
    raw_artifact: dict[str, Any],
    raw_sha256: str,
) -> dict[str, Any]:
    """Parse one uploaded structured case descriptor (general upload).

    kind and validation_status are orthogonal: a parseable invalid_poc is a
    valid case; a broken descriptor is invalid with a reason code and preserved
    raw artifact.
    """
    parsed: Any = None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _invalid_record(
            case_id=f"case-malformed-{index:03d}", kind="valid_regression",
            raw_artifact=raw_artifact, raw_sha256=raw_sha256,
            reason_code="case_invalid_format")
    case_id = _case_id_for(index, parsed)
    kind = parsed.get("kind") if isinstance(parsed, dict) else None
    if not isinstance(parsed, dict):
        return _invalid_record(
            case_id=case_id, kind="valid_regression", raw_artifact=raw_artifact,
            raw_sha256=raw_sha256, reason_code="case_invalid_format")
    if kind not in _KINDS:
        kind = "valid_regression"
    try:
        if not isinstance(parsed.get("case_id"), str) or not parsed["case_id"].strip():
            raise ValueError("case_id")
        if parsed.get("kind") not in _KINDS:
            raise ValueError("kind")
        inp = parsed.get("input")
        if not isinstance(inp, dict):
            raise ValueError("input")
        argv = inp.get("argv")
        if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
            raise ValueError("argv")
        env = inp.get("env", {})
        if env is None:
            env = {}
        if not isinstance(env, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in env.items()
        ):
            raise ValueError("env")
        stdin_ref = inp.get("stdin_artifact_ref")
        stdin_sha = inp.get("stdin_sha256")
        if not (stdin_ref is None and stdin_sha is None):
            if not (
                isinstance(stdin_ref, str)
                and bool(_STDIN_REF.match(stdin_ref))
                and _is_hex64(stdin_sha)
            ):
                raise ValueError("stdin")
        expectation = parsed.get("expectation")
        if not isinstance(expectation, dict) or "exit_code" not in expectation:
            raise ValueError("expectation")
        exit_code = expectation["exit_code"]
        if exit_code is not None and (
            isinstance(exit_code, bool) or not isinstance(exit_code, int)
        ):
            raise ValueError("exit_code")
        record = {
            "case_id": parsed["case_id"].strip(),
            "kind": parsed["kind"],
            "validation_status": "valid",
            "reason_code": None,
            "raw_artifact": raw_artifact,
            "raw_sha256": raw_sha256,
            "canonical_sha256": None,
            "input": {
                "argv": list(argv),
                "stdin_artifact_ref": stdin_ref,
                "stdin_sha256": stdin_sha,
                "env": dict(env),
            },
            "expectation": {"exit_code": exit_code},
        }
        record["canonical_sha256"] = canonical.case_canonical_sha(record)
        return record
    except (ValueError, TypeError):
        return _invalid_record(
            case_id=case_id, kind=kind if isinstance(kind, str) else "valid_regression",
            raw_artifact=raw_artifact, raw_sha256=raw_sha256,
            reason_code="case_invalid_format")


def _finalize_cases(
    records: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[str], str, str]:
    counts = Counter(record["case_id"] for record in records)
    for record in records:
        if counts[record["case_id"]] > 1:
            record["validation_status"] = "invalid"
            record["reason_code"] = "duplicate_case_id"
            record["canonical_sha256"] = None
    valid_ids = sorted(
        record["case_id"] for record in records
        if record["validation_status"] == "valid")
    invalid_ids = sorted(
        record["case_id"] for record in records
        if record["validation_status"] == "invalid")
    bundle_sha = canonical.case_bundle_sha(records)
    set_sha = canonical.case_set_sha(
        [record for record in records if record["validation_status"] == "valid"])
    return records, valid_ids, invalid_ids, bundle_sha, set_sha


def _legacy_case_records(
    files: list[dict[str, Any]],
    *,
    original_name: str,
) -> list[dict[str, Any]]:
    """Convert legacy demo case files (oracle JSON / text lists) into records.

    Legacy fixture/demo tasks keep their historical filename-bucketed case
    intake as a labelled adapter; general uploads never use filename semantics.
    """
    records: list[dict[str, Any]] = []
    counter = 0

    def add(entry: Any, kind: str, file_info: dict[str, Any]) -> None:
        nonlocal counter
        counter += 1
        raw_artifact = {
            "artifact_ref": file_info["artifact_ref"],
            "size": len(file_info["bytes"]),
            "sha256": file_info["sha256"],
        }
        record = {
            "case_id": f"case-{counter:03d}",
            "kind": kind,
            "validation_status": "valid",
            "reason_code": None,
            "raw_artifact": raw_artifact,
            "raw_sha256": file_info["sha256"],
            "canonical_sha256": None,
            "input": {
                "argv": [original_name, str(entry)],
                "stdin_artifact_ref": None,
                "stdin_sha256": None,
                "env": {},
            },
            "expectation": {"exit_code": 0},
        }
        record["canonical_sha256"] = canonical.case_canonical_sha(record)
        records.append(record)

    for item in files:
        name = str(item.get("name") or "cases.txt")
        lowered = name.lower()
        try:
            text = item["bytes"].decode("utf-8")
        except UnicodeDecodeError:
            continue
        file_format = item.get("format") or (
            "json" if lowered.endswith(".json") else "text")
        if file_format == "text":
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            kind = ("invalid_poc"
                    if any(marker in lowered for marker in _LEGACY_POC_MARKERS)
                    else "valid_regression")
            for line in lines:
                add(line, kind, item)
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        for key, kind in (("valid", "valid_regression"),
                          ("invalid", "invalid_poc")):
            values = parsed.get(key)
            if not isinstance(values, list):
                continue
            for entry in values:
                add(entry, kind, item)
    return records


def _parse_contract_file(
    contract_file: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None, Any]:
    """Return (contract_record, reason_code, parsed_json) for an upload."""
    if contract_file is None:
        return None, "contract_missing", None
    raw = contract_file.get("bytes")
    if not isinstance(raw, (bytes, bytearray)):
        return None, "contract_invalid", None
    raw = bytes(raw)
    sha = contract_file.get("sha256") or canonical.sha256_hex(raw)
    artifact_ref = contract_file.get("artifact_ref")
    if not isinstance(artifact_ref, str) or not artifact_ref:
        return None, "contract_invalid", None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "contract_invalid", None
    if not isinstance(parsed, dict):
        return None, "contract_invalid", None
    binary_sha = parsed.get("binary_sha256")
    case_set_sha = parsed.get("case_set_sha256")
    if not (_is_hex64(binary_sha) and _is_hex64(case_set_sha)):
        return None, "contract_invalid", parsed
    schema = parsed.get("schema_version") or parsed.get("schema") or "ContractV2"
    if not isinstance(schema, str) or not schema:
        schema = "ContractV2"
    record = {
        "artifact_ref": artifact_ref,
        "sha256": sha,
        "schema": schema,
        "binary_sha256": binary_sha,
        "case_set_sha256": case_set_sha,
    }
    return record, None, parsed


def _evidence_records(
    evidence_files: list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, item in enumerate(evidence_files or [], start=1):
        raw = bytes(item["bytes"])
        sha = item.get("sha256") or canonical.sha256_hex(raw)
        artifact_ref = item.get("artifact_ref")
        if not isinstance(artifact_ref, str) or not artifact_ref:
            raise AdmissionInputError("invalid_request")
        kind = item.get("kind") if item.get("kind") in _EVIDENCE_KINDS else "other"
        evidence_id = item.get("evidence_id")
        if not isinstance(evidence_id, str) or not evidence_id.strip():
            evidence_id = f"ev-{index:03d}"
        records.append({
            "evidence_id": evidence_id.strip(),
            "kind": kind,
            "artifact_ref": artifact_ref,
            "size": len(raw),
            "sha256": sha,
        })
    return records


def _resolve_request(request: dict[str, Any] | None) -> dict[str, Any]:
    source = request or {}
    repair_backend = source.get("repair_backend", backends.DEFAULT_REPAIR_BACKEND)
    execution_backend = source.get(
        "execution_backend", backends.DEFAULT_EXECUTION_BACKEND)
    if not isinstance(repair_backend, str) or not repair_backend.strip():
        raise AdmissionInputError("invalid_request")
    if not isinstance(execution_backend, str) or not execution_backend.strip():
        raise AdmissionInputError("invalid_request")
    params = source.get("backend_params")
    if params is not None and not isinstance(params, dict):
        raise AdmissionInputError("invalid_request")
    doc: dict[str, Any] = {
        "repair_backend": repair_backend.strip(),
        "execution_backend": execution_backend.strip(),
    }
    if params is not None:
        doc["backend_params"] = dict(params)
    return doc


def _assemble(
    *,
    job_id: str,
    intake_mode: str,
    legacy_catalog_ref: str | None,
    binary_bytes: bytes,
    original_name: str,
    binary_ref: str,
    case_records: list[dict[str, Any]],
    valid_ids: list[str],
    invalid_ids: list[str],
    case_bundle_sha: str,
    case_set_sha: str,
    evidence_records: list[dict[str, Any]],
    contract_record: dict[str, Any] | None,
    contract_reason: str | None,
    request: dict[str, Any],
    legacy_analysis_status: str | None = None,
    legacy_contract_binding: bool = False,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    binary_sha = canonical.sha256_hex(binary_bytes)
    facts = analyze_elf_facts(binary_bytes)
    elf_class, elf_reasons = classify_elf(facts)
    reasons: list[str] = []
    if elf_class == "invalid":
        status = "invalid"
        reasons = list(elf_reasons)
    elif elf_class == "unsupported":
        status = "unsupported"
        reasons = list(elf_reasons)
    elif not valid_ids:
        status = "analysis_only"
        reasons = ["no_cases" if not case_records else "no_valid_cases"]
    elif contract_reason:
        status = "analysis_only"
        reasons = [contract_reason]
    elif legacy_contract_binding and contract_record is not None:
        # legacy fixture contract has no case_set_sha256 field; the adapter
        # derives the binding only after verifying binary_sha256 equality.
        if contract_record["binary_sha256"] != binary_sha:
            status = "analysis_only"
            reasons = ["contract_binding_mismatch"]
        else:
            status = "accepted"
            reasons = []
    else:
        if contract_record is None:
            status = "analysis_only"
            reasons = ["contract_missing"]
        elif (
            contract_record["binary_sha256"] != binary_sha
            or contract_record["case_set_sha256"] != case_set_sha
        ):
            status = "analysis_only"
            reasons = ["contract_binding_mismatch"]
        else:
            status = "accepted"
            reasons = []
    if status == "accepted":
        backend_reasons: list[str] = []
        for kind, name in (("repair", request["repair_backend"]),
                           ("execution", request["execution_backend"])):
            reason = backends.backend_reason(kind, name)
            if reason and reason not in backend_reasons:
                backend_reasons.append(reason)
        if backend_reasons:
            status = "unsupported"
            reasons = backend_reasons
    if (
        legacy_analysis_status is not None
        and legacy_analysis_status != "ok"
        and status == "accepted"
    ):
        status = "unsupported"
        reasons = ["analysis_no_supported_finding"]
    contract_sha = contract_record["sha256"] if contract_record is not None else None
    fingerprint = canonical.request_fingerprint({
        "binary_sha256": binary_sha,
        "case_bundle_sha256": case_bundle_sha,
        "contract_sha256": contract_sha,
        "repair_backend": request["repair_backend"],
        "execution_backend": request["execution_backend"],
        "backend_params": request.get("backend_params", {}),
        "admission_policy_version": ADMISSION_POLICY_VERSION,
    })
    job: dict[str, Any] = {
        "schema_version": "RepairJobV1",
        "job_id": job_id,
        "intake_mode": intake_mode,
        "binary": {
            "artifact_ref": binary_ref,
            "original_name": original_name,
            "size": len(binary_bytes),
            "sha256": binary_sha,
            "elf": facts,
        },
        "cases": {
            "records": case_records,
            "valid_case_ids": valid_ids,
            "invalid_case_ids": invalid_ids,
            "case_bundle_sha256": case_bundle_sha,
            "case_set_sha256": case_set_sha,
        },
        "evidence": evidence_records,
        "contract": contract_record,
        "request": request,
        "admission": {
            "status": status,
            "reason_codes": reasons,
            "policy_version": ADMISSION_POLICY_VERSION,
        },
        "execution": {"status": "not_started"},
        "proofs": {
            "behaviour": {"status": "not_run"},
            "compliance": {"status": "not_run"},
        },
        "provenance": {
            "binary_sha256": binary_sha,
            "case_bundle_sha256": case_bundle_sha,
            "case_set_sha256": case_set_sha,
            "contract_sha256": contract_sha,
            "analyzer_version": ANALYZER_VERSION,
            "admission_policy_version": ADMISSION_POLICY_VERSION,
            "request_fingerprint": fingerprint,
        },
    }
    if intake_mode == "legacy_fixture_demo":
        if not legacy_catalog_ref:
            raise AdmissionInputError("invalid_request")
        job["legacy_catalog_ref"] = legacy_catalog_ref
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise AdmissionInputError("invalid_request")
        job["idempotency_key"] = idempotency_key.strip()
    return job


def build_general_job(
    *,
    job_id: str,
    binary_bytes: bytes,
    original_name: str,
    binary_ref: str,
    case_files: list[dict[str, Any]],
    evidence_files: list[dict[str, Any]] | None = None,
    contract_file: dict[str, Any] | None = None,
    request: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Build one general-upload RepairJobV1 from stored artifact references."""
    request_doc = _resolve_request(request)
    raw_cases = []
    for index, item in enumerate(case_files, start=1):
        raw = bytes(item["bytes"])
        sha = item.get("sha256") or canonical.sha256_hex(raw)
        ref = item.get("artifact_ref")
        if not isinstance(ref, str) or not ref:
            raise AdmissionInputError("invalid_request")
        raw_artifact = {"artifact_ref": ref, "size": len(raw), "sha256": sha}
        raw_cases.append(_parse_structured_case(
            index=index, raw_bytes=raw, raw_artifact=raw_artifact,
            raw_sha256=sha))
    records, valid_ids, invalid_ids, bundle_sha, set_sha = _finalize_cases(raw_cases)
    contract_record, contract_reason, _parsed = _parse_contract_file(contract_file)
    binary_sha = canonical.sha256_hex(binary_bytes)
    if contract_record is not None:
        # binding is evaluated in _assemble; parse_contract_file only checks shape
        if (
            contract_record["binary_sha256"] != binary_sha
            or contract_record["case_set_sha256"] != set_sha
        ):
            contract_reason = "contract_binding_mismatch"
    evidence = _evidence_records(evidence_files)
    return _assemble(
        job_id=job_id,
        intake_mode="general_upload",
        legacy_catalog_ref=None,
        binary_bytes=binary_bytes,
        original_name=original_name,
        binary_ref=binary_ref,
        case_records=records,
        valid_ids=valid_ids,
        invalid_ids=invalid_ids,
        case_bundle_sha=bundle_sha,
        case_set_sha=set_sha,
        evidence_records=evidence,
        contract_record=contract_record,
        contract_reason=contract_reason,
        request=request_doc,
        idempotency_key=idempotency_key,
    )


def build_legacy_job(
    *,
    job_id: str,
    fixture_id: str,
    binary_bytes: bytes,
    original_name: str,
    binary_ref: str,
    case_files: list[dict[str, Any]],
    contract_bytes: bytes | None,
    contract_ref: str | None,
    contract_schema: str | None,
    request: dict[str, Any] | None = None,
    legacy_analysis_status: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Build a legacy_fixture_demo RepairJobV1 (adapter around frozen fixtures)."""
    request_doc = _resolve_request(request)
    records = _legacy_case_records(case_files, original_name=original_name)
    records, valid_ids, invalid_ids, bundle_sha, set_sha = _finalize_cases(records)
    binary_sha = canonical.sha256_hex(binary_bytes)
    contract_record: dict[str, Any] | None = None
    contract_reason: str | None = "contract_missing"
    legacy_binding = False
    if contract_bytes is not None and contract_ref:
        sha = canonical.sha256_hex(contract_bytes)
        if isinstance(contract_schema, str) and contract_schema:
            schema_name = contract_schema
        elif contract_schema is None:
            schema_name = "ContractV2"
        else:
            schema_name = f"ContractV{contract_schema}"
        contract_record = {
            "artifact_ref": contract_ref,
            "sha256": sha,
            "schema": schema_name,
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
        }
        legacy_binding = True
        contract_reason = None
    return _assemble(
        job_id=job_id,
        intake_mode="legacy_fixture_demo",
        legacy_catalog_ref=fixture_id,
        binary_bytes=binary_bytes,
        original_name=original_name,
        binary_ref=binary_ref,
        case_records=records,
        valid_ids=valid_ids,
        invalid_ids=invalid_ids,
        case_bundle_sha=bundle_sha,
        case_set_sha=set_sha,
        evidence_records=[],
        contract_record=contract_record,
        contract_reason=contract_reason,
        request=request_doc,
        legacy_analysis_status=legacy_analysis_status,
        legacy_contract_binding=legacy_binding,
        idempotency_key=idempotency_key,
    )


def verify_artifact_integrity(job: dict[str, Any], root: Path) -> list[str]:
    """Re-hash every referenced artifact; return errors for fail-closed checks."""
    errors: list[str] = []
    root = Path(root)
    hash_cache: dict[str, tuple[int, str] | None] = {}

    def check(ref: Any, size: Any, sha: Any, label: str) -> None:
        if not isinstance(ref, str) or not ref:
            errors.append(f"{label}: missing artifact_ref")
            return
        if ref not in hash_cache:
            path = (root / ref).resolve()
            try:
                path.relative_to(root.resolve())
            except ValueError:
                errors.append(f"{label}: artifact_ref escapes root: {ref}")
                hash_cache[ref] = None
                return
            if not path.is_file():
                errors.append(f"{label}: missing artifact {ref}")
                hash_cache[ref] = None
                return
            data = path.read_bytes()
            hash_cache[ref] = (len(data), canonical.sha256_hex(data))
        cached = hash_cache[ref]
        if cached is None:
            return
        actual_size, actual_sha = cached
        if size is not None and actual_size != size:
            errors.append(f"{label}: size mismatch ({actual_size} != {size})")
        if actual_sha != sha:
            errors.append(f"{label}: sha256 mismatch")

    binary = job.get("binary") or {}
    check(binary.get("artifact_ref"), binary.get("size"), binary.get("sha256"),
          "binary")
    provenance = job.get("provenance") or {}
    if binary.get("sha256") != provenance.get("binary_sha256"):
        errors.append("binary: provenance binary_sha256 mismatch")
    cases = job.get("cases") or {}
    if cases.get("case_bundle_sha256") != provenance.get("case_bundle_sha256"):
        errors.append("cases: provenance case_bundle_sha256 mismatch")
    if cases.get("case_set_sha256") != provenance.get("case_set_sha256"):
        errors.append("cases: provenance case_set_sha256 mismatch")
    for record in cases.get("records") or []:
        raw = record.get("raw_artifact") or {}
        check(raw.get("artifact_ref"), raw.get("size"), raw.get("sha256"),
              f"case {record.get('case_id')}")
        if record.get("raw_sha256") != raw.get("sha256"):
            errors.append(
                f"case {record.get('case_id')}: raw_sha256 != raw_artifact.sha256")
    for item in job.get("evidence") or []:
        check(item.get("artifact_ref"), item.get("size"), item.get("sha256"),
              f"evidence {item.get('evidence_id')}")
    contract = job.get("contract")
    if isinstance(contract, dict):
        check(contract.get("artifact_ref"), None, contract.get("sha256"),
              "contract")
        if contract.get("sha256") != provenance.get("contract_sha256"):
            errors.append("contract: provenance contract_sha256 mismatch")
    elif provenance.get("contract_sha256") is not None:
        errors.append("contract: provenance contract_sha256 set without contract")
    return errors
