"""RepairJobV1 admission construction and integrity checks (WS2a, ADR-0012).

Jobs owns admission policy, canonical hashes/fingerprints, artifact references
and idempotency inputs. ELF header/program-header admission facts are produced
by pipeline.jobs.elf_facts (the M4 analysis module still owns deeper
disassembly/findings). No repair, verification or guest execution happens
here; accepted never means executed or verified and proofs stay not_run in
WS2a.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import tempfile
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.jobs import backends, canonical
from pipeline.jobs.auto_contract import build_auto_contract
from pipeline.jobs.elf_facts import analyze_elf_facts, classify_elf
from schemas.ws2b0_semantics import validate_repair_contract_semantics

ADMISSION_POLICY_VERSION = "RepairJobAdmissionV1"
ANALYZER_VERSION = "elfstatic-1"
_SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_KINDS = ("valid_regression", "invalid_poc")
_EVIDENCE_KINDS = ("crash_evidence", "sanitizer_evidence", "other")
_LEGACY_POC_MARKERS = ("poc", "invalid", "crash", "error")
_MAX_ARGV = 256
_MAX_ARG_LEN = 4096
_MAX_ENV = 128
_MAX_ENV_KEY = 128
_MAX_ENV_VALUE = 4096
_MAX_STDIN_BYTES = 8 * 1024 * 1024


class AdmissionInputError(ValueError):
    """Transport-shape request error (e.g. missing/ill-typed backend field)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


@lru_cache(maxsize=8)
def _schema(name: str) -> dict[str, Any]:
    return json.loads((_SCHEMA_DIR / name).read_text(encoding="utf-8"))


def _schema_valid(parsed: Any, name: str) -> bool:
    try:
        validator = jsonschema.Draft202012Validator(_schema(name))
        return not list(validator.iter_errors(parsed))
    except (OSError, ValueError, jsonschema.SchemaError):
        return False


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte to fd (os.write may return short writes)."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise OSError("short write: os.write returned 0 bytes")
        written += chunk


def _store_stdin_blob(root: Path, data: bytes) -> tuple[str, str]:
    """Store a stdin artifact content-addressed under root and return (ref, sha)."""
    sha = canonical.sha256_hex(data)
    ref = f"var/artifacts/sha256/{sha}"
    path = (root / ref).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise ValueError("stdin path escapes root") from error
    path.parent.mkdir(parents=True, exist_ok=True)
    if not (path.is_file() and canonical.sha256_hex(path.read_bytes()) == sha):
        fd, name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
        temporary = Path(name)
        try:
            try:
                _write_all(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(temporary, path)
        finally:
            try:
                temporary.unlink()
            except OSError:
                pass
    return ref, sha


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


def _validate_argv_env(argv: Any, env: Any) -> tuple[list[str], dict[str, str]]:
    if not isinstance(argv, list) or not (1 <= len(argv) <= _MAX_ARGV):
        raise ValueError("argv")
    if not all(isinstance(item, str) for item in argv):
        raise ValueError("argv")
    if not argv[0]:
        raise ValueError("argv0")
    for item in argv:
        if "\x00" in item or len(item) > _MAX_ARG_LEN:
            raise ValueError("argv")
    if env is None:
        env = {}
    if not isinstance(env, dict) or len(env) > _MAX_ENV:
        raise ValueError("env")
    clean: dict[str, str] = {}
    for key, value in env.items():
        if (
            not isinstance(key, str)
            or not isinstance(value, str)
            or len(key) > _MAX_ENV_KEY
            or len(value) > _MAX_ENV_VALUE
            or "\x00" in value
            or not _ENV_KEY.match(key)
        ):
            raise ValueError("env")
        clean[key] = value
    return list(argv), clean


def _resolve_stdin(
    inp: dict[str, Any],
    *,
    root: Path | None,
) -> tuple[str | None, str | None]:
    """Resolve/verify stdin content: null pair, explicit ref+sha, or stdin_base64."""
    stdin_base64 = inp.get("stdin_base64")
    explicit_ref = inp.get("stdin_artifact_ref")
    explicit_sha = inp.get("stdin_sha256")
    if stdin_base64 is not None:
        if explicit_ref is not None or explicit_sha is not None:
            raise ValueError("stdin")
        if not isinstance(stdin_base64, str) or root is None:
            raise ValueError("stdin")
        try:
            data = base64.b64decode(stdin_base64, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("stdin") from error
        if len(data) > _MAX_STDIN_BYTES:
            raise ValueError("stdin")
        ref, sha = _store_stdin_blob(root, data)
        # Re-read/re-hash from disk: never trust in-memory bytes alone.
        stored = (root / ref).resolve()
        if not stored.is_file() or canonical.sha256_hex(stored.read_bytes()) != sha:
            raise ValueError("stdin")
        return ref, sha
    if explicit_ref is None and explicit_sha is None:
        return None, None
    if not (isinstance(explicit_ref, str) and _is_hex64(explicit_sha)):
        raise ValueError("stdin")
    if explicit_ref != f"var/artifacts/sha256/{explicit_sha}":
        raise ValueError("stdin")
    if root is None:
        raise ValueError("stdin")
    path = (root / explicit_ref).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError as error:
        raise ValueError("stdin") from error
    if not path.is_file():
        raise ValueError("stdin")
    if canonical.sha256_hex(path.read_bytes()) != explicit_sha:
        raise ValueError("stdin")
    return explicit_ref, explicit_sha


def _parse_structured_case(
    *,
    index: int,
    raw_bytes: bytes,
    raw_artifact: dict[str, Any],
    raw_sha256: str,
    root: Path | None,
) -> dict[str, Any]:
    """Parse one uploaded structured case descriptor (general upload).

    kind and validation_status are orthogonal: a parseable invalid_poc is a
    valid case; a broken descriptor or unverifiable stdin is invalid with a
    reason code and preserved raw artifact.
    """
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return _invalid_record(
            case_id=f"case-malformed-{index:03d}",
            kind="valid_regression",
            raw_artifact=raw_artifact,
            raw_sha256=raw_sha256,
            reason_code="case_invalid_format",
        )
    case_id = _case_id_for(index, parsed)
    if not isinstance(parsed, dict):
        return _invalid_record(
            case_id=case_id,
            kind="valid_regression",
            raw_artifact=raw_artifact,
            raw_sha256=raw_sha256,
            reason_code="case_invalid_format",
        )
    kind = parsed.get("kind")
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
        argv, env = _validate_argv_env(inp.get("argv"), inp.get("env", {}))
        stdin_ref, stdin_sha = _resolve_stdin(inp, root=root)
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
                "argv": argv,
                "stdin_artifact_ref": stdin_ref,
                "stdin_sha256": stdin_sha,
                "env": env,
            },
            "expectation": {"exit_code": exit_code},
        }
        record["canonical_sha256"] = canonical.case_canonical_sha(record)
        return record
    except (ValueError, TypeError, OSError):
        return _invalid_record(
            case_id=case_id,
            kind=kind if isinstance(kind, str) else "valid_regression",
            raw_artifact=raw_artifact,
            raw_sha256=raw_sha256,
            reason_code="case_invalid_format",
        )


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
        record["case_id"] for record in records if record["validation_status"] == "valid"
    )
    invalid_ids = sorted(
        record["case_id"] for record in records if record["validation_status"] == "invalid"
    )
    bundle_sha = canonical.case_bundle_sha(records)
    set_sha = canonical.case_set_sha(
        [record for record in records if record["validation_status"] == "valid"]
    )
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
        file_format = item.get("format") or ("json" if lowered.endswith(".json") else "text")
        if file_format == "text":
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            kind = (
                "invalid_poc"
                if any(marker in lowered for marker in _LEGACY_POC_MARKERS)
                else "valid_regression"
            )
            for line in lines:
                add(line, kind, item)
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        for key, kind in (("valid", "valid_regression"), ("invalid", "invalid_poc")):
            values = parsed.get(key)
            if not isinstance(values, list):
                continue
            for entry in values:
                add(entry, kind, item)
    return records


def _parse_contract_file(
    contract_file: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None, Any]:
    """Validate a general-upload binding or full RepairContractV1.

    ContractBindingV1 remains a static admission binding. RepairContractV1 is
    the only full contract accepted by the WS2b S1 service. The advertised
    digest is never trusted: bytes, ref and SHA must agree before admission.
    """
    if contract_file is None:
        return None, "contract_missing", None
    raw = contract_file.get("bytes")
    if not isinstance(raw, (bytes, bytearray)):
        return None, "contract_invalid", None
    raw = bytes(raw)
    actual_sha = canonical.sha256_hex(raw)
    advertised_sha = contract_file.get("sha256")
    artifact_ref = contract_file.get("artifact_ref")
    if (
        not isinstance(artifact_ref, str)
        or artifact_ref != f"var/artifacts/sha256/{actual_sha}"
        or (advertised_sha is not None and advertised_sha != actual_sha)
    ):
        return None, "contract_invalid", None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, "contract_invalid", None
    if not isinstance(parsed, dict):
        return None, "contract_invalid", None
    version = parsed.get("schema_version")
    if version == "ContractBindingV1":
        if not _schema_valid(parsed, "ContractBindingV1.schema.json"):
            return None, "contract_invalid", parsed
        record = {
            "artifact_ref": artifact_ref,
            "sha256": actual_sha,
            "schema": "ContractBindingV1",
            "binary_sha256": parsed["binary_sha256"],
            "case_set_sha256": parsed["case_set_sha256"],
        }
        return record, None, parsed
    if version == "RepairContractV1":
        if not _schema_valid(parsed, "RepairContractV1.schema.json"):
            return None, "contract_invalid", parsed
        if validate_repair_contract_semantics(parsed):
            return None, "contract_invalid", parsed
        record = {
            "artifact_ref": artifact_ref,
            "sha256": actual_sha,
            "schema": "RepairContractV1",
            "binary_sha256": parsed["binary_sha256"],
            "case_set_sha256": parsed["case_set_sha256"],
        }
        return record, None, parsed
    if version in (1, 2, "ContractV1", "ContractV2"):
        # Legacy full contracts stay inside the labelled fixture adapter.
        return None, "contract_invalid", parsed
    return None, "contract_invalid", parsed


def _parse_legacy_contract(
    contract_bytes: bytes,
) -> tuple[str | None, dict[str, Any] | None]:
    """Validate a frozen fixture contract against ContractV1/V2 schemas.

    Returns (schema_name, parsed); schema_name is None when invalid.
    """
    try:
        parsed = json.loads(contract_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, None
    if not isinstance(parsed, dict):
        return None, None
    version = parsed.get("schema_version")
    if version in (1, "ContractV1"):
        name = "ContractV1"
    elif version in (2, "ContractV2"):
        name = "ContractV2"
    else:
        return None, None
    if not _schema_valid(parsed, f"{name}.schema.json"):
        return None, None
    return name, parsed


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
        records.append(
            {
                "evidence_id": evidence_id.strip(),
                "kind": kind,
                "artifact_ref": artifact_ref,
                "size": len(raw),
                "sha256": sha,
            }
        )
    return records


def _resolve_request(request: dict[str, Any] | None) -> dict[str, Any]:
    source = request or {}
    repair_backend = source.get("repair_backend", backends.DEFAULT_REPAIR_BACKEND)
    execution_backend = source.get("execution_backend", backends.DEFAULT_EXECUTION_BACKEND)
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
    for key in ("repair_intent", "policy_hint"):
        value = source.get(key)
        if value is not None:
            if not isinstance(value, dict):
                raise AdmissionInputError("invalid_request")
            doc[key] = dict(value)
    return doc


def _request_fingerprint(
    *,
    binary_sha: str,
    case_bundle_sha: str,
    evidence_bundle_sha: str,
    contract_sha: str | None,
    request: dict[str, Any],
) -> str:
    return canonical.request_fingerprint(
        {
            "binary_sha256": binary_sha,
            "case_bundle_sha256": case_bundle_sha,
            "evidence_bundle_sha256": evidence_bundle_sha,
            "contract_sha256": contract_sha,
            "repair_backend": request["repair_backend"],
            "execution_backend": request["execution_backend"],
            "backend_params": request.get("backend_params", {}),
            "admission_policy_version": ADMISSION_POLICY_VERSION,
        }
    )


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
        for kind, name in (
            ("repair", request["repair_backend"]),
            ("execution", request["execution_backend"]),
        ):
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
    evidence_bundle_sha = canonical.evidence_bundle_sha(evidence_records)
    fingerprint = _request_fingerprint(
        binary_sha=binary_sha,
        case_bundle_sha=case_bundle_sha,
        evidence_bundle_sha=evidence_bundle_sha,
        contract_sha=contract_sha,
        request=request,
    )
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
            "evidence_bundle_sha256": evidence_bundle_sha,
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
    if "repair_intent" in request or "policy_hint" in request:
        job["contract_lifecycle"] = {
            "resolution_status": "not_started",
            "authorization_mode": None,
            "reason_codes": [],
        }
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
    root: Path | None = None,
    auto_contract: bool = False,
    defect: str = "",
) -> dict[str, Any]:
    """Build one general-upload RepairJobV1 from stored artifact references."""
    request_doc = _resolve_request(request)
    root_path = Path(root) if root is not None else None
    raw_cases = []
    for index, item in enumerate(case_files, start=1):
        raw = bytes(item["bytes"])
        sha = item.get("sha256") or canonical.sha256_hex(raw)
        ref = item.get("artifact_ref")
        if not isinstance(ref, str) or not ref:
            raise AdmissionInputError("invalid_request")
        raw_artifact = {"artifact_ref": ref, "size": len(raw), "sha256": sha}
        raw_cases.append(
            _parse_structured_case(
                index=index,
                raw_bytes=raw,
                raw_artifact=raw_artifact,
                raw_sha256=sha,
                root=root_path,
            )
        )
    records, valid_ids, invalid_ids, bundle_sha, set_sha = _finalize_cases(raw_cases)
    binary_sha = canonical.sha256_hex(binary_bytes)
    if contract_file is None and auto_contract and valid_ids:
        draft = build_auto_contract(
            binary_bytes=binary_bytes, binary_sha256=binary_sha,
            case_set_sha256=set_sha, case_records=records, defect=defect)
        if draft is not None:
            raw = json.dumps(
                draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            draft_sha = canonical.sha256_hex(raw)
            if root_path is not None:
                contract_ref, _ = _store_stdin_blob(root_path, raw)
            else:
                contract_ref = f"var/artifacts/sha256/{draft_sha}"
            contract_file = {
                "bytes": raw, "artifact_ref": contract_ref, "sha256": draft_sha,
            }
    contract_record, contract_reason, _parsed = _parse_contract_file(contract_file)
    if contract_record is not None:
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
    contract_schema: str | None = None,
    request: dict[str, Any] | None = None,
    legacy_analysis_status: str | None = None,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Build a legacy_fixture_demo RepairJobV1 (adapter around frozen fixtures)."""
    _ = contract_schema  # schema is derived from and validated against bytes
    request_doc = _resolve_request(request)
    records = _legacy_case_records(case_files, original_name=original_name)
    records, valid_ids, invalid_ids, bundle_sha, set_sha = _finalize_cases(records)
    contract_record: dict[str, Any] | None = None
    contract_reason: str | None = "contract_missing"
    legacy_binding = False
    if contract_bytes is not None and contract_ref:
        schema_name, parsed = _parse_legacy_contract(bytes(contract_bytes))
        if schema_name is None or parsed is None:
            contract_reason = "contract_invalid"
        else:
            sha = canonical.sha256_hex(bytes(contract_bytes))
            contract_record = {
                "artifact_ref": contract_ref,
                "sha256": sha,
                "schema": schema_name,
                "binary_sha256": parsed["binary_sha256"],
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
    check(binary.get("artifact_ref"), binary.get("size"), binary.get("sha256"), "binary")
    provenance = job.get("provenance") or {}
    if binary.get("sha256") != provenance.get("binary_sha256"):
        errors.append("binary: provenance binary_sha256 mismatch")
    cases = job.get("cases") or {}
    if cases.get("case_bundle_sha256") != provenance.get("case_bundle_sha256"):
        errors.append("cases: provenance case_bundle_sha256 mismatch")
    if cases.get("case_set_sha256") != provenance.get("case_set_sha256"):
        errors.append("cases: provenance case_set_sha256 mismatch")
    records = cases.get("records") or []
    for record in records:
        raw = record.get("raw_artifact") or {}
        check(
            raw.get("artifact_ref"),
            raw.get("size"),
            raw.get("sha256"),
            f"case {record.get('case_id')}",
        )
        if record.get("raw_sha256") != raw.get("sha256"):
            errors.append(f"case {record.get('case_id')}: raw_sha256 != raw_artifact.sha256")
        inp = record.get("input") or {}
        stdin_ref = inp.get("stdin_artifact_ref")
        stdin_sha = inp.get("stdin_sha256")
        if stdin_ref is None:
            if stdin_sha is not None:
                errors.append(f"case {record.get('case_id')}: stdin_sha256 without ref")
        else:
            if not (_is_hex64(stdin_sha) and stdin_ref == f"var/artifacts/sha256/{stdin_sha}"):
                errors.append(f"case {record.get('case_id')}: invalid stdin artifact ref")
            else:
                check(stdin_ref, None, stdin_sha, f"case {record.get('case_id')} stdin")
    # Recompute case bundle/set hashes from the stored records.
    try:
        recomputed_bundle = canonical.case_bundle_sha(records)
        recomputed_set = canonical.case_set_sha(
            [r for r in records if r.get("validation_status") == "valid"]
        )
        if recomputed_bundle != cases.get("case_bundle_sha256"):
            errors.append("cases: case_bundle_sha256 does not match records")
        if recomputed_set != cases.get("case_set_sha256"):
            errors.append("cases: case_set_sha256 does not match valid records")
    except (KeyError, TypeError, ValueError):
        errors.append("cases: records cannot be canonicalized")
    evidence = job.get("evidence") or []
    for item in evidence:
        check(
            item.get("artifact_ref"),
            item.get("size"),
            item.get("sha256"),
            f"evidence {item.get('evidence_id')}",
        )
    try:
        recomputed_evidence = canonical.evidence_bundle_sha(evidence)
        if recomputed_evidence != provenance.get("evidence_bundle_sha256"):
            errors.append("evidence: provenance evidence_bundle_sha256 mismatch")
    except (KeyError, TypeError, ValueError):
        errors.append("evidence: records cannot be canonicalized")
    contract = job.get("contract")
    if isinstance(contract, dict):
        check(contract.get("artifact_ref"), None, contract.get("sha256"), "contract")
        if contract.get("sha256") != provenance.get("contract_sha256"):
            errors.append("contract: provenance contract_sha256 mismatch")
        if contract.get("binary_sha256") != binary.get("sha256"):
            errors.append("contract: binary_sha256 binding mismatch")
        if contract.get("case_set_sha256") != cases.get("case_set_sha256"):
            errors.append("contract: case_set_sha256 binding mismatch")
    elif provenance.get("contract_sha256") is not None:
        errors.append("contract: provenance contract_sha256 set without contract")
    # Recompute the request fingerprint from the job's own provenance/request.
    try:
        request = job.get("request") or {}
        recomputed_fp = _request_fingerprint(
            binary_sha=binary.get("sha256", ""),
            case_bundle_sha=cases.get("case_bundle_sha256", ""),
            evidence_bundle_sha=provenance.get("evidence_bundle_sha256", ""),
            contract_sha=provenance.get("contract_sha256"),
            request=request,
        )
        if recomputed_fp != provenance.get("request_fingerprint"):
            errors.append("provenance: request_fingerprint mismatch")
    except (KeyError, TypeError, ValueError):
        errors.append("provenance: request_fingerprint cannot be recomputed")
    return errors
