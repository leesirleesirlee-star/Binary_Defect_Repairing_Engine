"""G4 end-to-end console flow: upload -> analysis -> repair contracts -> repair.

The GUI never imports a pipeline module: analysis and the repair stages run in
child processes through the same CLIs the runner uses, and this module only keeps
persisted task metadata and journal-backed facts.  It never computes a verdict
and never executes the uploaded ELF on this host.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from app import classes, tasks, template_plan
from app import fixture as fixture_snapshot_module

ROOT = Path(__file__).resolve().parent.parent
UPLOAD_ROOT = ROOT / "var" / "uploads"
ARTIFACT_ROOT = ROOT / "var" / "artifacts"
BLOB_ROOT = ARTIFACT_ROOT / "sha256"
TASK_ROOT = ROOT / "var" / "tasks"

FROZEN_FIXTURE_ID = classes.DEFAULT_FIXTURE_ID
FROZEN_BINARY_SHA = "705ab9290094218af7164fb6415cde14bd800b040d52f3fc1e9d1b766b3d9c26"
FROZEN_PLAN = "docs/audit/fix-plan-v1.json"
G2_AUDIT = "docs/audit/2026-11-21-audit-01.json"
G2_RECORD = "docs/plan/evidence/G2-RECORD.md"
FROZEN_CONTRACT = "fixtures/stack-overflow-01/contract.json"
OBSERVATIONS_EVIDENCE = "docs/plan/evidence/g3/observations-candidate-wsl2.json"

MAX_BINARY_BYTES = 32 * 1024 * 1024
MAX_CASE_FILES = 8
MAX_CASE_BYTES = 1024 * 1024
MAX_CASES = 200
MAX_CONTRACT_BYTES = 1024 * 1024
MAX_EVIDENCE_FILES = 8
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
ANALYSIS_TIMEOUT_S = 60

# Accepted case-file formats: JSON oracle objects and plain UTF-8 case lists
# (one case per non-empty line).  The extension labels the parser; the content
# is still validated before any case is accepted.
CASE_JSON_SUFFIXES = (".json",)
CASE_TEXT_SUFFIXES = (".txt", ".text", ".poc", "")
# A plain-text file is a PoC/failing-case list when its name says so; every
# other text file is a valid/correct-case list.
POC_NAME_MARKERS = ("poc", "invalid", "crash", "error")
# The analyzer's honest scope refusals, never a transient failure.
UNSUPPORTED_MARKERS = ("unsupported defect class", "does not support", "not supported")


class G4Error(Exception):
    """A stable, displayable failure for the console; never a verdict."""

    def __init__(self, status: int, code: str, **extra: Any) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.extra = extra


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_name(value: Any, fallback: str) -> str:
    name = str(value or "").strip()
    name = name.replace("\\", "/").split("/")[-1]
    name = "".join(char for char in name if char.isprintable() and char not in {'"', "'"})
    return name[:120] or fallback


def _case_file_format(name: str) -> str:
    """Case-file parser by extension: JSON oracle object vs one-case-per-line text."""
    suffix = Path(name).suffix.lower()
    if suffix in CASE_JSON_SUFFIXES:
        return "json"
    if suffix in CASE_TEXT_SUFFIXES:
        return "text"
    raise G4Error(
        422,
        "invalid_case_file_type",
        problems=[
            f"{name}: only .json oracle files or UTF-8 .txt/.text/.poc case files are accepted"
        ],
        accepted=[".json", ".txt", ".text", ".poc"],
    )


def _decode_files(raw: Any) -> list[dict[str, Any]]:
    """Validate uploaded case files from the browser (base64 JSON or UTF-8 text).

    Every accepted file is labelled with the parser its extension selects:
    .json keeps the oracle-object parser, while .txt/.text/.poc and
    extension-less files are plain-text case lists.  Content (UTF-8, size,
    likely-binary bytes) is validated by _collect_cases().
    """
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_CASE_FILES:
        raise G4Error(422, "invalid_cases")
    files: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise G4Error(422, "invalid_cases", problems=["case file entry must be an object"])
        name = _safe_name(item.get("name"), "cases.txt")
        file_format = _case_file_format(name)
        try:
            content = base64.b64decode(str(item.get("content_base64") or ""), validate=True)
        except (binascii.Error, ValueError) as error:
            raise G4Error(422, "invalid_cases") from error
        if len(content) > MAX_CASE_BYTES:
            raise G4Error(422, "cases_too_large")
        files.append(
            {
                "name": name,
                "bytes": content,
                "sha256": _sha256_bytes(content),
                "format": file_format,
            }
        )
    return files


def _is_poc_case_file(name: str) -> bool:
    """A plain-text case file is a PoC/failing list when its name says so."""
    lowered = name.lower()
    return any(marker in lowered for marker in POC_NAME_MARKERS)


def _collect_cases(files: list[dict[str, Any]], defect: str) -> dict[str, Any]:
    """Turn the validated uploads into valid/PoC case lists, honestly refusing junk.

    JSON oracle files keep their object parser.  Plain-text files contribute one
    case per non-empty line, bucketed by filename: PoC/invalid/crash/error names
    are failing cases, everything else is a valid case.  Cases are still capped
    by MAX_CASES and the binary/UTF-8 checks are unchanged.
    """
    valid: list[Any] = []
    poc: list[Any] = []
    problems: list[str] = []
    for item in files:
        name = item["name"]
        try:
            text = item["bytes"].decode("utf-8")
        except UnicodeDecodeError:
            hint = "text" if item.get("format") == "text" else "JSON"
            raise G4Error(
                422, "cases_not_utf8", problems=[f"{name}: must be UTF-8 {hint}"]
            ) from None
        if item.get("format") == "text":
            if "\x00" in text:
                problems.append(f"{name}: looks like binary content, not UTF-8 text")
                continue
            lines = [line.strip() for line in text.splitlines() if line.strip()]
            if not lines:
                problems.append(f"{name}: no non-empty case lines")
                continue
            bucket = poc if _is_poc_case_file(name) else valid
            bucket.extend(lines[:MAX_CASES])
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            problems.append(f"{name}: not valid JSON")
            continue
        if not isinstance(parsed, dict):
            problems.append(f"{item['name']}: JSON root must be an object")
            continue
        valid_value = parsed.get("valid", parsed.get("regression", parsed.get("correct")))
        poc_value = parsed.get(
            "invalid", parsed.get("poc", parsed.get("crash", parsed.get("error")))
        )
        recognized = valid_value is not None or poc_value is not None
        if not recognized:
            problems.append(
                f"{item['name']}: expected a non-empty valid list and/or an invalid/poc list"
            )
            continue
        file_valid = _case_list(valid_value)
        file_poc = _case_list(poc_value)
        if valid_value is not None and not file_valid:
            problems.append(f"{item['name']}: valid list is empty")
        if poc_value is not None and not file_poc:
            problems.append(f"{item['name']}: invalid/poc list is empty")
        valid.extend(file_valid)
        poc.extend(file_poc)
    if problems:
        raise G4Error(422, "invalid_cases", problems=problems)
    valid = valid[:MAX_CASES]
    poc = poc[:MAX_CASES]
    if not valid or not poc:
        raise G4Error(
            422,
            "cases_incomplete",
            problems=[
                "at least one valid case is required",
                "at least one invalid/PoC case is required",
            ],
        )
    return {
        "valid": valid,
        "poc": poc,
        "counts": {"valid": len(valid), "poc": len(poc), "total": len(valid) + len(poc)},
        "defect": defect[:500],
        "files": [
            {"name": item["name"], "sha256": item["sha256"], "bytes": len(item["bytes"])}
            for item in files
        ],
    }


def _case_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return [
            item if isinstance(item, str) else json.dumps(item, ensure_ascii=False, sort_keys=True)
            for item in value
        ][:MAX_CASES]
    return [str(value)]


def _decode_binary_payload(raw: Any) -> bytes:
    """Base64-decode the upload without judging its content.

    WS2a general admission decides ELF validity from the actual bytes (a
    corrupt ELF becomes an invalid RepairJob), not from the filename or an
    HTTP 422. The probe endpoint keeps its own not-an-ELF refusal.
    """
    try:
        data = base64.b64decode(str(raw or ""), validate=True)
    except (binascii.Error, ValueError) as error:
        raise G4Error(422, "invalid_binary") from error
    if not data:
        raise G4Error(422, "invalid_binary")
    if len(data) > MAX_BINARY_BYTES:
        raise G4Error(413, "binary_too_large")
    return data


def _decode_binary(raw: Any, name: Any) -> tuple[bytes, str]:
    data = _decode_binary_payload(raw)
    if data[:4] != b"\x7fELF":
        raise G4Error(422, "not_an_elf")
    return data, _safe_name(name, "uploaded.elf")


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte to fd (os.write may return short writes)."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise OSError("short write: os.write returned 0 bytes")
        written += chunk


def _store_blob(data: bytes) -> tuple[str, str, int]:
    """Store bytes content-addressed under var/artifacts/sha256/<sha>."""
    sha = _sha256_bytes(data)
    path = BLOB_ROOT / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    if not (path.is_file() and _sha256_bytes(path.read_bytes()) == sha):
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
    ref = path.relative_to(ROOT).as_posix()
    return ref, sha, len(data)


def _decode_optional_file(
    name: Any,
    raw: Any,
    fallback: str,
    *,
    code: str,
    max_bytes: int,
) -> tuple[bytes, str] | None:
    if raw is None and (name is None or not str(name).strip()):
        return None
    try:
        data = base64.b64decode(str(raw or ""), validate=True)
    except (binascii.Error, ValueError) as error:
        raise G4Error(422, code) from error
    if len(data) > max_bytes:
        raise G4Error(413, code + "_too_large")
    if not data:
        raise G4Error(422, code)
    return data, _safe_name(name, fallback)


def _decode_evidence_files(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_EVIDENCE_FILES:
        raise G4Error(422, "invalid_evidence")
    items: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise G4Error(422, "invalid_evidence")
        try:
            data = base64.b64decode(str(entry.get("content_base64") or ""), validate=True)
        except (binascii.Error, ValueError) as error:
            raise G4Error(422, "invalid_evidence") from error
        if len(data) > MAX_EVIDENCE_BYTES:
            raise G4Error(413, "evidence_too_large")
        items.append(
            {
                "name": _safe_name(entry.get("name"), "evidence.bin"),
                "bytes": data,
                "kind": entry.get("kind"),
                "evidence_id": entry.get("evidence_id"),
            }
        )
    return items


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _general_task(
    job: dict[str, Any],
    name: str,
    files: list[dict[str, Any]],
) -> dict[str, Any]:
    admission = job["admission"]
    status = admission["status"]
    return {
        "id": job["job_id"],
        "fixture_id": None,
        "defect_class": None,
        "phase": status,
        "demo": False,
        "created_at": _now_iso(),
        "contract": {},
        "contract_revision": 0,
        "contract_sha256": job["provenance"]["contract_sha256"],
        "corpus": {},
        "binary": {
            "path": job["binary"]["artifact_ref"],
            "sha256": job["binary"]["sha256"],
            "size": job["binary"]["size"],
        },
        "review_binding_digest": job["provenance"]["request_fingerprint"],
        "approval": {"approved": False},
        "audit_mode": "repair_job",
        "live_guest": False,
        "live_audit": {
            "status": "idle",
            "model": "deepseek-v4-pro",
            "started_at": None,
            "finished_at": None,
            "error": None,
            "runs": [],
        },
        "selected_plan": None,
        "execution": {
            "run_id": None,
            "status": "idle",
            "terminal": False,
            "reason_code": None,
        },
        "idempotency": {},
        "plan": None,
        "intake_mode": "general_upload",
        "repair_job": job,
        "g4": {
            "supported": status == "accepted",
            "fixture_in_scope": False,
            "fixture_id": None,
            "defect_class": None,
            "binary_name": name,
            "binary_sha256": job["binary"]["sha256"],
            "cases": {
                "counts": {
                    "valid": len(job["cases"]["valid_case_ids"]),
                    "poc": 0,
                    "invalid": len(job["cases"]["invalid_case_ids"]),
                    "total": len(job["cases"]["records"]),
                },
                "defect": "",
                "files": [item["name"] for item in files],
            },
            "finding": _empty_finding(
                "WS2a general admission: static ELF facts only; "
                "repair execution is not wired in WS2a."
            ),
            "finding_sha256": None,
            "view_sha256": None,
            "analysis_status": "not_run",
            "unsupported_detail": (
                "WS2a general admission: static ELF facts only; "
                "repair execution is not wired in WS2a."
            ),
            "options": [],
            "selected_option": None,
        },
    }


def _upload_response_from_task(task: dict[str, Any]) -> dict[str, Any]:
    job = task.get("repair_job") if isinstance(task.get("repair_job"), dict) else {}
    g4_data = task.get("g4") if isinstance(task.get("g4"), dict) else {}
    return {
        "task": _public_task(task),
        "analysis": g4_data.get("finding") or {},
        "analysis_status": g4_data.get("analysis_status"),
        "unsupported_detail": g4_data.get("unsupported_detail"),
        "plans": g4_data.get("options") or [],
        "supported": bool(g4_data.get("supported")),
        "fixture_in_scope": bool(g4_data.get("fixture_in_scope")),
        "fixture_id": task.get("fixture_id"),
        "defect_class": task.get("defect_class"),
        "repair_job": job,
        "admission": job.get("admission"),
        "job_id": job.get("job_id"),
        "binary_sha256": g4_data.get("binary_sha256"),
        "idempotency_replayed": True,
    }


def _jobs_call(command: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Call the public WS2a RepairJob CLI boundary (no pipeline imports in app/)."""
    request = {**payload, "root": str(ROOT)}
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pipeline.jobs", command],
            cwd=ROOT,
            input=json.dumps(request),
            capture_output=True,
            text=True,
            timeout=ANALYSIS_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise G4Error(422, "invalid_request") from error
    if result.returncode != 0:
        code = "invalid_request"
        try:
            parsed = json.loads(result.stdout or "{}")
            if isinstance(parsed, dict) and isinstance(parsed.get("error"), str):
                code = parsed["error"]
        except json.JSONDecodeError:
            pass
        raise G4Error(
            422,
            code
            if code
            in {
                "invalid_request",
                "invalid_contract",
                "invalid_evidence",
            }
            else "invalid_request",
        )
    try:
        output = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise G4Error(422, "invalid_request") from error
    if not isinstance(output, dict):
        raise G4Error(422, "invalid_request")
    return output


def verify_repair_job(job: dict[str, Any], root: Path) -> list[str]:
    """Re-hash RepairJobV1 artifacts through the public CLI boundary."""
    result = _jobs_call("verify", {"job": job, "root": str(root)})
    errors = result.get("errors")
    return [str(item) for item in errors] if isinstance(errors, list) else []


def _create_general_task(
    *,
    data: bytes,
    name: str,
    files: list[dict[str, Any]],
    binary_sha: str,
    contract_name: Any,
    contract_base64: Any,
    evidence_files: Any,
    request_doc: dict[str, Any],
    idempotency_key: str | None,
) -> dict[str, Any]:
    """Create a general_upload RepairJobV1 (no registry SHA matching)."""
    job_id = "tsk_" + secrets.token_hex(8)
    binary_ref, _, _ = _store_blob(data)
    case_inputs: list[dict[str, Any]] = []
    for item in files:
        ref, sha, _ = _store_blob(item["bytes"])
        case_inputs.append(
            {
                "name": item["name"],
                "bytes": item["bytes"],
                "artifact_ref": ref,
                "sha256": sha,
            }
        )
    evidence_inputs: list[dict[str, Any]] = []
    for item in _decode_evidence_files(evidence_files):
        ref, sha, _ = _store_blob(item["bytes"])
        evidence_inputs.append(
            {
                "evidence_id": item.get("evidence_id"),
                "kind": item.get("kind"),
                "bytes": item["bytes"],
                "artifact_ref": ref,
                "sha256": sha,
            }
        )
    contract_file = None
    decoded_contract = _decode_optional_file(
        contract_name,
        contract_base64,
        "contract.json",
        code="invalid_contract",
        max_bytes=MAX_CONTRACT_BYTES,
    )
    if decoded_contract is not None:
        contract_bytes, _contract_name = decoded_contract
        ref, sha, _ = _store_blob(contract_bytes)
        contract_file = {
            "bytes": contract_bytes,
            "artifact_ref": ref,
            "sha256": sha,
        }
    job = _jobs_call(
        "build-general",
        {
            "job_id": job_id,
            "original_name": name,
            "binary_ref": binary_ref,
            "binary_sha256": binary_sha,
            "case_files": [
                {
                    "name": item["name"],
                    "artifact_ref": item["artifact_ref"],
                }
                for item in case_inputs
            ],
            "evidence_files": [
                {
                    "evidence_id": item.get("evidence_id"),
                    "kind": item.get("kind"),
                    "artifact_ref": item["artifact_ref"],
                }
                for item in evidence_inputs
            ],
            "contract_ref": contract_file["artifact_ref"] if contract_file else None,
            "request": request_doc,
            "idempotency_key": idempotency_key,
        },
    )
    fingerprint = job["provenance"]["request_fingerprint"]
    with tasks.idempotency_guard() if idempotency_key else nullcontext():
        if idempotency_key:
            existing = tasks.idempotency_lookup(idempotency_key, locked=True)
            if existing is not None:
                existing_job = existing.get("repair_job") or {}
                existing_fp = (existing_job.get("provenance") or {}).get("request_fingerprint")
                if existing_fp == fingerprint:
                    return _upload_response_from_task(existing)
                raise G4Error(
                    409,
                    "idempotency_conflict",
                    existing_job_id=existing.get("id"),
                    request_fingerprint=fingerprint,
                )
        task = _general_task(job, name, files)
        tasks.update(task)
        if idempotency_key:
            tasks.idempotency_record(idempotency_key, job_id, fingerprint, locked=True)
        return _upload_response_from_task(task)


def analyze_binary(
    binary: Path, out_dir: Path, *, fixture_dir: Path | None = None
) -> dict[str, Any]:
    """Run the deterministic analysis CLI in a child process (no import here).

    A schema-2 registry fixture is analyzed from its frozen fixture directory
    (``--fixture-dir``), which is how the class-aware analyzer receives its
    manifest and contract.  The legacy path keeps its exact ``--elf`` command.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    if fixture_dir is None:
        command = [
            sys.executable,
            "-m",
            "pipeline.analyze",
            "--elf",
            str(binary),
            "--out-dir",
            str(out_dir),
        ]
    else:
        command = [
            sys.executable,
            "-m",
            "pipeline.analyze",
            "--fixture-dir",
            str(fixture_dir),
            "--out-dir",
            str(out_dir),
        ]
    try:
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, timeout=ANALYSIS_TIMEOUT_S, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise G4Error(422, "analysis_failed", detail=error.__class__.__name__) from error
    finding_path = out_dir / "finding.json"
    view_path = out_dir / "disassembly.json"
    view: dict[str, Any] | None = None
    finding: dict[str, Any] | None = None
    if view_path.is_file():
        try:
            loaded = json.loads(view_path.read_text(encoding="utf-8"))
            view = loaded if isinstance(loaded, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            view = None
    if finding_path.is_file():
        try:
            loaded = json.loads(finding_path.read_text(encoding="utf-8"))
            finding = loaded if isinstance(loaded, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            finding = None
    if finding is not None and view is not None:
        return {
            "finding": finding,
            "view": view,
            "finding_sha256": _sha256_bytes(finding_path.read_bytes()),
            "view_sha256": _sha256_bytes(view_path.read_bytes()),
            "analysis_status": "ok",
            "unsupported_detail": None,
        }
    # The deterministic analyzer is scoped to the frozen fixture family: it can
    # disassemble any ELF, but it refuses to invent a finding when the supported
    # pattern is absent, and it refuses a defect class it does not support before
    # it writes a view.  Both are honest scope statements, not transient
    # failures, so the console explains the scope instead of asking the operator
    # to "check the file and retry".
    stderr = result.stderr.decode("utf-8", errors="replace")
    detail = _analysis_detail(stderr)
    unsupported = _unsupported_refusal(stderr)
    if view is not None or unsupported is not None:
        return {
            "finding": None,
            "view": view,
            "finding_sha256": None,
            "view_sha256": (_sha256_bytes(view_path.read_bytes()) if view is not None else None),
            "analysis_status": "no_supported_finding",
            "unsupported_detail": unsupported or detail or "no_supported_finding",
        }
    raise G4Error(422, "analysis_failed", detail=detail or "analyzer_error")


def _analysis_detail(stderr: str) -> str:
    """Short, path-free reason from the analyzer; never a raw traceback."""
    for line in reversed(stderr.strip().splitlines()):
        line = line.strip()
        if not line or line.startswith("File ") or line.startswith("^"):
            continue
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict) and isinstance(payload.get("error"), str):
                return payload["error"][:200]
        if line.startswith(("ValueError:", "RuntimeError:", "KeyError:", "AssertionError:")):
            line = line.split(":", 1)[1].strip()
        return line[:200]
    return ""


def _unsupported_refusal(stderr: str) -> str | None:
    """The analyzer's honest scope refusal, if that is why the child exited.

    The analyzer reports an unsupported defect class as a structured JSON line
    on stderr, and other scope refusals as plain "does not support"/"not
    supported" text.  That is a statement about the frozen support scope, not a
    broken upload, so it must never become a generic 422 analysis_failed.
    """
    for line in reversed(stderr.strip().splitlines()):
        line = line.strip()
        if not line:
            continue
        candidate = line
        if line.startswith("{"):
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict) and isinstance(payload.get("error"), str):
                candidate = payload["error"]
        lowered = candidate.lower()
        if any(marker in lowered for marker in UNSUPPORTED_MARKERS):
            return candidate[:200]
    return None


def _frame_buffer_bytes(finding: dict[str, Any]) -> int | None:
    frame = finding.get("frame")
    if not isinstance(frame, dict):
        return None
    offset = frame.get("buf_rbp_offset")
    try:
        value = int(str(offset), 16)
    except (TypeError, ValueError):
        return None
    return abs(value) if value else None


def _contract_max_valid_input_bytes(fallback: int = 31) -> int:
    """The frozen contract boundary, not the raw stack frame size."""
    try:
        contract = json.loads((ROOT / FROZEN_CONTRACT).read_text(encoding="utf-8"))
        value = contract.get("stated_criteria", {}).get("max_valid_input_bytes")
        if isinstance(value, int) and value > 0:
            return value
    except (OSError, ValueError, TypeError):
        pass
    return fallback


def g2_payload() -> dict[str, Any]:
    """Read-only signed G2 audit/decision/plan records + their file hashes."""
    audit_path = ROOT / G2_AUDIT
    record_path = ROOT / G2_RECORD
    plan_path = ROOT / FROZEN_PLAN
    contract_path = ROOT / FROZEN_CONTRACT
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    record = record_path.read_text(encoding="utf-8")
    return {
        "audit": audit,
        "audit_sha256": _sha256_bytes(audit_path.read_bytes()),
        "record_markdown": record,
        "record_sha256": _sha256_bytes(record_path.read_bytes()),
        "plan": plan,
        "plan_sha256": _sha256_bytes(plan_path.read_bytes()),
        "contract": contract,
        "contract_sha256": _sha256_bytes(contract_path.read_bytes()),
        "stated_criteria": contract.get("stated_criteria", {}),
    }


def build_plans(
    finding: dict[str, Any],
    supported: bool,
    *,
    defect_class: str = classes.DEFAULT_DEFECT_CLASS,
    parameters: dict[str, Any] | None = None,
    literal_format: str | None = None,
    fixture_in_scope: bool = False,
    template_plan_path: str | None = None,
) -> list[dict[str, Any]]:
    """Class-aware repair contracts; the signed stack fixture keeps its copy.

    ``template_plan_path`` is set only for a schema-2 frozen fixture whose
    deterministic human-authored plan was written; it makes the first card
    feasible with an explicit template provenance (never an AI or G2 claim).
    """
    if defect_class == classes.STACK_CLASS:
        return _legacy_plans(finding, supported)
    return _class_plans(
        finding,
        supported,
        defect_class=defect_class,
        parameters=parameters,
        literal_format=literal_format,
        fixture_in_scope=fixture_in_scope,
        template_plan_path=template_plan_path,
    )


def _legacy_plans(finding: dict[str, Any], supported: bool) -> list[dict[str, Any]]:
    """The signed stack-overflow plan copy (frozen; do not reword)."""
    function = str(finding.get("function") or "target")
    address = str(finding.get("address") or "?")
    instruction = str(finding.get("instruction") or "the vulnerable call")
    cwe = str(finding.get("cwe") or "CWE-121")
    buffer_bytes = _frame_buffer_bytes(finding)
    max_valid_input_bytes = _contract_max_valid_input_bytes()
    evidence = [str(item) for item in (finding.get("evidence") or [])][:3]
    facts = {
        "function": function,
        "address": address,
        "instruction": instruction,
        "cwe": cwe,
        "buffer_bytes": buffer_bytes,
        "max_valid_input_bytes": max_valid_input_bytes,
        "evidence": evidence,
    }
    unsupported = not supported
    return [
        {
            "id": "guard_trampoline",
            "strategy": "trampoline_guard",
            "title_zh": "方案 A · 尾部守卫跳板（G2 已批准计划的策略）",
            "title_en": "Plan A · trampoline guard (signed G2 plan strategy)",
            "summary_zh": (
                f"把 {function} 中 {address} 的 {instruction} 重定向到保留代码尾部的守卫桩："
                f"长度 ≤ {max_valid_input_bytes} 字节且为可打印 ASCII 时原样放行，"
                "否则输出固定错误并以状态 1 退出。"
            ),
            "summary_en": (
                f"Redirect the {instruction} at {address} in {function} to a guard stub in "
                f"the reserved code tail: pass through valid input up to "
                f"{max_valid_input_bytes} bytes, otherwise write the fixed error "
                "and exit 1."
            ),
            "scope_zh": "仅替换该调用点的 5 字节 rel32 调用，不移动既有函数体；"
            "守卫桩位于预留可执行尾部。",
            "scope_en": "Only the 5-byte rel32 call at the site is redirected; the stub lives "
            "in the reserved executable tail.",
            "feasible": not unsupported,
            "reason_code": "unsupported_binary_scope" if unsupported else None,
            "reason_zh": (
                "当前构建的修复器只对冻结 fixture（SHA-256 "
                f"{FROZEN_BINARY_SHA[:8]}…）签名应用；其他二进制先只做分析，不写入补丁。"
                if unsupported
                else None
            ),
            "reason_en": (
                "This build only applies signed repairs to the frozen fixture "
                f"(SHA-256 {FROZEN_BINARY_SHA[:8]}…); other binaries are analyzed only."
                if unsupported
                else None
            ),
            "plan_path": FROZEN_PLAN if not unsupported else None,
            "facts": facts,
        },
        {
            "id": "inline_length_check",
            "strategy": "inline_length_check",
            "title_zh": "方案 B · 调用点内联长度检查",
            "title_en": "Plan B · inline length check at the call site",
            "summary_zh": (
                f"在 {address} 前插入长度比较与分支；但该调用点前没有足够空闲字节容纳检查代码，"
                "需要移动既有指令，超出允许的编辑范围。"
            ),
            "summary_en": (
                f"Insert a length test before the call at {address}; the site has no spare "
                "bytes for the check without moving existing instructions, outside the "
                "allowed edit region."
            ),
            "scope_zh": "内联重写调用点前指令序列（未获批准的可编辑区）。",
            "scope_en": "Inline rewrite of the instruction sequence before the call (outside the "
            "approved editable region).",
            "feasible": False,
            "reason_code": "insufficient_code_space",
            "reason_zh": "调用点空间不足，需重排代码，超出 MVP2 的可编辑范围。",
            "reason_en": "No spare bytes at the call site; rewiring exceeds the MVP2 edit budget.",
            "plan_path": None,
            "facts": facts,
        },
        {
            "id": "entry_reject",
            "strategy": "entry_reject",
            "title_zh": "方案 C · 入口处提前拒绝超长输入",
            "title_en": "Plan C · reject overlong input at entry",
            "summary_zh": (
                f"在 {function} 入口检查 argv 输入长度并提前退出；这需要搬移参数解析逻辑，"
                "且会改变现有合法用例的行为，契约风险高。"
            ),
            "summary_en": (
                f"Reject overlong argv input at {function}'s entry; this requires relocating "
                "argument parsing and changes currently valid behaviour, a high contract "
                "risk."
            ),
            "scope_zh": "函数入口重写与参数解析搬移（未批准）。",
            "scope_en": "Entry rewrite and argument-parsing relocation (not approved).",
            "feasible": False,
            "reason_code": "behaviour_change_risk",
            "reason_zh": "会改变合法输入行为，可能引入回归，不能作为本契约的修复方案。",
            "reason_en": "Changes valid-input behaviour and risks regressions; not applicable "
            "to this contract.",
            "plan_path": None,
            "facts": facts,
        },
    ]


def _fixture_dir(fixture_id: str) -> Path:
    return ROOT / "fixtures" / fixture_id


def registry_fixture_for_sha(binary_sha: str) -> dict[str, Any] | None:
    """The registry fixture whose frozen binary hash equals this upload, if any.

    Class identity always comes from the frozen manifest/contract metadata,
    never from the uploaded bytes alone.
    """
    for entry in classes.entries():
        manifest_path = _fixture_dir(entry["fixture_id"]) / "fixture-manifest.json"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        binary = manifest.get("binary") if isinstance(manifest, dict) else None
        if isinstance(binary, dict) and binary.get("sha256") == binary_sha:
            return {**entry, "manifest": manifest}
    return None


def _fixture_class_parameters(fixture_id: str) -> tuple[dict[str, Any], str | None]:
    """Frozen parameters and literal format of a registry fixture (class metadata)."""
    root = _fixture_dir(fixture_id)
    parameters: dict[str, Any] = {}
    literal_format: str | None = None
    try:
        contract = json.loads((root / "contract.json").read_text(encoding="utf-8"))
        stated = contract.get("stated_criteria") if isinstance(contract, dict) else None
        if isinstance(stated, dict) and isinstance(stated.get("parameters"), dict):
            parameters = stated["parameters"]
    except (OSError, ValueError):
        pass
    try:
        manifest = json.loads((root / "fixture-manifest.json").read_text(encoding="utf-8"))
        repair = manifest.get("repair") if isinstance(manifest, dict) else None
        if isinstance(repair, dict) and isinstance(repair.get("literal_format"), str):
            literal_format = repair["literal_format"]
    except (OSError, ValueError):
        pass
    return parameters, literal_format


def _template_plan_for_match(
    match: dict[str, Any] | None,
    finding: dict[str, Any],
    binary_sha: str,
) -> str | None:
    """Write the deterministic template plan for a frozen schema-2 fixture.

    Returns the repo-relative plan path, or ``None`` when the frozen metadata
    cannot honestly produce one (the plan cards then stay infeasible).  This is
    the G2 ``change_scope`` fallback: a human-authored patch, labelled as such.
    """
    if match is None:
        return None
    manifest = match.get("manifest")
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 2:
        return None
    fixture_id = str(match["fixture_id"])
    root = _fixture_dir(fixture_id)
    try:
        contract_bytes = (root / "contract.json").read_bytes()
        contract = json.loads(contract_bytes)
    except (OSError, ValueError):
        return None
    if not isinstance(contract, dict) or contract.get("schema_version") != 2:
        return None
    if contract.get("fixture_id") != fixture_id or manifest.get("fixture_id") != fixture_id:
        return None
    binary = manifest.get("binary") if isinstance(manifest.get("binary"), dict) else {}
    if contract.get("binary_sha256") != binary_sha or binary.get("sha256") != binary_sha:
        return None
    if contract.get("defect_class") != match.get("defect_class"):
        return None
    if contract.get("cwe") != match.get("cwe"):
        return None
    finding_cwe = finding.get("cwe")
    if isinstance(finding_cwe, str) and finding_cwe != contract.get("cwe"):
        return None
    repair_raw = manifest.get("repair")
    repair = repair_raw if isinstance(repair_raw, dict) else {}
    primitive = repair.get("default_primitive")
    allowed_raw = contract.get("allowed_edits")
    allowed = allowed_raw.get("primitives") if isinstance(allowed_raw, dict) else None
    allowed = allowed if isinstance(allowed, list) else []
    if (
        not isinstance(primitive, str)
        or primitive not in allowed
        or primitive not in (repair.get("primitives") or [])
        or classes.supported_classes().get(match.get("defect_class")) != primitive
    ):
        return None
    try:
        plan = template_plan.build_template_plan(
            fixture_id=fixture_id,
            defect_class=str(match["defect_class"]),
            cwe=str(match["cwe"]),
            contract=contract,
            manifest=manifest,
            finding=finding,
            contract_bytes=contract_bytes,
        )
        relative = template_plan.plan_relative_path(fixture_id, _sha256_bytes(contract_bytes))
        template_plan.write_plan(plan, relative)
    except (OSError, TypeError, ValueError):
        return None
    return relative


def _validate_declared_class(declared_class: Any, match: dict[str, Any] | None) -> str | None:
    """Honest intake for an optional declared class: supported or refused."""
    if declared_class in (None, ""):
        return None
    if not isinstance(declared_class, str):
        raise G4Error(422, "invalid_declared_class")
    declared = declared_class.strip()
    supported = classes.supported_classes()
    if declared not in supported:
        raise G4Error(
            422,
            "unsupported_class",
            declared_class=declared,
            supported=sorted(supported),
        )
    if match is not None and match["defect_class"] != declared:
        raise G4Error(
            422,
            "class_mismatch",
            declared_class=declared,
            fixture_id=match["fixture_id"],
            defect_class=match["defect_class"],
        )
    return declared


def class_identity(defect_class: str) -> dict[str, Any]:
    """Display identity of one class, shared by the probe, task and plan payloads."""
    info = classes.class_info(defect_class)
    primitive = str(info["primitive"])
    names = classes.primitive_info(primitive)
    return {
        "defect_class": defect_class,
        "cwe": info["cwe"],
        "class_name_zh": info["name_zh"],
        "class_name_en": info["name_en"],
        "evidence_zh": info["evidence_zh"],
        "primitive": primitive,
        "primitive_zh": names["name_zh"],
        "primitive_en": names["name_en"],
        "budget": classes.class_budget(defect_class),
    }


def _identity_or_empty(defect_class: str | None) -> dict[str, Any]:
    """Class display identity; a registry class this build cannot name stays unknown."""
    if not defect_class:
        return {}
    try:
        return class_identity(defect_class)
    except classes.UnknownClassError:
        return {}


def _plan_class(defect_class: str | None) -> str:
    """Plan copy exists only for classes this build can name; unknown stays generic.

    The frozen stack fixture keeps its signed copy; an analyzer class that this
    build has no class metadata for (for example a static-only Juliet fixture)
    falls back to the same infeasible unsupported-scope cards as an unknown ELF.
    """
    return defect_class if defect_class in classes.CLASSES else classes.STACK_CLASS


def _class_plans(
    finding: dict[str, Any],
    supported: bool,
    *,
    defect_class: str,
    parameters: dict[str, Any] | None,
    literal_format: str | None,
    fixture_in_scope: bool,
    template_plan_path: str | None = None,
) -> list[dict[str, Any]]:
    """Plan cards for a non-stack class: audited primitive, parameters, reject path."""
    identity = class_identity(defect_class)
    function = str(finding.get("function") or "target")
    address = str(finding.get("address") or "?")
    instruction = str(finding.get("instruction") or "the vulnerable call")
    evidence = [str(item) for item in (finding.get("evidence") or [])][:3]
    class_evidence = [row for row in (finding.get("class_evidence") or []) if isinstance(row, dict)]
    facts = {
        **identity,
        "function": function,
        "address": address,
        "instruction": instruction,
        "parameters": dict(parameters or {}),
        "literal_format": literal_format,
        "class_evidence": class_evidence,
        "evidence": evidence,
        "fixture_in_scope": bool(fixture_in_scope),
    }
    copy = classes.plan_card(
        defect_class,
        function=function,
        address=address,
        instruction=instruction,
        parameters=parameters,
        literal_format=literal_format,
    )
    names = classes.primitive_info(identity["primitive"])
    if fixture_in_scope and not supported:
        reason_code = "class_plan_not_wired"
        reason_zh = (
            f"已识别{identity['class_name_zh']}与审计原语{identity['primitive_zh']}"
            f"（静态证书：{names['certificate_zh']}），但本构建尚未接线该类别的修复计划生成；"
            "因此不写入补丁，动态判据为 not_run。"
        )
        reason_en = (
            f"The {identity['class_name_en']} class and its audited primitive "
            f"{identity['primitive_en']} are identified (static certificate: "
            f"{names['certificate_en']}), but this build does not wire a repair plan for the "
            "class yet; no patch is written and dynamic criteria are not_run."
        )
    else:
        reason_code = "unsupported_binary_scope"
        reason_zh = (
            f"当前构建只对注册表中已冻结的 fixture 签名应用修复；该二进制只完成"
            f"{identity['class_name_zh']}的只读分析，不写入补丁。"
        )
        reason_en = (
            f"This build applies signed repairs only to frozen registry fixtures; the binary "
            f"is analyzed read-only for {identity['class_name_en']} and no patch is written."
        )
    template = template_plan_path is not None
    first_card: dict[str, Any] = {
        "id": f"{identity['primitive']}_site_guard",
        "strategy": identity["primitive"],
        **copy["a"],
        "feasible": template,
        "reason_code": None if template else reason_code,
        "reason_zh": None if template else reason_zh,
        "reason_en": None if template else reason_en,
        "plan_path": template_plan_path,
        "provenance": template_plan.ORIGIN if template else None,
        "provenance_zh": template_plan.PROVENANCE_ZH if template else None,
        "provenance_en": template_plan.PROVENANCE_EN if template else None,
        "facts": facts,
    }
    if template:
        # The card itself must say what the plan is (and is not): a human-authored
        # template built from the frozen contract, never an AI proposal or a G2 pass.
        first_card["title_zh"] = f"{copy['a']['title_zh']} · 模板方案"
        first_card["title_en"] = f"{copy['a']['title_en']} · template plan"
        first_card["summary_zh"] = f"{template_plan.PROVENANCE_ZH}：{copy['a']['summary_zh']}"
        first_card["summary_en"] = f"{template_plan.PROVENANCE_EN}: {copy['a']['summary_en']}"
    return [
        first_card,
        {
            "id": "inline_check",
            "strategy": "inline_check",
            **copy["inline"],
            "feasible": False,
            "reason_code": "insufficient_code_space",
            "reason_zh": "调用点空间不足，需重排代码，超出允许的可编辑范围。",
            "reason_en": "No spare bytes at the call site; rewiring exceeds the edit budget.",
            "plan_path": None,
            "facts": facts,
        },
        {
            "id": "entry_reject",
            "strategy": "entry_reject",
            **copy["entry"],
            "feasible": False,
            "reason_code": "behaviour_change_risk",
            "reason_zh": "会改变合法输入行为，可能引入回归，不能作为本契约的修复方案。",
            "reason_en": "Changes valid-input behaviour and risks regressions; not applicable "
            "to this contract.",
            "plan_path": None,
            "facts": facts,
        },
    ]


def _analysis_for_upload(
    binary_path: Path, out_dir: Path, match: dict[str, Any] | None
) -> dict[str, Any]:
    """Analyze an upload; a schema-2 registry fixture is analyzed from its fixture dir."""
    if match is not None and match.get("manifest", {}).get("schema_version") == 2:
        return analyze_binary(binary_path, out_dir, fixture_dir=_fixture_dir(match["fixture_id"]))
    return analyze_binary(binary_path, out_dir)


def _empty_finding(detail: str | None) -> dict[str, Any]:
    return {
        "status": "no_supported_finding",
        "function": None,
        "address": None,
        "instruction": None,
        "cwe": None,
        "evidence": [detail or "no_supported_finding"],
        "frame": None,
        "buffer_bytes": None,
    }


def _class_for_upload(
    declared_class: str | None, match: dict[str, Any] | None, finding: dict[str, Any]
) -> str | None:
    """Class identity from frozen metadata or an explicit declaration, never the hash.

    An unknown binary without a declared class and without an analyzer CWE stays
    class-less: the console must not invent a class for it.
    """
    if declared_class:
        return declared_class
    if match is not None:
        return str(match["defect_class"])
    return classes.class_for_cwe(finding.get("cwe"))


def _strcpy_call_sites(view: Any) -> int:
    if not isinstance(view, dict):
        return 0
    symbols = view.get("symbols") if isinstance(view.get("symbols"), dict) else {}
    target = str(symbols.get("strcpy@plt") or "")
    instructions = view.get("instructions")
    if not target or not isinstance(instructions, list):
        return 0
    return sum(
        1
        for insn in instructions
        if isinstance(insn, dict)
        and insn.get("mnemonic") == "call"
        and str(insn.get("op_str") or "").strip() == target
    )


def probe_binary(
    *, binary_name: Any, binary_base64: Any, declared_class: Any = None
) -> dict[str, Any]:
    """Analyze one uploaded ELF without creating a task or asking for cases yet."""
    data, name = _decode_binary(binary_base64, binary_name)
    if not name.lower().endswith(".elf"):
        raise G4Error(
            422,
            "invalid_binary_type",
            problems=[f"{name}: only .elf binary files are accepted"],
            accepted=[".elf"],
        )
    binary_sha = _sha256_bytes(data)
    match = registry_fixture_for_sha(binary_sha)
    from app import pipeline_replay as _pipeline_replay

    replay_case = _pipeline_replay.case_for_binary(binary_sha)
    declared = _validate_declared_class(declared_class, match)
    with tempfile.TemporaryDirectory(prefix="g4-probe-") as temporary:
        root = Path(temporary)
        binary_path = root / "binary.elf"
        binary_path.write_bytes(data)
        analysis = _analysis_for_upload(binary_path, root / "analysis", match)
    finding = analysis.get("finding")
    if not isinstance(finding, dict):
        finding = _empty_finding(analysis.get("unsupported_detail"))
    analysis_status = analysis.get("analysis_status") or "ok"
    defect_class = _class_for_upload(declared, match, finding)
    identity = _identity_or_empty(defect_class)
    supported = bool(
        match is not None
        and match.get("manifest", {}).get("schema_version") == 1
        and analysis_status == "ok"
    )
    fixture_in_scope = bool(match is not None and analysis_status == "ok")
    template_ready = bool(
        match is not None
        and match.get("manifest", {}).get("schema_version") == 2
        and analysis_status == "ok"
        and defect_class in classes.supported_classes()
    )
    # Keep main's signed-scope guard for the legacy stack pattern: an arbitrary
    # ELF that still looks like the signed fixture but is not the frozen bytes is
    # refused instead of being offered the signed flow.  Registry fixtures and
    # explicitly declared classes keep the class-aware read-only analysis path.
    call_sites = _strcpy_call_sites(analysis.get("view"))
    if (
        match is None
        and declared in (None, "")
        and analysis_status == "ok"
        and finding.get("cwe") == "CWE-121"
        and call_sites == 1
        and binary_sha != FROZEN_BINARY_SHA
    ):
        raise G4Error(
            422,
            "unsupported_binary_scope",
            problems=[
                "exactly one supported stack-overflow pattern was found",
                "this MVP2 build only has a signed repair contract for the frozen "
                "stack-overflow-01 fixture",
                "arbitrary ELF patching is intentionally refused",
            ],
            supported=False,
            binary_sha256=binary_sha,
        )
    return {
        "binary_name": name,
        "binary_sha256": binary_sha,
        "supported": bool(supported or replay_case),
        "fixture_in_scope": bool(fixture_in_scope or replay_case),
        "fixture_id": match["fixture_id"] if match is not None else None,
        "defect_class": defect_class,
        "plan_mode": "template" if template_ready else None,
        **identity,
        "analysis_status": analysis_status,
        "finding": finding,
        "finding_sha256": analysis.get("finding_sha256"),
        "view_sha256": analysis.get("view_sha256"),
        "unsupported_detail": analysis.get("unsupported_detail"),
        "next": "add_case_files",
        "pipeline_case_id": replay_case["case_id"] if replay_case else None,
    }


def create_task(
    *,
    binary_name: Any,
    binary_base64: Any,
    case_files: Any,
    defect: Any = "",
    declared_class: Any = None,
    self_learning: Any = False,
    contract_name: Any = None,
    contract_base64: Any = None,
    evidence_files: Any = None,
    repair_backend: Any = None,
    execution_backend: Any = None,
    backend_params: Any = None,
    idempotency_key: Any = None,
) -> dict[str, Any]:
    """Store the uploads, analyze the ELF, and persist the task with its contracts.

    WS2a: uploads that do not match the demo registry use the generic
    RepairJobV1 admission path; registry matches keep the frozen fixture/demo
    adapter (legacy_fixture_demo) and still persist a RepairJobV1 record.
    """
    data = _decode_binary_payload(binary_base64)
    name = _safe_name(binary_name, "uploaded.elf")
    files = _decode_files(case_files)
    binary_sha = _sha256_bytes(data)
    match = registry_fixture_for_sha(binary_sha)
    request_doc: dict[str, Any] = {}
    if repair_backend is not None:
        request_doc["repair_backend"] = repair_backend
    if execution_backend is not None:
        request_doc["execution_backend"] = execution_backend
    if backend_params is not None:
        request_doc["backend_params"] = backend_params
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise G4Error(422, "invalid_request")
        idempotency_key = idempotency_key.strip()
    if match is None:
        return _create_general_task(
            data=data,
            name=name,
            files=files,
            binary_sha=binary_sha,
            contract_name=contract_name,
            contract_base64=contract_base64,
            evidence_files=evidence_files,
            request_doc=request_doc,
            idempotency_key=idempotency_key,
        )
    cases = _collect_cases(files, str(defect or ""))
    from app import pipeline_replay as _pipeline_replay

    replay_case = _pipeline_replay.case_for_binary(binary_sha)
    declared = _validate_declared_class(declared_class, match)
    task_id = "tsk_" + hashlib.sha256((binary_sha + str(time.time())).encode()).hexdigest()[:16]
    upload_dir = UPLOAD_ROOT / task_id
    upload_dir.mkdir(parents=True, exist_ok=True)
    binary_path = upload_dir / "binary.elf"
    binary_path.write_bytes(data)
    cases_path = upload_dir / "cases.json"
    cases_path.write_text(json.dumps(cases, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    analysis = _analysis_for_upload(binary_path, upload_dir / "analysis", match)
    analysis_status = analysis.get("analysis_status") or "ok"
    finding = analysis.get("finding")
    if not isinstance(finding, dict):
        finding = _empty_finding(analysis.get("unsupported_detail"))
    defect_class = _class_for_upload(declared, match, finding)
    identity = _identity_or_empty(defect_class)
    parameters: dict[str, Any] = {}
    literal_format: str | None = None
    if match is not None:
        parameters, literal_format = _fixture_class_parameters(match["fixture_id"])
    fixture_in_scope = bool(match is not None and analysis_status == "ok")
    # The signed schema-1 fixture keeps its signed plan.  A frozen schema-2
    # fixture gets the deterministic human-authored template plan instead; that
    # is the G2 change_scope fallback and is labelled as a template everywhere.
    signed_supported = bool(
        match is not None
        and match.get("manifest", {}).get("schema_version") == 1
        and analysis_status == "ok"
    )
    template_plan_path = (
        _template_plan_for_match(match, finding, binary_sha) if fixture_in_scope else None
    )
    supported = signed_supported or template_plan_path is not None
    plans = build_plans(
        finding,
        signed_supported,
        defect_class=_plan_class(defect_class),
        parameters=parameters,
        literal_format=literal_format,
        fixture_in_scope=fixture_in_scope,
        template_plan_path=template_plan_path,
    )

    if signed_supported:
        frozen = fixture_snapshot_module.snapshot(match["fixture_id"])
        task: dict[str, Any] = {
            "id": task_id,
            "fixture_id": match["fixture_id"],
            "defect_class": defect_class,
            "phase": "plans_ready",
            "demo": False,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "contract": frozen["contract"],
            "contract_revision": frozen["contract_revision"],
            "contract_sha256": frozen["contract_sha256"],
            "corpus": frozen["corpus"],
            # The uploaded bytes match the frozen fixture by SHA-256 above, so the
            # runner resolves the signed fixture path; the upload is kept as evidence.
            "binary": frozen["binary"],
            "review_binding_digest": frozen["review_binding_digest"],
            "approval": {"approved": False},
            "audit_mode": "signed",
            "live_guest": False,
            "live_audit": {
                "status": "idle",
                "model": "deepseek-v4-pro",
                "started_at": None,
                "finished_at": None,
                "error": None,
                "runs": [],
            },
            "selected_plan": None,
            "execution": {"run_id": None, "status": "idle", "terminal": False, "reason_code": None},
            "idempotency": {},
            "plan": None,
            "g4": {
                "supported": True,
                "fixture_in_scope": True,
                "fixture_id": match["fixture_id"],
                "defect_class": defect_class,
                **identity,
                "binary_name": name,
                "binary_sha256": binary_sha,
                "cases": {key: cases[key] for key in ("counts", "defect", "files")},
                "finding": finding,
                "finding_sha256": analysis["finding_sha256"],
                "view_sha256": analysis["view_sha256"],
                "analysis_status": analysis_status,
                "unsupported_detail": analysis.get("unsupported_detail"),
                "options": plans,
                "selected_option": None,
            },
        }
        # Stage M3's guest observations before the run; the runner never executes
        # the ELF and verify only reads this persisted observation file.
        observations_src = ROOT / OBSERVATIONS_EVIDENCE
        if observations_src.is_file():
            artifact_dir = ARTIFACT_ROOT / task_id
            artifact_dir.mkdir(parents=True, exist_ok=True)
            (artifact_dir / "observations-candidate.json").write_bytes(
                observations_src.read_bytes()
            )
    elif match is not None and fixture_in_scope:
        # A registry schema-2 fixture: the contract/corpus/binding are real and the
        # class is known.  When the deterministic template plan was written the
        # first card is feasible and the task is runnable; otherwise every card
        # stays infeasible with an honest class_plan_not_wired reason.
        frozen = fixture_snapshot_module.snapshot(match["fixture_id"])
        template_mode = template_plan_path is not None
        task = {
            "id": task_id,
            "fixture_id": match["fixture_id"],
            "defect_class": defect_class,
            "phase": "plans_ready",
            "demo": False,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "contract": frozen["contract"],
            "contract_revision": frozen["contract_revision"],
            "contract_sha256": frozen["contract_sha256"],
            "corpus": frozen["corpus"],
            "binary": frozen["binary"],
            "review_binding_digest": frozen["review_binding_digest"],
            "approval": {"approved": False},
            "audit_mode": "template" if template_mode else "signed",
            "live_guest": False,
            "live_audit": {
                "status": "idle",
                "model": "deepseek-v4-pro",
                "started_at": None,
                "finished_at": None,
                "error": None,
                "runs": [],
            },
            "selected_plan": None,
            "execution": {"run_id": None, "status": "idle", "terminal": False, "reason_code": None},
            "idempotency": {},
            "plan": None,
            "g4": {
                "supported": template_mode,
                "plan_mode": "template" if template_mode else "unavailable",
                "fixture_in_scope": True,
                "fixture_id": match["fixture_id"],
                "defect_class": defect_class,
                **identity,
                "binary_name": name,
                "binary_sha256": binary_sha,
                "cases": {key: cases[key] for key in ("counts", "defect", "files")},
                "finding": finding,
                "finding_sha256": analysis["finding_sha256"],
                "view_sha256": analysis["view_sha256"],
                "analysis_status": analysis_status,
                "unsupported_detail": analysis.get("unsupported_detail"),
                "options": plans,
                "selected_option": None,
            },
        }
    else:
        task = {
            "id": task_id,
            "fixture_id": match["fixture_id"] if match is not None else None,
            "defect_class": defect_class,
            "phase": "unsupported",
            "demo": False,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "contract": {},
            "contract_revision": 0,
            "contract_sha256": None,
            "corpus": {},
            "binary": {
                "path": binary_path.relative_to(ROOT).as_posix(),
                "sha256": binary_sha,
                "size": len(data),
            },
            "review_binding_digest": hashlib.sha256(
                (binary_sha + cases_path.read_text(encoding="utf-8")).encode()
            ).hexdigest(),
            "approval": {"approved": False},
            "audit_mode": "signed",
            "live_guest": False,
            "live_audit": {
                "status": "idle",
                "model": "deepseek-v4-pro",
                "started_at": None,
                "finished_at": None,
                "error": None,
                "runs": [],
            },
            "selected_plan": None,
            "execution": {"run_id": None, "status": "idle", "terminal": False, "reason_code": None},
            "idempotency": {},
            "plan": None,
            "g4": {
                "supported": False,
                "fixture_in_scope": False,
                "fixture_id": None,
                "defect_class": defect_class,
                **identity,
                "binary_name": name,
                "binary_sha256": binary_sha,
                "cases": {key: cases[key] for key in ("counts", "defect", "files")},
                "finding": finding,
                "finding_sha256": analysis["finding_sha256"],
                "view_sha256": analysis["view_sha256"],
                "analysis_status": analysis_status,
                "unsupported_detail": analysis.get("unsupported_detail"),
                "options": plans,
                "selected_option": None,
            },
        }
    # WS2a: persist one RepairJobV1 record through the legacy_fixture_demo
    # adapter (frozen fixture contract/cases remain the legacy demo path).
    binary_ref, _, _ = _store_blob(data)
    legacy_case_inputs: list[dict[str, Any]] = []
    for item in files:
        ref, sha, _ = _store_blob(item["bytes"])
        legacy_case_inputs.append(
            {
                "name": item["name"],
                "bytes": item["bytes"],
                "artifact_ref": ref,
                "sha256": sha,
                "format": item.get("format"),
            }
        )
    contract_bytes = None
    contract_ref = None
    contract_schema = None
    fixture_dir = _fixture_dir(match["fixture_id"]) if match is not None else None
    if fixture_dir is not None:
        contract_path = fixture_dir / "contract.json"
        if contract_path.is_file():
            contract_bytes = contract_path.read_bytes()
            contract_ref, _, _ = _store_blob(contract_bytes)
            try:
                parsed_contract = json.loads(contract_bytes.decode("utf-8"))
                if isinstance(parsed_contract, dict):
                    contract_schema = parsed_contract.get("schema_version") or parsed_contract.get(
                        "schema"
                    )
            except (UnicodeDecodeError, json.JSONDecodeError):
                contract_schema = None
    job = _jobs_call(
        "build-legacy",
        {
            "job_id": task_id,
            "fixture_id": match["fixture_id"] if match is not None else "legacy-fixture",
            "original_name": name,
            "binary_ref": binary_ref,
            "binary_sha256": binary_sha,
            "case_files": [
                {
                    "name": item["name"],
                    "artifact_ref": item["artifact_ref"],
                    "format": item.get("format"),
                }
                for item in legacy_case_inputs
            ],
            "contract_ref": contract_ref,
            "contract_schema": contract_schema,
            "request": request_doc,
            "legacy_analysis_status": analysis_status,
            "idempotency_key": idempotency_key,
        },
    )
    fingerprint = job["provenance"]["request_fingerprint"]
    with tasks.idempotency_guard() if idempotency_key else nullcontext():
        if idempotency_key:
            existing = tasks.idempotency_lookup(idempotency_key, locked=True)
            if existing is not None:
                existing_job = existing.get("repair_job") or {}
                existing_fp = (existing_job.get("provenance") or {}).get("request_fingerprint")
                if existing_fp == fingerprint:
                    return _upload_response_from_task(existing)
                raise G4Error(
                    409,
                    "idempotency_conflict",
                    existing_job_id=existing.get("id"),
                    request_fingerprint=fingerprint,
                )
        task["repair_job"] = job
        task["intake_mode"] = "legacy_fixture_demo"
        task["legacy_catalog_ref"] = job.get("legacy_catalog_ref")
        task["self_learning"] = bool(self_learning)
        tasks.update(task)
        if idempotency_key:
            tasks.idempotency_record(idempotency_key, task_id, fingerprint, locked=True)
    return {
        "task": _public_task(task),
        "analysis": finding,
        "analysis_status": analysis_status,
        "unsupported_detail": analysis.get("unsupported_detail"),
        "plans": plans,
        "supported": bool(supported or replay_case),
        "fixture_in_scope": bool(fixture_in_scope or replay_case),
        "fixture_id": match["fixture_id"] if match is not None else None,
        "defect_class": defect_class,
        "repair_job": job,
        "admission": job["admission"],
        "job_id": job["job_id"],
        **identity,
    }


def _public_task(task: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in task.items() if key not in {"idempotency"}}


def _fixture_case_argvs(fixture_id: str, kind: str) -> list[str]:
    """argv[0] values of one corpus kind, from the frozen fixture cases."""
    path = _fixture_dir(fixture_id) / "cases" / "cases.json"
    try:
        cases = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    values: list[str] = []
    for case in cases.get("cases", []) if isinstance(cases, dict) else []:
        if not isinstance(case, dict) or case.get("kind") != kind:
            continue
        argv = case.get("argv") or []
        values.append(str(argv[0]) if argv else "")
    return values


def fixture_payload(fixture_id: Any = classes.DEFAULT_FIXTURE_ID) -> dict[str, Any]:
    """The demo upload for one registry fixture as base64 (one click in the console)."""
    try:
        entry = classes.entry(str(fixture_id or classes.DEFAULT_FIXTURE_ID))
    except classes.UnknownFixtureError as error:
        raise G4Error(404, "fixture_missing", detail=str(fixture_id)) from error
    fixture_id = entry["fixture_id"]
    binary = _fixture_dir(fixture_id) / "vuln.elf"
    if not binary.is_file():
        raise G4Error(404, "fixture_missing", detail=fixture_id)
    data = binary.read_bytes()
    if entry["manifest_schema"] == 1:
        # The signed demo keeps its original case files byte for byte.
        valid = ["", "A", "hello", "31 characters 0123456789012345"]
        invalid = ["A" * 64]
    else:
        valid = _fixture_case_argvs(fixture_id, "valid")
        invalid = _fixture_case_argvs(fixture_id, "invalid")
    files = [
        {"name": "regression-valid.json", "text": json.dumps({"valid": valid})},
        {"name": "poc-crash.json", "text": json.dumps({"invalid": invalid})},
    ]
    return {
        "fixture_id": fixture_id,
        "defect_class": entry["defect_class"],
        "cwe": entry["cwe"],
        "class_name_zh": entry["class_name_zh"],
        "class_name_en": entry["class_name_en"],
        "evidence_zh": entry["evidence_zh"],
        "binary_name": "vuln.elf",
        "binary_base64": base64.b64encode(data).decode("ascii"),
        "sha256": _sha256_bytes(data),
        "case_files": [
            {
                "name": item["name"],
                "content_base64": base64.b64encode(item["text"].encode("utf-8")).decode("ascii"),
            }
            for item in files
        ],
    }


def get_task_g4(task_id: str) -> dict[str, Any]:
    task = _task(task_id)
    g4 = task.get("g4") or {}
    return {
        "task_id": task_id,
        "fixture_id": task.get("fixture_id"),
        "defect_class": task.get("defect_class"),
        "class_name_zh": g4.get("class_name_zh"),
        "class_name_en": g4.get("class_name_en"),
        "cwe": g4.get("cwe"),
        "primitive": g4.get("primitive"),
        "fixture_in_scope": bool(g4.get("fixture_in_scope")),
        "phase": task.get("phase"),
        "supported": bool(g4.get("supported")),
        "audit_mode": task.get("audit_mode") or "signed",
        "plan_mode": g4.get("plan_mode") or "signed",
        "binary_name": g4.get("binary_name"),
        "binary_sha256": g4.get("binary_sha256"),
        "cases": g4.get("cases") or {},
        "finding": g4.get("finding") or {},
        "options": g4.get("options") or [],
        "selected_option": g4.get("selected_option"),
    }


def select_option(task_id: str, option_id: Any) -> dict[str, Any]:
    task = _task(task_id)
    g4 = task.get("g4") or {}
    options = g4.get("options") or []
    if not options and task.get("repair_job"):
        raise G4Error(409, "unsupported_binary_scope")
    option = next((item for item in options if item.get("id") == str(option_id or "")), None)
    if option is None:
        raise G4Error(422, "unknown_option")
    if not option.get("feasible"):
        raise G4Error(
            409,
            "option_not_implementable",
            reason_code=option.get("reason_code") or "not_implementable",
            reason_zh=option.get("reason_zh"),
            reason_en=option.get("reason_en"),
        )
    if not g4.get("supported"):
        raise G4Error(409, "unsupported_binary_scope")
    template_mode = g4.get("plan_mode") == "template"
    if template_mode:
        # The template plan must exist and parse before it can be approved; the
        # selection binds its file and canonical hashes for the run and approval.
        relative = str(option.get("plan_path") or "")
        path = (ROOT / relative).resolve()
        if (ROOT / "var" / "plans").resolve() not in path.parents or not path.is_file():
            raise G4Error(409, "template_plan_missing")
        try:
            plan = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise G4Error(409, "template_plan_invalid") from error
        if not isinstance(plan, dict):
            raise G4Error(409, "template_plan_invalid")
        selected = {
            "source": "template",
            "path": relative,
            "plan_path": relative,
            "file_sha256": _sha256_bytes(path.read_bytes()),
            "canonical_sha256": template_plan.canonical_sha256(plan),
        }
        task["selected_plan"] = selected
    g4["selected_option"] = option["id"]
    task["g4"] = g4
    task["phase"] = "plan_selected"
    task["plan"] = option.get("plan_path") or FROZEN_PLAN
    tasks.update(task)
    return {"task": _public_task(task), "option": option}


def _task(task_id: str) -> dict[str, Any]:
    try:
        return tasks.get(task_id)
    except KeyError as error:
        raise G4Error(404, "task_not_found") from error
