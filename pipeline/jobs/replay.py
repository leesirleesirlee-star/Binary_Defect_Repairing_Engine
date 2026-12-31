"""Read-only hermetic replay of one frozen StrategyArtifactV1 against frozen S1 inputs.

This module is the module:jobs replay core (Wave 6D, P0-4). It compares an
existing frozen historical result, OutcomeV2 and EvidenceBundle against frozen
inputs (Job, StrategyArtifact, CAS object bytes and FROZEN_INPUTS.json). It is
strictly read-only:

* it never imports pipeline.ai, pipeline.verify, pipeline.repair.s1_engine or
  pipeline.jobs.s1_service and never calls apply_strategy;
* it never generates a candidate, edit manifest, OutcomeV2, EvidenceBundle or
  ReleaseEnvelope and never writes inside the fixture tree;
* it never calls a model, provider or verifier and emits no verdict;
* a missing or mismatched historical artifact never becomes a positive match.

The only file this module writes is the requested deterministic ReplayRecord
(or the external Replay Run Manifest requested by the manifest subcommand).
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import stat
import sys
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.jobs import canonical
from schemas import outcome_semantics as osem
from schemas import ws2b0_semantics as wsem

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"

SCHEMA_FIXTURE = "HermeticReplayFixtureV2"
SCHEMA_RECORD = "HermeticReplayRecordV2"
SCHEMA_MANIFEST = "HermeticReplayRunManifestV2"
SCHEMA_OBSERVATION = "HermeticReplayObservationV2"
LEGACY_FIXTURE_SCHEMA = "HermeticReplayFixtureV1"

STATUS_MATCHED = "matched"
STATUS_NOT_RUN = "not_run"
STATUS_UNSUPPORTED = "unsupported"
STATUS_INVALID = "invalid"
STATUS_HASH_MISMATCH = "hash_mismatch"
STATUS_NOT_APPLICABLE = "not_applicable"

RECORD_STATUSES = (
    STATUS_MATCHED,
    STATUS_NOT_RUN,
    STATUS_UNSUPPORTED,
    STATUS_INVALID,
    STATUS_HASH_MISMATCH,
)
FAILURE_STATES = (STATUS_UNSUPPORTED, STATUS_HASH_MISMATCH, STATUS_INVALID, STATUS_NOT_RUN)
STATUS_RANK = {
    STATUS_MATCHED: 0,
    STATUS_NOT_APPLICABLE: 0,
    STATUS_NOT_RUN: 1,
    STATUS_INVALID: 2,
    STATUS_HASH_MISMATCH: 3,
    STATUS_UNSUPPORTED: 4,
}

ARTIFACT_PREFIX = "var/artifacts/sha256/"
HISTORICAL_RESULT_ARTIFACTS = ("candidate", "edit_manifest", "strategy_artifact", "result")
EXPECTED_KEYS = (
    "candidate_sha256",
    "edit_manifest_sha256",
    "strategy_artifact_sha256",
    "result_sha256",
)
HISTORICAL_BINDING_FIELDS = (
    "job_id",
    "binary_sha256",
    "contract_sha256",
    "case_set_sha256",
    "strategy_sha256",
    "candidate_sha256",
    "edit_manifest_sha256",
)
ALLOWED_ISOLATION_BACKENDS = (
    "sandbox_exec_macos",
    "linux_netns",
    "linux_netns_sudo",
    "bwrap_netns",
)
OBSERVATION_SCHEMA_KEYS = ("main_sha", "tested_code_sha")
HARD_ASSERTION_FIELDS = (
    "provider_calls",
    "verifier_calls",
    "apply_calls",
    "candidate_writes",
    "outcome_unchanged",
    "evidence_unchanged",
    "input_tree_unchanged",
    "verdict_emitted",
    "candidate_generated",
    "outcome_written",
    "evidence_bundle_written",
)
HARD_ASSERTION_DEFAULTS: dict[str, Any] = {
    "provider_calls": 0,
    "verifier_calls": 0,
    "apply_calls": 0,
    "candidate_writes": 0,
    "outcome_unchanged": True,
    "evidence_unchanged": True,
    "input_tree_unchanged": True,
    "verdict_emitted": False,
    "candidate_generated": False,
    "outcome_written": False,
    "evidence_bundle_written": False,
}
MANIFEST_STATUS_ORDER = (
    "dirty_worktree",
    "isolation_unavailable",
    "observer_invalid",
    "isolation_invalid",
    "child_control_failed",
    "provider_calls_detected",
    "apply_calls_detected",
    "candidate_writes_detected",
    "verifier_calls_detected",
    "outcome_mutated",
    "evidence_mutated",
    "network_attempt_detected",
    "network_syscall_detected",
    "credentials_present",
    "replay_mismatch",
    "hard_assertion_violation",
    "unsupported",
    "hash_mismatch",
    "invalid",
    "not_run",
)


class ReplayError(RuntimeError):
    def __init__(self, code: str, detail: str = "", *, exit_code: int | None = None):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail
        if exit_code is None:
            exit_code = 2 if code in ("invalid_request", "output_exists") else 1
        self.exit_code = exit_code


class _Finding(Exception):
    """An artifact-level read-only comparison finding (not a crash)."""

    def __init__(self, status: str, reason: str):
        super().__init__(status + ": " + reason)
        self.status = status
        self.reason = reason


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)
    )


def _is_int(value: Any, *, minimum: int = 0, maximum: int | None = None) -> bool:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        return False
    return maximum is None or value <= maximum


def canonical_json(value: Any) -> str:
    return canonical.canonical_json(value)


def json_sha256(value: Any) -> str:
    return _sha256_text(canonical_json(value))


def _strict_json(data: bytes, label: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise _Finding(STATUS_INVALID, f"{label}: duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
    except _Finding:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _Finding(STATUS_INVALID, f"{label}: invalid JSON") from exc


def _input_json(data: bytes, label: str) -> Any:
    try:
        return _strict_json(data, label)
    except _Finding as exc:
        raise ReplayError(exc.status, exc.reason) from exc


@cache
def _schema_doc(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def _schema_errors(document: Any, name: str) -> list[str]:
    validator = jsonschema.Draft202012Validator(_schema_doc(name))
    return [str(error.message)[:200] for error in validator.iter_errors(document)]


def _safe_relative(root: Path, relative: Any, label: str) -> Path:
    """Validate a fixture-relative path without following any symlink component."""
    if (
        not isinstance(relative, str)
        or not relative
        or relative.startswith("/")
        or "\\" in relative
        or "\x00" in relative
    ):
        raise ReplayError(STATUS_INVALID, f"{label}: invalid relative path")
    parts = relative.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReplayError(STATUS_INVALID, f"{label}: path escape")
    current = root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise ReplayError(STATUS_INVALID, f"{label}: symlink not allowed")
    try:
        resolved = current.resolve(strict=False)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise ReplayError(STATUS_INVALID, f"{label}: path escapes fixture root") from exc
    return current


def _read_confined(root: Path, relative: Any, label: str) -> tuple[bytes | None, int | None]:
    """Read a regular fixture file with no-follow and containment checks.

    Returns (None, None) only when the path is absent. Unsafe paths, symlinks,
    non-regular files and read errors fail closed.
    """
    path = _safe_relative(root, relative, label)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.EISDIR, errno.ENOTDIR}:
            raise ReplayError(STATUS_INVALID, f"{label}: unsafe path") from exc
        raise ReplayError(STATUS_INVALID, f"{label}: unreadable") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ReplayError(STATUS_INVALID, f"{label}: not a regular file")
        try:
            path_info = os.stat(path, follow_symlinks=False)
        except OSError as exc:
            raise ReplayError(STATUS_INVALID, f"{label}: path changed") from exc
        if (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino):
            raise ReplayError(STATUS_INVALID, f"{label}: path changed")
        try:
            Path(os.path.realpath(path)).relative_to(root.resolve(strict=True))
        except (OSError, ValueError) as exc:
            raise ReplayError(STATUS_INVALID, f"{label}: path escapes fixture root") from exc
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        if len(data) != info.st_size:
            raise ReplayError(STATUS_INVALID, f"{label}: file changed while reading")
        return data, len(data)
    except OSError as exc:
        raise ReplayError(STATUS_INVALID, f"{label}: unreadable") from exc
    finally:
        os.close(fd)


def _read_required(root: Path, relative: Any, label: str) -> bytes:
    data, _ = _read_confined(root, relative, label)
    if data is None:
        raise ReplayError(STATUS_INVALID, f"{label}: missing")
    return data


def _tree_hashes(root: Path) -> dict[str, str]:
    """Deterministic digest view of every file/symlink inside the fixture tree."""
    result: dict[str, str] = {}
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(current)
        for name in filenames:
            path = base / name
            relative = path.relative_to(root).as_posix()
            try:
                info = os.lstat(path)
            except OSError:
                result[relative] = "unreadable"
                continue
            if stat.S_ISLNK(info.st_mode):
                try:
                    result[relative] = "symlink:" + os.readlink(path)
                except OSError:
                    result[relative] = "symlink:unreadable"
            elif stat.S_ISREG(info.st_mode):
                try:
                    result[relative] = _sha256_bytes(path.read_bytes())
                except OSError:
                    result[relative] = "unreadable"
            else:
                result[relative] = "special"
        for name in dirnames:
            path = base / name
            if path.is_symlink():
                try:
                    result[path.relative_to(root).as_posix()] = "symlink:" + os.readlink(path)
                except OSError:
                    result[path.relative_to(root).as_posix()] = "symlink:unreadable"
    return result


def _verify_cas_input(
    root: Path, ref: Any, sha: Any, size: Any, label: str, *, require_size: bool = True
) -> bytes:
    if not isinstance(ref, str) or not isinstance(sha, str) or not _is_hex64(sha):
        raise ReplayError(STATUS_INVALID, f"{label}: invalid CAS ref/sha")
    if ref != ARTIFACT_PREFIX + sha:
        raise ReplayError(STATUS_HASH_MISMATCH, f"{label}: CAS ref does not bind sha")
    if size is not None and not _is_int(size, minimum=0):
        raise ReplayError(STATUS_INVALID, f"{label}: invalid declared size")
    if require_size and size is None:
        raise ReplayError(STATUS_INVALID, f"{label}: CAS size missing")
    data, actual_size = _read_confined(root, ref, label)
    if data is None:
        raise ReplayError(STATUS_INVALID, f"{label}: CAS object missing")
    if size is not None and actual_size != size:
        raise ReplayError(STATUS_HASH_MISMATCH, f"{label}: CAS size mismatch")
    if _sha256_bytes(data) != sha:
        raise ReplayError(STATUS_HASH_MISMATCH, f"{label}: CAS bytes do not match sha")
    return data


def _runtime_toolchain() -> dict[str, Any]:
    try:
        jsonschema_version = importlib.metadata.version("jsonschema")
    except Exception:  # noqa: BLE001 - metadata is best effort
        jsonschema_version = "unknown"
    return {
        "python": platform.python_version(),
        "platform": sys.platform + "-" + platform.machine(),
        "jsonschema": jsonschema_version,
        "replay_sha256": _sha256_bytes(Path(__file__).read_bytes()),
        "outcome_semantics_sha256": _sha256_bytes(
            (ROOT / "schemas/outcome_semantics.py").read_bytes()
        ),
        "ws2b0_semantics_sha256": _sha256_bytes(
            (ROOT / "schemas/ws2b0_semantics.py").read_bytes()
        ),
    }


def _result_artifact_path(job_id: str) -> str:
    return f"var/artifacts/{job_id}/s1-execution-result.json"


def _outcome_artifact_path(job_id: str) -> str:
    return f"var/artifacts/{job_id}/outcome-v2.json"


def _evidence_artifact_path(job_id: str) -> str:
    return f"var/artifacts/{job_id}/verification-evidence-bundle.json"


def _validate_job_input(job: dict[str, Any]) -> None:
    errors = _schema_errors(job, "RepairJobV1.schema.json")
    if errors:
        raise ReplayError(STATUS_INVALID, "job schema invalid: " + "; ".join(errors[:3]))
    if job.get("intake_mode") != "general_upload":
        raise ReplayError(STATUS_UNSUPPORTED, "S1 replay requires intake_mode=general_upload")
    if (job.get("admission") or {}).get("status") != "accepted":
        raise ReplayError(STATUS_INVALID, "job admission.status must be accepted")
    contract = job.get("contract")
    if not isinstance(contract, dict) or contract.get("schema") != "RepairContractV1":
        raise ReplayError(STATUS_INVALID, "job must bind a full RepairContractV1")
    if not job.get("cases", {}).get("valid_case_ids"):
        raise ReplayError(STATUS_INVALID, "job must have at least one valid case")


def _check_job_chain(
    job: dict[str, Any],
    contract_doc: dict[str, Any],
    binary_bytes: bytes,
    contract_bytes: bytes,
    records: list[dict[str, Any]],
) -> None:
    binary_sha = _sha256_bytes(binary_bytes)
    contract_sha = _sha256_bytes(contract_bytes)
    if job["binary"].get("sha256") != binary_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "job binary sha mismatch")
    if job["binary"].get("size") != len(binary_bytes):
        raise ReplayError(STATUS_HASH_MISMATCH, "job binary size mismatch")
    if job["contract"].get("sha256") != contract_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "job contract sha mismatch")
    if contract_doc.get("schema_version") != "RepairContractV1":
        raise ReplayError(STATUS_INVALID, "contract schema_version invalid")
    if contract_doc.get("binary_sha256") != binary_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "contract binary sha mismatch")
    if contract_doc.get("case_set_sha256") != job["cases"].get("case_set_sha256"):
        raise ReplayError(STATUS_HASH_MISMATCH, "contract case_set sha mismatch")
    valid_records = [
        record for record in records if record.get("validation_status") == "valid"
    ]
    declared_ids = sorted(job["cases"].get("valid_case_ids") or [])
    if sorted(record.get("case_id") for record in valid_records) != declared_ids:
        raise ReplayError(STATUS_HASH_MISMATCH, "valid_case_ids do not match valid records")
    try:
        computed_case_set = canonical.case_set_sha(valid_records)
        computed_case_bundle = canonical.case_bundle_sha(records)
        computed_evidence_bundle = canonical.evidence_bundle_sha(job.get("evidence") or [])
        computed_request = canonical.request_fingerprint(
            {
                **(job.get("request") or {}),
                "binary_sha256": job["provenance"].get("binary_sha256"),
                "case_bundle_sha256": job["provenance"].get("case_bundle_sha256"),
                "evidence_bundle_sha256": job["provenance"].get("evidence_bundle_sha256"),
                "contract_sha256": job["provenance"].get("contract_sha256"),
                "admission_policy_version": job["admission"].get("policy_version"),
            }
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ReplayError(
            STATUS_INVALID, f"job hash chain malformed: {type(exc).__name__}"
        ) from exc
    if computed_case_set != job["cases"].get("case_set_sha256"):
        raise ReplayError(STATUS_HASH_MISMATCH, "case_set_sha256 does not match records")
    if computed_case_bundle != job["cases"].get("case_bundle_sha256"):
        raise ReplayError(STATUS_HASH_MISMATCH, "case_bundle_sha256 does not match records")
    for record in valid_records:
        try:
            canonical_sha = canonical.case_canonical_sha(record)
        except (KeyError, TypeError, ValueError) as exc:
            raise ReplayError(STATUS_INVALID, "case record malformed") from exc
        if record.get("canonical_sha256") != canonical_sha:
            raise ReplayError(STATUS_HASH_MISMATCH, "case canonical_sha256 mismatch")
    for index, record in enumerate(records):
        raw = record.get("raw_artifact") if isinstance(record.get("raw_artifact"), dict) else {}
        if record.get("raw_sha256") != raw.get("sha256"):
            raise ReplayError(STATUS_HASH_MISMATCH, f"cases[{index}] raw_sha256 mismatch")
    provenance = job.get("provenance") or {}
    expected_provenance = {
        "binary_sha256": binary_sha,
        "contract_sha256": contract_sha,
        "case_set_sha256": job["cases"].get("case_set_sha256"),
        "case_bundle_sha256": job["cases"].get("case_bundle_sha256"),
        "evidence_bundle_sha256": computed_evidence_bundle,
    }
    for key, value in expected_provenance.items():
        if provenance.get(key) != value:
            raise ReplayError(STATUS_HASH_MISMATCH, f"job provenance {key} mismatch")
    if provenance.get("request_fingerprint") != computed_request:
        raise ReplayError(STATUS_HASH_MISMATCH, "job request_fingerprint mismatch")


def _build_context(
    root: Path,
    job: dict[str, Any],
    contract_doc: dict[str, Any],
    contract_bytes: bytes,
    records: list[dict[str, Any]],
    descriptor: dict[str, Any],
) -> dict[str, Any]:
    valid_records = [
        record for record in records if record.get("validation_status") == "valid"
    ]
    valid_records.sort(key=lambda record: record["case_id"])
    case_records: list[dict[str, Any]] = []
    for record in valid_records:
        source = record["input"]
        stdin_ref = source.get("stdin_artifact_ref")
        stdin_sha = source.get("stdin_sha256")
        stdin_size: int | None = None
        if stdin_ref is not None:
            stdin_bytes = _verify_cas_input(
                root,
                stdin_ref,
                stdin_sha,
                None,
                f"case {record['case_id']} stdin",
                require_size=False,
            )
            stdin_size = len(stdin_bytes)
        elif stdin_sha is not None:
            raise ReplayError(STATUS_HASH_MISMATCH, "stdin hash without ref")
        raw = record["raw_artifact"]
        case_records.append(
            {
                "case_id": record["case_id"],
                "kind": record["kind"],
                "validation_status": "valid",
                "input": {
                    "argv": list(source["argv"]),
                    "stdin_artifact_ref": stdin_ref,
                    "stdin_sha256": stdin_sha,
                    "stdin_size": stdin_size,
                    "env": dict(source.get("env") or {}),
                },
                "expectation": {"exit_code": record["expectation"]["exit_code"]},
                "raw_artifact": {
                    "artifact_ref": raw["artifact_ref"],
                    "size": raw["size"],
                    "sha256": raw["sha256"],
                },
                "canonical_sha256": record["canonical_sha256"],
            }
        )
    context: dict[str, Any] = {
        "schema_version": "S1InputContextV1",
        "job_id": job["job_id"],
        "intake_mode": job["intake_mode"],
        "binary": {
            "artifact_ref": job["binary"]["artifact_ref"],
            "original_name": job["binary"]["original_name"],
            "size": job["binary"]["size"],
            "sha256": job["binary"]["sha256"],
        },
        "cases": {
            "case_set_sha256": job["cases"]["case_set_sha256"],
            "valid_case_ids": sorted(job["cases"]["valid_case_ids"]),
            "records": case_records,
        },
        "contract": {
            "artifact_ref": job["contract"]["artifact_ref"],
            "size": len(contract_bytes),
            "sha256": job["contract"]["sha256"],
            "schema": "RepairContractV1",
            "contract_id": contract_doc["contract_id"],
            "defect_class": contract_doc["defect_class"],
            "binary_sha256": job["contract"]["binary_sha256"],
            "case_set_sha256": job["contract"]["case_set_sha256"],
        },
        "strategy": dict(descriptor),
        "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
        "provenance": {
            "job_request_fingerprint": job["provenance"]["request_fingerprint"],
            "binary_sha256": job["binary"]["sha256"],
            "case_set_sha256": job["cases"]["case_set_sha256"],
            "contract_sha256": job["contract"]["sha256"],
            "strategy_sha256": descriptor["sha256"],
        },
    }
    errors = _schema_errors(context, "S1InputContextV1.schema.json")
    errors += wsem.validate_input_context_semantics(context)
    if errors:
        raise ReplayError(STATUS_INVALID, "frozen context invalid: " + "; ".join(errors[:3]))
    return context


@dataclass(frozen=True)
class FrozenFixture:
    root: Path
    fixture_id: str
    manifest: dict[str, Any]
    job: dict[str, Any]
    strategy: dict[str, Any]
    strategy_bytes: bytes
    descriptor: dict[str, Any]
    context: dict[str, Any]
    binary_bytes: bytes
    job_file_sha256: str
    job_canonical_sha256: str
    strategy_file_sha256: str
    binary_sha256: str
    contract_sha256: str
    case_set_sha256: str
    context_sha256: str
    request_fingerprint: str
    toolchain_snapshot: dict[str, Any]
    expected: dict[str, Any]
    historical_result: dict[str, Any]
    historical_outcome: dict[str, Any]
    historical_evidence: dict[str, Any]


def _validate_descriptor(
    desc: Any, label: str, expected_path: str | None, root: Path
) -> dict[str, Any]:
    if not isinstance(desc, dict) or set(desc) != {"path", "sha256", "size"}:
        raise ReplayError(STATUS_INVALID, f"{label}: descriptor shape invalid")
    path = desc.get("path")
    sha = desc.get("sha256")
    size = desc.get("size")
    if not isinstance(path, str) or not _is_hex64(sha) or not _is_int(size, minimum=0):
        raise ReplayError(STATUS_INVALID, f"{label}: descriptor fields invalid")
    if expected_path is not None and path != expected_path:
        raise ReplayError(STATUS_INVALID, f"{label}: path convention mismatch")
    _safe_relative(root, path, label)
    return {"path": path, "sha256": sha, "size": size}


def _load_fixture(fixture_dir: str | Path) -> FrozenFixture:
    raw_root = Path(fixture_dir)
    if raw_root.is_symlink() or not raw_root.is_dir():
        raise ReplayError(STATUS_INVALID, "fixture root must be a directory, not a symlink")
    root = raw_root.resolve()
    manifest = _input_json(
        _read_required(root, "FROZEN_INPUTS.json", "FROZEN_INPUTS.json"), "FROZEN_INPUTS.json"
    )
    if not isinstance(manifest, dict):
        raise ReplayError(STATUS_INVALID, "FROZEN_INPUTS.json must be an object")
    schema = manifest.get("schema")
    if schema == LEGACY_FIXTURE_SCHEMA:
        raise ReplayError(
            STATUS_UNSUPPORTED,
            "HermeticReplayFixtureV1 is apply-based and no longer supported; regenerate as V2",
        )
    if schema != SCHEMA_FIXTURE:
        raise ReplayError(STATUS_UNSUPPORTED, "fixture schema must be HermeticReplayFixtureV2")
    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise ReplayError(STATUS_INVALID, "fixture_id missing")
    job_spec = manifest.get("job")
    strategy_spec = manifest.get("strategy")
    if not isinstance(job_spec, dict) or not isinstance(strategy_spec, dict):
        raise ReplayError(STATUS_INVALID, "job/strategy spec missing")

    job_path = job_spec.get("path")
    job_bytes = _read_required(root, job_path, "job.path")
    job_file_sha = _sha256_bytes(job_bytes)
    if job_spec.get("file_sha256") != job_file_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "job file SHA mismatch")
    job = _input_json(job_bytes, "job.json")
    if not isinstance(job, dict):
        raise ReplayError(STATUS_INVALID, "job.json must be a JSON object")
    job_canonical_sha = _sha256_text(canonical_json(job))
    if job_spec.get("canonical_sha256") != job_canonical_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "job canonical SHA mismatch")
    _validate_job_input(job)
    job_id = job["job_id"]

    strategy_path = strategy_spec.get("path")
    strategy_bytes = _read_required(root, strategy_path, "strategy.path")
    strategy_file_sha = _sha256_bytes(strategy_bytes)
    if strategy_spec.get("file_sha256") != strategy_file_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "strategy file SHA mismatch")
    strategy = _input_json(strategy_bytes, "strategy-artifact.json")
    if not isinstance(strategy, dict):
        raise ReplayError(STATUS_INVALID, "strategy-artifact.json must be a JSON object")
    descriptor = strategy_spec.get("descriptor")
    if not isinstance(descriptor, dict):
        raise ReplayError(STATUS_INVALID, "strategy descriptor missing")
    if set(descriptor) != {"artifact_ref", "size", "sha256", "schema"}:
        raise ReplayError(STATUS_INVALID, "strategy descriptor shape invalid")
    if descriptor.get("schema") != "StrategyArtifactV1":
        raise ReplayError(STATUS_UNSUPPORTED, "strategy descriptor schema unsupported")
    if not _is_int(descriptor.get("size"), minimum=1) or not _is_hex64(descriptor.get("sha256")):
        raise ReplayError(STATUS_INVALID, "strategy descriptor size/sha invalid")
    if descriptor.get("sha256") != strategy_file_sha or descriptor.get("size") != len(
        strategy_bytes
    ):
        raise ReplayError(STATUS_HASH_MISMATCH, "strategy descriptor does not bind strategy file")
    if descriptor.get("artifact_ref") != ARTIFACT_PREFIX + strategy_file_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "strategy descriptor artifact_ref mismatch")
    strategy_errors = _schema_errors(strategy, "StrategyArtifactV1.schema.json")
    if strategy_errors:
        raise ReplayError(
            STATUS_INVALID, "strategy schema invalid: " + "; ".join(strategy_errors[:3])
        )

    binary_bytes = _verify_cas_input(
        root,
        job["binary"].get("artifact_ref"),
        job["binary"].get("sha256"),
        job["binary"].get("size"),
        "binary",
    )
    contract_bytes = _verify_cas_input(
        root,
        job["contract"].get("artifact_ref"),
        job["contract"].get("sha256"),
        None,
        "contract",
        require_size=False,
    )
    strategy_cas = _verify_cas_input(
        root,
        descriptor["artifact_ref"],
        descriptor["sha256"],
        descriptor["size"],
        "strategy",
    )
    if strategy_cas != strategy_bytes:
        raise ReplayError(STATUS_HASH_MISMATCH, "strategy CAS copy differs from strategy file")
    records = job.get("cases", {}).get("records")
    if not isinstance(records, list):
        raise ReplayError(STATUS_INVALID, "job cases.records invalid")
    for index, record in enumerate(records):
        if not isinstance(record, dict) or not isinstance(record.get("raw_artifact"), dict):
            raise ReplayError(STATUS_INVALID, f"cases[{index}] raw_artifact missing")
        raw = record["raw_artifact"]
        _verify_cas_input(
            root,
            raw.get("artifact_ref"),
            raw.get("sha256"),
            raw.get("size"),
            f"cases[{index}]",
        )
    contract_doc = _input_json(contract_bytes, "contract")
    if not isinstance(contract_doc, dict):
        raise ReplayError(STATUS_INVALID, "contract must be a JSON object")
    contract_errors = _schema_errors(contract_doc, "RepairContractV1.schema.json")
    if contract_errors:
        raise ReplayError(
            STATUS_INVALID, "contract schema invalid: " + "; ".join(contract_errors[:3])
        )
    contract_semantic = wsem.validate_repair_contract_semantics(contract_doc)
    if contract_semantic:
        raise ReplayError(
            STATUS_INVALID, "contract semantics invalid: " + "; ".join(contract_semantic[:3])
        )
    _check_job_chain(job, contract_doc, binary_bytes, contract_bytes, records)
    context = _build_context(root, job, contract_doc, contract_bytes, records, descriptor)
    context_sha = wsem.context_sha(context)

    bindings = manifest.get("bindings")
    if not isinstance(bindings, dict):
        raise ReplayError(STATUS_INVALID, "bindings missing")
    actual_bindings = {
        "job_id": context.get("job_id"),
        "binary_sha256": context["binary"]["sha256"],
        "contract_sha256": context["contract"]["sha256"],
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "strategy_sha256": context["strategy"]["sha256"],
        "context_sha256": context_sha,
    }
    if bindings.get("job_id") != actual_bindings["job_id"]:
        raise ReplayError(STATUS_INVALID, "bindings.job_id mismatch")
    for key in (
        "binary_sha256",
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "context_sha256",
    ):
        if bindings.get(key) != actual_bindings[key]:
            raise ReplayError(STATUS_HASH_MISMATCH, f"bindings.{key} mismatch")
    if bindings.get("strategy_sha256") != strategy_file_sha:
        raise ReplayError(STATUS_HASH_MISMATCH, "bindings.strategy_sha256 mismatch")

    expected = manifest.get("expected")
    if not isinstance(expected, dict) or set(expected) != set(EXPECTED_KEYS):
        raise ReplayError(STATUS_INVALID, "expected block must contain exactly EXPECTED_KEYS")
    for key in EXPECTED_KEYS:
        if not _is_hex64(expected.get(key)):
            raise ReplayError(STATUS_INVALID, f"expected.{key} missing or invalid")
    toolchain = manifest.get("toolchain_snapshot")
    if not isinstance(toolchain, dict) or not toolchain:
        raise ReplayError(STATUS_INVALID, "toolchain_snapshot missing")
    if manifest.get("evidence_bundle_created") is not False or manifest.get(
        "release_envelope_created"
    ) is not False:
        raise ReplayError(STATUS_INVALID, "fixture must declare no EvidenceBundle/ReleaseEnvelope")

    historical_result = manifest.get("historical_result")
    if not isinstance(historical_result, dict):
        raise ReplayError(STATUS_INVALID, "historical_result missing")
    result_status = historical_result.get("status")
    if result_status not in ("supplied", "not_supplied"):
        raise ReplayError(STATUS_INVALID, "historical_result.status invalid")
    if result_status == "supplied":
        provenance = historical_result.get("provenance")
        artifacts = historical_result.get("artifacts")
        if not isinstance(provenance, dict):
            raise ReplayError(STATUS_INVALID, "historical_result.provenance missing")
        if not isinstance(artifacts, dict) or set(artifacts) != set(HISTORICAL_RESULT_ARTIFACTS):
            raise ReplayError(STATUS_INVALID, "historical_result.artifacts invalid")
        for name in HISTORICAL_RESULT_ARTIFACTS:
            if not isinstance(artifacts.get(name), dict):
                raise ReplayError(
                    STATUS_INVALID, f"historical_result.artifacts.{name} must be an object"
                )
        artifact_paths = {
            "candidate": ARTIFACT_PREFIX + str(artifacts["candidate"].get("sha256", "")),
            "edit_manifest": ARTIFACT_PREFIX
            + str(artifacts["edit_manifest"].get("sha256", "")),
            "strategy_artifact": ARTIFACT_PREFIX
            + str(artifacts["strategy_artifact"].get("sha256", "")),
            "result": _result_artifact_path(job_id),
        }
        validated_artifacts = {
            name: _validate_descriptor(
                artifacts[name],
                f"historical_result.artifacts.{name}",
                artifact_paths[name],
                root,
            )
            for name in HISTORICAL_RESULT_ARTIFACTS
        }
        historical_result = {
            "status": "supplied",
            "provenance": provenance,
            "artifacts": validated_artifacts,
        }
    else:
        if historical_result.get("artifacts") not in (None, {}):
            raise ReplayError(STATUS_INVALID, "historical_result.artifacts must be absent")
        historical_result = {
            "status": "not_supplied",
            "provenance": historical_result.get("provenance")
            if isinstance(historical_result.get("provenance"), dict)
            else {},
            "artifacts": {},
        }

    historical_outcome = manifest.get("historical_outcome")
    if not isinstance(historical_outcome, dict):
        raise ReplayError(STATUS_INVALID, "historical_outcome missing")
    if list(historical_outcome.get("binding_fields") or []) != list(HISTORICAL_BINDING_FIELDS):
        raise ReplayError(STATUS_INVALID, "historical_outcome.binding_fields must be frozen")
    outcome_status = historical_outcome.get("status")
    if outcome_status not in ("supplied", "not_supplied"):
        raise ReplayError(STATUS_INVALID, "historical_outcome.status invalid")
    if outcome_status == "supplied":
        validated_outcome = _validate_descriptor(
            {
                "path": historical_outcome.get("path"),
                "sha256": historical_outcome.get("sha256"),
                "size": historical_outcome.get("size"),
            },
            "historical_outcome",
            _outcome_artifact_path(job_id),
            root,
        )
        historical_outcome = {
            "status": "supplied",
            **validated_outcome,
            "binding_fields": list(HISTORICAL_BINDING_FIELDS),
        }
    else:
        if any(historical_outcome.get(key) is not None for key in ("path", "sha256", "size")):
            raise ReplayError(STATUS_INVALID, "historical_outcome not_supplied must be null")
        historical_outcome = {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
            "binding_fields": list(HISTORICAL_BINDING_FIELDS),
        }

    historical_evidence = manifest.get("historical_evidence")
    if not isinstance(historical_evidence, dict):
        raise ReplayError(STATUS_INVALID, "historical_evidence missing")
    evidence_status = historical_evidence.get("status")
    if evidence_status not in ("supplied", "not_supplied"):
        raise ReplayError(STATUS_INVALID, "historical_evidence.status invalid")
    if evidence_status == "supplied":
        validated_evidence = _validate_descriptor(
            {
                "path": historical_evidence.get("path"),
                "sha256": historical_evidence.get("sha256"),
                "size": historical_evidence.get("size"),
            },
            "historical_evidence",
            _evidence_artifact_path(job_id),
            root,
        )
        historical_evidence = {"status": "supplied", **validated_evidence}
    else:
        if any(historical_evidence.get(key) is not None for key in ("path", "sha256", "size")):
            raise ReplayError(STATUS_INVALID, "historical_evidence not_supplied must be null")
        historical_evidence = {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
        }

    return FrozenFixture(
        root=root,
        fixture_id=fixture_id,
        manifest=manifest,
        job=job,
        strategy=strategy,
        strategy_bytes=strategy_bytes,
        descriptor=descriptor,
        context=context,
        binary_bytes=binary_bytes,
        job_file_sha256=job_file_sha,
        job_canonical_sha256=job_canonical_sha,
        strategy_file_sha256=strategy_file_sha,
        binary_sha256=_sha256_bytes(binary_bytes),
        contract_sha256=_sha256_bytes(contract_bytes),
        case_set_sha256=context["cases"]["case_set_sha256"],
        context_sha256=context_sha,
        request_fingerprint=job["provenance"]["request_fingerprint"],
        toolchain_snapshot=toolchain,
        expected=dict(expected),
        historical_result=historical_result,
        historical_outcome=historical_outcome,
        historical_evidence=historical_evidence,
    )


def _input_view(fixture: FrozenFixture) -> dict[str, Any]:
    return {
        "fixture_id": fixture.fixture_id,
        "job_id": fixture.job["job_id"],
        "job_file_sha256": fixture.job_file_sha256,
        "job_canonical_sha256": fixture.job_canonical_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "binary_sha256": fixture.binary_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "context_sha256": fixture.context_sha256,
    }


def _new_component(name: str, declared: bool) -> dict[str, Any]:
    return {
        "name": name,
        "declared": declared,
        "status": STATUS_MATCHED,
        "missing": False,
        "reasons": [],
        "artifacts": {},
        "checks": {},
    }


def _fail(component: dict[str, Any], status: str, reason: str) -> None:
    component["reasons"].append(reason)
    if STATUS_RANK[status] > STATUS_RANK[component["status"]]:
        component["status"] = status


def _check_manifest_edits(
    manifest_doc: dict[str, Any], binary_bytes: bytes, candidate_bytes: bytes
) -> None:
    edits = manifest_doc.get("edits")
    if not isinstance(edits, list) or not edits:
        raise _Finding(STATUS_INVALID, "edit_manifest_edits_missing")
    allowed: list[tuple[int, int]] = []
    names: list[str] = []
    for index, edit in enumerate(edits):
        if not isinstance(edit, dict) or set(edit) != {
            "name",
            "offset",
            "length",
            "preimage",
            "postimage",
        }:
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_shape_invalid:{index}")
        name = edit["name"]
        offset = edit["offset"]
        length = edit["length"]
        preimage = edit["preimage"]
        postimage = edit["postimage"]
        if not isinstance(name, str) or not name:
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_name_invalid:{index}")
        if not _is_int(offset, minimum=0) or not _is_int(length, minimum=1):
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_bounds_invalid:{index}")
        if not isinstance(preimage, str) or not isinstance(postimage, str):
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_hex_invalid:{index}")
        try:
            pre_bytes = bytes.fromhex(preimage)
            post_bytes = bytes.fromhex(postimage)
        except ValueError as exc:
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_hex_invalid:{index}") from exc
        if len(pre_bytes) != length or len(post_bytes) != length:
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_length_invalid:{index}")
        if offset + length > len(binary_bytes) or offset + length > len(candidate_bytes):
            raise _Finding(STATUS_INVALID, f"edit_manifest_edit_out_of_bounds:{index}")
        if binary_bytes[offset : offset + length] != pre_bytes:
            raise _Finding(STATUS_HASH_MISMATCH, f"edit_{name}_preimage_mismatch")
        if candidate_bytes[offset : offset + length] != post_bytes:
            raise _Finding(STATUS_HASH_MISMATCH, f"edit_{name}_postimage_mismatch")
        allowed.append((offset, offset + length))
        names.append(name)
    if sorted(names) != ["patch_site", "stub_code"]:
        raise _Finding(STATUS_INVALID, "edit_manifest_edit_names_invalid")
    ordered = sorted(allowed)
    for previous, current in zip(ordered, ordered[1:], strict=False):
        if current[0] < previous[1]:
            raise _Finding(STATUS_INVALID, "edit_manifest_edit_ranges_overlap")
    for offset, (old_byte, new_byte) in enumerate(
        zip(binary_bytes, candidate_bytes, strict=False)
    ):
        if old_byte != new_byte and not any(
            start <= offset < end for start, end in allowed
        ):
            raise _Finding(STATUS_HASH_MISMATCH, "candidate_diff_outside_declared_edits")


def _check_manifest_chain(
    component: dict[str, Any],
    manifest_doc: Any,
    fixture: FrozenFixture,
    candidate_bytes: bytes,
    strategy_bytes: bytes,
) -> None:
    checks = component["checks"]
    if not isinstance(manifest_doc, dict):
        checks["manifest_object"] = False
        _fail(component, STATUS_INVALID, "edit_manifest_not_object")
        return
    checks["manifest_object"] = True
    if manifest_doc.get("kind") != "s1-apply-record" or manifest_doc.get("schema_version") != 2:
        checks["manifest_kind"] = False
        _fail(component, STATUS_UNSUPPORTED, "edit_manifest_kind_unsupported")
        return
    checks["manifest_kind"] = True
    expected_fields = {
        "job_id": fixture.job["job_id"],
        "binary_sha256": fixture.binary_sha256,
        "original_sha256": fixture.binary_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "context_sha256": fixture.context_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "candidate_sha256": _sha256_bytes(candidate_bytes),
    }
    for key, want in expected_fields.items():
        if key not in manifest_doc:
            checks[f"manifest_{key}"] = False
            _fail(component, STATUS_INVALID, f"edit_manifest_missing_{key}")
            continue
        ok = manifest_doc.get(key) == want
        checks[f"manifest_{key}"] = ok
        if not ok:
            _fail(component, STATUS_HASH_MISMATCH, f"edit_manifest_{key}_mismatch")
    if strategy_bytes != fixture.strategy_bytes:
        checks["strategy_artifact_bytes"] = False
        _fail(component, STATUS_HASH_MISMATCH, "strategy_artifact_bytes_mismatch")
    else:
        checks["strategy_artifact_bytes"] = True
    if manifest_doc.get("executed_on_host") is not False or manifest_doc.get("verdict") is not None:
        checks["manifest_read_only_flags"] = False
        _fail(component, STATUS_INVALID, "edit_manifest_read_only_flags_invalid")
    else:
        checks["manifest_read_only_flags"] = True
    checks_obj = manifest_doc.get("checks")
    if (
        not isinstance(checks_obj, dict)
        or not checks_obj
        or any(not isinstance(value, bool) for value in checks_obj.values())
    ):
        checks["manifest_checks"] = False
        _fail(component, STATUS_INVALID, "edit_manifest_checks_invalid")
    elif not all(checks_obj.values()):
        checks["manifest_checks"] = False
        _fail(component, STATUS_INVALID, "edit_manifest_check_failed")
    else:
        checks["manifest_checks"] = True
    atoms = [
        atom.get("action")
        for atom in fixture.strategy.get("reject_plan", [])
        if isinstance(atom, dict)
    ]
    if manifest_doc.get("reject_atoms") != atoms:
        checks["manifest_reject_atoms"] = False
        _fail(component, STATUS_HASH_MISMATCH, "edit_manifest_reject_atoms_mismatch")
    else:
        checks["manifest_reject_atoms"] = True
    try:
        _check_manifest_edits(manifest_doc, fixture.binary_bytes, candidate_bytes)
    except _Finding as exc:
        checks["manifest_edits"] = False
        checks["candidate_diff_confined"] = False
        _fail(component, exc.status, exc.reason)
    else:
        checks["manifest_edits"] = True
        checks["candidate_diff_confined"] = True


def _check_result_doc(
    component: dict[str, Any],
    result_doc: Any,
    fixture: FrozenFixture,
) -> None:
    checks = component["checks"]
    if not isinstance(result_doc, dict):
        checks["result_schema"] = False
        _fail(component, STATUS_INVALID, "result_not_object")
        return
    if result_doc.get("schema_version") != "S1ExecutionResultV1":
        checks["result_schema_version"] = False
        _fail(component, STATUS_UNSUPPORTED, "result_schema_unsupported")
        return
    checks["result_schema_version"] = True
    errors = _schema_errors(result_doc, "S1ExecutionResultV1.schema.json")
    errors += wsem.validate_execution_result_semantics(result_doc, context=fixture.context)
    if errors:
        checks["result_schema"] = False
        _fail(component, STATUS_INVALID, "result_schema_or_semantics_invalid")
        return
    checks["result_schema"] = True
    expected_bindings = {
        "binary_sha256": fixture.binary_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "candidate_sha256": fixture.expected["candidate_sha256"],
        "edit_manifest_sha256": fixture.expected["edit_manifest_sha256"],
    }
    bindings_ok = True
    for key, want in expected_bindings.items():
        ok = result_doc["bindings"].get(key) == want
        checks[f"result_binding_{key}"] = ok
        if not ok:
            bindings_ok = False
            _fail(component, STATUS_HASH_MISMATCH, f"result_binding_mismatch:{key}")
    checks["result_bindings"] = bindings_ok
    for key, want in (
        ("job_id", fixture.job["job_id"]),
        ("intake_mode", fixture.job["intake_mode"]),
        ("input_context_sha256", fixture.context_sha256),
    ):
        ok = result_doc.get(key) == want
        checks[f"result_{key}"] = ok
        if not ok:
            _fail(component, STATUS_HASH_MISMATCH, f"result_{key}_mismatch")


def _evaluate_historical_result(
    fixture: FrozenFixture,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    component = _new_component(
        "historical_result", fixture.historical_result["status"] == "supplied"
    )
    observed: dict[str, Any] = {}
    if not component["declared"]:
        _fail(component, STATUS_NOT_RUN, "historical_result_not_supplied")
        return component, None, observed
    expected_map = {
        "candidate": fixture.expected["candidate_sha256"],
        "edit_manifest": fixture.expected["edit_manifest_sha256"],
        "strategy_artifact": fixture.expected["strategy_artifact_sha256"],
        "result": fixture.expected["result_sha256"],
    }
    data_map: dict[str, bytes] = {}
    actual_map: dict[str, str] = {}
    for name in HISTORICAL_RESULT_ARTIFACTS:
        descriptor = fixture.historical_result["artifacts"][name]
        entry: dict[str, Any] = {
            "path": descriptor["path"],
            "declared_sha256": descriptor["sha256"],
            "declared_size": descriptor["size"],
            "expected_sha256": expected_map[name],
            "actual_sha256": None,
            "actual_size": None,
            "missing": False,
            "status": STATUS_MATCHED,
        }
        component["artifacts"][name] = entry
        data, size = _read_confined(fixture.root, descriptor["path"], f"historical_result.{name}")
        if data is None:
            entry["missing"] = True
            entry["status"] = STATUS_NOT_RUN
            component["missing"] = True
            _fail(component, STATUS_NOT_RUN, f"{name}_missing")
            continue
        actual = _sha256_bytes(data)
        entry["actual_sha256"] = actual
        entry["actual_size"] = size
        is_matched = True
        if size != descriptor["size"]:
            entry["status"] = STATUS_HASH_MISMATCH
            _fail(component, STATUS_HASH_MISMATCH, f"{name}_size_mismatch")
            is_matched = False
        if actual != descriptor["sha256"]:
            entry["status"] = STATUS_HASH_MISMATCH
            _fail(component, STATUS_HASH_MISMATCH, f"{name}_sha_mismatch")
            is_matched = False
        if actual != expected_map[name]:
            entry["status"] = STATUS_HASH_MISMATCH
            _fail(component, STATUS_HASH_MISMATCH, f"{name}_expected_sha_mismatch")
            is_matched = False
        if is_matched:
            data_map[name] = data
            actual_map[name] = actual
    observed.update(
        {
            "candidate_sha256": actual_map.get("candidate"),
            "edit_manifest_sha256": actual_map.get("edit_manifest"),
            "strategy_artifact_sha256": actual_map.get("strategy_artifact"),
            "result_sha256": actual_map.get("result"),
            "result_claim_status": None,
        }
    )

    # The execution result can be validated even when apply outputs are absent.
    result_doc: dict[str, Any] | None = None
    if "result" in data_map:
        try:
            parsed = _strict_json(data_map["result"], "historical result")
        except _Finding as exc:
            _fail(component, STATUS_INVALID, f"result:{exc.reason}")
            parsed = None
        if isinstance(parsed, dict):
            result_doc = parsed
            _check_result_doc(component, parsed, fixture)
            observed["result_claim_status"] = (
                parsed.get("claim_status") if isinstance(parsed.get("claim_status"), str) else None
            )
        elif parsed is not None:
            _fail(component, STATUS_INVALID, "result_not_object")

    # The candidate/edit-manifest/strategy chain is only checked from bytes that
    # matched every declared hash; tampered bytes are never parsed as evidence.
    if all(name in data_map for name in ("candidate", "edit_manifest", "strategy_artifact")):
        manifest_doc: Any = None
        try:
            manifest_doc = _strict_json(data_map["edit_manifest"], "historical edit manifest")
        except _Finding as exc:
            _fail(component, STATUS_INVALID, f"edit_manifest:{exc.reason}")
        if manifest_doc is not None:
            _check_manifest_chain(
                component,
                manifest_doc,
                fixture,
                data_map["candidate"],
                data_map["strategy_artifact"],
            )
    return component, result_doc, observed


def _evaluate_historical_outcome(
    fixture: FrozenFixture, result_doc: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    descriptor = fixture.historical_outcome
    component = _new_component("historical_outcome", descriptor["status"] == "supplied")
    if not component["declared"]:
        _fail(component, STATUS_NOT_RUN, "historical_outcome_not_supplied")
        return component, None
    data, size = _read_confined(fixture.root, descriptor["path"], "historical_outcome")
    if data is None:
        component["missing"] = True
        _fail(component, STATUS_NOT_RUN, "historical_outcome_missing")
        return component, None
    actual = _sha256_bytes(data)
    component["sha256"] = actual
    component["actual_size"] = size
    if size != descriptor["size"]:
        _fail(component, STATUS_HASH_MISMATCH, "historical_outcome_size_mismatch")
    if actual != descriptor["sha256"]:
        _fail(component, STATUS_HASH_MISMATCH, "historical_outcome_sha_mismatch")
    if component["status"] in (STATUS_HASH_MISMATCH, STATUS_UNSUPPORTED):
        return component, None
    try:
        doc = _strict_json(data, "historical outcome")
    except _Finding as exc:
        _fail(component, STATUS_INVALID, f"outcome:{exc.reason}")
        return component, None
    if not isinstance(doc, dict):
        _fail(component, STATUS_INVALID, "outcome_not_object")
        return component, None
    schema_version = doc.get("schema_version")
    if schema_version != "RepairJobOutcomeV2":
        _fail(
            component,
            STATUS_UNSUPPORTED if isinstance(schema_version, str) else STATUS_INVALID,
            "outcome_schema_unsupported",
        )
        return component, None
    errors = _schema_errors(doc, "RepairJobOutcomeV2.schema.json")
    if errors:
        component["checks"]["outcome_schema"] = False
        _fail(component, STATUS_INVALID, "outcome_schema_invalid")
        return component, None
    component["checks"]["outcome_schema"] = True
    semantic_errors = osem.validate_outcome_semantics(doc)
    if semantic_errors:
        component["checks"]["outcome_semantics"] = False
        _fail(component, STATUS_INVALID, "outcome_semantics_invalid")
        return component, doc
    component["checks"]["outcome_semantics"] = True

    bindings = doc["bindings"]
    claim = doc["claim"]
    job = doc["job"]
    claim_status = claim.get("status")
    component["claim_status"] = claim_status if isinstance(claim_status, str) else None
    component["verification_label"] = claim.get("verification_label")
    component["writer"] = claim.get("writer")
    component["signed_by_verify"] = claim.get("signed_by_verify")
    proofs = doc["verification"]["proofs"]
    component["proof_statuses"] = {
        kind: proofs.get(kind, {}).get("status") for kind in ("behaviour", "compliance")
    }

    expected_bindings = {
        "binary_sha256": fixture.binary_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "candidate_sha256": fixture.expected["candidate_sha256"],
        "edit_manifest_sha256": fixture.expected["edit_manifest_sha256"],
    }
    bindings_ok = True
    for key, want in expected_bindings.items():
        ok = bindings.get(key) == want
        component["checks"][f"outcome_binding_{key}"] = ok
        if not ok:
            bindings_ok = False
            _fail(component, STATUS_HASH_MISMATCH, f"outcome_binding_mismatch:{key}")
    component["checks"]["outcome_bindings"] = bindings_ok
    execution_case_set = bindings.get("execution_case_set_sha256")
    if execution_case_set is not None and execution_case_set != fixture.case_set_sha256:
        component["checks"]["outcome_binding_execution_case_set_sha256"] = False
        _fail(
            component, STATUS_HASH_MISMATCH, "outcome_binding_mismatch:execution_case_set_sha256"
        )
    else:
        component["checks"]["outcome_binding_execution_case_set_sha256"] = True
    if bindings.get("mitigation_artifact_sha256") is not None:
        component["checks"]["outcome_binary_repair_no_mitigation"] = False
        _fail(component, STATUS_HASH_MISMATCH, "outcome_binary_repair_carries_mitigation")
    else:
        component["checks"]["outcome_binary_repair_no_mitigation"] = True
    for key, want in (
        ("job_id", fixture.job["job_id"]),
        ("intake_mode", fixture.job["intake_mode"]),
        ("request_fingerprint", fixture.request_fingerprint),
    ):
        ok = job.get(key) == want
        component["checks"][f"outcome_job_{key}"] = ok
        if not ok:
            _fail(component, STATUS_HASH_MISMATCH, f"outcome_job_{key}_mismatch")
    component["binding_fields_checked"] = list(HISTORICAL_BINDING_FIELDS)

    mapped_from = doc.get("mapped_from")
    if mapped_from is not None:
        if mapped_from.get("source_schema") != "S1ExecutionResultV1":
            component["checks"]["outcome_mapped_from"] = False
            _fail(component, STATUS_UNSUPPORTED, "outcome_mapped_from_verdict_v1_unsupported")
        else:
            component["checks"]["outcome_mapped_from"] = True
            if result_doc is None:
                _fail(component, STATUS_NOT_RUN, "outcome_mapped_source_result_missing")
            else:
                try:
                    source_sha = osem.domain_sha256_for("S1ExecutionResultV1", result_doc)
                except Exception:  # noqa: BLE001 - malformed source fails closed
                    source_sha = None
                if source_sha != mapped_from.get("source_sha256"):
                    component["checks"]["outcome_mapped_source_sha256"] = False
                    _fail(component, STATUS_HASH_MISMATCH, "outcome_mapped_source_sha_mismatch")
                else:
                    component["checks"]["outcome_mapped_source_sha256"] = True
                if result_doc.get("claim_status") != mapped_from.get("source_status"):
                    component["checks"]["outcome_mapped_source_status"] = False
                    _fail(
                        component, STATUS_HASH_MISMATCH, "outcome_mapped_source_status_mismatch"
                    )
                else:
                    component["checks"]["outcome_mapped_source_status"] = True
                if claim_status == "verified" and result_doc.get("claim_status") != "verified":
                    component["checks"]["outcome_verified_source"] = False
                    _fail(
                        component,
                        STATUS_HASH_MISMATCH,
                        "verified_outcome_from_unverified_source",
                    )
                else:
                    component["checks"]["outcome_verified_source"] = True
                source_bindings = result_doc.get("bindings")
                if not isinstance(source_bindings, dict):
                    source_bindings = {}
                for key in (
                    "binary_sha256",
                    "contract_sha256",
                    "case_set_sha256",
                    "strategy_sha256",
                    "candidate_sha256",
                    "edit_manifest_sha256",
                    "behaviour_proof_sha256",
                    "compliance_proof_sha256",
                ):
                    source_value = source_bindings.get(key)
                    if source_value is not None and bindings.get(key) != source_value:
                        component["checks"][f"outcome_result_binding_{key}"] = False
                        _fail(
                            component,
                            STATUS_HASH_MISMATCH,
                            f"outcome_result_binding_mismatch:{key}",
                        )
                    else:
                        component["checks"][f"outcome_result_binding_{key}"] = True

    bundle_binding = bindings.get("verification_evidence_bundle_sha256")
    if claim_status == "verified":
        component["checks"]["outcome_verified_evidence_binding"] = _is_hex64(bundle_binding)
        if not _is_hex64(bundle_binding):
            _fail(component, STATUS_HASH_MISMATCH, "outcome_evidence_binding_missing")
    else:
        component["checks"]["outcome_verified_evidence_binding"] = True
    return component, doc


def _evaluate_historical_evidence(
    fixture: FrozenFixture,
    outcome_doc: dict[str, Any] | None,
    outcome_component: dict[str, Any],
) -> dict[str, Any]:
    descriptor = fixture.historical_evidence
    component = _new_component("historical_evidence", descriptor["status"] == "supplied")
    claim_status = outcome_component.get("claim_status")
    if not component["declared"]:
        if outcome_component["declared"] and claim_status == "verified":
            component["missing"] = True
            _fail(component, STATUS_NOT_RUN, "evidence_required_for_verified_outcome_not_supplied")
        else:
            component["status"] = STATUS_NOT_APPLICABLE
            component["reasons"].append("evidence_not_applicable")
        return component
    data, size = _read_confined(fixture.root, descriptor["path"], "historical_evidence")
    if data is None:
        component["missing"] = True
        _fail(component, STATUS_NOT_RUN, "historical_evidence_missing")
        return component
    actual = _sha256_bytes(data)
    component["sha256"] = actual
    component["actual_size"] = size
    if size != descriptor["size"]:
        _fail(component, STATUS_HASH_MISMATCH, "historical_evidence_size_mismatch")
    if actual != descriptor["sha256"]:
        _fail(component, STATUS_HASH_MISMATCH, "historical_evidence_sha_mismatch")
    if component["status"] in (STATUS_HASH_MISMATCH, STATUS_UNSUPPORTED):
        return component
    try:
        bundle = _strict_json(data, "historical evidence")
    except _Finding as exc:
        _fail(component, STATUS_INVALID, f"evidence:{exc.reason}")
        return component
    if not isinstance(bundle, dict):
        _fail(component, STATUS_INVALID, "evidence_not_object")
        return component
    schema_version = bundle.get("schema_version")
    if schema_version != "RepairVerificationEvidenceBundleV1":
        _fail(
            component,
            STATUS_UNSUPPORTED if isinstance(schema_version, str) else STATUS_INVALID,
            "evidence_schema_unsupported",
        )
        return component
    errors = _schema_errors(bundle, "RepairVerificationEvidenceBundleV1.schema.json")
    if errors:
        component["checks"]["evidence_schema"] = False
        _fail(component, STATUS_INVALID, "evidence_schema_invalid")
        return component
    component["checks"]["evidence_schema"] = True
    try:
        computed = osem.verification_evidence_bundle_sha256(bundle)
    except Exception:  # noqa: BLE001 - malformed bundle fails closed
        computed = None
    component["bundle_sha256"] = computed
    if computed is None:
        component["checks"]["evidence_bundle_sha"] = False
        _fail(component, STATUS_INVALID, "evidence_bundle_hash_unavailable")
    else:
        component["checks"]["evidence_bundle_sha"] = True
    if outcome_doc is None:
        component["checks"]["evidence_outcome_present"] = False
        if not outcome_component["declared"]:
            _fail(component, STATUS_INVALID, "evidence_without_outcome")
        elif outcome_component["missing"]:
            _fail(component, STATUS_NOT_RUN, "outcome_missing_evidence_unchecked")
        else:
            _fail(component, STATUS_NOT_RUN, "outcome_unavailable_evidence_unchecked")
        return component
    component["checks"]["evidence_outcome_present"] = True
    if claim_status != "verified":
        component["checks"]["evidence_outcome_verified"] = False
        _fail(component, STATUS_INVALID, "evidence_without_verified_outcome")
        return component
    component["checks"]["evidence_outcome_verified"] = True
    semantic_errors = osem.validate_verification_evidence_bundle_semantics(
        bundle, outcome=outcome_doc
    )
    if semantic_errors:
        component["checks"]["evidence_semantics"] = False
        if any("mismatch" in error for error in semantic_errors):
            _fail(component, STATUS_HASH_MISMATCH, "evidence_semantics_binding_mismatch")
        else:
            _fail(component, STATUS_INVALID, "evidence_semantics_invalid")
        return component
    component["checks"]["evidence_semantics"] = True
    outcome_binding = outcome_doc["bindings"].get("verification_evidence_bundle_sha256")
    component["outcome_binding_sha256"] = outcome_binding
    if outcome_binding != computed:
        component["checks"]["evidence_outcome_binding"] = False
        _fail(component, STATUS_HASH_MISMATCH, "evidence_outcome_binding_mismatch")
    else:
        component["checks"]["evidence_outcome_binding"] = True
    expected_bindings = {
        "binary_sha256": fixture.binary_sha256,
        "contract_sha256": fixture.contract_sha256,
        "case_set_sha256": fixture.case_set_sha256,
        "execution_case_set_sha256": fixture.case_set_sha256,
        "strategy_sha256": fixture.strategy_file_sha256,
        "candidate_sha256": fixture.expected["candidate_sha256"],
        "edit_manifest_sha256": fixture.expected["edit_manifest_sha256"],
    }
    bindings_ok = True
    for key, want in expected_bindings.items():
        ok = bundle["bindings"].get(key) == want
        component["checks"][f"evidence_binding_{key}"] = ok
        if not ok:
            bindings_ok = False
            _fail(component, STATUS_HASH_MISMATCH, f"evidence_binding_mismatch:{key}")
    component["checks"]["evidence_frozen_bindings"] = bindings_ok
    for key, want in (
        ("job_id", fixture.job["job_id"]),
        ("intake_mode", fixture.job["intake_mode"]),
        ("request_fingerprint", fixture.request_fingerprint),
    ):
        ok = bundle.get(key) == want
        component["checks"][f"evidence_job_{key}"] = ok
        if not ok:
            _fail(component, STATUS_HASH_MISMATCH, f"evidence_job_{key}_mismatch")
    return component


def _evaluate(fixture: FrozenFixture) -> dict[str, Any]:
    result_component, result_doc, observed = _evaluate_historical_result(fixture)
    outcome_component, outcome_doc = _evaluate_historical_outcome(fixture, result_doc)
    evidence_component = _evaluate_historical_evidence(fixture, outcome_doc, outcome_component)
    components = {
        "historical_result": result_component,
        "historical_outcome": outcome_component,
        "historical_evidence": evidence_component,
    }
    overall = STATUS_MATCHED
    reasons: list[str] = []
    for name, component in components.items():
        status = component["status"]
        if STATUS_RANK[status] > STATUS_RANK[overall]:
            overall = status
        if status not in (STATUS_MATCHED, STATUS_NOT_APPLICABLE):
            reasons.extend(f"{name}:{reason}" for reason in component["reasons"])
    if overall == STATUS_MATCHED and (
        result_component["status"] != STATUS_MATCHED
        or outcome_component["status"] != STATUS_MATCHED
    ):
        overall = STATUS_NOT_RUN
    observed["historical_outcome_sha256"] = outcome_component.get("sha256")
    observed["historical_evidence_sha256"] = evidence_component.get("sha256")
    observed["outcome_claim_status"] = outcome_component.get("claim_status")
    return {
        "status": overall,
        "reasons": reasons,
        "components": components,
        "observed": observed,
        "result_doc": result_doc,
        "outcome_doc": outcome_doc,
    }


def _assert_hard_assertions(assertions: dict[str, Any]) -> None:
    for key in HARD_ASSERTION_FIELDS:
        if assertions.get(key) != HARD_ASSERTION_DEFAULTS[key]:
            raise ReplayError(
                STATUS_INVALID,
                f"read-only hard assertion failed: {key}={assertions.get(key)!r}",
            )


def _build_record(
    fixture: FrozenFixture,
    evaluation: dict[str, Any],
    *,
    run_index: int,
    hard_assertions: dict[str, Any],
) -> dict[str, Any]:
    components = evaluation["components"]
    observed = evaluation["observed"]
    claim_status = observed.get("outcome_claim_status") or "not_run"
    existing_verified = (
        claim_status == "verified"
        and components["historical_outcome"]["status"] == STATUS_MATCHED
        and components["historical_evidence"]["status"] == STATUS_MATCHED
    )
    return {
        "schema": SCHEMA_RECORD,
        "run_index": run_index,
        "fixture_id": fixture.fixture_id,
        "status": evaluation["status"],
        "status_reasons": list(evaluation["reasons"]),
        "scope": "read_only_historical_comparison",
        "execution_right_gained": False,
        "new_verified_claim_created": False,
        "existing_verified_claim_observed": existing_verified,
        "verification_claim": claim_status,
        "job_id": fixture.job["job_id"],
        "input": _input_view(fixture),
        "toolchain": _runtime_toolchain(),
        "components": components,
        "observed": observed,
        "expected": dict(fixture.expected),
        "expected_checked": True,
        "hard_assertions": dict(hard_assertions),
        "verdict": None,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
    }


def _check_out_path(fixture_dir: str | Path, out_dir: str | Path) -> Path:
    out = Path(out_dir)
    if os.path.lexists(out) or out.is_symlink():
        raise ReplayError("output_exists", "out directory already exists", exit_code=2)
    try:
        out_resolved = out.resolve(strict=False)
        fixture_resolved = Path(fixture_dir).resolve(strict=False)
    except OSError as exc:
        raise ReplayError("invalid_request", "cannot resolve output path", exit_code=2) from exc
    if out_resolved == fixture_resolved or out_resolved.is_relative_to(fixture_resolved):
        raise ReplayError(
            "invalid_request", "out directory must be outside the fixture root", exit_code=2
        )
    return out


def _write_record(out: Path, record: dict[str, Any]) -> None:
    (out / "replay_record.json").write_text(
        json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def _replay(
    fixture_dir: str | Path,
    out_dir: str | Path,
    *,
    run_index: int = 1,
) -> dict[str, Any]:
    if not _is_int(run_index, minimum=1):
        raise ReplayError("invalid_request", "run_index must be an integer >= 1", exit_code=2)
    _check_out_path(fixture_dir, out_dir)
    fixture = _load_fixture(fixture_dir)
    out = _check_out_path(fixture.root, out_dir)
    before_tree = _tree_hashes(fixture.root)
    evaluation = _evaluate(fixture)
    after_tree = _tree_hashes(fixture.root)
    if before_tree != after_tree:
        raise ReplayError(
            STATUS_INVALID, "read-only violation: fixture tree changed during replay"
        )
    outcome_path = fixture.historical_outcome.get("path")
    evidence_path = fixture.historical_evidence.get("path")
    outcome_unchanged = (
        before_tree.get(outcome_path) == after_tree.get(outcome_path)
        if isinstance(outcome_path, str)
        else True
    )
    evidence_unchanged = (
        before_tree.get(evidence_path) == after_tree.get(evidence_path)
        if isinstance(evidence_path, str)
        else True
    )
    hard_assertions = dict(HARD_ASSERTION_DEFAULTS)
    hard_assertions["outcome_unchanged"] = outcome_unchanged
    hard_assertions["evidence_unchanged"] = evidence_unchanged
    hard_assertions["input_tree_unchanged"] = before_tree == after_tree
    record = _build_record(
        fixture, evaluation, run_index=run_index, hard_assertions=hard_assertions
    )
    _assert_hard_assertions(record["hard_assertions"])
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.mkdir(exist_ok=False)
    except FileExistsError as exc:
        raise ReplayError("output_exists", "out directory already exists", exit_code=2) from exc
    except OSError as exc:
        raise ReplayError("output_exists", "cannot create out directory", exit_code=2) from exc
    try:
        _write_record(out, record)
        out_files = sorted(
            path.relative_to(out).as_posix()
            for path in out.rglob("*")
            if path.is_file() or path.is_symlink()
        )
        tree_after_write = _tree_hashes(fixture.root)
        outcome_after_write = (
            tree_after_write.get(outcome_path) if isinstance(outcome_path, str) else None
        )
        evidence_after_write = (
            tree_after_write.get(evidence_path) if isinstance(evidence_path, str) else None
        )
        if tree_after_write != before_tree:
            raise ReplayError(
                STATUS_INVALID, "read-only violation: fixture tree changed while writing record"
            )
        if out_files != ["replay_record.json"]:
            raise ReplayError(
                STATUS_INVALID,
                "read-only violation: unexpected output file(s): " + ",".join(out_files),
            )
        if isinstance(outcome_path, str) and outcome_after_write != before_tree.get(outcome_path):
            raise ReplayError(STATUS_INVALID, "read-only violation: outcome file changed")
        if isinstance(evidence_path, str) and evidence_after_write != before_tree.get(
            evidence_path
        ):
            raise ReplayError(STATUS_INVALID, "read-only violation: evidence file changed")
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise
    return record


def _record_sha(record: dict[str, Any]) -> str:
    return json_sha256(record)


def _strict_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        raise ReplayError("observation_invalid", f"{label} must be an integer >= {minimum}")
    return value


def _validate_observation(observation: Any) -> dict[str, Any]:
    if not isinstance(observation, dict) or observation.get("schema") != SCHEMA_OBSERVATION:
        raise ReplayError("observation_invalid", "schema must be HermeticReplayObservationV2")
    for key in OBSERVATION_SCHEMA_KEYS:
        value = observation.get(key)
        if (
            not isinstance(value, str)
            or len(value) != 40
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ReplayError("observation_invalid", f"{key} must be a 40-hex commit SHA")
    if not isinstance(observation.get("working_tree_clean"), bool):
        raise ReplayError("observation_invalid", "working_tree_clean must be boolean")
    isolation = observation.get("isolation")
    if not isinstance(isolation, dict):
        raise ReplayError("observation_invalid", "isolation missing")
    if isolation.get("backend") not in ALLOWED_ISOLATION_BACKENDS:
        raise ReplayError("observation_invalid", "isolation.backend unsupported")
    if not isinstance(isolation.get("available"), bool):
        raise ReplayError("observation_invalid", "isolation.available must be boolean")
    credentials = isolation.get("credentials")
    if not isinstance(credentials, dict):
        raise ReplayError("observation_invalid", "isolation.credentials missing")
    for key in ("allowlist", "stripped_names", "forbidden_present"):
        if not isinstance(credentials.get(key), list):
            raise ReplayError("observation_invalid", f"isolation.credentials.{key} must be a list")
    control = observation.get("positive_control")
    if not isinstance(control, dict):
        raise ReplayError("observation_invalid", "positive_control missing")
    for part in ("observer", "isolation", "child"):
        if not isinstance(control.get(part), dict):
            raise ReplayError("observation_invalid", f"positive_control.{part} missing")
    _strict_int(observation.get("provider_call_count"), "provider_call_count")
    _strict_int(observation.get("apply_call_count"), "apply_call_count")
    _strict_int(observation.get("candidate_write_count"), "candidate_write_count")
    _strict_int(observation.get("verifier_call_count"), "verifier_call_count")
    for key in ("outcome_unchanged", "evidence_unchanged"):
        if not isinstance(observation.get(key), bool):
            raise ReplayError("observation_invalid", f"{key} must be boolean")
    _strict_int(observation.get("network_events"), "network_events")
    child = observation.get("child_processes")
    if not isinstance(child, dict):
        raise ReplayError("observation_invalid", "child_processes missing")
    _strict_int(child.get("count"), "child_processes.count")
    _strict_int(child.get("popen_events"), "child_processes.popen_events")
    trace = observation.get("syscall_trace")
    if not isinstance(trace, dict):
        raise ReplayError("observation_invalid", "syscall_trace missing")
    count = trace.get("network_syscall_count")
    if count is not None:
        _strict_int(count, "syscall_trace.network_syscall_count")
    evidence = observation.get("evidence")
    if not isinstance(evidence, dict) or not isinstance(evidence.get("files"), list):
        raise ReplayError("observation_invalid", "evidence.files missing")
    for entry in evidence["files"]:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not _is_hex64(entry.get("sha256"))
        ):
            raise ReplayError("observation_invalid", "evidence file entry invalid")
    if json_sha256(evidence["files"]) != evidence.get("evidence_sha256"):
        raise ReplayError("observation_invalid", "evidence_sha256 does not match evidence.files")
    for key in ("run_log_sha256", "observer_evidence_sha256"):
        if not _is_hex64(evidence.get(key)):
            raise ReplayError("observation_invalid", f"evidence.{key} invalid")
    return observation


def _observed(record: dict[str, Any], key: str) -> Any:
    observed = record.get("observed")
    return observed.get(key) if isinstance(observed, dict) else None


def _component_status(record: dict[str, Any], name: str) -> Any:
    components = record.get("components")
    if not isinstance(components, dict):
        return None
    component = components.get(name)
    return component.get("status") if isinstance(component, dict) else None


def _record_comparison(record_a: dict[str, Any], record_b: dict[str, Any]) -> dict[str, bool]:
    core_a = {
        key: value for key, value in record_a.items() if key not in ("run_index", "record_sha256")
    }
    core_b = {
        key: value for key, value in record_b.items() if key not in ("run_index", "record_sha256")
    }
    comparison = {
        "input_equal": record_a.get("input") == record_b.get("input"),
        "status_equal": record_a.get("status") == record_b.get("status"),
        "matched": record_a.get("status") == record_b.get("status") == STATUS_MATCHED,
        "candidate_sha_equal": _observed(record_a, "candidate_sha256")
        == _observed(record_b, "candidate_sha256"),
        "edit_manifest_sha_equal": _observed(record_a, "edit_manifest_sha256")
        == _observed(record_b, "edit_manifest_sha256"),
        "strategy_artifact_sha_equal": _observed(record_a, "strategy_artifact_sha256")
        == _observed(record_b, "strategy_artifact_sha256"),
        "result_sha_equal": _observed(record_a, "result_sha256")
        == _observed(record_b, "result_sha256"),
        "historical_outcome_sha_equal": _observed(record_a, "historical_outcome_sha256")
        == _observed(record_b, "historical_outcome_sha256"),
        "historical_evidence_sha_equal": _observed(record_a, "historical_evidence_sha256")
        == _observed(record_b, "historical_evidence_sha256"),
        "hard_assertions_equal": record_a.get("hard_assertions")
        == record_b.get("hard_assertions"),
        "records_equal": core_a == core_b,
    }
    comparison["all_equal"] = all(
        value for key, value in comparison.items() if key not in ("matched",)
    )
    return comparison


def _record_assertions_ok(record: dict[str, Any]) -> bool:
    assertions = record.get("hard_assertions")
    if not isinstance(assertions, dict):
        return False
    for key in HARD_ASSERTION_FIELDS:
        if assertions.get(key) != HARD_ASSERTION_DEFAULTS[key]:
            return False
    return True


def _manifest_status(
    records: list[dict[str, Any]],
    observation: dict[str, Any],
    comparison: dict[str, bool],
) -> tuple[str, list[str]]:
    failures: list[str] = []
    if not observation["working_tree_clean"]:
        failures.append("dirty_worktree")
    isolation = observation["isolation"]
    control = observation["positive_control"]
    if not isolation.get("available") or isolation.get("backend") not in ALLOWED_ISOLATION_BACKENDS:
        failures.append("isolation_unavailable")
    if control["observer"].get("status") != "observed":
        failures.append("observer_invalid")
    if control["isolation"].get("status") != "blocked":
        failures.append("isolation_invalid")
    if control["child"].get("status") != "blocked":
        failures.append("child_control_failed")
    if observation["provider_call_count"] != 0:
        failures.append("provider_calls_detected")
    if observation["apply_call_count"] != 0:
        failures.append("apply_calls_detected")
    if observation["candidate_write_count"] != 0:
        failures.append("candidate_writes_detected")
    if observation["verifier_call_count"] != 0:
        failures.append("verifier_calls_detected")
    if observation["outcome_unchanged"] is not True:
        failures.append("outcome_mutated")
    if observation["evidence_unchanged"] is not True:
        failures.append("evidence_mutated")
    if observation["network_events"] != 0:
        failures.append("network_attempt_detected")
    trace_count = observation["syscall_trace"].get("network_syscall_count")
    if trace_count not in (None, 0):
        failures.append("network_syscall_detected")
    if isolation["credentials"].get("forbidden_present"):
        failures.append("credentials_present")
    if not comparison.get("all_equal", False):
        failures.append("replay_mismatch")
    if not all(_record_assertions_ok(record) for record in records):
        failures.append("hard_assertion_violation")
    statuses = [record.get("status") for record in records]
    if all(status == STATUS_MATCHED for status in statuses):
        pass
    elif comparison.get("status_equal", False) and statuses[0] in (
        STATUS_UNSUPPORTED,
        STATUS_HASH_MISMATCH,
        STATUS_INVALID,
        STATUS_NOT_RUN,
    ):
        failures.append(statuses[0])
    else:
        failures.append("replay_mismatch")
    for status in MANIFEST_STATUS_ORDER:
        if status in failures:
            return status, failures
    return "consistent", []


def _load_record_file(
    path: str | Path, fixture: FrozenFixture, expected_index: int
) -> dict[str, Any]:
    target = Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise ReplayError(STATUS_INVALID, "record unreadable") from exc
    record = _input_json(raw, str(path))
    if not isinstance(record, dict):
        raise ReplayError(STATUS_INVALID, "record must be a JSON object")
    record_schema = record.get("schema")
    if record_schema != SCHEMA_RECORD:
        if isinstance(record_schema, str) and record_schema.startswith("HermeticReplayRecord"):
            raise ReplayError(STATUS_UNSUPPORTED, "record schema is not HermeticReplayRecordV2")
        raise ReplayError(STATUS_INVALID, "record schema invalid")
    if record.get("run_index") != expected_index:
        raise ReplayError(STATUS_INVALID, "record run_index must be 1 and 2")
    if record.get("fixture_id") != fixture.fixture_id:
        raise ReplayError(STATUS_INVALID, "record fixture_id mismatch")
    if record.get("status") not in RECORD_STATUSES:
        raise ReplayError(STATUS_INVALID, "record status invalid")
    if not isinstance(record.get("hard_assertions"), dict):
        raise ReplayError(STATUS_INVALID, "record hard_assertions missing")
    if record.get("input") != _input_view(fixture):
        raise ReplayError(STATUS_INVALID, "record input does not match frozen fixture")
    if record.get("expected") != fixture.expected:
        raise ReplayError(STATUS_HASH_MISMATCH, "record expected does not match frozen fixture")
    record["record_sha256"] = _sha256_bytes(raw)
    return record


def build_manifest(
    fixture_dir: str | Path,
    record_a_path: str | Path,
    record_b_path: str | Path,
    observation_path: str | Path,
) -> dict[str, Any]:
    fixture = _load_fixture(fixture_dir)
    records = [
        _load_record_file(record_a_path, fixture, 1),
        _load_record_file(record_b_path, fixture, 2),
    ]
    try:
        observation_raw = Path(observation_path).read_bytes()
    except OSError as exc:
        raise ReplayError("observation_invalid", "observation unreadable") from exc
    observation = _validate_observation(_input_json(observation_raw, "observation"))
    comparison = _record_comparison(records[0], records[1])
    status, failures = _manifest_status(records, observation, comparison)
    record_a, record_b = records
    observed_a = record_a.get("observed") if isinstance(record_a.get("observed"), dict) else {}
    outcome_status = _component_status(record_a, "historical_outcome")
    evidence_status = _component_status(record_a, "historical_evidence")
    result_status = _component_status(record_a, "historical_result")
    outcome_matched = outcome_status == STATUS_MATCHED
    result_matched = result_status == STATUS_MATCHED
    if outcome_matched:
        scope = "historical_outcome_checked"
    elif result_matched:
        scope = "historical_result_only"
    else:
        scope = "not_matched"
    if outcome_matched:
        outcome_consistency = "matched"
    else:
        outcome_consistency = outcome_status if isinstance(outcome_status, str) else "not_run"
    if evidence_status in (STATUS_MATCHED, STATUS_NOT_APPLICABLE):
        evidence_consistency = evidence_status
    else:
        evidence_consistency = evidence_status if isinstance(evidence_status, str) else "not_run"
    input_view = _input_view(fixture)
    historical_outcome_sha = (
        observed_a.get("historical_outcome_sha256") if outcome_matched else None
    )
    historical_evidence_sha = (
        observed_a.get("historical_evidence_sha256") if evidence_status == STATUS_MATCHED else None
    )
    run_id_basis = {
        "fixture_id": fixture.fixture_id,
        "input": input_view,
        "result_sha256": observed_a.get("result_sha256"),
        "historical_outcome_sha256": historical_outcome_sha,
        "historical_evidence_sha256": historical_evidence_sha,
        "isolation": observation["isolation"]["backend"],
        "tested_code_sha": observation["tested_code_sha"],
    }
    manifest_hard_assertions = {
        "provider_calls": observation["provider_call_count"],
        "apply_calls": observation["apply_call_count"],
        "candidate_writes": observation["candidate_write_count"],
        "verifier_calls": observation["verifier_call_count"],
        "outcome_unchanged": observation["outcome_unchanged"]
        and all(
            record.get("hard_assertions", {}).get("outcome_unchanged") is True
            for record in records
        ),
        "evidence_unchanged": observation["evidence_unchanged"]
        and all(
            record.get("hard_assertions", {}).get("evidence_unchanged") is True
            for record in records
        ),
        "record_assertions_ok": all(_record_assertions_ok(record) for record in records),
    }
    manifest: dict[str, Any] = {
        "schema": SCHEMA_MANIFEST,
        "run_id": "hrr-" + json_sha256(run_id_basis)[:16],
        "generated_by": {"tool": "pipeline.jobs.replay", "format_version": 2},
        "main_sha": observation["main_sha"],
        "tested_code_sha": observation["tested_code_sha"],
        "working_tree_clean": observation["working_tree_clean"],
        "input": input_view,
        "fixture_provenance": fixture.manifest.get("provenance", {}),
        "result_consistency": result_status if isinstance(result_status, str) else "not_run",
        "result_sha256": observed_a.get("result_sha256"),
        "historical_outcome_sha256": historical_outcome_sha,
        "historical_evidence_sha256": historical_evidence_sha,
        "historical_outcome_binding_fields": list(HISTORICAL_BINDING_FIELDS),
        "outcome_consistency": outcome_consistency,
        "evidence_consistency": evidence_consistency,
        "scope": scope,
        "isolation": observation["isolation"],
        "positive_control": observation["positive_control"],
        "provider_call_count": observation["provider_call_count"],
        "apply_call_count": observation["apply_call_count"],
        "candidate_write_count": observation["candidate_write_count"],
        "verifier_call_count": observation["verifier_call_count"],
        "outcome_unchanged": observation["outcome_unchanged"],
        "evidence_unchanged": observation["evidence_unchanged"],
        "network_events": observation["network_events"],
        "child_processes": observation["child_processes"],
        "syscall_trace": observation["syscall_trace"],
        "hard_assertions": manifest_hard_assertions,
        "runs": [
            {"run_index": index + 1, "record": record, "record_sha256": record["record_sha256"]}
            for index, record in enumerate(records)
        ],
        "comparison": comparison,
        "hashes": {
            "run_log_sha256": observation["evidence"]["run_log_sha256"],
            "observer_evidence_sha256": observation["evidence"]["observer_evidence_sha256"],
            "evidence_sha256": observation["evidence"]["evidence_sha256"],
            "observation_sha256": _sha256_bytes(observation_raw),
        },
        "evidence_files": observation["evidence"]["files"],
        "toolchain": {
            "fixture_snapshot": fixture.toolchain_snapshot,
            "runtime": record_a.get("toolchain"),
            "exact_match": fixture.toolchain_snapshot == record_a.get("toolchain"),
        },
        "replay_status": status,
        "failure_reasons": failures,
        "execution_right_gained": False,
        "new_verified_claim_created": False,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
        "verdict": None,
    }
    return manifest


def _write_new_json(path: str | Path, value: Any) -> None:
    target = Path(path)
    if os.path.lexists(target) or target.is_symlink():
        raise ReplayError("output_exists", f"refusing to overwrite {target.name}", exit_code=2)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _component_summary(component: dict[str, Any]) -> dict[str, Any]:
    summary = {
        "status": component["status"],
        "declared": component["declared"],
        "missing": component["missing"],
        "reasons": list(component["reasons"]),
        "checks": dict(component["checks"]),
    }
    if component.get("artifacts"):
        summary["artifacts"] = {
            name: {
                "status": entry["status"],
                "actual_sha256": entry["actual_sha256"],
                "expected_sha256": entry["expected_sha256"],
                "missing": entry["missing"],
            }
            for name, entry in component["artifacts"].items()
        }
    for key in ("sha256", "claim_status", "verification_label", "writer", "bundle_sha256"):
        if key in component:
            summary[key] = component[key]
    return summary


def _fixture_summary(fixture: FrozenFixture, evaluation: dict[str, Any]) -> dict[str, Any]:
    components = evaluation["components"]
    fixture_ok = not any(
        component["status"] in (STATUS_UNSUPPORTED, STATUS_HASH_MISMATCH, STATUS_INVALID)
        or component["missing"]
        for component in components.values()
    )
    observed = evaluation["observed"]
    return {
        "status": "ok" if fixture_ok else "failed",
        "fixture_integrity": "ok" if fixture_ok else "failed",
        "fixture_id": fixture.fixture_id,
        "input": _input_view(fixture),
        "toolchain_snapshot": fixture.toolchain_snapshot,
        "expected": fixture.expected,
        "historical_result": _component_summary(components["historical_result"]),
        "historical_outcome": _component_summary(components["historical_outcome"]),
        "historical_evidence": _component_summary(components["historical_evidence"]),
        "replay_status": evaluation["status"],
        "status_reasons": list(evaluation["reasons"]),
        "observed": observed,
        "verification_claim": observed.get("outcome_claim_status") or "not_run",
        "new_verified_claim_created": False,
        "execution_right_gained": False,
        "evidence_bundle_created": False,
        "release_envelope_created": False,
        "verdict": None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only hermetic replay core for frozen S1 StrategyArtifactV1 fixtures"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check-fixture")
    check.add_argument("--fixture", required=True)
    replay = sub.add_parser("replay")
    replay.add_argument("--fixture", required=True)
    replay.add_argument("--out", required=True)
    replay.add_argument("--run-index", type=int, default=1)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--fixture", required=True)
    manifest.add_argument("--record-a", required=True)
    manifest.add_argument("--record-b", required=True)
    manifest.add_argument("--observation", required=True)
    manifest.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check-fixture":
            fixture = _load_fixture(args.fixture)
            evaluation = _evaluate(fixture)
            summary = _fixture_summary(fixture, evaluation)
            print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
            return 0 if summary["fixture_integrity"] == "ok" else 1
        if args.command == "replay":
            record = _replay(args.fixture, args.out, run_index=args.run_index)
            print(
                json.dumps(
                    {
                        "status": record["status"],
                        "run_index": args.run_index,
                        "record_sha256": _record_sha(record),
                        "status_reasons": record["status_reasons"],
                        "hard_assertions": record["hard_assertions"],
                        "verification_claim": record["verification_claim"],
                        "new_verified_claim_created": False,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0 if record["status"] == STATUS_MATCHED else 1
        if args.command == "manifest":
            manifest_doc = build_manifest(
                args.fixture, args.record_a, args.record_b, args.observation
            )
            _write_new_json(args.out, manifest_doc)
            print(
                json.dumps(
                    {
                        "replay_status": manifest_doc["replay_status"],
                        "scope": manifest_doc["scope"],
                        "run_id": manifest_doc["run_id"],
                        "failure_reasons": manifest_doc["failure_reasons"],
                        "hard_assertions": manifest_doc["hard_assertions"],
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0 if manifest_doc["replay_status"] == "consistent" else 1
    except ReplayError as exc:
        print(
            json.dumps(
                {"error": exc.code, "detail": exc.detail, "status": "error"}, ensure_ascii=False
            )
        )
        return exc.exit_code
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(
            json.dumps({"error": "internal_error", "detail": type(exc).__name__, "status": "error"})
        )
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
