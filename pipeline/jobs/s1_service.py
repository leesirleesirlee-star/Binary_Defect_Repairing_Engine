"""WS2b-3 S1 job orchestration (Jobs owns ordering and durable bindings).

This module is an orchestrator only. It validates one admitted RepairJobV1,
constructs S1InputContextV1 from frozen content-addressed descriptors, performs
a second no-follow integrity pass over every input, then calls the fixed M5
engine and the two independent M3 verifiers. It never executes a candidate on
the host and exposes no caller-injectable backend or proof provider.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import tempfile
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.repair import s1_engine
from pipeline.verify import behaviour, contract_compliance
from schemas import ws2b0_semantics as wsem

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "schemas"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
COMPLIANCE_CHECKER = contract_compliance.CHECKER_ID


class S1ServiceInputError(ValueError):
    """The caller did not provide a legal admitted S1 job/context descriptor."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code
        self.detail = detail or code


class _IntegrityFailure(ValueError):
    """A frozen artifact could not be re-opened and matched to its declaration."""


@lru_cache(maxsize=8)
def _load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def _schema_errors(value: Any, name: str) -> list[str]:
    try:
        validator = jsonschema.Draft202012Validator(_load_schema(name))
        errors = sorted(validator.iter_errors(value), key=lambda item: list(item.path))
        return [
            f"{'.'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors
        ]
    except (OSError, ValueError, jsonschema.SchemaError) as exc:
        return [f"schema unavailable or invalid: {exc}"]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _is_sha(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _validate_content_ref(ref: Any, sha: Any, label: str) -> None:
    if not _is_sha(sha) or ref != ARTIFACT_PREFIX + sha:
        raise S1ServiceInputError(
            "invalid_context", f"{label}: artifact_ref must bind its lowercase SHA-256"
        )


def _windows_link_like(path: Path) -> bool:
    """True for symlinks/reparse points (Windows has no dir_fd support)."""
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _windows_safe_artifact_path(root: Path, sha: str, *, create: bool) -> Path:
    """Path-based no-reparse CAS lookup used only on Windows hosts.

    POSIX hosts use directory FDs/O_NOFOLLOW (``_open_store_dir`` and
    ``_read_artifact``). Windows has no equivalent API in Python, so this
    fallback validates every component with lstat and resolves each path
    under the canonical artifact root before use.
    """
    try:
        resolved_root = Path(root).resolve(strict=True)
    except OSError as exc:
        raise _IntegrityFailure(f"artifact root is unavailable: {exc}") from exc
    current = resolved_root
    for component in ("var", "artifacts", "sha256"):
        current = current / component
        if not current.exists() and not current.is_symlink():
            if not create:
                raise _IntegrityFailure("content-addressed directory is missing")
            try:
                current.mkdir(mode=0o755)
            except OSError as exc:
                raise _IntegrityFailure(f"content-addressed directory is unsafe: {exc}") from exc
        if _windows_link_like(current) or not current.is_dir():
            raise _IntegrityFailure("content-addressed directory is unsafe")
        try:
            current.resolve(strict=True).relative_to(resolved_root)
        except (OSError, ValueError) as exc:
            raise _IntegrityFailure("artifact path escapes artifact root") from exc
    artifact = current / sha
    if artifact.exists() or artifact.is_symlink():
        if _windows_link_like(artifact) or not artifact.is_file():
            raise _IntegrityFailure("artifact is not a regular file")
    return artifact


def _read_artifact_windows(
    root: Path,
    *,
    ref: Any,
    sha: Any,
    expected_size: Any,
    verify_sha: bool,
    label: str,
) -> tuple[bytes, int, str]:
    _validate_content_ref(ref, sha, label)
    artifact = _windows_safe_artifact_path(Path(root), str(sha), create=False)
    try:
        data = artifact.read_bytes()
        info = artifact.stat()
    except OSError as exc:
        raise _IntegrityFailure(f"{label}: artifact missing or unsafe: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise _IntegrityFailure(f"{label}: artifact is not a regular file")
    if expected_size is not None:
        if (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
            or info.st_size != expected_size
        ):
            raise _IntegrityFailure(f"{label}: size mismatch ({info.st_size} != {expected_size})")
    actual_sha = _sha256(data)
    if len(data) != info.st_size:
        raise _IntegrityFailure(f"{label}: file size changed while reading")
    if verify_sha and actual_sha != sha:
        raise _IntegrityFailure(f"{label}: SHA-256 mismatch")
    return data, len(data), actual_sha


def _store_named_artifact_windows(root: Path, name: str, data: bytes) -> tuple[str, Path]:
    """Windows fallback: write a temp file in the CAS dir, then exclusive rename."""
    artifact = _windows_safe_artifact_path(Path(root), name, create=True)
    temp = artifact.parent / f".tmp-{name}-{os.getpid()}-{os.urandom(8).hex()}"
    try:
        fd = os.open(
            temp,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except OSError as exc:
        raise _IntegrityFailure(f"cannot persist content-addressed artifact: {exc}") from exc
    try:
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view):
                written = os.write(fd, view[offset:])
                if written <= 0:
                    raise OSError("short write while storing content-addressed artifact")
                offset += written
            os.fsync(fd)
        except OSError as exc:
            raise _IntegrityFailure(f"cannot persist content-addressed artifact: {exc}") from exc
        finally:
            os.close(fd)
        try:
            os.chmod(temp, 0o444)
            if artifact.exists() or artifact.is_symlink():
                raise FileExistsError
            os.rename(temp, artifact)
        except FileExistsError:
            existing, _ = _read_named_artifact_windows(
                Path(root), name, label="existing content-addressed artifact"
            )
            if existing != data:
                raise _IntegrityFailure("existing CAS object does not match its digest") from None
            return name, artifact
        except OSError as exc:
            raise _IntegrityFailure(f"cannot persist content-addressed artifact: {exc}") from exc
        else:
            return name, artifact
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _read_named_artifact_windows(root: Path, name: str, *, label: str) -> tuple[bytes, int]:
    artifact = _windows_safe_artifact_path(Path(root), name, create=False)
    try:
        data = artifact.read_bytes()
        info = artifact.stat()
    except OSError as exc:
        raise _IntegrityFailure(f"{label}: artifact missing or unsafe: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise _IntegrityFailure(f"{label}: artifact is not a regular file")
    if len(data) != info.st_size:
        raise _IntegrityFailure(f"{label}: file size changed while reading")
    return data, len(data)


def _open_store_dir(root: Path, *, create: bool = False) -> int:
    """Open root/var/artifacts/sha256 using directory FDs and O_NOFOLLOW."""
    try:
        resolved_root = Path(root).resolve(strict=True)
        root_fd = os.open(
            resolved_root,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
    except OSError as exc:
        raise _IntegrityFailure(f"artifact root is unavailable: {exc}") from exc
    current_fd = root_fd
    try:
        for component in ("var", "artifacts", "sha256"):
            try:
                next_fd = os.open(
                    component,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=current_fd,
                )
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(component, mode=0o755, dir_fd=current_fd)
                next_fd = os.open(
                    component,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                    dir_fd=current_fd,
                )
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        os.close(root_fd)
        return current_fd
    except OSError as exc:
        if current_fd != root_fd:
            os.close(current_fd)
        os.close(root_fd)
        raise _IntegrityFailure(f"content-addressed directory is unsafe: {exc}") from exc


def _read_artifact(
    root: Path,
    *,
    ref: Any,
    sha: Any,
    expected_size: Any = None,
    verify_sha: bool = True,
    label: str,
) -> tuple[bytes, int, str]:
    """Read one CAS file through no-follow directory/file descriptors.

    verify_sha=False is used only by context bootstrap: a parseable, changed
    contract/strategy may supply enough metadata to construct a legal context;
    the mandatory second pass detects its digest mismatch before any consumer
    (engine/compliance/guest) is invoked.
    """
    if os.name == "nt":
        return _read_artifact_windows(
            root, ref=ref, sha=sha, expected_size=expected_size, verify_sha=verify_sha, label=label
        )
    _validate_content_ref(ref, sha, label)
    directory_fd = _open_store_dir(Path(root))
    file_fd = -1
    try:
        file_fd = os.open(
            str(sha),
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=directory_fd,
        )
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise _IntegrityFailure(f"{label}: artifact is not a regular file")
        if expected_size is not None:
            if (
                isinstance(expected_size, bool)
                or not isinstance(expected_size, int)
                or expected_size < 0
                or info.st_size != expected_size
            ):
                raise _IntegrityFailure(
                    f"{label}: size mismatch ({info.st_size} != {expected_size})"
                )
        chunks: list[bytes] = []
        while True:
            chunk = os.read(file_fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        actual_size = len(data)
        actual_sha = _sha256(data)
        if info.st_size != actual_size:
            raise _IntegrityFailure(f"{label}: file size changed while reading")
        if verify_sha and actual_sha != sha:
            raise _IntegrityFailure(f"{label}: SHA-256 mismatch")
        return data, actual_size, actual_sha
    except OSError as exc:
        raise _IntegrityFailure(f"{label}: artifact missing or unsafe: {exc}") from exc
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(directory_fd)


def _read_named_artifact(root: Path, name: str, *, label: str) -> tuple[bytes, int]:
    """Read one CAS object by name through no-follow directory/file descriptors."""
    if os.name == "nt":
        return _read_named_artifact_windows(root, name, label=label)
    directory_fd = _open_store_dir(Path(root))
    file_fd = -1
    try:
        file_fd = os.open(
            str(name),
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=directory_fd,
        )
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode):
            raise _IntegrityFailure(f"{label}: artifact is not a regular file")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(file_fd, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
        if info.st_size != len(data):
            raise _IntegrityFailure(f"{label}: file size changed while reading")
        return data, len(data)
    except OSError as exc:
        raise _IntegrityFailure(f"{label}: artifact missing or unsafe: {exc}") from exc
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(directory_fd)


def _store_named_artifact(root: Path, name: str, data: bytes) -> tuple[str, Path]:
    """Atomically publish bytes under an existing CAS object name.

    POSIX: write a private temp in the CAS directory fd, fsync/chmod, then link to the
    final name. Windows: private temp + exclusive rename. A failed or partial write
    never leaves a final CAS object or temp file behind. Existing final content must
    equal the expected bytes.
    """
    if os.name == "nt":
        return _store_named_artifact_windows(Path(root), name, data)
    directory_fd = _open_store_dir(Path(root), create=True)
    temp_name = f".tmp-{name}-{os.getpid()}-{os.urandom(8).hex()}"
    temp_created = False
    try:
        try:
            temp_fd = os.open(
                temp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=directory_fd,
            )
            temp_created = True
            try:
                view = memoryview(data)
                offset = 0
                while offset < len(view):
                    written = os.write(temp_fd, view[offset:])
                    if written <= 0:
                        raise OSError("short write while storing content-addressed artifact")
                    offset += written
                os.fsync(temp_fd)
                os.fchmod(temp_fd, 0o444)
            finally:
                os.close(temp_fd)
            try:
                os.link(
                    temp_name,
                    name,
                    src_dir_fd=directory_fd,
                    dst_dir_fd=directory_fd,
                )
            except FileExistsError:
                existing, _ = _read_named_artifact(
                    root, name, label="existing content-addressed artifact"
                )
                if existing != data:
                    raise _IntegrityFailure(
                        "existing CAS object does not match its digest"
                    ) from None
        except _IntegrityFailure:
            raise
        except OSError as exc:
            raise _IntegrityFailure(f"cannot persist content-addressed artifact: {exc}") from exc
        finally:
            if temp_created:
                try:
                    os.unlink(temp_name, dir_fd=directory_fd)
                except FileNotFoundError:
                    pass
        path = Path(root).resolve(strict=True) / ARTIFACT_PREFIX / name
        return name, path
    finally:
        os.close(directory_fd)


def _store_artifact(root: Path, data: bytes) -> tuple[str, Path]:
    """Persist immutable bytes under the SHA-256 content-addressed namespace."""
    sha = _sha256(data)
    return _store_named_artifact(Path(root), sha, data)


def _read_output_file(path: Path, label: str) -> bytes:
    """Read an engine/checker output without following a final-component symlink."""
    fd = -1
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0),
        )
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _IntegrityFailure(f"{label}: output is not a regular file")
        chunks: list[bytes] = []
        while True:
            part = os.read(fd, 1024 * 1024)
            if not part:
                break
            chunks.append(part)
        data = b"".join(chunks)
        if len(data) != info.st_size:
            raise _IntegrityFailure(f"{label}: output changed while reading")
        return data
    except OSError as exc:
        raise _IntegrityFailure(f"{label}: output missing or unsafe: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _validated_job(job: Any) -> dict[str, Any]:
    errors = _schema_errors(job, "RepairJobV1.schema.json")
    if errors:
        raise S1ServiceInputError("invalid_job", "; ".join(errors[:3]))
    if job.get("intake_mode") != "general_upload":
        raise S1ServiceInputError(
            "unsupported_intake_mode", "S1 requires a general_upload RepairJobV1"
        )
    if (job.get("admission") or {}).get("status") != "accepted":
        raise S1ServiceInputError(
            "job_not_accepted", "S1 service only accepts admission.status=accepted"
        )
    contract = job.get("contract")
    if not isinstance(contract, dict) or contract.get("schema") != "RepairContractV1":
        raise S1ServiceInputError(
            "full_contract_required",
            "ContractBindingV1 remains static admission only; S1 requires RepairContractV1",
        )
    if not job.get("cases", {}).get("valid_case_ids"):
        raise S1ServiceInputError("no_valid_cases", "S1 requires at least one valid case")
    return job


def _strategy_descriptor(value: Any) -> dict[str, Any]:
    """Require a frozen descriptor, not a caller-supplied proof/provider/payload."""
    if not isinstance(value, dict):
        raise S1ServiceInputError("strategy_descriptor_invalid")
    required = {"artifact_ref", "size", "sha256", "schema"}
    if set(value) != required:
        raise S1ServiceInputError(
            "strategy_descriptor_invalid",
            "strategy_artifact must contain exactly artifact_ref,size,sha256,schema",
        )
    if value.get("schema") != "StrategyArtifactV1":
        raise S1ServiceInputError("strategy_descriptor_invalid", "wrong strategy schema")
    if (
        isinstance(value.get("size"), bool)
        or not isinstance(value.get("size"), int)
        or value["size"] < 1
    ):
        raise S1ServiceInputError("strategy_descriptor_invalid", "strategy size is invalid")
    _validate_content_ref(value.get("artifact_ref"), value.get("sha256"), "strategy")
    return dict(value)


def _parse_json_object(data: bytes, label: str) -> dict[str, Any]:
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise S1ServiceInputError("bootstrap_invalid", f"{label}: invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise S1ServiceInputError("bootstrap_invalid", f"{label}: expected JSON object")
    return parsed


def _enforce_policy_lifecycle_gate(
    job: dict[str, Any],
    *,
    root: Path,
    trust_context: Any = None,
    now: str | None = None,
) -> None:
    """Fail-closed policy lifecycle gate (old jobs without policy fields are unchanged).

    Production execution entries do not accept caller trust_context/now; the gate
    therefore fails closed for policy-managed jobs until a Jobs-owned trusted policy
    provider is wired (P0-10). test/pre-production code may call the orchestration
    helpers directly with a test trust context.
    """
    from pipeline.jobs import contract_lifecycle

    errors = contract_lifecycle.validate_policy_execution_gate(
        job, root=root, trust_context=trust_context, now=now
    )
    if errors:
        code = (
            "policy_trust_context_required"
            if errors == ["policy_trust_context_required"]
            else "policy_lifecycle_invalid"
        )
        raise S1ServiceInputError(code, "; ".join(errors[:4]))


def prepare_context(
    job: dict[str, Any],
    strategy_artifact: dict[str, Any],
    *,
    root: str | Path,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Build and validate one S1InputContextV1 from frozen Job/CAS descriptors.

    strategy_artifact is a descriptor (artifact_ref,size,sha256,schema), not
    inline strategy JSON. Contract ID/defect class and actual contract/stdin
    sizes are safely bootstrapped from CAS; all declared hashes are rechecked
    in execute_s1_job before any downstream component is called.
    """
    job = _validated_job(job)
    _enforce_policy_lifecycle_gate(job, root=Path(root))
    strategy = _strategy_descriptor(strategy_artifact)
    contract_summary = job["contract"]
    _validate_content_ref(
        contract_summary.get("artifact_ref"), contract_summary.get("sha256"), "contract"
    )
    _validate_content_ref(job["binary"].get("artifact_ref"), job["binary"].get("sha256"), "binary")

    try:
        contract_bytes, contract_size, _ = _read_artifact(
            Path(root),
            ref=contract_summary["artifact_ref"],
            sha=contract_summary["sha256"],
            verify_sha=False,
            label="contract bootstrap",
        )
        contract_doc = _parse_json_object(contract_bytes, "RepairContractV1")
        contract_errors = _schema_errors(contract_doc, "RepairContractV1.schema.json")
        if contract_errors:
            raise S1ServiceInputError(
                "bootstrap_invalid", "contract schema: " + "; ".join(contract_errors[:3])
            )
        semantic_errors = wsem.validate_repair_contract_semantics(contract_doc)
        if semantic_errors:
            raise S1ServiceInputError(
                "bootstrap_invalid", "contract semantics: " + "; ".join(semantic_errors[:3])
            )
        if contract_doc.get("schema_version") != "RepairContractV1":
            raise S1ServiceInputError("bootstrap_invalid", "contract is not RepairContractV1")

        if strategy_bytes is not None:
            if not isinstance(strategy_bytes, (bytes, bytearray)):
                raise S1ServiceInputError("bootstrap_invalid", "strategy bytes must be bytes")
            strategy_content = bytes(strategy_bytes)
            if len(strategy_content) != strategy["size"]:
                raise S1ServiceInputError(
                    "bootstrap_invalid", "strategy bytes size does not match descriptor"
                )
            if _sha256(strategy_content) != strategy["sha256"]:
                raise S1ServiceInputError(
                    "bootstrap_invalid", "strategy bytes sha256 does not match descriptor"
                )
        else:
            strategy_content, _, _ = _read_artifact(
                Path(root),
                ref=strategy["artifact_ref"],
                sha=strategy["sha256"],
                verify_sha=False,
                label="strategy bootstrap",
            )
        strategy_doc = _parse_json_object(strategy_content, "StrategyArtifactV1")
        strategy_errors = _schema_errors(strategy_doc, "StrategyArtifactV1.schema.json")
        if strategy_errors:
            raise S1ServiceInputError(
                "bootstrap_invalid", "strategy schema: " + "; ".join(strategy_errors[:3])
            )
        if strategy["size"] < 1:
            raise S1ServiceInputError("strategy_descriptor_invalid")

        case_records: list[dict[str, Any]] = []
        valid_job_records = [
            record
            for record in job["cases"]["records"]
            if record.get("validation_status") == "valid"
        ]
        valid_job_records.sort(key=lambda record: record["case_id"])
        declared_ids = sorted(job["cases"]["valid_case_ids"])
        if [record["case_id"] for record in valid_job_records] != declared_ids:
            raise S1ServiceInputError(
                "invalid_job", "valid_case_ids do not match valid case records"
            )
        for record in valid_job_records:
            raw = record["raw_artifact"]
            _validate_content_ref(raw.get("artifact_ref"), raw.get("sha256"), "case raw")
            inp = record["input"]
            stdin_ref = inp.get("stdin_artifact_ref")
            stdin_sha = inp.get("stdin_sha256")
            stdin_size = None
            if stdin_ref is not None:
                _validate_content_ref(stdin_ref, stdin_sha, f"case {record['case_id']} stdin")
                _, stdin_size, _ = _read_artifact(
                    Path(root),
                    ref=stdin_ref,
                    sha=stdin_sha,
                    verify_sha=False,
                    label=f"case {record['case_id']} stdin bootstrap",
                )
            elif stdin_sha is not None:
                raise S1ServiceInputError(
                    "invalid_job", f"case {record['case_id']}: stdin hash without ref"
                )
            case_records.append(
                {
                    "case_id": record["case_id"],
                    "kind": record["kind"],
                    "validation_status": "valid",
                    "input": {
                        "argv": list(inp["argv"]),
                        "stdin_artifact_ref": stdin_ref,
                        "stdin_sha256": stdin_sha,
                        "stdin_size": stdin_size,
                        "env": dict(inp["env"]),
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
                "valid_case_ids": declared_ids,
                "records": case_records,
            },
            "contract": {
                "artifact_ref": contract_summary["artifact_ref"],
                "size": contract_size,
                "sha256": contract_summary["sha256"],
                "schema": "RepairContractV1",
                "contract_id": contract_doc["contract_id"],
                "defect_class": contract_doc["defect_class"],
                # Use the admitted Job declarations here; actual contract
                # binding equality is checked in the mandatory second pass.
                "binary_sha256": contract_summary["binary_sha256"],
                "case_set_sha256": contract_summary["case_set_sha256"],
            },
            "strategy": strategy,
            "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
            "provenance": {
                "job_request_fingerprint": job["provenance"]["request_fingerprint"],
                "binary_sha256": job["binary"]["sha256"],
                "case_set_sha256": job["cases"]["case_set_sha256"],
                "contract_sha256": contract_summary["sha256"],
                "strategy_sha256": strategy["sha256"],
            },
        }
        context_errors = _schema_errors(context, "S1InputContextV1.schema.json")
        semantic_errors = wsem.validate_input_context_semantics(context)
        if context_errors or semantic_errors:
            details = context_errors[:3] + semantic_errors[:3]
            raise S1ServiceInputError("context_invalid", "; ".join(details))
        return context
    except _IntegrityFailure as exc:
        raise S1ServiceInputError("bootstrap_artifact_unavailable", str(exc)) from exc


def _verify_inputs(
    job: dict[str, Any],
    context: dict[str, Any],
    root: Path,
    strategy_bytes: bytes | None = None,
) -> None:
    """Second pass: re-open every referenced artifact and compare exact metadata."""
    if _schema_errors(context, "S1InputContextV1.schema.json"):
        raise _IntegrityFailure("context schema invalid on second pass")
    semantic = wsem.validate_input_context_semantics(context)
    if semantic:
        raise _IntegrityFailure("context semantics invalid: " + "; ".join(semantic[:3]))

    binary = context["binary"]
    _read_artifact(
        root,
        ref=binary["artifact_ref"],
        sha=binary["sha256"],
        expected_size=binary["size"],
        label="binary",
    )
    contract = context["contract"]
    contract_bytes, contract_size, contract_sha = _read_artifact(
        root,
        ref=contract["artifact_ref"],
        sha=contract["sha256"],
        expected_size=contract["size"],
        label="contract",
    )
    contract_doc = _parse_json_object(contract_bytes, "RepairContractV1")
    errors = _schema_errors(contract_doc, "RepairContractV1.schema.json")
    semantic = wsem.validate_repair_contract_semantics(contract_doc)
    if errors or semantic:
        raise _IntegrityFailure("contract schema/semantics invalid on second pass")
    if (
        contract_sha != contract["sha256"]
        or contract_size != contract["size"]
        or contract_doc.get("schema_version") != "RepairContractV1"
        or contract_doc.get("contract_id") != contract["contract_id"]
        or contract_doc.get("defect_class") != contract["defect_class"]
        or contract_doc.get("binary_sha256") != contract["binary_sha256"]
        or contract_doc.get("case_set_sha256") != contract["case_set_sha256"]
        or contract_doc.get("binary_sha256") != binary["sha256"]
        or contract_doc.get("case_set_sha256") != context["cases"]["case_set_sha256"]
        or job["contract"]["binary_sha256"] != binary["sha256"]
        or job["contract"]["case_set_sha256"] != context["cases"]["case_set_sha256"]
        or job["contract"]["sha256"] != contract_sha
    ):
        raise _IntegrityFailure("loaded RepairContractV1 does not match the admitted Job/context")

    strategy = context["strategy"]
    if not isinstance(strategy, dict):
        raise _IntegrityFailure("strategy descriptor is missing")
    if strategy_bytes is not None:
        if not isinstance(strategy_bytes, (bytes, bytearray)):
            raise _IntegrityFailure("strategy bytes are not immutable bytes")
        strategy_bytes = bytes(strategy_bytes)
        strategy_size = len(strategy_bytes)
        strategy_sha = _sha256(strategy_bytes)
    else:
        strategy_bytes, strategy_size, strategy_sha = _read_artifact(
            root,
            ref=strategy["artifact_ref"],
            sha=strategy["sha256"],
            expected_size=strategy["size"],
            label="strategy",
        )
    strategy_doc = _parse_json_object(strategy_bytes, "StrategyArtifactV1")
    if (
        _schema_errors(strategy_doc, "StrategyArtifactV1.schema.json")
        or strategy_size != strategy["size"]
        or strategy_sha != strategy["sha256"]
        or strategy["schema"] != "StrategyArtifactV1"
    ):
        raise _IntegrityFailure("StrategyArtifactV1 failed second-pass integrity/schema")

    for record in context["cases"]["records"]:
        raw = record["raw_artifact"]
        _read_artifact(
            root,
            ref=raw["artifact_ref"],
            sha=raw["sha256"],
            expected_size=raw["size"],
            label=f"case {record['case_id']} raw",
        )
        inp = record["input"]
        if inp["stdin_artifact_ref"] is not None:
            _read_artifact(
                root,
                ref=inp["stdin_artifact_ref"],
                sha=inp["stdin_sha256"],
                expected_size=inp["stdin_size"],
                label=f"case {record['case_id']} stdin",
            )
        elif inp["stdin_sha256"] is not None or inp["stdin_size"] is not None:
            raise _IntegrityFailure(
                f"case {record['case_id']}: stdin metadata without artifact_ref"
            )


def _base_result(context: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": "S1ExecutionResultV1",
        "job_id": context["job_id"],
        "intake_mode": context["intake_mode"],
        "input_context_sha256": wsem.context_sha(context),
        "bindings": {
            "binary_sha256": context["binary"]["sha256"],
            "case_set_sha256": context["cases"]["case_set_sha256"],
            "contract_sha256": context["contract"]["sha256"],
            "strategy_sha256": context["strategy"]["sha256"] if context["strategy"] else None,
            "candidate_sha256": None,
            "edit_manifest_sha256": None,
            "compliance_record_sha256": None,
            "behaviour_proof_sha256": None,
        },
        "execution": {"backend": "github-linux", "status": "failed"},
        "proofs": {
            "behaviour": {"status": "not_run"},
            "compliance": {"status": "not_run", "checker": COMPLIANCE_CHECKER},
        },
        "claim_status": "unverified",
        "verdict_reason_codes": [],
    }


def _validate_result(result: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    errors = _schema_errors(result, "S1ExecutionResultV1.schema.json")
    errors.extend(wsem.validate_execution_result_semantics(result, context))
    if errors:
        detail = "; ".join(errors[:5])
        raise RuntimeError("internal S1ExecutionResultV1 invariant failure: " + detail)
    return result


def _input_integrity_result(context: dict[str, Any]) -> dict[str, Any]:
    result = _base_result(context)
    result["execution"] = {
        "backend": "github-linux",
        "status": "failed",
        "started_at": _now(),
        "finished_at": _now(),
    }
    result["verdict_reason_codes"] = ["input_integrity_failed"]
    return _validate_result(result, context)


def _engine_failure_result(context: dict[str, Any], reason: str) -> dict[str, Any]:
    if reason not in {"strategy_failed", "candidate_generation_failed"}:
        raise ValueError("unsupported engine failure mapping")
    result = _base_result(context)
    result["execution"] = {
        "backend": "github-linux",
        "status": "failed",
        "started_at": _now(),
        "finished_at": _now(),
    }
    result["verdict_reason_codes"] = [reason]
    return _validate_result(result, context)


def _read_json_file(path: Path, label: str) -> tuple[bytes, dict[str, Any]]:
    data = _read_output_file(path, label)
    parsed = _parse_json_object(data, label)
    return data, parsed


def _proof_binding_matches(record: Any, context: dict[str, Any], candidate_sha: str) -> bool:
    if not isinstance(record, dict) or not isinstance(record.get("bindings"), dict):
        return False
    actual = record["bindings"]
    expected = {
        "context_sha256": wsem.context_sha(context),
        "binary_sha256": context["binary"]["sha256"],
        "contract_sha256": context["contract"]["sha256"],
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "strategy_sha256": context["strategy"]["sha256"],
        "candidate_sha256": candidate_sha,
    }
    return all(actual.get(key) == value for key, value in expected.items())


def _prepare_and_verify(
    job: dict[str, Any],
    strategy_artifact: dict[str, Any],
    *,
    root: str | Path,
    strategy_bytes: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Prepare the input context and verify inputs; return integrity result if failed."""
    job = _validated_job(job)
    root_path = Path(root)
    context = prepare_context(
        job,
        strategy_artifact,
        root=root_path,
        strategy_bytes=strategy_bytes,
    )
    try:
        _verify_inputs(job, context, root_path, strategy_bytes=strategy_bytes)
    except (_IntegrityFailure, S1ServiceInputError, OSError, ValueError):
        return context, _input_integrity_result(context)
    return context, None


def _execute_prepared(
    job: dict[str, Any],
    context: dict[str, Any],
    root_path: Path,
    *,
    out_dir: str | Path | None = None,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Run one already-prepared, authorized S1 execution (executor core)."""
    owns_workdir = out_dir is None
    if owns_workdir:
        work_root = root_path / "var" / "s1-work"
        work_root.mkdir(parents=True, exist_ok=True)
        work_path = Path(tempfile.mkdtemp(prefix=f"{job['job_id']}-", dir=work_root))
    else:
        work_path = Path(out_dir)
        work_path.mkdir(parents=True, exist_ok=True)

    try:
        try:
            if strategy_bytes is not None:
                if not isinstance(strategy_bytes, (bytes, bytearray)):
                    raise _IntegrityFailure("strategy bytes are not immutable bytes")
                strategy_bytes = bytes(strategy_bytes)
                if (
                    len(strategy_bytes) != context["strategy"]["size"]
                    or _sha256(strategy_bytes) != context["strategy"]["sha256"]
                ):
                    raise _IntegrityFailure("strategy bytes disagree with approved CAS sha/size")
            else:
                strategy_bytes, _, _ = _read_artifact(
                    root_path,
                    ref=context["strategy"]["artifact_ref"],
                    sha=context["strategy"]["sha256"],
                    expected_size=context["strategy"]["size"],
                    label="strategy before engine",
                )
            strategy_doc = _parse_json_object(strategy_bytes, "StrategyArtifactV1")
            engine_result = s1_engine.apply_strategy(
                context,
                strategy_doc,
                work_path / "engine",
                artifact_root=root_path,
                strategy_bytes=strategy_bytes,
            )
        except Exception:
            return _engine_failure_result(context, "strategy_failed")

        candidate_file = work_path / "engine" / "candidate.elf"
        manifest_file = work_path / "engine" / "strategy-manifest.json"
        try:
            if not isinstance(engine_result, dict) or engine_result.get("status") != "applied":
                raise _IntegrityFailure("engine did not return status=applied")
            candidate_bytes = _read_output_file(candidate_file, "engine candidate")
            manifest_bytes, manifest = _read_json_file(manifest_file, "engine manifest")
            candidate_sha = _sha256(candidate_bytes)
            manifest_sha = _sha256(manifest_bytes)
            if (
                engine_result.get("candidate_sha256") != candidate_sha
                or manifest.get("candidate_sha256") != candidate_sha
                or manifest.get("context_sha256") != wsem.context_sha(context)
                or manifest.get("job_id") != context["job_id"]
                or manifest.get("binary_sha256") != context["binary"]["sha256"]
                or manifest.get("contract_sha256") != context["contract"]["sha256"]
                or manifest.get("strategy_sha256") != context["strategy"]["sha256"]
                or manifest.get("case_set_sha256") != context["cases"]["case_set_sha256"]
            ):
                raise _IntegrityFailure("engine candidate/manifest bindings disagree")
            candidate_sha, candidate_cas_path = _store_artifact(root_path, candidate_bytes)
            manifest_sha, manifest_cas_path = _store_artifact(root_path, manifest_bytes)
        except Exception:
            return _engine_failure_result(context, "candidate_generation_failed")

        result = _base_result(context)
        result["execution"] = {
            "backend": "github-linux",
            "status": "completed",
            "started_at": _now(),
        }
        result["bindings"]["candidate_sha256"] = candidate_sha
        result["bindings"]["edit_manifest_sha256"] = manifest_sha
        result["verdict_reason_codes"] = ["candidate_generated"]

        # Each proof is independent. A compliance failure must not suppress the
        # behaviour checker, and a missing guest backend must not be upgraded.
        compliance_record: dict[str, Any] | None = None
        try:
            compliance_record = contract_compliance.check_candidate(
                context=context,
                candidate_path=candidate_cas_path,
                manifest_path=manifest_cas_path,
                artifact_root=root_path,
            )
        except Exception:
            compliance_record = None

        if isinstance(compliance_record, dict):
            try:
                record_bytes = (
                    json.dumps(compliance_record, indent=2, sort_keys=True, ensure_ascii=False)
                    + "\n"
                ).encode("utf-8")
                compliance_sha, _ = _store_artifact(root_path, record_bytes)
                result["bindings"]["compliance_record_sha256"] = compliance_sha
            except Exception:
                compliance_record = None
        compliance_status = "not_run"
        if (
            compliance_record is not None
            and compliance_record.get("schema_version") == "ContractComplianceRecordV1"
            and compliance_record.get("checker") == COMPLIANCE_CHECKER
            and compliance_record.get("status") in {"passed", "failed", "unsupported", "not_run"}
        ):
            compliance_status = compliance_record["status"]
            if compliance_status == "passed" and (
                compliance_record.get("compliant") is not True
                or not _proof_binding_matches(compliance_record, context, candidate_sha)
            ):
                compliance_status = "failed"
        result["proofs"]["compliance"] = {
            "status": compliance_status,
            "checker": (
                compliance_record.get("checker")
                if isinstance(compliance_record, dict)
                and isinstance(compliance_record.get("checker"), str)
                and compliance_record.get("checker")
                else COMPLIANCE_CHECKER
            ),
        }

        behaviour_proof: dict[str, Any] | None = None
        behaviour_out = work_path / "behaviour"
        try:
            behaviour_proof = behaviour.run_s1_behaviour_check(
                context=context,
                candidate_path=candidate_cas_path,
                candidate_sha256=candidate_sha,
                artifact_root=root_path,
                out_dir=behaviour_out,
            )
        except Exception:
            behaviour_proof = None

        behaviour_status = "not_run"
        proof_path = behaviour_out / "behaviour-proof.json"
        try:
            proof_bytes, persisted_proof = _read_json_file(proof_path, "behaviour proof")
            if not isinstance(behaviour_proof, dict) or persisted_proof != behaviour_proof:
                raise _IntegrityFailure("returned behaviour proof != persisted proof")
            proof_sha, _ = _store_artifact(root_path, proof_bytes)
            result["bindings"]["behaviour_proof_sha256"] = proof_sha
            if behaviour_proof.get("schema_version") == "BehaviourProofV1":
                status = behaviour_proof.get("status")
                if status in {"passed", "failed", "not_run"}:
                    behaviour_status = status
                    if status == "passed" and not _proof_binding_matches(
                        behaviour_proof, context, candidate_sha
                    ):
                        behaviour_status = "failed"
        except Exception:
            behaviour_status = "not_run"

        result["proofs"]["behaviour"] = {"status": behaviour_status}
        reasons = ["candidate_generated"]
        if compliance_status == "failed":
            reasons.append("compliance_failed")
        elif compliance_status == "unsupported":
            reasons.append("compliance_unsupported")
        elif compliance_status == "not_run":
            reasons.append("compliance_missing")
        if behaviour_status == "failed":
            reasons.append("behaviour_failed")
        elif behaviour_status == "not_run":
            reasons.append("behaviour_missing")

        result["execution"]["finished_at"] = _now()
        if compliance_status == "passed" and behaviour_status == "passed":
            required = (
                result["bindings"]["strategy_sha256"],
                result["bindings"]["candidate_sha256"],
                result["bindings"]["edit_manifest_sha256"],
                result["bindings"]["compliance_record_sha256"],
                result["bindings"]["behaviour_proof_sha256"],
            )
            if all(_is_sha(item) for item in required):
                result["claim_status"] = "verified"
                reasons.append("both_proofs_passed")
            else:
                result["claim_status"] = "unverified"
                if not _is_sha(result["bindings"]["compliance_record_sha256"]):
                    reasons.append("compliance_missing")
                if not _is_sha(result["bindings"]["behaviour_proof_sha256"]):
                    reasons.append("behaviour_missing")
        else:
            result["claim_status"] = "unverified"
        result["verdict_reason_codes"] = list(dict.fromkeys(reasons))
        return _validate_result(result, context)
    finally:
        if owns_workdir:
            shutil.rmtree(work_path, ignore_errors=True)


def _execute_s1_core(
    job: dict[str, Any],
    strategy_artifact: dict[str, Any],
    *,
    root: str | Path,
    out_dir: str | Path | None = None,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Test-only/private unguarded S1 core; never a production entry.

    Production callers must use execute_s1_job(), which enforces the Service
    Guard authorization, claim, intent, fencing and audit boundary. Tests may
    import this function explicitly to exercise S1 engine behavior.
    """
    root_path = Path(root)
    job = _validated_job(job)
    context, integrity_result = _prepare_and_verify(
        job,
        strategy_artifact,
        root=root_path,
        strategy_bytes=strategy_bytes,
    )
    if integrity_result is not None:
        return integrity_result
    return _execute_prepared(
        job,
        context,
        root_path,
        out_dir=out_dir,
        strategy_bytes=strategy_bytes,
    )


def execute_s1_job(
    job: dict[str, Any],
    strategy_artifact: dict[str, Any],
    *,
    root: str | Path,
    out_dir: str | Path | None = None,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Guarded production S1 service entry (D1-D7 Service Guard).

    No approval/boolean/TrustContext/purpose/claim/token/owner parameter is
    accepted from the caller. The Jobs-owned provider reads the canonical
    persisted Task approval; the SQLite store enforces unique claim, monotonic
    fencing, durable intent, terminal immutability and audit. Missing, revoked,
    expired, mismatched or unverifiable authorization fails closed before any
    Apply side effect. Post-intent uncertain outcomes are quarantined, never
    PASS and never automatically retried.
    """
    from pipeline.jobs.service_guard import execute_guarded_s1_job

    return execute_guarded_s1_job(
        job,
        strategy_artifact,
        root=root,
        out_dir=out_dir,
        strategy_bytes=strategy_bytes,
    )
