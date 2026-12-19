"""Read-only CLI inspection/validation for persisted OutcomeV2 and EvidenceBundle.

Reuses inspection rules from pipeline.jobs.outcome_integrity; never executes the
verifier, never writes artifacts, never generates a Verified claim and never
repairs historical evidence. Status values are explicit: valid, invalid,
incomplete, missing. "valid" means persisted structure and bindings are
consistent; it does NOT mean the verifier was re-run.
"""

from __future__ import annotations

import errno
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.jobs.outcome_integrity import inspect_verified_outcome_integrity
from schemas import outcome_semantics as osem

SCHEMA_VERSION = 1
_ROOT = Path(__file__).resolve().parents[2]
_SCHEMAS = _ROOT / "schemas"
_JOB_ID = re.compile(r"^tsk_[a-f0-9]{16}$")
_OUTCOME_FILE = "outcome-v2.json"
_BUNDLE_FILE = "verification-evidence-bundle.json"
_VALID_STATUSES = ("valid", "invalid", "incomplete", "missing")
_READ_ONLY_NOTE = (
    "Read-only inspection only: valid means the persisted object and its bindings "
    "passed structural/integrity checks; no verifier was re-executed, no Verified "
    "claim was generated, and nothing was written."
)


class OutcomeEvidenceCliError(ValueError):
    """Invalid CLI request shape (not an integrity finding)."""


def _artifact_dir(root: Path, job_id: str) -> Path:
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise OutcomeEvidenceCliError("invalid_job_id")
    try:
        root_path = root.resolve()
    except OSError as error:
        raise OutcomeEvidenceCliError("invalid_root") from error
    if not root_path.is_dir():
        raise OutcomeEvidenceCliError("invalid_root")
    artifacts_root = root_path / "var" / "artifacts"
    try:
        base = artifacts_root.resolve()
        base.relative_to(root_path)
    except (OSError, ValueError) as error:
        raise OutcomeEvidenceCliError("invalid_root") from error
    directory = (base / job_id).resolve()
    try:
        directory.relative_to(base)
    except ValueError as error:
        raise OutcomeEvidenceCliError("invalid_job_id") from error
    return directory


def _read_json_artifact(
    path: Path, *, allowed_dir: Path | None = None
) -> tuple[dict[str, Any] | None, str | None]:
    """Open without following the final symlink and verify the opened inode.

    O_NOFOLLOW plus fstat/inode comparison closes the resolve-then-open race:
    the opened descriptor must be a regular file, still match the path's
    non-symlink inode, and resolve inside allowed_dir when provided.
    """
    if allowed_dir is not None:
        try:
            if os.path.realpath(path.parent) != str(allowed_dir.resolve()):
                return None, "invalid"
        except OSError:
            return None, "io_error"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, "missing"
    except PermissionError:
        return None, "io_error"
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.EISDIR, errno.ENOTDIR}:
            return None, "invalid"
        return None, "io_error"
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None, "invalid"
        try:
            path_info = os.stat(path, follow_symlinks=False)
        except FileNotFoundError:
            return None, "invalid"
        except PermissionError:
            return None, "io_error"
        if (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino):
            return None, "invalid"
        if allowed_dir is not None:
            try:
                Path(os.path.realpath(path)).relative_to(allowed_dir.resolve())
            except (OSError, ValueError):
                return None, "invalid"
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            raw = handle.read()
    except PermissionError:
        return None, "io_error"
    except UnicodeDecodeError:
        return None, "invalid"
    except OSError:
        return None, "io_error"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        document = json.loads(raw)
    except json.JSONDecodeError:
        return None, "invalid"
    if not isinstance(document, dict):
        return None, "invalid"
    return document, None


def _load_schema(name: str) -> dict[str, Any] | None:
    try:
        return json.loads((_SCHEMAS / name).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _outcome_schema_errors(outcome: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    schema = _load_schema("RepairJobOutcomeV2.schema.json")
    if schema is None:
        errors.append("outcome_schema_unavailable")
    else:
        try:
            jsonschema.validate(outcome, schema)
        except jsonschema.ValidationError as error:
            errors.append("outcome_schema_invalid:" + str(error.message)[:160])
    try:
        errors.extend(
            "outcome_semantics:" + item for item in osem.validate_outcome_semantics(outcome)
        )
    except Exception:
        errors.append("outcome_semantics_unavailable")
    return errors


def _bundle_schema_errors(bundle: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    schema = _load_schema("RepairVerificationEvidenceBundleV1.schema.json")
    if schema is None:
        errors.append("evidence_bundle_schema_unavailable")
    else:
        try:
            jsonschema.validate(bundle, schema)
        except jsonschema.ValidationError as error:
            errors.append("evidence_bundle_schema_invalid:" + str(error.message)[:160])
    if bundle.get("immutable") is not True:
        errors.append("evidence_bundle_not_immutable")
    policy_version = bundle.get("policy_version")
    if not isinstance(policy_version, str) or not policy_version:
        errors.append("evidence_bundle_policy_version_invalid")
    return errors


def _base_result(kind: str, job_id: str, status: str) -> dict[str, Any]:
    if status not in _VALID_STATUSES:
        status = "invalid"
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": kind,
        "job_id": job_id,
        "status": status,
        "valid": status == "valid",
        "claim_status": None,
        "errors": [],
        "warnings": [],
        "integrity": None,
        "evidence_bundle_sha256": None,
        "verifier_executed": False,
        "outcome_mutated": False,
        "note": _READ_ONLY_NOTE,
    }


def inspect_outcome_document(
    root: str | Path,
    job_id: str,
    *,
    outcome: dict[str, Any] | None = None,
    evidence_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only inspect a persisted OutcomeV2 (with bundle when present)."""
    root_path = Path(root)
    directory = _artifact_dir(root_path, job_id)
    result = _base_result("outcome", job_id, "valid")
    load_error: str | None = None
    if outcome is None:
        outcome, load_error = _read_json_artifact(directory / _OUTCOME_FILE, allowed_dir=directory)
    if outcome is None:
        result["status"] = "missing" if load_error == "missing" else "invalid"
        result["valid"] = False
        result["errors"] = [
            "outcome_missing"
            if load_error == "missing"
            else ("outcome_io_error" if load_error == "io_error" else "outcome_invalid_json")
        ]
        return result
    if not isinstance(outcome, dict):
        raise OutcomeEvidenceCliError("invalid_request")
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    claim_status = claim.get("status")
    result["claim_status"] = claim_status
    outcome_errors = _outcome_schema_errors(outcome)
    job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
    if job.get("job_id") != job_id:
        outcome_errors.append("job_id_mismatch")
    if outcome_errors:
        result["status"] = "invalid"
        result["valid"] = False
        result["errors"] = outcome_errors[:20]
        return result

    bundle_doc = evidence_bundle
    bundle_error: str | None = None
    if bundle_doc is None and claim_status == "verified":
        bundle_doc, bundle_error = _read_json_artifact(
            directory / _BUNDLE_FILE, allowed_dir=directory
        )
        if bundle_error == "missing":
            result["status"] = "incomplete"
            result["valid"] = False
            result["errors"] = ["evidence_bundle_missing"]
            return result
        if bundle_error in {"invalid", "io_error"}:
            result["status"] = "invalid"
            result["valid"] = False
            result["errors"] = [
                "evidence_bundle_io_error"
                if bundle_error == "io_error"
                else "evidence_bundle_invalid_json"
            ]
            return result
    if claim_status == "verified":
        if bundle_doc is None:
            result["status"] = "incomplete"
            result["valid"] = False
            result["errors"] = ["evidence_bundle_missing"]
            return result
        integrity = inspect_verified_outcome_integrity(
            outcome, root=root_path, evidence_bundle=bundle_doc
        )
        result["integrity"] = integrity
        result["evidence_bundle_sha256"] = (
            integrity.get("evidence_bundle", {}).get("computed_sha256")
            if isinstance(integrity.get("evidence_bundle"), dict)
            else None
        )
        result["warnings"] = list(integrity.get("warnings") or [])
        issues = list(integrity.get("issues") or [])
        if integrity.get("ok") is True:
            result["status"] = "valid"
            result["valid"] = True
        elif set(issues) <= {"evidence_bundle_missing"}:
            result["status"] = "incomplete"
            result["valid"] = False
            result["errors"] = issues
        else:
            result["status"] = "invalid"
            result["valid"] = False
            result["errors"] = issues
        return result

    # Non-verified persisted OutcomeV2: structural/semantic validation only.
    if bundle_doc is not None:
        result["integrity"] = inspect_verified_outcome_integrity(
            outcome, root=root_path, evidence_bundle=bundle_doc
        )
        result["evidence_bundle_sha256"] = (
            result["integrity"].get("evidence_bundle", {}).get("computed_sha256")
            if isinstance(result["integrity"].get("evidence_bundle"), dict)
            else None
        )
    result["warnings"].append("claim_not_verified")
    result["status"] = "valid"
    result["valid"] = True
    return result


def inspect_evidence_document(
    root: str | Path,
    job_id: str,
    *,
    outcome: dict[str, Any] | None = None,
    evidence_bundle: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only inspect a persisted EvidenceBundle against its OutcomeV2."""
    root_path = Path(root)
    directory = _artifact_dir(root_path, job_id)
    result = _base_result("evidence", job_id, "valid")
    load_error: str | None = None
    if evidence_bundle is None:
        evidence_bundle, load_error = _read_json_artifact(
            directory / _BUNDLE_FILE, allowed_dir=directory
        )
    if evidence_bundle is None:
        result["status"] = "missing" if load_error == "missing" else "invalid"
        result["valid"] = False
        result["errors"] = [
            "evidence_bundle_missing"
            if load_error == "missing"
            else (
                "evidence_bundle_io_error"
                if load_error == "io_error"
                else "evidence_bundle_invalid_json"
            )
        ]
        return result
    if not isinstance(evidence_bundle, dict):
        raise OutcomeEvidenceCliError("invalid_request")
    bundle_errors = _bundle_schema_errors(evidence_bundle)
    try:
        computed = osem.verification_evidence_bundle_sha256(evidence_bundle)
    except Exception:
        computed = None
    result["evidence_bundle_sha256"] = computed
    if bundle_errors or computed is None:
        result["status"] = "invalid"
        result["valid"] = False
        result["errors"] = bundle_errors or ["evidence_bundle_invalid"]
        return result

    outcome_error: str | None = None
    if outcome is None:
        outcome, outcome_error = _read_json_artifact(
            directory / _OUTCOME_FILE, allowed_dir=directory
        )
    if outcome is None:
        status = "incomplete" if outcome_error == "missing" else "invalid"
        result["status"] = status
        result["valid"] = False
        result["errors"] = [
            "outcome_missing"
            if outcome_error == "missing"
            else ("outcome_io_error" if outcome_error == "io_error" else "outcome_invalid_json")
        ]
        return result
    if not isinstance(outcome, dict):
        raise OutcomeEvidenceCliError("invalid_request")
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    claim_status = claim.get("status")
    result["claim_status"] = claim_status
    outcome_errors = _outcome_schema_errors(outcome)
    job = outcome.get("job") if isinstance(outcome.get("job"), dict) else {}
    if job.get("job_id") != job_id:
        outcome_errors.append("job_id_mismatch")
    if evidence_bundle.get("job_id") != job_id:
        outcome_errors.append("evidence_bundle_job_mismatch")
    if outcome_errors:
        result["status"] = "invalid"
        result["valid"] = False
        result["errors"] = outcome_errors[:20]
        return result

    try:
        semantic_errors = osem.validate_verification_evidence_bundle_semantics(
            evidence_bundle, outcome=outcome
        )
    except Exception:
        semantic_errors = ["evidence_bundle_semantics_unavailable"]
    semantic_messages = ["evidence_bundle_semantics:" + item for item in semantic_errors][:20]

    if claim_status == "verified":
        integrity = inspect_verified_outcome_integrity(
            outcome, root=root_path, evidence_bundle=evidence_bundle
        )
        result["integrity"] = integrity
        result["warnings"] = list(integrity.get("warnings") or [])
        if integrity.get("ok") is True and not semantic_errors:
            result["status"] = "valid"
            result["valid"] = True
        else:
            result["status"] = "invalid"
            result["valid"] = False
            result["errors"] = list(
                dict.fromkeys(semantic_messages + list(integrity.get("issues") or []))
            )
        return result

    if semantic_errors:
        result["status"] = "invalid"
        result["valid"] = False
        result["errors"] = semantic_messages
        return result

    binding = (
        outcome.get("bindings", {}).get("verification_evidence_bundle_sha256")
        if isinstance(outcome.get("bindings"), dict)
        else None
    )
    if binding is not None and binding != computed:
        result["status"] = "invalid"
        result["valid"] = False
        result["errors"] = ["evidence_bundle_binding_mismatch"]
        return result
    result["warnings"].append("claim_not_verified")
    result["status"] = "valid"
    result["valid"] = True
    return result


def validation_summary(document: dict[str, Any]) -> dict[str, Any]:
    """Return the concise validate projection; valid never means re-verified."""
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": document.get("kind"),
        "job_id": document.get("job_id"),
        "status": document.get("status"),
        "valid": document.get("status") == "valid",
        "claim_status": document.get("claim_status"),
        "errors": list(document.get("errors") or []),
        "warnings": list(document.get("warnings") or []),
        "evidence_bundle_sha256": document.get("evidence_bundle_sha256"),
        "verifier_executed": False,
        "outcome_mutated": False,
        "note": _READ_ONLY_NOTE,
    }
