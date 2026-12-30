#!/usr/bin/env python3
"""Read-only reference-manifest validation and run replay audit (M2-07).

EvolutionRunManifestV1 is a strict reference/index manifest
(schemas/EvolutionRunManifestV1.schema.json, ADR-0022). It is never a second authority
and never embeds canonical bodies. This module
validates the manifest against its schema, enforces semantic rules JSON Schema cannot
express (stage order/uniqueness, monotonic times, retry bounds, duplicate refs/artifacts),
and resolves declared artifacts from a caller-supplied artifact root in read-only mode:
every referenced file must exist inside the root and match its declared SHA-256.

Read-only/offline guarantees:
- no model/provider/network/subprocess calls, no apply, no ledger/journal/state writes;
- no files are created, modified or removed; the artifact root is only read;
- secret/sealed fields are rejected; report text never echoes raw values or artifact bytes;
- JSON Schema validation is performed locally with jsonschema if available; missing schema
  or engine fails closed.

validate_run_manifest(manifest, *, artifact_root) returns a fail-closed report dict.
replay_run(manifest, *, artifact_root) performs the same validation plus a deterministic
in-memory replay summary (stage order and artifact checks); it never executes actions.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "EvolutionRunManifestV1"
REPORT_KIND = "EvolutionRunManifestValidationV1"
REPLAY_REPORT_KIND = "EvolutionRunReplayReportV1"
SCHEMA_PATH = Path(__file__).resolve().parents[1] / "schemas" / "EvolutionRunManifestV1.schema.json"
STAGE_ORDER = (
    "admission",
    "snapshot_memory",
    "prompt",
    "provider",
    "approval",
    "apply",
    "guest",
    "verifier",
    "participation",
    "reader",
    "reporting",
)
_STAGE_INDEX = {stage: index for index, stage in enumerate(STAGE_ORDER)}
_REF_FIELDS = {
    "apply_intent_ref": "apply_intent",
    "apply_manifest_ref": "apply_manifest",
    "guest_evidence_ref": "guest_evidence",
    "verifier_attestation_ref": "verifier_attestation",
}
_RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$"
)
_SECRET_KEY_TOKENS = (
    "secret",
    "sealed",
    "holdout",
    "hidden",
    "truth",
    "password",
    "passwd",
    "private_key",
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "credential",
    "kms_key",
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?i)(secret|token|password|api[_-]?key)\s*[=:]\s*[^\s,;]+"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"),
)


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def manifest_digest(manifest: Mapping[str, Any]) -> str:
    """Canonical manifest SHA-256 over the whole manifest (no self-hash field)."""
    return hashlib.sha256(canonical_json(dict(manifest))).hexdigest()


def _normalize_key(key: str) -> str:
    normalized = unicodedata.normalize("NFKC", key).casefold()
    normalized = "".join(ch for ch in normalized if unicodedata.category(ch) not in ("Cf", "Cc"))
    return re.sub(r"[^a-z0-9]+", "_", normalized).strip("_")


def _scan_secret_keys(value: Any, path: str = "$") -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            normalized = _normalize_key(key_text)
            child_path = f"{path}.{key_text}"
            if any(token in normalized for token in _SECRET_KEY_TOKENS):
                errors.append({"code": "secret_or_sealed_field", "path": child_path})
            errors.extend(_scan_secret_keys(child, child_path))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            errors.extend(_scan_secret_keys(child, f"{path}[{index}]"))
    return errors


def _scan_secret_paths(manifest: Mapping[str, Any]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    for field in (
        "apply_intent_ref",
        "apply_manifest_ref",
        "guest_evidence_ref",
        "verifier_attestation_ref",
    ):
        value = manifest.get(field)
        if isinstance(value, str):
            normalized = _normalize_key(value)
            if any(
                token in normalized
                for token in ("secret", "sealed", "holdout", "hidden_truth", "private_key")
            ):
                errors.append({"code": "secret_or_sealed_path", "path": field})
                continue
            if ".." in value.split("/") or value.startswith("/"):
                errors.append({"code": "unsafe_reference_path", "path": field})
    for index, artifact in enumerate(manifest.get("artifacts") or []):
        if not isinstance(artifact, dict):
            continue
        path = artifact.get("path")
        if isinstance(path, str):
            normalized = _normalize_key(path)
            if any(
                token in normalized
                for token in ("secret", "sealed", "holdout", "hidden_truth", "private_key")
            ):
                errors.append({"code": "secret_or_sealed_path", "path": f"artifacts[{index}].path"})
            if path.startswith("/") or ".." in path.split("/"):
                errors.append({"code": "unsafe_artifact_path", "path": f"artifacts[{index}].path"})
    return errors


def _redact_text(text: Any) -> Any:
    if not isinstance(text, str):
        return text
    redacted = text
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    return redacted


def _parse_rfc3339(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _RFC3339_RE.fullmatch(value):
        return None
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(UTC)


def _schema_errors(manifest: Any) -> list[str]:
    if not SCHEMA_PATH.is_file():
        return ["schema_unavailable"]
    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ["schema_unreadable"]
    try:
        from jsonschema import Draft202012Validator  # type: ignore
    except Exception:  # noqa: BLE001
        return ["jsonschema_unavailable"]
    try:
        validator = Draft202012Validator(schema)
        errors = sorted(validator.iter_errors(manifest), key=lambda item: list(item.path))
    except Exception as exc:  # noqa: BLE001
        return [f"schema_validation_unavailable:{type(exc).__name__}"]
    out: list[str] = []
    for error in errors:
        path = ".".join(str(part) for part in error.path) or "$"
        out.append(f"schema:{path}:{error.validator}")
        if len(out) >= 24:
            break
    return out


def _add_error(errors: list[dict[str, str]], code: str, path: str) -> None:
    errors.append({"code": code, "path": path})


def _semantic_errors(manifest: Mapping[str, Any]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    transitions = manifest.get("stage_transitions")
    if isinstance(transitions, list):
        seen_stages: set[str] = set()
        last_index = -1
        last_time: datetime | None = None
        for index, transition in enumerate(transitions):
            if not isinstance(transition, dict):
                continue
            stage = transition.get("stage")
            status = transition.get("status")
            path = f"stage_transitions[{index}]"
            if stage in _STAGE_INDEX:
                if stage in seen_stages:
                    _add_error(errors, "duplicate_stage_transition", path)
                seen_stages.add(stage)
                if _STAGE_INDEX[stage] < last_index:
                    _add_error(errors, "stage_order_violation", path)
                last_index = max(last_index, _STAGE_INDEX[stage])
            at = _parse_rfc3339(transition.get("at"))
            if at is None:
                _add_error(errors, "stage_timestamp_invalid", path)
            elif last_time is not None and at < last_time:
                _add_error(errors, "stage_time_not_monotonic", path)
            if at is not None:
                last_time = at
            if status == "started" and index > 0:
                # A started transition after a terminal transition for an earlier
                # stage is allowed only for a new later stage; duplicate stages
                # are already rejected above. No extra state/action is executed.
                pass
    failure = manifest.get("failure")
    if isinstance(failure, dict):
        if failure.get("at") is not None and _parse_rfc3339(failure.get("at")) is None:
            _add_error(errors, "failure_timestamp_invalid", "failure.at")
    retry = manifest.get("retry")
    if isinstance(retry, dict):
        attempt = retry.get("attempt")
        max_attempts = retry.get("max_attempts")
        if isinstance(attempt, int) and isinstance(max_attempts, int) and attempt > max_attempts:
            _add_error(errors, "retry_attempt_exceeds_max", "retry.attempt")
    source_runs = manifest.get("source_runs")
    if isinstance(source_runs, list) and len(set(source_runs)) != len(source_runs):
        _add_error(errors, "duplicate_source_run", "source_runs")
    artifacts = manifest.get("artifacts")
    if isinstance(artifacts, list):
        seen_paths: set[str] = set()
        for index, artifact in enumerate(artifacts):
            if not isinstance(artifact, dict):
                continue
            path = artifact.get("path")
            if isinstance(path, str):
                if path in seen_paths:
                    _add_error(errors, "duplicate_artifact_path", f"artifacts[{index}].path")
                seen_paths.add(path)
        seen_refs: dict[str, str] = {}
        for field in _REF_FIELDS:
            ref = manifest.get(field)
            if ref is None:
                continue
            if not isinstance(ref, str):
                continue
            if ref in seen_refs:
                _add_error(errors, "duplicate_manifest_ref", field)
            seen_refs[ref] = field
            if ref not in seen_paths:
                _add_error(errors, "missing_referenced_artifact", field)
    return errors


def _artifact_checks(
    manifest: Mapping[str, Any], artifact_root: Any
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    checks: list[dict[str, Any]] = []
    missing: list[str] = []
    mismatched: list[str] = []
    root = Path(artifact_root)
    root_ok = root.exists() and root.is_dir()
    try:
        root_resolved = root.resolve()
    except OSError:
        root_resolved = root
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list):
        return checks, missing, mismatched
    if not root_ok:
        for artifact in artifacts:
            if isinstance(artifact, dict) and isinstance(artifact.get("path"), str):
                missing.append(artifact["path"])
        return checks, missing, mismatched
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        path = artifact.get("path")
        kind = artifact.get("kind")
        digest = artifact.get("digest")
        if not isinstance(path, str) or not isinstance(digest, str):
            continue
        check: dict[str, Any] = {
            "path": path,
            "kind": kind if isinstance(kind, str) else None,
            "expected_digest": digest,
            "actual_digest": None,
            "bytes": None,
            "exists": False,
            "sha_match": False,
            "status": "error",
        }
        try:
            candidate = (root_resolved / path).resolve()
            inside = candidate == root_resolved or root_resolved in candidate.parents
        except OSError:
            inside = False
        if not inside:
            check["status"] = "path_escape"
            missing.append(path)
            checks.append(check)
            continue
        if not candidate.is_file():
            check["status"] = "missing"
            missing.append(path)
            checks.append(check)
            continue
        try:
            data = candidate.read_bytes()
        except OSError:
            check["status"] = "unreadable"
            missing.append(path)
            checks.append(check)
            continue
        actual = hashlib.sha256(data).hexdigest()
        check.update(
            {
                "exists": True,
                "actual_digest": actual,
                "bytes": len(data),
                "sha_match": actual == digest,
                "status": "ok" if actual == digest else "mismatch",
            }
        )
        if actual != digest:
            mismatched.append(path)
        checks.append(check)
    return checks, missing, mismatched


def _referenced_artifacts(
    manifest: Mapping[str, Any], checks: list[dict[str, Any]]
) -> tuple[dict[str, Any], list[str]]:
    by_path: dict[str, list[dict[str, Any]]] = {}
    artifacts = manifest.get("artifacts")
    if isinstance(artifacts, list):
        for artifact in artifacts:
            if isinstance(artifact, dict) and isinstance(artifact.get("path"), str):
                by_path.setdefault(artifact["path"], []).append(artifact)
    check_by_path = {check["path"]: check for check in checks}
    references: dict[str, Any] = {}
    missing_refs: list[str] = []
    for field, expected_kind in _REF_FIELDS.items():
        ref = manifest.get(field)
        if ref is None:
            references[field] = {"ref": None, "status": "not_referenced"}
            continue
        entries = by_path.get(ref, [])
        if not entries:
            references[field] = {
                "ref": ref,
                "expected_kind": expected_kind,
                "status": "missing_artifact_entry",
            }
            missing_refs.append(field)
            continue
        if len(entries) > 1:
            references[field] = {
                "ref": ref,
                "expected_kind": expected_kind,
                "status": "duplicate_artifact_path",
            }
            missing_refs.append(field)
            continue
        entry = entries[0]
        check = check_by_path.get(ref)
        if entry.get("kind") != expected_kind:
            references[field] = {
                "ref": ref,
                "expected_kind": expected_kind,
                "actual_kind": entry.get("kind"),
                "status": "kind_mismatch",
            }
            missing_refs.append(field)
            continue
        status = check["status"] if check is not None else "missing_artifact_entry"
        references[field] = {
            "ref": ref,
            "expected_kind": expected_kind,
            "actual_kind": entry.get("kind"),
            "status": status,
        }
        if status != "ok":
            missing_refs.append(field)
    return references, missing_refs


def _limitations() -> list[str]:
    return [
        "Read-only audit only: no model/provider/network/guest/verifier/apply execution.",
        "Manifest is a reference index, not a second authority; canonical bodies not resolved.",
        "Verifier attestations: existence/digest only; trust-root validation is separate.",
        "Secret/sealed fields rejected; redacted report; artifact bytes never echoed or written.",
        "No production Verified/Release/P0-10/acceptance claim; test/contract boundary only.",
    ]


def validate_run_manifest(manifest: Any, *, artifact_root: Any) -> dict[str, Any]:
    """Validate EvolutionRunManifestV1 + artifact references read-only and fail closed."""
    errors: list[dict[str, str]] = []
    manifest_digest_value: str | None = None
    if not isinstance(manifest, Mapping):
        _add_error(errors, "manifest_not_object", "$")
        return _report(manifest, None, [], [], [], {}, [], errors)
    try:
        manifest_digest_value = manifest_digest(manifest)
    except Exception:  # noqa: BLE001
        _add_error(errors, "manifest_not_canonical_json", "$")
    errors.extend(_scan_secret_keys(manifest))
    errors.extend(_scan_secret_paths(manifest))
    for reason in _schema_errors(manifest):
        _add_error(errors, reason, "$")
    errors.extend(_semantic_errors(manifest))
    artifact_checks, missing_artifacts, mismatched_artifacts = _artifact_checks(
        manifest, artifact_root
    )
    references, missing_refs = _referenced_artifacts(manifest, artifact_checks)
    if (
        artifact_root is None
        or not Path(artifact_root).exists()
        or not Path(artifact_root).is_dir()
    ):
        _add_error(errors, "artifact_root_unavailable", "artifact_root")
    for check in artifact_checks:
        path = check.get("path", "")
        if check.get("status") == "path_escape":
            _add_error(errors, "artifact_path_escape", path)
        elif check.get("status") in ("missing", "unreadable"):
            _add_error(errors, "artifact_missing_or_unreadable", path)
        elif check.get("status") == "mismatch":
            _add_error(errors, "artifact_digest_mismatch", path)
    for field in missing_refs:
        _add_error(errors, "referenced_artifact_not_ok", field)
    return _report(
        manifest,
        manifest_digest_value,
        artifact_checks,
        missing_artifacts,
        mismatched_artifacts,
        references,
        errors,
        manifest.get("artifacts") if isinstance(manifest, Mapping) else [],
    )


def _report(
    manifest: Any,
    digest: str | None,
    artifact_checks: list[dict[str, Any]],
    missing_artifacts: list[str],
    mismatched_artifacts: list[str],
    references: dict[str, Any],
    errors: list[dict[str, str]],
    artifacts: Any = None,
) -> dict[str, Any]:
    unique_errors: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for error in errors:
        key = (str(error.get("code", "")), str(error.get("path", "")))
        if key not in seen:
            seen.add(key)
            unique_errors.append({"code": key[0], "path": key[1]})
    source_manifest = manifest if isinstance(manifest, Mapping) else {}
    transitions = source_manifest.get("stage_transitions")
    replay_transitions: list[dict[str, Any]] = []
    if isinstance(transitions, list):
        for item in transitions:
            if not isinstance(item, dict):
                continue
            entry = {
                "stage": item.get("stage"),
                "status": item.get("status"),
                "at": item.get("at"),
                "attempt": item.get("attempt"),
            }
            if "detail" in item:
                entry["detail"] = _redact_text(item.get("detail"))
            replay_transitions.append(entry)
    return {
        "schema_version": 1,
        "kind": REPORT_KIND,
        "manifest_digest": digest,
        "run_id": source_manifest.get("run_id"),
        "job_id": source_manifest.get("job_id"),
        "valid": not unique_errors,
        "errors": unique_errors,
        "stage_transitions": replay_transitions,
        "stage_order": [item["stage"] for item in replay_transitions],
        "artifact_checks": artifact_checks,
        "missing_artifacts": sorted(set(missing_artifacts)),
        "mismatched_artifacts": sorted(set(mismatched_artifacts)),
        "referenced_artifacts": references,
        "artifact_count": len(artifact_checks),
        "claims": {
            "read_only": True,
            "second_state_created": False,
            "model_calls": 0,
            "provider_calls": 0,
            "network_calls": 0,
            "apply_calls": 0,
            "state_writes": 0,
            "verified": False,
            "release_authorized": False,
            "acceptance_claimed": False,
        },
        "limitations": _limitations(),
    }


def replay_run(manifest: Any, *, artifact_root: Any) -> dict[str, Any]:
    """Deterministic in-memory run replay audit (no model/apply/state/network)."""
    report = validate_run_manifest(manifest, artifact_root=artifact_root)
    replay = dict(report)
    replay["kind"] = REPLAY_REPORT_KIND
    replay["replayed"] = True
    replay["replay_mode"] = "reference_audit_only_no_execution"
    replay["stage_count"] = len(report["stage_transitions"])
    replay["replay_claims"] = {
        "no_model_calls": True,
        "no_apply": True,
        "no_second_state": True,
        "no_network": True,
        "read_only": True,
        "verified": False,
        "release_authorized": False,
    }
    return replay
