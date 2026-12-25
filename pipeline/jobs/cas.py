"""Shared safe content-addressed store access for Jobs (CLJ1-B6, module:jobs).

This module reuses the directory-FD/O_NOFOLLOW CAS implementation in s1_service as the
single filesystem trust boundary. Policy lifecycle paths fail closed on Windows because
the Python stdlib cannot guarantee dirfd/no-reparse semantics for auto-authorization.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from pipeline.jobs import canonical, s1_service

ARTIFACT_PREFIX = "var/artifacts/sha256/"
_HEX64 = re.compile(r"^[a-f0-9]{64}$")


class CasError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code
        self.detail = detail


def _require_policy_platform() -> None:
    if os.name == "nt":
        raise CasError(
            "policy_lifecycle_unsupported_platform", "policy auto path requires POSIX dirfd"
        )


def _validate_named(name: Any, label: str) -> None:
    if not isinstance(name, str) or not _HEX64.match(name):
        raise CasError("unsafe_artifact_ref", label)


def store_bytes(root: str | Path, data: bytes) -> dict[str, Any]:
    _require_policy_platform()
    try:
        sha, path = s1_service._store_artifact(Path(root), bytes(data))
    except s1_service._IntegrityFailure as exc:
        raise CasError("cas_store_failed", str(exc)) from exc
    return {"artifact_ref": ARTIFACT_PREFIX + sha, "sha256": sha, "size": len(data)}


def store_json(root: str | Path, value: Any) -> dict[str, Any]:
    raw = canonical.canonical_json(value).encode("utf-8")
    ref = store_bytes(root, raw)
    ref["raw_sha256"] = ref["sha256"]
    return ref


def read_bytes(
    root: str | Path,
    ref: Any,
    expected_sha: Any,
    *,
    expected_size: int | None = None,
    label: str = "artifact",
) -> bytes:
    _require_policy_platform()
    if not isinstance(ref, str) or not ref.startswith(ARTIFACT_PREFIX):
        raise CasError("unsafe_artifact_ref", label)
    if not isinstance(expected_sha, str) or not _HEX64.match(expected_sha):
        raise CasError("invalid_artifact_sha", label)
    if ref != ARTIFACT_PREFIX + expected_sha:
        raise CasError("artifact_ref_not_bound_to_sha", label)
    try:
        data, size, actual = s1_service._read_artifact(
            Path(root),
            ref=ref,
            sha=expected_sha,
            expected_size=expected_size,
            verify_sha=True,
            label=label,
        )
    except s1_service._IntegrityFailure as exc:
        raise CasError("artifact_unavailable", f"{label}: {exc}") from exc
    if actual != expected_sha or size != len(data):
        raise CasError("artifact_sha_mismatch", label)
    return data


def read_json(
    root: str | Path,
    entry: Any,
    *,
    expected_schema: str | None = None,
    label: str = "artifact",
) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise CasError("lifecycle_ref_missing", label)
    data = read_bytes(
        root,
        entry.get("artifact_ref"),
        entry.get("sha256", entry.get("raw_sha256")),
        expected_size=entry.get("size") if isinstance(entry.get("size"), int) else None,
        label=label,
    )
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CasError("artifact_invalid_json", label) from exc
    if not isinstance(parsed, dict):
        raise CasError("artifact_not_object", label)
    if expected_schema is not None:
        declared = entry.get("schema")
        if declared is not None and declared != expected_schema:
            raise CasError("artifact_schema_ref_mismatch", label)
        if parsed.get("schema_version") != expected_schema:
            raise CasError("artifact_schema_version_mismatch", label)
    return parsed


def store_domain_json(
    root: str | Path, value: Any, semantic_sha: Any, *, label: str = "domain"
) -> dict[str, Any]:
    _require_policy_platform()
    _validate_named(semantic_sha, label)
    raw = canonical.canonical_json(value).encode("utf-8")
    try:
        s1_service._store_named_artifact(Path(root), str(semantic_sha), raw)
    except s1_service._IntegrityFailure as exc:
        raise CasError("cas_store_failed", str(exc)) from exc
    return {
        "artifact_ref": ARTIFACT_PREFIX + str(semantic_sha),
        "sha256": str(semantic_sha),
        "size": len(raw),
    }


def read_domain_json(
    root: str | Path, semantic_sha: Any, *, label: str = "domain"
) -> dict[str, Any]:
    _require_policy_platform()
    _validate_named(semantic_sha, label)
    try:
        data, _ = s1_service._read_named_artifact(Path(root), str(semantic_sha), label=label)
    except s1_service._IntegrityFailure as exc:
        raise CasError("artifact_unavailable", f"{label}: {exc}") from exc
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CasError("artifact_invalid_json", label) from exc
    if not isinstance(parsed, dict):
        raise CasError("artifact_not_object", label)
    return parsed
