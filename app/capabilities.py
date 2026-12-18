"""Read-only capability registry view for the GUI (P1-1, issue #300).

The GUI renders persisted JSON and never imports pipeline modules. This module
reads the persisted capability view produced by the analysis/service layer
(CapabilityListViewV1 from the support-matrix output) and exposes it as a
read-only view:

* missing view file -> ok=true, registry_configured=false, empty capability list;
* malformed JSON / wrong schema / missing required fields / inconsistent
  lifecycle metadata -> ok=false with structured errors and an empty capability
  list (never fabricated rows);
* any row claiming SUPPORTED/supported, any missing dependency snapshot
  metadata, non-self-declared evidence trust or mismatched counts fail closed:
  this P1-1 slice is self-declared only and cannot display a support claim;
* otherwise the persisted rows are returned, including derived/stored status,
  evidence counts, valid_until expiry, revoked_at, known limitations and
  dependency snapshot digest.

The view file path is configured only through BDRE_CAPABILITY_VIEW_FILE
(default var/capability-view.json); no client-supplied path.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

CAPABILITY_VIEW_ENV = "BDRE_CAPABILITY_VIEW_FILE"
DEFAULT_VIEW_FILE = Path(__file__).resolve().parent.parent / "var" / "capability-view.json"
CAPABILITY_LIST_SCHEMA_VERSION = "CapabilityListViewV1"
SUPPORT_LEVELS = (
    "SUPPORTED",
    "EXPERIMENTAL",
    "ANALYSIS_ONLY",
    "UNSUPPORTED",
    "BLOCKED",
    "STALE",
)
SELF_DECLARED_MAX_STATUS = "EXPERIMENTAL"


def _empty_view(*, ok: bool, configured: bool, errors: list[dict]) -> dict:
    return {
        "schema_version": CAPABILITY_LIST_SCHEMA_VERSION,
        "ok": ok,
        "registry_configured": configured,
        "now": None,
        "dependency_versions_provided": False,
        "dependency_snapshot_complete": False,
        "dependency_snapshot_sha256": None,
        "evidence_trust": "self_declared",
        "independent_verification_required": True,
        "capabilities": [],
        "counts_by_status": {},
        "errors": errors,
    }


def _view_file(view_file: str | Path | None = None) -> Path:
    if view_file is not None:
        return Path(view_file)
    configured = os.environ.get(CAPABILITY_VIEW_ENV)
    return Path(configured) if configured else DEFAULT_VIEW_FILE


def _is_sha(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _row_errors(row: object) -> list[str]:
    if not isinstance(row, dict):
        return ["row_not_object"]
    errors: list[str] = []
    if not isinstance(row.get("capability_id"), str) or not row.get("capability_id"):
        errors.append("row_capability_id_invalid")
    derived = row.get("derived_status")
    stored = row.get("stored_status")
    supported = row.get("supported")
    if derived not in SUPPORT_LEVELS:
        errors.append("row_derived_status_invalid")
    if stored is not None and stored not in SUPPORT_LEVELS:
        errors.append("row_stored_status_invalid")
    if not isinstance(supported, bool):
        errors.append("row_supported_invalid")
    if supported is True:
        errors.append("supported_claim_without_independent_verification")
    if derived == "SUPPORTED" or stored == "SUPPORTED":
        errors.append("supported_status_without_independent_verification")
    return errors


def _view_errors(document: object) -> list[str]:
    if not isinstance(document, dict):
        return ["view_not_object"]
    errors: list[str] = []
    if document.get("schema_version") != CAPABILITY_LIST_SCHEMA_VERSION:
        errors.append("schema_version_mismatch")
    if not isinstance(document.get("ok"), bool):
        errors.append("ok_invalid")
    configured = document.get("registry_configured")
    if not isinstance(configured, bool):
        errors.append("registry_configured_invalid")
    now = document.get("now")
    if now is not None and (not isinstance(now, str) or not now):
        errors.append("now_invalid")
    if configured is True and (not isinstance(now, str) or not now):
        errors.append("now_required")
    capabilities = document.get("capabilities")
    if not isinstance(capabilities, list):
        errors.append("capabilities_invalid")
        capabilities = []
    else:
        for row in capabilities:
            for error in _row_errors(row):
                if error not in errors:
                    errors.append(error)
    counts = document.get("counts_by_status")
    if not isinstance(counts, dict) or any(
        not isinstance(key, str) or not isinstance(value, int) or isinstance(value, bool)
        for key, value in counts.items()
    ):
        errors.append("counts_by_status_invalid")
    elif isinstance(capabilities, list) and all(isinstance(row, dict) for row in capabilities):
        expected_counts: dict[str, int] = {}
        for row in capabilities:
            status = row.get("derived_status")
            if isinstance(status, str):
                expected_counts[status] = expected_counts.get(status, 0) + 1
        if counts != expected_counts:
            errors.append("counts_by_status_mismatch")
    if not isinstance(document.get("errors"), list):
        errors.append("errors_invalid")
    if document.get("dependency_versions_provided") is not True:
        errors.append("dependency_versions_provided_required")
    if document.get("dependency_snapshot_complete") is not True:
        errors.append("dependency_snapshot_complete_required")
    if not _is_sha(document.get("dependency_snapshot_sha256")):
        errors.append("dependency_snapshot_sha256_invalid")
    if document.get("evidence_trust") != "self_declared":
        errors.append("evidence_trust_not_self_declared")
    if document.get("independent_verification_required") is not True:
        errors.append("independent_verification_required_missing")
    if configured is False and capabilities:
        errors.append("unconfigured_view_has_rows")
    return errors


def capability_listing(view_file: str | Path | None = None) -> dict:
    """Return the persisted read-only capability view, fail closed."""

    path = _view_file(view_file)
    if not path.exists():
        return _empty_view(ok=True, configured=False, errors=[])
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty_view(
            ok=False,
            configured=True,
            errors=[{"code": "unreadable_capability_view"}],
        )
    errors = _view_errors(document)
    if errors:
        return _empty_view(
            ok=False,
            configured=True,
            errors=[{"code": "invalid_capability_view", "errors": errors}],
        )
    return {
        "schema_version": CAPABILITY_LIST_SCHEMA_VERSION,
        "ok": document["ok"],
        "registry_configured": document["registry_configured"],
        "now": document.get("now"),
        "dependency_versions_provided": document["dependency_versions_provided"],
        "dependency_snapshot_complete": document["dependency_snapshot_complete"],
        "dependency_snapshot_sha256": document["dependency_snapshot_sha256"],
        "evidence_trust": document["evidence_trust"],
        "independent_verification_required": document["independent_verification_required"],
        "capabilities": document["capabilities"],
        "counts_by_status": document["counts_by_status"],
        "errors": document["errors"],
    }
