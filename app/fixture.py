"""Read-only snapshot of the frozen fixtures used by the console surface.

The legacy ``stack-overflow-01`` snapshot is unchanged: the no-argument
``snapshot()`` returns exactly the same document and the same review binding
digest as before the multi-class increment.  A schema-2 fixture is read from its
own directory and its binding payload additionally carries ``defect_class``.

This module only reads persisted JSON.  It does not import any pipeline module
and never computes a verdict, score or success label.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app import classes

FIXTURE_ID = classes.DEFAULT_FIXTURE_ID
FIXTURE_ROOT = Path(__file__).resolve().parent.parent / "fixtures" / FIXTURE_ID
CONTRACT_REVISION = 1
_APPROVED: dict[str, dict[str, Any]] = {}


class UnknownFixtureError(classes.UnknownFixtureError):
    """The requested fixture id is not in the frozen registry."""


def fixture_root(fixture_id: str = FIXTURE_ID) -> Path:
    """The fixture directory for one registry fixture."""
    try:
        classes.entry(fixture_id)
    except classes.UnknownFixtureError as error:
        raise UnknownFixtureError(fixture_id) from error
    return Path(__file__).resolve().parent.parent / "fixtures" / fixture_id


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path.name} must be a JSON object")
    return value


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _documents(
    root: Path, fixture_id: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    contract = _read_json(root / "contract.json")
    manifest = _read_json(root / "fixture-manifest.json")
    cases = _read_json(root / "cases" / "cases.json")
    if manifest.get("fixture_id") != fixture_id or contract.get("fixture_id") != fixture_id:
        raise ValueError(f"{fixture_id}: contract/manifest fixture_id mismatch")
    if cases.get("fixture_id") != fixture_id:
        raise ValueError(f"{fixture_id}: corpus fixture_id mismatch")
    if contract.get("binary_sha256") != manifest["binary"]["sha256"]:
        raise ValueError(f"{fixture_id}: contract and manifest disagree on the binary hash")
    return contract, manifest, cases


def _revision(manifest: dict[str, Any]) -> int:
    """Contract revision bound by the approval: schema 1 keeps its literal 1."""
    if manifest.get("schema_version") == 1:
        return CONTRACT_REVISION
    return int(manifest.get("schema_version") or CONTRACT_REVISION)


def binding_payload(fixture_id: str = FIXTURE_ID) -> dict[str, Any]:
    """The content payload approved for a task (digests plus the class for v2)."""
    root = fixture_root(fixture_id)
    contract, manifest, _ = _documents(root, fixture_id)
    payload: dict[str, Any] = {
        "revision": _revision(manifest),
        "contract_sha256": _sha256(root / "contract.json"),
        "corpus_sha256": _sha256(root / "cases" / "cases.json"),
        "binary_sha256": manifest["binary"]["sha256"],
    }
    if manifest.get("schema_version") == 2:
        # Class identity is part of the frozen v2 binding; the legacy payload
        # above stays byte-identical so its signed digest does not move.
        payload["defect_class"] = classes.defect_class(fixture_id)
        if contract.get("defect_class") != payload["defect_class"]:
            raise ValueError(f"{fixture_id}: contract and registry disagree on the class")
    return payload


def binding_digest(fixture_id: str = FIXTURE_ID) -> str:
    """Content binding approved for the task (digests + revision [+ class])."""
    payload = binding_payload(fixture_id)
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _approved_state(fixture_id: str = FIXTURE_ID) -> dict[str, Any] | None:
    stored = _APPROVED.get(fixture_id)
    return dict(stored) if stored else None


def snapshot(fixture_id: str = FIXTURE_ID) -> dict[str, Any]:
    """The persisted fixture, contract and corpus as review-only console data."""
    root = fixture_root(fixture_id)
    contract, manifest, cases = _documents(root, fixture_id)
    poc_path = root / "cases" / "poc.txt"
    counts = {"valid": 0, "invalid": 0, "poc": 0}
    public_cases = []
    for case in cases["cases"]:
        kind = case["kind"]
        counts[kind] = counts.get(kind, 0) + 1
        public_cases.append(
            {
                "id": case["id"],
                "kind": kind,
                "argv": list(case.get("argv") or []),
                "stdin": case.get("stdin", ""),
                "expected_original": case.get("expected_original"),
                "expected_candidate": case.get("expected_candidate"),
            }
        )
    approved = _approved_state(fixture_id)
    contract_sha = _sha256(root / "contract.json")
    corpus_sha = _sha256(root / "cases" / "cases.json")
    document: dict[str, Any] = {
        "fixture_id": fixture_id,
        "frozen": True,
        "binary": {
            "path": manifest["binary"]["path"],
            "sha256": manifest["binary"]["sha256"],
            "size": manifest["binary"]["size"],
        },
        "elf": manifest["elf"],
        "reserved_range": manifest["reserved_range"],
        "defect": contract["diagnostic_hypothesis"]["statement"],
        "target_function": contract["target_function"],
        "contract": contract,
        "contract_revision": _revision(manifest),
        "contract_sha256": contract_sha,
        "hashes": {
            "contract_sha256": contract_sha,
            "corpus_sha256": corpus_sha,
            "binary_sha256": manifest["binary"]["sha256"],
        },
        "corpus": {
            "fixture_id": fixture_id,
            "counts": counts,
            "total": len(public_cases),
            "cases": public_cases,
            "cases_sha256": corpus_sha,
            "poc": {
                "path": "cases/poc.txt",
                "sha256": _sha256(poc_path),
                "text": poc_path.read_text(encoding="utf-8"),
            },
        },
        "review_binding_digest": binding_digest(fixture_id),
        "approval": approved
        or {
            "approved": False,
            "binding_digest": binding_digest(fixture_id),
        },
    }
    if manifest.get("schema_version") == 2:
        document["defect_class"] = classes.defect_class(fixture_id)
    return document


def approve(
    expected_binding_digest: str | None = None,
    reviewer_label: str = "M2",
    fixture_id: str = FIXTURE_ID,
) -> dict[str, Any]:
    """Approve one frozen binding, rejecting a stale digest."""
    current = binding_digest(fixture_id)
    if expected_binding_digest is not None and expected_binding_digest != current:
        raise ValueError("stale_approval")
    root = fixture_root(fixture_id)
    _APPROVED[fixture_id] = {
        "approved": True,
        "approved_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "reviewer_label": reviewer_label,
        "binding_digest": current,
        "contract_sha256": _sha256(root / "contract.json"),
        "corpus_sha256": _sha256(root / "cases" / "cases.json"),
        "binary_sha256": snapshot(fixture_id)["binary"]["sha256"],
    }
    return dict(_APPROVED[fixture_id])


def reset_approval(fixture_id: str | None = None) -> None:
    """Test helper: clear the in-memory approval state (all fixtures by default)."""
    if fixture_id is None:
        _APPROVED.clear()
    else:
        _APPROVED.pop(fixture_id, None)
