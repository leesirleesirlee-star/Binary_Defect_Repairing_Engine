"""P4 (#142): corpus manifest binding for the dual holdouts and the reserve.

The GATE holdout decides accept/reject, the MEASUREMENT holdout measures the
true capability and is never visible to the gate, and the reserve pool
supplies deterministic gate-holdout rotation. The three id lists are
hash-bound inside a corpus manifest so a rotated, edited or reordered
holdout cannot go unnoticed.

Field layout (this module documents the field; it never touches benchmark/):

    manifest["holdout_binding"] = {
        "schema_version": 1,
        "gate_holdout_ids": [str, ...],        # sorted, unique, non-empty, required
        "measurement_holdout_ids": [str, ...], # sorted, unique, non-empty, required
        "reserve_ids": [str, ...],             # sorted, unique; may be empty
        "sha256": "<hex digest of the canonical JSON of the three lists>",
    }

The digest covers exactly the three sorted id lists, so membership edits
fail verification while pure key reordering never does. The three lists
must be pairwise disjoint: a case can play only one role.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pipeline.evolve.gate import EvolveError

BINDING_SCHEMA_VERSION = 1


def _digest(
    gate_ids: list[str], measurement_ids: list[str], reserve_ids: list[str]
) -> str:
    payload = {
        "gate_holdout_ids": list(gate_ids),
        "measurement_holdout_ids": list(measurement_ids),
        "reserve_ids": list(reserve_ids),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _normalize_ids(value: Any, name: str, *, allow_empty: bool) -> list[str]:
    if not isinstance(value, list):
        raise EvolveError(f"holdout binding {name} must be a list")
    if not all(isinstance(item, str) and item for item in value):
        raise EvolveError(f"holdout binding {name} entries must be non-empty strings")
    if len(set(value)) != len(value):
        raise EvolveError(f"holdout binding {name} has duplicate ids")
    if not value and not allow_empty:
        raise EvolveError(f"holdout binding {name} must not be empty")
    return sorted(value)


def _reject_overlaps(
    gate: list[str], measurement: list[str], reserve: list[str]
) -> None:
    seen: set[str] = set()
    overlaps: list[str] = []
    for ids in (gate, measurement, reserve):
        for case_id in ids:
            if case_id in seen:
                overlaps.append(case_id)
            seen.add(case_id)
    if overlaps:
        raise EvolveError(
            "holdout binding ids overlap across roles: "
            + ", ".join(sorted(set(overlaps)))
        )


def bind_holdouts(
    manifest: dict[str, Any],
    *,
    gate_ids: list[str],
    measurement_ids: list[str],
    reserve_ids: list[str],
) -> dict[str, Any]:
    """Return a copy of the manifest with the dual-holdout binding attached.

    Deterministic: the same three id lists always produce the same binding
    digest. The input manifest is never mutated; an existing
    ``holdout_binding`` block is replaced (re-binding after a rotation is
    the intended lifecycle).
    """
    if not isinstance(manifest, dict):
        raise EvolveError("manifest is not an object")
    gate = _normalize_ids(gate_ids, "gate_holdout_ids", allow_empty=False)
    measurement = _normalize_ids(
        measurement_ids, "measurement_holdout_ids", allow_empty=False
    )
    reserve = _normalize_ids(reserve_ids, "reserve_ids", allow_empty=True)
    _reject_overlaps(gate, measurement, reserve)
    binding: dict[str, Any] = {
        "schema_version": BINDING_SCHEMA_VERSION,
        "gate_holdout_ids": gate,
        "measurement_holdout_ids": measurement,
        "reserve_ids": reserve,
        "sha256": _digest(gate, measurement, reserve),
    }
    bound = json.loads(json.dumps(manifest))
    bound["holdout_binding"] = binding
    return bound


def verify_holdout_binding(manifest: dict[str, Any]) -> dict[str, Any]:
    """Re-derive and check the manifest holdout binding digest.

    Returns the normalized binding on success and raises
    :class:`EvolveError` when the manifest carries no binding, a malformed
    binding, or a digest mismatch (membership edits or tampering).
    """
    if not isinstance(manifest, dict) or not isinstance(
        manifest.get("holdout_binding"), dict
    ):
        raise EvolveError("manifest has no holdout binding")
    binding = manifest["holdout_binding"]
    if binding.get("schema_version") != BINDING_SCHEMA_VERSION:
        raise EvolveError("holdout binding has an unsupported schema_version")
    gate = _normalize_ids(
        binding.get("gate_holdout_ids"), "gate_holdout_ids", allow_empty=False
    )
    measurement = _normalize_ids(
        binding.get("measurement_holdout_ids"),
        "measurement_holdout_ids",
        allow_empty=False,
    )
    reserve = _normalize_ids(binding.get("reserve_ids"), "reserve_ids", allow_empty=True)
    expected = _digest(gate, measurement, reserve)
    actual = binding.get("sha256")
    if not isinstance(actual, str) or actual != expected:
        raise EvolveError("holdout binding sha256 mismatch")
    return {
        "schema_version": BINDING_SCHEMA_VERSION,
        "gate_holdout_ids": gate,
        "measurement_holdout_ids": measurement,
        "reserve_ids": reserve,
        "sha256": expected,
    }
