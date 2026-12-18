"""Persisted capability view producer for the GUI (P1-1, issue #300).

Builds the CapabilityListViewV1 artifact consumed by app/capabilities.py from
the contract-owned CapabilityProfileV1 registry via the shared analysis
support-matrix helper. The registry is validated at the reference time with a
complete current dependency snapshot; the output is written atomically and
contains no absolute registry path.

Self-assembled profiles are capped at EXPERIMENTAL by the contract, so this
view never contains a SUPPORTED row. A complete current dependency snapshot is
required explicitly: omitted or incomplete snapshots fail closed instead of
displaying a support claim. The view records dependency snapshot metadata,
evidence_trust=self_declared and independent_verification_required=true.

CLI:
    python -m pipeline.analyze.capability_view \
        --registry path/to/capabilities \
        --now 2026-12-16T12:00:00Z \
        --dependency-versions dependency-versions.json \
        --out var/capability-view.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.analyze.capability_support import (
    CapabilityRegistryError,
    load_capability_profiles,
    support_matrix,
)
from schemas.capability_ids import DEPENDENCY_KEYS

CAPABILITY_VIEW_SCHEMA_VERSION = "CapabilityListViewV1"


class CapabilityViewError(ValueError):
    """The capability view could not be built fail-closed."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _dependency_snapshot_sha256(current_dependency_versions: dict) -> str:
    payload = json.dumps(
        current_dependency_versions,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _require_complete_dependencies(current_dependency_versions: Any) -> str:
    if not isinstance(current_dependency_versions, dict):
        raise CapabilityViewError(
            "dependency_versions_missing",
            "current_dependency_versions must be provided as a JSON object",
        )
    missing = [
        key
        for key in DEPENDENCY_KEYS
        if not isinstance(current_dependency_versions.get(key), str)
        or not current_dependency_versions.get(key)
    ]
    if missing:
        raise CapabilityViewError(
            "dependency_snapshot_incomplete",
            "missing dependency keys: " + ", ".join(missing),
        )
    return _dependency_snapshot_sha256(current_dependency_versions)


def normalize_reference_time(now: str | None) -> str:
    """Return a UTC Z-suffixed ISO-8601 reference time; reject invalid values."""

    if now is None:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = now[:-1] + "+00:00" if now.endswith("Z") else now
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError("invalid_reference_time") from exc
    if parsed.tzinfo is None:
        raise ValueError("invalid_reference_time")
    return parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_capability_view(
    profiles: Iterable[dict],
    *,
    now: str | None = None,
    current_dependency_versions: dict | None = None,
    registry_configured: bool = True,
) -> dict:
    """Build the CapabilityListViewV1 document from validated profiles.

    A complete current dependency snapshot is required; omitted/incomplete
    snapshots raise CapabilityViewError rather than producing rows that could
    be mistaken for a support display.
    """

    reference_now = normalize_reference_time(now)
    snapshot_sha256 = _require_complete_dependencies(current_dependency_versions)
    rows = support_matrix(
        profiles,
        now=reference_now,
        current_dependency_versions=current_dependency_versions,
    )
    counts: dict[str, int] = {}
    for row in rows:
        status = str(row.get("derived_status") or "UNKNOWN")
        counts[status] = counts.get(status, 0) + 1
    return {
        "schema_version": CAPABILITY_VIEW_SCHEMA_VERSION,
        "ok": True,
        "registry_configured": bool(registry_configured),
        "now": reference_now,
        "dependency_versions_provided": True,
        "dependency_snapshot_complete": True,
        "dependency_snapshot_sha256": snapshot_sha256,
        "evidence_trust": "self_declared",
        "independent_verification_required": True,
        "capabilities": rows,
        "counts_by_status": dict(sorted(counts.items())),
        "errors": [],
    }


def write_capability_view(view: dict, out_path: str | Path) -> Path:
    """Atomically write the view JSON (deterministic key order, UTF-8)."""

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=out.parent, prefix=f".{out.name}.", delete=False
    )
    temp_path = Path(handle.name)
    try:
        with handle:
            json.dump(view, handle, indent=2, sort_keys=True, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, out)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
    return out


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--registry",
        nargs="+",
        required=True,
        help="capability profile directory or explicit profile files",
    )
    parser.add_argument("--now", default=None, help="ISO-8601 reference time")
    parser.add_argument("--out", required=True, help="output CapabilityListViewV1 JSON path")
    parser.add_argument(
        "--dependency-versions",
        required=True,
        help="JSON file with the complete current dependency versions snapshot",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        reference_now = normalize_reference_time(args.now)
    except ValueError:
        print("invalid --now reference time", file=sys.stderr)
        return 1
    try:
        dependencies = json.loads(Path(args.dependency_versions).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"cannot read dependency versions: {exc}", file=sys.stderr)
        return 1
    if not isinstance(dependencies, dict):
        print("dependency versions must be a JSON object", file=sys.stderr)
        return 1
    try:
        _require_complete_dependencies(dependencies)
    except CapabilityViewError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    registry_paths = [Path(raw) for raw in args.registry]
    missing = [str(path) for path in registry_paths if not path.exists()]
    if missing:
        print(f"capability registry path missing: {', '.join(missing)}", file=sys.stderr)
        return 1
    try:
        profiles = load_capability_profiles(
            registry_paths,
            now=reference_now,
            current_dependency_versions=dependencies,
        )
    except CapabilityRegistryError as exc:
        print(f"capability registry error: {exc}", file=sys.stderr)
        return 1
    try:
        view = build_capability_view(
            profiles,
            now=reference_now,
            current_dependency_versions=dependencies,
        )
    except CapabilityViewError as exc:
        print(f"capability view error: {exc}", file=sys.stderr)
        return 1
    try:
        write_capability_view(view, args.out)
    except OSError as exc:
        print(f"cannot write capability view: {exc}", file=sys.stderr)
        return 1
    print(
        f"wrote {args.out}: {len(view['capabilities'])} capabilities, "
        f"counts={view['counts_by_status']}, now={view['now']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
