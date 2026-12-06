"""CLI: emit ``disassembly.json`` and ``finding.json`` for a fixture.

Two modes are supported:

* ``--fixture-dir DIR`` reads ``DIR/fixture-manifest.json``, ``DIR/contract.json``
  and the fixture registry next to ``DIR``, builds the view from ``DIR/vuln.elf``
  and writes a class-aware finding (``FindingV2`` for schema-2 fixtures, the
  legacy ``FindingV1`` for the schema-1 fixture resolved through the registry).
* ``--elf ELF --fixture-id ID`` is the original single-fixture mode and keeps its
  schema-1 behaviour.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .detect import UnsupportedInput
from .detect import build_finding as build_class_finding
from .finding import build_finding
from .view import build_disassembly_view


def _read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise UnsupportedInput(f"cannot read {label} {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise UnsupportedInput(f"{label} {path} is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise UnsupportedInput(f"{label} {path} must contain a JSON object")
    return payload


def _registry_entry(registry: dict[str, Any], fixture_id: str) -> dict[str, Any]:
    for entry in registry.get("fixtures", []):
        if entry.get("fixture_id") == fixture_id:
            return entry
    raise UnsupportedInput(f"fixture {fixture_id!r} is not listed in the fixture registry")


def _fixture_finding(
    view: dict, contract: dict, manifest: dict, entry: dict
) -> dict[str, Any]:
    """Dispatch on the declared schema, never on the fixture id."""
    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise UnsupportedInput("the fixture manifest has no fixture_id")
    if contract.get("fixture_id") != fixture_id:
        raise UnsupportedInput(
            "contract and manifest disagree on fixture_id: "
            f"{contract.get('fixture_id')!r} != {fixture_id!r}"
        )
    if entry.get("fixture_id") != fixture_id:
        raise UnsupportedInput(
            f"registry entry {entry.get('fixture_id')!r} does not match {fixture_id!r}"
        )

    contract_schema = contract.get("schema_version")
    if entry.get("contract_schema") != contract_schema:
        raise UnsupportedInput(
            f"registry contract_schema {entry.get('contract_schema')!r} does not match "
            f"{contract_schema!r}"
        )

    if contract_schema == 2:
        if manifest.get("schema_version") not in (2, 3):
            raise UnsupportedInput("a schema-2 contract requires a schema-2 or schema-3 manifest")
        if entry.get("manifest_schema") not in (2, 3):
            raise UnsupportedInput("registry does not mark this fixture as schema 2 or 3")
        if (
            entry.get("defect_class") != contract.get("defect_class")
            or entry.get("cwe") != contract.get("cwe")
        ):
            raise UnsupportedInput("registry class metadata disagrees with the frozen contract")
        return build_class_finding(view, contract, manifest)

    if contract_schema == 1:
        if manifest.get("schema_version") != 1:
            raise UnsupportedInput("a schema-1 contract requires a schema-1 manifest")
        if entry.get("manifest_schema") != 1:
            raise UnsupportedInput("registry does not mark this fixture as schema 1")
        finding = build_finding(view, fixture_id)
        if entry.get("cwe") != finding.get("cwe"):
            raise UnsupportedInput(
                f"registry cwe {entry.get('cwe')!r} disagrees with the legacy finding's "
                f"{finding.get('cwe')!r}"
            )
        return finding

    raise UnsupportedInput(f"unsupported contract schema_version: {contract_schema!r}")


def _fixture_mode(fixture_dir: Path, out_dir: Path) -> int:
    manifest = _read_json(fixture_dir / "fixture-manifest.json", "fixture manifest")
    contract = _read_json(fixture_dir / "contract.json", "contract")
    registry = _read_json(fixture_dir.parent / "registry.json", "fixture registry")

    fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id:
        raise UnsupportedInput("the fixture manifest has no fixture_id")
    entry = _registry_entry(registry, fixture_id)

    view = build_disassembly_view(fixture_dir / "vuln.elf")
    finding = _fixture_finding(view, contract, manifest, entry)

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "disassembly.json").write_text(
        json.dumps(view, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "finding.json").write_text(
        json.dumps(finding, indent=2) + "\n", encoding="utf-8"
    )

    summary = {
        "fixture_id": finding["fixture_id"],
        "finding_schema": finding["schema_version"],
        "out_dir": str(out_dir),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path, help="ELF path (legacy single-fixture mode)")
    parser.add_argument(
        "--fixture-dir",
        type=Path,
        help="fixture directory holding fixture-manifest.json, contract.json and vuln.elf",
    )
    parser.add_argument("--fixture-id", default="stack-overflow-01")
    parser.add_argument("--out-dir", required=True, type=Path)
    args = parser.parse_args(argv)

    if args.fixture_dir is not None:
        if args.elf is not None:
            parser.error("--elf and --fixture-dir are mutually exclusive")
        try:
            return _fixture_mode(args.fixture_dir, args.out_dir)
        except UnsupportedInput as exc:
            print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
            return 2
        except OSError as exc:
            print(json.dumps({"status": "error", "error": str(exc)}), file=sys.stderr)
            return 2

    if args.elf is None:
        parser.error("one of --elf or --fixture-dir is required")

    out = args.out_dir
    out.mkdir(parents=True, exist_ok=True)

    view = build_disassembly_view(args.elf)
    (out / "disassembly.json").write_text(
        json.dumps(view, indent=2) + "\n", encoding="utf-8"
    )

    finding = build_finding(view, args.fixture_id)
    (out / "finding.json").write_text(
        json.dumps(finding, indent=2) + "\n", encoding="utf-8"
    )

    print(json.dumps(finding, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
