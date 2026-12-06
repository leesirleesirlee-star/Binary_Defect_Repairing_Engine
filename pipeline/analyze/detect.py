"""Build a class-specific ``FindingV2`` from a disassembly view and metadata.

The defect class is data, not code: it is declared by the frozen fixture
metadata (``contract.json`` schema 2, ``fixture-manifest.json`` schema 2), never
inferred from a fixture id or guessed. The finding locates the declared defect
site by address, verifies the manifest's bytes and call target, and records the
class evidence rows. It is a hypothesis record, never a verdict.

The legacy ``stack-overflow-01`` fixture keeps its schema-1 documents and is
handled by :func:`pipeline.analyze.finding.build_finding`; this module refuses
schema-1 metadata explicitly instead of inventing a class for it.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

CLASS_CWE = {
    "stack-buffer-overflow": "CWE-121",
    "heap-buffer-overflow": "CWE-122",
    "null-pointer-dereference": "CWE-476",
    "use-after-free": "CWE-416",
    "uncontrolled-format-string": "CWE-134",
}


class UnsupportedInput(ValueError):
    """The metadata or the view cannot support a class-specific finding."""


def _parse_hex(value: Any, label: str) -> int:
    if not isinstance(value, str) or not value:
        raise UnsupportedInput(f"{label} must be a non-empty hex string")
    try:
        return int(value, 16)
    except ValueError as exc:
        raise UnsupportedInput(f"{label} is not hexadecimal: {value!r}") from exc


def _parse_bytes(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise UnsupportedInput(f"{label} must be a non-empty hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise UnsupportedInput(f"{label} is not hexadecimal: {value!r}") from exc


def _declared_class(contract: dict, manifest: dict) -> tuple[str, str]:
    """Return the class and CWE both frozen documents agree on."""
    contract_class = contract.get("defect_class")
    manifest_class = manifest.get("defect_class")
    if contract_class != manifest_class:
        raise UnsupportedInput(
            "contract and manifest disagree on defect_class: "
            f"{contract_class!r} != {manifest_class!r}"
        )
    defect_class = contract_class
    if not isinstance(defect_class, str) or defect_class not in CLASS_CWE:
        raise UnsupportedInput(f"unsupported defect class: {defect_class!r}")

    contract_cwe = contract.get("cwe")
    manifest_cwe = manifest.get("cwe")
    if contract_cwe != manifest_cwe:
        raise UnsupportedInput(
            f"contract and manifest disagree on cwe: {contract_cwe!r} != {manifest_cwe!r}"
        )
    expected_cwe = CLASS_CWE[defect_class]
    if contract_cwe != expected_cwe:
        raise UnsupportedInput(
            f"class {defect_class} requires {expected_cwe}, metadata declares {contract_cwe!r}"
        )
    return defect_class, contract_cwe


def _declared_function(contract: dict, manifest: dict) -> str:
    contract_function = contract.get("target_function")
    manifest_function = manifest.get("target_function")
    if contract_function and manifest_function and contract_function != manifest_function:
        raise UnsupportedInput(
            "contract and manifest disagree on target_function: "
            f"{contract_function!r} != {manifest_function!r}"
        )
    function = manifest_function or contract_function or "handle"
    if not isinstance(function, str) or not function:
        raise UnsupportedInput("the metadata declares no target function")
    return function


def _find_instruction(view: dict, address: int) -> dict | None:
    for instruction in view.get("instructions", []):
        if not isinstance(instruction, dict):
            raise UnsupportedInput("the disassembly view contains a malformed instruction")
        try:
            instruction_address = int(instruction["address"], 16)
        except (KeyError, TypeError, ValueError) as exc:
            raise UnsupportedInput(
                "the disassembly view contains an unreadable instruction address"
            ) from exc
        if instruction_address == address:
            return instruction
    return None


def _parameter_rows(parameters: Any) -> list[dict[str, str]]:
    if not isinstance(parameters, dict):
        raise UnsupportedInput("contract.stated_criteria.parameters must be an object")
    rows: list[dict[str, str]] = []
    for key in sorted(parameters):
        value = parameters[key]
        rendered = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        rows.append({"label": str(key), "value": rendered})
    return rows


def _check_function_extent(view: dict, function: str, site_address: int, fixture_id: str) -> None:
    functions = view.get("functions")
    if not isinstance(functions, dict) or function not in functions:
        return
    extent = functions[function]
    start = _parse_hex(extent.get("address"), f"functions.{function}.address")
    size = extent.get("size")
    if not isinstance(size, int) or size <= 0:
        raise UnsupportedInput(f"functions.{function}.size must be a positive integer")
    if not start <= site_address < start + size:
        raise UnsupportedInput(
            f"{fixture_id}: defect site {hex(site_address)} is outside {function} "
            f"({hex(start)}+{size})"
        )


def build_finding(view: dict, contract: dict, manifest: dict) -> dict:
    """Return a schema-valid ``FindingV2`` for the declared class and site."""
    if manifest.get("schema_version") not in (2, 3) or contract.get("schema_version") != 2:
        raise UnsupportedInput(
            "build_finding expects schema-2 or schema-3 metadata; the legacy "
            "schema-1 fixture uses pipeline.analyze.finding.build_finding"
        )

    fixture_id = contract.get("fixture_id")
    manifest_fixture_id = manifest.get("fixture_id")
    if not isinstance(fixture_id, str) or not fixture_id or manifest_fixture_id != fixture_id:
        raise UnsupportedInput(
            "contract and manifest disagree on fixture_id: "
            f"{fixture_id!r} != {manifest_fixture_id!r}"
        )

    defect_class, cwe = _declared_class(contract, manifest)
    roles = manifest.get("roles")
    if roles is not None and not isinstance(roles, dict):
        raise UnsupportedInput(f"{fixture_id}: manifest roles must be an object")
    function = _declared_function(contract, manifest)

    site = manifest.get("defect_site")
    if not isinstance(site, dict):
        raise UnsupportedInput(f"{fixture_id}: the manifest has no defect_site object")
    if site.get("kind") != "call":
        raise UnsupportedInput(
            f"{fixture_id}: defect_site.kind must be 'call', got {site.get('kind')!r}"
        )
    site_hex = site.get("address")
    site_address = _parse_hex(site_hex, "defect_site.address")
    site_bytes = _parse_bytes(site.get("bytes"), "defect_site.bytes")
    target = site.get("target")
    if not isinstance(target, str) or not target:
        raise UnsupportedInput("defect_site.target must be a non-empty string")
    target_address = _parse_hex(site.get("target_vaddr"), "defect_site.target_vaddr")

    instruction = _find_instruction(view, site_address)
    if instruction is None:
        raise UnsupportedInput(
            f"{fixture_id}: defect site {hex(site_address)} is not in the disassembly view"
        )

    raw_instruction_bytes = instruction.get("bytes", "")
    if not isinstance(raw_instruction_bytes, str):
        raise UnsupportedInput("the disassembly view instruction has no byte string")
    instruction_bytes = _parse_bytes(
        raw_instruction_bytes.replace(" ", ""), "instruction.bytes"
    )
    if instruction_bytes != site_bytes:
        raise UnsupportedInput(
            f"{fixture_id}: site bytes {instruction_bytes.hex()} do not match the manifest "
            f"({site_bytes.hex()})"
        )
    if instruction.get("mnemonic") != "call":
        raise UnsupportedInput(f"{fixture_id}: defect site {site_hex} is not a call")
    if len(site_bytes) != 5 or site_bytes[0] != 0xE8:
        raise UnsupportedInput(
            f"{fixture_id}: defect site bytes are not a 5-byte relative call: "
            f"{site_bytes.hex()}"
        )
    decoded_target = site_address + len(site_bytes) + int.from_bytes(
        site_bytes[1:], "little", signed=True
    )
    if decoded_target != target_address:
        raise UnsupportedInput(
            f"{fixture_id}: site {site_hex} targets {hex(decoded_target)}, "
            f"manifest declares {hex(target_address)}"
        )

    op_str = instruction.get("op_str", "")
    op_tokens = str(op_str).split()
    if not op_tokens:
        raise UnsupportedInput(f"{fixture_id}: the call at {site_hex} has no rendered target")
    rendered_target = _parse_hex(op_tokens[0], "instruction.op_str")
    if rendered_target != decoded_target:
        raise UnsupportedInput(
            f"{fixture_id}: the disassembly renders the call target as {op_str!r}, "
            f"expected {hex(decoded_target)}"
        )

    _check_function_extent(view, function, site_address, fixture_id)

    stated_criteria = contract.get("stated_criteria")
    if not isinstance(stated_criteria, dict):
        raise UnsupportedInput("contract.stated_criteria must be an object")
    class_evidence = [
        {"label": "site", "value": instruction["address"]},
        {"label": "call target", "value": f"{target} ({hex(target_address)})"},
        {"label": "class", "value": defect_class},
        *_parameter_rows(stated_criteria.get("parameters", {})),
    ]

    view_sha256 = hashlib.sha256(json.dumps(view, sort_keys=True).encode("utf-8")).hexdigest()
    evidence = [
        (
            f"{function} issues a {len(site_bytes)}-byte call at {instruction['address']} "
            f"to {target} ({hex(target_address)})"
        ),
        (
            f"the site bytes {site_bytes.hex()} match fixture-manifest.json and decode to "
            f"{hex(decoded_target)}"
        ),
        f"the frozen metadata declares {defect_class} ({cwe})",
    ]

    finding = {
        "schema_version": 3 if roles else 2,
        "fixture_id": fixture_id,
        "defect_class": defect_class,
        "cwe": cwe,
        "function": function,
        "address": instruction["address"],
        "instruction": f"{instruction['mnemonic']} {target}",
        "confidence": 1.0,
        "status": "confirmed_by_analysis",
        "evidence": evidence,
        "view_sha256": view_sha256,
        "class_evidence": class_evidence,
        "notes": (
            "Located deterministically from the disassembly view and the frozen "
            "metadata; not a verdict."
        ),
    }
    if roles:
        finding["roles"] = roles
    return finding
