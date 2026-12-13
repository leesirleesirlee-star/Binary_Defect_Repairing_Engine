"""Contract test for the #211 defect_site kinds (call | store).

The manifest must be able to record an instruction-level store site without
lying about ``kind``: a ``store`` site carries its decoded instruction and the
semantic roles (base/index/bound/element), and must not carry the call-site
``target``/``target_vaddr`` fields. The ``call`` shape is unchanged.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads(
    (ROOT / "schemas" / "FixtureManifestV2.schema.json").read_text(encoding="utf-8")
)
#: The site has its own object schema inside the manifest; validate the site
#: against that subschema directly (a full manifest needs every other required
#: section, which these cases do not exercise).
SITE_SCHEMA = SCHEMA["properties"]["defect_site"]
VALIDATOR = Draft202012Validator(SITE_SCHEMA)


def _call_site() -> dict:
    return {
        "kind": "call",
        "address": "0x4010f0",
        "bytes": "e8cbffffff",
        "target": "strcpy@plt",
        "target_vaddr": "0x4010c0",
    }


def _store_site() -> dict:
    return {
        "kind": "store",
        "address": "0x40130d",
        "bytes": "c74485c001000000",
        "instruction": "movl $0x1,-0x40(%rbp,%rax,4)",
        "function": "CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_01_bad",
        "confidence": "auto-source-line",
        "reason": None,
        "roles": {
            "base": "-0x40(%rbp)",
            "index": "rax",
            "bound": 10,
            "element": "int",
            "array_bytes": 40,
        },
        "source_line": 47,
    }


def _errors(site: dict) -> list:
    return list(VALIDATOR.iter_errors(site))


def test_schema_is_valid() -> None:
    Draft202012Validator.check_schema(SCHEMA)


def test_call_site_is_unchanged() -> None:
    assert _errors(_call_site()) == []


def test_store_site_is_accepted() -> None:
    assert _errors(_store_site()) == []


def test_call_site_still_requires_target() -> None:
    site = _call_site()
    site.pop("target")
    assert _errors(site)


def test_call_site_still_requires_target_vaddr() -> None:
    site = _call_site()
    site.pop("target_vaddr")
    assert _errors(site)


@pytest.mark.parametrize("missing", ["instruction", "roles"])
def test_store_site_requires_instruction_and_roles(missing: str) -> None:
    site = _store_site()
    site.pop(missing)
    assert _errors(site)


def test_unknown_kind_is_refused() -> None:
    site = _store_site()
    site["kind"] = "load"
    assert _errors(site)


def test_store_roles_must_be_semantic_names() -> None:
    site = _store_site()
    site["roles"] = {"RAX": "index"}
    assert _errors(site)


def test_confidence_is_a_closed_set() -> None:
    site = _store_site()
    site["confidence"] = "vibes"
    assert _errors(site)


def test_unknown_field_is_refused() -> None:
    site = _store_site()
    site["operands"] = {"destination": "rax"}
    assert _errors(site)


@pytest.mark.parametrize("field", ["target", "target_vaddr"])
def test_store_site_forbids_call_site_fields(field: str) -> None:
    """`additionalProperties: false` only rejects *unknown* keys; target and
    target_vaddr are known properties, so the store branch must exclude them
    explicitly or a mixed call/store record would validate (#216 review)."""
    site = _store_site()
    site[field] = "strcpy@plt" if field == "target" else "0x4010c0"
    assert _errors(site)


@pytest.mark.parametrize("field", ["instruction", "roles"])
def test_call_site_forbids_store_site_fields(field: str) -> None:
    site = _call_site()
    site[field] = "movl $0x1,(%rax)" if field == "instruction" else {"index": "rax"}
    assert _errors(site)
