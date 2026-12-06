"""Tests for the multi-class analysis layer: function-aware view and ``FindingV2``.

The four multi-class fixtures declare their class in schema-2 metadata; the
legacy ``stack-overflow-01`` fixture keeps its schema-1 documents and its
schema-1 finding, so it is validated against ``FindingV1`` by design.
"""

from __future__ import annotations

import copy
import json
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path

import jsonschema
import pytest

from pipeline.analyze import build_disassembly_view
from pipeline.analyze.__main__ import main
from pipeline.analyze.detect import UnsupportedInput
from pipeline.analyze.detect import build_finding as build_class_finding
from pipeline.analyze.finding import build_finding as build_legacy_finding

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SCHEMAS = ROOT / "schemas"

MULTICLASS = (
    "heap-overflow-01",
    "null-deref-01",
    "use-after-free-01",
    "format-string-01",
)
ALL_FIXTURES = ("stack-overflow-01", *MULTICLASS)


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _manifest(fixture_id: str) -> dict:
    return _load_json(FIXTURES / fixture_id / "fixture-manifest.json")


def _contract(fixture_id: str) -> dict:
    return _load_json(FIXTURES / fixture_id / "contract.json")


def _registry_entry(fixture_id: str) -> dict:
    registry = _load_json(FIXTURES / "registry.json")
    for entry in registry["fixtures"]:
        if entry["fixture_id"] == fixture_id:
            return entry
    raise AssertionError(f"{fixture_id} is missing from fixtures/registry.json")


def _expected_handle(fixture_id: str) -> str:
    return "0x401176" if fixture_id == "stack-overflow-01" else "0x401400"


def _finding_for(fixture_id: str, view: dict) -> dict:
    manifest_doc = _manifest(fixture_id)
    if manifest_doc["schema_version"] in (2, 3):
        return build_class_finding(view, _contract(fixture_id), manifest_doc)
    return build_legacy_finding(view, fixture_id)


@pytest.fixture(scope="module")
def views() -> dict[str, dict]:
    return {
        fixture_id: build_disassembly_view(FIXTURES / fixture_id / "vuln.elf")
        for fixture_id in ALL_FIXTURES
    }


@pytest.fixture()
def out_dir() -> Iterator[Path]:
    """A writable output directory under the gitignored ``var/`` tree."""
    path = ROOT / "var" / f"test-multiclass-{uuid.uuid4().hex}"
    path.mkdir(parents=True, exist_ok=True)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.mark.parametrize("fixture_id", ALL_FIXTURES)
def test_view_lists_handle_and_main(fixture_id: str, views: dict) -> None:
    functions = views[fixture_id]["functions"]
    assert functions["handle"]["address"] == _expected_handle(fixture_id)
    assert functions["main"]["address"] == "0x4011a8"
    assert functions["handle"]["size"] > 0
    if _manifest(fixture_id)["schema_version"] in (2, 3):
        assert functions["handle"] == _manifest(fixture_id)["functions"]["handle"]


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_handle_is_disassembled_through_the_segment_mapping(
    fixture_id: str, views: dict
) -> None:
    view = views[fixture_id]
    text = next(section for section in view["sections"] if section["name"] == ".text")
    text_end = int(text["vaddr"], 16) + text["size"]
    handle = view["functions"]["handle"]
    handle_start = int(handle["address"], 16)
    assert handle_start >= text_end

    handle_instructions = [
        instruction
        for instruction in view["instructions"]
        if handle_start <= int(instruction["address"], 16) < handle_start + handle["size"]
    ]
    assert handle_instructions
    assert int(handle_instructions[0]["address"], 16) == handle_start


@pytest.mark.parametrize("fixture_id", ALL_FIXTURES)
def test_view_contains_the_defect_site(fixture_id: str, views: dict) -> None:
    manifest_doc = _manifest(fixture_id)
    instructions = {
        instruction["address"]: instruction for instruction in views[fixture_id]["instructions"]
    }
    if "defect_site" in manifest_doc:
        site = manifest_doc["defect_site"]["address"]
        assert site in instructions
        assert instructions[site]["mnemonic"] == "call"
        assert (
            instructions[site]["bytes"].replace(" ", "")
            == manifest_doc["defect_site"]["bytes"]
        )
    else:
        site = manifest_doc["strcpy_call"]["address"]
        assert site in instructions
        assert instructions[site]["mnemonic"] == "call"


@pytest.mark.parametrize("fixture_id", ALL_FIXTURES)
def test_finding_matches_the_frozen_metadata(fixture_id: str, views: dict) -> None:
    manifest_doc = _manifest(fixture_id)
    contract_doc = _contract(fixture_id)
    entry = _registry_entry(fixture_id)
    finding = _finding_for(fixture_id, views[fixture_id])

    assert finding["fixture_id"] == fixture_id
    assert finding["function"] == contract_doc["target_function"]
    if manifest_doc["schema_version"] in (2, 3):
        assert finding["schema_version"] == manifest_doc["schema_version"]
        assert finding["address"] == manifest_doc["defect_site"]["address"]
        assert finding["defect_class"] == manifest_doc["defect_class"]
        assert (
            finding["defect_class"]
            == contract_doc["defect_class"]
            == entry["defect_class"]
        )
        assert finding["cwe"] == contract_doc["cwe"] == entry["cwe"]
    else:
        assert finding["schema_version"] == 1
        assert finding["address"] == manifest_doc["strcpy_call"]["address"]
        assert finding["cwe"] == entry["cwe"]


@pytest.mark.parametrize("fixture_id", ALL_FIXTURES)
def test_finding_document_validates(fixture_id: str, views: dict) -> None:
    finding = _finding_for(fixture_id, views[fixture_id])
    schema_name = (
        "FindingV3"
        if finding["schema_version"] == 3
        else ("FindingV2" if finding["schema_version"] == 2 else "FindingV1")
    )
    schema = _load_json(SCHEMAS / f"{schema_name}.schema.json")
    jsonschema.validate(finding, schema)


def test_view_documents_validate_with_functions(views: dict) -> None:
    schema = _load_json(SCHEMAS / "DisassemblyViewV1.schema.json")
    for fixture_id in ALL_FIXTURES:
        jsonschema.validate(views[fixture_id], schema)


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_class_evidence_records_site_target_class_and_parameters(
    fixture_id: str, views: dict
) -> None:
    manifest_doc = _manifest(fixture_id)
    contract_doc = _contract(fixture_id)
    finding = _finding_for(fixture_id, views[fixture_id])
    rows = {row["label"]: row["value"] for row in finding["class_evidence"]}

    assert rows["site"] == manifest_doc["defect_site"]["address"]
    assert rows["class"] == contract_doc["defect_class"]
    assert rows["call target"].startswith(manifest_doc["defect_site"]["target"])
    assert manifest_doc["defect_site"]["target_vaddr"] in rows["call target"]
    for key, value in contract_doc["stated_criteria"]["parameters"].items():
        rendered = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
        assert rows[key] == rendered


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_tampered_site_bytes_are_unsupported(fixture_id: str, views: dict) -> None:
    manifest_doc = copy.deepcopy(_manifest(fixture_id))
    manifest_doc["defect_site"]["bytes"] = "e9" + manifest_doc["defect_site"]["bytes"][2:]
    with pytest.raises(UnsupportedInput):
        build_class_finding(views[fixture_id], _contract(fixture_id), manifest_doc)


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_wrong_fixture_id_is_unsupported(fixture_id: str, views: dict) -> None:
    manifest_doc = copy.deepcopy(_manifest(fixture_id))
    manifest_doc["fixture_id"] = "not-this-fixture"
    with pytest.raises(UnsupportedInput):
        build_class_finding(views[fixture_id], _contract(fixture_id), manifest_doc)


def test_unknown_class_is_unsupported(views: dict) -> None:
    fixture_id = "null-deref-01"
    manifest_doc = copy.deepcopy(_manifest(fixture_id))
    manifest_doc["defect_class"] = "integer-overflow"
    with pytest.raises(UnsupportedInput):
        build_class_finding(views[fixture_id], _contract(fixture_id), manifest_doc)


def test_missing_site_is_unsupported(views: dict) -> None:
    fixture_id = "null-deref-01"
    manifest_doc = copy.deepcopy(_manifest(fixture_id))
    manifest_doc["defect_site"]["address"] = "0x401000"
    with pytest.raises(UnsupportedInput):
        build_class_finding(views[fixture_id], _contract(fixture_id), manifest_doc)


def test_legacy_metadata_is_refused_by_the_multiclass_path(views: dict) -> None:
    fixture_id = "stack-overflow-01"
    with pytest.raises(UnsupportedInput):
        build_class_finding(views[fixture_id], _contract(fixture_id), _manifest(fixture_id))


def test_cli_fixture_dir_writes_finding_v3(out_dir: Path) -> None:
    fixture_id = "null-deref-01"
    out = out_dir / "analysis"
    assert main(["--fixture-dir", str(FIXTURES / fixture_id), "--out-dir", str(out)]) == 0

    view = _load_json(out / "disassembly.json")
    finding = _load_json(out / "finding.json")
    assert finding["schema_version"] == 3
    assert finding["roles"] == {"destination": "rdi", "source": "rsi"}
    assert finding["address"] == _manifest(fixture_id)["defect_site"]["address"]
    assert view["functions"]["handle"]["address"] == "0x401400"
    jsonschema.validate(finding, _load_json(SCHEMAS / "FindingV3.schema.json"))


def test_cli_fixture_dir_resolves_the_legacy_fixture(out_dir: Path) -> None:
    out = out_dir / "analysis"
    assert (
        main(["--fixture-dir", str(FIXTURES / "stack-overflow-01"), "--out-dir", str(out)])
        == 0
    )
    finding = _load_json(out / "finding.json")
    assert finding["schema_version"] == 1
    assert finding["address"] == "0x401194"
    jsonschema.validate(finding, _load_json(SCHEMAS / "FindingV1.schema.json"))


def test_cli_legacy_mode_is_unchanged(out_dir: Path) -> None:
    out = out_dir / "analysis"
    argv = [
        "--elf",
        str(FIXTURES / "stack-overflow-01" / "vuln.elf"),
        "--fixture-id",
        "stack-overflow-01",
        "--out-dir",
        str(out),
    ]
    assert main(argv) == 0
    finding = _load_json(out / "finding.json")
    assert finding["address"] == "0x401194"
    assert finding["frame"]["buf_rbp_offset"] == "-0x20"
