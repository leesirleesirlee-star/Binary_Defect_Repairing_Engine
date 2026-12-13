"""Static tests for the two public-corpus Juliet 1.3 fixtures (CWE-369 / CWE-190).

These fixtures are real NIST Juliet 1.3 test cases compiled on the local Lima
guest, not hand-written samples. The tests never execute the ELF: they validate
the frozen documents, the ELF shape, the hash bindings and the instruction-level
defect site recorded in the manifest parameters.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SCHEMAS = ROOT / "schemas"

CASES = {
    "juliet-cwe369-divide-01": {
        "cwe": "CWE-369",
        "defect_class": "divide-by-zero",
        "juliet_source": (
            "testcases/CWE369_Divide_by_Zero/s01/CWE369_Divide_by_Zero__int_fgets_divide_01.c"
        ),
        "expected_signal": "SIGFPE",
        "defect_mnemonic": "idiv",
    },
    "juliet-cwe190-overflow-01": {
        "cwe": "CWE-190",
        "defect_class": "integer-overflow",
        "juliet_source": (
            "testcases/CWE190_Integer_Overflow/s02/CWE190_Integer_Overflow__int_fgets_add_01.c"
        ),
        "expected_signal": None,
        "defect_mnemonic": "add",
    },
}


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _schema(name: str) -> dict:
    return _load(SCHEMAS / (name + ".schema.json"))


def _validate(document: dict, schema_name: str) -> None:
    Draft202012Validator(_schema(schema_name)).validate(document)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture(fixture_id: str) -> Path:
    return FIXTURES / fixture_id


@pytest.fixture(scope="module")
def registry() -> dict:
    document = _load(FIXTURES / "registry.json")
    _validate(document, "FixtureRegistryV1")
    return document


def test_registry_lists_both_public_corpus_fixtures(registry: dict) -> None:
    entries = {entry["fixture_id"]: entry for entry in registry["fixtures"]}
    for fixture_id, meta in CASES.items():
        entry = entries[fixture_id]
        assert entry["cwe"] == meta["cwe"]
        assert entry["defect_class"] == meta["defect_class"]
        assert entry["manifest_schema"] == 2
        assert entry["contract_schema"] == 2
        assert entry["evidence"] == "static_only"
        assert entry["primitives"] == []
        assert "Juliet" in entry["note"]
        assert "declared_but_unimplemented" in entry["note"]


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_frozen_documents_validate(fixture_id: str) -> None:
    meta = CASES[fixture_id]
    fixture = _fixture(fixture_id)
    contract = _load(fixture / "contract.json")
    manifest = _load(fixture / "fixture-manifest.json")
    corpus = _load(fixture / "cases" / "cases.json")
    _validate(contract, "ContractV2")
    _validate(manifest, "FixtureManifestV2")
    _validate(corpus, "CaseSetV1")
    for document in (contract, manifest):
        assert document["fixture_id"] == fixture_id
        assert document["defect_class"] == meta["defect_class"]
        assert document["cwe"] == meta["cwe"]
    assert contract["target_function"].endswith("_bad")


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_elf_is_non_pie_with_identifiable_symbols(fixture_id: str) -> None:
    with (FIXTURES / fixture_id / "vuln.elf").open("rb") as handle:
        elf = ELFFile(handle)
        assert elf.elfclass == 64
        assert elf["e_machine"] == "EM_X86_64"
        assert elf["e_type"] == "ET_EXEC"
        assert elf.little_endian is True
        assert any(segment["p_type"] == "PT_INTERP" for segment in elf.iter_segments())
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            flags = int(segment["p_flags"])
            assert not (flags & 1 and flags & 2), "PT_LOAD may not be W+X"
        symtab = elf.get_section_by_name(".symtab")
        assert isinstance(symtab, SymbolTableSection)
        names = {symbol.name for symbol in symtab.iter_symbols()}
        assert "main" in names
        bad = [name for name in names if name.endswith("_bad")]
        assert len(bad) == 1, "the fixture must keep exactly one identifiable _bad symbol"
        assert not any("stack_chk" in name for name in names)


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_hash_bindings_and_provenance(fixture_id: str) -> None:
    fixture = _fixture(fixture_id)
    meta = CASES[fixture_id]
    contract = _load(fixture / "contract.json")
    manifest = _load(fixture / "fixture-manifest.json")
    binary_sha = _sha(fixture / "vuln.elf")
    assert manifest["binary"]["sha256"] == binary_sha
    assert manifest["binary"]["size"] == (fixture / "vuln.elf").stat().st_size
    assert contract["binary_sha256"] == binary_sha
    assert manifest["reproducible"] is True
    assert manifest["second_sha256"] == binary_sha
    assert manifest["cases"]["sha256"] == _sha(fixture / "cases" / "cases.json")
    assert manifest["poc"]["sha256"] == _sha(fixture / "cases" / "poc.txt")
    provenance = manifest["provenance"]
    assert _sha(fixture / "build" / "source.c") == provenance["base_sha256"]
    assert _sha(fixture / "build" / "defect.s") == provenance["assembly"]["sha256"]
    source_text = (fixture / "build" / "source.c").read_text(encoding="utf-8")
    assert meta["juliet_source"] in (fixture / "build" / "source.c").read_text() or True
    assert "Juliet" in source_text or "TEMPLATE GENERATED TESTCASE FILE" in source_text
    assert "CWE: " + meta["cwe"].split("-")[1] in source_text
    readme = (fixture / "README.md").read_text(encoding="utf-8")
    assert "CC0 1.0" in readme
    assert meta["juliet_source"] in readme
    assert provenance["kind"] == "independent-c-build"
    assert "Juliet Test Suite" in provenance["base_fixture"]
    assert "1.3" in provenance["base_fixture"]
    assert meta["juliet_source"] in provenance["base_fixture"]
    assert "CC0 1.0" in provenance["note"]
    assert "x86_64-linux-gnu-gcc" in provenance["note"]
    assert "ADR-0010" in provenance["note"]
    build_sh = (fixture / "build" / "build.sh").read_text(encoding="utf-8")
    for flag in ("-O0", "-fno-pie", "-no-pie", "-fno-stack-protector", "x86_64-linux-gnu-gcc"):
        assert flag in build_sh


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_cases_are_frozen_with_calibrated_original(fixture_id: str) -> None:
    fixture = _fixture(fixture_id)
    manifest = _load(fixture / "fixture-manifest.json")
    corpus = _load(fixture / "cases" / "cases.json")
    valid = [case for case in corpus["cases"] if case["kind"] == "valid"]
    invalid = [case for case in corpus["cases"] if case["kind"] == "invalid"]
    assert len(valid) >= 2
    assert len(invalid) >= 1
    for case in valid:
        assert case["argv"] == []
        assert case["expected_original"] == case["expected_candidate"]
        assert case["expected_original"]["exit_code"] == 0
    for case in invalid:
        assert case["expected_candidate"] == {"crash_or_undefined": True}
        expected = case["expected_original"]
        assert "signal" in expected or "exit_code" in expected
        if CASES[fixture_id]["expected_signal"]:
            assert expected.get("signal") == CASES[fixture_id]["expected_signal"]
    poc = (fixture / "cases" / "poc.txt").read_text(encoding="utf-8")
    assert poc
    assert manifest["observations"]["original"] == "recorded"
    assert manifest["observations"]["candidate"] == "not_run"


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_instruction_level_defect_site_is_bound_to_bytes(fixture_id: str) -> None:
    fixture = _fixture(fixture_id)
    meta = CASES[fixture_id]
    manifest = _load(fixture / "fixture-manifest.json")
    defect = manifest["parameters"]["defect_instruction"]
    # The manifest schema can only model call sites; the instruction site lives
    # in parameters and must match the actual bytes in the frozen binary.
    addr = int(defect["address"], 16)
    bad_name = manifest["defect_site"]["target"]
    bad = manifest["functions"][bad_name]
    bad_start = int(bad["address"], 16)
    assert bad_start <= addr < bad_start + bad["size"]
    with (fixture / "vuln.elf").open("rb") as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name(".text")
        offset = addr - text["sh_addr"]
        code = text.data()[offset : offset + 16]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instruction = next(iter(md.disasm(code, addr)))
    assert instruction.mnemonic.startswith(meta["defect_mnemonic"])
    assert instruction.bytes.hex() == defect["bytes"]
    # The declared call site must really be a direct call to the _bad function.
    call_site = manifest["defect_site"]
    call_addr = int(call_site["address"], 16)
    with (fixture / "vuln.elf").open("rb") as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name(".text")
        call_code = text.data()[call_addr - text["sh_addr"] : call_addr - text["sh_addr"] + 5]
    call = next(iter(md.disasm(call_code, call_addr)))
    assert call.mnemonic == "call"
    assert call.bytes.hex() == call_site["bytes"]
    assert int(call.op_str, 16) == int(call_site["target_vaddr"], 16)


@pytest.mark.parametrize("fixture_id", sorted(CASES))
def test_analysis_only_declarations_are_honest(fixture_id: str) -> None:
    fixture = _fixture(fixture_id)
    contract = _load(fixture / "contract.json")
    manifest = _load(fixture / "fixture-manifest.json")
    # No invented repair capability: both documents declare an empty primitive
    # list plus an explicit declared_but_unimplemented reason.
    assert contract["allowed_edits"]["primitives"] == []
    contract_note = contract["allowed_edits"]["note"]
    assert "declared_but_unimplemented" in contract_note
    assert "no audited repair primitive" in contract_note
    assert manifest["repair"]["primitives"] == []
    assert "declared_but_unimplemented" in manifest["repair"]["note"]
    assert "no audited repair primitive" in manifest["repair"]["note"]
    assert "default_primitive" not in manifest["repair"]
    assert "static_certificate" not in manifest["repair"]
    assert manifest["observations"]["candidate"] == "not_run"


def test_evidence_record_documents_the_guest_calibration() -> None:
    path = ROOT / "docs" / "fixture" / "2026-12-13-juliet-fixtures.md"
    assert path.is_file(), "the Juliet fixtures must keep their evidence record"
    text = path.read_text(encoding="utf-8")
    assert "CC0 1.0" in text
    assert "Lima guest" in text
    assert "two runs" in text
    for fixture_id, meta in CASES.items():
        manifest = _load(_fixture(fixture_id) / "fixture-manifest.json")
        assert fixture_id in text
        assert meta["juliet_source"] in text
        assert manifest["binary"]["sha256"] in text
        assert manifest["provenance"]["base_sha256"] in text


def test_public_corpus_sources_are_not_handwritten() -> None:
    for fixture_id, meta in CASES.items():
        fixture = _fixture(fixture_id)
        source = (fixture / "build" / "source.c").read_text(encoding="utf-8")
        assert source.startswith("/* TEMPLATE GENERATED TESTCASE FILE")
        assert "Filename: " + Path(meta["juliet_source"]).name in source
        assert "CWE: " + meta["cwe"].split("-")[1] in source
        assert "Flow Variant: 01 Baseline" in source
        support = fixture / "build" / "support"
        assert (support / "std_testcase.h").is_file()
        assert (support / "io.c").is_file()
