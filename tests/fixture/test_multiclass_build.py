"""Build-fact tests for the four multi-class fixtures.

They prove the checked-in ELF is exactly what the checked-in listing produces,
that the contract binds to the binary bytes, that the reserved R-X range is
untouched, and that the registry agrees with the per-fixture metadata.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
MULTICLASS = (
    "heap-overflow-01",
    "null-deref-01",
    "use-after-free-01",
    "format-string-01",
    "over-read-01",
)
BUILDER_PATH = FIXTURES / "_builder" / "build.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("fixture_builder", BUILDER_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def builder():
    return _load_builder()


def _manifest(fixture_id: str) -> dict:
    return json.loads((FIXTURES / fixture_id / "fixture-manifest.json").read_text(encoding="utf-8"))


def _contract(fixture_id: str) -> dict:
    return json.loads((FIXTURES / fixture_id / "contract.json").read_text(encoding="utf-8"))


SCHEMAS = ROOT / "schemas"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / (name + ".schema.json")).read_text(encoding="utf-8"))


def _validate(document: dict, schema_name: str) -> None:
    from jsonschema import Draft202012Validator

    Draft202012Validator(_schema(schema_name)).validate(document)


#: Fixtures whose repair path is audited and evidenced. This set is asserted by
#: exact equality below: a registry edit may not silently drop or add a repair
#: claim. Public-corpus analysis-only fixtures are a separate evidence branch.
REPAIRABLE = {"stack-overflow-01", *MULTICLASS, "double-free-01"}


def _vaddr_bytes(data: bytes, vaddr: int, size: int) -> bytes:
    from io import BytesIO

    with BytesIO(data) as fh:
        elf = ELFFile(fh)
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = int(segment["p_vaddr"])
            end = start + int(segment["p_filesz"])
            if start <= vaddr and vaddr + size <= end:
                offset = int(segment["p_offset"]) + (vaddr - start)
                return data[offset : offset + size]
    raise AssertionError(f"vaddr {vaddr:#x} is not file-backed")


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_builder_output_is_current_and_deterministic(fixture_id: str, builder) -> None:
    fixture = FIXTURES / fixture_id
    manifest = builder.build(fixture, check_only=True)
    assert manifest == _manifest(fixture_id)


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_contract_binds_to_the_built_binary(fixture_id: str) -> None:
    manifest = _manifest(fixture_id)
    contract = _contract(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    assert hashlib.sha256(binary).hexdigest() == manifest["binary"]["sha256"]
    assert contract["binary_sha256"] == manifest["binary"]["sha256"]
    assert contract["defect_class"] == manifest["defect_class"]
    assert contract["cwe"] == manifest["cwe"]
    assert contract["fixture_id"] == fixture_id


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_reserved_range_is_zero_and_holds_no_function(fixture_id: str) -> None:
    manifest = _manifest(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    start = int(manifest["reserved_range"]["start"], 16)
    end = int(manifest["reserved_range"]["end"], 16)
    assert _vaddr_bytes(binary, start, end - start) == b"\x00" * (end - start)

    handle = int(manifest["functions"]["handle"]["address"], 16)
    assert handle + manifest["functions"]["handle"]["size"] <= start
    assert manifest["defect_site"]["address"] != hex(handle)


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_defect_site_bytes_and_target_match_the_manifest(fixture_id: str) -> None:
    manifest = _manifest(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    site = int(manifest["defect_site"]["address"], 16)
    raw = bytes.fromhex(manifest["defect_site"]["bytes"])
    assert _vaddr_bytes(binary, site, len(raw)) == raw
    assert raw[0] == 0xE8
    target = site + len(raw) + int.from_bytes(raw[1:5], "little", signed=True)
    assert hex(target) == manifest["defect_site"]["target_vaddr"]


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_handle_symbol_and_main_call_agree(fixture_id: str) -> None:
    manifest = _manifest(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    from io import BytesIO

    with BytesIO(binary) as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab")
        symbols = {symbol.name: symbol for symbol in symtab.iter_symbols() if symbol.name}
        handle = symbols["handle"]
        assert handle["st_value"] == int(manifest["functions"]["handle"]["address"], 16)
        assert handle["st_size"] == manifest["functions"]["handle"]["size"]

        main = symbols["main"]
        body = _vaddr_bytes(binary, int(main["st_value"]), int(main["st_size"]) or 1)
        assert bytes.fromhex("e8") in body  # main contains the retargeted call
        assert manifest["symbols"]["handle"] == hex(handle["st_value"])


def test_registry_covers_every_fixture_and_agrees() -> None:
    registry = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    _validate(registry, "FixtureRegistryV1")
    entries = {entry["fixture_id"]: entry for entry in registry["fixtures"]}

    signed = {
        fixture_id for fixture_id, entry in entries.items() if entry["evidence"] == "signed_g1_g4"
    }
    guest_verified = {
        fixture_id for fixture_id, entry in entries.items() if entry["evidence"] == "guest_verified"
    }
    static_only = {
        fixture_id for fixture_id, entry in entries.items() if entry["evidence"] == "static_only"
    }

    # The repairable fixtures stay an exact set: no silent extra or missing
    # repair claim, and the two repairable evidence kinds partition it.
    assert signed == {"stack-overflow-01"}
    assert guest_verified == set(MULTICLASS) | {"double-free-01"}
    assert signed | guest_verified == REPAIRABLE
    # Additional public-corpus analysis-only corpora are allowed, but every
    # registry row must name a real fixture directory and is validated below.
    assert set(entries) == REPAIRABLE | static_only

    for fixture_id, entry in entries.items():
        fixture = FIXTURES / fixture_id
        assert fixture.is_dir(), f"registry entry without fixture directory: {fixture_id}"
        contract = _contract(fixture_id)
        manifest = _manifest(fixture_id)

        # Both documents validate against the schema version they declare.
        if entry["contract_schema"] == 2:
            _validate(contract, "ContractV2")
            assert entry["defect_class"] == contract["defect_class"]
            assert entry["cwe"] == contract["cwe"]
        else:
            _validate(contract, "ContractV1")
        if entry["manifest_schema"] == 2:
            _validate(manifest, "FixtureManifestV2")
        else:
            _validate(manifest, "FixtureManifestV1")
        assert entry["contract_schema"] == contract["schema_version"]
        assert entry["manifest_schema"] == manifest["schema_version"]
        if entry["manifest_schema"] == 2:
            assert entry["defect_class"] == manifest["defect_class"]
            assert entry["cwe"] == manifest["cwe"]

        # Hash binding: registry -> contract -> manifest -> committed bytes.
        binary = fixture / "vuln.elf"
        binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        assert manifest["binary"]["sha256"] == binary_sha
        assert manifest["binary"]["size"] == binary.stat().st_size
        if entry["contract_schema"] == 2:
            assert contract["binary_sha256"] == binary_sha
        assert (
            manifest["cases"]["sha256"]
            == hashlib.sha256((fixture / "cases" / "cases.json").read_bytes()).hexdigest()
        )
        assert (
            manifest["poc"]["sha256"]
            == hashlib.sha256((fixture / "cases" / "poc.txt").read_bytes()).hexdigest()
        )
        sums = {}
        for line in (fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            sums[name] = digest
        assert "vuln.elf" in sums
        for name, digest in sums.items():
            assert hashlib.sha256((fixture / name).read_bytes()).hexdigest() == digest

        if entry["evidence"] != "static_only":
            if entry["manifest_schema"] == 2:
                assert sorted(entry["primitives"]) == sorted(manifest["repair"]["primitives"])
            continue

        # static_only branch: the registry must not invent a repair capability,
        # and the "no audited primitive" reason must be explicit in the frozen
        # documents instead of being skipped.
        assert entry["primitives"] == []
        assert manifest["repair"]["primitives"] == []
        assert "default_primitive" not in manifest["repair"]
        assert "static_certificate" not in manifest["repair"]
        assert contract["allowed_edits"]["primitives"] == []
        reason = " ".join(
            [
                entry.get("note", ""),
                manifest["repair"].get("note", ""),
                contract["allowed_edits"].get("note", ""),
            ]
        )
        assert "declared_but_unimplemented" in reason
        assert "no audited repair primitive" in reason
        evidence_refs = re.findall(r"docs/fixture/[A-Za-z0-9_./-]+", entry.get("note", ""))
        assert evidence_refs, f"{fixture_id} is static_only but links no evidence record"
        for reference in evidence_refs:
            assert (ROOT / reference.rstrip("/.,;")).is_file(), reference


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_sha256sums_lists_the_committed_artifacts(fixture_id: str) -> None:
    fixture = FIXTURES / fixture_id
    sums = {}
    for line in (fixture / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    assert set(sums) == {
        "vuln.elf",
        "cases/cases.json",
        "cases/poc.txt",
        "build/handle.s",
        "fixture-manifest.json",
    }
    for name, digest in sums.items():
        assert hashlib.sha256((fixture / name).read_bytes()).hexdigest() == digest


def test_registry_records_g5_evidence_links_for_guest_verified_fixtures() -> None:
    """#108: every guest_verified registry entry links a real G5 evidence record."""
    registry_path = FIXTURES / "registry.json"
    raw = registry_path.read_bytes()
    assert raw.endswith(b"\n"), "fixtures/registry.json must end with a newline"
    registry = json.loads(raw)
    for entry in registry["fixtures"]:
        if entry.get("evidence") != "guest_verified":
            continue
        note = entry.get("note", "")
        references = re.findall(r"docs/plan/evidence/[A-Za-z0-9_./-]+", note)
        assert references, f"{entry['fixture_id']} is guest_verified but links no evidence record"
        for reference in references:
            path = ROOT / reference.rstrip("/.,;")
            assert path.exists(), (
                f"{entry['fixture_id']} links a missing evidence record: {reference}"
            )
        assert any(
            reference.rstrip("/.,;").split("/")[-1].startswith("G5") or "/local-" in reference
            for reference in references
        ), f"{entry['fixture_id']} needs a G5 record or local guest-evidence link"
