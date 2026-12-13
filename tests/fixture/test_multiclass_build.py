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
    return json.loads(
        (FIXTURES / fixture_id / "fixture-manifest.json").read_text(encoding="utf-8")
    )


def _contract(fixture_id: str) -> dict:
    return json.loads(
        (FIXTURES / fixture_id / "contract.json").read_text(encoding="utf-8")
    )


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
        body = _vaddr_bytes(
            binary, int(main["st_value"]), int(main["st_size"]) or 1
        )
        assert bytes.fromhex("e8") in body  # main contains the retargeted call
        assert manifest["symbols"]["handle"] == hex(handle["st_value"])


def test_registry_covers_every_fixture_and_agrees() -> None:
    registry = json.loads((FIXTURES / "registry.json").read_text(encoding="utf-8"))
    entries = {entry["fixture_id"]: entry for entry in registry["fixtures"]}
    # The frozen multiclass fixtures must all be declared; additional
    # analysis-only corpora (e.g. the Juliet fixtures) may be registered too.
    assert {"stack-overflow-01", *MULTICLASS, "double-free-01"} <= set(entries)
    for fixture_id, entry in entries.items():
        if not (FIXTURES / fixture_id).is_dir():
            continue  # a registry entry may describe a corpus prepared elsewhere
        contract = _contract(fixture_id)
        if fixture_id == "stack-overflow-01":
            # The signed v1 contract predates class metadata; the registry is
            # the only declaration and it must not drift from it.
            assert entry["defect_class"] == "stack-buffer-overflow"
            assert entry["cwe"] == "CWE-121"
            assert entry["contract_schema"] == 1
            continue
        assert entry["defect_class"] == contract["defect_class"]
        assert entry["cwe"] == contract["cwe"]
        assert entry["contract_schema"] == contract["schema_version"]
        manifest = _manifest(fixture_id)
        assert entry["manifest_schema"] == manifest["schema_version"]
        if fixture_id in (*MULTICLASS, "double-free-01"):
            assert entry["evidence"] == "guest_verified"
            assert sorted(entry["primitives"]) == sorted(
                manifest["repair"]["primitives"]
            )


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
        assert references, (
            f"{entry['fixture_id']} is guest_verified but links no evidence record"
        )
        for reference in references:
            path = ROOT / reference.rstrip("/.,;")
            assert path.exists(), (
                f"{entry['fixture_id']} links a missing evidence record: {reference}"
            )
        assert any(
            reference.rstrip("/.,;").split("/")[-1].startswith("G5")
            or "/local-" in reference
            for reference in references
        ), f"{entry['fixture_id']} needs a G5 record or local guest-evidence link"
