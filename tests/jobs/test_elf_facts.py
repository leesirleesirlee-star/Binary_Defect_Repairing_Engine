"""Static ELF admission facts tests (WS2a analysis boundary)."""

from __future__ import annotations

import struct
from pathlib import Path

from pipeline.jobs.elf_facts import analyze_elf_facts, classify_elf

ROOT = Path(__file__).resolve().parents[2]


def minimal_elf(**overrides: int) -> bytes:
    """A small valid ELF64 little-endian x86-64 ET_EXEC with one PT_LOAD."""
    ident = b"\x7fELF" + bytes([2, 1, 1, int(overrides.get("osabi", 0))]) + bytes(8)
    ehdr = struct.pack(
        "<HHIQQQIHHHHHH",
        int(overrides.get("etype", 2)),
        int(overrides.get("machine", 62)),
        int(overrides.get("e_version", 1)),
        int(overrides.get("entry", 0x401000)),
        int(overrides.get("phoff", 64)),
        0,
        0,
        64,
        int(overrides.get("phentsize", 56)),
        int(overrides.get("phnum", 1)),
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        int(overrides.get("p_offset", 0)),
        int(overrides.get("p_vaddr", 0x400000)),
        0x400000,
        int(overrides.get("p_filesz", 120)),
        int(overrides.get("p_memsz", 120)),
        int(overrides.get("p_align", 0x1000)),
    )
    return ident + ehdr + phdr


def test_minimal_elf_is_supported() -> None:
    data = minimal_elf()
    facts = analyze_elf_facts(data)
    assert facts["recognized"] is True
    assert facts["class"] == "ELF64"
    assert facts["endianness"] == "little"
    assert facts["machine"] == "EM_X86_64"
    assert facts["type"] == "ET_EXEC"
    assert facts["os_abi"] == "System V"
    assert facts["header_valid"] is True
    assert facts["program_headers_valid"] is True
    assert facts["segments_valid"] is True
    assert facts["truncated"] is False
    assert facts["section_headers_present"] is False  # stripped, still valid
    assert classify_elf(facts) == ("supported", [])


def test_registry_fixture_is_supported_by_actual_bytes() -> None:
    data = (ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf").read_bytes()
    facts = analyze_elf_facts(data)
    assert facts["recognized"] and facts["header_valid"]
    assert facts["section_headers_present"] is True
    assert classify_elf(facts) == ("supported", [])


def test_non_elf_and_corrupt_bytes_are_invalid() -> None:
    for data in (b"not an elf", b"\x7fEL"):
        facts = analyze_elf_facts(data)
        kind, reasons = classify_elf(facts)
        assert kind == "invalid"
        assert reasons
        assert facts["recognized"] is False
    short_elf = analyze_elf_facts(b"\x7fELF" + b"\x00" * 10)
    assert short_elf["recognized"] is True and short_elf["truncated"] is True
    assert classify_elf(short_elf)[0] == "invalid"
    # ELF magic but truncated 64-byte header
    truncated = minimal_elf()[:40]
    kind, reasons = classify_elf(analyze_elf_facts(truncated))
    assert kind == "invalid" and "elf_truncated" in reasons
    # program header table points beyond EOF
    bad_ph = minimal_elf(phoff=120)
    kind, reasons = classify_elf(analyze_elf_facts(bad_ph))
    assert kind == "invalid"
    assert "elf_truncated" in reasons or "elf_invalid_headers" in reasons
    # PT_LOAD file range extends beyond EOF
    out_of_bounds = minimal_elf(p_filesz=200, p_memsz=200)
    kind, reasons = classify_elf(analyze_elf_facts(out_of_bounds))
    assert kind == "invalid" and "elf_invalid_segments" in reasons
    # p_filesz > p_memsz
    bad_sizes = minimal_elf(p_filesz=120, p_memsz=64)
    kind, reasons = classify_elf(analyze_elf_facts(bad_sizes))
    assert kind == "invalid" and "elf_invalid_segments" in reasons


def test_overlapping_load_segments_are_invalid() -> None:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 64, 0, 0,
                       64, 56, 2, 0, 0, 0)
    ph1 = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 80, 80, 0x1000)
    ph2 = struct.pack("<IIQQQQQQ", 1, 5, 60, 0x400000, 0x400000, 80, 80, 0x1000)
    data = ident + ehdr + ph1 + ph2
    kind, reasons = classify_elf(analyze_elf_facts(data))
    assert kind == "invalid" and "elf_invalid_segments" in reasons


def test_well_formed_elfs_outside_matrix_are_unsupported() -> None:
    cases = [
        (minimal_elf(etype=3), "elf_unsupported_type"),          # ET_DYN/PIE
        (minimal_elf(etype=1), "elf_unsupported_type"),          # ET_REL
        (minimal_elf(machine=183), "elf_unsupported_machine"),   # AArch64
        (minimal_elf(osabi=9), "elf_unsupported_os_abi"),        # FreeBSD
    ]
    for data, reason in cases:
        kind, reasons = classify_elf(analyze_elf_facts(data))
        assert kind == "unsupported", data[:8]
        assert reason in reasons, (reason, reasons)
    # ELF32 minimal header is well-formed but unsupported class
    ident32 = b"\x7fELF" + bytes([1, 1, 1, 0]) + bytes(8)
    ehdr32 = struct.pack("<HHIIIIIHHHHHH", 2, 3, 1, 0x8048000, 52, 0, 0,
                         52, 32, 1, 0, 0, 0)
    ph32 = struct.pack("<IIIIIIII", 1, 0, 0x8048000, 0x8048000, 84, 84, 5, 0x1000)
    kind, reasons = classify_elf(analyze_elf_facts(ident32 + ehdr32 + ph32))
    assert kind == "unsupported" and "elf_unsupported_class" in reasons
    # big-endian ELF64 header (well formed) is unsupported endianness
    ident_be = b"\x7fELF" + bytes([2, 2, 1, 0]) + bytes(8)
    ehdr_be = struct.pack(">HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 64, 0, 0,
                          64, 56, 1, 0, 0, 0)
    ph_be = struct.pack(">IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    kind, reasons = classify_elf(analyze_elf_facts(ident_be + ehdr_be + ph_be))
    assert kind == "unsupported" and "elf_unsupported_endianness" in reasons


def test_section_headers_missing_is_not_invalid() -> None:
    stripped = minimal_elf()
    facts = analyze_elf_facts(stripped)
    assert facts["section_headers_present"] is False
    assert classify_elf(facts)[0] == "supported"

def test_non_current_e_version_is_invalid() -> None:
    data = minimal_elf(e_version=2)
    facts = analyze_elf_facts(data)
    kind, reasons = classify_elf(facts)
    assert kind == "invalid"
    assert "elf_invalid_headers" in reasons


def test_normal_et_rel_without_program_headers_is_unsupported() -> None:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, 0, 0,
        64, 0, 0, 0, 0, 0,
    )
    data = ident + ehdr
    facts = analyze_elf_facts(data)
    assert facts["header_valid"] is True
    assert facts["program_headers_valid"] is True
    assert facts["segments_valid"] is True
    assert facts["truncated"] is False
    assert facts["type"] == "ET_REL"
    assert facts["section_headers_present"] is False
    kind, reasons = classify_elf(facts)
    assert kind == "unsupported"
    assert "elf_unsupported_type" in reasons

