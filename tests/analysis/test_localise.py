"""Tests for the crash-to-call-site localiser (issue #100).

Two layers:

* synthetic ELF images built by _build_elf prove the decoder rules in isolation
  (E8 detection, PLT layouts, symbol tables, skips, malformed input);
* the committed crash contexts captured by guest/capture_crash.py prove the five
  frozen fixture manifests' expected sites end to end.

The localiser is never given a frozen manifest: the tests only compare its
output with the sites recorded here from the fixtures' manifests.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest

from pipeline.analyze.localise import (
    LocaliseError,
    localise_crash,
    localise_format_string,
    localise_index_source,
    localise_store_site,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
CRASH_EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12"
FALLBACK_CRASHES = Path("/tmp/crashes")

#: Frozen manifest sites the localiser must derive from the captured crashes.
EXPECTED_PRIMARY = {
    "null-deref-01": ("0x401432", "strcpy@plt"),
    "heap-overflow-01": ("0x401451", "strcpy@plt"),
    "format-string-01": ("0x401417", "fprintf@plt"),
    "over-read-01": ("0x40145e", "puts@plt"),
    "use-after-free-01": ("0x401469", "puts@plt"),
}

# -- synthetic ELF image ----------------------------------------------------

_ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
_SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
_SYMBOL = struct.Struct("<IBBHQQ")
_RELA = struct.Struct("<QQq")

_ELF_IDENT = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
_ET_EXEC = 2
_ET_DYN = 3
_PT_LOAD = 1
_PF_X = 0x5
_PF_R = 0x4
_SHT_PROGBITS = 1
_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_RELA = 4
_SHT_DYNSYM = 11
_SHF_ALLOC_EXEC = 0x6
_JUMP_SLOT = 7

_CODE_BASE = 0x401000
_PLT_BASE = 0x401000  # classic layout: PLT0 then one 16-byte stub per entry
_PLT_SEC_BASE = 0x401060  # CET layout: one 16-byte stub per entry
_TEXT_BASE = 0x401100
_HANDLE = 0x4011E0

_SITE_PLT_SEC = _TEXT_BASE + 0x00
_SITE_HANDLE = _TEXT_BASE + 0x10
_SITE_NEAREST = _TEXT_BASE + 0x20
_SITE_NOP = _TEXT_BASE + 0x30
_SITE_OUTSIDE = _TEXT_BASE + 0x40
_SITE_CLASSIC_PLT = _TEXT_BASE + 0x50


def _align(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) // alignment * alignment


def _call(site: int, target: int) -> bytes:
    return b"\xe8" + struct.pack("<i", target - (site + 5))


def _build_elf(*, elf_type: int = _ET_EXEC, include_plt_sec: bool = True) -> bytes:
    """Build a minimal ET_EXEC/ET_DYN image with PLT, symtab and call sites."""
    code = bytearray(0x400)
    text = bytearray(0x100)
    for site, target in (
        (_SITE_PLT_SEC, _PLT_SEC_BASE),
        (_SITE_HANDLE, _HANDLE),
        (_SITE_NEAREST, _HANDLE + 4),
        (_SITE_OUTSIDE, 0x500000),
        (_SITE_CLASSIC_PLT, _PLT_BASE + 0x10),
    ):
        offset = site - _TEXT_BASE
        text[offset : offset + 5] = _call(site, target)
    code[0x100:0x200] = text  # .text lives at vaddr 0x401100

    dynstr = b"\x00strcpy\x00puts\x00fprintf\x00"
    dynsym_offsets = {"strcpy": 1, "puts": 8, "fprintf": 13}
    dynsym = bytearray(24)
    for name in ("strcpy", "puts", "fprintf"):
        dynsym += _SYMBOL.pack(dynsym_offsets[name], 0x12, 0, 0, 0, 0)
    relocations = bytearray()
    for index in range(1, 4):
        relocations += _RELA.pack(0x404000 + index * 8, (index << 32) | _JUMP_SLOT, 0)

    section_names = [".plt"]
    if include_plt_sec:
        section_names.append(".plt.sec")
    section_names += [".text", ".dynsym", ".dynstr", ".rela.plt", ".symtab", ".strtab", ".shstrtab"]
    section_index = {name: position + 1 for position, name in enumerate(section_names)}

    strtab = b"\x00handle\x00"
    symtab = bytearray(24) + _SYMBOL.pack(1, 0x12, 0, section_index[".text"], _HANDLE, 0x10)

    shstrtab = b"\x00" + b"".join(name.encode() + b"\x00" for name in section_names)
    shstrtab_offsets = {}
    cursor = 1
    for name in section_names:
        shstrtab_offsets[name] = cursor
        cursor += len(name) + 1

    # Section data blocks are placed sequentially from file offset 0x3000.
    data_offset = 0x3000
    placements: dict[str, int] = {}
    blocks: list[tuple[int, bytes]] = []
    for name, data, alignment in (
        (".dynsym", bytes(dynsym), 8),
        (".dynstr", dynstr, 1),
        (".rela.plt", bytes(relocations), 8),
        (".symtab", bytes(symtab), 8),
        (".strtab", strtab, 1),
        (".shstrtab", shstrtab, 1),
    ):
        data_offset = _align(data_offset, alignment)
        placements[name] = data_offset
        blocks.append((data_offset, data))
        data_offset += len(data)
    block_sizes = {offset: len(data) for offset, data in blocks}

    sections: list[tuple] = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]  # SHN_UNDEF
    sections.append(
        (
            shstrtab_offsets[".plt"],
            _SHT_PROGBITS,
            _SHF_ALLOC_EXEC,
            _PLT_BASE,
            0x1000,
            0x40,
            0,
            0,
            16,
            16,
        )
    )
    if include_plt_sec:
        sections.append(
            (
                shstrtab_offsets[".plt.sec"],
                _SHT_PROGBITS,
                _SHF_ALLOC_EXEC,
                _PLT_SEC_BASE,
                0x1060,
                0x30,
                0,
                0,
                16,
                16,
            )
        )
    sections.append(
        (
            shstrtab_offsets[".text"],
            _SHT_PROGBITS,
            _SHF_ALLOC_EXEC,
            _TEXT_BASE,
            0x1100,
            0x100,
            0,
            0,
            16,
            0,
        )
    )
    section_meta = {
        ".dynsym": (_SHT_DYNSYM, section_index[".dynstr"], 24),
        ".dynstr": (_SHT_STRTAB, 0, 0),
        ".rela.plt": (_SHT_RELA, section_index[".dynsym"], 24),
        ".symtab": (_SHT_SYMTAB, section_index[".strtab"], 24),
        ".strtab": (_SHT_STRTAB, 0, 0),
        ".shstrtab": (_SHT_STRTAB, 0, 0),
    }
    for name in (".dynsym", ".dynstr", ".rela.plt", ".symtab", ".strtab", ".shstrtab"):
        sh_type, link, entsize = section_meta[name]
        offset = placements[name]
        sections.append(
            (
                shstrtab_offsets[name],
                sh_type,
                0,
                0,
                offset,
                block_sizes[offset],
                link,
                0,
                1 if sh_type == _SHT_STRTAB else 8,
                entsize,
            )
        )

    assert len(sections) == len(section_names) + 1

    header_size = _ELF_HEADER.size
    phoff = header_size
    phnum = 2
    out = bytearray(header_size + _PROGRAM_HEADER.size * phnum)
    out += b"\x00" * (0x1000 - len(out))
    out += b"\x00" * 0x40  # .plt at 0x401000 (file offset 0x1000)
    out += b"\x00" * 0x20  # gap up to .plt.sec at 0x401060
    out += b"\x00" * 0x30  # .plt.sec at 0x401060 (or padding when absent)
    out += b"\x00" * (0x1100 - len(out))  # pad to .text
    out += bytes(code[0x100:0x200])  # .text at file offset 0x1100
    out += b"\x00" * (0x2000 - len(out))
    out += bytes(b"\xe8" + b"\x00" * 0xFF)  # R-only segment at 0x402000
    for offset, block in blocks:
        out += b"\x00" * (offset - len(out))
        out += block
    shoff = _align(len(out))
    out += b"\x00" * (shoff - len(out))
    for section in sections:
        out += _SECTION_HEADER.pack(*section)

    header = _ELF_HEADER.pack(
        _ELF_IDENT,
        elf_type,
        62,  # EM_X86_64
        1,  # EV_CURRENT
        _TEXT_BASE,
        phoff,
        shoff,
        0,
        header_size,
        _PROGRAM_HEADER.size,
        phnum,
        _SECTION_HEADER.size,
        len(sections),
        section_index[".shstrtab"],
    )
    out[0:header_size] = header
    rx_header = _PROGRAM_HEADER.pack(
        _PT_LOAD, _PF_X, 0x1000, _CODE_BASE, _CODE_BASE, 0x400, 0x400, 0x1000
    )
    ro_header = _PROGRAM_HEADER.pack(
        _PT_LOAD, _PF_R, 0x2000, 0x402000, 0x402000, 0x100, 0x100, 0x1000
    )
    out[phoff : phoff + _PROGRAM_HEADER.size] = rx_header
    out[phoff + _PROGRAM_HEADER.size : phoff + 2 * _PROGRAM_HEADER.size] = ro_header
    return bytes(out)


_SYNTHETIC_EXEC = _build_elf()
_SYNTHETIC_CLASSIC = _build_elf(include_plt_sec=False)
_SYNTHETIC_PIE = _build_elf(elf_type=_ET_DYN)


def _crash(
    stack_words: list[str],
    *,
    rip: str = "0x2aaaab123456",
    stack_base: str = "0x2aaaab2ab9c8",
) -> dict:
    return {
        "schema_version": 1,
        "elf": {"path": "synthetic.elf", "sha256": "00" * 32},
        "argv": ["A" * 32],
        "signal": "SIGSEGV",
        "signal_number": 11,
        "registers": {"rsp": stack_base, "rip": rip, "rbp": "0x2aaaab2ab9f0"},
        "stack_words": list(stack_words),
        "stack_base": stack_base,
        "captured_by": "unit-test fixture",
    }


# -- synthetic decoder tests ------------------------------------------------


def test_e8_call_targeting_plt_stub_is_localised() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401105"]))
    assert result["localized"] is True
    assert result["reason"] is None
    assert result["primary_call_site"] == "0x401100"
    assert result["primary_target_symbol"] == "strcpy@plt"
    assert result["candidates"] == [
        {
            "stack_index": 0,
            "return_address": "0x401105",
            "call_site": "0x401100",
            "target_vaddr": "0x401060",
            "target_symbol": "strcpy@plt",
            "symbol_source": "plt",
        }
    ]


def test_classic_plt_layout_is_mapped() -> None:
    result = localise_crash(_SYNTHETIC_CLASSIC, _crash(["0x401155"]))
    assert result["primary_call_site"] == "0x401150"
    assert result["primary_target_symbol"] == "strcpy@plt"
    assert result["candidates"][0]["symbol_source"] == "plt"


def test_exact_symbol_table_function_is_resolved() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401115"]))
    assert result["primary_call_site"] == "0x401110"
    assert result["primary_target_symbol"] == "handle"
    assert result["candidates"][0]["symbol_source"] == "symtab"


def test_nearest_symbol_is_marked_as_nearest() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401125"]))
    assert result["primary_call_site"] == "0x401120"
    assert result["primary_target_symbol"] == "handle"
    assert result["candidates"][0]["symbol_source"] == "nearest"


def test_no_e8_call_site_is_not_localised_and_carries_a_reason() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401135"]))
    assert result["localized"] is False
    assert result["candidates"] == []
    assert result["primary_call_site"] is None
    assert result["primary_target_symbol"] is None
    assert result["reason"] == "no E8 call site in stack words"


def test_empty_stack_words_are_not_localised() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash([]))
    assert result["localized"] is False
    assert result["reason"] == "no E8 call site in stack words"


def test_unresolvable_target_is_kept_with_a_null_symbol() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401145"]))
    candidate = result["candidates"][0]
    assert candidate["target_vaddr"] == "0x500000"
    assert candidate["target_symbol"] is None
    assert candidate["symbol_source"] is None
    assert result["localized"] is True
    assert result["primary_target_symbol"] is None


def test_duplicate_stack_words_yield_one_candidate() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401105", "0x401105", "0x401145"]))
    assert [candidate["call_site"] for candidate in result["candidates"]] == [
        "0x401100",
        "0x401140",
    ]
    assert result["primary_call_site"] == "0x401100"


def test_primary_is_the_smallest_stack_index() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x401125", "0x401105"]))
    assert [candidate["stack_index"] for candidate in result["candidates"]] == [0, 1]
    assert result["primary_call_site"] == "0x401120"


def test_zero_and_non_canonical_words_are_skipped() -> None:
    result = localise_crash(
        _SYNTHETIC_EXEC, _crash(["0x0", "0x2aaaab2abd69", "0xffffffffffffffff"])
    )
    assert result["localized"] is False


def test_non_executable_segment_is_skipped() -> None:
    # A real E8 byte sits at 0x402000, but that segment is read-only.
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x402005"]))
    assert result["localized"] is False


def test_word_outside_every_segment_is_skipped() -> None:
    result = localise_crash(_SYNTHETIC_EXEC, _crash(["0x10000"]))
    assert result["localized"] is False


def test_et_dyn_absolute_word_is_treated_as_already_absolute() -> None:
    result = localise_crash(_SYNTHETIC_PIE, _crash(["0x401105"]))
    assert result["localized"] is True
    assert result["primary_call_site"] == "0x401100"


def test_et_dyn_link_time_word_yields_no_candidate() -> None:
    result = localise_crash(_SYNTHETIC_PIE, _crash(["0x1105"]))
    assert result["localized"] is False


def test_result_shape_and_context_echo() -> None:
    result = localise_crash(
        _SYNTHETIC_EXEC,
        _crash(["0x401105"], rip="0x2aaaab47d9ff", stack_base="0x2aaaab2ab9c8"),
    )
    assert set(result) == {
        "schema_version",
        "signal",
        "crash_pc",
        "stack_base",
        "candidates",
        "primary_call_site",
        "primary_target_symbol",
        "localized",
        "reason",
    }
    assert result["schema_version"] == 1
    assert result["signal"] == "SIGSEGV"
    assert result["crash_pc"] == "0x2aaaab47d9ff"
    assert result["stack_base"] == "0x2aaaab2ab9c8"


# -- malformed input --------------------------------------------------------


def _valid_crash_object() -> dict:
    return _crash(["0x401105"])


def _registers_without(name: str) -> dict:
    crash = _valid_crash_object()
    del crash["registers"][name]
    return crash


_MALFORMED_CASES = [
    pytest.param(None, id="not-an-object"),
    pytest.param({}, id="empty-object"),
    pytest.param({**_valid_crash_object(), "schema_version": 2}, id="unsupported-schema"),
    pytest.param({**_valid_crash_object(), "signal": ""}, id="empty-signal"),
    pytest.param({**_valid_crash_object(), "registers": []}, id="registers-not-object"),
    pytest.param(_registers_without("rip"), id="missing-rip"),
    pytest.param(_registers_without("rsp"), id="missing-rsp"),
    pytest.param(
        {**_valid_crash_object(), "registers": {"rsp": "zz", "rip": "0x10"}},
        id="rsp-not-hex",
    ),
    pytest.param({**_valid_crash_object(), "stack_words": "0x401105"}, id="words-not-array"),
    pytest.param({**_valid_crash_object(), "stack_words": [123]}, id="word-not-string"),
    pytest.param({**_valid_crash_object(), "stack_words": ["0x401105", "nope"]}, id="word-not-hex"),
    pytest.param({**_valid_crash_object(), "stack_base": None}, id="missing-stack-base"),
    pytest.param({**_valid_crash_object(), "stack_base": "0xzz"}, id="stack-base-not-hex"),
]


@pytest.mark.parametrize("crash", _MALFORMED_CASES)
def test_malformed_crash_raises_localise_error(crash: object) -> None:
    with pytest.raises(LocaliseError, match="malformed crash context"):
        localise_crash(_SYNTHETIC_EXEC, crash)  # type: ignore[arg-type]


@pytest.mark.parametrize("elf_bytes", [b"", "not bytes", b"MZ" + b"\x00" * 128])
def test_bad_elf_bytes_raise_localise_error(elf_bytes: object) -> None:
    with pytest.raises(LocaliseError):
        localise_crash(elf_bytes, _valid_crash_object())  # type: ignore[arg-type]


# -- committed crash evidence ----------------------------------------------


def _crash_json(fixture_id: str) -> dict:
    for base in (CRASH_EVIDENCE, FALLBACK_CRASHES):
        path = base / f"{fixture_id}.json"
        if path.is_file():
            return json.loads(path.read_text())
    pytest.fail(
        f"no crash context for {fixture_id} in {CRASH_EVIDENCE} or {FALLBACK_CRASHES}; "
        "capture the failing case with guest/capture_crash.py and commit it under "
        f"{CRASH_EVIDENCE.name}/"
    )


@pytest.mark.parametrize(("fixture_id", "expected"), EXPECTED_PRIMARY.items())
def test_committed_crash_localises_the_frozen_primary_site(
    fixture_id: str, expected: tuple[str, str]
) -> None:
    crash = _crash_json(fixture_id)
    elf_bytes = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    assert hashlib.sha256(elf_bytes).hexdigest() == crash["elf"]["sha256"]
    result = localise_crash(elf_bytes, crash)
    call_site, target_symbol = expected
    assert result["localized"] is True
    assert result["reason"] is None
    assert result["primary_call_site"] == call_site
    assert result["primary_target_symbol"] == target_symbol


def test_committed_crash_contexts_carry_stack_words() -> None:
    for fixture_id in EXPECTED_PRIMARY:
        crash = _crash_json(fixture_id)
        assert crash["stack_words"], f"{fixture_id} has no captured stack words"


def test_use_after_free_primary_is_the_use_site_not_the_release_site() -> None:
    # The frozen repair site for the UAF fixture is the earlier release() call at
    # 0x401448; the crash itself happens at the later use site 0x401469, which is
    # what the stack can prove. The mismatch is documented, not forced.
    crash = _crash_json("use-after-free-01")
    elf_bytes = (FIXTURES / "use-after-free-01" / "vuln.elf").read_bytes()
    result = localise_crash(elf_bytes, crash)
    assert result["primary_call_site"] == "0x401469"
    assert result["primary_target_symbol"] == "puts@plt"
    assert result["primary_call_site"] != "0x401448"


# -- store-kind site localisation -------------------------------------------

#: File offset and virtual address of a spare .text slot (offset 0x60) the
#: synthetic image leaves free; no E8 call site is placed there.
_STORE_TEXT_OFFSET = 0x1160
_STORE_VA = 0x401160


def _elf_with_code_at_site(code: bytes) -> bytes:
    """Return the synthetic ET_EXEC with ``code`` placed at 0x401160."""
    out = bytearray(_SYNTHETIC_EXEC)
    out[_STORE_TEXT_OFFSET : _STORE_TEXT_OFFSET + len(code)] = code
    return bytes(out)


def test_store_instruction_at_rip_is_localised() -> None:
    elf = _elf_with_code_at_site(b"\x48\x89\x18")  # mov qword ptr [rax], rbx
    result = localise_store_site(elf, _crash([], rip="0x401160"))
    assert result["localized"] is True
    assert result["site_vaddr"] == "0x401160"
    assert result["instruction"] == "mov qword ptr [rax], rbx"
    assert result["length"] == 3
    assert result["bytes"] == "48 89 18"
    assert result["operands"] == {"destination": "rax", "source": "rbx"}


def test_store_immediate_at_rip_is_localised() -> None:
    elf = _elf_with_code_at_site(b"\xc7\x00\x01\x00\x00\x00")  # mov dword ptr [rax], 1
    result = localise_store_site(elf, _crash([], rip="0x401160"))
    assert result["localized"] is True
    assert result["length"] == 6
    assert result["operands"] == {"destination": "rax", "source": "1"}


def test_load_instruction_at_rip_is_not_a_store() -> None:
    elf = _elf_with_code_at_site(b"\x48\x8b\x18")  # mov rbx, qword ptr [rax]
    result = localise_store_site(elf, _crash([], rip="0x401160"))
    assert result["localized"] is False
    assert result["reason"] == "rip is not a store instruction"


def test_call_instruction_at_rip_is_not_a_store() -> None:
    result = localise_store_site(_SYNTHETIC_EXEC, _crash([], rip="0x401100"))
    assert result["localized"] is False
    assert result["reason"] == "rip is not a store instruction"


def test_store_site_outside_executable_segment_is_not_localised() -> None:
    result = localise_store_site(_SYNTHETIC_EXEC, _crash([], rip="0x402000"))
    assert result["localized"] is False
    assert result["reason"] == "rip is outside an executable segment"


# -- format-string (L4) static signal ---------------------------------------

_FPRINTF_PLT = _PLT_SEC_BASE + 2 * 16  # fprintf@plt is the 3rd PLT stub (0x401080)


def _elf_with_code_at_site(code: bytes) -> bytes:
    """Return the synthetic ET_EXEC with ``code`` placed at 0x401160."""
    out = bytearray(_SYNTHETIC_EXEC)
    out[0x1160 : 0x1160 + len(code)] = code
    return bytes(out)


def test_controlled_format_call_is_detected() -> None:
    # mov rsi, rax ; call fprintf@plt  -> format argument is user-controlled.
    code = b"\x48\x89\xc6" + _call(0x401163, _FPRINTF_PLT)
    result = localise_format_string(_elf_with_code_at_site(code))
    assert result["localized"] is True
    sites = [candidate["site_vaddr"] for candidate in result["candidates"]]
    assert "0x401163" in sites
    candidate = next(c for c in result["candidates"] if c["site_vaddr"] == "0x401163")
    assert candidate["function"] == "fprintf"
    assert candidate["format_register"] == "rsi"
    assert candidate["controlled"] is True


def test_constant_format_call_is_not_detected() -> None:
    # lea rsi, [rip + disp] ; call fprintf@plt  -> format is a constant string.
    code = b"\x48\x8d\x35\x34\x12\x00\x00" + _call(0x401167, _FPRINTF_PLT)
    result = localise_format_string(_elf_with_code_at_site(code))
    assert all(candidate["site_vaddr"] != "0x401167" for candidate in result["candidates"])


def test_no_controlled_format_call_is_not_localised() -> None:
    result = localise_format_string(_SYNTHETIC_EXEC)
    assert result["localized"] is False
    assert result["reason"] == "no controlled-format printf-family call"


# -- CWE-129 integer-index source (L4) signal ---------------------------------

_CWE129_FSCANF = ROOT / "benchmark" / "b-line" / "cases" / "juliet-cwe121-CWE129_fscanf-01"


def test_index_source_call_is_detected() -> None:
    elf = (_CWE129_FSCANF / "vuln.elf").read_bytes()
    result = localise_index_source(elf)
    assert result["localized"] is True
    functions = {candidate["function"] for candidate in result["candidates"]}
    assert functions & {"fscanf", "scanf", "atoi", "strtol"}


def test_no_index_source_call_is_not_localised() -> None:
    result = localise_index_source(_SYNTHETIC_EXEC)
    assert result["localized"] is False
    assert result["reason"] == "no integer-index source call"
