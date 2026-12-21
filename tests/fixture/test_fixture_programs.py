"""Program-shape tests for the four builder fixtures.

The fixtures cannot be executed on this host, so their control flow is pinned
down here: the listed instruction sequence, the call targets, and the syscall
setup are exactly what the fixture README and the contract claim. These are
construction checks, not guest evidence.
"""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
MULTICLASS = ("heap-overflow-01", "null-deref-01", "use-after-free-01", "format-string-01")


def _manifest(fixture_id: str) -> dict:
    return json.loads(
        (FIXTURES / fixture_id / "fixture-manifest.json").read_text(encoding="utf-8")
    )


def _bytes_at(data: bytes, vaddr: int, size: int) -> bytes:
    with BytesIO(data) as fh:
        elf = ELFFile(fh)
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = int(segment["p_vaddr"])
            if start <= vaddr and vaddr + size <= start + int(segment["p_filesz"]):
                offset = int(segment["p_offset"]) + (vaddr - start)
                return data[offset : offset + size]
    raise AssertionError(f"vaddr {vaddr:#x} is not file-backed")


def _program(fixture_id: str) -> list[tuple[str, str]]:
    manifest = _manifest(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    address = int(manifest["functions"]["handle"]["address"], 16)
    size = manifest["functions"]["handle"]["size"]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return [
        (insn.mnemonic, insn.op_str)
        for insn in md.disasm(_bytes_at(binary, address, size), address)
    ]


def _calls(program: list[tuple[str, str]]) -> list[str]:
    return [operand for mnemonic, operand in program if mnemonic == "call"]


def test_heap_program_shape() -> None:
    manifest = _manifest("heap-overflow-01")
    program = _program("heap-overflow-01")
    assert ("mov", "eax, 9") in program  # mmap
    assert ("mov", "eax, 0xa") in program  # mprotect
    assert ("lea", "rdi, [r12 + 0x1000]") in program  # guard page
    assert ("lea", "rdi, [r12 + 0xfe0]") in program  # buffer at page boundary
    assert _calls(program) == [
        manifest["symbols"]["strcpy@plt"],
        manifest["symbols"]["puts@plt"],
    ]
    assert program.count(("syscall", "")) == 2


def test_null_deref_program_shape() -> None:
    manifest = _manifest("null-deref-01")
    program = _program("null-deref-01")
    # Revision 2: the 32-byte buffer is allocated below rsp, so a call return
    # address cannot overlap it (revision 1 crashed on the 31-byte valid case).
    assert ("sub", "rsp, 0x20") in program
    assert ("lea", "rdx, [rbp - 0x20]") in program
    # Revision 2: a bounded scan stops at the first NUL and never reads past it;
    # the long path then selects the NULL destination.
    assert ("xor", "ecx, ecx") in program
    assert ("cmp", "byte ptr [rdi + rcx], 0") in program
    assert ("cmp", "ecx, 0x20") in program
    assert any(mnemonic == "jb" for mnemonic, _ in program)
    assert ("xor", "edx, edx") in program  # NULL destination on the long path
    assert _calls(program) == [
        manifest["symbols"]["strcpy@plt"],
        manifest["symbols"]["puts@plt"],
    ]


def test_use_after_free_program_shape() -> None:
    manifest = _manifest("use-after-free-01")
    program = _program("use-after-free-01")
    calls = _calls(program)
    assert calls[0] == manifest["symbols"]["strcpy@plt"]
    assert calls[1] == manifest["symbols"]["puts@plt"]
    assert calls[2] == manifest["defect_site"]["target_vaddr"]  # release
    assert calls[3] == manifest["symbols"]["puts@plt"]  # the use-after-free read
    assert ("mov", "eax, 0xb") in program  # munmap inside release


def test_format_string_program_shape() -> None:
    manifest = _manifest("format-string-01")
    program = _program("format-string-01")
    assert ("mov", "rsi, rdi") in program  # argv becomes the format
    assert ("mov", "rdx, 1") in program  # deliberately bogus variadic slot
    assert any(
        mnemonic == "mov" and operand.startswith("rdi, qword ptr [rip")
        for mnemonic, operand in program
    )
    assert _calls(program) == [manifest["defect_site"]["target_vaddr"]]


@pytest.mark.parametrize("fixture_id", MULTICLASS)
def test_main_calls_the_relocated_handle(fixture_id: str) -> None:
    manifest = _manifest(fixture_id)
    binary = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    with BytesIO(binary) as fh:
        elf = ELFFile(fh)
        symtab = elf.get_section_by_name(".symtab")
        main = next(s for s in symtab.iter_symbols() if s.name == "main")
        data = _bytes_at(binary, int(main["st_value"]), int(main["st_size"]))
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        handle = int(manifest["functions"]["handle"]["address"], 16)
        targets = []
        for insn in md.disasm(data, int(main["st_value"])):
            if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
                targets.append(int(insn.op_str, 16))
    assert handle in targets, f"main does not call handle at {handle:#x}: {targets}"
