"""Encoding tests for the shared x86-64 encoder.

The encoder is the only place where machine code is produced for the repair
primitives and for the new fixtures.  These tests decode its output with
capstone and compare it with the listing, so a wrong opcode fails here instead
of in a guest run.
"""

from __future__ import annotations

import struct

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from pipeline.repair.asm64 import AsmError, assemble

BASE = 0x401C00
EXTERNALS = {
    "strcpy@plt": 0x401060,
    "puts@plt": 0x401070,
    "fprintf@plt": 0x401080,
    "stderr": 0x404040,
}


def _decode(source: str, base: int = BASE) -> list[tuple[str, str]]:
    program = assemble(source, base_vaddr=base, externals=EXTERNALS)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    return [(insn.mnemonic, insn.op_str) for insn in md.disasm(program.blob, base)]


def test_null_guard_sequence_decodes_as_written() -> None:
    source = """
guard:
    test rdi, rdi
    je .Lreject
    jmp strcpy@plt
.Lreject:
    mov edi, 2
    lea rsi, [rip+msg]
    mov edx, 4
    mov eax, 1
    syscall
.Lexit:
    mov eax, 231
    mov edi, 1
    syscall
    ud2
msg:
    db "ERR\\n"
"""
    decoded = _decode(source)
    assert decoded[0] == ("test", "rdi, rdi")
    assert decoded[1][0] == "je"
    assert decoded[2] == ("jmp", "0x401060")
    assert ("syscall", "") in decoded
    assert ("ud2", "") in decoded


def test_capacity_scan_uses_the_index_register() -> None:
    decoded = _decode(
        """
guard:
    xor eax, eax
.Lscan:
    cmp byte ptr [rsi+rax], 0
    je .Lvalid
    inc eax
    cmp eax, 32
    jb .Lscan
.Lvalid:
    jmp strcpy@plt
"""
    )
    assert decoded[1] == ("cmp", "byte ptr [rsi + rax], 0")
    assert decoded[4] == ("cmp", "eax, 0x20")
    assert decoded[5][0] == "jb"


def test_cmp_register_against_register_encodes() -> None:
    # cmp r/m64, r64 = 39 /r (REX.W). The relational predicate IR needs this for
    # the (< (+ a b) a) overflow-check shape, which compares a computed value
    # against a live register rather than an immediate.
    decoded = _decode("cmp rax, rbx\ncmp rdx, rcx\n")
    assert decoded[0] == ("cmp", "rax, rbx")
    assert decoded[1] == ("cmp", "rdx, rcx")


def test_overflow_check_sequence_assembles() -> None:
    decoded = _decode(
        """
    lea rax, [rdi+rsi]
    cmp rax, rdi
    jb .Loverflow
.Loverflow:
    nop
"""
    )
    assert decoded[0] == ("lea", "rax, [rdi + rsi]")
    assert decoded[1] == ("cmp", "rax, rdi")
    assert decoded[2][0] == "jb"


def test_rip_relative_data_address_matches_the_label() -> None:
    source = """
guard:
    lea rsi, [rip+literal]
    jmp fprintf@plt
literal:
    db "%s\\x00"
"""
    program = assemble(source, base_vaddr=BASE, externals=EXTERNALS)
    literal = program.labels["literal"]
    displacement = struct.unpack_from("<i", program.blob, 3)[0]
    assert literal == BASE + program.size - 3
    assert BASE + 7 + displacement == literal
    assert program.blob[-3:] == b"%s\x00"


def test_call_and_jmp_rel32_targets_are_externals() -> None:
    program = assemble(
        "call strcpy@plt\njmp fprintf@plt\n",
        base_vaddr=BASE,
        externals=EXTERNALS,
    )
    call_target = BASE + 5 + struct.unpack_from("<i", program.blob, 1)[0]
    jmp_target = BASE + 10 + struct.unpack_from("<i", program.blob, 6)[0]
    assert call_target == 0x401060
    assert jmp_target == 0x401080


def test_immediate_forms_and_alignment_pad() -> None:
    program = assemble(
        """
    mov eax, 231
    mov r8, -1
    add rdi, 0xfe0
    sub rsp, 8
    align 8, 0x90
""",
        base_vaddr=BASE,
    )
    assert len(program.blob) % 8 == 0
    assert program.blob[-1] == 0x90
    assert b"\x48\x81\xc7\xe0\x0f\x00\x00" in program.blob


@pytest.mark.parametrize(
    "source",
    [
        "frobnicate rax\n",
        "jmp not_defined\n",
        "call 0x1234\n",
        "mov [rbp-8], rdi\n",
        "mov rax, ymm0\n",
        "push eax\n",
    ],
)
def test_unsupported_forms_raise(source: str) -> None:
    with pytest.raises(AsmError):
        assemble(source, base_vaddr=BASE, externals=EXTERNALS)


def test_assembly_is_deterministic() -> None:
    source = "mov rsi, rdi\nmov rdx, 1\njmp fprintf@plt\n"
    first = assemble(source, base_vaddr=BASE, externals=EXTERNALS)
    second = assemble(source, base_vaddr=BASE, externals=EXTERNALS)
    assert first.blob == second.blob
    assert first.labels == second.labels
