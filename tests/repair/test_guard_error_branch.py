"""Tests for #223-A reject semantics: error_branch (jump into the program's own error block)."""

from __future__ import annotations

from pathlib import Path

import pytest

from pipeline.repair.dsl import (
    DslError,
    _recover_error_block,
    compile_guard,
    compile_instruction_guard,
    reject_mode_certificate,
)
from pipeline.repair.elf64 import ELF64
from pipeline.repair.guard_intent import compile_guard_intent

GUARD = "test {destination}, {destination}\njnz .valid\n"
ROLES = {"destination": "rdi", "source": "rsi"}
MESSAGE = b"bad\n"
ENTRY = 0x401C00
SITE = 0x401417
TARGET = 0x401080
ERROR_BLOCK = 0x401461
ROOT = Path(__file__).resolve().parents[2]
MSG121 = b"ERROR: Array index is out-of-bounds.\n"


def test_error_branch_single_jump_without_message_or_syscalls() -> None:
    stub = compile_guard(
        GUARD,
        roles=ROLES,
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="error_branch",
        error_block_vaddr=ERROR_BLOCK,
    )
    assert stub.data_size == 0
    assert b"\x0f\x05" not in stub.blob and b"\x0f\x0b" not in stub.blob
    offset = stub.labels[".reject"] - stub.entry_vaddr
    jmp = stub.blob[offset : offset + 5]
    assert jmp[0] == 0xE9
    target = int.from_bytes(jmp[1:5], "little", signed=True)
    assert target == ERROR_BLOCK - (stub.labels[".reject"] + 5)
    cert = reject_mode_certificate(
        stub=stub,
        reject_mode="error_branch",
        site_vaddr=SITE,
        error_block_vaddr=ERROR_BLOCK,
    )
    assert cert["all_passed"] is True
    ids = [c["id"] for c in cert["checks"]]
    assert "reject_branches_to_error_block" in ids
    assert "no_message_no_syscall" in ids


def test_error_branch_requires_target_and_detects_tampering() -> None:
    import dataclasses

    with pytest.raises(DslError, match="requires error_block_vaddr"):
        compile_guard(
            GUARD,
            roles=ROLES,
            parameters={},
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
            reject_mode="error_branch",
        )
    stub = compile_guard(
        GUARD,
        roles=ROLES,
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="error_branch",
        error_block_vaddr=ERROR_BLOCK,
    )
    blob = bytearray(stub.blob)
    offset = stub.labels[".reject"] - stub.entry_vaddr
    blob[offset + 1 : offset + 5] = b"\x00\x00\x00\x00"
    tampered = dataclasses.replace(stub, blob=bytes(blob))
    cert = reject_mode_certificate(
        stub=tampered,
        reject_mode="error_branch",
        site_vaddr=SITE,
        error_block_vaddr=ERROR_BLOCK,
    )
    assert cert["all_passed"] is False


def test_intent_error_branch_compiles() -> None:
    intent = {
        "op": "ne",
        "lhs": {"kind": "operand", "name": "dst"},
        "rhs": {"kind": "constant", "value": 0},
    }
    stub = compile_guard_intent(
        intent,
        operand_map={"dst": "rdi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="error_branch",
        error_block_vaddr=ERROR_BLOCK,
    )
    assert stub.data_size == 0
    cert = reject_mode_certificate(
        stub=stub,
        reject_mode="error_branch",
        site_vaddr=SITE,
        error_block_vaddr=ERROR_BLOCK,
    )
    assert cert["all_passed"] is True


def test_instruction_guard_error_branch_compiles() -> None:
    stub = compile_instruction_guard(
        "test rdi, rdi\njnz .valid\n",
        instruction=bytes.fromhex("488937"),
        site_vaddr=SITE,
        entry_vaddr=ENTRY,
        roles={},
        parameters={},
        message=MESSAGE,
        reject_mode="error_branch",
        error_block_vaddr=ERROR_BLOCK,
    )
    assert stub.data_size == 0
    cert = reject_mode_certificate(
        stub=stub,
        reject_mode="error_branch",
        site_vaddr=SITE,
        error_block_vaddr=ERROR_BLOCK,
    )
    assert cert["all_passed"] is True


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("juliet-cwe121-CWE129_fgets-01", 0x401461),
        ("juliet-cwe122-c_CWE129_fscanf-01", 0x401566),
    ],
)
def test_recover_error_block_on_juliet_binaries(case: str, expected: int) -> None:
    path = ROOT / "benchmark" / "b-line" / "cases" / case / "vuln.elf"
    if not path.exists():
        pytest.skip(f"{case} binary not present")
    entry = _recover_error_block(ELF64.from_path(str(path)), MSG121)
    assert entry == expected


def test_recover_error_block_fails_closed_without_the_message() -> None:
    path = ROOT / "fixtures" / "format-string-01" / "vuln.elf"
    if not path.exists():
        pytest.skip("fixture binary not present")
    with pytest.raises(DslError):
        _recover_error_block(ELF64.from_path(str(path)), MSG121)
