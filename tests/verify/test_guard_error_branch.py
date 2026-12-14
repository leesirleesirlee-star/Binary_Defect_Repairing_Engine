"""V4 error_branch shape re-derivation (#223-A).

The reject block is a single rel32 jump into the program's own error block; the
guard emits no message and has no write/syscall/ud2. V4 reads the manifest
error-block address and re-derives the branch/coverage facts from bytes.
"""

from __future__ import annotations

from pipeline.verify.elf64 import ELF64
from tests.verify.test_multiclass import (
    STUB_SPECS,
    _assemble,
    _rebind,
    _status,
    _verify,
)

STUB_SPECS.setdefault(
    "over-read-01",
    {
        "primitive": "dsl_site_guard",
        "site_patch": "e89d070000",
        "code_hex": "4885ff0f8505000000e929f8ffffe95df4ffff",
        "data_hex": "",
        "code_size": 19,
        "data_size": 0,
        "target": 0x401070,
        "target_symbol": "puts@plt",
    },
)

ENTRY = 0x401C00
SITE = 0x40145E
TARGET = 0x401070
ERROR_BLOCK = 0x401090


def _error_stub() -> str:
    import struct

    guard = bytes.fromhex("4885ff")
    jnz_len = 6
    reject_offset = len(guard) + jnz_len
    valid_offset = reject_offset + 5
    jnz = b"\x0f\x85" + struct.pack("<i", valid_offset - (len(guard) + jnz_len))
    reject = b"\xe9" + struct.pack(
        "<i", ERROR_BLOCK - (ENTRY + reject_offset + 5)
    )
    valid = b"\xe9" + struct.pack("<i", TARGET - (ENTRY + valid_offset + 5))
    return (guard + jnz + reject + valid).hex()


def _error_kwargs() -> dict:
    kwargs = _assemble(
        "over-read-01",
        code_hex=_error_stub(),
        data_hex="",
        site_patch_hex="e89d070000",
        primitive="dsl_site_guard",
    )
    manifest = kwargs["manifest"]
    manifest["guard"] = {
        "source": "test {destination}, {destination}" + chr(10) + "jnz .valid",
        "roles": {"destination": "rdi"},
    }
    manifest["warnings"] = [
        "reject_mode=error_branch: the guard branches into the program error "
        "block error_block=0x401090; no message is emitted"
    ]
    manifest["stub"]["labels"] = {"error_block": "0x401090"}
    return kwargs


def test_error_branch_site_guard_v4_passes() -> None:
    verdict = _verify(_error_kwargs())
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_retargeted_error_branch_e9_is_v4_fail_and_rejected() -> None:
    kwargs = _error_kwargs()
    candidate = bytearray(kwargs["candidate_bytes"])
    elf = ELF64.from_bytes(kwargs["original_bytes"])
    stub_offset = elf.vaddr_to_offset(ENTRY, len(_error_stub()) // 2)
    # The reject E9 starts at stub offset 9; retarget its rel32 to +0x10.
    candidate[stub_offset + 10 : stub_offset + 14] = (0x10).to_bytes(
        4, "little", signed=True
    )
    verdict = _verify(_rebind(kwargs, bytes(candidate)))
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def test_missing_error_block_declaration_is_v4_fail() -> None:
    kwargs = _error_kwargs()
    manifest = kwargs["manifest"]
    manifest["warnings"] = ["reject_mode=error_branch: no address here"]
    manifest["stub"]["labels"] = {}
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == "fail"
