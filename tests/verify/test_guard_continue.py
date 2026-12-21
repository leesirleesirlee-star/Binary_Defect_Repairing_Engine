"""V4 continue-shape re-derivation for guard classes (#223).

The continue reject branches over the guarded call to site+patch_size instead
of writing a message and exiting. V4 reads the candidate bytes and re-derives
the whole shape; terminate stays on its frozen byte checks.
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

# The shared assemble helper resolves the fixture target from its spec table;
# over-read-01 has no legacy stub spec, so the continue/terminate cases below
# register their own target metadata (the fixture itself is frozen).
STUB_SPECS.setdefault(
    "over-read-01",
    {
        "primitive": "dsl_site_guard",
        "site_patch": "e89d070000",
        "code_hex": "4885ff0f8505000000e955f8ffffe95df4ffff",
        "data_hex": "",
        "code_size": 19,
        "data_size": 0,
        "target": 0x401070,
        "target_symbol": "puts@plt",
    },
)

# Generated deterministically from pipeline.repair.dsl.compile_guard for
# fixtures/over-read-01 (site 0x40145e, cave 0x401c00, target 0x401070):
# test rdi,rdi; jnz .valid; .reject: jmp 0x401463; .valid: jmp 0x401070.
CONTINUE_CODE = "4885ff0f8505000000e955f8ffffe95df4ffff"
SITE_PATCH = "e89d070000"
CONTINUE_WARNING = (
    "reject_mode=continue: the guard branches over the guarded call (site+5) "
    "and execution continues; no contract message is written"
)

# Frozen terminate layout for the same fixture (write+exit_group+ud2 + message).
TERMINATE_CODE = (
    "4885ff0f8539000000bf02000000488d3532000000ba33000000b8010000000f05"
    "85c00f8e0b0000004801c629c20f85e6ffffffb8e7000000bf010000000f050f0b"
    "e929f4ffff"
)
TERMINATE_DATA = (
    "4552524f523a20696e707574206973206e6f74204e554c2d7465726d696e617465"
    "642077697468696e2063617061636974790a"
)


def _continue_kwargs() -> dict:
    kwargs = _assemble(
        "over-read-01",
        code_hex=CONTINUE_CODE,
        data_hex="",
        site_patch_hex=SITE_PATCH,
        primitive="dsl_site_guard",
    )
    manifest = kwargs["manifest"]
    manifest["guard"] = {
        "source": "test {destination}, {destination}" + chr(10) + "jnz .valid",
        "roles": {"destination": "rdi"},
    }
    manifest["warnings"] = [CONTINUE_WARNING]
    return kwargs


def _terminate_kwargs() -> dict:
    kwargs = _assemble(
        "over-read-01",
        code_hex=TERMINATE_CODE,
        data_hex=TERMINATE_DATA,
        site_patch_hex=SITE_PATCH,
        primitive="dsl_site_guard",
    )
    kwargs["manifest"]["guard"] = {
        "source": "test {destination}, {destination}" + chr(10) + "jnz .valid",
        "roles": {"destination": "rdi"},
    }
    return kwargs


def test_continue_site_guard_v4_re_derives_from_candidate_bytes() -> None:
    verdict = _verify(_continue_kwargs())
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_retargeted_continue_reject_e9_is_v4_fail_and_rejected() -> None:
    kwargs = _continue_kwargs()
    original = kwargs["original_bytes"]
    candidate = bytearray(kwargs["candidate_bytes"])
    elf = ELF64.from_bytes(original)
    cave_offset = elf.vaddr_to_offset(0x401C00, len(CONTINUE_CODE) // 2)
    # The reject E9 is the first jump: stub offset 9, rel32 at 10..14.
    candidate[cave_offset + 10 : cave_offset + 14] = (0).to_bytes(4, "little", signed=True)
    tampered = _rebind(kwargs, bytes(candidate))
    verdict = _verify(tampered)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def test_terminate_site_guard_byte_checks_unchanged() -> None:
    verdict = _verify(_terminate_kwargs())
    assert _status(verdict, "V4-static-certificate") == "pass"



def _stdout_message() -> bytes:
    from tests.verify.test_multiclass import _documents

    contract = _documents("over-read-01")["contract"]
    value = contract["stated_criteria"].get(
        "invalid_stdout", contract["stated_criteria"].get("invalid_stderr")
    )
    return str(value).encode("utf-8")


def _continue_stdout_code(entry_vaddr: int, site_vaddr: int, target_vaddr: int) -> tuple[str, int]:
    import struct

    message = _stdout_message()
    guard = bytes.fromhex("4885ff")
    jnz_len = 6
    reject_len = 5 + 5 + 5 + 5 + 2 + 5
    code_len = len(guard) + jnz_len + reject_len + 5
    data_vaddr = entry_vaddr + code_len
    valid_offset = len(guard) + jnz_len + reject_len
    jnz = b"\x0f\x85" + struct.pack("<i", valid_offset - (len(guard) + jnz_len))
    reject = b"".join(
        [
            bytes.fromhex("bf01000000"),
            b"\xbe" + struct.pack("<I", data_vaddr),
            b"\xba" + struct.pack("<I", len(message)),
            bytes.fromhex("b801000000"),
            bytes.fromhex("0f05"),
        ]
    )
    reject_offset = len(guard) + jnz_len + len(reject)
    reject_jump = b"\xe9" + struct.pack(
        "<i", (site_vaddr + 5) - (entry_vaddr + reject_offset + 5)
    )
    valid_jump = b"\xe9" + struct.pack(
        "<i", target_vaddr - (entry_vaddr + valid_offset + 5)
    )
    code = guard + jnz + reject + reject_jump + valid_jump
    assert len(code) == code_len
    return code.hex(), len(message)


def _continue_stdout_kwargs() -> dict:
    message = _stdout_message()
    entry = 0x401C00
    site = 0x40145E
    target = 0x401070
    code_hex, _ = _continue_stdout_code(entry, site, target)
    kwargs = _assemble(
        "over-read-01",
        code_hex=code_hex,
        data_hex=message.hex(),
        site_patch_hex="e89d070000",
        primitive="dsl_site_guard",
    )
    manifest = kwargs["manifest"]
    manifest["guard"] = {
        "source": "test {destination}, {destination}" + chr(10) + "jnz .valid",
        "roles": {"destination": "rdi"},
    }
    manifest["warnings"] = [
        "reject_mode=continue_stdout: the reject path writes the contract "
        "message to stdout and branches over the guarded call (site+5)"
    ]
    return kwargs


def test_continue_stdout_site_guard_v4_passes() -> None:
    verdict = _verify(_continue_stdout_kwargs())
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_continue_stdout_fd2_is_v4_fail_and_rejected() -> None:
    kwargs = _continue_stdout_kwargs()
    original = kwargs["original_bytes"]
    candidate = bytearray(kwargs["candidate_bytes"])
    elf = ELF64.from_bytes(original)
    stub_offset = elf.vaddr_to_offset(0x401C00, 41)
    # mov edi,1 is the first reject instruction; change the immediate fd to 2.
    candidate[stub_offset + 1] = 2
    tampered = _rebind(kwargs, bytes(candidate))
    verdict = _verify(tampered)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def test_continue_stdout_tampered_message_is_v4_fail() -> None:
    kwargs = _continue_stdout_kwargs()
    candidate = bytearray(kwargs["candidate_bytes"])
    elf = ELF64.from_bytes(kwargs["original_bytes"])
    stub_offset = elf.vaddr_to_offset(0x401C00, 41 + len(_stdout_message()))
    candidate[stub_offset] ^= 0x20
    tampered = _rebind(kwargs, bytes(candidate))
    verdict = _verify(tampered)
    assert _status(verdict, "V4-static-certificate") == "fail"

