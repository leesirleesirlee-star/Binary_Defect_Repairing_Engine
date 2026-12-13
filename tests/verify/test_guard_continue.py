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
