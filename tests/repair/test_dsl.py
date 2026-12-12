"""C0 gate for the guard DSL: byte parity with the audited primitives + negatives.

The parity tests prove that a model-authored guard compiles to the exact same
``StubPlan.blob`` as the human-authored primitive it replaces.  The negative
tests prove the validator rejects out-of-dialect programs before any byte is
written.
"""

from __future__ import annotations

import pytest

from pipeline.repair.dsl import DslError, compile_guard
from pipeline.repair.stubs import build_stub

MESSAGE = b"ERROR: input exceeds destination capacity\n"
ENTRY = 0x401220
TARGET = 0x401060


def _compile(source, *, roles, parameters):
    return compile_guard(
        source,
        roles=roles,
        parameters=parameters,
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )


# --- parity ---------------------------------------------------------------


def test_length_guard_parity() -> None:
    source = (
        "xor eax, eax\n"
        ".scan:\n"
        "cmp byte ptr [{source}+rax], 0\n"
        "je .valid\n"
        "inc eax\n"
        "cmp eax, {capacity_bytes}\n"
        "jb .scan\n"
    )
    got = _compile(source, roles={"source": "rsi", "destination": "rdi"},
                   parameters={"capacity_bytes": 32})
    want = build_stub(
        "length_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401194,
        target_vaddr=TARGET,
        parameters={"capacity_bytes": 32},
        message=MESSAGE,
    )
    assert got.blob == want.blob
    assert got.code_size == want.code_size
    assert got.data_size == want.data_size
    assert got.data_vaddr == want.data_vaddr
    # The engine-owned reject label is the only extra label; it adds no bytes.
    assert {k: v for k, v in got.labels.items() if k != ".reject"} == want.labels


def test_null_guard_parity() -> None:
    source = "test {destination}, {destination}\njnz .valid\n"
    got = _compile(source, roles={"destination": "rdi"}, parameters={})
    want = build_stub(
        "null_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401418,
        target_vaddr=TARGET,
        parameters={},
        message=MESSAGE,
    )
    assert got.blob == want.blob
    assert {k: v for k, v in got.labels.items() if k != ".reject"} == want.labels


def test_integer_overflow_style_guard_shape_compiles() -> None:
    """The guard shape shown on the differentiator slide is encodable.

    The exact instruction examples from the slide (`test ecx,ecx` / `jz`,
    `cmp eax,0x3fffffff` / `ja .reject`) are expressed over a role and must
    compile with the deterministic encoder; this is a shape test, not a claim
    that the integer-overflow class is repaired.
    """
    source = (
        "test {size}, {size}\n"
        "jz .valid\n"
        "cmp eax, 0x3fffffff\n"
        "ja .reject\n"
    )
    got = _compile(source, roles={"size": "rcx"}, parameters={})
    assert got.code_size > 0
    assert b"\x3f\xff\xff\xff" in got.blob  # little-endian imm32 0x3fffffff


def test_guard_may_jump_to_the_engine_reject_label() -> None:
    """A model guard may branch to the engine-owned reject path explicitly."""
    source = "test {destination}, {destination}\njnz .valid\njmp .reject\n"
    got = _compile(source, roles={"destination": "rdi"}, parameters={})
    assert ".reject" in got.labels
    assert ".valid" in got.labels
    assert got.labels[".reject"] < got.labels[".valid"]
    assert got.code_size > 0


# --- negatives ------------------------------------------------------------


def test_rejects_bare_role_register() -> None:
    source = "test rdi, rdi\njnz .valid\n"
    with pytest.raises(DslError, match="bare role register"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_bare_role_register_32bit_form() -> None:
    source = "test edi, edi\njnz .valid\n"
    with pytest.raises(DslError, match="bare role register"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_unknown_role() -> None:
    source = "cmp {size}, 0\nje .valid\n"
    with pytest.raises(DslError, match="unknown placeholder"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_nonlocal_jump_target() -> None:
    source = "jmp target\n"
    with pytest.raises(DslError, match="local label"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_forbidden_mnemonic() -> None:
    source = "syscall\n"
    with pytest.raises(DslError, match="whitelist"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_call_mnemonic() -> None:
    source = "call target\n"
    with pytest.raises(DslError, match="whitelist"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_reserved_label_definition() -> None:
    source = ".valid:\njmp .valid\n"
    with pytest.raises(DslError, match="reserved label"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_oversized_guard() -> None:
    source = "\n".join(["nop"] * 257)
    with pytest.raises(DslError, match="exceeds"):
        _compile(source, roles={"destination": "rdi"}, parameters={})


def test_rejects_unknown_parameter() -> None:
    source = "cmp eax, {not_a_contract_param}\nje .valid\n"
    with pytest.raises(DslError, match="unknown placeholder"):
        _compile(source, roles={"destination": "rdi"}, parameters={})
