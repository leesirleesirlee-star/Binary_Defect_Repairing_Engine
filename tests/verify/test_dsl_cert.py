"""Cert-side tests for the generic guard certificate (dsl-v1 C0 gate).

The blobs are produced by the repair DSL compiler, but the certificate itself
imports nothing from the repair module: it reads only the bytes and the frozen
metadata, exactly as the verifier must.  The negative cases prove an
out-of-dialect or corrupted stub is never a pass.
"""

from __future__ import annotations

from pipeline.repair.dsl import compile_guard
from pipeline.verify.dsl_cert import certify_guard

MESSAGE = b"ERROR: input exceeds destination capacity\n"
ENTRY = 0x401220
TARGET = 0x401060

LENGTH_GUARD = (
    "xor eax, eax\n"
    ".scan:\n"
    "cmp byte ptr [{source}+rax], 0\n"
    "je .valid\n"
    "inc eax\n"
    "cmp eax, {capacity_bytes}\n"
    "jb .scan\n"
)


def _length_blob() -> tuple[bytes, int, int]:
    plan = compile_guard(
        LENGTH_GUARD,
        roles={"source": "rsi", "destination": "rdi"},
        parameters={"capacity_bytes": 32},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    return plan.blob, plan.code_size, plan.data_size


def _certify(blob, *, code_size, data_size=None, target_vaddr=TARGET, message=MESSAGE):
    if data_size is None:
        data_size = len(message)
    return certify_guard(
        blob,
        entry_vaddr=ENTRY,
        code_size=code_size,
        data_size=data_size,
        data_vaddr=ENTRY + code_size,
        target_vaddr=target_vaddr,
        message=message,
    )


def test_certifies_length_guard() -> None:
    blob, code_size, data_size = _length_blob()
    checks, _ = _certify(blob, code_size=code_size)
    assert data_size == len(MESSAGE)
    assert all(checks.values())


def test_certifies_null_guard() -> None:
    plan = compile_guard(
        "test {destination}, {destination}\njnz .valid\n",
        roles={"destination": "rdi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    checks, _ = _certify(plan.blob, code_size=plan.code_size)
    assert all(checks.values())


def test_rejects_wrong_target() -> None:
    blob, code_size, _ = _length_blob()
    checks, _ = _certify(blob, code_size=code_size, target_vaddr=0x401000)
    assert checks["single_accept_tail_jump"] is False


def test_rejects_wrong_message() -> None:
    blob, code_size, data_size = _length_blob()
    checks, _ = _certify(
        blob, code_size=code_size, data_size=data_size, message=b"OTHER MESSAGE\n"
    )
    assert checks["message_matches_contract"] is False
    assert checks["data_size_matches_message"] is False


def test_rejects_forbidden_instruction() -> None:
    blob, code_size, _ = _length_blob()
    code = blob[:code_size]
    data = blob[code_size:]
    # Rewrite the accept tail-jump (last 5 bytes, 0xE9) into a call (0xE8).
    mutated = code[:-5] + b"\xe8" + code[-4:] + data
    checks, _ = _certify(mutated, code_size=code_size)
    assert checks["guard_instructions_only"] is False
    assert checks["single_accept_tail_jump"] is False


def test_rejects_corrupted_code() -> None:
    blob, code_size, _ = _length_blob()
    corrupted = bytes([blob[0] ^ 0xFF]) + blob[1:]
    checks, _ = _certify(corrupted, code_size=code_size)
    assert checks["stub_decodes"] is not True


def test_rejects_oversized_code() -> None:
    blob, _, _ = _length_blob()
    checks, _ = certify_guard(
        blob,
        entry_vaddr=ENTRY,
        code_size=300,
        data_size=len(MESSAGE),
        data_vaddr=ENTRY + 300,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    assert checks["code_size_within_limit"] is False
