"""Generic static certificate for a model-authored guard (dsl-v1).

This module certifies the *guard body* the DSL compiler produced: it decodes the
stub code with capstone and checks that it contains only the whitelisted guard
mnemonics plus the engine's reject block, exactly one accept tail-jump to the
original callee, and the contract message at the data address.  It certifies
shape and effects, never semantics; correctness still comes from the frozen
contract and the guest.

The certificate is standalone so it can be unit-tested before it is wired into
the V4 dispatch.  It mirrors the ``(checks, evidence)`` shape of
``multiclass._redirect_certificate`` so that integration is a drop-in, and it
imports nothing from the repair module: the verifier reads only the candidate
bytes and the frozen metadata.
"""

from __future__ import annotations

from typing import Any

from pipeline.verify.multiclass import (
    _check_notes,
    _combine,
    _decode,
    _decode_complete,
    _immediate_target,
)

__all__ = ["FINAL_STUB_MNEMONICS", "MAX_CODE_BYTES", "MAX_DATA_BYTES", "certify_guard"]

#: Mnemonics the compiled guard may contain: the model-authored whitelist from
#: ``docs/interfaces/dsl-v1.md`` plus the engine-owned reject block (``syscall``
#: and ``ud2``).  ``call``/``ret`` and any other mnemonic are a forbidden effect.
FINAL_STUB_MNEMONICS = frozenset(
    {
        "mov",
        "lea",
        "xor",
        "add",
        "sub",
        "cmp",
        "test",
        "inc",
        "dec",
        "nop",
        "jmp",
        "je",
        "jne",
        "jz",
        "jnz",
        "jb",
        "jae",
        "ja",
        "jbe",
        "jl",
        "jle",
        "jg",
        "jge",
        "syscall",
        "ud2",
    }
)

#: The engine reject block is exactly one ``write`` syscall plus one
#: ``exit_group`` syscall.
EXPECTED_SYSCALLS = 2

MAX_CODE_BYTES = 256
MAX_DATA_BYTES = 64


def _decoded(blob: bytes, entry_vaddr: int, code_size: int) -> tuple[list[Any] | None, bool]:
    code = blob[:code_size] if len(blob) >= code_size else None
    if code is None:
        return None, False
    decoded = _decode(code, entry_vaddr)
    complete = _decode_complete(decoded, entry_vaddr, code_size)
    return decoded, complete


def certify_guard(
    blob: bytes,
    *,
    entry_vaddr: int,
    code_size: int,
    data_size: int,
    data_vaddr: int,
    target_vaddr: int,
    message: bytes,
) -> tuple[dict[str, bool | None], dict[str, Any]]:
    """Certify a compiled guard body.

    ``blob`` is the stub ``code + data`` exactly as recorded in the edit
    manifest.  Returns ``(checks, evidence)`` where ``checks`` uses the same
    pass/fail/not_run boolean-or-None convention as the rest of the verifier.
    """
    checks: dict[str, bool | None] = {}

    checks["code_size_within_limit"] = 0 < code_size <= MAX_CODE_BYTES
    checks["data_size_within_limit"] = 0 <= data_size <= MAX_DATA_BYTES
    checks["blob_length_matches_sizes"] = len(blob) == code_size + data_size
    checks["data_vaddr_after_code"] = data_vaddr == entry_vaddr + code_size
    checks["data_size_matches_message"] = data_size == len(message)
    checks["message_matches_contract"] = (
        blob[code_size:] == message if len(blob) >= code_size else False
    )

    decoded, complete = _decoded(blob, entry_vaddr, code_size)
    checks["stub_decodes"] = True if complete else None

    if decoded is not None and complete:
        mnemonics = [instruction.mnemonic for instruction in decoded]
        checks["guard_instructions_only"] = all(
            mnemonic in FINAL_STUB_MNEMONICS for mnemonic in mnemonics
        )
        checks["reject_block_present"] = (
            sum(1 for mnemonic in mnemonics if mnemonic == "syscall") == EXPECTED_SYSCALLS
        )
        accepts = [
            instruction
            for instruction in decoded
            if instruction.mnemonic == "jmp" and _immediate_target(instruction) == target_vaddr
        ]
        checks["single_accept_tail_jump"] = len(accepts) == 1 and accepts[0] is decoded[-1]
        evidence_instructions = [
            {
                "address": f"0x{instruction.address:x}",
                "mnemonic": instruction.mnemonic,
                "op_str": instruction.op_str,
            }
            for instruction in decoded
        ]
    else:
        checks["guard_instructions_only"] = None
        checks["reject_block_present"] = None
        checks["single_accept_tail_jump"] = None
        evidence_instructions = None

    evidence: dict[str, Any] = {
        "entry_vaddr": f"0x{entry_vaddr:x}",
        "code_size": code_size,
        "data_size": data_size,
        "data_vaddr": f"0x{data_vaddr:x}",
        "target_vaddr": f"0x{target_vaddr:x}",
        "instructions": evidence_instructions,
    }
    return checks, evidence


def certify_guard_notes(criterion: str, checks: dict[str, bool | None]) -> list[str]:
    """Deterministic limitation lines for a guard certificate (helper for V4)."""
    return _check_notes(criterion, checks)


def combine_guard(checks: dict[str, bool | None]) -> str:
    """Combine guard sub-checks into pass/fail/not_run (helper for V4)."""
    return _combine(checks)
