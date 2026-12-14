"""V4 inline-copy guard shape: positive and negative cases.

The AI-authored null-deref/stack guard may copy inline (``rep movsb``) instead of
tail-jumping to ``strcpy@plt``.  The verifier must recognise that bounded shape
without turning an unrecognised or malformed guard into a pass.
"""

from __future__ import annotations

import pytest

from pipeline.verify.checks import Inputs, _inline_copy_guard

# The live model's 69-byte guard from the 2026-12-14 run (candidate a354d091…).
INLINE_CODE = bytes.fromhex(
    "31c98a040e84c074113c2072143c7e771083f91f730bffc1ebe88d4901fcf3a4c3"
    "488d3528000000ba2a000000bf02000000b8010000000f05bf01000000b83c0000000f05"
)
MESSAGE = b"ERROR: input exceeds destination capacity\n"
CAVE_VADDR = 0x401220
CAVE_SIZE = 122
MESSAGE_OFFSET = 80
COMPARISON_OFFSET = 17


def _candidate(message: bytes = MESSAGE) -> bytes:
    data = bytearray(CAVE_SIZE)
    data[: len(INLINE_CODE)] = INLINE_CODE
    data[MESSAGE_OFFSET:MESSAGE_OFFSET + len(message)] = message
    return bytes(data)


def _inputs(code: bytes = INLINE_CODE, message: bytes = MESSAGE) -> Inputs:
    return Inputs(
        contract={"stated_criteria": {"invalid_stderr": MESSAGE.decode("utf-8")}},
        cases={},
        observations={},
        manifest={},
        original_bytes=b"",
        candidate_bytes=_candidate(message),
        contract_sha256="0" * 64,
    )


def _check(code: bytes = INLINE_CODE, *, immediate: int = 31, message: bytes = MESSAGE):
    return _inline_copy_guard(
        code, _inputs(code, message), CAVE_VADDR, 0, CAVE_SIZE,
        COMPARISON_OFFSET, immediate, 31, 0x401060,
    )


def test_inline_copy_shape_is_recognised() -> None:
    result = _check()
    assert result is not None
    status, evidence, reason = result
    assert status == "pass", reason
    assert evidence["shape"] == "inline_copy"
    assert evidence["copy_offset"] == INLINE_CODE.index(b"\xf3\xa4")


def test_inline_copy_requires_the_contract_boundary() -> None:
    result = _check(immediate=30)
    assert result is not None
    status, _, reason = result
    assert status == "fail"
    assert "max_valid" in reason


def test_inline_copy_requires_the_contract_message() -> None:
    result = _check(message=b"X" + MESSAGE[1:])
    assert result is not None
    status, _, reason = result
    assert status == "fail"
    assert "invalid_stderr" in reason


def test_inline_copy_without_rep_movsb_is_unrecognised() -> None:
    broken = INLINE_CODE.replace(b"\xf3\xa4", b"\x90\x90")
    assert _check(code=broken) is None


def test_inline_copy_without_reject_branch_is_fail() -> None:
    # The 0x73 0x0b short branch after the boundary compare is the reject path.
    broken = INLINE_CODE.replace(b"\x83\xf9\x1f\x73\x0b", b"\x83\xf9\x1f\x90\x90")
    result = _check(code=broken)
    assert result is not None
    status, _, reason = result
    assert status == "fail"
    assert "reject branch" in reason


def test_inline_copy_with_early_copy_call_is_fail() -> None:
    # Insert a direct E8 to strcpy@plt before the boundary comparison.
    call = b"\xe8" + (-(0x401220 + 2 + 5 - 0x401060)).to_bytes(4, "little", signed=True)
    broken = INLINE_CODE[:2] + call + INLINE_CODE[2:]
    result = _check(code=broken)
    assert result is not None
    status, _, reason = result
    assert status == "fail"
    assert "unsafe copy target" in reason
