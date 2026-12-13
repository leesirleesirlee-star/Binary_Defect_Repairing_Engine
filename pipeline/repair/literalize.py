"""Replace mechanism: literalize the user-controlled format argument (#150).

A ``FixPlanV3`` with action ``literalize_format`` replaces the
user-controlled format argument at the defect call site with a constant
literal. The stub is encoded deterministically by this module:

    mov rdx, rsi            ; keep the input as the sole variadic argument
    lea rsi, [rip+literal] ; rsi = the constant format literal
    xor eax, eax           ; no vector registers are in use
    jmp  target            ; tail-call the original callee

The literal is ``(literal_format or "%s") + NUL`` and is placed immediately
after the code. The encoding is byte-identical to the audited frozen
``format_literalize`` primitive for the same inputs (byte parity, proven
by tests), and :func:`literalize_certificate` re-derives the replace shape
as repair-side V4 evidence: site redirect, RIP-relative literal load,
cleared variadic count, tail jump, literal placement and deterministic
re-encoding. This module never executes anything and never writes a
verdict; semantics belong to the frozen contract and the guest.
"""

from __future__ import annotations

import hashlib
import struct
from typing import Any

from pipeline.repair.asm64 import AsmError, assemble
from pipeline.repair.stubs import CODE_LIMIT, DATA_LIMIT, StubPlan

__all__ = [
    "LiteralizeError",
    "DEFAULT_LITERAL_FORMAT",
    "validate_literal_format",
    "compile_literalize",
    "literalize_certificate",
]

#: Default format literal, frozen by the fixture contract when absent.
DEFAULT_LITERAL_FORMAT = "%s"

#: Assembler labels/opcodes the stub uses.
_TARGET = "target"
_LITERAL_LABEL = "literal"
_MOV_RDX_RSI = bytes.fromhex("4889f2")  # mov rdx, rsi
_LEA_RSI_RIP = bytes.fromhex("488d35")  # lea rsi, [rip+disp32]
_XOR_EAX_EAX = bytes.fromhex("31c0")  # xor eax, eax
_JMP_OPCODE = 0xE9
_CALL_OPCODE = 0xE8
_SITE_PATCH_SIZE = 5


class LiteralizeError(ValueError):
    """Raised when the literal or its encoding breaks the frozen limits."""


def _literalize_source() -> str:
    """Return the literalize listing: replace rsi with the constant literal."""
    return (
        "mov rdx, rsi\n"
        "lea rsi, [rip+" + _LITERAL_LABEL + "]\n"
        "xor eax, eax\n"
        "jmp " + _TARGET + "\n"
        + _LITERAL_LABEL + ":\n"
    )


def validate_literal_format(literal_format: str | None) -> str:
    """Validate the format literal; None or empty selects the default.

    The literal is engine-frozen (fixture ``repair.literal_format``), never
    model-authored: it must be a NUL-free UTF-8 string whose NUL-terminated
    encoding fits the frozen data limit.
    """
    if literal_format is None or literal_format == "":
        return DEFAULT_LITERAL_FORMAT
    if not isinstance(literal_format, str):
        raise LiteralizeError("literal_format must be a string or None")
    data = literal_format.encode("utf-8") + b"\x00"
    if b"\x00" in data[:-1]:
        raise LiteralizeError("literal_format must not contain a NUL byte")
    if len(data) > DATA_LIMIT:
        raise LiteralizeError(
            f"literal data {len(data)} bytes exceeds {DATA_LIMIT}"
        )
    return literal_format


def compile_literalize(
    literal_format: str | None,
    *,
    entry_vaddr: int,
    target_vaddr: int,
) -> StubPlan:
    """Deterministically encode the literalize stub at ``entry_vaddr``.

    The encoded bytes are byte-identical to the audited frozen
    ``format_literalize`` primitive for the same inputs (byte parity): the
    same instruction listing, the same literal layout and the same limits.
    """
    if isinstance(entry_vaddr, bool) or not isinstance(entry_vaddr, int):
        raise LiteralizeError("entry_vaddr must be an integer virtual address")
    if isinstance(target_vaddr, bool) or not isinstance(target_vaddr, int):
        raise LiteralizeError("target_vaddr must be an integer virtual address")
    literal = validate_literal_format(literal_format)
    data = literal.encode("utf-8") + b"\x00"
    try:
        assembled = assemble(
            _literalize_source(),
            base_vaddr=entry_vaddr,
            externals={_TARGET: target_vaddr},
        )
    except AsmError as exc:
        raise LiteralizeError(f"cannot encode the literalize stub: {exc}") from exc
    code_size = assembled.size
    if code_size <= 0:
        raise LiteralizeError("encoder produced an empty stub")
    if code_size > CODE_LIMIT:
        raise LiteralizeError(f"literalize code {code_size} bytes exceeds {CODE_LIMIT}")
    data_vaddr = entry_vaddr + code_size
    if assembled.labels.get(_LITERAL_LABEL) != data_vaddr:
        raise LiteralizeError("literal label is not immediately after the code")
    return StubPlan(
        blob=assembled.blob + data,
        code_size=code_size,
        data_size=len(data),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=dict(assembled.labels),
    )


def _check(passed: bool, evidence: str, **extra: Any) -> dict[str, Any]:
    return dict({"passed": bool(passed), "evidence": evidence}, **extra)


def literalize_certificate(
    *,
    literal_format: str | None,
    site_vaddr: int,
    target_vaddr: int,
    stub: StubPlan,
    redirect: bytes,
    manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Return deterministic replace-shape evidence (V4 repair-side certificate).

    Every check re-derives the expected bytes from the inputs and compares
    them with the emitted stub and site redirect, so tampering with either
    flips at least one check. This is repair-side evidence only: turning it
    into a V4 pass is the verify module job (its matcher already certifies
    the ``format_literalize`` primitive); semantics belong to the frozen
    contract and the guest.
    """
    literal = validate_literal_format(literal_format)
    data = literal.encode("utf-8") + b"\x00"
    blob = stub.blob
    checks: list[dict[str, Any]] = []

    # 1. The site redirect is exactly one 5-byte e8 rel32 call to the cave.
    site_shape = bool(
        len(redirect) == _SITE_PATCH_SIZE and redirect[0] == _CALL_OPCODE
    )
    site_target = False
    if site_shape:
        site_target = (
            struct.unpack("<i", redirect[1:5])[0]
            == stub.entry_vaddr - (site_vaddr + _SITE_PATCH_SIZE)
        )
    checks.append(
        _check(
            site_shape and site_target,
            redirect.hex(),
            id="site_redirect_is_e8_call_to_cave",
        )
    )

    # 2. The format register is replaced: mov rdx,rsi then a 7-byte
    # RIP-relative lea whose displacement lands exactly on the literal.
    lea_ok = bool(
        len(blob) >= 10
        and blob[0:3] == _MOV_RDX_RSI
        and blob[3:6] == _LEA_RSI_RIP
    )
    lea_target: int | None = None
    if lea_ok:
        displacement = struct.unpack("<i", blob[6:10])[0]
        lea_target = stub.entry_vaddr + 3 + 7 + displacement
    checks.append(
        _check(
            bool(lea_ok and lea_target == stub.data_vaddr),
            (blob[:10].hex() if len(blob) >= 10 else blob.hex()),
            id="format_register_replaced_with_rip_relative_literal",
            literal_vaddr=None if lea_target is None else hex(lea_target),
        )
    )

    # 3. The variadic count register is cleared before the tail call.
    checks.append(
        _check(
            bool(len(blob) >= 12 and blob[10:12] == _XOR_EAX_EAX),
            (blob[10:12].hex() if len(blob) >= 12 else ""),
            id="variadic_count_register_cleared",
        )
    )

    # 4. The valid path tail-jumps to the original callee.
    jump_ok = bool(len(blob) >= 17 and blob[12] == _JMP_OPCODE)
    jump_target = False
    if jump_ok:
        jump_target = (
            struct.unpack("<i", blob[13:17])[0]
            == target_vaddr - (stub.entry_vaddr + 12 + 5)
        )
    checks.append(
        _check(
            jump_ok and jump_target,
            (blob[12:17].hex() if len(blob) >= 17 else ""),
            id="valid_path_tail_jumps_to_target",
        )
    )

    # 5. The literal sits immediately after the code, byte-exact.
    checks.append(
        _check(
            bool(
                stub.data_vaddr == stub.entry_vaddr + stub.code_size
                and blob[stub.code_size :] == data
            ),
            (blob[stub.code_size :].hex() if len(blob) >= stub.code_size else ""),
            id="literal_immediately_after_code",
        )
    )

    # 6. Deterministic encoding: recompiling the same inputs reproduces
    # the exact blob (byte parity with itself).
    recompiled = compile_literalize(
        literal_format, entry_vaddr=stub.entry_vaddr, target_vaddr=target_vaddr
    )
    checks.append(
        _check(
            recompiled.blob == blob
            and recompiled.code_size == stub.code_size
            and recompiled.data_size == stub.data_size
            and recompiled.labels == stub.labels,
            recompiled.blob.hex(),
            id="deterministic_encoding_reproduces_blob",
        )
    )

    certificate: dict[str, Any] = {
        "schema_version": 1,
        "kind": "literalize-format-certificate",
        "literal": literal,
        "literal_hex": data.hex(),
        "site_vaddr": hex(site_vaddr),
        "target_vaddr": hex(target_vaddr),
        "entry_vaddr": hex(stub.entry_vaddr),
        "stub_blob_sha256": hashlib.sha256(stub.blob).hexdigest(),
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
    }
    if manifest_sha256 is not None:
        certificate["manifest_sha256"] = manifest_sha256
    return certificate
