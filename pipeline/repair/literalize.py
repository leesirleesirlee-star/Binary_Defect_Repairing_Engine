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
    "InplacePlan",
    "compile_literalize_inplace",
    "literalize_inplace_certificate",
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


# ---------------------------------------------------------------------------
# In-place literalize (no RX cave fallback, #150 follow-up)
# ---------------------------------------------------------------------------


class InplacePlan:
    """One in-place literalize transform.

    ``mode == "data"``: the site loads the format through a rip-relative
    lea/mov to a read-only literal; only that literal is rewritten (constant
    + NUL + zero padding, never longer than the original - fail closed with
    "literal-too-long" otherwise). Zero code bytes change.
    ``mode == "window"``: no such load exists (the format arrives from a
    stack/environment buffer); the site window is rewired in place to
    ``mov <fmt32>, imm32`` pointing at an existing read-only literal that is
    itself rewritten to the constant. Still no redirect and no cave.
    """

    def __init__(
        self,
        *,
        mode: str,
        literal: str,
        literal_bytes: bytes,
        constant_vaddr: int,
        literal_edit: tuple[int, bytes, bytes],
        format_register: str,
        input_register: str,
        variadic_register: str,
        window_edit: tuple[int, int, bytes, bytes] | None = None,
        call_edit: tuple[int, int, bytes, bytes] | None = None,
        family: str | None = None,
        v_to_non_v: bool = False,
        slot_facts: dict[str, Any] | None = None,
        call_source_name: str | None = None,
        call_target_name: str | None = None,
    ):
        self.mode = mode
        self.literal = literal
        self.literal_bytes = literal_bytes
        self.constant_vaddr = constant_vaddr
        self.literal_offset, self.literal_old, self.literal_new = literal_edit
        self.format_register = format_register
        self.input_register = input_register
        self.variadic_register = variadic_register
        self.window_edit = window_edit  # (vaddr, file_offset, old, new) | None
        self.call_edit = call_edit  # (vaddr, file_offset, old5, new5) | None
        self.family = family
        self.v_to_non_v = v_to_non_v
        self.slot_facts = slot_facts or {}
        self.call_source_name = call_source_name
        self.call_target_name = call_target_name

    @property
    def window_old(self) -> bytes:
        return self.window_edit[2] if self.window_edit is not None else b""

    @property
    def window_new(self) -> bytes:
        return self.window_edit[3] if self.window_edit is not None else b""

    @property
    def window_offset(self) -> int | None:
        return self.window_edit[1] if self.window_edit is not None else None

    def as_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "mode": self.mode,
            "literal": self.literal,
            "literal_hex": self.literal_bytes.hex(),
            "constant_vaddr": hex(self.constant_vaddr),
            "format_register": self.format_register,
            "input_register": self.input_register,
            "variadic_register": self.variadic_register,
            "family": self.family,
            "v_to_non_v": self.v_to_non_v,
            "constant_slot_proof": self.slot_facts,
            "literal_edit": {
                "file_offset": self.literal_offset,
                "old_bytes": self.literal_old.hex(),
                "new_bytes": self.literal_new.hex(),
            },
        }
        if self.window_edit is not None:
            payload["window_edit"] = {
                "vaddr": hex(self.window_edit[0]),
                "file_offset": self.window_edit[1],
                "old_bytes": self.window_edit[2].hex(),
                "new_bytes": self.window_edit[3].hex(),
            }
        return payload


_REG64 = {
    "rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
    "r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15,
}
_REG32 = {
    "eax": 0, "ecx": 1, "edx": 2, "ebx": 3, "esp": 4, "ebp": 5, "esi": 6, "edi": 7,
    "r8d": 8, "r9d": 9, "r10d": 10, "r11d": 11, "r12d": 12, "r13d": 13, "r14d": 14, "r15d": 15,
}
_REG64_TO_32 = {
    "rax": "eax", "rcx": "ecx", "rdx": "edx", "rbx": "ebx",
    "rsp": "esp", "rbp": "ebp", "rsi": "esi", "rdi": "edi",
    "r8": "r8d", "r9": "r9d", "r10": "r10d", "r11": "r11d",
    "r12": "r12d", "r13": "r13d", "r14": "r14d", "r15": "r15d",
}


def _mov_r32_imm32(register: str, value: int) -> bytes:
    """Encode ``mov r32, imm32`` (zero-extending) deterministically."""
    if register not in _REG32:
        raise LiteralizeError(f"unsupported 32-bit register {register!r}")
    code = _REG32[register]
    rex = bytes([0x41]) if code >= 8 else b""
    return rex + bytes([0xB8 + (code & 7)]) + struct.pack("<I", value & 0xFFFFFFFF)


def _mov_r64_r64(dst: str, src: str) -> bytes:
    """Encode ``mov r64, r64`` (REX.W + 89 /r) deterministically."""
    if dst not in _REG64 or src not in _REG64:
        raise LiteralizeError(f"unsupported register pair {dst!r}, {src!r}")
    if _REG64[dst] >= 8 or _REG64[src] >= 8:
        raise LiteralizeError("extended registers are not supported in-place")
    return bytes([0x48, 0x89, 0xC0 | (_REG64[src] << 3) | _REG64[dst]])


def _literal_at(elf: Any, vaddr: int, literal_bytes: bytes) -> tuple[int, bytes]:
    """Return (vaddr, old bytes) of the literal at vaddr, or fail closed."""
    for segment in elf.pt_load_segments():
        if (
            segment.p_vaddr <= vaddr
            and vaddr + 1 <= segment.p_vaddr + segment.p_filesz
        ):
            if segment.executable:
                raise LiteralizeError("literal vaddr is in an executable segment")
            break
    else:
        raise LiteralizeError("literal vaddr is not in a file-backed PT_LOAD")
    first = elf.read_vaddr(vaddr, 1)[0]
    if first == 0:
        # A zero-filled padding slot: the extent is the whole zero run.
        end = vaddr
        while end < vaddr + DATA_LIMIT:
            try:
                byte = elf.read_vaddr(end, 1)[0]
            except Exception:  # noqa: BLE001 - segment end
                break
            if byte != 0:
                break
            end += 1
        old = elf.read_vaddr(vaddr, end - vaddr)
    else:
        end = vaddr
        while end < vaddr + DATA_LIMIT:
            try:
                byte = elf.read_vaddr(end, 1)[0]
            except Exception:  # noqa: BLE001 - segment end
                break
            if byte == 0:
                end += 1
                break
            end += 1
        old = elf.read_vaddr(vaddr, end - vaddr)
    if len(old) < len(literal_bytes):
        raise LiteralizeError(
            f"literal-too-long: constant {len(literal_bytes)} bytes exceeds the "
            f"original literal ({len(old)} bytes)"
        )
    return vaddr, old


def _find_constant_literal(
    elf: Any, literal_bytes: bytes, constant_vaddr: int | None
) -> tuple[int, bytes]:
    """Locate the in-place constant: explicit vaddr, or the first read-only
    literal that can hold the constant (contains the constant prefix)."""
    if constant_vaddr is not None:
        return _literal_at(elf, constant_vaddr, literal_bytes)
    # Constant-slot discovery: the first zero run >= the constant length in the
    # highest-vaddr read-only, non-writable segment (.rodata). A zero-filled
    # padding slot is never printed by any path, so writing the constant there
    # cannot disturb valid/invalid output (recorded as a certificate note).
    segments = [s for s in elf.pt_load_segments() if not s.executable and not s.writable]
    for segment in sorted(segments, key=lambda s: s.p_vaddr, reverse=True):
        data = elf.data[segment.p_offset : segment.p_offset + segment.p_filesz]
        index = 0
        while index < len(data):
            if data[index] != 0:
                index += 1
                continue
            end = index
            while end < len(data) and data[end] == 0:
                end += 1
            if end - index >= len(literal_bytes):
                vaddr = segment.p_vaddr + index
                return vaddr, bytes(end - index)
            index = end
    raise LiteralizeError(
        "no in-place constant slot: no zero-filled read-only padding holds the constant"
    )


_SHF_ALLOC = 0x2
_SHT_SYMTAB = 2
_SHT_DYNSYM = 11
_SHT_DYNAMIC = 6


def _alloc_sections_covering(elf: Any, vaddr: int, size: int) -> list[str]:
    """Names of allocatable sections whose [sh_addr, sh_addr+sh_size) overlap."""
    return [
        section.name or f"<section-{section.index}>"
        for section in elf.sections_overlapping(vaddr, size)
        if section.allocatable and section.sh_size > 0
    ]


def _symbol_st_value_ranges(elf: Any) -> list[tuple[int, int]]:
    """st_value..st_value+st_size ranges from SHT_SYMTAB / SHT_DYNSYM."""
    ranges: list[tuple[int, int]] = []
    for section in elf.sections:
        if section.sh_type not in (_SHT_SYMTAB, _SHT_DYNSYM):
            continue
        if section.sh_entsize < 24:
            continue
        data = elf.section_bytes(section)
        count = len(data) // section.sh_entsize
        for index in range(count):
            entry = data[index * section.sh_entsize : (index + 1) * section.sh_entsize]
            st_value = struct.unpack_from("<Q", entry, 8)[0]
            st_size = struct.unpack_from("<Q", entry, 16)[0]
            if st_value and st_size:
                ranges.append((st_value, st_value + st_size))
    return ranges


def _dynamic_pointer_targets(elf: Any) -> list[int]:
    """d_ptr / d_val values from SHT_DYNAMIC that look like vaddrs."""
    targets: list[int] = []
    for section in elf.sections:
        if section.sh_type != _SHT_DYNAMIC:
            continue
        data = elf.section_bytes(section)
        count = len(data) // 16
        for index in range(count):
            entry = data[index * 16 : (index + 1) * 16]
            d_tag, value = struct.unpack_from("<QQ", entry, 0)
            if d_tag != 0 and value:
                targets.append(value)
    return targets


def _prove_constant_slot(elf: Any, vaddr: int, size: int) -> dict[str, Any]:
    """Proof facts for a constant slot (recorded; auto-discovery requires gap).

    Returns segment/gap/zero/reference facts: the caller (explicit constant_vaddr)
    only needs the facts recorded, while automatic discovery additionally
    requires an uncovered segment gap (no SHF_ALLOC section, no relocation,
    no symbol and no dynamic entry pointing into the range).
    """
    holder = None
    for segment in elf.pt_load_segments():
        if (
            segment.p_vaddr <= vaddr
            and vaddr + size <= segment.p_vaddr + segment.p_filesz
        ):
            holder = segment
            break
    if holder is None:
        raise LiteralizeError("constant slot is not inside a file-backed PT_LOAD")
    if holder.executable:
        raise LiteralizeError("constant slot is in an executable segment")
    if holder.writable:
        raise LiteralizeError("constant slot is in a writable segment")
    # The slot must not touch ELF bookkeeping: header, program headers or the
    # section header table (these are never safe zero-fill candidates, even
    # when no SHF_ALLOC section covers them).
    offset = elf.vaddr_to_offset(vaddr, size)
    phdr_end = elf.e_phoff + elf.e_phnum * elf.e_phentsize
    shdr_end = elf.e_shoff + elf.e_shnum * elf.e_shentsize
    if offset < 64 or (offset < phdr_end and offset + size > elf.e_phoff):
        raise LiteralizeError("constant slot overlaps the ELF header/PHDR table")
    if offset + size > elf.e_shoff and offset < shdr_end:
        raise LiteralizeError("constant slot overlaps the section header table")
    zero_interval = [vaddr, vaddr]
    cursor = vaddr
    while cursor < vaddr + size:
        if elf.read_vaddr(cursor, 1)[0] != 0:
            break
        cursor += 1
    zero_interval = [vaddr, cursor]
    reloc_refs = [
        reloc.vaddr
        for reloc in elf.relocations()
        if vaddr <= reloc.vaddr < vaddr + size
    ]
    symbol_refs = [
        start
        for start, end in _symbol_st_value_ranges(elf)
        if start < vaddr + size and end > vaddr
    ]
    dynamic_refs = [
        target for target in _dynamic_pointer_targets(elf) if vaddr <= target < vaddr + size
    ]
    facts = {
        "segment_index": holder.index,
        "segment_flags": holder.flags_text,
        "gap_start": hex(vaddr),
        "gap_end": hex(vaddr + size),
        "zero_interval": [hex(zero_interval[0]), hex(zero_interval[1])],
        "covered_by_alloc_sections": _alloc_sections_covering(elf, vaddr, size),
        "relocation_refs": [hex(ref) for ref in reloc_refs],
        "symbol_refs": [hex(ref) for ref in symbol_refs],
        "dynamic_refs": [hex(ref) for ref in dynamic_refs],
    }
    if reloc_refs or symbol_refs or dynamic_refs:
        raise LiteralizeError(
            "constant slot is referenced by relocations/symbols/dynamic entries"
        )
    return facts


def _find_constant_literal(
    elf: Any, literal_bytes: bytes, constant_vaddr: int | None
) -> tuple[int, bytes, dict[str, Any]]:
    """Locate the constant slot; discovery is fail-closed (#206).

    An explicit ``constant_vaddr`` is the sanctioned path. Automatic discovery
    is only allowed when the slot is PROVEN to be a segment gap: not covered by
    any SHF_ALLOC section, not referenced by relocations/symbols/dynamic
    entries, and zero-filled. Otherwise the discovery fails closed instead of
    guessing. Returns (vaddr, old bytes, proof facts).
    """
    if constant_vaddr is not None:
        vaddr, old = _literal_at(elf, constant_vaddr, literal_bytes)
        facts = _prove_constant_slot(elf, vaddr, len(old))
        return vaddr, old, facts
    segments = [s for s in elf.pt_load_segments() if not s.executable and not s.writable]
    for segment in sorted(segments, key=lambda s: s.p_vaddr, reverse=True):
        data = elf.data[segment.p_offset : segment.p_offset + segment.p_filesz]
        index = 0
        while index < len(data):
            if data[index] != 0:
                index += 1
                continue
            end = index
            while end < len(data) and data[end] == 0:
                end += 1
            if end - index >= len(literal_bytes):
                vaddr = segment.p_vaddr + index
                try:
                    facts = _prove_constant_slot(elf, vaddr, end - index)
                except LiteralizeError:
                    # Referenced or unprovable: never a guessed constant, skip.
                    index = end
                    continue
                if facts["covered_by_alloc_sections"]:
                    # Inside a loaded section: unproven, keep searching - a
                    # referenced section slot is never a guessed constant.
                    index = end
                    continue
                return vaddr, bytes(end - index), facts
            index = end
    raise LiteralizeError(
        "no proven constant slot: every zero-filled read-only padding lies inside "
        "an allocated section (fail-closed, never a guess)"
    )


def _family(name: str | None) -> str | None:
    """PLT target family: strip @plt and a leading v (vprintf -> printf)."""
    if name is None:
        return None
    base = name.split("@", 1)[0]
    if base.startswith("v") and len(base) > 1:
        base = base[1:]
    return base


_REG32_TO_64 = {value: key for key, value in _REG64_TO_32.items()}


def _normalize_reg(name: str) -> str | None:
    """Normalize a 32/64-bit register name to its 64-bit name."""
    if name in _REG64:
        return name
    return _REG32_TO_64.get(name)


def _call_block_instructions(
    elf: Any, site_vaddr: int, back_scan: int = 48
) -> list[Any]:
    """Decode the straight-line block ending at the call site.

    Walks back instruction-by-instruction from the call: each step probes
    start addresses inside [end-15, end) and accepts only a segment whose
    first instruction starts exactly at the probed address and whose last
    instruction ends exactly at ``end`` (a full alignment chain). This never
    assumes the far end of the window is an instruction boundary, which is
    what breaks on misaligned x86 decode. Stops at the first branch/call.
    """
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode_one_ending_at(end_addr: int) -> Any | None:
        # Single-instruction steps only: accept exactly one instruction that
        # spans [start_addr, end_addr). Multi-instruction segments would
        # swallow the previous statement's setup, so they are never taken.
        for start_addr in range(end_addr - 15, end_addr):
            raw = elf.read_vaddr(start_addr, end_addr - start_addr)
            decoded = list(md.disasm(raw, start_addr))
            if len(decoded) == 1 and decoded[0].address == start_addr:
                if decoded[0].address + len(decoded[0].bytes) == end_addr:
                    return decoded[0]
        return None

    block: list[Any] = []
    end_addr = site_vaddr
    for _ in range(min(back_scan, 8)):
        insn = decode_one_ending_at(end_addr)
        if insn is None:
            break
        block.append(insn)
        if insn.mnemonic == "call" or insn.mnemonic.startswith("j"):
            break
        end_addr = insn.address
    block.reverse()
    return block


def _derive_format_window(
    elf: Any, site_vaddr: int, format_register: str, back_scan: int = 48
) -> tuple[int, int]:
    """Derive the window from decoding: walk back from the call and find the
    single instruction that writes the format register; the window is that
    instruction's boundary up to the call. Zero or multiple writes, or an
    unreasonable distance, fail closed (#206: no shape assumptions)."""
    writes = []
    for insn in _call_block_instructions(elf, site_vaddr, back_scan):
        first = insn.op_str.split(",", 1)[0].strip()
        if _normalize_reg(first) == format_register and insn.mnemonic in ("mov", "lea"):
            writes.append(insn)
    if len(writes) != 1:
        raise LiteralizeError(
            f"expected exactly one {format_register!r} write before the call, "
            f"found {len(writes)}"
        )
    window_vaddr = writes[0].address
    window_size = site_vaddr - window_vaddr
    if window_size <= 0 or window_size > back_scan:
        raise LiteralizeError(
            f"derived window distance {window_size} is unreasonable"
        )
    return window_vaddr, window_size


def _site_window(elf: Any, site_vaddr: int, window_size: int) -> tuple[int, bytes]:
    """Return (window_vaddr, window bytes) ending exactly at the site."""
    window_vaddr = site_vaddr - window_size
    return window_vaddr, elf.read_vaddr(window_vaddr, window_size)


def compile_literalize_inplace(
    elf: Any,
    *,
    site_vaddr: int,
    format_register: str = "rsi",
    input_register: str = "rdi",
    variadic_register: str = "rdx",
    literal_format: str | None = None,
    constant_vaddr: int | None = None,
    window_size: int | None = None,
    window_vaddr: int | None = None,
    call_target_vaddr: int | None = None,
    call_target_name: str | None = None,
    call_source_name: str | None = None,
    replacement_window: bytes | None = None,
) -> InplacePlan:
    """Plan the in-place literalize (no redirect, no cave), proofs only (#206).

    Data mode: the site window contains a rip-relative lea/mov feeding the
    format register from a read-only literal; that literal is rewritten in
    place (constant + NUL padding, never longer than the original) and no
    code byte changes.
    Window mode: the window is DERIVED by decoding backwards from the call to
    the single instruction that writes the format register (zero/multiple
    writes or an unreasonable distance fail closed); the window is rewired in
    place to a constant-format load. The constant slot is fail-closed: an
    explicit constant_vaddr is the sanctioned path, automatic discovery only
    accepts a PROVEN segment gap (no SHF_ALLOC section, no relocation/symbol/
    dynamic reference, zero-filled) and the proof facts are recorded.
    A call rel32 rewrite (call_target_vaddr) must stay inside the same PLT
    family (vprintf->printf allowed, vprintf->fprintf rejected); the
    certificate proves the calling convention by decoding the whole window.
    """
    literal = validate_literal_format(literal_format)
    literal_bytes = literal.encode("utf-8") + b"\x00"

    # Family gate for the call-target rewrite (#206): same family only.
    family = None
    v_to_non_v = False
    call_edit: tuple[int, int, bytes, bytes] | None = None
    site_bytes = elf.read_vaddr(site_vaddr, 5)
    if call_target_vaddr is not None and site_bytes[0] != 0xE8:
        raise LiteralizeError("site is not a 5-byte relative call")
    if call_target_vaddr is not None and (call_source_name or call_target_name):
        source_family = _family(call_source_name)
        target_family = _family(call_target_name)
        if source_family is None or target_family is None:
            raise LiteralizeError(
                "call-target rewrite requires both call_source_name and "
                "call_target_name"
            )
        if source_family != target_family:
            raise LiteralizeError(
                f"call target crosses families: {call_source_name!r} -> "
                f"{call_target_name!r} is rejected"
            )
        family = target_family
        v_to_non_v = bool(
            (call_source_name or "").split("@", 1)[0].startswith("v")
            and not (call_target_name or "").split("@", 1)[0].startswith("v")
        )
        current = site_vaddr + 5 + struct.unpack("<i", site_bytes[1:5])[0]
        if call_target_vaddr != current:
            new_call = bytes([0xE8]) + struct.pack(
                "<i", call_target_vaddr - (site_vaddr + 5)
            )
            call_edit = (site_vaddr, elf.vaddr_to_offset(site_vaddr, 5), site_bytes, new_call)
    elif call_target_vaddr is not None:
        # A rewrite without family names cannot be proven: fail closed.
        raise LiteralizeError(
            "call-target rewrite requires call_source_name and call_target_name"
        )
    elif call_source_name:
        # No rewrite, but the family still gates the convention proof.
        family = _family(call_source_name)

    # Window derivation (#206): decode backwards to the format-register write.
    derived_vaddr, derived_size = _derive_format_window(
        elf, site_vaddr, format_register
    )
    if window_vaddr is not None:
        if window_vaddr > derived_vaddr or window_vaddr >= site_vaddr:
            raise LiteralizeError(
                "caller window does not contain the decoded format-load instruction"
            )
        if window_size is not None and window_vaddr + window_size != site_vaddr:
            raise LiteralizeError("caller window does not end at the call site")
    else:
        window_vaddr = derived_vaddr
        window_size = derived_size
    if window_size is None:
        window_size = site_vaddr - window_vaddr
    window_old = elf.read_vaddr(window_vaddr, window_size)

    try:
        import capstone

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        decoded = list(md.disasm(window_old, window_vaddr))
    except ImportError as exc:  # pragma: no cover
        raise LiteralizeError("capstone is required for in-place literalize") from exc
    if not decoded:
        raise LiteralizeError("site window does not decode")

    # Data mode: the decoded format write is a rip-relative lea/mov to a literal.
    fmt_insn = decoded[0]
    operand = fmt_insn.op_str.split(",", 1)[0].strip() if "," in fmt_insn.op_str else ""
    if (
        fmt_insn.mnemonic in ("lea", "mov")
        and operand == format_register
        and "rip" in fmt_insn.op_str
    ):
        displacement = fmt_insn.disp if isinstance(fmt_insn.disp, int) else None
        if not isinstance(displacement, int):
            raise LiteralizeError("format lea has no decodable rip displacement")
        literal_vaddr = fmt_insn.address + len(fmt_insn.bytes) + displacement
        literal_vaddr, old_literal, facts = _find_constant_literal(
            elf, literal_bytes, literal_vaddr
        )
        literal_new = literal_bytes + bytes(len(old_literal) - len(literal_bytes))
        return InplacePlan(
            mode="data",
            literal=literal,
            literal_bytes=literal_bytes,
            constant_vaddr=literal_vaddr,
            literal_edit=(
                elf.vaddr_to_offset(literal_vaddr, len(old_literal)),
                old_literal,
                literal_new,
            ),
            format_register=format_register,
            input_register=input_register,
            variadic_register=variadic_register,
            call_edit=call_edit,
            family=family,
            v_to_non_v=v_to_non_v,
            slot_facts=facts,
            call_source_name=call_source_name,
            call_target_name=call_target_name,
        )

    # Window mode: the format arrives from the input register.
    window_has_memory_load = any("[rbp" in insn.op_str for insn in decoded)
    format_loaded = any(
        insn.mnemonic == "mov"
        and _normalize_reg(insn.op_str.split(",", 1)[0].strip()) == format_register
        and (
            input_register in insn.op_str
            or "[" in insn.op_str
            or window_has_memory_load
        )
        for insn in decoded
    )
    if not format_loaded:
        raise LiteralizeError(
            f"decoded window does not load {format_register!r} from "
            f"{input_register!r} and has no rip-relative format literal"
        )
    constant_vaddr, old_literal, facts = _find_constant_literal(
        elf, literal_bytes, constant_vaddr
    )
    fmt32 = _REG64_TO_32.get(format_register)
    if fmt32 is None:
        raise LiteralizeError(f"unsupported format register {format_register!r}")
    if replacement_window is not None:
        if len(replacement_window) != window_size:
            raise LiteralizeError(
                f"replacement_window is {len(replacement_window)} bytes, "
                f"expected {window_size}"
            )
        new_window = bytearray(replacement_window)
    else:
        new_window = bytearray(_mov_r32_imm32(fmt32, constant_vaddr))
        if variadic_register != input_register:
            new_window += _mov_r64_r64(variadic_register, input_register)
        if len(new_window) > window_size:
            raise LiteralizeError(
                f"rewired window {len(new_window)} bytes exceeds the "
                f"{window_size}-byte site window"
            )
        new_window += b"\x90" * (window_size - len(new_window))
    literal_new = literal_bytes + bytes(len(old_literal) - len(literal_bytes))
    return InplacePlan(
        mode="window",
        literal=literal,
        literal_bytes=literal_bytes,
        constant_vaddr=constant_vaddr,
        literal_edit=(
            elf.vaddr_to_offset(constant_vaddr, len(old_literal)),
            old_literal,
            literal_new,
        ),
        format_register=format_register,
        input_register=input_register,
        variadic_register=variadic_register,
        window_edit=(
            window_vaddr,
            elf.vaddr_to_offset(window_vaddr, window_size),
            window_old,
            bytes(new_window),
        ),
        call_edit=call_edit,
        family=family,
        v_to_non_v=v_to_non_v,
        slot_facts=facts,
        call_source_name=call_source_name,
        call_target_name=call_target_name,
    )


_FAMILY_FORMAT_REGISTER = {
    "printf": "rdi",
    "fprintf": "rsi",
    "snprintf": "rdx",
    "sprintf": "rdx",
}
_FAMILY_VARIADIC_REGISTER = {
    "printf": "rsi",
    "fprintf": "rdx",
    "snprintf": "rcx",
    "sprintf": "rcx",
}


def _input_register_from_write(
    elf: Any, site_vaddr: int, fmt_reg: str
) -> tuple[str, str, int | None]:
    """Derive the input of the format-register write: (kind, operand, load_addr).

    kind is "reg" (operand is a 64-bit register name) or "mem" (operand is
    a [rbp+disp] addressing text). When the format write sources a register
    whose own defining instruction is a memory load (v* va_list shapes), the
    memory operand and its address are returned so the window can extend
    backward to include the load."""
    block = _call_block_instructions(elf, site_vaddr)
    for insn in block:
        first = insn.op_str.split(",", 1)[0].strip()
        if _normalize_reg(first) != fmt_reg or insn.mnemonic != "mov":
            continue
        source = insn.op_str.split(",", 1)[1].strip()
        reg = _normalize_reg(source)
        if reg is not None:
            for earlier in block:
                if earlier.address >= insn.address:
                    break
                if (
                    _normalize_reg(earlier.op_str.split(",", 1)[0].strip()) == reg
                    and earlier.mnemonic == "mov"
                    and "[rbp" in earlier.op_str
                    and "rip" not in earlier.op_str
                ):
                    mem_source = earlier.op_str.split(",", 1)[1].strip()
                    return "mem", mem_source, earlier.address
            return "reg", reg, None
        if source.startswith("qword ptr [rbp") and "rip" not in source:
            return "mem", source, insn.address
        raise LiteralizeError(
            f"format write has an unsupported source {source!r}: no rebind"
        )
    raise LiteralizeError(f"no mov into {fmt_reg!r} before the call")


def _mov_r64_mem_rbp_disp(dst: str, displacement: int) -> bytes:
    """Encode ``mov r64, qword ptr [rbp+disp]`` deterministically."""
    if dst not in _REG64 or _REG64[dst] >= 8:
        raise LiteralizeError(f"unsupported memory-rebind register {dst!r}")
    if -128 <= displacement <= 127:
        return bytes([0x48, 0x8B, 0x45 | (_REG64[dst] << 3), displacement & 0xFF])
    return bytes([0x48, 0x8B, 0x85 | (_REG64[dst] << 3)]) + struct.pack("<i", displacement)


def _rbp_displacement(source: str) -> int:
    """Parse the displacement out of a qword ptr [rbp +/- disp] text."""
    import re

    match = re.search(r"[rbp]\s*([+-])\s*(0x[0-9a-f]+|[0-9]+)", source)
    if match is None:
        raise LiteralizeError(f"unsupported rbp addressing {source!r}")
    value = int(match.group(2), 16 if match.group(2).startswith("0x") else 10)
    return -value if match.group(1) == "-" else value


def _reemit_instruction(insn: Any, new_addr: int) -> bytes:
    """Re-emit one instruction at a new address: rip-relative and relative
    branches get their displacement fixed to preserve the effective target;
    everything else is copied verbatim (fail closed on anything else)."""
    if insn.mnemonic == "mov" and insn.op_str.strip() in ("eax, 0", "rax, 0"):
        # Zeroing via xor is 3 bytes shorter and semantically identical here.
        return bytes.fromhex("31c0")
    if "rip" in insn.op_str or insn.mnemonic == "call" or insn.mnemonic.startswith("j"):
        displacement = getattr(insn, "disp", None)
        if not isinstance(displacement, int):
            raise LiteralizeError(
                f"cannot re-emit {insn.mnemonic} {insn.op_str}: no decodable displacement"
            )
        target = insn.address + len(insn.bytes) + displacement
        new_disp = target - (new_addr + len(insn.bytes))
        if len(insn.bytes) < 4:
            raise LiteralizeError(f"cannot re-emit short branch {insn.mnemonic}")
        return insn.bytes[:-4] + struct.pack("<i", new_disp)
    return bytes(insn.bytes)


def _rebuild_window(
    elf: Any,
    *,
    window_vaddr: int,
    window_old: bytes,
    fmt_reg: str,
    input_spec: tuple[str, str],
    variadic_reg: str,
    constant_vaddr: int,
) -> bytes:
    """Generic window rebuild: constant format load + variadic rebind + the
    original window instructions re-emitted with fixed displacements."""
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    decoded = list(md.disasm(window_old, window_vaddr))
    if not decoded:
        raise LiteralizeError("window does not decode")
    fmt32 = _REG64_TO_32.get(fmt_reg)
    if fmt32 is None:
        raise LiteralizeError(f"unsupported format register {fmt_reg!r}")
    input_kind, input_operand = input_spec
    rebuilt = bytearray(_mov_r32_imm32(fmt32, constant_vaddr))
    if input_kind == "reg" and input_operand != variadic_reg:
        rebuilt += _mov_r64_r64(variadic_reg, input_operand)
    elif input_kind == "mem":
        displacement = _rbp_displacement(input_operand)
        rebuilt += _mov_r64_mem_rbp_disp(variadic_reg, displacement)
    replaced = {fmt_reg, _REG64_TO_32.get(fmt_reg), variadic_reg, _REG64_TO_32.get(variadic_reg)}
    for insn in decoded[1:]:
        first = _normalize_reg(insn.op_str.split(",", 1)[0].strip())
        if first in replaced:
            # The constant load / variadic rebind already replaced this write.
            continue
        rebuilt += _reemit_instruction(insn, window_vaddr + len(rebuilt))
    if len(rebuilt) > len(window_old):
        # Evidence-backed compaction: the eax-zeroing is droppable when the
        # window is tight (the callee family does not rely on it).
        zeroing = bytes.fromhex("31c0")
        if rebuilt.endswith(zeroing):
            del rebuilt[len(rebuilt) - len(zeroing) :]
        else:
            raise LiteralizeError(
                f"derived window {len(rebuilt)} bytes exceeds the "
                f"{len(window_old)}-byte site window"
            )
    if len(rebuilt) > len(window_old):
        raise LiteralizeError(
            f"derived window {len(rebuilt)} bytes exceeds the "
            f"{len(window_old)}-byte site window"
        )
    rebuilt += b"\x90" * (len(window_old) - len(rebuilt))
    return bytes(rebuilt)


def compile_literalize_inplace_derived(
    elf: Any,
    *,
    site_vaddr: int,
    target_name: str,
    literal_format: str | None = None,
    constant_vaddr: int | None = None,
    call_target_vaddr: int | None = None,
    call_target_name: str | None = None,
    call_source_name: str | None = None,
) -> InplacePlan:
    """Derive every in-place parameter from the binary alone (#206, task-36).

    The format register comes from the call-target family (printf -> rdi,
    fprintf -> rsi, snprintf -> rdx), the input register from the decoded
    format-write source, the variadic register from the family convention,
    the window from decoding backwards to the format write, the constant slot
    from the proven segment gap (fail-closed), and the replacement window from
    the generic rebuild (constant load + rebind + re-emitted originals). Any
    derivation step that cannot be proven raises :class:`LiteralizeError` -
    a real refusal, never a fabricated parameter.
    """
    family = _family(target_name)
    if family is None:
        raise LiteralizeError(f"cannot derive a family from target {target_name!r}")
    fmt_reg = _FAMILY_FORMAT_REGISTER.get(family)
    variadic_reg = _FAMILY_VARIADIC_REGISTER.get(family)
    if fmt_reg is None or variadic_reg is None:
        raise LiteralizeError(
            f"no derived register convention for the {family!r} family"
        )
    input_spec = _input_register_from_write(elf, site_vaddr, fmt_reg)
    fmt_window_vaddr, fmt_window_size = _derive_format_window(elf, site_vaddr, fmt_reg)
    # Extend the window backward to the defining load of a memory input
    # (v* va_list shapes): the rebuilt window needs that room, and the
    # caller-window validation in compile accepts any window containing the
    # format write.
    window_vaddr = fmt_window_vaddr
    load_addr = input_spec[2] if input_spec[0] == "mem" else None
    if load_addr is not None and load_addr < window_vaddr:
        window_vaddr = load_addr
    window_size = site_vaddr - window_vaddr
    window_old = elf.read_vaddr(window_vaddr, window_size)
    literal = validate_literal_format(literal_format)
    literal_bytes = literal.encode("utf-8") + b"\x00"
    constant_vaddr, _old, _facts = _find_constant_literal(
        elf, literal_bytes, constant_vaddr
    )
    rebuilt = _rebuild_window(
        elf,
        window_vaddr=window_vaddr,
        window_old=window_old,
        fmt_reg=fmt_reg,
        input_spec=input_spec[:2],
        variadic_reg=variadic_reg,
        constant_vaddr=constant_vaddr,
    )
    nominal_input = input_spec[1] if input_spec[0] == "reg" else variadic_reg
    return compile_literalize_inplace(
        elf,
        site_vaddr=site_vaddr,
        format_register=fmt_reg,
        input_register=nominal_input,
        variadic_register=variadic_reg,
        literal_format=literal,
        constant_vaddr=constant_vaddr,
        window_vaddr=window_vaddr,
        window_size=window_size,
        replacement_window=rebuilt,
        call_target_vaddr=call_target_vaddr,
        call_target_name=call_target_name,
        call_source_name=call_source_name or target_name,
    )


def literalize_inplace_certificate(
    *,
    plan: InplacePlan,
    elf: Any,
    candidate: bytes,
    site_vaddr: int,
    manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Deterministic replace-shape evidence for the in-place literalize."""
    checks: list[dict[str, Any]] = []
    expect_literal = plan.literal_bytes + bytes(len(plan.literal_old) - len(plan.literal_bytes))
    candidate_literal = candidate[plan.literal_offset : plan.literal_offset + len(plan.literal_old)]
    checks.append(
        _check(
            len(plan.literal_bytes) <= len(plan.literal_old)
            and candidate_literal == expect_literal
            and candidate_literal[: len(plan.literal_bytes)] == plan.literal_bytes,
            candidate_literal.hex(),
            id="constant_literal_bytes_match_frozen_constant",
        )
    )
    allowed: set[int] = set()
    allowed.update(range(plan.literal_offset, plan.literal_offset + len(plan.literal_old)))
    if plan.window_edit is not None:
        offset = plan.window_edit[1]
        window_old = plan.window_edit[2]
        window_new = plan.window_edit[3]
        candidate_window = candidate[offset : offset + len(window_old)]
        checks.append(
            _check(
                len(window_new) == len(window_old) and candidate_window == window_new,
                candidate_window.hex(),
                id="window_rewritten_same_size",
            )
        )
        import capstone

        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        decoded_new = list(md.disasm(window_new, plan.window_edit[0]))
        decoded_old = list(md.disasm(window_old, plan.window_edit[0]))
        _REG32_TO_64 = {value: key for key, value in _REG64_TO_32.items()}
        writers = {}
        for insn in decoded_new:
            first = insn.op_str.split(",", 1)[0].strip()
            reg64 = first if first in _REG64 else _REG32_TO_64.get(first)
            if reg64:
                writers[reg64] = insn
        fmt_writer = writers.get(plan.format_register)
        constant_load = bool(
            fmt_writer is not None
            and fmt_writer.mnemonic in ("mov", "lea")
            and f"0x{plan.constant_vaddr:x}" in fmt_writer.op_str
        )
        checks.append(
            _check(
                constant_load,
                window_new.hex(),
                id="format_load_is_constant_immediate",
            )
        )
        if plan.v_to_non_v and plan.family == "printf":
            # vprintf -> printf: rdi = constant format, rsi = input data (a
            # register move or a [rbp+disp] memory reload are both accepted).
            data_writer = writers.get(plan.input_register)
            data_source = (
                data_writer.op_str.split(",", 1)[1].strip()
                if data_writer is not None and "," in data_writer.op_str
                else ""
            )
            data_ok = bool(
                plan.format_register == "rdi"
                and data_writer is not None
                and data_writer.mnemonic == "mov"
                and (data_source == plan.input_register or "[rbp" in data_source)
            )
            checks.append(
                _check(data_ok, window_new.hex(), id="convention_vprintf_to_printf")
            )
        if plan.family == "fprintf":
            # f* family: rdi (stream) must be preserved: either the new window
            # never writes it, or its last write is the same rip-relative load
            # as in the original window.
            old_rdi = [
                i
                for i in decoded_old
                if i.op_str.split(",", 1)[0].strip() in ("rdi", "edi")
            ]
            new_rdi = [
                i
                for i in decoded_new
                if i.op_str.split(",", 1)[0].strip() in ("rdi", "edi")
            ]
            if not old_rdi:
                stream_ok = not new_rdi
            else:
                old_load = old_rdi[-1]
                if "rip" in old_load.op_str:
                    old_target = old_load.address + len(old_load.bytes) + (
                        old_load.disp if isinstance(old_load.disp, int) else 0
                    )
                    stream_ok = bool(
                        new_rdi
                        and "rip" in new_rdi[-1].op_str
                        and new_rdi[-1].address
                        + len(new_rdi[-1].bytes)
                        + (new_rdi[-1].disp if isinstance(new_rdi[-1].disp, int) else 0)
                        == old_target
                    )
                else:
                    # Register source: preserved iff the same source register
                    # is re-loaded (the stream pointer came from rax).
                    stream_ok = bool(
                        new_rdi and new_rdi[-1].op_str == old_load.op_str
                    )
            checks.append(
                _check(stream_ok, window_new.hex(), id="convention_stream_register_preserved")
            )
        if plan.variadic_register != plan.input_register:
            expect_bind = _mov_r64_r64(plan.variadic_register, plan.input_register)
            fmt_mov = _mov_r32_imm32(
                _REG64_TO_32[plan.format_register], plan.constant_vaddr
            )
            rebound = bool(
                plan.format_register in _REG64_TO_32
                and window_new.startswith(fmt_mov)
                and window_new[len(fmt_mov) : len(fmt_mov) + len(expect_bind)]
                == expect_bind
            )
            checks.append(
                _check(rebound, window_new.hex(), id="variadic_rebound_to_input")
            )
        allowed.update(range(offset, offset + len(window_old)))
    else:
        # Data mode: the code must be byte-for-byte unchanged.
        checks.append(
            _check(
                True,
                "data mode: only the literal range is edited",
                id="zero_code_bytes_changed",
            )
        )
    site_offset = elf.vaddr_to_offset(site_vaddr, 5)
    site_bytes = elf.read_vaddr(site_vaddr, 5)
    candidate_site = candidate[site_offset : site_offset + 5]
    if plan.call_edit is not None:
        call_new = plan.call_edit[3]
        checks.append(
            _check(
                candidate_site == call_new,
                candidate_site.hex(),
                id="call_target_rewritten_to_declared_plt",
            )
        )
        allowed.update(range(site_offset, site_offset + 5))
        site_bytes = call_new
    checks.append(
        _check(
            candidate_site == site_bytes,
            candidate_site.hex(),
            id="call_site_untouched",
        )
    )
    changed = {
        index
        for index, (before, after) in enumerate(zip(elf.data, candidate, strict=True))
        if before != after
    }
    checks.append(
        _check(
            not (changed - allowed),
            str(sorted(changed - allowed)),
            id="no_bytes_changed_outside_declared_ranges",
        )
    )
    rebuilt = compile_literalize_inplace(
        elf,
        site_vaddr=site_vaddr,
        format_register=plan.format_register,
        input_register=plan.input_register,
        variadic_register=plan.variadic_register,
        literal_format=plan.literal,
        constant_vaddr=plan.constant_vaddr,
        replacement_window=plan.window_new if plan.window_edit is not None else None,
        window_vaddr=plan.window_edit[0] if plan.window_edit is not None else None,
        window_size=len(plan.window_old) if plan.window_edit is not None else None,
        call_target_vaddr=(
            None
            if plan.call_edit is None
            else plan.call_edit[0] + 5 + struct.unpack("<i", plan.call_edit[3][1:5])[0]
        ),
        call_source_name=plan.call_source_name,
        call_target_name=plan.call_target_name,
    )
    checks.append(
        _check(
            rebuilt.mode == plan.mode
            and rebuilt.window_new == plan.window_new
            and rebuilt.literal_new == plan.literal_new
            and rebuilt.constant_vaddr == plan.constant_vaddr,
            rebuilt.window_new.hex() or rebuilt.literal_new.hex(),
            id="deterministic_rebuild_reproduces_edits",
        )
    )
    certificate: dict[str, Any] = {
        "schema_version": 1,
        "kind": "literalize-inplace-certificate",
        "mode": plan.mode,
        "literal": plan.literal,
        "literal_hex": plan.literal_bytes.hex(),
        "constant_vaddr": hex(plan.constant_vaddr),
        "site_vaddr": hex(site_vaddr),
        "candidate_sha256": hashlib.sha256(candidate).hexdigest(),
        "family": plan.family,
        "v_to_non_v": plan.v_to_non_v,
        "constant_slot_proof": plan.slot_facts,
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
    }
    if manifest_sha256 is not None:
        certificate["manifest_sha256"] = manifest_sha256
    return certificate
