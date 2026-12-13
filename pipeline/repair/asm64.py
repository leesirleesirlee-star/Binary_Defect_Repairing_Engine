"""Deterministic x86-64 encoder for repair primitives and fixture listings.

Only the instruction forms used by the audited repair primitives and by the
fixture assembly listings are supported.  An unsupported form raises
``AsmError`` instead of emitting a guessed encoding, so a listing cannot
silently drift from the bytes it claims.

The syntax is a small Intel-style subset:

* one instruction per line, ``;`` starts a comment;
* labels are ``name:`` on their own line or before an instruction; local
  labels start with ``.``;
* registers: ``rax``-``r15`` and ``eax``-``r15d``;
* immediates: decimal or ``0x`` hexadecimal, optionally negative;
* memory operands: ``[rbp-0x20]``, ``[rdi+0x1f]``, ``[rsi+rax]``,
  ``[rip+label]`` and ``[rip+0x404040]``, with an optional
  ``byte ptr`` / ``qword ptr`` size hint;
* data: ``db "text"``, ``db 0x00``, ``dq 0x1122334455667788``;
* ``align N, 0x90`` pads with a fill byte.

This module never executes anything.  It is imported by the fixture builder at
build time (a documented build-only dependency) and by the repair primitive
library at patch time.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field

__all__ = [
    "AsmError",
    "Assembled",
    "assemble",
    "instruction_guard_prologue",
    "instruction_guard_epilogue",
]


class AsmError(ValueError):
    """Raised when a listing uses an unsupported form or an undefined label."""


#: 64-bit register name -> (encoding, operand size).
_REG64 = {
    "rax": (0, 8),
    "rcx": (1, 8),
    "rdx": (2, 8),
    "rbx": (3, 8),
    "rsp": (4, 8),
    "rbp": (5, 8),
    "rsi": (6, 8),
    "rdi": (7, 8),
    "r8": (8, 8),
    "r9": (9, 8),
    "r10": (10, 8),
    "r11": (11, 8),
    "r12": (12, 8),
    "r13": (13, 8),
    "r14": (14, 8),
    "r15": (15, 8),
}
_REG32 = {
    "eax": (0, 4),
    "ecx": (1, 4),
    "edx": (2, 4),
    "ebx": (3, 4),
    "esp": (4, 4),
    "ebp": (5, 4),
    "esi": (6, 4),
    "edi": (7, 4),
    "r8d": (8, 4),
    "r9d": (9, 4),
    "r10d": (10, 4),
    "r11d": (11, 4),
    "r12d": (12, 4),
    "r13d": (13, 4),
    "r14d": (14, 4),
    "r15d": (15, 4),
}
_REGISTERS = {**_REG64, **_REG32}

_MEMORY = re.compile(r"^(?:(byte|word|dword|qword)\s+ptr\s+)?\[(.+)\]$")
_LABEL = re.compile(r"^(\.?[A-Za-z_][A-Za-z0-9_.]*):$")
_INT = re.compile(r"^-?(?:0x[0-9a-fA-F]+|\d+)$")
_JCC = {
    "je": 0x84,
    "jz": 0x84,
    "jne": 0x85,
    "jnz": 0x85,
    "jb": 0x82,
    "jc": 0x82,
    "jae": 0x83,
    "jbe": 0x86,
    "ja": 0x87,
    "jl": 0x8C,
    "jge": 0x8D,
    "jle": 0x8E,
    "jg": 0x8F,
}


@dataclass(frozen=True)
class Assembled:
    """The encoded bytes plus resolved label addresses."""

    blob: bytes
    labels: dict[str, int]
    externals: dict[str, int]

    @property
    def size(self) -> int:
        """Return the number of encoded bytes."""
        return len(self.blob)


@dataclass
class _Memory:
    size: int | None
    base: str | None = None
    index: str | None = None
    disp: int = 0
    symbol: str | None = None
    rip: bool = False


@dataclass
class _Fixup:
    offset: int
    target: str
    kind: str  # "rel32" | "abs32" | "rip32"


@dataclass
class _Assembler:
    base_vaddr: int
    externals: dict[str, int] = field(default_factory=dict)
    buf: bytearray = field(default_factory=bytearray)
    labels: dict[str, int] = field(default_factory=dict)
    fixups: list[_Fixup] = field(default_factory=list)
    _pending_label: str | None = None

    # -- primitives -----------------------------------------------------
    def emit(self, raw: bytes) -> None:
        """Append already-encoded bytes."""
        self.buf.extend(raw)

    def here(self) -> int:
        """Return the current offset inside the listing."""
        return len(self.buf)

    def bind(self, name: str) -> None:
        """Bind ``name`` to the current offset."""
        if name in self.labels:
            raise AsmError(f"duplicate label {name!r}")
        self.labels[name] = len(self.buf)

    def _rel32(self, target: str) -> None:
        self.fixups.append(_Fixup(len(self.buf), target, "rel32"))
        self.buf.extend(b"\x00\x00\x00\x00")

    # -- encoding helpers ----------------------------------------------
    @staticmethod
    def _rex(w: bool, r: int, x: int, b: int) -> bytes:
        value = 0x40 | (0x08 if w else 0) | (0x04 if r >= 8 else 0)
        value |= 0x02 if x >= 8 else 0
        value |= 0x01 if b >= 8 else 0
        return bytes([value]) if value != 0x40 else b""

    @staticmethod
    def _modrm(mod: int, reg: int, rm: int) -> bytes:
        return bytes([((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)])

    def _mem_tail(self, mem: _Memory, reg: int) -> bytes:
        """Encode only modrm/sib/disp for an r/m memory operand.

        The caller emits the REX prefix and the opcode; this helper raises when
        the operand form would need a prefix the caller cannot know about.
        """
        if mem.rip:
            if mem.symbol is not None:
                target = mem.symbol
            elif mem.disp:
                target = mem.disp
            else:
                raise AsmError("rip-relative memory needs a label or an address")
            self.fixups.append(_Fixup(len(self.buf) + 1, target, "rip32"))
            return self._modrm(0, reg, 5) + b"\x00\x00\x00\x00"
        if mem.base is None:
            raise AsmError("memory operand needs a base register")
        base, _ = _REGISTERS[mem.base]
        index_code: int | None = None
        if mem.index is not None:
            index_code, _ = _REGISTERS[mem.index]
            if index_code & 7 == 4:
                raise AsmError("rsp cannot be an index register")
        need_sib = index_code is not None or (base & 7) == 4
        if mem.symbol is not None:
            raise AsmError("symbol displacement needs rip-relative addressing")
        disp = mem.disp
        if disp == 0 and (base & 7) != 5 and not need_sib:
            mod = 0
            disp_bytes = b""
        elif -128 <= disp <= 127:
            mod = 1
            disp_bytes = struct.pack("<b", disp)
        else:
            if not -(2**31) <= disp < 2**31:
                raise AsmError(f"displacement out of range: {disp}")
            mod = 2
            disp_bytes = struct.pack("<i", disp)
        out = self._modrm(mod, reg, 4 if need_sib else base)
        if need_sib:
            sib_index = 4 if index_code is None else index_code
            out += bytes([(sib_index & 7) << 3 | (base & 7)])
        return out + disp_bytes

    def _mem(
        self, mem: _Memory, reg: int, *, opcode: list[int], w: bool
    ) -> None:
        """Emit an instruction whose r/m operand is ``mem`` and reg is ``reg``."""
        if mem.rip:
            self.emit(self._rex(w, reg, 0, 0) + bytes(opcode))
            self.emit(self._mem_tail(mem, reg))
            return
        if mem.base is None:
            raise AsmError("memory operand needs a base register")
        base, _ = _REGISTERS[mem.base]
        index = _REGISTERS[mem.index][0] if mem.index is not None else 0
        self.emit(self._rex(w, reg, index, base) + bytes(opcode))
        self.emit(self._mem_tail(mem, reg))

    # -- instruction encoders ------------------------------------------
    @staticmethod
    def _reg(token: str) -> tuple[int, int]:
        try:
            return _REGISTERS[token]
        except KeyError as exc:
            raise AsmError(f"unsupported register {token!r}") from exc

    @staticmethod
    def _imm(token: str) -> int:
        if not _INT.match(token):
            raise AsmError(f"not an immediate: {token!r}")
        return int(token, 0)

    @staticmethod
    def _mem_operand(token: str) -> _Memory:
        match = _MEMORY.match(token.strip())
        if not match:
            raise AsmError(f"not a memory operand: {token!r}")
        size_hint = {"byte": 1, "word": 2, "dword": 4, "qword": 8}
        inner = match.group(2).replace(" ", "")
        terms = re.findall(r"[+-]?[^+-]+", inner)
        if not terms:
            raise AsmError("empty memory operand")
        mem = _Memory(size=size_hint.get(match.group(1) or ""))
        for term in terms:
            sign = -1 if term.startswith("-") else 1
            body = term.lstrip("+-")
            if body == "rip":
                if sign < 0:
                    raise AsmError("rip cannot be negated")
                mem.rip = True
            elif body in _REGISTERS:
                code, size = _REGISTERS[body]
                if size != 8:
                    raise AsmError("memory registers must be 64-bit")
                if mem.base is None:
                    mem.base = body
                elif mem.index is None:
                    mem.index = body
                else:
                    raise AsmError("too many registers in memory operand")
            elif _INT.match(body):
                mem.disp += sign * int(body, 0)
            else:
                if mem.symbol is not None or sign < 0:
                    raise AsmError(f"unsupported memory term {term!r}")
                mem.symbol = body
        if mem.rip and mem.base is not None:
            raise AsmError("rip cannot be combined with another base")
        return mem

    def instruction(self, mnemonic: str, operands: list[str]) -> None:
        """Encode one instruction."""
        m = mnemonic.lower()
        ops = [op.strip() for op in operands if op.strip()]
        if m in ("push", "pop"):
            code, size = self._reg(ops[0])
            if size != 8:
                raise AsmError("push/pop need a 64-bit register")
            self.emit((b"\x41" if code >= 8 else b"") + bytes([0x50 + (code & 7)]))
            if m == "pop":
                self.buf[-1] = 0x58 + (code & 7)
            return
        if m == "nop":
            self.emit(b"\x90")
            return
        if m == "ud2":
            self.emit(b"\x0f\x0b")
            return
        if m == "syscall":
            self.emit(b"\x0f\x05")
            return
        if m == "leave":
            self.emit(b"\xc9")
            return
        if m == "ret":
            self.emit(b"\xc3")
            return
        if m == "int3":
            self.emit(b"\xcc")
            return
        if m == "mov":
            self._mov(ops)
            return
        if m == "lea":
            self._lea(ops)
            return
        if m == "xor":
            self._binop(ops, opcode=0x31)
            return
        if m == "add":
            self._add_sub(ops, add=True)
            return
        if m == "sub":
            self._add_sub(ops, add=False)
            return
        if m == "cmp":
            self._cmp(ops)
            return
        if m == "test":
            self._test(ops)
            return
        if m == "inc":
            self._incdec(ops, dec=False)
            return
        if m == "dec":
            self._incdec(ops, dec=True)
            return
        if m == "cmovne":
            dst, _ = self._reg(ops[0])
            src, _ = self._reg(ops[1])
            self.emit(self._rex(True, dst, 0, src) + b"\x0f\x45" + self._modrm(3, dst, src))
            return
        if m in _JCC:
            self.emit(b"\x0f" + bytes([_JCC[m]]))
            self._rel32(ops[0])
            return
        if m == "jmp":
            self.emit(b"\xe9")
            self._rel32(ops[0])
            return
        if m == "call":
            self.emit(b"\xe8")
            self._rel32(ops[0])
            return
        raise AsmError(f"unsupported mnemonic {m!r}")

    def _mov(self, ops: list[str]) -> None:
        if len(ops) != 2:
            raise AsmError("mov needs two operands")
        dst, src = ops
        if dst in _REGISTERS:
            dst_code, dst_size = _REGISTERS[dst]
            if src in _REGISTERS:
                src_code, src_size = _REGISTERS[src]
                if src_size != dst_size:
                    raise AsmError("mov register sizes differ")
                self.emit(
                    self._rex(dst_size == 8, src_code, 0, dst_code)
                    + b"\x89"
                    + self._modrm(3, src_code, dst_code)
                )
                return
            if _is_memory(src):
                if dst_size != 8:
                    raise AsmError("memory moves need a 64-bit register")
                self._mem(self._mem_operand(src), dst_code, opcode=[0x8B], w=True)
                return
            value = self._imm(src)
            if dst_size == 4:
                if not -(2**31) <= value < 2**32:
                    raise AsmError("imm32 out of range")
                self.emit(
                    (b"\x41" if dst_code >= 8 else b"") + bytes([0xB8 + (dst_code & 7)])
                )
                self.emit(struct.pack("<I", value & 0xFFFFFFFF))
                return
            if -(2**31) <= value < 2**31:
                self.emit(
                    self._rex(True, 0, 0, dst_code) + b"\xc7" + self._modrm(3, 0, dst_code)
                )
                self.emit(struct.pack("<i", value))
            else:
                self.emit(
                    self._rex(True, 0, 0, dst_code) + bytes([0xB8 + (dst_code & 7)])
                )
                self.emit(struct.pack("<q", value))
            return
        if _is_memory(dst):
            raise AsmError("store to memory is not supported; use a register")
        raise AsmError(f"unsupported mov destination {dst!r}")

    def _lea(self, ops: list[str]) -> None:
        dst, _ = self._reg(ops[0])
        mem = self._mem_operand(ops[1])
        self._mem(mem, dst, opcode=[0x8D], w=True)

    def _binop(self, ops: list[str], *, opcode: int) -> None:
        dst, dst_size = self._reg(ops[0])
        src, src_size = self._reg(ops[1])
        if dst_size != src_size:
            raise AsmError("operand sizes differ")
        self.emit(
            self._rex(dst_size == 8, src, 0, dst)
            + bytes([opcode])
            + self._modrm(3, src, dst)
        )

    def _add_sub(self, ops: list[str], *, add: bool) -> None:
        dst, dst_size = self._reg(ops[0])
        if ops[1] in _REGISTERS:
            src, src_size = _REGISTERS[ops[1]]
            if src_size != dst_size:
                raise AsmError("operand sizes differ")
            opcode = 0x01 if add else 0x29
            self.emit(
                self._rex(dst_size == 8, src, 0, dst)
                + bytes([opcode])
                + self._modrm(3, src, dst)
            )
            return
        value = self._imm(ops[1])
        if dst_size != 8:
            raise AsmError("imm form needs a 64-bit register")
        if -128 <= value <= 127:
            self.emit(
                self._rex(True, 0, 0, dst) + b"\x83" + self._modrm(3, 0 if add else 5, dst)
            )
            self.emit(struct.pack("<b", value))
            return
        if not -(2**31) <= value < 2**31:
            raise AsmError("add/sub immediate out of range")
        self.emit(
            self._rex(True, 0, 0, dst) + b"\x81" + self._modrm(3, 0 if add else 5, dst)
        )
        self.emit(struct.pack("<i", value))

    def _cmp(self, ops: list[str]) -> None:
        left, right = ops
        if not _is_memory(left):
            # Register-vs-register compare (39 /r dword, 3B /r qword): the
            # dependency for the predicate-IR encoder (#152/#169).  Deterministic
            # and size-checked; the register/immediate forms below are unchanged.
            try:
                left_reg, left_size = self._reg(left)
                right_reg, right_size = self._reg(right)
            except AsmError:
                left_reg = None
            if left_reg is not None:
                if left_size != right_size:
                    raise AsmError("operand sizes differ")
                if left_size not in (4, 8):
                    raise AsmError("compare supports only 32-bit and 64-bit registers")
                self.emit(self._rex(left_size == 8, right_reg, 0, left_reg))
                self.emit(b"\x39" if left_size == 4 else b"\x3b")
                self.emit(self._modrm(3, right_reg, left_reg))
                return
        if _is_memory(left):
            mem = self._mem_operand(left)
            if mem.rip:
                raise AsmError("rip-relative compare is not supported")
            if mem.base is None:
                raise AsmError("memory compare needs a base register")
            size = mem.size or 1
            try:
                right_reg, right_size = self._reg(right)
                is_register = True
            except AsmError:
                is_register = False
            if is_register:
                # mem-vs-reg (39 /r dword, 3B /r qword): closes the memory
                # compare set for relational guards (#224).  Sizes must match
                # exactly; anything else is an explicit error, never a guess.
                if size not in (4, 8):
                    raise AsmError(
                        "memory-vs-register compare needs a dword/qword size hint"
                    )
                if right_size != size:
                    raise AsmError("memory-vs-register compare sizes differ")
                self._mem(mem, right_reg, opcode=[[0x39], [0x3B]][size == 8], w=size == 8)
                return
            value = self._imm(right)
            if size == 1:
                if not -128 <= value <= 127:
                    raise AsmError("byte compare immediate must fit imm8")
                base, _ = _REGISTERS[mem.base]
                self.emit(self._rex(False, 0, 0, base) + b"\x80")
                self.emit(self._mem_tail(mem, 7))
                self.emit(struct.pack("<b", value))
                return
            if size == 2:
                raise AsmError("word compare is unsupported; use dword/qword")
            if size == 4:
                # cmp dword ptr [mem], imm32 -> 81 /7 id.  The constant may be
                # signed or unsigned 32-bit; both encode as the same four bytes.
                if not -(2**31) <= value <= 0xFFFFFFFF:
                    raise AsmError("dword compare immediate must fit 32 bits")
                self._mem(mem, 7, opcode=[0x81], w=False)
                self.emit(struct.pack("<I", value & 0xFFFFFFFF))
                return
            if size == 8:
                # cmp qword ptr [mem], imm32 sign-extended -> REX.W 81 /7 id.
                # x86-64 ground truth: a 64-bit constant must fit imm32
                # sign-extended; larger constants need a register.
                if not -(2**31) <= value < 2**31:
                    raise AsmError(
                        "qword compare immediate must fit sign-extended imm32"
                    )
                self._mem(mem, 7, opcode=[0x81], w=True)
                self.emit(struct.pack("<i", value))
                return
            raise AsmError(f"unsupported memory compare size {size}")
        reg, size = self._reg(left)
        value = self._imm(right)
        if size == 4 and -128 <= value <= 127:
            self.emit(
                self._rex(False, 0, 0, reg) + b"\x83" + self._modrm(3, 7, reg)
            )
            self.emit(struct.pack("<b", value))
            return
        self.emit(self._rex(size == 8, 0, 0, reg) + b"\x81" + self._modrm(3, 7, reg))
        self.emit(struct.pack("<i", value))

    def _test(self, ops: list[str]) -> None:
        dst, dst_size = self._reg(ops[0])
        src, src_size = self._reg(ops[1])
        if dst_size != src_size:
            raise AsmError("operand sizes differ")
        self.emit(
            self._rex(dst_size == 8, src, 0, dst)
            + b"\x85"
            + self._modrm(3, src, dst)
        )

    def _incdec(self, ops: list[str], *, dec: bool) -> None:
        reg, size = self._reg(ops[0])
        self.emit(
            (b"\x48" if size == 8 else b"")
            + b"\xff"
            + self._modrm(3, 1 if dec else 0, reg)
        )


def _is_memory(token: str) -> bool:
    """Return True when ``token`` is a memory operand (with or without size)."""
    return _MEMORY.match(token.strip()) is not None


def _split_instruction(text: str) -> tuple[str, list[str]]:
    if " " not in text:
        return text, []
    mnemonic, rest = text.split(None, 1)
    operands: list[str] = []
    depth = 0
    current = ""
    for char in rest:
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
        if char == "," and depth == 0:
            operands.append(current)
            current = ""
        else:
            current += char
    operands.append(current)
    return mnemonic, operands


def _unescape(text: str) -> bytes:
    out = bytearray()
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            index += 1
            escape = text[index]
            mapping = {"n": 10, "t": 9, "r": 13, "0": 0, "\\": 92, '"': 34, ";": 59}
            if escape in mapping:
                out.append(mapping[escape])
            elif escape == "x" and index + 2 < len(text):
                out.append(int(text[index + 1 : index + 3], 16))
                index += 2
            else:
                raise AsmError(f"unsupported escape \\{escape}")
        else:
            out.append(ord(char))
        index += 1
    return bytes(out)


def assemble(
    source: str,
    *,
    base_vaddr: int,
    externals: dict[str, int] | None = None,
) -> Assembled:
    """Assemble ``source`` for the virtual address ``base_vaddr``.

    ``externals`` maps names used by ``call``/``jmp``/``[rip+name]`` to
    absolute virtual addresses (for example the PLT stubs of the base ELF).
    """
    asm = _Assembler(base_vaddr=base_vaddr, externals=dict(externals or {}))
    for line_number, raw_line in enumerate(source.splitlines(), start=1):
        line = raw_line.split(";", 1)[0].strip()
        if not line:
            continue
        try:
            while True:
                match = _LABEL.match(line.split(None, 1)[0]) if line else None
                if not match:
                    break
                asm.bind(match.group(1))
                line = line[len(match.group(0)) :].strip()
                if not line:
                    break
            if not line:
                continue
            if line.startswith("db "):
                payload = line[3:].strip()
                if payload.startswith('"') and payload.endswith('"'):
                    asm.emit(_unescape(payload[1:-1]))
                else:
                    for part in payload.split(","):
                        value = int(part.strip(), 0)
                        if not 0 <= value <= 255:
                            raise AsmError("db value out of range")
                        asm.emit(bytes([value]))
                continue
            if line.startswith("dq "):
                for part in line[3:].split(","):
                    value = int(part.strip(), 0)
                    if not -(2**63) <= value < 2**64:
                        raise AsmError("dq value out of range")
                    asm.emit(struct.pack("<q", value))
                continue
            if line.startswith("align "):
                parts = [part.strip() for part in line.split(None, 1)[1].split(",")]
                width = int(parts[0], 0)
                fill = int(parts[1], 0) if len(parts) > 1 else 0x90
                if width <= 0:
                    raise AsmError("align width must be positive")
                while asm.here() % width:
                    asm.emit(bytes([fill]))
                continue
            mnemonic, operands = _split_instruction(line)
            asm.instruction(mnemonic, operands)
        except AsmError as exc:
            raise AsmError(f"line {line_number}: {exc}") from exc

    targets = {name: base_vaddr + offset for name, offset in asm.labels.items()}
    targets.update(asm.externals)
    for fixup in asm.fixups:
        if fixup.target not in targets:
            raise AsmError(f"undefined label {fixup.target!r}")
        target = targets[fixup.target]
        if fixup.kind == "rel32":
            delta = target - (base_vaddr + fixup.offset + 4)
            if not -(2**31) <= delta < 2**31:
                raise AsmError(f"rel32 to {fixup.target!r} out of range")
            asm.buf[fixup.offset : fixup.offset + 4] = struct.pack("<i", delta)
        elif fixup.kind == "rip32":
            delta = target - (base_vaddr + fixup.offset + 4)
            if not -(2**31) <= delta < 2**31:
                raise AsmError(f"rip32 to {fixup.target!r} out of range")
            asm.buf[fixup.offset : fixup.offset + 4] = struct.pack("<i", delta)
        else:  # pragma: no cover - only abs32 is reserved for later
            raise AsmError(f"unknown fixup kind {fixup.kind}")
    return Assembled(
        blob=bytes(asm.buf),
        labels={name: base_vaddr + offset for name, offset in asm.labels.items()},
        externals=asm.externals,
    )


#: 64-bit push encodings in save order (all GPRs except rsp; rsp is preserved
#: by the balanced stack instead of being pushed onto itself).
_PUSH64 = {
    "r15": b"\x41\x57",
    "r14": b"\x41\x56",
    "r13": b"\x41\x55",
    "r12": b"\x41\x54",
    "r11": b"\x41\x53",
    "r10": b"\x41\x52",
    "r9": b"\x41\x51",
    "r8": b"\x41\x50",
    "rdi": b"\x57",
    "rsi": b"\x56",
    "rbp": b"\x55",
    "rbx": b"\x53",
    "rdx": b"\x52",
    "rcx": b"\x51",
    "rax": b"\x50",
}
#: 64-bit pop encodings, the exact reverse of ``_PUSH64``.
_POP64 = {
    "r15": b"\x41\x5f",
    "r14": b"\x41\x5e",
    "r13": b"\x41\x5d",
    "r12": b"\x41\x5c",
    "r11": b"\x41\x5b",
    "r10": b"\x41\x5a",
    "r9": b"\x41\x59",
    "r8": b"\x41\x58",
    "rdi": b"\x5f",
    "rsi": b"\x5e",
    "rbp": b"\x5d",
    "rbx": b"\x5b",
    "rdx": b"\x5a",
    "rcx": b"\x59",
    "rax": b"\x58",
}
_SAVE_ORDER = (
    "r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
    "rdi", "rsi", "rbp", "rbx", "rdx", "rcx", "rax",
)


def instruction_guard_prologue() -> bytes:
    """Save every GPR (except rsp) and rflags for the #116 trampoline.

    Engine-owned frame, never visible to the DSL: ``pushfq`` plus 15 ``push``
    instructions, deterministic bytes.  ``rsp`` is preserved by the balanced
    push/pop pairs rather than saved onto itself.
    """
    return b"\x9c" + b"".join(_PUSH64[reg] for reg in _SAVE_ORDER)


def instruction_guard_epilogue() -> bytes:
    """Restore every GPR (except rsp) and rflags, in reverse save order."""
    return b"".join(_POP64[reg] for reg in reversed(_SAVE_ORDER)) + b"\x9d"
