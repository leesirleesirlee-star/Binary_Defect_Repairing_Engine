"""Localise the defect call site from a captured guest crash (issue #100).

The host reads bytes only: this module parses the ELF with pyelftools, walks the
``stack_words`` of a ``CrashContextV1`` capture, and treats every word that looks
like a return address of an ``E8 rel32`` call (decoded immediately *below* the
word, inside an executable ``PT_LOAD`` segment) as a candidate call site. The call
target is resolved to a PLT stub or a symbol-table function; the primary
candidate is the one closest to the crash frame (smallest stack index). A crash
that yields no candidate is reported as not localised with a reason: the
localiser never guesses a site.

The localiser never executes the ELF and never reads a frozen fixture manifest.

Addresses are emitted as lowercase ``0x`` hex strings, matching the fixture
manifests and the crash context. The x86-64 PLT mapping tries the CET-style
``.plt.sec`` layout first (one 16-byte stub per relocation, in order), then the
classic lazy-binding ``.plt`` layout (a 16-byte PLT0 followed by one stub per
relocation). Position-independent executables are not relocated here: a stack
word is accepted only when it already falls inside a segment, so an ET_DYN image
whose stack words are link-time addresses simply yields no candidate.
"""

from __future__ import annotations

import io
import re
import struct
from bisect import bisect_right
from dataclasses import dataclass

from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

__all__ = [
    "LocaliseError",
    "localise_crash",
    "localise_store_site",
    "localise_format_string",
    "localise_index_source",
]

_SCHEMA_VERSION = 1

#: opcode of ``call rel32`` (the only call form the localiser decodes).
_CALL_OPCODE = 0xE8
#: ``p_flags`` execute bit (PF_X).
_PF_X = 0x1
#: x86-64 ``R_X86_64_JUMP_SLOT`` relocation type.
_JUMP_SLOT = 7
#: PLT stub stride, in bytes, for both supported layouts.
_PLT_ENTRY_SIZE = 16
#: Size of the ``call rel32`` instruction.
_CALL_SIZE = 5
#: Fixed reason for a crash context that produced no candidate (never guessed).
_NO_CALL_SITE_REASON = "no E8 call site in stack words"

_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,16}$")


class LocaliseError(ValueError):
    """Raised when the crash context or the ELF bytes cannot be interpreted."""


@dataclass(frozen=True)
class _Segment:
    """One file-backed ``PT_LOAD`` segment."""

    vaddr: int
    filesz: int
    offset: int
    executable: bool


class _ElfImage:
    """Read-only view of the bytes the localiser is allowed to use."""

    def __init__(self, elf_bytes: bytes) -> None:
        self._data = elf_bytes
        try:
            self._elf = ELFFile(io.BytesIO(elf_bytes))
            self._loads = self._read_loads()
            self._plt_symbols = self._read_plt_symbols()
            self._functions = self._read_function_symbols()
        except LocaliseError:
            raise
        except (ELFError, ValueError, KeyError, EOFError, struct.error) as exc:
            raise LocaliseError(f"cannot parse ELF bytes: {exc}") from exc
        self._function_addresses = sorted(self._functions)

    # -- segments ---------------------------------------------------------

    def _read_loads(self) -> list[_Segment]:
        loads: list[_Segment] = []
        for segment in self._elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            loads.append(
                _Segment(
                    vaddr=int(segment["p_vaddr"]),
                    filesz=int(segment["p_filesz"]),
                    offset=int(segment["p_offset"]),
                    executable=bool(int(segment["p_flags"]) & _PF_X),
                )
            )
        return loads

    def is_executable(self, vaddr: int) -> bool:
        """Return whether ``vaddr`` lies in an executable, file-backed segment."""
        return any(
            segment.executable
            and segment.vaddr <= vaddr < segment.vaddr + segment.filesz
            for segment in self._loads
        )

    def vaddr_to_file_bytes(self, vaddr: int, size: int) -> bytes | None:
        """Return ``size`` file-backed bytes at ``vaddr``, or None."""
        for segment in self._loads:
            end = segment.vaddr + segment.filesz
            if segment.vaddr <= vaddr and vaddr + size <= end:
                start = segment.offset + (vaddr - segment.vaddr)
                chunk = self._data[start : start + size]
                if len(chunk) == size:
                    return chunk
        return None

    # -- symbols ----------------------------------------------------------

    def _read_plt_symbols(self) -> dict[int, str]:
        """Map PLT stub virtual address -> ``name@plt``."""
        names = self._plt_relocation_names()
        if not names:
            return {}
        stubs = self._plt_stub_addresses(len(names))
        resolved: dict[int, str] = {}
        for stub, name in zip(stubs, names, strict=False):
            if name:
                resolved[stub] = f"{name}@plt"
        return resolved

    def _plt_relocation_names(self) -> list[str | None]:
        """Return dynsym names in relocation order for the PLT entries."""
        for section_name in (".rela.plt", ".rel.plt"):
            section = self._elf.get_section_by_name(section_name)
            if isinstance(section, RelocationSection) and section.num_relocations():
                return [
                    self._relocation_symbol_name(section, reloc)
                    for reloc in section.iter_relocations()
                ]
        # Fallback for builds that carry JUMP_SLOT relocations in .rela.dyn.
        names: list[str | None] = []
        for section_name in (".rela.dyn", ".rel.dyn"):
            section = self._elf.get_section_by_name(section_name)
            if not isinstance(section, RelocationSection):
                continue
            for reloc in section.iter_relocations():
                if int(reloc["r_info_type"]) != _JUMP_SLOT:
                    continue
                names.append(self._relocation_symbol_name(section, reloc))
        return names

    def _relocation_symbol_name(
        self, section: RelocationSection, reloc: dict
    ) -> str | None:
        symbol_index = int(reloc["r_info_sym"])
        if not symbol_index:
            return None
        symbol_table = self._elf.get_section(section["sh_link"])
        if not isinstance(symbol_table, SymbolTableSection):
            return None
        symbol = symbol_table.get_symbol(symbol_index)
        return symbol.name or None

    def _plt_stub_addresses(self, count: int) -> list[int]:
        """Return the PLT entries in relocation order for the supported layouts."""
        plt_sec = self._elf.get_section_by_name(".plt.sec")
        if plt_sec is not None:
            base = int(plt_sec["sh_addr"])
            size = int(plt_sec["sh_size"])
            if base and size >= count * _PLT_ENTRY_SIZE:
                return [base + _PLT_ENTRY_SIZE * index for index in range(count)]
        plt = self._elf.get_section_by_name(".plt")
        if plt is not None:
            base = int(plt["sh_addr"])
            if base:
                # Classic layout: a 16-byte PLT0 followed by one stub per entry.
                return [base + _PLT_ENTRY_SIZE * (index + 1) for index in range(count)]
        return []

    def _read_function_symbols(self) -> dict[int, str]:
        """Map strict function-symbol value -> name (first table wins)."""
        functions: dict[int, str] = {}
        for section in self._elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            for symbol in section.iter_symbols():
                if symbol["st_info"]["type"] != "STT_FUNC" or not symbol.name:
                    continue
                value = int(symbol["st_value"])
                if value:
                    functions.setdefault(value, symbol.name)
        return functions

    def resolve_target(self, target: int) -> tuple[str | None, str | None]:
        """Return ``(symbol, source)`` for a call target, or ``(None, None)``."""
        plt_symbol = self._plt_symbols.get(target)
        if plt_symbol is not None:
            return plt_symbol, "plt"
        exact = self._functions.get(target)
        if exact is not None:
            return exact, "symtab"
        if not self.is_executable(target):
            # A call outside the image is external; a "nearest" guess would lie.
            return None, None
        position = bisect_right(self._function_addresses, target)
        if position:
            return self._functions[self._function_addresses[position - 1]], "nearest"
        return None, None


def _parse_hex(value: object, field: str) -> int:
    """Parse a strict ``0x``-prefixed 64-bit hex string or raise LocaliseError."""
    if not isinstance(value, str) or not _HEX_RE.match(value):
        raise LocaliseError(
            f"malformed crash context: {field}={value!r} is not a 0x-prefixed 64-bit hex string"
        )
    return int(value, 16)


def _is_canonical(address: int) -> bool:
    """Return whether ``address`` is a canonical x86-64 virtual address."""
    return address < (1 << 47) or address >= (1 << 64) - (1 << 47)


def _validate_crash(crash: object) -> None:
    """Validate the required CrashContextV1 fields the localiser uses."""
    if not isinstance(crash, dict):
        raise LocaliseError("malformed crash context: expected a JSON object")
    if crash.get("schema_version") != _SCHEMA_VERSION:
        raise LocaliseError(
            "malformed crash context: unsupported schema_version "
            f"{crash.get('schema_version')!r}"
        )
    signal = crash.get("signal")
    if not isinstance(signal, str) or not signal:
        raise LocaliseError("malformed crash context: 'signal' must be a non-empty string")
    registers = crash.get("registers")
    if not isinstance(registers, dict):
        raise LocaliseError("malformed crash context: 'registers' must be an object")
    for register in ("rsp", "rip"):
        if register not in registers:
            raise LocaliseError(f"malformed crash context: registers.{register} is missing")
        _parse_hex(registers[register], f"registers.{register}")
    stack_words = crash.get("stack_words")
    if not isinstance(stack_words, list):
        raise LocaliseError("malformed crash context: 'stack_words' must be an array")
    for index, word in enumerate(stack_words):
        _parse_hex(word, f"stack_words[{index}]")
    if "stack_base" not in crash:
        raise LocaliseError("malformed crash context: 'stack_base' is missing")
    _parse_hex(crash["stack_base"], "stack_base")


def _hex(value: int) -> str:
    return f"0x{value:x}"


def localise_crash(elf_bytes: bytes, crash: dict) -> dict:
    """Map a captured crash's stack return addresses to call sites.

    ``elf_bytes`` are the bytes of the executable the crash was captured from and
    ``crash`` is a ``CrashContextV1`` object (see ``guest/capture_crash.py``). The
    returned dict carries every decoded candidate, the primary (smallest stack
    index) call site and an explicit ``localized``/``reason`` pair. A malformed
    crash context raises :class:`LocaliseError`; nothing is guessed.
    """
    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        raise LocaliseError("elf_bytes must be bytes-like")
    if not elf_bytes:
        raise LocaliseError("elf_bytes is empty")
    _validate_crash(crash)
    image = _ElfImage(bytes(elf_bytes))

    candidates: list[dict] = []
    seen_call_sites: set[int] = set()
    for stack_index, word in enumerate(crash["stack_words"]):
        return_address = _parse_hex(word, f"stack_words[{stack_index}]")
        if return_address == 0 or not _is_canonical(return_address):
            continue
        if not image.is_executable(return_address):
            continue
        call_site = return_address - _CALL_SIZE
        instruction = image.vaddr_to_file_bytes(call_site, _CALL_SIZE)
        if instruction is None or instruction[0] != _CALL_OPCODE:
            continue
        if call_site in seen_call_sites:
            continue
        seen_call_sites.add(call_site)
        relative = struct.unpack_from("<i", instruction, 1)[0]
        target = call_site + _CALL_SIZE + relative
        target_symbol, symbol_source = image.resolve_target(target)
        candidates.append(
            {
                "stack_index": stack_index,
                "return_address": _hex(return_address),
                "call_site": _hex(call_site),
                "target_vaddr": _hex(target),
                "target_symbol": target_symbol,
                "symbol_source": symbol_source,
            }
        )

    primary = candidates[0] if candidates else None
    localized = primary is not None
    return {
        "schema_version": _SCHEMA_VERSION,
        "signal": crash["signal"],
        "crash_pc": _hex(_parse_hex(crash["registers"]["rip"], "registers.rip")),
        "stack_base": _hex(_parse_hex(crash["stack_base"], "stack_base")),
        "candidates": candidates,
        "primary_call_site": primary["call_site"] if primary else None,
        "primary_target_symbol": primary["target_symbol"] if primary else None,
        "localized": localized,
        "reason": None if localized else _NO_CALL_SITE_REASON,
    }


#: Maximum x86-64 instruction length capstone is asked to decode at the site.
_MAX_INSN_BYTES = 15


def _written_memory_operand(insn: object) -> object | None:
    """Return the memory operand the instruction writes, or None."""
    for operand in insn.operands:
        if operand.type == X86_OP_MEM and (operand.access & CS_AC_WRITE):
            return operand
    return None


def _operand_name(md: object, operand: object) -> str | None:
    """Return a short name for an operand: register, immediate or memory base."""
    if operand.type == X86_OP_REG:
        return md.reg_name(operand.reg)
    if operand.type == X86_OP_IMM:
        return str(operand.imm)
    if operand.type == X86_OP_MEM:
        return md.reg_name(operand.mem.base) if operand.mem.base else None
    return None


def localise_store_site(elf_bytes: bytes, crash: dict) -> dict:
    """Localise a store-kind (non-call) defect site from the faulting PC.

    For a store-kind SIGSEGV the faulting instruction at ``registers.rip`` is
    the store itself. This decodes exactly one instruction at ``rip`` and
    returns it as the site only when it writes to memory; otherwise the result
    is not localised (never guessed). ``elf_bytes`` are read-only; the ELF is
    never executed.
    """
    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        raise LocaliseError("elf_bytes must be bytes-like")
    if not elf_bytes:
        raise LocaliseError("elf_bytes is empty")
    _validate_crash(crash)
    image = _ElfImage(bytes(elf_bytes))

    rip = _parse_hex(crash["registers"]["rip"], "registers.rip")

    def _not_localised(reason: str) -> dict:
        return {
            "schema_version": _SCHEMA_VERSION,
            "signal": crash["signal"],
            "crash_pc": _hex(rip),
            "localized": False,
            "site_vaddr": None,
            "instruction": None,
            "length": None,
            "bytes": None,
            "operands": None,
            "reason": reason,
        }

    if not _is_canonical(rip) or not image.is_executable(rip):
        return _not_localised("rip is outside an executable segment")

    code = image.vaddr_to_file_bytes(rip, _MAX_INSN_BYTES)
    if code is None:
        return _not_localised("rip is not file-backed")

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    decoded = list(md.disasm(code, rip))
    if not decoded:
        return _not_localised("cannot decode instruction at rip")
    insn = decoded[0]

    mem = _written_memory_operand(insn)
    if mem is None:
        return _not_localised("rip is not a store instruction")

    source = None
    for operand in insn.operands:
        if operand.type == X86_OP_MEM and (operand.access & CS_AC_WRITE):
            continue
        source = _operand_name(md, operand)
        break

    return {
        "schema_version": _SCHEMA_VERSION,
        "signal": crash["signal"],
        "crash_pc": _hex(rip),
        "localized": True,
        "site_vaddr": _hex(rip),
        "instruction": f"{insn.mnemonic} {insn.op_str}".strip(),
        "length": insn.size,
        "bytes": insn.bytes.hex(" "),
        "operands": {"destination": _operand_name(md, mem), "source": source},
        "reason": None,
    }


#: Format-argument register for each printf-family callee (System V AMD64 ABI).
_FORMAT_REGISTER: dict[str, str] = {
    "printf": "rdi",
    "vprintf": "rdi",
    "fprintf": "rsi",
    "sprintf": "rsi",
    "vfprintf": "rsi",
    "vsprintf": "rsi",
    "snprintf": "rdx",
    "vsnprintf": "rdx",
    "syslog": "rsi",
}


def _bare_symbol(symbol: str | None) -> str | None:
    """Strip a PLT / version suffix and the glibc stdio redirection prefix."""
    if not symbol:
        return None
    name = symbol.split("@", 1)[0]
    if name.startswith("__isoc99_"):
        name = name[len("__isoc99_"):]
    return name


#: ``lea <reg>, [rip+disp32]`` modrm byte per format register (mod=00, rm=101).
_LEA_RIP_MODRM: dict[str, int] = {"rdi": 0x3D, "rsi": 0x35, "rdx": 0x15}

#: Bytes scanned backwards from a call site for the constant-format ``lea``.
_BACKSCAN_BYTES = 8


def _scan_calls(image: _ElfImage) -> list[tuple[int, int]]:
    """Return ``(call_site, target)`` for every ``E8 rel32`` call in the
    executable ``PT_LOAD`` segments, in address order."""
    calls: list[tuple[int, int]] = []
    for segment in image._loads:
        if not segment.executable:
            continue
        data = image._data[segment.offset : segment.offset + segment.filesz]
        index = 0
        while index + _CALL_SIZE <= len(data):
            if data[index] != _CALL_OPCODE:
                index += 1
                continue
            relative = struct.unpack_from("<i", data, index + 1)[0]
            site = segment.vaddr + index
            calls.append((site, site + _CALL_SIZE + relative))
            index += _CALL_SIZE
    return calls


def _format_is_constant(image: _ElfImage, site: int, fmt_reg: str) -> bool:
    """Return True when the format argument is a constant ``lea`` string.

    A constant format string is loaded with ``lea <fmt_reg>, [rip+disp32]``;
    the byte pattern ``0x8D <modrm>`` (modrm = 00:fmt_reg:101) identifies it
    without full disassembly. Any other setup is treated as user-controlled.
    """
    modrm = _LEA_RIP_MODRM.get(fmt_reg)
    if modrm is None:
        return False
    window = image.vaddr_to_file_bytes(site - _BACKSCAN_BYTES, _BACKSCAN_BYTES)
    if window is None:
        return False
    for index in range(len(window) - 1):
        if window[index] == 0x8D and window[index + 1] == modrm:
            return True
    return False


def localise_format_string(elf_bytes: bytes) -> dict:
    """Localise format-string (CWE-134) sites statically (L4 signal, #196).

    Byte-scans the executable ``PT_LOAD`` segments for calls to printf-family
    functions and returns, for each call whose format argument is not a constant
    ``lea`` string, a candidate site. This is the static/taint/pattern signal
    for no-signal defects: the crash-driven localiser is not the only path. It
    is a heuristic signal, not a proof — the verdict still belongs to the
    verifier.
    """
    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        raise LocaliseError("elf_bytes must be bytes-like")
    if not elf_bytes:
        raise LocaliseError("elf_bytes is empty")
    image = _ElfImage(bytes(elf_bytes))

    candidates: list[dict] = []
    for site, target in _scan_calls(image):
        symbol, _source = image.resolve_target(target)
        name = _bare_symbol(symbol)
        fmt_reg = _FORMAT_REGISTER.get(name) if name else None
        if fmt_reg is None:
            continue
        if _format_is_constant(image, site, fmt_reg):
            continue
        candidates.append(
            {
                "site_vaddr": _hex(site),
                "function": name,
                "format_register": fmt_reg,
                "controlled": True,
            }
        )

    return {
        "schema_version": _SCHEMA_VERSION,
        "localized": bool(candidates),
        "candidates": candidates,
        "reason": None if candidates else "no controlled-format printf-family call",
    }


_INDEX_SOURCE_FUNCTIONS: frozenset[str] = frozenset(
    {"scanf", "fscanf", "sscanf", "atoi", "atol", "strtol", "strtoul"}
)


def localise_index_source(elf_bytes: bytes) -> dict:
    """Localise potential CWE-129 integer-index sources statically (L4, #196).

    Byte-scans the executable for calls to input/parse functions (``scanf`` /
    ``fscanf`` / ``sscanf`` / ``atoi`` / ``atol`` / ``strtol`` / ``strtoul``)
    and returns each call site as a candidate index source. This is a weak,
    pattern-level signal: it does not yet prove the value reaches an array
    access without a bounds check — that taint/bounds analysis is a follow-up.
    The verdict still belongs to the verifier.
    """
    if not isinstance(elf_bytes, (bytes, bytearray, memoryview)):
        raise LocaliseError("elf_bytes must be bytes-like")
    if not elf_bytes:
        raise LocaliseError("elf_bytes is empty")
    image = _ElfImage(bytes(elf_bytes))

    candidates: list[dict] = []
    for site, target in _scan_calls(image):
        symbol, _source = image.resolve_target(target)
        name = _bare_symbol(symbol)
        if name not in _INDEX_SOURCE_FUNCTIONS:
            continue
        candidates.append({"site_vaddr": _hex(site), "function": name})

    return {
        "schema_version": _SCHEMA_VERSION,
        "localized": bool(candidates),
        "candidates": candidates,
        "reason": None if candidates else "no integer-index source call",
    }
