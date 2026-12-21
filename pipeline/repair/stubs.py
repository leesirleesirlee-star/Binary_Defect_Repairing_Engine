"""Audited x86-64 repair stubs for the multi-class primitives.

The model selects a primitive and its parameters; this module realizes that
primitive with the deterministic encoder in :mod:`pipeline.repair.asm64`.  No
opcode or branch displacement is written by hand here, so a stub cannot drift
from the instruction sequence the verifier certifies.

Every stub is self-contained: it adds no import, no PLT/GOT entry and no
relocation.  The reject path uses only the Linux ``write`` (1) and
``exit_group`` (231) syscalls, and the valid path tail-jumps to the original
call target so ``rdi``/``rsi`` and the return address pushed by the redirecting
``call`` are untouched.

Control flow per primitive
--------------------------
``length_guard``
    Scan ``[rsi, rsi+capacity)`` for a NUL byte.  A NUL means the copy fits, so
    tail-jump to the target.  No NUL means the source is too long: write the
    fixture message to fd 2 with a partial-write loop, then ``exit_group(1)``
    and ``ud2``.
``null_guard``
    ``test rdi, rdi``; zero takes the same reject path, non-zero tail-jumps to
    the target.
``bypass_call``
    No stub at all (``blob == b""``); the site becomes five ``nop`` bytes and
    the caller emits them.
``format_literalize``
    ``mov rdx,rsi``; ``lea rsi,[rip+literal]``; ``xor eax,eax``; tail-jump to
    the target.  The literal is ``(literal_format or "%s") + NUL`` and lives
    immediately after the code.

The stub is data for the edit manifest and the verifier.  This module never
executes it and never writes a binary.
"""

from __future__ import annotations

from dataclasses import dataclass

from pipeline.repair.asm64 import AsmError, assemble

__all__ = [
    "CODE_LIMIT",
    "DATA_LIMIT",
    "PRIMITIVES",
    "StubError",
    "StubPlan",
    "build_stub",
]

#: Maximum encoded code bytes for one primitive (interface limit).
CODE_LIMIT = 256
#: Maximum data bytes (message or format literal, including its NUL).
DATA_LIMIT = 64
#: The primitives this module can realize.
PRIMITIVES = ("length_guard", "null_guard", "bypass_call", "format_literalize")

#: Name of the external absolute target passed to the assembler.
_TARGET = "target"
_MESSAGE_LABEL = "message"
_LITERAL_LABEL = "literal"
_DEFAULT_LITERAL = "%s"

# Linux x86-64 syscall numbers and file descriptors used by the reject path.
_SYS_WRITE = 1
_SYS_EXIT_GROUP = 231
_STDERR_FD = 2
_REJECT_STATUS = 1

#: Highest capacity the byte-immediate comparison supports.
_MAX_CAPACITY = 255


class StubError(ValueError):
    """Raised when a stub cannot be encoded inside the frozen limits."""


@dataclass(frozen=True)
class StubPlan:
    """One encoded stub plus the metadata the manifest and verifier need.

    ``blob`` is ``code + data``.  ``data_vaddr`` always equals
    ``entry_vaddr + code_size``; ``labels`` maps every label to its absolute
    virtual address (the encoder resolves them from the entry address).
    """

    blob: bytes
    code_size: int
    data_size: int
    data_vaddr: int
    entry_vaddr: int
    labels: dict[str, int]

    @property
    def total_size(self) -> int:
        """Return the number of bytes the stub occupies in the reserved range."""
        return len(self.blob)


def _require_int(name: str, value: object) -> int:
    """Return ``value`` as an ``int``, rejecting bools and non-integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise StubError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def _require_bytes(name: str, value: object) -> bytes:
    """Return ``value`` as ``bytes``, rejecting any other type."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise StubError(f"{name} must be bytes, got {type(value).__name__}")


def _capacity(parameters: dict) -> int:
    """Read and range-check ``parameters["capacity_bytes"]``."""
    if "capacity_bytes" not in parameters:
        raise StubError('length_guard requires parameters["capacity_bytes"]')
    capacity = _require_int("capacity_bytes", parameters["capacity_bytes"])
    if capacity <= 0:
        raise StubError(f"capacity_bytes must be unsigned and positive, got {capacity}")
    if capacity > _MAX_CAPACITY:
        raise StubError(
            f"capacity_bytes={capacity} exceeds the supported immediate range "
            f"1..{_MAX_CAPACITY}"
        )
    return capacity


def _message_bytes(message: object, primitive: str) -> bytes:
    """Return the reject-path message bytes required by ``primitive``."""
    if message is None:
        raise StubError(f"{primitive} requires the fixture contract message bytes")
    return _require_bytes("message", message)


def _reject_source(message_size: int) -> str:
    """Return the syscall-only reject path (write loop, exit_group, ud2)."""
    return f"""mov edi, {_STDERR_FD}
lea rsi, [rip+{_MESSAGE_LABEL}]
mov edx, {message_size}
.write_loop:
mov eax, {_SYS_WRITE}
syscall
test eax, eax
jle .exit
add rsi, rax
sub edx, eax
jnz .write_loop
.exit:
mov eax, {_SYS_EXIT_GROUP}
mov edi, {_REJECT_STATUS}
syscall
ud2
"""


def _length_guard_source(capacity: int, message_size: int) -> str:
    """Return the length_guard listing; the reject path is the fall-through."""
    return f"""xor eax, eax
.scan:
cmp byte ptr [rsi+rax], 0
je .valid
inc eax
cmp eax, {capacity}
jb .scan
{_reject_source(message_size)}
.valid:
jmp {_TARGET}
{_MESSAGE_LABEL}:
"""


def _null_guard_source(message_size: int) -> str:
    """Return the null_guard listing: zero falls through to the reject path."""
    return f"""test rdi, rdi
jnz .valid
{_reject_source(message_size)}
.valid:
jmp {_TARGET}
{_MESSAGE_LABEL}:
"""


def _format_literalize_source() -> str:
    """Return the format_literalize listing: replace rsi with the literal."""
    return f"""mov rdx, rsi
lea rsi, [rip+{_LITERAL_LABEL}]
xor eax, eax
jmp {_TARGET}
{_LITERAL_LABEL}:
"""


def _emit(
    primitive: str,
    source: str,
    *,
    entry_vaddr: int,
    target_vaddr: int,
    data: bytes,
    data_label: str,
) -> StubPlan:
    """Assemble ``source`` and append ``data`` immediately after its code."""
    try:
        assembled = assemble(
            source,
            base_vaddr=entry_vaddr,
            externals={_TARGET: target_vaddr},
        )
    except AsmError as exc:
        raise StubError(f"{primitive}: cannot encode the stub: {exc}") from exc

    code_size = assembled.size
    if code_size <= 0:
        raise StubError(f"{primitive}: encoder produced an empty stub")
    if code_size > CODE_LIMIT:
        raise StubError(f"{primitive}: code {code_size} bytes exceeds {CODE_LIMIT}")
    if len(data) > DATA_LIMIT:
        raise StubError(f"{primitive}: data {len(data)} bytes exceeds {DATA_LIMIT}")
    data_vaddr = entry_vaddr + code_size
    if assembled.labels.get(data_label) != data_vaddr:
        raise StubError(
            f"{primitive}: data label {data_label!r} is not immediately after the code"
        )

    labels = dict(assembled.labels)
    return StubPlan(
        blob=assembled.blob + data,
        code_size=code_size,
        data_size=len(data),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=labels,
    )


def build_stub(
    primitive: str,
    *,
    entry_vaddr: int,
    site_vaddr: int,
    target_vaddr: int,
    parameters: dict,
    message: bytes | None,
    literal_format: str | None = None,
) -> StubPlan:
    """Encode ``primitive`` to run at ``entry_vaddr``.

    Parameters
    ----------
    primitive:
        One of :data:`PRIMITIVES`.
    entry_vaddr:
        Virtual address where ``blob[0]`` will be written; the fixed contract
        call site redirects here.
    site_vaddr:
        Virtual address of the original call site.  Kept for the interface and
        for diagnostics; the encoded code has no site-relative fixup.
    target_vaddr:
        Absolute virtual address of the call the stub replaces.  The valid path
        tail-jumps here.
    parameters:
        Frozen fixture parameters.  ``length_guard`` reads
        ``capacity_bytes``; the other primitives ignore it.
    message:
        Frozen contract message bytes for the reject path (guards only).
    literal_format:
        ``format_literalize`` format literal; ``None`` means ``"%s"``.

    Raises
    ------
    StubError
        When the primitive is unknown, a parameter is out of range, or the
        encoded code/data breaks the interface limits.
    """
    if primitive not in PRIMITIVES:
        raise StubError(
            f"unsupported primitive {primitive!r}; expected one of "
            f"{', '.join(PRIMITIVES)}"
        )
    if isinstance(entry_vaddr, bool) or not isinstance(entry_vaddr, int):
        raise StubError("entry_vaddr must be an integer virtual address")
    if isinstance(site_vaddr, bool) or not isinstance(site_vaddr, int):
        raise StubError("site_vaddr must be an integer virtual address")
    if isinstance(target_vaddr, bool) or not isinstance(target_vaddr, int):
        raise StubError("target_vaddr must be an integer virtual address")
    if not isinstance(parameters, dict):
        raise StubError("parameters must be a mapping")

    if primitive == "bypass_call":
        # No code, no data: apply_plan writes five NOPs at the call site.
        return StubPlan(
            blob=b"",
            code_size=0,
            data_size=0,
            data_vaddr=entry_vaddr,
            entry_vaddr=entry_vaddr,
            labels={},
        )

    if primitive == "length_guard":
        capacity = _capacity(parameters)
        data = _message_bytes(message, primitive)
        return _emit(
            primitive,
            _length_guard_source(capacity, len(data)),
            entry_vaddr=entry_vaddr,
            target_vaddr=target_vaddr,
            data=data,
            data_label=_MESSAGE_LABEL,
        )

    if primitive == "null_guard":
        data = _message_bytes(message, primitive)
        return _emit(
            primitive,
            _null_guard_source(len(data)),
            entry_vaddr=entry_vaddr,
            target_vaddr=target_vaddr,
            data=data,
            data_label=_MESSAGE_LABEL,
        )

    # format_literalize
    if literal_format is None or literal_format == "":
        literal = _DEFAULT_LITERAL
    elif not isinstance(literal_format, str):
        raise StubError("literal_format must be a string or None")
    else:
        literal = literal_format
    data = literal.encode("utf-8") + b"\x00"
    if b"\x00" in data[:-1]:
        raise StubError("literal_format must not contain a NUL byte")
    return _emit(
        primitive,
        _format_literalize_source(),
        entry_vaddr=entry_vaddr,
        target_vaddr=target_vaddr,
        data=data,
        data_label=_LITERAL_LABEL,
    )
