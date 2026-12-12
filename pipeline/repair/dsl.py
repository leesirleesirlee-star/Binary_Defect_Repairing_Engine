"""Validate and compile a model-authored guard program (dsl-v1).

The model is the author of the machine code: it writes the check portion of a
repair as x86-64 instructions over symbolic roles (``{destination}``,
``{source}``, ``{size}``) and frozen parameters.  This module validates that
dialect and compiles it with the deterministic encoder in
:mod:`pipeline.repair.asm64`, then appends the engine-owned reject and accept
paths so the resulting stub is byte-identical to the audited primitive it
replaces.

The whitelist, the role binding and the engine-owned exits are not a permission
dodge; they are the discipline that makes the model-authored machine code
satisfy the project's hard constraints (encoding length, ABI, registers,
control flow, memory layout) and that lets the generic V4 certificate prove
"no forbidden effect".  Semantics still belong to the frozen contract and the
guest, never to this module.
"""

from __future__ import annotations

import re

from pipeline.repair.asm64 import AsmError, assemble
from pipeline.repair.stubs import (
    _MESSAGE_LABEL,
    _TARGET,
    CODE_LIMIT,
    DATA_LIMIT,
    StubPlan,
    _reject_source,
)

__all__ = [
    "DslError",
    "ROLES",
    "ALLOWED_MNEMONICS",
    "JCC_MNEMONICS",
    "compile_guard",
]

#: Roles the plan may reference; the binding to registers lives in the finding.
ROLES = ("destination", "source", "size")

#: Mnemonics the model may write.  A strict subset of what asm64.py encodes.
ALLOWED_MNEMONICS = frozenset({
    "mov", "lea", "xor", "add", "sub", "cmp", "test", "inc", "dec", "nop",
    "jmp", "je", "jne", "jz", "jnz", "jb", "jae", "ja", "jbe", "jl", "jle",
    "jg", "jge",
})

#: Conditional branches (used to enforce local-label jump targets).
JCC_MNEMONICS = frozenset({
    "je", "jne", "jz", "jnz", "jb", "jae", "ja", "jbe", "jl", "jle", "jg", "jge",
})

#: Labels the engine defines; the model may reference but never define them.
_RESERVED_LABELS = frozenset({".valid", ".reject"})

#: 64-bit register name -> its 32-bit name, for role-binding protection.
_64_TO_32 = {
    "rax": "eax", "rcx": "ecx", "rdx": "edx", "rbx": "ebx",
    "rsp": "esp", "rbp": "ebp", "rsi": "esi", "rdi": "edi",
    "r8": "r8d", "r9": "r9d", "r10": "r10d", "r11": "r11d",
    "r12": "r12d", "r13": "r13d", "r14": "r14d", "r15": "r15d",
}
_ALL_REGISTERS = frozenset(_64_TO_32) | frozenset(_64_TO_32.values())

_LABEL_DEF = re.compile(r"^(\.?[A-Za-z_][A-Za-z0-9_.]*):$")
_LOCAL_LABEL = re.compile(r"^\.[A-Za-z_][A-Za-z0-9_.]*$")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9_.]+")


class DslError(ValueError):
    """Raised when a guard violates the dialect or cannot be compiled."""


def _split_instruction(text: str) -> tuple[str, list[str]]:
    """Split ``mnemonic operands`` the same way asm64 does, ignoring brackets."""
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


def _protected_registers(roles: dict[str, str]) -> set[str]:
    """Return the 64- and 32-bit names of every role-bound register."""
    protected: set[str] = set()
    for role, reg in roles.items():
        if role not in ROLES:
            raise DslError(f"unknown role {role!r}; expected one of {ROLES}")
        if reg not in _64_TO_32:
            raise DslError(f"role {role!r} maps to unsupported register {reg!r}")
        protected.add(reg)
        protected.add(_64_TO_32[reg])
    return protected


def _check_operand(operand: str, protected: set[str], mnemonic: str) -> None:
    """Reject a bare role register and any non-local jump target."""
    operand = operand.strip()
    if not operand:
        return
    for token in _TOKEN_SPLIT.split(operand):
        if token in _ALL_REGISTERS and token in protected:
            raise DslError(
                f"bare role register {token!r}; reference the role by its "
                "placeholder instead"
            )
    if mnemonic == "jmp" or mnemonic in JCC_MNEMONICS:
        if not _LOCAL_LABEL.match(operand):
            raise DslError(
                f"jump target {operand!r} must be a local label; the accept "
                "tail-jump is engine-owned"
            )


def _validate(source: str, protected: set[str]) -> None:
    """Validate the dialect before any substitution or assembly."""
    for raw in source.splitlines():
        line = raw.split(";", 1)[0].strip()
        if not line:
            continue
        first = line.split(None, 1)[0]
        match = _LABEL_DEF.match(first)
        if match:
            label = match.group(1)
            if not label.startswith("."):
                raise DslError(f"guard label {label!r} must be local (start with '.')")
            if label in _RESERVED_LABELS:
                raise DslError(f"reserved label {label!r} may not be defined by the model")
            line = line[len(first):].strip()
            if not line:
                continue
        mnemonic, operands = _split_instruction(line)
        if mnemonic not in ALLOWED_MNEMONICS:
            raise DslError(f"mnemonic {mnemonic!r} is not in the guard whitelist")
        for operand in operands:
            _check_operand(operand, protected, mnemonic)


def _substitute(source: str, roles: dict[str, str], parameters: dict[str, int]) -> str:
    """Replace ``{role}`` and ``{param}`` placeholders with concrete tokens."""
    def repl(match: re.Match) -> str:
        name = match.group(1)
        if name in roles:
            return roles[name]
        if name in parameters:
            return str(parameters[name])
        raise DslError(f"unknown placeholder {{{name}}}")
    return _PLACEHOLDER.sub(repl, source)


def _require_inputs(
    roles: dict[str, str],
    parameters: dict[str, int],
    message: bytes,
    entry_vaddr: int,
    target_vaddr: int,
) -> None:
    if not isinstance(roles, dict) or not roles:
        raise DslError("roles must be a non-empty mapping of role -> 64-bit register")
    if not isinstance(parameters, dict):
        raise DslError("parameters must be a mapping of name -> integer")
    for name, value in parameters.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise DslError(f"parameter {name!r} must be an integer")
    if not isinstance(message, bytes):
        raise DslError("message must be bytes")
    for name, value in (("entry_vaddr", entry_vaddr), ("target_vaddr", target_vaddr)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise DslError(f"{name} must be an integer virtual address")


def compile_guard(
    source: str,
    *,
    roles: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
    target_vaddr: int,
    message: bytes,
) -> StubPlan:
    """Compile a model-authored guard into the stub bytes the verifier certifies.

    ``source`` is the check portion written by the model (roles and parameters
    only, local labels, whitelist mnemonics).  This function appends the fixed
    reject block, the accept tail-jump and the message data, then assembles with
    :func:`pipeline.repair.asm64.assemble`.  The returned :class:`StubPlan` is
    byte-identical to ``stubs.build_stub`` for the equivalent primitive.
    """
    _require_inputs(roles, parameters, message, entry_vaddr, target_vaddr)
    protected = _protected_registers(roles)
    _validate(source, protected)
    substituted = _substitute(source, roles, parameters)

    reject = _reject_source(len(message)).rstrip("\n")
    full = "\n".join([
        substituted.rstrip("\n"),
        ".reject:",
        reject,
        ".valid:",
        f"jmp {_TARGET}",
        f"{_MESSAGE_LABEL}:",
        "",
    ])

    try:
        assembled = assemble(full, base_vaddr=entry_vaddr, externals={_TARGET: target_vaddr})
    except AsmError as exc:
        raise DslError(f"guard does not assemble: {exc}") from exc

    if assembled.size <= 0:
        raise DslError("guard compiled to an empty stub")
    if assembled.size > CODE_LIMIT:
        raise DslError(f"guard code {assembled.size} bytes exceeds {CODE_LIMIT}")
    if len(message) > DATA_LIMIT:
        raise DslError(f"guard data {len(message)} bytes exceeds {DATA_LIMIT}")

    data_vaddr = entry_vaddr + assembled.size
    if assembled.labels.get(_MESSAGE_LABEL) != data_vaddr:
        raise DslError("message label is not immediately after the guard code")

    return StubPlan(
        blob=assembled.blob + message,
        code_size=assembled.size,
        data_size=len(message),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=dict(assembled.labels),
    )
