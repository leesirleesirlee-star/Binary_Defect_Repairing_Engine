"""Predicate-IR guard intent: one guard DSL for every guard class (#152/#169).

The model authors a guard as a predicate over semantic operands - never
dsl-v1 assembly and never a per-class primitive.  :func:`compile_guard_intent`
lowers the predicate to the audited stub framing deterministically:
predicate true -> .valid (fall through), false -> .reject (engine-owned
write/exit path).  Where the predicate matches a canonical form, the output
is byte-identical to the existing audited stub (parity-tested for the
null guard).

IR grammar (JSON in guard.source with guard.language="intent"):

    {"op": "and"|"or", "lhs": <node>, "rhs": <node>}
    {"op": "not", "child": <node>}
    {"op": "lt"|"le"|"eq"|"ne"|"ge"|"gt", "lhs": <operand>, "rhs": <operand>}

operand:
    {"kind": "operand", "name": "destination"}          # operand_map key
    {"kind": "constant", "value": <int>}
    {"kind": "parameter", "name": "capacity_bytes"}     # parameters key
    {"kind": "memory", "base": "source", "offset": <int>}  # byte [base+offset]

No register name, raw byte string or syscall appears in the IR: the
operand_map binds names to registers at compile time from the defect-site
semantics (roles/instruction operands), never from a function-name table.
"""

from __future__ import annotations

import json
from typing import Any

from pipeline.repair.asm64 import AsmError, assemble
from pipeline.repair.stubs import (
    _MESSAGE_LABEL,
    _TARGET,
    CODE_LIMIT,
    DATA_LIMIT,
    StubPlan,
    _reject_source,
)

__all__ = ["IntentError", "compile_guard_intent", "parse_intent"]

RELATIONS = frozenset({"lt", "le", "eq", "ne", "ge", "gt"})
#: Unsigned relational forms (#224): the same six comparisons over unsigned
#: operands.  The cmp encodings are identical; only the branch differs.
UNSIGNED_RELATIONS = frozenset({"ult", "ule", "ugt", "uge"})
COMBINATORS = frozenset({"and", "or", "not"})
OPERAND_KINDS = frozenset({"operand", "constant", "parameter", "memory"})

#: relation -> jcc when the relation is true
_JCC_TRUE = {
    "lt": "jl",
    "le": "jle",
    "eq": "je",
    "ne": "jne",
    "ge": "jge",
    "gt": "jg",
    "ult": "jb",
    "ule": "jbe",
    "ugt": "ja",
    "uge": "jae",
}
#: relation -> jcc when the relation is false
_JCC_FALSE = {
    "lt": "jge",
    "le": "jg",
    "eq": "jne",
    "ne": "je",
    "ge": "jl",
    "gt": "jle",
    "ult": "jae",
    "ule": "ja",
    "ugt": "jbe",
    "uge": "jb",
}

_MAX_DEPTH = 16
_MAX_NODES = 32


class IntentError(ValueError):
    """Raised when the predicate IR is malformed or cannot be lowered."""


def parse_intent(source: str) -> dict[str, Any]:
    """Parse and validate one predicate-IR document; return the root node."""
    if not isinstance(source, str) or not source.strip():
        raise IntentError("intent source must be a non-empty JSON string")
    try:
        document = json.loads(source)
    except json.JSONDecodeError as exc:
        raise IntentError(f"intent source is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise IntentError("intent document must be a JSON object")
    budget = [0]
    _validate_node(document, depth=0, budget=budget)
    return document


def _validate_node(node: object, *, depth: int, budget: list[int]) -> None:
    """Validate one IR node shape; bounds keep the lowering finite."""
    budget[0] += 1
    if budget[0] > _MAX_NODES:
        raise IntentError(f"intent has more than {_MAX_NODES} nodes")
    if depth > _MAX_DEPTH:
        raise IntentError(f"intent nesting exceeds {_MAX_DEPTH}")
    if not isinstance(node, dict):
        raise IntentError("intent node must be an object")
    op = node.get("op")
    if op in ("and", "or"):
        _validate_node(node.get("lhs"), depth=depth + 1, budget=budget)
        _validate_node(node.get("rhs"), depth=depth + 1, budget=budget)
        return
    if op == "not":
        _validate_node(node.get("child"), depth=depth + 1, budget=budget)
        return
    if op not in RELATIONS and op not in UNSIGNED_RELATIONS:
        raise IntentError(f"unknown intent op {op!r}")
    for side in ("lhs", "rhs"):
        operand = node.get(side)
        if not isinstance(operand, dict):
            raise IntentError(f"relation {op} {side} must be an operand object")
        kind = operand.get("kind")
        if kind == "operand":
            if not isinstance(operand.get("name"), str) or not operand["name"]:
                raise IntentError("operand kind requires a name string")
        elif kind == "constant":
            value = operand.get("value")
            if isinstance(value, bool) or not isinstance(value, int):
                raise IntentError("constant kind requires an integer value")
        elif kind == "parameter":
            if not isinstance(operand.get("name"), str) or not operand["name"]:
                raise IntentError("parameter kind requires a name string")
        elif kind == "memory":
            if not isinstance(operand.get("base"), str) or not operand["base"]:
                raise IntentError("memory kind requires a base operand name")
            offset = operand.get("offset", 0)
            if isinstance(offset, bool) or not isinstance(offset, int):
                raise IntentError("memory offset must be an integer")
            if not -128 <= offset <= 127:
                raise IntentError("memory offset must fit a disp8")
            size = operand.get("size", 1)
            if isinstance(size, bool) or not isinstance(size, int) or size not in (1, 4, 8):
                raise IntentError("memory size must be 1, 4 or 8")
        else:
            raise IntentError(f"unknown operand kind {kind!r}")


def _resolve_operand(
    operand: dict[str, Any],
    *,
    operand_map: dict[str, str],
    parameters: dict[str, int],
) -> tuple[str, int | None]:
    """Return (asm_token, immediate_value) for one operand (None when register)."""
    kind = operand["kind"]
    if kind == "operand":
        name = operand["name"]
        if name not in operand_map:
            raise IntentError(
                f"operand {name!r} is not bound by the operand_map; site semantics "
                "must derive every operand name"
            )
        return operand_map[name], None
    if kind == "constant":
        return "", operand["value"]
    if kind == "parameter":
        name = operand["name"]
        if name not in parameters:
            raise IntentError(f"parameter {name!r} is not supplied")
        value = parameters[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise IntentError(f"parameter {name!r} must be an integer")
        return "", value
    if kind == "memory":
        base_name = operand["base"]
        if base_name not in operand_map:
            raise IntentError(f"memory base {base_name!r} is not bound by the operand_map")
        offset = operand.get("offset", 0)
        hint = {1: "byte ptr ", 4: "dword ptr ", 8: "qword ptr "}[operand.get("size", 1)]
        token = hint + "[" + operand_map[base_name] + "+" + str(offset) + "]"
        return token, None
    raise IntentError(f"unknown operand kind {kind!r}")


def lower_intent_to_lines(
    source: str | dict[str, Any],
    *,
    operand_map: dict[str, str],
    parameters: dict[str, int],
) -> list[str]:
    """Lower a predicate-IR intent to asm64 lines (engine framing excluded).

    The generated lines jump to the local labels .valid (predicate true) and
    .reject (predicate false); callers append the audited reject/accept
    framing.  Deterministic: equal inputs produce equal lines.
    """
    node = source if isinstance(source, dict) else parse_intent(source)
    lines: list[str] = []

    def lower(current: dict[str, Any], on_true: str | None, on_false: str | None) -> None:
        # A None target means "fall through to whatever follows", which is only
        # correct at the end of a sequence.  and/or materialize the explicit
        # .reject/.valid labels so every check terminates deterministically.
        op = current["op"]
        if op == "and":
            lower(current["lhs"], on_true=None, on_false=on_false or ".reject")
            lower(current["rhs"], on_true=on_true, on_false=on_false)
            return
        if op == "or":
            lower(current["lhs"], on_true=on_true or ".valid", on_false=None)
            lower(current["rhs"], on_true=on_true, on_false=on_false)
            return
        if op == "not":
            lower(current["child"], on_true=on_false, on_false=on_true)
            return
        lhs_token, lhs_imm = _resolve_operand(
            current["lhs"], operand_map=operand_map, parameters=parameters
        )
        rhs_token, rhs_imm = _resolve_operand(
            current["rhs"], operand_map=operand_map, parameters=parameters
        )
        if lhs_token.startswith(("byte ptr", "dword ptr", "qword ptr")):
            # Memory relations (#224): the encoder supports mem-vs-imm and
            # mem-vs-reg for 1/4/8-byte operands; range errors surface at
            # assembly time as explicit AsmError, never a silent truncation.
            right = str(rhs_imm) if rhs_imm is not None else rhs_token
            lines.append(f"cmp {lhs_token}, {right}")
        elif op in ("eq", "ne") and rhs_imm == 0 and lhs_imm is None:
            lines.append(f"test {lhs_token}, {lhs_token}")
        else:
            if lhs_imm is not None:
                raise IntentError("relation lhs must be a register or memory operand")
            right = str(rhs_imm) if rhs_imm is not None else rhs_token
            lines.append(f"cmp {lhs_token}, {right}")
        if on_true is not None:
            lines.append(f"{_JCC_TRUE[op]} {on_true}")
        elif on_false is not None:
            lines.append(f"{_JCC_FALSE[op]} {on_false}")

    lower(node, on_true=".valid", on_false=None)
    return lines


_SKIP = ".skip_site"


def _continue_stdout_listing(message_size: int) -> str:
    """fd1 write loop + branch-over-site (continue_stdout reject)."""
    return f"""mov edi, 1
lea rsi, [rip+{_MESSAGE_LABEL}]
mov edx, {message_size}
.write_loop:
mov eax, 1
syscall
test eax, eax
jle .skip_out
add rsi, rax
sub edx, eax
jnz .write_loop
.skip_out:
jmp {_SKIP}"""


def compile_guard_intent(
    source: str | dict[str, Any],
    *,
    operand_map: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
    target_vaddr: int,
    message: bytes,
    reject_mode: str = "terminate",
    site_vaddr: int | None = None,
    patch_size: int = 5,
    error_block_vaddr: int | None = None,
) -> StubPlan:
    """Compile a predicate-IR intent into the audited site-guard stub bytes.

    The framing is identical to :func:`pipeline.repair.dsl.compile_guard`:
    predicate false -> .reject (engine-owned write/exit), predicate true ->
    .valid (tail jump to the original call target), message data immediately
    after the code.  Deterministic: the same inputs encode the same bytes.
    """
    for name, value in (("entry_vaddr", entry_vaddr), ("target_vaddr", target_vaddr)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise IntentError(f"{name} must be an integer virtual address")
    if not isinstance(operand_map, dict):
        raise IntentError("operand_map must be a mapping of name -> register")
    if not isinstance(parameters, dict):
        raise IntentError("parameters must be a mapping of name -> integer")
    if not isinstance(message, bytes):
        raise IntentError("message must be bytes")
    checks = lower_intent_to_lines(source, operand_map=operand_map, parameters=parameters)
    if not checks:
        raise IntentError("intent lowered to an empty check sequence")
    if reject_mode == "continue":
        if site_vaddr is None:
            raise IntentError("reject_mode=continue requires site_vaddr")
        skip_externals = {_TARGET: target_vaddr, _SKIP: site_vaddr + patch_size}
        full = chr(10).join(
            [
                chr(10).join(checks).rstrip(chr(10)),
                ".reject:",
                f"jmp {_SKIP}",
                ".valid:",
                f"jmp {_TARGET}",
                "",
            ]
        )
        message = b""
    elif reject_mode == "continue_stdout":
        if site_vaddr is None:
            raise IntentError("reject_mode=continue_stdout requires site_vaddr")
        skip_externals = {_TARGET: target_vaddr, _SKIP: site_vaddr + patch_size}
        full = chr(10).join(
            [
                chr(10).join(checks).rstrip(chr(10)),
                ".reject:",
                _continue_stdout_listing(len(message)),
                ".valid:",
                f"jmp {_TARGET}",
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )
    elif reject_mode == "error_branch":
        if error_block_vaddr is None:
            raise IntentError("reject_mode=error_branch requires error_block_vaddr")
        skip_externals = {_TARGET: target_vaddr, _SKIP: error_block_vaddr}
        full = chr(10).join(
            [
                chr(10).join(checks).rstrip(chr(10)),
                ".reject:",
                f"jmp {_SKIP}",
                ".valid:",
                f"jmp {_TARGET}",
                "",
            ]
        )
        message = b""
    elif reject_mode == "terminate":
        reject = _reject_source(len(message)).rstrip(chr(10))
        skip_externals = {_TARGET: target_vaddr}
        full = chr(10).join(
            [
                chr(10).join(checks).rstrip(chr(10)),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_TARGET}",
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )
    else:
        raise IntentError(f"unknown reject_mode {reject_mode!r}")
    try:
        assembled = assemble(full, base_vaddr=entry_vaddr, externals=skip_externals)
    except AsmError as exc:
        raise IntentError(f"intent does not assemble: {exc}") from exc
    if assembled.size <= 0:
        raise IntentError("intent compiled to an empty stub")
    if assembled.size > CODE_LIMIT:
        raise IntentError(f"guard code {assembled.size} bytes exceeds {CODE_LIMIT}")
    if len(message) > DATA_LIMIT:
        raise IntentError(f"guard data {len(message)} bytes exceeds {DATA_LIMIT}")
    data_vaddr = entry_vaddr + assembled.size
    if (
        reject_mode in ("terminate", "continue_stdout")
        and assembled.labels.get(_MESSAGE_LABEL) != data_vaddr
    ):
        raise IntentError("message label is not immediately after the guard code")
    return StubPlan(
        blob=assembled.blob + message,
        code_size=assembled.size,
        data_size=len(message),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=dict(assembled.labels),
    )
