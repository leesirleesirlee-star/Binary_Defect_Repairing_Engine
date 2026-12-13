"""Guard-intent authoring surface (predicate IR) for the DSL.

Direction from `docs/plan/26-guard-dsl-spec.md`: the AI writes *what to check*
as a closed relational predicate over semantic operands; the deterministic
encoder owns every machine-encoding decision.  This module is the prototype
authoring surface.  It validates the IR, lowers it to the existing mnemonic
guard body and compiles it through :func:`pipeline.repair.dsl.compile_guard`,
so the resulting bytes stay inside the audited encoder.

The IR has zero machine-encoding vocabulary: no opcode, no mod/rm form, no
register allocation, no branch displacement.  Register binding is supplied by
the caller (from the finding/analysis operand map), exactly like the role
binding in ``FindingV3``.
"""

from __future__ import annotations

import re
from typing import Any

from pipeline.repair.dsl import ROLES, DslError, compile_guard
from pipeline.repair.stubs import StubPlan

__all__ = ["IntentError", "compile_guard_intent", "parse_intent"]

RELATIONS = frozenset({"==", "!=", "<", "<=", ">", ">="})
COMBINATORS = frozenset({"and", "or", "not"})
MECHANISMS = frozenset({"guard", "skip", "replace"})

_ATOM = re.compile(r"\(|\)|[^()\s]+")
_INT = re.compile(r"^-?\d+$")
_HEX = re.compile(r"^0x[0-9a-fA-F]+$")
_SYMBOL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# Machine-encoding vocabulary the authoring surface must never contain.
_MACHINE_TOKENS = frozenset(
    {
        "mov", "lea", "xor", "add", "sub", "cmp", "test", "inc", "dec",
        "jmp", "je", "jne", "jz", "jnz", "jb", "jae", "ja", "jbe",
        "jl", "jle", "jg", "jge", "nop", "call", "ret", "syscall",
        "push", "pop", "byte", "ptr", "rel8", "rel32", "rip",
    }
)
_REGISTERS = frozenset(
    {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
    }
)
# "jump when the relation is FALSE" (cmp left, right sets flags for left-right).
_FALSE_JUMP = {
    "==": "jne",
    "!=": "je",
    "<": "jge",
    "<=": "jg",
    ">": "jle",
    ">=": "jl",
}
_SCRATCH = ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")


class IntentError(ValueError):
    """Raised when a guard intent violates the closed predicate IR."""


def parse_intent(source: str) -> list[Any]:
    """Parse the S-expression IR into nested lists; no semantic checks."""
    items: list[Any] = []
    stack: list[list[Any]] = []
    current: list[Any] | None = None
    for token in _ATOM.findall(source):
        if token == "(":
            node: list[Any] = []
            if current is None:
                items.append(node)
                current = node
                stack.append(node)
            else:
                current.append(node)
                stack.append(node)
                current = node
        elif token == ")":
            if not stack:
                raise IntentError("unbalanced ')'")
            stack.pop()
            current = stack[-1] if stack else None
        else:
            if current is None:
                raise IntentError("atom outside any list")
            current.append(token)
    if stack:
        raise IntentError("unbalanced '('")
    if len(items) != 1:
        raise IntentError("intent must be exactly one top-level form")
    return items[0]


def _validate_atoms(form: list[Any]) -> None:
    for item in form:
        if isinstance(item, list):
            _validate_atoms(item)
        elif isinstance(item, str):
            lowered = item.lower()
            if lowered in _MACHINE_TOKENS or lowered in _REGISTERS:
                raise IntentError(
                    f"machine token {item!r} is not allowed in the intent"
                )


def _literal_or_operand(value: Any, placeholders: dict[str, str]) -> str:
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        if _INT.fullmatch(value) or _HEX.fullmatch(value):
            return value
        if value in placeholders:
            return "{" + placeholders[value] + "}"
        if _SYMBOL.fullmatch(value):
            # Presumed to be a frozen parameter; compile_guard resolves or
            # rejects the placeholder.
            return "{" + value + "}"
        raise IntentError(f"operand {value!r} is not declared and not a literal")
    raise IntentError(f"invalid operand {value!r}")


def _expr_token(
    form: list[Any], placeholders: dict[str, str], registers: list[str], lines: list[str]
) -> str:
    if len(form) == 3 and form[0] == "+":
        left = form[1]
        right = form[2]
        if not (
            isinstance(left, str)
            and isinstance(right, str)
            and left in placeholders
            and right in placeholders
        ):
            raise IntentError("'+' prototype accepts two declared semantic operands")
        scratch = next(register for register in _SCRATCH if register not in registers)
        lines.append(
            f"lea {scratch}, [{'{' + placeholders[left] + '}'}+"
            f"{'{' + placeholders[right] + '}'}]"
        )
        return scratch
    raise IntentError(f"unsupported operand expression {form!r}")


def _emit_leaf(
    relation: str,
    left: Any,
    right: Any,
    placeholders: dict[str, str],
    registers: list[str],
    lines: list[str],
    on_false: str,
    on_true: str,
) -> None:
    if isinstance(left, list):
        left_token = _expr_token(left, placeholders, registers, lines)
    else:
        left_token = _literal_or_operand(left, placeholders)
    if isinstance(right, list):
        right_token = _expr_token(right, placeholders, registers, lines)
    else:
        right_token = _literal_or_operand(right, placeholders)
    is_zero = right == 0 or right == "0" or right == "0x0"
    if relation == "!=" and is_zero and isinstance(left, str):
        lines.append(f"test {left_token}, {left_token}")
        lines.append("jnz .valid")
        return
    if relation == "==" and is_zero and isinstance(left, str):
        lines.append(f"test {left_token}, {left_token}")
        lines.append("jz .valid")
        return
    lines.append(f"cmp {left_token}, {right_token}")
    lines.append(f"{_FALSE_JUMP[relation]} {on_false}")
    lines.append(f"jmp {on_true}")


def _emit_predicate(
    predicate: list[Any],
    placeholders: dict[str, str],
    registers: list[str],
    lines: list[str],
    on_false: str,
    on_true: str,
    counter: list[int],
) -> None:
    if not predicate:
        raise IntentError("empty predicate")
    head = predicate[0]
    if head == "and":
        if len(predicate) != 3:
            raise IntentError("and needs two operands")
        next_label = f".and{counter[0]}"
        counter[0] += 1
        _emit_predicate(
            predicate[1], placeholders, registers, lines,
            on_false=on_false, on_true=next_label, counter=counter,
        )
        lines.append(f"{next_label}:")
        _emit_predicate(
            predicate[2], placeholders, registers, lines,
            on_false=on_false, on_true=on_true, counter=counter,
        )
        return
    if head == "or":
        if len(predicate) != 3:
            raise IntentError("or needs two operands")
        next_label = f".or{counter[0]}"
        counter[0] += 1
        _emit_predicate(
            predicate[1], placeholders, registers, lines,
            on_false=next_label, on_true=on_true, counter=counter,
        )
        lines.append(f"{next_label}:")
        _emit_predicate(
            predicate[2], placeholders, registers, lines,
            on_false=on_false, on_true=on_true, counter=counter,
        )
        return
    if head == "not":
        if len(predicate) != 2:
            raise IntentError("not needs one operand")
        _emit_predicate(
            predicate[1], placeholders, registers, lines,
            on_false=on_true, on_true=on_false, counter=counter,
        )
        return
    if head in RELATIONS:
        if len(predicate) != 3:
            raise IntentError(f"{head} needs two operands")
        _emit_leaf(
            head, predicate[1], predicate[2], placeholders, registers, lines,
            on_false, on_true,
        )
        return
    raise IntentError(f"unknown predicate head {head!r}")


def compile_guard_intent(
    source: str,
    *,
    operand_map: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
    target_vaddr: int,
    message: bytes,
) -> StubPlan:
    """Compile a guard intent to the same ``StubPlan`` the encoder certifies.

    ``operand_map`` is the semantic-operand to register binding supplied by the
    caller (the finding/analysis layer); the intent itself never names a
    register.  ``skip`` and ``replace`` intents have no authored predicate and
    are handled by the existing engine rewrites, so this function refuses them
    rather than inventing a guard.
    """
    form = parse_intent(source)
    if not form or form[0] not in MECHANISMS:
        raise IntentError("top-level intent must be guard, skip or replace")
    if form[0] != "guard":
        raise IntentError(
            f"{form[0]} is an engine-owned rewrite and has no authored predicate"
        )
    if len(form) != 3:
        raise IntentError("guard intent must be (guard operands predicate)")
    operands_form = form[1]
    if not isinstance(operands_form, list) or not all(
        isinstance(item, str) for item in operands_form
    ):
        raise IntentError("guard operands must be a list of semantic names")
    _validate_atoms(form)
    for name in operands_form:
        if name not in operand_map:
            raise IntentError(f"operand {name!r} has no caller-supplied binding")
    if len(operands_form) > len(ROLES):
        raise IntentError("guard intent uses more than three semantic operands")
    roles: dict[str, str] = {}
    placeholders: dict[str, str] = {}
    for role, name in zip(ROLES, operands_form, strict=False):
        roles[role] = operand_map[name]
        placeholders[name] = role
    registers = list(operand_map.values())
    lines: list[str] = []
    _emit_predicate(
        form[2], placeholders, registers, lines,
        on_false=".reject", on_true=".valid", counter=[0],
    )
    body = "\n".join(lines)
    try:
        return compile_guard(
            body,
            roles=roles,
            parameters=parameters,
            entry_vaddr=entry_vaddr,
            target_vaddr=target_vaddr,
            message=message,
        )
    except DslError as exc:
        raise IntentError(f"intent does not compile: {exc}") from exc
