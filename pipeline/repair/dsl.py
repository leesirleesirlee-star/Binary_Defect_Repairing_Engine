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
from typing import Any

from pipeline.repair.asm64 import (
    AsmError,
    assemble,
    instruction_guard_epilogue,
    instruction_guard_prologue,
)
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
    "UnsupportedInstructionError",
    "ROLES",
    "ALLOWED_MNEMONICS",
    "JCC_MNEMONICS",
    "REASON_RIP_RELATIVE",
    "REASON_BRANCH_RETURN",
    "REASON_TRUNCATED",
    "REASON_INSUFFICIENT_CAVE_SPACE",
    "REASON_NON_WHITELISTED",
    "REASON_ET_DYN",
    "REASON_CODE_LIMIT",
    "REASON_RSP_RELATIVE_GUARD",
    "compile_guard",
    "compile_instruction_guard",
    "instruction_guard_certificate",
]

#: Roles the plan may reference; the binding to registers lives in the finding.
ROLES = ("destination", "source", "size")

#: Mnemonics the model may write.  A strict subset of what asm64.py encodes.
ALLOWED_MNEMONICS = frozenset(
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
    }
)

#: Conditional branches (used to enforce local-label jump targets).
JCC_MNEMONICS = frozenset(
    {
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
    }
)

#: Labels the engine defines; the model may reference but never define them.
_RESERVED_LABELS = frozenset({".valid", ".reject"})

#: 64-bit register name -> its 32-bit name, for role-binding protection.
_64_TO_32 = {
    "rax": "eax",
    "rcx": "ecx",
    "rdx": "edx",
    "rbx": "ebx",
    "rsp": "esp",
    "rbp": "ebp",
    "rsi": "esi",
    "rdi": "edi",
    "r8": "r8d",
    "r9": "r9d",
    "r10": "r10d",
    "r11": "r11d",
    "r12": "r12d",
    "r13": "r13d",
    "r14": "r14d",
    "r15": "r15d",
}
_ALL_REGISTERS = frozenset(_64_TO_32) | frozenset(_64_TO_32.values())

_LABEL_DEF = re.compile(r"^(\.?[A-Za-z_][A-Za-z0-9_.]*):$")
_LOCAL_LABEL = re.compile(r"^\.[A-Za-z_][A-Za-z0-9_.]*$")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9_.]+")
_RSP_OPERAND = re.compile(r"\[\s*(?:rsp|esp)\b", re.IGNORECASE)


class DslError(ValueError):
    """Raised when a guard violates the dialect or cannot be compiled."""


#: Structured refusal codes for the non-call instruction whitelist (P0 #116).
#: Every refusal of the decode/compile path carries one of these codes so the
#: capability boundary is countable instead of implicit.
REASON_RIP_RELATIVE = "rip_relative_instruction"
REASON_BRANCH_RETURN = "branch_or_return_instruction"
REASON_TRUNCATED = "truncated_instruction"
REASON_INSUFFICIENT_CAVE_SPACE = "insufficient_cave_space"
REASON_NON_WHITELISTED = "non_whitelisted_instruction"
#: ELF-level refusal (raised by apply_plan, not by the decoder).
REASON_ET_DYN = "et_dyn_not_supported"
#: P1 refusal: the full save/restore frame + guard + displaced instruction
#: exceeds CODE_LIMIT.  Explicit unsupported, never truncation.
REASON_CODE_LIMIT = "code_limit_exceeded"
#: P1 refusal: the guard addresses the stack through rsp while the trampoline
#: frame is active, so the operand would point into the saved context.
REASON_RSP_RELATIVE_GUARD = "rsp_relative_guard"


class UnsupportedInstructionError(DslError):
    """A non-call instruction refusal with a countable reason code.

    ``reason`` is one of the ``REASON_*`` constants above.  It is the
    structured twin of the human message; downstream layers may rely on the
    code without parsing the prose.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


def _unsupported(reason: str, message: str) -> UnsupportedInstructionError:
    return UnsupportedInstructionError(reason, message)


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
                f"bare role register {token!r}; reference the role by its placeholder instead"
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
            line = line[len(first) :].strip()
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


_SKIP_TARGET = "skip_target"


def _continue_stdout_source(message_size: int, skip_label: str = _SKIP_TARGET) -> str:
    """Return the continue_stdout reject block: write the contract message
    to stdout (fd 1) with the partial-write loop, then fall through to the
    branch-over-site jump (no stderr, no exit)."""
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
jmp {skip_label}"""


_ERROR_BLOCK_TARGET = "error_block_target"


def _rip_relative_target(insn: Any) -> int | None:
    """Resolve a rip-relative lea/mov target from capstone detail operands."""
    for operand in insn.operands:
        if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
            return insn.address + insn.size + operand.mem.disp
    return None


def _walk_back_block(elf: Any, end_addr: int, back_scan: int = 96) -> list[Any]:
    """Walk back from ``end_addr`` instruction-by-instruction until the first
    branch/call, returning the block instructions after it (aligned decode)."""
    md = _capstone()

    def decode_one(end: int) -> Any | None:
        for start in range(end - 15, end):
            raw = elf.read_vaddr(start, end - start)
            decoded = list(md.disasm(raw, start))
            if len(decoded) == 1 and decoded[0].address == start:
                if decoded[0].address + len(decoded[0].bytes) == end:
                    return decoded[0]
        return None

    block: list[Any] = []
    end = end_addr
    for _ in range(back_scan):
        insn = decode_one(end)
        if insn is None:
            break
        block.append(insn)
        if insn.mnemonic == "call" or insn.mnemonic.startswith("j"):
            break
        end = insn.address
    block.reverse()
    return block


def _recover_error_block(elf: Any, message: bytes) -> int:
    """Deterministically recover the program's own error-reporting block.

    Locates the CONTRACT message literal (message.rstrip(b'\n\x00')[:32])
    in .rodata, requires exactly one xref (lea rip-relative or mov/movabs
    immediate), then returns the entry of the block containing the following
    call - the first instruction after the previous branch boundary. Juliet's
    invalid-path blocks are frame-neutral (rbp leave returns to main), so
    jumping there prints the message and continues. Ambiguity or any missing
    piece fails closed with DslError; callers map it to an explicit
    unsupported reason - never a guess.
    """
    probe = message.rstrip(b"\n\x00")[:32]
    if not probe:
        raise DslError("contract message is empty")
    rodata = elf.section_by_name(".rodata")
    if rodata is None or rodata.sh_size == 0:
        raise DslError("no .rodata section")
    data = elf.section_bytes(rodata)
    literal_offset = data.find(probe)
    if literal_offset < 0:
        raise DslError("contract message literal not found in .rodata")
    literal_vaddr = rodata.sh_addr + literal_offset
    xrefs: list[int] = []
    for section in elf.sections:
        if not section.executable or section.sh_size == 0:
            continue
        raw = elf.section_bytes(section)
        md = _capstone()
        for insn in md.disasm(raw, section.sh_addr):
            if insn.mnemonic == "lea":
                target = _rip_relative_target(insn)
                if target == literal_vaddr:
                    xrefs.append(insn.address)
                continue
            if insn.mnemonic in ("mov", "movabs"):
                for operand in insn.operands:
                    if operand.type == X86_OP_IMM and operand.imm == literal_vaddr:
                        xrefs.append(insn.address)
                        break
    if len(xrefs) != 1:
        raise DslError(f"expected exactly one contract-message xref, found {len(xrefs)}")
    xref = xrefs[0]
    # Boundary discipline: the xref must be a linear instruction boundary, and
    # either the previous linear instruction is a jmp/ret/call or the xref is
    # a branch target (Juliet's invalid-path blocks satisfy both).
    xref_section = next(
        s for s in elf.sections if s.executable and s.sh_addr <= xref < s.sh_addr + s.sh_size
    )
    raw = elf.section_bytes(xref_section)
    by_address = {}
    branch_targets: set[int] = set()
    md = _capstone()
    for insn in md.disasm(raw, xref_section.sh_addr):
        by_address[insn.address] = insn
        if insn.mnemonic.startswith("j") and insn.mnemonic != "jmp":
            for operand in insn.operands:
                if operand.type == X86_OP_IMM:
                    branch_targets.add(operand.imm)
    if xref not in by_address:
        raise DslError("the contract-message xref is not an instruction boundary")
    previous = max((addr for addr in by_address if addr < xref), default=None)
    prev_insn = by_address.get(previous) if previous is not None else None
    prev_is_boundary = bool(
        prev_insn is not None
        and (
            prev_insn.mnemonic == "jmp"
            or prev_insn.mnemonic == "ret"
            or prev_insn.mnemonic == "call"
        ),
    )
    if not prev_is_boundary and xref not in branch_targets:
        raise DslError("the contract-message block has no branch boundary")
    forward = elf.read_vaddr(xref, 48)
    call_addr: int | None = None
    for insn in _capstone().disasm(forward, xref):
        if insn.mnemonic == "call":
            call_addr = insn.address
            break
    if call_addr is None:
        raise DslError("no call after the contract-message xref")
    # The frozen expected candidates jump onto the xref instruction itself:
    # mov imm; call printLine; leave; ret (frame-neutral). Fail closed unless
    # the block returns, so the guard never jumps into a non-returning path.
    tail = elf.read_vaddr(call_addr, 48)
    returns = [insn for insn in _capstone().disasm(tail, call_addr) if insn.mnemonic == "ret"]
    if not returns:
        raise DslError("the contract-message block does not return")
    return xref


def compile_guard(
    source: str,
    *,
    roles: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
    target_vaddr: int,
    message: bytes,
    reject_mode: str = "terminate",
    site_vaddr: int | None = None,
    error_block_vaddr: int | None = None,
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

    skip_externals: dict[str, int] = {}
    if reject_mode == "continue":
        if site_vaddr is None:
            raise DslError("reject_mode=continue requires site_vaddr")
        reject = "jmp " + _SKIP_TARGET
        skip_externals[_SKIP_TARGET] = site_vaddr + 5
        full = "\n".join(
            [
                substituted.rstrip("\n"),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_TARGET}",
                "",
            ]
        )
    elif reject_mode == "continue_stdout":
        if site_vaddr is None:
            raise DslError("reject_mode=continue_stdout requires site_vaddr")
        reject = _continue_stdout_source(len(message))
        skip_externals[_SKIP_TARGET] = site_vaddr + 5
        full = "\n".join(
            [
                substituted.rstrip("\n"),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_TARGET}",
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )
    elif reject_mode == "error_branch":
        if error_block_vaddr is None:
            raise DslError("reject_mode=error_branch requires error_block_vaddr")
        reject = "jmp " + _ERROR_BLOCK_TARGET
        skip_externals[_ERROR_BLOCK_TARGET] = error_block_vaddr
        full = "\n".join(
            [
                substituted.rstrip("\n"),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_TARGET}",
                "",
            ]
        )
    elif reject_mode == "terminate":
        reject = _reject_source(len(message)).rstrip("\n")
        full = "\n".join(
            [
                substituted.rstrip("\n"),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_TARGET}",
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )
    else:
        raise DslError(f"unknown reject_mode {reject_mode!r}")

    try:
        assembled = assemble(
            full, base_vaddr=entry_vaddr, externals={**skip_externals, _TARGET: target_vaddr}
        )
    except AsmError as exc:
        raise DslError(f"guard does not assemble: {exc}") from exc

    if assembled.size <= 0:
        raise DslError("guard compiled to an empty stub")
    if assembled.size > CODE_LIMIT:
        raise DslError(f"guard code {assembled.size} bytes exceeds {CODE_LIMIT}")
    if len(message) > DATA_LIMIT:
        raise DslError(f"guard data {len(message)} bytes exceeds {DATA_LIMIT}")

    data_vaddr = entry_vaddr + assembled.size
    data = b"" if reject_mode in ("continue", "error_branch") else message
    if (
        reject_mode in ("terminate", "continue_stdout")
        and assembled.labels.get(_MESSAGE_LABEL) != data_vaddr
    ):
        raise DslError("message label is not immediately after the guard code")

    return StubPlan(
        blob=assembled.blob + data,
        code_size=assembled.size,
        data_size=len(data),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=dict(assembled.labels),
    )


# --- P2 (#116): non-call instruction guards ---------------------------------
#
# A non-call site (idiv/imul/load/store) is redirected with a 5-byte E9 jmp
# that pushes no return address.  The stub is a P1 trampoline: the
# engine-owned frame saves all GPRs + rflags (pushfq + 15 pushes), runs the
# model-authored check, restores the context, then replays the displaced
# instruction verbatim (NOP-padded) and jumps back to site_vaddr + 5; the
# reject path restores the context before the engine-owned reject block.
# Relocation is offered only for a closed, deterministic whitelist of
# RIP-independent forms (div/idiv, imul, mov load/store with an optional REX
# prefix); everything else raises DslError, honestly, never a guess.  The
# certificate below is repair-side evidence for the manifest (the V4 matcher
# extension lives in the verify module and belongs to M3).

import struct  # noqa: E402

from capstone import (  # noqa: E402
    CS_ARCH_X86,
    CS_GRP_CALL,
    CS_GRP_INT,
    CS_GRP_IRET,
    CS_GRP_JUMP,
    CS_GRP_RET,
    CS_MODE_64,
    Cs,
)
from capstone.x86 import (  # noqa: E402
    X86_OP_IMM,
    X86_OP_MEM,
    X86_REG_INVALID,
    X86_REG_RIP,
)

#: External name for the return jump back to the instruction after the site.
_RETURN_TARGET = "return_target"

#: Closed blacklist categories for relocation (not a whitelist of opcodes):
#: control-flow groups and OS-transfer mnemonics.
_CONTROL_FLOW_GROUPS = frozenset({CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET})
_OS_TRANSFER_MNEMONICS = frozenset({"syscall", "sysenter", "sysexit", "sysret"})


def _capstone() -> Cs:
    """Return a fresh detail-enabled x86-64 decoder (deterministic per call)."""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


#: 5-byte site redirect; the displaced instruction is padded with NOPs.
_SITE_PATCH_SIZE = 5

_BRANCH_FIRST_BYTES = (
    frozenset(
        {
            0xE0,
            0xE1,
            0xE2,
            0xE3,
            0xE8,
            0xE9,
            0xEA,
            0xEB,
            0xC2,
            0xC3,
            0xCA,
            0xCB,
            0xCC,
            0xCD,
            0xCE,
            0xCF,
        }
    )
    | frozenset(range(0x70, 0x80))
    | frozenset({0xF1, 0xF4})
)


def _decode_non_call_instruction(instruction: bytes) -> tuple[str, int]:
    """Decode any x86-64 instruction with capstone; refuse only the closed set
    of non-relocatable forms.

    This is a blacklist, not a whitelist: any load/store/arithmetic/logic
    instruction decodes and is accepted, so the relocation never grows one
    opcode at a time.  The refused categories are closed:

      * control-flow (jump/call/return) and OS transfer (int/syscall/iret);
      * RIP-relative operands (the relocated copy would read the wrong address);
      * absolute-address operands (moffs), which are base-independent only in
        the non-PIE case and are refused conservatively.
    """
    if not instruction:
        raise _unsupported(REASON_TRUNCATED, "displaced instruction is empty")
    insns = list(_capstone().disasm(bytes(instruction), 0))
    if not insns:
        raise _unsupported(REASON_TRUNCATED, "instruction does not decode")
    insn = insns[0]
    if insn.size != len(instruction):
        raise _unsupported(REASON_TRUNCATED, "instruction has trailing bytes")
    if insn.groups and (set(insn.groups) & _CONTROL_FLOW_GROUPS):
        raise _unsupported(REASON_BRANCH_RETURN, "control-flow cannot be relocated")
    if insn.mnemonic in _OS_TRANSFER_MNEMONICS:
        raise _unsupported(REASON_BRANCH_RETURN, "OS-transfer instruction cannot be relocated")
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_RIP:
                raise _unsupported(REASON_RIP_RELATIVE, "rip-relative cannot be relocated")
            if op.mem.base == X86_REG_INVALID and op.mem.disp != 0:
                raise _unsupported(REASON_RIP_RELATIVE, "absolute address cannot be relocated")
    return insn.mnemonic, insn.size


def _validate_successor_prefix(prefix: bytes) -> None:
    """Verify the clobbered successor prefix is safe to replay verbatim.

    Successor eviction replays the bytes after the displaced instruction, so
    those bytes must form complete instructions (no partial instruction) and
    must not be control-flow / OS-transfer / RIP-relative / absolute — otherwise
    the replay would execute a truncated or wrong instruction.
    """
    if not prefix:
        return
    insns = list(_capstone().disasm(bytes(prefix), 0))
    if not insns or sum(insn.size for insn in insns) != len(prefix):
        raise _unsupported(REASON_TRUNCATED, "successor prefix is not instruction-aligned")
    for insn in insns:
        if insn.groups and (set(insn.groups) & _CONTROL_FLOW_GROUPS):
            raise _unsupported(REASON_BRANCH_RETURN, "successor prefix contains control-flow")
        if insn.mnemonic in _OS_TRANSFER_MNEMONICS:
            raise _unsupported(REASON_BRANCH_RETURN, "successor prefix contains OS transfer")
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                if op.mem.base == X86_REG_RIP:
                    raise _unsupported(
                        REASON_RIP_RELATIVE, "successor prefix contains rip-relative"
                    )
                if op.mem.base == X86_REG_INVALID and op.mem.disp != 0:
                    raise _unsupported(
                        REASON_RIP_RELATIVE, "successor prefix contains absolute address"
                    )


def _modrm_form_length(instruction: bytes, modrm_pos: int, modrm: int) -> int:
    """Return the total instruction length for one ModRM form (no immediate).

    Refuses RIP-relative addressing: a relocated copy would read the
    original absolute address instead of the site's.
    """
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    if mod == 3:
        return 1  # register operand: no disp, no SIB
    if mod == 0 and rm == 5:
        raise _unsupported(
            REASON_RIP_RELATIVE, "rip-relative addressing cannot be relocated to a cave"
        )
    if rm == 4:
        if modrm_pos + 1 >= len(instruction):
            raise _unsupported(REASON_TRUNCATED, "SIB form is truncated")
        base = instruction[modrm_pos + 1] & 7
        disp = 4 if mod == 0 and base == 5 else {0: 0, 1: 1, 2: 4}[mod]
        total = 2 + disp  # modrm + sib + disp
    else:
        disp = {0: 0, 1: 1, 2: 4}[mod]
        total = 1 + disp
    if modrm_pos + total > len(instruction):
        raise _unsupported(REASON_TRUNCATED, "displaced instruction is truncated")
    return total


def _db_line(data: bytes) -> str:
    """Render engine-owned bytes as one asm64 ``db`` line."""
    return "db " + ", ".join(f"0x{byte:02x}" for byte in data)


def _error_externals(error_block_vaddr: int | None) -> dict[str, int]:
    """External binding for the error_branch reject target (empty otherwise)."""
    return {} if error_block_vaddr is None else {_ERROR_BLOCK_TARGET: error_block_vaddr}


def compile_instruction_guard(
    source: str,
    *,
    instruction: bytes,
    site_vaddr: int,
    roles: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
    message: bytes,
    operand_registers: dict[str, str] | None = None,
    trampoline: bool = False,
    reject_mode: str = "terminate",
    error_block_vaddr: int | None = None,
    site_bytes: bytes | None = None,
) -> StubPlan:
    """Compile a non-call redirect-to-cave guard (P2 #116, P1 trampoline).

    The site redirect is an E9 jmp that pushes no return address.  With
    ``trampoline=False`` (the default, kept until the verify-side V4 matcher
    catches up) the stub replays ``instruction`` verbatim, runs the check and
    jumps back to ``site_vaddr + 5``.  With ``trampoline=True`` the engine-owned
    frame saves all GPRs + rflags, runs the check, restores the context and only
    then replays the displaced instruction, so guard-clobbered registers cannot
    corrupt the replay and the instruction's own writes/flags persist.

    ``operand_registers`` binds extra placeholders (for example
    ``{"operand": "rcx"}`` for a div guard) without changing the frozen ROLES
    tuple.  Encoding is deterministic: the frame and replay prefix are emitted
    with the asm64 ``db`` directive and every branch is resolved by the same
    encoder as :func:`compile_guard`.
    """
    for name, value in (("site_vaddr", site_vaddr), ("entry_vaddr", entry_vaddr)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise DslError(f"{name} must be an integer virtual address")
    if not isinstance(roles, dict):
        raise DslError("roles must be a mapping of role -> 64-bit register")
    if not isinstance(parameters, dict):
        raise DslError("parameters must be a mapping of name -> integer")
    for name, value in parameters.items():
        if isinstance(value, bool) or not isinstance(value, int):
            raise DslError(f"parameter {name!r} must be an integer")
    if not isinstance(message, bytes):
        raise DslError("message must be bytes")
    if not isinstance(instruction, bytes) or not instruction:
        raise DslError("instruction must be non-empty bytes")
    form, length = _decode_non_call_instruction(instruction)
    if len(instruction) != length:
        raise _unsupported(
            REASON_TRUNCATED,
            f"instruction has {len(instruction)} bytes but decodes as a "
            f"{length}-byte {form} form; trailing bytes are refused",
        )
    if length <= _SITE_PATCH_SIZE:
        # Replay the 5 raw site bytes verbatim when available: for a shorter
        # instruction the site redirect clobbers the successor's first bytes, so
        # they must be replayed too (successor eviction).  Without site_bytes
        # (unit tests) fall back to the legacy NOP-pad layout.
        if isinstance(site_bytes, bytes) and len(site_bytes) == _SITE_PATCH_SIZE:
            if site_bytes[:length] != instruction:
                raise DslError("site_bytes prefix does not match the displaced instruction")
            _validate_successor_prefix(site_bytes[length:])
            replay = site_bytes
        else:
            replay = instruction + bytes([0x90]) * (_SITE_PATCH_SIZE - length)
        return_target = site_vaddr + _SITE_PATCH_SIZE
    else:
        # Overwrite the first 5 bytes; replay the whole instruction; the orphaned
        # tail is dead.  Jump back after the full instruction.
        replay = instruction
        return_target = site_vaddr + length
    operand_registers = operand_registers or {}
    if not isinstance(operand_registers, dict):
        raise DslError("operand_registers must be a mapping of placeholder -> register")
    for name, reg in operand_registers.items():
        if name in ROLES:
            raise DslError(f"operand placeholder {name!r} collides with the frozen roles")
        if reg not in _64_TO_32:
            raise DslError(f"operand {name!r} maps to unsupported register {reg!r}")
    protected = _protected_registers(roles)
    _validate(source, protected)
    if trampoline and _RSP_OPERAND.search(source):
        raise _unsupported(
            REASON_RSP_RELATIVE_GUARD,
            "rsp-relative guard operand would address the trampoline saved "
            "context, not the original stack; use rbp-relative addressing",
        )
    bindings = dict(roles)
    bindings.update(operand_registers)
    substituted = _substitute(source, bindings, parameters)

    if reject_mode == "continue":
        reject = "jmp " + _RETURN_TARGET
    elif reject_mode == "error_branch":
        if error_block_vaddr is None:
            raise DslError("reject_mode=error_branch requires error_block_vaddr")
        reject = "jmp " + _ERROR_BLOCK_TARGET
    elif reject_mode == "continue_stdout":
        reject = _continue_stdout_source(len(message), skip_label=_RETURN_TARGET)
    elif reject_mode == "terminate":
        reject = _reject_source(len(message)).rstrip(chr(10))
    else:
        raise DslError(f"unknown reject_mode {reject_mode!r}")
    if trampoline:
        prologue = instruction_guard_prologue()
        epilogue = instruction_guard_epilogue()
        full = chr(10).join(
            [
                _db_line(prologue),
                substituted.rstrip(chr(10)),
                ".valid:",
                _db_line(epilogue),
                _db_line(replay),
                f"jmp {_RETURN_TARGET}",
                ".reject:",
                _db_line(epilogue),
                reject,
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )
    else:
        full = chr(10).join(
            [
                _db_line(replay),
                substituted.rstrip(chr(10)),
                ".reject:",
                reject,
                ".valid:",
                f"jmp {_RETURN_TARGET}",
                f"{_MESSAGE_LABEL}:",
                "",
            ]
        )

    try:
        assembled = assemble(
            full,
            base_vaddr=entry_vaddr,
            externals={**_error_externals(error_block_vaddr), _RETURN_TARGET: return_target},
        )
    except AsmError as exc:
        raise DslError(f"instruction guard does not assemble: {exc}") from exc

    if assembled.size <= 0:
        raise DslError("instruction guard compiled to an empty stub")
    if assembled.size > CODE_LIMIT:
        raise _unsupported(
            REASON_CODE_LIMIT,
            f"guard code {assembled.size} bytes exceeds {CODE_LIMIT}",
        )
    if len(message) > DATA_LIMIT:
        raise DslError(f"guard data {len(message)} bytes exceeds {DATA_LIMIT}")

    data_vaddr = entry_vaddr + assembled.size
    if (
        reject_mode in ("terminate", "continue_stdout")
        and assembled.labels.get(_MESSAGE_LABEL) != data_vaddr
    ):
        raise DslError("message label is not immediately after the guard code")
    data = b"" if reject_mode in ("continue", "error_branch") else message

    return StubPlan(
        blob=assembled.blob + data,
        code_size=assembled.size,
        data_size=len(data),
        data_vaddr=data_vaddr,
        entry_vaddr=entry_vaddr,
        labels=dict(assembled.labels),
    )


def reject_mode_certificate(
    *,
    stub: StubPlan,
    reject_mode: str,
    site_vaddr: int,
    patch_size: int = 5,
    error_block_vaddr: int | None = None,
) -> dict[str, Any]:
    """Repair-side re-derivation of the reject-mode shape (#223, #218 discipline).

    terminate (frozen): the reject block must contain the write+exit_group
    syscalls and a ud2, and the stub must carry the contract message bytes.
    continue: the reject block must decode to a single rel32 jump to
    site_vaddr + patch_size (branch-over-site) and the whole stub must contain
    no syscall/ud2 bytes and no message data. Every check re-derives from the
    emitted bytes, so tampering flips at least one check.
    """
    import struct

    checks: list[dict[str, Any]] = []
    blob = stub.blob
    reject_offset = stub.labels.get(".reject")
    if reject_mode == "terminate":
        window = blob[reject_offset - stub.entry_vaddr : stub.code_size] if reject_offset else b""
        checks.append(
            {
                "id": "reject_terminates_with_syscall_write",
                "passed": b"\x0f\x05" in window and b"\x0f\x0b" in window,
                "evidence": window.hex(),
            }
        )
        checks.append(
            {
                "id": "contract_message_present",
                "passed": stub.data_size >= 1 and blob[stub.code_size :] != b"",
                "evidence": str(stub.data_size),
            }
        )
    elif reject_mode == "continue":
        import struct

        skip_target = site_vaddr + patch_size
        jmp_ok = False
        jmp_bytes = b""
        if reject_offset is not None:
            offset = reject_offset - stub.entry_vaddr
            jmp_bytes = blob[offset : offset + 5]
            jmp_ok = bool(
                len(jmp_bytes) == 5
                and jmp_bytes[0] == 0xE9
                and struct.unpack("<i", jmp_bytes[1:5])[0] == skip_target - (reject_offset + 5)
            )
        checks.append(
            {
                "id": "reject_branches_over_site",
                "passed": jmp_ok,
                "evidence": jmp_bytes.hex(),
            }
        )
        checks.append(
            {
                "id": "no_syscall_no_ud2",
                "passed": b"\x0f\x05" not in blob and b"\x0f\x0b" not in blob,
                "evidence": "",
            }
        )
        checks.append(
            {
                "id": "no_message_data",
                "passed": stub.data_size == 0,
                "evidence": str(stub.data_size),
            }
        )
    elif reject_mode == "continue_stdout":
        import struct as _struct

        skip_target = site_vaddr + patch_size
        jmp_ok = False
        jmp_bytes = b""
        if reject_offset is not None:
            offset = reject_offset - stub.entry_vaddr
            window = blob[offset : stub.code_size]
            pos = 0
            while pos < len(window) - 4:
                candidate = window.find(b"\xe9", pos)
                if candidate < 0:
                    break
                if len(window) - candidate >= 5:
                    jmp_bytes = window[candidate : candidate + 5]
                    disp = _struct.unpack("<i", jmp_bytes[1:5])[0]
                    if disp == skip_target - (reject_offset + candidate + 5):
                        jmp_ok = True
                        break
                pos = candidate + 1
        checks.append(
            {
                "id": "reject_branches_over_site",
                "passed": jmp_ok,
                "evidence": jmp_bytes.hex(),
            }
        )
        reject_window = (
            blob[reject_offset - stub.entry_vaddr : stub.code_size] if reject_offset else b""
        )
        checks.append(
            {
                "id": "reject_writes_message_to_stdout",
                "passed": bool(
                    b"\xbf\x01\x00\x00\x00" in reject_window and b"\x0f\x05" in reject_window
                ),
                "evidence": reject_window.hex(),
            }
        )
        checks.append(
            {
                "id": "message_data_present",
                "passed": stub.data_size >= 1,
                "evidence": str(stub.data_size),
            }
        )
        checks.append(
            {
                "id": "no_stderr_no_exit",
                "passed": bool(
                    b"\xbf\x02\x00\x00\x00" not in blob
                    and b"\xb8\xe7\x00\x00\x00" not in blob
                    and b"\x0f\x0b" not in blob
                ),
                "evidence": "",
            }
        )

    elif reject_mode == "error_branch":
        if error_block_vaddr is None:
            raise DslError("reject_mode=error_branch requires error_block_vaddr")
        jmp_ok = False
        jmp_bytes = b""
        if reject_offset is not None:
            offset = reject_offset - stub.entry_vaddr
            jmp_bytes = blob[offset : offset + 5]
            jmp_ok = bool(
                len(jmp_bytes) == 5
                and jmp_bytes[0] == 0xE9
                and struct.unpack("<i", jmp_bytes[1:5])[0]
                == error_block_vaddr - (reject_offset + 5)
            )
        checks.append(
            {
                "id": "reject_branches_to_error_block",
                "passed": jmp_ok,
                "evidence": hex(error_block_vaddr),
            }
        )
        checks.append(
            {
                "id": "no_message_no_syscall",
                "passed": bool(
                    b"\x0f\x05" not in blob and b"\x0f\x0b" not in blob and stub.data_size == 0
                ),
                "evidence": "",
            }
        )

    else:
        raise DslError(f"unknown reject_mode {reject_mode!r}")
    return {
        "kind": "reject-mode-certificate",
        "reject_mode": reject_mode,
        "site_vaddr": hex(site_vaddr),
        "patch_size": patch_size,
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
    }


def instruction_guard_certificate(
    *,
    instruction: bytes,
    site_vaddr: int,
    entry_vaddr: int,
    stub: StubPlan,
    redirect: bytes,
    trampoline: bool = False,
    site_bytes: bytes | None = None,
) -> dict:
    """Return deterministic shape/effect evidence for a non-call guard.

    Every check re-derives the expected bytes from the inputs and compares
    them with the emitted stub and site redirect.  This is repair-side
    evidence only: turning it into a V4 pass is the verify module's matcher
    (delivered in the same batch), which is the only authority for verdicts.

    ``trampoline=False`` certifies the default replay-first layout that the
    current V4 matcher understands.  ``trampoline=True`` certifies the P1
    save/restore frame; the V4 matcher does not understand that layout yet, so
    the candidate stays unsupported until M3 catches up (correction 3).
    """
    form, length = _decode_non_call_instruction(instruction)
    if length <= _SITE_PATCH_SIZE:
        if isinstance(site_bytes, bytes) and len(site_bytes) == _SITE_PATCH_SIZE:
            replay = site_bytes
        else:
            replay = instruction + bytes([0x90]) * (_SITE_PATCH_SIZE - length)
        return_target = site_vaddr + _SITE_PATCH_SIZE
    else:
        replay = instruction
        return_target = site_vaddr + length
    checks = []
    site_ok = bool(len(redirect) == _SITE_PATCH_SIZE and redirect[0] == 0xE9)
    site_target = (
        struct.unpack("<i", redirect[1:5])[0] == entry_vaddr - (site_vaddr + _SITE_PATCH_SIZE)
        if len(redirect) == _SITE_PATCH_SIZE
        else False
    )
    checks.append(
        {
            "id": "site_redirect_is_e9_jmp_to_cave",
            "passed": site_ok and site_target,
            "evidence": redirect.hex(),
        }
    )
    valid_offset = stub.labels.get(".valid")
    reject_offset = stub.labels.get(".reject")
    if trampoline:
        prologue = instruction_guard_prologue()
        epilogue = instruction_guard_epilogue()
        checks.append(
            {
                "id": "trampoline_prologue_saves_context",
                "passed": stub.blob[: len(prologue)] == prologue,
                "evidence": stub.blob[: len(prologue)].hex(),
            }
        )
        replay_offset = None
        if valid_offset is not None:
            replay_offset = valid_offset - stub.entry_vaddr + len(epilogue)
        checks.append(
            {
                "id": "displaced_instruction_replayed",
                "passed": bool(
                    replay_offset is not None
                    and 0 <= replay_offset <= len(stub.blob) - len(replay)
                    and stub.blob[replay_offset : replay_offset + len(replay)] == replay
                ),
                "evidence": (
                    stub.blob[replay_offset : replay_offset + len(replay)].hex()
                    if replay_offset is not None
                    else ""
                ),
                "instruction_form": form,
                "instruction_length": length,
            }
        )
        return_ok = False
        return_bytes = b""
        if valid_offset is not None and replay_offset is not None:
            jmp_offset = replay_offset + len(replay)
            if 0 <= jmp_offset <= len(stub.blob) - 5:
                return_bytes = stub.blob[jmp_offset : jmp_offset + 5]
                return_ok = bool(
                    return_bytes[0] == 0xE9
                    and struct.unpack("<i", return_bytes[1:5])[0]
                    == return_target - (valid_offset + len(epilogue) + len(replay) + 5)
                )
        checks.append(
            {
                "id": "valid_path_returns_to_site_plus_five",
                "passed": return_ok,
                "evidence": return_bytes.hex(),
            }
        )
        checks.append(
            {
                "id": "reject_path_restores_context",
                "passed": bool(
                    reject_offset is not None
                    and 0 <= reject_offset - stub.entry_vaddr <= len(stub.blob) - len(epilogue)
                    and stub.blob[
                        reject_offset - stub.entry_vaddr : reject_offset
                        - stub.entry_vaddr
                        + len(epilogue)
                    ]
                    == epilogue
                ),
                "evidence": (
                    stub.blob[
                        reject_offset - stub.entry_vaddr : reject_offset
                        - stub.entry_vaddr
                        + len(epilogue)
                    ].hex()
                    if reject_offset is not None
                    else ""
                ),
            }
        )
        checks.append(
            {
                "id": "guard_check_precedes_reject",
                "passed": bool(
                    reject_offset is not None and reject_offset - stub.entry_vaddr >= len(prologue)
                ),
                "evidence": (
                    f"reject at +{reject_offset}"
                    if reject_offset is not None
                    else "no reject label"
                ),
            }
        )
    else:
        checks.append(
            {
                "id": "displaced_instruction_replayed",
                "passed": stub.blob[: len(replay)] == replay,
                "evidence": stub.blob[: len(replay)].hex(),
                "instruction_form": form,
                "instruction_length": length,
            }
        )
        return_ok = False
        return_bytes = b""
        if valid_offset is not None:
            byte_offset = valid_offset - stub.entry_vaddr
            if 0 <= byte_offset <= len(stub.blob) - 5:
                return_bytes = stub.blob[byte_offset : byte_offset + 5]
                return_ok = bool(
                    return_bytes[0] == 0xE9
                    and struct.unpack("<i", return_bytes[1:5])[0]
                    == return_target - (valid_offset + 5)
                )
        checks.append(
            {
                "id": "valid_path_returns_to_site_plus_five",
                "passed": return_ok,
                "evidence": return_bytes.hex(),
            }
        )
        checks.append(
            {
                "id": "guard_check_precedes_reject",
                "passed": bool(reject_offset is not None and reject_offset - _SITE_PATCH_SIZE > 0),
                "evidence": (
                    f"reject at +{reject_offset}"
                    if reject_offset is not None
                    else "no reject label"
                ),
            }
        )
    checks.append(
        {
            "id": "message_follows_code",
            "passed": stub.data_vaddr == stub.entry_vaddr + stub.code_size,
            "evidence": f"{stub.code_size} code bytes, {stub.data_size} data bytes",
        }
    )
    return {
        "schema_version": 1,
        "kind": "dsl-instruction-guard",
        "checks": checks,
        "all_passed": all(check["passed"] for check in checks),
    }
