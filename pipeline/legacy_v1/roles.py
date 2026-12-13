"""Derive the role binding at a defect call site from the calling convention.

The roles are not frozen in a fixture manifest; they are derived from the
callee's argument signature and the SysV AMD64 calling convention
(arg1=rdi, arg2=rsi, arg3=rdx, arg4=rcx, arg5=r8, arg6=r9). This is the
autonomous replacement for a frozen ``roles`` field (issue #101).
"""

from __future__ import annotations

__all__ = ["RoleError", "derive_roles"]

#: SysV AMD64 argument registers, by position.
_ARG_REGISTERS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")

#: Role name -> argument position, per libc callee the guard DSL supports.
#: Only the DSL roles (``destination`` / ``source`` / ``size``) are produced; a
#: callee whose arguments do not map to those roles is unsupported.
_SIGNATURES: dict[str, dict[str, int]] = {
    "strcpy": {"destination": 0, "source": 1},
    "strcat": {"destination": 0, "source": 1},
    "strncpy": {"destination": 0, "source": 1, "size": 2},
    "strncat": {"destination": 0, "source": 1, "size": 2},
    "memcpy": {"destination": 0, "source": 1, "size": 2},
    "memmove": {"destination": 0, "source": 1, "size": 2},
    "memset": {"destination": 0, "size": 2},
    "strlen": {"source": 0},
    # puts takes the C string as its first (and only) argument; the first
    # argument is the buffer being read, expressed as the DSL destination role.
    "puts": {"destination": 0},
}


class RoleError(ValueError):
    """Raised when a call site's roles cannot be derived."""


def _base_name(target: str) -> str:
    """Strip an ``@plt`` / version suffix from a symbol name."""
    return target.split("@", 1)[0]


def derive_roles(target: str) -> dict[str, str]:
    """Return ``{role: register}`` for a call to ``target``, from the SysV ABI.

    ``target`` is the call target symbol (for example ``strcpy@plt`` or
    ``strncpy``). Roles are the DSL roles ``destination`` / ``source`` / ``size``;
    the registers are the SysV AMD64 argument registers. A callee without a known
    signature raises :class:`RoleError` rather than guessing.
    """
    base = _base_name(target)
    signature = _SIGNATURES.get(base)
    if signature is None:
        raise RoleError(f"no role signature for callee {target!r}")
    return {role: _ARG_REGISTERS[position] for role, position in signature.items()}
