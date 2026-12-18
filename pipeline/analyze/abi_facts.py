"""Deterministic x86-64 ABI/calling-convention facts for P1-2 (issue #310).

Infers the ABI from ELF identity facts only (format/machine/OS ABI). It never
claims that a specific call site follows the convention and refuses unknown
platforms instead of guessing.
"""

from __future__ import annotations

from typing import Any

ABI_FACTS_SCHEMA_VERSION = "AbiFactsV1"
ABI_EXTRACTOR = "AbiInferenceV1"

_SUPPORTED_OS = {"sysv": "sysv-x86-64", "gnu-linux": "linux-x86-64"}


class AbiInferenceError(ValueError):
    """ABI inference failed closed with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def infer_abi(identity: dict) -> dict:
    """Infer x86-64 System V ABI facts from an ELF identity mapping."""

    if not isinstance(identity, dict):
        raise AbiInferenceError("abi_invalid_identity", "identity must be an object")
    if identity.get("format") != "elf":
        raise AbiInferenceError("abi_unsupported_format", f"format={identity.get('format')!r}")
    if identity.get("machine") != "x86-64":
        raise AbiInferenceError("abi_unsupported_machine", f"machine={identity.get('machine')!r}")
    os_abi = identity.get("os_abi")
    if os_abi not in _SUPPORTED_OS:
        raise AbiInferenceError("abi_unsupported_os", f"os_abi={os_abi!r}")
    platform = _SUPPORTED_OS[str(os_abi)]
    return {
        "schema_version": ABI_FACTS_SCHEMA_VERSION,
        "extractor": ABI_EXTRACTOR,
        "source_identity": {
            "format": identity.get("format"),
            "class": identity.get("class"),
            "endianness": identity.get("endianness"),
            "machine": identity.get("machine"),
            "os_abi": os_abi,
        },
        "abi": {
            "name": "System V AMD64 ABI",
            "platform": platform,
            "calling_convention": "System V AMD64 ABI",
            "pointer_size_bits": 64,
            "endianness": identity.get("endianness"),
            "register_argument_count": 6,
            "integer_argument_registers": ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            "float_argument_registers": [f"xmm{index}" for index in range(8)],
            "return_registers": {"integer": "rax", "float": "xmm0"},
            "stack_alignment_bytes": 16,
            "stack_argument_offset_bytes": 8,
            "red_zone_bytes": 128,
            "variadic_register_save_area_bytes": 176,
            "syscall_convention": "syscall instruction",
            "syscall_number_register": "rax",
            "syscall_argument_registers": ["rdi", "rsi", "rdx", "r10", "r8", "r9"],
            "syscall_return_register": "rax",
        },
        "confidence": {"abi": "high"},
        "limitations": [
            "ABI facts are inferred from ELF identity (format/machine/OS ABI) only; "
            "they do not prove that any specific call site or function follows the "
            "convention.",
            "Only x86-64 System V (SYSV and GNU/Linux OS ABI) is supported; other "
            "machines and OS ABIs fail closed rather than being guessed.",
        ],
    }


def infer_abi_from_facts(facts: Any) -> dict:
    """Infer ABI facts from an ELF facts/identity container."""

    if not isinstance(facts, dict) or not isinstance(facts.get("identity"), dict):
        raise AbiInferenceError("abi_invalid_identity", "facts identity missing")
    return infer_abi(facts["identity"])
