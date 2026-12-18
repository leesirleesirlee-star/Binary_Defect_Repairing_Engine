"""Tests for deterministic x86-64 ABI facts (P1-2, issue #310)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.analyze.abi_facts import (
    ABI_EXTRACTOR,
    ABI_FACTS_SCHEMA_VERSION,
    AbiInferenceError,
    infer_abi,
    infer_abi_from_facts,
)
from pipeline.analyze.elf_facts import extract_elf_facts

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _identity(**overrides: object) -> dict:
    identity = {
        "format": "elf",
        "class": "ELF64",
        "endianness": "little",
        "machine": "x86-64",
        "os_abi": "gnu-linux",
    }
    identity.update(overrides)
    return identity


def test_infer_abi_for_linux_fixture() -> None:
    facts = extract_elf_facts(FIXTURE.read_bytes())
    abi = infer_abi_from_facts(facts)
    assert abi["schema_version"] == ABI_FACTS_SCHEMA_VERSION
    assert abi["extractor"] == ABI_EXTRACTOR
    assert abi["source_identity"] == {
        "format": "elf",
        "class": "ELF64",
        "endianness": "little",
        "machine": "x86-64",
        "os_abi": facts["identity"]["os_abi"],
    }
    spec = abi["abi"]
    assert spec["name"] == "System V AMD64 ABI"
    expected_platform = (
        "linux-x86-64"
        if facts["identity"]["os_abi"] == "gnu-linux"
        else "sysv-x86-64"
    )
    assert spec["platform"] == expected_platform
    assert spec["pointer_size_bits"] == 64
    assert spec["register_argument_count"] == 6
    assert spec["integer_argument_registers"] == ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    assert spec["float_argument_registers"] == [f"xmm{index}" for index in range(8)]
    assert spec["return_registers"] == {"integer": "rax", "float": "xmm0"}
    assert spec["stack_alignment_bytes"] == 16
    assert spec["stack_argument_offset_bytes"] == 8
    assert spec["red_zone_bytes"] == 128
    assert spec["syscall_number_register"] == "rax"
    assert spec["syscall_argument_registers"] == ["rdi", "rsi", "rdx", "r10", "r8", "r9"]
    assert abi["confidence"] == {"abi": "high"}
    assert abi["limitations"]
    assert "fixtures/" not in json.dumps(abi)
    assert infer_abi_from_facts(facts) == abi
    assert infer_abi(_identity(os_abi=facts["identity"]["os_abi"])) == abi


def test_sysv_platform_and_identity_derived_fields() -> None:
    abi = infer_abi(_identity(os_abi="sysv"))
    assert abi["abi"]["platform"] == "sysv-x86-64"
    assert abi["source_identity"]["os_abi"] == "sysv"
    assert abi["source_identity"]["endianness"] == "little"


def test_abi_inference_fails_closed() -> None:
    with pytest.raises(AbiInferenceError) as bad_format:
        infer_abi(_identity(format="pe"))
    assert bad_format.value.code == "abi_unsupported_format"
    with pytest.raises(AbiInferenceError) as bad_machine:
        infer_abi(_identity(machine="aarch64"))
    assert bad_machine.value.code == "abi_unsupported_machine"
    with pytest.raises(AbiInferenceError) as bad_os:
        infer_abi(_identity(os_abi="freebsd"))
    assert bad_os.value.code == "abi_unsupported_os"
    with pytest.raises(AbiInferenceError) as bad_identity:
        infer_abi([])  # type: ignore[arg-type]
    assert bad_identity.value.code == "abi_invalid_identity"
    with pytest.raises(AbiInferenceError) as missing:
        infer_abi_from_facts({"source": {}})
    assert missing.value.code == "abi_invalid_identity"
