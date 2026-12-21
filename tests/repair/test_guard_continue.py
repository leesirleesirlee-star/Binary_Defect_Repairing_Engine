"""Tests for #223 guard reject semantics: continue (branch-over-site) vs terminate."""

from __future__ import annotations

import struct

import pytest

from pipeline.repair.apply_plan import apply_guard, apply_instruction_guard
from pipeline.repair.dsl import (
    DslError,
    compile_guard,
    reject_mode_certificate,
)
from pipeline.repair.stubs import build_stub

GUARD = "test {destination}, {destination}\njnz .valid\n"
ROLES = {"destination": "rdi", "source": "rsi"}
MESSAGE = b"bad\n"
ENTRY = 0x401C00
SITE = 0x401417
TARGET = 0x401080


def test_terminate_is_the_frozen_byte_parity_default() -> None:
    mine = compile_guard(
        GUARD,
        roles=ROLES,
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
    )
    frozen = build_stub(
        "null_guard",
        entry_vaddr=ENTRY,
        site_vaddr=SITE,
        target_vaddr=TARGET,
        parameters={},
        message=MESSAGE,
    )
    assert mine.blob == frozen.blob


def test_continue_branches_over_the_site_without_syscalls() -> None:
    stub = compile_guard(
        GUARD,
        roles=ROLES,
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="continue",
        site_vaddr=SITE,
    )
    assert stub.data_size == 0
    assert b"\x0f\x05" not in stub.blob and b"\x0f\x0b" not in stub.blob
    offset = stub.labels[".reject"] - stub.entry_vaddr
    jmp = stub.blob[offset : offset + 5]
    assert jmp[0] == 0xE9
    assert struct.unpack("<i", jmp[1:5])[0] == (SITE + 5) - (stub.labels[".reject"] + 5)
    cert = reject_mode_certificate(stub=stub, reject_mode="continue", site_vaddr=SITE)
    assert cert["all_passed"] is True


def test_continue_requires_site_vaddr_and_valid_mode() -> None:
    with pytest.raises(DslError, match="requires site_vaddr"):
        compile_guard(
            GUARD,
            roles=ROLES,
            parameters={},
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
            reject_mode="continue",
        )
    with pytest.raises(DslError, match="unknown reject_mode"):
        compile_guard(
            GUARD,
            roles=ROLES,
            parameters={},
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
            reject_mode="explode",
        )


def test_certificate_detects_tampering() -> None:
    stub = compile_guard(
        GUARD,
        roles=ROLES,
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="continue",
        site_vaddr=SITE,
    )
    offset = stub.labels[".reject"] - stub.entry_vaddr
    import dataclasses

    blob = bytearray(stub.blob)
    blob[offset + 1 : offset + 5] = b"\x00\x00\x00\x00"
    tampered = dataclasses.replace(stub, blob=bytes(blob))
    cert = reject_mode_certificate(stub=tampered, reject_mode="continue", site_vaddr=SITE)
    assert cert["all_passed"] is False
    by_id = {check["id"]: check for check in cert["checks"]}
    assert by_id["reject_branches_over_site"]["passed"] is False


def test_apply_guard_continue_writes_candidate_and_manifest(tmp_path) -> None:
    out = tmp_path / "continue"
    result = apply_guard(
        "fixtures/null-deref-01",
        GUARD,
        ROLES,
        out,
        reject_mode="continue",
    )
    assert result["reject_mode"] == "continue"
    assert result["verdict"] is None
    import json

    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert any(w.startswith("reject_mode=continue") for w in manifest["warnings"])
    assert (out / "candidate.elf").is_file()


def test_apply_guard_terminate_default_matches_frozen_path(tmp_path) -> None:
    out_a = tmp_path / "a"
    out_b = tmp_path / "b"
    result_a = apply_guard("fixtures/null-deref-01", GUARD, ROLES, out_a)
    result_b = apply_guard("fixtures/null-deref-01", GUARD, ROLES, out_b, reject_mode="terminate")
    assert result_a["candidate_sha256"] == result_b["candidate_sha256"]


def test_apply_instruction_guard_reject_check_ids_unique(tmp_path) -> None:
    """#223 M3 review: each reject-mode check id appears exactly once."""
    import json as _json

    from tests.repair.test_instruction_guard import (
        IDIV_RCX,
        MESSAGE,
        RESERVED_START,
        SITE,
        _synthetic_idiv_image,
    )

    binary = tmp_path / "synthetic.elf"
    binary.write_bytes(_synthetic_idiv_image())
    out = tmp_path / "out"
    result = apply_instruction_guard(
        binary,
        out,
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source="test {operand}, {operand}\njz .reject",
        instruction=IDIV_RCX,
        operand_registers={"operand": "rcx"},
        message=MESSAGE,
        reject_mode="continue_stdout",
    )
    assert result["certificate_all_passed"] is True
    manifest = _json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    checks = manifest["certificate"]["checks"]
    ids = [c["id"] for c in checks if c["id"].startswith("reject_")]
    assert len(ids) == len(set(ids)), f"duplicate reject check ids: {ids}"
    assert ids, "expected reject-mode checks in the certificate"
