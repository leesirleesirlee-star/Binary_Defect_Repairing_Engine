"""Tests for #223 guard reject semantics: continue (branch-over-site) vs terminate."""

from __future__ import annotations

import struct

import pytest

from pipeline.repair.apply_plan import apply_guard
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
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
    )
    frozen = build_stub(
        "null_guard", entry_vaddr=ENTRY, site_vaddr=SITE,
        target_vaddr=TARGET, parameters={}, message=MESSAGE,
    )
    assert mine.blob == frozen.blob


def test_continue_branches_over_the_site_without_syscalls() -> None:
    stub = compile_guard(
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
        reject_mode="continue", site_vaddr=SITE,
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
            GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
            target_vaddr=TARGET, message=MESSAGE, reject_mode="continue",
        )
    with pytest.raises(DslError, match="unknown reject_mode"):
        compile_guard(
            GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
            target_vaddr=TARGET, message=MESSAGE, reject_mode="explode",
        )


def test_certificate_detects_tampering() -> None:
    stub = compile_guard(
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
        reject_mode="continue", site_vaddr=SITE,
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
        "fixtures/null-deref-01", GUARD, ROLES, out,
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
    result_b = apply_guard(
        "fixtures/null-deref-01", GUARD, ROLES, out_b, reject_mode="terminate"
    )
    assert result_a["candidate_sha256"] == result_b["candidate_sha256"]


# --- #224 continue_stdout -----------------------------------------------------


def test_continue_stdout_writes_fd1_then_branches_over_site() -> None:
    from pipeline.repair.dsl import compile_guard, reject_mode_certificate

    stub = compile_guard(
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
        reject_mode="continue_stdout", site_vaddr=SITE,
    )
    assert stub.data_size == len(MESSAGE)
    assert stub.blob[stub.code_size :] == MESSAGE
    cert = reject_mode_certificate(
        stub=stub, reject_mode="continue_stdout", site_vaddr=SITE
    )
    assert cert["all_passed"] is True
    ids = [check["id"] for check in cert["checks"]]
    assert "reject_writes_message_to_stdout" in ids
    assert "reject_branches_over_site" in ids
    assert "no_stderr_no_exit" in ids


def test_continue_stdout_certificate_detects_tampering() -> None:
    import dataclasses

    from pipeline.repair.dsl import compile_guard, reject_mode_certificate

    stub = compile_guard(
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
        reject_mode="continue_stdout", site_vaddr=SITE,
    )
    blob = bytearray(stub.blob)
    # Point the fd1 write at stderr (mov edi, 1 -> mov edi, 2).
    edi_one = blob.index(b"\xbf\x01\x00\x00\x00")
    blob[edi_one + 1] = 0x02
    tampered = dataclasses.replace(stub, blob=bytes(blob))
    cert = reject_mode_certificate(
        stub=tampered, reject_mode="continue_stdout", site_vaddr=SITE
    )
    assert cert["all_passed"] is False


def test_continue_frozen_bytes_unchanged_by_continue_stdout() -> None:
    from pipeline.repair.dsl import compile_guard

    stub = compile_guard(
        GUARD, roles=ROLES, parameters={}, entry_vaddr=ENTRY,
        target_vaddr=TARGET, message=MESSAGE,
        reject_mode="continue", site_vaddr=SITE,
    )
    assert stub.blob.hex() == "4885ff0f8505000000e90ef8ffffe96df4ffff"


def test_apply_guard_continue_stdout_manifest_warning(tmp_path) -> None:
    import json

    out = tmp_path / "continue_stdout"
    result = apply_guard(
        "fixtures/null-deref-01", GUARD, ROLES, out, reject_mode="continue_stdout"
    )
    assert result["reject_mode"] == "continue_stdout"
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert any(w.startswith("reject_mode=continue_stdout") for w in manifest["warnings"])


def test_intent_continue_stdout_compiles() -> None:
    from pipeline.repair.dsl import reject_mode_certificate
    from pipeline.repair.guard_intent import compile_guard_intent

    intent = {
        "op": "ne",
        "lhs": {"kind": "operand", "name": "dst"},
        "rhs": {"kind": "constant", "value": 0},
    }
    stub = compile_guard_intent(
        intent,
        operand_map={"dst": "rdi"},
        parameters={},
        entry_vaddr=ENTRY,
        target_vaddr=TARGET,
        message=MESSAGE,
        reject_mode="continue_stdout",
        site_vaddr=SITE,
    )
    assert stub.data_size == len(MESSAGE)
    cert = reject_mode_certificate(
        stub=stub, reject_mode="continue_stdout", site_vaddr=SITE
    )
    assert cert["all_passed"] is True


def test_instruction_guard_continue_stdout_compiles() -> None:
    from pipeline.repair.dsl import compile_instruction_guard, reject_mode_certificate

    stub = compile_instruction_guard(
        "test rdi, rdi\njnz .valid\n",
        instruction=bytes.fromhex("488937"),
        site_vaddr=0x401080,
        entry_vaddr=0x401c00,
        roles={},
        parameters={},
        message=MESSAGE,
        reject_mode="continue_stdout",
    )
    assert stub.data_size == len(MESSAGE)
    cert = reject_mode_certificate(
        stub=stub, reject_mode="continue_stdout", site_vaddr=0x401080, patch_size=5
    )
    assert cert["all_passed"] is True
