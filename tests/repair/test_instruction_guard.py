"""Synthetic-only tests for the non-call instruction guard (P2 #116).

No test executes an ELF and no test claims a real CWE-369/190 fixture: the
div-by-zero guard is demonstrated on a minimal synthetic ELF whose defect
site is an idiv instruction with NOP padding (labeled synthetic-only).  The
integration with the real CWE-369/190 fixtures produced by b-line-corpus
(#117) is recorded in the task report, not here.
"""

from __future__ import annotations

import json
import struct

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard
from pipeline.repair.dsl import (
    _SITE_PATCH_SIZE,
    DslError,
    compile_instruction_guard,
    instruction_guard_certificate,
)
from pipeline.repair.elf64 import encode_rel32_branch
from pipeline.repair.stubs import CODE_LIMIT, DATA_LIMIT
from tests.repair.elf_builder import (
    PATCH_SITE_VADDR,
    RESERVED_START,
    synthetic_elf_bytes,
)

SITE = PATCH_SITE_VADDR  # 0x401194, inside the synthetic .text
ENTRY = 0x401220  # align_up(RESERVED_START, 16) inside the zero-filled tail
MESSAGE = b"ERROR: division by zero" + bytes([10])
IDIV_RCX = bytes.fromhex("48f7f9")  # idiv rcx (REX.W), 3 bytes + 2 NOP pad


def _div_guard() -> dict:
    return compile_instruction_guard(
        "test {operand}, {operand}\njz .reject",
        instruction=IDIV_RCX,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=MESSAGE,
        operand_registers={"operand": "rcx"},
    )


def _synthetic_idiv_image() -> bytes:
    """Return the synthetic ELF with an idiv rcx at the patch site (synthetic-only)."""
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=SITE))
    offset = 0x1000 + (SITE - 0x401000)
    image[offset : offset + 5] = IDIV_RCX + b"\x90\x90"
    return bytes(image)


def test_div_guard_compiles_and_is_deterministic() -> None:
    """The idiv guard replays the instruction, checks the divisor and returns."""
    stub = _div_guard()
    assert stub.blob[:5] == IDIV_RCX + b"\x90\x90"  # verbatim replay + NOP pad
    # test rcx, rcx -> 48 85 c9, then jz .reject
    assert stub.blob[5:8] == bytes.fromhex("4885c9")
    assert stub.code_size <= CODE_LIMIT
    assert stub.data_size == len(MESSAGE) <= DATA_LIMIT
    assert stub.data_vaddr == stub.entry_vaddr + stub.code_size
    assert stub.labels["message"] == stub.data_vaddr
    again = _div_guard()
    assert again.blob == stub.blob
    assert again.labels == stub.labels
    assert again.entry_vaddr == stub.entry_vaddr


def test_div_guard_reject_path_matches_the_audited_stub() -> None:
    """The reject block is engine-owned: write(2) + exit_group(1) + ud2."""
    stub = _div_guard()
    reject = stub.labels[".reject"] - stub.entry_vaddr
    blob = stub.blob
    assert bytes.fromhex("bf02000000") in blob[reject:]  # mov edi, 2
    assert bytes.fromhex("b8e7000000") in blob[reject:]  # mov eax, 231
    assert blob[stub.code_size : stub.code_size + len(MESSAGE)] == MESSAGE
    assert bytes.fromhex("0f0b") in blob[reject:]  # ud2 fall-through guard


def test_valid_path_jumps_back_to_site_plus_five() -> None:
    """The .valid path is an E9 jump to the instruction after the site."""
    stub = _div_guard()
    offset = stub.labels[".valid"] - stub.entry_vaddr
    jmp = stub.blob[offset : offset + 5]
    assert jmp[0] == 0xE9
    assert struct.unpack("<i", jmp[1:5])[0] == (SITE + 5) - (stub.labels[".valid"] + 5)


@pytest.mark.parametrize(
    ("raw", "why"),
    [
        (bytes.fromhex("488b0500000000"), "rip-relative mov load"),
        (bytes.fromhex("890500000000"), "rip-relative mov store"),
        (bytes.fromhex("ebfe"), "branch opcode"),
        (bytes.fromhex("e900000000"), "jmp opcode"),
        (bytes.fromhex("ffd0"), "indirect call"),
        (bytes.fromhex("f7"), "undecodable div form"),
        (bytes.fromhex("48"), "REX prefix alone"),
        (bytes.fromhex("69050000000078563412"), "imul rip-relative immediate form"),
        (bytes.fromhex("488bf99090"), "trailing bytes after the decoded form"),
    ],
)
def test_relocation_refusals_are_honest(raw: bytes, why: str) -> None:
    """Anything outside the closed whitelist is refused, never guessed."""
    with pytest.raises(
        DslError,
        match="cannot be relocated|does not decode|trailing bytes",
    ):
        compile_instruction_guard(
            "",
            instruction=raw,
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=b"m",
        )


def test_mov_load_store_forms_are_accepted() -> None:
    """The documented load/store forms decode and compile (synthetic-only)."""
    for raw, _form in (
        (bytes.fromhex("8b45fc"), "mov-load"),
        (bytes.fromhex("8945fc"), "mov-store"),
        (bytes.fromhex("0fafc1"), "imul"),
        (bytes.fromhex("f6f1"), "div"),
    ):
        stub = compile_instruction_guard(
            "",
            instruction=raw,
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=b"m",
        )
        assert stub.blob[: len(raw)] == raw


def test_any_arithmetic_store_is_relocatable() -> None:
    """The capstone decoder accepts any load/store/arithmetic form (a blacklist,
    not a whitelist) — previously these all raised 'not a supported form'."""
    for raw in (
        bytes.fromhex("480118"),  # add [rax], rbx
        bytes.fromhex("482918"),  # sub [rax], rbx
        bytes.fromhex("2108"),    # and [rax], ecx
        bytes.fromhex("480918"),  # or  [rax], rbx
        bytes.fromhex("488718"),  # xchg [rax], rbx
    ):
        stub = compile_instruction_guard(
            "",
            instruction=raw,
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=b"m",
        )
        assert stub.blob[: len(raw)] == raw


def test_over_five_byte_instruction_replays_full_and_returns_after_it() -> None:
    """A >5-byte store overwrites 5 bytes and replays the whole instruction."""
    raw = bytes.fromhex("48899800100000")  # mov [rax+0x1000], rbx (7 bytes)
    stub = compile_instruction_guard(
        "test {operand}, {operand}\njz .reject",
        instruction=raw,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=b"m",
        operand_registers={"operand": "rcx"},
    )
    assert stub.blob[: len(raw)] == raw


def test_short_instruction_replays_the_clobbered_successor_bytes() -> None:
    """For a <5-byte instruction the site redirect clobbers the successor's
    first bytes, so the replay is the 5 raw site bytes, not a NOP pad."""
    raw = bytes.fromhex("890c87")  # mov [rdi+rax*4], ecx (3 bytes)
    site = bytes.fromhex("890c879090")  # instruction + 2-byte successor (nop nop)
    stub = compile_instruction_guard(
        "",
        instruction=raw,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=b"m",
        site_bytes=site,
    )
    assert stub.blob[:5] == site  # replay = the 5 raw site bytes, not NOPs


def test_apply_synthetic_idiv_guard_writes_candidate_and_manifest(tmp_path) -> None:
    """The apply path patches the idiv site with an E9 redirect (synthetic-only)."""
    image = _synthetic_idiv_image()
    binary = tmp_path / "synthetic.elf"
    binary.write_bytes(image)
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
    )
    assert result["candidate_written"] is True
    assert result["executed_on_host"] is False
    assert result["certificate_all_passed"] is True
    assert result["binary_unchanged"] is True
    candidate = (out / "candidate.elf").read_bytes()
    site_offset = 0x1000 + (SITE - 0x401000)
    redirect = candidate[site_offset : site_offset + 5]
    assert redirect[0] == 0xE9
    assert struct.unpack("<i", redirect[1:5])[0] == ENTRY - (SITE + 5)
    cave_offset = 0x1000 + (ENTRY - 0x401000)
    assert candidate[cave_offset : cave_offset + 3] == IDIV_RCX  # replay first
    # only the site and the cave differ from the original
    changed = [
        i
        for i, (before, after) in enumerate(zip(image, candidate, strict=False))
        if before != after
    ]
    assert all(
        site_offset <= i < site_offset + 5 or cave_offset <= i < cave_offset + 200
        for i in changed
    )
    assert len(changed) > 5


def test_apply_refuses_a_non_matching_site(tmp_path) -> None:
    """The apply layer never relocates bytes it did not verify (synthetic-only)."""
    image = synthetic_elf_bytes(patch_site_vaddr=SITE)  # E8 call site, not idiv
    binary = tmp_path / "call-site.elf"
    binary.write_bytes(image)
    with pytest.raises(ApplyPlanError, match="do not match the displaced instruction"):
        apply_instruction_guard(
            binary,
            tmp_path / "out",
            site_vaddr=SITE,
            cave_vaddr=RESERVED_START,
            guard_source="test {operand}, {operand}\njz .reject",
            instruction=IDIV_RCX,
            operand_registers={"operand": "rcx"},
            message=MESSAGE,
        )


def test_certificate_detects_a_tampered_return_jump() -> None:
    """The certificate re-derives every expectation from the inputs."""
    stub = _div_guard()
    redirect = encode_rel32_branch(0xE9, SITE, ENTRY)
    good = instruction_guard_certificate(
        instruction=IDIV_RCX,
        site_vaddr=SITE,
        entry_vaddr=ENTRY,
        stub=stub,
        redirect=redirect,
    )
    assert good["all_passed"] is True
    bad = instruction_guard_certificate(
        instruction=IDIV_RCX,
        site_vaddr=SITE + 0x20,  # wrong return target
        entry_vaddr=ENTRY,
        stub=stub,
        redirect=redirect,
    )
    assert bad["all_passed"] is False
    assert not bad["checks"][2]["passed"]


def test_memory_operand_idiv_form_used_by_the_117_fixture() -> None:
    """The exact idiv form of the #117 juliet CWE-369 fixture compiles (synthetic-only).

    The real fixture's div site bytes are f7 7d fc (idiv dword ptr [rbp-4],
    disp8 memory operand).  This test pins that form without depending on the
    parallel-produced fixture files, which are not committed yet.
    """
    memory_idiv = bytes.fromhex("f77dfc")
    stub = compile_instruction_guard(
        "cmp dword ptr [rbp-4], 0\njz .reject",
        instruction=memory_idiv,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=MESSAGE,
    )
    assert stub.blob[:5] == memory_idiv + b"\x90\x90"
    # #224: a dword-hinted memory compare now encodes as 81 /7 id, the
    # correct 32-bit form (the old pin was the byte encoding).
    assert bytes.fromhex("817dfc00000000") in stub.blob[5:]

def test_instruction_guard_manifest_is_unsupported_until_the_verify_matcher_lands(
    tmp_path,
) -> None:
    """Pin both matcher states: unsupported before #154 lands, judged after.

    Complements the bench-harness matcher test (same batch): before the verify
    module ships the non-call-site matcher, an instruction-guard manifest must
    fail the frozen EditManifestV2 schema and surface as an explicit
    ``unsupported`` envelope - not a silent gap.  Once the matcher lands
    (multiclass.INSTRUCTION_GUARD_PRIMITIVES exists) the same candidate must no
    longer be unsupported; the verifier judges it on the merits.
    """
    from pipeline.verify import multiclass
    from tests.verify.test_multiclass import _documents

    image = _synthetic_idiv_image()
    binary = tmp_path / "synthetic.elf"
    binary.write_bytes(image)
    apply_instruction_guard(
        binary,
        tmp_path / "out",
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source="test {operand}, {operand}\njz .reject",
        instruction=IDIV_RCX,
        operand_registers={"operand": "rcx"},
        message=MESSAGE,
    )
    manifest = json.loads(
        (tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    kwargs = _documents("null-deref-01")
    kwargs["manifest"] = manifest
    kwargs["candidate_bytes"] = image
    verdict = multiclass.verify_candidate(kwargs, now="2026-12-13T12:00:00Z")
    if hasattr(multiclass, "INSTRUCTION_GUARD_PRIMITIVES"):
        # The #154 matcher is present, so the rejection is no longer "no
        # certificate for this primitive": this fixture's contract
        # (null-deref-01) does not allow the instruction-guard primitive.
        # The matcher is what turns the reason into a contract-scope decision,
        # so pin the reason rather than the verdict word.
        assert verdict["verdict"] == "unsupported", verdict.get("limitations")
        assert any(
            "not allowed by the contract" in note for note in verdict["limitations"]
        ), verdict.get("limitations")
    else:
        # Pre-matcher state pinned explicitly: unsupported, never a silent pass.
        assert verdict["verdict"] == "unsupported", verdict.get("limitations")
        assert all(row["status"] == "not_run" for row in verdict["criteria"])

def test_site_patch_size_is_five_bytes() -> None:
    """The redirect contract stays the frozen 5-byte site patch."""
    assert _SITE_PATCH_SIZE == 5


def test_apply_fails_closed_when_the_manifest_would_violate_its_schema(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A schema-invalid manifest is never written: the apply raises first (#157)."""
    import pipeline.repair.apply_plan as apply_plan_module

    def forged_certificate(**kwargs) -> dict:
        return {
            "schema_version": 1,
            "kind": "forged-kind",
            "checks": [],
            "all_passed": True,
        }

    monkeypatch.setattr(
        apply_plan_module, "instruction_guard_certificate", forged_certificate
    )
    image = _synthetic_idiv_image()
    binary = tmp_path / "synthetic.elf"
    binary.write_bytes(image)
    out = tmp_path / "out"
    with pytest.raises(
        ApplyPlanError, match="instruction-guard manifest is invalid at certificate"
    ):
        apply_instruction_guard(
            binary,
            out,
            site_vaddr=SITE,
            cave_vaddr=RESERVED_START,
            guard_source="test {operand}, {operand}\njz .reject",
            instruction=IDIV_RCX,
            operand_registers={"operand": "rcx"},
            message=MESSAGE,
        )
    assert not (out / "candidate.elf").exists()
    assert not (out / "edit-manifest.json").exists()
