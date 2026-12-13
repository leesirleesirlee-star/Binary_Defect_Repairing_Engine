"""P1 trampoline frame tests (full GPR + rflags save/restore, #116).

The trampoline layout is compiler-internal and gated behind
``trampoline=True`` until the verify-side V4 matcher understands it (M1
correction 3).  These tests pin the encoder contract: save ALL GPRs + rflags,
run the guard, restore, then replay; the displaced instruction's own writes and
flags persist because nothing restores after the replay.
"""

from __future__ import annotations

import pytest

from pipeline.repair.asm64 import (
    instruction_guard_epilogue,
    instruction_guard_prologue,
)
from pipeline.repair.dsl import (
    REASON_CODE_LIMIT,
    UnsupportedInstructionError,
    compile_instruction_guard,
    instruction_guard_certificate,
)
from pipeline.repair.elf64 import encode_rel32_branch

SITE = 0x401194
ENTRY = 0x401220
MESSAGE = b"ERROR: division by zero" + bytes([10])
IDIV_RCX = bytes.fromhex("48f7f9")


def _stub(*, trampoline: bool = True):
    return compile_instruction_guard(
        "test {operand}, {operand}\njz .reject",
        instruction=IDIV_RCX,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=MESSAGE,
        operand_registers={"operand": "rcx"},
        trampoline=trampoline,
    )


def test_frame_saves_all_gprs_and_rflags() -> None:
    prologue = instruction_guard_prologue()
    epilogue = instruction_guard_epilogue()
    assert prologue[0] == 0x9C  # pushfq
    assert epilogue[-1] == 0x9D  # popfq
    # 15 GPRs pushed, deterministic 24-byte frame.
    assert len(prologue) == 24
    assert len(epilogue) == 24


def test_trampoline_restores_before_replay_and_returns() -> None:
    stub = _stub()
    prologue = instruction_guard_prologue()
    epilogue = instruction_guard_epilogue()
    assert stub.blob[:24] == prologue
    valid = stub.labels[".valid"] - stub.entry_vaddr
    assert stub.blob[valid : valid + 24] == epilogue
    replay = valid + 24
    assert stub.blob[replay : replay + 5] == IDIV_RCX + b"\x90\x90"
    jmp = replay + 5
    assert stub.blob[jmp] == 0xE9
    # The valid path has no restore after the replay; the reject label (and its
    # own restore) is the next path, not part of the valid flow.
    assert stub.labels[".reject"] - stub.entry_vaddr == jmp + 5


def test_reject_path_restores_before_the_reject_block() -> None:
    stub = _stub()
    epilogue = instruction_guard_epilogue()
    reject = stub.labels[".reject"] - stub.entry_vaddr
    assert stub.blob[reject : reject + 24] == epilogue
    assert bytes.fromhex("bf02000000") in stub.blob[reject + 24 :]  # mov edi, 2


def test_trampoline_certificate_passes_and_is_deterministic() -> None:
    stub = _stub()
    redirect = encode_rel32_branch(0xE9, SITE, ENTRY)
    certificate = instruction_guard_certificate(
        instruction=IDIV_RCX,
        site_vaddr=SITE,
        entry_vaddr=ENTRY,
        stub=stub,
        redirect=redirect,
        trampoline=True,
    )
    assert certificate["all_passed"] is True
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["trampoline_prologue_saves_context"]["passed"] is True
    assert by_id["reject_path_restores_context"]["passed"] is True
    assert _stub().blob == stub.blob


def test_default_layout_is_unchanged_for_the_current_matcher() -> None:
    default = _stub(trampoline=False)
    assert default.blob[:5] == IDIV_RCX + b"\x90\x90"  # replay-first layout
    certificate = instruction_guard_certificate(
        instruction=IDIV_RCX,
        site_vaddr=SITE,
        entry_vaddr=ENTRY,
        stub=default,
        redirect=encode_rel32_branch(0xE9, SITE, ENTRY),
    )
    assert certificate["all_passed"] is True


def test_code_limit_overflow_is_an_explicit_unsupported() -> None:
    with pytest.raises(UnsupportedInstructionError) as caught:
        compile_instruction_guard(
            "nop\n" * 300,
            instruction=IDIV_RCX,
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=MESSAGE,
            trampoline=True,
        )
    assert caught.value.reason == REASON_CODE_LIMIT


def test_rsp_relative_guard_is_refused_while_the_frame_is_active() -> None:
    from pipeline.repair.dsl import REASON_RSP_RELATIVE_GUARD

    with pytest.raises(UnsupportedInstructionError) as caught:
        compile_instruction_guard(
            "cmp qword ptr [rsp+8], 0\njz .reject",
            instruction=IDIV_RCX,
            site_vaddr=SITE,
            roles={},
            parameters={},
            entry_vaddr=ENTRY,
            message=MESSAGE,
            trampoline=True,
        )
    assert caught.value.reason == REASON_RSP_RELATIVE_GUARD
