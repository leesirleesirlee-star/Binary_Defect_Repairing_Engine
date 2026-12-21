"""Tests for the mechanism adapter (task-36 corpus-loop interface)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.repair.literalize import (
    _derive_format_window,
    _input_register_from_write,
    _rebuild_window,
)
from pipeline.repair.mechanisms import (
    MECHANISM_IDS,
    MechanismApplyError,
    apply_mechanism,
    list_mechanisms,
)

FIXTURE = "fixtures/format-string-01"
GUARD_FIXTURE = "fixtures/null-deref-01"
GUARD = "test {destination}, {destination}\njnz .valid\n"
ROLES = {"destination": "rdi", "source": "rsi"}


def test_closed_vocabulary() -> None:
    assert MECHANISM_IDS == (
        "guard-redirect-stub",
        "literalize-inplace-call-rewrite",
        "literalize-inplace-window",
        "literalize-stub",
        "skip-nop5",
    )
    table = list_mechanisms()
    assert set(table) == set(MECHANISM_IDS)
    for entry in table.values():
        assert {"description", "requires", "apply"} <= set(entry)


def test_unknown_mechanism_raises_uniform_error() -> None:
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(FIXTURE, "/tmp/x", mechanism="teleport")
    assert excinfo.value.code == "unknown-mechanism"


def test_missing_guard_authoring_is_precondition_unsupported() -> None:
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(GUARD_FIXTURE, "/tmp/x", mechanism="guard-redirect-stub")
    assert excinfo.value.code == "precondition-unsupported"
    assert "guard_source" in excinfo.value.reason
    with pytest.raises(MechanismApplyError):
        apply_mechanism(
            GUARD_FIXTURE, "/tmp/x", mechanism="guard-redirect-stub", guard_source=GUARD
        )


def test_skip_nop5_missing_plan_is_precondition_unsupported() -> None:
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(FIXTURE, "/tmp/x", mechanism="skip-nop5")
    assert excinfo.value.code == "precondition-unsupported"


def test_call_rewrite_missing_names_is_precondition_unsupported() -> None:
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(
            FIXTURE,
            "/tmp/x",
            mechanism="literalize-inplace-call-rewrite",
            call_target_vaddr=0x401080,
        )
    assert excinfo.value.code == "precondition-unsupported"


def test_guard_mechanism_dispatches(tmp_path: Path) -> None:
    out = tmp_path / "guard"
    envelope = apply_mechanism(
        GUARD_FIXTURE, out, mechanism="guard-redirect-stub", guard_source=GUARD, roles=ROLES
    )
    assert envelope["mechanism"] == "guard-redirect-stub"
    assert envelope["candidate_sha256"]
    assert envelope["manifest_sha256"]
    assert envelope["verdict"] is None
    assert envelope["executed_on_host"] is False
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "dsl_site_guard"
    assert (out / "candidate.elf").is_file()


def test_literalize_stub_mechanism_dispatches(tmp_path: Path) -> None:
    out = tmp_path / "lit"
    envelope = apply_mechanism(FIXTURE, out, mechanism="literalize-stub")
    assert envelope["mechanism"] == "literalize-stub"
    assert envelope["certificate"] is not None
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "format_literalize"


def test_literalize_inplace_window_mechanism_dispatches(tmp_path: Path) -> None:
    import struct

    slot = 0x4020CD
    replacement = (
        bytes([0xBE])
        + struct.pack("<I", slot)
        + bytes.fromhex("4889fa")
        + bytes.fromhex("488b3d2d2c0000")
        + bytes.fromhex("31c0")
        + b"\x90\x90"
    )
    out = tmp_path / "inplace"
    envelope = apply_mechanism(
        FIXTURE,
        out,
        mechanism="literalize-inplace-window",
        constant_vaddr=slot,
        replacement_window=replacement,
    )
    assert envelope["mechanism"] == "literalize-inplace-window"
    assert envelope["inplace_mode"] == "window"
    assert envelope["certificate"] is not None
    assert (out / "candidate.elf").is_file()


def test_call_rewrite_cross_family_is_apply_failed() -> None:
    # The #206 family gate must surface as a uniform apply-failed error.
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(
            FIXTURE,
            "/tmp/x",
            mechanism="literalize-inplace-call-rewrite",
            constant_vaddr=0x4020CD,
            call_target_vaddr=0x401070,  # puts@plt
            call_source_name="fprintf@plt",
            call_target_name="puts@plt",
        )
    assert excinfo.value.code == "apply-failed"
    assert "crosses families" in excinfo.value.reason


def test_envelope_matches_direct_apply(tmp_path: Path) -> None:
    # The adapter must not change the underlying apply artifacts.
    from pipeline.repair.apply_plan import apply_literalize

    direct = apply_literalize(FIXTURE, None, tmp_path / "direct")
    envelope = apply_mechanism(
        FIXTURE, tmp_path / "via", mechanism="literalize-stub", plan_id="literalize-format"
    )
    assert envelope["candidate_sha256"] == direct["candidate_sha256"]
    assert envelope["manifest_sha256"] == direct["manifest_sha256"]


# --- generic derivation (task-36: the loop passes only fixture_dir + mechanism)


def test_derived_registers_and_window_from_the_binary() -> None:
    from pipeline.repair.elf64 import ELF64
    from pipeline.repair.plan_v2 import load_fixture

    fixture = load_fixture(FIXTURE)
    elf = ELF64.from_path(fixture.elf_path)
    # fprintf family: format register rsi, input from the decoded write.
    assert _input_register_from_write(elf, fixture.site_vaddr, "rsi") == ("reg", "rdi", None)
    window_vaddr, window_size = _derive_format_window(elf, fixture.site_vaddr, "rsi")
    assert window_vaddr == 0x401404
    assert window_size == 19


def test_derived_window_rebuild_is_deterministic_and_fixup_correct() -> None:
    import struct

    from pipeline.repair.elf64 import ELF64
    from pipeline.repair.plan_v2 import load_fixture

    fixture = load_fixture(FIXTURE)
    elf = ELF64.from_path(fixture.elf_path)
    slot = 0x4020CD
    rebuilt = _rebuild_window(
        elf,
        window_vaddr=0x401404,
        window_old=elf.read_vaddr(0x401404, 19),
        fmt_reg="rsi",
        input_spec=("reg", "rdi"),
        variadic_reg="rdx",
        constant_vaddr=slot,
    )
    expected = (
        bytes([0xBE])
        + struct.pack("<I", slot)  # mov esi, slot
        + bytes.fromhex("4889fa")  # mov rdx, rdi
        + bytes.fromhex("488b3d2d2c0000")  # mov rdi, [rip+disp] fixed to stderr
        + bytes.fromhex("31c0")  # xor eax, eax
        + b"\x90\x90"
    )
    assert rebuilt == expected
    assert (
        _rebuild_window(
            elf,
            window_vaddr=0x401404,
            window_old=elf.read_vaddr(0x401404, 19),
            fmt_reg="rsi",
            input_spec=("reg", "rdi"),
            variadic_reg="rdx",
            constant_vaddr=slot,
        )
        == rebuilt
    )


def test_derived_apply_without_params_is_an_honest_precondition_refusal() -> None:
    # The loop passes only fixture_dir + mechanism: every parameter is derived.
    # format-string-01 has no proven constant slot, so the derivation refuses
    # honestly instead of fabricating parameters (the task-36 zero-accept root
    # cause is now a recorded reason, never a silent gap).
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(FIXTURE, "/tmp/x", mechanism="literalize-inplace-window")
    assert excinfo.value.code == "precondition-unsupported"
    assert "no proven constant slot" in excinfo.value.reason


def test_derived_call_rewrite_still_requires_mechanism_semantics() -> None:
    with pytest.raises(MechanismApplyError) as excinfo:
        apply_mechanism(
            FIXTURE,
            "/tmp/x",
            mechanism="literalize-inplace-call-rewrite",
        )
    assert excinfo.value.code == "precondition-unsupported"
    assert "call_target" in excinfo.value.reason
