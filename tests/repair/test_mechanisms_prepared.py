"""Prepared-case mechanism adapter tests (#215).

These are byte-level apply tests only: nothing executes the ELF and no verdict
is produced. The engine fixtures are reused as "prepared" directories for the
call-site mechanisms (the prepared loader deliberately ignores reserved_range);
the store-kind guard path uses the runnable B-line CWE-121 case.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pipeline.repair.mechanisms import (
    PREPARED_MECHANISM_IDS,
    MechanismApplyError,
    apply_mechanism,
    list_prepared_mechanisms,
)

ROOT = Path(__file__).resolve().parents[2]
FORMAT_FIXTURE = ROOT / "fixtures" / "format-string-01"
STORE_CASE = ROOT / "benchmark" / "b-line" / "cases" / "juliet-cwe121-CWE129_fgets-01"


def test_prepared_mechanism_table_is_closed() -> None:
    table = list_prepared_mechanisms()
    assert PREPARED_MECHANISM_IDS == (
        "guard-redirect-stub",
        "guard-trampoline",
        "replace-inplace",
        "skip-nop5",
    )
    assert set(table) == set(PREPARED_MECHANISM_IDS)


def test_prepared_replace_inplace_on_format_fixture(tmp_path: Path) -> None:
    out = tmp_path / "replace"
    envelope = apply_mechanism(
        FORMAT_FIXTURE, out, mechanism="replace-inplace", mode="prepared"
    )
    assert envelope["mode"] == "prepared"
    assert envelope["mechanism"] == "replace-inplace"
    assert envelope["candidate_sha256"]
    assert envelope["certificate"]["all_passed"] is True
    assert envelope["executed_on_host"] is False
    assert envelope["verdict"] is None
    assert (out / "candidate.elf").is_file()


def test_prepared_skip_nop5_on_format_fixture(tmp_path: Path) -> None:
    out = tmp_path / "skip"
    envelope = apply_mechanism(
        FORMAT_FIXTURE, out, mechanism="skip-nop5", mode="prepared"
    )
    candidate = (out / "candidate.elf").read_bytes()
    original = (FORMAT_FIXTURE / "vuln.elf").read_bytes()
    assert len(candidate) == len(original)
    assert envelope["candidate_sha256"]
    manifest = envelope["manifest"]
    assert Path(manifest).is_file()


def test_prepared_guard_on_store_kind_uses_real_instruction_guard(tmp_path: Path) -> None:
    out = tmp_path / "guard"
    envelope = apply_mechanism(
        STORE_CASE,
        out,
        mechanism="guard-redirect-stub",
        mode="prepared",
        guard_source="test {destination}, {destination}" + chr(10)
        + "jnz .valid" + chr(10) + "jmp .reject",
        roles={"destination": "rax"},
    )
    assert envelope["mechanism"] == "guard-redirect-stub"
    assert envelope["site_kind"] == "store"
    assert envelope["candidate_sha256"]
    assert envelope["certificate_all_passed"] is True


def test_prepared_guard_refuses_call_site_without_cave(tmp_path: Path) -> None:
    with pytest.raises(MechanismApplyError) as caught:
        apply_mechanism(
            FORMAT_FIXTURE,
            tmp_path / "guard-call",
            mechanism="guard-redirect-stub",
            mode="prepared",
            guard_source="test {destination}, {destination}",
            roles={"destination": "rax"},
        )
    assert caught.value.code == "precondition-unsupported"


def test_unknown_mode_and_mechanism_are_explicit(tmp_path: Path) -> None:
    with pytest.raises(MechanismApplyError) as caught:
        apply_mechanism(FORMAT_FIXTURE, tmp_path / "x", mechanism="skip-nop5", mode="nope")
    assert caught.value.code == "unknown-mode"
    with pytest.raises(MechanismApplyError) as caught:
        apply_mechanism(FORMAT_FIXTURE, tmp_path / "y", mechanism="teleport", mode="prepared")
    assert caught.value.code == "unknown-mechanism"
