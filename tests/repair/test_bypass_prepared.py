"""Tests for prepared-mode bypass_call apply (#234)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_bypass_call
from pipeline.repair.mechanisms import apply_mechanism

ROOT = Path(__file__).resolve().parents[2]
CALL_BINARY = ROOT / "benchmark/b-line/cases/juliet-cwe134-char_console_printf-01/vuln.elf"
CALL_SITE = 0x4013CA
NOP_SLED = b"\x90" * 5


@pytest.mark.skipif(not CALL_BINARY.exists(), reason="B-line binary not present")
def test_prepared_bypass_nops_the_call_site(tmp_path) -> None:
    out = tmp_path / "bypass"
    result = apply_bypass_call(
        str(CALL_BINARY),
        out,
        site_vaddr=CALL_SITE,
        fixture_id="smoke",
        defect_class="format-string",
    )
    assert result["verdict"] is None
    candidate = (out / "candidate.elf").read_bytes()
    original = CALL_BINARY.read_bytes()
    offset = int("0x13ca", 16)
    assert original[offset : offset + 5] == bytes.fromhex("e851fdffff")
    assert candidate[offset : offset + 5] == NOP_SLED
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "bypass_call"
    assert manifest["cave"] is None and manifest["stub"] is None
    assert manifest["patch_site"]["patch_bytes"] == NOP_SLED.hex()
    assert manifest["verdict"] is None


@pytest.mark.skipif(not CALL_BINARY.exists(), reason="B-line binary not present")
def test_prepared_bypass_rejects_non_call_site(tmp_path) -> None:
    with pytest.raises(ApplyPlanError) as excinfo:
        apply_bypass_call(
            str(CALL_BINARY),
            tmp_path / "x",
            site_vaddr=CALL_SITE - 1,
            fixture_id="smoke",
            defect_class="format-string",
        )
    assert excinfo.value.unsupported_reason == "bypass-site-not-5-byte-call"


@pytest.mark.skipif(not CALL_BINARY.exists(), reason="B-line binary not present")
def test_mechanism_skip_prepared_envelope(tmp_path) -> None:
    env = apply_mechanism(
        "unused",
        tmp_path / "m",
        mechanism="skip-nop5",
        binary=str(CALL_BINARY),
        site_vaddr=CALL_SITE,
        fixture_id="smoke",
        defect_class="format-string",
    )
    assert env["mechanism"] == "skip-nop5"
    assert env["verdict"] is None
    assert env["executed_on_host"] is False
    candidate = (tmp_path / "m" / "candidate.elf").read_bytes()
    assert candidate[int("0x13ca", 16) : int("0x13ca", 16) + 5] == NOP_SLED


@pytest.mark.skipif(
    not (ROOT / "benchmark/b-line/cases/cwe416-uaf-argv-01/vuln.elf").exists(),
    reason="cwe416-uaf-argv-01 binary not present",
)
def test_prepared_bypass_matches_frozen_corpus_candidate(tmp_path) -> None:
    """The prepared bypass on the frozen UAF case reproduces the guest-frozen
    candidate sha (#234: candidate bytes identical to the guest verification)."""
    out = tmp_path / "uaf"
    result = apply_bypass_call(
        str(ROOT / "benchmark/b-line/cases/cwe416-uaf-argv-01/vuln.elf"),
        out,
        site_vaddr=0x401285,
        fixture_id="cwe416-uaf-argv-01",
        defect_class="use-after-free",
    )
    assert result["candidate_sha256"] == (
        "2373b97a1efb65345e9c933c46a9fbb0fcd73a5bc468aad98454a2e6d1f9f6d0"
    )
