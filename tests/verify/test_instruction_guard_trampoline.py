"""V4 matcher tests for the #116 P1/P2 synthetic samples.

The samples are M5's synthetic deliverables: they freeze the manifest shape,
not real fixture identities. The tests reconstruct the original by reversing the
declared edits, then call the private matcher helpers to verify that the V4
matcher re-measures the trampoline and ET_DYN facts from the candidate bytes.
"""

from __future__ import annotations

import json
from pathlib import Path

from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import (
    MulticlassInputs,
    _instruction_guard_certificate,
    _instruction_guard_inputs,
)

ROOT = Path(__file__).resolve().parents[2]
DELIVERABLES = ROOT / "docs" / "repair" / "experiments" / "116-deliverables"
STORE_SAMPLES = sorted((DELIVERABLES / "store-kind-samples").glob("*/artifacts"))
PIE_SAMPLE = DELIVERABLES / "p2-sudo-pie-sample" / "artifacts"


def _load_sample(artifacts: Path) -> tuple[dict, dict]:
    manifest = json.loads((artifacts / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = (artifacts / "candidate.elf").read_bytes()
    original = bytearray(candidate)
    for edit in manifest["edits"]:
        offset = edit["offset"]
        preimage = bytes.fromhex(edit["preimage"])
        original[offset:offset + len(preimage)] = preimage
    fixture = {
        "reserved_range": {"end": "0x402000"},
        "binary": {"size": len(candidate)},
    }
    inputs = MulticlassInputs(
        contract={},
        cases={},
        manifest=manifest,
        fixture_manifest=fixture,
        original_bytes=bytes(original),
        candidate_bytes=candidate,
    )
    original_elf = ELF64.from_bytes(bytes(original), source="synthetic original")
    candidate_elf = ELF64.from_bytes(candidate, source="synthetic candidate")
    view = _instruction_guard_inputs(
        inputs, original_elf, candidate_elf, contract_sha="0" * 64
    )
    checks, evidence = _instruction_guard_certificate(view, original_elf, candidate_elf)
    return checks, evidence


def test_all_eight_store_samples_pass_the_trampoline_matcher() -> None:
    assert len(STORE_SAMPLES) == 8
    for artifacts in STORE_SAMPLES:
        checks, evidence = _load_sample(artifacts)
        assert all(checks.values()), (artifacts.parent.name, checks, evidence)
        assert evidence["recomputed_checks"]["trampoline_prologue_saves_context"] is True
        assert evidence["recomputed_checks"]["restore_precedes_replay"] is True


def test_pie_sample_passes_the_et_dyn_matcher() -> None:
    checks, evidence = _load_sample(PIE_SAMPLE)
    assert all(checks.values()), (checks, evidence)
    assert evidence["recomputed_checks"]["et_dyn_relative_redirect"] is True
    assert evidence["recomputed_checks"]["trampoline_prologue_saves_context"] is True


def test_pie_candidate_with_absolute_replay_is_not_certified() -> None:
    manifest = json.loads((PIE_SAMPLE / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = bytearray((PIE_SAMPLE / "candidate.elf").read_bytes())
    stub = next(edit for edit in manifest["edits"] if edit["name"] == "stub_code")
    # Replace the replay instruction with an absolute memory store (`mov [0x...], eax`).
    offset = stub["offset"] + 61
    candidate[offset:offset + 5] = bytes.fromhex("a300000000")
    original = bytearray(candidate)
    for edit in manifest["edits"]:
        preimage = bytes.fromhex(edit["preimage"])
        original[edit["offset"]:edit["offset"] + len(preimage)] = preimage
    fixture = {
        "reserved_range": {"end": "0x402000"},
        "binary": {"size": len(candidate)},
    }
    inputs = MulticlassInputs(
        contract={},
        cases={},
        manifest=manifest,
        fixture_manifest=fixture,
        original_bytes=bytes(original),
        candidate_bytes=bytes(candidate),
    )
    original_elf = ELF64.from_bytes(bytes(original), source="synthetic original")
    candidate_elf = ELF64.from_bytes(bytes(candidate), source="synthetic candidate")
    view = _instruction_guard_inputs(
        inputs, original_elf, candidate_elf, contract_sha="0" * 64
    )
    checks, _ = _instruction_guard_certificate(view, original_elf, candidate_elf)
    assert checks["et_dyn_relative_redirect"] is False


def test_trampoline_without_the_full_prologue_is_not_certified() -> None:
    artifacts = STORE_SAMPLES[0]
    manifest = json.loads((artifacts / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = bytearray((artifacts / "candidate.elf").read_bytes())
    stub = next(edit for edit in manifest["edits"] if edit["name"] == "stub_code")
    candidate[stub["offset"]] = 0x90  # erase pushfq from the prologue
    original = bytearray(candidate)
    for edit in manifest["edits"]:
        preimage = bytes.fromhex(edit["preimage"])
        original[edit["offset"]:edit["offset"] + len(preimage)] = preimage
    fixture = {
        "reserved_range": {"end": "0x402000"},
        "binary": {"size": len(candidate)},
    }
    inputs = MulticlassInputs(
        contract={},
        cases={},
        manifest=manifest,
        fixture_manifest=fixture,
        original_bytes=bytes(original),
        candidate_bytes=bytes(candidate),
    )
    original_elf = ELF64.from_bytes(bytes(original), source="synthetic original")
    candidate_elf = ELF64.from_bytes(bytes(candidate), source="synthetic candidate")
    view = _instruction_guard_inputs(
        inputs, original_elf, candidate_elf, contract_sha="0" * 64
    )
    checks, _ = _instruction_guard_certificate(view, original_elf, candidate_elf)
    assert checks["trampoline_prologue_saves_context"] is False
    assert checks["reject_path_restores_context"] is True
