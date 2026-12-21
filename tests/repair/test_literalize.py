"""Tests for the replace mechanism: literalize_format (#150).

Deterministic encoding with byte parity against the audited frozen
``format_literalize`` primitive, a repair-side V4-shape certificate that
re-derives the replace shape, the FixPlanV3 ``literalize_format`` apply
path, and the honest static-only verdict (V0/V1/V4 pass, V2/V3 not_run).
No ELF is ever executed on this host.
"""

from __future__ import annotations

import dataclasses
import json
import shutil
from pathlib import Path

import pytest

from pipeline.repair.apply_plan import (
    ApplyPlanError,
    apply_literalize,
    apply_replace_plan,
)
from pipeline.repair.apply_plan import (
    main as apply_plan_main,
)
from pipeline.repair.literalize import (
    DEFAULT_LITERAL_FORMAT,
    LiteralizeError,
    compile_literalize,
    literalize_certificate,
    validate_literal_format,
)
from pipeline.repair.plan_v2 import load_fixture
from pipeline.repair.stubs import DATA_LIMIT, build_stub
from pipeline.verify.multiclass import MulticlassInputs, verify_candidate

FIXTURE = "fixtures/format-string-01"
ENTRY = 0x401C00
SITE = 0x401417
TARGET = 0x401080

#: Golden candidate sha256: original + e8 redirect + the audited frozen
#: format_literalize stub ("%s\x00") in the reserved cave. The stub bytes
#: are byte-parity with the frozen primitive (proven below), the redirect
#: is a function of the frozen site/cave only, so the candidate is the
#: legacy-path oracle itself, pinned here as a regression constant.
GOLDEN_CANDIDATE_SHA256 = "a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80"

ROOT = Path("var") / "literalize-itest"


def _fresh(name: str) -> Path:
    directory = ROOT / name
    if directory.exists():
        shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _redirect(entry_vaddr: int = ENTRY) -> bytes:
    import struct

    return b"\xe8" + struct.pack("<i", entry_vaddr - (SITE + 5))


# --- deterministic encoding -------------------------------------------------


def test_validate_literal_format_defaults_and_fails_closed() -> None:
    assert validate_literal_format(None) == DEFAULT_LITERAL_FORMAT
    assert validate_literal_format("") == DEFAULT_LITERAL_FORMAT
    assert validate_literal_format("%.3s") == "%.3s"
    with pytest.raises(LiteralizeError, match="NUL"):
        validate_literal_format("a\x00b")
    with pytest.raises(LiteralizeError, match="exceeds"):
        validate_literal_format("a" * DATA_LIMIT)
    with pytest.raises(LiteralizeError, match="string"):
        validate_literal_format(7)  # type: ignore[arg-type]


def test_compile_literalize_is_deterministic_and_byte_parity() -> None:
    for literal in (None, "", "%s", "%.3s"):
        first = compile_literalize(literal, entry_vaddr=ENTRY, target_vaddr=TARGET)
        second = compile_literalize(literal, entry_vaddr=ENTRY, target_vaddr=TARGET)
        assert first.blob == second.blob
        frozen = build_stub(
            "format_literalize",
            entry_vaddr=ENTRY,
            site_vaddr=SITE,
            target_vaddr=TARGET,
            parameters={},
            message=None,
            literal_format=literal,
        )
        # Byte parity: the new encoder reproduces the audited frozen bytes.
        assert first.blob == frozen.blob
        assert first.code_size == frozen.code_size
        assert first.data_size == frozen.data_size
        assert first.labels == frozen.labels
    stub = compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=TARGET)
    assert stub.blob[stub.code_size :] == b"%s\x00"
    assert stub.data_vaddr == ENTRY + stub.code_size


def test_compile_literalize_rejects_bad_addresses() -> None:
    with pytest.raises(LiteralizeError, match="entry_vaddr"):
        compile_literalize(None, entry_vaddr="0x401c00", target_vaddr=TARGET)  # type: ignore[arg-type]
    with pytest.raises(LiteralizeError, match="target_vaddr"):
        compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=True)  # type: ignore[arg-type]


# --- the replace-shape certificate -------------------------------------------


def _good_certificate(**overrides):
    stub = compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=TARGET)
    kwargs = {
        "literal_format": None,
        "site_vaddr": SITE,
        "target_vaddr": TARGET,
        "stub": stub,
        "redirect": _redirect(),
        "manifest_sha256": "a" * 64,
    }
    kwargs.update(overrides)
    return literalize_certificate(**kwargs)


def test_certificate_passes_for_the_audited_shape() -> None:
    certificate = _good_certificate()
    assert certificate["all_passed"] is True
    assert certificate["kind"] == "literalize-format-certificate"
    assert certificate["literal"] == "%s"
    assert certificate["manifest_sha256"] == "a" * 64
    assert {check["id"] for check in certificate["checks"]} == {
        "site_redirect_is_e8_call_to_cave",
        "format_register_replaced_with_rip_relative_literal",
        "variadic_count_register_cleared",
        "valid_path_tail_jumps_to_target",
        "literal_immediately_after_code",
        "deterministic_encoding_reproduces_blob",
    }


def test_certificate_is_deterministic() -> None:
    assert _good_certificate() == _good_certificate()


def test_tampered_redirect_flips_the_site_check() -> None:
    certificate = _good_certificate(redirect=_redirect(ENTRY + 0x20))
    assert certificate["all_passed"] is False
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["site_redirect_is_e8_call_to_cave"]["passed"] is False


def test_tampered_literal_flips_the_literal_and_reencode_checks() -> None:
    stub = compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=TARGET)
    tampered_blob = stub.blob[:-1] + b"x"  # literal byte "%s\x00" -> "%sx"
    tampered = dataclasses.replace(stub, blob=tampered_blob)
    certificate = _good_certificate(stub=tampered)
    assert certificate["all_passed"] is False
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["literal_immediately_after_code"]["passed"] is False
    assert by_id["deterministic_encoding_reproduces_blob"]["passed"] is False


def test_tampered_lea_displacement_flips_the_register_check() -> None:
    stub = compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=TARGET)
    blob = bytearray(stub.blob)
    blob[6:10] = b"\x00\x00\x00\x00"  # lea rsi,[rip] no longer hits the literal
    tampered = dataclasses.replace(stub, blob=bytes(blob))
    certificate = _good_certificate(stub=tampered)
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["format_register_replaced_with_rip_relative_literal"]["passed"] is False


def test_tampered_tail_jump_flips_the_valid_path_check() -> None:
    stub = compile_literalize(None, entry_vaddr=ENTRY, target_vaddr=TARGET)
    blob = bytearray(stub.blob)
    blob[13:17] = b"\x00\x00\x00\x00"  # jmp rel32 to the stub itself
    tampered = dataclasses.replace(stub, blob=bytes(blob))
    certificate = _good_certificate(stub=tampered)
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["valid_path_tail_jumps_to_target"]["passed"] is False


# --- FixPlanV3 literalize_format apply path -----------------------------------


def _plan_and_finding(tmp_path: Path) -> tuple[Path, Path]:
    fixture = load_fixture(FIXTURE)
    site = f"0x{fixture.site_vaddr:x}"
    plan = {
        "schema_version": 3,
        "plan_id": "plan-format-literalize-v3-e2e",
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "contract_sha256": fixture.contract_sha256,
        "model": {
            "provider": "test",
            "name": "handwritten-v3",
            "prompt_sha256": "3" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": site,
            "instruction": "call fprintf@plt with argv[1] as the format",
            "cwe": fixture.cwe,
            "confidence": 0.95,
            "evidence": ["fixture manifest and finding"],
        },
        "root_cause": "the user-controlled argument reaches fprintf as the format",
        "action": "literalize_format",
        "roles_used": ["source"],
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "the constant format reaches the original fprintf call",
        "invalid_path": "the input is printed as a %s argument, never interpreted",
        "stated_criteria_coverage": [
            {"criterion": "forbidden_behavior", "how": "constant %s literal"}
        ],
        "assumptions": [],
        "uncertainties": ["guest observations are not available on this host"],
        "verification_proposal": ["run the PoC in the guest"],
    }
    finding = {
        "schema_version": 3,
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "cwe": fixture.cwe,
        "function": "handle",
        "address": site,
        "instruction": "call fprintf@plt",
        "confidence": 0.95,
        "status": "confirmed_by_analysis",
        "evidence": ["fixture manifest and analysis"],
        "view_sha256": "4" * 64,
        "class_evidence": [{"label": "format-argument", "value": "rsi"}],
        "roles": {"source": "rsi"},
    }
    plan_path = tmp_path / "plan-v3.json"
    finding_path = tmp_path / "finding-v3.json"
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    finding_path.write_text(json.dumps(finding), encoding="utf-8")
    return plan_path, finding_path


def test_apply_replace_plan_writes_candidate_manifest_and_certificate(tmp_path: Path) -> None:
    plan_path, finding_path = _plan_and_finding(tmp_path)
    out = tmp_path / "artifacts"
    result = apply_replace_plan(FIXTURE, plan_path, finding_path, out)
    assert result["candidate_written"] is True
    assert result["candidate_sha256"] == GOLDEN_CANDIDATE_SHA256
    assert result["fixture_unchanged"] is True
    assert result["verdict"] is None
    assert result["executed_on_host"] is False
    assert result["certificate_all_passed"] is True

    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "format_literalize"
    assert manifest["plan_id"] == "plan-format-literalize-v3-e2e"
    assert manifest["stub"]["data_size"] == 3  # b"%s\x00"
    assert "guard" not in manifest
    assert manifest["verdict"] is None
    assert manifest["patch_site"]["target"] == "fprintf@plt"

    certificate = json.loads((out / "literalize-certificate.json").read_text(encoding="utf-8"))
    assert certificate["all_passed"] is True
    assert certificate["literal"] == "%s"
    assert certificate["manifest_sha256"] == manifest["manifest_sha256"]
    record = json.loads((out / "candidate-v2.json").read_text(encoding="utf-8"))
    assert record["manifest_file_sha256"] == result["manifest_file_sha256"]


def test_apply_replace_plan_refuses_wrong_action_and_wrong_binding(tmp_path: Path) -> None:
    plan_path, finding_path = _plan_and_finding(tmp_path)
    out = tmp_path / "artifacts"
    with pytest.raises(ApplyPlanError, match="fixture_id"):
        apply_replace_plan("fixtures/null-deref-01", plan_path, finding_path, out)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["action"] = "site_guard"
    plan["guard"] = {
        "language": "asm",
        "source": "test {destination}, {destination}\njnz .valid\n",
        "estimated_size_bytes": 24,
    }
    plan_path.write_text(json.dumps(plan), encoding="utf-8")
    with pytest.raises(ApplyPlanError, match="not literalize_format"):
        apply_replace_plan(FIXTURE, plan_path, finding_path, out)


def test_apply_literalize_rejects_a_fixture_without_the_primitive(tmp_path: Path) -> None:
    with pytest.raises(ApplyPlanError, match="format_literalize"):
        apply_literalize("fixtures/double-free-01", None, tmp_path / "x")


def test_cli_dispatches_literalize_format_plans(tmp_path: Path) -> None:
    plan_path, finding_path = _plan_and_finding(tmp_path)
    out = tmp_path / "cli-out"
    code = apply_plan_main(
        [
            "--fixture-dir",
            FIXTURE,
            "--plan",
            str(plan_path),
            "--finding",
            str(finding_path),
            "--out-dir",
            str(out),
            "--now",
            "2026-12-13T00:00:00Z",
        ]
    )
    assert code == 0
    assert (out / "candidate.elf").is_file()
    assert (out / "literalize-certificate.json").is_file()


# --- honest static-only verdict -----------------------------------------------


def test_literalize_candidate_verifies_static_only_with_reasons(tmp_path: Path) -> None:
    plan_path, finding_path = _plan_and_finding(tmp_path)
    out = tmp_path / "artifacts"
    apply_replace_plan(FIXTURE, plan_path, finding_path, out)
    fixture = load_fixture(FIXTURE)
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = (out / "candidate.elf").read_bytes()
    cases = json.loads((fixture.fixture_dir / "cases" / "cases.json").read_text(encoding="utf-8"))
    cases_bytes = (fixture.fixture_dir / "cases" / "cases.json").read_bytes()
    inputs = MulticlassInputs(
        contract=fixture.contract,
        cases=cases,
        manifest=manifest,
        fixture_manifest=fixture.manifest,
        original_bytes=fixture.elf_path.read_bytes(),
        candidate_bytes=candidate,
        contract_sha256=fixture.contract_sha256,
        cases_bytes=cases_bytes,
        observations=None,
    )
    verdict = verify_candidate(inputs)
    statuses = {row["id"]: row["status"] for row in verdict["criteria"]}
    assert statuses["V0-identity"] == "pass"
    assert statuses["V1-structure"] == "pass"
    assert statuses["V4-static-certificate"] == "pass"
    assert statuses["V2-valid-behaviour"] == "not_run"
    assert statuses["V3-invalid-response"] == "not_run"
    # Honest: without guest observations the verdict is unverified with reasons.
    assert verdict["verdict"] == "unverified"
    assert any("no guest observations" in item for item in verdict.get("limitations", []))


# --- in-place literalize (no cave fallback, #206 proofs) ---------------------


from pipeline.repair.apply_plan import apply_literalize_inplace  # noqa: E402
from pipeline.repair.literalize import (  # noqa: E402
    compile_literalize_inplace,
    literalize_inplace_certificate,
)

#: Proven explicit slot: the 11-byte zero padding at 0x4020cd (.rodata).
SLOT = 0x4020CD
GOLDEN_INPLACE_SHA256 = "e452fb187f379576d6b0cf622d5012a16dbb027d1010802f76358b6303e58b2a"


def _replacement_window(slot: int = SLOT) -> bytes:
    import struct

    return (
        bytes([0xBE])
        + struct.pack("<I", slot)  # mov esi, slot
        + bytes.fromhex("4889fa")  # mov rdx, rdi (input -> variadic)
        + bytes.fromhex("488b3d2d2c0000")  # mov rdi, [rip+0x2c2b] (stream, byte-identical)
        + bytes.fromhex("31c0")  # xor eax, eax
        + b"\x90\x90"
    )


def test_inplace_compile_is_deterministic() -> None:
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    kwargs = dict(constant_vaddr=SLOT, replacement_window=_replacement_window())
    first = compile_literalize_inplace(elf, site_vaddr=fixture.site_vaddr, **kwargs)
    second = compile_literalize_inplace(elf, site_vaddr=fixture.site_vaddr, **kwargs)
    assert first.mode == second.mode == "window"
    assert first.window_new == second.window_new
    assert first.literal_new == second.literal_new
    assert first.constant_vaddr == second.constant_vaddr == SLOT
    # The window is DERIVED from decoding: format write -> call (19 bytes).
    assert first.window_edit[0] == 0x401404
    assert len(first.window_old) == 0x401417 - 0x401404


def test_inplace_apply_golden_and_manifest_records_both_edits(tmp_path: Path) -> None:
    out = tmp_path / "inplace"
    if out.exists():
        shutil.rmtree(out, ignore_errors=True)
    result = apply_literalize_inplace(
        FIXTURE,
        out,
        constant_vaddr=SLOT,
        replacement_window=_replacement_window(),
        now="2026-12-13T00:00:00Z",
    )
    assert result["candidate_sha256"] == GOLDEN_INPLACE_SHA256
    assert result["certificate_all_passed"] is True
    assert result["fixture_unchanged"] is True
    assert result["executed_on_host"] is False
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    assert manifest["primitive"] == "format_literalize"
    # Both edits carry pre/post bytes in the manifest (#206).
    by_name = {record["name"]: record for record in manifest["edits"]}
    assert set(by_name) == {"literal_constant", "format_load_window"}
    assert by_name["literal_constant"]["original_bytes"] == "00" * 11
    assert by_name["literal_constant"]["patch_bytes"].startswith("2573")  # "%s"
    assert (
        by_name["format_load_window"]["original_bytes"]
        != by_name["format_load_window"]["patch_bytes"]
    )
    assert len(by_name["format_load_window"]["patch_bytes"]) == 2 * 19
    certificate = json.loads((out / "literalize-certificate.json").read_text(encoding="utf-8"))
    assert certificate["all_passed"] is True
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["format_load_is_constant_immediate"]["passed"] is True
    assert by_id["convention_stream_register_preserved"]["passed"] is True
    assert by_id["call_site_untouched"]["passed"] is True
    # The slot proof facts are recorded for re-review (#206).
    proof = certificate["constant_slot_proof"]
    assert proof["gap_start"] == "0x4020cd"
    assert proof["zero_interval"] == ["0x4020cd", "0x4020d8"]
    assert "covered_by_alloc_sections" in proof


def test_inplace_certificate_detects_tampering() -> None:
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    plan = compile_literalize_inplace(
        elf,
        site_vaddr=fixture.site_vaddr,
        constant_vaddr=SLOT,
        replacement_window=_replacement_window(),
    )
    candidate = bytearray(elf.data)
    candidate[plan.literal_offset] ^= 0xFF
    certificate = literalize_inplace_certificate(
        plan=plan, elf=elf, candidate=bytes(candidate), site_vaddr=fixture.site_vaddr
    )
    assert certificate["all_passed"] is False
    by_id = {check["id"]: check for check in certificate["checks"]}
    assert by_id["constant_literal_bytes_match_frozen_constant"]["passed"] is False


def test_inplace_literal_too_long_rejected() -> None:
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    with pytest.raises(LiteralizeError, match="literal-too-long"):
        compile_literalize_inplace(
            elf,
            site_vaddr=fixture.site_vaddr,
            literal_format="a" * 19,
            constant_vaddr=0x402004,  # "usage: %s <input>\n\0" is 19 bytes
            replacement_window=_replacement_window(),
        )


def test_inplace_slot_discovery_fails_closed_without_a_proven_gap() -> None:
    # Every zero run in format-string-01 is inside an allocated section or
    # overlaps ELF bookkeeping (header/PHDR/section table); automatic
    # discovery must refuse instead of guessing (#206).
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    with pytest.raises(LiteralizeError, match="no proven constant slot"):
        compile_literalize_inplace(
            elf,
            site_vaddr=fixture.site_vaddr,
            replacement_window=_replacement_window(),
        )


def test_inplace_slot_inside_a_referenced_section_is_rejected() -> None:
    # A slot range referenced by the dynamic table (DT_STRTAB points at
    # .dynstr) must be refused even when passed explicitly (#206).
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64
    from pipeline.repair.literalize import _prove_constant_slot

    elf = ELF64.from_path(fixture.elf_path)
    dynstr = elf.section_by_name(".dynstr")
    assert dynstr is not None
    with pytest.raises(LiteralizeError, match="referenced"):
        _prove_constant_slot(elf, dynstr.sh_addr, 4)


def test_inplace_cross_family_call_rewrite_rejected() -> None:
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    with pytest.raises(LiteralizeError, match="crosses families"):
        compile_literalize_inplace(
            elf,
            site_vaddr=fixture.site_vaddr,
            constant_vaddr=SLOT,
            replacement_window=_replacement_window(),
            call_target_vaddr=0x401070,  # puts@plt
            call_source_name="fprintf@plt",
            call_target_name="puts@plt",
        )


def test_inplace_v_to_non_v_without_provable_convention_rejected() -> None:
    # Same-family v->non-v rewrite is only accepted when the decoded window
    # proves the convention; the auto window clobbers the stream load, so
    # the certificate must fail and the apply must refuse (#206).
    out = Path("var") / "lit-v-nonv-reject"
    if out.exists():
        shutil.rmtree(out, ignore_errors=True)
    with pytest.raises(ApplyPlanError, match="convention_stream_register_preserved"):
        apply_literalize_inplace(
            FIXTURE,
            out,
            constant_vaddr=SLOT,
            call_target_vaddr=0x401080,  # fprintf@plt (same target: shape proof only)
            call_source_name="vfprintf@plt",
            call_target_name="fprintf@plt",
            now="2026-12-13T00:00:00Z",
        )


def test_inplace_v_to_non_v_convention_proven_with_replacement() -> None:
    fixture = load_fixture(FIXTURE)
    from pipeline.repair.elf64 import ELF64

    elf = ELF64.from_path(fixture.elf_path)
    plan = compile_literalize_inplace(
        elf,
        site_vaddr=fixture.site_vaddr,
        constant_vaddr=SLOT,
        replacement_window=_replacement_window(),
        call_target_vaddr=0x401080,  # fprintf@plt
        call_source_name="vfprintf@plt",
        call_target_name="fprintf@plt",
    )
    assert plan.family == "fprintf"
    assert plan.v_to_non_v is True
    candidate = bytearray(elf.data)
    candidate[plan.literal_offset : plan.literal_offset + len(plan.literal_old)] = plan.literal_new
    candidate[plan.window_edit[1] : plan.window_edit[1] + len(plan.window_old)] = plan.window_new
    certificate = literalize_inplace_certificate(
        plan=plan, elf=elf, candidate=bytes(candidate), site_vaddr=fixture.site_vaddr
    )
    assert certificate["all_passed"] is True
    assert certificate["family"] == "fprintf"
    assert certificate["v_to_non_v"] is True
