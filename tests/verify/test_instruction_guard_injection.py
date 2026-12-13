"""V0/V1 acceptance for the ADR-0011 documented injected segment.

The test is self-contained on the verify side: it starts from the synthetic
instruction-guard image, adds a dead ``PT_NOTE`` program header, appends a
page-aligned RX segment, and hand-writes the ``injection`` declaration.  It
never imports ``pipeline.repair``.  The positive V0-V5 tests use synthetic
``ObservationV1`` records built from ``expected_candidate`` (the same pattern as
``test_multiclass.py``); they exercise the comparison code and do **not** claim
that a guest executed any binary.
"""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path

from jsonschema import Draft202012Validator

from pipeline.verify.canonical import argv_sha256, sha256_hex, verdict_sha256
from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import verify_candidate
from tests.verify.test_instruction_guard_matcher import (
    IDIV_RCX,
    MESSAGE,
    NOW,
    PHDR_OFFSET,
    PROGRAM_HEADER_SIZE,
    SITE,
    SITE_BYTES,
    _build_case,
    _guard_layout,
    _schema_errors,
    _status,
)

PAGE = 0x1000


def _with_note(image: bytes) -> bytes:
    """Add a dead fourth PT_NOTE header to the synthetic three-load image."""
    updated = bytearray(image)
    updated[56:58] = struct.pack("<H", 4)  # e_phnum
    note = struct.pack("<IIQQQQQQ", 4, 4, 0, 0, 0, 0, 0, PAGE)
    start = PHDR_OFFSET + 3 * PROGRAM_HEADER_SIZE
    updated[start : start + PROGRAM_HEADER_SIZE] = note
    return bytes(updated)


def _build_injection_case(tmp_path: Path) -> tuple[bytes, bytes, dict, dict, dict, dict]:
    image, _, _, contract, fixture, cases = _build_case(tmp_path)
    image = _with_note(image)
    fixture["binary"]["sha256"] = sha256_hex(image)
    fixture["binary"]["size"] = len(image)
    fixture["provenance"]["base_sha256"] = sha256_hex(image)
    fixture["provenance"]["assembly"]["sha256"] = sha256_hex(image)
    fixture["second_sha256"] = sha256_hex(image)
    contract["binary_sha256"] = sha256_hex(image)

    max_load_end = max(
        segment.p_vaddr + segment.p_memsz
        for segment in ELF64.from_bytes(image).load_segments()
    )
    segment_vaddr = (max_load_end + PAGE - 1) & ~(PAGE - 1)
    append_offset = (len(image) + PAGE - 1) & ~(PAGE - 1)
    blob, facts = _guard_layout(SITE, segment_vaddr)
    redirect = b"\xe9" + struct.pack("<i", segment_vaddr - (SITE + 5))

    candidate = bytearray(image)
    candidate.extend(b"\x00" * (append_offset - len(candidate)))
    candidate.extend(blob)
    candidate.extend(b"\x00" * (PAGE - len(blob)))
    note_index = 3
    phdr_start = PHDR_OFFSET + note_index * PROGRAM_HEADER_SIZE
    candidate[phdr_start : phdr_start + PROGRAM_HEADER_SIZE] = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        append_offset,
        segment_vaddr,
        segment_vaddr,
        PAGE,
        PAGE,
        PAGE,
    )
    site_offset = 0x1000 + (SITE - 0x401000)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[append_offset : append_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    Path(tmp_path / "candidate.elf").write_bytes(candidate_bytes)

    manifest = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": "synthetic-injected-guard",
        "primitive": "dsl_instruction_guard",
        "site_kind": "instruction",
        "instruction_form": "idiv",
        "instruction_hex": IDIV_RCX.hex(),
        "site_vaddr": f"0x{SITE:x}",
        "cave_vaddr": f"0x{segment_vaddr:x}",
        "original_sha256": sha256_hex(image),
        "candidate_sha256": sha256_hex(candidate_bytes),
        "created_at": NOW,
        "guard": {
            "source": "test rcx, rcx\njnz .valid\njmp .reject",
            "roles": {},
            "parameters": {},
            "operand_registers": {"operand": "rcx"},
            "message": MESSAGE.decode("utf-8"),
        },
        "edits": [
            {
                "offset": site_offset,
                "length": 5,
                "preimage": image[site_offset:site_offset + 5].hex(),
                "postimage": redirect.hex(),
                "name": "patch_site",
                "purpose": "redirect the displaced instruction to the injected guard",
            },
            {
                "offset": append_offset,
                "length": len(blob),
                "preimage": bytes(len(blob)).hex(),
                "postimage": blob.hex(),
                "name": "stub_code",
                "purpose": "place the replayed instruction and guard in the injected segment",
            },
        ],
        "certificate": {
            "schema_version": 1,
            "kind": "dsl-instruction-guard",
            "checks": [
                {
                    "id": "site_redirect_is_e9_jmp_to_cave",
                    "passed": True,
                    "evidence": redirect.hex(),
                },
                {
                    "id": "displaced_instruction_replayed",
                    "passed": True,
                    "evidence": SITE_BYTES.hex(),
                    "instruction_form": "idiv",
                    "instruction_length": 3,
                },
                {
                    "id": "valid_path_returns_to_site_plus_five",
                    "passed": True,
                    "evidence": facts["valid_jump"].hex(),
                },
                {
                    "id": "guard_check_precedes_reject",
                    "passed": True,
                    "evidence": f"reject at +{facts['reject_vaddr']}",
                },
                {
                    "id": "message_follows_code",
                    "passed": True,
                    "evidence": (
                        f"{facts['code_size']} code bytes, {facts['data_size']} data bytes"
                    ),
                },
            ],
            "all_passed": True,
        },
        "injection": {
            "kind": "new_pt_load",
            "phdr_index": note_index,
            "original": {
                "p_offset": "0x0",
                "p_vaddr": "0x0",
                "p_filesz": 0,
                "p_memsz": 0,
                "p_flags": "R",
            },
            "injected": {
                "p_offset": f"0x{append_offset:x}",
                "p_vaddr": f"0x{segment_vaddr:x}",
                "p_filesz": PAGE,
                "p_memsz": PAGE,
                "p_flags": "RX",
            },
            "appended_range": {
                "file_offset": f"0x{len(image):x}",
                "length": len(candidate_bytes) - len(image),
                "sha256": sha256_hex(candidate_bytes[len(image):]),
            },
            "stub_range": {
                "file_offset": f"0x{append_offset:x}",
                "length": len(blob),
            },
        },
        "executed_on_host": False,
        "limitations": [],
    }
    return image, candidate_bytes, manifest, contract, fixture, cases


def _verify(
    tmp_path: Path,
    *,
    manifest_mutator=None,
    candidate_mutator=None,
    with_observations: bool = False,
    with_reapply: bool = False,
):
    image, candidate_bytes, manifest, contract, fixture, cases = _build_injection_case(
        tmp_path
    )
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    candidate = candidate_bytes
    if candidate_mutator is not None:
        candidate = candidate_mutator(candidate)
        manifest["candidate_sha256"] = sha256_hex(candidate)
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    kwargs = {
        "contract": contract,
        "cases": cases,
        "cases_bytes": cases_bytes,
        "fixture_manifest": fixture,
        "manifest": manifest,
        "original_bytes": image,
        "candidate_bytes": candidate,
        "now": NOW,
    }
    if with_observations:
        kwargs["observations"] = _observations(candidate, cases)
    if with_reapply:
        kwargs["reapply_bytes"] = candidate
    return verify_candidate(**kwargs)


def _observations(candidate: bytes, cases: dict) -> dict:
    """Build synthetic ObservationV1 records; no binary is executed."""
    observed = []
    for case in cases["cases"]:
        expected = case["expected_candidate"]
        observed.append(
            {
                "id": case["id"],
                "argv_sha256": argv_sha256(case["argv"]),
                "exit_code": expected.get("exit_code"),
                "signal": expected.get("signal"),
                "stdout_b64": base64.b64encode(
                    expected.get("stdout", "").encode("utf-8")
                ).decode("ascii"),
                "stderr_b64": base64.b64encode(
                    expected.get("stderr", "").encode("utf-8")
                ).decode("ascii"),
                "duration_ms": 1,
                "timed_out": False,
            }
        )
    return {
        "schema_version": 1,
        "binary": {"path": "candidate.elf", "sha256": sha256_hex(candidate)},
        "environment": {
            "uname": "synthetic verifier test (no guest)",
            "kernel": "synthetic",
            "libc": "synthetic",
        },
        "guest": {"note": "synthetic observations; no binary was executed"},
        "started_at": NOW,
        "cases": observed,
    }


def test_injection_manifest_is_schema_valid(tmp_path: Path) -> None:
    _, _, manifest, _, _, _ = _build_injection_case(tmp_path)
    schema = json.loads(
        (
            Path(__file__).resolve().parents[2]
            / "schemas"
            / "InstructionGuardManifestV1.schema.json"
        ).read_text(encoding="utf-8")
    )
    errors = [str(error) for error in Draft202012Validator(schema).iter_errors(manifest)]
    assert not errors, errors


def test_documented_injection_passes_v0_v5(tmp_path: Path) -> None:
    verdict = _verify(tmp_path, with_observations=True, with_reapply=True)
    assert not _schema_errors(verdict), _schema_errors(verdict)
    assert verdict["verdict"] == "verified_against_stated_criteria"
    assert _status(verdict, "V0-identity") == "pass", verdict["limitations"]
    assert _status(verdict, "V1-structure") == "pass", verdict["limitations"]
    assert _status(verdict, "V4-static-certificate") == "pass"
    assert _status(verdict, "V2-valid-behaviour") == "pass"
    assert _status(verdict, "V3-invalid-response") == "pass"
    assert _status(verdict, "V5-reapply") == "pass"
    rerun = tmp_path / "rerun"
    rerun.mkdir()
    assert verdict_sha256(verdict) == verdict_sha256(
        _verify(rerun, with_observations=True, with_reapply=True)
    )


def test_undeclared_injection_is_rejected(tmp_path: Path) -> None:
    def mutate(manifest: dict) -> None:
        del manifest["injection"]

    verdict = _verify(tmp_path, manifest_mutator=mutate)
    assert verdict["verdict"] in ("rejected", "unsupported")
    assert verdict["verdict"] != "verified_against_stated_criteria"


def test_tampered_appended_byte_is_rejected(tmp_path: Path) -> None:
    def mutate(candidate: bytes) -> bytes:
        changed = bytearray(candidate)
        changed[-1] ^= 0xFF
        return bytes(changed)

    verdict = _verify(tmp_path, candidate_mutator=mutate)
    assert _status(verdict, "V1-structure") == "fail"
    assert verdict["verdict"] == "rejected"


def test_wrong_declared_phdr_index_is_rejected(tmp_path: Path) -> None:
    def mutate(manifest: dict) -> None:
        manifest["injection"]["phdr_index"] = 0

    verdict = _verify(tmp_path, manifest_mutator=mutate)
    assert _status(verdict, "V0-identity") == "fail"
    assert _status(verdict, "V1-structure") == "fail"
    assert verdict["verdict"] == "rejected"


def _build_extension_case(tmp_path: Path) -> tuple[bytes, bytes, dict, dict, dict, dict]:
    """Build the ADR-0011 ``extend_pt_load`` shape from the same image."""
    image, _, _, contract, fixture, cases = _build_case(tmp_path)
    updated = bytearray(image)
    third = PHDR_OFFSET + 2 * PROGRAM_HEADER_SIZE
    # flags RX, p_filesz/p_memsz 0x300 so the segment reaches EOF at 0x3300.
    updated[third + 4 : third + 8] = struct.pack("<I", 5)
    updated[third + 32 : third + 40] = struct.pack("<Q", 0x300)
    updated[third + 40 : third + 48] = struct.pack("<Q", 0x300)
    image = bytes(updated)
    fixture["binary"]["sha256"] = sha256_hex(image)
    fixture["binary"]["size"] = len(image)
    fixture["provenance"]["base_sha256"] = sha256_hex(image)
    fixture["provenance"]["assembly"]["sha256"] = sha256_hex(image)
    fixture["second_sha256"] = sha256_hex(image)
    contract["binary_sha256"] = sha256_hex(image)
    fixture["segments"][2]["flags"] = "RX"
    fixture["segments"][2]["filesz"] = 0x300
    fixture["segments"][2]["memsz"] = 0x300
    fixture["segments"][2]["vaddr_end"] = "0x403300"

    cave_vaddr = 0x403300
    append_offset = len(image)
    blob, facts = _guard_layout(SITE, cave_vaddr)
    redirect = b"\xe9" + struct.pack("<i", cave_vaddr - (SITE + 5))
    candidate = bytearray(image)
    candidate.extend(blob)
    candidate.extend(b"\x00" * (PAGE - len(blob)))
    candidate[third + 32 : third + 40] = struct.pack("<Q", 0x300 + PAGE)
    candidate[third + 40 : third + 48] = struct.pack("<Q", 0x300 + PAGE)
    site_offset = 0x1000 + (SITE - 0x401000)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[append_offset : append_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    Path(tmp_path / "candidate.elf").write_bytes(candidate_bytes)

    manifest = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": "synthetic-extended-guard",
        "primitive": "dsl_instruction_guard",
        "site_kind": "instruction",
        "instruction_form": "idiv",
        "instruction_hex": IDIV_RCX.hex(),
        "site_vaddr": f"0x{SITE:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "original_sha256": sha256_hex(image),
        "candidate_sha256": sha256_hex(candidate_bytes),
        "created_at": NOW,
        "guard": {
            "source": "test rcx, rcx\njnz .valid\njmp .reject",
            "roles": {},
            "parameters": {},
            "operand_registers": {"operand": "rcx"},
            "message": MESSAGE.decode("utf-8"),
        },
        "edits": [
            {
                "offset": site_offset,
                "length": 5,
                "preimage": image[site_offset:site_offset + 5].hex(),
                "postimage": redirect.hex(),
                "name": "patch_site",
                "purpose": "redirect the displaced instruction to the guard",
            },
            {
                "offset": append_offset,
                "length": len(blob),
                "preimage": bytes(len(blob)).hex(),
                "postimage": blob.hex(),
                "name": "stub_code",
                "purpose": "place the replayed instruction and guard after EOF",
            },
        ],
        "certificate": {
            "schema_version": 1,
            "kind": "dsl-instruction-guard",
            "checks": [
                {
                    "id": "site_redirect_is_e9_jmp_to_cave",
                    "passed": True,
                    "evidence": redirect.hex(),
                },
                {
                    "id": "displaced_instruction_replayed",
                    "passed": True,
                    "evidence": SITE_BYTES.hex(),
                    "instruction_form": "idiv",
                    "instruction_length": 3,
                },
                {
                    "id": "valid_path_returns_to_site_plus_five",
                    "passed": True,
                    "evidence": facts["valid_jump"].hex(),
                },
                {
                    "id": "guard_check_precedes_reject",
                    "passed": True,
                    "evidence": f"reject at +{facts['reject_vaddr']}",
                },
                {
                    "id": "message_follows_code",
                    "passed": True,
                    "evidence": (
                        f"{facts['code_size']} code bytes, {facts['data_size']} data bytes"
                    ),
                },
            ],
            "all_passed": True,
        },
        "injection": {
            "kind": "extend_pt_load",
            "phdr_index": 2,
            "original": {
                "p_offset": "0x3000",
                "p_vaddr": "0x403000",
                "p_filesz": 0x300,
                "p_memsz": 0x300,
                "p_flags": "RX",
            },
            "injected": {
                "p_offset": "0x3000",
                "p_vaddr": "0x403000",
                "p_filesz": 0x300 + PAGE,
                "p_memsz": 0x300 + PAGE,
                "p_flags": "RX",
            },
            "appended_range": {
                "file_offset": f"0x{append_offset:x}",
                "length": len(candidate_bytes) - len(image),
                "sha256": sha256_hex(candidate_bytes[len(image):]),
            },
            "stub_range": {
                "file_offset": f"0x{append_offset:x}",
                "length": len(blob),
            },
        },
        "executed_on_host": False,
        "limitations": [],
    }
    return image, candidate_bytes, manifest, contract, fixture, cases


def test_documented_segment_extension_passes_v0_v5(tmp_path: Path) -> None:
    image, candidate_bytes, manifest, contract, fixture, cases = _build_extension_case(
        tmp_path
    )
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    verdict = verify_candidate(
        contract=contract,
        cases=cases,
        cases_bytes=cases_bytes,
        fixture_manifest=fixture,
        manifest=manifest,
        original_bytes=image,
        candidate_bytes=candidate_bytes,
        observations=_observations(candidate_bytes, cases),
        reapply_bytes=candidate_bytes,
        now=NOW,
    )
    assert not _schema_errors(verdict), _schema_errors(verdict)
    assert verdict["verdict"] == "verified_against_stated_criteria"
    assert _status(verdict, "V0-identity") == "pass", verdict["limitations"]
    assert _status(verdict, "V1-structure") == "pass", verdict["limitations"]
    assert _status(verdict, "V4-static-certificate") == "pass"
