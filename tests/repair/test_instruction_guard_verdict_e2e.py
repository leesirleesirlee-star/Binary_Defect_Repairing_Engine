"""End-to-end repair -> verifier test for the #116 non-call instruction guard.

Repair-side integration test (this file belongs to the repair PR): it drives the
real `apply_instruction_guard» over the synthetic ELF used by the repair unit
tests, reads back the emitted `edit-manifest.json», validates it against the
frozen `InstructionGuardManifestV1» schema, and hands the candidate to the real
deterministic verifier.

The verifier's instruction-guard matcher lives in the verify PR (#154). When this
repair-only branch does not yet carry it, the end-to-end assertion stage skips
with an explicit reason instead of silently weakening the claim; once the two
PRs are stacked/merged the same test runs the full V0/V1/V4 assertions.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from pipeline.repair.apply_plan import apply_instruction_guard
from pipeline.verify.canonical import sha256_hex
from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import KNOWN_PRIMITIVES, verify_candidate
from tests.repair.elf_builder import RESERVED_END, RESERVED_START
from tests.repair.test_instruction_guard import (
    IDIV_RCX,
    MESSAGE,
    SITE,
    _synthetic_idiv_image,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-13T00:00:00Z"
FIXTURE_ID = "synthetic-idiv-e2e-01"
GUARD_SOURCE = "test {operand}, {operand}\njnz .valid\njmp .reject"
CAVE = (RESERVED_START + 15) & ~15


def _documents(tmp_path: Path) -> tuple[bytes, bytes, dict, dict, dict, dict]:
    """Apply the real guard, then build the frozen verifier documents."""
    image = _synthetic_idiv_image()
    binary = tmp_path / "synthetic-idiv.elf"
    binary.write_bytes(image)
    out = tmp_path / "artifacts"
    apply_instruction_guard(
        binary,
        out,
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source=GUARD_SOURCE,
        instruction=IDIV_RCX,
        operand_registers={"operand": "rcx"},
        message=MESSAGE,
        now=NOW,
    )
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    candidate = (out / "candidate.elf").read_bytes()

    elf = ELF64.from_bytes(image, source=FIXTURE_ID)
    cases = {
        "schema_version": 1,
        "fixture_id": FIXTURE_ID,
        "cases": [
            {
                "id": "valid-0",
                "kind": "valid",
                "argv": [],
                "stdin": "",
                "expected_original": {"exit_code": 0, "stdout": ""},
                "expected_candidate": {"exit_code": 0, "stdout": ""},
            },
            {
                "id": "invalid-0",
                "kind": "invalid",
                "argv": [],
                "stdin": "",
                "expected_original": {"signal": "SIGFPE"},
                "expected_candidate": {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": MESSAGE.decode("utf-8"),
                },
            },
        ],
    }
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    site_bytes = image[
        0x1000 + (SITE - 0x401000) : 0x1000 + (SITE - 0x401000) + 5
    ]
    fixture = {
        "schema_version": 2,
        "revision": 1,
        "fixture_id": FIXTURE_ID,
        "defect_class": "divide-by-zero",
        "cwe": "CWE-369",
        "title": "Synthetic-only idiv fixture for the repair->verifier e2e",
        "built_at": NOW,
        "provenance": {
            "kind": "builder-injected-assembly",
            "base_fixture": "tests/repair/elf_builder.py synthetic image",
            "base_sha256": sha256_hex(image),
            "builder": "tests/repair/test_instruction_guard_verdict_e2e.py",
            "builder_version": 1,
            "assembly": {"path": "synthetic-idiv.elf", "sha256": sha256_hex(image)},
            "note": "Synthetic-only test image; never executed and not a real fixture.",
        },
        "binary": {
            "path": "synthetic-idiv.elf",
            "sha256": sha256_hex(image),
            "size": len(image),
        },
        "elf": {
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
            "entry": f"0x{elf.e_entry:x}",
            "little_endian": True,
        },
        "segments": [
            {
                "type": "PT_LOAD",
                "vaddr": f"0x{segment.p_vaddr:x}",
                "vaddr_end": f"0x{segment.p_vaddr + segment.p_filesz:x}",
                "filesz": segment.p_filesz,
                "memsz": segment.p_memsz,
                "flags": (
                    ("R" if segment.p_flags & 4 else "")
                    + ("W" if segment.p_flags & 2 else "")
                    + ("X" if segment.p_flags & 1 else "")
                ),
            }
            for segment in elf.load_segments()
        ],
        "functions": {"main": {"address": f"0x{elf.e_entry:x}", "size": 1}},
        "symbols": {"main": f"0x{elf.e_entry:x}"},
        "defect_site": {
            "kind": "call",
            "address": f"0x{SITE:x}",
            "bytes": site_bytes.hex(),
            "target": "synthetic-idiv",
            "target_vaddr": f"0x{SITE + 5:x}",
        },
        "parameters": {},
        "repair": {
            "primitives": ["dsl_instruction_guard"],
            "default_primitive": "dsl_instruction_guard",
            "static_certificate": "dsl_instruction_guard",
        },
        "reserved_range": {
            "start": f"0x{RESERVED_START:x}",
            "end": f"0x{RESERVED_END:x}",
            "size": RESERVED_END - RESERVED_START,
            "zero_filled": True,
        },
        "cases": {"path": "cases/cases.json", "sha256": sha256_hex(cases_bytes)},
        "poc": {"path": "cases/poc.txt", "sha256": sha256_hex(image)},
        "observations": {
            "original": "not_run",
            "candidate": "not_run",
            "reason": "Synthetic-only static verification test; no guest.",
        },
        "reproducible": True,
        "second_sha256": sha256_hex(image),
    }
    contract = {
        "schema_version": 2,
        "fixture_id": FIXTURE_ID,
        "defect_class": "divide-by-zero",
        "cwe": "CWE-369",
        "target_function": "main",
        "stated_criteria": {
            "parameters": {
                "defect_instruction": {
                    "address": f"0x{SITE:x}",
                    "bytes": IDIV_RCX.hex(),
                    "mnemonic": "idivl",
                    "operands": "rcx",
                }
            },
            "valid_domain": "synthetic-only: any input",
            "valid_behavior": "synthetic-only: not executed in this static test",
            "forbidden_behavior": "synthetic-only: divide by zero",
            "invalid_response": (
                "the guard writes the frozen message to fd 2 and exits 1"
            ),
            "invalid_stderr": MESSAGE.decode("utf-8"),
        },
        "allowed_edits": {
            "primitives": ["dsl_instruction_guard"],
            "redirect": "one 5-byte E9 jump from the instruction site into the cave",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "synthetic-only test image, never executed",
        ],
        "binary_sha256": sha256_hex(image),
        "criteria_source": "human_frozen",
    }
    return image, candidate, manifest, contract, fixture, cases


def _verdict(tmp_path: Path) -> dict:
    image, candidate, manifest, contract, fixture, cases = _documents(tmp_path)
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    return verify_candidate(
        contract=contract,
        cases=cases,
        cases_bytes=cases_bytes,
        fixture_manifest=fixture,
        manifest=manifest,
        original_bytes=image,
        candidate_bytes=candidate,
        now=NOW,
    )


def _status(verdict: dict, criterion_id: str) -> str:
    return next(row for row in verdict["criteria"] if row["id"] == criterion_id)["status"]


def test_emitted_manifest_validates_against_the_frozen_schema(tmp_path: Path) -> None:
    _, _, manifest, _, _, _ = _documents(tmp_path)
    assert manifest["primitive"] == "dsl_instruction_guard"
    assert manifest["kind"] == "dsl-instruction-guard-manifest"
    schema = json.loads(
        (SCHEMAS / "InstructionGuardManifestV1.schema.json").read_text(encoding="utf-8")
    )
    errors = [str(error) for error in Draft202012Validator(schema).iter_errors(manifest)]
    assert not errors, errors
    assert manifest["certificate"]["all_passed"] is True


def test_repair_candidate_reaches_the_verifier_static_unverified(tmp_path: Path) -> None:
    if "dsl_instruction_guard" not in KNOWN_PRIMITIVES:
        pytest.skip(
            "the verifier instruction-guard matcher ships in the verify PR (#154); "
            "this repair-only branch checks the emitted manifest and defers the "
            "V0/V1/V4 end-to-end assertions until #154 and #157 are stacked/merged"
        )
    verdict = _verdict(tmp_path)
    assert _status(verdict, "V0-identity") == "pass"
    assert _status(verdict, "V1-structure") == "pass"
    assert _status(verdict, "V2-valid-behaviour") == "not_run"
    assert _status(verdict, "V3-invalid-response") == "not_run"
    assert _status(verdict, "V4-static-certificate") == "pass"
    assert _status(verdict, "V5-reapply") == "not_run"
    assert verdict["verdict"] == "unverified"
    assert verdict["fixture_revision"] == 1
    assert verdict["cases_sha256"] is not None
