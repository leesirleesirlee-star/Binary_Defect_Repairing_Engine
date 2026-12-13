"""End-to-end verifier test for the #116 non-call instruction guard matcher.

The synthetic ELF here is the test-only image from
`tests/repair/test_instruction_guard.py» / `tests/repair/elf_builder.py»: it
is never executed. This test drives the real repair-side apply function over it,
then feeds the emitted instruction-guard edit manifest to the multi-class
verifier. It asserts that V0/V1/V4 are measured (not unsupported/not_run) and
that the verdict stays `unverified» because no dynamic observations exist -
a static pass is never a repair proof.

The verifier still never imports `pipeline.repair»: this *end-to-end* test
imports it to build the artifact under test, which is the point of an e2e test.
"""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from pipeline.repair.apply_plan import apply_instruction_guard
from pipeline.verify.canonical import sha256_hex, verdict_sha256
from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import KNOWN_PRIMITIVES, verify_candidate
from tests.repair.elf_builder import RESERVED_END, RESERVED_START, synthetic_elf_bytes

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-13T00:00:00Z"
FIXTURE_ID = "synthetic-idiv-static-01"
SITE = 0x401194  # elf_builder's fake call site, re-used as an idiv site here
IDIV_RCX = bytes.fromhex("48f7f9")  # idiv rcx, 3 bytes + 2 NOP pad = 5-byte site
MESSAGE = b"ERROR: division by zero" + bytes([10])


def _synthetic_idiv_image() -> bytes:
    """Return the never-executed synthetic ELF with idiv rcx + NOPs at the site."""
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=SITE))
    offset = 0x1000 + (SITE - 0x401000)
    image[offset:offset + 5] = IDIV_RCX + b"\x90\x90"
    return bytes(image)


def _documents(tmp_path: Path) -> tuple[bytes, dict, dict, dict]:
    """Build the synthetic fixture documents and apply the instruction guard."""
    image = _synthetic_idiv_image()
    binary = tmp_path / "synthetic-idiv.elf"
    binary.write_bytes(image)
    out = tmp_path / "artifacts"
    apply_instruction_guard(
        binary,
        out,
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source="test {operand}, {operand}\njnz .valid\njmp .reject",
        instruction=IDIV_RCX,
        operand_registers={"operand": "rcx"},
        message=MESSAGE,
        now=NOW,
    )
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
                "expected_original": {"signal": "SIGSEGV"},
                "expected_candidate": {
                    "exit_code": 1,
                    "stdout": "",
                    "stderr": MESSAGE.decode("utf-8"),
                },
            },
        ],
    }
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    fixture = {
        "schema_version": 2,
        "revision": 1,
        "fixture_id": FIXTURE_ID,
        "defect_class": "divide-by-zero",
        "cwe": "CWE-369",
        "title": "Synthetic-only idiv demos the #116 instruction guard matcher",
        "built_at": NOW,
        "provenance": {
            "kind": "builder-injected-assembly",
            "base_fixture": "tests/repair/elf_builder.py",
            "base_sha256": sha256_hex(image),
            "builder": "tests/verify/test_instruction_guard_matcher.py",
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
            "bytes": (IDIV_RCX + b"\x90\x90").hex(),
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
    return candidate, contract, fixture, cases


def _verify(
    tmp_path: Path,
    *,
    manifest_mutator=None,
    candidate_mutator=None,
    rebind_candidate_sha: bool = False,
):
    candidate_bytes, contract, fixture, cases = _documents(tmp_path)
    manifest = json.loads(
        (tmp_path / "artifacts" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    candidate = candidate_bytes
    if candidate_mutator is not None:
        candidate = candidate_mutator(candidate)
        if rebind_candidate_sha:
            # Keep the manifest's content binding valid so the tamper has to be
            # caught by V4 re-measurement, not by the cheap hash binding.
            manifest["candidate_sha256"] = sha256_hex(candidate)
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    return verify_candidate(
        contract=contract,
        cases=cases,
        cases_bytes=cases_bytes,
        fixture_manifest=fixture,
        manifest=manifest,
        original_bytes=_synthetic_idiv_image(),
        candidate_bytes=candidate,
        now=NOW,
    )


def _status(verdict: dict, criterion_id: str) -> str:
    return next(row for row in verdict["criteria"] if row["id"] == criterion_id)["status"]


def _assert_schema_valid(verdict: dict) -> None:
    schema = json.loads((SCHEMAS / "VerdictV1.schema.json").read_text(encoding="utf-8"))
    errors = [str(error) for error in Draft202012Validator(schema).iter_errors(verdict)]
    assert not errors, errors


def test_dsl_instruction_guard_is_a_known_primitive() -> None:
    """Acceptance: the verifier recognises dsl_instruction_guard (not unsupported)."""
    assert "dsl_instruction_guard" in KNOWN_PRIMITIVES


def test_emitted_instruction_manifest_validates_against_its_schema(tmp_path: Path) -> None:
    _documents(tmp_path)
    manifest = json.loads(
        (tmp_path / "artifacts" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    schema = json.loads(
        (SCHEMAS / "InstructionGuardManifestV1.schema.json").read_text(encoding="utf-8")
    )
    errors = [str(error) for error in Draft202012Validator(schema).iter_errors(manifest)]
    assert not errors, errors


def test_instruction_guard_candidate_is_static_unverified_with_v0_v1_v4_pass(
    tmp_path: Path,
) -> None:
    verdict = _verify(tmp_path)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "unverified"
    assert _status(verdict, "V0-identity") == "pass"
    assert _status(verdict, "V1-structure") == "pass"
    assert _status(verdict, "V2-valid-behaviour") == "not_run"
    assert _status(verdict, "V3-invalid-response") == "not_run"
    assert _status(verdict, "V4-static-certificate") == "pass"
    assert _status(verdict, "V5-reapply") == "not_run"
    v4 = next(row for row in verdict["criteria"] if row["id"] == "V4-static-certificate")
    assert v4["evidence_sha256"] is not None
    assert verdict["fixture_revision"] == 1
    assert verdict["cases_sha256"] is not None
    rerun_dir = tmp_path / "rerun"
    rerun_dir.mkdir()
    assert verdict_sha256(verdict) == verdict_sha256(_verify(rerun_dir))


def test_tampered_repair_side_certificate_fails_v4(tmp_path: Path) -> None:
    def mutate(manifest: dict) -> None:
        manifest["certificate"]["checks"][0]["evidence"] = "e900000000"
        manifest["certificate"]["all_passed"] = False

    verdict = _verify(tmp_path, manifest_mutator=mutate)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def test_tampered_candidate_redirect_fails_v4(tmp_path: Path) -> None:
    def mutate(candidate: bytes) -> bytes:
        changed = bytearray(candidate)
        offset = 0x1000 + (SITE - 0x401000)
        changed[offset + 1] ^= 0xFF
        return bytes(changed)

    verdict = _verify(
        tmp_path, candidate_mutator=mutate, rebind_candidate_sha=True
    )
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"
