"""End-to-end verifier test for the #116 non-call instruction guard matcher.

Self-contained by design: this file belongs to the verify PR and must not import
`pipeline.repair` or `tests.repair`. It builds a synthetic ELF64 image with an
inline private builder, hand-patches a guard candidate (site E9 redirect + cave
stub), hand-writes a schema-valid `InstructionGuardManifestV1` document, and
then drives the real multi-class verifier.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

from jsonschema import Draft202012Validator

from pipeline.verify.canonical import sha256_hex, verdict_sha256
from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import KNOWN_PRIMITIVES, verify_candidate

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-13T00:00:00Z"
FIXTURE_ID = "synthetic-idiv-static-01"

ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
SECTION_HEADER_SIZE = 64
PHDR_OFFSET = 0x40
PHDR_COUNT = 3
SHDR_OFFSET = 0x3100
SHDR_COUNT = 4
SHSTRTAB_OFFSET = 0x3200
FILE_SIZE = 0x3300
ENTRY_VADDR = 0x401090
SITE = 0x401194
CAVE = 0x401220
RESERVED_START = 0x401211
RESERVED_END = 0x402000
IDIV_RCX = bytes.fromhex("48f7f9")
SITE_BYTES = IDIV_RCX + b"\x90\x90"
MESSAGE = b"ERROR: division by zero" + bytes([10])


def _elf_header() -> bytes:
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,
        62,
        1,
        ENTRY_VADDR,
        PHDR_OFFSET,
        SHDR_OFFSET,
        0,
        ELF_HEADER_SIZE,
        PROGRAM_HEADER_SIZE,
        PHDR_COUNT,
        SECTION_HEADER_SIZE,
        SHDR_COUNT,
        3,
    )


def _program_header(p_type: int, flags: int, offset: int, vaddr: int, size: int) -> bytes:
    return struct.pack(
        "<IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, size, size, 0x1000
    )


def _section_header(
    name: int, sh_type: int, flags: int, addr: int, offset: int, size: int
) -> bytes:
    return struct.pack(
        "<IIQQQQIIQQ", name, sh_type, flags, addr, offset, size, 0, 0, 1, 0
    )


def _synthetic_image() -> bytes:
    """Return a never-executed ELF64 image with an idiv+2xNOP site at SITE."""
    image = bytearray(FILE_SIZE)
    image[0:ELF_HEADER_SIZE] = _elf_header()
    image[PHDR_OFFSET : PHDR_OFFSET + PROGRAM_HEADER_SIZE] = _program_header(
        1, 5, 0x1000, 0x401000, 0x1000
    )
    image[
        PHDR_OFFSET + PROGRAM_HEADER_SIZE : PHDR_OFFSET + 2 * PROGRAM_HEADER_SIZE
    ] = _program_header(1, 4, 0x2000, 0x402000, 0x100)
    image[
        PHDR_OFFSET + 2 * PROGRAM_HEADER_SIZE : PHDR_OFFSET + 3 * PROGRAM_HEADER_SIZE
    ] = _program_header(1, 6, 0x3000, 0x403000, 0x100)
    text = bytearray(b"\x90" * 0x211)
    text[0x60:0x66] = b"\xff\x25\x00\x00\x00\x00"
    image[0x1000 : 0x1000 + len(text)] = text
    image[0x2000:0x2010] = b"rodata\x00" + b"\x00" * 9
    shstrtab = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    image[SHSTRTAB_OFFSET : SHSTRTAB_OFFSET + len(shstrtab)] = shstrtab
    sections = b"".join(
        [
            _section_header(0, 0, 0, 0, 0, 0),
            _section_header(1, 1, 0x6, 0x401000, 0x1000, 0x211),
            _section_header(7, 1, 0x2, 0x402000, 0x2000, 0x10),
            _section_header(15, 3, 0, 0, SHSTRTAB_OFFSET, len(shstrtab)),
        ]
    )
    image[SHDR_OFFSET : SHDR_OFFSET + len(sections)] = sections
    site_offset = 0x1000 + (SITE - 0x401000)
    image[site_offset : site_offset + 5] = SITE_BYTES
    return bytes(image)


def _guard_layout(site_vaddr: int, cave_vaddr: int) -> tuple[bytes, dict]:
    replay = SITE_BYTES
    test = b"\x48\x85\xc9"
    reject = (
        b"\xbf\x02\x00\x00\x00"
        + b"\xb8\xe7\x00\x00\x00"
        + b"\x0f\x05"
        + b"\x0f\x0b"
    )
    reject_offset = len(replay) + len(test) + 6
    valid_offset = reject_offset + len(reject)
    valid_jump = b"\xe9" + struct.pack(
        "<i", (site_vaddr + 5) - (cave_vaddr + valid_offset + 5)
    )
    jnz = b"\x0f\x85" + struct.pack(
        "<i", (cave_vaddr + valid_offset) - (cave_vaddr + len(replay) + len(test) + 6)
    )
    code = replay + test + jnz + reject + valid_jump
    blob = code + MESSAGE
    return blob, {
        "code_size": len(code),
        "data_size": len(MESSAGE),
        "reject_vaddr": cave_vaddr + reject_offset,
        "valid_jump": valid_jump,
        "replay": replay,
    }


def _manifest(
    image: bytes,
    candidate: bytes,
    blob: bytes,
    redirect: bytes,
    facts: dict,
    cave_offset: int,
    site_offset: int,
) -> dict:
    checks = [
        {
            "id": "site_redirect_is_e9_jmp_to_cave",
            "passed": True,
            "evidence": redirect.hex(),
        },
        {
            "id": "displaced_instruction_replayed",
            "passed": True,
            "evidence": facts["replay"].hex(),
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
    ]
    return {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": "synthetic-idiv-static-guard",
        "primitive": "dsl_instruction_guard",
        "site_kind": "instruction",
        "instruction_form": "idiv",
        "instruction_hex": IDIV_RCX.hex(),
        "site_vaddr": f"0x{SITE:x}",
        "cave_vaddr": f"0x{CAVE:x}",
        "original_sha256": sha256_hex(image),
        "candidate_sha256": sha256_hex(candidate),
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
                "purpose": "redirect the displaced instruction to the guard cave",
            },
            {
                "offset": cave_offset,
                "length": len(blob),
                "preimage": image[cave_offset:cave_offset + len(blob)].hex(),
                "postimage": blob.hex(),
                "name": "stub_code",
                "purpose": "place the replayed instruction, guard and message",
            },
        ],
        "certificate": {
            "schema_version": 1,
            "kind": "dsl-instruction-guard",
            "checks": checks,
            "all_passed": True,
        },
        "executed_on_host": False,
        "limitations": [],
    }


def _build_case(tmp_path: Path) -> tuple[bytes, bytes, dict, dict, dict, dict]:
    image = _synthetic_image()
    site_offset = 0x1000 + (SITE - 0x401000)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    blob, facts = _guard_layout(SITE, CAVE)
    redirect = b"\xe9" + struct.pack("<i", CAVE - (SITE + 5))
    candidate = bytearray(image)
    candidate[site_offset:site_offset + 5] = redirect
    candidate[cave_offset:cave_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    manifest = _manifest(
        image, candidate_bytes, blob, redirect, facts, cave_offset, site_offset
    )
    Path(tmp_path / "candidate.elf").write_bytes(candidate_bytes)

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
        "title": "Synthetic-only image for the #116 instruction guard matcher",
        "built_at": NOW,
        "provenance": {
            "kind": "builder-injected-assembly",
            "base_fixture": "inline synthetic builder in this test",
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
            "bytes": SITE_BYTES.hex(),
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
    return image, candidate_bytes, manifest, contract, fixture, cases


def _verify(
    tmp_path: Path, *, manifest_mutator=None, candidate_mutator=None, rebind=False
):
    image, candidate_bytes, manifest, contract, fixture, cases = _build_case(tmp_path)
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    candidate = candidate_bytes
    if candidate_mutator is not None:
        candidate = candidate_mutator(candidate)
        if rebind:
            manifest["candidate_sha256"] = sha256_hex(candidate)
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


def _schema_errors(verdict: dict) -> list[str]:
    schema = json.loads((SCHEMAS / "VerdictV1.schema.json").read_text(encoding="utf-8"))
    return [str(error) for error in Draft202012Validator(schema).iter_errors(verdict)]


def test_dsl_instruction_guard_is_a_known_primitive() -> None:
    assert "dsl_instruction_guard" in KNOWN_PRIMITIVES


def test_synthetic_manifest_is_schema_valid(tmp_path: Path) -> None:
    image, candidate, manifest, _, _, _ = _build_case(tmp_path)
    schema = json.loads(
        (SCHEMAS / "InstructionGuardManifestV1.schema.json").read_text(encoding="utf-8")
    )
    errors = [str(error) for error in Draft202012Validator(schema).iter_errors(manifest)]
    assert not errors, errors


def test_static_unverified_with_v0_v1_v4_pass(tmp_path: Path) -> None:
    verdict = _verify(tmp_path)
    assert not _schema_errors(verdict), _schema_errors(verdict)
    assert verdict["verdict"] == "unverified"
    assert _status(verdict, "V0-identity") == "pass"
    assert _status(verdict, "V1-structure") == "pass"
    assert _status(verdict, "V2-valid-behaviour") == "not_run"
    assert _status(verdict, "V3-invalid-response") == "not_run"
    assert _status(verdict, "V4-static-certificate") == "pass"
    assert _status(verdict, "V5-reapply") == "not_run"
    assert verdict["fixture_revision"] == 1
    assert verdict["cases_sha256"] is not None
    rerun = tmp_path / "rerun"
    rerun.mkdir()
    assert verdict_sha256(verdict) == verdict_sha256(_verify(rerun))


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
        site_offset = 0x1000 + (SITE - 0x401000)
        changed[site_offset + 1] ^= 0xFF
        return bytes(changed)

    verdict = _verify(tmp_path, candidate_mutator=mutate, rebind=True)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"
