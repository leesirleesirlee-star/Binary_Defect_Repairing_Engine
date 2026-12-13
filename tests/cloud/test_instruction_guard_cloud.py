"""Cloud-native full V0-V4 acceptance for the #116 instruction guard (#108 review).

Self-contained by design: this file belongs to the verify PR and must not import
`pipeline.repair` or `tests.repair`. On the disposable x86-64 cloud runner it
compiles a tiny ET_EXEC demo with the local gcc, byte-patches a guard candidate
(site E9 redirect + hand-built cave stub), hand-writes a schema-valid
`InstructionGuardManifestV1`, executes the original and the candidate natively,
and then asks the deterministic verifier to judge the observations.

Run only under `pytest -m guest tests/cloud` (cloud-acceptance.yml); the local
conftest ignores this file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from pipeline.verify.canonical import argv_sha256
from pipeline.verify.elf64 import ELF64
from pipeline.verify.multiclass import digest, verify_candidate

pytestmark = pytest.mark.guest

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-13T00:00:00Z"
FIXTURE_ID = "cloud-idiv-instruction-guard-01"
MESSAGE = b"ERROR: instruction guard rejected the input" + bytes([10])
SITE_OPCODE = bytes.fromhex("8b4d")  # movl mem, %ecx (3 bytes) + NOP NOP

SOURCE = r"""
#include <stdio.h>
#include <stdlib.h>

__asm__(".pushsection .text\n\t.fill 512,1,0\n\t.popsection\n");

int main(void) {
    char line[32];
    if (fgets(line, sizeof line, stdin) == NULL) {
        return 2;
    }
    int divisor = atoi(line);
    int quotient = 0;
    __asm__ __volatile__(
        "movl %1, %%ecx\n\t"
        "nop\n\tnop\n\t"
        "movl $100, %%eax\n\t"
        "cltd\n\t"
        "idivl %%ecx\n\t"
        "movl %%eax, %0\n\t"
        : "=m"(quotient)
        : "m"(divisor)
        : "eax", "ecx", "edx", "cc");
    printf("%d\n", quotient);
    return 0;
}
"""


def _linux_x86_64_only() -> None:
    if sys.platform != "linux":
        pytest.skip("cloud acceptance executes ELFs only on the Linux runner")
    if platform.machine().lower() not in ("x86_64", "amd64"):
        pytest.skip("the compiled demo is x86-64 only")
    if shutil.which("gcc") is None:
        pytest.skip("gcc is required to build the runnable demo")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compile(tmp_path: Path) -> Path:
    source = tmp_path / "idiv_demo.c"
    source.write_text(SOURCE, encoding="utf-8")
    binary = tmp_path / "idiv_demo"
    subprocess.run(
        ["gcc", "-O0", "-fno-pie", "-no-pie", "-o", str(binary), str(source)],
        check=True,
        capture_output=True,
        text=True,
    )
    return binary


def _site(image: bytes, elf: ELF64) -> tuple[int, bytes]:
    """Locate the compiled mov+nop+nop site and return (vaddr, 5-byte window)."""
    pattern = re.compile(re.escape(SITE_OPCODE) + rb"[\x00-\xff]\x90\x90", re.S)
    for segment in elf.load_segments():
        if not segment.executable:
            continue
        data = image[segment.p_offset : segment.p_offset + segment.p_filesz]
        match = pattern.search(data)
        if match is not None:
            offset = segment.p_offset + match.start()
            return segment.p_vaddr + match.start(), image[offset : offset + 5]
    raise AssertionError("compiled demo lost its mov+nop+nop guard site")


def _reserved_range(image: bytes, elf: ELF64) -> tuple[int, int]:
    """Find a >= 400-byte zero-filled run inside the executable PT_LOAD (.text fill)."""
    for segment in elf.load_segments():
        if not segment.executable:
            continue
        data = image[segment.p_offset : segment.p_offset + segment.p_filesz]
        run_start = None
        for index, byte in enumerate(data):
            if byte == 0:
                if run_start is None:
                    run_start = index
                elif index + 1 - run_start >= 400:
                    start = segment.p_vaddr + run_start
                    return start, start + (index + 1 - run_start)
            else:
                run_start = None
        if run_start is not None and len(data) - run_start >= 400:
            start = segment.p_vaddr + run_start
            return start, start + (len(data) - run_start)
    raise AssertionError("compiled demo has no zero-filled executable cave")


def _build_candidate(
    image: bytes,
    site_vaddr: int,
    site_instruction: bytes,
    reserved: tuple[int, int],
) -> tuple[dict, bytes, int]:
    """Byte-patch a guard candidate and hand-write its repair-side manifest."""
    elf = ELF64.from_bytes(image, source=FIXTURE_ID)
    cave_vaddr = (reserved[0] + 15) & ~15
    site_offset = elf.vaddr_to_offset(site_vaddr, 5)
    cave_offset = elf.vaddr_to_offset(cave_vaddr, 1)
    test = b"\x48\x85\xc9"  # test rcx, rcx
    reject = bytearray()
    reject += b"\xbf\x02\x00\x00\x00"  # mov edi, 2
    reject += b"\x48\x8d\x35\x00\x00\x00\x00"  # lea rsi, [rip+disp]
    reject += b"\xba\x00\x00\x00\x00"  # mov edx, len(message)
    reject += b"\xb8\x01\x00\x00\x00"  # mov eax, 1
    reject += b"\x0f\x05"  # syscall write
    reject += b"\xb8\xe7\x00\x00\x00"  # mov eax, 231
    reject += b"\xbf\x01\x00\x00\x00"  # mov edi, 1
    reject += b"\x0f\x05"  # syscall exit_group
    reject += b"\x0f\x0b"  # ud2
    reject_start = len(site_instruction) + len(test) + 6
    valid_offset = reject_start + len(reject)
    code_size = valid_offset + 5
    message_vaddr = cave_vaddr + code_size
    lea_next = cave_vaddr + reject_start + 5 + 7
    struct.pack_into("<i", reject, 8, message_vaddr - lea_next)
    struct.pack_into("<I", reject, 13, len(MESSAGE))
    valid_jump = b"\xe9" + struct.pack("<i", (site_vaddr + 5) - (cave_vaddr + valid_offset + 5))
    jnz = b"\x0f\x85" + struct.pack(
        "<i", (cave_vaddr + valid_offset) - (cave_vaddr + len(site_instruction) + len(test) + 6)
    )
    blob = site_instruction + test + jnz + bytes(reject) + valid_jump + MESSAGE
    redirect = b"\xe9" + struct.pack("<i", cave_vaddr - (site_vaddr + 5))
    candidate = bytearray(image)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)

    checks = [
        {"id": "site_redirect_is_e9_jmp_to_cave", "passed": True, "evidence": redirect.hex()},
        {
            "id": "displaced_instruction_replayed",
            "passed": True,
            "evidence": site_instruction.hex(),
            "instruction_form": "mov",
            "instruction_length": 3,
        },
        {
            "id": "valid_path_returns_to_site_plus_five",
            "passed": True,
            "evidence": valid_jump.hex(),
        },
        {
            "id": "guard_check_precedes_reject",
            "passed": True,
            "evidence": f"reject at +{cave_vaddr + reject_start}",
        },
        {
            "id": "message_follows_code",
            "passed": True,
            "evidence": f"{code_size} code bytes, {len(MESSAGE)} data bytes",
        },
    ]
    manifest = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": "cloud-synthetic-instruction-guard",
        "primitive": "dsl_instruction_guard",
        "site_kind": "instruction",
        "instruction_form": "mov",
        "instruction_hex": site_instruction[:3].hex(),
        "site_vaddr": f"0x{site_vaddr:x}",
        "cave_vaddr": f"0x{cave_vaddr:x}",
        "original_sha256": _sha(image),
        "candidate_sha256": _sha(candidate_bytes),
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
                "preimage": image[site_offset : site_offset + 5].hex(),
                "postimage": redirect.hex(),
                "name": "patch_site",
                "purpose": "redirect the load instruction to the guard cave",
            },
            {
                "offset": cave_offset,
                "length": len(blob),
                "preimage": image[cave_offset : cave_offset + len(blob)].hex(),
                "postimage": blob.hex(),
                "name": "stub_code",
                "purpose": "place the replayed load, guard and message",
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
    return manifest, candidate_bytes, cave_vaddr


def _make_cases() -> tuple[dict, bytes]:
    rows = [
        {
            "id": "valid-100-7",
            "kind": "valid",
            "argv": [],
            "stdin": "7\n",
            "expected_original": {"exit_code": 0, "stdout": "14\n", "stderr": ""},
            "expected_candidate": {"exit_code": 0, "stdout": "14\n", "stderr": ""},
        },
        {
            "id": "invalid-div-zero",
            "kind": "invalid",
            "argv": [],
            "stdin": "0\n",
            "expected_original": {"signal": "SIGFPE"},
            "expected_candidate": {
                "exit_code": 1,
                "stdout": "",
                "stderr": MESSAGE.decode("utf-8"),
            },
        },
    ]
    cases = {"schema_version": 1, "fixture_id": FIXTURE_ID, "cases": rows}
    cases_bytes = (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode()
    return cases, cases_bytes


def _fixture(
    image: bytes,
    site_vaddr: int,
    site_instruction: bytes,
    reserved: tuple[int, int],
    cases_bytes: bytes,
) -> tuple[dict, dict]:
    elf = ELF64.from_bytes(image, source=FIXTURE_ID)
    fixture = {
        "schema_version": 2,
        "revision": 1,
        "fixture_id": FIXTURE_ID,
        "defect_class": "divide-by-zero",
        "cwe": "CWE-369",
        "title": "cloud-runner runnable demo for the #116 instruction guard",
        "built_at": NOW,
        "provenance": {
            "kind": "independent-c-build",
            "base_fixture": "inline demo source in this test",
            "base_sha256": _sha(image),
            "builder": "tests/cloud/test_instruction_guard_cloud.py via gcc on the runner",
            "builder_version": 1,
            "assembly": {"path": "idiv_demo.c", "sha256": _sha(image)},
            "note": "Test-only synthetic demo compiled on the disposable runner.",
        },
        "binary": {"path": "idiv_demo", "sha256": _sha(image), "size": len(image)},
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
            "address": f"0x{site_vaddr:x}",
            "bytes": site_instruction.hex(),
            "target": "mov-ecx-load",
            "target_vaddr": f"0x{site_vaddr + 5:x}",
        },
        "parameters": {},
        "repair": {
            "primitives": ["dsl_instruction_guard"],
            "default_primitive": "dsl_instruction_guard",
            "static_certificate": "dsl_instruction_guard",
        },
        "reserved_range": {
            "start": f"0x{reserved[0]:x}",
            "end": f"0x{reserved[1]:x}",
            "size": reserved[1] - reserved[0],
            "zero_filled": True,
        },
        "cases": {"path": "cases/cases.json", "sha256": _sha(cases_bytes)},
        "poc": {"path": "cases/poc.txt", "sha256": _sha(image)},
        "observations": {
            "original": "not_run",
            "candidate": "not_run",
            "reason": (
                "Cloud-native acceptance: observations are produced by this test "
                "on the runner and fed to the deterministic verifier."
            ),
        },
        "reproducible": True,
        "second_sha256": _sha(image),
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
                    "address": f"0x{site_vaddr:x}",
                    "bytes": site_instruction[:3].hex(),
                    "mnemonic": "movl",
                    "operands": "mem, ecx (guard site before the division)",
                }
            },
            "valid_domain": "stdin line parses to a nonzero signed int",
            "valid_behavior": "prints 100 / divisor and exits 0",
            "forbidden_behavior": "execute an integer division whose divisor is zero",
            "invalid_response": ("the guard writes the frozen message to fd 2 and exits 1"),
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
            "Linux x86-64 non-PIE ET_EXEC",
            "guest runs with no network and no credentials",
        ],
        "binary_sha256": _sha(image),
        "criteria_source": "human_frozen",
    }
    return contract, fixture


def _run(binary: Path, case: dict) -> dict:
    os.chmod(binary, 0o755)
    started = time.monotonic()
    proc = subprocess.run(
        [str(binary), *case["argv"]],
        input=case["stdin"].encode("utf-8"),
        capture_output=True,
        timeout=10,
        check=False,
    )
    elapsed = int((time.monotonic() - started) * 1000)
    signal_name = None
    if proc.returncode < 0:
        signal_name = signal.Signals(-proc.returncode).name
    return {
        "id": case["id"],
        "argv_sha256": argv_sha256(case["argv"]),
        "exit_code": proc.returncode if proc.returncode >= 0 else None,
        "signal": signal_name,
        "stdout_b64": base64.b64encode(proc.stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(proc.stderr).decode("ascii"),
        "duration_ms": elapsed,
        "timed_out": False,
    }


def test_instruction_guard_full_v0_v4_on_cloud_runner(tmp_path: Path) -> None:
    _linux_x86_64_only()
    binary = _compile(tmp_path)
    image = binary.read_bytes()
    elf = ELF64.from_bytes(image, source=FIXTURE_ID)
    site_vaddr, site_instruction = _site(image, elf)
    reserved = _reserved_range(image, elf)
    cases, cases_bytes = _make_cases()
    contract, fixture = _fixture(image, site_vaddr, site_instruction, reserved, cases_bytes)
    manifest, candidate_bytes, _cave = _build_candidate(
        image, site_vaddr, site_instruction, reserved
    )
    candidate = tmp_path / "candidate.elf"
    candidate.write_bytes(candidate_bytes)

    original_observations = {"cases": [_run(binary, case) for case in cases["cases"]]}
    original_invalid = next(
        row for row in original_observations["cases"] if row["id"] == "invalid-div-zero"
    )
    assert original_invalid["signal"] == "SIGFPE"

    observations = {
        "schema_version": 1,
        "binary": {"path": "candidate.elf", "sha256": _sha(candidate_bytes)},
        "environment": {
            "uname": " ".join(platform.uname()),
            "kernel": platform.release(),
            "libc": platform.libc_ver()[0] + " " + platform.libc_ver()[1],
        },
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cases": [_run(candidate, case) for case in cases["cases"]],
    }

    verdict = verify_candidate(
        contract=contract,
        contract_sha256=digest(contract),
        cases=cases,
        cases_bytes=cases_bytes,
        fixture_manifest=fixture,
        manifest=manifest,
        original_bytes=image,
        candidate_bytes=candidate_bytes,
        observations=observations,
        now=NOW,
    )
    schema = json.loads((SCHEMAS / "VerdictV1.schema.json").read_text(encoding="utf-8"))
    assert not list(Draft202012Validator(schema).iter_errors(verdict))
    statuses = {row["id"]: row["status"] for row in verdict["criteria"]}
    assert statuses["V0-identity"] == "pass"
    assert statuses["V1-structure"] == "pass"
    assert statuses["V2-valid-behaviour"] == "pass"
    assert statuses["V3-invalid-response"] == "pass"
    assert statuses["V4-static-certificate"] == "pass"
    assert verdict["verdict"] == "verified_against_stated_criteria"
    print(json.dumps({"verdict": verdict["verdict"], "criteria": statuses}, sort_keys=True))
