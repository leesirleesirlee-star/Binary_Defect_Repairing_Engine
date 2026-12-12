#!/usr/bin/env python3
"""Deterministically generate the A-line controlled benchmark corpus.

The corpus is a parameter sweep of the six supported defect classes.  Each case
reuses the frozen multi-class fixture builder (fixtures/_builder/build.py): the
checked-in, gcc-built stack-overflow-01 ELF is the skeleton, the class function
body is a checked-in assembly listing generated from a template here, and the
builder patches main's call, NOP-fills the old body, zero-fills a reserved R-X
range for the repair stub and rewrites the handle symbol.

Variation axes (all frozen, no randomness, no clock):

* capacity_bytes / boundary constant: 16, 24, 32, 48, 64, 96, 128, 192;
* code_vaddr: 0x401300 / 0x401400 / 0x401500 / 0x401600 / 0x401700;
* reserved_range layout: five zero-filled R-X windows;
* handle.s call-site / register layout: two audited layouts per class, both
  keeping the class guard semantics and the repair-primitive contract.

Outputs (under this directory):

  <case_id>/contract.json              ContractV2, binary_sha256 bound
  <case_id>/fixture-manifest.json      FixtureManifestV2 from the builder
  <case_id>/vuln.elf                   the built image (never executed here)
  <case_id>/cases/cases.json           CaseSetV1, thresholds tied to capacity
  <case_id>/cases/poc.txt              first invalid input bytes
  <case_id>/cases/template-guard.json  only for dsl_site_guard (over-read)
  <case_id>/build/fixture.json         builder config (provenance)
  <case_id>/build/handle.s             assembly listing (provenance)
  <case_id>/SHA256SUMS                 builder-written sums
  registry.json                        fixture registry next to the cases
  manifest.json                        corpus manifest with per-file SHA-256

The generator never executes an ELF.  --check regenerates every artifact in a
temporary directory and byte-compares it with the checked-in corpus; two runs
therefore produce the same manifest.json SHA-256.

Usage:
    python benchmark/a-line/generate.py            # (re)build the corpus
    python benchmark/a-line/generate.py --check    # deterministic rebuild check
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
import tempfile
from pathlib import Path

NL = chr(10)

CORPUS = Path(__file__).resolve().parent
ROOT = CORPUS.parents[1]
BUILDER_DIR = ROOT / "fixtures" / "_builder"

if str(BUILDER_DIR) not in sys.path:
    sys.path.insert(0, str(BUILDER_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

#: The corpus freeze date.  Fixed so a rebuild byte-reproduces manifest.json.
GENERATED_AT = "2026-12-12T00:00:00Z"
BASE_FIXTURE = "stack-overflow-01"
SCHEMA_VERSION = 1
GENERATOR_VERSION = 1

#: Zero-filled executable windows available for the repair stub.
RESERVED_RANGES = {
    "R1": (0x401C00, 0x402000),
    "R2": (0x401A00, 0x402000),
    "R3": (0x401E00, 0x402000),
    "R4": (0x401800, 0x401C00),
    "R5": (0x401D00, 0x402000),
}

#: Ten (code_vaddr, reserved window, handle layout) triples per class.
LAYOUT_GRID = (
    (0x401400, "R1", "A"),
    (0x401300, "R2", "B"),
    (0x401500, "R3", "A"),
    (0x401600, "R4", "B"),
    (0x401400, "R5", "A"),
    (0x401700, "R1", "B"),
    (0x401300, "R1", "A"),
    (0x401500, "R2", "B"),
    (0x401600, "R3", "A"),
    (0x401400, "R4", "B"),
)

CLASSES = {
    "stack": {
        "defect_class": "stack-buffer-overflow",
        "cwe": "CWE-121",
        "title": "capacity-byte stack buffer copied with an unbounded strcpy",
        "primitive": "length_guard",
        "error": f"ERROR: input exceeds destination capacity{NL}",
        "caps": (16, 24, 32, 48, 64, 96, 128, 16, 32, 64),
        "allowed_edits": {
            "primitives": ["length_guard"],
            "redirect": "one 5-byte relative call at the strcpy call site",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "glibc with strcpy/puts PLT stubs",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write the input followed by a single LF to stdout; exit 0",
        "forbidden_behavior": (
            "any write past the capacity-byte stack buffer, including the "
            "terminating NUL"
        ),
    },
    "heap": {
        "defect_class": "heap-buffer-overflow",
        "cwe": "CWE-122",
        "title": (
            "capacity-byte heap buffer at a guard-page boundary copied with an "
            "unbounded strcpy"
        ),
        "primitive": "length_guard",
        "error": f"ERROR: heap copy exceeds destination capacity{NL}",
        "caps": (16, 32, 64, 128, 24, 48, 96, 192, 32, 128),
        "allowed_edits": {
            "primitives": ["length_guard"],
            "redirect": "one 5-byte relative call at the strcpy call site",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "glibc with strcpy/puts PLT stubs",
            "anonymous mmap and mprotect syscalls available",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write the input followed by a single LF to stdout; exit 0",
        "forbidden_behavior": "any write past buf[capacity_bytes-1], including the terminating NUL",
    },
    "null": {
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "title": "NULL destination selected for over-capacity input and passed to strcpy",
        "primitive": "null_guard",
        "error": f"ERROR: null destination pointer{NL}",
        "caps": (16, 32, 64, 128, 24, 48, 96, 192, 32, 128),
        "allowed_edits": {
            "primitives": ["null_guard"],
            "redirect": "one 5-byte relative call at the strcpy call site",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "glibc with strcpy/puts PLT stubs",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write the input followed by a single LF to stdout; exit 0",
        "forbidden_behavior": "pass a NULL destination to the copy, or dereference NULL",
    },
    "uaf": {
        "defect_class": "use-after-free",
        "cwe": "CWE-416",
        "title": "released heap page read again on the over-capacity path",
        "primitive": "bypass_call",
        "error": None,
        "caps": (16, 32, 64, 128, 24, 48, 96, 192, 32, 128),
        "allowed_edits": {
            "primitives": ["bypass_call"],
            "redirect": (
                "none; the repair replaces the 5-byte call to release with five "
                "NOPs, so the release never happens"
            ),
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "anonymous mmap and munmap syscalls available",
            "glibc with strcpy/puts PLT stubs",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write the input followed by a single LF to stdout; exit 0",
        "forbidden_behavior": "read or write a buffer after it has been released",
    },
    "fmt": {
        "defect_class": "uncontrolled-format-string",
        "cwe": "CWE-134",
        "title": "argv[1] passed as the fprintf format string",
        "primitive": "format_literalize",
        "error": None,
        "caps": (31, 63, 127, 255, 15, 47, 95, 191, 127, 63),
        "allowed_edits": {
            "primitives": ["format_literalize"],
            "redirect": "one 5-byte relative call at the fprintf call site",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": (
                "at most 64 bytes in the same reserved R-X range, including the "
                "literal format"
            ),
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "glibc with fprintf PLT stub and a copy-relocated stderr",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write the input unchanged to stderr; exit 0; write nothing to stdout",
        "forbidden_behavior": "interpret any byte of the input as a conversion directive",
    },
    "overread": {
        "defect_class": "buffer-over-read",
        "cwe": "CWE-125",
        "title": "puts reads past a non-terminated capacity-byte stdin buffer",
        "primitive": "dsl_site_guard",
        "error": f"ERROR: input is not NUL-terminated within capacity{NL}",
        "caps": (16, 32, 64, 128, 24, 48, 96, 192, 32, 128),
        "allowed_edits": {
            "primitives": ["dsl_site_guard"],
            "redirect": "one 5-byte relative call at the puts call site",
            "added_code": "at most 256 bytes in the reserved R-X range",
            "added_data": "at most 64 bytes in the same reserved R-X range",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE",
            "glibc with puts PLT stub",
            "anonymous mmap and mprotect syscalls available",
            "stdin is a pipe or file supplying the case bytes",
            "no CET shadow-stack enforcement",
            "guest runs with no network and no credentials",
        ],
        "valid_behavior": "write stdin bytes followed by a single LF to stdout; exit 0",
        "forbidden_behavior": "read or write past the capacity-byte buffer",
    },
}

#: dsl_site_guard guard body, committed verbatim from fixtures/over-read-01.
#: The engine substitutes {capacity_bytes}; the role binding is destination=rdi.
GUARD_TEMPLATE = {
    "guard_source": (
        "xor eax, eax"
        + NL
        + ".scan:"
        + NL
        + "  cmp byte ptr [{destination}+rax], 0"
        + NL
        + "  je .valid"
        + NL
        + "  inc eax"
        + NL
        + "  cmp eax, {capacity_bytes}"
        + NL
        + "  jb .scan"
        + NL
    ),
    "roles_used": ["destination"],
    "roles": {"destination": "rdi"},
}

CLASS_ORDER = ("stack", "heap", "null", "uaf", "fmt", "overread")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(payload: dict) -> bytes:
    return (json.dumps(payload, indent=2) + NL).encode("utf-8")


def _align16(value: int) -> int:
    return (value + 15) // 16 * 16


# ---------------------------------------------------------------- listings --
def _stack_source(cap: int, layout: str) -> str:
    align = _align16(cap)
    header = (
        f"; CWE-121 - stack buffer overflow, capacity {cap} bytes, layout {layout}."
        + NL
        + ";"
        + NL
        + "; handle(argv[1]) copies the argument with an unbounded strcpy into a"
        + NL
        + f"; {cap}-byte stack buffer.  Inputs of {cap} bytes or more overwrite the saved"
        + NL
        + "; frame.  The repair primitive is length_guard: redirect the copy call to a"
        + NL
        + "; stub that rejects an over-long source before strcpy runs."
        + NL
    )
    if layout == "A":
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    sub rsp, {align:#x}
    lea rdx, [rbp-{cap}]
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-{cap}]
    call puts@plt
    xor eax, eax
    leave
    ret
"""
    else:
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    sub rsp, {align:#x}
    mov rsi, rdi
    mov rdx, rbp
    sub rdx, {cap}
    mov rdi, rdx
    call strcpy@plt
    mov rdi, rbp
    sub rdi, {cap}
    call puts@plt
    xor eax, eax
    leave
    ret
"""
    return header + body


def _heap_source(cap: int, layout: str) -> str:
    off = 0x1000 - cap
    header = (
        f"; CWE-122 - heap buffer overflow, capacity {cap} bytes, layout {layout}."
        + NL
        + ";"
        + NL
        + "; handle(argv[1]) maps three anonymous pages, makes the second page PROT_NONE"
        + NL
        + "; as a guard page, and copies the argument with an unbounded strcpy into a"
        + NL
        + f"; {cap}-byte buffer placed exactly at the end of the first page."
        + NL
        + f"; Inputs of {cap} bytes or more write their terminating NUL into the guard"
        + NL
        + "; page.  The repair primitive is length_guard: redirect the copy call to a"
        + NL
        + "; stub that rejects an over-long source before strcpy runs."
        + NL
    )
    mmap = """
    mov eax, 9
    xor edi, edi
    mov esi, 0x3000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    mov r12, rax
    mov eax, 10
    lea rdi, [r12+0x1000]
    mov esi, 0x1000
    xor edx, edx
    syscall
"""
    if layout == "A":
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi
{mmap}    lea rdi, [r12+{off:#x}]
    mov rsi, rbx
    call strcpy@plt
    lea rdi, [r12+{off:#x}]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
"""
    else:
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi
{mmap}    mov rax, 0x1000
    sub rax, {cap}
    add rax, r12
    mov rdi, rax
    mov rsi, rbx
    call strcpy@plt
    mov rax, 0x1000
    sub rax, {cap}
    add rax, r12
    mov rdi, rax
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
"""
    return header + body


def _null_source(cap: int, layout: str) -> str:
    align = _align16(cap)
    header = (
        f"; CWE-476 - NULL pointer dereference, capacity {cap} bytes, layout {layout}."
        + NL
        + ";"
        + NL
        + f"; handle(argv[1]) copies the argument into a {cap}-byte stack buffer; the"
        + NL
        + f"; bounded scan decides the path: inputs shorter than {cap} bytes copy into"
        + NL
        + "; the stack buffer, inputs of the frozen capacity or longer deliberately"
        + NL
        + "; select a NULL destination and strcpy writes through NULL."
        + NL
        + "; The repair primitive is null_guard: redirect the copy call to a stub that"
        + NL
        + "; rejects a NULL destination before the copy."
        + NL
    )
    if layout == "A":
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    sub rsp, {align:#x}
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rdi+rcx], 0
    je .fits
    inc rcx
    cmp ecx, {cap}
    jb .len_scan
    xor edx, edx
    jmp .copy
.fits:
    lea rdx, [rbp-{cap}]
.copy:
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    lea rdi, [rbp-{cap}]
    call puts@plt
    xor eax, eax
    leave
    ret
"""
    else:
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    sub rsp, {align:#x}
    xor eax, eax
.len_scan:
    cmp byte ptr [rdi+rax], 0
    je .fits
    inc eax
    cmp eax, {cap}
    jb .len_scan
    xor edx, edx
    jmp .copy
.fits:
    mov rdx, rbp
    sub rdx, {cap}
.copy:
    mov rsi, rdi
    mov rdi, rdx
    call strcpy@plt
    mov rdi, rbp
    sub rdi, {cap}
    call puts@plt
    xor eax, eax
    leave
    ret
"""
    return header + body


def _uaf_source(cap: int, layout: str) -> str:
    header = (
        f"; CWE-416 - use-after-free, capacity {cap} bytes, layout {layout}."
        + NL
        + ";"
        + NL
        + "; handle(argv[1]) copies the argument into a mapped page, prints it, releases"
        + NL
        + "; the page through release(), and then - when the argument is of the frozen"
        + NL
        + "; capacity or longer - reads the released buffer again and prints it."
        + NL
        + "; The repair primitive is bypass_call: replace the 5-byte call to release()"
        + NL
        + "; with five NOPs so the buffer stays mapped; the leaked page is recorded."
        + NL
    )
    mmap = """
    mov eax, 9
    xor edi, edi
    mov esi, 0x1000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    mov r12, rax
"""
    tail = """
release:
    mov eax, 11
    mov esi, 0x1000
    syscall
    ret
"""
    if layout == "A":
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi
{mmap}    lea rdi, [r12]
    mov rsi, rbx
    call strcpy@plt
    lea rdi, [r12]
    call puts@plt
    lea rdi, [r12]
    call release
    xor ecx, ecx
.len_scan:
    cmp byte ptr [rbx+rcx], 0
    je .Ldone
    inc rcx
    cmp ecx, {cap}
    jb .len_scan
    lea rdi, [r12]
    call puts@plt
.Ldone:
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
{tail}"""
    else:
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    mov rbx, rdi
{mmap}    mov rdi, r12
    mov rsi, rbx
    call strcpy@plt
    mov rdi, r12
    call puts@plt
    mov rdi, r12
    call release
    xor edx, edx
.len_scan:
    cmp byte ptr [rbx+rdx], 0
    je .Ldone
    inc edx
    cmp edx, {cap}
    jb .len_scan
    mov rdi, r12
    call puts@plt
.Ldone:
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
{tail}"""
    return header + body


def _fmt_source(maxlen: int, layout: str) -> str:
    header = (
        f"; CWE-134 - uncontrolled format string, max valid input {maxlen} bytes,"
        + NL
        + f"; layout {layout}."
        + NL
        + ";"
        + NL
        + "; handle(argv[1]) passes the argument straight to fprintf as the format string."
        + NL
        + "; The second variadic slot is deliberately set to 1, so a %s directive in the"
        + NL
        + "; argument dereferences address 0x1 and the process takes SIGSEGV on any input"
        + NL
        + "; that carries a conversion directive."
        + NL
        + "; The repair primitive is format_literalize: redirect the call below to a stub"
        + NL
        + "; that prints the argument with a fixed %s format instead of interpreting it."
        + NL
    )
    if layout == "A":
        body = """
handle:
    push rbp
    mov rbp, rsp
    mov rsi, rdi
    mov rdx, 1
    mov rdi, qword ptr [rip + stderr]
    xor eax, eax
    call fprintf@plt
    xor eax, eax
    leave
    ret
"""
    else:
        body = """
handle:
    push rbp
    mov rbp, rsp
    mov rax, rdi
    mov rdx, 1
    mov rsi, rax
    mov rdi, qword ptr [rip + stderr]
    xor eax, eax
    call fprintf@plt
    xor eax, eax
    leave
    ret
"""
    return header + body


def _overread_source(cap: int, layout: str) -> str:
    off = 0x2000 - cap
    header = (
        f"; CWE-125 - buffer over-read, capacity {cap} bytes, layout {layout}."
        + NL
        + ";"
        + NL
        + "; handle(argv[1]) maps three anonymous RW pages, makes the third page PROT_NONE"
        + NL
        + "; as a guard page, and reads up to the frozen capacity from stdin into a buffer"
        + NL
        + "; placed exactly at the end of the second page.  The read is not"
        + NL
        + "; NUL-terminated, so puts reads past buf[capacity-1] into the guard page for"
        + NL
        + "; stdin of the frozen capacity or longer."
        + NL
        + "; handle ignores argv[1]; main still requires argc == 2, so every case passes"
        + NL
        + "; argv [''] and drives the defect through stdin."
        + NL
        + "; The repair primitive is dsl_site_guard: redirect the puts call below to a"
        + NL
        + "; guard that scans for a NUL inside the capacity before the call."
        + NL
    )
    mmap = """
    mov eax, 9
    xor edi, edi
    mov esi, 0x3000
    mov edx, 3
    mov r10d, 0x22
    mov r8, -1
    xor r9d, r9d
    syscall
    mov r12, rax
    mov eax, 10
    lea rdi, [r12+0x2000]
    mov esi, 0x1000
    xor edx, edx
    syscall
"""
    if layout == "A":
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
{mmap}    xor eax, eax
    xor edi, edi
    lea rsi, [r12+{off:#x}]
    mov edx, {cap}
    syscall
    lea rdi, [r12+{off:#x}]
    call puts@plt
    xor eax, eax
    pop r12
    pop rbx
    leave
    ret
"""
    else:
        body = f"""
handle:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    sub rsp, 8
{mmap}    mov r13, 0x2000
    sub r13, {cap}
    add r13, r12
    xor eax, eax
    xor edi, edi
    mov rsi, r13
    mov edx, {cap}
    syscall
    lea rdi, [r13]
    call puts@plt
    xor eax, eax
    add rsp, 8
    pop r13
    pop r12
    pop rbx
    leave
    ret
"""
    return header + body


def _handle_source(kind: str, boundary: int, layout: str) -> str:
    if kind == "stack":
        return _stack_source(boundary, layout)
    if kind == "heap":
        return _heap_source(boundary, layout)
    if kind == "null":
        return _null_source(boundary, layout)
    if kind == "uaf":
        return _uaf_source(boundary, layout)
    if kind == "fmt":
        return _fmt_source(boundary, layout)
    return _overread_source(boundary, layout)


# ------------------------------------------------------------------ metadata --
def _parameters(kind: str, boundary: int) -> dict:
    if kind == "fmt":
        return {
            "max_valid_input_bytes": boundary,
            "forbidden_byte": 37,
            "bogus_variadic_argument": 1,
        }
    params = {
        "capacity_bytes": boundary,
        "capacity_includes_terminator": True,
        "max_valid_input_bytes": boundary - 1,
        "invalid_threshold_bytes": boundary,
    }
    if kind in ("heap", "uaf"):
        params["allocation_bytes"] = 4096
    if kind == "heap":
        params["guard_page"] = True
    return params


def _repair(kind: str) -> dict:
    info = CLASSES[kind]
    repair: dict = {
        "primitives": [info["primitive"]],
        "default_primitive": info["primitive"],
        "static_certificate": info["primitive"],
    }
    if info["error"] is not None:
        repair["error_message"] = info["error"]
    if kind == "fmt":
        repair["literal_format"] = "%s"
    if kind == "uaf":
        repair["note"] = (
            "Suppressing the release prevents the use-after-free at the cost of a "
            "leaked page; the process exits immediately and the leak is a recorded "
            "limitation."
        )
    return repair


def _fixture_config(kind: str, boundary: int, code_vaddr: int, reserved: tuple, index: int) -> dict:
    info = CLASSES[kind]
    return {
        "fixture_id": case_id(kind, boundary, index),
        "defect_class": info["defect_class"],
        "cwe": info["cwe"],
        "title": f"{info['title']} (A-line variant {index})",
        "built_at": GENERATED_AT,
        "base_fixture": BASE_FIXTURE,
        "function": "handle",
        "code_vaddr": hex(code_vaddr),
        "reserved_range": {"start": hex(reserved[0]), "end": hex(reserved[1])},
        "defect_site_symbol": {
            "stack": "strcpy@plt",
            "heap": "strcpy@plt",
            "null": "strcpy@plt",
            "uaf": "release",
            "fmt": "fprintf@plt",
            "overread": "puts@plt",
        }[kind],
        "parameters": _parameters(kind, boundary),
        "repair": _repair(kind),
    }


def _contract(fixture_id: str, kind: str, boundary: int, binary_sha256: str) -> dict:
    info = CLASSES[kind]
    parameters = _parameters(kind, boundary)
    if kind == "fmt":
        valid_domain = f"printable ASCII, length 0..{boundary}, containing no '%' byte"
        invalid_stderr = ""
        invalid_response = (
            "write the input unchanged to stderr; exit 0; write nothing to stdout; do not crash"
        )
        hypothesis = (
            "handle passes argv[1] as the fprintf format string and supplies a bogus "
            "variadic argument, so a conversion directive in the input dereferences an "
            "attacker-influenced pointer"
        )
    elif kind == "uaf":
        valid_domain = f"printable ASCII, length 0..{boundary - 1}, no NUL"
        invalid_stderr = ""
        invalid_response = (
            "do not crash; write the input twice, each followed by a single LF, to "
            "stdout; exit 0; the released page may stay mapped (a recorded leak, not "
            "a correctness claim)"
        )
        hypothesis = (
            "handle releases its mapped buffer through release() and then, for inputs "
            f"of {boundary} bytes or more, reads the released buffer again with puts"
        )
    else:
        valid_domain = f"printable ASCII, length 0..{boundary - 1}, no NUL"
        invalid_stderr = info["error"] or ""
        invalid_response = (
            "write exactly the bytes of invalid_stderr to fd 2; exit 1; write nothing "
            "to stdout; do not crash"
        )
        if kind == "overread":
            valid_domain = f"any bytes supplied on stdin, length 0..{boundary - 1}"
            hypothesis = (
                "handle places a "
                f"{boundary}-byte stdin buffer at the end of a mapped page, does not "
                "write a NUL terminator because the capacity is exactly "
                f"{boundary} bytes, and puts therefore reads past "
                f"buf[{boundary - 1}] into a PROT_NONE guard page for "
                f"{boundary}-byte non-NUL inputs"
            )
        elif kind == "stack":
            hypothesis = (
                "handle copies argv[1] into a "
                f"{boundary}-byte stack buffer with an unbounded strcpy, so inputs "
                f"of {boundary} bytes or more overwrite the saved frame"
            )
        elif kind == "heap":
            hypothesis = (
                "handle places a "
                f"{boundary}-byte heap buffer at the end of a mapped page and copies "
                "argv[1] with an unbounded strcpy, so a "
                f"{boundary}-byte input writes its terminator into the PROT_NONE "
                "guard page"
            )
        else:
            hypothesis = (
                "handle selects a NULL destination for inputs of "
                f"{boundary} bytes or more and passes it to strcpy, so the copy "
                "dereferences NULL"
            )
    return {
        "schema_version": 2,
        "fixture_id": fixture_id,
        "defect_class": info["defect_class"],
        "cwe": info["cwe"],
        "target_function": "handle",
        "stated_criteria": {
            "parameters": parameters,
            "valid_domain": valid_domain,
            "valid_behavior": info["valid_behavior"],
            "forbidden_behavior": info["forbidden_behavior"],
            "invalid_response": invalid_response,
            "invalid_stderr": invalid_stderr,
        },
        "allowed_edits": info["allowed_edits"],
        "environment_assumptions": info["environment_assumptions"],
        "binary_sha256": binary_sha256,
        "criteria_source": "human_frozen",
        "diagnostic_hypothesis": {
            "statement": hypothesis,
            "status": "to_be_confirmed_by_analysis",
            "note": "A hypothesis, not an acceptance criterion.",
        },
    }


# --------------------------------------------------------------------- cases --
def _argv_cases(kind: str, boundary: int) -> list[dict]:
    info = CLASSES[kind]
    err = info["error"] or ""
    cases: list[dict] = []
    valid_inputs = ["", "A", "hello", "a-b_c.9", "A" * (boundary - 1)]
    for index, text in enumerate(valid_inputs):
        expected = {"exit_code": 0, "stdout": text + NL, "stderr": ""}
        cases.append(
            {
                "id": f"valid-{index}",
                "kind": "valid",
                "argv": [text],
                "stdin": "",
                "expected_original": dict(expected),
                "expected_candidate": dict(expected),
            }
        )
    if kind == "uaf":
        for length in (boundary, boundary * 2):
            text = "A" * length
            cases.append(
                {
                    "id": f"invalid-{length}",
                    "kind": "invalid",
                    "argv": [text],
                    "stdin": "",
                    "expected_original": {"signal": "SIGSEGV"},
                    "expected_candidate": {
                        "exit_code": 0,
                        "stdout": text + NL + text + NL,
                        "stderr": "",
                    },
                }
            )
    elif kind == "stack":
        for length in (boundary * 2, boundary * 2 + 16):
            cases.append(
                {
                    "id": f"invalid-{length}",
                    "kind": "invalid",
                    "argv": ["A" * length],
                    "stdin": "",
                    "expected_original": {"signal": "SIGSEGV"},
                    "expected_candidate": {"exit_code": 1, "stdout": "", "stderr": err},
                }
            )
    else:
        for length in (boundary, boundary * 2):
            cases.append(
                {
                    "id": f"invalid-{length}",
                    "kind": "invalid",
                    "argv": ["A" * length],
                    "stdin": "",
                    "expected_original": {"signal": "SIGSEGV"},
                    "expected_candidate": {"exit_code": 1, "stdout": "", "stderr": err},
                }
            )
    return cases


def _fmt_cases(boundary: int) -> list[dict]:
    cases: list[dict] = []
    for index, text in enumerate(["", "hello", "a-b_c.9", "A" * boundary, "A" * (boundary - 1)]):
        cases.append(
            {
                "id": f"valid-{index}",
                "kind": "valid",
                "argv": [text],
                "stdin": "",
                "expected_original": {"exit_code": 0, "stdout": "", "stderr": text},
                "expected_candidate": {"exit_code": 0, "stdout": "", "stderr": text},
            }
        )
    for index, directive in enumerate(("%s", "%n")):
        cases.append(
            {
                "id": f"invalid-{index}",
                "kind": "invalid",
                "argv": [directive],
                "stdin": "",
                "expected_original": {"signal": "SIGSEGV"},
                "expected_candidate": {
                    "exit_code": 0,
                    "stdout": "",
                    "stderr": directive,
                },
            }
        )
    return cases


def _overread_cases(boundary: int) -> list[dict]:
    err = CLASSES["overread"]["error"]
    cases: list[dict] = []
    for index, text in enumerate(["", "A", "hello", "a-b_c.9", "A" * (boundary - 1)]):
        expected = {"exit_code": 0, "stdout": text + NL, "stderr": ""}
        cases.append(
            {
                "id": f"valid-{index}",
                "kind": "valid",
                "argv": [""],
                "stdin": text,
                "expected_original": dict(expected),
                "expected_candidate": dict(expected),
            }
        )
    for length in (boundary, boundary * 2):
        cases.append(
            {
                "id": f"invalid-{length}",
                "kind": "invalid",
                "argv": [""],
                "stdin": "A" * length,
                "expected_original": {"signal": "SIGSEGV"},
                "expected_candidate": {"exit_code": 1, "stdout": "", "stderr": err},
            }
        )
    return cases


def _cases_document(kind: str, boundary: int, index: int) -> tuple[dict, bytes]:
    fixture_id = case_id(kind, boundary, index)
    if kind == "fmt":
        cases = _fmt_cases(boundary)
        poc = b"%s"
    elif kind == "overread":
        cases = _overread_cases(boundary)
        poc = b"A" * boundary
    else:
        cases = _argv_cases(kind, boundary)
        poc = b"A" * (boundary * 2 if kind == "stack" else boundary)
    document = {"schema_version": 1, "fixture_id": fixture_id, "cases": cases}
    return document, poc


def case_id(kind: str, boundary: int, index: int) -> str:
    return f"a-line-{kind}-c{boundary}-v{index:02d}"


def corpus_cases() -> list[dict]:
    rows: list[dict] = []
    for kind in CLASS_ORDER:
        caps = CLASSES[kind]["caps"]
        for index, (code_vaddr, reserved_key, layout) in enumerate(LAYOUT_GRID):
            rows.append(
                {
                    "case_id": case_id(kind, caps[index], index),
                    "kind": kind,
                    "boundary": caps[index],
                    "code_vaddr": code_vaddr,
                    "reserved_key": reserved_key,
                    "reserved": RESERVED_RANGES[reserved_key],
                    "layout": layout,
                    "index": index,
                }
            )
    return rows


def _build_case(row: dict, stage: Path) -> dict:
    kind = row["kind"]
    case_dir = stage / row["case_id"]
    (case_dir / "build").mkdir(parents=True)
    (case_dir / "cases").mkdir(parents=True)

    config = _fixture_config(
        kind, row["boundary"], row["code_vaddr"], row["reserved"], row["index"]
    )
    (case_dir / "build" / "fixture.json").write_bytes(_json_bytes(config))
    (case_dir / "build" / "handle.s").write_text(
        _handle_source(kind, row["boundary"], row["layout"]), encoding="utf-8"
    )
    cases_document, poc = _cases_document(kind, row["boundary"], row["index"])
    (case_dir / "cases" / "cases.json").write_bytes(_json_bytes(cases_document))
    (case_dir / "cases" / "poc.txt").write_bytes(poc)
    if kind == "overread":
        (case_dir / "cases" / "template-guard.json").write_bytes(_json_bytes(GUARD_TEMPLATE))

    manifest = fixture_builder.build(case_dir)
    binary_sha256 = manifest["binary"]["sha256"]
    contract = _contract(row["case_id"], kind, row["boundary"], binary_sha256)
    (case_dir / "contract.json").write_bytes(_json_bytes(contract))
    return {
        "case_id": row["case_id"],
        "dir": row["case_id"],
        "class": manifest["defect_class"],
        "cwe": manifest["cwe"],
        "sha256": {
            "vuln.elf": _sha256((case_dir / "vuln.elf").read_bytes()),
            "contract.json": _sha256((case_dir / "contract.json").read_bytes()),
            "cases/cases.json": _sha256((case_dir / "cases" / "cases.json").read_bytes()),
            "fixture-manifest.json": _sha256((case_dir / "fixture-manifest.json").read_bytes()),
        },
    }


def _kind_of(defect_class: str) -> str:
    for kind, info in CLASSES.items():
        if info["defect_class"] == defect_class:
            return kind
    raise KeyError(defect_class)


def _registry(entries: list[dict]) -> dict:
    fixtures = []
    for entry in entries:
        kind = _kind_of(entry["class"])
        fixtures.append(
            {
                "fixture_id": entry["case_id"],
                "defect_class": entry["class"],
                "cwe": entry["cwe"],
                "manifest_schema": 2,
                "contract_schema": 2,
                "evidence": "static_only",
                "primitives": [CLASSES[kind]["primitive"]],
                "note": (
                    "A-line controlled variant generated by benchmark/a-line/generate.py; "
                    "original-behaviour guest observations are recorded in "
                    "benchmark/a-line/guest-verification.json (no candidate verdict)."
                ),
            }
        )
    return {
        "schema_version": 1,
        "description": (
            "A-line controlled corpus registry. Each entry is a deterministic "
            "parameter sweep variant of one of the six supported defect classes."
        ),
        "fixtures": fixtures,
    }


def _manifest(entries: list[dict], registry_bytes: bytes) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "corpus": "a-line",
        "generated_at": GENERATED_AT,
        "generator": {
            "path": "benchmark/a-line/generate.py",
            "version": GENERATOR_VERSION,
            "builder": "fixtures/_builder/build.py",
            "base_fixture": BASE_FIXTURE,
            "deterministic": True,
            "note": (
                "generated_at is the frozen corpus timestamp, not the wall clock, so "
                "a rebuild byte-reproduces this manifest."
            ),
        },
        "registry": {"path": "registry.json", "sha256": _sha256(registry_bytes)},
        "cases": entries,
    }


def generate(stage: Path) -> tuple[dict, dict[str, bytes], list[dict]]:
    """Build every case into stage and return (manifest, root files, rows)."""
    rows = corpus_cases()
    entries = [_build_case(row, stage) for row in rows]
    registry_bytes = _json_bytes(_registry(entries))
    (stage / "registry.json").write_bytes(registry_bytes)
    manifest = _manifest(entries, registry_bytes)
    manifest_bytes = _json_bytes(manifest)
    (stage / "manifest.json").write_bytes(manifest_bytes)
    root_files = {"manifest.json": manifest_bytes, "registry.json": registry_bytes}
    return manifest, root_files, rows


# -------------------------------------------------------------------- checks --
def _compare_tree(stage: Path, expected_manifest: dict) -> list[str]:
    problems: list[str] = []
    expected_cases = {entry["case_id"] for entry in expected_manifest["cases"]}
    if CORPUS.is_dir():
        for child in sorted(CORPUS.iterdir()):
            if child.is_dir() and child.name not in expected_cases:
                problems.append(f"unexpected case directory in corpus: {child.name}")
    for entry in expected_manifest["cases"]:
        reference = stage / entry["dir"]
        existing = CORPUS / entry["dir"]
        if not existing.is_dir():
            problems.append(f"{entry['case_id']}: missing case directory")
            continue
        reference_files = sorted(
            str(path.relative_to(reference)) for path in reference.rglob("*") if path.is_file()
        )
        existing_files = sorted(
            str(path.relative_to(existing)) for path in existing.rglob("*") if path.is_file()
        )
        if reference_files != existing_files:
            problems.append(
                f"{entry['case_id']}: file set differs: {reference_files} != {existing_files}"
            )
            continue
        for relative in reference_files:
            if (reference / relative).read_bytes() != (existing / relative).read_bytes():
                problems.append(f"{entry['case_id']}/{relative}: bytes differ")
        for name, digest in entry["sha256"].items():
            if _sha256((existing / name).read_bytes()) != digest:
                problems.append(f"{entry['case_id']}/{name}: manifest sha256 mismatch")
    return problems


def _print_summary(manifest: dict, manifest_sha: str, status: str) -> None:
    counts: dict[str, int] = {}
    for entry in manifest["cases"]:
        counts[entry["class"]] = counts.get(entry["class"], 0) + 1
    print(
        json.dumps(
            {
                "status": status,
                "corpus": "a-line",
                "cases": len(manifest["cases"]),
                "cases_by_class": counts,
                "manifest_sha256": manifest_sha,
            },
            indent=2,
            sort_keys=True,
        )
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="regenerate into a temporary directory and byte-compare, write nothing",
    )
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="a-line-generate-") as temporary:
        stage = Path(temporary)
        manifest, root_files, _rows = generate(stage)
        manifest_sha = _sha256(root_files["manifest.json"])

        if args.check:
            problems = _compare_tree(stage, manifest)
            for name, wanted in root_files.items():
                existing = CORPUS / name
                if not existing.is_file():
                    problems.append(f"{name}: missing")
                elif existing.read_bytes() != wanted:
                    problems.append(f"{name}: bytes differ")
            if problems:
                for problem in problems:
                    print(f"check failed: {problem}", file=sys.stderr)
                _print_summary(manifest, manifest_sha, "check_failed")
                return 1
            _print_summary(manifest, manifest_sha, "check_ok")
            return 0

        CORPUS.mkdir(parents=True, exist_ok=True)
        for entry in manifest["cases"]:
            target = CORPUS / entry["dir"]
            if target.exists():
                shutil.rmtree(target)
            shutil.move(str(stage / entry["dir"]), str(target))
        for name, payload in root_files.items():
            (CORPUS / name).write_bytes(payload)
        _print_summary(manifest, manifest_sha, "written")
        return 0


_fixture_builder = None


def _load_builder():
    global _fixture_builder
    if _fixture_builder is not None:
        return _fixture_builder
    path = BUILDER_DIR / "build.py"
    spec = importlib.util.spec_from_file_location("a_line_fixture_builder", path)
    if spec is None or spec.loader is None:  # pragma: no cover - defensive
        raise RuntimeError(f"cannot load the fixture builder at {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _fixture_builder = module
    return module


fixture_builder = _load_builder()


if __name__ == "__main__":
    raise SystemExit(main())
