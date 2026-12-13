"""Tests for the sanitizer parser/router and the guest valgrind runner."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from guest.sanitizer_runner import build_valgrind_command, run_valgrind
from pipeline.verify.sanitizer import classify_report, route_report

ASAN_HEAP = """==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
WRITE of size 33 at 0x602000000010 thread T0
SUMMARY: AddressSanitizer: heap-buffer-overflow
"""

ASAN_STACK = "==13==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd\n"

ASAN_UAF = "==14==ERROR: AddressSanitizer: heap-use-after-free on address 0x602000000020\n"

ASAN_DOUBLE_FREE = "==15==ERROR: AddressSanitizer: double-free on address 0x602000000030\n"

ASAN_NULL = "AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x00401000)\n"

VALGRIND_READ = """==21== Invalid read of size 1
==21==    at 0x40145E: handle (vuln.c:9)
==21==  Address 0x4 is not stack'd, malloc'd or (recently) free'd
"""

VALGRIND_WRITE = """==22== Invalid write of size 33
==22==    at 0x40145E: handle (vuln.c:9)
==22==  Address 0x4 is 0 bytes after a block of size 32 alloc'd
"""

VALGRIND_UAF = """==23== Invalid read of size 8
==23==    at 0x40146E: handle (vuln.c:9)
==23==  Address 0x4 is 0 bytes inside a block of size 32 free'd
==23==    at 0x401448: release
"""

VALGRIND_UNINIT = "==24== Use of uninitialised value of size 8\n"

UBSAN_OVERFLOW = (
    "runtime error: signed integer overflow: 1073741824 * 4 cannot be represented in type 'int'\n"
)

UBSAN_DIVZERO = "runtime error: division by zero\n"


@pytest.mark.parametrize(
    ("report", "error_kind", "status"),
    [
        (ASAN_HEAP, "heap-buffer-overflow", "routed"),
        (ASAN_STACK, "stack-buffer-overflow", "routed"),
        (ASAN_UAF, "heap-use-after-free", "routed"),
        (ASAN_DOUBLE_FREE, "double-free", "routed"),
        (ASAN_NULL, "null-pointer-dereference", "routed"),
        (VALGRIND_READ, "buffer-over-read", "routed"),
        (VALGRIND_WRITE, "heap-buffer-overflow", "routed"),
        (VALGRIND_UAF, "buffer-over-read", "routed"),
        (VALGRIND_UNINIT, "uninitialized-value", "unsupported"),
        (UBSAN_OVERFLOW, "integer-overflow", "unsupported"),
        (UBSAN_DIVZERO, "division-by-zero", "unsupported"),
    ],
)
def test_classify_reports(report: str, error_kind: str, status: str) -> None:
    finding = classify_report(report)
    assert finding["error_kind"] == error_kind
    assert finding["status"] == status
    assert finding["report_sha256"]


def test_route_reports_gives_a_mechanism_for_supported_classes() -> None:
    finding = route_report(ASAN_HEAP)
    assert finding["status"] == "routed"
    assert finding["defect_class"] == "heap-buffer-overflow"
    assert finding["cwe"] == "CWE-122"
    assert finding["primitive"] == "guard"
    assert finding["mechanism"] == "guard"
    # #162: the error kind is kept as AI context, never derived away.
    assert finding["error_kind"] == "heap-buffer-overflow"


@pytest.mark.parametrize(
    ("report", "mechanism"),
    [
        (ASAN_HEAP, "guard"),
        (ASAN_STACK, "guard"),
        (ASAN_UAF, "skip"),
        (ASAN_DOUBLE_FREE, "skip"),
        (ASAN_NULL, "guard"),
        (VALGRIND_READ, "guard"),
        (VALGRIND_WRITE, "guard"),
        (UBSAN_OVERFLOW, "guard"),
        (UBSAN_DIVZERO, "guard"),
        ("AddressSanitizer: global-buffer-overflow on address 0x1", None),
        ("some random crash log without sanitizer syntax", None),
    ],
)
def test_classification_carries_the_three_mechanism_vocabulary(report, mechanism) -> None:
    finding = classify_report(report)
    assert finding["mechanism"] == mechanism
    assert mechanism is None or mechanism in {"guard", "skip", "replace"}


def test_guard_family_collapses_to_one_primitive() -> None:
    findings = [
        classify_report(report)
        for report in (ASAN_HEAP, ASAN_STACK, ASAN_NULL, UBSAN_OVERFLOW, UBSAN_DIVZERO)
    ]
    assert {finding["primitive"] for finding in findings} == {"guard"}


def test_format_string_is_the_replace_mechanism() -> None:
    finding = classify_report("AddressSanitizer: format-string on address 0x1")
    # ASan does not match a format string here; the UBSan pattern does.
    finding = classify_report("runtime error: format string is not a string literal")
    assert finding["error_kind"] == "uncontrolled-format-string"
    assert finding["mechanism"] == "replace"


def test_double_free_is_conditional_not_silently_supported() -> None:
    finding = route_report(ASAN_DOUBLE_FREE)
    assert finding["coverage_status"] == "conditional"


def test_unknown_report_is_unsupported() -> None:
    finding = route_report("some random crash log without sanitizer syntax")
    assert finding["status"] == "unsupported"
    assert finding["defect_class"] is None


def test_empty_report_raises() -> None:
    with pytest.raises(ValueError):
        classify_report("   ")


def test_valgrind_command_shape() -> None:
    command = build_valgrind_command("./vuln.elf", ["AAAA"], "/tmp/out.log")
    assert command[0] == "valgrind"
    assert "--log-file=/tmp/out.log" in command
    assert command[-2:] == ["./vuln.elf", "AAAA"]


def test_run_valgrind_parses_the_log(monkeypatch) -> None:
    captured: dict = {}

    def fake_runner(command, **kwargs):
        captured["command"] = command
        log_path = next(part for part in command if part.startswith("--log-file="))[
            len("--log-file=") :
        ]
        Path(log_path).write_text(ASAN_HEAP, encoding="utf-8")
        return subprocess.CompletedProcess(command, 99)

    result = run_valgrind("./vuln.elf", ["AAAA"], runner=fake_runner)
    assert result["tool"] == "valgrind"
    assert result["finding"]["error_kind"] == "heap-buffer-overflow"
    assert result["finding"]["status"] == "routed"
    assert captured["command"][0] == "valgrind"
