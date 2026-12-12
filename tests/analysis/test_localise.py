"""Tests for crash-to-call-site localisation (issue #100)."""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.localise import Crash, code_ranges, localise_crash

ROOT = Path(__file__).resolve().parents[2]

# Observed on the Linux guest (gdb, Ubuntu 24.04) for the failing cases; the
# crash PC is in libc and the first binary frame is the defect call site.
NULL_DEREF = Crash("SIGSEGV", 0x7FFFF7D8B90F, (0x40141D, 0x7FFFFFFFEA20))
HEAP_OVERFLOW = Crash("SIGSEGV", 0x7FFFF7D8BA49, (0x401456, 0x2))
USE_AFTER_FREE = Crash("SIGSEGV", 0x7FFFF7D8BADD, (0x7FFFF7C87CDD, 0x40145F, 0x2))
FORMAT_STRING = Crash("SIGSEGV", 0x7FFFF7D8BADD, (0x7FFFF7C87CDD, 0x7FFFF7C6ADA8, 0x7FFFF7C6B73B))


def _elf(name: str) -> bytes:
    return (ROOT / "fixtures" / name / "vuln.elf").read_bytes()


def test_code_ranges_cover_the_binary() -> None:
    ranges = code_ranges(_elf("null-deref-01"))
    assert ranges, "expected at least one executable segment"
    for start, end in ranges:
        assert start <= 0x40141D < end


def test_localise_null_deref() -> None:
    result = localise_crash(_elf("null-deref-01"), NULL_DEREF)
    assert result["signal"] == "SIGSEGV"
    assert result["call_site"] == 0x40141D


def test_localise_heap_overflow() -> None:
    result = localise_crash(_elf("heap-overflow-01"), HEAP_OVERFLOW)
    assert result["call_site"] == 0x401456


def test_localise_use_after_free_skips_libc_frames() -> None:
    result = localise_crash(_elf("use-after-free-01"), USE_AFTER_FREE)
    assert result["call_site"] == 0x40145F


def test_localise_all_libc_frames_returns_none() -> None:
    # A shallow backtrace with no binary frame maps to no site.
    result = localise_crash(_elf("format-string-01"), FORMAT_STRING)
    assert result["call_site"] is None


def test_localise_is_deterministic() -> None:
    elf = _elf("null-deref-01")
    assert localise_crash(elf, NULL_DEREF) == localise_crash(elf, NULL_DEREF)
