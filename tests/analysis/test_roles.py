"""Tests for role derivation from the defect call site (issue #101)."""

from __future__ import annotations

from pathlib import Path

from pipeline.analyze.roles import derive_roles

ROOT = Path(__file__).resolve().parents[2]


def _elf(name: str) -> bytes:
    return (ROOT / "fixtures" / name / "vuln.elf").read_bytes()


def test_strcpy_site_derives_destination_and_source() -> None:
    # null-deref-01: call strcpy@plt @0x401418, return 0x40141d.
    assert derive_roles(_elf("null-deref-01"), 0x40141D) == {
        "destination": "rdi",
        "source": "rsi",
    }


def test_heap_overflow_site_derives_strcpy_roles() -> None:
    # heap-overflow-01: call strcpy@plt @0x401451, return 0x401456.
    assert derive_roles(_elf("heap-overflow-01"), 0x401456) == {
        "destination": "rdi",
        "source": "rsi",
    }


def test_use_after_free_site_derives_puts_source() -> None:
    # use-after-free-01: call puts@plt @0x40145a (on a freed pointer), return 0x40145f.
    assert derive_roles(_elf("use-after-free-01"), 0x40145F) == {"source": "rdi"}


def test_format_string_site_derives_fprintf_roles() -> None:
    # format-string-01: call fprintf@plt @0x401417, return 0x40141c.
    assert derive_roles(_elf("format-string-01"), 0x40141C) == {
        "stream": "rdi",
        "format": "rsi",
    }


def test_unknown_site_returns_none() -> None:
    assert derive_roles(_elf("null-deref-01"), 0x4011FB) is None
