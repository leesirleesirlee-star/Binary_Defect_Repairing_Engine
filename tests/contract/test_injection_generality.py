"""Generality guard for the cave-free injection path (ADR-0011 clause 7).

The exception exists so that *any* ELF64 x86-64 candidate without a usable RX
cave can get a documented injection — not so that a particular fixture can be
patched. Audit finding G3 (#186) was exactly this failure mode in older code, so
this test keeps the injection path free of fixture identifiers, fixture-specific
addresses and class-name branches.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = (
    ROOT / "pipeline" / "repair" / "segment_inject.py",
    ROOT / "pipeline" / "repair" / "apply_plan.py",
)

#: Fixture ids and fixture-specific virtual addresses that must never appear in
#: the injection path. Any of these would make the mechanism fixture-shaped.
FORBIDDEN = re.compile(
    r"stack-overflow-01|heap-overflow-01|null-deref-01|use-after-free-01|"
    r"format-string-01|double-free-01|over-read-01|juliet-cwe|"
    r"0x401000|0x401090|0x402000|0x403000|0x404000"
)


def test_injection_path_has_no_fixture_constants() -> None:
    for path in PATHS:
        assert path.is_file(), path
        text = path.read_text(encoding="utf-8")
        hits = sorted({match.group(0) for match in FORBIDDEN.finditer(text)})
        assert not hits, f"{path.name} carries fixture-specific constants: {hits}"


def test_injection_is_driven_by_program_headers() -> None:
    text = (ROOT / "pipeline" / "repair" / "segment_inject.py").read_text(encoding="utf-8")
    # The placement must come from the parsed segment table, not from a table of
    # known layouts: both strategies are named explicitly and both read segments.
    assert "PT_NOTE" in text and "PT_LOAD" in text
    assert "elf.segments" in text
    assert "align_up" in text
