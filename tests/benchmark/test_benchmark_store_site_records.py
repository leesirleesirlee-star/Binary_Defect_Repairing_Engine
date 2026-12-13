"""The benchmark store-kind site records must name the store, not the index load.

Issue #211: four CWE-121/122 manifests recorded the address/bytes of the
``mov <disp>(%rbp),%eax`` index load while declaring ``kind: "store"``.  These
tests re-read the frozen ELF and require every store-kind record to point at a
memory store whose bytes are the file bytes at the recorded address — a rebuild
that reintroduces the load-as-store bug fails here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "benchmark" / "b-line" / "cases"


def _store_cases() -> list[Path]:
    cases = []
    if not CASES.is_dir():
        return cases
    for manifest_path in sorted(CASES.glob("*/fixture-manifest.json")):
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if manifest.get("defect_site", {}).get("kind") == "store":
            cases.append(manifest_path.parent)
    return cases


STORE_CASES = _store_cases()


def _file_offset(elf_path: Path, vaddr: int) -> int | None:
    from elftools.elf.elffile import ELFFile

    with elf_path.open("rb") as handle:
        elf = ELFFile(handle)
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = segment["p_vaddr"]
            if start <= vaddr < start + segment["p_filesz"]:
                return segment["p_offset"] + (vaddr - start)
    return None


@pytest.mark.skipif(not STORE_CASES, reason="benchmark corpus not present")
@pytest.mark.parametrize("case_dir", STORE_CASES, ids=[case.name for case in STORE_CASES])
def test_store_site_bytes_match_the_frozen_elf(case_dir: Path) -> None:
    manifest = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    site = manifest["defect_site"]
    assert site["kind"] == "store"
    elf_path = case_dir / "vuln.elf"
    if not elf_path.is_file():
        pytest.skip("vuln.elf not present")
    expected = bytes.fromhex(site["bytes"])
    offset = _file_offset(elf_path, int(site["address"], 16))
    assert offset is not None, f"{case_dir.name}: {site['address']} is not in a file-backed segment"
    image = elf_path.read_bytes()
    assert image[offset : offset + len(expected)] == expected, (
        f"{case_dir.name}: recorded bytes {site['bytes']} do not match "
        f"the file at {site['address']}"
    )


@pytest.mark.skipif(not STORE_CASES, reason="benchmark corpus not present")
@pytest.mark.parametrize("case_dir", STORE_CASES, ids=[case.name for case in STORE_CASES])
def test_store_site_instruction_is_a_store(case_dir: Path) -> None:
    capstone = pytest.importorskip("capstone")
    manifest = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    site = manifest["defect_site"]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoded = list(md.disasm(bytes.fromhex(site["bytes"]), int(site["address"], 16)))
    assert decoded, f"{case_dir.name}: site bytes do not decode"
    instruction = decoded[0]
    assert instruction.mnemonic.startswith("mov"), (
        f"{case_dir.name}: site is {instruction.mnemonic} {instruction.op_str}, not a mov store"
    )
    assert "[" in instruction.op_str, (
        f"{case_dir.name}: site {instruction.mnemonic} {instruction.op_str} "
        "has no memory destination"
    )
    assert instruction.op_str.rstrip().endswith((", 1", ", 0x1")), (
        f"{case_dir.name}: site does not store the immediate 1: "
        f"{instruction.mnemonic} {instruction.op_str}"
    )
