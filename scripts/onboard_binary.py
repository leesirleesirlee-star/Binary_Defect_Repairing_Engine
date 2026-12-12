#!/usr/bin/env python3
"""Onboarding adapter for an arbitrary x86-64 ELF (analysis-only, no execution).

This is the bridge for the 1900+ third-party binary story: inspect an unknown
ELF, find PLT-ish call sites, locate RX cave candidates, and (optionally)
localise a captured crash. It produces a draft report only; contract/corpus
generation and patching remain the frozen engine's job.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from elftools.elf.elffile import ELFFile  # noqa: E402

EM_X86_64 = 62
ET_EXEC = 2
ET_DYN = 3
PF_X = 1
CAVE_MIN_BYTES = 64
MAX_CALLS = 200


class OnboardError(Exception):
    """Raised when the ELF cannot be analysed."""


def _sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _caves(data: bytes, elf: ELFFile) -> list[dict]:
    result = []
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not (segment["p_flags"] & PF_X):
            continue
        vaddr = int(segment["p_vaddr"])
        chunk = segment.data()
        start = None
        for offset, byte in enumerate(chunk + b"\xff"):
            if byte == 0:
                if start is None:
                    start = offset
            else:
                if start is not None and offset - start >= CAVE_MIN_BYTES:
                    result.append(
                        {
                            "start_vaddr": hex(vaddr + start),
                            "size_bytes": offset - start,
                            "segment_vaddr": hex(vaddr),
                        }
                    )
                start = None
    result.sort(key=lambda item: int(item["size_bytes"]), reverse=True)
    return result


def _symbols(elf: ELFFile) -> dict[int, str]:
    table: dict[int, str] = {}
    for name in (".symtab", ".dynsym"):
        section = elf.get_section_by_name(name)
        if section is None:
            continue
        for symbol in section.iter_symbols():
            address = int(symbol["st_value"])
            if address:
                table.setdefault(address, symbol.name)
    return table


def _calls(elf: ELFFile, symbols: dict[int, str]) -> list[dict]:
    exec_ranges = []
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_LOAD" and (segment["p_flags"] & PF_X):
            start = int(segment["p_vaddr"])
            exec_ranges.append((start, start + int(segment["p_memsz"])))
    calls: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not (segment["p_flags"] & PF_X):
            continue
        base = int(segment["p_vaddr"])
        chunk = segment.data()
        for offset in range(len(chunk) - 4):
            if chunk[offset] != 0xE8:
                continue
            rel = int.from_bytes(chunk[offset + 1 : offset + 5], "little", signed=True)
            site = base + offset
            target = site + 5 + rel
            if not any(start <= target < end for start, end in exec_ranges):
                continue
            if (site, target) in seen:
                continue
            seen.add((site, target))
            calls.append(
                {
                    "site": hex(site),
                    "target": hex(target),
                    "target_symbol": symbols.get(target),
                }
            )
            if len(calls) >= MAX_CALLS:
                return calls
    return calls


def inspect_elf(data: bytes, crash: dict | None = None) -> dict:
    if not data.startswith(b"\x7fELF"):
        raise OnboardError("not an ELF file")
    try:
        elf = ELFFile(io.BytesIO(data))
    except Exception as exc:  # pyelftools raises several parser errors
        raise OnboardError(f"ELF parse failed: {exc}") from exc
    if elf.elfclass != 64 or elf["e_machine"] != "EM_X86_64":
        raise OnboardError("only ELF64 x86-64 is supported")
    e_type = elf["e_type"]
    if e_type == "ET_DYN":
        raise OnboardError("PIE/ET_DYN is not supported by the current cave/patch engine")
    if e_type != "ET_EXEC":
        raise OnboardError(f"unsupported ELF type {e_type!r}")
    symbols = _symbols(elf)
    caves = _caves(data, elf)
    calls = _calls(elf, symbols)
    localisation = None
    if crash is not None:
        from pipeline.analyze.localise import LocaliseError, localise_crash

        try:
            localisation = localise_crash(data, crash)
        except LocaliseError as exc:
            localisation = {"localized": False, "reason": str(exc)}
    reasons = []
    if not caves:
        reasons.append("no RX cave candidate >= 64 bytes")
    if not calls:
        reasons.append("no direct CALL target inside an executable segment")
    status = "ready" if not reasons else "needs_cave" if not caves else "partial"
    draft_site = None
    if isinstance(localisation, dict) and localisation.get("localized"):
        draft_site = localisation.get("primary_call_site")
    return {
        "schema_version": 1,
        "artifact_sha256": _sha256(data),
        "elf": {
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
            "entry": hex(int(elf["e_entry"])),
        },
        "status": status,
        "reasons": reasons,
        "cave_candidates": caves[:8],
        "calls": calls[:40],
        "localisation": localisation,
        "draft": {
            "defect_site": draft_site,
            "reserved_range": caves[0]["start_vaddr"] if caves else None,
            "note": "analysis-only draft; a human-reviewed contract/corpus is still required",
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", required=True)
    parser.add_argument("--crash", default=None, help="optional CrashContextV1 JSON")
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    try:
        data = Path(args.elf).read_bytes()
        crash = json.loads(Path(args.crash).read_text(encoding="utf-8")) if args.crash else None
        result = inspect_elf(data, crash)
    except (OSError, json.JSONDecodeError, OnboardError) as exc:
        print(json.dumps({"status": "unsupported", "reason": str(exc)}))
        return 2
    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
    print(json.dumps(result, indent=2, sort_keys=True)[:4000])
    return 0 if result["status"] == "ready" else 2


if __name__ == "__main__":
    raise SystemExit(main())
