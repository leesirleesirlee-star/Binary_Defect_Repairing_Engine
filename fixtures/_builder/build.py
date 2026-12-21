"""Build one multi-class fixture from a checked-in assembly listing.

Why this exists
---------------
The analysis host has no C toolchain, so the four multi-class fixtures cannot be
produced by ``gcc`` here.  Instead each fixture reuses the frozen, gcc-built
``stack-overflow-01`` ELF as its skeleton (glibc startup, PLT, dynamic linking,
section and symbol tables) and replaces the ``handle`` body with a small,
reviewable assembly listing:

1. assemble ``build/handle.s`` at the configured virtual address;
2. retarget ``main``'s ``call handle`` to the new body and NOP-fill the old one;
3. rewrite the ``handle`` symbol value and size;
4. zero-fill an untouched R-X range reserved for the repair stub;
5. write ``vuln.elf``, ``fixture-manifest.json`` and ``SHA256SUMS``.

The builder is deterministic.  It never executes the image, and analysis/AI code
never reads ``fixtures/**/build/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_REPO = _HERE.parents[1]
for _path in (str(_HERE), str(_REPO)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from elf_image import BuildError, ElfImage  # noqa: E402

from pipeline.repair.asm64 import assemble  # noqa: E402

_ELF_FLAGS = {0x1: "X", 0x2: "W", 0x4: "R"}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _flags(value: int) -> str:
    return "".join(_ELF_FLAGS[bit] for bit in (0x4, 0x2, 0x1) if value & bit)


def _load_config(fixture_dir: Path) -> dict:
    path = fixture_dir / "build" / "fixture.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BuildError(f"missing build config: {path}") from exc


def _defect_site(blob: bytes, code_vaddr: int, target: int, name: str) -> dict:
    """Locate the first direct call in ``blob`` that targets ``target``."""
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for insn in md.disasm(blob, code_vaddr):
        if insn.mnemonic != "call" or not insn.op_str.startswith("0x"):
            continue
        if int(insn.op_str, 16) == target:
            return {
                "kind": "call",
                "address": hex(insn.address),
                "bytes": insn.bytes.hex(),
                "target": name,
                "target_vaddr": hex(target),
            }
    raise BuildError(f"no call to the configured defect-site symbol {name!r}")


def _build_once(fixture_dir: Path) -> tuple[bytes, dict, dict]:
    config = _load_config(fixture_dir)
    fixture_id = config["fixture_id"]
    function = config.get("function", "handle")
    code_vaddr = int(config["code_vaddr"], 0)
    reserved = config["reserved_range"]
    reserved_start = int(reserved["start"], 0)
    reserved_end = int(reserved["end"], 0)

    source_path = fixture_dir / "build" / "handle.s"
    source = source_path.read_text(encoding="utf-8")

    base_path = _REPO / "fixtures" / config["base_fixture"] / "vuln.elf"
    base = ElfImage.from_path(base_path)
    if function not in base.symbols:
        raise BuildError(f"base ELF has no {function!r} symbol")

    externals = base.plt_externals()
    site_name = config["defect_site_symbol"]
    assembled = assemble(source, base_vaddr=code_vaddr, externals=externals)
    symbols = {**externals, **assembled.labels}
    if site_name not in symbols:
        raise BuildError(
            f"defect-site symbol {site_name!r} is neither a PLT/global symbol of "
            f"the base ELF ({sorted(externals)}) nor a label in the listing "
            f"({sorted(assembled.labels)})"
        )
    if not assembled.blob:
        raise BuildError("assembly listing produced no bytes")
    if code_vaddr + assembled.size > reserved_start:
        raise BuildError(
            f"function ({assembled.size} bytes at {code_vaddr:#x}) overlaps the "
            f"reserved range starting at {reserved_start:#x}"
        )
    if not base.segment_for(code_vaddr, assembled.size).executable:
        raise BuildError("configured code address is not in an executable segment")

    old_entry, old_size = base.symbol(function)
    if old_entry == code_vaddr:
        raise BuildError("configured code address equals the original function")

    image = ElfImage(base.to_bytes())
    sites = image.call_sites_to(old_entry)
    if len(sites) != 1:
        raise BuildError(
            f"expected exactly one call to {function!r} at {old_entry:#x}, got {sites}"
        )
    image.patch_call_target(sites[0], code_vaddr)
    image.write(old_entry, b"\x90" * old_size)
    image.write(code_vaddr, assembled.blob)
    image.write(reserved_start, b"\x00" * (reserved_end - reserved_start))
    image.set_symbol(function, code_vaddr, assembled.size)

    # Self-check the edited image before anything is written.
    check = ElfImage(image.to_bytes())
    if check.symbol(function) != (code_vaddr, assembled.size):
        raise BuildError("symbol rewrite did not stick")
    if check.read(code_vaddr, assembled.size) != assembled.blob:
        raise BuildError("code bytes do not read back")
    if check.read(reserved_start, reserved_end - reserved_start) != b"\x00" * (
        reserved_end - reserved_start
    ):
        raise BuildError("reserved range is not zero-filled")
    if check.call_sites_to(code_vaddr) != [sites[0]]:
        raise BuildError("retargeted call site does not resolve to the new body")

    site = _defect_site(
        assembled.blob,
        code_vaddr,
        symbols[site_name],
        site_name,
    )

    cases_path = fixture_dir / "cases" / "cases.json"
    poc_path = fixture_dir / "cases" / "poc.txt"
    for required in (cases_path, poc_path):
        if not required.is_file():
            raise BuildError(f"missing corpus file: {required}")
    cases_bytes = cases_path.read_bytes()
    poc_bytes = poc_path.read_bytes()

    manifest = {
        "schema_version": 2,
        "fixture_id": fixture_id,
        "defect_class": config["defect_class"],
        "cwe": config["cwe"],
        "title": config["title"],
        "built_at": config["built_at"],
        "provenance": {
            "kind": "builder-injected-assembly",
            "base_fixture": config["base_fixture"],
            "base_sha256": base.sha256,
            "builder": "fixtures/_builder/build.py",
            "builder_version": 1,
            "assembly": {
                "path": "build/handle.s",
                "sha256": _sha256(source.encode("utf-8")),
            },
            "note": (
                "Not an independent C build: the frozen gcc-built ELF is the "
                "skeleton and the function body is the checked-in assembly. "
                "See ADR 0005."
            ),
        },
        "binary": {
            "path": "vuln.elf",
            "sha256": image.sha256,
            "size": len(image.data),
        },
        "elf": {
            "class": "ELF64" if check.e_elfclass == 64 else f"ELF{check.e_elfclass}",
            "machine": check.e_machine,
            "type": check.e_type,
            "entry": hex(check.e_entry),
            "little_endian": check.data[5] == 1,
        },
        "segments": [
            {
                "type": "PT_LOAD",
                "vaddr": hex(segment.vaddr),
                "vaddr_end": hex(segment.vaddr + segment.filesz),
                "filesz": segment.filesz,
                "memsz": segment.memsz,
                "flags": _flags(segment.flags),
            }
            for segment in check.segments
        ],
        "functions": {
            function: {"address": hex(code_vaddr), "size": assembled.size}
        },
        "symbols": {
            name: hex(check.symbols[name][1])
            for name in (function, "main")
            if name in check.symbols
        }
        | {name: hex(value) for name, value in sorted(externals.items())},
        "defect_site": site,
        "parameters": config["parameters"],
        "repair": config["repair"],
        "reserved_range": {
            "start": hex(reserved_start),
            "end": hex(reserved_end),
            "size": reserved_end - reserved_start,
            "zero_filled": True,
        },
        "cases": {
            "path": "cases/cases.json",
            "sha256": _sha256(cases_bytes),
        },
        "poc": {
            "path": "cases/poc.txt",
            "sha256": _sha256(poc_bytes),
        },
        "observations": {
            "original": "not_run",
            "candidate": "not_run",
            "reason": (
                "The analysis host has no Linux guest. Dynamic evidence must be "
                "recorded by guest/run_cases.py on a Linux host; see "
                "docs/plan/07-multi-class.md."
            ),
        },
        "reproducible": True,
        "second_sha256": image.sha256,
    }
    return image.to_bytes(), manifest, config


def build(fixture_dir: str | Path, *, check_only: bool = False) -> dict:
    """Build (or check) one fixture and return its manifest."""
    fixture = Path(fixture_dir).resolve()
    first, manifest, _ = _build_once(fixture)
    second, manifest_second, _ = _build_once(fixture)
    if first != second:
        raise BuildError("builder is not deterministic: two runs differ")
    if manifest != manifest_second:
        raise BuildError("builder produced a different manifest on the second run")
    if check_only:
        existing = fixture / "vuln.elf"
        if not existing.is_file() or existing.read_bytes() != first:
            raise BuildError(f"{existing} is stale; rerun the builder")
        return manifest

    (fixture / "vuln.elf").write_bytes(first)
    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=False) + "\n"
    ).encode("utf-8")
    (fixture / "fixture-manifest.json").write_bytes(manifest_bytes)

    sums = [
        (manifest["binary"]["sha256"], "vuln.elf"),
        (manifest["cases"]["sha256"], "cases/cases.json"),
        (manifest["poc"]["sha256"], "cases/poc.txt"),
        (manifest["provenance"]["assembly"]["sha256"], "build/handle.s"),
        (_sha256(manifest_bytes), "fixture-manifest.json"),
    ]
    (fixture / "SHA256SUMS").write_text(
        "".join(f"{digest}  {name}\n" for digest, name in sums), encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", required=True, help="fixture directory")
    parser.add_argument("--check", action="store_true", help="verify, do not write")
    args = parser.parse_args(argv)
    try:
        manifest = build(args.fixture, check_only=args.check)
    except BuildError as exc:
        print(f"build failed: {exc}", file=sys.stderr)
        return 1
    print(
        f"{manifest['fixture_id']}: {manifest['defect_class']} "
        f"{manifest['binary']['sha256'][:16]} size={manifest['binary']['size']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
