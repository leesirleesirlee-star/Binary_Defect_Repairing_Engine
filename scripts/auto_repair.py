#!/usr/bin/env python3
"""Automatic report -> router -> prompt/patch prototype for one ELF.

This is the captain's missing wiring, in one command:

  ELF + correct/failing cases + a real sanitizer report
    -> parse the report (router: error kind -> class/primitive -> move)
    -> pick the patchable CALL (report address / explicit --site)
    -> derive roles from the callee ABI
    -> assemble the expert prompt (report -> prompt, no human contract)
    -> template guard (or --triage-only prompt preview)
    -> patch the binary (cave + 5-byte redirect, or bypass call)
    -> write candidate.elf + repair-report.json

It does not execute the ELF on the host. Verification of the candidate is done
by the guest / cloud acceptance (see tests/cloud/test_real_valgrind_auto_repair.py).

Scope: ELF64 ET_EXEC, x86-64, symbols/PLT available, an RX zero cave or a
bypass patch, and a class the router understands. Anything else is refused as
unsupported; this is not a claim that arbitrary binaries can always be patched.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from elftools.elf.elffile import ELFFile  # noqa: E402

from pipeline.analyze.roles import RoleError, derive_roles  # noqa: E402
from pipeline.repair.dsl import DslError, compile_guard  # noqa: E402
from pipeline.verify.sanitizer import classify_report  # noqa: E402

ADDR_RE = re.compile(r"0x[0-9a-fA-F]+")
NOP5 = b"\x90" * 5


class AutoRepairError(Exception):
    """Raised when the automatic repair cannot be formed safely."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _segments(data: bytes) -> list[dict]:
    with io.BytesIO(data) as fh:
        elf = ELFFile(fh)
        rows = []
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            rows.append(
                {
                    "vaddr": int(segment["p_vaddr"]),
                    "memsz": int(segment["p_memsz"]),
                    "offset": int(segment["p_offset"]),
                    "filesz": int(segment["p_filesz"]),
                    "flags": int(segment["p_flags"]),
                }
            )
        return rows


def _vaddr_to_offset(vaddr: int, segments: list[dict]) -> int:
    for segment in segments:
        start = segment["vaddr"]
        if start <= vaddr < start + segment["filesz"]:
            return segment["offset"] + (vaddr - start)
    raise AutoRepairError(f"vaddr {vaddr:#x} is not in a file-backed segment")


def _symbol_vaddr(data: bytes, name: str) -> int | None:
    with io.BytesIO(data) as fh:
        elf = ELFFile(fh)
        for section_name in (".symtab", ".dynsym"):
            section = elf.get_section_by_name(section_name)
            if section is None:
                continue
            for symbol in section.iter_symbols():
                if symbol.name == name and int(symbol["st_value"]):
                    return int(symbol["st_value"])
    return None


def _cave_and_calls(data: bytes) -> tuple[list[dict], list[dict]]:
    from scripts.onboard_binary import inspect_elf

    report = inspect_elf(data)
    return list(report.get("cave_candidates", [])), list(report.get("calls", []))


def _report_addresses(report: str) -> list[int]:
    addresses = []
    for match in ADDR_RE.findall(report):
        try:
            addresses.append(int(match, 16))
        except ValueError:
            continue
    return addresses


def _choose_patch_site(finding: dict, report: str, calls: list[dict], site: str | None) -> dict:
    if site:
        target = int(site, 16)
        for call in calls:
            if int(call["site"], 16) == target:
                return call
        raise AutoRepairError(f"explicit site {site} is not a direct CALL in this binary")
    addresses = _report_addresses(report)
    error_kind = finding.get("error_kind") or ""
    if error_kind in ("double-free", "heap-use-after-free"):
        free_calls = [
            call for call in calls
            if (call.get("target_symbol") or "").lower().find("free") >= 0
            or "release" in (call.get("target_symbol") or "").lower()
        ]
        if not free_calls:
            raise AutoRepairError("no free/release CALL found for the UAF/double-free report")
        if addresses:
            free_calls.sort(key=lambda call: abs(int(call["site"], 16) - max(addresses)))
        return free_calls[0]
    if addresses:
        ranked = sorted(
            calls,
            key=lambda call: min(abs(int(call["site"], 16) - address) for address in addresses),
        )
        nearest = ranked[0]
        if min(abs(int(nearest["site"], 16) - address) for address in addresses) <= 0x100:
            return nearest
    dangerous = {"strcpy@plt", "puts@plt", "fprintf@plt", "strncpy@plt", "memcpy@plt"}
    for call in calls:
        if call.get("target_symbol") in dangerous:
            return call
    raise AutoRepairError("no patchable CALL could be selected from the report")


def _capacity_from_cases(cases_doc: dict, explicit: int | None) -> int:
    if explicit is not None:
        if explicit <= 0:
            raise AutoRepairError("capacity must be positive")
        return explicit
    lengths = []
    for case in cases_doc.get("cases", []):
        if case.get("kind") not in ("invalid", "poc"):
            continue
        payload = case.get("stdin") or ""
        if not payload and case.get("argv"):
            payload = case["argv"][0]
        if payload:
            lengths.append(len(payload))
    if not lengths:
        raise AutoRepairError("capacity not supplied and no failing-case length can infer it")
    return min(lengths)


def _guard_source(finding: dict, capacity: int) -> tuple[str, dict[str, int], str]:
    error_kind = finding.get("error_kind")
    if error_kind in ("double-free", "heap-use-after-free"):
        return "", {}, "bypass_call"
    if error_kind == "null-pointer-dereference":
        source = chr(10).join(
            ["test {destination}, {destination}", "jnz .valid", "jmp .reject"]
        )
        return source, {}, "null_guard"
    if error_kind in ("heap-buffer-overflow", "stack-buffer-overflow"):
        source = chr(10).join(
            [
                "xor eax, eax",
                ".scan:",
                "cmp byte ptr [{source}+rax], 0",
                "je .valid",
                "inc eax",
                "cmp eax, {capacity_bytes}",
                "jb .scan",
                "jmp .reject",
            ]
        )
        return source, {"capacity_bytes": capacity}, "length_guard"
    if error_kind == "buffer-over-read":
        source = chr(10).join(
            [
                "xor eax, eax",
                ".scan:",
                "cmp byte ptr [{destination}+rax], 0",
                "je .valid",
                "inc eax",
                "cmp eax, {capacity_bytes}",
                "jb .scan",
                "jmp .reject",
            ]
        )
        return source, {"capacity_bytes": capacity}, "dsl_site_guard"
    raise AutoRepairError(f"guard source not implemented for error kind {error_kind!r}")


def build_prompt(
    elf_path: Path,
    report: str,
    finding: dict,
    cases: list,
    localisation: dict,
) -> dict:
    from pipeline.ai.prompt import build_prompt_from_sanitizer
    from pipeline.analyze.view import build_disassembly_view

    prompt = build_prompt_from_sanitizer(
        finding,
        build_disassembly_view(elf_path),
        cases,
        localisation,
    )
    return {
        "prompt_sha256": prompt["prompt_sha256"],
        "system": prompt["system"],
        "user": prompt["user"],
    }


def repair(
    *,
    binary: Path,
    report_text: str,
    cases: Path,
    capacity: int | None,
    site: str | None,
    target: str | None,
    out_dir: Path,
    triage_only: bool = False,
) -> dict:
    data = binary.read_bytes()
    finding = classify_report(report_text)
    if finding.get("status") != "routed":
        return {
            "schema_version": 1,
            "status": "unsupported",
            "finding": finding,
            "reason": finding.get("reason") or "report did not route to a supported class",
        }
    cases_doc = json.loads(cases.read_text(encoding="utf-8"))
    caves, calls = _cave_and_calls(data)
    patch = _choose_patch_site(finding, report_text, calls, site)
    site_vaddr = int(patch["site"], 16)
    target_vaddr = int(patch["target"], 16)
    target_symbol = target or patch.get("target_symbol")
    roles = {}
    if finding.get("error_kind") not in ("double-free", "heap-use-after-free"):
        if not target_symbol:
            raise AutoRepairError("callee symbol is required for role derivation")
        try:
            roles = derive_roles(target_symbol)
        except RoleError as exc:
            raise AutoRepairError(f"cannot derive roles for {target_symbol}: {exc}") from exc
    capacity_value = _capacity_from_cases(cases_doc, capacity)
    guard_source, parameters, primitive = _guard_source(finding, capacity_value)
    localisation = {
        "primary_call_site": patch["site"],
        "primary_target_symbol": target_symbol,
        "call_site": patch["site"],
        "instruction": "call " + (target_symbol or hex(target_vaddr)),
        "function": "handle",
    }
    prompt = build_prompt(binary, report_text, finding, cases_doc.get("cases", []), localisation)
    out_dir.mkdir(parents=True, exist_ok=True)
    result = {
        "schema_version": 1,
        "status": "triaged" if triage_only else "patched",
        "finding": finding,
        "site": patch["site"],
        "target": hex(target_vaddr),
        "target_symbol": target_symbol,
        "roles": roles,
        "primitive": primitive,
        "guard_source": guard_source,
        "prompt_sha256": prompt["prompt_sha256"],
        "cave_candidates": caves[:4],
    }
    if triage_only:
        result["prompt"] = prompt
        (out_dir / "auto-repair.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
        )
        return result
    segments = _segments(data)
    site_offset = _vaddr_to_offset(site_vaddr, segments)
    candidate = bytearray(data)
    if primitive == "bypass_call":
        if candidate[site_offset : site_offset + 5] == b"\xe8" + b"\x00" * 4:
            pass
        candidate[site_offset : site_offset + 5] = NOP5
    else:
        if not caves:
            raise AutoRepairError("no RX zero cave candidate for the redirect")
        cave_vaddr = int(caves[0]["start_vaddr"], 16)
        cave_offset = _vaddr_to_offset(cave_vaddr, segments)
        try:
            plan = compile_guard(
                guard_source,
                roles=roles,
                parameters=parameters,
                entry_vaddr=cave_vaddr,
                target_vaddr=target_vaddr,
                message=b"ERROR: auto-repair guard rejected the input" + bytes([10]),
            )
        except DslError as exc:
            raise AutoRepairError(f"guard compile failed: {exc}") from exc
        if cave_offset + len(plan.blob) > len(candidate):
            raise AutoRepairError("cave candidate is outside the file")
        candidate[cave_offset : cave_offset + len(plan.blob)] = plan.blob
        displacement = cave_vaddr - (site_vaddr + 5)
        if not -(2**31) <= displacement < 2**31:
            raise AutoRepairError("call-site redirect is out of rel32 range")
        candidate[site_offset] = 0xE8
        candidate[site_offset + 1 : site_offset + 5] = displacement.to_bytes(
            4, "little", signed=True
        )
        result["cave"] = caves[0]["start_vaddr"]
        result["guard_size"] = len(plan.blob)
    candidate_path = out_dir / "candidate.elf"
    candidate_path.write_bytes(bytes(candidate))
    result["original_sha256"] = _sha(data)
    result["candidate_sha256"] = _sha(bytes(candidate))
    result["candidate"] = str(candidate_path)
    (out_dir / "auto-repair.json").write_text(
        json.dumps(result, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--report", required=True, help="sanitizer report text file")
    parser.add_argument("--cases", required=True, help="CaseSetV1 JSON (for capacity/prompt)")
    parser.add_argument("--capacity", type=int, default=None)
    parser.add_argument("--site", default=None, help="explicit call-site vaddr, e.g. 0x40128f")
    parser.add_argument("--target", default=None, help="explicit callee symbol, e.g. free@plt")
    parser.add_argument("--out", default="var/auto-repair")
    parser.add_argument("--triage-only", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = repair(
            binary=Path(args.binary),
            report_text=Path(args.report).read_text(encoding="utf-8", errors="replace"),
            cases=Path(args.cases),
            capacity=args.capacity,
            site=args.site,
            target=args.target,
            out_dir=Path(args.out),
            triage_only=args.triage_only,
        )
    except (OSError, json.JSONDecodeError, AutoRepairError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True)[:4000])
    return 0 if result.get("status") in ("patched", "triaged") else 1


if __name__ == "__main__":
    raise SystemExit(main())
