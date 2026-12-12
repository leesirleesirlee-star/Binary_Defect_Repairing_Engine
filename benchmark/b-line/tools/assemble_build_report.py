#!/usr/bin/env python3
"""Assemble the host-side B-line Juliet build report from the guest result.

The guest (tools/guest_compile.sh) emits a TSV report plus a base64 tar of the
passing ELFs.  This script is the only place that turns those bytes into files
under benchmark/b-line/binaries/.  It never executes an ELF: it decodes,
hashes, cross-checks the guest hash against the host hash, and records the
evidence in build-report.json + SHA256SUMS.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import sys
import tarfile
from pathlib import Path

TAB = chr(9)
NEWLINE = chr(10)
EXPECTED_ELF = {
    "elf_class": "ELF64",
    "elf_type": "EXEC",
    "elf_machine": "Advanced Micro Devices X86-64",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_result(path: Path) -> tuple[dict, list[dict], str]:
    meta: dict[str, str] = {}
    cases: list[dict] = []
    tar_b64: list[str] = []
    state = "report"
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.rstrip(chr(13))
        if line == "RESULT_BEGIN":
            state = "report"
            continue
        if line == "RESULT_END":
            state = "between"
            continue
        if line == "TAR_BEGIN":
            state = "tar"
            continue
        if line == "TAR_END":
            state = "done"
            continue
        if state == "report" and line.startswith("META" + TAB):
            parts = line.split(TAB)
            if len(parts) >= 3:
                meta[parts[1]] = TAB.join(parts[2:])
        elif state == "report" and line.startswith("CASE" + TAB):
            parts = line.split(TAB)
            if len(parts) < 13:
                continue
            cases.append(
                {
                    "case_id": parts[1],
                    "status": parts[2],
                    "guest_sha256": parts[3],
                    "guest_bytes": int(parts[4]) if parts[4].isdigit() else 0,
                    "elf_class": parts[5],
                    "elf_type": parts[6],
                    "elf_machine": parts[7],
                    "bad_symbol": int(parts[8]) if parts[8].isdigit() else 0,
                    "good_symbol": int(parts[9]) if parts[9].isdigit() else 0,
                    "main_symbol": int(parts[10]) if parts[10].isdigit() else 0,
                    "debug_info": int(parts[11]) if parts[11].isdigit() else 0,
                    "deterministic": int(parts[12]) if parts[12].isdigit() else 0,
                    "error": parts[13] if len(parts) > 13 else "",
                }
            )
        elif state == "tar":
            if line.strip():
                tar_b64.append(line.strip())
    if state != "done":
        raise SystemExit("error: guest result missing TAR_END (truncated output)")
    if not cases:
        raise SystemExit("error: guest result contains no CASE lines")
    if not tar_b64:
        raise SystemExit("error: guest result contains no ELF tar payload")
    return meta, cases, "".join(tar_b64)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", required=True, help="guest result.txt")
    parser.add_argument("--binaries", required=True, help="host binaries/ directory")
    parser.add_argument("--selection", required=True, help="juliet/selection.json")
    parser.add_argument("--juliet-dir", required=True, help="juliet/ directory")
    parser.add_argument("--tmp-dir", required=True, help="scratch directory")
    args = parser.parse_args(argv)

    selection = json.loads(Path(args.selection).read_text(encoding="utf-8"))
    binaries_dir = Path(args.binaries)
    tmp_dir = Path(args.tmp_dir)

    expected = {case["case_id"]: case for case in selection["cases"]}
    meta, reported, tar_b64 = parse_result(Path(args.result))
    reported_by_id = {case["case_id"]: case for case in reported}

    missing = sorted(set(expected) - set(reported_by_id))
    unexpected = sorted(set(reported_by_id) - set(expected))
    if missing or unexpected:
        print("error: report/selection mismatch", file=sys.stderr)
        if missing:
            print("  missing from report: " + ", ".join(missing), file=sys.stderr)
        if unexpected:
            print("  unexpected in report: " + ", ".join(unexpected), file=sys.stderr)
        return 4

    raw = base64.b64decode(tar_b64 + chr(10), validate=False)
    payload = tmp_dir / "elfs.tgz"
    payload.write_bytes(raw)
    extract_dir = tmp_dir / "unpacked"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True)
    with tarfile.open(payload, "r:gz") as archive:
        try:
            archive.extractall(extract_dir, filter="data")
        except TypeError:  # Python < 3.12
            archive.extractall(extract_dir)

    # Clear only generated artefacts so repeated runs cannot leave stale ELFs.
    binaries_dir.mkdir(parents=True, exist_ok=True)
    for old in sorted(binaries_dir.glob("cwe-*")):
        if old.is_dir():
            shutil.rmtree(old)
    for name in ("build-report.json", "SHA256SUMS"):
        stale = binaries_dir / name
        if stale.is_file():
            stale.unlink()

    case_rows = []
    failures = []
    sums = []
    for case_id in sorted(expected):
        expected_case = expected[case_id]
        engine_cwe = expected_case["engine_cwe"]
        guest = reported_by_id[case_id]
        row = {
            "case_id": case_id,
            "engine_cwe": engine_cwe,
            "juliet_cwe": expected_case["juliet_cwe"],
            "defect_class": expected_case["defect_class"],
            "flow_variant": expected_case["flow_variant"],
            "source_rel": expected_case["vendored_path"],
            "source_sha256": expected_case["sha256"],
            "testcase_function": expected_case["testcase_function"],
            "status": guest["status"],
            "guest_sha256": guest["guest_sha256"],
            "bytes": guest["guest_bytes"],
            "elf": {
                "class": guest["elf_class"],
                "type": guest["elf_type"],
                "machine": guest["elf_machine"],
                "pie": False,
                "debug_info": bool(guest["debug_info"]),
            },
            "symbols": {
                "bad": guest["bad_symbol"],
                "good": guest["good_symbol"],
                "main": guest["main_symbol"],
            },
            "deterministic_rebuild": bool(guest["deterministic"]),
        }
        if guest["status"] != "PASS":
            row["error"] = guest.get("error", "")
            failures.append(row)
            case_rows.append(row)
            continue

        rel = f"{engine_cwe.lower()}/{case_id}.elf"
        src = extract_dir / "package" / rel
        if not src.is_file():
            row["status"] = "FAIL"
            row["error"] = "binary missing from guest tar"
            failures.append(row)
            case_rows.append(row)
            continue
        data = src.read_bytes()
        host_sha = sha256_bytes(data)
        row["guest_sha256"] = guest["guest_sha256"]
        row["sha256"] = host_sha
        row["bytes"] = len(data)
        row["binary_rel"] = "binaries/" + rel
        row["transfer_integrity"] = (
            "guest_sha256 == host_sha256" if host_sha == guest["guest_sha256"] else "MISMATCH"
        )
        checks = {
            "class": guest["elf_class"] == EXPECTED_ELF["elf_class"],
            "type": guest["elf_type"] == EXPECTED_ELF["elf_type"],
            "machine": guest["elf_machine"] == EXPECTED_ELF["elf_machine"],
            "bad_symbol": guest["bad_symbol"] >= 1,
            "good_symbol": guest["good_symbol"] >= 1,
            "main_symbol": guest["main_symbol"] >= 1,
            "debug_info": guest["debug_info"] == 1,
            "deterministic_rebuild": guest["deterministic"] == 1,
            "hash_binding": host_sha == guest["guest_sha256"],
        }
        row["readelf_self_check"] = checks
        if not all(checks.values()):
            row["status"] = "FAIL"
            row["error"] = "self-check failed: " + ",".join(
                key for key, value in checks.items() if not value
            )
            failures.append(row)
            case_rows.append(row)
            continue
        dest = binaries_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        sums.append(f"{host_sha}  {rel}")
        case_rows.append(row)

    report = {
        "schema_version": 1,
        "corpus": "b-line",
        "corpus_section": "juliet-1.3-supported-classes",
        "source": {
            "name": selection["source"]["name"],
            "version": selection["source"]["version"],
            "zip_sha256": selection["source"]["zip_sha256"],
            "license": selection["source"]["license"],
            "selection_tool": selection["selection_tool"],
        },
        "compile": {
            "where": (
                "Lima guest (x86_64-linux-gnu-gcc under qemu-user binfmt); "
                "host never executes an ELF"
            ),
            "guest_uname_m": meta.get("uname_m", "unknown"),
            "gcc": meta.get("gcc", "unknown"),
            "readelf": meta.get("readelf", "unknown"),
            "cflags": meta.get("cflags", "unknown"),
            "ldflags": meta.get("ldflags", "unknown"),
            "required_elf": {
                "class": "ELF64",
                "type": "EXEC (non-PIE)",
                "machine": "EM_X86_64",
                "symbols": ["<testcase>_bad", "<testcase>_good", "main"],
                "debug_info": ".debug_info present (unstripped)",
            },
        },
        "counts": {
            "total": len(case_rows),
            "passed": len(case_rows) - len(failures),
            "failed": len(failures),
        },
        "cases": case_rows,
    }
    binaries_dir.mkdir(parents=True, exist_ok=True)
    (binaries_dir / "build-report.json").write_text(
        json.dumps(report, indent=2) + NEWLINE, encoding="utf-8"
    )
    (binaries_dir / "SHA256SUMS").write_text(NEWLINE.join(sums) + NEWLINE, encoding="utf-8")

    passed = report["counts"]["passed"]
    total = report["counts"]["total"]
    print(f"  cases: {passed}/{total} passed")
    print(f"  guest toolchain: {meta.get('gcc', 'unknown')}")
    print(f"  binaries: {binaries_dir}")
    if failures:
        print(f"  FAILED cases ({len(failures)}):", file=sys.stderr)
        for row in failures:
            print(f"    - {row['case_id']}: {row.get('error', '')[:160]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
