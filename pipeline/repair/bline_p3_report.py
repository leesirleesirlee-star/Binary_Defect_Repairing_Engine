"""P3 #116 static availability report for the B-line trampoline regression.

The plan asks for 8 store-kind templates plus the sudo PIE case.  This report
checks what the frozen B-line corpus actually contains, probes the one recorded
store-kind site, and records the honest availability.  It never downloads,
builds or executes a corpus case, and never modifies ``benchmark/b-line/**``.
Missing inputs are ``unmeasured``/``unsupported`` with explicit reasons, never
fabricated.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pipeline.repair.dsl import (
    UnsupportedInstructionError,
    _decode_non_call_instruction,
)
from pipeline.repair.elf64 import ELF64

ROOT = Path(__file__).resolve().parents[2]
B_LINE = ROOT / "benchmark" / "b-line"
OUT = ROOT / "docs" / "repair" / "experiments" / "116-p3-bline"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_cave(elf: ELF64, size: int = 300) -> int | None:
    for segment in elf.executable_load_segments():
        if not segment.p_filesz:
            continue
        data = elf.read_offset(segment.p_offset, segment.p_filesz)
        for index in range(0, len(data) - size):
            if data[index : index + size] == b"\x00" * size:
                return segment.p_vaddr + index
    return None


def _probe_store_case(case: dict) -> dict:
    live = (case.get("planner") or {}).get("live_run") or {}
    report = live.get("report") or {}
    case_dir = ROOT / case["dir"]
    binary = case_dir / "vuln.elf"
    site = int(report["site"], 16) if report.get("site") else None
    row = {
        "case_id": case.get("case_id"),
        "defect_class": case.get("defect_class"),
        "recorded_site_kind": report.get("site_kind"),
        "recorded_site": report.get("site"),
        "binary": str(binary.relative_to(ROOT)) if binary.exists() else None,
        "site_bytes": None,
        "decoded_form": None,
        "decoded_length": None,
        "nop_padded": None,
        "cave": None,
        "status": "unsupported",
        "reason": None,
    }
    if site is None or not binary.exists():
        row["reason"] = "missing_site_or_binary"
        return row
    try:
        elf = ELF64.from_path(binary)
        raw = elf.read_vaddr(site, 16)
        row["site_bytes"] = raw.hex()
        form, length = _decode_non_call_instruction(raw)
        row["decoded_form"] = form
        row["decoded_length"] = length
        row["nop_padded"] = raw[length:5] == b"\x90" * (5 - length)
        cave = _find_cave(elf)
        row["cave"] = f"0x{cave:x}" if cave else None
        if not row["nop_padded"]:
            row["reason"] = "site_not_nop_padded"
        elif cave is None:
            row["reason"] = "insufficient_cave_space"
        else:
            row["status"] = "ready_for_static_apply"
            row["reason"] = None
    except UnsupportedInstructionError as exc:
        row["reason"] = exc.reason
    except Exception as exc:  # noqa: BLE001 - report, never crash
        row["reason"] = f"probe_error:{type(exc).__name__}"
    return row


def main() -> int:
    manifest = _load(B_LINE / "manifest.json")
    cases = manifest.get("juliet_cases", [])
    live = _load(B_LINE / "summary" / "live" / "summary.json")
    store_cases = []
    for case in live.get("cases", []):
        report = ((case.get("planner") or {}).get("live_run") or {}).get("report") or {}
        if report.get("site_kind") == "store":
            store_cases.append(_probe_store_case(case))
    sudo = _load(B_LINE / "cases-cve" / "CVE-2021-3156" / "site-info.json")
    sudo_contract = _load(B_LINE / "cases-cve" / "CVE-2021-3156" / "contract.json")
    unsupported = sum(1 for row in store_cases if row["status"] != "ready_for_static_apply")
    missing_store = max(0, 8 - len(store_cases))
    report = {
        "schema_version": 1,
        "evidence_level": "static-only",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat() + "Z",
        "source": "benchmark/b-line/**",
        "juliet_cases": len(cases),
        "requested_store_kind_cases": 8,
        "recorded_store_kind_cases": len(store_cases),
        "missing_store_kind_cases": missing_store,
        "store_cases": store_cases,
        "sudo": {
            "site_info_status": sudo.get("localisation", {}).get("status"),
            "localisation_not_claimed": sudo.get("localisation", {}).get("not_claimed", []),
            "repair_status": sudo.get("repair_status"),
            "binary_elf": sudo_contract.get("target_binary", {}).get("elf"),
            "exact_site": False,
        },
        "buckets": {
            "verified": 0,
            "rejected": 0,
            "unsupported": unsupported,
            "unmeasured": missing_store + 1,
        },
        "reasons": {
            "store_kind_cases": (
                "only the recorded live-summary store case exists; the other 7 "
                "template-sweep cases were not committed"
            ),
            "store_case_blockers": sorted({row["reason"] for row in store_cases if row["reason"]}),
            "sudo": (
                "no exact faulting instruction/site; the vendored binary is ET_EXEC "
                "non-PIE and repair_status=unsupported"
            ),
        },
        "notes": [
            "No corpus case was downloaded, built or executed by this report.",
            "M5 does not extend or modify benchmark/b-line/**.",
            "P2's gated ET_DYN path is tested on synthetic ELF only.",
        ],
        "m1_decisions": {
            "et_dyn_in_p3_scope": "yes, gated and default-off",
            "acceptance": (
                "static compile + schema-valid manifest + repair-side "
                "certificate; V4/guest not_run/unverified"
            ),
            "gating_flip": (
                "after M3 V4 accepts P1 frame and P2 ET_DYN on synthetic AND "
                "real prepared cases"
            ),
            "sudo": "M1/M4 provide source/licence/exact site; stays unsupported",
        },
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "report.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "evidence-level: static-only",
        "# P3 #116 B-line regression availability",
        "",
        "| input | requested | available | bucket | reason |",
        "|---|---:|---:|---|---|",
        f"| store-kind templates | 8 | {len(store_cases)} | unsupported/missing | "
        "`site_not_nop_padded` / `insufficient_cave_space` |",
        "| sudo PIE case | 1 | 0 | unmeasured | `corpus_missing` (no exact site; ET_EXEC) |",
        "",
        f"Frozen B-line manifest: {len(cases)} Juliet cases; live-summary store-kind "
        f"cases: {len(store_cases)} (7 requested templates absent).",
        "",
        "## Store-kind probe",
        "",
        "| case | site | bytes | decoded | NOP padded | cave | reason |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in store_cases:
        lines.append(
            f"| {row['case_id']} | {row['recorded_site']} | `{row['site_bytes']}` | "
            f"{row['decoded_form']}/{row['decoded_length']} | {row['nop_padded']} | "
            f"{row['cave']} | `{row['reason']}` |"
        )
    lines += [
        "",
        "## Four-bucket distribution",
        "",
        "| verified | rejected | unsupported | unmeasured |",
        "|---:|---:|---:|---:|",
        f"| 0 | 0 | {unsupported} | {missing_store + 1} |",
        "",
        "## M1 decisions applied (2026-12-13)",
        "",
        "- ET_DYN/PIE is in P3 scope, gated and default-off.",
        "- Acceptance: static compile + schema-valid manifest + repair-side",
        "  certificate; V4/guest stays not_run/unverified.",
        "- Gating flips only after M3 accepts P1 frame and P2 ET_DYN on synthetic",
        "  AND real prepared cases.",
        "- sudo source/licence/exact site is M1/M4-owned; stays unsupported.",
        "",
        "The one recorded site decodes as the store case's local load and is not",
        "NOP-padded; the executable segment has no zero cave >= 300 bytes.  A",
        "5-byte E9 redirect cannot be inserted without changing the fixture, so",
        "no manifest is fabricated.  The sudo binary has no exact site and is",
        "non-PIE.  No guest execution and no verdict.",
        "",
    ]
    (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"out": str(OUT), "buckets": report["buckets"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
