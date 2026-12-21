"""P3 #116 static availability report for the B-line trampoline regression.

Ground truth is `benchmark/b-line/cases/manifest.json`.  It contains five
records with `defect_site_kind == "store"`; the plan asks for eight.  This
report probes every recorded site, finds the first real memory-store after it,
and records why the current 5-byte redirect cannot patch it.  Nothing is
downloaded, built, executed or modified; missing inputs stay unmeasured.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

from pipeline.repair.elf64 import ELF64

ROOT = Path(__file__).resolve().parents[2]
B_LINE = ROOT / "benchmark" / "b-line"
OUT = ROOT / "docs" / "repair" / "experiments" / "116-p3-bline"
MD = Cs(CS_ARCH_X86, CS_MODE_64)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _find_store(elf: ELF64, site: int, window: int = 32) -> dict | None:
    raw = elf.read_vaddr(site, window)
    for insn in MD.disasm(raw, site):
        op = insn.op_str.strip()
        if insn.mnemonic.startswith("mov") and op.startswith("dword ptr ["):
            return {
                "address": f"0x{insn.address:x}",
                "bytes": insn.bytes.hex(),
                "instruction": f"{insn.mnemonic} {op}",
                "length": len(insn.bytes),
            }
        if insn.address >= site + window:
            break
    return None


def _probe_record(record: dict) -> dict:
    cid = record["case_id"]
    case_dir = B_LINE / "cases" / cid
    binary = case_dir / "vuln.elf"
    site = int(record["defect_site_address"], 16)
    roles_path = case_dir / "site" / "target" / "roles.json"
    roles = _load(roles_path) if roles_path.exists() else {}
    site_info = roles.get("defect_site", {})
    row = {
        "case_id": cid,
        "manifest_status": record.get("status"),
        "defect_class": record.get("defect_class"),
        "recorded_site": f"0x{site:x}",
        "recorded_site_kind": record.get("defect_site_kind"),
        "recorded_instruction": site_info.get("instruction"),
        "recorded_bytes": site_info.get("bytes"),
        "actual_store": None,
        "patchable_with_5_byte_redirect": False,
        "unsupported_reason": None,
    }
    if record.get("status") != "supported":
        row["unsupported_reason"] = "analysis_only_unsupported"
        return row
    if not binary.exists():
        row["unsupported_reason"] = "missing_binary"
        return row
    try:
        elf = ELF64.from_path(binary)
        store = _find_store(elf, site)
        row["actual_store"] = store
        if store is None:
            row["unsupported_reason"] = "store_not_found_after_recorded_site"
        elif store["length"] > 5:
            row["unsupported_reason"] = "store_longer_than_5_byte_redirect"
        else:
            row["unsupported_reason"] = "needs_prepared_site_and_cave"
    except Exception as exc:  # noqa: BLE001 - report, never crash
        row["unsupported_reason"] = f"probe_error:{type(exc).__name__}"
    return row


def main() -> int:
    manifest = _load(B_LINE / "cases" / "manifest.json")
    records = manifest["records"]
    store_records = [row for row in records if row.get("defect_site_kind") == "store"]
    rows = [_probe_record(record) for record in store_records]
    supported_status = [row for row in rows if row["manifest_status"] == "supported"]
    unsupported = sum(1 for row in rows if row["unsupported_reason"] is not None)
    missing_store = max(0, 8 - len(store_records))
    sudo = _load(B_LINE / "cases-cve" / "CVE-2021-3156" / "site-info.json")
    sudo_contract = _load(B_LINE / "cases-cve" / "CVE-2021-3156" / "contract.json")
    report = {
        "schema_version": 1,
        "evidence_level": "static-only",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat() + "Z",
        "source": "benchmark/b-line/cases/manifest.json",
        "juliet_cases": len(records),
        "requested_store_kind_cases": 8,
        "recorded_store_kind_cases": len(store_records),
        "supported_case_model": len(supported_status),
        "missing_store_kind_cases": missing_store,
        "store_cases": rows,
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
            "recorded_vs_requested": (
                f"{len(store_records)} store records in the frozen manifest, "
                f"{missing_store} requested template instances absent"
            ),
            "why_all_unsupported": (
                "the recorded address is the load before the store; the real "
                "store is 6-8 bytes, longer than the 5-byte E9 site redirect"
            ),
            "earlier_7_gap_error": (
                "the first report used only the live summary (1 case) and missed "
                "the 5 records in cases/manifest.json; corrected here"
            ),
            "template_names": (
                "the frozen corpus has no authoritative case->template name "
                "mapping; the 8 names in deliverables are generic synthetic "
                "shapes, not corpus template identities"
            ),
            "sudo": (
                "no exact faulting instruction/site; vendored binary is ET_EXEC "
                "non-PIE and repair_status=unsupported"
            ),
        },
        "notes": [
            "No corpus case was downloaded, built or executed by this report.",
            "M5 does not extend or modify benchmark/b-line/**.",
            "M1 decisions from issue #116 (2026-12-13) are recorded below.",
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
        f"Frozen manifest: {len(records)} Juliet cases; "
        f"{len(store_records)} records with `defect_site_kind == \"store\"`; "
        f"{len(supported_status)} of them have `status == \"supported\"`.",
        "The plan asks for 8 store-kind cases, so **3** template instances are absent.",
        "",
        "## Recorded store-kind cases",
        "",
        "| case_id | manifest | recorded site | recorded instruction | "
        "actual store | store bytes | patchable | reason |",
        "|---|---|---|---|---|---:|---|---|",
    ]
    for row in rows:
        store = row["actual_store"] or {}
        lines.append(
            f"| {row['case_id']} | {row['manifest_status']} | {row['recorded_site']} | "
            f"`{row['recorded_instruction']}` | `{store.get('instruction', '-')}` | "
            f"{store.get('length', '-')} | {row['patchable_with_5_byte_redirect']} | "
            f"`{row['unsupported_reason']}` |"
        )
    lines += [
        "",
        "The recorded address points at the **load** that computes the index; the",
        "real store follows it and is 6-8 bytes long.  A 5-byte E9 redirect cannot",
        "displace it without instruction splitting or a longer redirect, so every",
        "recorded store case is `unsupported` for the current mechanism.",
        "",
        "## sudo",
        "",
        f"- `localisation.status = {report['sudo']['site_info_status']}`",
        f"- `repair_status = {report['sudo']['repair_status']}`",
        f"- binary: {report['sudo']['binary_elf']}",
        "- exact faulting instruction: not claimed (no exact site)",
        "",
        "## Four-bucket distribution",
        "",
        "| verified | rejected | unsupported | unmeasured |",
        "|---:|---:|---:|---:|",
        f"| 0 | 0 | {unsupported} | {missing_store + 1} |",
        "",
        "5 recorded store cases are unsupported by the current mechanism; 3 absent",
        "store template instances + 1 sudo PIE case stay unmeasured.  No fabricated",
        "fixture, no guest execution, no verdict.",
        "",
        "## Why the earlier P3 report said 7 missing",
        "",
        "The first report scanned only `summary/live/summary.json` (1 store case)",
        "and assumed 8 - 1 = 7 missing.  That was wrong: the frozen",
        "`cases/manifest.json` carries 5 store records.  This report uses the",
        "manifest as ground truth; the correct gap is 3, not 7.",
        "",
        "## Template names",
        "",
        "The frozen corpus does not map these case ids to the 8 synthetic template",
        "names in `docs/repair/experiments/116-deliverables`.  Those names are",
        "generic shapes, not corpus identities; M5 will not invent a mapping.",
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
    ]
    (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"out": str(OUT), "buckets": report["buckets"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
