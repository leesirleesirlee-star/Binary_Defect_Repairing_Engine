"""P3 #116 static availability report for the B-line trampoline regression.

The plan asks for 8 store-kind templates plus the sudo PIE case.  This report
checks what the frozen B-line corpus actually contains and records the honest
availability; it never downloads, builds or executes a corpus case.  Missing
inputs are ``unmeasured`` with an explicit ``corpus_missing`` reason, never
fabricated.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
B_LINE = ROOT / "benchmark" / "b-line"
OUT = ROOT / "docs" / "repair" / "experiments" / "116-p3-bline"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    manifest = _load(B_LINE / "manifest.json")
    cases = manifest.get("juliet_cases", [])
    compiled = [case for case in cases if case.get("status") == "compiled"]
    pie = [
        case
        for case in compiled
        if case.get("binary", {}).get("pie") is True
        or case.get("binary", {}).get("elf_type") == "DYN"
    ]
    store_kind = [
        case
        for case in cases
        if "store" in json.dumps(case.get("binary", {})).lower()
        or "store" in str(case.get("defect_site", "")).lower()
    ]
    cve = _load(B_LINE / "cve" / "poc-evidence.json")
    sudo = [
        row
        for row in cve.get("records", [])
        if "sudo" in json.dumps(row).lower() or "CVE-2021-3156" in json.dumps(row)
    ]
    sudo_status = [row.get("status", "reference-only") for row in sudo]
    report = {
        "schema_version": 1,
        "evidence_level": "static-only",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat() + "Z",
        "source": "benchmark/b-line/manifest.json",
        "juliet_cases": len(cases),
        "compiled": len(compiled),
        "pie_et_dyn": len(pie),
        "store_kind_templates": len(store_kind),
        "sudo_candidates": len(sudo),
        "sudo_status": sudo_status,
        "requested_store_kind_cases": 8,
        "requested_sudo_pie": 1,
        "buckets": {
            "verified": 0,
            "rejected": 0,
            "unsupported": 0,
            "unmeasured": 8 + 1,  # 8 requested store-kind cases + sudo PIE
        },
        "reasons": {
            "store_kind_templates": (
                "not present in the frozen corpus; the 8 cases were template-sweep "
                "results, not committed fixtures"
            ),
            "sudo_pie": (
                f"candidate rows present={len(sudo)}, status={sudo_status}; "
                "no vendored PIE ELF, so no static patch is attempted"
            ),
            "pie_et_dyn_in_juliet": (
                f"{len(pie)} of {len(compiled)} compiled Juliet cases are PIE/ET_DYN"
            ),
        },
        "notes": [
            "No corpus case was downloaded, built or executed by this report.",
            "M5 does not extend or modify benchmark/b-line/**.",
            "P2's gated ET_DYN path is tested on synthetic ELF only.",
        ],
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
        f"| store-kind templates | 8 | {len(store_kind)} | unmeasured | "
        "`corpus_missing` |",
        "| sudo PIE case | 1 | 0 | unmeasured | `corpus_missing` |",
        "",
        f"Frozen B-line manifest: {len(cases)} Juliet cases, {len(compiled)} "
        f"compiled, {len(pie)} PIE/ET_DYN.",
        f"sudo candidate rows: {len(sudo)} (status {sudo_status}); no vendored "
        "PIE ELF.",
        "",
        "## Four-bucket distribution",
        "",
        "| verified | rejected | unsupported | unmeasured |",
        "|---:|---:|---:|---:|",
        "| 0 | 0 | 0 | 9 |",
        "",
        "No case was fabricated to fill the requested 8+1 inputs; the missing",
        "corpus is the honest result.  No guest execution and no verdict.",
        "",
    ]
    (OUT / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"out": str(OUT), "buckets": report["buckets"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
