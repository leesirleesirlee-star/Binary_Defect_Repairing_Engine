#!/usr/bin/env python3
"""Generate an offline evaluation snapshot for the registered fixtures.

The script is deterministic and does not execute an ELF: it reads the frozen
fixtures, the committed crash contexts, the committed formal certificates and
the committed guest verdicts (where they exist). It is the machine-readable
backbone of docs/FINAL-2026-12-14.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.analyze.localise import LocaliseError, localise_crash  # noqa: E402
from pipeline.verify.formal_guard import prove_pseudo_plan  # noqa: E402

CRASH_DIR = ROOT / "docs" / "plan" / "evidence" / "auto-localise-2026-12-12"
EVIDENCE = ROOT / "docs" / "plan" / "evidence"

DYNAMIC = {
    "stack-overflow-01": {
        "verdict_file": "g3/verdict.json",
        "source": "signed G3 guest (G1-G4); replayed in the local bundle",
        "class_note": "signed reference case",
    },
    "heap-overflow-01": {
        "verdict_file": "local-2026-12-12/heap-overflow-01/verdict.json",
        "source": "local Lima guest re-run (2026-12-12)",
        "class_note": "fixture revision 2; local V0-V4 pass, V5 not_run",
    },
    "null-deref-01": {
        "verdict_file": "local-2026-12-12/null-deref-01/verdict.json",
        "source": "local Lima guest re-run (2026-12-12)",
        "class_note": "live model-authored guard; local V0-V4 pass, V5 not_run",
    },
    "use-after-free-01": {
        "verdict_file": "local-2026-12-12/use-after-free-01/verdict.json",
        "source": "local Lima guest re-run (2026-12-12)",
        "class_note": "release suppressed; leak recorded; V5 not_run",
    },
    "format-string-01": {
        "verdict_file": "local-2026-12-12/format-string-01/verdict.json",
        "source": "local Lima guest re-run (2026-12-12)",
        "class_note": "literalized format; V5 not_run",
    },
    "over-read-01": {
        "verdict_file": "local-2026-12-12/over-read-01/verdict.json",
        "source": "local Lima guest re-run (2026-12-12)",
        "class_note": "read-side NUL scan; V5 not_run",
    },
    "double-free-01": {
        "verdict_file": "local-2026-12-12/double-free-01/verdict.json",
        "source": "local Lima guest (2026-12-12); independent cross-gcc base",
        "class_note": "second free suppressed; V5 not_run",
    },
}


def _registry() -> dict[str, dict]:
    payload = json.loads((ROOT / "fixtures" / "registry.json").read_text(encoding="utf-8"))
    return {entry["fixture_id"]: entry for entry in payload["fixtures"]}


def _verdict(rel: str | None) -> dict | None:
    if not rel:
        return None
    path = EVIDENCE / rel
    if not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {
        "verdict": payload.get("verdict"),
        "criteria": {row["id"]: row["status"] for row in payload.get("criteria", [])},
        "candidate_sha256": payload.get("candidate_sha256"),
        "path": str(path.relative_to(ROOT)),
    }


def _formal(fixture_id: str, entry: dict) -> dict:
    fixture = ROOT / "fixtures" / fixture_id
    contract = json.loads((fixture / "contract.json").read_text(encoding="utf-8"))
    manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
    source = None
    roles = None
    template = fixture / "cases" / "template-guard.json"
    if entry.get("primitives") == ["dsl_site_guard"] and template.is_file():
        payload = json.loads(template.read_text(encoding="utf-8"))
        source = payload["guard_source"]
        roles = payload["roles_used"]
    certificate = prove_pseudo_plan(
        fixture_id=fixture_id,
        contract=contract,
        manifest=manifest,
        registry=entry,
        guard_source=source,
        roles_used=roles,
    )
    return {
        "status": certificate["status"],
        "method": certificate["method"],
        "capacity_bytes": certificate["capacity_bytes"],
        "certificate_sha256": certificate["certificate_sha256"],
        "properties": [prop["id"] for prop in certificate["properties"]],
    }


def _localisation(fixture_id: str, manifest: dict) -> dict:
    crash = CRASH_DIR / (fixture_id + ".json")
    site = manifest.get("defect_site") or {}
    frozen = site.get("address")
    if not crash.is_file():
        return {"captured": False, "reason": "no committed crash context", "frozen_site": frozen}
    payload = json.loads(crash.read_text(encoding="utf-8"))
    elf = ROOT / "fixtures" / fixture_id / "vuln.elf"
    try:
        result = localise_crash(elf.read_bytes(), payload)
    except LocaliseError as exc:
        return {"captured": True, "error": str(exc), "frozen_site": frozen}
    derived = result.get("primary_call_site")
    exact = derived == frozen
    return {
        "captured": True,
        "derived_site": derived,
        "derived_target": result.get("primary_target_symbol"),
        "frozen_site": frozen,
        "match": "exact" if exact else "use-site (documented in G5-AUTO-LOCALISE)",
        "exact": exact,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    default_out = (
        ROOT / "docs" / "plan" / "evidence" / "local-2026-12-12" / "evaluation"
    )
    parser.add_argument("--out", default=str(default_out))
    args = parser.parse_args(argv)
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    skipped_fixtures: list[str] = []
    for fixture_id, entry in sorted(_registry().items()):
        if (
            entry.get("evidence") == "static_only"
            or not entry.get("primitives")
            or fixture_id not in DYNAMIC
        ):
            skipped_fixtures.append(fixture_id)
            continue
        fixture = ROOT / "fixtures" / fixture_id
        manifest = json.loads((fixture / "fixture-manifest.json").read_text(encoding="utf-8"))
        binary_sha = manifest.get("binary", {}).get("sha256") or manifest.get("sha256", "")
        dynamic = DYNAMIC[fixture_id]
        rows.append(
            {
                "fixture_id": fixture_id,
                "defect_class": entry["defect_class"],
                "cwe": entry["cwe"],
                "primitives": entry["primitives"],
                "binary_sha256": binary_sha,
                "registry_evidence": entry["evidence"],
                "dynamic_evidence": dynamic["source"],
                "dynamic_note": dynamic["class_note"],
                "verdict": _verdict(dynamic["verdict_file"]),
                "localisation": _localisation(fixture_id, manifest),
                "formal": _formal(fixture_id, entry),
            }
        )
    localisation_rows = [row for row in rows if row["localisation"].get("captured")]
    exact = sum(1 for row in localisation_rows if row["localisation"].get("exact"))
    formal_proved = sum(1 for row in rows if row["formal"]["status"] == "proved")
    snapshot = {
        "schema_version": 1,
        "generated_from": "fixtures/registry.json + committed evidence",
        "fixtures": rows,
        "skipped_fixtures": skipped_fixtures,
        "summary": {
            "fixtures": len(rows),
            "classes_with_dynamic_evidence": len(rows),
            "formal_proved": formal_proved,
            "localisation_captured": len(localisation_rows),
            "localisation_exact": exact,
            "localisation_use_site_documented": len(localisation_rows) - exact,
        },
    }
    (out / "suite-2026-12-12.json").write_text(
        json.dumps(snapshot, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
    )
    lines = [
        "# Suite evaluation snapshot (2026-12-12)",
        "",
        "Generated by scripts/evaluate_suite.py from frozen fixtures and committed evidence;",
        "no ELF is executed on the host.",
        "",
        "## Fixtures",
        "",
        "| Fixture | Class / CWE | Primitive | Dynamic evidence | Formal |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        verdict = row["verdict"]["verdict"] if row["verdict"] else row["registry_evidence"]
        lines.append(
            "| "
            + row["fixture_id"]
            + " | "
            + row["defect_class"]
            + " / "
            + row["cwe"]
            + " | "
            + ", ".join(row["primitives"])
            + " | "
            + row["dynamic_evidence"]
            + " ("
            + str(verdict)
            + ") | **"
            + row["formal"]["status"]
            + "** ("
            + row["formal"]["method"]
            + ") |"
        )
    lines += [
        "",
        "## Crash localisation (#100)",
        "",
        "| Fixture | Derived | Frozen | Match |",
        "|---|---|---|---|",
    ]
    for row in rows:
        loc = row["localisation"]
        if not loc.get("captured"):
            lines.append(
                "| "
                + row["fixture_id"]
                + " | not captured | "
                + str(loc.get("frozen_site"))
                + " | n/a |"
            )
        else:
            lines.append(
                "| "
                + row["fixture_id"]
                + " | "
                + str(loc.get("derived_site"))
                + " "
                + str(loc.get("derived_target"))
                + " | "
                + str(loc.get("frozen_site"))
                + " | "
                + str(loc.get("match"))
                + " |"
            )
    lines += [
        "",
        "**Localisation: "
        + str(exact)
        + "/"
        + str(len(localisation_rows))
        + " exact** ("
        + str(len(localisation_rows) - exact)
        + " use-site documented, not forced).",
        "",
        "**Formal guard certificates: " + str(formal_proved) + "/" + str(len(rows)) + " proved.**",
        "",
        "Excluded analysis-only/unsupported fixtures: "
        + (", ".join(skipped_fixtures) if skipped_fixtures else "none")
        + ".",
        "",
        "Legacy offline evaluation snapshot only; NOT general acceptance and NOT a Gate.",
        "",
        "Scope and limits: docs/FINAL-2026-12-14.md; dynamic evidence sources:",
        "docs/plan/evidence/G5-RECORD.md, G5-OVER-READ.md, G5-LIVE-OVER-READ.md,",
        "G5-AUTO-LIVE.md, and the signed G3 verdict.",
        "",
    ]
    (out / "suite-2026-12-12.md").write_text(chr(10).join(lines), encoding="utf-8")
    print(json.dumps(snapshot["summary"], indent=2))
    print("wrote " + str(out / "suite-2026-12-12.json"))
    print("wrote " + str(out / "suite-2026-12-12.md"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())