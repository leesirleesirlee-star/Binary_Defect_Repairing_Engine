#!/usr/bin/env python3
"""Offline benchmark harness for a corpus of frozen fixture directories.

The repo's six teaching fixtures are the demo corpus; the same layout can host a
real-CVE subset without changing the engine:

  <root>/<fixture_id>/
    contract.json
    fixture-manifest.json
    vuln.elf
    cases/cases.json
    guest/original.json      (optional: enables a verdict)
    guest/candidate.json     (optional)
    edit-manifest.json       (optional)
    crash.json               (optional crash context, or pass --crash-dir)

For every fixture the harness reports localisation, the formal guard certificate
and (when guest evidence is present) the deterministic V0-V5 verdict. It never
executes an ELF on the host.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.analyze.localise import LocaliseError, localise_crash  # noqa: E402
from pipeline.verify.formal_guard import prove_pseudo_plan  # noqa: E402
from pipeline.verify.multiclass import verify_candidate  # noqa: E402

REQUIRED = ("contract.json", "fixture-manifest.json", "vuln.elf")


class CorpusError(Exception):
    """Raised when one corpus entry cannot be analysed."""


def _classify_reject(criteria: dict) -> str | None:
    """Classify a rejected verdict by the failing criterion (frozen protocol)."""
    if criteria.get("V4-static-certificate") == "fail":
        return "certificate"
    if any(
        criteria.get(key) == "fail"
        for key in ("V2-valid-behaviour", "V3-invalid-response")
    ):
        return "cases"
    failing = sorted(key for key, value in criteria.items() if value == "fail")
    return "criteria:" + ",".join(failing) if failing else None


def _hashes(fixture: Path) -> dict:
    """SHA-256 of the frozen inputs, for the corpus manifest."""
    result: dict = {}
    for name in (
        "contract.json",
        "fixture-manifest.json",
        "vuln.elf",
        "cases/cases.json",
    ):
        path = fixture / name
        if path.is_file():
            result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _cost(fixture: Path) -> dict:
    """Optional per-fixture cost record (llm_tokens / guest_seconds / rounds)."""
    path = fixture / "cost.json"
    if not path.is_file():
        return {"measured": False}
    try:
        payload = _load_json(path)
    except CorpusError:
        return {"measured": False}
    return {
        "measured": True,
        "llm_tokens": payload.get("llm_tokens"),
        "guest_seconds": payload.get("guest_seconds"),
        "rounds": payload.get("rounds"),
    }


def _registry_entry(fixture_id: str) -> dict | None:
    registry = ROOT / "fixtures" / "registry.json"
    if not registry.is_file():
        return None
    payload = json.loads(registry.read_text(encoding="utf-8"))
    for entry in payload.get("fixtures", []):
        if entry.get("fixture_id") == fixture_id:
            return entry
    return None


def _load_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CorpusError(f"{path.name}: {exc}") from exc


def _localisation(fixture: Path, manifest: dict, crash_dir: Path | None) -> dict:
    crash_path = fixture / "crash.json"
    if not crash_path.is_file() and crash_dir is not None:
        crash_path = crash_dir / f"{fixture.name}.json"
    if not crash_path.is_file():
        return {"captured": False, "reason": "no crash context"}
    try:
        result = localise_crash((fixture / "vuln.elf").read_bytes(), _load_json(crash_path))
    except LocaliseError as exc:
        return {"captured": True, "error": str(exc)}
    site = manifest.get("defect_site") or {}
    frozen = site.get("address")
    exact = result.get("primary_call_site") == frozen
    return {
        "captured": True,
        "derived_site": result.get("primary_call_site"),
        "derived_target": result.get("primary_target_symbol"),
        "frozen_site": frozen,
        "match": "exact" if exact else "use-site (documented)",
        "exact": exact,
    }


def _formal(fixture: Path, contract: dict, manifest: dict) -> dict:
    entry = _registry_entry(fixture.name) or {
        "defect_class": contract.get("defect_class"),
        "primitives": (manifest.get("repair") or {}).get("primitives", []),
    }
    source = None
    roles = None
    template = fixture / "cases" / "template-guard.json"
    if template.is_file():
        payload = _load_json(template)
        source = payload.get("guard_source")
        roles = payload.get("roles_used")
    certificate = prove_pseudo_plan(
        fixture_id=fixture.name,
        contract=contract,
        manifest=manifest,
        registry=entry,
        guard_source=source,
        roles_used=roles,
    )
    return {
        "status": certificate["status"],
        "method": certificate["method"],
        "reason": certificate.get("reason"),
        "certificate_sha256": certificate.get("certificate_sha256"),
    }


def _verdict(fixture: Path, contract: dict, manifest: dict) -> dict:
    paths = {
        "original": fixture / "guest" / "original.json",
        "candidate": fixture / "guest" / "candidate.json",
        "edit": fixture / "edit-manifest.json",
        "cases": fixture / "cases" / "cases.json",
    }
    missing = [key for key, path in paths.items() if not path.is_file()]
    if missing:
        return {"scored": False, "reason": "missing guest evidence: " + ", ".join(missing)}
    try:
        cases = _load_json(paths["cases"])
        kwargs = {
            "contract": contract,
            "cases": cases,
            "cases_bytes": paths["cases"].read_bytes(),
            "observations": _load_json(paths["candidate"]),
            "manifest": _load_json(paths["edit"]),
            "fixture_manifest": manifest,
            "original_bytes": (fixture / "vuln.elf").read_bytes(),
            "candidate_bytes": (fixture / "candidate.elf").read_bytes()
            if (fixture / "candidate.elf").is_file()
            else None,
            "contract_sha256": __import__("hashlib")
            .sha256((fixture / "contract.json").read_bytes())
            .hexdigest(),
        }
        if kwargs["candidate_bytes"] is None:
            return {"scored": False, "reason": "missing candidate.elf"}
        result = verify_candidate(kwargs, now="2026-12-12T00:00:00Z")
    except Exception as exc:
        return {"scored": False, "error": str(exc)}
    criteria = {row.get("id"): row.get("status") for row in result.get("criteria", [])}
    entry = {
        "scored": True,
        "verdict": result.get("verdict"),
        "criteria": criteria,
    }
    if result.get("verdict") == "rejected":
        entry["reject_reason"] = _classify_reject(criteria)
    return entry


def inspect_fixture(fixture: Path, crash_dir: Path | None) -> dict:
    for name in REQUIRED:
        if not (fixture / name).is_file():
            raise CorpusError(f"{fixture.name}: missing required file {name}")
    contract = _load_json(fixture / "contract.json")
    manifest = _load_json(fixture / "fixture-manifest.json")
    try:
        localisation = _localisation(fixture, manifest, crash_dir)
    except CorpusError as exc:
        localisation = {"captured": True, "error": str(exc)}
    try:
        formal = _formal(fixture, contract, manifest)
    except Exception as exc:
        formal = {"status": "error", "reason": str(exc)}
    try:
        verdict = _verdict(fixture, contract, manifest)
    except CorpusError as exc:
        verdict = {"scored": False, "error": str(exc)}
    return {
        "fixture_id": fixture.name,
        "defect_class": contract.get("defect_class") or manifest.get("defect_class"),
        "cwe": contract.get("cwe") or manifest.get("cwe"),
        "hashes": _hashes(fixture),
        "cost": _cost(fixture),
        "localisation": localisation,
        "formal": formal,
        "verdict": verdict,
    }


def _summary(rows: list[dict]) -> dict:
    captured = [row for row in rows if row["localisation"].get("captured")]
    exact = sum(1 for row in captured if row["localisation"].get("exact"))
    scored = [row for row in rows if row["verdict"].get("scored")]
    verified = sum(
        1 for row in scored if row["verdict"].get("verdict") == "verified_against_stated_criteria"
    )
    rejected = sum(1 for row in scored if row["verdict"].get("verdict") == "rejected")
    unsupported = sum(1 for row in scored if row["verdict"].get("verdict") == "unsupported")
    total = len(rows)
    unmeasured = total - len(scored)
    decided = verified + rejected
    costs = [row["cost"] for row in rows if row["cost"].get("measured")]

    def _mean(key: str) -> float | None:
        if not costs:
            return None
        return round(sum(c[key] for c in costs) / len(costs), 2)

    return {
        "total": total,
        "fixtures": len(rows),
        "formal_proved": sum(1 for row in rows if row["formal"].get("status") == "proved"),
        "localisation_captured": len(captured),
        "localisation_exact": exact,
        "localisation_use_site_documented": len(captured) - exact,
        "verdicts_scored": len(scored),
        "verdicts_verified": verified,
        "verified": verified,
        "rejected": rejected,
        "unsupported": unsupported,
        "unmeasured": unmeasured,
        "repair_rate": round(verified / total, 4) if total else 0.0,
        "unsupported_rate": round(unsupported / total, 4) if total else 0.0,
        "unmeasured_rate": round(unmeasured / total, 4) if total else 0.0,
        "certification_rate": round(verified / decided, 4) if decided else None,
        "cost_per_case": {
            "measured": len(costs),
            "unmeasured": total - len(costs),
            "mean_llm_tokens": _mean("llm_tokens"),
            "mean_guest_seconds": _mean("guest_seconds"),
            "mean_rounds": _mean("rounds"),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(ROOT / "fixtures"))
    parser.add_argument("--crash-dir", default=None)
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    crash_dir = Path(args.crash_dir).resolve() if args.crash_dir else None
    if not root.is_dir():
        print(json.dumps({"status": "error", "reason": f"not a directory: {root}"}))
        return 2
    rows = []
    invalid = []
    for fixture in sorted(root.iterdir()):
        if not fixture.is_dir() or fixture.name.startswith("_"):
            continue
        try:
            rows.append(inspect_fixture(fixture, crash_dir))
        except CorpusError as exc:
            invalid.append({"fixture_id": fixture.name, "error": str(exc)})
    snapshot = {
        "schema_version": 1,
        "corpus_root": str(root),
        "fixtures": rows,
        "invalid": invalid,
        "summary": _summary(rows),
    }
    text = json.dumps(snapshot, indent=2, sort_keys=True) + chr(10)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    print(json.dumps({"summary": snapshot["summary"], "invalid": invalid}, indent=2))
    return 0 if rows else 2


if __name__ == "__main__":
    raise SystemExit(main())
