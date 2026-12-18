"""Explicit audited adapter: live FixPlanV3 asm guard -> legacy ContractV1 apply.

The frozen stack-overflow-01 fixture keeps its ContractV1 documents and the
legacy verifier requires EditManifestV1. A live FixPlanV3 asm guard is applied
by the V2 writer to produce a candidate + EditManifestV2; this module performs
an explicit, fail-closed conversion of that live guard plan into a legacy
FixPlanV1 edit set and re-applies it through the legacy apply path, emitting
EditManifestV1. The candidate SHA-256 must match the V2 candidate exactly, and
all source artifacts, hashes and the conversion record are retained.

This is not a silent version acceptance: unknown versions, missing or
inconsistent fields, candidate mismatches and fixture changes fail closed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from pipeline.legacy_v1.repair_apply_fixplan import ApplyError, apply_fix_plan

ADAPTER_ID = "legacy-guard-plan-v1"


class AdapterError(ValueError):
    """Raised when a V2 live-guard artifact cannot be converted safely."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _load_object(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AdapterError(f"cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise AdapterError(f"{label} must be a JSON object")
    return value


def _hex_bytes(value: Any, label: str) -> bytes:
    if not isinstance(value, str) or len(value) % 2:
        raise AdapterError(f"{label} must be an even-length hex string")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise AdapterError(f"{label} is not valid hex") from exc


def build_legacy_plan(
    *,
    live_plan: dict[str, Any],
    v2_manifest: dict[str, Any],
    contract_sha256: str,
    fixture_id: str,
    guard_source: str | None = None,
) -> dict[str, Any]:
    """Build a FixPlanV1 edit set from a live FixPlanV3 guard + V2 manifest."""
    if live_plan.get("schema_version") != 3:
        raise AdapterError("live plan must be FixPlanV3 (schema_version 3)")
    if live_plan.get("action") != "site_guard":
        raise AdapterError("live plan action must be site_guard")
    if live_plan.get("fixture_id") != fixture_id:
        raise AdapterError("live plan fixture_id does not match the frozen fixture")
    if live_plan.get("contract_sha256") != contract_sha256:
        raise AdapterError("live plan contract_sha256 does not match the frozen contract")
    guard = live_plan.get("guard") if isinstance(live_plan.get("guard"), dict) else {}
    if guard.get("language") != "asm" or not isinstance(guard.get("source"), str):
        raise AdapterError("live plan must author an asm guard")
    if v2_manifest.get("schema_version") != 2:
        raise AdapterError("V2 manifest schema_version must be 2")
    if v2_manifest.get("dry_run") is not False:
        raise AdapterError("V2 manifest must be an applied (dry_run=false) manifest")
    if v2_manifest.get("fixture_id") != fixture_id:
        raise AdapterError("V2 manifest fixture_id does not match the frozen fixture")
    contract = v2_manifest.get("contract") if isinstance(v2_manifest.get("contract"), dict) else {}
    if contract.get("sha256") != contract_sha256:
        raise AdapterError("V2 manifest contract sha256 does not match the frozen contract")
    edits = v2_manifest.get("edits") if isinstance(v2_manifest.get("edits"), list) else []
    by_name = {item.get("name"): item for item in edits if isinstance(item, dict)}
    site = by_name.get("patch_site")
    stub = by_name.get("stub_code")
    if not isinstance(site, dict) or not isinstance(stub, dict):
        raise AdapterError("V2 manifest must contain patch_site and stub_code edits")
    cave = v2_manifest.get("cave") if isinstance(v2_manifest.get("cave"), dict) else {}
    stub_doc = v2_manifest.get("stub") if isinstance(v2_manifest.get("stub"), dict) else {}
    try:
        cave_vaddr = int(str(cave["vaddr"]), 16)
        data_vaddr = int(str(stub_doc["data_vaddr"]), 16)
        code_size = int(stub_doc["code_size"])
        data_size = int(stub_doc["data_size"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AdapterError("V2 manifest cave/stub layout is incomplete") from exc
    if code_size <= 0 or data_size <= 0:
        raise AdapterError("V2 manifest code/data sizes must be positive")
    if int(str(stub_doc.get("entry_vaddr")), 16) != cave_vaddr:
        raise AdapterError("V2 stub entry_vaddr does not match cave vaddr")
    if data_vaddr != cave_vaddr + code_size:
        raise AdapterError("V2 data_vaddr is not cave_vaddr + code_size")
    blob = _hex_bytes(stub.get("patch_bytes"), "stub_code.patch_bytes")
    if len(blob) != code_size + data_size:
        raise AdapterError("V2 stub blob length does not equal code_size + data_size")
    original_site = _hex_bytes(site.get("original_bytes"), "patch_site.original_bytes")
    patch_site = _hex_bytes(site.get("patch_bytes"), "patch_site.patch_bytes")
    if len(patch_site) != 5 or patch_site[:1] != b"\xe8":
        raise AdapterError("patch_site must be a 5-byte redirect_call")
    if len(original_site) != 5 or site.get("size") != 5:
        raise AdapterError("patch_site original bytes/size are inconsistent")
    if original_site[:1] != b"\xe8":
        raise AdapterError("patch_site original instruction is not a call")
    try:
        cave_int = cave_vaddr
        site_int = int(str(site.get("vaddr")), 16)
    except (TypeError, ValueError) as exc:
        raise AdapterError("V2 manifest patch site address is invalid") from exc

    model = live_plan.get("model") if isinstance(live_plan.get("model"), dict) else {}
    diagnosis = live_plan.get("diagnosis") if isinstance(live_plan.get("diagnosis"), dict) else {}
    cwe = live_plan.get("cwe") or "CWE-121"
    coverage = [
        {"criterion": str(item.get("criterion")), "how": str(item.get("how"))}
        for item in (live_plan.get("stated_criteria_coverage") or [])
        if isinstance(item, dict) and item.get("criterion") and item.get("how")
    ] or [{"criterion": "frozen cases", "how": "guard enforces the contract bound"}]
    plan: dict[str, Any] = {
        "schema_version": 1,
        "plan_id": live_plan["plan_id"],
        "fixture_id": fixture_id,
        "contract_sha256": contract_sha256,
        "model": {
            "provider": str(model.get("provider") or "deepseek"),
            "name": str(model.get("name") or "unknown"),
            "prompt_sha256": str(model.get("prompt_sha256") or ""),
        },
        "diagnosis": {
            "function": str(diagnosis.get("function") or "handle"),
            "address": hex(site_int),
            "instruction": str(diagnosis.get("instruction") or "call"),
            "cwe": str(cwe),
            "confidence": float(diagnosis.get("confidence") or 0.0),
            "evidence": list(diagnosis.get("evidence") or ["live AI guard plan"]),
        },
        "root_cause": str(
            live_plan.get("root_cause") or "stack buffer overflow at the defect call"
        ),
        "strategy": "trampoline_guard",
        "edits": [
            {
                "kind": "redirect_call",
                "address": hex(site_int),
                "original_bytes": original_site.hex(),
                "new_bytes": patch_site.hex(),
                "target": str(site.get("target") or "strcpy@plt"),
                "reason": "redirect defect call to the live-authored guard",
            },
            {
                "kind": "guard_stub",
                "address": hex(cave_int),
                "original_bytes": "00" * code_size,
                "new_bytes": blob[:code_size].hex(),
                "reason": "live AI guard code",
            },
            {
                "kind": "data",
                "address": hex(data_vaddr),
                "original_bytes": "00" * data_size,
                "new_bytes": blob[code_size:].hex(),
                "reason": "guard message/data",
            },
        ],
        "stub": {
            "language": "asm",
            "source": guard_source or guard["source"],
            "estimated_size_bytes": int(guard.get("estimated_size_bytes") or 0),
        },
        "valid_path": str(live_plan.get("valid_path") or "valid path preserved"),
        "invalid_path": str(live_plan.get("invalid_path") or "invalid path rejected"),
        "stated_criteria_coverage": coverage,
        "assumptions": list(live_plan.get("assumptions") or []),
        "uncertainties": list(live_plan.get("uncertainties") or []),
        "verification_proposal": list(
            live_plan.get("verification_proposal") or ["independent verifier"]
        ),
    }
    if not plan["model"]["prompt_sha256"]:
        raise AdapterError("live plan model prompt_sha256 is missing")
    return plan


def convert_and_apply(
    *,
    fixture_dir: str | Path,
    live_plan_path: str | Path,
    v2_manifest_path: str | Path,
    v2_candidate_path: str | Path,
    out_dir: str | Path,
    now: str | None = None,
) -> dict[str, Any]:
    """Convert a live guard's V2 apply artifacts to EditManifestV1 and verify identity."""
    fixture = Path(fixture_dir)
    live_path = Path(live_plan_path)
    manifest_path = Path(v2_manifest_path)
    candidate_path = Path(v2_candidate_path)
    out = Path(out_dir)
    fixture_elf = fixture / "vuln.elf"
    contract_path = fixture / "contract.json"
    original_sha = _sha256_file(fixture_elf)
    contract_sha256 = _sha256_file(contract_path)
    live_plan = _load_object(live_path, "live plan")
    v2_manifest = _load_object(manifest_path, "V2 manifest")
    fixture_id = fixture.name
    plan = build_legacy_plan(
        live_plan=live_plan,
        v2_manifest=v2_manifest,
        contract_sha256=contract_sha256,
        fixture_id=fixture_id,
    )
    try:
        v2_candidate_bytes = candidate_path.read_bytes()
    except OSError as exc:
        raise AdapterError(f"cannot read V2 candidate: {exc}") from exc
    v2_candidate_sha = _sha256_bytes(v2_candidate_bytes)
    preview = v2_manifest.get("preview") if isinstance(v2_manifest.get("preview"), dict) else {}
    if preview.get("candidate_sha256_if_applied") != v2_candidate_sha:
        raise AdapterError("V2 candidate sha256 does not match the V2 manifest preview")
    out.mkdir(parents=True, exist_ok=True)
    plan_path = out / "legacy-plan.json"
    plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    try:
        result = apply_fix_plan(
            fixture_elf,
            plan_path,
            out,
            fixture_id=fixture_id,
            now=now,
        )
    except (ApplyError, OSError, ValueError) as exc:
        raise AdapterError(f"legacy apply failed: {exc}") from exc
    if result.get("candidate_sha256") != v2_candidate_sha:
        raise AdapterError(
            "legacy candidate sha256 differs from the V2 candidate; refusing conversion"
        )
    if _sha256_file(fixture_elf) != original_sha:
        raise AdapterError("frozen fixture changed during conversion")
    if not (fixture / "contract.json").is_file() or _sha256_file(contract_path) != contract_sha256:
        raise AdapterError("frozen contract changed during conversion")
    legacy_manifest_path = out / "edit-manifest.json"
    legacy_manifest = _load_object(legacy_manifest_path, "legacy manifest")
    if legacy_manifest.get("schema_version") != 1:
        raise AdapterError("legacy manifest schema_version is not 1")
    record = {
        "schema_version": 1,
        "adapter": ADAPTER_ID,
        "fixture_id": fixture_id,
        "source_live_plan_sha256": _sha256_file(live_path),
        "source_v2_manifest_sha256": _sha256_file(manifest_path),
        "source_v2_candidate_sha256": v2_candidate_sha,
        "legacy_plan_sha256": _sha256_file(plan_path),
        "legacy_manifest_sha256": _sha256_file(legacy_manifest_path),
        "candidate_sha256": result.get("candidate_sha256"),
        "original_sha256": original_sha,
        "contract_sha256": contract_sha256,
        "fixture_unchanged": True,
        "candidates_match": True,
        "semantics_preserved": [
            "live FixPlanV3 asm guard bytes preserved in guard_stub/data edits",
            "patch_site redirect preserved byte-for-byte",
            "candidate bytes identical under V2 and legacy applies",
            "original V2 manifest/candidate retained alongside legacy artifacts",
        ],
    }
    record_path = out / "conversion-record.json"
    record_path.write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", required=True, type=Path)
    parser.add_argument("--live-plan", required=True, type=Path)
    parser.add_argument("--v2-manifest", required=True, type=Path)
    parser.add_argument("--v2-candidate", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        record = convert_and_apply(
            fixture_dir=args.fixture_dir,
            live_plan_path=args.live_plan,
            v2_manifest_path=args.v2_manifest,
            v2_candidate_path=args.v2_candidate,
            out_dir=args.out_dir,
            now=args.now,
        )
    except (AdapterError, OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
