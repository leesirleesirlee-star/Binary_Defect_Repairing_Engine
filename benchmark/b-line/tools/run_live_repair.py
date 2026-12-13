#!/usr/bin/env python3
"""T-D: live repair wiring for B-line prepared cases (real model -> FixPlanV3 -> apply).

One command per case:

    python3 benchmark/b-line/tools/run_live_repair.py \
        --case <case-dir> [--site 0x...] [--target-symbol free@plt] \
        [--valgrind-report report.json] [--model deepseek-flash] \
        [--key-file /path/to/assistant.key] [--out var/bline-live/<id>]

Pipeline:

  vuln.elf + cases.json + optional roles.json / valgrind report json
    -> sanitizer finding (report) or static FindingV2 (site/roles)
    -> expert prompt (build_prompt_from_sanitizer / build_prompt_v3_derived)
    -> real provider call (model / response / prompt_sha256 / tokens recorded)
    -> parse + FixPlanV3 schema validation + identity binding
    -> apply by plan action:
         site_guard       fixture mode: pipeline.repair.apply_plan.apply_guard_plan
                          prepared mode: guard_intent.compile_guard_intent (the
                          model's predicate-IR intent) + RX cave + 5-byte redirect
         bypass_call      NOP5 the call site (5 bytes); the closed "skip" mechanism
         literalize_format
                          replace mechanism: literalize.compile_literalize (the
                          engine-frozen format literal) + cave + 5-byte redirect

The repair mechanism comes only from the sanitizer/router (guard | skip |
replace) or from the frozen case documents' declared primitives; there is no
per-class fallback table (docs/plan/23-generality-path.md section 1).
    -> candidate.elf + edit-manifest.json + cost.json + fix-plan.json + report

The macOS host never executes an ELF. The API key is read from a BRKEY0 key
file (marker line + base64 payload) or DEEPSEEK_API_KEY and is only ever passed
to the provider in memory; it is never written to any file, log or prompt.
Provider failures and invalid plans are recorded honestly, never faked and
never retried silently.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import jsonschema  # noqa: E402

from pipeline.ai.prompt import (  # noqa: E402
    build_prompt_from_sanitizer,
    build_prompt_v3_derived,
)
from pipeline.ai.provider import ProviderError, call_chat, load_fixplan_schema  # noqa: E402
from pipeline.analyze.roles import RoleError, derive_roles  # noqa: E402
from pipeline.analyze.view import build_disassembly_view  # noqa: E402
from pipeline.repair.apply_plan import ApplyPlanError, apply_guard_plan  # noqa: E402
from pipeline.repair.guard_intent import IntentError, compile_guard_intent  # noqa: E402
from pipeline.repair.literalize import LiteralizeError, compile_literalize  # noqa: E402
from pipeline.verify.sanitizer import classify_report  # noqa: E402
from scripts.auto_repair import (  # noqa: E402
    AutoRepairError,
    _capacity_from_cases,
    _cave_and_calls,
    _segments,
    _vaddr_to_offset,
)

NOP5 = b"\x90" * 5
REJECT_MESSAGE = b"ERROR: live-repair guard rejected the input" + bytes([10])

#: The closed repair mechanisms (docs/plan/23-generality-path.md section 1).
MECHANISMS = ("guard", "skip", "replace")

#: Closed mechanism -> required FixPlanV3 action. There is deliberately no
#: per-class primitive table: the sanitizer/router is the only dispatch source
#: (#162) and a mechanism-less case is not forced into one.
MECHANISM_ACTION = {
    "guard": "site_guard",
    "skip": "bypass_call",
    "replace": "literalize_format",
}

#: Legacy primitive names that a *frozen case document* may still declare
#: (contract.allowed_edits.primitives / fixture-manifest.repair.primitives).
#: These are declared corpus data, mapped once to the closed mechanism set.
DECLARED_MECHANISM = {
    "length_guard": "guard",
    "null_guard": "guard",
    "dsl_site_guard": "guard",
    "arithmetic_guard": "guard",
    "divisor_guard": "guard",
    "init_guard": "guard",
    "bypass_call": "skip",
    "format_literalize": "replace",
    "literalize_format": "replace",
}

CASE_ID_RE = re.compile(r"[^a-z0-9-]")


class LiveRepairError(RuntimeError):
    """Raised when the live repair cannot be formed safely."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_text(text: str) -> str:
    return _sha(text.encode("utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def load_api_key(key_file: str | Path | None) -> str | None:
    """Decode a BRKEY0 key file (marker line + base64 payload), never log it."""
    if key_file is None:
        return None
    path = Path(key_file)
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise LiveRepairError("key file is empty: " + str(path))
    if len(lines) >= 2 and lines[0].startswith("BRKEY"):
        payload = lines[1]
    else:
        payload = lines[-1]
    try:
        decoded = base64.b64decode(payload.encode("ascii"), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as exc:
        raise LiveRepairError("cannot decode BRKEY payload: " + str(exc)) from exc
    if not decoded.startswith("sk-"):
        raise LiveRepairError("decoded payload is not an sk- key")
    return decoded


def load_case(case_dir: Path) -> dict[str, Any]:
    """Load one prepared case (or fixture) directory."""
    elf = case_dir / "vuln.elf"
    if not elf.is_file():
        raise LiveRepairError(str(case_dir) + ": no vuln.elf")
    meta: dict[str, Any] = {}
    for name in ("roles.json", "site.json", "site-target-roles.json", "site/target/roles.json"):
        candidate = case_dir / name
        if candidate.is_file():
            meta = json.loads(candidate.read_text(encoding="utf-8"))
            break
    manifest_path = case_dir / "fixture-manifest.json"
    engine_fixture = False
    manifest: dict[str, Any] | None = None
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        site = manifest.get("defect_site") or {}
        if not meta.get("defect_class"):
            meta["defect_class"] = manifest.get("defect_class")
        if not meta.get("cwe"):
            meta["cwe"] = manifest.get("cwe")
        if not meta.get("function"):
            meta["function"] = site.get("function") or "handle"
        if not meta.get("site"):
            meta["site"] = site.get("address")
        if not meta.get("target_symbol"):
            meta["target_symbol"] = site.get("target")
        if site.get("kind"):
            meta["site_kind"] = site.get("kind")
        reserved = manifest.get("reserved_range") or {}
        engine_fixture = bool(
            reserved.get("zero_filled") is True and (case_dir / "contract.json").is_file()
        )
    fixture_mode = engine_fixture

    # The frozen corpus may declare the allowed repair move in its contract
    # and/or fixture manifest (legacy primitive names). Map it once to the
    # closed mechanism set; absence means "no mechanism declared", never a
    # per-class guess.
    contract: dict[str, Any] | None = None
    contract_path = case_dir / "contract.json"
    if contract_path.is_file():
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
    declared_primitives: list[str] = []
    literal_format: str | None = None
    if isinstance(contract, dict):
        allowed = contract.get("allowed_edits")
        if isinstance(allowed, dict):
            raw = allowed.get("primitives")
            if isinstance(raw, list):
                declared_primitives.extend(str(item) for item in raw)
            if isinstance(allowed.get("literal_format"), str):
                literal_format = allowed["literal_format"]
    if isinstance(manifest, dict):
        repair = manifest.get("repair")
        if isinstance(repair, dict):
            raw = repair.get("primitives")
            if isinstance(raw, list):
                declared_primitives.extend(str(item) for item in raw)
            if isinstance(repair.get("literal_format"), str):
                literal_format = literal_format or repair["literal_format"]
    declared_mechanism = None
    for primitive_name in declared_primitives:
        if primitive_name in DECLARED_MECHANISM:
            declared_mechanism = DECLARED_MECHANISM[primitive_name]
            break

    cases_doc: dict[str, Any] | None = None
    for candidate in (case_dir / "cases" / "cases.json", case_dir / "cases.json"):
        if candidate.is_file():
            cases_doc = json.loads(candidate.read_text(encoding="utf-8"))
            break
    valgrind: dict[str, Any] | None = None
    for name in ("valgrind-report.json", "valgrind.json", "sanitizer.json"):
        candidate = case_dir / name
        if candidate.is_file():
            valgrind = json.loads(candidate.read_text(encoding="utf-8"))
            break
    return {
        "dir": case_dir,
        "elf": elf,
        "meta": meta,
        "cases": cases_doc,
        "valgrind": valgrind,
        "fixture_mode": fixture_mode,
        "contract": contract,
        "declared_primitives": declared_primitives,
        "declared_mechanism": declared_mechanism,
        "literal_format": literal_format,
    }


def _resolve_site(
    case: dict[str, Any], args: argparse.Namespace, calls: list[dict], finding: dict[str, Any]
) -> tuple[int, int, str | None]:
    """Return (site_vaddr, target_vaddr, target_symbol) for the chosen call."""
    site = args.site or case["meta"].get("site")
    if not site:
        raise LiveRepairError(
            "no defect site: pass --site or record it in roles.json / fixture-manifest.json"
        )
    site_vaddr = int(site, 16)
    chosen = None
    for call in calls:
        if int(call.get("site", "0x0"), 16) == site_vaddr:
            chosen = call
            break
    if chosen is None:
        raise LiveRepairError(hex(site_vaddr) + " is not a direct CALL in this binary")
    target_symbol = args.target_symbol or args.target or case["meta"].get("target_symbol")
    if not target_symbol:
        target_symbol = chosen.get("target_symbol")
    target_vaddr = int(chosen.get("target", "0x0"), 16)
    if not target_vaddr:
        raise LiveRepairError(hex(site_vaddr) + ": CALL has no decoded target")
    if target_symbol is None:
        raise LiveRepairError(hex(site_vaddr) + ": no target symbol; pass --target-symbol free@plt")
    if finding.get("defect_class") in ("double-free", "use-after-free"):
        base = (target_symbol or "").split("@")[0].lower()
        if "free" not in base and "release" not in base:
            raise LiveRepairError(
                "bypass-class site must call free/release, got " + repr(target_symbol)
            )
    return site_vaddr, target_vaddr, target_symbol


def _roles(case: dict[str, Any], target_symbol: str, defect_class: str) -> dict[str, str]:
    roles = case["meta"].get("roles")
    if isinstance(roles, dict) and roles:
        return {str(key): str(value) for key, value in roles.items()}
    if defect_class in ("double-free", "use-after-free"):
        return {}
    if defect_class == "uncontrolled-format-string":
        return {"destination": "rdi", "source": "rsi"}
    try:
        return dict(derive_roles(target_symbol))
    except RoleError as exc:
        raise LiveRepairError(
            "cannot derive roles for " + repr(target_symbol) + ": " + str(exc)
        ) from exc


def _sanitizer_finding(valgrind: dict[str, Any] | None) -> dict[str, Any] | None:
    if valgrind is None:
        return None
    finding = valgrind.get("finding")
    if isinstance(finding, dict):
        if not isinstance(finding.get("defect_class"), str) or not isinstance(
            finding.get("cwe"), str
        ):
            raise LiveRepairError("valgrind report json: finding has no defect_class/cwe")
        return dict(finding)
    report_text = valgrind.get("report_text") or valgrind.get("report") or valgrind.get("text")
    if not isinstance(report_text, str) or not report_text.strip():
        raise LiveRepairError("valgrind report json has neither finding nor report_text")
    finding = classify_report(report_text)
    if finding.get("status") != "routed":
        raise LiveRepairError(
            "sanitizer report did not route to a supported class: " + str(finding.get("reason"))
        )
    finding["report_text_sha256"] = _sha_text(report_text)
    return finding


def _finding_mechanism(finding: dict[str, Any] | None) -> str | None:
    """Return the closed mechanism carried by a sanitizer finding, if any."""
    if not isinstance(finding, dict):
        return None
    for key in ("mechanism", "primitive"):
        value = finding.get(key)
        if isinstance(value, str) and value in MECHANISMS:
            return value
    return None


def _build_prompt(
    *,
    case: dict[str, Any],
    finding: dict[str, Any] | None,
    view: dict,
    cases_list: list,
    localisation: dict,
    roles: dict[str, str],
    mechanism: str | None,
) -> tuple[dict, str]:
    if finding is not None:
        prompt = build_prompt_from_sanitizer(finding, view, cases_list, localisation)
        return prompt, "build_prompt_from_sanitizer"
    meta = case["meta"]
    static_finding = {
        "defect_class": meta.get("defect_class"),
        "cwe": meta.get("cwe"),
        "function": meta.get("function") or localisation.get("function") or "handle",
        "address": localisation.get("primary_call_site"),
        "instruction": localisation.get("instruction"),
        "roles": meta.get("roles") or roles,
        "mechanism": mechanism,
        "primitive": mechanism,
        "status": "confirmed_by_analysis",
        "evidence": [
            "the defect site is a 5-byte CALL at "
            + str(localisation.get("primary_call_site"))
            + " decoded from the disassembly view",
        ],
    }
    if not isinstance(static_finding["defect_class"], str) or not isinstance(
        static_finding["cwe"], str
    ):
        raise LiveRepairError(
            "no sanitizer report and roles.json has no defect_class/cwe for the static prompt"
        )
    prompt = build_prompt_v3_derived(static_finding, view, cases_list, localisation)
    return prompt, "build_prompt_v3_derived"


def _bind_plan(
    plan: dict,
    *,
    case_id: str,
    defect_class: str,
    cwe: str,
    contract_sha256: str,
    model: str,
    provider_name: str,
    prompt_sha256: str,
    response_sha256: str,
) -> dict:
    """Overwrite identity fields with toolchain-trusted values (model guesses them)."""
    plan["schema_version"] = 3
    plan["plan_id"] = plan.get("plan_id") or ("plan-" + response_sha256[:12])
    plan["fixture_id"] = case_id
    plan["defect_class"] = defect_class
    plan["cwe"] = cwe
    plan["contract_sha256"] = contract_sha256
    plan["model"] = {
        "provider": provider_name,
        "name": model,
        "prompt_sha256": prompt_sha256,
    }
    return plan


def _contract_sha(case: dict[str, Any]) -> str:
    contract = case["dir"] / "contract.json"
    if contract.is_file():
        return _sha(contract.read_bytes())
    if case["cases"] is not None:
        return _sha_text(json.dumps(case["cases"], sort_keys=True, separators=(",", ":")))
    return _sha(case["elf"].read_bytes())


def _edits_manifest(
    *,
    case_id: str,
    action: str,
    plan_id: str,
    original: bytes,
    candidate: bytes,
    edits: list[dict],
) -> dict:
    return {
        "schema_version": 1,
        "kind": "b-line-live-repair",
        "case_id": case_id,
        "plan_id": plan_id,
        "action": action,
        "original_sha256": _sha(original),
        "candidate_sha256": _sha(candidate),
        "edits": edits,
        "executed_on_host": False,
    }


def _check_call_site(candidate: bytearray, site_offset: int, site_vaddr: int) -> None:
    if bytes(candidate[site_offset : site_offset + 1]) != b"\xe8":
        raise LiveRepairError(hex(site_vaddr) + " is not a 5-byte direct CALL")


def _patch_bypass(*, data: bytes, site_vaddr: int) -> tuple[bytes, list[dict]]:
    segments = _segments(data)
    site_offset = _vaddr_to_offset(site_vaddr, segments)
    candidate = bytearray(data)
    _check_call_site(candidate, site_offset, site_vaddr)
    pre = bytes(candidate[site_offset : site_offset + 5])
    candidate[site_offset : site_offset + 5] = NOP5
    edits = [
        {
            "offset": site_offset,
            "length": 5,
            "preimage": pre.hex(),
            "postimage": NOP5.hex(),
            "purpose": "skip: bypass the call at " + hex(site_vaddr),
        }
    ]
    return bytes(candidate), edits


def _patch_stub_redirect(
    *,
    data: bytes,
    site_vaddr: int,
    cave: dict,
    stub_blob: bytes,
    purpose: str,
) -> tuple[bytes, list[dict]]:
    """Write one compiled stub into the RX cave and redirect the CALL to it."""
    segments = _segments(data)
    site_offset = _vaddr_to_offset(site_vaddr, segments)
    cave_vaddr = int(cave["start_vaddr"], 16)
    cave_offset = _vaddr_to_offset(cave_vaddr, segments)
    cave_size = int(cave.get("size_bytes") or 0)
    if cave_size and len(stub_blob) > cave_size:
        raise LiveRepairError(
            "stub " + str(len(stub_blob)) + " bytes exceeds the " + str(cave_size) + "-byte cave"
        )
    if cave_offset + len(stub_blob) > len(data):
        raise LiveRepairError("cave candidate is outside the file")
    displacement = cave_vaddr - (site_vaddr + 5)
    if not -(2**31) <= displacement < 2**31:
        raise LiveRepairError("call-site redirect is out of rel32 range")
    candidate = bytearray(data)
    _check_call_site(candidate, site_offset, site_vaddr)
    pre_site = bytes(candidate[site_offset : site_offset + 5])
    pre_stub = bytes(data[cave_offset : cave_offset + len(stub_blob)])
    candidate[cave_offset : cave_offset + len(stub_blob)] = stub_blob
    candidate[site_offset] = 0xE8
    candidate[site_offset + 1 : site_offset + 5] = displacement.to_bytes(4, "little", signed=True)
    edits = [
        {
            "offset": cave_offset,
            "length": len(stub_blob),
            "preimage": pre_stub.hex(),
            "postimage": stub_blob.hex(),
            "purpose": purpose + " at cave " + hex(cave_vaddr),
        },
        {
            "offset": site_offset,
            "length": 5,
            "preimage": pre_site.hex(),
            "postimage": bytes(candidate[site_offset : site_offset + 5]).hex(),
            "purpose": "redirect the call at " + hex(site_vaddr) + " to the cave",
        },
    ]
    return bytes(candidate), edits


def _write_direct_candidate(
    *,
    out: Path,
    case_id: str,
    action: str,
    plan_id: str,
    data: bytes,
    candidate_bytes: bytes,
    edits: list[dict],
) -> dict[str, str]:
    (out / "candidate.elf").write_bytes(candidate_bytes)
    manifest = _edits_manifest(
        case_id=case_id,
        action=action,
        plan_id=plan_id,
        original=data,
        candidate=candidate_bytes,
        edits=edits,
    )
    _write_json(out / "edit-manifest.json", manifest)
    return {
        "candidate_sha256": _sha(candidate_bytes),
        "manifest_sha256": _sha_text(json.dumps(manifest, sort_keys=True, separators=(",", ":"))),
    }


def _finding_v3(
    *,
    case_id: str,
    defect_class: str,
    cwe: str,
    site_vaddr: int,
    target_symbol: str | None,
    target_vaddr: int,
    roles: dict[str, str],
    view: dict,
    parameters: dict[str, Any],
) -> dict:
    class_evidence = [
        {"label": "site", "value": hex(site_vaddr)},
        {
            "label": "call target",
            "value": (target_symbol or "") + " (" + hex(target_vaddr) + ")",
        },
        {"label": "class", "value": defect_class},
    ]
    for key, value in parameters.items():
        if isinstance(value, (int, str, bool)):
            class_evidence.append({"label": key, "value": str(value)})
    return {
        "schema_version": 3,
        "fixture_id": case_id,
        "defect_class": defect_class,
        "cwe": cwe,
        "function": "handle",
        "address": hex(site_vaddr),
        "instruction": "call " + (target_symbol or hex(target_vaddr)),
        "confidence": 1.0,
        "status": "confirmed_by_analysis",
        "evidence": [
            "the defect site is a 5-byte CALL at "
            + hex(site_vaddr)
            + " decoded from the disassembly view",
        ],
        "view_sha256": _sha_text(json.dumps(view, sort_keys=True, separators=(",", ":"))),
        "class_evidence": class_evidence,
        "roles": roles,
        "notes": "Synthesized by run_live_repair from the prepared case inputs; not a verdict.",
    }


def run(args: argparse.Namespace) -> dict[str, Any]:
    case_dir = Path(args.case)
    case = load_case(case_dir)
    case_id = case["dir"].name
    if not CASE_ID_RE.sub("", case_id) or case_id != CASE_ID_RE.sub("-", case_id.lower()):
        case_id = CASE_ID_RE.sub("-", case_id.lower()).strip("-") or "case"
    site_kind = case["meta"].get("site_kind")
    if site_kind not in (None, "call"):
        report_early: dict[str, Any] = {
            "schema_version": 1,
            "case_id": case_id,
            "case_dir": str(case["dir"]),
            "defect_class": case["meta"].get("defect_class"),
            "cwe": case["meta"].get("cwe"),
            "site": case["meta"].get("site"),
            "site_kind": site_kind,
            "status": "unsupported_site_kind",
            "error": (
                "defect site kind is "
                + repr(site_kind)
                + "; this live tool only patches direct CALL sites - the non-call "
                "instruction-guard apply path exists in pipeline.repair.apply_plan "
                "but is not wired into the B-line live driver yet (recorded blocker)"
            ),
            "executed_on_host": False,
        }
        out_early = Path(args.out)
        out_early.mkdir(parents=True, exist_ok=True)
        _write_json(out_early / "repair-report.json", report_early)
        print(json.dumps(report_early, indent=2, sort_keys=True))
        return report_early
    data = case["elf"].read_bytes()
    original_sha = _sha(data)
    caves, calls = _cave_and_calls(data)
    view = build_disassembly_view(case["elf"])

    valgrind_doc = case["valgrind"]
    if args.valgrind_report:
        valgrind_doc = json.loads(Path(args.valgrind_report).read_text(encoding="utf-8"))
    finding = _sanitizer_finding(valgrind_doc)
    defect_class = (finding or {}).get("defect_class") or case["meta"].get("defect_class")
    cwe = (finding or {}).get("cwe") or case["meta"].get("cwe")
    if not isinstance(defect_class, str) or not isinstance(cwe, str):
        raise LiveRepairError("no defect_class/cwe: add roles.json or a valgrind report")

    site_vaddr, target_vaddr, target_symbol = _resolve_site(case, args, calls, finding or {})
    roles = _roles(case, target_symbol, defect_class)
    cases_doc = case["cases"]
    cases_list = list(cases_doc.get("cases", [])) if isinstance(cases_doc, dict) else []
    localisation = {
        "primary_call_site": hex(site_vaddr),
        "primary_target_symbol": target_symbol,
        "call_site": hex(site_vaddr),
        "instruction": "call " + (target_symbol or hex(target_vaddr)),
        "function": case["meta"].get("function") or "handle",
    }
    mechanism = _finding_mechanism(finding) or case.get("declared_mechanism")
    expected_action = MECHANISM_ACTION.get(mechanism) if mechanism else None
    prompt, builder = _build_prompt(
        case=case,
        finding=finding,
        view=view,
        cases_list=cases_list,
        localisation=localisation,
        roles=roles,
        mechanism=mechanism,
    )
    capacity = None
    if defect_class in ("heap-buffer-overflow", "stack-buffer-overflow"):
        capacity = _capacity_from_cases(cases_doc or {"cases": []}, args.capacity)
    parameters: dict[str, int] = {}
    if capacity:
        parameters["capacity_bytes"] = int(capacity)
    contract_sha256 = _contract_sha(case)
    report: dict[str, Any] = {
        "schema_version": 1,
        "case_id": case_id,
        "case_dir": str(case["dir"]),
        "fixture_mode": case["fixture_mode"],
        "defect_class": defect_class,
        "cwe": cwe,
        "site": hex(site_vaddr),
        "target_symbol": target_symbol,
        "target": hex(target_vaddr),
        "roles": roles,
        "mechanism": mechanism,
        "expected_action": expected_action,
        "declared_primitives": case.get("declared_primitives"),
        "declared_literal_format": case.get("literal_format"),
        "site_kind": site_kind,
        "prompt_builder": builder,
        "prompt_sha256": prompt["prompt_sha256"],
        "original_sha256": original_sha,
        "executed_on_host": False,
    }

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    if (out / "candidate.elf").exists():
        raise LiveRepairError(str(out / "candidate.elf") + " already exists; refuse to overwrite")
    _write_json(out / "prompt.json", {"system": prompt["system"], "user": prompt["user"]})
    if args.dry_run:
        report["status"] = "dry_run"
        _write_json(out / "repair-report.json", report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return report

    api_key = load_api_key(args.key_file) or os.environ.get("DEEPSEEK_API_KEY")
    if not api_key:
        raise LiveRepairError("no API key: pass --key-file or set DEEPSEEK_API_KEY")
    model = args.model or "deepseek-flash"
    try:
        response = call_chat(prompt["system"], prompt["user"], api_key, model)
    except ProviderError as exc:
        report.update(
            {
                "status": "provider_error",
                "error": str(exc)[:500],
                "model": model,
            }
        )
        _write_json(out / "repair-report.json", report)
        _write_json(
            out / "cost.json",
            {
                "model": None,
                "model_id": None,
                "model_requested": model,
                "prompt_sha256": prompt["prompt_sha256"],
                "response_sha256": None,
                "tokens": {"prompt": None, "completion": None, "total": None},
                "rounds": 1,
                "guest_seconds": None,
            },
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return report

    usage = response.get("usage") if isinstance(response, dict) else None
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    response_sha = _sha_text(content) if isinstance(content, str) else None
    response_model = response.get("model") if isinstance(response, dict) else None
    report["model"] = response_model or model
    report["response_sha256"] = response_sha
    report["tokens"] = {
        "prompt": (usage or {}).get("prompt_tokens"),
        "completion": (usage or {}).get("completion_tokens"),
        "total": (usage or {}).get("total_tokens"),
    }
    _write_json(
        out / "cost.json",
        {
            "model": response_model,
            "model_id": response_model,
            "model_requested": model,
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": response_sha,
            "prompt_builder": builder,
            "tokens": report["tokens"],
            "rounds": 1,
            "guest_seconds": None,
        },
    )

    plan: dict | None = None
    if isinstance(content, str):
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                plan = parsed
        except json.JSONDecodeError:
            plan = None
    schema_valid = False
    if isinstance(plan, dict):
        try:
            plan = _bind_plan(
                plan,
                case_id=case_id,
                defect_class=defect_class,
                cwe=cwe,
                contract_sha256=contract_sha256,
                model=model,
                provider_name="deepseek",
                prompt_sha256=prompt["prompt_sha256"],
                response_sha256=response_sha or "",
            )
            jsonschema.validate(plan, load_fixplan_schema(3))
            schema_valid = True
        except jsonschema.ValidationError as exc:
            plan = None
            report["schema_error"] = exc.message[:300]
    report["schema_valid"] = schema_valid
    if not schema_valid or plan is None:
        report["status"] = "rejected_plan_invalid"
        report["error"] = report.get("schema_error") or "provider response is not a FixPlanV3"
        _write_json(out / "repair-report.json", report)
        _write_json(out / "response.txt", content or "")
        print(json.dumps(report, indent=2, sort_keys=True))
        return report

    _write_json(out / "fix-plan.json", plan)
    _write_json(out / "response.txt", content or "")

    action = plan.get("action")
    report["action"] = action
    report["plan_id"] = plan.get("plan_id")
    report["mechanism_mismatch"] = bool(expected_action and action != expected_action)
    if expected_action and action != expected_action:
        report["status"] = "rejected_mechanism_mismatch"
        report["error"] = (
            "plan action "
            + repr(action)
            + " does not match the routed mechanism "
            + repr(mechanism)
            + " (expected "
            + repr(expected_action)
            + ")"
        )
        _write_json(out / "repair-report.json", report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return report
    # New plans must author the predicate-IR intent (#169); the legacy asm
    # dialect stays available only through the frozen fixture-mode path.
    if action == "site_guard" and not case["fixture_mode"]:
        language = (plan.get("guard") or {}).get("language")
        if language != "intent":
            report["status"] = "rejected_plan_language"
            report["error"] = (
                "site_guard plan must use guard.language='intent' (predicate IR); got "
                + repr(language)
            )
            _write_json(out / "repair-report.json", report)
            print(json.dumps(report, indent=2, sort_keys=True))
            return report
    diagnosis = plan.get("diagnosis") or {}
    if diagnosis.get("address") and str(diagnosis.get("address")) != hex(site_vaddr):
        report["status"] = "rejected_site_mismatch"
        report["error"] = (
            "plan diagnosis.address "
            + str(diagnosis.get("address"))
            + " does not match the chosen site "
            + hex(site_vaddr)
        )
        _write_json(out / "repair-report.json", report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return report

    guard = plan.get("guard") if isinstance(plan.get("guard"), dict) else {}
    guard_source = guard.get("source") if action == "site_guard" else None
    try:
        if action == "site_guard" and case["fixture_mode"]:
            finding_doc = _finding_v3(
                case_id=case_id,
                defect_class=defect_class,
                cwe=cwe,
                site_vaddr=site_vaddr,
                target_symbol=target_symbol,
                target_vaddr=target_vaddr,
                roles=roles,
                view=view,
                parameters=parameters,
            )
            _write_json(out / "finding-v3.json", finding_doc)
            apply_result = apply_guard_plan(
                case["dir"], out / "fix-plan.json", out / "finding-v3.json", out
            )
            candidate_bytes = (out / "candidate.elf").read_bytes()
            manifest_bytes = (out / "edit-manifest.json").read_bytes()
            report["status"] = "candidate_written"
            report["candidate_sha256"] = apply_result.get("candidate_sha256")
            report["manifest_sha256"] = _sha(manifest_bytes)
        elif action == "bypass_call":
            candidate_bytes, edits = _patch_bypass(data=data, site_vaddr=site_vaddr)
            report.update(
                _write_direct_candidate(
                    out=out,
                    case_id=case_id,
                    action=action,
                    plan_id=plan["plan_id"],
                    data=data,
                    candidate_bytes=candidate_bytes,
                    edits=edits,
                )
            )
            report["status"] = "candidate_written"
        elif action == "site_guard":
            if not isinstance(guard_source, str) or not guard_source.strip():
                raise LiveRepairError("site_guard plan requires guard.source")
            if not caves:
                raise LiveRepairError("no RX zero cave candidate for the guard redirect")
            cave = caves[0]
            stub = compile_guard_intent(
                guard_source,
                operand_map=roles,
                parameters=parameters,
                entry_vaddr=int(cave["start_vaddr"], 16),
                target_vaddr=target_vaddr,
                message=REJECT_MESSAGE,
            )
            candidate_bytes, edits = _patch_stub_redirect(
                data=data,
                site_vaddr=site_vaddr,
                cave=cave,
                stub_blob=stub.blob,
                purpose="model-authored guard (predicate IR)",
            )
            report.update(
                _write_direct_candidate(
                    out=out,
                    case_id=case_id,
                    action=action,
                    plan_id=plan["plan_id"],
                    data=data,
                    candidate_bytes=candidate_bytes,
                    edits=edits,
                )
            )
            report["status"] = "candidate_written"
        elif action == "literalize_format":
            if not caves:
                raise LiveRepairError("no RX zero cave candidate for the replace redirect")
            cave = caves[0]
            stub = compile_literalize(
                case.get("literal_format"),
                entry_vaddr=int(cave["start_vaddr"], 16),
                target_vaddr=target_vaddr,
            )
            candidate_bytes, edits = _patch_stub_redirect(
                data=data,
                site_vaddr=site_vaddr,
                cave=cave,
                stub_blob=stub.blob,
                purpose="model-authored replace (literalized format)",
            )
            report.update(
                _write_direct_candidate(
                    out=out,
                    case_id=case_id,
                    action=action,
                    plan_id=plan["plan_id"],
                    data=data,
                    candidate_bytes=candidate_bytes,
                    edits=edits,
                )
            )
            report["status"] = "candidate_written"
        else:
            raise LiveRepairError("unsupported plan action " + repr(action))
    except (ApplyPlanError, IntentError, LiteralizeError, LiveRepairError, AutoRepairError) as exc:
        report["status"] = "apply_failed"
        report["error"] = str(exc)[:500]
        _write_json(out / "repair-report.json", report)
        print(json.dumps(report, indent=2, sort_keys=True))
        return report

    _write_json(out / "repair-report.json", report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True, type=Path)
    parser.add_argument("--site", default=None, help="call-site vaddr, e.g. 0x401432")
    parser.add_argument("--target-symbol", default=None, help="callee symbol, e.g. free@plt")
    parser.add_argument("--target", default=None, help="callee vaddr (fallback when symbol absent)")
    parser.add_argument("--valgrind-report", default=None, type=Path)
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", default=None, type=Path)
    parser.add_argument("--capacity", type=int, default=None)
    parser.add_argument("--out", default="var/bline-live", type=Path)
    parser.add_argument(
        "--dry-run", action="store_true", help="assemble the prompt only, no provider call"
    )
    args = parser.parse_args(argv)
    try:
        result = run(args)
    except (LiveRepairError, OSError, json.JSONDecodeError, ValueError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)[:500]}))
        return 2
    return (
        0
        if result.get("status")
        in (
            "dry_run",
            "candidate_written",
            "rejected_plan_invalid",
            "rejected_site_mismatch",
            "unsupported_mechanism",
            "provider_error",
            "apply_failed",
        )
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
