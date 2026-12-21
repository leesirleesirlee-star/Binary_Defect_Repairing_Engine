#!/usr/bin/env python3
"""#215 universality: run the full B-line Juliet corpus through the complete pipeline.

Runnable prepared cases (16: CWE-121 x2, CWE-122 x2, CWE-125 x2, CWE-134 x10) get:
  router/mechanism decision -> real provider authoring (FixPlanV3, predicate-IR for
  guard classes) -> prepared apply (guard: cave-free instruction guard via
  apply_instruction_guard; replace: reused verified in-place CWE-134 candidates from
  the refrozen-corpus run) -> guest original+candidate -> frozen case oracle.
Non-runnable corpus records (25: CWE-121 x5, CWE-122 x5, CWE-125 x5, CWE-416 x5,
CWE-476 x5) are reported as unsupported with their frozen structural reason.
The 25 unsupported records are not in the gate denominator; the gate is the only
acceptance authority for the runnable paired split.

The host never executes an ELF. The API key is decoded in memory and injected as
DEEPSEEK_API_KEY only; it is never written to any file or evidence artefact.
"""

# ruff: noqa: E501
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import jsonschema  # noqa: E402

from pipeline.ai.prompt import build_prompt_v3_derived  # noqa: E402
from pipeline.ai.provider import call_chat, load_fixplan_schema  # noqa: E402
from pipeline.analyze.view import build_disassembly_view  # noqa: E402
from pipeline.evolve.gate import apply_gate, evaluate_gate, new_ledger  # noqa: E402
from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard  # noqa: E402
from pipeline.repair.guard_intent import IntentError, lower_intent_to_lines  # noqa: E402
from pipeline.verify.case_oracle import verify_cases_only  # noqa: E402

CORPUS = ROOT / "benchmark" / "b-line" / "cases"
REFROZEN = (
    ROOT
    / "benchmark"
    / "b-line"
    / "summary"
    / "2026-12-13-generality"
    / "live"
    / "inplace-2026-12-13"
    / "cases-refrozen"
)
DEFAULT_OUT = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-13-universality"
BASELINE = DEFAULT_OUT / "baseline" / "cases"
NOW = "2026-12-13T00:00:00Z"
LEDGER_NAME = "b-line-universality-2026-12-13"
HOLDOUT_ID = "b-line-universality-stratified-2026-12-13"
REJECT_MESSAGE = b"ERROR: Array index is out-of-bounds" + bytes([10])
CLASS_CWE = {
    "stack-buffer-overflow": "CWE-121",
    "heap-buffer-overflow": "CWE-122",
    "buffer-over-read": "CWE-125",
    "uncontrolled-format-string": "CWE-134",
    "use-after-free": "CWE-416",
    "null-pointer-dereference": "CWE-476",
}
CWE_CLASS = {value: key for key, value in CLASS_CWE.items()}
PARAMETERS = {"bound": 10, "array_bytes": 40, "element_bytes": 4}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def load_tools() -> Any:
    path = ROOT / "benchmark" / "b-line" / "tools" / "run_bline_case.py"
    spec = importlib.util.spec_from_file_location("run_bline_case_u215", path)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load benchmark/b-line/tools/run_bline_case.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def inventory() -> tuple[list[dict], list[dict]]:
    runnable = []
    unsupported = []
    for case_dir in sorted(CORPUS.iterdir()):
        if not case_dir.is_dir() or case_dir.name.startswith("_"):
            continue
        cid = case_dir.name
        manifest_path = case_dir / "fixture-manifest.json"
        cases_path = case_dir / "cases" / "cases.json"
        if manifest_path.is_file() and cases_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            site = manifest.get("defect_site") or {}
            runnable.append(
                {
                    "case_id": cid,
                    "defect_class": manifest.get("defect_class"),
                    "cwe": manifest.get("cwe"),
                    "site_kind": site.get("kind"),
                    "site_address": site.get("address"),
                    "target": site.get("target"),
                    "instruction": site.get("instruction"),
                    "roles": site.get("roles") or {},
                    "cases_sha256": sha256_file(cases_path),
                    "vuln_elf_sha256": sha256_file(case_dir / "vuln.elf"),
                }
            )
        elif (case_dir / "unsupported.json").is_file():
            doc = json.loads((case_dir / "unsupported.json").read_text(encoding="utf-8"))
            cid_cwe = None
            for token in cid.split("-"):
                key = token.upper().replace("CWE", "CWE-")
                if key in CWE_CLASS:
                    cid_cwe = key
                    break
            unsupported.append(
                {
                    "case_id": cid,
                    "defect_class": CWE_CLASS.get(cid_cwe or "", "unknown"),
                    "cwe": cid_cwe,
                    "reason": str(doc.get("unsupported_reason") or "")[:400],
                    "evidence": str(case_dir / "unsupported.json"),
                    "vuln_elf_sha256": sha256_file(case_dir / "vuln.elf")
                    if (case_dir / "vuln.elf").is_file()
                    else None,
                }
            )
    return runnable, unsupported


def bind_plan(
    plan: dict,
    *,
    case_id: str,
    defect_class: str,
    cwe: str,
    contract_sha: str,
    model: str,
    prompt_sha: str,
    response_sha: str,
) -> dict:
    plan = dict(plan)
    plan["schema_version"] = 3
    plan["plan_id"] = plan.get("plan_id") or ("plan-" + response_sha[:12])
    plan["fixture_id"] = case_id.lower().replace("_", "-")
    plan["defect_class"] = defect_class
    plan["cwe"] = cwe
    plan["contract_sha256"] = contract_sha
    plan["model"] = {"provider": "deepseek", "name": model, "prompt_sha256": prompt_sha}
    return plan


def guardian_localisation(case: dict, row: dict) -> dict:
    site = {}
    manifest = case.get("fixture_manifest") or {}
    if isinstance(manifest, dict):
        site = manifest.get("defect_site") or {}
    return {
        "primary_call_site": row["site_address"],
        "instruction": row.get("instruction") or "",
        "function": site.get("function") or "handle",
        "defect_site_kind": row.get("site_kind"),
        "defect_site_roles": row.get("roles") or {},
        "parameters": PARAMETERS,
    }


def author_guard(
    case: dict, row: dict, *, api_key: str, model: str, out_dir: Path, reuse: bool = False
) -> dict:
    view = build_disassembly_view(case["case_dir"] / "vuln.elf")
    instructions = list(view.get("instructions") or [])
    site_addr = int(str(row.get("site_address") or "0x0"), 16)
    index = next(
        (
            i
            for i, insn in enumerate(instructions)
            if int(str(insn.get("address")), 16) >= site_addr
        ),
        len(instructions) // 2,
    )
    lo = max(0, index - 40)
    hi = min(len(instructions), index + 12)
    trimmed = dict(view)
    trimmed["instructions"] = instructions[lo:hi]
    trimmed["instructions_window"] = {"from": lo, "to": hi, "site_index": index - lo}
    view = trimmed
    cases_list = list((case.get("cases_doc") or {}).get("cases") or [])
    finding = {
        "defect_class": row["defect_class"],
        "cwe": row["cwe"],
        "function": ((case.get("fixture_manifest") or {}).get("defect_site") or {}).get("function")
        or "handle",
        "address": row["site_address"],
        "instruction": row.get("instruction") or "",
        "roles": {"destination": "eax", "source": "rbp"},
        "parameters": PARAMETERS,
        "status": "confirmed_by_analysis",
        "evidence": [
            "defect site is a "
            + str(row.get("site_kind"))
            + " instruction at "
            + str(row.get("site_address"))
            + " decoded from the disassembly view"
        ],
    }
    localisation = guardian_localisation(case, row)
    site_kind = str(row.get("site_kind") or "")
    if site_kind == "store":
        localisation["site_kind_guidance"] = (
            "the defect site is a store: at the reject point the destination register holds "
            "the computed element pointer, not the index; the guard predicate must read the "
            "index value from its stack slot (a memory operand with base=source and the "
            "displacement shown by the preceding load in the disassembly window) and compare "
            "it with the bound parameter"
        )
    elif site_kind == "load":
        localisation["site_kind_guidance"] = (
            "the defect site is a load: the displaced load writes the index into the "
            "destination register; a predicate comparing destination with 0/bound is valid"
        )
    prompt = build_prompt_v3_derived(finding, view, cases_list, localisation)
    saved_authoring = out_dir / "authoring.json"
    saved_plan = out_dir / "fix-plan.json"
    if reuse and saved_authoring.is_file():
        saved = json.loads(saved_authoring.read_text(encoding="utf-8"))
        if saved.get("prompt_sha256") == prompt["prompt_sha256"]:
            response_path = out_dir / "response.txt"
            candidate_plan = None
            if saved_plan.is_file():
                try:
                    candidate_plan = json.loads(saved_plan.read_text(encoding="utf-8"))
                except json.JSONDecodeError:
                    candidate_plan = None
            if candidate_plan is None and response_path.is_file():
                try:
                    parsed = json.loads(response_path.read_text(encoding="utf-8"))
                    if isinstance(parsed, dict):
                        candidate_plan = parsed
                except json.JSONDecodeError:
                    candidate_plan = None
            if isinstance(candidate_plan, dict):
                try:
                    plan = bind_plan(
                        candidate_plan,
                        case_id=case["case_id"],
                        defect_class=row["defect_class"],
                        cwe=row["cwe"],
                        contract_sha=sha256_file(case["case_dir"] / "contract.json"),
                        model=model,
                        prompt_sha=prompt["prompt_sha256"],
                        response_sha=sha256_file(response_path),
                    )
                    jsonschema.validate(plan, load_fixplan_schema(3))
                    write_json(out_dir / "fix-plan.json", plan)
                    write_json(
                        out_dir / "prompt.json",
                        {"system": prompt["system"], "user": prompt["user"]},
                    )
                    write_json(
                        out_dir / "authoring.json",
                        {
                            "case_id": case["case_id"],
                            "prompt_sha256": prompt["prompt_sha256"],
                            "response_sha256": sha256_file(response_path),
                            "plan_valid": True,
                            "error": None,
                            "tokens": saved.get("tokens"),
                            "rebound_from_recorded_response": True,
                        },
                    )
                    return {
                        "prompt": prompt,
                        "plan": plan,
                        "error": None,
                        "tokens": saved.get("tokens"),
                        "plan_path": out_dir / "fix-plan.json",
                        "reused": True,
                    }
                except jsonschema.ValidationError:
                    pass
    write_json(out_dir / "prompt.json", {"system": prompt["system"], "user": prompt["user"]})
    started = time.monotonic()
    response = call_chat(prompt["system"], prompt["user"], api_key, model)
    wall = round(time.monotonic() - started, 3)
    content = None
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    response_sha = sha256_bytes((content or "").encode("utf-8"))
    (out_dir / "response.txt").write_text(content or "", encoding="utf-8")
    usage = response.get("usage") if isinstance(response, dict) else None
    tokens = {
        "prompt": (usage or {}).get("prompt_tokens"),
        "completion": (usage or {}).get("completion_tokens"),
        "total": (usage or {}).get("total_tokens"),
    }
    write_json(
        out_dir / "cost.json",
        {"model": model, "wall_seconds": wall, "llm_tokens": tokens, "rounds": 1, "retries": 0},
    )
    plan = None
    error = None
    try:
        parsed = json.loads(content or "")
        if isinstance(parsed, dict):
            plan = bind_plan(
                parsed,
                case_id=case["case_id"],
                defect_class=row["defect_class"],
                cwe=row["cwe"],
                contract_sha=sha256_file(case["case_dir"] / "contract.json"),
                model=model,
                prompt_sha=prompt["prompt_sha256"],
                response_sha=response_sha,
            )
            jsonschema.validate(plan, load_fixplan_schema(3))
    except (json.JSONDecodeError, jsonschema.ValidationError) as exc:
        plan = None
        error = str(exc)[:300]
    write_json(
        out_dir / "authoring.json",
        {
            "case_id": case["case_id"],
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": response_sha,
            "plan_valid": plan is not None,
            "error": error,
            "tokens": tokens,
        },
    )
    if plan is not None:
        write_json(out_dir / "fix-plan.json", plan)
    return {
        "prompt": prompt,
        "plan": plan,
        "error": error,
        "tokens": tokens,
        "plan_path": out_dir / "fix-plan.json",
    }


def _error_block_vaddr(manifest: dict, result: dict) -> str | None:
    value = result.get("error_block_vaddr") if isinstance(result, dict) else None
    if isinstance(value, str) and value.startswith("0x"):
        return value
    for warning in manifest.get("warnings") or []:
        if isinstance(warning, str) and "error_block=0x" in warning:
            return "0x" + warning.split("error_block=0x", 1)[1].split()[0].strip(",.;")
    certificate = (
        manifest.get("certificate") if isinstance(manifest.get("certificate"), dict) else {}
    )
    for check in certificate.get("checks") or []:
        if isinstance(check, dict) and check.get("id") == "reject_branches_to_error_block":
            evidence = str(check.get("evidence") or "")
            if evidence.startswith("0x"):
                return evidence.split()[0].strip(",.;")
    return None


def apply_guard_plan(case: dict, row: dict, plan: dict, out_dir: Path) -> dict:
    guard = plan.get("guard") if isinstance(plan.get("guard"), dict) else {}
    if plan.get("action") != "site_guard":
        return {
            "status": "rejected",
            "code": "mechanism-mismatch",
            "reason": "plan action " + repr(plan.get("action")) + " is not site_guard",
        }
    if guard.get("language") != "intent":
        return {
            "status": "rejected",
            "code": "guard-language",
            "reason": "guard.language must be intent, got " + repr(guard.get("language")),
        }
    reject_mode = guard.get("reject") or "terminate"
    if reject_mode not in ("terminate", "continue", "continue_stdout", "error_branch"):
        return {
            "status": "rejected",
            "code": "guard-reject",
            "reason": "unknown guard.reject " + repr(reject_mode),
        }
    source = guard.get("source")
    if not isinstance(source, str) or not source.strip():
        return {"status": "rejected", "code": "guard-source", "reason": "plan has no guard.source"}
    try:
        intent = json.loads(source)
    except json.JSONDecodeError:
        return {"status": "rejected", "code": "intent-json", "reason": "guard.source is not JSON"}
    try:
        lines = lower_intent_to_lines(
            intent, operand_map={"destination": "eax", "source": "rbp"}, parameters=PARAMETERS
        )
    except (IntentError, ValueError) as exc:
        return {"status": "rejected", "code": "intent-lower", "reason": str(exc)[:300]}
    guard_source = chr(10).join(lines)
    write_json(
        out_dir / "lowered-guard.json", {"intent": intent, "lines": lines, "asm": guard_source}
    )
    site_vaddr = int(str(plan.get("diagnosis", {}).get("address") or row["site_address"]), 16)
    if site_vaddr != int(row["site_address"], 16):
        return {
            "status": "rejected",
            "code": "site-mismatch",
            "reason": "plan site " + hex(site_vaddr) + " != corpus site " + row["site_address"],
        }
    if out_dir.exists():
        shutil.rmtree(out_dir)
    directive = row.get("instruction") or ""
    try:
        result = apply_instruction_guard(
            case["case_dir"] / "vuln.elf",
            out_dir,
            site_vaddr=site_vaddr,
            guard_source=guard_source,
            instruction=bytes.fromhex(
                str(
                    (
                        json.loads(
                            (case["case_dir"] / "fixture-manifest.json").read_text(encoding="utf-8")
                        ).get("defect_site")
                        or {}
                    ).get("bytes")
                    or ""
                )
            ),
            roles={},
            parameters=PARAMETERS,
            message=REJECT_MESSAGE,
            plan_id=str(plan.get("plan_id") or "universality-guard"),
            reject_mode=reject_mode,
            now=NOW,
            allow_cave_free=True,
        )
    except ApplyPlanError as exc:
        reason = str(exc)
        code = (
            "unsupported-with-reason"
            if "cave-free injection is gated" in reason or "no reachable zero cave" in reason
            else "apply-failed"
        )
        if "unsupported" in reason.lower():
            code = "unsupported-with-reason"
        return {
            "status": "unsupported",
            "code": code,
            "reason": reason[:400],
            "directive": directive,
        }
    manifest_value = result.get("manifest")
    manifest: dict = {}
    if isinstance(manifest_value, str) and Path(manifest_value).is_file():
        manifest = json.loads(Path(manifest_value).read_text(encoding="utf-8"))
    elif isinstance(manifest_value, dict):
        manifest = manifest_value
    injection = manifest.get("injection")
    reject_info = {}
    for key in ("reject_mode", "error_branch", "error_block_vaddr", "skip_target_vaddr"):
        if key in manifest:
            reject_info[key] = manifest[key]
    error_block = _error_block_vaddr(manifest, result)
    if error_block is not None:
        reject_info["error_block_vaddr"] = error_block
    reject_info["recovery_status"] = (
        "ok" if reject_info.get("error_block_vaddr") or reject_mode != "error_branch" else "unknown"
    )
    guard = plan.get("guard") if isinstance(plan.get("guard"), dict) else {}
    predicate = {
        "guard_source": guard.get("source"),
        "reject": guard.get("reject"),
        "roles_used": plan.get("roles_used"),
    }
    write_json(
        out_dir / "reject-mode.json",
        {"reject_mode": reject_mode, "manifest_fields": reject_info, "plan": predicate},
    )
    write_json(
        out_dir / "apply-result.json",
        {
            "mechanism": "guard-cave-free-injection" if injection else "guard-trampoline",
            "reject_mode": reject_mode,
            "reject_info": reject_info,
            "candidate_sha256": result.get("candidate_sha256"),
            "injection": injection,
            "site_vaddr": hex(site_vaddr),
        },
    )
    candidate = (
        Path(str(result.get("candidate"))) if result.get("candidate") else out_dir / "candidate.elf"
    )
    return {
        "status": "applied",
        "mechanism": "guard-cave-free-injection" if injection else "guard-trampoline",
        "reject_mode": reject_mode,
        "reject_info": reject_info,
        "candidate": candidate,
        "candidate_sha256": result.get("candidate_sha256"),
        "injection": injection,
        "site_vaddr": hex(site_vaddr),
    }


def guest_verify(tools: Any, case: dict, ctx: dict, candidate: Path | None, out_dir: Path) -> dict:
    if candidate is None:
        return {"status": "skipped", "reason": "no candidate"}
    observations = tools.run_observations(case, ctx, candidate, out_dir)
    if observations.get("status") != "ok":
        return {
            "status": "error",
            "reason": str(observations.get("reason") or observations.get("status"))[:300],
        }
    oracle = verify_cases_only(
        case["cases_doc"], observations["original"], observations["candidate"]
    )
    write_json(out_dir / "verdict.json", oracle)
    failed = []
    problems = []
    for row in oracle.get("cases", []):
        if row.get("status") != "pass":
            failed.append(row.get("id"))
            for check in row.get("checks", []):
                problems.extend(check.get("problems") or [])
    valid_failures = [
        row.get("id")
        for row in oracle.get("cases", [])
        if row.get("kind") == "valid" and row.get("status") != "pass"
    ]
    return {
        "status": "ok",
        "valid_cases_failed": valid_failures,
        "verdict": oracle.get("verdict"),
        "verdict_sha256": oracle.get("result_sha256"),
        "failed_cases": failed,
        "problems": [str(p)[:300] for p in problems[:3]],
        "candidate_sha256": sha256_file(candidate),
        "observation_original_sha256": sha256_file(out_dir / "guest" / "original.json")
        if (out_dir / "guest" / "original.json").is_file()
        else None,
        "observation_candidate_sha256": sha256_file(out_dir / "guest" / "candidate.json")
        if (out_dir / "guest" / "candidate.json").is_file()
        else None,
    }


def load_cwe134_reuse() -> list[dict]:
    rows = []
    if not REFROZEN.is_dir():
        return rows
    for case_dir in sorted(REFROZEN.iterdir()):
        if not case_dir.is_dir():
            continue
        result_path = case_dir / "case-result.json"
        if not result_path.is_file():
            continue
        row = json.loads(result_path.read_text(encoding="utf-8"))
        if row.get("verdict") != "verified":
            continue
        rows.append(
            {
                "case_id": case_dir.name,
                "defect_class": "uncontrolled-format-string",
                "cwe": "CWE-134",
                "site_kind": "call",
                "site_address": ((row.get("planner") or {}).get("live_run") or {})
                .get("report", {})
                .get("site"),
                "mechanism": "replace-inplace",
                "outcome": "verified",
                "verified": True,
                "evidence_dir": str(case_dir),
                "candidate_sha256": row.get("candidate_sha256"),
                "verdict_sha256": row.get("verdict_sha256"),
                "provider_plan_reused": True,
                "new_provider_calls": 0,
                "llm_tokens": row.get("cost", {}).get("llm_tokens"),
                "reject_reason": None,
            }
        )
    return rows


def run_guard_class(
    tools: Any,
    case: dict,
    row: dict,
    ctx: dict,
    out_root: Path,
    *,
    api_key: str | None,
    model: str,
    reuse_authoring: bool = False,
) -> dict:
    out_dir = out_root / "cases" / row["case_id"]
    out_dir.mkdir(parents=True, exist_ok=True)
    authoring_dir = out_dir / "authoring"
    authoring_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "case_id": row["case_id"],
        "defect_class": row["defect_class"],
        "cwe": row["cwe"],
        "site_kind": row["site_kind"],
        "site_address": row["site_address"],
        "roles": row.get("roles"),
        "mechanism": "guard-instruction",
        "evidence_dir": str(out_dir),
        "new_provider_calls": 0,
        "llm_tokens": None,
        "outcome": "error",
        "reject_reason": None,
        "provider_plan_reused": False,
    }
    if api_key is None and not reuse_authoring:
        result.update(
            {
                "outcome": "unsupported",
                "reject_reason": "provider key unavailable; authoring skipped",
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    try:
        authored = author_guard(
            case, row, api_key=api_key, model=model, out_dir=authoring_dir, reuse=reuse_authoring
        )
    except Exception as exc:  # noqa: BLE001 - provider failure is an honest outcome
        result.update(
            {
                "outcome": "unsupported",
                "reject_reason": "authoring unavailable: "
                + type(exc).__name__
                + ": "
                + str(exc)[:200],
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    result["new_provider_calls"] = 0 if authored.get("reused") else 1
    result["llm_tokens"] = authored["tokens"]
    result["authoring_reused"] = bool(authored.get("reused"))
    result["prompt_sha256"] = authored["prompt"]["prompt_sha256"]
    result["authoring"] = {
        "plan_valid": authored["plan"] is not None,
        "error": authored["error"],
        "plan_path": str(authored["plan_path"]) if authored["plan"] is not None else None,
    }
    if authored["plan"] is None:
        result.update(
            {"outcome": "rejected", "reject_reason": "authoring: " + str(authored["error"])[:220]}
        )
        write_json(out_dir / "case-result.json", result)
        return result
    applied = apply_guard_plan(case, row, authored["plan"], out_dir / "apply")
    result["apply"] = {k: v for k, v in applied.items() if k != "candidate"}
    if applied["status"] != "applied":
        result.update(
            {
                "outcome": "rejected" if applied["status"] == "rejected" else "unsupported",
                "reject_reason": str(applied.get("code")) + ": " + str(applied.get("reason"))[:260],
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    verified = guest_verify(tools, case, ctx, applied.get("candidate"), out_dir / "guest")
    result["guest"] = verified
    if verified.get("valid_cases_failed"):
        result["valid_case_regression"] = verified["valid_cases_failed"]
    if verified.get("status") == "ok" and verified.get("verdict") == "verified":
        result["outcome"] = "verified"
        result["candidate_sha256"] = verified.get("candidate_sha256")
        result["verdict_sha256"] = verified.get("verdict_sha256")
    elif verified.get("status") == "ok":
        result["outcome"] = "rejected"
        problems = verified.get("problems") or []
        result["reject_reason"] = "case-oracle: " + (
            "; ".join(problems)[:300] if problems else "verdict rejected"
        )
        result["candidate_sha256"] = verified.get("candidate_sha256")
        result["verdict_sha256"] = verified.get("verdict_sha256")
    else:
        result["outcome"] = "error"
        result["reject_reason"] = "guest: " + str(verified.get("reason"))[:260]
    write_json(out_dir / "case-result.json", result)
    return result


BYPASS_CLASSES = ("use-after-free", "null-pointer-dereference")


def is_bypass_case(row: dict) -> bool:
    return row.get("site_kind") == "call" and row.get("defect_class") in BYPASS_CLASSES


def author_bypass(
    case: dict, row: dict, *, api_key: str | None, model: str, out_dir: Path, reuse: bool = False
) -> dict:
    view = build_disassembly_view(case["case_dir"] / "vuln.elf")
    instructions = list(view.get("instructions") or [])
    site_addr = int(str(row.get("site_address") or "0x0"), 16)
    index = next(
        (
            i
            for i, insn in enumerate(instructions)
            if int(str(insn.get("address")), 16) >= site_addr
        ),
        len(instructions) // 2,
    )
    trimmed = dict(view)
    trimmed["instructions"] = instructions[max(0, index - 40) : min(len(instructions), index + 16)]
    cases_list = list((case.get("cases_doc") or {}).get("cases") or [])
    finding = {
        "defect_class": row["defect_class"],
        "cwe": row["cwe"],
        "function": ((case.get("fixture_manifest") or {}).get("defect_site") or {}).get("function")
        or "handle",
        "address": row["site_address"],
        "instruction": row.get("instruction") or "",
        "primitive": "skip",
        "roles": {},
        "parameters": {},
        "status": "confirmed_by_analysis",
        "evidence": [
            "defect site is a direct call at "
            + str(row["site_address"])
            + " decoded from the disassembly view"
        ],
    }
    localisation = {
        "primary_call_site": row["site_address"],
        "instruction": row.get("instruction") or "",
        "function": finding["function"],
        "defect_site_kind": row.get("site_kind"),
        "defect_site_roles": row.get("roles") or {},
    }
    prompt = build_prompt_v3_derived(finding, trimmed, cases_list, localisation)
    saved_authoring = out_dir / "authoring.json"
    saved_plan = out_dir / "fix-plan.json"
    if reuse and saved_authoring.is_file() and saved_plan.is_file():
        saved = json.loads(saved_authoring.read_text(encoding="utf-8"))
        if saved.get("prompt_sha256") == prompt["prompt_sha256"]:
            plan = json.loads(saved_plan.read_text(encoding="utf-8"))
            try:
                jsonschema.validate(plan, load_fixplan_schema(3))
                write_json(
                    out_dir / "prompt.json", {"system": prompt["system"], "user": prompt["user"]}
                )
                return {
                    "prompt": prompt,
                    "plan": plan,
                    "error": None,
                    "tokens": saved.get("tokens"),
                    "plan_path": saved_plan,
                    "reused": True,
                }
            except jsonschema.ValidationError:
                pass
    write_json(out_dir / "prompt.json", {"system": prompt["system"], "user": prompt["user"]})
    started = time.monotonic()
    response = call_chat(prompt["system"], prompt["user"], api_key, model)
    wall = round(time.monotonic() - started, 3)
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    (out_dir / "response.txt").write_text(content or "", encoding="utf-8")
    usage = response.get("usage") if isinstance(response, dict) else None
    tokens = {
        "prompt": (usage or {}).get("prompt_tokens"),
        "completion": (usage or {}).get("completion_tokens"),
        "total": (usage or {}).get("total_tokens"),
    }
    write_json(
        out_dir / "cost.json",
        {"model": model, "wall_seconds": wall, "llm_tokens": tokens, "rounds": 1, "retries": 0},
    )
    plan = None
    error = None
    try:
        parsed = json.loads(content or "")
        if isinstance(parsed, dict):
            plan = bind_plan(
                parsed,
                case_id=case["case_id"],
                defect_class=row["defect_class"],
                cwe=row["cwe"],
                contract_sha=sha256_file(case["case_dir"] / "contract.json"),
                model=model,
                prompt_sha=prompt["prompt_sha256"],
                response_sha=sha256_bytes((content or "").encode("utf-8")),
            )
            jsonschema.validate(plan, load_fixplan_schema(3))
    except (json.JSONDecodeError, jsonschema.ValidationError) as exc:
        plan = None
        error = str(exc)[:300]
    write_json(
        out_dir / "authoring.json",
        {
            "case_id": case["case_id"],
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": sha256_bytes((content or "").encode("utf-8")),
            "plan_valid": plan is not None,
            "error": error,
            "tokens": tokens,
        },
    )
    if plan is not None:
        write_json(out_dir / "fix-plan.json", plan)
    return {
        "prompt": prompt,
        "plan": plan,
        "error": error,
        "tokens": tokens,
        "plan_path": out_dir / "fix-plan.json",
        "reused": False,
    }


def apply_bypass_plan(case: dict, row: dict, plan: dict, out_dir: Path, plan_path: Path) -> dict:
    if plan.get("action") != "bypass_call":
        return {
            "status": "rejected",
            "code": "mechanism-mismatch",
            "reason": "plan action " + repr(plan.get("action")) + " is not bypass_call",
        }
    diagnosis = plan.get("diagnosis") if isinstance(plan.get("diagnosis"), dict) else {}
    declared_site = diagnosis.get("address")
    if isinstance(declared_site, str) and declared_site.lower() != str(row["site_address"]).lower():
        return {
            "status": "rejected",
            "code": "site-mismatch",
            "reason": "plan site " + declared_site + " != corpus site " + row["site_address"],
        }
    from pipeline.repair.prepared_apply import PreparedApplyError, apply_prepared_skip

    if out_dir.exists():
        shutil.rmtree(out_dir)
    try:
        result = apply_prepared_skip(
            case["case_dir"],
            out_dir,
            {
                "plan_id": str(plan.get("plan_id") or "universality-bypass"),
                "plan_path": str(plan_path),
            },
        )
    except PreparedApplyError as exc:
        code = (
            "unsupported-with-reason" if exc.code == "precondition-unsupported" else "apply-failed"
        )
        return {
            "status": "unsupported",
            "code": code,
            "reason": (exc.code + ": " + exc.reason)[:400],
        }
    write_json(
        out_dir / "apply-result.json",
        {
            "mechanism": "skip-nop5",
            "candidate_sha256": result.get("candidate_sha256"),
            "manifest_sha256": result.get("manifest_sha256"),
            "site_vaddr": result.get("site_vaddr") or row["site_address"],
            "edits": (
                json.loads(Path(result["manifest"]).read_text(encoding="utf-8")).get("edits")
                if isinstance(result.get("manifest"), str)
                else None
            ),
        },
    )
    candidate = (
        Path(str(result.get("candidate"))) if result.get("candidate") else out_dir / "candidate.elf"
    )
    return {
        "status": "applied",
        "mechanism": "skip-nop5",
        "action": "bypass_call",
        "candidate": candidate,
        "candidate_sha256": result.get("candidate_sha256"),
        "manifest": result.get("manifest"),
        "site_vaddr": result.get("site_vaddr") or row["site_address"],
    }


def run_bypass_case(
    tools: Any,
    case: dict,
    row: dict,
    ctx: dict,
    out_root: Path,
    *,
    api_key: str | None,
    model: str,
    reuse_authoring: bool = False,
) -> dict:
    out_dir = out_root / "cases" / row["case_id"]
    out_dir.mkdir(parents=True, exist_ok=True)
    authoring_dir = out_dir / "authoring"
    authoring_dir.mkdir(parents=True, exist_ok=True)
    result: dict[str, Any] = {
        "case_id": row["case_id"],
        "defect_class": row["defect_class"],
        "cwe": row["cwe"],
        "site_kind": row["site_kind"],
        "site_address": row["site_address"],
        "roles": row.get("roles"),
        "mechanism": "skip-nop5",
        "action": "bypass_call",
        "evidence_dir": str(out_dir),
        "new_provider_calls": 0,
        "llm_tokens": None,
        "outcome": "error",
        "reject_reason": None,
        "provider_plan_reused": False,
    }
    if api_key is None and not reuse_authoring:
        result.update(
            {
                "outcome": "unsupported",
                "reject_reason": "provider key unavailable; authoring skipped",
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    try:
        authored = author_bypass(
            case, row, api_key=api_key, model=model, out_dir=authoring_dir, reuse=reuse_authoring
        )
    except Exception as exc:  # noqa: BLE001 - provider failure is an honest outcome
        result.update(
            {
                "outcome": "unsupported",
                "reject_reason": "authoring unavailable: "
                + type(exc).__name__
                + ": "
                + str(exc)[:200],
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    result["new_provider_calls"] = 0 if authored.get("reused") else 1
    result["authoring_reused"] = bool(authored.get("reused"))
    result["llm_tokens"] = authored["tokens"]
    result["authoring"] = {"plan_valid": authored["plan"] is not None, "error": authored["error"]}
    if authored["plan"] is None:
        result.update(
            {"outcome": "rejected", "reject_reason": "authoring: " + str(authored["error"])[:220]}
        )
        write_json(out_dir / "case-result.json", result)
        return result
    applied = apply_bypass_plan(
        case, row, authored["plan"], out_dir / "apply", authored["plan_path"]
    )
    result["apply"] = {k: v for k, v in applied.items() if k != "candidate"}
    if applied["status"] != "applied":
        result.update(
            {
                "outcome": "rejected" if applied["status"] == "rejected" else "unsupported",
                "reject_reason": str(applied.get("code")) + ": " + str(applied.get("reason"))[:260],
            }
        )
        write_json(out_dir / "case-result.json", result)
        return result
    verified = guest_verify(tools, case, ctx, applied.get("candidate"), out_dir / "guest")
    result["guest"] = verified
    if verified.get("valid_cases_failed"):
        result["valid_case_regression"] = verified["valid_cases_failed"]
    if verified.get("status") == "ok" and verified.get("verdict") == "verified":
        result["outcome"] = "verified"
        result["candidate_sha256"] = verified.get("candidate_sha256")
        result["verdict_sha256"] = verified.get("verdict_sha256")
    elif verified.get("status") == "ok":
        result["outcome"] = "rejected"
        problems = verified.get("problems") or []
        result["reject_reason"] = "case-oracle: " + (
            "; ".join(problems)[:300] if problems else "verdict rejected"
        )
        result["candidate_sha256"] = verified.get("candidate_sha256")
        result["verdict_sha256"] = verified.get("verdict_sha256")
    else:
        result["outcome"] = "error"
        result["reject_reason"] = "guest: " + str(verified.get("reason"))[:260]
    write_json(out_dir / "case-result.json", result)
    return result


def baseline_outcomes() -> dict[str, bool]:
    outcomes = {}
    if BASELINE.is_dir():
        for case_dir in sorted(BASELINE.iterdir()):
            path = case_dir / "case-result.json"
            if path.is_file():
                row = json.loads(path.read_text(encoding="utf-8"))
                outcomes[case_dir.name] = row.get("outcome") == "verified"
    return outcomes


def stratified_split(runnable: list[dict]) -> dict:
    by_class: dict[str, list[str]] = {}
    for row in runnable:
        by_class.setdefault(row["defect_class"], []).append(row["case_id"])
    holdout = []
    for cls in sorted(by_class):
        ids = sorted(by_class[cls])
        if cls == "uncontrolled-format-string":
            picked = [ids[0], ids[len(ids) // 2], ids[-1]]
        else:
            picked = ids[:1]
        holdout.extend(picked)
    holdout = sorted(set(holdout))
    fit = sorted(set(row["case_id"] for row in runnable) - set(holdout))
    return {
        "rule": "per-class sorted ids: 1 held-out per guard class, first/middle/last for CWE-134",
        "fit": fit,
        "holdout": holdout,
    }


def gate_docs(
    rows_by_id: dict[str, dict], runnable: list[dict], baseline: dict[str, bool], split: dict
) -> tuple[dict, dict, dict, dict]:
    baseline_cases = []
    candidate_cases = []
    for row in runnable:
        cid = row["case_id"]
        base = bool(baseline.get(cid, False))
        result = rows_by_id.get(cid, {})
        cand = bool(result.get("outcome") == "verified")
        common = {"id": cid, "defect_class": row["defect_class"], "cwe": row["cwe"]}
        baseline_cases.append({**common, "repaired": base, "end_to_end_verified": 1 if base else 0})
        candidate_cases.append(
            {**common, "repaired": cand, "end_to_end_verified": 1 if cand else 0}
        )
    holdout = {
        "schema_version": 1,
        "heldout_id": HOLDOUT_ID,
        "rule": split["rule"],
        "cases": [
            {
                "id": cid,
                "defect_class": next(r["defect_class"] for r in runnable if r["case_id"] == cid),
                "cwe": next(r["cwe"] for r in runnable if r["case_id"] == cid),
            }
            for cid in split["holdout"]
        ],
    }
    sweep = {"schema_version": 1, "corpus_id": "universality-fit-probes", "cases": []}
    for cid in split["fit"]:
        result = rows_by_id.get(cid, {})
        outcome = result.get("outcome")
        sweep["cases"].append(
            {
                "id": cid,
                "defect_class": next(r["defect_class"] for r in runnable if r["case_id"] == cid),
                "result": "verified"
                if outcome == "verified"
                else ("rejected" if outcome == "rejected" else "unsupported"),
                "reject_reason": str(
                    result.get("reject_reason") or "not verified by the current mechanism set"
                )[:260],
            }
        )
    return (
        {
            "schema_version": 1,
            "corpus_id": "b-line-universality-baseline-template",
            "metric": "end_to_end_verified",
            "cases": baseline_cases,
        },
        {
            "schema_version": 1,
            "corpus_id": "b-line-universality-live-generality",
            "metric": "end_to_end_verified",
            "cases": candidate_cases,
        },
        holdout,
        sweep,
    )


def per_class_table(rows: list[dict]) -> list[dict]:
    classes = sorted(CLASS_CWE)
    table = []
    for cls in classes:
        rows_c = [r for r in rows if r.get("defect_class") == cls]
        runnable = [r for r in rows_c if r.get("runnable", True)]
        unsupported = [r for r in rows_c if not r.get("runnable", True)]
        verified = [r for r in runnable if r.get("outcome") == "verified"]
        rejected = [r for r in runnable if r.get("outcome") == "rejected"]
        errored = [
            r for r in runnable if r.get("outcome") not in ("verified", "rejected", "unsupported")
        ]
        table.append(
            {
                "defect_class": cls,
                "cwe": CLASS_CWE[cls],
                "runnable": len(runnable),
                "verified": len(verified),
                "rejected": len(rejected),
                "unsupported_runnable": len(runnable)
                - len(verified)
                - len(rejected)
                - len(errored),
                "error": len(errored),
                "unsupported_corpus": len(unsupported),
                "verified_cases": [r["case_id"] for r in verified],
                "rejected_reasons": sorted(
                    {
                        str(r.get("reject_reason") or "")[:260]
                        for r in rejected
                        if r.get("reject_reason")
                    }
                ),
                "unsupported_reasons": sorted(
                    {
                        str(r.get("reject_reason") or "")[:220]
                        for r in runnable
                        if r.get("outcome") == "unsupported"
                    }
                ),
            }
        )
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="#215 universality corpus run")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument(
        "--skip-guard-authoring",
        action="store_true",
        help="do not call the provider; guard cases are recorded as skipped",
    )
    parser.add_argument(
        "--author-fresh",
        action="store_true",
        help="ignore recorded authoring and call the provider (guard cases only)",
    )
    parser.add_argument(
        "--reuse-authoring",
        action="store_true",
        help="reuse recorded provider authoring when the prompt sha matches",
    )
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    args = parser.parse_args(argv)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    runnable, unsupported_rows = inventory()
    tools = load_tools()
    key = None
    if args.key_file is not None:
        try:
            from benchmark_stub import load_key  # noqa: F401
        except ImportError:
            key = None
        text = args.key_file.read_text(encoding="utf-8").splitlines()
        if len(text) >= 2:
            import base64

            key = base64.b64decode(text[1].encode("ascii")).decode("utf-8")
    key = key or (os.environ.get("DEEPSEEK_API_KEY") or "").strip() or None
    if args.skip_guard_authoring:
        key = None
    ctx = {
        "limactl": args.limactl,
        "vm": args.vm,
        "python": sys.executable,
        "now": NOW,
        "planner": "live",
        "sanitizer_mode": "native-rebuild",
        "live_model": args.model,
        "live_key_file": args.key_file,
        "live_dry_run": False,
        "report_file": None,
        "timeout": args.timeout,
        "guest_timeout": args.guest_timeout,
        "host_timeout": 900.0,
        "skip_guest": False,
        "out_dir": out,
        "stage_run": Path.home() / ".bline-stage" / "univ-215",
    }
    ctx["guest"] = tools.guest_preflight(ctx)
    rows: list[dict] = []
    rows.extend(load_cwe134_reuse())
    for row in runnable:
        if row["defect_class"] == "uncontrolled-format-string":
            continue
        case_dir = CORPUS / row["case_id"]
        case = tools.load_case(case_dir.resolve(), "juliet", row["case_id"])
        if is_bypass_case(row):
            rows.append(
                run_bypass_case(
                    tools,
                    case,
                    row,
                    ctx,
                    out,
                    api_key=key,
                    model=args.model,
                    reuse_authoring=args.reuse_authoring and not args.author_fresh,
                )
            )
            continue
        rows.append(
            run_guard_class(
                tools,
                case,
                row,
                ctx,
                out,
                api_key=key,
                model=args.model,
                reuse_authoring=args.reuse_authoring and not args.author_fresh,
            )
        )
    row_map = {row["case_id"]: row for row in rows}
    for item in unsupported_rows:
        rows.append(
            {
                "case_id": item["case_id"],
                "defect_class": item["defect_class"],
                "cwe": item["cwe"],
                "runnable": False,
                "outcome": "unsupported",
                "mechanism": None,
                "site_kind": None,
                "evidence_dir": item["evidence"],
                "unsupported_reason": item["reason"],
                "reject_reason": item["reason"],
                "new_provider_calls": 0,
                "llm_tokens": None,
            }
        )
    for row in rows:
        row.setdefault("runnable", True)
    table = per_class_table(rows)
    baseline = baseline_outcomes()
    split = stratified_split(runnable)
    baseline_doc, candidate_doc, holdout_doc, sweep_doc = gate_docs(
        row_map, runnable, baseline, split
    )
    gate = evaluate_gate(
        baseline=baseline_doc,
        candidate=candidate_doc,
        heldout=holdout_doc,
        sweep=sweep_doc,
        mandatory=[],
        mandatory_results=None,
        evidence_mode=True,
        per_class_eps={cls: 0.2 for cls in CLASS_CWE},
        per_class_min_sample={cls: 1 for cls in CLASS_CWE},
        min_improvement_cases=1,
    )
    ledger = new_ledger(LEDGER_NAME)
    proposal = {
        "schema_version": 1,
        "proposal_id": "universality-2026-12-13",
        "hypotheses": [
            {
                "id": "generality-mechanisms",
                "mechanism": "guard-instruction + replace-inplace",
                "apply_entry": "pipeline.repair.apply_plan.apply_instruction_guard + recorded in-place replace",
            }
        ],
    }
    ledger = apply_gate(ledger, gate=gate, proposal=proposal, heldout_id=HOLDOUT_ID)
    new_calls = sum(1 for r in rows if r.get("new_provider_calls"))
    measured = [
        r["llm_tokens"]
        for r in rows
        if r.get("new_provider_calls") == 1
        and isinstance(r.get("llm_tokens"), dict)
        and r["llm_tokens"].get("total") is not None
    ]
    total_tokens = sum(int(t["total"]) for t in measured)
    reused_tokens = sum(
        int(r["llm_tokens"]["total"])
        for r in rows
        if r.get("provider_plan_reused")
        and isinstance(r.get("llm_tokens"), dict)
        and r["llm_tokens"].get("total") is not None
    )
    authoring_reused_tokens = sum(
        int(r["llm_tokens"]["total"])
        for r in rows
        if r.get("authoring_reused")
        and isinstance(r.get("llm_tokens"), dict)
        and r["llm_tokens"].get("total") is not None
    )
    authoring_recorded_calls = sum(1 for r in rows if r.get("authoring_reused"))
    guard_rows = [
        r for r in rows if r.get("runnable") and r.get("mechanism") == "guard-instruction"
    ]
    guard_tokens = sum(
        int(r["llm_tokens"]["total"])
        for r in guard_rows
        if isinstance(r.get("llm_tokens"), dict) and r["llm_tokens"].get("total") is not None
    )
    guard_calls_recorded = sum(
        1
        for r in guard_rows
        if isinstance(r.get("llm_tokens"), dict) and r["llm_tokens"].get("total") is not None
    )
    summary = {
        "schema_version": 1,
        "kind": "universality-corpus-run",
        "run": {
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "now": NOW,
            "model": args.model,
            "new_provider_calls": new_calls,
            "reused_cwe134_provider_plans": True,
            "llm_tokens_new_measured": total_tokens if measured else None,
            "llm_tokens_new_measured_cases": len(measured),
            "llm_tokens_reused_measured": reused_tokens if reused_tokens else None,
            "llm_tokens_authoring_reused": authoring_reused_tokens
            if authoring_reused_tokens
            else None,
            "authoring_provider_calls_recorded": authoring_recorded_calls,
            "authoring_provider_calls_total_recorded": guard_calls_recorded,
            "llm_tokens_authoring_total_recorded": guard_tokens if guard_tokens else None,
            "corpus": str(CORPUS.relative_to(ROOT)),
            "baseline": str(BASELINE.relative_to(ROOT)),
            "gate_is_acceptance_authority": True,
            "host_executed_elf": False,
        },
        "inventory": {
            "runnable": len(runnable),
            "unsupported_records": len(unsupported_rows),
            "classes": {
                cls: len([r for r in runnable if r["defect_class"] == cls]) for cls in CLASS_CWE
            },
        },
        "per_class": table,
        "gate": gate.as_dict(),
        "gate_decision": "accepted" if gate.accepted else "rejected",
        "split": split,
        "limitations": [
            "This corpus is not a contract-adjudicated suite; the frozen case oracle is the measurement, the gate is the only acceptance authority.",
            "CWE-121/122/125 guard candidates are applied with the raw-binary cave-free instruction guard; the measured case-oracle verdict is reported even when rejected.",
            "CWE-134 cases reuse the already-recorded real-provider in-place plans (0 new provider calls); their evidence lives in live/inplace-2026-12-13/cases-refrozen.",
            "CWE-416/476 have no runnable cases: the 10 Juliet hardcoded variants cannot express a valid CaseSetV1 case (unsupported.json reason); they are outside the gate denominator.",
        ],
    }
    write_json(out / "summary.json", {"summary": summary, "cases": rows, "per_class": table})
    write_json(
        out / "gate-result.json",
        {
            "schema_version": 1,
            "gate": gate.as_dict(),
            "split": split,
            "baseline": baseline_doc,
            "candidate": candidate_doc,
            "holdout": holdout_doc,
            "sweep": sweep_doc,
            "decision": summary["gate_decision"],
        },
    )
    write_json(out / "ledger.json", ledger)
    for cls in CLASS_CWE:
        cls_rows = [r for r in rows if r.get("defect_class") == cls]
        write_json(
            out / "per-class" / (cls + ".json"),
            {
                "defect_class": cls,
                "cwe": CLASS_CWE[cls],
                "cases": cls_rows,
                "table": next(t for t in table if t["defect_class"] == cls),
            },
        )
    md = ["# #215 universality: full B-line Juliet corpus (6 classes)", ""]
    md.append(
        "Corpus: "
        + str(CORPUS.relative_to(ROOT))
        + " | runnable "
        + str(len(runnable))
        + " | unsupported records "
        + str(len(unsupported_rows))
    )
    md.append("")
    md.append(
        "| class | runnable | verified | rejected | unsupported(runnable) | unsupported(corpus) | verified cases |"
    )
    md.append("|---|---|---|---|---|---|---|")
    for row in table:
        md.append(
            "| "
            + row["defect_class"]
            + " ("
            + row["cwe"]
            + ") | "
            + str(row["runnable"])
            + " | "
            + str(row["verified"])
            + " | "
            + str(row["rejected"])
            + " | "
            + str(row["unsupported_runnable"])
            + " | "
            + str(row["unsupported_corpus"])
            + " | "
            + ", ".join(row["verified_cases"])[:200]
            + " |"
        )
    md.append("")
    md.append(
        "Gate: **"
        + summary["gate_decision"]
        + "** (held-out split, paired delta, CI, min-improvement; gate is the only acceptance authority)."
    )
    md.append("")
    md.append(
        "New provider calls: "
        + str(new_calls)
        + "; new tokens: "
        + str(summary["run"]["llm_tokens_new_measured"])
        + " (CWE-134 plans reused: 0 new calls)."
    )
    md.append("")
    md.append(
        "Honest boundaries: this corpus is not contract-adjudicated; the case oracle is the measurement. CWE-416/476 have no runnable Juliet case (structural hardcoded variants) and stay unsupported. Guard-class rejections are reported with their measured problems."
    )
    (out / "summary.md").write_text(chr(10).join(md) + chr(10), encoding="utf-8")
    sums = []
    for name in ("summary.json", "summary.md", "gate-result.json", "ledger.json"):
        sums.append(sha256_file(out / name) + "  " + name)
    for cls in CLASS_CWE:
        sums.append(
            sha256_file(out / "per-class" / (cls + ".json")) + "  per-class/" + cls + ".json"
        )
    (out / "SHA256SUMS").write_text(chr(10).join(sums) + chr(10), encoding="utf-8")
    print(
        json.dumps(
            {
                "status": "ok",
                "verified": sum(t["verified"] for t in table),
                "gate": summary["gate_decision"],
                "new_provider_calls": new_calls,
                "tokens": summary["run"]["llm_tokens_new_measured"],
                "out": str(out),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
