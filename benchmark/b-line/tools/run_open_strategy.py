"""S1 experiment: AI-authored Strategy Artifact -> deterministic engine -> guest -> oracle.

This script asks a real provider for one Strategy Artifact (declarative repair
strategy: predicate-IR + composed reject atoms + validation plan + invariants),
validates it, compiles/applies it with benchmark/b-line/tools/strategy_engine.py,
runs the Lima guest on original+candidate and lets the frozen case oracle write
the verdict. It also records the legacy closed-set mechanisms as negative
evidence on the same case (they cannot express stderr-diagnostic + error-block).

No verdict is ever written by the model; the model only writes the artifact.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
TOOLS = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from strategy_engine import StrategyError, apply_strategy, validate_artifact  # noqa: E402

from pipeline.ai.provider import call_chat  # noqa: E402

PARAMETERS = {"bound": 10, "array_bytes": 40, "element_bytes": 4}
MAX_ATTEMPTS = 3

SYSTEM = """You are the Strategy Author of a binary-repair system. You write ONE
declarative Strategy Artifact as a JSON object. You do not write machine code,
do not edit any file, and do not decide whether the repair succeeded: a
deterministic engine compiles your artifact, a guest executes the original and
the candidate, and an independent frozen case oracle writes the verdict.

Available primitives (atoms) for the reject_plan; compose them in order:
- {"action":"write_stream","fd":1|2,"message_ref":"contract.reject_message"}
      writes the frozen contract diagnostic bytes to stdout(1)/stderr(2).
- {"action":"skip_site"}          branch to the instruction after the guarded one.
- {"action":"branch_error_block"} branch to the program's own frozen error block.
- {"action":"exit","code":0..255} exit_group with a status code.
The LAST atom must be terminal (skip_site / branch_error_block / exit); a
write_stream atom must come before it. Atoms not listed are invalid.

Predicate-IR grammar for guard.predicate_ir (JSON object), evaluated after the
displaced instruction has been replayed; predicate TRUE -> valid path, FALSE ->
your reject_plan:
  {"op":"and"|"or","lhs":<node>,"rhs":<node>}
  {"op":"not","child":<node>}
  {"op":"lt"|"le"|"eq"|"ne"|"ge"|"gt"|"ult"|"ule"|"ugt"|"uge",
   "lhs":<operand>,"rhs":<operand>}
operand: {"kind":"operand","name":"destination"} | {"kind":"constant","value":<int>}
       | {"kind":"parameter","name":"bound"} | {"kind":"memory","base":"source","offset":<int>}
Here "destination" is register rax (the value loaded by the displaced load).

Output requirements (strict):
- JSON only, no markdown, no prose.
- Top-level keys: schema_version (1), strategy_id (string), strategy_version
  (string), preconditions ({"defect_class": <string>, "site_kind": <string>, ...}),
  guard ({"site":"defect_site","predicate_ir": {...}}),
  reject_plan ([atoms]), patch_intent ({"kind":"instruction_guard","site_role":"defect_site"}),
  validation_plan (non-empty list of experiment objects),
  expected_invariants (non-empty list of strings),
  provenance ({"author":"model","model":"<name>"}).
- Never include keys named verdict, oracle, expected_candidate or any override.
- The artifact is checked against a schema and then executed deterministically.
"""


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bind_provenance(
    artifact: dict[str, Any],
    *,
    requested_model: str,
    provider_model: str | None,
    prompt_sha256: str,
    response_sha256: str,
) -> dict[str, Any]:
    """Bind model provenance from the runner side; never trust the model string."""
    raw = artifact.get("provenance") if isinstance(artifact.get("provenance"), dict) else {}
    declared = raw.get("model") if isinstance(raw.get("model"), str) else None
    artifact["provenance"] = {
        "author": "model",
        "model": provider_model or requested_model,
        "model_declared_by_model": declared,
        "requested_model": requested_model,
        "provider_response_model": provider_model,
        "prompt_sha256": prompt_sha256,
        "response_sha256": response_sha256,
    }
    return artifact


def _load_key(explicit: Path | None) -> tuple[str, Path] | tuple[None, None]:
    candidates = (
        [explicit]
        if explicit
        else [
            ROOT / "var" / "assistant.key",
            ROOT.parent / "var" / "assistant.key",
            Path("/Users/huageorge/Desktop/二进制2/var/assistant.key"),
        ]
    )
    for path in candidates:
        if path and path.is_file():
            lines = path.read_text(encoding="utf-8").splitlines()
            if len(lines) >= 2 and "BRKEY0" in lines[0]:
                return base64.b64decode(lines[1].strip()).decode("utf-8").strip(), path
    return None, None


def load_universality():
    spec = importlib.util.spec_from_file_location(
        "univ_runner_open", TOOLS / "run_universality_sweep.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_user_prompt(
    case: dict, row: dict, fixture: dict, cases_doc: dict, previous: str | None
) -> str:
    site = fixture.get("defect_site") or {}
    reject = fixture.get("reject") or {}
    valid_cases = []
    for item in cases_doc.get("cases") or []:
        if item.get("kind") == "valid":
            valid_cases.append(
                {
                    "argv": item.get("argv"),
                    "stdin": item.get("stdin"),
                    "expected": item.get("expected_candidate"),
                }
            )
    invalid = [c for c in cases_doc.get("cases") or [] if c.get("kind") == "invalid"]
    facts = {
        "case_id": case["case_id"],
        "defect_class": row["defect_class"],
        "cwe": row["cwe"],
        "site_kind": row["site_kind"],
        "site_address": row["site_address"],
        "site_instruction": site.get("instruction"),
        "site_bytes_hex": site.get("bytes"),
        "site_note": site.get("note"),
        "operand_registers": {
            "destination": "rax (the value loaded by the displaced load instruction)",
        },
        "valid_cases": valid_cases,
        "invalid_cases": [
            {
                "argv": c.get("argv"),
                "stdin": c.get("stdin"),
                "expected_original": c.get("expected_original"),
                "expected_candidate": c.get("expected_candidate"),
            }
            for c in invalid
        ],
        "contract_reject_message": reject.get("message_literal"),
        "program_error_block": {
            "frozen_target": reject.get("skip_target"),
            "behavior": "the program's own error block prints NULL-GUARDED to stdout and exits 0",
        },
        "legacy_mechanisms_note": (
            "The legacy closed set (continue / continue_stdout / error_branch / terminate) "
            "cannot produce stderr diagnostic + error block. Compose a new strategy."
        ),
    }
    user = "Author the Strategy Artifact for this frozen case.\n\n" + json.dumps(
        facts, ensure_ascii=False, indent=1
    )
    if previous:
        user += (
            "\n\nYour previous attempt was rejected by the deterministic engine with:\n"
            + previous[:1200]
        )
        user += "\nFix the artifact and return one complete JSON object."
    return user


def legacy_baseline(
    U, tools, case: dict, case_dir: Path, fixture: dict, out_root: Path
) -> list[dict]:
    """Apply + guest-verify the legacy closed mechanism set (negative evidence)."""
    from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard

    site = fixture.get("defect_site") or {}
    reject = fixture.get("reject") or {}
    site_vaddr = int(str(site.get("address")), 16)
    instruction = bytes.fromhex(str(site.get("bytes")))
    message = str(reject.get("message_literal") or "").encode("utf-8")
    error_block = int(str(reject["skip_target"]), 16) if reject.get("skip_target") else None
    intent = {
        "op": "ne",
        "lhs": {"kind": "operand", "name": "destination"},
        "rhs": {"kind": "constant", "value": 0},
    }
    from pipeline.repair.guard_intent import lower_intent_to_lines

    guard_source = chr(10).join(
        lower_intent_to_lines(intent, operand_map={"destination": "rax"}, parameters=PARAMETERS)
    )
    results = []
    for mode in ("error_branch", "continue_stdout", "continue", "terminate"):
        out = out_root / "legacy" / mode
        if out.exists():
            shutil.rmtree(out)
        entry = {"mechanism": mode}
        try:
            applied = apply_instruction_guard(
                case_dir / "vuln.elf",
                out,
                site_vaddr=site_vaddr,
                guard_source=guard_source,
                instruction=instruction,
                roles={},
                parameters=PARAMETERS,
                message=message,
                plan_id="open-strategy-legacy-" + mode,
                now=U.NOW,
                allow_cave_free=True,
                reject_mode=mode,
                error_block_vaddr=error_block,
            )
        except (ApplyPlanError, TypeError) as exc:
            entry.update({"apply": "failed", "reason": str(exc)[:220]})
            results.append(entry)
            continue
        entry["apply"] = "applied"
        verified = U.guest_verify(
            tools, case, ctx_global, Path(str(applied["candidate"])), out / "guest"
        )
        entry["verdict"] = verified.get("verdict") or "error"
        entry["problems"] = (verified.get("problems") or [])[:2]
        results.append(entry)
    return results


ctx_global: dict[str, Any] = {}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case-id", default="cwe476-null-deref-stderr-01")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--max-attempts", type=int, default=MAX_ATTEMPTS)
    args = parser.parse_args()

    run_tag = uuid.uuid4().hex[:8]
    out = (args.out or (ROOT / "var" / "open-strategy" / (args.case_id + "-" + run_tag))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    U = load_universality()
    tools = U.load_tools()
    runnable, _ = U.inventory()
    row = next((r for r in runnable if r["case_id"] == args.case_id), None)
    if row is None:
        raise SystemExit("case not runnable: " + args.case_id)
    case_dir = (U.CORPUS / args.case_id).resolve()
    case = tools.load_case(case_dir, "juliet", args.case_id)
    fixture = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    cases_doc = case.get("cases_doc") or json.loads(
        (case_dir / "cases" / "cases.json").read_text(encoding="utf-8")
    )
    key, key_path = _load_key(args.key_file)
    if not key:
        raise SystemExit("provider key unavailable")
    ctx = {
        "limactl": "limactl",
        "vm": "binaryrepair",
        "python": sys.executable,
        "now": U.NOW,
        "planner": "live",
        "sanitizer_mode": "native-rebuild",
        "live_model": args.model,
        "live_key_file": str(key_path),
        "live_dry_run": False,
        "report_file": None,
        "timeout": 10.0,
        "guest_timeout": 300.0,
        "host_timeout": 900.0,
        "skip_guest": False,
        "out_dir": out,
        "stage_run": Path.home() / ".bline-stage" / "gui-live",
    }
    ctx["guest"] = tools.guest_preflight(ctx)
    ctx_global.update(ctx)

    started = time.time()
    attempts: list[dict] = []
    final_artifact = None
    apply_result = None
    verified = None
    previous_error = None
    for attempt_no in range(1, args.max_attempts + 1):
        user = build_user_prompt(case, row, fixture, cases_doc, previous_error)
        prompt = {"system": SYSTEM, "user": user}
        prompt_sha = _sha256_text(SYSTEM + chr(10) + user)
        (out / f"prompt-{attempt_no}.json").write_text(
            json.dumps(prompt, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        entry: dict[str, Any] = {"attempt": attempt_no, "prompt_sha256": prompt_sha}
        response = call_chat(SYSTEM, user, key, args.model)
        content = response["choices"][0]["message"]["content"]
        (out / f"response-{attempt_no}.txt").write_text(content, encoding="utf-8")
        entry["response_sha256"] = _sha256_text(content)
        entry["tokens"] = response.get("usage")
        try:
            artifact = json.loads(content)
        except json.JSONDecodeError as exc:
            entry.update({"valid": False, "error": f"response is not JSON: {exc}"})
            previous_error = entry["error"]
            attempts.append(entry)
            continue
        if not isinstance(artifact, dict):
            entry.update({"valid": False, "error": "response is not a JSON object"})
            previous_error = entry["error"]
            attempts.append(entry)
            continue
        provider_model = response.get("model") if isinstance(response.get("model"), str) else None
        artifact = bind_provenance(
            artifact,
            requested_model=args.model,
            provider_model=provider_model,
            prompt_sha256=prompt_sha,
            response_sha256=entry["response_sha256"],
        )
        declared_model = artifact["provenance"]["model_declared_by_model"]
        (out / f"response-meta-{attempt_no}.json").write_text(
            json.dumps(
                {"model": provider_model, "usage": response.get("usage"), "id": response.get("id")},
                ensure_ascii=False,
                indent=1,
            ),
            encoding="utf-8",
        )
        entry["provider_response_model"] = provider_model
        entry["model_declared_by_model"] = declared_model
        entry["requested_model"] = args.model
        try:
            summary = validate_artifact(artifact, fixture_manifest=fixture, case_id=args.case_id)
        except StrategyError as exc:
            entry.update({"valid": False, "error": str(exc)})
            previous_error = str(exc)
            attempts.append(entry)
            continue
        entry.update(
            {"valid": True, "strategy_id": summary["strategy_id"], "atoms": summary["atoms"]}
        )
        apply_result = apply_strategy(
            artifact, case_dir=case_dir, out_dir=out / "apply", parameters=PARAMETERS
        )
        verified = U.guest_verify(tools, case, ctx, Path(apply_result["candidate"]), out / "guest")
        entry["verdict"] = verified.get("verdict") or "error"
        entry["problems"] = (verified.get("problems") or [])[:3]
        attempts.append(entry)
        if verified.get("verdict") == "verified":
            final_artifact = artifact
            break
        previous_error = "guest/oracle verdict was not verified: " + "; ".join(entry["problems"])

    executed_checks: dict[str, Any] = {"source": "frozen CaseSet (cases/cases.json)", "cases": []}
    verdict_file = out / "guest" / "verdict.json"
    if verdict_file.is_file():
        try:
            verdict_doc = json.loads(verdict_file.read_text(encoding="utf-8"))
            executed_checks["cases"] = [
                {"id": c.get("id"), "kind": c.get("kind"), "status": c.get("status")}
                for c in (verdict_doc.get("cases") or [])
            ]
            executed_checks["verdict"] = verdict_doc.get("verdict")
        except ValueError:
            executed_checks["verdict"] = None
    legacy = legacy_baseline(U, tools, case, case_dir, fixture, out)

    result = {
        "case_id": args.case_id,
        "experiment": "S1.1-open-strategy-v0.1",
        "model": args.model,
        "outcome": "verified" if verified and verified.get("verdict") == "verified" else "rejected",
        "attempts": attempts,
        "strategy": {
            "strategy_id": final_artifact.get("strategy_id") if final_artifact else None,
            "atoms": (
                [a["action"] for a in final_artifact["reject_plan"]] if final_artifact else None
            ),
            "declared_validation_plan": (
                final_artifact.get("validation_plan") if final_artifact else None
            ),
            "artifact": final_artifact,
        },
        "declared_validation_plan": (
            final_artifact.get("validation_plan") if final_artifact else None
        ),
        "executed_checks": executed_checks,
        "apply": apply_result,
        "verdict": verified.get("verdict") if verified else None,
        "verdict_sha256": verified.get("verdict_sha256") if verified else None,
        "candidate_sha256": verified.get("candidate_sha256") if verified else None,
        "problems": verified.get("problems") if verified else None,
        "legacy_closed_set": legacy,
        "elapsed_ms": int((time.time() - started) * 1000),
        "out_dir": str(out),
    }
    (out / "open-strategy-result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
    )

    if result["outcome"] == "verified" and final_artifact is not None:
        evidence = ROOT / "benchmark/b-line/summary/2026-12-14-s11/cases" / args.case_id
        if evidence.exists():
            shutil.rmtree(evidence)
        evidence.mkdir(parents=True)
        shutil.copy2(out / "apply/strategy-artifact.json", evidence / "strategy-artifact.json")
        shutil.copy2(out / "apply/strategy-manifest.json", evidence / "strategy-manifest.json")
        shutil.copy2(out / "apply/candidate.elf", evidence / "candidate.elf")
        shutil.copy2(out / f"prompt-{attempts[-1]['attempt']}.json", evidence / "prompt.json")
        shutil.copy2(out / f"response-{attempts[-1]['attempt']}.txt", evidence / "response.txt")
        meta_src = out / f"response-meta-{attempts[-1]['attempt']}.json"
        if meta_src.is_file():
            shutil.copy2(meta_src, evidence / "response-meta.json")
        guest_dir = out / "guest"
        if guest_dir.is_dir():
            shutil.copytree(guest_dir, evidence / "guest")
        (evidence / "result.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
        )
    print(
        json.dumps(
            {
                k: result[k]
                for k in ("case_id", "outcome", "verdict_sha256", "candidate_sha256", "elapsed_ms")
            },
            ensure_ascii=False,
        )
    )
    print("attempts:", [(a["attempt"], a.get("valid"), a.get("verdict")) for a in attempts])
    print("legacy:", [(x["mechanism"], x.get("apply"), x.get("verdict")) for x in legacy])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
