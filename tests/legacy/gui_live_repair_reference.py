"""Legacy-only live AI repair driver for the GUI (real provider call + guest + oracle).

LEGACY-ONLY / RETIRED BY DEFAULT (#283, #354): this independent S1.2 live
repair driver is retained only as a legacy/demo reference. Production repair
must use RepairJobV1 through the unified Jobs Service. Running this entry
without explicit opt-in (BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR=1) is refused; this
driver must never become a production repair admission, verdict or release path.

S1.2 flow for one frozen case:

1. **history first** - if the evolution ledger / strategy history has an
   accepted Strategy Artifact for this case under the current frozen contract,
   re-apply it deterministically and re-run guest + independent oracle
   (zero model calls).  A rejected history attempt is recorded and the flow
   continues.
2. **legacy baseline** - the closed mechanism set (error_branch /
   continue_stdout / continue) is tried with real guest runs, exactly as
   before; the accepted legacy mechanism is written into the mechanism ledger.
3. **strategy discovery required** - only if both fail: the model authors a
   declarative Strategy Artifact (strict schema, runner-bound provenance), the
   contract-aware engine compiles/applies it, an independent compliance check
   verifies it, the guest executes original + candidate and the frozen case
   oracle decides.  The accepted artifact is saved as experience (history +
   ledger) for later deterministic reuse.

No verdict is ever written by the model; the model only writes the artifact.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import os
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "benchmark" / "b-line" / "tools"
sys.path.insert(0, str(ROOT))

MECHANISMS = ("error_branch", "continue_stdout", "continue")
MAX_AUTHORING_CALLS = 2
MAX_STRATEGY_ATTEMPTS = 3
STRATEGY_HISTORY_DIR = ROOT / "var" / "evolve" / "strategy_history"


def load_runner():
    path = ROOT / "benchmark" / "b-line" / "tools" / "run_universality_sweep.py"
    spec = importlib.util.spec_from_file_location("univ_runner_gui", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_tool(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS_DIR / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_key(path: Path | None) -> str | None:
    if path and path.is_file():
        lines = path.read_text(encoding="utf-8").splitlines()
        if len(lines) >= 2 and "BRKEY0" in lines[0]:
            try:
                return base64.b64decode(lines[1].strip()).decode("utf-8").strip()
            except Exception:
                return None
    return (os.environ.get("DEEPSEEK_API_KEY") or "").strip() or None


def find_key_file(explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    for candidate in (
        ROOT / "var" / "assistant.key",
        ROOT.parent / "var" / "assistant.key",
        Path("/Users/huageorge/Desktop/二进制2/var/assistant.key"),
    ):
        if candidate.is_file():
            return candidate
    return None


def lower_guard(U, intent: dict, operand_map: dict[str, str] | None = None) -> str:
    from pipeline.repair.guard_intent import lower_intent_to_lines

    lines = lower_intent_to_lines(
        intent,
        operand_map=operand_map or {"destination": "eax", "source": "rbp"},
        parameters=U.PARAMETERS,
    )
    return chr(10).join(lines)


# --------------------------------------------------------------------------
# Pure helpers (unit-testable without guest/network)
# --------------------------------------------------------------------------


def total_tokens(tokens: Any) -> int:
    """Return the total tokens of one provider usage object (0 when absent)."""
    if not isinstance(tokens, dict):
        return 0
    if isinstance(tokens.get("total"), (int, float)):
        return int(tokens["total"])
    return int(tokens.get("prompt") or tokens.get("prompt_tokens") or 0) + int(
        tokens.get("completion") or tokens.get("completion_tokens") or 0
    )


def flatten_legacy_attempts(rounds: list[dict]) -> list[dict]:
    """Flatten per-authoring-attempt gate attempts, preserving EVERY round."""
    out: list[dict] = []
    for round_doc in rounds or []:
        for attempt in round_doc.get("gate_attempts") or []:
            item = dict(attempt)
            item["authoring_attempt"] = round_doc.get("attempt")
            out.append(item)
    return out


def summarize_legacy_rounds(rounds: list[dict]) -> dict[str, Any]:
    """Summarize what the legacy baseline actually did (never overstate).

    Rounds are kept per authoring attempt; a lowering failure or an authoring
    failure is recorded as such and never reported as "all mechanisms tried".
    """
    mechanisms = list(MECHANISMS)
    full = set(mechanisms)
    rounds_out: list[dict[str, Any]] = []
    complete_rejected: list[Any] = []
    partial: list[Any] = []
    lowering_failed: list[Any] = []
    authoring_failed: list[Any] = []
    gate_failed: list[Any] = []
    executed: list[str] = []
    for round_doc in rounds or []:
        attempt_no = round_doc.get("attempt")
        gate_attempts: list[dict[str, Any]] = []
        for attempt in round_doc.get("gate_attempts") or []:
            entry: dict[str, Any] = {
                "mechanism": attempt.get("mechanism"),
                "status": attempt.get("status") or attempt.get("reason"),
            }
            problems = attempt.get("problems") or []
            if problems:
                entry["problems"] = [str(p)[:160] for p in problems[:2]]
            if attempt.get("reason"):
                entry["reason"] = str(attempt["reason"])[:200]
            gate_attempts.append(entry)
            mechanism = attempt.get("mechanism")
            if isinstance(mechanism, str) and mechanism not in executed:
                executed.append(mechanism)
        round_out: dict[str, Any] = {
            "attempt": attempt_no,
            "authoring": round_doc.get("authoring"),
            "lowering": round_doc.get("lowering"),
            "gate_status": round_doc.get("gate_status"),
            "gate_attempts": gate_attempts,
        }
        if round_doc.get("error"):
            round_out["error"] = str(round_doc["error"])[:240]
        rounds_out.append(round_out)
        if round_doc.get("authoring") == "failed":
            authoring_failed.append(attempt_no)
        if round_doc.get("lowering") == "failed":
            lowering_failed.append(attempt_no)
        if round_doc.get("gate_status") == "failed":
            gate_failed.append(attempt_no)
        tried = {a.get("mechanism") for a in gate_attempts}
        if tried >= full and all(a.get("status") != "verified" for a in gate_attempts):
            complete_rejected.append(attempt_no)
        elif tried:
            partial.append(attempt_no)
    if not rounds:
        state = "not_run"
        note = (
            "The legacy baseline was not attempted in this run; no legacy "
            "mechanism result exists for this case yet."
        )
    elif complete_rejected:
        state = "all_mechanisms_rejected"
        note = (
            f"The legacy mechanisms {mechanisms} were executed on authoring "
            f"attempt(s) {complete_rejected} and every result was rejected by the "
            "frozen oracle. Compose a new Strategy Artifact within the frozen contract."
        )
    elif partial:
        state = "partial"
        note = (
            f"Only part of the legacy mechanism set was executed (attempts {partial}; "
            f"mechanisms actually executed: {executed}); no legacy mechanism produced "
            "an accepted repair. Compose a new Strategy Artifact within the frozen contract."
        )
    elif lowering_failed and not executed:
        state = "guard_lowering_failed"
        note = (
            "The legacy baseline guard could not be lowered on authoring attempt(s) "
            f"{lowering_failed}; no legacy mechanism was executed. Compose a new "
            "Strategy Artifact within the frozen contract."
        )
    elif authoring_failed and not executed:
        state = "authoring_failed"
        note = (
            "The legacy baseline authoring failed on attempt(s) "
            f"{authoring_failed}; no legacy mechanism was executed. Compose a new "
            "Strategy Artifact within the frozen contract."
        )
    else:
        state = "failed"
        note = (
            "The legacy baseline did not complete (gate failures on attempt(s) "
            f"{gate_failed}); no legacy mechanism produced an accepted repair. Compose "
            "a new Strategy Artifact within the frozen contract."
        )
    return {
        "mechanisms": mechanisms,
        "mechanisms_executed": executed,
        "complete_rejected_attempts": complete_rejected,
        "lowering_failed_attempts": lowering_failed,
        "authoring_failed_attempts": authoring_failed,
        "gate_failed_attempts": gate_failed,
        "state": state,
        "note": note,
        "rounds": rounds_out,
    }


def strategy_facts(
    *,
    case_id: str,
    fixture: dict,
    contract: dict,
    cases_doc: dict,
    row: dict,
    legacy_rounds: list[dict],
) -> dict[str, Any]:
    """Build the generic facts object the Strategy Author prompt receives."""
    site = fixture.get("defect_site") or {}
    reject = fixture.get("reject") or {}
    valid_cases = [
        {"argv": c.get("argv"), "stdin": c.get("stdin"), "expected": c.get("expected_candidate")}
        for c in (cases_doc.get("cases") or [])
        if c.get("kind") == "valid"
    ]
    invalid_cases = [
        {
            "argv": c.get("argv"),
            "stdin": c.get("stdin"),
            "expected_original": c.get("expected_original"),
            "expected_candidate": c.get("expected_candidate"),
        }
        for c in (cases_doc.get("cases") or [])
        if c.get("kind") == "invalid"
    ]
    return {
        "case_id": case_id,
        "defect_class": row.get("defect_class") or contract.get("defect_class"),
        "cwe": row.get("cwe") or contract.get("cwe"),
        "site_kind": row.get("site_kind"),
        "site_address": row.get("site_address") or site.get("address"),
        "site_instruction": site.get("instruction"),
        "site_bytes_hex": site.get("bytes"),
        "site_note": site.get("note"),
        "operand_registers": {
            "destination": "rax (the value loaded by the displaced load instruction)",
        },
        "valid_cases": valid_cases,
        "invalid_cases": invalid_cases,
        "contract": {
            "allowed_edits": contract.get("allowed_edits"),
            "reject_message": reject.get("message_literal"),
            "binary_sha256": contract.get("binary_sha256"),
        },
        "program_error_block": {
            "frozen_target": reject.get("skip_target"),
            "behavior": "the program's own frozen error block; expected invalid-case "
            "behaviour is listed above",
        },
        "legacy_closed_set": summarize_legacy_rounds(legacy_rounds),
    }


def strategy_accepts(verdict: Any, compliance: Any) -> bool:
    """Acceptance requires BOTH the frozen oracle verdict and contract compliance."""
    return (
        verdict == "verified"
        and isinstance(compliance, dict)
        and compliance.get("compliant") is True
    )


def strategy_history_path(case_id: str) -> Path:
    return STRATEGY_HISTORY_DIR / (case_id + ".json")


def load_strategy_history(case_id: str) -> dict[str, Any] | None:
    path = strategy_history_path(case_id)
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get("artifact"), dict) else None


def save_strategy_history(case_id: str, record: dict[str, Any]) -> Path:
    path = strategy_history_path(case_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8")
    return path


def verdict_case_rows(verdict_doc: Any) -> list[dict[str, Any]]:
    if not isinstance(verdict_doc, dict):
        return []
    return [
        {"id": c.get("id"), "kind": c.get("kind"), "status": c.get("status")}
        for c in (verdict_doc.get("cases") or [])
    ]


# --------------------------------------------------------------------------
# Main live run
# --------------------------------------------------------------------------

LEGACY_LIVE_REPAIR_ENV = "BDRE_ALLOW_LEGACY_GUI_LIVE_REPAIR"
LEGACY_RETIRED_CODE = "legacy_gui_live_repair_retired"


def main() -> int:
    if os.environ.get(LEGACY_LIVE_REPAIR_ENV) != "1":
        payload = {
            "status": "retired",
            "error": LEGACY_RETIRED_CODE,
            "legacy_only": True,
            "production_path_allowed": False,
            "executed": False,
            "message": (
                "scripts/gui_live_repair.py is a legacy-only reference path and is "
                "retired by default; use RepairJobV1 through the unified Jobs Service. "
                "Set " + LEGACY_LIVE_REPAIR_ENV + "=1 only for explicit legacy/demo "
                "reproduction."
            ),
        }
        print(json.dumps(payload, ensure_ascii=False))
        return 3
    parser = argparse.ArgumentParser()
    parser.add_argument("--case-id", required=True)
    parser.add_argument("--mode", choices=("live", "evolve"), default="live")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    args = parser.parse_args()

    run_tag = uuid.uuid4().hex[:8]
    out = (
        args.out or (ROOT / "var" / "gui-live" / (args.case_id + "-" + args.mode + "-" + run_tag))
    ).resolve()
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    U = load_runner()
    tools = U.load_tools()
    runnable, _ = U.inventory()
    row = next((r for r in runnable if r["case_id"] == args.case_id), None)
    if row is None:
        raise SystemExit("case not runnable: " + args.case_id)
    case_dir = (U.CORPUS / args.case_id).resolve()
    case = tools.load_case(case_dir, "juliet", args.case_id)
    key = load_key(find_key_file(args.key_file))
    provider_key_available = bool(key)
    fixture_doc = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    contract_bytes = (case_dir / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    contract_sha = hashlib.sha256(contract_bytes).hexdigest()
    cases_doc = case.get("cases_doc") or json.loads(
        (case_dir / "cases" / "cases.json").read_text(encoding="utf-8")
    )
    ctx = {
        "limactl": args.limactl,
        "vm": args.vm,
        "python": sys.executable,
        "now": U.NOW,
        "planner": "live",
        "sanitizer_mode": "native-rebuild",
        "live_model": args.model,
        "live_key_file": args.key_file,
        "live_dry_run": False,
        "report_file": None,
        "timeout": 10.0,
        "guest_timeout": args.guest_timeout,
        "host_timeout": 900.0,
        "skip_guest": False,
        "out_dir": out,
        "stage_run": Path.home() / ".bline-stage" / "gui-live",
    }
    ctx["guest"] = tools.guest_preflight(ctx)

    ledger_path = ROOT / "var" / "evolve" / "mechanism_ledger.json"
    ledger: dict = {}
    if ledger_path.is_file():
        try:
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
        except ValueError:
            ledger = {}
    prior = ledger.get(str(row.get("defect_class"))) or {}
    prior_mechanism = prior.get("mechanism")
    mechanism_list = tuple(MECHANISMS)
    if prior_mechanism in mechanism_list:
        mechanism_list = (prior_mechanism,) + tuple(
            m for m in mechanism_list if m != prior_mechanism
        )

    from pipeline.ai.provider import call_chat
    from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard

    strategy_engine = load_tool("gui_strategy_engine", "strategy_engine.py")
    compliance_mod = load_tool("gui_contract_compliance", "contract_compliance.py")
    open_runner = load_tool("gui_open_strategy_runner", "run_open_strategy.py")
    strategy_prompt = load_tool("gui_strategy_prompt", "strategy_prompt.py")

    site_doc = fixture_doc.get("defect_site") or {}
    reject_doc = fixture_doc.get("reject") or {}
    operand_map = site_doc.get("roles", {}).get("operand_map") or {
        "destination": "eax",
        "source": "rbp",
    }
    reject_message = reject_doc.get("message_literal")
    if reject_message:
        message = str(reject_message).encode("utf-8")
    else:
        message = U.REJECT_MESSAGE
    error_block_vaddr = (
        int(str(reject_doc["skip_target"]), 16) if reject_doc.get("skip_target") else None
    )
    site_vaddr = int(str(row.get("site_address") or "0x0"), 16)
    site_bytes = bytes.fromhex(str(site_doc.get("bytes") or ""))
    phases: list[dict] = []
    started = time.time()

    def run_gate(guard_source: str, tag: str) -> tuple[list[dict], dict | None]:
        gate_attempts: list[dict] = []
        gate_accepted: dict | None = None
        for mechanism in mechanism_list:
            apply_dir = work / (tag + "-apply-" + mechanism)
            if apply_dir.exists():
                shutil.rmtree(apply_dir)
            try:
                applied = apply_instruction_guard(
                    case["case_dir"] / "vuln.elf",
                    apply_dir,
                    site_vaddr=site_vaddr,
                    guard_source=guard_source,
                    instruction=site_bytes,
                    roles={},
                    parameters=U.PARAMETERS,
                    message=message,
                    plan_id="gui-live-" + tag + "-" + mechanism,
                    now=U.NOW,
                    allow_cave_free=True,
                    reject_mode=mechanism,
                    error_block_vaddr=error_block_vaddr,
                )
            except (ApplyPlanError, TypeError) as exc:
                gate_attempts.append(
                    {"mechanism": mechanism, "status": "rejected", "reason": str(exc)[:240]}
                )
                continue
            candidate = (
                Path(str(applied.get("candidate")))
                if applied.get("candidate")
                else apply_dir / "candidate.elf"
            )
            case_copy = work / (tag + "-case-" + mechanism)
            if case_copy.exists():
                shutil.rmtree(case_copy)
            shutil.copytree(case["case_dir"], case_copy)
            case_for_guest = dict(case)
            case_for_guest["case_dir"] = case_copy
            case_for_guest["case_id"] = case["case_id"] + "-" + tag + "-" + mechanism
            verified = U.guest_verify(tools, case_for_guest, ctx, candidate, apply_dir / "guest")
            gate_attempts.append(
                {
                    "mechanism": mechanism,
                    "status": verified.get("verdict") or "error",
                    "candidate_sha256": verified.get("candidate_sha256"),
                    "verdict_sha256": verified.get("verdict_sha256"),
                    "problems": (verified.get("problems") or [])[:4],
                }
            )
            if verified.get("verdict") == "verified" and gate_accepted is None:
                gate_accepted = {
                    "mechanism": mechanism,
                    "candidate": candidate,
                    "verdict_sha256": verified.get("verdict_sha256"),
                    "candidate_sha256": verified.get("candidate_sha256"),
                    "verified": verified,
                }
                if mechanism == prior_mechanism:
                    break
        return gate_attempts, gate_accepted

    def apply_and_verify_strategy(artifact: dict, tag: str) -> dict[str, Any]:
        """Compile/apply one Strategy Artifact, check compliance, run guest+oracle."""
        apply_dir = work / ("strategy-" + tag)
        if apply_dir.exists():
            shutil.rmtree(apply_dir)
        artifact_doc = json.loads(json.dumps(artifact))
        try:
            applied = strategy_engine.apply_strategy(
                artifact_doc,
                case_dir=case_dir,
                out_dir=apply_dir,
                parameters=U.PARAMETERS,
            )
        except Exception as exc:  # noqa: BLE001 - engine fails closed
            return {"error": f"engine rejected: {exc}"[:300], "compliance": None, "verdict": None}
        candidate = Path(applied["candidate"])
        manifest = Path(applied["manifest"])
        artifact_file = apply_dir / "strategy-artifact.json"
        try:
            compliance = compliance_mod.check_candidate(
                case_dir=case_dir,
                candidate_path=candidate,
                manifest_path=manifest,
                artifact_path=artifact_file,
                rebuild=True,
            )
        except Exception as exc:  # noqa: BLE001 - independent checker fails closed
            compliance = {
                "compliant": False,
                "failed": ["compliance_error"],
                "error": str(exc)[:200],
                "checks": [],
            }
        case_copy = work / ("strategy-case-" + tag)
        if case_copy.exists():
            shutil.rmtree(case_copy)
        shutil.copytree(case["case_dir"], case_copy)
        case_for_guest = dict(case)
        case_for_guest["case_dir"] = case_copy
        case_for_guest["case_id"] = case["case_id"] + "-strategy-" + tag
        verified = U.guest_verify(tools, case_for_guest, ctx, candidate, apply_dir / "guest")
        verdict_doc = verified.get("verdict_doc")
        if verdict_doc is None:
            verdict_path = apply_dir / "guest" / "verdict.json"
            if verdict_path.is_file():
                try:
                    verdict_doc = json.loads(verdict_path.read_text(encoding="utf-8"))
                except ValueError:
                    verdict_doc = None
        return {
            "candidate": candidate,
            "manifest": manifest,
            "artifact_file": artifact_file,
            "candidate_sha256": applied.get("candidate_sha256") or verified.get("candidate_sha256"),
            "verdict": verified.get("verdict") or "error",
            "verdict_sha256": verified.get("verdict_sha256"),
            "problems": (verified.get("problems") or [])[:4],
            "compliance": {
                "compliant": compliance.get("compliant"),
                "failed": compliance.get("failed") or [],
                "checks": len(compliance.get("checks") or []),
                "rebuilt": compliance.get("rebuilt"),
            },
            "declared_validation_plan": artifact.get("validation_plan"),
            "executed_checks": verdict_case_rows(verdict_doc),
            "strategy_id": artifact.get("strategy_id"),
            "atoms": [a.get("action") for a in (artifact.get("reject_plan") or [])],
            "provenance": artifact.get("provenance"),
            "error": None,
        }

    # ---- 1. history first: deterministic reuse of a saved Strategy Artifact --
    pathway: str | None = None
    strategy_accepted: dict[str, Any] | None = None
    history = load_strategy_history(args.case_id)
    history_attempted = False
    history_reused = False
    strategy_attempts: list[dict] = []
    discovery_attempted = False
    if history is not None:
        if history.get("contract_sha256") != contract_sha:
            phases.append(
                {
                    "phase": "strategy-history-reuse",
                    "status": "skipped",
                    "reason": "saved artifact was authored under a different contract hash",
                }
            )
        else:
            history_attempted = True
            reused_result = apply_and_verify_strategy(history["artifact"], "history")
            if strategy_accepts(reused_result.get("verdict"), reused_result.get("compliance")):
                history_reused = True
                strategy_accepted = {
                    **reused_result,
                    "artifact": history["artifact"],
                    "reused_from_history": True,
                    "source": "history",
                    "attempts": [],
                }
                phases.append(
                    {
                        "phase": "strategy-history-reuse",
                        "status": "verified",
                        "strategy_id": history.get("strategy_id"),
                        "candidate_sha256": reused_result.get("candidate_sha256"),
                        "verdict_sha256": reused_result.get("verdict_sha256"),
                        "tokens": 0,
                    }
                )
            else:
                phases.append(
                    {
                        "phase": "strategy-history-reuse",
                        "status": "rejected",
                        "reason": (
                            reused_result.get("error")
                            or "; ".join(reused_result.get("problems") or [])
                            or ",".join((reused_result.get("compliance") or {}).get("failed") or [])
                            or "history artifact no longer accepted"
                        )[:240],
                    }
                )

    # ---- 2. legacy baseline (closed mechanism set, per-attempt evidence) ----
    authored: dict = {}
    accepted: dict | None = None
    authoring_calls = 0
    legacy_rounds: list[dict] = []
    if strategy_accepted is None:
        if not key:
            phases.append(
                {
                    "phase": "legacy-baseline",
                    "status": "skipped",
                    "reason": "provider key unavailable; legacy AI baseline not attempted",
                }
            )
        else:
            for attempt_no in range(1, MAX_AUTHORING_CALLS + 1):
                tag = "authoring" if attempt_no == 1 else "authoring-retry"
                authored = U.author_guard(
                    case, row, api_key=key, model=args.model, out_dir=work / tag, reuse=False
                )
                authoring_calls += 1
                round_doc: dict[str, Any] = {
                    "attempt": attempt_no,
                    "tag": tag,
                    "authoring": "ok" if authored.get("plan") else "failed",
                    "tokens": authored.get("tokens"),
                    "lowering": None,
                    "gate_status": "not_run",
                    "gate_attempts": [],
                }
                phases.append(
                    {
                        "phase": "ai-authoring" if attempt_no == 1 else "ai-authoring-retry",
                        "status": round_doc["authoring"],
                        "tokens": authored.get("tokens"),
                        "error": authored.get("error"),
                    }
                )
                if authored.get("plan") is None:
                    round_doc["error"] = authored.get("error")
                    legacy_rounds.append(round_doc)
                    continue
                plan = authored["plan"]
                guard = plan.get("guard") or {}
                try:
                    intent = json.loads(guard["source"])
                    guard_source = lower_guard(U, intent, operand_map=operand_map)
                except Exception as exc:  # noqa: BLE001 - baseline fails, discovery continues
                    round_doc.update({"lowering": "failed", "error": str(exc)[:240]})
                    legacy_rounds.append(round_doc)
                    phases.append(
                        {
                            "phase": "legacy-baseline-lowering",
                            "status": "failed",
                            "attempt": attempt_no,
                            "error": str(exc)[:240],
                        }
                    )
                    continue
                round_doc["lowering"] = "ok"
                try:
                    gate_attempts, gate_accepted = run_gate(guard_source, "a" + str(attempt_no))
                except Exception as exc:  # noqa: BLE001 - baseline failure is negative evidence
                    round_doc.update({"gate_status": "failed", "error": str(exc)[:240]})
                    legacy_rounds.append(round_doc)
                    phases.append(
                        {
                            "phase": "legacy-baseline-gate",
                            "status": "failed",
                            "attempt": attempt_no,
                            "error": str(exc)[:240],
                        }
                    )
                    continue
                round_doc["gate_status"] = "executed"
                round_doc["gate_attempts"] = gate_attempts
                legacy_rounds.append(round_doc)
                if gate_accepted is not None:
                    accepted = gate_accepted
                    break
    attempts = flatten_legacy_attempts(legacy_rounds)
    legacy_summary = summarize_legacy_rounds(legacy_rounds)
    if strategy_accepted is None and accepted is None:
        phases.append({"phase": "legacy-baseline", "status": legacy_summary["state"]})

    # ---- 3. strategy discovery (only when history + legacy both failed) ----
    provider_key_error: str | None = None
    if strategy_accepted is None and accepted is None:
        discovery_attempted = True
        phases.append(
            {
                "phase": "strategy-discovery-required",
                "status": "required",
                "legacy_summary": legacy_summary,
            }
        )
        previous_error = None
        if not key:
            provider_key_error = "provider key unavailable; strategy discovery not attempted"
            phases.append(
                {
                    "phase": "strategy-authoring",
                    "status": "skipped",
                    "reason": provider_key_error,
                }
            )
        for attempt_no in range(1, MAX_STRATEGY_ATTEMPTS + 1) if key else ():
            facts = strategy_facts(
                case_id=args.case_id,
                fixture=fixture_doc,
                contract=contract,
                cases_doc=cases_doc,
                row=row,
                legacy_rounds=legacy_rounds,
            )
            user = strategy_prompt.build_user_prompt(facts, previous_error)
            system = strategy_prompt.SYSTEM
            prompt = {"system": system, "user": user}
            prompt_sha = hashlib.sha256((system + "\n" + user).encode("utf-8")).hexdigest()
            (work / f"strategy-prompt-{attempt_no}.json").write_text(
                json.dumps(prompt, ensure_ascii=False, indent=1), encoding="utf-8"
            )
            entry: dict[str, Any] = {"attempt": attempt_no}
            try:
                response = call_chat(system, user, key, args.model)
            except Exception as exc:  # noqa: BLE001 - provider failure is recorded
                entry.update({"valid": False, "error": f"provider error: {exc}"[:240]})
                strategy_attempts.append(entry)
                previous_error = entry["error"]
                continue
            choices = response.get("choices") or []
            content = (choices[0].get("message") or {}).get("content") if choices else None
            usage = response.get("usage")
            provider_model = (
                response.get("model") if isinstance(response.get("model"), str) else None
            )
            entry.update(
                {
                    "tokens": usage,
                    "provider_response_model": provider_model,
                    "requested_model": args.model,
                }
            )
            if not isinstance(content, str):
                entry.update({"valid": False, "error": "response has no message content"})
                strategy_attempts.append(entry)
                previous_error = entry["error"]
                continue
            response_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
            (work / f"strategy-response-{attempt_no}.txt").write_text(content, encoding="utf-8")
            try:
                artifact = json.loads(content)
            except json.JSONDecodeError as exc:
                entry.update(
                    {
                        "valid": False,
                        "error": f"response is not JSON: {exc}"[:200],
                        "response_sha256": response_sha,
                    }
                )
                strategy_attempts.append(entry)
                previous_error = entry["error"]
                continue
            if not isinstance(artifact, dict):
                entry.update(
                    {
                        "valid": False,
                        "error": "response is not a JSON object",
                        "response_sha256": response_sha,
                    }
                )
                strategy_attempts.append(entry)
                previous_error = entry["error"]
                continue
            artifact = open_runner.bind_provenance(
                artifact,
                requested_model=args.model,
                provider_model=provider_model,
                prompt_sha256=prompt_sha,
                response_sha256=response_sha,
            )
            entry.update(
                {
                    "model": artifact["provenance"].get("model"),
                    "model_declared_by_model": artifact["provenance"].get(
                        "model_declared_by_model"
                    ),
                    "response_sha256": response_sha,
                }
            )
            try:
                strategy_engine.validate_artifact(
                    artifact,
                    fixture_manifest=fixture_doc,
                    case_id=args.case_id,
                )
            except Exception as exc:  # noqa: BLE001 - validator fails closed
                entry.update({"valid": False, "error": str(exc)[:240]})
                strategy_attempts.append(entry)
                previous_error = entry["error"]
                continue
            result = apply_and_verify_strategy(artifact, f"authoring{attempt_no}")
            entry.update(
                {
                    "valid": True,
                    "strategy_id": artifact.get("strategy_id"),
                    "atoms": [a.get("action") for a in (artifact.get("reject_plan") or [])],
                    "verdict": result.get("verdict"),
                    "problems": result.get("problems") or [],
                    "candidate_sha256": result.get("candidate_sha256"),
                    "verdict_sha256": result.get("verdict_sha256"),
                    "compliance": result.get("compliance"),
                    "error": result.get("error"),
                }
            )
            if result.get("error"):
                entry["valid"] = False
            if strategy_accepts(result.get("verdict"), result.get("compliance")):
                strategy_accepted = {
                    **result,
                    "artifact": artifact,
                    "reused_from_history": False,
                    "source": "discovery",
                    "attempts": strategy_attempts,
                    "tokens": usage,
                }
                strategy_attempts.append(entry)
                save_strategy_history(
                    args.case_id,
                    {
                        "case_id": args.case_id,
                        "strategy_id": artifact.get("strategy_id"),
                        "atoms": [a.get("action") for a in (artifact.get("reject_plan") or [])],
                        "artifact": artifact,
                        "contract_sha256": contract_sha,
                        "candidate_sha256": result.get("candidate_sha256"),
                        "verdict_sha256": result.get("verdict_sha256"),
                        "provenance": artifact.get("provenance"),
                        "saved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    },
                )
                break
            reasons = [str(p)[:140] for p in (result.get("problems") or [])[:1]]
            failed = (result.get("compliance") or {}).get("failed") or []
            if failed:
                reasons.append("compliance failed: " + ",".join(failed[:4]))
            if result.get("error"):
                reasons.append(str(result["error"]))
            previous_error = "; ".join(reasons) or "candidate was rejected by the oracle"
            entry["error"] = previous_error[:240]
            strategy_attempts.append(entry)
        if key:
            phases.append(
                {
                    "phase": "strategy-authoring",
                    "status": "verified" if strategy_accepted else "rejected",
                    "attempts": [
                        {
                            "attempt": a.get("attempt"),
                            "valid": a.get("valid"),
                            "verdict": a.get("verdict"),
                            "error": a.get("error"),
                        }
                        for a in strategy_attempts
                    ],
                }
            )

    if strategy_accepted is not None:
        pathway = (
            "strategy_reuse"
            if strategy_accepted.get("reused_from_history")
            else "strategy_discovery"
        )
    elif accepted is not None:
        pathway = "legacy"

    # ---- ledger / experience -------------------------------------------------
    reused_legacy = bool(prior_mechanism and accepted and accepted["mechanism"] == prior_mechanism)
    if accepted is not None:
        prior_count = int(prior.get("accepted_runs") or 0)
        prior_reuse = int(prior.get("reuse_runs") or 0)
        prior_saved = int(prior.get("saved_verifications") or 0)
        saved_this_run = max(0, len(MECHANISMS) - len(attempts))
        ledger[str(row.get("defect_class"))] = {
            "mechanism": accepted["mechanism"],
            "accepted_runs": prior_count + 1,
            "reuse_runs": prior_reuse + (1 if reused_legacy else 0),
            "saved_verifications": prior_saved + saved_this_run,
            "last_case": args.case_id,
            "last_verdict_sha256": accepted["verdict_sha256"],
            "last_tokens": authored.get("tokens"),
        }
    if strategy_accepted is not None:
        entry_doc = dict(ledger.get(str(row.get("defect_class"))) or {})
        previous_strategy = dict(entry_doc.get("strategy") or {})
        entry_doc["strategy"] = {
            "case_id": args.case_id,
            "strategy_id": strategy_accepted.get("strategy_id"),
            "atoms": strategy_accepted.get("atoms"),
            "provenance_model": (strategy_accepted.get("provenance") or {}).get("model"),
            "contract_sha256": contract_sha,
            "accepted_runs": int(previous_strategy.get("accepted_runs") or 0) + 1,
            "reuse_runs": int(previous_strategy.get("reuse_runs") or 0)
            + (1 if strategy_accepted.get("reused_from_history") else 0),
            "last_candidate_sha256": strategy_accepted.get("candidate_sha256"),
            "last_verdict_sha256": strategy_accepted.get("verdict_sha256"),
            "last_tokens": strategy_accepted.get("tokens"),
        }
        ledger[str(row.get("defect_class"))] = entry_doc
    if accepted is not None or strategy_accepted is not None:
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=1), encoding="utf-8")
    class_ledger = ledger.get(str(row.get("defect_class"))) or {}
    payload_ledger = {
        "prior_mechanism": prior_mechanism,
        "reused_from_ledger": reused_legacy,
        "accepted_runs": int(class_ledger.get("accepted_runs") or 0),
        "reuse_runs": int(class_ledger.get("reuse_runs") or 0),
        "saved_verifications": int(class_ledger.get("saved_verifications") or 0),
        "explored_mechanisms": [a["mechanism"] for a in attempts],
        "space_size": len(MECHANISMS),
        "legacy_rounds": len(legacy_rounds),
        "legacy_summary_state": legacy_summary["state"],
        "pathway": pathway,
        "strategy": class_ledger.get("strategy"),
    }
    phases.append(
        {"phase": "evolve-gate", "status": "gate", "ledger": payload_ledger, "attempts": attempts}
    )
    phases.append(
        {
            "phase": "apply+guest",
            "status": "ok" if (accepted or strategy_accepted) else "rejected",
            "pathway": pathway,
            "attempts": attempts,
            "strategy_attempts": strategy_attempts,
        }
    )

    # ---- payload -------------------------------------------------------------
    if accepted is not None:
        candidate_sha = accepted["candidate_sha256"]
        verdict_sha = accepted["verdict_sha256"]
    elif strategy_accepted is not None:
        candidate_sha = strategy_accepted.get("candidate_sha256")
        verdict_sha = strategy_accepted.get("verdict_sha256")
    else:
        candidate_sha = None
        verdict_sha = None
    strategy_tokens = sum(total_tokens(a.get("tokens")) for a in strategy_attempts)
    legacy_tokens = total_tokens(authored.get("tokens"))
    strategy_payload: dict[str, Any] | None = None
    if discovery_attempted or history_attempted or strategy_accepted is not None:
        last_error = None
        for item in reversed(strategy_attempts):
            if item.get("error"):
                last_error = item.get("error")
                break
        if last_error is None:
            last_error = provider_key_error
        strategy_payload = {
            "required": discovery_attempted,
            "attempted": discovery_attempted and bool(key),
            "provider_key_error": provider_key_error,
            "status": (
                "reused"
                if history_reused
                else (
                    "verified"
                    if strategy_accepted
                    else ("rejected" if discovery_attempted else "not_required")
                )
            ),
            "reused_from_history": history_reused,
            "history_available": history is not None,
            "history_attempted": history_attempted,
            "strategy_id": (strategy_accepted or {}).get("strategy_id"),
            "atoms": (strategy_accepted or {}).get("atoms"),
            "provenance": (strategy_accepted or {}).get("provenance"),
            "contract_sha256": contract_sha,
            "candidate_sha256": candidate_sha if strategy_accepted else None,
            "verdict_sha256": verdict_sha if strategy_accepted else None,
            "compliance": (strategy_accepted or {}).get("compliance"),
            "declared_validation_plan": (strategy_accepted or {}).get("declared_validation_plan"),
            "executed_checks": (strategy_accepted or {}).get("executed_checks") or [],
            "attempts": strategy_attempts,
            "last_error": last_error,
            "artifact": (strategy_accepted or {}).get("artifact"),
        }
    payload: dict[str, Any] = {
        "status": "verified" if (accepted or strategy_accepted) else "rejected",
        "mode": args.mode,
        "case_id": args.case_id,
        "pathway": pathway,
        "mechanism": accepted["mechanism"] if accepted else None,
        "candidate_sha256": candidate_sha,
        "verdict_sha256": verdict_sha,
        "gate": {"accepted": bool(accepted), "attempts": attempts, "rounds": legacy_rounds},
        "legacy_rounds": legacy_rounds,
        "legacy_summary": legacy_summary,
        "provider_key_available": provider_key_available,
        "strategy": strategy_payload,
        "tokens": authored.get("tokens"),
        "strategy_tokens": strategy_tokens if discovery_attempted else 0,
        "total_tokens": legacy_tokens + (strategy_tokens if discovery_attempted else 0),
        "authoring_calls": authoring_calls,
        "strategy_authoring_calls": sum(
            1 for a in strategy_attempts if "provider_response_model" in a
        ),
        "history": {
            "available": history is not None,
            "attempted": history_attempted,
            "reused": history_reused,
        },
        "phases": phases,
        "elapsed_ms": int((time.time() - started) * 1000),
        "ledger": payload_ledger,
        "out_dir": str(out),
    }
    if accepted is not None or strategy_accepted is not None:
        final = out / "artifacts"
        final.mkdir(parents=True, exist_ok=True)
        if accepted is not None:
            shutil.copy2(accepted["candidate"], final / "candidate.elf")
            verdict_file = Path(str(accepted["verified"].get("verdict_path") or ""))
            if not verdict_file.is_file():
                fallback = next(iter(out.glob("work/a*-apply-*/guest/verdict.json")), None)
                if fallback is None:
                    fallback = next(iter(out.glob("work/apply-*/guest/verdict.json")), None)
                if fallback is not None:
                    verdict_file = fallback
            if verdict_file.is_file():
                shutil.copy2(verdict_file, final / "verdict.json")
            elif accepted["verified"].get("verdict_doc"):
                (final / "verdict.json").write_text(
                    json.dumps(accepted["verified"]["verdict_doc"], ensure_ascii=False, indent=1),
                    encoding="utf-8",
                )
            manifest_file = next(out.glob("work/a*-apply-*/edit-manifest.json"), None)
            if manifest_file is None:
                manifest_file = next(out.glob("work/apply-*/edit-manifest.json"), None)
            if manifest_file is not None:
                shutil.copy2(manifest_file, final / "edit-manifest.json")
        else:
            shutil.copy2(strategy_accepted["candidate"], final / "candidate.elf")
            if strategy_accepted.get("manifest") is not None:
                shutil.copy2(Path(strategy_accepted["manifest"]), final / "edit-manifest.json")
                shutil.copy2(Path(strategy_accepted["manifest"]), final / "strategy-manifest.json")
            if strategy_accepted.get("artifact_file") is not None:
                shutil.copy2(
                    Path(strategy_accepted["artifact_file"]), final / "strategy-artifact.json"
                )
            verdict_src = next(iter(out.glob("work/strategy-*/guest/verdict.json")), None)
            if verdict_src is None:
                verdict_src = next(iter(out.glob("work/strategy-*/guest/guest/verdict.json")), None)
            if verdict_src is not None:
                shutil.copy2(verdict_src, final / "verdict.json")
        payload["artifacts"] = {
            key_name: str(final / name)
            for key_name, name in (
                ("candidate", "candidate.elf"),
                ("manifest", "edit-manifest.json"),
                ("verdict", "verdict.json"),
                ("strategy_artifact", "strategy-artifact.json"),
                ("strategy_manifest", "strategy-manifest.json"),
            )
            if (final / name).is_file()
        }
    (out / "live-result.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(json.dumps(payload))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
