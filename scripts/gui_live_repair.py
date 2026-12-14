"""Live AI repair driver for the GUI (real provider call + guest + oracle).

Every run: the model authors a guard predicate for the requested case, the
engine lowers/applies it, the Lima guest executes original and candidate and
the frozen case oracle decides. The closed mechanism space is explored with
real guest runs and the accepted mechanism is written into a persistent
evolution ledger; later runs consult that ledger first (reuse short-circuit).

A rejected gate triggers one more real authoring call (provider variance is
real and recorded), so a run can report authoring_calls=2.
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import shutil
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MECHANISMS = ("error_branch", "continue_stdout", "continue")
MAX_AUTHORING_CALLS = 2


def load_runner():
    path = ROOT / "benchmark" / "b-line" / "tools" / "run_universality_sweep.py"
    spec = importlib.util.spec_from_file_location("univ_runner_gui", path)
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


def main() -> int:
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
        args.out
        or (ROOT / "var" / "gui-live" / (args.case_id + "-" + args.mode + "-" + run_tag))
    ).resolve()
    work = out / "work"
    work.mkdir(parents=True, exist_ok=True)
    U = load_runner()
    tools = U.load_tools()
    runnable, _ = U.inventory()
    row = next((r for r in runnable if r["case_id"] == args.case_id), None)
    if row is None:
        raise SystemExit("case not runnable: " + args.case_id)
    case = tools.load_case((U.CORPUS / args.case_id).resolve(), "juliet", args.case_id)
    key = load_key(find_key_file(args.key_file))
    if not key:
        raise SystemExit("provider key unavailable")
    ctx = {
        "limactl": args.limactl, "vm": args.vm, "python": sys.executable,
        "now": U.NOW, "planner": "live", "sanitizer_mode": "native-rebuild",
        "live_model": args.model, "live_key_file": args.key_file,
        "live_dry_run": False, "report_file": None, "timeout": 10.0,
        "guest_timeout": args.guest_timeout, "host_timeout": 900.0,
        "skip_guest": False, "out_dir": out,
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

    from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard

    fixture_doc = json.loads(
        (U.CORPUS / args.case_id / "fixture-manifest.json").read_text(encoding="utf-8")
    )
    site_doc = fixture_doc.get("defect_site") or {}
    reject_doc = fixture_doc.get("reject") or {}
    operand_map = site_doc.get("roles", {}).get("operand_map") \
        or {"destination": "eax", "source": "rbp"}
    reject_message = reject_doc.get("message_literal")
    if reject_message:
        message = str(reject_message).encode("utf-8")
    else:
        message = U.REJECT_MESSAGE
    error_block_vaddr = (int(str(reject_doc["skip_target"]), 16)
                         if reject_doc.get("skip_target") else None)

    site_vaddr = int(str(row.get("site_address") or "0x0"), 16)
    site_bytes = bytes.fromhex(
        str(
            (
                json.loads(
                    (U.CORPUS / args.case_id / "fixture-manifest.json").read_text(
                        encoding="utf-8"
                    )
                ).get("defect_site")
                or {}
            ).get("bytes")
            or ""
        )
    )
    phases: list[dict] = []
    started = time.time()

    def run_gate(guard_source: str, tag: str) -> tuple[list[dict], dict | None]:
        attempts: list[dict] = []
        accepted: dict | None = None
        for mechanism in mechanism_list:
            apply_dir = work / (tag + "-apply-" + mechanism)
            if apply_dir.exists():
                shutil.rmtree(apply_dir)
            try:
                applied = apply_instruction_guard(
                    case["case_dir"] / "vuln.elf", apply_dir,
                    site_vaddr=site_vaddr, guard_source=guard_source,
                    instruction=site_bytes, roles={}, parameters=U.PARAMETERS,
                    message=message, plan_id="gui-live-" + tag + "-" + mechanism,
                    now=U.NOW, allow_cave_free=True, reject_mode=mechanism,
                    error_block_vaddr=error_block_vaddr,
                )
            except (ApplyPlanError, TypeError) as exc:
                attempts.append({"mechanism": mechanism, "status": "rejected",
                                 "reason": str(exc)[:240]})
                continue
            candidate = Path(str(applied.get("candidate"))) if applied.get("candidate") \
                else apply_dir / "candidate.elf"
            case_copy = work / (tag + "-case-" + mechanism)
            if case_copy.exists():
                shutil.rmtree(case_copy)
            shutil.copytree(case["case_dir"], case_copy)
            case_for_guest = dict(case)
            case_for_guest["case_dir"] = case_copy
            case_for_guest["case_id"] = case["case_id"] + "-" + tag + "-" + mechanism
            verified = U.guest_verify(tools, case_for_guest, ctx, candidate,
                                      apply_dir / "guest")
            attempts.append({
                "mechanism": mechanism,
                "status": verified.get("verdict") or "error",
                "candidate_sha256": verified.get("candidate_sha256"),
                "verdict_sha256": verified.get("verdict_sha256"),
                "problems": (verified.get("problems") or [])[:4],
            })
            if verified.get("verdict") == "verified" and accepted is None:
                accepted = {
                    "mechanism": mechanism, "candidate": candidate,
                    "verdict_sha256": verified.get("verdict_sha256"),
                    "candidate_sha256": verified.get("candidate_sha256"),
                    "verified": verified,
                }
                if mechanism == prior_mechanism:
                    break
        return attempts, accepted

    authored: dict = {}
    attempts: list[dict] = []
    accepted: dict | None = None
    authoring_calls = 0
    for attempt_no in range(1, MAX_AUTHORING_CALLS + 1):
        tag = "authoring" if attempt_no == 1 else "authoring-retry"
        authored = U.author_guard(case, row, api_key=key, model=args.model,
                                  out_dir=work / tag, reuse=False)
        authoring_calls += 1
        phases.append({
            "phase": "ai-authoring" if attempt_no == 1 else "ai-authoring-retry",
            "status": "ok" if authored.get("plan") else "failed",
            "tokens": authored.get("tokens"), "error": authored.get("error"),
        })
        if authored.get("plan") is None:
            continue
        plan = authored["plan"]
        guard = plan.get("guard") or {}
        intent = json.loads(guard["source"])
        guard_source = lower_guard(U, intent, operand_map=operand_map)
        attempts, accepted = run_gate(guard_source, "a" + str(attempt_no))
        if accepted is not None:
            break

    reused = bool(prior_mechanism and accepted
                  and accepted["mechanism"] == prior_mechanism)
    if accepted:
        prior_count = int(prior.get("accepted_runs") or 0)
        prior_reuse = int(prior.get("reuse_runs") or 0)
        prior_saved = int(prior.get("saved_verifications") or 0)
        saved_this_run = max(0, len(MECHANISMS) - len(attempts))
        ledger[str(row.get("defect_class"))] = {
            "mechanism": accepted["mechanism"],
            "accepted_runs": prior_count + 1,
            "reuse_runs": prior_reuse + (1 if reused else 0),
            "saved_verifications": prior_saved + saved_this_run,
            "last_case": args.case_id,
            "last_verdict_sha256": accepted["verdict_sha256"],
            "last_tokens": authored.get("tokens"),
        }
        ledger_path.parent.mkdir(parents=True, exist_ok=True)
        ledger_path.write_text(json.dumps(ledger, ensure_ascii=False, indent=1),
                               encoding="utf-8")
    class_ledger = ledger.get(str(row.get("defect_class"))) or {}
    payload_ledger = {
        "prior_mechanism": prior_mechanism,
        "reused_from_ledger": reused,
        "accepted_runs": int(class_ledger.get("accepted_runs") or 0),
        "reuse_runs": int(class_ledger.get("reuse_runs") or 0),
        "saved_verifications": int(class_ledger.get("saved_verifications") or 0),
        "explored_mechanisms": [a["mechanism"] for a in attempts],
        "space_size": len(MECHANISMS),
    }
    phases.append({"phase": "evolve-gate", "status": "gate",
                   "ledger": payload_ledger, "attempts": attempts})
    phases.append({"phase": "apply+guest", "status": "ok" if accepted else "rejected",
                   "attempts": attempts})
    payload: dict = {
        "status": "verified" if accepted else "rejected",
        "mode": args.mode,
        "case_id": args.case_id,
        "mechanism": accepted["mechanism"] if accepted else None,
        "candidate_sha256": accepted["candidate_sha256"] if accepted else None,
        "verdict_sha256": accepted["verdict_sha256"] if accepted else None,
        "gate": {"accepted": bool(accepted), "attempts": attempts},
        "tokens": authored.get("tokens"),
        "authoring_calls": authoring_calls,
        "phases": phases,
        "elapsed_ms": int((time.time() - started) * 1000),
        "ledger": payload_ledger,
        "out_dir": str(out),
    }
    if accepted:
        final = out / "artifacts"
        final.mkdir(parents=True, exist_ok=True)
        shutil.copy2(accepted["candidate"], final / "candidate.elf")
        verdict_file = Path(str(accepted["verified"].get("verdict_path") or ""))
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
        payload["artifacts"] = {
            key_name: str(final / name)
            for key_name, name in (
                ("candidate", "candidate.elf"),
                ("manifest", "edit-manifest.json"),
                ("verdict", "verdict.json"),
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
