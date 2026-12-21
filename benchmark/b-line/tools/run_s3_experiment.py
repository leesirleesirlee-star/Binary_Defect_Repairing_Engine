"""S3 Experience Memory v1 experiment runner.

Two controlled experiments on the S2 blind track pipeline:

A. Held-out cross-case comparison (Baseline vs Defect-class Memory):
   memory is built ONLY from training cases; held-out evaluation cases are never
   in memory. Baseline arm runs the blind pipeline with no memory hints; memory
   arm runs the identical runner/limits with --memory-file (retrieved sibling
   episodes as hints for localisation and repair). Reports top-1/top-3, repair
   accepted, tokens, guest verifications, changed top-1 and negative transfer.

B. Within-case memory replay (Case Memory):
   for training cases with an accepted Strategy Artifact, replay the saved
   artifact deterministically (engine -> compliance -> guest -> oracle), zero AI
   calls/tokens; baseline tokens come from the same training cases' recorded S2
   baseline runs. Reports cost saved with no loss of verified rate.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
TOOLS = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import blind_localise  # noqa: E402
import contract_compliance  # noqa: E402
import experience_memory  # noqa: E402
import strategy_engine  # noqa: E402
from run_blind_track import CASES_DIR, load_universality  # noqa: E402

DEFAULT_TRAIN = [
    "cwe476-null-deref-stderr-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe125-CWE129_fgets-01",
]
DEFAULT_EVAL = [
    "cwe476-null-deref-argv-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fscanf-01",
]


def _load_track():
    spec = importlib.util.spec_from_file_location(
        "run_blind_track_s3", TOOLS / "run_blind_track.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_arm(
    *,
    arm: str,
    out: Path,
    eval_cases: list[str],
    model: str,
    key_file: Path | None,
    memory_file: Path | None,
    max_localise_attempts: int,
    max_repair_attempts: int,
    memory_k: int,
) -> int:
    out.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        str(TOOLS / "run_blind_track.py"),
        "--cases",
        ",".join(eval_cases),
        "--repair-cases",
        "all",
        "--model",
        model,
        "--out",
        str(out),
        "--max-localise-attempts",
        str(max_localise_attempts),
        "--max-repair-attempts",
        str(max_repair_attempts),
    ]
    if key_file is not None:
        cmd += ["--key-file", str(key_file)]
    if memory_file is not None:
        cmd += ["--memory-file", str(memory_file), "--memory-k", str(memory_k)]
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
    (out / f"{arm}-arm.log").write_text(
        (proc.stdout or "") + "\n--- STDERR ---\n" + (proc.stderr or ""), encoding="utf-8"
    )
    return proc.returncode


def replay_case_memory(
    *,
    memory: dict[str, Any],
    out: Path,
    case_ids: list[str],
    limactl: str,
    vm: str,
    guest_timeout: float,
) -> dict[str, Any]:
    """Experiment B: deterministic replay of saved case-memory strategies."""
    U = load_universality()
    tools = U.load_tools()
    ctx = {
        "limactl": limactl,
        "vm": vm,
        "python": sys.executable,
        "now": U.NOW,
        "planner": "live",
        "sanitizer_mode": "native-rebuild",
        "live_model": "replay",
        "live_key_file": None,
        "live_dry_run": False,
        "report_file": None,
        "timeout": 10.0,
        "guest_timeout": guest_timeout,
        "host_timeout": 900.0,
        "skip_guest": False,
        "out_dir": out,
        "stage_run": Path.home() / ".bline-stage" / "gui-live",
    }
    ctx["guest"] = tools.guest_preflight(ctx)
    rows: list[dict[str, Any]] = []
    started = time.time()
    for case_id in case_ids:
        case_dir = CASES_DIR / case_id
        contract_bytes = (case_dir / "contract.json").read_bytes()
        contract_sha = hashlib.sha256(contract_bytes).hexdigest()
        contract = json.loads(contract_bytes)
        episode = experience_memory.case_memory_lookup(
            memory, case_id=case_id, contract_sha256=contract_sha
        )
        row: dict[str, Any] = {"case_id": case_id, "contract_sha256": contract_sha}
        if episode is None:
            row.update(
                {"lookup": "miss", "replay_verified": False, "failure_class": "case_memory_miss"}
            )
            rows.append(row)
            continue
        strategy = episode["accepted_strategy"]
        artifact = strategy["artifact"]
        site = strategy["site"]
        baseline_tokens = int(episode["tokens"]["total"])
        baseline_accepted = bool(episode["outcome"]["repair_accepted"])
        baseline_guest = int(episode.get("guest_verifications") or 0)
        baseline_ai_calls = int((episode.get("ai_calls") or {}).get("total") or 0)
        case_out = out / case_id
        case_out.mkdir(parents=True, exist_ok=True)
        parameters = blind_localise.repair_parameters(contract)
        row.update(
            {
                "lookup": "hit",
                "episode_id": episode["episode_id"],
                "baseline_tokens": baseline_tokens,
                "baseline_accepted": baseline_accepted,
                "baseline_guest_verifications": baseline_guest,
                "baseline_ai_calls": baseline_ai_calls,
                "memory_tokens": 0,
                "ai_calls": 0,
            }
        )
        try:
            apply_dir = case_out / "apply"
            if apply_dir.exists():
                shutil.rmtree(apply_dir)
            applied = strategy_engine.apply_strategy(
                artifact,
                case_dir=case_dir,
                out_dir=apply_dir,
                parameters=parameters,
                site_override=site,
            )
            compliance = contract_compliance.check_candidate(
                case_dir=case_dir,
                candidate_path=Path(applied["candidate"]),
                manifest_path=Path(applied["manifest"]),
                artifact_path=apply_dir / "strategy-artifact.json",
                rebuild=True,
                site_override=site,
                parameters=parameters,
            )
            case_copy = case_out / "case"
            if case_copy.exists():
                shutil.rmtree(case_copy)
            shutil.copytree(case_dir, case_copy)
            case_for_guest = dict(tools.load_case(case_dir, "juliet", case_id))
            case_for_guest["case_dir"] = case_copy
            case_for_guest["case_id"] = case_id + "-s3-case-memory"
            verified = U.guest_verify(
                tools, case_for_guest, ctx, Path(applied["candidate"]), apply_dir / "guest"
            )
            verdict = verified.get("verdict") or "error"
            ok = verdict == "verified" and compliance.get("compliant") is True
            row.update(
                {
                    "replay_verified": ok,
                    "oracle_verdict": verdict,
                    "compliance": {
                        "compliant": compliance.get("compliant"),
                        "failed": compliance.get("failed") or [],
                        "checks": len(compliance.get("checks") or []),
                        "rebuilt": compliance.get("rebuilt"),
                        "site_binding": compliance.get("site_binding"),
                    },
                    "candidate_sha256": applied.get("candidate_sha256"),
                    "verdict_sha256": verified.get("verdict_sha256"),
                    "guest_verifications": 1,
                    "strategy_id": artifact.get("strategy_id"),
                    "failure_class": "verified" if ok else "replay_rejected",
                }
            )
            shutil.copy2(apply_dir / "candidate.elf", case_out / "candidate.elf")
            shutil.copy2(apply_dir / "strategy-artifact.json", case_out / "strategy-artifact.json")
            shutil.copy2(apply_dir / "strategy-manifest.json", case_out / "strategy-manifest.json")
            verdict_src = next(iter((apply_dir / "guest").glob("*/verdict.json")), None)
            if verdict_src is None:
                verdict_src = next(iter((apply_dir / "guest").glob("verdict.json")), None)
            if verdict_src is not None:
                shutil.copy2(verdict_src, case_out / "verdict.json")
            (case_out / "compliance.json").write_text(
                json.dumps(compliance, ensure_ascii=False, indent=1), encoding="utf-8"
            )
        except Exception as exc:  # noqa: BLE001 - recorded, never hides failure
            row.update(
                {
                    "replay_verified": False,
                    "failure_class": "replay_error",
                    "error": f"{type(exc).__name__}: {exc}"[:300],
                }
            )
        rows.append(row)
    total_baseline = sum(int(r.get("baseline_tokens") or 0) for r in rows)
    verified = sum(1 for r in rows if r.get("replay_verified"))
    accepted = sum(1 for r in rows if r.get("baseline_accepted"))
    baseline_guest_total = sum(int(r.get("baseline_guest_verifications") or 0) for r in rows)
    baseline_ai_total = sum(int(r.get("baseline_ai_calls") or 0) for r in rows)
    return {
        "experiment": "S3-B-case-memory-replay",
        "cases": rows,
        "totals": {
            "cases": len(rows),
            "baseline_accepted": accepted,
            "memory_replay_verified": verified,
            "baseline_tokens": total_baseline,
            "memory_tokens": 0,
            "tokens_saved": total_baseline,
            "baseline_ai_calls": baseline_ai_total,
            "memory_ai_calls": 0,
            "baseline_guest_verifications": baseline_guest_total,
            "memory_guest_verifications": sum(int(r.get("guest_verifications") or 0) for r in rows),
            "verified_rate_baseline": (accepted / len(rows)) if rows else 0,
            "verified_rate_memory": (verified / len(rows)) if rows else 0,
            "negative_transfer_cases": [
                r["case_id"]
                for r in rows
                if r.get("baseline_accepted") and not r.get("replay_verified")
            ],
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="S3 experience memory experiment")
    parser.add_argument(
        "--evidence-dir", type=Path, default=ROOT / "benchmark/b-line/summary/2026-12-14-s2-blind"
    )
    parser.add_argument("--train-cases", default=",".join(DEFAULT_TRAIN))
    parser.add_argument("--eval-cases", default=",".join(DEFAULT_EVAL))
    parser.add_argument("--case-memory-cases", default="")
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    parser.add_argument("--memory-k", type=int, default=2)
    parser.add_argument("--max-localise-attempts", type=int, default=2)
    parser.add_argument("--max-repair-attempts", type=int, default=2)
    parser.add_argument(
        "--skip-arms", action="store_true", help="reuse existing arms/baseline and arms/memory"
    )
    parser.add_argument("--skip-replay", action="store_true")
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    train = [c.strip() for c in args.train_cases.split(",") if c.strip()]
    eval_cases = [c.strip() for c in args.eval_cases.split(",") if c.strip()]
    if set(train) & set(eval_cases):
        raise SystemExit("train and eval cases must be disjoint")
    started = time.time()
    memory = experience_memory.build_memory_from_evidence(
        evidence_dir=args.evidence_dir, train_cases=train, cases_dir=CASES_DIR
    )
    memory_path = out / "memory.json"
    memory_path.write_text(json.dumps(memory, ensure_ascii=False, indent=1), encoding="utf-8")
    try:
        experience_memory.validate_memory_snapshot(memory, eval_cases)
    except ValueError as exc:
        raise SystemExit(f"invalid memory snapshot: {exc}") from exc

    baseline_out = out / "arms" / "baseline"
    memory_out = out / "arms" / "memory"
    arm_results: dict[str, Any] = {}
    if not args.skip_arms:
        for arm, arm_out, mem_file in (
            ("baseline", baseline_out, None),
            ("memory", memory_out, memory_path),
        ):
            code = run_arm(
                arm=arm,
                out=arm_out,
                eval_cases=eval_cases,
                model=args.model,
                key_file=args.key_file,
                memory_file=mem_file,
                max_localise_attempts=args.max_localise_attempts,
                max_repair_attempts=args.max_repair_attempts,
                memory_k=args.memory_k,
            )
            arm_results[arm] = code
            print(json.dumps({"arm": arm, "exit": code}), flush=True)
            if code != 0:
                raise SystemExit(f"arm {arm} failed with exit {code}")
    comparison = experience_memory.compare_arms(baseline_out, memory_out)

    case_memory_cases = [c.strip() for c in args.case_memory_cases.split(",") if c.strip()]
    if not case_memory_cases:
        case_memory_cases = [
            e["case_id"]
            for e in memory["episodes"]
            if e["outcome"]["repair_accepted"] and e.get("accepted_strategy")
        ]
    case_memory_result: dict[str, Any] | None = None
    if not args.skip_replay:
        case_memory_result = replay_case_memory(
            memory=memory,
            out=out / "case-memory",
            case_ids=case_memory_cases,
            limactl=args.limactl,
            vm=args.vm,
            guest_timeout=args.guest_timeout,
        )
        (out / "case-memory-replay.json").write_text(
            json.dumps(case_memory_result, ensure_ascii=False, indent=1), encoding="utf-8"
        )
    elif (out / "case-memory-replay.json").is_file():
        case_memory_result = json.loads(
            (out / "case-memory-replay.json").read_text(encoding="utf-8")
        )

    summary = {
        "schema_version": 1,
        "track": "S3-experience-memory-v1",
        "model": args.model,
        "memory": {
            "train_cases": train,
            "eval_cases_held_out": eval_cases,
            "episode_count": len(memory["episodes"]),
            "episodes": [
                {"episode_id": e["episode_id"], "case_id": e["case_id"], "outcome": e["outcome"]}
                for e in memory["episodes"]
            ],
            "held_out_cases_in_memory": False,
            "memory_file": str(memory_path),
        },
        "experiment_a_cross_case": comparison,
        "experiment_b_case_memory": case_memory_result,
        "design": (
            "Two experiments covering three memory modes: Experiment A is a held-out "
            "comparison (Baseline vs Defect-class Memory); Experiment B is a "
            "training-case Case Memory replay compared with the historical S2 "
            "baseline of the same training cases. This is NOT a single unified "
            "same-condition three-arm randomised trial."
        ),
        "scope": (
            "Memory hooks are in the S2 blind track (run_blind_track.py / "
            "blind_localise.py); Case Memory replay is executed by "
            "run_s3_experiment.py. The S1.2 GUI/API live flow is NOT modified "
            "by this change."
        ),
        "controls": {
            "train_eval_disjoint": True,
            "eval_cases_never_in_memory": True,
            "same_model": args.model,
            "same_case_set": eval_cases,
            "same_runner_and_attempt_limits": {
                "max_localise_attempts": args.max_localise_attempts,
                "max_repair_attempts": args.max_repair_attempts,
            },
            "baseline_arm_uses_no_memory": True,
            "memory_arm_uses_retrieved_training_episodes_only": True,
            "sealed_holdout": False,
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    (out / "s3-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "delta": comparison["delta"],
                "transfer": comparison["transfer"],
                "case_memory_totals": (case_memory_result or {}).get("totals"),
            },
            ensure_ascii=False,
            indent=1,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
