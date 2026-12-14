"""S3.2 memory-gating experiment: instruction/operand similarity + token budget.

Motivated by the S3.1 result: only the same-binary cross-contract transfer
(cwe476 argv <- stderr) changed localisation/repair; the three cross-program
hints had high instruction/operand similarity (0.83-0.86) but did not change
outcomes and only increased tokens. S3.2 therefore:

  * ranks episodes with an instruction/operand-pattern similarity score
    (Jaccard over candidate mem_access/operand-map/register/parameter names);
  * gates hint injection by confidence/profit policy: binary_only (same
    binary_sha256) or similarity >= threshold; caps hint characters;
  * re-runs the held-out arm with gated hints and compares three arms on the
    same held-out cases: Baseline (S3.1 evidence), Always-hints (S3.1
    evidence), Gated-hints (new run, same model/runner/attempt limits).
"""

from __future__ import annotations

import argparse
import hashlib
import json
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
import experience_memory  # noqa: E402
from run_blind_track import CASES_DIR  # noqa: E402

DEFAULT_EVAL = [
    "cwe476-null-deref-argv-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fscanf-01",
]


def _metrics(arm_dir: str | Path) -> dict[str, Any]:
    return experience_memory._arm_metrics(Path(arm_dir))


def main() -> int:
    parser = argparse.ArgumentParser(description="S3.2 memory gating experiment")
    parser.add_argument(
        "--s3-evidence", type=Path,
        default=ROOT / "benchmark/b-line/summary/2026-12-14-s3-memory")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--evidence-dir", type=Path,
        default=ROOT / "benchmark/b-line/summary/2026-12-14-s2-blind",
        help="S2 evidence used to rebuild the training memory with fingerprints")
    parser.add_argument("--eval-cases", default=",".join(DEFAULT_EVAL))
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--hint-policy", choices=("binary_only", "similarity"),
                        default="binary_only")
    parser.add_argument("--min-similarity", type=float, default=0.90)
    parser.add_argument("--hint-budget", type=int, default=3000)
    parser.add_argument("--memory-k", type=int, default=1)
    parser.add_argument("--max-localise-attempts", type=int, default=2)
    parser.add_argument("--max-repair-attempts", type=int, default=2)
    parser.add_argument("--skip-run", action="store_true",
                        help="reuse an existing gated arm under <out>/arms/gated")
    args = parser.parse_args()

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    eval_cases = [c.strip() for c in args.eval_cases.split(",") if c.strip()]
    s3 = args.s3_evidence.resolve()
    s3_memory = json.loads((s3 / "memory.json").read_text(encoding="utf-8"))
    train_cases = list(s3_memory.get("train_cases") or [])
    # Rebuild the snapshot from the training evidence so every episode carries
    # the public instruction/operand fingerprint (S3.1 snapshots did not).
    memory = experience_memory.build_memory_from_evidence(
        evidence_dir=args.evidence_dir, train_cases=train_cases,
        cases_dir=CASES_DIR)
    try:
        experience_memory.validate_memory_snapshot(memory, eval_cases)
    except ValueError as exc:
        raise SystemExit(f"invalid memory snapshot: {exc}") from exc
    memory_path = out / "memory.json"
    memory_path.write_text(json.dumps(memory, ensure_ascii=False, indent=1),
                           encoding="utf-8")
    started = time.time()

    gated_out = out / "arms" / "gated"
    if not args.skip_run:
        gated_out.mkdir(parents=True, exist_ok=True)
        cmd = [
            sys.executable, str(TOOLS / "run_blind_track.py"),
            "--cases", ",".join(eval_cases),
            "--repair-cases", "all",
            "--model", args.model,
            "--out", str(gated_out),
            "--memory-file", str(memory_path),
            "--memory-k", str(args.memory_k),
            "--hint-policy", args.hint_policy,
            "--min-similarity", str(args.min_similarity),
            "--hint-budget", str(args.hint_budget),
            "--max-localise-attempts", str(args.max_localise_attempts),
            "--max-repair-attempts", str(args.max_repair_attempts),
        ]
        if args.key_file is not None:
            cmd += ["--key-file", str(args.key_file)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        (gated_out / "gated-arm.log").write_text(
            (proc.stdout or "") + "\n--- STDERR ---\n" + (proc.stderr or ""),
            encoding="utf-8")
        print(json.dumps({"arm": "gated", "exit": proc.returncode}), flush=True)
        if proc.returncode != 0:
            raise SystemExit(f"gated arm failed with exit {proc.returncode}")

    # similarity + gate decisions on the held-out cases (public inputs only)
    rows: list[dict[str, Any]] = []
    for case_id in eval_cases:
        case_dir = CASES_DIR / case_id
        bundle = blind_localise.case_bundle(case_dir)
        contract_sha = hashlib.sha256(
            (case_dir / "contract.json").read_bytes()).hexdigest()
        fingerprint = experience_memory.case_fingerprint(bundle)
        retrieval = experience_memory.retrieve_for_case(
            memory, case_id=case_id,
            defect_class=bundle["contract"].get("defect_class"),
            cwe=bundle["contract"].get("cwe"),
            binary_sha256=bundle["contract"].get("binary_sha256"),
            target_function=(bundle["target_function"] or {}).get("name"),
            k=args.memory_k, fingerprint=fingerprint,
        )
        gate_binary = experience_memory.select_hint_episodes(
            retrieval, policy="binary_only")
        gate_similarity = experience_memory.select_hint_episodes(
            retrieval, policy="similarity", min_similarity=args.min_similarity)
        hint_chars = {"localiser": 0, "repair": 0}
        gate_used = None
        loc_path = gated_out / "cases" / case_id / "localisation.json"
        if loc_path.is_file():
            loc_doc = json.loads(loc_path.read_text(encoding="utf-8"))
            mem = loc_doc.get("memory") or {}
            gate_used = mem.get("gate")
            hint_chars = mem.get("hint_chars") or hint_chars
        rows.append({
            "case_id": case_id,
            "fingerprint_tokens": len(fingerprint["tokens"]),
            "retrieved": retrieval["retrieved"],
            "gate_binary_only": gate_binary,
            "gate_similarity": gate_similarity,
            "gated_arm_gate": gate_used,
            "gated_arm_hint_chars": hint_chars,
            "contract_sha256": contract_sha,
        })

    baseline = s3 / "arms" / "baseline"
    always = s3 / "arms" / "memory"
    comparisons = {
        "baseline_vs_always_hints": experience_memory.compare_arms(baseline, always),
        "baseline_vs_gated_hints": experience_memory.compare_arms(baseline, gated_out),
        "always_hints_vs_gated_hints": experience_memory.compare_arms(always, gated_out),
    }
    summary = {
        "schema_version": 1,
        "track": "S3.2-memory-gating",
        "model": args.model,
        "policy": {
            "hint_policy": args.hint_policy,
            "min_similarity": args.min_similarity,
            "hint_budget_chars": args.hint_budget,
            "memory_k": args.memory_k,
            "rationale": "S3.1 showed only same-binary cross-contract transfer "
                         "changed outcomes; cross-program pairs had high operand "
                         "similarity (0.83-0.86) yet no gain and increased tokens. "
                         "S3.2 gates hints by same_binary_sha256 (or similarity >= "
                         "threshold) and caps hint characters; the similarity table "
                         "shows cross-program pairs (0.833-0.857) fall below 0.90 "
                         "while the same-binary pair scores 1.0.",
        },
        "memory": {
            "source": "rebuilt from " + str(args.evidence_dir) + " (training cases only)",
            "train_cases": train_cases,
            "episode_count": len(memory["episodes"]),
            "episodes_with_fingerprints": sum(
                1 for e in memory["episodes"] if e.get("fingerprint")),
            "eval_cases_held_out": eval_cases,
            "held_out_cases_in_memory": False,
        },
        "similarity_and_gating": rows,
        "arms": {
            "baseline": _metrics(baseline),
            "always_hints": _metrics(always),
            "gated_hints": _metrics(gated_out),
        },
        "comparisons": comparisons,
        "controls": {
            "same_eval_case_set": eval_cases,
            "same_model": args.model,
            "same_runner_and_attempt_limits": {
                "max_localise_attempts": args.max_localise_attempts,
                "max_repair_attempts": args.max_repair_attempts,
            },
            "baseline_and_always_hints_from_s3_evidence": str(s3),
            "gated_hints_arm_rerun_in_this_experiment": not args.skip_run,
            "held_out_cases_never_in_memory": True,
            "sealed_holdout": False,
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    (out / "s3.2-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    for key, cmp_doc in comparisons.items():
        print(json.dumps({
            "comparison": key,
            "baseline": {k: cmp_doc["baseline"][k] for k in (
                "localisation_top1_hits", "repair_accepted", "repair_attempts",
                "guest_verifications", "tokens_total")},
            "memory": {k: cmp_doc["memory"][k] for k in (
                "localisation_top1_hits", "repair_accepted", "repair_attempts",
                "guest_verifications", "tokens_total")},
            "delta": cmp_doc["delta"],
            "transfer": cmp_doc["transfer"],
        }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
