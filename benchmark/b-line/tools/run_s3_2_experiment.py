"""S3.2 memory-gating experiment: structural similarity + hint gate + budget.

Motivated by the S3.1 result: only the same-binary cross-contract transfer
(cwe476 argv <- stderr) changed localisation/repair; the three cross-program
hints had high structural similarity (0.83-0.86) but did not change outcomes
and only increased tokens. S3.2 therefore:

  * ranks episodes with a structural instruction/operand-pattern fingerprint
    (Jaccard over candidate mem_access/operand-map/register/parameter names);
  * gates hint injection BEFORE top-k truncation by confidence/profit policy:
    binary_only (same binary_sha256) or similarity >= threshold; caps the
    per-prompt hint characters;
  * writes a run manifest (config + memory SHA-256) for the gated arm and
    refuses --skip-run reuse unless every manifest field matches;
  * validates that all three arms (Baseline/Always from S3.1 evidence, Gated
    fresh run) have identical case sets before comparing them.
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
MANIFEST_KIND = "s3.2-gated-arm-manifest"
PROVENANCE_KIND = "s3-reference-provenance"
PROVENANCE_ENTRY_KEYS = (
    "file",
    "sha256",
    "source_path",
    "source_commit",
    "source_verification",
    "model",
    "attempt_limits",
    "eval_cases",
    "used_in_comparisons",
    "arm_dir",
    "evidence_files",
)
MANIFEST_FIELDS = (
    "kind",
    "eval_cases",
    "model",
    "hint_policy",
    "min_similarity",
    "hint_budget",
    "memory_k",
    "max_localise_attempts",
    "max_repair_attempts",
    "memory_sha256",
    "memory_episodes",
)


def _metrics(arm_dir: str | Path) -> dict[str, Any]:
    return experience_memory._arm_metrics(Path(arm_dir))


def build_arm_manifest(
    *,
    eval_cases: list[str],
    model: str,
    hint_policy: str,
    min_similarity: float,
    hint_budget: int,
    memory_k: int,
    max_localise_attempts: int,
    max_repair_attempts: int,
    memory_sha256: str,
    memory_episodes: int,
) -> dict[str, Any]:
    """Configuration + memory identity bound to one gated-arm run."""
    return {
        "kind": MANIFEST_KIND,
        "eval_cases": list(eval_cases),
        "model": model,
        "hint_policy": hint_policy,
        "min_similarity": float(min_similarity),
        "hint_budget": int(hint_budget),
        "memory_k": int(memory_k),
        "max_localise_attempts": int(max_localise_attempts),
        "max_repair_attempts": int(max_repair_attempts),
        "memory_sha256": memory_sha256,
        "memory_episodes": int(memory_episodes),
    }


def validate_arm_manifest(manifest: Any, expected: dict[str, Any]) -> None:
    """Fail closed unless an existing arm's manifest matches the current run."""
    if not isinstance(manifest, dict):
        raise ValueError("run manifest must be a JSON object")
    missing = [key for key in MANIFEST_FIELDS if key not in manifest]
    if missing:
        raise ValueError("run manifest missing fields: " + ",".join(missing))
    mismatches: list[str] = []
    for key in MANIFEST_FIELDS:
        got = manifest.get(key)
        want = expected.get(key)
        if key == "min_similarity":
            try:
                same = abs(float(got) - float(want)) <= 1e-9
            except (TypeError, ValueError):
                same = False
        else:
            same = got == want
        if not same:
            mismatches.append(f"{key}: arm={got!r} expected={want!r}")
    if mismatches:
        raise ValueError("gated arm manifest mismatch: " + "; ".join(mismatches))


def validate_arm_consistency(
    arms: dict[str, dict[str, Any]],
    *,
    eval_cases: list[str],
    model: str | None = None,
    attempt_limits: dict[str, int] | None = None,
) -> None:
    """Every arm must cover exactly the same eval cases before comparison."""
    eval_set = set(eval_cases)
    if len(eval_set) != len(eval_cases):
        raise ValueError("eval cases contain duplicates")
    for arm, summary in arms.items():
        loc_cases = (summary.get("localisation") or {}).get("cases")
        rep_cases = (summary.get("repair") or {}).get("cases")
        if not isinstance(loc_cases, list) or not isinstance(rep_cases, list):
            raise ValueError(f"arm {arm}: missing localisation/repair case lists")
        loc_ids = [row.get("case_id") for row in loc_cases]
        rep_ids = [row.get("case_id") for row in rep_cases]
        if len(loc_ids) != len(eval_cases) or set(loc_ids) != eval_set:
            raise ValueError(
                f"arm {arm}: localisation case set differs from eval cases: "
                f"{sorted(str(x) for x in loc_ids)} vs {sorted(eval_set)}"
            )
        if len(rep_ids) != len(eval_cases) or set(rep_ids) != eval_set:
            raise ValueError(
                f"arm {arm}: repair case set differs from eval cases: "
                f"{sorted(str(x) for x in rep_ids)} vs {sorted(eval_set)}"
            )
        arm_model = summary.get("model")
        if model is not None and arm_model is not None and arm_model != model:
            raise ValueError(f"arm {arm}: model {arm_model!r} != expected {model!r}")
        arm_limits = summary.get("attempt_limits")
        if attempt_limits is not None and arm_limits is not None and arm_limits != attempt_limits:
            raise ValueError(
                f"arm {arm}: attempt limits {arm_limits!r} != expected {attempt_limits!r}"
            )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_source_provenance(
    doc: dict[str, Any], *, repo_root: Path = ROOT
) -> list[dict[str, Any]]:
    """Independently verify recorded source commit/path via local Git objects.

    Optional (requires full git history); reads '<commit>:<source_path>' from
    Git and compares its SHA-256 with the provenance record. Raises on missing
    commit/path or hash mismatch.
    """
    records: list[dict[str, Any]] = []
    for name, entry in (doc.get("arms") or {}).items():
        commit = entry["source_commit"]
        source_path = entry["source_path"]
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"{commit}:{source_path}"], capture_output=True
        )
        if proc.returncode != 0 or not proc.stdout:
            detail = proc.stderr.decode("utf-8", "replace")[:160]
            raise ValueError(
                f"provenance arm {name}: cannot resolve git source "
                f"{commit}:{source_path} ({detail})"
            )
        actual = hashlib.sha256(proc.stdout).hexdigest()
        if actual != entry["sha256"]:
            raise ValueError(
                f"provenance arm {name}: git source {commit}:{source_path} "
                f"sha256 {actual} != recorded {entry['sha256']}"
            )
        records.append(
            {
                "arm": name,
                "source_commit": commit,
                "source_path": source_path,
                "sha256": actual,
                "verified": True,
            }
        )
    return records


def validate_reference_provenance(
    provenance_path: str | Path,
    *,
    eval_cases: list[str],
    model: str,
    attempt_limits: dict[str, int],
    arm_dirs: dict[str, str | Path] | None = None,
    verify_source_git: bool = False,
    repo_root: Path = ROOT,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], dict[str, Any]]:
    """Bind reference summaries AND per-case evidence, plus run config.

    For every entry: required metadata, summary-copy SHA-256, source commit
    format, recorded-metadata declaration, model, attempt limits and eval case
    set. For arms used in comparisons: evidence_files must cover summary.json
    and cases/<case>/repair-result.json for every eval case; each file's
    SHA-256 is checked against the runtime arm directory (arm_dirs[name] or
    <repo_root>/arm_dir). Missing/tampered evidence fails closed.

    Returns (provenance_doc, {arm_name: summary_doc}, source_verification).
    source_verification.mode is "recorded_metadata_only" unless
    verify_source_git=True, in which case every source commit/path is verified
    against local Git objects.
    """
    path = Path(provenance_path)
    if not path.is_file():
        raise ValueError(f"reference provenance file missing: {path}")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("kind") != PROVENANCE_KIND:
        raise ValueError("reference provenance kind must be " + PROVENANCE_KIND)
    if doc.get("schema_version") != 1:
        raise ValueError("reference provenance schema_version mismatch")
    arms = doc.get("arms")
    if not isinstance(arms, dict) or not arms:
        raise ValueError("reference provenance arms must be a non-empty object")
    eval_list = list(eval_cases)
    eval_set = set(eval_list)
    if len(eval_set) != len(eval_list):
        raise ValueError("eval cases contain duplicates")
    arm_dirs = dict(arm_dirs or {})
    required_evidence = ["summary.json"] + [
        f"cases/{case_id}/repair-result.json" for case_id in eval_list
    ]
    summaries: dict[str, dict[str, Any]] = {}
    for name, entry in arms.items():
        if not isinstance(entry, dict):
            raise ValueError(f"provenance arm {name}: entry must be an object")
        missing = [key for key in PROVENANCE_ENTRY_KEYS if key not in entry]
        if missing:
            raise ValueError(f"provenance arm {name}: missing fields: " + ",".join(missing))
        commit = entry.get("source_commit")
        if (
            not isinstance(commit, str)
            or len(commit) != 40
            or any(c not in "0123456789abcdef" for c in commit.lower())
        ):
            raise ValueError(f"provenance arm {name}: source_commit must be a 40-hex commit")
        if entry.get("source_verification") != "recorded_metadata":
            raise ValueError(
                f"provenance arm {name}: source_verification must be "
                "'recorded_metadata' in the manifest (git verification is "
                "recorded by the runner, not asserted by the manifest)"
            )
        summary_path = (path.parent / entry["file"]).resolve()
        if not summary_path.is_file():
            raise ValueError(f"provenance arm {name}: summary file missing: {summary_path}")
        actual_sha = _sha256_file(summary_path)
        if actual_sha != entry["sha256"]:
            raise ValueError(
                f"provenance arm {name}: summary sha256 mismatch "
                f"(actual {actual_sha}, recorded {entry['sha256']})"
            )
        if entry["model"] != model:
            raise ValueError(f"provenance arm {name}: model {entry['model']!r} != {model!r}")
        if entry["attempt_limits"] != attempt_limits:
            raise ValueError(
                f"provenance arm {name}: attempt limits "
                f"{entry['attempt_limits']!r} != {attempt_limits!r}"
            )
        entry_eval = entry["eval_cases"]
        if (
            not isinstance(entry_eval, list)
            or len(entry_eval) != len(eval_list)
            or set(entry_eval) != eval_set
        ):
            raise ValueError(
                f"provenance arm {name}: eval case set differs from current "
                f"eval cases: {entry_eval!r} vs {eval_list!r}"
            )
        used = entry.get("used_in_comparisons")
        if not isinstance(used, bool):
            raise ValueError(f"provenance arm {name}: used_in_comparisons must be a bool")
        evidence_files = entry.get("evidence_files")
        if not isinstance(evidence_files, dict):
            raise ValueError(f"provenance arm {name}: evidence_files must be an object")
        if used:
            if not isinstance(entry.get("arm_dir"), str) or not entry["arm_dir"]:
                raise ValueError(
                    f"provenance arm {name}: arm_dir required for an arm used in comparisons"
                )
            if evidence_files.get("summary.json") != entry["sha256"]:
                raise ValueError(
                    f"provenance arm {name}: evidence_files summary.json hash does not match sha256"
                )
            missing_evidence = [rel for rel in required_evidence if rel not in evidence_files]
            if missing_evidence:
                raise ValueError(
                    f"provenance arm {name}: evidence_files missing required "
                    "files: " + ",".join(missing_evidence)
                )
            runtime_dir = Path(arm_dirs.get(name, repo_root / entry["arm_dir"]))
            if not runtime_dir.is_dir():
                raise ValueError(f"provenance arm {name}: evidence arm dir missing: {runtime_dir}")
            for rel, recorded in sorted(evidence_files.items()):
                if (
                    not isinstance(recorded, str)
                    or len(recorded) != 64
                    or any(c not in "0123456789abcdef" for c in recorded.lower())
                ):
                    raise ValueError(
                        f"provenance arm {name}: evidence file {rel!r} has invalid sha256"
                    )
                file_path = runtime_dir / rel
                if not file_path.is_file():
                    raise ValueError(
                        f"provenance arm {name}: evidence file missing: {runtime_dir / rel}"
                    )
                file_sha = _sha256_file(file_path)
                if file_sha != recorded:
                    raise ValueError(
                        f"provenance arm {name}: evidence file {rel!r} sha256 "
                        f"mismatch (actual {file_sha}, recorded {recorded})"
                    )
            runtime_summary = runtime_dir / "summary.json"
            if _sha256_file(runtime_summary) != entry["sha256"]:
                raise ValueError(
                    f"provenance arm {name}: runtime summary.json sha256 differs from provenance"
                )
        elif evidence_files:
            raise ValueError(
                f"provenance arm {name}: evidence_files must be empty for an "
                "arm not used in comparisons"
            )
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        validate_arm_consistency(
            {name: summary}, eval_cases=eval_list, model=model, attempt_limits=attempt_limits
        )
        summaries[name] = summary
    if "baseline" not in summaries or "always_hints" not in summaries:
        raise ValueError("reference provenance must cover baseline and always_hints")
    for required in ("baseline", "always_hints"):
        if arms[required].get("used_in_comparisons") is not True:
            raise ValueError(f"provenance arm {required}: must be marked used_in_comparisons")
    source_verification: dict[str, Any] = {
        "mode": "recorded_metadata_only",
        "records": [],
        "note": "source_commit/source_path are recorded metadata; pass "
        "--verify-source-commit (requires full git history) to verify "
        "each '<commit>:<source_path>' against Git objects",
    }
    if verify_source_git:
        records = verify_source_provenance(doc, repo_root=repo_root)
        source_verification = {
            "mode": "git_verified",
            "records": records,
            "note": "each source commit/path was resolved with git show and "
            "its SHA-256 matched the recorded summary hash",
        }
    return doc, summaries, source_verification


def main() -> int:
    parser = argparse.ArgumentParser(description="S3.2 memory gating experiment")
    parser.add_argument(
        "--s3-evidence", type=Path, default=ROOT / "benchmark/b-line/summary/2026-12-14-s3-memory"
    )
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=ROOT / "benchmark/b-line/summary/2026-12-14-s2-blind",
        help="S2 evidence used to rebuild the training memory with fingerprints",
    )
    parser.add_argument("--eval-cases", default=",".join(DEFAULT_EVAL))
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument(
        "--hint-policy", choices=("binary_only", "similarity"), default="binary_only"
    )
    parser.add_argument("--min-similarity", type=float, default=0.90)
    parser.add_argument(
        "--hint-budget",
        type=int,
        default=3000,
        help="per-prompt hint character budget: localiser and "
        "repair prompts are each limited independently",
    )
    parser.add_argument("--memory-k", type=int, default=1)
    parser.add_argument("--max-localise-attempts", type=int, default=2)
    parser.add_argument("--max-repair-attempts", type=int, default=2)
    parser.add_argument(
        "--reference-provenance",
        type=Path,
        default=None,
        help="JSON provenance manifest binding historical reference summaries "
        "by SHA-256, source commit, model, attempt limits and eval cases",
    )
    parser.add_argument(
        "--extra-reference",
        action="append",
        default=[],
        metavar="NAME=FILE",
        help="historical reference arm summary to validate against the "
        "provenance manifest (FILE relative to the manifest directory) "
        "and include in arm-consistency checks/comparisons",
    )
    parser.add_argument(
        "--extra-reference-dir",
        action="append",
        default=[],
        metavar="NAME=DIR",
        help="arm directory (summary.json + cases/) for a provenance-bound "
        "extra reference arm; enables per-case comparison metrics",
    )
    parser.add_argument(
        "--verify-source-commit",
        action="store_true",
        help="verify each provenance source_commit:source_path against local "
        "Git objects (requires full git history); default: recorded "
        "metadata only",
    )
    parser.add_argument(
        "--skip-run",
        action="store_true",
        help="reuse <out>/arms/gated only if its run-manifest.json "
        "matches the current config and memory SHA-256",
    )
    args = parser.parse_args()
    if args.extra_reference and args.reference_provenance is None:
        raise SystemExit("--extra-reference requires --reference-provenance")
    if args.extra_reference_dir and args.reference_provenance is None:
        raise SystemExit("--extra-reference-dir requires --reference-provenance")
    if args.extra_reference_dir:
        dir_names = set()
        for item in args.extra_reference_dir:
            if "=" not in item:
                raise SystemExit(f"invalid --extra-reference-dir (expected NAME=DIR): {item!r}")
            dir_names.add(item.split("=", 1)[0])
        extra_names = set()
        for item in args.extra_reference:
            if "=" not in item:
                raise SystemExit(f"invalid --extra-reference (expected NAME=FILE): {item!r}")
            extra_names.add(item.split("=", 1)[0])
        missing_specs = sorted(dir_names - extra_names)
        if missing_specs:
            raise SystemExit(
                "--extra-reference-dir requires matching "
                "--extra-reference NAME=FILE for: " + ",".join(missing_specs)
            )

    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    eval_cases = [c.strip() for c in args.eval_cases.split(",") if c.strip()]
    s3 = args.s3_evidence.resolve()
    s3_memory = json.loads((s3 / "memory.json").read_text(encoding="utf-8"))
    train_cases = list(s3_memory.get("train_cases") or [])
    # Rebuild the snapshot from the training evidence so every episode carries
    # the public instruction/operand fingerprint (S3.1 snapshots did not).
    memory = experience_memory.build_memory_from_evidence(
        evidence_dir=args.evidence_dir, train_cases=train_cases, cases_dir=CASES_DIR
    )
    try:
        experience_memory.validate_memory_snapshot(memory, eval_cases)
    except ValueError as exc:
        raise SystemExit(f"invalid memory snapshot: {exc}") from exc
    memory_text = json.dumps(memory, ensure_ascii=False, indent=1)
    memory_sha256 = hashlib.sha256(memory_text.encode("utf-8")).hexdigest()
    expected_manifest = build_arm_manifest(
        eval_cases=eval_cases,
        model=args.model,
        hint_policy=args.hint_policy,
        min_similarity=args.min_similarity,
        hint_budget=args.hint_budget,
        memory_k=args.memory_k,
        max_localise_attempts=args.max_localise_attempts,
        max_repair_attempts=args.max_repair_attempts,
        memory_sha256=memory_sha256,
        memory_episodes=len(memory["episodes"]),
    )
    started = time.time()
    memory_path = out / "memory.json"
    gated_out = out / "arms" / "gated"
    manifest_path = gated_out / "run-manifest.json"
    if args.skip_run:
        if not manifest_path.is_file():
            raise SystemExit(
                "refusing --skip-run: missing "
                + str(manifest_path)
                + " (re-run without --skip-run to create a bound manifest)"
            )
        existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        try:
            validate_arm_manifest(existing_manifest, expected_manifest)
        except ValueError as exc:
            raise SystemExit(f"refusing --skip-run: {exc}") from exc
        if not (gated_out / "summary.json").is_file():
            raise SystemExit("refusing --skip-run: missing gated summary.json")
        memory_path.write_text(memory_text, encoding="utf-8")
    else:
        gated_out.mkdir(parents=True, exist_ok=True)
        memory_path.write_text(memory_text, encoding="utf-8")
        manifest_path.write_text(
            json.dumps(expected_manifest, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        cmd = [
            sys.executable,
            str(TOOLS / "run_blind_track.py"),
            "--cases",
            ",".join(eval_cases),
            "--repair-cases",
            "all",
            "--model",
            args.model,
            "--out",
            str(gated_out),
            "--memory-file",
            str(memory_path),
            "--memory-k",
            str(args.memory_k),
            "--hint-policy",
            args.hint_policy,
            "--min-similarity",
            str(args.min_similarity),
            "--hint-budget",
            str(args.hint_budget),
            "--max-localise-attempts",
            str(args.max_localise_attempts),
            "--max-repair-attempts",
            str(args.max_repair_attempts),
        ]
        if args.key_file is not None:
            cmd += ["--key-file", str(args.key_file)]
        proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True)
        (gated_out / "gated-arm.log").write_text(
            (proc.stdout or "") + "\n--- STDERR ---\n" + (proc.stderr or ""), encoding="utf-8"
        )
        print(json.dumps({"arm": "gated", "exit": proc.returncode}), flush=True)
        if proc.returncode != 0:
            raise SystemExit(f"gated arm failed with exit {proc.returncode}")

    # Cross-arm controls: the S3 evidence baseline/always arms must have been run
    # on the same eval case set, model and attempt limits as this experiment.
    expected_limits = {
        "max_localise_attempts": args.max_localise_attempts,
        "max_repair_attempts": args.max_repair_attempts,
    }
    s3_summary = json.loads((s3 / "s3-summary.json").read_text(encoding="utf-8"))
    s3_controls = s3_summary.get("controls") or {}
    s3_eval = s3_controls.get("same_case_set")
    if (
        not isinstance(s3_eval, list)
        or len(s3_eval) != len(eval_cases)
        or set(s3_eval) != set(eval_cases)
    ):
        raise SystemExit(
            "refusing comparison: eval case set does not match S3 evidence "
            f"controls ({s3_eval!r} vs {eval_cases!r})"
        )
    if s3_controls.get("same_model") != args.model:
        raise SystemExit(
            "refusing comparison: model does not match S3 evidence controls "
            f"({s3_controls.get('same_model')!r} vs {args.model!r})"
        )
    if s3_controls.get("same_runner_and_attempt_limits") != expected_limits:
        raise SystemExit(
            "refusing comparison: attempt limits do not match S3 evidence "
            f"controls ({s3_controls.get('same_runner_and_attempt_limits')!r} "
            f"vs {expected_limits!r})"
        )

    baseline = s3 / "arms" / "baseline"
    always = s3 / "arms" / "memory"
    arm_summaries = {
        "baseline": json.loads((baseline / "summary.json").read_text(encoding="utf-8")),
        "always_hints": json.loads((always / "summary.json").read_text(encoding="utf-8")),
        "gated_hints": json.loads((gated_out / "summary.json").read_text(encoding="utf-8")),
    }
    # Optional hash-bound provenance for historical reference arms: summary
    # copy + per-case evidence files (cases/<case>/repair-result.json) + config.
    provenance_doc: dict[str, Any] | None = None
    provenance_summaries: dict[str, dict[str, Any]] = {}
    source_verification: dict[str, Any] | None = None
    extra_arm_dirs: dict[str, Path] = {}
    if args.extra_reference or args.extra_reference_dir or args.reference_provenance is not None:
        if args.reference_provenance is None:
            raise SystemExit(
                "--extra-reference/--extra-reference-dir require --reference-provenance"
            )
        extra_specs: dict[str, str] = {}
        for item in args.extra_reference:
            name, rel = item.split("=", 1)
            extra_specs[name] = rel
        extra_dir_specs: dict[str, str] = {}
        for item in args.extra_reference_dir:
            name, rel_dir = item.split("=", 1)
            extra_dir_specs[name] = rel_dir
        for name, rel_dir in extra_dir_specs.items():
            arm_dir = Path(rel_dir)
            if not arm_dir.is_absolute():
                arm_dir = (ROOT / arm_dir).resolve()
            extra_arm_dirs[name] = arm_dir
        runtime_arm_dirs: dict[str, str | Path] = {
            "baseline": baseline,
            "always_hints": always,
            **extra_arm_dirs,
        }
        try:
            (provenance_doc, provenance_summaries, source_verification) = (
                validate_reference_provenance(
                    args.reference_provenance,
                    eval_cases=eval_cases,
                    model=args.model,
                    attempt_limits=expected_limits,
                    arm_dirs=runtime_arm_dirs,
                    verify_source_git=args.verify_source_commit,
                )
            )
        except ValueError as exc:
            raise SystemExit(f"refusing comparison: {exc}") from exc
        provenance_dir = args.reference_provenance.resolve().parent
        for name, expected_dir in (("baseline", baseline), ("always_hints", always)):
            entry = provenance_doc["arms"].get(name)
            if entry is None:
                raise SystemExit(f"refusing comparison: provenance missing {name}")
            if entry.get("used_in_comparisons") is not True:
                raise SystemExit(
                    f"refusing comparison: {name} must be marked used_in_comparisons in provenance"
                )
            actual = _sha256_file(expected_dir / "summary.json")
            if actual != entry["sha256"]:
                raise SystemExit(
                    f"refusing comparison: S3 evidence {name} summary sha256 "
                    f"differs from provenance ({actual} vs {entry['sha256']})"
                )
        for name, rel in extra_specs.items():
            entry = provenance_doc["arms"].get(name)
            if entry is None:
                raise SystemExit(
                    f"refusing comparison: extra reference arm {name!r} is "
                    "not in the provenance manifest"
                )
            if entry.get("used_in_comparisons") is not True:
                raise SystemExit(
                    f"refusing comparison: extra reference arm {name!r} is "
                    "not marked used_in_comparisons in provenance"
                )
            summary_path = (provenance_dir / rel).resolve()
            expected_path = (provenance_dir / entry["file"]).resolve()
            if summary_path != expected_path:
                raise SystemExit(
                    f"refusing comparison: extra reference arm {name!r} path "
                    f"does not match provenance ({summary_path} vs "
                    f"{expected_path})"
                )
            if _sha256_file(summary_path) != entry["sha256"]:
                raise SystemExit(
                    f"refusing comparison: extra reference arm {name!r} "
                    "sha256 differs from provenance"
                )
        for name in extra_arm_dirs:
            arm_summaries[name] = provenance_summaries[name]
    try:
        validate_arm_consistency(
            arm_summaries, eval_cases=eval_cases, model=args.model, attempt_limits=expected_limits
        )
    except ValueError as exc:
        raise SystemExit(f"refusing comparison: {exc}") from exc

    # similarity + gate decisions on the held-out cases (public inputs only)
    rows: list[dict[str, Any]] = []
    hint_chars_injected_total = 0
    for case_id in eval_cases:
        case_dir = CASES_DIR / case_id
        bundle = blind_localise.case_bundle(case_dir)
        contract_sha = hashlib.sha256((case_dir / "contract.json").read_bytes()).hexdigest()
        fingerprint = experience_memory.case_fingerprint(bundle)
        base_query = dict(
            case_id=case_id,
            defect_class=bundle["contract"].get("defect_class"),
            cwe=bundle["contract"].get("cwe"),
            binary_sha256=bundle["contract"].get("binary_sha256"),
            target_function=(bundle["target_function"] or {}).get("name"),
            k=args.memory_k,
            fingerprint=fingerprint,
        )
        ungated = experience_memory.retrieve_for_case(memory, **base_query)
        gated_retrieval = experience_memory.retrieve_for_case(
            memory, **base_query, gate_policy=args.hint_policy, min_similarity=args.min_similarity
        )
        gate_binary = experience_memory.select_hint_episodes(ungated, policy="binary_only")
        gate_similarity = experience_memory.select_hint_episodes(
            ungated, policy="similarity", min_similarity=args.min_similarity
        )
        hint_chars = {"localiser": 0, "repair": 0}
        gate_used = None
        loc_path = gated_out / "cases" / case_id / "localisation.json"
        if loc_path.is_file():
            loc_doc = json.loads(loc_path.read_text(encoding="utf-8"))
            mem = loc_doc.get("memory") or {}
            gate_used = mem.get("gate")
            hint_chars = mem.get("hint_chars") or hint_chars
        hint_chars_injected_total += int(hint_chars.get("localiser") or 0) + int(
            hint_chars.get("repair") or 0
        )
        rows.append(
            {
                "case_id": case_id,
                "fingerprint_tokens": len(fingerprint["tokens"]),
                "retrieved": ungated["retrieved"],
                "pre_gate_topk": ungated["pre_gate_topk"],
                "retrieved_after_gate": gated_retrieval["retrieved"],
                "gate_binary_only": gate_binary,
                "gate_similarity": gate_similarity,
                "gated_arm_gate": gate_used,
                "gated_arm_hint_chars": hint_chars,
                "contract_sha256": contract_sha,
            }
        )

    comparisons = {
        "baseline_vs_always_hints": experience_memory.compare_arms(baseline, always),
        "baseline_vs_gated_hints": experience_memory.compare_arms(baseline, gated_out),
        "always_hints_vs_gated_hints": experience_memory.compare_arms(always, gated_out),
    }
    for name, arm_dir in extra_arm_dirs.items():
        comparisons[f"{name}_vs_gated_hints"] = experience_memory.compare_arms(arm_dir, gated_out)
    summary = {
        "schema_version": 1,
        "track": "S3.2-memory-gating",
        "model": args.model,
        "manifest": expected_manifest,
        "policy": {
            "hint_policy": args.hint_policy,
            "min_similarity": args.min_similarity,
            "hint_budget_chars": args.hint_budget,
            "hint_budget_scope": "per-prompt: the localiser prompt and the repair "
            "prompt are each limited to hint_budget_chars "
            "independently (not a shared per-case total)",
            "memory_k": args.memory_k,
            "gate_before_topk": True,
            "rationale": "S3.1 showed only same-binary cross-contract transfer "
            "changed outcomes; cross-program pairs had high structural "
            "similarity (0.83-0.86) yet no gain and increased tokens. "
            "S3.2 gates hints by same_binary_sha256 (or similarity >= "
            "threshold) BEFORE top-k truncation and caps per-prompt "
            "hint characters; cross-program pairs (0.833-0.857) fall "
            "below 0.90 while the same-binary pair scores 1.0.",
        },
        "memory": {
            "source": "rebuilt from " + str(args.evidence_dir) + " (training cases only)",
            "train_cases": train_cases,
            "episode_count": len(memory["episodes"]),
            "episodes_with_fingerprints": sum(
                1 for e in memory["episodes"] if e.get("fingerprint")
            ),
            "memory_sha256": memory_sha256,
            "eval_cases_held_out": eval_cases,
            "held_out_cases_in_memory": False,
        },
        "similarity_and_gating": rows,
        "hint_chars_injected_total": hint_chars_injected_total,
        "arms": {
            "baseline": _metrics(baseline),
            "always_hints": _metrics(always),
            "gated_hints": _metrics(gated_out),
            **{name: _metrics(arm_dir) for name, arm_dir in extra_arm_dirs.items()},
        },
        "comparisons": comparisons,
        "reference_provenance": (
            {
                "validated": True,
                "kind": PROVENANCE_KIND,
                "path": str(args.reference_provenance),
                "entries": {
                    name: {key: entry[key] for key in PROVENANCE_ENTRY_KEYS}
                    for name, entry in provenance_doc["arms"].items()
                },
                "source_verification": source_verification,
                "extra_reference_dirs": {name: str(path) for name, path in extra_arm_dirs.items()},
            }
            if provenance_doc is not None
            else None
        ),
        "arm_consistency": {
            "checked": True,
            "arms": ["baseline", "always_hints", "gated_hints", *extra_arm_dirs.keys()],
            "eval_cases": eval_cases,
            "model": args.model,
            "attempt_limits": expected_limits,
        },
        "controls": {
            "same_eval_case_set": eval_cases,
            "same_model": args.model,
            "same_runner_and_attempt_limits": expected_limits,
            "baseline_and_always_hints_from_s3_evidence": str(s3),
            "gated_hints_arm_rerun_in_this_experiment": not args.skip_run,
            "reuse_mode": "skip-run" if args.skip_run else "fresh-run",
            "run_manifest": str(manifest_path),
            "run_manifest_enforced": True,
            "reference_provenance_enforced": provenance_doc is not None,
            "source_commit_verified": bool(
                source_verification and source_verification.get("mode") == "git_verified"
            ),
            "reference_arms_checked": ["baseline", "always_hints", *extra_arm_dirs.keys()],
            "held_out_cases_never_in_memory": True,
            "sealed_holdout": False,
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    (out / "s3.2-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    for key, cmp_doc in comparisons.items():
        print(
            json.dumps(
                {
                    "comparison": key,
                    "baseline": {
                        k: cmp_doc["baseline"][k]
                        for k in (
                            "localisation_top1_hits",
                            "repair_accepted",
                            "repair_attempts",
                            "guest_verifications",
                            "tokens_total",
                        )
                    },
                    "memory": {
                        k: cmp_doc["memory"][k]
                        for k in (
                            "localisation_top1_hits",
                            "repair_accepted",
                            "repair_attempts",
                            "guest_verifications",
                            "tokens_total",
                        )
                    },
                    "delta": cmp_doc["delta"],
                    "transfer": cmp_doc["transfer"],
                },
                ensure_ascii=False,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
