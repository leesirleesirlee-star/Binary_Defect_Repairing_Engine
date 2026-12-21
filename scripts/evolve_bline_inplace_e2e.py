#!/usr/bin/env python3
"""Evolve gate acceptance for the in-place literalize breakthrough (captain task-32).

Replayed, hash-bound acceptance run on already-frozen artifacts:

- baseline = the pre-in-place live records of the 10 CWE-134 format-string cases
  (all rejected, end-to-end verified 0/10);
- candidate = the in-place re-verification on the refrozen corpus
  (all verified, end-to-end verified 10/10);
- per-case paired metric end_to_end_verified = 1/0;
- fit/holdout split by sorted ids (6/4), sweep keeps only fit baseline failures
  so the held-out gate suite is uncontaminated;
- falsification gate = paired Cliff's delta + seeded bootstrap CI + per-class
  min-sample + minimum-improvement rule.

The skill hypothesis is mechanism-level and was proposed by engineering (the
in-place fallback itself, task-29/task-30); this replay only lets the gate accept
or reject it. It makes no provider call and executes no ELF.

Usage: V scripts/evolve_bline_inplace_e2e.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.evolve.critic import offline_permissive_judge, review_before_gate  # noqa: E402
from pipeline.evolve.gate import (  # noqa: E402
    apply_gate,
    evaluate_gate,
    extract_mandatory_cases,
    new_ledger,
)

GENERALITY = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-13-generality"
BASELINE_ROOT = GENERALITY / "live" / "cases"
CANDIDATE_ROOT = GENERALITY / "live" / "inplace-2026-12-13" / "cases-refrozen"
REFROZEN_INDEX = CANDIDATE_ROOT / "REFROZEN.json"
INPLACE_DOC = GENERALITY / "live" / "inplace-2026-12-13" / "INPLACE.md"
DEFAULT_OUT = ROOT / "docs" / "plan" / "evidence" / "evolve-bline-inplace-2026-12-13"
DEFAULT_LEDGER = ROOT / "var" / "evolve" / "ledger.json"
LEDGER_NAME = "evolve-inplace-2026-12-13"
HELDOUT_ID = "bline-cwe134-inplace-holdout-2026-12-13"
FORMAT_CLASS = "uncontrolled-format-string"
MECHANISM_COMMIT = "90f334de3ab20ea74b44a868b8890a3d6847e3e0"
MECHANISM_COMMIT_BRANCH = (
    "feat/inplace-literalize-repair (sibling branch; not yet an ancestor of this evidence branch)"
)
MECHANISM_COMMIT_SUBJECT = (
    "feat(repair): literalize in-place (window rewrite + call-target rewrite, "
    "no RX cave) with 8-check certificate (#150 follow-up, captain e2e)"
)
EVIDENCE_COMMIT = "0ab67f19898d3cc753e7fde3b924704fce5db14a"
EVIDENCE_COMMIT_SUBJECT = (
    "bench(b-line): in-place re-verification 10/10 verified on the refrozen CWE-134 corpus"
)
SKILL_ID = "skill-inplace-literalize-no-cave-replace"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _sha256_json(value: Any) -> str:
    return _sha256_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def _git_blob_sha(commit: str, relative: str) -> str | None:
    try:
        proc = subprocess.run(
            ["git", "show", commit + ":" + relative],
            cwd=str(ROOT),
            capture_output=True,
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return _sha256_bytes(proc.stdout)


def _case_ids() -> list[str]:
    ids = sorted(
        path.name for path in BASELINE_ROOT.iterdir() if path.is_dir() and "cwe134" in path.name
    )
    if len(ids) != 10:
        raise SystemExit("expected 10 CWE-134 cases, found " + str(len(ids)))
    if sorted(path.name for path in CANDIDATE_ROOT.iterdir() if path.is_dir()) != ids:
        raise SystemExit("baseline and candidate case id sets differ")
    return ids


def _case_record(root: Path, case_id: str) -> dict[str, Any]:
    path = root / case_id / "case-result.json"
    document = _load_json(path)
    digest = document.get("input_sha256") or {}
    return {
        "id": case_id,
        "defect_class": document.get("defect_class") or FORMAT_CLASS,
        "outcome": document.get("outcome"),
        "verdict": document.get("verdict"),
        "verified": (document.get("outcome") or document.get("verdict")) == "verified",
        "candidate_sha256": document.get("candidate_sha256"),
        "verdict_sha256": document.get("verdict_sha256"),
        "vuln_elf_sha256": digest.get("vuln.elf"),
        "refrozen_corpus": document.get("refrozen_corpus") is True,
        "rejected_reason": document.get("rejected_reason"),
        "evidence_dir": str(path.relative_to(ROOT)),
        "case_result_sha256": _sha256_file(path),
    }


def _population(root: Path) -> list[dict[str, Any]]:
    return [_case_record(root, case_id) for case_id in _case_ids()]


def _split(records: list[dict[str, Any]]) -> dict[str, Any]:
    ids = sorted(record["id"] for record in records)
    fit, holdout = ids[:6], ids[6:]
    if len(fit) != 6 or len(holdout) != 4:
        raise SystemExit(
            "expected 6/4 fit/holdout split, got " + str(len(fit)) + "/" + str(len(holdout))
        )  # noqa: E501
    return {
        "rule": "sorted case ids; first 6 = fit (proposer/sweep), last 4 = held-out gate suite",
        "fit": fit,
        "holdout": holdout,
    }


def _writer(context) -> list[dict[str, Any]]:
    """Deterministic mechanism-level hypothesis (engineering proposal, not a model)."""
    evidence = sorted({failure.case_id for failure in context.failures})
    return [
        {
            "id": SKILL_ID,
            "defect_class": FORMAT_CLASS,
            "precondition": (
                "the replace mechanism needs a site redirect for literalize_format but "
                "the Juliet .text has no RX zero cave; every such case is apply_failed "
                "even when the authored action is correct"
            ),
            "behavior_change": (
                "when no RX cave exists, rewrite the format window in place and rewrite "
                "the call target to a literalized call (window rewrite + call-target "
                "rewrite, with the 8-check in-place certificate) instead of placing a "
                "redirect stub in a cave; this is an engineering-proposed mechanism and "
                "the falsification gate is the only acceptance authority"
            ),
            "evidence": evidence,
        }
    ]


def run(out_dir: Path, ledger_out: Path) -> dict[str, Any]:
    baseline = _population(BASELINE_ROOT)
    candidate = _population(CANDIDATE_ROOT)
    baseline_verified = sum(1 for record in baseline if record["verified"])
    candidate_verified = sum(1 for record in candidate if record["verified"])
    if baseline_verified != 0 or candidate_verified != 10:
        raise SystemExit(
            "frozen inputs do not match the expected 0/10 -> 10/10: "
            + str(baseline_verified)
            + " -> "
            + str(candidate_verified)
        )
    split = _split(baseline)
    fit_ids = set(split["fit"])
    holdout_ids = split["holdout"]

    sweep_cases = []
    for record in baseline:
        if record["id"] not in fit_ids:
            continue
        if not isinstance(record["vuln_elf_sha256"], str) or not HEX64.fullmatch(
            record["vuln_elf_sha256"]
        ):
            raise SystemExit("baseline " + record["id"] + " has no vuln.elf digest")
        sweep_cases.append(
            {
                "id": record["id"],
                "defect_class": record["defect_class"],
                "input_sha256": record["vuln_elf_sha256"],
                "result": "rejected",
                "reject_reason": record["rejected_reason"] or "compile",
                "baseline_verified": 0,
            }
        )
    digests = [case["input_sha256"] for case in sweep_cases]
    if len(set(digests)) != len(digests):
        raise SystemExit("sweep vuln.elf digests are not unique; mandatory extraction would dedupe")
    sweep = {
        "schema_version": 1,
        "corpus_id": "bline-inplace-baseline-failures-2026-12-13",
        "cases": sweep_cases,
    }
    baseline_doc = {
        "schema_version": 1,
        "corpus_id": "bline-live-before-inplace-2026-12-13",
        "metric": "end_to_end_verified",
        "source": {
            "path": str(BASELINE_ROOT.relative_to(ROOT)),
            "case_results": [
                {
                    "id": record["id"],
                    "case_result_sha256": record["case_result_sha256"],
                    "outcome": record["outcome"],
                    "verdict": record["verdict"],
                }
                for record in baseline
            ],
        },
        "cases": [
            {
                "id": record["id"],
                "defect_class": record["defect_class"],
                "repaired": record["verified"],
                "end_to_end_verified": 1 if record["verified"] else 0,
                "outcome": record["outcome"],
                "verdict": record["verdict"],
            }
            for record in baseline
        ],
    }
    candidate_doc = {
        "schema_version": 1,
        "corpus_id": "bline-inplace-refrozen-2026-12-13",
        "metric": "end_to_end_verified",
        "source": {
            "path": str(CANDIDATE_ROOT.relative_to(ROOT)),
            "refrozen_index": {
                "path": str(REFROZEN_INDEX.relative_to(ROOT)),
                "sha256": _sha256_file(REFROZEN_INDEX),
            },
            "case_results": [
                {
                    "id": record["id"],
                    "case_result_sha256": record["case_result_sha256"],
                    "outcome": record["outcome"],
                    "verdict": record["verdict"],
                    "verdict_sha256": record["verdict_sha256"],
                    "candidate_sha256": record["candidate_sha256"],
                }
                for record in candidate
            ],
        },
        "cases": [
            {
                "id": record["id"],
                "defect_class": record["defect_class"],
                "repaired": record["verified"],
                "end_to_end_verified": 1 if record["verified"] else 0,
                "outcome": record["outcome"],
                "verdict": record["verdict"],
                "verdict_sha256": record["verdict_sha256"],
                "candidate_sha256": record["candidate_sha256"],
            }
            for record in candidate
        ],
    }
    heldout_doc = {
        "schema_version": 1,
        "heldout_id": HELDOUT_ID,
        "cases": [
            {"id": case_id, "defect_class": FORMAT_CLASS, "cwe": "CWE-134"}
            for case_id in holdout_ids
        ],
    }

    from pipeline.evolve.proposer import propose

    proposal = propose(sweep, writer=_writer)
    mandatory = extract_mandatory_cases(sweep)
    acceptance = {case["id"]: bool(case["repaired"]) for case in candidate_doc["cases"]}
    mandatory_results = {
        str(case["id"]): acceptance[str(case["from_sweep_case"])] for case in mandatory
    }
    outcome = review_before_gate(
        proposal,
        judge=offline_permissive_judge,
        gate=evaluate_gate,
        baseline=baseline_doc,
        candidate=candidate_doc,
        heldout=heldout_doc,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=mandatory_results,
        evidence_mode=True,
        min_sample_per_class=4,
        per_class_min_sample={FORMAT_CLASS: 4},
        min_improvement_cases=len(holdout_ids),
        min_improvement_rate=1.0,
    )
    if outcome.gate is None:
        raise SystemExit("critic rejected: " + json.dumps(outcome.critic.as_dict()))
    gate = outcome.gate
    gate_payload = gate.as_dict()
    class_row = ((gate_payload.get("evidence") or {}).get("classes") or {}).get(FORMAT_CLASS) or {}
    if not gate.accepted:
        raise SystemExit("gate rejected: " + json.dumps(gate_payload.get("reasons")))
    for key, expected in (("delta", 1.0), ("ci_lower", 1.0), ("ci_upper", 1.0), ("n", 4)):
        if class_row.get(key) != expected:
            raise SystemExit(
                "unexpected evidence "
                + key
                + "="
                + repr(class_row.get(key))
                + " (want "
                + repr(expected)
                + ")"
            )

    # Standalone deterministic acceptance ledger. This evidence worktree has no
    # prior evolve ledger (the task-28 authoring ledger lives in another
    # worktree/branch), so the run rebuilds from revision 0 every time instead of
    # stacking duplicate skills on re-runs; cross-loop stacking is the merge
    # train's job.
    ledger = new_ledger(LEDGER_NAME)
    ledger = apply_gate(ledger, gate=gate, proposal=proposal, heldout_id=heldout_doc["heldout_id"])
    if not ledger.get("active_skills") or not any(
        skill.get("id") == SKILL_ID for skill in ledger["active_skills"]
    ):
        raise SystemExit("ledger injection did not activate " + SKILL_ID)

    artifact_paths = [
        "pipeline/repair/literalize.py",
        "pipeline/repair/apply_plan.py",
        "tests/repair/test_literalize.py",
    ]
    injection = {
        "mode": "repo-artifact-on-sibling-branch",
        "ledger_id": ledger.get("ledger_id"),
        "ledger_revision": ledger.get("revision"),
        "active_skills": [skill.get("id") for skill in ledger.get("active_skills", [])],
        "mechanism_commit": MECHANISM_COMMIT,
        "mechanism_commit_subject": MECHANISM_COMMIT_SUBJECT,
        "mechanism_commit_branch": MECHANISM_COMMIT_BRANCH,
        "evidence_commit": EVIDENCE_COMMIT,
        "evidence_commit_subject": EVIDENCE_COMMIT_SUBJECT,
        "artifacts": [
            {
                "path": path,
                "commit": MECHANISM_COMMIT,
                "blob_sha256": _git_blob_sha(MECHANISM_COMMIT, path),
            }
            for path in artifact_paths
            if _git_blob_sha(MECHANISM_COMMIT, path) is not None
        ],
        "note": (
            "The in-place literalize mechanism is implemented in commit "
            + MECHANISM_COMMIT
            + " on the sibling branch "
            + MECHANISM_COMMIT_BRANCH
            + "; the frozen 10/10 re-verification evidence lives in commit "
            + EVIDENCE_COMMIT
            + " on this evidence branch. This ledger entry binds the accepted "
            "mechanism-level skill to both. No new provider call or ELF execution "
            "is performed by this replay."
        ),
    }
    ledger["injection"] = injection
    for skill in ledger.get("active_skills", []):
        if isinstance(skill, dict):
            skill["injected_artifact_commit"] = MECHANISM_COMMIT
    ledger_sha = _sha256_json(ledger)

    gate_result = {
        "schema_version": 1,
        "mode": "replayed-frozen-live-bline-inplace",
        "task": "captain task-32: gate acceptance closure for the in-place literalize breakthrough",
        "metric": {
            "name": "end_to_end_verified",
            "definition": "1 iff the frozen case-result is end-to-end verified by the deterministic verifier/case oracle",  # noqa: E501
            "baseline": {"verified": baseline_verified, "cases": len(baseline)},
            "candidate": {"verified": candidate_verified, "cases": len(candidate)},
        },
        "split": split,
        "sweep": {
            "cases": [case["id"] for case in sweep_cases],
            "policy": "fit-only baseline failures; held-out cases never enter the sweep",
        },
        "inputs": {
            "baseline": {
                "root": str(BASELINE_ROOT.relative_to(ROOT)),
                "case_results": baseline_doc["source"]["case_results"],
            },
            "candidate": {
                "root": str(CANDIDATE_ROOT.relative_to(ROOT)),
                "refrozen_index": candidate_doc["source"]["refrozen_index"],
                "case_results": candidate_doc["source"]["case_results"],
            },
            "inplace_doc": {
                "path": str(INPLACE_DOC.relative_to(ROOT)),
                "sha256": _sha256_file(INPLACE_DOC) if INPLACE_DOC.is_file() else None,
            },
            "mechanism_commit": MECHANISM_COMMIT,
            "evidence_commit": EVIDENCE_COMMIT,
        },
        "proposal": {
            "proposal_id": proposal["proposal_id"],
            "hypothesis_ids": [row["id"] for row in proposal["hypotheses"]],
            "origin": (
                "mechanism level, proposed by engineering (in-place literalize fallback, "
                "task-29/task-30); deterministic offline writer used for replay; the gate "
                "is the only acceptance authority"
            ),
        },
        "critic": outcome.as_dict()["critic"],
        "gate": gate_payload,
        "injection": injection,
        "ledger_sha256": ledger_sha,
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    _dump(out_dir / "proposal.json", proposal)
    _dump(out_dir / "gate-result.json", gate_result)
    _dump(out_dir / "ledger.json", ledger)
    ledger_out.parent.mkdir(parents=True, exist_ok=True)
    _dump(ledger_out, ledger)
    (out_dir / "summary.md").write_text(
        _summary_markdown(
            gate_result=gate_result,
            gate=gate_payload,
            class_row=class_row,
            split=split,
            proposal=proposal,
        ),
        encoding="utf-8",
    )
    _write_checksums(out_dir)
    return gate_result


def _write_checksums(out_dir: Path) -> None:
    names = sorted(
        path for path in out_dir.iterdir() if path.is_file() and path.name != "SHA256SUMS"
    )
    lines = [_sha256_file(path) + "  " + path.name for path in names]
    (out_dir / "SHA256SUMS").write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    recorded = {}
    for line in (out_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        recorded[name] = digest
    for name, digest in recorded.items():
        if _sha256_file(out_dir / name) != digest:
            raise SystemExit("SHA256SUMS self-check failed for " + name)
    if set(recorded) != {path.name for path in names}:
        raise SystemExit("SHA256SUMS does not cover every evidence file")


def _summary_markdown(gate_result, gate, class_row, split, proposal) -> str:
    metric = gate_result["metric"]
    evidence = gate.get("evidence") or {}
    lines = [
        "# Evolve gate acceptance: in-place literalize (no RX cave) breakthrough",
        "",
        "Mode: **replayed frozen acceptance run**. Inputs are committed case-results;",
        "no provider call and no ELF execution happen in this replay.",
        "",
        "| metric | baseline | candidate |",
        "|---|---|---|",
        "| end-to-end verified | "
        + str(metric["baseline"]["verified"])
        + "/"
        + str(metric["baseline"]["cases"])
        + " | "
        + str(metric["candidate"]["verified"])
        + "/"
        + str(metric["candidate"]["cases"])
        + " |",
        "",
        "Baseline = pre-in-place live records (all rejected). Candidate = in-place",
        "re-verification on the refrozen CWE-134 corpus (all verified). Both are",
        "cited by path and per-case SHA-256 in gate-result.json; the candidate",
        "case-results are reused from the refrozen run, not copied.",
        "",
        "## Gate (only acceptance authority)",
        "",
        "- skill: "
        + proposal["hypotheses"][0]["id"]
        + " (proposal "
        + proposal["proposal_id"]
        + ")",
        "- mechanism origin: engineering proposal (in-place window rewrite + call-target",
        "  rewrite, task-29/task-30); deterministic writer for the replay; the gate",
        "  alone accepts or rejects",
        "- split: " + split["rule"],
        "- **held-out gate cases (n=4):** " + ", ".join(split["holdout"]),
        "- held-out verified rate: "
        + str(gate["baseline_rate"])
        + " -> "
        + str(gate["candidate_rate"]),  # noqa: E501
        "- paired Cliff's delta: **" + str(class_row.get("delta")) + "**",
        "- bootstrap CI ("
        + str(evidence.get("bootstrap_replicates"))
        + " reps, seed "
        + str(evidence.get("bootstrap_seed"))
        + ", alpha "
        + str(evidence.get("alpha"))
        + "): **["
        + str(class_row.get("ci_lower"))
        + ", "
        + str(class_row.get("ci_upper"))
        + "]**",
        "- per-class min sample: "
        + str(evidence.get("min_sample_per_class"))
        + " (uncontrolled-format-string n="
        + str(class_row.get("n"))
        + ")",
        "- minimum-improvement: " + json.dumps(gate.get("min_improvement")),
        "- mandatory fit failures pass; gate accepted: **" + str(gate["accepted"]) + "**",
        "",
        "| class | n | delta | ci_lower | ci_upper |",
        "|---|---|---|---|---|",
        "| "
        + FORMAT_CLASS
        + " | "
        + str(class_row.get("n"))
        + " | "
        + str(class_row.get("delta"))
        + " | "
        + str(class_row.get("ci_lower"))
        + " | "
        + str(class_row.get("ci_upper"))
        + " |",
        "",
        "## Ledger injection",
        "",
        "- ledger revision: " + str(gate_result["injection"]["ledger_revision"]),
        "- active skill: " + str(gate_result["injection"]["active_skills"]),
        "- in-place mechanism commit: "
        + gate_result["injection"]["mechanism_commit"]
        + " ("
        + MECHANISM_COMMIT_SUBJECT
        + ")",
        "- mechanism branch: " + gate_result["injection"]["mechanism_commit_branch"],
        "- frozen 10/10 evidence commit: " + EVIDENCE_COMMIT,
        "- artifact hashes: " + json.dumps(gate_result["injection"]["artifacts"]),
        "",
        "## Scope caveat",
        "",
        "This acceptance covers the *mechanism-level* in-place fallback on the",
        "refrozen CWE-134 corpus: the 10/10 verified numbers are the frozen",
        "case-oracle verdicts already committed by the in-place re-verification run.",
        "The replay makes no new claim beyond those hashes: 0 provider calls, 0 ELF",
        "executions, and no corpus edits. The two never-supported classes (real-CVE",
        "heap/stack cases outside the format-string corpus) are unchanged and are",
        "not part of this population.",
        "",
        "## Reproduce",
        "",
        "    V=$(ls -d /Users/huageorge/Desktop/AI*/binary-repair-gui/.venv/bin/python)",
        "    cd /tmp/generality-wt",
        "    " + chr(36) + "{V} scripts/evolve_bline_inplace_e2e.py",
        "",
        "The evidence directory is self-checking via SHA256SUMS.",
        "",
    ]
    return chr(10).join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--ledger-out", type=Path, default=DEFAULT_LEDGER)
    args = parser.parse_args(argv)
    try:
        gate_result = run(args.out, args.ledger_out)
    except (OSError, json.JSONDecodeError, SystemExit) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, sort_keys=True))
        return 2
    class_row = gate_result["gate"]["evidence"]["classes"][FORMAT_CLASS]
    print(
        json.dumps(
            {
                "status": "ok",
                "metric": gate_result["metric"],
                "gate_accepted": gate_result["gate"]["accepted"],
                "delta": class_row["delta"],
                "ci_lower": class_row["ci_lower"],
                "ledger_revision": gate_result["injection"]["ledger_revision"],
                "mechanism_commit": gate_result["injection"]["mechanism_commit"],
                "out": str(args.out),
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
