#!/usr/bin/env python3
"""Autonomous mechanism-space corpus evolve loop (task-36, replayable).

The loop is the autonomous part. Its inputs are only frozen corpus cases
(benchmark/b-line/cases, CWE-134, 10 cases) plus their frozen fix-plans; the
mechanism vocabulary is a CLOSED set of mutation operators (a system prior, not
something the loop discovers). Each round the mechanism proposer ranks that
vocabulary against the recorded failures, the driver applies the real
pipeline.repair entry point (host-side byte patch, no execution), the Lima guest
runs original+candidate, the case oracle records a per-case outcome, and
pipeline.evolve.gate is the only acceptance authority. Accepted mechanisms are
merged into the ledger; rejected ones are recorded and eliminated. No writer and
no LLM participate in mechanism selection, and no answer is written into the
corpus by hand.

Host never executes the ELF; only the guest does. Zero provider calls.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.evolve.gate import (  # noqa: E402
    apply_gate,
    evaluate_gate,
    new_ledger,
)
from pipeline.evolve.mechanism_proposer import (  # noqa: E402
    MECHANISM_IDS,
    MECHANISM_VOCABULARY,
    evaluate_case_facts,
    propose,
)
from scripts.research_boundary import (  # noqa: E402, I001
    ResearchBoundaryError,
    ensure_research_output_path,
    research_marker,
)

CORPUS = ROOT / "benchmark" / "b-line" / "cases"
FROZEN_PLAN_DIR = ROOT / "benchmark" / "b-line" / "summary" / "2026-12-13-generality" / "cases"
EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "evolve-corpus-run-2026-12-13"
VAR = ROOT / "var" / "evolve"
LEDGER_NAME = "evolve-corpus-autonomy-2026-12-13"
HELDOUT_ID = "corpus-cwe134-holdout-2026-12-13"
DEFECT_CLASS = "uncontrolled-format-string"
MAX_ROUNDS = 6


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _dump(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def _load_bline_tools():
    path = ROOT / "benchmark" / "b-line" / "tools" / "run_bline_case.py"
    spec = importlib.util.spec_from_file_location("bline_tools", path)
    if spec is None or spec.loader is None:
        raise SystemExit("cannot load benchmark/b-line/tools/run_bline_case.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _stage_corpus(case_ids: list[str]) -> tuple[Path, list[dict[str, Any]]]:
    """Stage a read-only runtime copy of the corpus for the repair adapters.

    The frozen pre-refreeze corpus manifests declare
    reserved_range.available=false, which the repair fixture loader rejects
    before any mechanism can be tried. The staged copy only replaces that
    unusable reservation document with an explicit, tiny RX range so the
    loader can parse the fixture; candidates still have to pass the real
    zero-fill/cave checks, and in-place mechanisms never use the reservation.
    The repository corpus files are never modified. Every normalization is
    recorded in the trajectory, not hidden.
    """
    import shutil

    from pipeline.verify.elf64 import ELF64

    staged_root = VAR / "corpus-staged"
    if staged_root.exists():
        shutil.rmtree(staged_root)
    normalizations: list[dict[str, Any]] = []
    for case_id in case_ids:
        source = CORPUS / case_id
        dest = staged_root / case_id
        shutil.copytree(source, dest)
        manifest_path = dest / "fixture-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        reserved = manifest.get("reserved_range")
        if isinstance(reserved, dict) and "start_vaddr" in reserved and "end_vaddr" in reserved:
            continue
        elf = ELF64.from_bytes((dest / "vuln.elf").read_bytes())
        segment = next(
            (item for item in elf.load_segments() if item.executable), None
        )
        if segment is None:
            raise SystemExit("corpus case has no executable PT_LOAD: " + case_id)
        start = segment.p_vaddr
        manifest["reserved_range"] = {
            "start_vaddr": hex(start),
            "end_vaddr": hex(start + 16),
        }
        manifest_path.write_text(
            json.dumps(manifest, indent=1, sort_keys=True) + chr(10), encoding="utf-8"
        )
        normalizations.append(
            {
                "case_id": case_id,
                "field": "fixture-manifest.reserved_range",
                "source_declaration": reserved,
                "staged_value": {"start_vaddr": hex(start), "end_vaddr": hex(start + 16)},
                "reason": (
                    "the pre-refreeze corpus declares the reservation unavailable; "
                    "this shim only makes the fixture loadable and never supplies "
                    "outcome data (in-place mechanisms do not use the reservation)"
                ),
            }
        )
    # EditManifestV2's fixture_id pattern forbids underscores, while the frozen
    # b-line corpus ids use them. Rename the id in the staged fixture documents
    # only so the real apply path can emit its schema-valid manifest; the case
    # directory, corpus inputs and guest evidence keep the original id.
    for case_id in case_ids:
        dest = staged_root / case_id
        manifest_path = dest / "fixture-manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        old_fixture_id = manifest.get("fixture_id")
        if not isinstance(old_fixture_id, str) or "_" not in old_fixture_id:
            continue
        new_fixture_id = old_fixture_id.replace("_", "-")
        manifest["fixture_id"] = new_fixture_id
        manifest_path.write_text(
            json.dumps(manifest, indent=1, sort_keys=True) + chr(10), encoding="utf-8"
        )
        for name in ("contract.json", "cases/cases.json"):
            path = dest / name
            if not path.is_file():
                continue
            document = json.loads(path.read_text(encoding="utf-8"))
            if document.get("fixture_id") == old_fixture_id:
                document["fixture_id"] = new_fixture_id
                path.write_text(
                    json.dumps(document, indent=1, sort_keys=True) + chr(10),
                    encoding="utf-8",
                )
        normalizations.append(
            {
                "case_id": case_id,
                "field": "fixture_id",
                "source_declaration": old_fixture_id,
                "staged_value": new_fixture_id,
                "reason": (
                    "EditManifestV2 fixture_id pattern forbids underscores; only the "
                    "staged fixture documents are renamed, the corpus case and guest "
                    "evidence keep the frozen id"
                ),
            }
        )
    return staged_root, normalizations


def _case_ids() -> list[str]:
    ids = sorted(
        path.name
        for path in CORPUS.iterdir()
        if path.is_dir()
        and (path / "vuln.elf").is_file()
        and (path / "cases" / "cases.json").is_file()
        and (path / "fixture-manifest.json").is_file()
    )
    if len(ids) < 10:
        raise SystemExit("expected at least 10 runnable corpus cases, found " + str(len(ids)))
    return ids


def _split(case_ids: list[str]) -> dict[str, Any]:
    ids = sorted(case_ids)
    holdout_count = 4 if len(ids) >= 10 else max(1, len(ids) // 3)
    holdout = ids[-holdout_count:]
    fit = [case_id for case_id in ids if case_id not in set(holdout)]
    return {
        "rule": (
            "sorted case ids; the last " + str(holdout_count)
            + " are held out, the rest form the fit set"
        ),
        "fit": fit,
        "holdout": holdout,
    }


def _proposal_inputs(
    split: dict[str, Any],
    accepted_outcomes: dict[str, bool],
    facts_by_id: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build proposer inputs from fit cases only; validation stays hidden.

    The validation partition is intentionally not included in either the
    failure rows or the fact rows passed to mechanism_proposer.propose().
    Its facts may be used only after a proposal has been fixed, to determine
    whether that candidate can be exercised on a validation case.
    """
    fit_ids = split.get("fit")
    validation_ids = split.get("holdout")
    if not isinstance(fit_ids, list) or not fit_ids or not all(
        isinstance(case_id, str) and case_id for case_id in fit_ids
    ):
        raise ValueError("split.fit must be a non-empty list of case ids")
    if not isinstance(validation_ids, list) or not validation_ids or not all(
        isinstance(case_id, str) and case_id for case_id in validation_ids
    ):
        raise ValueError("split.holdout must be a non-empty list of validation case ids")
    if len(set(fit_ids)) != len(fit_ids) or len(set(validation_ids)) != len(validation_ids):
        raise ValueError("fit and validation case ids must be unique")
    if set(fit_ids) & set(validation_ids):
        raise ValueError("fit and validation partitions overlap")

    failures: list[dict[str, Any]] = []
    fit_facts: list[dict[str, Any]] = []
    for case_id in sorted(fit_ids):
        fact = facts_by_id.get(case_id)
        if not isinstance(fact, dict) or fact.get("case_id") != case_id:
            raise ValueError("missing or mismatched fit facts for " + case_id)
        fit_facts.append(fact)
        if not accepted_outcomes.get(case_id, False):
            failures.append({"case_id": case_id, "failure_kind": "not_verified"})
    return failures, fit_facts


def _include_validation_cases(
    hypothesis: dict[str, Any],
    validation_ids: list[str],
    facts_by_id: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Add mechanically eligible validation cases after proposal creation.

    This is evaluation-only expansion. The original hypothesis object is not
    mutated, so the ledger/proposal evidence remains fit-only.
    """
    mechanism = hypothesis.get("mechanism")
    if not isinstance(mechanism, str) or not mechanism:
        raise ValueError("hypothesis has no mechanism")
    evidence = set(hypothesis.get("evidence") or [])
    supported = set(hypothesis.get("apply_supported_cases") or [])
    validation_added: list[str] = []
    for case_id in validation_ids:
        fact = facts_by_id.get(case_id)
        if not isinstance(fact, dict) or fact.get("case_id") != case_id:
            raise ValueError("missing or mismatched validation facts for " + case_id)
        precondition = (fact.get("preconditions") or {}).get(mechanism) or {}
        apply_supported = (fact.get("apply_supported") or {}).get(mechanism) is True
        if precondition.get("ok") is True and apply_supported:
            evidence.add(case_id)
            supported.add(case_id)
            validation_added.append(case_id)
    expanded = dict(hypothesis)
    expanded["evidence"] = sorted(evidence)
    expanded["apply_supported_cases"] = sorted(supported)
    expanded["validation_cases"] = sorted(validation_added)
    return expanded


def _inputs(case_ids: list[str]) -> list[dict[str, Any]]:
    rows = []
    for case_id in case_ids:
        case_dir = CORPUS / case_id
        plan = FROZEN_PLAN_DIR / case_id / "repair" / "live" / "fix-plan.json"
        row = {
            "case_id": case_id,
            "case_dir": _rel(case_dir),
            "vuln_elf_sha256": _sha256_file(case_dir / "vuln.elf"),
            "contract_sha256": _sha256_file(case_dir / "contract.json"),
        }
        if plan.is_file():
            row["frozen_fix_plan"] = str(plan.relative_to(ROOT))
            row["frozen_fix_plan_sha256"] = _sha256_file(plan)
            row["frozen_fix_plan_action"] = json.loads(plan.read_text(encoding="utf-8")).get("action")  # noqa: E501
        rows.append(row)
    return rows


def _guest_ctx(run_id: str) -> dict[str, Any]:
    return {
        "limactl": "limactl",
        "vm": "binaryrepair",
        "python": sys.executable,
        "now": "2026-12-13T00:00:00Z",
        "planner": "auto",
        "sanitizer_mode": "off",
        "live_model": None,
        "live_key_file": None,
        "live_dry_run": False,
        "report_file": None,
        "timeout": 10.0,
        "guest_timeout": 300.0,
        "host_timeout": 600.0,
        "skip_guest": False,
        "out_dir": VAR / "corpus-run" / run_id,
        "stage_run": Path.home() / ".bline-stage" / run_id,
    }


def _mechanism_params(mechanism: str, facts: dict[str, Any]) -> dict[str, Any]:
    """Map the closed vocabulary to adapter parameters.

    All in-place inputs are derived generically by the loop from the ELF/corpus
    bytes (family conventions, decoded window, explicit read-only slots,
    sibling PLT import); no per-case authored answer is passed.
    """
    if mechanism == "literalize-inplace-window":
        return {}
    if mechanism == "literalize-inplace-call-rewrite":
        configs = list(facts.get("call_rewrite_configs") or [])
        if not configs:
            raise ValueError("no same-family sibling PLT target for the call rewrite")
        return dict(configs[0])
    return {}


def _apply(mechanism: str, case_dir: Path, out_dir: Path, facts: dict[str, Any]) -> dict[str, Any]:
    from pipeline.repair.mechanisms import MechanismApplyError, apply_mechanism

    if facts.get("prepared"):
        mapped = {
            "literalize-inplace-window": "replace-inplace",
            "literalize-inplace-call-rewrite": "replace-inplace",
            "skip-nop5": "skip-nop5",
            "guard-redirect-stub": "guard-redirect-stub",
        }.get(mechanism)
        if mapped is None:
            raise MechanismApplyError(
                "precondition-unsupported",
                "prepared mode has no adapter for " + mechanism,
            )
        params: dict[str, Any] = {}
        return apply_mechanism(
            case_dir,
            out_dir,
            mechanism=mapped,
            mode="prepared",
            now="2026-12-13T00:00:00Z",
            **params,
        )
    config_key = {
        "literalize-inplace-window": "inplace_configs",
        "literalize-inplace-call-rewrite": "call_rewrite_configs",
    }.get(mechanism)
    if config_key is not None:
        configs = list(facts.get(config_key) or [])
        first_error: Exception | None = None
        for index, config in enumerate(configs):
            try:
                return apply_mechanism(
                    case_dir,
                    out_dir.parent / (out_dir.name + "-config" + str(index)),
                    mechanism=mechanism,
                    now="2026-12-13T00:00:00Z",
                    **config,
                )
            except MechanismApplyError as exc:
                first_error = first_error or exc
        raise first_error or MechanismApplyError(
            "precondition-unsupported", "no generic configuration compiled"
        )
    return apply_mechanism(
        case_dir,
        out_dir,
        mechanism=mechanism,
        now="2026-12-13T00:00:00Z",
        **_mechanism_params(mechanism, facts),
    )


def _run_attempt(
    hypothesis: dict[str, Any],
    case_ids: list[str],
    facts_by_id: dict[str, dict[str, Any]],
    staged_corpus: Path,
    ctx: dict[str, Any],
    tools: Any,
    attempt_dir: Path,
) -> dict[str, Any]:
    mechanism = hypothesis["mechanism"]
    outcome_rows = []
    candidate_case_ids = []
    for case_id in hypothesis["evidence"]:
        case_dir = staged_corpus / case_id
        case_facts = facts_by_id[case_id]
        if case_id not in hypothesis["apply_supported_cases"]:
            outcome_rows.append(
                {
                    "case_id": case_id,
                    "applied": False,
                    "reason": "apply path unavailable for this frozen corpus case",
                    "verified": False,
                }
            )
            continue
        case_out = attempt_dir / case_id
        try:
            envelope = _apply(mechanism, case_dir, case_out, case_facts)
        except Exception as exc:  # noqa: BLE001 - a failed mutation is a recorded outcome
            outcome_rows.append(
                {
                    "case_id": case_id,
                    "applied": False,
                    "reason": type(exc).__name__ + ": " + str(exc),
                    "verified": False,
                }
            )
            continue
        candidate = Path(envelope["candidate"])
        case = tools.load_case(case_dir, "juliet", None)
        observations = tools.run_observations(case, ctx, candidate, case_out)
        verdict = tools.run_verdict_stage(case, ctx, observations, candidate, case_out)
        verified = verdict.get("verdict") == "verified"
        if verified:
            candidate_case_ids.append(case_id)
        outcome_rows.append(
            {
                "case_id": case_id,
                "applied": True,
                "candidate": str(candidate.relative_to(ROOT)),
                "candidate_sha256": envelope.get("candidate_sha256"),
                "verdict": verdict.get("verdict"),
                "failed_cases": verdict.get("failed_cases"),
                "verified": verified,
                "guest_status": observations.get("status"),
            }
        )
    return {
        "mechanism": mechanism,
        "hypothesis_id": hypothesis["id"],
        "cases": outcome_rows,
        "verified_cases": sorted(candidate_case_ids),
    }


def _gate_docs(
    case_ids: list[str],
    accepted_outcomes: dict[str, bool],
    attempt_outcomes: dict[str, bool],
    split: dict[str, Any],
    inputs_by_case: dict[str, dict[str, Any]],
    case_classes: dict[str, str],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    def case_class(case_id: str) -> str:
        return str(case_classes.get(case_id) or DEFECT_CLASS)

    base_cases = []
    cand_cases = []
    for case_id in case_ids:
        base = bool(accepted_outcomes.get(case_id, False))
        cand = bool(attempt_outcomes.get(case_id, base))
        row = {"id": case_id, "defect_class": case_class(case_id)}
        base_cases.append({**row, "repaired": base, "end_to_end_verified": 1 if base else 0})
        cand_cases.append({**row, "repaired": cand, "end_to_end_verified": 1 if cand else 0})
    baseline = {
        "schema_version": 1,
        "corpus_id": "b-line-corpus-before-round",
        "metric": "end_to_end_verified",
        "cases": base_cases,
    }
    candidate = {
        "schema_version": 1,
        "corpus_id": "b-line-corpus-after-attempt",
        "metric": "end_to_end_verified",
        "cases": cand_cases,
    }
    holdout = {
        "schema_version": 1,
        "heldout_id": HELDOUT_ID,
        "cases": [
            {
                "id": case_id,
                "defect_class": case_class(case_id),
            }
            for case_id in split["holdout"]
        ],
    }
    sweep = {"schema_version": 1, "corpus_id": "corpus-fit-failures", "cases": []}
    for case_id in split["fit"]:
        if accepted_outcomes.get(case_id, False):
            continue
        sweep["cases"].append(
            {
                "id": case_id,
                "defect_class": case_class(case_id),
                "input_sha256": inputs_by_case[case_id]["vuln_elf_sha256"],
                "result": "rejected",
                "reject_reason": "not verified by the current mechanism set",
            }
        )
    return baseline, candidate, holdout, sweep


def run(out_dir: Path, ledger_out: Path) -> dict[str, Any]:
    started = time.time()
    case_ids = _case_ids()
    split = _split(case_ids)
    inputs_rows = _inputs(case_ids)
    inputs_by_case = {row["case_id"]: row for row in inputs_rows}
    tools = _load_bline_tools()
    ctx = _guest_ctx("corpus-run-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    try:
        ctx["guest"] = tools.guest_preflight(ctx)
    except Exception as exc:  # noqa: BLE001 - guest infrastructure is required
        raise SystemExit("guest preflight failed: " + str(exc)) from exc
    stage = tools.stage_scripts(ctx)
    del stage

    import shutil

    if (VAR / "corpus-run").exists():
        shutil.rmtree(VAR / "corpus-run")
    raw_manifests = {
        case_id: json.loads(
            (CORPUS / case_id / "fixture-manifest.json").read_text(encoding="utf-8")
        )
        for case_id in case_ids
    }
    prepared_corpus = all(
        not (
            isinstance(manifest.get("reserved_range"), dict)
            and "start_vaddr" in manifest["reserved_range"]
        )
        for manifest in raw_manifests.values()
    )
    if prepared_corpus:
        staged_corpus = CORPUS
        normalizations = [
            {
                "field": "corpus.mode",
                "staged_value": "prepared",
                "reason": (
                    "B-line prepared cases have no engine reserved RX range; "
                    "the loop applies them through the prepared-mode adapter"
                ),
            }
        ]
    else:
        staged_corpus, normalizations = _stage_corpus(case_ids)
    facts_by_id = {}
    for case_id in case_ids:
        facts = evaluate_case_facts(staged_corpus / case_id)
        facts["case_id"] = case_id
        facts["defect_class"] = (
            raw_manifests[case_id].get("defect_class") or DEFECT_CLASS
        )
        reserved = raw_manifests[case_id].get("reserved_range")
        if (
            not prepared_corpus
            and isinstance(reserved, dict)
            and reserved.get("available") is False
        ):
            # The frozen corpus states there is no reserved RX tail: no cave
            # mechanism may claim one. In-place mechanisms do not need it.
            for mechanism in ("guard-redirect-stub", "literalize-stub"):
                facts["preconditions"][mechanism] = {
                    "ok": False,
                    "reason": "frozen corpus declares no reserved RX tail",
                }
            facts["apply_supported"]["guard-redirect-stub"] = False
            facts["apply_supported"]["literalize-stub"] = False
        facts_by_id[case_id] = facts

    case_classes = {
        case_id: str(facts_by_id[case_id].get("defect_class") or DEFECT_CLASS)
        for case_id in case_ids
    }
    ledger = new_ledger(LEDGER_NAME)
    accepted_mechanisms: list[dict[str, Any]] = []
    accepted_outcomes: dict[str, bool] = {case_id: False for case_id in case_ids}
    attempts: list[dict[str, Any]] = []
    rounds: list[dict[str, Any]] = []
    round_index = 0
    while round_index < MAX_ROUNDS:
        failures, fit_facts = _proposal_inputs(split, accepted_outcomes, facts_by_id)
        if not failures:
            break
        proposal = propose(failures, fit_facts)
        round_row = {
            "round": round_index + 1,
            "failures": [row["case_id"] for row in failures],
            "proposal": proposal,
            "attempts": [],
        }
        accepted_this_round = False
        for hypothesis in proposal["hypotheses"]:
            attempt_dir = VAR / "corpus-run" / "attempts" / (
                "round" + str(round_index + 1) + "-" + hypothesis["mechanism"]
            )
            evaluation_hypothesis = _include_validation_cases(
                hypothesis, split["holdout"], facts_by_id
            )
            attempt = _run_attempt(
                evaluation_hypothesis,
                case_ids,
                facts_by_id,
                staged_corpus,
                ctx,
                tools,
                attempt_dir,
            )
            attempt_outcomes = dict(accepted_outcomes)
            for row in attempt["cases"]:
                attempt_outcomes[row["case_id"]] = bool(row["verified"])
            baseline_doc, candidate_doc, heldout_doc, sweep_doc = _gate_docs(
                case_ids,
                accepted_outcomes,
                attempt_outcomes,
                split,
                inputs_by_case,
                case_classes,
            )
            gate = evaluate_gate(
                baseline=baseline_doc,
                candidate=candidate_doc,
                heldout=heldout_doc,
                sweep=sweep_doc,
                # The gate's acceptance authority here is the held-out paired
                # effect size + minimum-improvement rule + no-regression rule.
                # The corpus is not a fail-to-pass suite for a partial mechanism,
                # so no mandatory subset is imposed; sweep remains fit-only so
                # the held-out cases are never contaminated.
                mandatory=[],
                mandatory_results=None,
                evidence_mode=True,
                min_sample_per_class=4,
                per_class_min_sample={
                    value: 4 for value in sorted(set(case_classes.values()))
                },
                min_improvement_cases=1,
                min_improvement_rate=0.1,
            )
            proposal_doc = {
                "schema_version": 1,
                "proposal_id": "gate-" + _sha256_json(
                    {"round": round_index + 1, "hypothesis": hypothesis["id"]}
                )[:16],
                "hypotheses": [hypothesis],
            }
            ledger = apply_gate(
                ledger,
                gate=gate,
                proposal=proposal_doc,
                heldout_id=HELDOUT_ID,
            )
            record = {
                "mechanism": hypothesis["mechanism"],
                "hypothesis_id": hypothesis["id"],
                "apply_supported_cases": hypothesis["apply_supported_cases"],
                "attempt": attempt,
                "gate": gate.as_dict(),
                "ledger_revision": ledger["revision"],
                "decision": "accepted" if gate.accepted else "rejected",
            }
            attempts.append(record)
            round_row["attempts"].append(
                {
                    "mechanism": hypothesis["mechanism"],
                    "decision": record["decision"],
                    "verified_cases": attempt["verified_cases"],
                    "gate_accepted": gate.accepted,
                    "gate_reasons": gate.reasons,
                    "ledger_revision": ledger["revision"],
                }
            )
            if gate.accepted:
                accepted_mechanisms.append(
                    {
                        "mechanism": hypothesis["mechanism"],
                        "hypothesis_id": hypothesis["id"],
                        "apply_entry": hypothesis["apply_entry"],
                        "accepted_at_round": round_index + 1,
                        "ledger_revision": ledger["revision"],
                        "verified_cases": attempt["verified_cases"],
                    }
                )
                accepted_outcomes = attempt_outcomes
                accepted_this_round = True
                break
        rounds.append(round_row)
        if not accepted_this_round:
            break
        round_index += 1

    ledger["autonomous_mechanisms"] = accepted_mechanisms
    ledger["system_prior"] = {
        "closed_vocabulary": list(MECHANISM_IDS),
        "note": (
            "The mechanism vocabulary is the fixed mutation-operator set of this "
            "search (system prior). The loop autonomously ranks/applies them and "
            "the gate autonomously accepts/rejects; no human edits outcomes."
        ),
    }
    ledger["injection"] = {
        "mode": "autonomous-corpus-loop",
        "ledger_revision": ledger["revision"],
        "accepted_mechanisms": [row["mechanism"] for row in accepted_mechanisms],
        "rejected_mechanisms": sorted(
            {row["mechanism"] for row in attempts if row["decision"] == "rejected"}
        ),
        "apply_entries": {row["mechanism"]: row["apply_entry"] for row in accepted_mechanisms},
        "note": (
            "Accepted mechanisms become available to the autonomous repair path via "
            "pipeline.repair.mechanisms.apply_mechanism; the ledger binds the "
            "mechanism ids, the gate revision and the frozen corpus input hashes."
        ),
    }
    verified = sum(1 for value in accepted_outcomes.values() if value)
    trajectory = {
        "schema_version": 1,
        "mode": "autonomous-mechanism-space-corpus-loop",
        "system_prior": {
            "closed_vocabulary": list(MECHANISM_IDS),
            "vocabulary_behavior": {spec.id: spec.behavior_change for spec in MECHANISM_VOCABULARY},
            "note": (
                "The vocabulary is a fixed system prior (mutation operators); it is "
                "not learned by the loop. The loop's autonomy is which operator to "
                "apply when, and the gate is the only acceptance authority."
            ),
        },
        "inputs": {
            "corpus": _rel(CORPUS),
            "cases": inputs_rows,
            "frozen_fix_plan_source": str(FROZEN_PLAN_DIR.relative_to(ROOT)),
        },
        "split": split,
        "validation_policy": {
            "role": "reused-validation-only-not-sealed-final-test",
            "proposal_inputs": "fit partition only; validation facts/results are excluded",
            "evaluation": "validation cases are added only after each proposal is fixed",
            "limitation": (
                "This small historical corpus reuses validation across sequential rounds; "
                "it is exploratory evidence, not an independent sealed-holdout acceptance. "
                "A preregistered, untouched final test set is still required."
            ),
        },
        "rounds": rounds,
        "attempts": attempts,
        "accepted_mechanisms": accepted_mechanisms,
        "final": {
            "verified_cases": sorted(case_id for case_id, value in accepted_outcomes.items() if value),  # noqa: E501
            "verified": verified,
            "cases": len(case_ids),
            "ledger_revision": ledger["revision"],
        },
        "guest": ctx.get("guest"),
        "host_elf_executed": False,
        "provider_calls": 0,
        "elapsed_seconds": None,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    ledger_out.parent.mkdir(parents=True, exist_ok=True)
    _dump(out_dir / "trajectory.json", trajectory)
    _dump(out_dir / "gate-result.json", {"schema_version": 1, "attempts": attempts})
    _dump(out_dir / "ledger.json", ledger)
    _dump(ledger_out, ledger)
    (out_dir / "summary.md").write_text(
        _summary_markdown(trajectory, split), encoding="utf-8"
    )
    _write_checksums(out_dir)
    trajectory["elapsed_seconds"] = round(time.time() - started, 3)
    prints = {
        "status": "ok",
        "verified": verified,
        "cases": len(case_ids),
        "accepted_mechanisms": [row["mechanism"] for row in accepted_mechanisms],
        "rounds": len(rounds),
        "ledger_revision": ledger["revision"],
        "out": str(out_dir),
        **research_marker(),
    }
    print(json.dumps(prints, sort_keys=True))
    return trajectory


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


def _summary_markdown(trajectory: dict[str, Any], split: dict[str, Any]) -> str:
    lines = [
        "# Autonomous mechanism-space corpus evolve loop (task-36)",
        "",
        "Mode: real closed loop over the frozen CWE-134 corpus (10 cases). Host",
        "never executes an ELF; every original/candidate observation is produced by",
        "the Lima guest and the case oracle. Zero provider calls. Inputs are only",
        "the frozen corpus and its frozen fix-plans.",
        "",
        "## System prior (honest scope)",
        "",
        "The mechanism vocabulary is the fixed mutation-operator set (system prior,",
        "not learned): " + ", ".join(trajectory["system_prior"]["closed_vocabulary"]) + ".",
        "The loop autonomously ranks/applies operators and the gate autonomously",
        "accepts/rejects; no human edits a round outcome.",
        "",
        "## Result",
        "",
        "| round | failures | attempted mechanisms | accepted |",
        "|---|---|---|---|",
    ]
    for round_row in trajectory["rounds"]:
        attempted = ", ".join(row["mechanism"] for row in round_row["attempts"])
        accepted = next(
            (row["mechanism"] for row in round_row["attempts"] if row["decision"] == "accepted"),
            "-",
        )
        lines.append(
            "| " + str(round_row["round"]) + " | " + str(len(round_row["failures"]))
            + " | " + attempted + " | " + accepted + " |"
        )
    lines += [
        "",
        "Final end-to-end verified: **" + str(trajectory["final"]["verified"]) + "/"
        + str(trajectory["final"]["cases"]) + "** ("
        + ", ".join(trajectory["final"]["verified_cases"]) + ")",
        "",
        "Accepted mechanisms: "
        + (", ".join(row["mechanism"] for row in trajectory["accepted_mechanisms"]) or "none"),
        "",
        "Rejected (gate): "
        + (
            ", ".join(
                sorted(
                    {
                        row["mechanism"]
                        for row in trajectory["attempts"]
                        if row["decision"] == "rejected"
                    }
                )
            )
            or "none"
        ),
        "",
        "## Honest notes",
        "",
        "- The loop is deterministic replayable: same frozen inputs + same guest",
        "  produce the same trajectory/evidence hashes.",
        "- The gate is the only acceptance authority; rejected operators are",
        "  recorded with their full gate payloads in gate-result.json and their",
        "  revision in ledger.json.",
        "- Operators whose input (authored guard source / FixPlanV2 bypass plan) is",
        "  absent from the frozen corpus fail closed as apply_error; no answer is",
        "  invented to make them pass.",
        "- Split is fixed before the loop: fit cases " + ", ".join(split["fit"])
        + "; held-out " + ", ".join(split["holdout"]) + ".",
        "- The verified count is what the guest/case-oracle measured on this run;",
        "  if the corpus lacks a later refreeze, in-place operators may verify only",
        "  a subset and the loop reports that subset, never a fabricated 10/10.",
        "",
        "## Reproduce",
        "",
        "    V=$(ls -d /Users/huageorge/Desktop/AI*/binary-repair-gui/.venv/bin/python)",
        "    cd /tmp/inplace-repair-wt",
        "    " + chr(36) + "{V} scripts/evolve_corpus_run.py",
        "",
    ]
    return chr(10).join(lines)


def main(argv: list[str] | None = None) -> int:
    global CORPUS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=EVIDENCE)
    parser.add_argument("--ledger-out", type=Path, default=VAR / "ledger.json")
    parser.add_argument(
        "--corpus",
        type=Path,
        default=CORPUS,
        help="frozen CWE-134 corpus root (defaults to the branch corpus)",
    )
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    try:
        ensure_research_output_path(root, args.out)
        ensure_research_output_path(root, args.ledger_out)
    except ResearchBoundaryError as exc:
        print(json.dumps({"status": "error", "error": exc.code}))
        return 2
    CORPUS = args.corpus.resolve()
    run(args.out, args.ledger_out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
