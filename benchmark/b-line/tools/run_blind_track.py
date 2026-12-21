"""S2 blind-localisation track runner: hidden defect_site, AI multi-hypothesis
+ evidence, optional blind repair through the contract-aware engine/guest/oracle.

Localisation prompt facts never contain the hidden ground truth: only the
binary, the contract with hex addresses redacted, the frozen cases, the target
function disassembly and the candidate memory-access instructions. The hidden
fixture defect_site is read by the evaluator AFTER the model answered and is
never fed back to the model.

Repair (optional per case) uses the top-1 hypothesis as the site_override for
strategy_engine/contract_compliance; acceptance requires oracle verdict verified
AND structural compliance compliant. The frozen oracle remains the only writer
of the verdict.
"""

from __future__ import annotations

import argparse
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

import blind_localise  # noqa: E402
import contract_compliance  # noqa: E402
import experience_memory  # noqa: E402
import strategy_engine  # noqa: E402
import strategy_prompt  # noqa: E402
from run_open_strategy import _load_key, bind_provenance  # noqa: E402

from pipeline.ai.provider import call_chat  # noqa: E402

DEFAULT_CASES = [
    "cwe476-null-deref-argv-01",
    "cwe476-null-deref-stderr-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
]
MAX_LOCALISE_ATTEMPTS = 2
MAX_REPAIR_ATTEMPTS = 3
CASES_DIR = ROOT / "benchmark" / "b-line" / "cases"


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_universality():
    spec = importlib.util.spec_from_file_location(
        "univ_runner_blind", TOOLS / "run_universality_sweep.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _truth(case_dir: Path) -> dict[str, Any]:
    fixture = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    site = fixture.get("defect_site") or {}
    return {
        "address": str(site.get("address")),
        "kind": site.get("kind"),
        "instruction": site.get("instruction"),
    }


def _extract_content(response: dict) -> str | None:
    choices = response.get("choices") or []
    content = (choices[0].get("message") or {}).get("content") if choices else None
    return content if isinstance(content, str) else None


def localise_case(
    *,
    case_id: str,
    case_dir: Path,
    out: Path,
    key: str,
    model: str,
    bundle: dict,
    memory_hints: str | None = None,
    max_attempts: int = MAX_LOCALISE_ATTEMPTS,
) -> dict[str, Any]:
    """AI localisation call loop ONLY. It never reads the hidden truth: the
    hidden fixture is read exclusively by evaluate_localisation() after the
    model answer exists."""
    out.mkdir(parents=True, exist_ok=True)
    started = time.time()
    attempts: list[dict[str, Any]] = []
    accepted: dict[str, Any] | None = None
    previous_error: str | None = None
    for attempt_no in range(1, max_attempts + 1):
        prompt = blind_localise.build_localise_prompt(
            bundle, previous_error, memory_hints=memory_hints
        )
        prompt_sha = _sha256_text(blind_localise.SYSTEM + "\n" + prompt)
        (out / f"localise-prompt-{attempt_no}.json").write_text(
            json.dumps(
                {"system": blind_localise.SYSTEM, "user": prompt}, ensure_ascii=False, indent=1
            ),
            encoding="utf-8",
        )
        entry: dict[str, Any] = {"attempt": attempt_no}
        try:
            response = call_chat(blind_localise.SYSTEM, prompt, key, model)
        except Exception as exc:  # noqa: BLE001 - provider failure is recorded
            entry.update({"valid": False, "error": f"provider error: {exc}"[:240]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        content = _extract_content(response)
        usage = response.get("usage")
        provider_model = response.get("model") if isinstance(response.get("model"), str) else None
        entry.update(
            {
                "tokens": usage,
                "requested_model": model,
                "provider_response_model": provider_model,
                "prompt_sha256": prompt_sha,
            }
        )
        if not isinstance(content, str):
            entry.update({"valid": False, "error": "response has no message content"})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        response_sha = _sha256_text(content)
        (out / f"localise-response-{attempt_no}.txt").write_text(content, encoding="utf-8")
        entry["response_sha256"] = response_sha
        try:
            doc = json.loads(content)
        except json.JSONDecodeError as exc:
            entry.update({"valid": False, "error": f"response is not JSON: {exc}"[:200]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        try:
            validated = blind_localise.validate_localisation(doc, bundle, case_id=case_id)
        except Exception as exc:  # noqa: BLE001 - validator fails closed
            entry.update({"valid": False, "error": str(exc)[:240]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        entry["valid"] = True
        attempts.append(entry)
        accepted = {
            "doc": validated,
            "prompt_sha256": prompt_sha,
            "response_sha256": response_sha,
            "requested_model": model,
            "provider_response_model": provider_model,
            "attempt": attempt_no,
            "tokens": usage,
        }
        break
    if accepted is None:
        return {
            "case_id": case_id,
            "track": "S2-blind-localisation",
            "status": "localisation_failed",
            "attempts": attempts,
            "hypotheses": [],
            "tokens": sum(_tokens(a.get("tokens")) for a in attempts),
            "elapsed_ms": int((time.time() - started) * 1000),
        }
    doc = accepted["doc"]
    return {
        "case_id": case_id,
        "track": "S2-blind-localisation",
        "status": "localised",
        "hypotheses": doc["hypotheses"],
        "notes": doc.get("notes"),
        "provenance": {
            "model": accepted["provider_response_model"] or accepted["requested_model"],
            "requested_model": accepted["requested_model"],
            "provider_response_model": accepted["provider_response_model"],
            "prompt_sha256": accepted["prompt_sha256"],
            "response_sha256": accepted["response_sha256"],
            "attempt": accepted["attempt"],
        },
        "attempts": attempts,
        "tokens": sum(_tokens(a.get("tokens")) for a in attempts),
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def verify_imported_localisation(
    src_dir: Path, case_id: str, bundle: dict
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Re-validate an imported localisation against CURRENT inputs; never trust
    its evaluation/truth. The hidden truth is NOT read here (evaluator phase
    reads it after the imported model answer has been verified).

    Checks: case_id; hypotheses against the current candidate table/schema;
    prompt system + prompt hash + prompt facts == current bundle; raw response
    sha256 and re-parsed response == stored hypotheses; imported evaluation is
    ignored and later recomputed from the current frozen truth.
    """
    doc = json.loads((src_dir / "localisation.json").read_text(encoding="utf-8"))
    if doc.get("case_id") != case_id:
        raise ValueError("imported case_id does not match the requested case")
    payload: dict[str, Any] = {
        "schema_version": 1,
        "case_id": case_id,
        "hypotheses": doc.get("hypotheses") or [],
    }
    if doc.get("notes") is not None:
        payload["notes"] = doc["notes"]
    validated = blind_localise.validate_localisation(payload, bundle, case_id=case_id)
    prov = doc.get("provenance") or {}
    attempt = prov.get("attempt")
    if not isinstance(attempt, int) or attempt < 1:
        raise ValueError("imported localisation has no provenance attempt")
    prompt_file = src_dir / f"localise-prompt-{attempt}.json"
    response_file = src_dir / f"localise-response-{attempt}.txt"
    if not prompt_file.is_file() or not response_file.is_file():
        raise ValueError("imported prompt/response files are missing")
    prompt_doc = json.loads(prompt_file.read_text(encoding="utf-8"))
    system_prompt = prompt_doc.get("system")
    user_prompt = prompt_doc.get("user")
    if system_prompt != blind_localise.SYSTEM:
        raise ValueError("imported prompt system does not match the current localiser")
    if not isinstance(user_prompt, str):
        raise ValueError("imported prompt user is missing")
    prompt_sha = _sha256_text(system_prompt + "\n" + user_prompt)
    if prompt_sha != prov.get("prompt_sha256"):
        raise ValueError("imported prompt sha256 does not match its provenance")
    current_prompt = blind_localise.build_localise_prompt(bundle, None)
    if not user_prompt.startswith(current_prompt):
        raise ValueError("imported prompt facts do not match the current bundle/inputs")
    rest = user_prompt[len(current_prompt) :]
    if rest and not rest.startswith("\n\nYour previous answer was rejected by the validator with:"):
        raise ValueError("imported prompt contains unexpected extra content")
    response_text = response_file.read_text(encoding="utf-8")
    if _sha256_text(response_text) != prov.get("response_sha256"):
        raise ValueError("imported raw response sha256 does not match its provenance")
    try:
        response_doc = json.loads(response_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"imported raw response is not JSON: {exc}") from exc
    if response_doc != validated:
        raise ValueError("imported hypotheses/notes do not match the raw model response")
    local = {
        "case_id": case_id,
        "track": "S2-blind-localisation",
        "status": "localised",
        "hypotheses": validated["hypotheses"],
        "notes": validated.get("notes"),
        "provenance": {
            "model": prov.get("model"),
            "requested_model": prov.get("requested_model"),
            "provider_response_model": prov.get("provider_response_model"),
            "prompt_sha256": prov.get("prompt_sha256"),
            "response_sha256": prov.get("response_sha256"),
            "attempt": attempt,
        },
        "attempts": doc.get("attempts") or [],
        "tokens": doc.get("tokens", 0),
        "elapsed_ms": doc.get("elapsed_ms", 0),
    }
    meta = {
        "verified": True,
        "source": str(src_dir),
        "imported_truth_address": (doc.get("evaluation") or {}).get("truth_address"),
        "imported_evaluation_used": False,
        "checks": [
            "case_id_matches",
            "hypotheses_validated_against_current_candidates",
            "prompt_matches_current_bundle_and_sha256",
            "raw_response_sha256_and_parsed_response_match",
            "evaluation_will_be_recomputed_from_current_truth",
        ],
    }
    return local, meta


def import_truth_matches(import_meta: dict[str, Any] | None, truth_address: str) -> bool:
    """An imported evaluation may carry a truth address only if it matches the
    current frozen truth; otherwise the import is rejected."""
    if import_meta is None:
        return True
    imported = import_meta.get("imported_truth_address")
    return imported in (None, truth_address)


def evaluate_localisation(case_dir: Path, local: dict[str, Any]) -> dict[str, Any]:
    """EVALUATOR PHASE (runs only after the model answer exists): read the
    hidden truth and recompute top-1/top-3/truth_rank from scratch."""
    truth = _truth(case_dir)
    score = blind_localise.score_localisation(local.get("hypotheses") or [], truth["address"])
    return {
        **score,
        "truth_address": truth["address"],
        "truth_kind": truth["kind"],
        "truth_instruction": truth["instruction"],
        "evaluated_after_model_answer": True,
        "ground_truth_in_prompt": False,
        "evaluation_recomputed": True,
    }


def _tokens(tokens: Any) -> int:
    if not isinstance(tokens, dict):
        return 0
    if isinstance(tokens.get("total"), (int, float)):
        return int(tokens["total"])
    return int(tokens.get("prompt") or tokens.get("prompt_tokens") or 0) + int(
        tokens.get("completion") or tokens.get("completion_tokens") or 0
    )


def repair_case(
    *,
    case_id: str,
    case_dir: Path,
    out: Path,
    bundle: dict,
    hypothesis: dict,
    key: str,
    model: str,
    U,
    tools,
    ctx: dict[str, Any],
    localisation: dict[str, Any],
    memory_hints: str | None = None,
    max_attempts: int = MAX_REPAIR_ATTEMPTS,
) -> dict[str, Any]:
    """Blind repair at the top-1 hypothesis through engine + compliance + guest."""
    started = time.time()
    site = blind_localise.repair_site(bundle, hypothesis)
    parameters = bundle["repair_parameters"]
    fixture = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    truth_hit = bool((localisation.get("evaluation") or {}).get("top1_hit"))
    attempts: list[dict[str, Any]] = []
    accepted: dict[str, Any] | None = None
    previous_error: str | None = None
    for attempt_no in range(1, max_attempts + 1):
        tag = f"a{attempt_no}"
        apply_dir = out / ("apply-" + tag)
        if apply_dir.exists():
            shutil.rmtree(apply_dir)
        prompt = blind_localise.build_repair_prompt(
            bundle, site, previous_error, memory_hints=memory_hints
        )
        prompt_sha = _sha256_text(strategy_prompt.SYSTEM + "\n" + prompt)
        (out / f"repair-prompt-{tag}.json").write_text(
            json.dumps(
                {"system": strategy_prompt.SYSTEM, "user": prompt}, ensure_ascii=False, indent=1
            ),
            encoding="utf-8",
        )
        entry: dict[str, Any] = {"attempt": attempt_no, "guest_executed": False}
        try:
            response = call_chat(strategy_prompt.SYSTEM, prompt, key, model)
        except Exception as exc:  # noqa: BLE001
            entry.update({"valid": False, "error": f"provider error: {exc}"[:240]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        content = _extract_content(response)
        usage = response.get("usage")
        provider_model = response.get("model") if isinstance(response.get("model"), str) else None
        entry.update(
            {"tokens": usage, "requested_model": model, "provider_response_model": provider_model}
        )
        if not isinstance(content, str):
            entry.update({"valid": False, "error": "response has no message content"})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        response_sha = _sha256_text(content)
        (out / f"repair-response-{tag}.txt").write_text(content, encoding="utf-8")
        try:
            artifact = json.loads(content)
        except json.JSONDecodeError as exc:
            entry.update({"valid": False, "error": f"response is not JSON: {exc}"[:200]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        if not isinstance(artifact, dict):
            entry.update({"valid": False, "error": "response is not a JSON object"})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        artifact = bind_provenance(
            artifact,
            requested_model=model,
            provider_model=provider_model,
            prompt_sha256=prompt_sha,
            response_sha256=response_sha,
        )
        entry.update(
            {
                "model": artifact["provenance"].get("model"),
                "model_declared_by_model": artifact["provenance"].get("model_declared_by_model"),
            }
        )
        try:
            strategy_engine.validate_artifact(artifact, fixture_manifest=fixture, case_id=case_id)
        except Exception as exc:  # noqa: BLE001
            entry.update({"valid": False, "error": str(exc)[:240]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        try:
            applied = strategy_engine.apply_strategy(
                artifact,
                case_dir=case_dir,
                out_dir=apply_dir,
                parameters=parameters,
                site_override=site,
            )
        except Exception as exc:  # noqa: BLE001 - engine fails closed
            entry.update({"valid": False, "error": f"engine rejected: {exc}"[:240]})
            attempts.append(entry)
            previous_error = entry["error"]
            continue
        candidate = Path(applied["candidate"])
        manifest = Path(applied["manifest"])
        artifact_file = apply_dir / "strategy-artifact.json"
        try:
            compliance = contract_compliance.check_candidate(
                case_dir=case_dir,
                candidate_path=candidate,
                manifest_path=manifest,
                artifact_path=artifact_file,
                rebuild=True,
                site_override=site,
                parameters=parameters,
            )
        except Exception as exc:  # noqa: BLE001 - independent checker fails closed
            compliance = {
                "compliant": False,
                "failed": ["compliance_error"],
                "error": str(exc)[:200],
                "checks": [],
            }
        case_copy = out / ("case-" + tag)
        if case_copy.exists():
            shutil.rmtree(case_copy)
        shutil.copytree(case_dir, case_copy)
        case_for_guest = dict(tools.load_case(case_dir, "juliet", case_id))
        case_for_guest["case_dir"] = case_copy
        case_for_guest["case_id"] = case_id + "-blind-" + tag
        entry["guest_executed"] = True
        verified = U.guest_verify(tools, case_for_guest, ctx, candidate, apply_dir / "guest")
        verdict_doc = verified.get("verdict_doc")
        if verdict_doc is None:
            verdict_path = apply_dir / "guest" / "verdict.json"
            if verdict_path.is_file():
                try:
                    verdict_doc = json.loads(verdict_path.read_text(encoding="utf-8"))
                except ValueError:
                    verdict_doc = None
        verdict = verified.get("verdict") or "error"
        compliant = bool(compliance.get("compliant"))
        ok = verdict == "verified" and compliant
        entry.update(
            {
                "valid": True,
                "verdict": verdict,
                "problems": (verified.get("problems") or [])[:4],
                "candidate_sha256": applied.get("candidate_sha256")
                or verified.get("candidate_sha256"),
                "verdict_sha256": verified.get("verdict_sha256"),
                "compliance": {
                    "compliant": compliance.get("compliant"),
                    "failed": compliance.get("failed") or [],
                    "checks": len(compliance.get("checks") or []),
                    "rebuilt": compliance.get("rebuilt"),
                    "site_binding": compliance.get("site_binding"),
                },
                "accepted": ok,
            }
        )
        attempts.append(entry)
        if ok:
            accepted = {
                "attempt": attempt_no,
                "artifact": artifact,
                "candidate": candidate,
                "manifest": manifest,
                "artifact_file": artifact_file,
                "verdict": verified,
                "compliance": compliance,
                "tokens": usage,
                "declared_validation_plan": artifact.get("validation_plan"),
                "executed_checks": [
                    {"id": c.get("id"), "kind": c.get("kind"), "status": c.get("status")}
                    for c in ((verdict_doc or {}).get("cases") or [])
                ],
            }
            break
        reasons = [str(p)[:140] for p in (verified.get("problems") or [])[:1]]
        failed = compliance.get("failed") or []
        if failed:
            reasons.append("compliance failed: " + ",".join(failed[:4]))
        previous_error = "; ".join(reasons) or "candidate rejected by the oracle"
        entry["error"] = previous_error[:240]
    failure_class = None
    if accepted is not None:
        failure_class = "verified"
    elif not truth_hit:
        failure_class = "localisation_miss"
    else:
        failure_class = "repair_rejected"
    record: dict[str, Any] = {
        "case_id": case_id,
        "track": "S2-blind-repair",
        "attempted": True,
        "site": site,
        "site_is_top1_hypothesis": True,
        "localisation_top1_hit": truth_hit,
        "memory_used": bool(memory_hints),
        "accepted": accepted is not None,
        "failure_class": failure_class,
        "attempts": attempts,
        "guest_verifications": sum(
            1 for a in attempts if experience_memory.attempt_guest_executed(a)
        ),
        "tokens": sum(_tokens(a.get("tokens")) for a in attempts),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    if accepted is not None:
        shutil.copy2(accepted["candidate"], out / "candidate.elf")
        shutil.copy2(accepted["manifest"], out / "strategy-manifest.json")
        shutil.copy2(accepted["artifact_file"], out / "strategy-artifact.json")
        verdict_src = next(
            iter((out / f"apply-a{accepted['attempt']}").glob("guest/*/verdict.json")), None
        )
        if verdict_src is None:
            verdict_src = next(
                iter((out / f"apply-a{accepted['attempt']}").glob("guest/verdict.json")), None
            )
        if verdict_src is not None:
            shutil.copy2(verdict_src, out / "verdict.json")
        (out / "compliance.json").write_text(
            json.dumps(accepted["compliance"], ensure_ascii=False, indent=1),
            encoding="utf-8",
        )
        record.update(
            {
                "strategy_id": accepted["artifact"].get("strategy_id"),
                "atoms": [a.get("action") for a in accepted["artifact"].get("reject_plan") or []],
                "provenance": accepted["artifact"].get("provenance"),
                "candidate_sha256": accepted["candidate"].read_bytes()
                and hashlib.sha256(accepted["candidate"].read_bytes()).hexdigest(),
                "verdict_sha256": accepted["verdict"].get("verdict_sha256"),
                "compliance": {
                    "compliant": accepted["compliance"].get("compliant"),
                    "failed": accepted["compliance"].get("failed") or [],
                    "checks": len(accepted["compliance"].get("checks") or []),
                    "rebuilt": accepted["compliance"].get("rebuilt"),
                    "site_binding": accepted["compliance"].get("site_binding"),
                },
                "declared_validation_plan": accepted["declared_validation_plan"],
                "executed_checks": accepted["executed_checks"],
            }
        )
    (out / "repair-result.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description="S2 blind localisation track")
    parser.add_argument("--cases", default=",".join(DEFAULT_CASES))
    parser.add_argument(
        "--repair-cases", default="", help="comma list, 'all', or empty (localisation only)"
    )
    parser.add_argument("--model", default="deepseek-flash")
    parser.add_argument("--key-file", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--limactl", default="limactl")
    parser.add_argument("--vm", default="binaryrepair")
    parser.add_argument("--guest-timeout", type=float, default=300.0)
    parser.add_argument("--max-cases", type=int, default=0)
    parser.add_argument(
        "--localisation-out",
        type=Path,
        default=None,
        help="reuse localisation.json from an earlier run directory",
    )
    parser.add_argument(
        "--memory-file",
        type=Path,
        default=None,
        help="S3 experience-memory snapshot (training episodes only)",
    )
    parser.add_argument("--memory-k", type=int, default=2)
    parser.add_argument(
        "--hint-policy", choices=("always", "binary_only", "similarity"), default="always"
    )
    parser.add_argument("--min-similarity", type=float, default=0.85)
    parser.add_argument(
        "--hint-budget",
        type=int,
        default=3000,
        help="per-prompt hint character budget (localiser and "
        "repair prompts are each limited independently)",
    )
    parser.add_argument("--max-localise-attempts", type=int, default=MAX_LOCALISE_ATTEMPTS)
    parser.add_argument("--max-repair-attempts", type=int, default=MAX_REPAIR_ATTEMPTS)
    args = parser.parse_args()

    run_tag = uuid.uuid4().hex[:8]
    out = (args.out or (ROOT / "var" / "blind-track" / ("s2-" + run_tag))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    cases = [c.strip() for c in args.cases.split(",") if c.strip()]
    if args.max_cases > 0:
        cases = cases[: args.max_cases]
    repair_cases = set(c.strip() for c in args.repair_cases.split(",") if c.strip())
    if "all" in repair_cases:
        repair_cases = set(cases)
    key, key_path = _load_key(args.key_file)
    if not key:
        raise SystemExit("provider key unavailable")
    U = load_universality()
    tools = U.load_tools()
    ctx = {
        "limactl": args.limactl,
        "vm": args.vm,
        "python": sys.executable,
        "now": U.NOW,
        "planner": "live",
        "sanitizer_mode": "native-rebuild",
        "live_model": args.model,
        "live_key_file": str(key_path) if key_path else None,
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
    started = time.time()
    memory_doc: dict[str, Any] | None = None
    if args.memory_file is not None:
        memory_doc = json.loads(args.memory_file.read_text(encoding="utf-8"))
        try:
            experience_memory.validate_memory_snapshot(memory_doc, cases)
        except ValueError as exc:
            raise SystemExit(f"invalid --memory-file snapshot: {exc}") from exc
    localisation_rows: list[dict[str, Any]] = []
    repair_rows: list[dict[str, Any]] = []
    memory_rows: list[dict[str, Any]] = []
    for case_id in cases:
        case_dir = CASES_DIR / case_id
        case_out = out / "cases" / case_id
        case_out.mkdir(parents=True, exist_ok=True)
        bundle = blind_localise.case_bundle(case_dir)
        contract_sha = hashlib.sha256((case_dir / "contract.json").read_bytes()).hexdigest()
        retrieval = None
        gate = None
        loc_hints = None
        rep_hints = None
        if memory_doc is not None:
            fingerprint = experience_memory.case_fingerprint(bundle)
            # Gate-before-top-k: the policy filter is applied to all eligible
            # candidates inside retrieve_for_case before truncation to k.
            retrieval = experience_memory.retrieve_for_case(
                memory_doc,
                case_id=case_id,
                defect_class=bundle["contract"].get("defect_class"),
                cwe=bundle["contract"].get("cwe"),
                binary_sha256=bundle["contract"].get("binary_sha256"),
                target_function=(bundle["target_function"] or {}).get("name"),
                k=args.memory_k,
                fingerprint=fingerprint,
                gate_policy=args.hint_policy,
                min_similarity=args.min_similarity,
            )
            gate = retrieval.get("gate")
            if retrieval["retrieved"]:
                loc_hints = experience_memory.localiser_memory_hints(
                    retrieval, current_contract_sha256=contract_sha, budget_chars=args.hint_budget
                )
                rep_hints = experience_memory.repair_memory_hints(
                    retrieval, current_contract_sha256=contract_sha, budget_chars=args.hint_budget
                )
            else:
                loc_hints = None
                rep_hints = None
            memory_rows.append(
                {
                    "case_id": case_id,
                    "retrieved": retrieval["retrieved"],
                    "pre_gate_topk": retrieval.get("pre_gate_topk"),
                    "eligible_total": retrieval.get("eligible_total"),
                    "excluded_same_case": retrieval["excluded_same_case"],
                    "gate": gate,
                    "hint_chars": {
                        "localiser": len(loc_hints or ""),
                        "repair": len(rep_hints or ""),
                    },
                }
            )
        local = None
        import_meta: dict[str, Any] | None = None
        import_error: str | None = None
        if args.localisation_out is not None:
            src_dir = args.localisation_out / "cases" / case_id
            if (src_dir / "localisation.json").is_file():
                try:
                    local, import_meta = verify_imported_localisation(src_dir, case_id, bundle)
                except Exception as exc:  # noqa: BLE001 - import fails closed
                    import_error = f"import rejected: {exc}"[:260]
                    local = None
                    import_meta = None
        if local is None:
            local = localise_case(
                case_id=case_id,
                case_dir=case_dir,
                out=case_out,
                key=key,
                model=args.model,
                bundle=bundle,
                memory_hints=loc_hints,
                max_attempts=args.max_localise_attempts,
            )
        # ---- EVALUATOR PHASE -------------------------------------------
        # The hidden truth is read only AFTER the model answer (fresh or
        # verified import) exists; an imported evaluation is never trusted.
        truth = _truth(case_dir)
        if not import_truth_matches(import_meta, truth["address"]):
            import_error = (
                "import rejected: imported evaluation truth address "
                "does not match the current frozen truth"
            )[:260]
            import_meta = None
            local = localise_case(
                case_id=case_id,
                case_dir=case_dir,
                out=case_out,
                key=key,
                model=args.model,
                bundle=bundle,
                memory_hints=loc_hints,
                max_attempts=args.max_localise_attempts,
            )
        local["evaluation"] = evaluate_localisation(case_dir, local)
        local["memory"] = {
            "used": bool(retrieval and retrieval["retrieved"] and loc_hints),
            "k": args.memory_k,
            "hint_policy": args.hint_policy,
            "min_similarity": args.min_similarity,
            "hint_budget": args.hint_budget,
            "gate": gate,
            "hint_chars": {"localiser": len(loc_hints or ""), "repair": len(rep_hints or "")},
            "retrieval": (retrieval or {}).get("retrieved") or [],
            "excluded_same_case": (retrieval or {}).get("excluded_same_case") or [],
        }
        if import_meta is not None:
            local["import_verification"] = import_meta
            src_dir = args.localisation_out / "cases" / case_id
            for extra in list(src_dir.glob("localise-prompt-*.json")) + list(
                src_dir.glob("localise-response-*.txt")
            ):
                if not (case_out / extra.name).exists():
                    shutil.copy2(extra, case_out / extra.name)
        elif import_error is not None:
            local["import_attempt"] = {"verified": False, "error": import_error}
        (case_out / "localisation.json").write_text(
            json.dumps(local, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        localisation_rows.append(
            {
                "case_id": case_id,
                "status": local["status"],
                "top1_hit": local["evaluation"]["top1_hit"],
                "top3_hit": local["evaluation"]["top3_hit"],
                "truth_rank": local["evaluation"]["truth_rank"],
                "predicted": [h.get("address") for h in local.get("hypotheses") or []],
                "truth_address": local["evaluation"]["truth_address"],
                "tokens": local.get("tokens", 0),
                "elapsed_ms": local.get("elapsed_ms", 0),
                "attempts": len(local.get("attempts") or []),
                "imported": import_meta is not None,
                "import_verified": bool(import_meta and import_meta.get("verified")),
                "memory_used": bool(local.get("memory", {}).get("used")),
            }
        )
        print(
            json.dumps({"phase": "localise", **localisation_rows[-1]}, ensure_ascii=False),
            flush=True,
        )
        if case_id in repair_cases and local.get("hypotheses"):
            try:
                repair = repair_case(
                    case_id=case_id,
                    case_dir=case_dir,
                    out=case_out,
                    bundle=bundle,
                    hypothesis=local["hypotheses"][0],
                    key=key,
                    model=args.model,
                    U=U,
                    tools=tools,
                    ctx=ctx,
                    localisation=local,
                    memory_hints=rep_hints,
                    max_attempts=args.max_repair_attempts,
                )
            except Exception as exc:  # noqa: BLE001 - recorded, never hides failure
                repair = {
                    "case_id": case_id,
                    "track": "S2-blind-repair",
                    "attempted": True,
                    "accepted": False,
                    "failure_class": "runner_error",
                    "error": f"{type(exc).__name__}: {exc}"[:300],
                }
                (case_out / "repair-result.json").write_text(
                    json.dumps(repair, ensure_ascii=False, indent=1), encoding="utf-8"
                )
            repair_rows.append(
                {
                    "case_id": case_id,
                    "accepted": bool(repair.get("accepted")),
                    "failure_class": repair.get("failure_class"),
                    "localisation_top1_hit": repair.get("localisation_top1_hit"),
                    "site_address": (repair.get("site") or {}).get("address"),
                    "strategy_id": repair.get("strategy_id"),
                    "tokens": repair.get("tokens", 0),
                    "elapsed_ms": repair.get("elapsed_ms", 0),
                    "attempts": len(repair.get("attempts") or []),
                    "guest_verifications": sum(
                        1
                        for a in (repair.get("attempts") or [])
                        if experience_memory.attempt_guest_executed(a)
                    ),
                    "memory_used": bool(repair.get("memory_used")),
                }
            )
            print(
                json.dumps({"phase": "repair", **repair_rows[-1]}, ensure_ascii=False), flush=True
            )
    top1 = sum(1 for r in localisation_rows if r["top1_hit"])
    top3 = sum(1 for r in localisation_rows if r["top3_hit"])
    summary = {
        "schema_version": 1,
        "attempt_limits": {
            "max_localise_attempts": args.max_localise_attempts,
            "max_repair_attempts": args.max_repair_attempts,
        },
        "track": "S2-blind",
        "model": args.model,
        "corpus": "frozen guard cases with hidden defect_site (same programs as the "
        "frozen track; not unseen programs; no generalisation claim)",
        "memory": {
            "file": str(args.memory_file) if args.memory_file is not None else None,
            "episodes": len(memory_doc["episodes"]) if memory_doc is not None else 0,
            "k": args.memory_k,
            "hint_policy": args.hint_policy,
            "min_similarity": args.min_similarity,
            "hint_budget": args.hint_budget,
            "retrievals": memory_rows,
        },
        "localisation": {
            "source": (
                "reused:" + str(args.localisation_out)
                if args.localisation_out is not None
                else "this_run"
            ),
            "total": len(localisation_rows),
            "top1_hits": top1,
            "top3_hits": top3,
            "imported_cases": sum(1 for r in localisation_rows if r["imported"]),
            "imports_verified": all(
                r["import_verified"] for r in localisation_rows if r["imported"]
            ),
            "cases": localisation_rows,
        },
        "repair": {
            "attempted": len(repair_rows),
            "accepted": sum(1 for r in repair_rows if r["accepted"]),
            "cases": repair_rows,
        },
        "hidden_site_controls": {
            "ground_truth_in_prompts": False,
            "contract_hex_addresses_redacted": True,
            "fixture_manifest_not_given_to_model": True,
            "evaluator_reads_truth_after_model_answer": True,
        },
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    (out / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "localisation": {"top1": top1, "top3": top3, "total": len(localisation_rows)},
                "repair": {
                    "accepted": summary["repair"]["accepted"],
                    "attempted": len(repair_rows),
                },
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
