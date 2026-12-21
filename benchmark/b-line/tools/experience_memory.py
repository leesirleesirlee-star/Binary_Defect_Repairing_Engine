"""S3 experience memory v1: episodic store, feature retrieval, prompt hints and
three-arm comparison helpers.

Memory is built ONLY from explicitly listed training cases' evidence (S2/S1
track outputs); evaluation/held-out cases never enter the memory snapshot.
Three usage modes:

  * case memory:    lookup(case_id, current contract_sha256) -> accepted episode
                    whose saved Strategy Artifact can be replayed deterministically
                    (zero AI calls, guest + oracle re-verified).
  * defect-class memory: retrieve_by_features(case, k) -> episodes from OTHER cases
                    with the same defect_class or same binary_sha256; formatted as
                    bounded hints for the blind localiser / blind repair prompt.
  * baseline:       no memory hints and no case history replay.

Every memory hint is data from a frozen training case, never a verdict or an
override; the current binary/contract/cases remain authoritative.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MAX_HINT_CHARS = 5000


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def attempt_guest_executed(attempt: Any) -> bool:
    """True only when the attempt actually reached the guest verification.

    Engine/schema/compliance rejections never call U.guest_verify and carry no
    verdict. New records set guest_executed explicitly; legacy records are
    recognised by a non-null verdict.
    """
    if not isinstance(attempt, dict):
        return False
    if "guest_executed" in attempt:
        return bool(attempt["guest_executed"])
    return attempt.get("verdict") is not None


def validate_memory_snapshot(memory_doc: Any, eval_cases: list[str]) -> None:
    """Enforce training/eval isolation and snapshot consistency (fail closed)."""
    if not isinstance(memory_doc, dict):
        raise ValueError("memory snapshot must be a JSON object")
    if memory_doc.get("kind") != "s3-experience-memory-v1":
        raise ValueError("memory snapshot kind must be s3-experience-memory-v1")
    if memory_doc.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("memory snapshot schema_version mismatch")
    train = memory_doc.get("train_cases")
    episodes = memory_doc.get("episodes")
    if not isinstance(train, list) or any(not isinstance(c, str) or not c for c in train):
        raise ValueError("memory snapshot train_cases must be a list of case ids")
    if len(set(train)) != len(train):
        raise ValueError("memory snapshot train_cases contains duplicates")
    if not isinstance(episodes, list) or not episodes:
        raise ValueError("memory snapshot episodes must be a non-empty list")
    if memory_doc.get("episode_count") is not None:
        if memory_doc["episode_count"] != len(episodes):
            raise ValueError("memory snapshot episode_count does not match episodes")
    train_set = set(train)
    eval_set = set(eval_cases or [])
    if train_set & eval_set:
        raise ValueError(
            "memory snapshot train_cases overlap the current evaluation cases: "
            + ",".join(sorted(train_set & eval_set))
        )
    episode_ids: list[str] = []
    for index, episode in enumerate(episodes):
        if not isinstance(episode, dict):
            raise ValueError(f"memory episode #{index} must be an object")
        case_id = episode.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError(f"memory episode #{index} is missing case_id")
        if not isinstance(episode.get("episode_id"), str) or not episode["episode_id"]:
            raise ValueError(f"memory episode #{index} is missing episode_id")
        if not isinstance(episode.get("outcome"), dict):
            raise ValueError(f"memory episode #{index} is missing outcome")
        episode_ids.append(case_id)
    if len(set(episode_ids)) != len(episode_ids):
        raise ValueError("memory snapshot contains duplicate episode case ids")
    unknown = sorted(set(episode_ids) - train_set)
    if unknown:
        raise ValueError(
            "memory snapshot episodes reference case ids not in train_cases: " + ",".join(unknown)
        )
    overlap = sorted(set(episode_ids) & eval_set)
    if overlap:
        raise ValueError("memory snapshot contains held-out evaluation cases: " + ",".join(overlap))
    missing = sorted(train_set - set(episode_ids))
    if missing:
        raise ValueError("memory snapshot train_cases without an episode: " + ",".join(missing))


def case_fingerprint(bundle: dict[str, Any]) -> dict[str, Any]:
    """Public instruction/operand-pattern fingerprint of a case (no hidden truth).

    Derived only from the blind bundle: candidate memory-access shapes
    (mem_access + operand-map names + index/base register), contract criteria
    parameter names and the target function name.
    """
    tokens: set[str] = set()
    for candidate in bundle.get("candidates") or []:
        operand_map = candidate.get("operand_map") or {}
        names = ",".join(sorted(operand_map.keys()))
        tokens.add(
            f"{candidate.get('mem_access')}:names={names}"
            f":index={operand_map.get('index')}:base={operand_map.get('source')}"
        )
    contract = bundle.get("contract") or {}
    criteria = (contract.get("stated_criteria") or {}).get("parameters") or {}
    for key in criteria:
        tokens.add(f"param:{key}")
    function = bundle.get("target_function") or {}
    if function.get("name"):
        tokens.add(f"function:{function['name']}")
    return {
        "tokens": sorted(tokens),
        "candidate_count": len(bundle.get("candidates") or []),
        "parameter_names": sorted(str(k) for k in criteria),
    }


def pattern_similarity(
    current: dict[str, Any] | None, episode: dict[str, Any] | None
) -> float | None:
    """Jaccard similarity of instruction/operand-pattern tokens (0..1)."""
    current_tokens = set((current or {}).get("tokens") or [])
    episode_tokens = set((episode or {}).get("tokens") or [])
    if not current_tokens and not episode_tokens:
        return None
    if not current_tokens or not episode_tokens:
        return 0.0
    return round(len(current_tokens & episode_tokens) / len(current_tokens | episode_tokens), 4)


def _fit_budget(payload: dict[str, Any], budget_chars: int | None) -> dict[str, Any] | None:
    """Shrink a hint payload to the token budget while keeping valid JSON."""
    if not budget_chars:
        return payload
    text = json.dumps(payload, ensure_ascii=False, indent=1)
    if len(text) <= budget_chars:
        return payload
    trimmed = json.loads(json.dumps(payload))
    trimmed["usage_rule"] = trimmed.get("usage_rule", "").split(".")[0] + "."
    for item in trimmed.get("retrieved_episodes") or []:
        item.pop("failure", None)
        if isinstance(item.get("accepted_strategy"), dict):
            item["accepted_strategy"].pop("reject_plan", None)
    text = json.dumps(trimmed, ensure_ascii=False, indent=1)
    if len(text) <= budget_chars:
        return trimmed
    return None


def _gate_items(
    items: list[dict[str, Any]], policy: str, min_similarity: float
) -> list[dict[str, Any]]:
    """Filter scored candidate items by hint policy (BEFORE any top-k cut)."""
    if policy == "always":
        return list(items)
    if policy == "binary_only":
        return [item for item in items if "same_binary_sha256" in (item.get("reasons") or [])]
    if policy == "similarity":
        return [item for item in items if (item.get("pattern_similarity") or 0.0) >= min_similarity]
    raise ValueError(f"unknown hint policy: {policy!r}")


def _gate_reason(
    policy: str, kept: list[dict[str, Any]], had_candidates: bool, min_similarity: float
) -> str:
    if not had_candidates:
        return "no_retrieval"
    if policy == "always":
        return "policy_always"
    if policy == "binary_only":
        return "same_binary_sha256" if kept else "gated_out:no_same_binary"
    if policy == "similarity":
        return (
            f"pattern_similarity>={min_similarity}"
            if kept
            else "gated_out:similarity_below_threshold"
        )
    raise ValueError(f"unknown hint policy: {policy!r}")


def filter_retrieval(retrieval: dict[str, Any], episode_ids: list[str]) -> dict[str, Any]:
    """Return a copy of retrieval restricted to the gated-in episodes."""
    allowed = set(episode_ids)
    return {
        **retrieval,
        "retrieved": [
            r for r in retrieval.get("retrieved") or [] if r.get("episode_id") in allowed
        ],
        "episodes": [e for e in retrieval.get("episodes") or [] if e.get("episode_id") in allowed],
    }


def select_hint_episodes(
    retrieval: dict[str, Any] | None,
    *,
    policy: str = "always",
    min_similarity: float = 0.85,
) -> dict[str, Any]:
    """Decide whether/how many retrieved episodes may be injected as hints.

    Policies:
      always      - inject every retrieved episode (S3.1 behaviour)
      binary_only - inject only episodes sharing binary_sha256 (highest
                    confidence transfer; S3.1 showed cross-program hints did
                    not change outcomes but increased tokens)
      similarity  - inject episodes whose instruction/operand-pattern
                    similarity >= min_similarity
    """
    if retrieval is None:
        return {
            "policy": policy,
            "inject": False,
            "reason": "no_memory",
            "episode_ids": [],
            "min_similarity": min_similarity,
        }
    retrieved = retrieval.get("retrieved") or []
    if not retrieved:
        return {
            "policy": policy,
            "inject": False,
            "reason": "no_retrieval",
            "episode_ids": [],
            "min_similarity": min_similarity,
        }
    if policy == "always":
        chosen = [item["episode_id"] for item in retrieved]
        reason = "policy_always"
    elif policy == "binary_only":
        chosen = [
            item["episode_id"]
            for item in retrieved
            if "same_binary_sha256" in (item.get("reasons") or [])
        ]
        reason = "same_binary_sha256" if chosen else "gated_out:no_same_binary"
    elif policy == "similarity":
        chosen = [
            item["episode_id"]
            for item in retrieved
            if (item.get("pattern_similarity") or 0.0) >= min_similarity
        ]
        reason = (
            f"pattern_similarity>={min_similarity}"
            if chosen
            else "gated_out:similarity_below_threshold"
        )
    else:
        raise ValueError(f"unknown hint policy: {policy!r}")
    return {
        "policy": policy,
        "inject": bool(chosen),
        "reason": reason,
        "episode_ids": chosen,
        "min_similarity": min_similarity,
    }


def _failure_detail(repair: dict[str, Any], local: dict[str, Any]) -> dict[str, Any]:
    """Derive an evidence-grounded failure attribution (no speculation)."""
    failure_class = repair.get("failure_class")
    detail: dict[str, Any] = {"failure_class": failure_class}
    evaluation = local.get("evaluation") or {}
    if failure_class == "localisation_miss":
        detail["predicted"] = [h.get("address") for h in local.get("hypotheses") or []]
        detail["truth_address"] = evaluation.get("truth_address")
        detail["truth_rank"] = evaluation.get("truth_rank")
        detail["attempted_site"] = (repair.get("site") or {}).get("address")
        detail["lesson"] = (
            "the top-1 hypothesis was not the true site; the repair was attempted at the "
            "top-1 hypothesis; patch/replay semantics at the wrong site can fault before "
            "the guard predicate runs"
        )
    elif failure_class == "repair_rejected":
        problems = []
        for attempt in repair.get("attempts") or []:
            for problem in attempt.get("problems") or []:
                problems.append(str(problem)[:200])
                break
            if problems:
                break
        detail["site"] = (repair.get("site") or {}).get("address")
        detail["attempted_site"] = detail["site"]
        detail["localisation_top1_hit"] = repair.get("localisation_top1_hit")
        detail["oracle_problem_snippet"] = problems[0] if problems else None
        detail["lesson"] = (
            "the localised site was the top-1 hypothesis but the authored guard did not "
            "satisfy the frozen oracle; inspect the guard predicate/operand slots and the "
            "current contract's reject channel instead of copying the previous guard"
        )
    elif failure_class == "verified":
        detail["lesson"] = "accepted repair: site + strategy passed compliance and oracle"
    else:
        detail["lesson"] = "no accepted repair was recorded for this case"
    return detail


def _accepted_strategy(case_evidence: Path, repair: dict[str, Any]) -> dict[str, Any] | None:
    artifact_path = case_evidence / "strategy-artifact.json"
    if not artifact_path.is_file():
        return None
    try:
        artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
    except ValueError:
        return None
    manifest = None
    manifest_path = case_evidence / "strategy-manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError:
            manifest = None
    return {
        "strategy_id": artifact.get("strategy_id"),
        "atoms": [a.get("action") for a in artifact.get("reject_plan") or []],
        "reject_plan": artifact.get("reject_plan"),
        "predicate_ir": (artifact.get("guard") or {}).get("predicate_ir"),
        "site": repair.get("site"),
        "artifact": artifact,
        "stub_code_len": (manifest or {}).get("stub_code_len"),
        "candidate_sha256": repair.get("candidate_sha256"),
        "verdict_sha256": repair.get("verdict_sha256"),
        "compliance": repair.get("compliance"),
    }


def build_memory_from_evidence(
    *, evidence_dir: str | Path, train_cases: list[str], cases_dir: str | Path
) -> dict[str, Any]:
    """Build episodes from TRAIN cases only; held-out cases never enter memory."""
    evidence_dir = Path(evidence_dir)
    cases_dir = Path(cases_dir)
    episodes: list[dict[str, Any]] = []
    for case_id in train_cases:
        case_evidence = evidence_dir / "cases" / case_id
        case_dir = cases_dir / case_id
        if not case_evidence.is_dir() or not case_dir.is_dir():
            continue
        contract = json.loads((case_dir / "contract.json").read_text(encoding="utf-8"))
        fixture = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
        local = {}
        if (case_evidence / "localisation.json").is_file():
            local = json.loads((case_evidence / "localisation.json").read_text(encoding="utf-8"))
        repair = {}
        if (case_evidence / "repair-result.json").is_file():
            repair = json.loads((case_evidence / "repair-result.json").read_text(encoding="utf-8"))
        accepted = bool(repair.get("accepted"))
        artifact_summary = _accepted_strategy(case_evidence, repair) if accepted else None
        try:
            import blind_localise

            fingerprint = case_fingerprint(blind_localise.case_bundle(case_dir))
        except Exception:  # noqa: BLE001 - fingerprint is optional metadata
            fingerprint = None
        evaluation = local.get("evaluation") or {}
        truth = fixture.get("defect_site") or {}
        episode = {
            "episode_id": f"{case_id}--{local.get('status', 'not_attempted')}--"
            f"{repair.get('failure_class', 'not_attempted')}",
            "case_id": case_id,
            "binary_sha256": (fixture.get("binary") or {}).get("sha256"),
            "contract_sha256": _sha256_file(case_dir / "contract.json"),
            "contract_invalid_response": (contract.get("stated_criteria") or {}).get(
                "invalid_response"
            ),
            "defect_class": contract.get("defect_class"),
            "cwe": contract.get("cwe"),
            "target_function": contract.get("target_function"),
            "fingerprint": fingerprint,
            "outcome": {
                "localisation_status": local.get("status"),
                "localisation_top1_hit": evaluation.get("top1_hit"),
                "localisation_top3_hit": evaluation.get("top3_hit"),
                "localisation_truth_rank": evaluation.get("truth_rank"),
                "predicted": [h.get("address") for h in local.get("hypotheses") or []],
                "truth_address": evaluation.get("truth_address"),
                "repair_attempted": bool(repair),
                "repair_accepted": accepted,
                "failure_class": repair.get("failure_class"),
                "verdict": "verified" if accepted else ("rejected" if repair else None),
            },
            "site": repair.get("site"),
            "truth_defect_site": {
                "address": truth.get("address"),
                "bytes": truth.get("bytes"),
                "instruction": truth.get("instruction"),
                "kind": truth.get("kind"),
            },
            "accepted_strategy": artifact_summary,
            "failure": None
            if accepted
            else (
                _failure_detail(repair, local)
                if repair
                else {
                    "failure_class": "not_attempted",
                    "lesson": "no repair attempt was recorded for this training case",
                }
            ),
            "guest_verifications": sum(
                1 for a in (repair.get("attempts") or []) if attempt_guest_executed(a)
            ),
            "ai_calls": {
                "localisation": len(local.get("attempts") or []),
                "repair": len(repair.get("attempts") or []),
            },
            "tokens": {
                "localisation": int(local.get("tokens") or 0),
                "repair": int(repair.get("tokens") or 0),
            },
        }
        episode["tokens"]["total"] = episode["tokens"]["localisation"] + episode["tokens"]["repair"]
        episode["ai_calls"]["total"] = (
            episode["ai_calls"]["localisation"] + episode["ai_calls"]["repair"]
        )
        episode["failure"] = _failure_detail(repair, local) if repair else episode["failure"]
        episodes.append(episode)
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "s3-experience-memory-v1",
        "source_evidence": str(evidence_dir),
        "train_cases": list(train_cases),
        "episode_count": len(episodes),
        "episodes": episodes,
    }


def retrieve_for_case(
    memory: dict[str, Any],
    *,
    case_id: str,
    defect_class: str | None,
    cwe: str | None,
    binary_sha256: str | None,
    target_function: str | None,
    k: int = 2,
    fingerprint: dict[str, Any] | None = None,
    gate_policy: str | None = None,
    min_similarity: float = 0.85,
) -> dict[str, Any]:
    """Feature retrieval from OTHER cases: same defect_class or same binary,
    with instruction/operand-pattern similarity added to the score.

    Gate-before-top-k: when gate_policy is given, the policy filter is applied
    to ALL eligible candidates BEFORE sorting/truncating to k, so a lower-ranked
    but policy-qualified episode is not hidden by an unqualified top-1.
    """
    scored: list[dict[str, Any]] = []
    excluded_same_case: list[str] = []
    for episode in memory.get("episodes") or []:
        if episode.get("case_id") == case_id:
            excluded_same_case.append(episode["episode_id"])
            continue
        reasons: list[str] = []
        base_score = 0
        if binary_sha256 and episode.get("binary_sha256") == binary_sha256:
            base_score += 3
            reasons.append("same_binary_sha256")
        if defect_class and episode.get("defect_class") == defect_class:
            base_score += 2
            reasons.append("same_defect_class")
        if cwe and episode.get("cwe") == cwe:
            base_score += 1
            reasons.append("same_cwe")
        if target_function and episode.get("target_function") == target_function:
            base_score += 1
            reasons.append("same_target_function")
        if not ({"same_defect_class", "same_binary_sha256"} & set(reasons)):
            continue
        similarity = pattern_similarity(fingerprint, episode.get("fingerprint"))
        score = base_score + (round(3.0 * similarity, 4) if similarity is not None else 0.0)
        if similarity is not None:
            reasons.append(f"operand_similarity={similarity:.3f}")
        scored.append(
            {
                "episode": episode,
                "score": score,
                "base_score": base_score,
                "pattern_similarity": similarity,
                "reasons": reasons,
            }
        )
    scored.sort(key=lambda item: (-item["score"], item["episode"]["episode_id"]))
    eligible_total = len(scored)
    pre_gate_topk = [item["episode"]["episode_id"] for item in scored[: max(0, k)]]
    gate_info: dict[str, Any] | None = None
    if gate_policy is not None:
        kept = _gate_items(scored, gate_policy, min_similarity)
        gate_info = {
            "policy": gate_policy,
            "inject": bool(kept),
            "reason": _gate_reason(gate_policy, kept, bool(scored), min_similarity),
            "min_similarity": min_similarity,
            "eligible_candidates": eligible_total,
            "kept_candidates": len(kept),
            "pre_gate_topk": pre_gate_topk,
            "kept_episode_ids": [item["episode"]["episode_id"] for item in kept],
        }
        scored = kept
    selected = scored[: max(0, k)]
    return {
        "query": {
            "case_id": case_id,
            "defect_class": defect_class,
            "cwe": cwe,
            "binary_sha256": binary_sha256,
            "target_function": target_function,
            "fingerprint_tokens": len((fingerprint or {}).get("tokens") or []),
        },
        "retrieved": [
            {
                "episode_id": item["episode"]["episode_id"],
                "case_id": item["episode"]["case_id"],
                "score": item["score"],
                "base_score": item["base_score"],
                "pattern_similarity": item["pattern_similarity"],
                "reasons": item["reasons"],
            }
            for item in selected
        ],
        "episodes": [item["episode"] for item in selected],
        "excluded_same_case": excluded_same_case,
        "k": k,
        "eligible_total": eligible_total,
        "pre_gate_topk": pre_gate_topk,
        "gate": gate_info,
    }


def case_memory_lookup(
    memory: dict[str, Any], *, case_id: str, contract_sha256: str
) -> dict[str, Any] | None:
    """Case memory: accepted episode of the same case under the SAME contract."""
    for episode in memory.get("episodes") or []:
        if episode.get("case_id") != case_id:
            continue
        if episode.get("contract_sha256") != contract_sha256:
            continue
        strategy = episode.get("accepted_strategy")
        if episode.get("outcome", {}).get("repair_accepted") and strategy:
            return episode
    return None


def _memory_episode_hint(
    episode: dict[str, Any], reasons: list[str], current_contract_sha256: str | None = None
) -> dict[str, Any]:
    outcome = episode.get("outcome") or {}
    hint: dict[str, Any] = {
        "episode_id": episode.get("episode_id"),
        "case_id": episode.get("case_id"),
        "relation": reasons,
        "outcome": {
            "repair_accepted": outcome.get("repair_accepted"),
            "failure_class": outcome.get("failure_class"),
            "localisation_top1_hit": outcome.get("localisation_top1_hit"),
            "localisation_truth_rank": outcome.get("localisation_truth_rank"),
            "predicted": outcome.get("predicted"),
            "truth_address": outcome.get("truth_address"),
        },
    }
    if (
        current_contract_sha256 is not None
        and episode.get("contract_sha256") != current_contract_sha256
    ):
        hint["contract_note"] = (
            "episode was recorded under a DIFFERENT frozen "
            "contract; adapt reject channel/expected outputs to "
            "the CURRENT contract and cases"
        )
    return hint


def localiser_memory_hints(
    retrieval: dict[str, Any],
    *,
    current_contract_sha256: str | None = None,
    budget_chars: int | None = None,
) -> str | None:
    """Bounded hint block for the blind localiser prompt (other cases only)."""
    items = []
    for item in retrieval.get("retrieved") or []:
        episode = next(
            (
                e
                for e in retrieval.get("episodes") or []
                if e.get("episode_id") == item["episode_id"]
            ),
            None,
        )
        if episode is None:
            continue
        hint = _memory_episode_hint(episode, item.get("reasons") or [], current_contract_sha256)
        strategy = episode.get("accepted_strategy")
        if strategy:
            hint["accepted_site"] = {
                "address": (strategy.get("site") or {}).get("address"),
                "instruction": (strategy.get("site") or {}).get("instruction"),
                "bytes": (strategy.get("site") or {}).get("bytes"),
                "operand_map": (strategy.get("site") or {}).get("operand_map"),
                "mem_access": (strategy.get("site") or {}).get("mem_access"),
            }
            hint["accepted_atoms"] = strategy.get("atoms")
            hint["accepted_predicate_ir"] = strategy.get("predicate_ir")
        if episode.get("failure"):
            hint["failure"] = episode["failure"]
        items.append(hint)
    if not items:
        return None
    payload = {
        "usage_rule": "These episodes come from OTHER frozen cases (training cases). "
        "They are hints only: the current binary, contract and cases are "
        "authoritative. A site/predicate that worked or failed elsewhere "
        "may be wrong here; do not copy contract-specific expected outputs "
        "or reject channels blindly. You must still rank hypotheses from "
        "the CURRENT candidate list.",
        "retrieved_episodes": items,
    }
    fitted = _fit_budget(payload, budget_chars if budget_chars is not None else MAX_HINT_CHARS)
    if fitted is None:
        return None
    return json.dumps(fitted, ensure_ascii=False, indent=1)


def repair_memory_hints(
    retrieval: dict[str, Any],
    *,
    current_contract_sha256: str | None = None,
    budget_chars: int | None = None,
) -> str | None:
    """Bounded hint block for the blind repair prompt (other cases only)."""
    items = []
    for item in retrieval.get("retrieved") or []:
        episode = next(
            (
                e
                for e in retrieval.get("episodes") or []
                if e.get("episode_id") == item["episode_id"]
            ),
            None,
        )
        if episode is None:
            continue
        hint = _memory_episode_hint(episode, item.get("reasons") or [], current_contract_sha256)
        strategy = episode.get("accepted_strategy")
        if strategy:
            hint["accepted_strategy"] = {
                "strategy_id": strategy.get("strategy_id"),
                "atoms": strategy.get("atoms"),
                "reject_plan": strategy.get("reject_plan"),
                "predicate_ir": strategy.get("predicate_ir"),
                "site": strategy.get("site"),
                "stub_code_len": strategy.get("stub_code_len"),
                "compliance": strategy.get("compliance"),
            }
        if episode.get("failure"):
            hint["failure"] = episode["failure"]
        items.append(hint)
    if not items:
        return None
    payload = {
        "usage_rule": "These episodes come from OTHER frozen cases (training cases). "
        "They are hints only: the current contract/cases are authoritative. "
        "Keep only the transferable lesson (site choice, operand slot, "
        "atom composition, failure attribution); re-derive the predicate, "
        "reject channel and expected outputs for the CURRENT contract, and "
        "respect the current stub budget. Never copy a verdict or expected "
        "output from memory.",
        "retrieved_episodes": items,
    }
    fitted = _fit_budget(payload, budget_chars if budget_chars is not None else MAX_HINT_CHARS)
    if fitted is None:
        return None
    return json.dumps(fitted, ensure_ascii=False, indent=1)


def _arm_metrics(arm_dir: str | Path) -> dict[str, Any]:
    arm_dir = Path(arm_dir)
    summary = json.loads((arm_dir / "summary.json").read_text(encoding="utf-8"))
    loc_cases = summary["localisation"]["cases"]
    repair_cases = summary["repair"]["cases"]
    guest_by_case: dict[str, int] = {}
    attempts_by_case: dict[str, int] = {}
    loc_ids = {row["case_id"] for row in loc_cases}
    for row in repair_cases:
        case_id = row["case_id"]
        if case_id not in loc_ids:
            raise ValueError(
                f"arm {arm_dir}: repair case {case_id!r} is not in the localisation case list"
            )
        case_dir = arm_dir / "cases" / case_id
        repair_path = case_dir / "repair-result.json"
        if not repair_path.is_file():
            # Fail closed: a summary that declares a repair must have its
            # per-case evidence file; never silently count it as 0 attempts.
            raise ValueError(
                f"arm {arm_dir}: summary declares repair case {case_id!r} "
                "but cases/<case>/repair-result.json is missing"
            )
        repair = json.loads(repair_path.read_text(encoding="utf-8"))
        if not isinstance(repair, dict):
            raise ValueError(
                f"arm {arm_dir}: case {case_id!r} repair-result.json must be an object"
            )
        if repair.get("case_id") not in (None, case_id):
            raise ValueError(
                f"arm {arm_dir}: case {case_id!r} repair-result.json "
                f"case_id mismatch ({repair.get('case_id')!r})"
            )
        attempts = repair.get("attempts")
        if not isinstance(attempts, list):
            raise ValueError(
                f"arm {arm_dir}: case {case_id!r} repair-result.json has no attempts list"
            )
        attempts_by_case[case_id] = len(attempts)
        # Only attempts that actually reached U.guest_verify count as guest
        # verifications; engine/schema/compliance rejections do not.
        computed_guest = sum(1 for attempt in attempts if attempt_guest_executed(attempt))
        declared_guest = repair.get("guest_verifications")
        if declared_guest is not None and int(declared_guest) != computed_guest:
            raise ValueError(
                f"arm {arm_dir}: case {case_id!r} guest_verifications "
                f"mismatch (declared {declared_guest}, computed "
                f"{computed_guest})"
            )
        guest_by_case[case_id] = computed_guest
    return {
        "cases": [row["case_id"] for row in loc_cases],
        "localisation_top1_hits": sum(1 for r in loc_cases if r["top1_hit"]),
        "localisation_top3_hits": sum(1 for r in loc_cases if r["top3_hit"]),
        "localisation_total": len(loc_cases),
        "repair_attempted": len(repair_cases),
        "repair_accepted": sum(1 for r in repair_cases if r["accepted"]),
        "repair_attempts": sum(attempts_by_case.values()),
        "guest_verifications": sum(guest_by_case.values()),
        "tokens_localisation": sum(int(r.get("tokens") or 0) for r in loc_cases),
        "tokens_repair": sum(int(r.get("tokens") or 0) for r in repair_cases),
        "tokens_total": sum(int(r.get("tokens") or 0) for r in loc_cases)
        + sum(int(r.get("tokens") or 0) for r in repair_cases),
        "per_case": {
            row["case_id"]: {
                "predicted": row.get("predicted"),
                "top1_hit": row.get("top1_hit"),
                "top3_hit": row.get("top3_hit"),
                "truth_rank": row.get("truth_rank"),
                "repair_attempts": attempts_by_case.get(row["case_id"], 0),
                "guest_verifications": guest_by_case.get(row["case_id"], 0),
                "repair_accepted": next(
                    (r["accepted"] for r in repair_cases if r["case_id"] == row["case_id"]), None
                ),
                "failure_class": next(
                    (r["failure_class"] for r in repair_cases if r["case_id"] == row["case_id"]),
                    None,
                ),
            }
            for row in loc_cases
        },
    }


def compare_arms(baseline_dir: str | Path, memory_dir: str | Path) -> dict[str, Any]:
    """Deterministic baseline-vs-memory comparison (delta-P, transfer, cost)."""
    base = _arm_metrics(baseline_dir)
    mem = _arm_metrics(memory_dir)
    per_case: dict[str, Any] = {}
    top1_gained: list[str] = []
    top1_lost: list[str] = []
    repair_gained: list[str] = []
    repair_lost: list[str] = []
    changed_top1: list[str] = []
    negative_transfer: list[str] = []
    for case_id in base["cases"]:
        b = base["per_case"].get(case_id, {})
        m = mem["per_case"].get(case_id, {})
        b_top1 = (b.get("predicted") or [None])[0]
        m_top1 = (m.get("predicted") or [None])[0]
        if b_top1 != m_top1:
            changed_top1.append(case_id)
        if not b.get("top1_hit") and m.get("top1_hit"):
            top1_gained.append(case_id)
        if b.get("top1_hit") and not m.get("top1_hit"):
            top1_lost.append(case_id)
        if not b.get("repair_accepted") and m.get("repair_accepted"):
            repair_gained.append(case_id)
        if b.get("repair_accepted") and not m.get("repair_accepted"):
            repair_lost.append(case_id)
        if (b.get("repair_accepted") and not m.get("repair_accepted")) or (
            b.get("top1_hit") and not m.get("top1_hit")
        ):
            negative_transfer.append(case_id)
        per_case[case_id] = {
            "baseline": b,
            "memory": m,
            "repair_attempts_delta": (m.get("repair_attempts") or 0)
            - (b.get("repair_attempts") or 0),
            "guest_verifications_delta": (m.get("guest_verifications") or 0)
            - (b.get("guest_verifications") or 0),
            "top1_address_changed": b_top1 != m_top1,
            "top1_gained": (not b.get("top1_hit")) and bool(m.get("top1_hit")),
            "top1_lost": bool(b.get("top1_hit")) and not m.get("top1_hit"),
            "repair_gained": (not b.get("repair_accepted")) and bool(m.get("repair_accepted")),
            "repair_lost": bool(b.get("repair_accepted")) and not m.get("repair_accepted"),
        }
    return {
        "baseline": base,
        "memory": mem,
        "delta": {
            "localisation_top1_hits": mem["localisation_top1_hits"]
            - base["localisation_top1_hits"],
            "localisation_top3_hits": mem["localisation_top3_hits"]
            - base["localisation_top3_hits"],
            "repair_accepted": mem["repair_accepted"] - base["repair_accepted"],
            "repair_attempts": mem["repair_attempts"] - base["repair_attempts"],
            "repair_accepted_rate": (
                (mem["repair_accepted"] / mem["repair_attempted"] if mem["repair_attempted"] else 0)
                - (
                    base["repair_accepted"] / base["repair_attempted"]
                    if base["repair_attempted"]
                    else 0
                )
            ),
            "tokens_total": mem["tokens_total"] - base["tokens_total"],
            "guest_verifications": mem["guest_verifications"] - base["guest_verifications"],
        },
        "transfer": {
            "changed_top1_cases": changed_top1,
            "top1_gained_cases": top1_gained,
            "top1_lost_cases": top1_lost,
            "repair_gained_cases": repair_gained,
            "repair_lost_cases": repair_lost,
            "negative_transfer_cases": negative_transfer,
        },
        "per_case": per_case,
    }
