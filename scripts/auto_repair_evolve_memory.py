#!/usr/bin/env python3
"""SE-05D: optional canonical memory-hint consumer in the evolve repair prompt CLI.

Stacked on PR #496 (feat/infra-auto-repair-evolve @ 8da0c569), which is stacked on
#491 / #490 (chain #490 -> #491 -> #496 -> this PR). Prompt/triage only: no
provider/verifier/guest/repair execution, no network/subprocess, no candidate
write, and no import of #495 or any other unmerged evolve module.

Memory hints are consumed only as plain JSON produced from #495 SE-04C
RepairMemoryHintsV1 retrieval output. This script never imports
pipeline.evolve.experience_memory or pipeline.evolve.ledger_memory_bridge.

Behavior:
- Default off / --evolve-arm baseline: delegates to #496 and is byte-identical
  to the normal auto-repair triage prompt; memory hints are never read.
- Evolve arm without --memory-hints: delegates to #496 evolve path unchanged.
- Evolve arm with --memory-hints PATH: requires explicit --evolve-experimental,
  existing snapshot/ledger/repair-job/contract args, and a plain JSON
  RepairMemoryHintsV1 document (with required expires_at + lifecycle metadata
  attached at top level or in a wrapper object with key retrieval/memory_hints).
  Validates exact target defect/contract/binary scope, expiry and active
  lifecycle, gate/provenance bindings (ledger/snapshot/library hashes,
  participation proofs, no verified/success claims), hint shape/canonical IDs,
  canonical prompt block bounds (<= 5000 chars, <= 5 hints) and rejects
  hidden/truth keys. Fails closed on missing/unscoped/mismatch/expired/revoked/
  tampered/duplicate/overlong input. Appends the bounded canonical memory hint
  block to the evolve prompt only (never baseline), preserving gate-approved
  skill injection provenance and recording memory provenance:
  memory_hints_sha256 (raw file SHA-256), memory_hint_ids, memory_hints_applied,
  used/unused hint IDs (all unused at prompt time, never success), and
  placeholder claims (verified/success false).
- Optional --expected-memory-hints-sha256/--expected-hints-sha256 compares the
  raw file SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.evolve.gate import EvolveError
from pipeline.evolve.gated_repair import (
    AB_BASELINE_ARM,
    AB_EVOLVE_ARM,
    validate_gate_snapshot,
)
from scripts import auto_repair_evolve as base496
from scripts.evolve_repair_bridge import assemble_bridge_ab_prompt

MEMORY_HINTS_KIND = "RepairMemoryHintsV1"
MEMORY_AUTHORITY = "pipeline.evolve.experience_memory"
CANONICAL_RETRIEVAL_KIND = "ExperienceMemoryRetrievalV1"
HINT_BLOCK_KIND = "RepairMemoryHintBlockV1"
LIFECYCLE_KIND = "ExperienceMemoryLifecycleV1"
MAX_MEMORY_HINTS = 5
MAX_MEMORY_HINT_BLOCK_CHARS = 5000
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*\Z")
_HIDDEN_KEY_TOKENS = (
    "truth",
    "hidden",
    "expected",
    "golden",
    "answer",
    "sealed",
    "holdout",
    "training_data",
    "label",
)
MEMORY_HINT_MARKER = (
    chr(10)
    + chr(10)
    + "## Repair memory hints (training-memory suggestions only; not verdicts or expected outputs)"
    + chr(10)
)

AutoRepairEvolveError = base496.AutoRepairEvolveError


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise AutoRepairEvolveError(f"{name} must be 64 lowercase hex")
    return value


def _parse_utc(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise AutoRepairEvolveError(f"{name} must be an ISO-8601 UTC timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise AutoRepairEvolveError(f"{name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise AutoRepairEvolveError(f"{name} must include a timezone")
    return parsed.astimezone(UTC)


def _resolve_now(now: datetime | str | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            raise AutoRepairEvolveError("now must be timezone-aware")
        return now.astimezone(UTC)
    return _parse_utc(now, "now")


def _scan_hidden_keys(value: Any, path: str = "memory_hints") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise AutoRepairEvolveError(f"{path} has a non-string key")
            lowered = key.lower()
            for token in _HIDDEN_KEY_TOKENS:
                if token in lowered:
                    raise AutoRepairEvolveError(
                        f"memory hints contain forbidden hidden/truth key {path}.{key}"
                    )
            _scan_hidden_keys(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_hidden_keys(child, f"{path}[{index}]")


def _extract_retrieval_and_metadata(
    document: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    if not isinstance(document, dict):
        raise AutoRepairEvolveError("memory hints document must be a JSON object")
    wrapper: dict[str, Any] | None = None
    retrieval: Any = document
    wrapper_keys = [key for key in ("retrieval", "memory_hints") if key in document]
    if wrapper_keys:
        if "kind" in document:
            raise AutoRepairEvolveError("memory hints wrapper must not mix top-level kind")
        if len(wrapper_keys) > 1:
            raise AutoRepairEvolveError("memory hints wrapper has ambiguous retrieval key")
        wrapper = document
        retrieval = document[wrapper_keys[0]]
    if not isinstance(retrieval, dict):
        raise AutoRepairEvolveError("memory hints retrieval must be a JSON object")
    metadata: dict[str, Any] = {}
    for field in (
        "expires_at",
        "lifecycle",
        "skill_lifecycle",
        "skill_expires_at",
        "revoked",
        "revoked_at",
        "revocation_reason",
    ):
        values: list[Any] = []
        if wrapper is not None and field in wrapper:
            values.append(wrapper[field])
        if field in retrieval:
            values.append(retrieval[field])
        if len(values) == 2 and values[0] != values[1]:
            raise AutoRepairEvolveError(f"memory hints have conflicting {field} metadata")
        if values:
            metadata[field] = values[0]
    return retrieval, metadata


def _validate_lifecycle(
    lifecycle: Any,
    *,
    label: str,
    snapshot_sha: str,
    library_sha: str | None,
) -> None:
    if not isinstance(lifecycle, dict):
        raise AutoRepairEvolveError(f"memory hints missing/invalid {label}")
    if lifecycle.get("revoked") is True:
        raise AutoRepairEvolveError(f"memory hints {label} is revoked")
    status = lifecycle.get("status")
    if status != "active":
        if status in ("revoked", "quarantined"):
            raise AutoRepairEvolveError(f"memory hints {label} is revoked/inactive: {status!r}")
        raise AutoRepairEvolveError(f"memory hints {label} is not active: {status!r}")
    if lifecycle.get("kind") != LIFECYCLE_KIND:
        raise AutoRepairEvolveError(f"memory hints {label} kind mismatch")
    doc_sha = lifecycle.get("document_sha256")
    if not isinstance(doc_sha, str) or doc_sha not in {
        snapshot_sha,
        library_sha,
    }:
        raise AutoRepairEvolveError(f"memory hints {label} document hash mismatch")
    doc_kind = lifecycle.get("document_kind")
    if doc_kind is not None:
        if not isinstance(doc_kind, str) or not doc_kind:
            raise AutoRepairEvolveError(f"memory hints {label} invalid document_kind")
        if doc_sha == snapshot_sha and "Snapshot" not in doc_kind:
            raise AutoRepairEvolveError(f"memory hints {label} document_kind mismatch")
        if library_sha is not None and doc_sha == library_sha and "Library" not in doc_kind:
            raise AutoRepairEvolveError(f"memory hints {label} document_kind mismatch")
    for field in ("reason_codes", "reasons"):
        value = lifecycle.get(field)
        if value is not None:
            if not isinstance(value, list) or value:
                raise AutoRepairEvolveError(f"memory hints {label} has non-empty {field}")
    evaluated = lifecycle.get("evaluated_at")
    if evaluated is not None:
        _parse_utc(evaluated, f"{label}.evaluated_at")


def _validate_scope(
    retrieval: dict[str, Any],
    *,
    target: dict[str, str],
) -> None:
    query = retrieval.get("query")
    scope = retrieval.get("scope")
    if not isinstance(query, dict):
        raise AutoRepairEvolveError("memory hints missing/invalid query scope")
    if not isinstance(scope, dict):
        raise AutoRepairEvolveError("memory hints missing/invalid scope object")
    for field in ("binary_sha256", "contract_sha256", "defect_class"):
        if query.get(field) != target[field]:
            raise AutoRepairEvolveError(
                f"memory hints query scope mismatch: {field} (unscoped/mismatch)"
            )
        if scope.get(field) != target[field]:
            raise AutoRepairEvolveError(
                f"memory hints scope mismatch: {field} (unscoped/mismatch)"
            )
    if not isinstance(query.get("case_id"), str) or not query["case_id"].strip():
        raise AutoRepairEvolveError("memory hints query missing case_id")
    if scope.get("exact_binary") is not True:
        raise AutoRepairEvolveError("memory hints scope must declare exact_binary=true")
    if scope.get("same_contract") is not True:
        raise AutoRepairEvolveError("memory hints scope must declare same_contract=true")
    if scope.get("same_defect_class") is not True:
        raise AutoRepairEvolveError("memory hints scope must declare same_defect_class=true")
    if scope.get("cross_binary_similarity_allowed") is not False:
        raise AutoRepairEvolveError(
            "memory hints scope must forbid cross_binary_similarity_allowed"
        )


def _validate_hints_list(
    retrieval: dict[str, Any],
    *,
    target: dict[str, str],
    library_sha: str | None,
) -> tuple[list[dict[str, Any]], list[str], list[str], list[str]]:
    hints = retrieval.get("hints")
    if not isinstance(hints, list) or not hints:
        raise AutoRepairEvolveError("memory hints missing/empty hints list")
    if len(hints) > MAX_MEMORY_HINTS:
        raise AutoRepairEvolveError(
            f"memory hints overlong: {len(hints)} hints exceeds max {MAX_MEMORY_HINTS}"
        )
    ids: list[str] = []
    episode_ids: list[str] = []
    skill_ids: list[str] = []
    for index, hint in enumerate(hints):
        if not isinstance(hint, dict):
            raise AutoRepairEvolveError(f"memory hint[{index}] is not an object")
        hint_id = hint.get("hint_id")
        if not isinstance(hint_id, str) or not _SLUG.fullmatch(hint_id):
            raise AutoRepairEvolveError(f"memory hint[{index}] has invalid canonical hint_id")
        if hint_id in ids:
            raise AutoRepairEvolveError(f"duplicate canonical memory hint id: {hint_id}")
        ids.append(hint_id)
        for field in ("binary_sha256", "contract_sha256", "defect_class"):
            if hint.get(field) != target[field]:
                raise AutoRepairEvolveError(
                    f"memory hint {hint_id!r} scope mismatch: {field} (unscoped/mismatch)"
                )
        hint_type = hint.get("hint_type")
        for field in ("evidence_refs", "reasons"):
            value = hint.get(field)
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                raise AutoRepairEvolveError(f"memory hint {hint_id!r} invalid {field}")
        if hint_type == "episode":
            if hint.get("episode_id") != hint_id:
                raise AutoRepairEvolveError(f"memory episode hint {hint_id!r} episode_id mismatch")
            if not isinstance(hint.get("case_id"), str) or not hint["case_id"].strip():
                raise AutoRepairEvolveError(f"memory episode hint {hint_id!r} missing case_id")
            if not isinstance(hint.get("lesson"), str) or not hint["lesson"].strip():
                raise AutoRepairEvolveError(f"memory episode hint {hint_id!r} missing lesson")
            if hint.get("attention_point") is not None and not isinstance(
                hint.get("attention_point"), str
            ):
                raise AutoRepairEvolveError(
                    f"memory episode hint {hint_id!r} invalid attention_point"
                )
            if not isinstance(hint.get("outcome"), dict):
                raise AutoRepairEvolveError(f"memory episode hint {hint_id!r} invalid outcome")
            if not isinstance(hint.get("skill_ids"), list):
                raise AutoRepairEvolveError(f"memory episode hint {hint_id!r} invalid skill_ids")
            episode_ids.append(hint_id)
        elif hint_type == "skill":
            if hint.get("skill_id") != hint_id:
                raise AutoRepairEvolveError(f"memory skill hint {hint_id!r} skill_id mismatch")
            if library_sha is None:
                raise AutoRepairEvolveError(
                    "memory skill hint requires skill_library_sha256"
                )
            if (
                not isinstance(hint.get("precondition"), str)
                or not hint["precondition"].strip()
            ):
                raise AutoRepairEvolveError(f"memory skill hint {hint_id!r} missing precondition")
            if (
                not isinstance(hint.get("behavior_change"), str)
                or not hint["behavior_change"].strip()
            ):
                raise AutoRepairEvolveError(
                    f"memory skill hint {hint_id!r} missing behavior_change"
                )
            if not isinstance(hint.get("source_episode_ids"), list):
                raise AutoRepairEvolveError(
                    f"memory skill hint {hint_id!r} invalid source_episode_ids"
                )
            _require_hex64(
                hint.get("gate_decision_sha256"),
                f"memory skill hint {hint_id!r} gate_decision_sha256",
            )
            skill_ids.append(hint_id)
        else:
            raise AutoRepairEvolveError(
                f"memory hint {hint_id!r} has unsupported hint_type {hint_type!r}"
            )
    return hints, ids, episode_ids, skill_ids


def _validate_repair_hints(
    retrieval: dict[str, Any],
    hints: list[dict[str, Any]],
    *,
    target: dict[str, str],
) -> None:
    repair_hints = retrieval.get("repair_hints")
    if not isinstance(repair_hints, list) or len(repair_hints) != len(hints):
        raise AutoRepairEvolveError("memory hints missing/mismatched repair_hints list")
    for index, (hint, mapped) in enumerate(zip(hints, repair_hints, strict=False)):
        if not isinstance(mapped, dict):
            raise AutoRepairEvolveError(f"memory repair_hint[{index}] is not an object")
        if mapped.get("canonical_hint_id") != hint["hint_id"]:
            raise AutoRepairEvolveError(
                f"memory repair_hint[{index}] canonical_hint_id mismatch"
            )
        for field in ("binary_sha256", "contract_sha256", "defect_class"):
            if mapped.get(field) != target[field]:
                raise AutoRepairEvolveError(
                    f"memory repair_hint[{index}] scope mismatch: {field}"
                )
        if hint["hint_type"] == "episode":
            if mapped.get("hint_type") != "repair_episode":
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] type mismatch")
            if mapped.get("lesson") != hint.get("lesson"):
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] lesson mismatch")
            if mapped.get("attention_point") != hint.get("attention_point"):
                raise AutoRepairEvolveError(
                    f"memory repair_hint[{index}] attention_point mismatch"
                )
            if mapped.get("episode_id") != hint.get("episode_id"):
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] episode_id mismatch")
        else:
            if mapped.get("hint_type") != "repair_skill":
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] type mismatch")
            if mapped.get("precondition") != hint.get("precondition"):
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] precondition mismatch")
            if mapped.get("behavior_change") != hint.get("behavior_change"):
                raise AutoRepairEvolveError(
                    f"memory repair_hint[{index}] behavior_change mismatch"
                )
            if mapped.get("gate_decision_sha256") != hint.get("gate_decision_sha256"):
                raise AutoRepairEvolveError(
                    f"memory repair_hint[{index}] gate_decision_sha256 mismatch"
                )
            if mapped.get("skill_id") != hint.get("skill_id"):
                raise AutoRepairEvolveError(f"memory repair_hint[{index}] skill_id mismatch")


def _validate_block_and_budget(
    retrieval: dict[str, Any],
    *,
    hints: list[dict[str, Any]],
    ids: list[str],
    episode_ids: list[str],
    skill_ids: list[str],
) -> str:
    prompt_hint_ids = retrieval.get("prompt_hint_ids")
    if prompt_hint_ids != ids:
        raise AutoRepairEvolveError("memory hints prompt_hint_ids do not match canonical hint IDs")
    if retrieval.get("episode_ids") != episode_ids:
        raise AutoRepairEvolveError("memory hints episode_ids mismatch")
    if retrieval.get("skill_ids") != skill_ids:
        raise AutoRepairEvolveError("memory hints skill_ids mismatch")
    prompt_block = retrieval.get("prompt_block")
    if not isinstance(prompt_block, str) or not prompt_block:
        raise AutoRepairEvolveError("memory hints missing prompt_block")
    expected_block = _canonical_json(
        {"kind": HINT_BLOCK_KIND, "schema_version": 1, "hints": hints}
    )
    if prompt_block != expected_block:
        raise AutoRepairEvolveError(
            "memory hints prompt_block does not match canonical hint block (tampered)"
        )
    if len(prompt_block) > MAX_MEMORY_HINT_BLOCK_CHARS:
        raise AutoRepairEvolveError(
            f"memory hint block overlong: {len(prompt_block)} chars "
            f"exceeds {MAX_MEMORY_HINT_BLOCK_CHARS}"
        )
    budget = retrieval.get("budget")
    if not isinstance(budget, dict):
        raise AutoRepairEvolveError("memory hints missing/invalid budget")
    if budget.get("attention_points_used") != len(hints):
        raise AutoRepairEvolveError("memory hints budget attention_points_used mismatch")
    if budget.get("prompt_chars") != len(prompt_block):
        raise AutoRepairEvolveError("memory hints budget prompt_chars mismatch")
    max_chars = budget.get("max_hint_chars")
    if max_chars is not None:
        if isinstance(max_chars, bool) or not isinstance(max_chars, int) or max_chars < 1:
            raise AutoRepairEvolveError("memory hints budget max_hint_chars invalid")
        if len(prompt_block) > max_chars:
            raise AutoRepairEvolveError(
                "memory hints prompt_block overlong against budget max_hint_chars"
            )
    if "truncated" in budget and not isinstance(budget["truncated"], bool):
        raise AutoRepairEvolveError("memory hints budget truncated must be bool")
    for field in ("scope_filtered_out_ids", "char_budget_skipped_ids"):
        value = retrieval.get(field)
        if value is not None and (
            not isinstance(value, list) or not all(isinstance(x, str) for x in value)
        ):
            raise AutoRepairEvolveError(f"memory hints invalid {field}")
    return prompt_block


def _validate_canonical_view(
    view: Any,
    *,
    label: str,
    retrieval: dict[str, Any],
    hints: list[dict[str, Any]],
    ids: list[str],
    prompt_block: str,
    force_raw: bool = False,
) -> str:
    """Accept #495 filtered canonical view OR raw ExperienceMemoryHintBlockV1 view.

    #495 genuine output has:
    - top-level prompt_block kind RepairMemoryHintBlockV1 over filtered hints;
    - canonical_retrieval: filtered canonical-shaped view equal to top-level
      hints/prompt_block/ids/query (NF-3 mapping);
    - canonical_retrieval_raw: raw canonical retrieval whose prompt_block is
      ExperienceMemoryHintBlockV1 and whose hints may be a superset.
    Older/raw output has canonical_retrieval with raw ExperienceMemoryHintBlockV1
    and top-level filtered hints. Both mappings are validated without weakening
    tamper checks: top-level hints must be an exact subset of raw hints, canonical
    raw block must equal canonical JSON over raw hints, and ids/hashes must bind.
    """
    if not isinstance(view, dict):
        raise AutoRepairEvolveError(f"memory hints {label} must be an object")
    if view.get("kind") != CANONICAL_RETRIEVAL_KIND:
        raise AutoRepairEvolveError(f"memory hints {label} kind mismatch")
    if view.get("snapshot_sha256") != retrieval.get("snapshot_sha256"):
        raise AutoRepairEvolveError(f"memory hints {label} snapshot_sha256 mismatch")
    if view.get("skill_library_sha256") != retrieval.get("skill_library_sha256"):
        raise AutoRepairEvolveError(f"memory hints {label} skill_library_sha256 mismatch")
    top_query = retrieval.get("query")
    if top_query is not None:
        view_query = view.get("query")
        if not isinstance(view_query, dict) or any(
            view_query.get(key) != value for key, value in top_query.items()
        ):
            raise AutoRepairEvolveError(f"memory hints {label} query mismatch")
    view_hints = view.get("hints")
    view_block = view.get("prompt_block")
    view_ids = view.get("prompt_hint_ids")
    if not isinstance(view_hints, list) or not all(isinstance(h, dict) for h in view_hints):
        raise AutoRepairEvolveError(f"memory hints {label} hints invalid")
    if not isinstance(view_block, str) or not view_block:
        raise AutoRepairEvolveError(f"memory hints {label} prompt_block missing")
    if not isinstance(view_ids, list) or not all(isinstance(x, str) for x in view_ids):
        raise AutoRepairEvolveError(f"memory hints {label} prompt_hint_ids invalid")
    # Filtered canonical-shaped view (#495 483f303+): fields equal top-level
    # and top-level block kind RepairMemoryHintBlockV1 is already validated.
    filtered = (
        not force_raw
        and view_hints == hints
        and view_block == prompt_block
        and view_ids == ids
        and view.get("episode_ids") == retrieval.get("episode_ids")
        and view.get("skill_ids") == retrieval.get("skill_ids")
    )
    if filtered:
        return "filtered"
    expected_raw_block = _canonical_json(
        {"kind": "ExperienceMemoryHintBlockV1", "schema_version": 1, "hints": view_hints}
    )
    if view_block != expected_raw_block:
        raise AutoRepairEvolveError(
            f"memory hints {label} prompt_block does not match canonical "
            "ExperienceMemoryHintBlockV1 (tampered)"
        )
    view_ids_expected = [hint.get("hint_id") for hint in view_hints]
    if view_ids != view_ids_expected:
        raise AutoRepairEvolveError(f"memory hints {label} prompt_hint_ids mismatch")
    if view.get("episode_ids") != [
        h.get("hint_id") for h in view_hints if h.get("hint_type") == "episode"
    ]:
        raise AutoRepairEvolveError(f"memory hints {label} episode_ids mismatch")
    if view.get("skill_ids") != [
        h.get("hint_id") for h in view_hints if h.get("hint_type") == "skill"
    ]:
        raise AutoRepairEvolveError(f"memory hints {label} skill_ids mismatch")
    raw_by_id = {hint.get("hint_id"): hint for hint in view_hints}
    for hint in hints:
        if raw_by_id.get(hint.get("hint_id")) != hint:
            raise AutoRepairEvolveError(
                f"memory hints {label} hints mismatch with top-level filtered hints"
            )
    canonical_claims = view.get("claims")
    if canonical_claims is not None:
        if not isinstance(canonical_claims, dict):
            raise AutoRepairEvolveError(f"memory hints {label} claims invalid")
        if canonical_claims.get("verified") is not False:
            raise AutoRepairEvolveError(f"memory hints {label} must not claim verified")
        if canonical_claims.get("success_claimed") not in (None, False):
            raise AutoRepairEvolveError(f"memory hints {label} must not claim success")
        if (
            "memory_retrieved" in canonical_claims
            and canonical_claims["memory_retrieved"] is not True
        ):
            raise AutoRepairEvolveError(
                f"memory hints {label} memory_retrieved must be true"
            )
    return "raw"


def _validate_proofs_and_provenance(
    retrieval: dict[str, Any],
    *,
    hints: list[dict[str, Any]],
    ids: list[str],
    prompt_block: str,
    snapshot_sha: str,
    library_sha: str | None,
    ledger_sha: str,
) -> None:
    proofs = retrieval.get("participation_proofs")
    if not isinstance(proofs, list) or len(proofs) != len(hints):
        raise AutoRepairEvolveError("memory hints missing/mismatched participation_proofs")
    block_sha = _sha256_bytes(prompt_block.encode("utf-8"))
    for index, (hint, proof) in enumerate(zip(hints, proofs, strict=False)):
        if not isinstance(proof, dict):
            raise AutoRepairEvolveError(f"memory participation proof[{index}] is not an object")
        if proof.get("hint_id") != hint["hint_id"]:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] hint_id mismatch")
        if proof.get("hint_type") != hint["hint_type"]:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] hint_type mismatch")
        if proof.get("entered_prompt") is not True:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] entered_prompt false")
        if proof.get("prompt_hint_index") != index:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] index mismatch")
        if proof.get("canonical_snapshot_sha256") != snapshot_sha:
            raise AutoRepairEvolveError(
                f"memory participation proof[{index}] snapshot binding mismatch"
            )
        if proof.get("canonical_skill_library_sha256") != library_sha:
            raise AutoRepairEvolveError(
                f"memory participation proof[{index}] library binding mismatch"
            )
        if proof.get("ledger_sha256") != ledger_sha:
            raise AutoRepairEvolveError(
                f"memory participation proof[{index}] ledger binding mismatch"
            )
        if proof.get("canonical_prompt_block_sha256") != block_sha:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] block hash mismatch")
        hint_sha = _sha256_bytes(_canonical_json(hint).encode("utf-8"))
        if proof.get("canonical_hint_sha256") != hint_sha:
            raise AutoRepairEvolveError(f"memory participation proof[{index}] hint hash mismatch")
        body = {
            "hint_id": proof.get("hint_id"),
            "hint_type": proof.get("hint_type"),
            "entered_prompt": proof.get("entered_prompt"),
            "prompt_hint_index": proof.get("prompt_hint_index"),
            "canonical_snapshot_sha256": proof.get("canonical_snapshot_sha256"),
            "canonical_skill_library_sha256": proof.get("canonical_skill_library_sha256"),
            "ledger_sha256": proof.get("ledger_sha256"),
            "canonical_prompt_block_sha256": proof.get("canonical_prompt_block_sha256"),
            "canonical_hint_sha256": proof.get("canonical_hint_sha256"),
        }
        expected_proof_sha = _sha256_bytes(_canonical_json(body).encode("utf-8"))
        if proof.get("proof_sha256") != expected_proof_sha:
            raise AutoRepairEvolveError(
                f"memory participation proof[{index}] proof_sha256 mismatch (tampered)"
            )
        claims = proof.get("claims")
        if not isinstance(claims, dict):
            raise AutoRepairEvolveError(f"memory participation proof[{index}] missing claims")
        for flag in ("verified", "applied", "success", "generalisation_claimed"):
            if claims.get(flag) is not False:
                raise AutoRepairEvolveError(
                    f"memory participation proof[{index}] must not claim {flag}"
                )
    claims = retrieval.get("claims")
    if not isinstance(claims, dict):
        raise AutoRepairEvolveError("memory hints missing/invalid claims")
    if claims.get("memory_retrieved") is not True:
        raise AutoRepairEvolveError("memory hints claims memory_retrieved must be true")
    for flag in ("verified", "generalisation_claimed", "s3_complete", "v2_claim"):
        if claims.get(flag) is not False:
            raise AutoRepairEvolveError(f"memory hints must not claim {flag}")
    for flag in ("success", "success_claimed"):
        if flag in claims and claims[flag] is not False:
            raise AutoRepairEvolveError(f"memory hints must not claim {flag}")
    canonical = retrieval.get("canonical_retrieval")
    if not isinstance(canonical, dict):
        raise AutoRepairEvolveError("memory hints missing canonical_retrieval")
    _validate_canonical_view(
        canonical,
        label="canonical_retrieval",
        retrieval=retrieval,
        hints=hints,
        ids=ids,
        prompt_block=prompt_block,
    )
    raw_view = retrieval.get("canonical_retrieval_raw")
    if raw_view is not None:
        _validate_canonical_view(
            raw_view,
            label="canonical_retrieval_raw",
            retrieval=retrieval,
            hints=hints,
            ids=ids,
            prompt_block=prompt_block,
            force_raw=True,
        )


def _canonical_json_hash(value: Any) -> str:
    return _sha256_text(_canonical_json(value))


def _load_canonical_artifact(path: Path, label: str) -> tuple[dict[str, Any], str]:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AutoRepairEvolveError(f"cannot read canonical memory {label} {path}: {exc}") from exc
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AutoRepairEvolveError(
            f"canonical memory {label} {path} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise AutoRepairEvolveError(f"canonical memory {label} {path} must be a JSON object")
    return document, _canonical_json_hash(document)


def load_memory_hints(
    path: Path,
    *,
    expected_sha256: str | None,
    now: datetime | str | None,
    binary_sha256: str,
    contract_sha256: str,
    defect_class: str,
    expected_snapshot_sha256: str | None = None,
    expected_skill_library_sha256: str | None = None,
    expected_ledger_sha256: str | None = None,
    snapshot_file: Path | None = None,
    library_file: Path | None = None,
    ledger_file: Path | None = None,
) -> dict[str, Any]:
    """Load and strictly validate a plain-JSON #495 repair memory hints document."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AutoRepairEvolveError(
            f"cannot read memory hints {path}: {exc}"
        ) from exc
    file_sha = _sha256_bytes(raw)
    if expected_sha256 is not None:
        expected = _require_hex64(expected_sha256, "expected_memory_hints_sha256")
        if expected != file_sha:
            raise AutoRepairEvolveError(
                "memory hints SHA-256 does not match expected (tampered)"
            )
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AutoRepairEvolveError(f"memory hints {path} is not valid JSON: {exc}") from exc
    _scan_hidden_keys(document)
    retrieval, metadata = _extract_retrieval_and_metadata(document)
    if retrieval.get("kind") != MEMORY_HINTS_KIND:
        raise AutoRepairEvolveError("memory hints kind must be RepairMemoryHintsV1")
    if retrieval.get("authority") != MEMORY_AUTHORITY:
        raise AutoRepairEvolveError("memory hints authority mismatch")
    snapshot_sha = _require_hex64(retrieval.get("snapshot_sha256"), "snapshot_sha256")
    ledger_sha = _require_hex64(retrieval.get("ledger_sha256"), "ledger_sha256")
    ledger_revision = retrieval.get("ledger_revision")
    if (
        isinstance(ledger_revision, bool)
        or not isinstance(ledger_revision, int)
        or ledger_revision < 0
    ):
        raise AutoRepairEvolveError("memory hints ledger_revision must be a non-negative int")
    library_sha_raw = retrieval.get("skill_library_sha256")
    if library_sha_raw is not None:
        library_sha = _require_hex64(library_sha_raw, "skill_library_sha256")
    else:
        library_sha = None
    target = {
        "binary_sha256": binary_sha256,
        "contract_sha256": contract_sha256,
        "defect_class": defect_class,
    }
    _validate_scope(retrieval, target=target)
    hints, ids, episode_ids, skill_ids = _validate_hints_list(
        retrieval, target=target, library_sha=library_sha
    )
    _validate_repair_hints(retrieval, hints, target=target)
    prompt_block = _validate_block_and_budget(
        retrieval,
        hints=hints,
        ids=ids,
        episode_ids=episode_ids,
        skill_ids=skill_ids,
    )
    _validate_proofs_and_provenance(
        retrieval,
        hints=hints,
        ids=ids,
        prompt_block=prompt_block,
        snapshot_sha=snapshot_sha,
        library_sha=library_sha,
        ledger_sha=ledger_sha,
    )
    if metadata.get("revoked") is True or metadata.get("revoked_at") is not None or (
        metadata.get("revocation_reason") is not None
    ):
        raise AutoRepairEvolveError("memory hints are revoked")
    expires_raw = metadata.get("expires_at")
    if not isinstance(expires_raw, str) or not expires_raw.strip():
        raise AutoRepairEvolveError("memory hints missing expires_at")
    expires = _parse_utc(expires_raw, "memory_hints.expires_at")
    moment = _resolve_now(now)
    if moment >= expires:
        raise AutoRepairEvolveError(f"memory hints expired at {expires_raw}")
    skill_expires_raw = metadata.get("skill_expires_at")
    if skill_expires_raw is not None:
        skill_expires = _parse_utc(skill_expires_raw, "memory_hints.skill_expires_at")
        if moment >= skill_expires:
            raise AutoRepairEvolveError(
                f"memory skill hints expired at {skill_expires_raw}"
            )
    if "lifecycle" not in metadata:
        raise AutoRepairEvolveError("memory hints missing lifecycle")
    _validate_lifecycle(
        metadata["lifecycle"],
        label="lifecycle",
        snapshot_sha=snapshot_sha,
        library_sha=library_sha,
    )
    if "skill_lifecycle" in metadata:
        if library_sha is None:
            raise AutoRepairEvolveError(
                "memory hints skill_lifecycle supplied without skill_library_sha256"
            )
        _validate_lifecycle(
            metadata["skill_lifecycle"],
            label="skill_lifecycle",
            snapshot_sha=snapshot_sha,
            library_sha=library_sha,
        )
    # NF-4: require an external trust anchor or canonical artifact bundle.
    anchors: dict[str, str] = {}
    for name, expected, actual in (
        ("snapshot", expected_snapshot_sha256, snapshot_sha),
        ("skill_library", expected_skill_library_sha256, library_sha),
        ("ledger", expected_ledger_sha256, ledger_sha),
    ):
        if expected is None:
            continue
        expected_norm = _require_hex64(expected, f"expected_memory_{name}_sha256")
        if expected_norm != actual:
            raise AutoRepairEvolveError(
                f"memory hints {name} SHA-256 does not match external expected anchor "
                "(tampered or wrong authority)"
            )
        anchors[name] = expected_norm
    artifacts: list[str] = []
    if snapshot_file is not None:
        snapshot_obj, snapshot_hash = _load_canonical_artifact(snapshot_file, "snapshot")
        if snapshot_hash != snapshot_sha:
            raise AutoRepairEvolveError(
                "canonical memory snapshot file hash does not match snapshot_sha256"
            )
        if snapshot_obj.get("snapshot_sha256") is not None and (
            snapshot_obj.get("snapshot_sha256") != snapshot_sha
        ):
            raise AutoRepairEvolveError("canonical memory snapshot file self-hash mismatch")
        artifacts.append("snapshot")
    if library_file is not None:
        if library_sha is None:
            raise AutoRepairEvolveError(
                "canonical memory library file supplied without skill_library_sha256"
            )
        library_obj, library_hash = _load_canonical_artifact(library_file, "skill_library")
        if library_hash != library_sha:
            raise AutoRepairEvolveError(
                "canonical memory skill library file hash does not match skill_library_sha256"
            )
        if library_obj.get("library_sha256") is not None and (
            library_obj.get("library_sha256") != library_sha
        ):
            raise AutoRepairEvolveError("canonical memory skill library self-hash mismatch")
        artifacts.append("skill_library")
    if ledger_file is not None:
        ledger_obj, ledger_hash = _load_canonical_artifact(ledger_file, "ledger")
        if ledger_hash != ledger_sha:
            raise AutoRepairEvolveError(
                "canonical memory ledger file hash does not match ledger_sha256"
            )
        artifacts.append("ledger")
    if not anchors and not artifacts:
        raise AutoRepairEvolveError(
            "memory hints require an external expected SHA-256 anchor "
            "(--expected-memory-*-sha256) or canonical artifact verification "
            "(--memory-hints-snapshot/library/ledger); self-asserted hashes alone "
            "are not accepted (NF-4)"
        )
    authority = {
        "verified": True,
        "external_expected_anchors": anchors,
        "canonical_artifacts_verified": artifacts,
        "trust_boundary": (
            "operator-supplied external expected anchors/canonical artifact files "
            "verified locally; #495 canonical store/authority import is intentionally "
            "not used by #502 (M1/P0-10 trust-root residual)"
        ),
    }
    return {
        "file_sha256": file_sha,
        "content_sha256": _sha256_text(_canonical_json(hints)),
        "block_sha256": _sha256_bytes(prompt_block.encode("utf-8")),
        "prompt_block": prompt_block,
        "hint_ids": ids,
        "episode_hint_ids": episode_ids,
        "skill_hint_ids": skill_ids,
        "snapshot_sha256": snapshot_sha,
        "skill_library_sha256": library_sha,
        "ledger_sha256": ledger_sha,
        "ledger_revision": ledger_revision,
        "expires_at": expires_raw,
        "lifecycle_status": "active",
        "scope": dict(target),
        "hints_count": len(hints),
        "authority": authority,
    }


def _append_memory_block(prompt: dict[str, Any], prompt_block: str) -> dict[str, Any]:
    user = prompt["user"] + MEMORY_HINT_MARKER + prompt_block
    prompt_sha256 = hashlib.sha256(
        (prompt["system"] + chr(10) + chr(10) + user).encode("utf-8")
    ).hexdigest()
    return {
        "prompt_sha256": prompt_sha256,
        "system": prompt["system"],
        "user": user,
    }


def run_auto_repair_evolve_memory(
    *,
    binary: Path,
    report_text: str,
    cases: Path,
    capacity: int | None = None,
    site: str | None = None,
    target: str | None = None,
    evolve_experimental: bool = False,
    snapshot_path: Path | None = None,
    ledger_path: Path | None = None,
    repair_job_id: str | None = None,
    evolve_arm: str = "auto",
    contract_sha256: str | None = None,
    binary_sha256: str | None = None,
    snapshot_defect_class: str | None = None,
    snapshot_expires_at: str | None = None,
    snapshot_created_at: str | None = None,
    snapshot_id: str | None = None,
    now: datetime | str | None = None,
    expected_snapshot_sha256: str | None = None,
    expected_ledger_revision: int | None = None,
    expected_gate_revision: int | None = None,
    max_attention_points: int | None = None,
    max_injection_tokens: int | None = None,
    memory_hints_path: Path | None = None,
    expected_memory_hints_sha256: str | None = None,
    expected_memory_snapshot_sha256: str | None = None,
    expected_memory_skill_library_sha256: str | None = None,
    expected_memory_ledger_sha256: str | None = None,
    memory_hints_snapshot: Path | None = None,
    memory_hints_library: Path | None = None,
    memory_hints_ledger: Path | None = None,
) -> dict[str, Any]:
    """Run #496 evolve flow plus optional validated memory-hint prompt block."""
    base_kwargs = dict(
        binary=binary,
        report_text=report_text,
        cases=cases,
        capacity=capacity,
        site=site,
        target=target,
        evolve_experimental=evolve_experimental,
        snapshot_path=snapshot_path,
        ledger_path=ledger_path,
        repair_job_id=repair_job_id,
        evolve_arm=evolve_arm,
        contract_sha256=contract_sha256,
        binary_sha256=binary_sha256,
        snapshot_defect_class=snapshot_defect_class,
        snapshot_expires_at=snapshot_expires_at,
        snapshot_created_at=snapshot_created_at,
        snapshot_id=snapshot_id,
        now=now,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
    )
    if memory_hints_path is None:
        return base496.run_auto_repair_evolve(**base_kwargs)
    if evolve_arm == AB_BASELINE_ARM:
        return base496.run_auto_repair_evolve(**base_kwargs)
    mode_args = {
        key: base_kwargs[key]
        for key in (
            "evolve_arm",
            "evolve_experimental",
            "snapshot_path",
            "ledger_path",
            "repair_job_id",
            "contract_sha256",
            "binary_sha256",
            "snapshot_defect_class",
            "snapshot_expires_at",
            "snapshot_created_at",
            "snapshot_id",
            "expected_snapshot_sha256",
            "expected_ledger_revision",
            "expected_gate_revision",
            "max_attention_points",
            "max_injection_tokens",
        )
    }
    mode = base496._resolve_evolve_mode(**mode_args)
    if mode != AB_EVOLVE_ARM:
        raise AutoRepairEvolveError(
            "--memory-hints requires explicit --evolve-experimental with existing "
            "snapshot/ledger args (or use --evolve-arm baseline)"
        )
    prepared = base496.prepare_triage(
        binary=binary,
        report_text=report_text,
        cases=cases,
        capacity=capacity,
        site=site,
        target=target,
    )
    if prepared["status"] == "unsupported":
        return {
            "schema_version": base496.SCHEMA_VERSION,
            "status": "unsupported",
            "finding": prepared["finding"],
            "reason": prepared["reason"],
        }
    finding = prepared["finding"]
    view = prepared["view"]
    cases_list = prepared["cases"]
    localisation = prepared["localisation"]
    actual_binary_sha = prepared["binary_sha256"]
    if binary_sha256 is not None and binary_sha256 != actual_binary_sha:
        raise AutoRepairEvolveError(
            "--binary-sha256 does not match the --binary input SHA-256"
        )
    if not isinstance(contract_sha256, str) or not _HEX64.fullmatch(contract_sha256):
        raise AutoRepairEvolveError(
            "memory hints require a 64-hex --contract-sha256 target fingerprint"
        )
    defect_class = finding.get("defect_class")
    if not isinstance(defect_class, str) or not defect_class.strip():
        raise AutoRepairEvolveError("finding has no defect_class for memory hints scope")
    memory = load_memory_hints(
        memory_hints_path,
        expected_sha256=expected_memory_hints_sha256,
        now=now,
        binary_sha256=actual_binary_sha,
        contract_sha256=contract_sha256,
        defect_class=defect_class,
        expected_snapshot_sha256=expected_memory_snapshot_sha256,
        expected_skill_library_sha256=expected_memory_skill_library_sha256,
        expected_ledger_sha256=expected_memory_ledger_sha256,
        snapshot_file=memory_hints_snapshot,
        library_file=memory_hints_library,
        ledger_file=memory_hints_ledger,
    )
    snapshot = base496.load_operator_snapshot(
        snapshot_path=snapshot_path,
        ledger_path=ledger_path,
        finding=finding,
        binary_sha256=actual_binary_sha,
        contract_sha256=contract_sha256,
        snapshot_defect_class=snapshot_defect_class,
        snapshot_expires_at=snapshot_expires_at,
        snapshot_created_at=snapshot_created_at,
        snapshot_id=snapshot_id,
        now=now,
    )
    validated_snapshot = validate_gate_snapshot(
        snapshot,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        now=now,
        defect_class=finding.get("defect_class"),
        contract_sha256=contract_sha256,
        binary_sha256=actual_binary_sha,
    )
    baseline_prompt = assemble_bridge_ab_prompt(
        finding,
        view,
        cases_list,
        localisation,
        prompt_builder=base496.normal_prompt_builder,
        arm=AB_BASELINE_ARM,
    )
    state: dict[str, str | None] = {"pre_memory_prompt_sha256": None}

    def memory_prompt_builder(
        f: dict,
        v: dict,
        c: list,
        loc: dict,
        *,
        attention_points: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if attention_points:
            base_prompt = base496.normal_prompt_builder(
                f, v, c, loc, attention_points=attention_points
            )
            state["pre_memory_prompt_sha256"] = base_prompt["prompt_sha256"]
            return _append_memory_block(base_prompt, memory["prompt_block"])
        return base496.normal_prompt_builder(f, v, c, loc)

    prompt = assemble_bridge_ab_prompt(
        finding,
        view,
        cases_list,
        localisation,
        prompt_builder=memory_prompt_builder,
        arm=AB_EVOLVE_ARM,
        experimental=True,
        snapshot=validated_snapshot,
        repair_job_id=repair_job_id,
        now=now,
        expected_snapshot_sha256=expected_snapshot_sha256,
        expected_ledger_revision=expected_ledger_revision,
        expected_gate_revision=expected_gate_revision,
        contract_sha256=contract_sha256,
        binary_sha256=actual_binary_sha,
        max_attention_points=max_attention_points,
        max_injection_tokens=max_injection_tokens,
    )
    gate_provenance = prompt["evolve_injection_provenance"]
    if gate_provenance.get("injection_applied") is True:
        pre_memory_sha = state["pre_memory_prompt_sha256"] or baseline_prompt["prompt_sha256"]
    else:
        augmented = _append_memory_block(
            {
                "prompt_sha256": prompt["prompt_sha256"],
                "system": prompt["system"],
                "user": prompt["user"],
            },
            memory["prompt_block"],
        )
        gate_provenance["prompt_sha256"] = augmented["prompt_sha256"]
        rebuilt: dict[str, Any] = dict(augmented)
        rebuilt["evolve_injection_provenance"] = gate_provenance
        if "evolve_skipped_attention_points" in prompt:
            rebuilt["evolve_skipped_attention_points"] = prompt[
                "evolve_skipped_attention_points"
            ]
        prompt = rebuilt
        pre_memory_sha = baseline_prompt["prompt_sha256"]
    memory_provenance: dict[str, Any] = {
        "schema_version": 1,
        "mode": "memory_hints_experimental",
        "source": "operator_plain_json_SE04C_RepairMemoryHintsV1",
        "memory_hints_sha256": memory["file_sha256"],
        "memory_hints_content_sha256": memory["content_sha256"],
        "memory_hint_block_sha256": memory["block_sha256"],
        "memory_hint_ids": list(memory["hint_ids"]),
        "episode_hint_ids": list(memory["episode_hint_ids"]),
        "skill_hint_ids": list(memory["skill_hint_ids"]),
        "counts": {
            "hints": memory["hints_count"],
            "episodes": len(memory["episode_hint_ids"]),
            "skills": len(memory["skill_hint_ids"]),
            "prompt_chars": len(memory["prompt_block"]),
            "max_hints": MAX_MEMORY_HINTS,
            "max_block_chars": MAX_MEMORY_HINT_BLOCK_CHARS,
        },
        "memory_hints_applied": True,
        "memory_hints_entered_prompt": True,
        "used_hint_ids": [],
        "unused_hint_ids": list(memory["hint_ids"]),
        "successful_hint_ids": [],
        "used_unused": {
            "used_hint_ids": [],
            "unused_hint_ids": list(memory["hint_ids"]),
            "successful_hint_ids": [],
            "counted_as_success": False,
            "verified": False,
            "success": False,
        },
        "participation": {
            "injected_hint_ids": list(memory["hint_ids"]),
            "used_hint_ids": [],
            "unused_hint_ids": list(memory["hint_ids"]),
            "successful_hint_ids": [],
            "counted_as_success": False,
            "verified": False,
            "applied": False,
            "success": False,
        },
        "claims": {
            "memory_hints_applied": True,
            "verified": False,
            "success": False,
            "generalisation_claimed": False,
            "unused_never_success": True,
            "s3_complete": False,
            "v2_claim": False,
        },
        "scope": dict(memory["scope"]),
        "memory_snapshot_sha256": memory["snapshot_sha256"],
        "memory_skill_library_sha256": memory["skill_library_sha256"],
        "memory_ledger_sha256": memory["ledger_sha256"],
        "memory_ledger_revision": memory["ledger_revision"],
        "memory_expires_at": memory["expires_at"],
        "memory_lifecycle_status": memory["lifecycle_status"],
        "gate_revision": gate_provenance["gate_revision"],
        "gate_snapshot_sha256": gate_provenance["snapshot_sha256"],
        "gate_ledger_revision": gate_provenance["ledger_revision"],
        "repair_job_id": gate_provenance["repair_job_id"],
        "prompt_sha256": prompt["prompt_sha256"],
        "baseline_prompt_sha256": baseline_prompt["prompt_sha256"],
        "prompt_sha256_before_memory": pre_memory_sha,
        "memory_authority": memory["authority"],
        "outcome": {"execution": None, "verdict": None, "cost": None},
    }
    gate_provenance["memory_hints_sha256"] = memory["file_sha256"]
    gate_provenance["memory_hint_ids"] = list(memory["hint_ids"])
    gate_provenance["memory_hints_applied"] = True
    prompt["memory_hints_provenance"] = memory_provenance
    return {
        "schema_version": base496.SCHEMA_VERSION,
        "status": "triaged",
        "finding": finding,
        "site": prepared["patch"]["site"],
        "target": hex(prepared["target_vaddr"]),
        "target_symbol": prepared["target_symbol"],
        "roles": prepared["roles"],
        "primitive": prepared["primitive"],
        "guard_source": prepared["guard_source"],
        "cave_candidates": prepared["caves"][:4],
        "evolve_arm": AB_EVOLVE_ARM,
        "evolve_experimental": True,
        "prompt": prompt,
        "prompt_sha256": prompt["prompt_sha256"],
        "evolve_injection_provenance": gate_provenance,
        "memory_hints_provenance": memory_provenance,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = base496._build_parser()
    parser.add_argument(
        "--memory-hints",
        default=None,
        help=(
            "operator plain JSON RepairMemoryHintsV1 document path "
            "(with expiry/lifecycle metadata)"
        ),
    )
    parser.add_argument(
        "--expected-memory-hints-sha256",
        "--expected-hints-sha256",
        dest="expected_memory_hints_sha256",
        default=None,
        help="optional expected raw file SHA-256 for --memory-hints",
    )
    parser.add_argument(
        "--expected-memory-snapshot-sha256", default=None,
        help="external expected memory snapshot SHA-256 anchor (NF-4)",
    )
    parser.add_argument(
        "--expected-memory-library-sha256", default=None,
        help="external expected skill library SHA-256 anchor (NF-4)",
    )
    parser.add_argument(
        "--expected-memory-ledger-sha256", default=None,
        help="external expected gate ledger SHA-256 anchor (NF-4)",
    )
    parser.add_argument(
        "--memory-hints-snapshot", default=None,
        help="canonical memory snapshot JSON file to verify against snapshot_sha256 (NF-4)",
    )
    parser.add_argument(
        "--memory-hints-library", default=None,
        help="canonical skill library JSON file to verify against skill_library_sha256 (NF-4)",
    )
    parser.add_argument(
        "--memory-hints-ledger", default=None,
        help="canonical gate ledger JSON file to verify against ledger_sha256 (NF-4)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report_text = Path(args.report).read_text(encoding="utf-8", errors="replace")
        result = run_auto_repair_evolve_memory(
            binary=Path(args.binary),
            report_text=report_text,
            cases=Path(args.cases),
            capacity=args.capacity,
            site=args.site,
            target=args.target,
            evolve_experimental=args.evolve_experimental,
            snapshot_path=Path(args.snapshot) if args.snapshot else None,
            ledger_path=Path(args.ledger) if args.ledger else None,
            repair_job_id=args.repair_job_id,
            evolve_arm=args.evolve_arm,
            contract_sha256=args.contract_sha256,
            binary_sha256=args.binary_sha256,
            snapshot_defect_class=args.snapshot_defect_class,
            snapshot_expires_at=args.snapshot_expires_at,
            snapshot_created_at=args.snapshot_created_at,
            snapshot_id=args.snapshot_id,
            now=args.now,
            expected_snapshot_sha256=args.expected_snapshot_sha256,
            expected_ledger_revision=args.expected_ledger_revision,
            expected_gate_revision=args.expected_gate_revision,
            max_attention_points=args.max_attention_points,
            max_injection_tokens=args.max_injection_tokens,
            memory_hints_path=Path(args.memory_hints) if args.memory_hints else None,
            expected_memory_hints_sha256=args.expected_memory_hints_sha256,
            expected_memory_snapshot_sha256=args.expected_memory_snapshot_sha256,
            expected_memory_skill_library_sha256=args.expected_memory_library_sha256,
            expected_memory_ledger_sha256=args.expected_memory_ledger_sha256,
            memory_hints_snapshot=Path(args.memory_hints_snapshot)
            if args.memory_hints_snapshot
            else None,
            memory_hints_library=Path(args.memory_hints_library)
            if args.memory_hints_library
            else None,
            memory_hints_ledger=Path(args.memory_hints_ledger)
            if args.memory_hints_ledger
            else None,
        )
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + chr(10),
                encoding="utf-8",
            )
    except (
        OSError,
        json.JSONDecodeError,
        AutoRepairEvolveError,
        EvolveError,
    ) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
    if result.get("status") == "unsupported":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
