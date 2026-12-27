"""SE-04B canonical memory benchmark adapter (module:infra; stacked on #487).

Bridge between the legacy benchmark b-line S3 experience-memory evaluation
tools and the canonical authority in `pipeline.evolve.experience_memory`.

Authority boundary
------------------
- `pipeline.evolve.experience_memory` (SE-04, PR #487 base) is the sole
  canonical authority for `ExperienceMemorySnapshotV1`,
  `SkillLibraryV1`, the append-only `ExperienceMemoryStore`,
  retrieval, lifecycle and participation records.
- `benchmark/b-line/tools/experience_memory.py` is treated as an
  **evaluation adapter / benchmark harness only**. It is loaded read-only for
  explicit legacy migration/parity/arm comparison and is never written or
  treated as canonical authority. The legacy default path is unchanged.
- Legacy `s3-experience-memory-v1` documents are **not** canonical
  authority: they are rejected by canonical retrieval/authority guards and may
  only enter canonical storage through the explicit one-way migration function
  below (`explicit_one_way=True` required; no dual-write, no auto-import,
  no mutation of the legacy document or tool).
- This adapter never edits schema/evolve/benchmark legacy files; it adds only
  `benchmark/b-line/tools/canonical_memory_adapter.py` and its tests.
  `repair_path.py` remains default-off and untouched.

One-way explicit migration
--------------------------
`migrate_legacy_memory_to_canonical(...)` reads a legacy
`s3-experience-memory-v1` document, maps fingerprints (tokens), failure
lessons, outcomes and evidence refs into a canonical
`ExperienceMemorySnapshotV1`, derives provenance bound to the legacy
document SHA-256, and optionally appends only the canonical snapshot to an
`ExperienceMemoryStore`. Because the legacy document has no oracle hash,
the caller must supply explicit `oracle_sha256_by_case`; missing values
fail closed. No legacy file is written and no automatic import occurs.

Retrieval / participation
-------------------------
`retrieve_canonical_memory` / `retrieve_canonical_from_store` reject
legacy documents as authority, delegate to canonical retrieval (exact-binary
and same-contract-only default; cross-binary only with canonical
preregistration), map canonical hints back to legacy-shaped hint records, and
emit deterministic `participation_proofs` binding each prompt-entered
hint to the canonical snapshot/prompt block. `record_adapter_participation`
records canonical participation (unused hints never success; verified requires
applied + entered prompt + non-revoked verification proof). Stale, revoked,
expired or otherwise non-active memory is blocked by canonical lifecycle/store
checks.

A1 binary-only arm report
-------------------------
`report_a1_binary_only_comparison` produces a read-only report comparing a
baseline arm and an A1 binary-only memory arm from benchmark arm directories:
it requires a canonical snapshot whose retrieval policy is the exact-binary /
same-contract default with cross-binary similarity disabled, checks arm
fairness (same localisation/repair cases, consistent declared metadata if
present), calls the legacy `compare_arms` evaluation adapter read-only, and
emits claims-false/no-S3-complete/no-generalisation output. It writes nothing
to arm directories, snapshots or stores.

Non-claims: no S3-complete/generalisation/verified/promotion claim; no
benchmark execution; no memory transfer/negative-transfer acceptance; no
P0-09/Gate/Release/Verified/SUPPORTED claim.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType
from typing import Any

from pipeline.evolve import experience_memory as canonical

ADAPTER_VERSION = "canonical-memory-benchmark-adapter@1"
ADAPTER_KIND = "CanonicalMemoryBenchmarkAdapterV1"
MIGRATION_KIND = "CanonicalMemoryMigrationV1"
RETRIEVAL_ADAPTER_KIND = "CanonicalMemoryRetrievalAdapterV1"
LEGACY_PARITY_KIND = "LegacyCanonicalRetrievalParityV1"
A1_REPORT_KIND = "A1BinaryOnlyArmReportV1"
AUTHORITY_MODULE = "pipeline.evolve.experience_memory"
LEGACY_TOOL_RELPATH = "benchmark/b-line/tools/experience_memory.py"
LEGACY_KIND = canonical.LEGACY_SNAPSHOT_KIND
LEGACY_ADAPTER_ROLE = "evaluation_adapter_only_not_authority"
EXACT_BINARY_POLICY = canonical.DEFAULT_RETRIEVAL_MODE
A1_BASELINE_ARM_ID = "A0-baseline"
A1_MEMORY_ARM_ID = "A1-binary-only"
A1_ARM_MODE = "binary_only"
A1_PARTICIPATION_FILE = "participation.json"
_A1_BINDING_KEYS = frozenset(
    {"arm", "mode", "snapshot_sha256", "source_manifest_sha256", "participation_sha256"}
)
_A1_PARTICIPATION_KEYS = frozenset(
    {"schema_version", "arm", "mode", "snapshot_sha256", "source_manifest_sha256", "entries"}
)
_A1_PARTICIPATION_ENTRY_KEYS = frozenset({"case_id", "skill_ids", "hint_ids"})

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LEGACY_MODULE: ModuleType | None = None


class AdapterError(ValueError):
    """Fail-closed benchmark adapter error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_bytes(_canonical_json(value).encode("utf-8"))


def _legacy_sha256(legacy_memory: Mapping[str, Any]) -> str:
    return _sha256_json(legacy_memory)


def _require_hex64(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise AdapterError(code, f"{field} must be 64 lowercase hex")
    return value


def _require_nonempty_str(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not value.strip():
        raise AdapterError(code, f"{field} must be a non-empty string")
    return value


def legacy_adapter_module() -> ModuleType:
    """Load the legacy benchmark experience-memory tool read-only (evaluation only)."""
    global _LEGACY_MODULE
    if _LEGACY_MODULE is not None:
        return _LEGACY_MODULE
    path = Path(__file__).with_name("experience_memory.py")
    if not path.is_file():
        raise AdapterError("legacy_adapter_missing", str(path))
    spec = importlib.util.spec_from_file_location(
        "_bline_experience_memory_evaluation_adapter", path
    )
    if spec is None or spec.loader is None:
        raise AdapterError("legacy_adapter_unavailable", str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _LEGACY_MODULE = module
    return module


# ---------------------------------------------------------------------------
# authority guards / canonical-only validation
# ---------------------------------------------------------------------------


def require_canonical_authority(
    document: Any, *, evidence: Mapping[str, bytes] | None = None
) -> dict[str, Any]:
    """Validate a canonical snapshot; reject legacy documents as authority."""
    if not isinstance(document, Mapping):
        raise AdapterError("canonical_kind_required", "canonical snapshot must be an object")
    kind = document.get("kind")
    if kind == LEGACY_KIND:
        raise AdapterError(
            "legacy_not_canonical_authority",
            "legacy s3-experience-memory-v1 is evaluation-adapter data only; migrate explicitly",
        )
    if kind != canonical.SNAPSHOT_KIND:
        raise AdapterError(
            "canonical_kind_required", f"expected {canonical.SNAPSHOT_KIND}, got {kind!r}"
        )
    try:
        return canonical.validate_experience_memory_snapshot(document, evidence=evidence)
    except canonical.ExperienceMemoryError as exc:
        raise AdapterError("canonical_validation_failed", f"{exc.code}: {exc.detail}") from exc


def require_canonical_library_authority(
    document: Any,
    *,
    evidence: Mapping[str, bytes] | None = None,
    source_snapshot: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate a canonical SkillLibraryV1; reject legacy/non-canonical kinds."""
    if not isinstance(document, Mapping):
        raise AdapterError("canonical_kind_required", "canonical library must be an object")
    if document.get("kind") == LEGACY_KIND:
        raise AdapterError(
            "legacy_not_canonical_authority", "legacy kind is not canonical authority"
        )
    if document.get("kind") != canonical.SKILL_LIBRARY_KIND:
        raise AdapterError("canonical_kind_required", f"expected {canonical.SKILL_LIBRARY_KIND}")
    try:
        return canonical.validate_skill_library(
            document, evidence=evidence, source_snapshot=source_snapshot
        )
    except canonical.ExperienceMemoryError as exc:
        raise AdapterError("canonical_validation_failed", f"{exc.code}: {exc.detail}") from exc


def _validate_legacy_document(legacy_memory: Any, eval_case_ids: Sequence[str]) -> dict[str, Any]:
    if not isinstance(legacy_memory, Mapping):
        raise AdapterError("invalid_legacy_document", "legacy memory must be an object")
    kind = legacy_memory.get("kind")
    if kind == canonical.SNAPSHOT_KIND:
        raise AdapterError(
            "invalid_legacy_document",
            "canonical snapshot supplied where legacy s3-experience-memory-v1 was required",
        )
    if kind != LEGACY_KIND:
        raise AdapterError("invalid_legacy_document", f"legacy kind must be {LEGACY_KIND}")
    if not isinstance(eval_case_ids, (list, tuple)) or not eval_case_ids:
        raise AdapterError("invalid_legacy_document", "eval_case_ids must be a non-empty sequence")
    try:
        legacy_adapter_module().validate_memory_snapshot(legacy_memory, list(eval_case_ids))
    except (ValueError, TypeError, KeyError) as exc:
        raise AdapterError("invalid_legacy_document", str(exc)) from exc
    return dict(legacy_memory)


# ---------------------------------------------------------------------------
# explicit one-way migration
# ---------------------------------------------------------------------------


def _legacy_failure_class(episode: Mapping[str, Any]) -> str | None:
    outcome = episode.get("outcome") if isinstance(episode.get("outcome"), Mapping) else {}
    failure = episode.get("failure") if isinstance(episode.get("failure"), Mapping) else {}
    value = outcome.get("failure_class")
    if not isinstance(value, str) or not value:
        value = failure.get("failure_class")
    if value is None:
        return None
    if not isinstance(value, str) or not value:
        raise AdapterError("invalid_legacy_document", "legacy failure_class invalid")
    return value


def _legacy_lesson(episode: Mapping[str, Any]) -> str:
    failure = episode.get("failure") if isinstance(episode.get("failure"), Mapping) else {}
    outcome = episode.get("outcome") if isinstance(episode.get("outcome"), Mapping) else {}
    lesson = failure.get("lesson")
    if isinstance(lesson, str) and lesson.strip():
        return lesson.strip()
    if outcome.get("repair_accepted") is True or episode.get("accepted_strategy"):
        return (
            "verified repair strategy from a training case; re-derive predicate/reject "
            "channel for the current frozen contract"
        )
    return "no accepted repair recorded for this training case; inspect failure attribution"


def _legacy_attention_point(episode: Mapping[str, Any]) -> str:
    failure_class = _legacy_failure_class(episode)
    accepted = episode.get("accepted_strategy")
    if failure_class:
        return f"failure_class={failure_class}"
    if isinstance(accepted, Mapping) and accepted:
        return "site/operand composition from accepted strategy"
    return "inspect failure attribution"


def _legacy_fingerprint_tokens(episode: Mapping[str, Any]) -> list[str]:
    fingerprint = episode.get("fingerprint")
    if fingerprint is None:
        return []
    if not isinstance(fingerprint, Mapping):
        raise AdapterError("invalid_legacy_document", "legacy fingerprint must be an object")
    tokens = fingerprint.get("tokens")
    if tokens is None:
        return []
    if not isinstance(tokens, list):
        raise AdapterError("invalid_legacy_document", "legacy fingerprint.tokens must be a list")
    clean: list[str] = []
    for token in tokens:
        if not isinstance(token, str) or not token.strip():
            raise AdapterError("invalid_legacy_document", "legacy fingerprint token invalid")
        clean.append(token.strip())
    return sorted(set(clean))


def _legacy_episode_to_canonical(
    episode: Mapping[str, Any],
    *,
    oracle_sha256: str,
    evidence_refs: list[str],
) -> dict[str, Any]:
    for field in ("episode_id", "case_id", "binary_sha256", "contract_sha256", "defect_class"):
        _require_nonempty_str(
            episode.get(field), f"legacy episode {field}", "invalid_legacy_document"
        )
    if not isinstance(episode.get("case_id"), str) or not isinstance(
        episode.get("episode_id"), str
    ):
        raise AdapterError("invalid_legacy_document", "legacy case/episode id invalid")
    for field in ("binary_sha256", "contract_sha256"):
        _require_hex64(episode.get(field), f"legacy episode {field}", "invalid_legacy_document")
    outcome = episode.get("outcome")
    if not isinstance(outcome, Mapping):
        raise AdapterError("invalid_legacy_document", "legacy episode outcome must be an object")
    repair_accepted = bool(outcome.get("repair_accepted", False))
    verdict = outcome.get("verdict")
    verified = bool(verdict == "verified" or outcome.get("verified") is True)
    failure_class = _legacy_failure_class(episode)
    if failure_class is not None and not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._:-]*", failure_class
    ):
        raise AdapterError(
            "invalid_legacy_document", f"legacy failure_class invalid: {failure_class!r}"
        )
    return {
        "episode_id": str(episode["episode_id"]),
        "case_id": str(episode["case_id"]),
        "binary_sha256": str(episode["binary_sha256"]),
        "contract_sha256": str(episode["contract_sha256"]),
        "defect_class": str(episode["defect_class"]),
        "oracle_sha256": oracle_sha256,
        "outcome": {
            "verified": verified,
            "failure_class": failure_class,
            "repair_accepted": repair_accepted,
        },
        "hint": {
            "lesson": _legacy_lesson(episode),
            "attention_point": _legacy_attention_point(episode),
        },
        "evidence_refs": list(evidence_refs),
        "fingerprint_tokens": _legacy_fingerprint_tokens(episode),
        "skill_ids": [],
    }


def migrate_legacy_memory_to_canonical(
    legacy_memory: Mapping[str, Any],
    *,
    snapshot_id: str,
    eval_case_ids: Sequence[str],
    oracle_sha256_by_case: Mapping[str, str],
    evidence: Mapping[str, bytes],
    evidence_refs_by_case: Mapping[str, Sequence[str]],
    engine_version: str,
    created_at: str,
    expires_at: str | None = None,
    parent_snapshot_sha256: str | None = None,
    explicit_one_way: bool = False,
    custody: str = "benchmark-evaluation-adapter",
    store: canonical.ExperienceMemoryStore | None = None,
    cross_binary_similarity_enabled: bool = False,
    preregistration: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Explicit one-way migration: legacy s3 memory -> canonical snapshot only.

    Never writes the legacy document/tool and never auto-imports.  Requires
    explicit one-way confirmation, explicit oracle SHA per case (the legacy
    format does not record an oracle hash), and explicit evidence refs/bytes
    per case.
    """
    if explicit_one_way is not True:
        raise AdapterError(
            "explicit_one_way_migration_required",
            "set explicit_one_way=True to migrate legacy memory into canonical authority",
        )
    legacy = _validate_legacy_document(legacy_memory, eval_case_ids)
    legacy_sha = _legacy_sha256(legacy)
    episodes = legacy.get("episodes")
    if not isinstance(episodes, list) or not episodes:
        raise AdapterError("invalid_legacy_document", "legacy episodes missing")
    legacy_train = legacy.get("train_cases")
    if not isinstance(legacy_train, list) or not legacy_train:
        raise AdapterError("invalid_legacy_document", "legacy train_cases missing")
    case_ids: list[str] = []
    for episode in episodes:
        if not isinstance(episode, Mapping) or not isinstance(episode.get("case_id"), str):
            raise AdapterError("invalid_legacy_document", "legacy episode case_id invalid")
        case_ids.append(episode["case_id"])
    if len(set(case_ids)) != len(case_ids):
        raise AdapterError("invalid_legacy_document", "duplicate legacy episode case_id")
    if set(legacy_train) != set(case_ids):
        raise AdapterError(
            "invalid_legacy_document", "legacy train_cases do not match episode case_ids"
        )
    if not isinstance(oracle_sha256_by_case, Mapping) or set(oracle_sha256_by_case) != set(
        case_ids
    ):
        raise AdapterError(
            "oracle_binding_required",
            "oracle_sha256_by_case must cover exactly every legacy case id",
        )
    oracles: dict[str, str] = {}
    for case_id in case_ids:
        oracles[case_id] = _require_hex64(
            oracle_sha256_by_case[case_id],
            f"oracle_sha256_by_case[{case_id}]",
            "oracle_binding_invalid",
        )
    if not isinstance(evidence_refs_by_case, Mapping) or set(evidence_refs_by_case) != set(
        case_ids
    ):
        raise AdapterError(
            "evidence_mapping_required",
            "evidence_refs_by_case must cover exactly every legacy case id",
        )
    refs_by_case: dict[str, list[str]] = {}
    union_refs: set[str] = set()
    for case_id in case_ids:
        refs = evidence_refs_by_case[case_id]
        if not isinstance(refs, (list, tuple)) or not refs:
            raise AdapterError("evidence_mapping_required", f"no evidence refs for {case_id}")
        clean_refs: list[str] = []
        for ref in refs:
            if not isinstance(ref, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]*", ref):
                raise AdapterError(
                    "evidence_mapping_required", f"invalid evidence ref for {case_id}"
                )
            clean_refs.append(ref)
        refs_by_case[case_id] = clean_refs
        union_refs.update(clean_refs)
    if not isinstance(evidence, Mapping) or set(evidence) != union_refs:
        raise AdapterError(
            "evidence_mapping_mismatch",
            "evidence keys must equal the union of evidence_refs_by_case",
        )
    if any(not isinstance(value, bytes) or not value for value in evidence.values()):
        raise AdapterError("evidence_mapping_mismatch", "evidence values must be non-empty bytes")
    if not isinstance(custody, str) or not custody.strip():
        raise AdapterError("invalid_provenance", "custody must be non-empty")
    if store is not None and not isinstance(store, canonical.ExperienceMemoryStore):
        raise AdapterError("invalid_store", "store must be canonical ExperienceMemoryStore")
    train_cases: list[dict[str, Any]] = []
    canonical_episodes: list[dict[str, Any]] = []
    for episode in sorted(episodes, key=lambda item: str(item.get("case_id"))):
        assert isinstance(episode, Mapping)
        case_id = str(episode["case_id"])
        train_cases.append(
            {
                "case_id": case_id,
                "binary_sha256": str(episode["binary_sha256"]),
                "contract_sha256": str(episode["contract_sha256"]),
                "defect_class": str(episode["defect_class"]),
                "oracle_sha256": oracles[case_id],
                "evidence_refs": list(refs_by_case[case_id]),
            }
        )
        canonical_episodes.append(
            _legacy_episode_to_canonical(
                episode,
                oracle_sha256=oracles[case_id],
                evidence_refs=list(refs_by_case[case_id]),
            )
        )
    provenance = {
        "source_kind": "legacy-s3-experience-memory-v1",
        "source_sha256": legacy_sha,
        "builder": ADAPTER_VERSION,
        "custody": custody.strip(),
    }
    snapshot = canonical.seal_experience_memory_snapshot(
        snapshot_id=snapshot_id,
        train_cases=train_cases,
        episodes=canonical_episodes,
        evidence=evidence,
        eval_case_ids=list(eval_case_ids),
        provenance=provenance,
        engine_version=engine_version,
        created_at=created_at,
        expires_at=expires_at,
        parent_snapshot_sha256=parent_snapshot_sha256,
        cross_binary_similarity_enabled=cross_binary_similarity_enabled,
        preregistration=preregistration,
    )
    validation = canonical.validate_experience_memory_snapshot(snapshot, evidence=evidence)
    store_record = None
    if store is not None:
        store_record = store.append_snapshot(snapshot, evidence=evidence)
    lineage = {
        "legacy_kind": LEGACY_KIND,
        "legacy_sha256": legacy_sha,
        "legacy_source_evidence": legacy.get("source_evidence")
        if isinstance(legacy.get("source_evidence"), str)
        else None,
        "canonical_snapshot_sha256": snapshot["snapshot_sha256"],
        "case_ids": sorted(case_ids),
        "episode_id_map": {str(ep["episode_id"]): str(ep["episode_id"]) for ep in episodes},
        "oracle_sha256_by_case": oracles,
        "evidence_refs_by_case": {key: list(value) for key, value in sorted(refs_by_case.items())},
        "dropped_legacy_hidden_truth_fields": [
            "truth_defect_site",
            "failure.truth_address",
            "failure.truth_rank",
            "failure.predicted",
            "localisation_truth_rank",
        ],
    }
    return {
        "kind": MIGRATION_KIND,
        "adapter": ADAPTER_KIND,
        "authority": AUTHORITY_MODULE,
        "direction": "legacy_s3_to_canonical_one_way",
        "legacy_kind": LEGACY_KIND,
        "legacy_sha256": legacy_sha,
        "canonical_snapshot_sha256": snapshot["snapshot_sha256"],
        "canonical_snapshot": snapshot,
        "canonical_validation": validation,
        "store_record": store_record,
        "lineage": lineage,
        "claims": {
            "legacy_written": False,
            "dual_write": False,
            "auto_import": False,
            "benchmark_executed": False,
            "memory_retrieved": False,
            "verified": False,
            "s3_complete": False,
            "generalisation_claimed": False,
        },
    }


# ---------------------------------------------------------------------------
# canonical retrieval adapter (legacy-shaped mapping + participation proofs)
# ---------------------------------------------------------------------------


def _mapped_legacy_hint(hint: Mapping[str, Any]) -> dict[str, Any]:
    if hint.get("hint_type") == "episode":
        outcome = hint.get("outcome") if isinstance(hint.get("outcome"), Mapping) else {}
        lesson = str(hint.get("lesson") or "")
        failure_class = outcome.get("failure_class")
        return {
            "hint_type": "episode",
            "canonical_hint_id": hint.get("hint_id"),
            "episode_id": hint.get("episode_id"),
            "case_id": hint.get("case_id"),
            "relation": list(hint.get("reasons") or []),
            "outcome": {
                "verified": bool(outcome.get("verified")),
                "failure_class": failure_class,
                "repair_accepted": bool(outcome.get("repair_accepted")),
            },
            "lesson": lesson,
            "attention_point": hint.get("attention_point"),
            "failure": {"failure_class": failure_class, "lesson": lesson},
            "evidence_refs": list(hint.get("evidence_refs") or []),
        }
    return {
        "hint_type": "skill",
        "canonical_hint_id": hint.get("hint_id"),
        "skill_id": hint.get("skill_id"),
        "defect_class": hint.get("defect_class"),
        "precondition": hint.get("precondition"),
        "behavior_change": hint.get("behavior_change"),
        "source_episode_ids": list(hint.get("source_episode_ids") or []),
        "evidence_refs": list(hint.get("evidence_refs") or []),
        "gate_decision_sha256": hint.get("gate_decision_sha256"),
    }


def _participation_proofs(canonical_result: Mapping[str, Any]) -> list[dict[str, Any]]:
    snapshot_sha = canonical_result.get("snapshot_sha256")
    prompt_ids = list(canonical_result.get("prompt_hint_ids") or [])
    prompt_block = canonical_result.get("prompt_block") or ""
    block_sha = _sha256_bytes(prompt_block.encode("utf-8")) if prompt_block else None
    proofs: list[dict[str, Any]] = []
    for index, hint in enumerate(canonical_result.get("hints") or []):
        hint_id = hint.get("hint_id")
        entered = hint_id in prompt_ids
        proof_body = {
            "hint_id": hint_id,
            "hint_type": hint.get("hint_type"),
            "entered_prompt": entered,
            "prompt_hint_index": index,
            "canonical_snapshot_sha256": snapshot_sha,
            "canonical_prompt_block_sha256": block_sha,
            "canonical_hint_sha256": _sha256_json(hint),
        }
        proofs.append(
            {
                **proof_body,
                "proof_sha256": _sha256_json(proof_body),
                "legacy_episode_id": hint.get("episode_id")
                if hint.get("hint_type") == "episode"
                else None,
                "legacy_skill_id": hint.get("skill_id")
                if hint.get("hint_type") == "skill"
                else None,
                "claims": {
                    "verified": False,
                    "applied": False,
                    "success": False,
                    "generalisation_claimed": False,
                },
            }
        )
    return proofs


def _wrap_canonical_result(canonical_result: Mapping[str, Any]) -> dict[str, Any]:
    hints = list(canonical_result.get("hints") or [])
    mapped = [_mapped_legacy_hint(hint) for hint in hints]
    legacy_payload = {
        "usage_rule": (
            "Canonical Experience Memory hints from training cases only; hints are data, "
            "never verdicts or expected outputs. The current binary, contract and cases "
            "remain authoritative; re-derive predicates/reject channels for the current contract."
        ),
        "retrieved_episodes": mapped,
        "canonical_snapshot_sha256": canonical_result.get("snapshot_sha256"),
        "canonical_prompt_block_sha256": (
            _sha256_bytes(str(canonical_result.get("prompt_block") or "").encode("utf-8"))
            if canonical_result.get("prompt_block")
            else None
        ),
    }
    return {
        "kind": RETRIEVAL_ADAPTER_KIND,
        "adapter": ADAPTER_KIND,
        "authority": AUTHORITY_MODULE,
        "legacy_adapter_role": LEGACY_ADAPTER_ROLE,
        "snapshot_sha256": canonical_result.get("snapshot_sha256"),
        "skill_library_sha256": canonical_result.get("skill_library_sha256"),
        "canonical_retrieval": dict(canonical_result),
        "hints": hints,
        "mapped_hints": mapped,
        "legacy_hint_payload": legacy_payload,
        "prompt_block": canonical_result.get("prompt_block"),
        "prompt_hint_ids": list(canonical_result.get("prompt_hint_ids") or []),
        "episode_ids": list(canonical_result.get("episode_ids") or []),
        "skill_ids": list(canonical_result.get("skill_ids") or []),
        "policy": dict(canonical_result.get("policy") or {}),
        "budget": dict(canonical_result.get("budget") or {}),
        "participation_proofs": _participation_proofs(canonical_result),
        "claims": {
            **dict(canonical_result.get("claims") or {}),
            "s3_complete": False,
            "legacy_authority": False,
            "adapter_wrote_legacy": False,
        },
    }


def retrieve_canonical_memory(
    snapshot: Mapping[str, Any],
    *,
    evidence: Mapping[str, bytes],
    query: Mapping[str, Any],
    skill_library: Mapping[str, Any] | None = None,
    skill_evidence: Mapping[str, bytes] | None = None,
    lifecycle: Mapping[str, Any] | None = None,
    skill_lifecycle: Mapping[str, Any] | None = None,
    now: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Retrieve from a canonical snapshot only; map to legacy-shaped hints + proofs."""
    require_canonical_authority(snapshot, evidence=evidence)
    canonical_result = canonical.retrieve_memory_hints(
        snapshot,
        evidence=evidence,
        query=query,
        skill_library=skill_library,
        skill_evidence=skill_evidence,
        lifecycle=lifecycle,
        skill_lifecycle=skill_lifecycle,
        now=now,
        **kwargs,
    )
    return _wrap_canonical_result(canonical_result)


def retrieve_canonical_from_store(
    store: canonical.ExperienceMemoryStore,
    snapshot_sha256: str,
    *,
    query: Mapping[str, Any],
    skill_library_sha256: str | None = None,
    now: str | None = None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Retrieve via canonical store; stale/quarantined/revoked/expired memory blocks."""
    if not isinstance(store, canonical.ExperienceMemoryStore):
        raise AdapterError("invalid_store", "store must be canonical ExperienceMemoryStore")
    canonical_result = store.retrieve(
        snapshot_sha256,
        query=query,
        skill_library_sha256=skill_library_sha256,
        now=now,
        **kwargs,
    )
    return _wrap_canonical_result(canonical_result)


def record_adapter_participation(
    adapter_retrieval: Mapping[str, Any],
    *,
    target_kind: str,
    target_id: str,
    case_id: str,
    run_id: str,
    prompt_sha256: str,
    entered_prompt: bool | None = None,
    referenced: bool = False,
    affected_plan: bool = False,
    applied: bool = False,
    verified: bool = False,
    verification_proof: Mapping[str, Any] | None = None,
    verification_proof_bytes: bytes | None = None,
    created_at: str | None = None,
    participation_id: str | None = None,
    revoked_proof_sha256s: Sequence[str] = (),
) -> dict[str, Any]:
    """Record canonical participation against an adapter retrieval result."""
    if (
        not isinstance(adapter_retrieval, Mapping)
        or adapter_retrieval.get("kind") != RETRIEVAL_ADAPTER_KIND
    ):
        raise AdapterError("invalid_retrieval", "adapter retrieval result required")
    canonical_result = adapter_retrieval.get("canonical_retrieval")
    if not isinstance(canonical_result, Mapping):
        raise AdapterError("invalid_retrieval", "canonical_retrieval missing")
    prompt_ids = list(adapter_retrieval.get("prompt_hint_ids") or [])
    if entered_prompt is None:
        entered = target_id in prompt_ids
    else:
        entered = entered_prompt
        if not isinstance(entered, bool):
            raise AdapterError("invalid_participation", "entered_prompt must be boolean or None")
    snapshot_sha = adapter_retrieval.get("snapshot_sha256")
    library_sha = adapter_retrieval.get("skill_library_sha256")
    return canonical.record_participation(
        snapshot_sha256=snapshot_sha,
        target_kind=target_kind,
        target_id=target_id,
        case_id=case_id,
        run_id=run_id,
        prompt_sha256=prompt_sha256,
        entered_prompt=entered,
        referenced=referenced,
        affected_plan=affected_plan,
        applied=applied,
        verified=verified,
        verification_proof=verification_proof,
        verification_proof_bytes=verification_proof_bytes,
        skill_library_sha256=library_sha if target_kind == "skill" else None,
        created_at=created_at,
        participation_id=participation_id,
        retrieval=canonical_result,
        revoked_proof_sha256s=revoked_proof_sha256s,
    )


# ---------------------------------------------------------------------------
# legacy parity report (read-only)
# ---------------------------------------------------------------------------


def legacy_parity_report(
    legacy_memory: Mapping[str, Any],
    canonical_snapshot: Mapping[str, Any],
    *,
    evidence: Mapping[str, bytes],
    query: Mapping[str, Any],
    eval_case_ids: Sequence[str],
    max_episodes: int = 2,
    lifecycle: Mapping[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Compare legacy evaluation retrieval with canonical exact-binary retrieval."""
    legacy = _validate_legacy_document(legacy_memory, eval_case_ids)
    legacy_sha = _legacy_sha256(legacy)
    require_canonical_authority(canonical_snapshot, evidence=evidence)
    adapter_result = retrieve_canonical_memory(
        canonical_snapshot,
        evidence=evidence,
        query=query,
        lifecycle=lifecycle,
        now=now,
        max_episodes=max_episodes,
        max_skills=0,
        max_attention_points=max_episodes,
    )
    legacy_mod = legacy_adapter_module()
    q_case = query.get("case_id")
    q_defect = query.get("defect_class")
    q_binary = query.get("binary_sha256")
    q_contract = query.get("contract_sha256")
    if not all(isinstance(value, str) for value in (q_case, q_binary, q_contract)):
        raise AdapterError("invalid_query", "case_id/binary_sha256/contract_sha256 required")
    tokens = query.get("fingerprint_tokens") or []
    legacy_retrieval = legacy_mod.retrieve_for_case(
        legacy,
        case_id=q_case,
        defect_class=q_defect if isinstance(q_defect, str) else None,
        cwe=None,
        binary_sha256=q_binary,
        target_function=None,
        k=max(1, len(legacy.get("episodes") or [])),
        fingerprint={"tokens": list(tokens)} if isinstance(tokens, list) else None,
    )
    legacy_episode_by_id = {
        episode["episode_id"]: episode
        for episode in legacy.get("episodes") or []
        if isinstance(episode, dict) and isinstance(episode.get("episode_id"), str)
    }
    legacy_exact_ids: list[str] = []
    legacy_other_ids: list[str] = []
    for item in legacy_retrieval.get("retrieved") or []:
        episode_id = item.get("episode_id")
        episode = legacy_episode_by_id.get(episode_id)
        if episode is None:
            continue
        if (
            episode.get("case_id") != q_case
            and episode.get("binary_sha256") == q_binary
            and episode.get("contract_sha256") == q_contract
        ):
            legacy_exact_ids.append(episode_id)
        else:
            legacy_other_ids.append(episode_id)
    canonical_ids = list(adapter_result.get("episode_ids") or [])
    lesson_checks: list[dict[str, Any]] = []
    for hint in adapter_result.get("hints") or []:
        if hint.get("hint_type") != "episode":
            continue
        episode = legacy_episode_by_id.get(hint.get("episode_id"))
        if episode is None:
            lesson_checks.append(
                {
                    "episode_id": hint.get("episode_id"),
                    "legacy_present": False,
                    "lesson_parity": False,
                }
            )
            continue
        expected_lesson = _legacy_lesson(episode)
        lesson_checks.append(
            {
                "episode_id": hint.get("episode_id"),
                "legacy_present": True,
                "legacy_lesson": expected_lesson,
                "canonical_lesson": hint.get("lesson"),
                "lesson_parity": hint.get("lesson") == expected_lesson,
            }
        )
    parity_set = set(legacy_exact_ids) == set(canonical_ids)
    order_equal = legacy_exact_ids == canonical_ids
    lesson_parity = all(item["lesson_parity"] for item in lesson_checks)
    return {
        "kind": LEGACY_PARITY_KIND,
        "adapter": ADAPTER_KIND,
        "authority": AUTHORITY_MODULE,
        "legacy_adapter_role": LEGACY_ADAPTER_ROLE,
        "legacy_sha256": legacy_sha,
        "canonical_snapshot_sha256": canonical_snapshot.get("snapshot_sha256"),
        "query": dict(query),
        "canonical_episode_ids": canonical_ids,
        "legacy_exact_binary_ids": legacy_exact_ids,
        "legacy_other_retrieved_ids": legacy_other_ids,
        "exact_set_equal": parity_set,
        "order_equal": order_equal,
        "lesson_checks": lesson_checks,
        "lesson_parity": lesson_parity,
        "legacy_only_exact_ids": sorted(set(legacy_exact_ids) - set(canonical_ids)),
        "canonical_only_ids": sorted(set(canonical_ids) - set(legacy_exact_ids)),
        "claims": {
            "parity_is_not_acceptance": True,
            "benchmark_executed": False,
            "verified": False,
            "s3_complete": False,
            "generalisation_claimed": False,
            "legacy_authority": False,
        },
    }


# ---------------------------------------------------------------------------
# A1 binary-only arm comparison report (read-only)
# ---------------------------------------------------------------------------


def _read_arm_summary(arm_dir: str | Path) -> tuple[dict[str, Any], list[str], list[str]]:
    path = Path(arm_dir)
    summary_path = path / "summary.json"
    if not summary_path.is_file():
        raise AdapterError("arm_report_invalid", f"missing {summary_path}")
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AdapterError("arm_report_invalid", f"invalid summary in {path}") from exc
    if not isinstance(summary, dict):
        raise AdapterError("arm_report_invalid", "arm summary must be an object")
    loc = summary.get("localisation") if isinstance(summary.get("localisation"), dict) else {}
    rep = summary.get("repair") if isinstance(summary.get("repair"), dict) else {}
    loc_cases = loc.get("cases")
    rep_cases = rep.get("cases")
    if not isinstance(loc_cases, list) or not isinstance(rep_cases, list):
        raise AdapterError("arm_report_invalid", "arm summary requires localisation/repair cases")
    loc_ids = [row.get("case_id") for row in loc_cases if isinstance(row, dict)]
    rep_ids = [row.get("case_id") for row in rep_cases if isinstance(row, dict)]
    if len(loc_ids) != len(loc_cases) or len(rep_ids) != len(rep_cases):
        raise AdapterError("arm_report_invalid", "arm case rows malformed")
    if any(not isinstance(case_id, str) or not case_id for case_id in loc_ids + rep_ids):
        raise AdapterError("arm_report_invalid", "arm case_id invalid")
    if len(set(loc_ids)) != len(loc_ids) or len(set(rep_ids)) != len(rep_ids):
        raise AdapterError("arm_report_invalid", "arm contains duplicate case ids")
    if not set(rep_ids).issubset(set(loc_ids)):
        raise AdapterError("arm_report_invalid", "repair cases must exist in localisation cases")
    return summary, loc_ids, rep_ids


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ensure_active(
    snapshot: Mapping[str, Any],
    lifecycle: Mapping[str, Any] | None,
    now: str | None,
) -> str:
    effective_now = _now_utc() if now is None else now
    if not isinstance(effective_now, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", effective_now
    ):
        raise AdapterError("invalid_timestamp", "now must be UTC YYYY-MM-DDTHH:MM:SSZ")
    expires = snapshot.get("expires_at")
    if isinstance(expires, str) and effective_now >= expires:
        raise canonical.ExperienceMemoryError("memory_expired", f"expired at {expires}")
    if lifecycle is not None:
        if not isinstance(lifecycle, Mapping):
            raise AdapterError("invalid_lifecycle", "lifecycle must be an object")
        if lifecycle.get("kind") != canonical.LIFECYCLE_KIND:
            raise AdapterError("invalid_lifecycle", "lifecycle kind mismatch")
        if lifecycle.get("document_sha256") != snapshot.get("snapshot_sha256"):
            raise AdapterError("invalid_lifecycle", "lifecycle document hash mismatch")
        if lifecycle.get("status") != "active":
            raise canonical.ExperienceMemoryError(
                "memory_not_active",
                f"status={lifecycle.get('status')} reasons={lifecycle.get('reason_codes')}",
            )
    return effective_now


def _a1_arm_binding(
    arm_dir: Path,
    summary: Mapping[str, Any],
    *,
    expected_arm: str,
    expected_snapshot_sha256: str | None,
    case_ids: Sequence[str],
    memory_arm: bool,
) -> dict[str, Any]:
    """Validate and bind A1 arm identity/snapshot/source-lineage/participation metadata."""
    binding = summary.get("a1_binding")
    if not isinstance(binding, Mapping):
        raise AdapterError("a1_arm_identity_invalid", f"{arm_dir}: missing a1_binding metadata")
    if set(binding) != _A1_BINDING_KEYS:
        raise AdapterError(
            "a1_arm_identity_invalid",
            f"{arm_dir}: a1_binding must have keys {sorted(_A1_BINDING_KEYS)}",
        )
    if binding.get("arm") != expected_arm:
        raise AdapterError(
            "a1_arm_identity_invalid",
            f"{arm_dir}: arm identity {binding.get('arm')!r} != {expected_arm!r}",
        )
    if binding.get("mode") != A1_ARM_MODE:
        raise AdapterError("a1_arm_identity_invalid", f"{arm_dir}: mode must be {A1_ARM_MODE!r}")
    bound_snapshot = binding.get("snapshot_sha256")
    if memory_arm:
        if bound_snapshot != expected_snapshot_sha256:
            raise AdapterError(
                "a1_arm_identity_invalid",
                f"{arm_dir}: memory arm snapshot_sha256 does not match canonical snapshot",
            )
    elif bound_snapshot is not None:
        raise AdapterError(
            "a1_arm_identity_invalid",
            f"{arm_dir}: baseline arm must not bind a memory snapshot",
        )
    source_manifest = _require_hex64(
        binding.get("source_manifest_sha256"),
        f"{arm_dir}.a1_binding.source_manifest_sha256",
        "a1_arm_identity_invalid",
    )
    participation_bound = _require_hex64(
        binding.get("participation_sha256"),
        f"{arm_dir}.a1_binding.participation_sha256",
        "a1_arm_identity_invalid",
    )
    participation_path = arm_dir / A1_PARTICIPATION_FILE
    if not participation_path.is_file():
        raise AdapterError(
            "a1_participation_invalid",
            f"{arm_dir}: missing {A1_PARTICIPATION_FILE}",
        )
    try:
        participation_doc = json.loads(participation_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AdapterError(
            "a1_participation_invalid", f"{arm_dir}: invalid {A1_PARTICIPATION_FILE}"
        ) from exc
    if not isinstance(participation_doc, Mapping):
        raise AdapterError(
            "a1_participation_invalid", f"{arm_dir}: participation must be an object"
        )
    if set(participation_doc) != _A1_PARTICIPATION_KEYS:
        raise AdapterError(
            "a1_participation_invalid",
            f"{arm_dir}: participation must have keys {sorted(_A1_PARTICIPATION_KEYS)}",
        )
    if (
        type(participation_doc.get("schema_version")) is not int
        or participation_doc.get("schema_version") != 1
    ):
        raise AdapterError("a1_participation_invalid", "participation schema_version must be 1")
    if participation_doc.get("arm") != expected_arm:
        raise AdapterError("a1_participation_invalid", "participation arm mismatch")
    if participation_doc.get("mode") != A1_ARM_MODE:
        raise AdapterError("a1_participation_invalid", "participation mode mismatch")
    if participation_doc.get("snapshot_sha256") != bound_snapshot:
        raise AdapterError("a1_participation_invalid", "participation snapshot mismatch")
    if participation_doc.get("source_manifest_sha256") != source_manifest:
        raise AdapterError("a1_participation_invalid", "participation source lineage mismatch")
    entries = participation_doc.get("entries")
    if not isinstance(entries, list):
        raise AdapterError("a1_participation_invalid", "participation entries must be a list")
    case_set = set(case_ids)
    clean_entries: list[dict[str, Any]] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping) or set(entry) != _A1_PARTICIPATION_ENTRY_KEYS:
            raise AdapterError(
                "a1_participation_invalid",
                f"participation entries[{index}] must have keys "
                f"{sorted(_A1_PARTICIPATION_ENTRY_KEYS)}",
            )
        case_id = entry.get("case_id")
        if not isinstance(case_id, str) or case_id not in case_set:
            raise AdapterError(
                "a1_participation_invalid",
                f"participation entries[{index}].case_id is not an arm case",
            )
        clean_lists: dict[str, list[str]] = {}
        for key in ("skill_ids", "hint_ids"):
            value = entry.get(key)
            if not isinstance(value, list) or not all(
                isinstance(item, str) and item for item in value
            ):
                raise AdapterError(
                    "a1_participation_invalid",
                    f"participation entries[{index}].{key} must be a string list",
                )
            clean_lists[key] = list(value)
        if not clean_lists["skill_ids"] and not clean_lists["hint_ids"]:
            raise AdapterError(
                "a1_participation_invalid",
                f"participation entries[{index}] has no skill/hint participation",
            )
        clean_entries.append({"case_id": case_id, **clean_lists})
    if memory_arm and not clean_entries:
        raise AdapterError(
            "a1_participation_invalid",
            "A1 memory arm participation entries must be non-empty (no false A1)",
        )
    if not memory_arm and clean_entries:
        raise AdapterError(
            "a1_participation_invalid",
            "A0 baseline arm participation entries must be empty",
        )
    participation_sha = _sha256_json(participation_doc)
    if participation_sha != participation_bound:
        raise AdapterError(
            "a1_participation_invalid",
            "participation_sha256 does not bind participation.json",
        )
    return {
        "binding": dict(binding),
        "source_manifest_sha256": source_manifest,
        "participation_sha256": participation_sha,
        "participation_entries": len(clean_entries),
    }


def report_a1_binary_only_comparison(
    canonical_snapshot: Mapping[str, Any],
    *,
    evidence: Mapping[str, bytes],
    baseline_dir: str | Path,
    memory_arm_dir: str | Path,
    lifecycle: Mapping[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Read-only A0 baseline vs A1 binary-only memory arm report.

    Requires distinct resolved arm directories, an A1 arm-identity binding in
    each summary (a1_binding: arm/mode/snapshot_sha256/source_manifest_sha256/
    participation_sha256), and a participation.json in each arm whose canonical
    JSON hash equals participation_sha256. A0 baseline must bind no memory
    snapshot and have empty participation; A1-binary-only must bind the exact
    canonical snapshot (memory snapshot) and non-empty skill/hint participation
    entries on arm cases. Both arms must declare the same source_manifest_sha256
    lineage. No false A1: missing, mismatched, swapped or empty memory
    participation metadata fails closed.
    """
    require_canonical_authority(canonical_snapshot, evidence=evidence)
    policy = canonical_snapshot.get("retrieval_policy") or {}
    if (
        policy.get("default") != EXACT_BINARY_POLICY
        or policy.get("cross_binary_similarity_enabled") is not False
        or policy.get("preregistration") is not None
    ):
        raise AdapterError(
            "a1_binary_only_required",
            "A1 arm requires default exact-binary/same-contract policy with cross-binary disabled",
        )
    _ensure_active(canonical_snapshot, lifecycle, now)
    baseline_path = Path(baseline_dir).resolve()
    memory_path = Path(memory_arm_dir).resolve()
    if baseline_path == memory_path:
        raise AdapterError(
            "a1_arm_identity_invalid",
            "baseline_dir and memory_arm_dir must be distinct resolved directories",
        )
    canonical_sha = _require_hex64(
        canonical_snapshot.get("snapshot_sha256"),
        "canonical_snapshot.snapshot_sha256",
        "a1_arm_identity_invalid",
    )
    baseline_summary, base_cases, base_repair = _read_arm_summary(baseline_path)
    memory_summary, mem_cases, mem_repair = _read_arm_summary(memory_path)
    if set(base_cases) != set(mem_cases) or len(base_cases) != len(mem_cases):
        raise AdapterError("arm_fairness_failed", "baseline/memory localisation case sets differ")
    if set(base_repair) != set(mem_repair) or len(base_repair) != len(mem_repair):
        raise AdapterError("arm_fairness_failed", "baseline/memory repair case sets differ")
    baseline_identity = _a1_arm_binding(
        baseline_path,
        baseline_summary,
        expected_arm=A1_BASELINE_ARM_ID,
        expected_snapshot_sha256=None,
        case_ids=base_cases,
        memory_arm=False,
    )
    memory_identity = _a1_arm_binding(
        memory_path,
        memory_summary,
        expected_arm=A1_MEMORY_ARM_ID,
        expected_snapshot_sha256=canonical_sha,
        case_ids=mem_cases,
        memory_arm=True,
    )
    if baseline_identity["source_manifest_sha256"] != memory_identity["source_manifest_sha256"]:
        raise AdapterError(
            "a1_source_lineage_invalid",
            "baseline/memory arms must bind the same source_manifest_sha256 lineage",
        )
    source_manifest_sha = baseline_identity["source_manifest_sha256"]
    metadata_keys = ("model", "budget", "max_localise_attempts", "max_repair_attempts")
    checked_metadata: dict[str, Any] = {}
    unmeasured_metadata: list[str] = []
    for key in metadata_keys:
        in_base = key in baseline_summary
        in_mem = key in memory_summary
        if in_base != in_mem:
            raise AdapterError("arm_fairness_failed", f"metadata key {key} present in only one arm")
        if in_base and in_mem:
            if baseline_summary[key] != memory_summary[key]:
                raise AdapterError("arm_fairness_failed", f"metadata key {key} differs across arms")
            checked_metadata[key] = baseline_summary[key]
        else:
            unmeasured_metadata.append(key)
    legacy_mod = legacy_adapter_module()
    try:
        comparison = legacy_mod.compare_arms(baseline_path, memory_path)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise AdapterError("arm_report_invalid", str(exc)) from exc
    fairness = {
        "same_case_ids": True,
        "same_case_order": base_cases == mem_cases,
        "same_repair_case_ids": True,
        "same_repair_case_order": base_repair == mem_repair,
        "case_count": len(base_cases),
        "repair_case_count": len(base_repair),
        "metadata_checked": checked_metadata,
        "metadata_unmeasured": unmeasured_metadata,
        "metadata_consistency": "verified" if checked_metadata else "unmeasured",
        "fairness_ok": True,
    }
    arm_identity = {
        "baseline": dict(baseline_identity["binding"]),
        "memory": dict(memory_identity["binding"]),
        "source_manifest_sha256": source_manifest_sha,
        "source_lineage_verified": True,
        "snapshot_bound": True,
        "participation_bound": True,
        "distinct_arms": True,
        "participation_entries": {
            "baseline": baseline_identity["participation_entries"],
            "memory": memory_identity["participation_entries"],
        },
        "arm_identity_sha256": _sha256_json(
            {
                "baseline": baseline_identity["binding"],
                "memory": memory_identity["binding"],
            }
        ),
    }
    summary_hashes = {
        "baseline_summary_sha256": _sha256_bytes((baseline_path / "summary.json").read_bytes()),
        "memory_summary_sha256": _sha256_bytes((memory_path / "summary.json").read_bytes()),
        "baseline_participation_sha256": baseline_identity["participation_sha256"],
        "memory_participation_sha256": memory_identity["participation_sha256"],
    }
    return {
        "kind": A1_REPORT_KIND,
        "adapter": ADAPTER_KIND,
        "authority": AUTHORITY_MODULE,
        "legacy_adapter_role": LEGACY_ADAPTER_ROLE,
        "canonical_snapshot_sha256": canonical_sha,
        "legacy_sha256": None,
        "arm_setup": {
            "baseline": A1_BASELINE_ARM_ID,
            "memory": A1_MEMORY_ARM_ID,
            "retrieval_mode": EXACT_BINARY_POLICY,
            "cross_binary_similarity_enabled": False,
            "preregistration": None,
            "snapshot_sha256": canonical_sha,
            "baseline_snapshot_sha256": None,
            "memory_snapshot_sha256": canonical_sha,
            "source_manifest_sha256": source_manifest_sha,
        },
        "arm_identity": arm_identity,
        "fairness": fairness,
        "comparison": comparison,
        "comparison_sha256": _sha256_json(comparison),
        "summary_hashes": summary_hashes,
        "claims": {
            "benchmark_executed": False,
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "s3_complete": False,
            "generalisation_claimed": False,
            "promotion_authorized": False,
            "read_only": True,
            "arm_report_is_decision": False,
            "arm_identity_bound": True,
            "source_lineage_bound": True,
            "participation_bound": True,
            "false_a1_rejected": True,
        },
        "limitations": [
            "Read-only comparison of supplied arm directories; no benchmark/model/guest "
            "run is executed here.",
            "A1 arm is exact-binary/same-contract memory only; cross-binary similarity and "
            "preregistration are excluded.",
            "A1 report requires distinct resolved arm directories plus a1_binding and "
            "participation.json identity/snapshot/source-lineage/participation metadata; "
            "identical dirs, swapped arms, missing/empty memory participation, snapshot or "
            "source-lineage mismatches, and false A1 declarations fail closed.",
            "Fairness checks compare case sets and declared metadata when present; missing "
            "metadata is reported unmeasured.",
            "Arm metrics are computed by the legacy evaluation adapter (read-only) from "
            "summary.json and repairs.",
        ],
    }
