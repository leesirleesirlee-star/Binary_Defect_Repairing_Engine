"""Canonical Experience Memory / Skill Library authority (SE-04, module:evolve).

This module is the single persistence/validation/retrieval authority for
`ExperienceMemorySnapshotV1` and `SkillLibraryV1`.  The benchmark
S3 helper `benchmark/b-line/tools/experience_memory.py` (legacy kind
`s3-experience-memory-v1`) is an evaluation adapter/harness only and is
NOT a second production authority; see `ADAPTER_BOUNDARY` below and the
adapter contract in this docstring.  This PR does not edit benchmark tools or
repair_path.py; the integration boundary is documented for a later adapter PR.

Design boundaries
-----------------
- Snapshot: train case ids, binary/contract/oracle SHA-256, defect classes,
  engine/schema version, provenance, created_at/expires_at, parent snapshot
  hash, evaluation-set exclusion, evidence refs/SHA-256/byte-length for every
  referenced file, retrieval policy, hidden-truth marker false, and a canonical
  `snapshot_sha256`.
- Skill library: canonical `SkillLibraryV1` with accepted gate-approved
  skills, exact binary/contract scope, source episode/evidence bindings,
  provenance/engine/schema/created_at/expiry/parent library hash, evidence
  file metadata, retrieval policy and `library_sha256`.  Sealing and storage
  require the full source snapshot; store loads require that snapshot to exist
  and validate.  Each accepted skill must hash-bind a canonical
  `SkillGateDecisionV1` evidence artifact whose fields match the skill scope,
  source snapshot and source episode ids.
- Append-only store: snapshots, skill libraries, lifecycle events and
  participation records are recorded in a hash-chained `index.jsonl`;
  snapshots/libraries/evidence/proofs/participation files are immutable and
  never overwritten.  Immutable files are written through a temp-file +
  fsync + atomic no-overwrite publish + parent-directory fsync; the index is
  replaced atomically only after canonical files are durable.  All stored
  files are bound by length and SHA-256.  The index ledger is authoritative;
  partial-tail repair preserves a valid unterminated record and removes only
  an incomplete tail (corruption beyond that fails closed).
- Retrieval default: exact binary SHA + same contract SHA only, same case
  excluded.  Cross-binary similarity is explicitly disabled unless the
  snapshot carries a preregistered experiment flag+ref and the caller passes
  the matching preregistration; it never proves correctness.
- Participation: `record_participation()` records whether a hint entered
  the prompt, was referenced, affected the plan, was applied, and was
  verified.  An unused hint can never be success; verified requires applied +
  entered prompt + a non-revoked verification proof.  Auto participation ids
  exclude `created_at` (and the record hash); same semantic content is
  idempotent, while an explicit key reused with different content conflicts.
  Store loads/replay verify the canonical record, proof file length/SHA,
  index projection and current lifecycle under the store lock.
- Lifecycle: schema/engine/contract/binary/oracle changes => stale; expiry =>
  expired; gate rejection/security advisory => quarantined; append-only
  lifecycle events can mark stale/expired/quarantined/revoked and any
  non-active state blocks retrieval.  Stored events, expiry and clock checks
  are always enforced; drift comparisons require the caller's current
  `lifecycle_context` and are not claimed when that context is omitted.
  No un-revoke/delete path exists.
- No hidden truth/training data: hidden-truth/expected-output/sealed/holdout/
  training-data keys are rejected fail-closed; evaluation cases are excluded
  from snapshot train cases and evidence.
- `repair_path.py` is untouched and remains default-off (enabled=False).
  SE-05 may wire this module only under an explicit experimental flag + gated
  snapshot + approved run config.

Legacy adapter boundary (documented, not modified here)
-------------------------------------------------------
`benchmark/b-line/tools/experience_memory.py` is an evaluation adapter /
benchmark harness, not the canonical persistence authority.  It must consume
`validate_experience_memory_snapshot`, `validate_skill_library`,
`retrieve_memory_hints`, `record_participation` and
`ExperienceMemoryStore` through their public APIs only; it must not write
or mutate canonical snapshots, skill libraries, indexes or participation
records.  Legacy `s3-experience-memory-v1` documents are not accepted as
canonical (kind mismatch); migration is explicit one-way re-sealing from
original evidence with train/eval exclusion and file hashes (no automatic
import and no silent dual-write).
"""

from __future__ import annotations

import fcntl
import functools
import hashlib
import json
import math
import os
import re
import tempfile
import threading
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SNAPSHOT_KIND = "ExperienceMemorySnapshotV1"
SKILL_LIBRARY_KIND = "SkillLibraryV1"
SNAPSHOT_SCHEMA_VERSION = 1
SKILL_LIBRARY_SCHEMA_VERSION = 1
VALIDATION_KIND = "ExperienceMemoryValidationV1"
SKILL_LIBRARY_VALIDATION_KIND = "SkillLibraryValidationV1"
LIFECYCLE_KIND = "ExperienceMemoryLifecycleV1"
RETRIEVAL_KIND = "ExperienceMemoryRetrievalV1"
PARTICIPATION_KIND = "MemoryParticipationV1"
INDEX_RECORD_KIND = "ExperienceMemoryIndexRecordV1"
DEFAULT_RETRIEVAL_MODE = "exact_binary_same_contract"
LEGACY_SNAPSHOT_KIND = "s3-experience-memory-v1"
HINT_BLOCK_KIND = "ExperienceMemoryHintBlockV1"
SKILL_GATE_DECISION_KIND = "SkillGateDecisionV1"
PARTICIPATION_ID_KIND = "MemoryParticipationIdV1"

ADAPTER_BOUNDARY: dict[str, Any] = {
    "canonical_module": "pipeline.evolve.experience_memory",
    "canonical_schemas": [SNAPSHOT_KIND, SKILL_LIBRARY_KIND],
    "legacy_adapter": "benchmark/b-line/tools/experience_memory.py",
    "legacy_snapshot_kind": LEGACY_SNAPSHOT_KIND,
    "legacy_role": "evaluation_adapter_only_not_authority",
    "dual_write": False,
    "automatic_import": False,
    "migration": "explicit_one_way_seal_from_original_evidence_with_train_eval_exclusion",
    "public_adapter_apis": [
        "validate_experience_memory_snapshot",
        "validate_skill_library",
        "retrieve_memory_hints",
        "record_participation",
        "evaluate_memory_lifecycle",
        "ExperienceMemoryStore",
    ],
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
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

_SNAPSHOT_KEYS = {
    "kind",
    "schema_version",
    "snapshot_id",
    "created_at",
    "expires_at",
    "parent_snapshot_sha256",
    "engine_version",
    "provenance",
    "train_cases",
    "defect_classes",
    "episodes",
    "evidence_files",
    "evaluation_exclusion",
    "retrieval_policy",
    "hidden_truth_included",
    "snapshot_sha256",
}
_TRAIN_CASE_KEYS = {
    "case_id",
    "binary_sha256",
    "contract_sha256",
    "defect_class",
    "oracle_sha256",
    "evidence_refs",
}
_EPISODE_KEYS = {
    "episode_id",
    "case_id",
    "binary_sha256",
    "contract_sha256",
    "defect_class",
    "oracle_sha256",
    "outcome",
    "hint",
    "evidence_refs",
    "fingerprint_tokens",
    "skill_ids",
}
_OUTCOME_KEYS = {"verified", "failure_class", "repair_accepted"}
_HINT_KEYS = {"lesson", "attention_point"}
_EVIDENCE_FILE_KEYS = {"ref", "sha256", "byte_length"}
_EVALUATION_EXCLUSION_KEYS = {"excluded_case_ids", "evaluation_set_sha256"}
_POLICY_KEYS = {"default", "cross_binary_similarity_enabled", "preregistration"}
_PREREG_KEYS = {"experiment_id", "ref", "sha256"}
_PROVENANCE_KEYS = {"source_kind", "source_sha256", "builder", "custody"}

_LIBRARY_KEYS = {
    "kind",
    "schema_version",
    "library_id",
    "created_at",
    "expires_at",
    "parent_library_sha256",
    "engine_version",
    "provenance",
    "source_snapshot_sha256",
    "skills",
    "evidence_files",
    "retrieval_policy",
    "hidden_truth_included",
    "library_sha256",
}
_SKILL_KEYS = {
    "skill_id",
    "defect_class",
    "binary_sha256",
    "contract_sha256",
    "precondition",
    "behavior_change",
    "source_episode_ids",
    "evidence_refs",
    "gate_status",
    "gate_decision_sha256",
}
_PARTICIPATION_KEYS = {
    "kind",
    "schema_version",
    "participation_id",
    "created_at",
    "snapshot_sha256",
    "skill_library_sha256",
    "target_kind",
    "target_id",
    "case_id",
    "run_id",
    "prompt_sha256",
    "entered_prompt",
    "referenced",
    "affected_plan",
    "applied",
    "verified",
    "verification_proof",
    "success",
    "unused",
    "record_sha256",
}
_PROOF_KEYS = {"proof_ref", "proof_sha256"}
_SKILL_GATE_DECISION_KEYS = {
    "kind",
    "schema_version",
    "skill_id",
    "defect_class",
    "binary_sha256",
    "contract_sha256",
    "source_snapshot_sha256",
    "source_episode_ids",
    "decision",
}


class ExperienceMemoryError(ValueError):
    """Fail-closed memory error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


# ---------------------------------------------------------------------------
# primitive checks / hashing
# ---------------------------------------------------------------------------


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_domain(kind: str, payload: Mapping[str, Any], hash_field: str) -> str:
    body = {key: value for key, value in payload.items() if key != hash_field}
    data = (kind + "\n").encode("utf-8") + _canonical_json(body).encode("utf-8")
    return _sha256(data)


def _require_exact_keys(value: Any, keys: set[str], field: str, code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ExperienceMemoryError(code, f"{field} must be an object")
    if set(value.keys()) != keys:
        missing = sorted(keys - set(value.keys()))
        extra = sorted(set(value.keys()) - keys)
        raise ExperienceMemoryError(
            code, f"{field} keys mismatch (missing={missing}, extra={extra})"
        )
    return value


def _require_str(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not value.strip():
        raise ExperienceMemoryError(code, f"{field} must be a non-empty string")
    return value


def _require_slug(value: Any, field: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise ExperienceMemoryError(code, f"{field} must be a valid slug")
    return value


def _require_hex64(value: Any, field: str, code: str = "invalid_hash") -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ExperienceMemoryError(code, f"{field} must be 64 lowercase hex")
    return value


def _require_nonzero_hex64(value: Any, field: str, code: str = "invalid_hash") -> str:
    checked = _require_hex64(value, field, code)
    if checked == "0" * 64:
        raise ExperienceMemoryError(code, f"{field} must not be all-zero")
    return checked


def _require_bool(value: Any, field: str, code: str = "invalid_bool") -> bool:
    if not isinstance(value, bool):
        raise ExperienceMemoryError(code, f"{field} must be a boolean")
    return value


def _require_int(value: Any, field: str, code: str = "invalid_int", *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ExperienceMemoryError(code, f"{field} must be an int >= {minimum}")
    return value


def _require_utc(value: Any, field: str, code: str = "invalid_timestamp") -> str:
    if not isinstance(value, str) or not _UTC.fullmatch(value):
        raise ExperienceMemoryError(code, f"{field} must be UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ExperienceMemoryError(code, f"{field} is not a valid UTC timestamp") from exc
    return value


def _parse_utc(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_hidden_truth(value: Any, path: str = "") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ExperienceMemoryError("invalid_field", f"{path} key is not a string")
            lowered = key.lower().replace("-", "_")
            if lowered == "hidden_truth_included":
                if child is not False:
                    raise ExperienceMemoryError("hidden_truth_forbidden", f"{path}.{key}")
                continue
            if any(token in lowered for token in _HIDDEN_KEY_TOKENS):
                raise ExperienceMemoryError("hidden_truth_forbidden", f"{path}.{key}")
            _reject_hidden_truth(child, f"{path}.{key}" if path else key)
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _reject_hidden_truth(child, f"{path}[{index}]")


def _validate_provenance(value: Any) -> dict[str, Any]:
    prov = _require_exact_keys(value, _PROVENANCE_KEYS, "provenance", "invalid_provenance")
    _require_str(prov["source_kind"], "provenance.source_kind", "invalid_provenance")
    _require_hex64(prov["source_sha256"], "provenance.source_sha256", "invalid_provenance")
    _require_str(prov["builder"], "provenance.builder", "invalid_provenance")
    _require_str(prov["custody"], "provenance.custody", "invalid_provenance")
    return {key: prov[key] for key in sorted(_PROVENANCE_KEYS)}


def _validate_evidence_files_list(
    value: Any, field: str = "evidence_files"
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ExperienceMemoryError("invalid_evidence_refs", f"{field} must be a non-empty list")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        entry = _require_exact_keys(
            item, _EVIDENCE_FILE_KEYS, f"{field}[{index}]", "invalid_evidence_refs"
        )
        ref = _require_slug(entry["ref"], f"{field}[{index}].ref", "invalid_evidence_refs")
        if ref in seen:
            raise ExperienceMemoryError("duplicate_evidence_ref", ref)
        seen.add(ref)
        sha = _require_hex64(entry["sha256"], f"{field}[{index}].sha256", "invalid_evidence_refs")
        size = _require_int(
            entry["byte_length"],
            f"{field}[{index}].byte_length",
            "invalid_evidence_refs",
            minimum=1,
        )
        out.append({"ref": ref, "sha256": sha, "byte_length": size})
    if [entry["ref"] for entry in out] != sorted(entry["ref"] for entry in out):
        raise ExperienceMemoryError("non_canonical_order", f"{field} must be sorted by ref")
    return out


def _build_evidence_files(
    evidence: Any, referenced_refs: set[str]
) -> tuple[list[dict[str, Any]], dict[str, bytes]]:
    if not isinstance(evidence, Mapping) or not evidence:
        raise ExperienceMemoryError("invalid_evidence_refs", "evidence must be a non-empty mapping")
    clean: dict[str, bytes] = {}
    for ref, data in evidence.items():
        _require_slug(ref, "evidence ref", "invalid_evidence_refs")
        if not isinstance(data, bytes) or not data:
            raise ExperienceMemoryError(
                "invalid_evidence_refs", f"evidence {ref!r} must be non-empty bytes"
            )
        clean[ref] = data
    missing = sorted(referenced_refs - set(clean))
    if missing:
        raise ExperienceMemoryError("missing_evidence", ",".join(missing))
    unused = sorted(set(clean) - referenced_refs)
    if unused:
        raise ExperienceMemoryError("unused_evidence", ",".join(unused))
    files = [
        {"ref": ref, "sha256": _sha256(data), "byte_length": len(data)}
        for ref, data in sorted(clean.items())
    ]
    return files, clean


def _verify_evidence_files(
    declared: list[dict[str, Any]], evidence: Any, referenced_refs: set[str]
) -> bool:
    declared_refs = {entry["ref"] for entry in declared}
    if declared_refs != referenced_refs:
        raise ExperienceMemoryError(
            "evidence_ref_mismatch",
            f"declared={sorted(declared_refs)} referenced={sorted(referenced_refs)}",
        )
    if evidence is None:
        return False
    if not isinstance(evidence, Mapping):
        raise ExperienceMemoryError("invalid_evidence_refs", "evidence must be a mapping")
    for ref in evidence:
        _require_slug(ref, "evidence ref", "invalid_evidence_refs")
    supplied = set(evidence)
    if supplied != declared_refs:
        raise ExperienceMemoryError(
            "evidence_ref_mismatch",
            f"supplied={sorted(supplied)} declared={sorted(declared_refs)}",
        )
    for entry in declared:
        data = evidence.get(entry["ref"])
        if not isinstance(data, bytes) or not data:
            raise ExperienceMemoryError(
                "invalid_evidence_refs", f"evidence {entry['ref']!r} invalid"
            )
        if len(data) != entry["byte_length"]:
            raise ExperienceMemoryError("evidence_size_mismatch", entry["ref"])
        if _sha256(data) != entry["sha256"]:
            raise ExperienceMemoryError("evidence_hash_mismatch", entry["ref"])
    return True


def _validate_evidence_refs(value: Any, known_refs: set[str], field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ExperienceMemoryError("invalid_evidence_refs", f"{field} must be a non-empty list")
    refs: list[str] = []
    for index, ref in enumerate(value):
        _require_slug(ref, f"{field}[{index}]", "invalid_evidence_refs")
        if ref in refs:
            raise ExperienceMemoryError("invalid_evidence_refs", f"{field} has duplicate refs")
        refs.append(ref)
    unknown = sorted(set(refs) - known_refs)
    if unknown:
        raise ExperienceMemoryError("missing_evidence_ref", ",".join(unknown))
    return refs


def _validate_eval_exclusion(value: Any) -> dict[str, Any]:
    exc = _require_exact_keys(
        value, _EVALUATION_EXCLUSION_KEYS, "evaluation_exclusion", "invalid_isolation"
    )
    ids = exc["excluded_case_ids"]
    if not isinstance(ids, list) or not ids:
        raise ExperienceMemoryError(
            "invalid_isolation", "excluded_case_ids must be a non-empty list"
        )
    for index, item in enumerate(ids):
        _require_slug(item, f"excluded_case_ids[{index}]", "invalid_isolation")
    if len(set(ids)) != len(ids):
        raise ExperienceMemoryError("invalid_isolation", "excluded_case_ids has duplicates")
    if ids != sorted(ids):
        raise ExperienceMemoryError("non_canonical_order", "excluded_case_ids must be sorted")
    expected = _sha256(_canonical_json(ids).encode("utf-8"))
    if exc["evaluation_set_sha256"] != expected:
        raise ExperienceMemoryError(
            "evaluation_set_hash_mismatch", "evaluation_set_sha256 mismatch"
        )
    return {"excluded_case_ids": list(ids), "evaluation_set_sha256": expected}


def _build_eval_exclusion(excluded_case_ids: Any) -> dict[str, Any]:
    if not isinstance(excluded_case_ids, (list, tuple)) or not excluded_case_ids:
        raise ExperienceMemoryError("invalid_isolation", "eval_case_ids must be a non-empty list")
    ids: list[str] = []
    for index, item in enumerate(excluded_case_ids):
        ids.append(_require_slug(item, f"eval_case_ids[{index}]", "invalid_isolation"))
    if len(set(ids)) != len(ids):
        raise ExperienceMemoryError("invalid_isolation", "eval_case_ids has duplicates")
    ordered = sorted(ids)
    return {
        "excluded_case_ids": ordered,
        "evaluation_set_sha256": _sha256(_canonical_json(ordered).encode("utf-8")),
    }


def _validate_retrieval_policy(
    value: Any, *, allow_unpreregistered_cross: bool = False
) -> dict[str, Any]:
    policy = _require_exact_keys(
        value, _POLICY_KEYS, "retrieval_policy", "invalid_retrieval_policy"
    )
    if policy["default"] != DEFAULT_RETRIEVAL_MODE:
        raise ExperienceMemoryError(
            "invalid_retrieval_policy",
            f"default retrieval mode must be {DEFAULT_RETRIEVAL_MODE}",
        )
    enabled = _require_bool(
        policy["cross_binary_similarity_enabled"],
        "retrieval_policy.cross_binary_similarity_enabled",
        "invalid_retrieval_policy",
    )
    prereg = policy["preregistration"]
    if enabled:
        if prereg is None:
            if allow_unpreregistered_cross:
                raise ExperienceMemoryError(
                    "cross_binary_similarity_not_preregistered",
                    "cross-binary similarity requires a preregistered experiment",
                )
            raise ExperienceMemoryError(
                "cross_binary_similarity_not_preregistered",
                "cross-binary similarity requires preregistration",
            )
        _require_exact_keys(prereg, _PREREG_KEYS, "preregistration", "invalid_preregistration")
        _require_slug(
            prereg["experiment_id"], "preregistration.experiment_id", "invalid_preregistration"
        )
        _require_str(prereg["ref"], "preregistration.ref", "invalid_preregistration")
        _require_hex64(prereg["sha256"], "preregistration.sha256", "invalid_preregistration")
        prereg_clean: dict[str, Any] | None = {
            "experiment_id": prereg["experiment_id"],
            "ref": prereg["ref"],
            "sha256": prereg["sha256"],
        }
    else:
        if prereg is not None:
            raise ExperienceMemoryError(
                "invalid_retrieval_policy",
                "preregistration must be null when cross-binary similarity is disabled",
            )
        prereg_clean = None
    return {
        "default": DEFAULT_RETRIEVAL_MODE,
        "cross_binary_similarity_enabled": enabled,
        "preregistration": prereg_clean,
    }


def _build_retrieval_policy(
    *, cross_binary_similarity_enabled: Any, preregistration: Any
) -> dict[str, Any]:
    enabled = _require_bool(
        cross_binary_similarity_enabled,
        "cross_binary_similarity_enabled",
        "invalid_retrieval_policy",
    )
    policy: dict[str, Any] = {
        "default": DEFAULT_RETRIEVAL_MODE,
        "cross_binary_similarity_enabled": enabled,
        "preregistration": preregistration,
    }
    return _validate_retrieval_policy(policy, allow_unpreregistered_cross=True)


# ---------------------------------------------------------------------------
# snapshot sealing / validation
# ---------------------------------------------------------------------------


def _normalize_train_cases(
    value: Any, known_refs: set[str], excluded_ids: set[str]
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], list[str]]:
    if not isinstance(value, list) or not value:
        raise ExperienceMemoryError("invalid_train_cases", "train_cases must be a non-empty list")
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        case = _require_exact_keys(
            item, _TRAIN_CASE_KEYS, f"train_cases[{index}]", "invalid_train_cases"
        )
        case_id = _require_slug(
            case["case_id"], f"train_cases[{index}].case_id", "invalid_train_cases"
        )
        if case_id in seen:
            raise ExperienceMemoryError("duplicate_train_case", case_id)
        if case_id in excluded_ids:
            raise ExperienceMemoryError("train_eval_overlap", case_id)
        seen.add(case_id)
        binary = _require_hex64(
            case["binary_sha256"], f"train_cases[{index}].binary_sha256", "invalid_train_cases"
        )
        contract = _require_hex64(
            case["contract_sha256"], f"train_cases[{index}].contract_sha256", "invalid_train_cases"
        )
        defect = _require_slug(
            case["defect_class"], f"train_cases[{index}].defect_class", "invalid_train_cases"
        )
        oracle = _require_hex64(
            case["oracle_sha256"], f"train_cases[{index}].oracle_sha256", "invalid_train_cases"
        )
        refs = _validate_evidence_refs(
            case["evidence_refs"], known_refs, f"train_cases[{index}].evidence_refs"
        )
        cases.append(
            {
                "case_id": case_id,
                "binary_sha256": binary,
                "contract_sha256": contract,
                "defect_class": defect,
                "oracle_sha256": oracle,
                "evidence_refs": refs,
            }
        )
    ordered = sorted(cases, key=lambda item: item["case_id"])
    if [item["case_id"] for item in cases] != [item["case_id"] for item in ordered]:
        raise ExperienceMemoryError("non_canonical_order", "train_cases must be sorted by case_id")
    mapping = {item["case_id"]: item for item in ordered}
    defect_classes = sorted({item["defect_class"] for item in ordered})
    return ordered, mapping, defect_classes


def _normalize_episodes(
    value: Any, train_map: dict[str, dict[str, Any]], known_refs: set[str], excluded_ids: set[str]
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ExperienceMemoryError("invalid_episode", "episodes must be a non-empty list")
    episodes: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    seen_episodes: set[str] = set()
    for index, item in enumerate(value):
        episode = _require_exact_keys(item, _EPISODE_KEYS, f"episodes[{index}]", "invalid_episode")
        episode_id = _require_slug(
            episode["episode_id"], f"episodes[{index}].episode_id", "invalid_episode"
        )
        case_id = _require_slug(episode["case_id"], f"episodes[{index}].case_id", "invalid_episode")
        if case_id in seen_cases:
            raise ExperienceMemoryError("duplicate_episode_case", case_id)
        if episode_id in seen_episodes:
            raise ExperienceMemoryError("invalid_episode", f"duplicate episode_id {episode_id}")
        if case_id in excluded_ids:
            raise ExperienceMemoryError("eval_leakage", case_id)
        seen_episodes.add(episode_id)
        seen_cases.add(case_id)
        binary = _require_hex64(
            episode["binary_sha256"], f"episodes[{index}].binary_sha256", "invalid_episode"
        )
        contract = _require_hex64(
            episode["contract_sha256"], f"episodes[{index}].contract_sha256", "invalid_episode"
        )
        defect = _require_slug(
            episode["defect_class"], f"episodes[{index}].defect_class", "invalid_episode"
        )
        oracle = _require_hex64(
            episode["oracle_sha256"], f"episodes[{index}].oracle_sha256", "invalid_episode"
        )
        trace = train_map.get(case_id)
        if trace is None:
            raise ExperienceMemoryError("unknown_episode_case", case_id)
        if (binary, contract, defect, oracle) != (
            trace["binary_sha256"],
            trace["contract_sha256"],
            trace["defect_class"],
            trace["oracle_sha256"],
        ):
            raise ExperienceMemoryError("episode_binding_mismatch", case_id)
        refs = _validate_evidence_refs(
            episode["evidence_refs"], known_refs, f"episodes[{index}].evidence_refs"
        )
        outcome = _require_exact_keys(
            episode["outcome"], _OUTCOME_KEYS, f"episodes[{index}].outcome", "invalid_episode"
        )
        verified = _require_bool(
            outcome["verified"], f"episodes[{index}].outcome.verified", "invalid_episode"
        )
        repair_accepted = _require_bool(
            outcome["repair_accepted"],
            f"episodes[{index}].outcome.repair_accepted",
            "invalid_episode",
        )
        failure = outcome["failure_class"]
        if failure is not None:
            failure = _require_slug(
                failure, f"episodes[{index}].outcome.failure_class", "invalid_episode"
            )
        hint = _require_exact_keys(
            episode["hint"], _HINT_KEYS, f"episodes[{index}].hint", "invalid_episode"
        )
        lesson = _require_str(hint["lesson"], f"episodes[{index}].hint.lesson", "invalid_episode")
        point = _require_str(
            hint["attention_point"], f"episodes[{index}].hint.attention_point", "invalid_episode"
        )
        tokens_value = episode["fingerprint_tokens"]
        if not isinstance(tokens_value, list):
            raise ExperienceMemoryError(
                "invalid_episode", f"episodes[{index}].fingerprint_tokens must be a list"
            )
        tokens: list[str] = []
        for token_index, token in enumerate(tokens_value):
            tokens.append(
                _require_str(
                    token, f"episodes[{index}].fingerprint_tokens[{token_index}]", "invalid_episode"
                )
            )
        if len(set(tokens)) != len(tokens):
            raise ExperienceMemoryError(
                "invalid_episode", f"episodes[{index}].fingerprint_tokens has duplicates"
            )
        skill_ids_value = episode["skill_ids"]
        if not isinstance(skill_ids_value, list):
            raise ExperienceMemoryError(
                "invalid_episode", f"episodes[{index}].skill_ids must be a list"
            )
        skill_ids: list[str] = []
        for skill_index, skill_id in enumerate(skill_ids_value):
            skill_ids.append(
                _require_slug(
                    skill_id, f"episodes[{index}].skill_ids[{skill_index}]", "invalid_episode"
                )
            )
        if len(set(skill_ids)) != len(skill_ids):
            raise ExperienceMemoryError(
                "invalid_episode", f"episodes[{index}].skill_ids has duplicates"
            )
        episodes.append(
            {
                "episode_id": episode_id,
                "case_id": case_id,
                "binary_sha256": binary,
                "contract_sha256": contract,
                "defect_class": defect,
                "oracle_sha256": oracle,
                "outcome": {
                    "verified": verified,
                    "failure_class": failure,
                    "repair_accepted": repair_accepted,
                },
                "hint": {"lesson": lesson, "attention_point": point},
                "evidence_refs": refs,
                "fingerprint_tokens": sorted(tokens),
                "skill_ids": sorted(skill_ids),
            }
        )
    missing = sorted(set(train_map) - seen_cases)
    if missing:
        raise ExperienceMemoryError("missing_episode", ",".join(missing))
    ordered = sorted(episodes, key=lambda item: (item["case_id"], item["episode_id"]))
    if [(item["case_id"], item["episode_id"]) for item in episodes] != [
        (item["case_id"], item["episode_id"]) for item in ordered
    ]:
        raise ExperienceMemoryError(
            "non_canonical_order", "episodes must be sorted by case_id,episode_id"
        )
    return ordered


def seal_experience_memory_snapshot(
    *,
    snapshot_id: str,
    train_cases: list[dict[str, Any]],
    episodes: list[dict[str, Any]],
    evidence: Mapping[str, bytes],
    eval_case_ids: Sequence[str],
    provenance: Mapping[str, Any],
    engine_version: str,
    created_at: str,
    parent_snapshot_sha256: str | None = None,
    expires_at: str | None = None,
    cross_binary_similarity_enabled: bool = False,
    preregistration: Mapping[str, Any] | None = None,
    hidden_truth_included: bool = False,
) -> dict[str, Any]:
    """Seal a canonical, hash-bound ExperienceMemorySnapshotV1."""
    _require_slug(snapshot_id, "snapshot_id")
    _require_str(engine_version, "engine_version")
    _require_utc(created_at, "created_at")
    if expires_at is not None:
        _require_utc(expires_at, "expires_at")
        if _parse_utc(expires_at) <= _parse_utc(created_at):
            raise ExperienceMemoryError("invalid_timestamp", "expires_at must be after created_at")
    if parent_snapshot_sha256 is not None:
        _require_hex64(parent_snapshot_sha256, "parent_snapshot_sha256")
    if hidden_truth_included is not False:
        raise ExperienceMemoryError("hidden_truth_forbidden", "hidden_truth_included must be false")
    policy = _build_retrieval_policy(
        cross_binary_similarity_enabled=cross_binary_similarity_enabled,
        preregistration=preregistration,
    )
    prov = _validate_provenance(provenance)
    exclusion = _build_eval_exclusion(eval_case_ids)
    excluded = set(exclusion["excluded_case_ids"])
    _reject_hidden_truth({"train_cases": train_cases, "episodes": episodes, "provenance": prov})
    if not isinstance(evidence, Mapping):
        raise ExperienceMemoryError("invalid_evidence_refs", "evidence must be a mapping")
    # Validate evidence refs first so referenced refs are known.
    known_refs: set[str] = set()
    for ref in evidence:
        known_refs.add(_require_slug(ref, "evidence ref", "invalid_evidence_refs"))
    train, train_map, defect_classes = _normalize_train_cases(train_cases, known_refs, excluded)
    ordered_episodes = _normalize_episodes(episodes, train_map, known_refs, excluded)
    referenced: set[str] = set()
    for case in train:
        referenced.update(case["evidence_refs"])
    for episode in ordered_episodes:
        referenced.update(episode["evidence_refs"])
    evidence_files, _clean = _build_evidence_files(evidence, referenced)
    payload: dict[str, Any] = {
        "kind": SNAPSHOT_KIND,
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "parent_snapshot_sha256": parent_snapshot_sha256,
        "engine_version": engine_version,
        "provenance": prov,
        "train_cases": train,
        "defect_classes": defect_classes,
        "episodes": ordered_episodes,
        "evidence_files": evidence_files,
        "evaluation_exclusion": exclusion,
        "retrieval_policy": policy,
        "hidden_truth_included": False,
    }
    payload["snapshot_sha256"] = _hash_domain(SNAPSHOT_KIND, payload, "snapshot_sha256")
    _reject_hidden_truth(payload)
    return payload


def validate_experience_memory_snapshot(
    snapshot: Any,
    *,
    evidence: Mapping[str, bytes] | None = None,
    eval_case_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Validate snapshot structure/hashes/evidence and return a claims-false record."""
    if not isinstance(snapshot, dict):
        raise ExperienceMemoryError("invalid_snapshot", "snapshot must be an object")
    if snapshot.get("kind") != SNAPSHOT_KIND:
        raise ExperienceMemoryError("invalid_kind", f"kind must be {SNAPSHOT_KIND}")
    doc = _require_exact_keys(snapshot, _SNAPSHOT_KEYS, "snapshot", "invalid_snapshot")
    if doc["schema_version"] != SNAPSHOT_SCHEMA_VERSION:
        raise ExperienceMemoryError("invalid_schema", "schema_version mismatch")
    _require_slug(doc["snapshot_id"], "snapshot_id", "invalid_snapshot")
    _validate_provenance(doc["provenance"])
    _require_utc(doc["created_at"], "created_at")
    if doc["expires_at"] is not None:
        _require_utc(doc["expires_at"], "expires_at")
        if _parse_utc(doc["expires_at"]) <= _parse_utc(doc["created_at"]):
            raise ExperienceMemoryError("invalid_timestamp", "expires_at must be after created_at")
    if doc["parent_snapshot_sha256"] is not None:
        _require_hex64(doc["parent_snapshot_sha256"], "parent_snapshot_sha256")
    _require_str(doc["engine_version"], "engine_version")
    if doc["hidden_truth_included"] is not False:
        raise ExperienceMemoryError("hidden_truth_forbidden", "hidden_truth_included must be false")
    _reject_hidden_truth(doc)
    exclusion = _validate_eval_exclusion(doc["evaluation_exclusion"])
    excluded = set(exclusion["excluded_case_ids"])
    if eval_case_ids is not None:
        supplied = _build_eval_exclusion(eval_case_ids)
        if supplied != exclusion:
            raise ExperienceMemoryError(
                "evaluation_exclusion_mismatch", "eval_case_ids differ from snapshot"
            )
    _validate_retrieval_policy(doc["retrieval_policy"])
    declared_files = _validate_evidence_files_list(doc["evidence_files"])
    known_refs = {entry["ref"] for entry in declared_files}
    train, _train_map, defect_classes = _normalize_train_cases(
        doc["train_cases"], known_refs, excluded
    )
    if doc["defect_classes"] != defect_classes:
        raise ExperienceMemoryError("invalid_snapshot", "defect_classes do not match train_cases")
    if not isinstance(doc["episodes"], list) or not doc["episodes"]:
        raise ExperienceMemoryError("invalid_episode", "episodes must be a non-empty list")
    _normalize_episodes(doc["episodes"], _train_map, known_refs, excluded)
    referenced: set[str] = set()
    for case in train:
        referenced.update(case["evidence_refs"])
    for episode in doc["episodes"]:
        referenced.update(episode["evidence_refs"])
    evidence_verified = _verify_evidence_files(declared_files, evidence, referenced)
    expected_hash = _hash_domain(SNAPSHOT_KIND, doc, "snapshot_sha256")
    if doc["snapshot_sha256"] != expected_hash:
        raise ExperienceMemoryError("hash_mismatch", "snapshot_sha256 mismatch")
    return {
        "kind": VALIDATION_KIND,
        "schema_version": 1,
        "snapshot_sha256": expected_hash,
        "snapshot_id": doc["snapshot_id"],
        "valid": True,
        "checks": {
            "kind": True,
            "schema": True,
            "hash": True,
            "provenance": True,
            "train_cases": True,
            "defect_classes": True,
            "episodes": True,
            "evidence_files": True,
            "evidence_files_verified": evidence_verified,
            "evaluation_exclusion": True,
            "retrieval_policy": True,
            "hidden_truth": True,
            "parent_snapshot_sha256": doc["parent_snapshot_sha256"],
            "cross_binary_similarity_enabled": doc["retrieval_policy"][
                "cross_binary_similarity_enabled"
            ],
        },
        "claims": {
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
            "cross_binary_similarity_used": False,
        },
        "limitations": [
            "Validation binds declared files/hashes; provenance is declared, "
            "not independently attested.",
            "Snapshot hash binds content and evidence digests, not the original "
            "corpus beyond those files.",
        ],
    }


# ---------------------------------------------------------------------------
# skill library sealing / validation
# ---------------------------------------------------------------------------


def _normalize_skills(
    value: Any, known_refs: set[str], source_episode_map: dict[str, dict[str, Any]] | None
) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise ExperienceMemoryError("invalid_skill_library", "skills must be a non-empty list")
    skills: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        skill = _require_exact_keys(item, _SKILL_KEYS, f"skills[{index}]", "invalid_skill_library")
        skill_id = _require_slug(
            skill["skill_id"], f"skills[{index}].skill_id", "invalid_skill_library"
        )
        if skill_id in seen:
            raise ExperienceMemoryError("duplicate_skill", skill_id)
        seen.add(skill_id)
        defect = _require_slug(
            skill["defect_class"], f"skills[{index}].defect_class", "invalid_skill_library"
        )
        binary = _require_hex64(
            skill["binary_sha256"], f"skills[{index}].binary_sha256", "invalid_skill_library"
        )
        contract = _require_hex64(
            skill["contract_sha256"], f"skills[{index}].contract_sha256", "invalid_skill_library"
        )
        precondition = _require_str(
            skill["precondition"], f"skills[{index}].precondition", "invalid_skill_library"
        )
        behavior = _require_str(
            skill["behavior_change"], f"skills[{index}].behavior_change", "invalid_skill_library"
        )
        if skill["gate_status"] != "accepted":
            raise ExperienceMemoryError(
                "gate_not_accepted", f"skills[{index}].gate_status must be accepted"
            )
        gate_sha = _require_hex64(
            skill["gate_decision_sha256"],
            f"skills[{index}].gate_decision_sha256",
            "invalid_skill_library",
        )
        episode_ids_value = skill["source_episode_ids"]
        if not isinstance(episode_ids_value, list) or not episode_ids_value:
            raise ExperienceMemoryError(
                "invalid_skill_library", f"skills[{index}].source_episode_ids required"
            )
        episode_ids: list[str] = []
        for ep_index, episode_id in enumerate(episode_ids_value):
            episode_ids.append(
                _require_slug(
                    episode_id,
                    f"skills[{index}].source_episode_ids[{ep_index}]",
                    "invalid_skill_library",
                )
            )
        if len(set(episode_ids)) != len(episode_ids):
            raise ExperienceMemoryError(
                "invalid_skill_library", f"skills[{index}].source_episode_ids duplicates"
            )
        refs = _validate_evidence_refs(
            skill["evidence_refs"], known_refs, f"skills[{index}].evidence_refs"
        )
        if source_episode_map is not None:
            for episode_id in episode_ids:
                episode = source_episode_map.get(episode_id)
                if episode is None:
                    raise ExperienceMemoryError("unknown_source_episode", episode_id)
                if (
                    episode["binary_sha256"],
                    episode["contract_sha256"],
                    episode["defect_class"],
                ) != (
                    binary,
                    contract,
                    defect,
                ):
                    raise ExperienceMemoryError("skill_scope_mismatch", f"{skill_id}:{episode_id}")
        skills.append(
            {
                "skill_id": skill_id,
                "defect_class": defect,
                "binary_sha256": binary,
                "contract_sha256": contract,
                "precondition": precondition,
                "behavior_change": behavior,
                "source_episode_ids": sorted(episode_ids),
                "evidence_refs": refs,
                "gate_status": "accepted",
                "gate_decision_sha256": gate_sha,
            }
        )
    ordered = sorted(skills, key=lambda item: item["skill_id"])
    if [item["skill_id"] for item in skills] != [item["skill_id"] for item in ordered]:
        raise ExperienceMemoryError("non_canonical_order", "skills must be sorted by skill_id")
    return ordered


def _source_episode_map(snapshot: Any) -> dict[str, dict[str, Any]]:
    if snapshot is None:
        return {}
    doc = _require_exact_keys(snapshot, _SNAPSHOT_KEYS, "snapshot", "invalid_snapshot")
    if doc["kind"] != SNAPSHOT_KIND:
        raise ExperienceMemoryError("invalid_kind", "source snapshot kind mismatch")
    if not isinstance(doc.get("episodes"), list):
        raise ExperienceMemoryError("invalid_snapshot", "source snapshot episodes missing")
    out: dict[str, dict[str, Any]] = {}
    for episode in doc["episodes"]:
        if not isinstance(episode, dict) or not isinstance(episode.get("episode_id"), str):
            raise ExperienceMemoryError("invalid_snapshot", "source snapshot episode invalid")
        out[episode["episode_id"]] = episode
    return out


def _expected_gate_decision(
    skill: Mapping[str, Any], source_snapshot_sha256: str
) -> dict[str, Any]:
    return {
        "kind": SKILL_GATE_DECISION_KIND,
        "schema_version": 1,
        "skill_id": skill["skill_id"],
        "defect_class": skill["defect_class"],
        "binary_sha256": skill["binary_sha256"],
        "contract_sha256": skill["contract_sha256"],
        "source_snapshot_sha256": source_snapshot_sha256,
        "source_episode_ids": list(skill["source_episode_ids"]),
        "decision": "accepted",
    }


def _verify_skill_gate_evidence(
    *,
    skills: Sequence[Mapping[str, Any]],
    declared_files: Sequence[Mapping[str, Any]],
    evidence: Mapping[str, bytes] | None,
    source_snapshot_sha256: str,
) -> bool:
    """Require each accepted skill to hash-bind a canonical gate decision artifact."""
    if evidence is None:
        return False
    sha_by_ref = {entry["ref"]: entry["sha256"] for entry in declared_files}
    for skill in skills:
        gate_sha = _require_nonzero_hex64(
            skill["gate_decision_sha256"], "gate_decision_sha256", "invalid_skill_library"
        )
        matching_refs = [
            ref
            for ref in skill["evidence_refs"]
            if sha_by_ref.get(ref) == gate_sha
        ]
        if not matching_refs:
            raise ExperienceMemoryError(
                "gate_evidence_missing",
                f"{skill['skill_id']}: no referenced evidence matches gate_decision_sha256",
            )
        raw = evidence.get(matching_refs[0])
        if not isinstance(raw, bytes) or not raw or _sha256(raw) != gate_sha:
            raise ExperienceMemoryError("gate_evidence_mismatch", skill["skill_id"])
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExperienceMemoryError(
                "gate_evidence_invalid", f"{skill['skill_id']}: not valid UTF-8 JSON"
            ) from exc
        if not isinstance(parsed, dict) or set(parsed) != _SKILL_GATE_DECISION_KEYS:
            raise ExperienceMemoryError(
                "gate_evidence_invalid", f"{skill['skill_id']}: unexpected artifact keys"
            )
        if raw != _canonical_json(parsed).encode("utf-8"):
            raise ExperienceMemoryError(
                "gate_evidence_invalid", f"{skill['skill_id']}: artifact is not canonical JSON"
            )
        expected = _expected_gate_decision(skill, source_snapshot_sha256)
        if parsed.get("kind") != expected["kind"] or parsed.get("schema_version") != 1:
            raise ExperienceMemoryError(
                "gate_evidence_invalid", f"{skill['skill_id']}: kind/schema mismatch"
            )
        if parsed.get("decision") != "accepted":
            raise ExperienceMemoryError("gate_not_accepted", skill["skill_id"])
        for key in (
            "skill_id",
            "defect_class",
            "binary_sha256",
            "contract_sha256",
            "source_snapshot_sha256",
            "source_episode_ids",
        ):
            if parsed.get(key) != expected[key]:
                raise ExperienceMemoryError(
                    "gate_scope_mismatch", f"{skill['skill_id']}: {key}"
                )
    return True


def seal_skill_library(
    *,
    library_id: str,
    skills: list[dict[str, Any]],
    evidence: Mapping[str, bytes],
    provenance: Mapping[str, Any],
    engine_version: str,
    created_at: str,
    source_snapshot_sha256: str,
    parent_library_sha256: str | None = None,
    expires_at: str | None = None,
    cross_binary_similarity_enabled: bool = False,
    preregistration: Mapping[str, Any] | None = None,
    hidden_truth_included: bool = False,
    source_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Seal a canonical, hash-bound SkillLibraryV1 (gate-accepted skills only).

    A source snapshot with checked episode scope and a canonical
    SkillGateDecisionV1 evidence artifact matching each skill are required.
    """
    if source_snapshot is None:
        raise ExperienceMemoryError(
            "source_snapshot_required", "sealing requires the full source snapshot"
        )
    _require_slug(library_id, "library_id")
    _require_str(engine_version, "engine_version")
    _require_utc(created_at, "created_at")
    if expires_at is not None:
        _require_utc(expires_at, "expires_at")
        if _parse_utc(expires_at) <= _parse_utc(created_at):
            raise ExperienceMemoryError("invalid_timestamp", "expires_at must be after created_at")
    if parent_library_sha256 is not None:
        _require_hex64(parent_library_sha256, "parent_library_sha256")
    _require_hex64(source_snapshot_sha256, "source_snapshot_sha256")
    if hidden_truth_included is not False:
        raise ExperienceMemoryError("hidden_truth_forbidden", "hidden_truth_included must be false")
    validate_experience_memory_snapshot(source_snapshot, evidence=None)
    if source_snapshot.get("snapshot_sha256") != source_snapshot_sha256:
        raise ExperienceMemoryError("source_snapshot_mismatch", "source snapshot hash mismatch")
    source_episodes = _source_episode_map(source_snapshot)
    policy = _build_retrieval_policy(
        cross_binary_similarity_enabled=cross_binary_similarity_enabled,
        preregistration=preregistration,
    )
    prov = _validate_provenance(provenance)
    _reject_hidden_truth({"skills": skills, "provenance": prov})
    if not isinstance(evidence, Mapping):
        raise ExperienceMemoryError("invalid_evidence_refs", "evidence must be a mapping")
    known_refs = {_require_slug(ref, "evidence ref", "invalid_evidence_refs") for ref in evidence}
    ordered_skills = _normalize_skills(skills, known_refs, source_episodes)
    referenced: set[str] = set()
    for skill in ordered_skills:
        referenced.update(skill["evidence_refs"])
    evidence_files, _clean = _build_evidence_files(evidence, referenced)
    payload: dict[str, Any] = {
        "kind": SKILL_LIBRARY_KIND,
        "schema_version": SKILL_LIBRARY_SCHEMA_VERSION,
        "library_id": library_id,
        "created_at": created_at,
        "expires_at": expires_at,
        "parent_library_sha256": parent_library_sha256,
        "engine_version": engine_version,
        "provenance": prov,
        "source_snapshot_sha256": source_snapshot_sha256,
        "skills": ordered_skills,
        "evidence_files": evidence_files,
        "retrieval_policy": policy,
        "hidden_truth_included": False,
    }
    payload["library_sha256"] = _hash_domain(SKILL_LIBRARY_KIND, payload, "library_sha256")
    _reject_hidden_truth(payload)
    _validate_skill_library_impl(
        payload,
        evidence=evidence,
        source_snapshot=source_snapshot,
        require_source=True,
        require_evidence=True,
    )
    return payload


def _validate_skill_library_impl(
    library: Any,
    *,
    evidence: Mapping[str, bytes] | None,
    source_snapshot: dict[str, Any] | None,
    require_source: bool,
    require_evidence: bool,
) -> dict[str, Any]:
    if require_source and source_snapshot is None:
        raise ExperienceMemoryError(
            "source_snapshot_required", "skill library validation requires source_snapshot"
        )
    if require_evidence and evidence is None:
        raise ExperienceMemoryError(
            "evidence_required", "skill library validation requires evidence bytes"
        )
    if not isinstance(library, dict):
        raise ExperienceMemoryError("invalid_skill_library", "skill_library must be an object")
    if library.get("kind") != SKILL_LIBRARY_KIND:
        raise ExperienceMemoryError("invalid_kind", f"kind must be {SKILL_LIBRARY_KIND}")
    doc = _require_exact_keys(library, _LIBRARY_KEYS, "skill_library", "invalid_skill_library")
    if doc["schema_version"] != SKILL_LIBRARY_SCHEMA_VERSION:
        raise ExperienceMemoryError("invalid_schema", "schema_version mismatch")
    _require_slug(doc["library_id"], "library_id", "invalid_skill_library")
    _validate_provenance(doc["provenance"])
    _require_utc(doc["created_at"], "created_at")
    if doc["expires_at"] is not None:
        _require_utc(doc["expires_at"], "expires_at")
        if _parse_utc(doc["expires_at"]) <= _parse_utc(doc["created_at"]):
            raise ExperienceMemoryError("invalid_timestamp", "expires_at must be after created_at")
    if doc["parent_library_sha256"] is not None:
        _require_hex64(doc["parent_library_sha256"], "parent_library_sha256")
    _require_str(doc["engine_version"], "engine_version")
    _require_hex64(doc["source_snapshot_sha256"], "source_snapshot_sha256")
    if doc["hidden_truth_included"] is not False:
        raise ExperienceMemoryError("hidden_truth_forbidden", "hidden_truth_included must be false")
    _reject_hidden_truth(doc)
    _validate_retrieval_policy(doc["retrieval_policy"])
    declared_files = _validate_evidence_files_list(doc["evidence_files"])
    known_refs = {entry["ref"] for entry in declared_files}
    source_episodes = None
    source_checked = source_snapshot is not None
    if source_snapshot is not None:
        validate_experience_memory_snapshot(source_snapshot, evidence=None)
        if source_snapshot.get("snapshot_sha256") != doc["source_snapshot_sha256"]:
            raise ExperienceMemoryError("source_snapshot_mismatch", "source snapshot hash mismatch")
        source_episodes = _source_episode_map(source_snapshot)
    _normalize_skills(doc["skills"], known_refs, source_episodes)
    referenced: set[str] = set()
    for skill in doc["skills"]:
        referenced.update(skill["evidence_refs"])
    evidence_verified = _verify_evidence_files(declared_files, evidence, referenced)
    gate_verified = False
    if evidence is not None and source_checked:
        gate_verified = _verify_skill_gate_evidence(
            skills=doc["skills"],
            declared_files=declared_files,
            evidence=evidence,
            source_snapshot_sha256=doc["source_snapshot_sha256"],
        )
    expected_hash = _hash_domain(SKILL_LIBRARY_KIND, doc, "library_sha256")
    if doc["library_sha256"] != expected_hash:
        raise ExperienceMemoryError("hash_mismatch", "library_sha256 mismatch")
    return {
        "kind": SKILL_LIBRARY_VALIDATION_KIND,
        "schema_version": 1,
        "library_sha256": expected_hash,
        "library_id": doc["library_id"],
        "source_snapshot_sha256": doc["source_snapshot_sha256"],
        "valid": True,
        "checks": {
            "kind": True,
            "schema": True,
            "hash": True,
            "provenance": True,
            "skills": True,
            "gate_status": True,
            "gate_evidence_verified": gate_verified,
            "evidence_files": True,
            "evidence_files_verified": evidence_verified,
            "retrieval_policy": True,
            "hidden_truth": True,
            "source_snapshot_checked": source_checked,
        },
        "claims": {
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
            "cross_binary_similarity_used": False,
        },
        "limitations": [
            "Skill library validation binds accepted gate-approved skills only; "
            "gate rejection/quarantine is a lifecycle event.",
            "Gate acceptance is hash-bound to a canonical SkillGateDecisionV1 evidence "
            "artifact; the artifact is evidence, not an independent attestation.",
            "Source episode scope is cross-checked against the supplied source snapshot.",
        ],
    }


def validate_skill_library(
    library: Any,
    *,
    evidence: Mapping[str, bytes] | None = None,
    source_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate SkillLibraryV1 structure/hash/evidence, source scope and gate evidence."""
    return _validate_skill_library_impl(
        library,
        evidence=evidence,
        source_snapshot=source_snapshot,
        require_source=True,
        require_evidence=True,
    )


def _validate_skill_library_structure(library: Any) -> dict[str, Any]:
    """Structural/hash validation used by lifecycle evaluation before evidence is loaded."""
    return _validate_skill_library_impl(
        library,
        evidence=None,
        source_snapshot=None,
        require_source=False,
        require_evidence=False,
    )


# ---------------------------------------------------------------------------
# retrieval
# ---------------------------------------------------------------------------


def _require_unit_float(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ExperienceMemoryError("invalid_budget", f"{field} must be a number in [0, 1]")
    number = float(value)
    if not math.isfinite(number) or number < 0.0 or number > 1.0:
        raise ExperienceMemoryError("invalid_budget", f"{field} must be a finite number in [0, 1]")
    return number


def _validate_query(query: Any) -> dict[str, Any]:
    if not isinstance(query, Mapping):
        raise ExperienceMemoryError("invalid_query", "query must be a mapping")
    allowed = {"case_id", "binary_sha256", "contract_sha256", "defect_class", "fingerprint_tokens"}
    extra = set(query) - allowed
    if extra:
        raise ExperienceMemoryError("invalid_query", f"unknown query keys: {sorted(extra)}")
    for key in ("case_id", "binary_sha256", "contract_sha256"):
        if key not in query:
            raise ExperienceMemoryError("invalid_query", f"query missing {key}")
    out: dict[str, Any] = {
        "case_id": _require_slug(query["case_id"], "query.case_id", "invalid_query"),
        "binary_sha256": _require_hex64(
            query["binary_sha256"], "query.binary_sha256", "invalid_query"
        ),
        "contract_sha256": _require_hex64(
            query["contract_sha256"], "query.contract_sha256", "invalid_query"
        ),
    }
    if "defect_class" in query and query["defect_class"] is not None:
        out["defect_class"] = _require_slug(
            query["defect_class"], "query.defect_class", "invalid_query"
        )
    tokens = query.get("fingerprint_tokens", [])
    if not isinstance(tokens, list):
        raise ExperienceMemoryError("invalid_query", "query.fingerprint_tokens must be a list")
    clean_tokens: list[str] = []
    for index, token in enumerate(tokens):
        clean_tokens.append(
            _require_str(token, f"query.fingerprint_tokens[{index}]", "invalid_query")
        )
    if len(set(clean_tokens)) != len(clean_tokens):
        raise ExperienceMemoryError("invalid_query", "query.fingerprint_tokens duplicates")
    out["fingerprint_tokens"] = clean_tokens
    return out


def _validate_lifecycle_gate_record(
    lifecycle: Any, *, document_kind: str, document_sha256: str
) -> None:
    if lifecycle is None:
        return
    if not isinstance(lifecycle, Mapping):
        raise ExperienceMemoryError("invalid_lifecycle", "lifecycle must be a mapping")
    if lifecycle.get("kind") != LIFECYCLE_KIND:
        raise ExperienceMemoryError("invalid_lifecycle", "lifecycle kind mismatch")
    if lifecycle.get("document_sha256") != document_sha256:
        raise ExperienceMemoryError("invalid_lifecycle", "lifecycle document hash mismatch")
    if lifecycle.get("document_kind") != document_kind:
        raise ExperienceMemoryError("invalid_lifecycle", "lifecycle document kind mismatch")
    status = lifecycle.get("status")
    if status not in {"active", "stale", "expired", "quarantined"}:
        raise ExperienceMemoryError("invalid_lifecycle", f"unknown lifecycle status {status!r}")
    if status != "active":
        codes = lifecycle.get("reason_codes")
        raise ExperienceMemoryError("memory_not_active", f"status={status} reasons={codes}")


def _jaccard(left: Sequence[str], right: Sequence[str]) -> float | None:
    left_set = set(left)
    right_set = set(right)
    if not left_set or not right_set:
        return None
    return round(len(left_set & right_set) / len(left_set | right_set), 4)


def _matches_preregistrations(snapshot_policy: Mapping[str, Any], supplied: Any) -> bool:
    expected = snapshot_policy.get("preregistration")
    if not isinstance(expected, dict) or not isinstance(supplied, Mapping):
        return False
    if set(supplied) != _PREREG_KEYS:
        return False
    return (
        supplied.get("experiment_id") == expected.get("experiment_id")
        and supplied.get("ref") == expected.get("ref")
        and supplied.get("sha256") == expected.get("sha256")
    )


def _episode_rank(item: Mapping[str, Any], query_defect: str | None) -> tuple[Any, ...]:
    episode = item["episode"]
    defect_rank = 0 if (query_defect is not None and episode["defect_class"] == query_defect) else 1
    verified_rank = 0 if episode["outcome"]["verified"] else 1
    cross_rank = 0 if item["reasons"] == ["same_binary_sha256", "same_contract_sha256"] else 1
    return (cross_rank, defect_rank, verified_rank, episode["episode_id"])


def _skill_rank(skill: Mapping[str, Any], query_defect: str | None) -> tuple[Any, ...]:
    defect_rank = 0 if query_defect is not None and skill["defect_class"] == query_defect else 1
    return (defect_rank, skill["skill_id"])


def retrieve_memory_hints(
    snapshot: Any,
    *,
    evidence: Mapping[str, bytes],
    query: Mapping[str, Any],
    skill_library: dict[str, Any] | None = None,
    skill_evidence: Mapping[str, bytes] | None = None,
    source_snapshot: dict[str, Any] | None = None,
    max_episodes: int = 2,
    max_skills: int = 2,
    max_attention_points: int = 5,
    max_hint_chars: int = 5000,
    retrieval_cutoff: int | None = None,
    allow_cross_binary_similarity: bool = False,
    preregistration: Mapping[str, Any] | None = None,
    min_similarity: float = 0.85,
    lifecycle: Mapping[str, Any] | None = None,
    skill_lifecycle: Mapping[str, Any] | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Retrieve bounded memory/skill hints; exact-binary/same-contract by default."""
    if not isinstance(evidence, Mapping):
        raise ExperienceMemoryError(
            "invalid_evidence_refs", "evidence must be supplied for retrieval"
        )
    validation = validate_experience_memory_snapshot(snapshot, evidence=evidence)
    if not validation["checks"]["evidence_files_verified"]:
        raise ExperienceMemoryError("invalid_evidence_refs", "evidence files were not verified")
    if source_snapshot is not None:
        if (
            not isinstance(source_snapshot, Mapping)
            or source_snapshot.get("snapshot_sha256") != snapshot["snapshot_sha256"]
        ):
            raise ExperienceMemoryError(
                "source_snapshot_mismatch",
                "source_snapshot must be the retrieval snapshot",
            )
    q = _validate_query(query)
    max_episodes = _require_int(max_episodes, "max_episodes", "invalid_budget")
    max_skills = _require_int(max_skills, "max_skills", "invalid_budget")
    max_attention_points = _require_int(
        max_attention_points, "max_attention_points", "invalid_budget"
    )
    max_hint_chars = _require_int(max_hint_chars, "max_hint_chars", "invalid_budget", minimum=1)
    if retrieval_cutoff is not None:
        retrieval_cutoff = _require_int(
            retrieval_cutoff, "retrieval_cutoff", "invalid_budget", minimum=1
        )
    allow_cross = _require_bool(
        allow_cross_binary_similarity, "allow_cross_binary_similarity", "invalid_query"
    )
    min_similarity = _require_unit_float(min_similarity, "min_similarity")
    policy = snapshot["retrieval_policy"]
    cross_used = False
    prereg_used: dict[str, Any] | None = None
    if allow_cross:
        if not policy["cross_binary_similarity_enabled"]:
            raise ExperienceMemoryError(
                "cross_binary_similarity_not_preregistered",
                "cross-binary similarity is disabled in this snapshot",
            )
        if not _matches_preregistrations(policy, preregistration):
            raise ExperienceMemoryError(
                "cross_binary_similarity_not_preregistered",
                "preregistration does not match the sealed snapshot",
            )
        if not q["fingerprint_tokens"]:
            raise ExperienceMemoryError(
                "invalid_query", "cross-binary similarity requires query fingerprint_tokens"
            )
        cross_used = True
        prereg_used = dict(policy["preregistration"])
    elif preregistration is not None:
        raise ExperienceMemoryError(
            "invalid_query", "preregistration supplied without allow_cross_binary_similarity"
        )
    effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
    expires_at = snapshot["expires_at"]
    if expires_at is not None and _parse_utc(effective_now) >= _parse_utc(expires_at):
        raise ExperienceMemoryError("memory_expired", f"expired at {expires_at}")
    _validate_lifecycle_gate_record(
        lifecycle, document_kind=SNAPSHOT_KIND, document_sha256=snapshot["snapshot_sha256"]
    )
    library: dict[str, Any] | None = None
    if skill_library is not None:
        if skill_evidence is None:
            raise ExperienceMemoryError("missing_skill_evidence", "skill_evidence is required")
        lib_validation = validate_skill_library(
            skill_library,
            evidence=skill_evidence,
            source_snapshot=snapshot,
        )
        if not lib_validation["checks"]["evidence_files_verified"]:
            raise ExperienceMemoryError(
                "invalid_evidence_refs", "skill evidence files not verified"
            )
        library = skill_library
        if library["expires_at"] is not None and _parse_utc(effective_now) >= _parse_utc(
            library["expires_at"]
        ):
            raise ExperienceMemoryError("memory_expired", "skill library expired")
        _validate_lifecycle_gate_record(
            skill_lifecycle,
            document_kind=SKILL_LIBRARY_KIND,
            document_sha256=library["library_sha256"],
        )
        if not q.get("defect_class"):
            raise ExperienceMemoryError(
                "invalid_query", "defect_class is required for skill retrieval"
            )
    # --- episode candidates ---
    episode_candidates: list[dict[str, Any]] = []
    for episode in snapshot["episodes"]:
        if episode["case_id"] == q["case_id"]:
            continue
        reasons: list[str] = []
        if episode["binary_sha256"] == q["binary_sha256"]:
            if episode["contract_sha256"] != q["contract_sha256"]:
                continue
            reasons = ["same_binary_sha256", "same_contract_sha256"]
        elif cross_used and episode["contract_sha256"] == q["contract_sha256"]:
            similarity = _jaccard(q["fingerprint_tokens"], episode["fingerprint_tokens"])
            if similarity is None or similarity < min_similarity:
                continue
            reasons = [
                "preregistered_cross_binary_similarity",
                "same_contract_sha256",
                f"pattern_similarity={similarity:.4f}",
            ]
        else:
            continue
        episode_candidates.append(
            {"episode": episode, "reasons": reasons, "pattern_similarity": None}
        )
    episode_candidates.sort(key=lambda item: _episode_rank(item, q.get("defect_class")))
    eligible_episode_ids = [item["episode"]["episode_id"] for item in episode_candidates]
    cutoff_episode_ids: list[str] = []
    if retrieval_cutoff is not None and len(episode_candidates) > retrieval_cutoff:
        cutoff_episode_ids = [
            item["episode"]["episode_id"] for item in episode_candidates[retrieval_cutoff:]
        ]
        episode_candidates = episode_candidates[:retrieval_cutoff]
    # --- skill candidates (always exact-binary + same-contract; no cross-binary) ---
    skill_candidates: list[dict[str, Any]] = []
    if library is not None and q.get("defect_class"):
        for skill in library["skills"]:
            if skill["binary_sha256"] != q["binary_sha256"]:
                continue
            if skill["contract_sha256"] != q["contract_sha256"]:
                continue
            if skill["defect_class"] != q["defect_class"]:
                continue
            skill_candidates.append(
                {
                    "skill": skill,
                    "reasons": [
                        "same_binary_sha256",
                        "same_contract_sha256",
                        "same_defect_class",
                        "gate_accepted",
                    ],
                }
            )
        skill_candidates.sort(key=lambda item: _skill_rank(item["skill"], q.get("defect_class")))
    eligible_skill_ids = [item["skill"]["skill_id"] for item in skill_candidates]
    cutoff_skill_ids: list[str] = []
    if retrieval_cutoff is not None and len(skill_candidates) > retrieval_cutoff:
        cutoff_skill_ids = [
            item["skill"]["skill_id"] for item in skill_candidates[retrieval_cutoff:]
        ]
        skill_candidates = skill_candidates[:retrieval_cutoff]
    # --- budgets ---
    episode_limit = min(max_episodes, max_attention_points)
    selected_episodes = episode_candidates[:episode_limit]
    skipped_budget_episode_ids = [
        item["episode"]["episode_id"] for item in episode_candidates[episode_limit:]
    ]
    remaining_points = max(0, max_attention_points - len(selected_episodes))
    selected_skills = skill_candidates[: min(max_skills, remaining_points)]
    skipped_budget_skill_ids = [
        item["skill"]["skill_id"] for item in skill_candidates[:max_skills][len(selected_skills) :]
    ]
    if len(selected_skills) < min(max_skills, len(skill_candidates)):
        skipped_budget_skill_ids.extend(
            item["skill"]["skill_id"]
            for item in skill_candidates[min(max_skills, len(skill_candidates)) :]
        )
    # Deduplicate skipped list deterministically while keeping order.
    skipped_budget_skill_ids = list(dict.fromkeys(skipped_budget_skill_ids))
    hints: list[dict[str, Any]] = []
    for item in selected_episodes:
        episode = item["episode"]
        hints.append(
            {
                "hint_type": "episode",
                "hint_id": episode["episode_id"],
                "episode_id": episode["episode_id"],
                "case_id": episode["case_id"],
                "defect_class": episode["defect_class"],
                "binary_sha256": episode["binary_sha256"],
                "contract_sha256": episode["contract_sha256"],
                "lesson": episode["hint"]["lesson"],
                "attention_point": episode["hint"]["attention_point"],
                "outcome": dict(episode["outcome"]),
                "evidence_refs": list(episode["evidence_refs"]),
                "skill_ids": list(episode["skill_ids"]),
                "reasons": list(item["reasons"]),
            }
        )
    for item in selected_skills:
        skill = item["skill"]
        hints.append(
            {
                "hint_type": "skill",
                "hint_id": skill["skill_id"],
                "skill_id": skill["skill_id"],
                "defect_class": skill["defect_class"],
                "binary_sha256": skill["binary_sha256"],
                "contract_sha256": skill["contract_sha256"],
                "precondition": skill["precondition"],
                "behavior_change": skill["behavior_change"],
                "source_episode_ids": list(skill["source_episode_ids"]),
                "evidence_refs": list(skill["evidence_refs"]),
                "gate_decision_sha256": skill["gate_decision_sha256"],
                "reasons": list(item["reasons"]),
            }
        )
    char_skipped: list[str] = []
    prompt_block = ""
    prompt_hint_ids: list[str] = []
    if hints:
        while hints:
            block = {"kind": HINT_BLOCK_KIND, "schema_version": 1, "hints": hints}
            prompt_block = _canonical_json(block)
            if len(prompt_block) <= max_hint_chars:
                prompt_hint_ids = [hint["hint_id"] for hint in hints]
                break
            dropped = hints.pop()
            char_skipped.append(dropped["hint_id"])
            prompt_block = ""
            prompt_hint_ids = []
    truncated = bool(
        cutoff_episode_ids
        or cutoff_skill_ids
        or skipped_budget_episode_ids
        or skipped_budget_skill_ids
        or char_skipped
    )
    result: dict[str, Any] = {
        "kind": RETRIEVAL_KIND,
        "schema_version": 1,
        "snapshot_sha256": snapshot["snapshot_sha256"],
        "skill_library_sha256": library["library_sha256"] if library is not None else None,
        "query": q,
        "policy": {
            "default": DEFAULT_RETRIEVAL_MODE,
            "cross_binary_similarity_enabled": policy["cross_binary_similarity_enabled"],
            "cross_binary_similarity_used": cross_used,
            "preregistration": prereg_used,
        },
        "hints": hints,
        "prompt_block": prompt_block,
        "prompt_hint_ids": prompt_hint_ids,
        "episode_ids": [hint["hint_id"] for hint in hints if hint["hint_type"] == "episode"],
        "skill_ids": [hint["hint_id"] for hint in hints if hint["hint_type"] == "skill"],
        "budget": {
            "max_episodes": max_episodes,
            "max_skills": max_skills,
            "max_attention_points": max_attention_points,
            "max_hint_chars": max_hint_chars,
            "retrieval_cutoff": retrieval_cutoff,
            "eligible_episodes": len(eligible_episode_ids),
            "eligible_skills": len(eligible_skill_ids),
            "attention_points_used": len(hints),
            "prompt_chars": len(prompt_block),
            "truncated": truncated,
        },
        "skipped": {
            "cutoff_episode_ids": cutoff_episode_ids,
            "cutoff_skill_ids": cutoff_skill_ids,
            "budget_episode_ids": skipped_budget_episode_ids,
            "budget_skill_ids": skipped_budget_skill_ids,
            "char_budget_skipped_ids": char_skipped,
        },
        "claims": {
            "memory_retrieved": bool(hints),
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
            "cross_binary_similarity_used": cross_used,
            "success_claimed": False,
        },
    }
    return result


# ---------------------------------------------------------------------------
# participation
# ---------------------------------------------------------------------------


def _validate_proof_value(value: Any, field: str = "verification_proof") -> dict[str, Any]:
    proof = _require_exact_keys(value, _PROOF_KEYS, field, "invalid_participation")
    _require_str(proof["proof_ref"], f"{field}.proof_ref", "invalid_participation")
    _require_hex64(proof["proof_sha256"], f"{field}.proof_sha256", "invalid_participation")
    return {"proof_ref": proof["proof_ref"], "proof_sha256": proof["proof_sha256"]}


def _participation_record_hash(record: Mapping[str, Any]) -> str:
    return _hash_domain(PARTICIPATION_KIND, record, "record_sha256")


def _participation_stable_fields(record: Mapping[str, Any]) -> dict[str, Any]:
    """Semantic fields used for replay/idempotency; excludes commit-time data."""
    return {
        key: value
        for key, value in record.items()
        if key not in {"created_at", "record_sha256"}
    }


def _derive_participation_id(core: Mapping[str, Any]) -> str:
    stable = {
        key: value
        for key, value in core.items()
        if key not in {"created_at", "participation_id", "record_sha256"}
    }
    digest = _sha256(
        (PARTICIPATION_ID_KIND + "\n").encode("utf-8")
        + _canonical_json(stable).encode("utf-8")
    )
    return "part-" + digest[:16]


def _validate_participation_rules(
    record: Mapping[str, Any], *, revoked_proof_sha256s: set[str]
) -> None:
    entered = _require_bool(record["entered_prompt"], "entered_prompt", "invalid_participation")
    referenced = _require_bool(record["referenced"], "referenced", "invalid_participation")
    affected = _require_bool(record["affected_plan"], "affected_plan", "invalid_participation")
    applied = _require_bool(record["applied"], "applied", "invalid_participation")
    verified = _require_bool(record["verified"], "verified", "invalid_participation")
    if not entered and (referenced or affected or applied or verified):
        raise ExperienceMemoryError(
            "unused_hint_cannot_be_success",
            "a hint that did not enter the prompt cannot be referenced/affected/applied/verified",
        )
    if verified and not applied:
        raise ExperienceMemoryError("invalid_participation", "verified requires applied=true")
    proof = record["verification_proof"]
    if verified:
        if proof is None:
            raise ExperienceMemoryError(
                "invalid_participation", "verified requires verification_proof"
            )
        checked = _validate_proof_value(proof)
        if checked["proof_sha256"] in revoked_proof_sha256s:
            raise ExperienceMemoryError("revoked_proof", checked["proof_sha256"])
    elif proof is not None:
        raise ExperienceMemoryError(
            "invalid_participation", "verification_proof must be null when verified=false"
        )
    if record["success"] is not (entered and applied and verified):
        raise ExperienceMemoryError("invalid_participation", "success does not match stages")
    if record["unused"] is not (not entered):
        raise ExperienceMemoryError("invalid_participation", "unused does not match entered_prompt")


def _validate_participation_retrieval_binding(
    *,
    retrieval: Mapping[str, Any] | None,
    snapshot_hash: str,
    library_hash: str | None,
    target: str,
    case: str,
    prompt_hash: str,
    entered_prompt: bool,
) -> None:
    # Bind an entered/verified participation record to its retrieval proof.
    # Entered-prompt records must carry retrieval: snapshot/library hashes,
    # query.case_id equal to record case_id, prompt_block hash == prompt_sha256,
    # and target in prompt_hint_ids. Unused records may omit retrieval.
    if retrieval is None:
        if entered_prompt:
            raise ExperienceMemoryError(
                "retrieval_binding_required",
                "entered_prompt/verified participation requires retrieval binding",
            )
        return
    if not isinstance(retrieval, Mapping):
        raise ExperienceMemoryError("invalid_participation", "retrieval must be a mapping")
    if retrieval.get("snapshot_sha256") != snapshot_hash:
        raise ExperienceMemoryError("invalid_participation", "retrieval snapshot mismatch")
    if library_hash is not None and retrieval.get("skill_library_sha256") != library_hash:
        raise ExperienceMemoryError("invalid_participation", "retrieval skill library mismatch")
    query = retrieval.get("query")
    if not isinstance(query, Mapping):
        raise ExperienceMemoryError(
            "retrieval_binding_required", "retrieval query binding is required"
        )
    query_case = query.get("case_id")
    if not isinstance(query_case, str) or not query_case:
        raise ExperienceMemoryError(
            "retrieval_binding_required", "retrieval query.case_id is required"
        )
    if query_case != case:
        raise ExperienceMemoryError(
            "case_binding_mismatch", f"retrieval query case {query_case!r} != {case!r}"
        )
    prompt_block = retrieval.get("prompt_block")
    if not isinstance(prompt_block, str):
        raise ExperienceMemoryError(
            "retrieval_binding_required", "retrieval prompt_block binding is required"
        )
    if _sha256(prompt_block.encode("utf-8")) != prompt_hash:
        raise ExperienceMemoryError(
            "prompt_hash_mismatch", "prompt_sha256 does not match retrieval prompt_block"
        )
    prompt_ids = retrieval.get("prompt_hint_ids")
    if not isinstance(prompt_ids, list) or not all(
        isinstance(item, str) and item for item in prompt_ids
    ):
        raise ExperienceMemoryError("invalid_participation", "retrieval prompt_hint_ids invalid")
    if entered_prompt and target not in prompt_ids:
        raise ExperienceMemoryError(
            "hint_not_entered_prompt", "entered_prompt=true but hint is not in prompt_hint_ids"
        )


def record_participation(
    *,
    snapshot_sha256: str,
    target_kind: str,
    target_id: str,
    case_id: str,
    run_id: str,
    prompt_sha256: str,
    entered_prompt: bool,
    referenced: bool = False,
    affected_plan: bool = False,
    applied: bool = False,
    verified: bool = False,
    verification_proof: Mapping[str, Any] | None = None,
    verification_proof_bytes: bytes | None = None,
    skill_library_sha256: str | None = None,
    created_at: str | None = None,
    participation_id: str | None = None,
    retrieval: Mapping[str, Any] | None = None,
    revoked_proof_sha256s: Sequence[str] = (),
) -> dict[str, Any]:
    """Build a canonical participation record; unused hints can never be success."""
    snapshot_hash = _require_hex64(snapshot_sha256, "snapshot_sha256")
    if target_kind not in {"episode", "skill"}:
        raise ExperienceMemoryError("invalid_participation", "target_kind must be episode or skill")
    target = _require_slug(target_id, "target_id", "invalid_participation")
    case = _require_slug(case_id, "case_id", "invalid_participation")
    run = _require_str(run_id, "run_id", "invalid_participation")
    prompt_hash = _require_hex64(prompt_sha256, "prompt_sha256")
    if target_kind == "skill":
        library_hash: str | None = _require_hex64(
            skill_library_sha256, "skill_library_sha256", "invalid_participation"
        )
    else:
        library_hash = (
            _require_hex64(skill_library_sha256, "skill_library_sha256", "invalid_participation")
            if skill_library_sha256 is not None
            else None
        )
    created = created_at if created_at is not None else _now_utc()
    _require_utc(created, "created_at", "invalid_participation")
    revoked = {
        _require_hex64(item, "revoked_proof_sha256s entry", "invalid_participation")
        for item in revoked_proof_sha256s
    }
    entered = _require_bool(entered_prompt, "entered_prompt", "invalid_participation")
    referenced_flag = _require_bool(referenced, "referenced", "invalid_participation")
    affected_flag = _require_bool(affected_plan, "affected_plan", "invalid_participation")
    applied_flag = _require_bool(applied, "applied", "invalid_participation")
    verified_flag = _require_bool(verified, "verified", "invalid_participation")
    if not entered and (referenced_flag or affected_flag or applied_flag or verified_flag):
        raise ExperienceMemoryError(
            "unused_hint_cannot_be_success",
            "a hint that did not enter the prompt cannot be referenced/affected/applied/verified",
        )
    if verified_flag and not applied_flag:
        raise ExperienceMemoryError("invalid_participation", "verified requires applied=true")
    if verified_flag:
        if verification_proof is None:
            raise ExperienceMemoryError(
                "invalid_participation", "verified requires verification_proof"
            )
        proof = _validate_proof_value(verification_proof)
        if proof["proof_sha256"] in revoked:
            raise ExperienceMemoryError("revoked_proof", proof["proof_sha256"])
        if verification_proof_bytes is None:
            raise ExperienceMemoryError(
                "verification_proof_bytes_required",
                "verified requires verification_proof_bytes matching proof_sha256",
            )
        if not isinstance(verification_proof_bytes, bytes) or not verification_proof_bytes:
            raise ExperienceMemoryError("invalid_participation", "verification_proof_bytes invalid")
        if _sha256(verification_proof_bytes) != proof["proof_sha256"]:
            raise ExperienceMemoryError("proof_hash_mismatch", "verification proof bytes mismatch")
    else:
        if verification_proof is not None or verification_proof_bytes is not None:
            raise ExperienceMemoryError(
                "invalid_participation", "verification_proof is only allowed when verified=true"
            )
        proof = None
    _validate_participation_retrieval_binding(
        retrieval=retrieval,
        snapshot_hash=snapshot_hash,
        library_hash=library_hash,
        target=target,
        case=case,
        prompt_hash=prompt_hash,
        entered_prompt=entered,
    )
    core: dict[str, Any] = {
        "kind": PARTICIPATION_KIND,
        "schema_version": 1,
        "participation_id": "",
        "created_at": created,
        "snapshot_sha256": snapshot_hash,
        "skill_library_sha256": library_hash,
        "target_kind": target_kind,
        "target_id": target,
        "case_id": case,
        "run_id": run,
        "prompt_sha256": prompt_hash,
        "entered_prompt": _require_bool(entered_prompt, "entered_prompt", "invalid_participation"),
        "referenced": _require_bool(referenced, "referenced", "invalid_participation"),
        "affected_plan": _require_bool(affected_plan, "affected_plan", "invalid_participation"),
        "applied": _require_bool(applied, "applied", "invalid_participation"),
        "verified": _require_bool(verified, "verified", "invalid_participation"),
        "verification_proof": proof,
        "success": False,
        "unused": False,
    }
    core["success"] = bool(core["entered_prompt"] and core["applied"] and core["verified"])
    core["unused"] = not core["entered_prompt"]
    _validate_participation_rules(core, revoked_proof_sha256s=revoked)
    if participation_id is None:
        pid = _derive_participation_id(core)
    else:
        pid = _require_slug(participation_id, "participation_id", "invalid_participation")
    core["participation_id"] = pid
    core["record_sha256"] = _participation_record_hash(core)
    _reject_hidden_truth(core)
    return core


def validate_participation_record(
    record: Any, *, revoked_proof_sha256s: Sequence[str] = ()
) -> dict[str, Any]:
    """Validate a canonical participation record (hash/stages/proof/revocation)."""
    doc = _require_exact_keys(record, _PARTICIPATION_KEYS, "participation", "invalid_participation")
    if doc["kind"] != PARTICIPATION_KIND or doc["schema_version"] != 1:
        raise ExperienceMemoryError("invalid_participation", "participation kind/version mismatch")
    _require_slug(doc["participation_id"], "participation_id", "invalid_participation")
    _require_utc(doc["created_at"], "created_at", "invalid_participation")
    _require_hex64(doc["snapshot_sha256"], "snapshot_sha256", "invalid_participation")
    if doc["skill_library_sha256"] is not None:
        _require_hex64(doc["skill_library_sha256"], "skill_library_sha256", "invalid_participation")
    if doc["target_kind"] not in {"episode", "skill"}:
        raise ExperienceMemoryError("invalid_participation", "target_kind invalid")
    if doc["target_kind"] == "skill" and doc["skill_library_sha256"] is None:
        raise ExperienceMemoryError(
            "invalid_participation", "skill target requires skill_library_sha256"
        )
    _require_slug(doc["target_id"], "target_id", "invalid_participation")
    _require_slug(doc["case_id"], "case_id", "invalid_participation")
    _require_str(doc["run_id"], "run_id", "invalid_participation")
    _require_hex64(doc["prompt_sha256"], "prompt_sha256", "invalid_participation")
    revoked = {
        _require_hex64(item, "revoked_proof_sha256s entry", "invalid_participation")
        for item in revoked_proof_sha256s
    }
    _validate_participation_rules(doc, revoked_proof_sha256s=revoked)
    expected = _participation_record_hash(doc)
    if doc["record_sha256"] != expected:
        raise ExperienceMemoryError("hash_mismatch", "participation record_sha256 mismatch")
    _reject_hidden_truth(doc)
    return {
        "kind": "MemoryParticipationValidationV1",
        "schema_version": 1,
        "valid": True,
        "participation_id": doc["participation_id"],
        "record_sha256": expected,
        "success": doc["success"],
        "unused": doc["unused"],
        "verified": doc["verified"],
        "claims": {
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
        },
    }


# ---------------------------------------------------------------------------
# lifecycle
# ---------------------------------------------------------------------------


def _lifecycle_check_map(
    mapping: Any,
    pairs: Sequence[tuple[str, str]],
    *,
    code: str,
    reasons: list[dict[str, str]],
) -> bool:
    if mapping is None:
        return False
    if not isinstance(mapping, Mapping):
        raise ExperienceMemoryError("invalid_context", f"{code} context must be a mapping")
    checked = False
    for key, expected in pairs:
        if key not in mapping:
            reasons.append({"code": code, "detail": f"missing current value for {key}"})
            checked = True
            continue
        actual = _require_hex64(mapping[key], f"{code}[{key}]", "invalid_context")
        if actual != expected:
            reasons.append({"code": code, "detail": key})
        checked = True
    return checked


def _match_gate_rejections(document: Mapping[str, Any], rejections: Any) -> list[dict[str, str]]:
    if rejections is None:
        return []
    if not isinstance(rejections, (list, tuple)):
        raise ExperienceMemoryError("invalid_context", "gate_rejections must be a list")
    doc_kind = document["kind"]
    doc_hash = document.get("snapshot_sha256") or document.get("library_sha256")
    case_ids: set[str] = set()
    episode_ids: set[str] = set()
    skill_ids: set[str] = set()
    if doc_kind == SNAPSHOT_KIND:
        case_ids = {case["case_id"] for case in document["train_cases"]}
        episode_ids = {episode["episode_id"] for episode in document["episodes"]}
    else:
        skill_ids = {skill["skill_id"] for skill in document["skills"]}
    matched: list[dict[str, str]] = []
    allowed = {
        "snapshot_sha256",
        "library_sha256",
        "episode_ids",
        "skill_ids",
        "case_ids",
        "gate_sha256",
    }
    for index, item in enumerate(rejections):
        rejection = _require_exact_keys(
            item,
            set(item.keys()) if isinstance(item, dict) else set(),
            f"gate_rejections[{index}]",
            "invalid_context",
        )
        if set(rejection) - allowed:
            raise ExperienceMemoryError("invalid_context", f"gate_rejections[{index}] unknown keys")
        if not (
            {"snapshot_sha256", "library_sha256", "episode_ids", "skill_ids", "case_ids"}
            & set(rejection)
        ):
            raise ExperienceMemoryError(
                "invalid_context", f"gate_rejections[{index}] has no target"
            )
        is_match = False
        if "snapshot_sha256" in rejection:
            _require_hex64(
                rejection["snapshot_sha256"],
                f"gate_rejections[{index}].snapshot_sha256",
                "invalid_context",
            )
            is_match = is_match or rejection["snapshot_sha256"] == doc_hash
        if "library_sha256" in rejection:
            _require_hex64(
                rejection["library_sha256"],
                f"gate_rejections[{index}].library_sha256",
                "invalid_context",
            )
            is_match = is_match or rejection["library_sha256"] == doc_hash
        for field, pool in (
            ("episode_ids", episode_ids),
            ("case_ids", case_ids),
            ("skill_ids", skill_ids),
        ):
            if field in rejection:
                values = rejection[field]
                if not isinstance(values, list) or not values:
                    raise ExperienceMemoryError(
                        "invalid_context", f"gate_rejections[{index}].{field} invalid"
                    )
                clean = {
                    _require_slug(v, f"gate_rejections[{index}].{field}", "invalid_context")
                    for v in values
                }
                is_match = is_match or bool(clean & pool)
        if is_match:
            gate_sha = (
                _require_hex64(
                    rejection["gate_sha256"],
                    f"gate_rejections[{index}].gate_sha256",
                    "invalid_context",
                )
                if "gate_sha256" in rejection
                else ""
            )
            matched.append({"code": "gate_rejection", "detail": gate_sha or f"index={index}"})
    return matched


def _match_security_advisories(
    document: Mapping[str, Any], advisories: Any
) -> list[dict[str, str]]:
    if advisories is None:
        return []
    if not isinstance(advisories, (list, tuple)):
        raise ExperienceMemoryError("invalid_context", "security_advisories must be a list")
    doc_kind = document["kind"]
    doc_hash = document.get("snapshot_sha256") or document.get("library_sha256")
    evidence_refs = {entry["ref"] for entry in document["evidence_files"]}
    if doc_kind == SNAPSHOT_KIND:
        defect_classes = {case["defect_class"] for case in document["train_cases"]}
        binaries = {case["binary_sha256"] for case in document["train_cases"]}
        oracles = {case["oracle_sha256"] for case in document["train_cases"]}
        case_ids = {case["case_id"] for case in document["train_cases"]}
    else:
        defect_classes = {skill["defect_class"] for skill in document["skills"]}
        binaries = {skill["binary_sha256"] for skill in document["skills"]}
        oracles = set()
        case_ids = set()
    allowed = {
        "advisory_id",
        "snapshot_sha256",
        "library_sha256",
        "evidence_refs",
        "defect_classes",
        "binary_sha256s",
        "oracle_sha256s",
        "case_ids",
    }
    matched: list[dict[str, str]] = []
    for index, item in enumerate(advisories):
        if not isinstance(item, dict):
            raise ExperienceMemoryError(
                "invalid_context", f"security_advisories[{index}] must be an object"
            )
        if set(item) - allowed:
            raise ExperienceMemoryError(
                "invalid_context", f"security_advisories[{index}] unknown keys"
            )
        if "advisory_id" not in item:
            raise ExperienceMemoryError(
                "invalid_context", f"security_advisories[{index}] missing advisory_id"
            )
        advisory_id = _require_slug(
            item["advisory_id"], f"security_advisories[{index}].advisory_id", "invalid_context"
        )
        criteria = set(item) - {"advisory_id"}
        if not criteria:
            raise ExperienceMemoryError(
                "invalid_context",
                f"security_advisories[{index}] requires at least one match criterion",
            )
        is_match = False
        for field, pool in (
            ("snapshot_sha256", {doc_hash} if doc_kind == SNAPSHOT_KIND else set()),
            ("library_sha256", {doc_hash} if doc_kind == SKILL_LIBRARY_KIND else set()),
            ("evidence_refs", evidence_refs),
            ("defect_classes", defect_classes),
            ("binary_sha256s", binaries),
            ("oracle_sha256s", oracles),
            ("case_ids", case_ids),
        ):
            if field not in item:
                continue
            value = item[field]
            if field in {"snapshot_sha256", "library_sha256"}:
                clean_hash = _require_hex64(
                    value, f"security_advisories[{index}].{field}", "invalid_context"
                )
                is_match = is_match or clean_hash in pool
            else:
                if not isinstance(value, list) or not value:
                    raise ExperienceMemoryError(
                        "invalid_context", f"security_advisories[{index}].{field} invalid"
                    )
                if field in {"binary_sha256s", "oracle_sha256s"}:
                    clean_values = {
                        _require_hex64(
                            v, f"security_advisories[{index}].{field}", "invalid_context"
                        )
                        for v in value
                    }
                else:
                    clean_values = {
                        _require_slug(v, f"security_advisories[{index}].{field}", "invalid_context")
                        for v in value
                    }
                is_match = is_match or bool(clean_values & pool)
        if is_match:
            matched.append({"code": "security_advisory", "detail": advisory_id})
    return matched


def evaluate_memory_lifecycle(
    document: Any,
    *,
    now: str,
    current_engine_version: str | None = None,
    current_schema_version: int | str | None = None,
    current_contract_sha256s: Mapping[str, str] | None = None,
    current_binary_sha256s: Mapping[str, str] | None = None,
    current_oracle_sha256s: Mapping[str, str] | None = None,
    gate_rejections: Sequence[Mapping[str, Any]] = (),
    security_advisories: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Evaluate active/stale/expired/quarantined status without mutating memory."""
    _require_utc(now, "now", "invalid_timestamp")
    if not isinstance(document, Mapping):
        raise ExperienceMemoryError("invalid_document", "document must be a mapping")
    kind = document.get("kind")
    if kind == SNAPSHOT_KIND:
        validate_experience_memory_snapshot(document, evidence=None)
        doc_hash = document["snapshot_sha256"]
        contract_pairs = [
            (case["case_id"], case["contract_sha256"]) for case in document["train_cases"]
        ]
        binary_pairs = [
            (case["case_id"], case["binary_sha256"]) for case in document["train_cases"]
        ]
        oracle_pairs = [
            (case["case_id"], case["oracle_sha256"]) for case in document["train_cases"]
        ]
    elif kind == SKILL_LIBRARY_KIND:
        _validate_skill_library_structure(document)
        doc_hash = document["library_sha256"]
        contract_pairs = []
        binary_pairs = []
        oracle_pairs = []
        for skill in document["skills"]:
            key = skill["skill_id"]
            contract_pairs.append((key, skill["contract_sha256"]))
            binary_pairs.append((key, skill["binary_sha256"]))
        oracle_pairs = []
    else:
        raise ExperienceMemoryError(
            "invalid_document", "document kind must be a memory snapshot or skill library"
        )
    reasons: list[dict[str, str]] = []
    if now < document["created_at"]:
        reasons.append({"code": "clock_anomaly", "detail": "now is before created_at"})
    if document["expires_at"] is not None and _parse_utc(now) >= _parse_utc(document["expires_at"]):
        reasons.append({"code": "memory_expired", "detail": f"expires_at={document['expires_at']}"})
    if current_schema_version is not None:
        if isinstance(current_schema_version, bool):
            raise ExperienceMemoryError("invalid_context", "current_schema_version invalid")
        if current_schema_version != document["schema_version"]:
            reasons.append(
                {
                    "code": "schema_changed",
                    "detail": f"{document['schema_version']} -> {current_schema_version}",
                }
            )
    if current_engine_version is not None:
        _require_str(current_engine_version, "current_engine_version", "invalid_context")
        if current_engine_version != document["engine_version"]:
            reasons.append(
                {
                    "code": "engine_version_changed",
                    "detail": f"{document['engine_version']} -> {current_engine_version}",
                }
            )
    contract_checked = _lifecycle_check_map(
        current_contract_sha256s, contract_pairs, code="contract_revision", reasons=reasons
    )
    binary_checked = _lifecycle_check_map(
        current_binary_sha256s, binary_pairs, code="binary_mismatch", reasons=reasons
    )
    oracle_checked = False
    if kind == SNAPSHOT_KIND:
        oracle_checked = _lifecycle_check_map(
            current_oracle_sha256s, oracle_pairs, code="oracle_changed", reasons=reasons
        )
    reasons.extend(_match_gate_rejections(document, list(gate_rejections)))
    reasons.extend(_match_security_advisories(document, list(security_advisories)))
    codes = [reason["code"] for reason in reasons]
    if "gate_rejection" in codes or "security_advisory" in codes:
        status = "quarantined"
    elif "memory_expired" in codes:
        status = "expired"
    elif reasons:
        status = "stale"
    else:
        status = "active"
    return {
        "kind": LIFECYCLE_KIND,
        "schema_version": 1,
        "document_kind": kind,
        "document_sha256": doc_hash,
        "evaluated_at": now,
        "status": status,
        "reasons": reasons,
        "reason_codes": codes,
        "checks": {
            "schema_checked": current_schema_version is not None,
            "engine_checked": current_engine_version is not None,
            "contracts_checked": contract_checked,
            "binaries_checked": binary_checked,
            "oracles_checked": oracle_checked,
            "expiry_checked": document["expires_at"] is not None,
            "gate_rejections_checked": bool(gate_rejections),
            "security_advisories_checked": bool(security_advisories),
        },
        "claims": {
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
            "cross_binary_similarity_used": False,
        },
    }


# ---------------------------------------------------------------------------
# append-only canonical store
# ---------------------------------------------------------------------------


_LIFECYCLE_CONTEXT_KEYS = {
    "engine_version",
    "schema_version",
    "contract_sha256s",
    "binary_sha256s",
    "oracle_sha256s",
    "gate_rejections",
    "security_advisories",
}


def _evaluate_document_lifecycle(
    document: Mapping[str, Any],
    *,
    now: str,
    lifecycle_context: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate a document's lifecycle with optional current-state drift context."""
    if lifecycle_context is None:
        return evaluate_memory_lifecycle(document, now=now)
    if not isinstance(lifecycle_context, Mapping):
        raise ExperienceMemoryError("invalid_context", "lifecycle_context must be a mapping")
    unknown = set(lifecycle_context) - _LIFECYCLE_CONTEXT_KEYS
    if unknown:
        raise ExperienceMemoryError(
            "invalid_context", f"lifecycle_context unknown keys: {sorted(unknown)}"
        )
    return evaluate_memory_lifecycle(
        document,
        now=now,
        current_engine_version=lifecycle_context.get("engine_version"),
        current_schema_version=lifecycle_context.get("schema_version"),
        current_contract_sha256s=lifecycle_context.get("contract_sha256s"),
        current_binary_sha256s=lifecycle_context.get("binary_sha256s"),
        current_oracle_sha256s=lifecycle_context.get("oracle_sha256s"),
        gate_rejections=lifecycle_context.get("gate_rejections") or (),
        security_advisories=lifecycle_context.get("security_advisories") or (),
    )


def _raise_lifecycle_error(status: str, label: str, reasons: Sequence[Mapping[str, Any]]) -> None:
    codes = {
        "revoked": "memory_revoked",
        "quarantined": "memory_quarantined",
        "expired": "memory_expired",
        "stale": "memory_stale",
    }
    code = codes.get(status, "memory_not_active")
    raise ExperienceMemoryError(
        code,
        f"{label} status={status} reasons={[item.get('reason_code') for item in reasons]}",
    )


def _store_io(action: str, exc: OSError) -> ExperienceMemoryError:
    return ExperienceMemoryError("store_io_error", f"{action}: {exc.strerror or exc}")


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise _store_io(f"open directory {path}", exc) from exc
    try:
        os.fsync(fd)
    except OSError as exc:
        raise _store_io(f"fsync directory {path}", exc) from exc
    finally:
        os.close(fd)


def _ensure_directory(path: Path) -> None:
    missing: list[Path] = []
    probe = path
    while not probe.exists():
        missing.append(probe)
        if probe.parent == probe:
            break
        probe = probe.parent
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise _store_io(f"create directory {path}", exc) from exc
    for directory in reversed(missing):
        _fsync_directory(directory.parent)


def _write_durable_temp(parent: Path, data: bytes) -> Path:
    try:
        fd, name = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=parent)
    except OSError as exc:
        raise _store_io(f"create temp file in {parent}", exc) from exc
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            written = handle.write(data)
            if written != len(data):
                raise OSError("short write")
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        try:
            temp.unlink()
        except OSError:
            pass
        raise _store_io(f"write temp file for {parent}", exc) from exc
    return temp


def _publish_immutable(path: Path, data: bytes) -> None:
    parent = path.parent
    _ensure_directory(parent)

    def verify_existing() -> None:
        try:
            existing = path.read_bytes()
        except OSError as exc:
            raise _store_io(f"read existing immutable {path}", exc) from exc
        if existing != data:
            raise ExperienceMemoryError(
                "store_corrupt", f"immutable file changed: {path.name}"
            )
        _fsync_directory(parent)

    if path.exists():
        verify_existing()
        return
    temp: Path | None = _write_durable_temp(parent, data)
    try:
        try:
            os.link(temp, path)
        except FileExistsError:
            verify_existing()
        else:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise _store_io(f"remove temp file {temp}", exc) from exc
            temp = None
            _fsync_directory(parent)
    except OSError as exc:
        raise _store_io(f"publish immutable {path}", exc) from exc
    finally:
        if temp is not None:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _atomic_replace(path: Path, data: bytes) -> None:
    parent = path.parent
    _ensure_directory(parent)
    temp: Path | None = _write_durable_temp(parent, data)
    try:
        try:
            os.replace(temp, path)
        except OSError as exc:
            raise _store_io(f"replace {path}", exc) from exc
        temp = None
        _fsync_directory(parent)
    finally:
        if temp is not None:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _serialized_append(method: Any) -> Any:
    @functools.wraps(method)
    def wrapper(self: Any, *args: Any, **kwargs: Any) -> Any:
        with self.index_lock(exclusive=True):
            return method(self, *args, **kwargs)

    return wrapper


class ExperienceMemoryStore:
    """Append-only hash-chained store for canonical memory/skill/participation records.

    The index chain binds every record to its predecessor; snapshot, skill
    library, evidence, proof and participation files are immutable and bound by
    length+SHA-256.  There is no delete/overwrite/un-revoke API.
    """

    INDEX_FILE = "index.jsonl"
    INDEX_LOCK_FILE = ".index.lock"

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._thread_lock = threading.RLock()
        self._lock_local = threading.local()

    @contextmanager
    def index_lock(self, *, exclusive: bool = True) -> Any:
        """Thread-safe reentrant shared/exclusive flock over the store ledger.

        Every acquisition opens its own lock-file descriptor so separate store
        instances and processes interoperate through flock.  Reentrancy is
        tracked per thread; a nested shared lock under an exclusive lock is
        allowed, while upgrading a shared outer lock to exclusive fails closed.
        """
        self._thread_lock.acquire()
        try:
            state = getattr(self._lock_local, "state", None)
            if state is not None:
                if exclusive and not state["exclusive"]:
                    raise ExperienceMemoryError(
                        "lock_mode_conflict", "cannot upgrade a shared lock to exclusive"
                    )
                state["depth"] += 1
                try:
                    yield
                finally:
                    state["depth"] -= 1
                return
            try:
                _ensure_directory(self.root)
                handle = (self.root / self.INDEX_LOCK_FILE).open("a+b")
            except OSError as exc:
                raise _store_io("open index lock", exc) from exc
            acquired = False
            state = None
            try:
                while True:
                    try:
                        fcntl.flock(
                            handle.fileno(),
                            fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH,
                        )
                        break
                    except InterruptedError:
                        continue
                acquired = True
                state = {
                    "exclusive": bool(exclusive),
                    "depth": 1,
                    "handle": handle,
                }
                self._lock_local.state = state
                yield
            finally:
                if state is not None and getattr(self._lock_local, "state", None) is state:
                    self._lock_local.state = None
                    try:
                        if acquired:
                            while True:
                                try:
                                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                                    break
                                except InterruptedError:
                                    continue
                    finally:
                        handle.close()
                else:
                    if acquired:
                        try:
                            while True:
                                try:
                                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                                    break
                                except InterruptedError:
                                    continue
                        finally:
                            handle.close()
                    else:
                        handle.close()
        finally:
            self._thread_lock.release()

    def index_snapshot(self) -> list[dict[str, Any]]:
        return self.read_index()

    def repair_partial_index(self) -> int:
        """Repair only an unterminated/corrupt tail; never drop a complete record."""
        with self.index_lock(exclusive=True):
            path = self.root / self.INDEX_FILE
            if not path.exists():
                return 0
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise _store_io("read index for repair", exc) from exc
            if not data or data.endswith(b"\n"):
                return 0
            last_nl = data.rfind(b"\n")
            prefix = data[: last_nl + 1]
            tail = data[last_nl + 1 :]
            try:
                prefix_records = self._read_index_bytes(prefix) if prefix else []
            except ExperienceMemoryError as exc:
                raise ExperienceMemoryError(
                    "index_tampered", "cannot repair index with corrupt complete prefix"
                ) from exc
            previous = prefix_records[-1]["record_sha256"] if prefix_records else None
            try:
                self._parse_index_record(
                    tail,
                    line_number=len(prefix_records) + 1,
                    expected_seq=len(prefix_records) + 1,
                    previous=previous,
                )
            except ExperienceMemoryError:
                new_data = prefix
                removed = len(data) - len(new_data)
            else:
                new_data = data + b"\n"
                removed = 0
            if new_data != data:
                _atomic_replace(path, new_data)
            return removed

    # -- index chain --------------------------------------------------------

    def _index_record_hash(self, record: Mapping[str, Any]) -> str:
        return _hash_domain(INDEX_RECORD_KIND, record, "record_sha256")

    def _parse_index_record(
        self,
        raw: bytes,
        *,
        line_number: int,
        expected_seq: int,
        previous: str | None,
    ) -> dict[str, Any]:
        try:
            line = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} is not valid UTF-8"
            ) from exc
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} invalid JSON"
            ) from exc
        if not isinstance(record, dict):
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} is not an object"
            )
        if record.get("record_type") not in {
            "snapshot",
            "skill_library",
            "lifecycle",
            "participation",
        }:
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} has unknown record_type"
            )
        stored_hash = record.get("record_sha256")
        if not isinstance(stored_hash, str):
            raise ExperienceMemoryError("index_tampered", f"line {line_number} missing hash")
        expected_hash = self._index_record_hash(record)
        if stored_hash != expected_hash:
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} record hash mismatch"
            )
        if record.get("index_seq") != expected_seq:
            raise ExperienceMemoryError(
                "index_tampered", f"line {line_number} sequence mismatch"
            )
        if record.get("prev_record_sha256") != previous:
            raise ExperienceMemoryError("index_tampered", f"line {line_number} chain mismatch")
        return record

    def _read_index_bytes(self, data: bytes) -> list[dict[str, Any]]:
        if not data:
            return []
        chunks = data.split(b"\n")
        if data.endswith(b"\n"):
            chunks = chunks[:-1]
        records: list[dict[str, Any]] = []
        previous: str | None = None
        for line_number, raw in enumerate(chunks, 1):
            if not raw:
                raise ExperienceMemoryError(
                    "index_tampered", f"line {line_number} is empty"
                )
            record = self._parse_index_record(
                raw,
                line_number=line_number,
                expected_seq=len(records) + 1,
                previous=previous,
            )
            records.append(record)
            previous = record["record_sha256"]
        return records

    def read_index(self) -> list[dict[str, Any]]:
        with self.index_lock(exclusive=False):
            path = self.root / self.INDEX_FILE
            if not path.exists():
                return []
            try:
                data = path.read_bytes()
            except OSError as exc:
                raise ExperienceMemoryError("store_corrupt", "cannot read index") from exc
            return self._read_index_bytes(data)

    def _append_index_record_locked(
        self, payload: Mapping[str, Any], records: Sequence[Mapping[str, Any]] | None = None
    ) -> dict[str, Any]:
        records = list(self.read_index() if records is None else records)
        previous = records[-1]["record_sha256"] if records else None
        record = dict(payload)
        record["index_seq"] = len(records) + 1
        record["prev_record_sha256"] = previous
        record["record_sha256"] = self._index_record_hash(record)
        content = b"".join(
            (_canonical_json(item) + "\n").encode("utf-8") for item in [*records, record]
        )
        _atomic_replace(self.root / self.INDEX_FILE, content)
        return record

    @_serialized_append
    def _append_index_record(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._append_index_record_locked(payload)

    # -- file helpers -------------------------------------------------------

    def _safe_path(self, relative: Any) -> Path:
        if not isinstance(relative, str) or not relative:
            raise ExperienceMemoryError("store_corrupt", "invalid file path")
        rel = Path(relative)
        if rel.is_absolute() or ".." in rel.parts:
            raise ExperienceMemoryError("store_corrupt", f"unsafe path {relative!r}")
        root = self.root.resolve()
        resolved = (self.root / rel).resolve()
        if not resolved.is_relative_to(root) or resolved == root:
            raise ExperienceMemoryError("store_corrupt", f"path escapes root {relative!r}")
        return resolved

    def _write_immutable(self, relative: str, data: bytes) -> dict[str, Any]:
        path = self._safe_path(relative)
        _publish_immutable(path, data)
        return {"path": relative, "sha256": _sha256(data), "byte_length": len(data)}

    def _read_bound_file(self, meta: Any, label: str) -> bytes:
        entry = _require_exact_keys(meta, {"path", "sha256", "byte_length"}, label, "store_corrupt")
        path = self._safe_path(entry["path"])
        expected_sha = _require_hex64(entry["sha256"], f"{label}.sha256", "store_corrupt")
        expected_len = _require_int(
            entry["byte_length"], f"{label}.byte_length", "store_corrupt", minimum=1
        )
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ExperienceMemoryError("store_corrupt", f"cannot read {label}") from exc
        if len(data) != expected_len:
            raise ExperienceMemoryError("store_corrupt", f"{label} length mismatch")
        if _sha256(data) != expected_sha:
            raise ExperienceMemoryError("store_corrupt", f"{label} hash mismatch")
        return data

    def _write_evidence(
        self, evidence: Mapping[str, bytes], declared: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for entry in declared:
            ref = entry["ref"]
            data = evidence.get(ref)
            if not isinstance(data, bytes):
                raise ExperienceMemoryError("invalid_evidence_refs", f"missing evidence {ref!r}")
            relative = f"evidence/{entry['sha256']}.bin"
            meta = self._write_immutable(relative, data)
            out.append(
                {
                    "ref": ref,
                    "sha256": meta["sha256"],
                    "byte_length": meta["byte_length"],
                    "path": meta["path"],
                }
            )
        return out

    @staticmethod
    def _snapshot_entries(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
        return [record for record in records if record.get("record_type") == "snapshot"]

    @staticmethod
    def _library_entries(records: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
        return [record for record in records if record.get("record_type") == "skill_library"]

    def _load_evidence_entries(
        self, entry_files: Any, label: str
    ) -> tuple[dict[str, bytes], dict[str, dict[str, Any]]]:
        if not isinstance(entry_files, list):
            raise ExperienceMemoryError("store_corrupt", f"{label} evidence list invalid")
        evidence: dict[str, bytes] = {}
        metas: dict[str, dict[str, Any]] = {}
        for index, meta in enumerate(entry_files):
            checked = _require_exact_keys(
                meta,
                {"ref", "sha256", "byte_length", "path"},
                f"{label}.evidence_files[{index}]",
                "store_corrupt",
            )
            ref = _require_slug(checked["ref"], f"{label}.evidence_ref", "store_corrupt")
            if ref in evidence:
                raise ExperienceMemoryError("store_corrupt", f"{label} duplicate evidence ref")
            expected_path = f"evidence/{checked['sha256']}.bin"
            if checked["path"] != expected_path:
                raise ExperienceMemoryError("store_corrupt", f"{label} evidence path invalid")
            evidence[ref] = self._read_bound_file(
                {
                    "path": checked["path"],
                    "sha256": checked["sha256"],
                    "byte_length": checked["byte_length"],
                },
                f"{label}.evidence[{ref}]",
            )
            metas[ref] = dict(checked)
        return evidence, metas

    @staticmethod
    def _compare_evidence_entries(
        declared: Any, metas: Mapping[str, Mapping[str, Any]], label: str
    ) -> None:
        if not isinstance(declared, list):
            raise ExperienceMemoryError("store_corrupt", f"{label} declared evidence invalid")
        if len(declared) != len(metas):
            raise ExperienceMemoryError("store_corrupt", f"{label} evidence count mismatch")
        for item in declared:
            meta = metas.get(item.get("ref")) if isinstance(item, dict) else None
            if (
                meta is None
                or meta.get("sha256") != item.get("sha256")
                or meta.get("byte_length") != item.get("byte_length")
            ):
                raise ExperienceMemoryError("store_corrupt", f"{label} evidence metadata mismatch")

    def _load_snapshot_bundle_from_records(
        self, snapshot_sha256: str, records: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any]:
        entry = next(
            (
                record
                for record in self._snapshot_entries(records)
                if record.get("snapshot_sha256") == snapshot_sha256
            ),
            None,
        )
        if entry is None:
            raise ExperienceMemoryError("snapshot_not_found", snapshot_sha256)
        entry = _require_exact_keys(
            entry,
            {
                "record_type",
                "index_seq",
                "prev_record_sha256",
                "record_sha256",
                "snapshot_id",
                "snapshot_sha256",
                "parent_snapshot_sha256",
                "created_at",
                "expires_at",
                "engine_version",
                "schema_version",
                "snapshot_file",
                "evidence_files",
            },
            "snapshot_index",
            "store_corrupt",
        )
        if entry["snapshot_sha256"] != snapshot_sha256:
            raise ExperienceMemoryError("store_corrupt", "snapshot index hash mismatch")
        snapshot_meta = _require_exact_keys(
            entry["snapshot_file"],
            {"path", "sha256", "byte_length"},
            "snapshot_file",
            "store_corrupt",
        )
        if snapshot_meta["path"] != f"snapshots/{snapshot_sha256}.json":
            raise ExperienceMemoryError("store_corrupt", "snapshot file path mismatch")
        raw = self._read_bound_file(snapshot_meta, "snapshot_file")
        try:
            snapshot = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExperienceMemoryError("store_corrupt", "snapshot JSON invalid") from exc
        if not isinstance(snapshot, dict):
            raise ExperienceMemoryError("store_corrupt", "snapshot is not an object")
        evidence, metas = self._load_evidence_entries(entry["evidence_files"], "snapshot")
        validate_experience_memory_snapshot(snapshot, evidence=evidence)
        if snapshot["snapshot_sha256"] != snapshot_sha256:
            raise ExperienceMemoryError("store_corrupt", "snapshot hash does not match index")
        for key in (
            "snapshot_id",
            "parent_snapshot_sha256",
            "created_at",
            "expires_at",
            "engine_version",
            "schema_version",
        ):
            if entry[key] != snapshot[key]:
                raise ExperienceMemoryError("store_corrupt", f"snapshot index {key} mismatch")
        self._compare_evidence_entries(snapshot["evidence_files"], metas, "snapshot")
        return {"snapshot": snapshot, "evidence": evidence, "index_record": entry}

    # -- snapshots ----------------------------------------------------------

    @_serialized_append
    def append_snapshot(
        self, snapshot: dict[str, Any], *, evidence: Mapping[str, bytes]
    ) -> dict[str, Any]:
        validation = validate_experience_memory_snapshot(snapshot, evidence=evidence)
        if not validation["checks"]["evidence_files_verified"]:
            raise ExperienceMemoryError("invalid_evidence_refs", "evidence was not verified")
        records = self.read_index()
        prior = self._snapshot_entries(records)
        snapshot_sha = snapshot["snapshot_sha256"]
        if any(
            record.get("snapshot_sha256") == snapshot_sha
            or record.get("snapshot_id") == snapshot["snapshot_id"]
            for record in prior
        ):
            raise ExperienceMemoryError("duplicate_snapshot", "snapshot id or hash already stored")
        expected_parent = prior[-1]["snapshot_sha256"] if prior else None
        if snapshot["parent_snapshot_sha256"] != expected_parent:
            raise ExperienceMemoryError(
                "parent_mismatch",
                f"expected parent {expected_parent!r}, got {snapshot['parent_snapshot_sha256']!r}",
            )
        snapshot_bytes = _canonical_json(snapshot).encode("utf-8") + b"\n"
        snapshot_file = self._write_immutable(f"snapshots/{snapshot_sha}.json", snapshot_bytes)
        evidence_files = self._write_evidence(evidence, snapshot["evidence_files"])
        payload = {
            "record_type": "snapshot",
            "snapshot_id": snapshot["snapshot_id"],
            "snapshot_sha256": snapshot_sha,
            "parent_snapshot_sha256": snapshot["parent_snapshot_sha256"],
            "created_at": snapshot["created_at"],
            "expires_at": snapshot["expires_at"],
            "engine_version": snapshot["engine_version"],
            "schema_version": snapshot["schema_version"],
            "snapshot_file": snapshot_file,
            "evidence_files": evidence_files,
        }
        return self._append_index_record(payload)

    def load_snapshot_bundle(self, snapshot_sha256: str) -> dict[str, Any]:
        _require_hex64(snapshot_sha256, "snapshot_sha256")
        with self.index_lock(exclusive=False):
            records = self.read_index()
            return self._load_snapshot_bundle_from_records(snapshot_sha256, records)

    def load_snapshot(self, snapshot_sha256: str) -> dict[str, Any]:
        return self.load_snapshot_bundle(snapshot_sha256)["snapshot"]

    def load_snapshot_evidence(self, snapshot_sha256: str) -> dict[str, bytes]:
        return self.load_snapshot_bundle(snapshot_sha256)["evidence"]

    def list_snapshots(self) -> list[dict[str, Any]]:
        return [dict(record) for record in self._snapshot_entries(self.read_index())]

    def current_head_snapshot_sha256(self) -> str | None:
        entries = self.list_snapshots()
        return entries[-1]["snapshot_sha256"] if entries else None

    # -- skill libraries ----------------------------------------------------

    def _validate_library_for_store(
        self, library: Any, evidence: Mapping[str, bytes]
    ) -> dict[str, Any]:
        if not isinstance(library, dict) or not isinstance(
            library.get("source_snapshot_sha256"), str
        ):
            raise ExperienceMemoryError(
                "invalid_skill_library", "library source_snapshot_sha256 required"
            )
        source_snapshot = self.load_snapshot(library["source_snapshot_sha256"])
        return validate_skill_library(
            library, evidence=evidence, source_snapshot=source_snapshot
        )

    @_serialized_append
    def append_skill_library(
        self, library: dict[str, Any], *, evidence: Mapping[str, bytes]
    ) -> dict[str, Any]:
        validation = self._validate_library_for_store(library, evidence)
        if not validation["checks"]["evidence_files_verified"]:
            raise ExperienceMemoryError("invalid_evidence_refs", "evidence was not verified")
        if not validation["checks"]["gate_evidence_verified"]:
            raise ExperienceMemoryError("gate_evidence_missing", "gate evidence was not verified")
        records = self.read_index()
        prior = self._library_entries(records)
        library_sha = library["library_sha256"]
        if any(
            record.get("library_sha256") == library_sha
            or record.get("library_id") == library["library_id"]
            for record in prior
        ):
            raise ExperienceMemoryError(
                "duplicate_skill_library", "library id or hash already stored"
            )
        expected_parent = prior[-1]["library_sha256"] if prior else None
        if library["parent_library_sha256"] != expected_parent:
            raise ExperienceMemoryError(
                "parent_mismatch",
                f"expected parent {expected_parent!r}, got {library['parent_library_sha256']!r}",
            )
        library_bytes = _canonical_json(library).encode("utf-8") + b"\n"
        library_file = self._write_immutable(f"libraries/{library_sha}.json", library_bytes)
        evidence_files = self._write_evidence(evidence, library["evidence_files"])
        payload = {
            "record_type": "skill_library",
            "library_id": library["library_id"],
            "library_sha256": library_sha,
            "parent_library_sha256": library["parent_library_sha256"],
            "source_snapshot_sha256": library["source_snapshot_sha256"],
            "created_at": library["created_at"],
            "expires_at": library["expires_at"],
            "engine_version": library["engine_version"],
            "schema_version": library["schema_version"],
            "library_file": library_file,
            "evidence_files": evidence_files,
        }
        return self._append_index_record(payload)

    def load_skill_library_bundle(self, library_sha256: str) -> dict[str, Any]:
        _require_hex64(library_sha256, "library_sha256")
        with self.index_lock(exclusive=False):
            records = self.read_index()
            entry = next(
                (
                    record
                    for record in self._library_entries(records)
                    if record.get("library_sha256") == library_sha256
                ),
                None,
            )
            if entry is None:
                raise ExperienceMemoryError("skill_library_not_found", library_sha256)
            entry = _require_exact_keys(
                entry,
                {
                    "record_type",
                    "index_seq",
                    "prev_record_sha256",
                    "record_sha256",
                    "library_id",
                    "library_sha256",
                    "parent_library_sha256",
                    "source_snapshot_sha256",
                    "created_at",
                    "expires_at",
                    "engine_version",
                    "schema_version",
                    "library_file",
                    "evidence_files",
                },
                "skill_library_index",
                "store_corrupt",
            )
            if entry["library_sha256"] != library_sha256:
                raise ExperienceMemoryError("store_corrupt", "library index hash mismatch")
            library_meta = _require_exact_keys(
                entry["library_file"],
                {"path", "sha256", "byte_length"},
                "library_file",
                "store_corrupt",
            )
            if library_meta["path"] != f"libraries/{library_sha256}.json":
                raise ExperienceMemoryError("store_corrupt", "library file path mismatch")
            raw = self._read_bound_file(library_meta, "library_file")
            try:
                library = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                raise ExperienceMemoryError("store_corrupt", "library JSON invalid") from exc
            if not isinstance(library, dict):
                raise ExperienceMemoryError("store_corrupt", "library is not an object")
            if library.get("library_sha256") != library_sha256:
                raise ExperienceMemoryError("store_corrupt", "library hash does not match index")
            for key in (
                "library_id",
                "parent_library_sha256",
                "source_snapshot_sha256",
                "created_at",
                "expires_at",
                "engine_version",
                "schema_version",
            ):
                if entry[key] != library.get(key):
                    raise ExperienceMemoryError(
                        "store_corrupt", f"library index {key} mismatch"
                    )
            source_bundle = self._load_snapshot_bundle_from_records(
                library["source_snapshot_sha256"], records
            )
            evidence, metas = self._load_evidence_entries(entry["evidence_files"], "library")
            validate_skill_library(
                library,
                evidence=evidence,
                source_snapshot=source_bundle["snapshot"],
            )
            self._compare_evidence_entries(library["evidence_files"], metas, "library")
            return {"library": library, "evidence": evidence, "index_record": entry}

    def load_skill_library(self, library_sha256: str) -> dict[str, Any]:
        return self.load_skill_library_bundle(library_sha256)["library"]

    def list_skill_libraries(self) -> list[dict[str, Any]]:
        return [dict(record) for record in self._library_entries(self.read_index())]

    def current_head_skill_library_sha256(self) -> str | None:
        entries = self.list_skill_libraries()
        return entries[-1]["library_sha256"] if entries else None

    # -- lifecycle events ---------------------------------------------------

    @_serialized_append
    def append_lifecycle_event(
        self,
        *,
        snapshot_sha256: str | None = None,
        library_sha256: str | None = None,
        status: str,
        reason_code: str,
        proof_sha256: str,
        detail: str = "",
        proof: bytes | None = None,
        created_at: str | None = None,
    ) -> dict[str, Any]:
        if (snapshot_sha256 is None) == (library_sha256 is None):
            raise ExperienceMemoryError(
                "invalid_lifecycle_event",
                "exactly one of snapshot_sha256/library_sha256 is required",
            )
        if status not in {"stale", "expired", "quarantined", "revoked"}:
            raise ExperienceMemoryError("invalid_lifecycle_event", f"invalid status {status!r}")
        reason = _require_slug(reason_code, "reason_code", "invalid_lifecycle_event")
        proof_hash = _require_hex64(proof_sha256, "proof_sha256", "invalid_lifecycle_event")
        if detail:
            _require_str(detail, "detail", "invalid_lifecycle_event")
        created = created_at if created_at is not None else _now_utc()
        _require_utc(created, "created_at", "invalid_lifecycle_event")
        if proof is not None:
            if not isinstance(proof, bytes) or not proof:
                raise ExperienceMemoryError(
                    "invalid_lifecycle_event", "proof must be non-empty bytes"
                )
            if _sha256(proof) != proof_hash:
                raise ExperienceMemoryError("proof_hash_mismatch", "lifecycle proof bytes mismatch")
        records = self.read_index()
        target_key: str
        if snapshot_sha256 is not None:
            _require_hex64(snapshot_sha256, "snapshot_sha256")
            if not any(
                record.get("record_type") == "snapshot"
                and record.get("snapshot_sha256") == snapshot_sha256
                for record in records
            ):
                raise ExperienceMemoryError("snapshot_not_found", snapshot_sha256)
            target_key = "snapshot"
        else:
            assert library_sha256 is not None
            _require_hex64(library_sha256, "library_sha256")
            if not any(
                record.get("record_type") == "skill_library"
                and record.get("library_sha256") == library_sha256
                for record in records
            ):
                raise ExperienceMemoryError("skill_library_not_found", library_sha256)
            target_key = "skill_library"
        target_hash = snapshot_sha256 if snapshot_sha256 is not None else library_sha256
        for record in records:
            if (
                record.get("record_type") == "lifecycle"
                and record.get("snapshot_sha256") == snapshot_sha256
                and record.get("library_sha256") == library_sha256
                and record.get("status") == status
                and record.get("reason_code") == reason
                and record.get("proof_sha256") == proof_hash
            ):
                raise ExperienceMemoryError(
                    "duplicate_lifecycle_event", "identical lifecycle event exists"
                )
        proof_file = None
        if proof is not None:
            proof_file = self._write_immutable(f"proofs/{proof_hash}.bin", proof)
        payload = {
            "record_type": "lifecycle",
            "target_kind": target_key,
            "snapshot_sha256": snapshot_sha256,
            "library_sha256": library_sha256,
            "target_sha256": target_hash,
            "status": status,
            "reason_code": reason,
            "detail": detail,
            "proof_sha256": proof_hash,
            "proof_file": proof_file,
            "created_at": created,
        }
        return self._append_index_record(payload)

    def lifecycle_events(
        self, *, snapshot_sha256: str | None = None, library_sha256: str | None = None
    ) -> list[dict[str, Any]]:
        if snapshot_sha256 is not None and library_sha256 is not None:
            raise ExperienceMemoryError("invalid_lifecycle_event", "specify only one target")
        with self.index_lock(exclusive=False):
            records = self.read_index()
            events = []
            for record in records:
                if record.get("record_type") != "lifecycle":
                    continue
                if snapshot_sha256 is not None and record.get("snapshot_sha256") != snapshot_sha256:
                    continue
                if library_sha256 is not None and record.get("library_sha256") != library_sha256:
                    continue
                events.append(dict(record))
            return events

    def memory_lifecycle_status(
        self,
        *,
        snapshot_sha256: str | None = None,
        library_sha256: str | None = None,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if (snapshot_sha256 is None) == (library_sha256 is None):
            raise ExperienceMemoryError("invalid_lifecycle_event", "specify exactly one target")
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        with self.index_lock(exclusive=False):
            events = self.lifecycle_events(
                snapshot_sha256=snapshot_sha256, library_sha256=library_sha256
            )
            precedence = {
                "active": 0,
                "stale": 1,
                "expired": 2,
                "quarantined": 3,
                "revoked": 4,
            }
            reasons = [
                {
                    "status": event["status"],
                    "reason_code": event["reason_code"],
                    "detail": event["detail"],
                    "proof_sha256": event["proof_sha256"],
                    "created_at": event["created_at"],
                }
                for event in events
            ]
            statuses = [event["status"] for event in events]
            document = (
                self.load_snapshot(snapshot_sha256)
                if snapshot_sha256 is not None
                else self.load_skill_library(library_sha256)
            )
            evaluated = _evaluate_document_lifecycle(
                document, now=effective_now, lifecycle_context=lifecycle_context
            )
            statuses.append(evaluated["status"])
            for reason in evaluated["reasons"]:
                reasons.append(
                    {
                        "status": evaluated["status"],
                        "reason_code": reason["code"],
                        "detail": reason.get("detail", ""),
                        "proof_sha256": None,
                        "created_at": effective_now,
                    }
                )
            status = max(statuses, key=lambda value: precedence.get(value, 0))
            return {
                "status": status,
                "reasons": reasons,
                "events": events,
                "checks": {
                    "drift_checked": lifecycle_context is not None,
                    "clock_checked": True,
                    "expiry_checked": document["expires_at"] is not None,
                },
            }

    # -- participation ------------------------------------------------------

    def _revoked_proofs(self, records: Sequence[Mapping[str, Any]]) -> set[str]:
        return {
            record["proof_sha256"]
            for record in records
            if record.get("record_type") == "lifecycle" and record.get("status") == "revoked"
        }

    _PARTICIPATION_INDEX_KEYS = {
        "record_type",
        "index_seq",
        "prev_record_sha256",
        "record_sha256",
        "participation_id",
        "participation_record_sha256",
        "snapshot_sha256",
        "skill_library_sha256",
        "target_kind",
        "target_id",
        "case_id",
        "run_id",
        "entered_prompt",
        "referenced",
        "affected_plan",
        "applied",
        "verified",
        "success",
        "unused",
        "participation_file",
        "verification_proof_sha256",
        "verification_proof_file",
    }

    def _load_participation_canonical_locked(
        self,
        entry: Any,
        records: Sequence[Mapping[str, Any]],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        entry = _require_exact_keys(
            entry, self._PARTICIPATION_INDEX_KEYS, "participation_index", "store_corrupt"
        )
        participation_id = _require_slug(
            entry["participation_id"], "participation_id", "store_corrupt"
        )
        file_meta = _require_exact_keys(
            entry["participation_file"],
            {"path", "sha256", "byte_length"},
            "participation_file",
            "store_corrupt",
        )
        if file_meta["path"] != f"participation/{participation_id}.json":
            raise ExperienceMemoryError("store_corrupt", "participation file path mismatch")
        raw = self._read_bound_file(file_meta, "participation_file")
        try:
            record = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ExperienceMemoryError("store_corrupt", "participation JSON invalid") from exc
        if not isinstance(record, dict):
            raise ExperienceMemoryError("store_corrupt", "participation is not an object")
        if raw != _canonical_json(record).encode("utf-8") + b"\n":
            raise ExperienceMemoryError("store_corrupt", "participation is not canonical")
        revoked = self._revoked_proofs(records)
        validate_participation_record(record, revoked_proof_sha256s=sorted(revoked))
        if record["participation_id"] != participation_id:
            raise ExperienceMemoryError("store_corrupt", "participation id mismatch")
        if entry["participation_record_sha256"] != record["record_sha256"]:
            raise ExperienceMemoryError("store_corrupt", "participation index hash mismatch")
        for key in (
            "snapshot_sha256",
            "skill_library_sha256",
            "target_kind",
            "target_id",
            "case_id",
            "run_id",
            "entered_prompt",
            "referenced",
            "affected_plan",
            "applied",
            "verified",
            "success",
            "unused",
        ):
            if entry[key] != record[key]:
                raise ExperienceMemoryError(
                    "store_corrupt", f"participation index {key} mismatch"
                )
        proof = record["verification_proof"]
        if record["verified"] is True:
            if not isinstance(proof, dict):
                raise ExperienceMemoryError("store_corrupt", "participation proof missing")
            proof_hash = proof["proof_sha256"]
            if entry["verification_proof_sha256"] != proof_hash:
                raise ExperienceMemoryError("store_corrupt", "proof hash projection mismatch")
            proof_meta = _require_exact_keys(
                entry["verification_proof_file"],
                {"path", "sha256", "byte_length"},
                "verification_proof_file",
                "store_corrupt",
            )
            if proof_meta["path"] != f"proofs/{proof_hash}.bin":
                raise ExperienceMemoryError("store_corrupt", "proof file path mismatch")
            proof_bytes = self._read_bound_file(proof_meta, "verification_proof_file")
            if not proof_bytes or _sha256(proof_bytes) != proof_hash:
                raise ExperienceMemoryError("store_corrupt", "verification proof mismatch")
        else:
            if entry["verification_proof_sha256"] is not None:
                raise ExperienceMemoryError("store_corrupt", "unexpected proof hash projection")
            if entry["verification_proof_file"] is not None:
                raise ExperienceMemoryError("store_corrupt", "unexpected proof file projection")
        return record, entry

    def _participation_targets_valid_locked(self, record: Mapping[str, Any]) -> None:
        snapshot_sha = record["snapshot_sha256"]
        snapshot = self.load_snapshot(snapshot_sha)
        if record["target_kind"] == "episode":
            episode_ids = {episode["episode_id"] for episode in snapshot["episodes"]}
            if record["target_id"] not in episode_ids:
                raise ExperienceMemoryError("unknown_target", record["target_id"])
        library_sha = record["skill_library_sha256"]
        if library_sha is not None:
            library = self.load_skill_library(library_sha)
            if library["source_snapshot_sha256"] != snapshot_sha:
                raise ExperienceMemoryError(
                    "source_snapshot_mismatch", "skill library is not bound to the record snapshot"
                )
            if record["target_kind"] == "skill" and record["target_id"] not in {
                skill["skill_id"] for skill in library["skills"]
            }:
                raise ExperienceMemoryError("unknown_target", record["target_id"])
        elif record["target_kind"] == "skill":
            raise ExperienceMemoryError(
                "invalid_participation", "skill target requires skill_library_sha256"
            )

    def _participation_lifecycle_status_locked(
        self,
        record: Mapping[str, Any],
        *,
        now: str,
        lifecycle_context: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        snapshot_status = self.memory_lifecycle_status(
            snapshot_sha256=record["snapshot_sha256"],
            now=now,
            lifecycle_context=lifecycle_context,
        )
        if snapshot_status["status"] != "active":
            return snapshot_status
        library_sha = record["skill_library_sha256"]
        if library_sha is not None:
            library_status = self.memory_lifecycle_status(
                library_sha256=library_sha,
                now=now,
                lifecycle_context=lifecycle_context,
            )
            if library_status["status"] != "active":
                return library_status
        return snapshot_status

    @_serialized_append
    def append_participation(
        self,
        record: dict[str, Any],
        *,
        verification_proof_bytes: bytes | None = None,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        records = self.read_index()
        revoked = self._revoked_proofs(records)
        validate_participation_record(record, revoked_proof_sha256s=sorted(revoked))
        proof_file = None
        if record["verified"] is True:
            if verification_proof_bytes is None:
                raise ExperienceMemoryError(
                    "verification_proof_bytes_required",
                    "verified participation append requires verification_proof_bytes",
                )
            if not isinstance(verification_proof_bytes, bytes) or not verification_proof_bytes:
                raise ExperienceMemoryError(
                    "invalid_participation", "verification_proof_bytes invalid"
                )
            proof_hash = record["verification_proof"]["proof_sha256"]
            if _sha256(verification_proof_bytes) != proof_hash:
                raise ExperienceMemoryError(
                    "proof_hash_mismatch", "verification proof bytes mismatch"
                )
        elif verification_proof_bytes is not None:
            raise ExperienceMemoryError(
                "invalid_participation",
                "verification_proof_bytes is only allowed when verified=true",
            )
        participation_id = record["participation_id"]
        existing_entry = next(
            (
                item
                for item in records
                if item.get("record_type") == "participation"
                and item.get("participation_id") == participation_id
            ),
            None,
        )
        if existing_entry is not None:
            existing, _ = self._load_participation_canonical_locked(existing_entry, records)
            if _participation_stable_fields(existing) == _participation_stable_fields(record):
                raise ExperienceMemoryError("duplicate_participation", participation_id)
            raise ExperienceMemoryError(
                "participation_conflict",
                f"participation {participation_id} exists with different stable fields",
            )
        snapshot_sha = record["snapshot_sha256"]
        if not any(
            item.get("record_type") == "snapshot" and item.get("snapshot_sha256") == snapshot_sha
            for item in records
        ):
            raise ExperienceMemoryError("unknown_snapshot", snapshot_sha)
        if record["target_kind"] == "skill":
            library_sha = record["skill_library_sha256"]
            if library_sha is None or not any(
                item.get("record_type") == "skill_library"
                and item.get("library_sha256") == library_sha
                for item in records
            ):
                raise ExperienceMemoryError("unknown_skill_library", str(library_sha))
        self._participation_targets_valid_locked(record)
        # Recheck canonical lifecycle at commit under the same exclusive index lock.
        status = self._participation_lifecycle_status_locked(
            record, now=effective_now, lifecycle_context=lifecycle_context
        )
        if status["status"] != "active":
            _raise_lifecycle_error(status["status"], "memory", status["reasons"])
        if record["verified"] is True:
            assert verification_proof_bytes is not None
            proof_file = self._write_immutable(
                f"proofs/{record['verification_proof']['proof_sha256']}.bin",
                verification_proof_bytes,
            )
        participation_bytes = _canonical_json(record).encode("utf-8") + b"\n"
        participation_file = self._write_immutable(
            f"participation/{participation_id}.json", participation_bytes
        )
        payload = {
            "record_type": "participation",
            "participation_id": participation_id,
            "participation_record_sha256": record["record_sha256"],
            "snapshot_sha256": snapshot_sha,
            "skill_library_sha256": record["skill_library_sha256"],
            "target_kind": record["target_kind"],
            "target_id": record["target_id"],
            "case_id": record["case_id"],
            "run_id": record["run_id"],
            "entered_prompt": record["entered_prompt"],
            "referenced": record["referenced"],
            "affected_plan": record["affected_plan"],
            "applied": record["applied"],
            "verified": record["verified"],
            "success": record["success"],
            "unused": record["unused"],
            "participation_file": participation_file,
            "verification_proof_sha256": (
                record["verification_proof"]["proof_sha256"] if record["verified"] is True else None
            ),
            "verification_proof_file": proof_file,
        }
        return self._append_index_record(payload)

    def lookup_or_create_snapshot(
        self, snapshot: dict[str, Any], *, evidence: Mapping[str, bytes]
    ) -> dict[str, Any]:
        # Canonical lookup-before-create idempotency (#503): exact same snapshot
        # hash returns the existing stored record (created=False) without a new
        # append; same snapshot_id with a different hash still fails closed.
        validation = validate_experience_memory_snapshot(snapshot, evidence=evidence)
        if not validation["checks"]["evidence_files_verified"]:
            raise ExperienceMemoryError("invalid_evidence_refs", "evidence was not verified")
        snapshot_sha = snapshot["snapshot_sha256"]
        with self.index_lock(exclusive=True):
            records = self.read_index()
            prior = self._snapshot_entries(records)
            existing = next((r for r in prior if r.get("snapshot_sha256") == snapshot_sha), None)
            if existing is not None:
                if existing.get("snapshot_id") != snapshot["snapshot_id"]:
                    raise ExperienceMemoryError(
                        "duplicate_snapshot", "snapshot hash exists with different id"
                    )
                bundle = self.load_snapshot_bundle(snapshot_sha)
                return {
                    "snapshot": bundle["snapshot"],
                    "evidence": bundle["evidence"],
                    "index_record": existing,
                    "created": False,
                }
            if any(r.get("snapshot_id") == snapshot["snapshot_id"] for r in prior):
                raise ExperienceMemoryError(
                    "duplicate_snapshot", "snapshot id already stored with different hash"
                )
            record = self.append_snapshot(snapshot, evidence=evidence)
            return {
                "snapshot": snapshot,
                "evidence": dict(evidence),
                "index_record": record,
                "created": True,
            }

    def lookup_or_create_skill_library(
        self, library: dict[str, Any], *, evidence: Mapping[str, bytes]
    ) -> dict[str, Any]:
        validation = self._validate_library_for_store(library, evidence)
        if not validation["checks"]["evidence_files_verified"]:
            raise ExperienceMemoryError("invalid_evidence_refs", "evidence was not verified")
        if not validation["checks"]["gate_evidence_verified"]:
            raise ExperienceMemoryError("gate_evidence_missing", "gate evidence was not verified")
        library_sha = library["library_sha256"]
        with self.index_lock(exclusive=True):
            records = self.read_index()
            prior = self._library_entries(records)
            existing = next((r for r in prior if r.get("library_sha256") == library_sha), None)
            if existing is not None:
                if existing.get("library_id") != library["library_id"]:
                    raise ExperienceMemoryError(
                        "duplicate_skill_library", "library hash exists with different id"
                    )
                bundle = self.load_skill_library_bundle(library_sha)
                return {
                    "library": bundle["library"],
                    "evidence": bundle["evidence"],
                    "index_record": existing,
                    "created": False,
                }
            if any(r.get("library_id") == library["library_id"] for r in prior):
                raise ExperienceMemoryError(
                    "duplicate_skill_library", "library id already stored with different hash"
                )
            record = self.append_skill_library(library, evidence=evidence)
            return {
                "library": library,
                "evidence": dict(evidence),
                "index_record": record,
                "created": True,
            }

    def lookup_or_create_participation(
        self,
        record: dict[str, Any],
        *,
        verification_proof_bytes: bytes | None = None,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(record, dict):
            raise ExperienceMemoryError("invalid_participation", "record must be an object")
        participation_id = record.get("participation_id")
        if not isinstance(participation_id, str) or not participation_id:
            raise ExperienceMemoryError("invalid_participation", "participation_id required")
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        with self.index_lock(exclusive=True):
            records = self.read_index()
            revoked = self._revoked_proofs(records)
            validate_participation_record(record, revoked_proof_sha256s=sorted(revoked))
            existing_index = next(
                (
                    item
                    for item in records
                    if item.get("record_type") == "participation"
                    and item.get("participation_id") == participation_id
                ),
                None,
            )
            if existing_index is not None:
                existing, _ = self._load_participation_canonical_locked(existing_index, records)
                if _participation_stable_fields(existing) != _participation_stable_fields(record):
                    raise ExperienceMemoryError(
                        "participation_conflict",
                        f"participation {participation_id} exists with different stable fields",
                    )
                if verification_proof_bytes is not None:
                    if existing.get("verified") is not True:
                        raise ExperienceMemoryError(
                            "invalid_participation",
                            "verification_proof_bytes is only allowed when verified=true",
                        )
                    proof_hash = existing["verification_proof"]["proof_sha256"]
                    if _sha256(verification_proof_bytes) != proof_hash:
                        raise ExperienceMemoryError(
                            "proof_hash_mismatch", "verification proof bytes mismatch"
                        )
                self._participation_targets_valid_locked(existing)
                status = self._participation_lifecycle_status_locked(
                    existing, now=effective_now, lifecycle_context=lifecycle_context
                )
                if status["status"] != "active":
                    _raise_lifecycle_error(status["status"], "memory", status["reasons"])
                return {"record": existing, "created": False}
            self.append_participation(
                record,
                verification_proof_bytes=verification_proof_bytes,
                now=effective_now,
                lifecycle_context=lifecycle_context,
            )
            return {
                "record": self.load_participation(
                    participation_id, now=effective_now, lifecycle_context=lifecycle_context
                ),
                "created": True,
            }

    def load_participation(
        self,
        participation_id: str,
        *,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        _require_slug(participation_id, "participation_id")
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        with self.index_lock(exclusive=False):
            records = self.read_index()
            entry = next(
                (
                    item
                    for item in records
                    if item.get("record_type") == "participation"
                    and item.get("participation_id") == participation_id
                ),
                None,
            )
            if entry is None:
                raise ExperienceMemoryError("participation_not_found", participation_id)
            record, _ = self._load_participation_canonical_locked(entry, records)
            self._participation_targets_valid_locked(record)
            status = self._participation_lifecycle_status_locked(
                record, now=effective_now, lifecycle_context=lifecycle_context
            )
            if status["status"] != "active":
                _raise_lifecycle_error(status["status"], "memory", status["reasons"])
            return record

    def list_participations(
        self,
        *,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        with self.index_lock(exclusive=False):
            records = self.read_index()
            out: list[dict[str, Any]] = []
            for entry in records:
                if entry.get("record_type") != "participation":
                    continue
                record, _ = self._load_participation_canonical_locked(entry, records)
                self._participation_targets_valid_locked(record)
                status = self._participation_lifecycle_status_locked(
                    record, now=effective_now, lifecycle_context=lifecycle_context
                )
                active = status["status"] == "active"
                out.append(
                    {
                        "participation_id": record["participation_id"],
                        "record_sha256": record["record_sha256"],
                        "snapshot_sha256": record["snapshot_sha256"],
                        "skill_library_sha256": record["skill_library_sha256"],
                        "target_kind": record["target_kind"],
                        "target_id": record["target_id"],
                        "case_id": record["case_id"],
                        "run_id": record["run_id"],
                        "lifecycle_status": status["status"],
                        "effective_success": bool(active and record["success"]),
                        "effective_verified": bool(active and record["verified"]),
                        "verification_proof_sha256": record["verification_proof"]["proof_sha256"]
                        if record["verified"] is True
                        else None,
                        "verification_proof_file": entry["verification_proof_file"],
                    }
                )
            return out

    # -- retrieval facade ---------------------------------------------------

    def retrieve(
        self,
        snapshot_sha256: str,
        *,
        query: Mapping[str, Any],
        skill_library_sha256: str | None = None,
        now: str | None = None,
        lifecycle_context: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        effective_now = _now_utc() if now is None else _require_utc(now, "now", "invalid_timestamp")
        with self.index_lock(exclusive=False):
            status = self.memory_lifecycle_status(
                snapshot_sha256=snapshot_sha256,
                now=effective_now,
                lifecycle_context=lifecycle_context,
            )
            if status["status"] != "active":
                if status["status"] == "expired":
                    raise ExperienceMemoryError(
                        "memory_expired",
                        f"expired reasons={[item['reason_code'] for item in status['reasons']]}",
                    )
                raise ExperienceMemoryError(
                    "memory_not_active",
                    f"status={status['status']} "
                    f"reasons={[item['reason_code'] for item in status['reasons']]}",
                )
            bundle = self.load_snapshot_bundle(snapshot_sha256)
            library = None
            skill_evidence = None
            if skill_library_sha256 is not None:
                lib_status = self.memory_lifecycle_status(
                    library_sha256=skill_library_sha256,
                    now=effective_now,
                    lifecycle_context=lifecycle_context,
                )
                if lib_status["status"] != "active":
                    if lib_status["status"] == "expired":
                        raise ExperienceMemoryError(
                            "memory_expired",
                            "skill library expired reasons="
                            f"{[item['reason_code'] for item in lib_status['reasons']]}",
                        )
                    raise ExperienceMemoryError(
                        "memory_not_active",
                        f"skill library status={lib_status['status']}",
                    )
                lib_bundle = self.load_skill_library_bundle(skill_library_sha256)
                library = lib_bundle["library"]
                skill_evidence = lib_bundle["evidence"]
            return retrieve_memory_hints(
                bundle["snapshot"],
                evidence=bundle["evidence"],
                query=query,
                skill_library=library,
                skill_evidence=skill_evidence,
                source_snapshot=bundle["snapshot"],
                now=effective_now,
                **kwargs,
            )
