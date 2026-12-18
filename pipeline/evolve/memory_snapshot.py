"""P1-7 S3 experience-memory snapshot sealing and pre-retrieval validation.

This slice makes S3 memory snapshots immutable, hash-bound and evidence-bound
before any retrieval. It validates kind/schema, snapshot hash, training/eval
disjointness, episode/case uniqueness and coverage, provenance, every declared
evidence reference, and every referenced evidence file's hash/length when the
bytes are supplied. Binary-only remains the required default retrieval policy
until larger pre-registered data supports another policy.

Validation is not retrieval, execution or verification: memory hints are data
from frozen training cases, never a verdict, and this module makes no
cross-binary or generalisation claim.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SNAPSHOT_KIND = "s3-experience-memory-snapshot-v1"
SNAPSHOT_SCHEMA_VERSION = 1
SNAPSHOT_BUILDER_ID = "evolve-memory-snapshot@1"
DEFAULT_RETRIEVAL_POLICY = "binary_only"
VALIDATION_RECORD_SCHEMA_VERSION = "ExperienceMemorySnapshotValidationV1"
_SNAPSHOT_KEYS = {
    "kind",
    "schema_version",
    "snapshot_id",
    "train_cases",
    "episodes",
    "evidence_refs",
    "provenance",
    "default_retrieval_policy",
    "snapshot_sha256",
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


class MemorySnapshotError(ValueError):
    """S3 memory snapshot refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _snapshot_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("snapshot_sha256", None)
    return _sha256((SNAPSHOT_KIND + "\n").encode("utf-8") + _canonical_json(body).encode("utf-8"))


def _require_slug_list(
    value: Any, field: str, code: str, *, allow_empty: bool = False
) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        raise MemorySnapshotError(
            code, f"{field} must be a {'list' if allow_empty else 'non-empty list'}"
        )
    if any(not isinstance(item, str) or not _SLUG.match(item) for item in value):
        raise MemorySnapshotError(code, f"{field} contains an invalid id")
    if len(set(value)) != len(value):
        raise MemorySnapshotError("duplicate_train_case", f"{field} contains duplicates")
    return list(value)


def _validate_provenance(provenance: Any) -> dict[str, Any]:
    if not isinstance(provenance, dict) or set(provenance) != {
        "source_kind",
        "source_sha256",
        "builder",
        "frozen_at",
    }:
        raise MemorySnapshotError("invalid_provenance", "provenance shape mismatch")
    for key in ("source_kind", "builder", "frozen_at"):
        value = provenance.get(key)
        if not isinstance(value, str) or not value.strip():
            raise MemorySnapshotError("invalid_provenance", f"{key} required")
    source_sha = provenance.get("source_sha256")
    if not isinstance(source_sha, str) or not _HEX64.match(source_sha):
        raise MemorySnapshotError("invalid_provenance", "source_sha256 must be 64 hex")
    return provenance


def _validate_episode_shape(episode: Any, index: int) -> dict[str, Any]:
    if not isinstance(episode, dict):
        raise MemorySnapshotError("invalid_episode", f"episode #{index} must be an object")
    for key in ("case_id", "episode_id", "outcome", "evidence_refs"):
        if key not in episode:
            raise MemorySnapshotError("invalid_episode", f"episode #{index} missing {key}")
    if not isinstance(episode.get("case_id"), str) or not _SLUG.match(episode["case_id"]):
        raise MemorySnapshotError("invalid_episode", f"episode #{index} case_id invalid")
    if not isinstance(episode.get("episode_id"), str) or not _SLUG.match(episode["episode_id"]):
        raise MemorySnapshotError("invalid_episode", f"episode #{index} episode_id invalid")
    if not isinstance(episode.get("outcome"), dict):
        raise MemorySnapshotError("invalid_episode", f"episode #{index} outcome must be an object")
    refs = episode.get("evidence_refs")
    if (
        not isinstance(refs, list)
        or not refs
        or any(not isinstance(ref, str) or not _SLUG.match(ref) for ref in refs)
        or len(set(refs)) != len(refs)
    ):
        raise MemorySnapshotError(
            "invalid_episode", f"episode #{index} evidence_refs must be unique valid refs"
        )
    return episode


def seal_memory_snapshot(
    *,
    snapshot_id: str,
    train_cases: list[str],
    episodes: list[dict[str, Any]],
    evidence: dict[str, bytes],
    provenance: dict[str, Any],
) -> dict[str, Any]:
    """Build a canonical, hash-bound snapshot from declared training data only."""

    if not isinstance(snapshot_id, str) or not _SLUG.match(snapshot_id):
        raise MemorySnapshotError("invalid_snapshot", "snapshot_id invalid")
    _validate_provenance(provenance)
    if not isinstance(evidence, dict) or not evidence:
        raise MemorySnapshotError("invalid_evidence_refs", "evidence must be non-empty")
    train = _require_slug_list(train_cases, "train_cases", "invalid_episode")
    if len(set(train)) != len(train):
        raise MemorySnapshotError("duplicate_train_case", "train_cases duplicates")
    if not isinstance(episodes, list) or not episodes:
        raise MemorySnapshotError("invalid_episode", "episodes must be non-empty")

    seen_case: set[str] = set()
    seen_episode: set[str] = set()
    referenced: set[str] = set()
    clean_episodes: list[dict[str, Any]] = []
    for index, raw in enumerate(episodes):
        episode = _validate_episode_shape(raw, index)
        case_id = episode["case_id"]
        episode_id = episode["episode_id"]
        if case_id in seen_case:
            raise MemorySnapshotError("duplicate_episode_case", case_id)
        if episode_id in seen_episode:
            raise MemorySnapshotError("invalid_episode", f"duplicate episode_id {episode_id}")
        seen_case.add(case_id)
        seen_episode.add(episode_id)
        for ref in episode["evidence_refs"]:
            if ref not in evidence:
                raise MemorySnapshotError("missing_evidence_ref", f"{ref} for {case_id}")
            referenced.add(ref)
        clean_episodes.append(episode)

    unknown = sorted(seen_case - set(train))
    if unknown:
        raise MemorySnapshotError("unknown_episode_case", ",".join(unknown[:5]))
    missing = sorted(set(train) - seen_case)
    if missing:
        raise MemorySnapshotError("missing_episode", ",".join(missing[:5]))

    evidence_refs: list[dict[str, Any]] = []
    for ref in sorted(evidence):
        data = evidence[ref]
        if not isinstance(ref, str) or not _SLUG.match(ref) or not isinstance(data, bytes):
            raise MemorySnapshotError("invalid_evidence_refs", f"bad evidence {ref!r}")
        if not data:
            raise MemorySnapshotError("invalid_evidence_refs", f"{ref} is empty")
        evidence_refs.append({"ref": ref, "sha256": _sha256(data), "byte_length": len(data)})
    if not referenced:
        raise MemorySnapshotError("invalid_evidence_refs", "no episode references evidence")

    payload: dict[str, Any] = {
        "kind": SNAPSHOT_KIND,
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot_id": snapshot_id,
        "train_cases": sorted(train),
        "episodes": sorted(clean_episodes, key=lambda item: item["case_id"]),
        "evidence_refs": evidence_refs,
        "provenance": provenance,
        "default_retrieval_policy": DEFAULT_RETRIEVAL_POLICY,
    }
    payload["snapshot_sha256"] = _snapshot_hash(payload)
    return payload


def validate_memory_snapshot(
    snapshot: Any,
    *,
    eval_cases: list[str],
    evidence: dict[str, bytes],
) -> dict[str, Any]:
    """Validate a snapshot and every referenced evidence file before retrieval."""

    if not isinstance(snapshot, dict):
        raise MemorySnapshotError("invalid_snapshot", "snapshot must be an object")
    if snapshot.get("kind") != SNAPSHOT_KIND:
        raise MemorySnapshotError("invalid_kind", "snapshot kind mismatch")
    if snapshot.get("schema_version") != SNAPSHOT_SCHEMA_VERSION:
        raise MemorySnapshotError("invalid_schema", "snapshot schema_version mismatch")
    if set(snapshot) != _SNAPSHOT_KEYS:
        raise MemorySnapshotError("invalid_snapshot", "snapshot keys mismatch")
    if not isinstance(snapshot.get("snapshot_id"), str) or not _SLUG.match(snapshot["snapshot_id"]):
        raise MemorySnapshotError("invalid_snapshot", "snapshot_id invalid")
    if snapshot.get("default_retrieval_policy") != DEFAULT_RETRIEVAL_POLICY:
        raise MemorySnapshotError(
            "invalid_retrieval_policy",
            f"default_retrieval_policy must remain {DEFAULT_RETRIEVAL_POLICY}",
        )
    _validate_provenance(snapshot.get("provenance"))
    expected_hash = _snapshot_hash(snapshot)
    if snapshot.get("snapshot_sha256") != expected_hash:
        raise MemorySnapshotError("hash_mismatch", "snapshot_sha256 does not match contents")

    train = _require_slug_list(snapshot.get("train_cases"), "train_cases", "invalid_episode")
    if len(set(train)) != len(train):
        raise MemorySnapshotError("duplicate_train_case", "train_cases duplicates")
    episodes = snapshot.get("episodes")
    if not isinstance(episodes, list) or not episodes:
        raise MemorySnapshotError("invalid_episode", "episodes must be non-empty")
    if not isinstance(eval_cases, list):
        raise MemorySnapshotError("invalid_isolation", "eval_cases must be a list")
    eval_set = set(eval_cases)
    if not eval_set or any(not isinstance(c, str) or not _SLUG.match(c) for c in eval_set):
        raise MemorySnapshotError("invalid_isolation", "eval_cases must be non-empty ids")
    train_set = set(train)
    if train_set & eval_set:
        raise MemorySnapshotError(
            "train_eval_overlap",
            ",".join(sorted(train_set & eval_set)[:5]),
        )

    refs = snapshot.get("evidence_refs")
    if not isinstance(refs, list) or not refs:
        raise MemorySnapshotError("invalid_evidence_refs", "evidence_refs must be non-empty")
    declared: dict[str, dict[str, Any]] = {}
    for entry in refs:
        if not isinstance(entry, dict) or set(entry) != {"ref", "sha256", "byte_length"}:
            raise MemorySnapshotError("invalid_evidence_refs", "evidence_ref shape mismatch")
        ref = entry.get("ref")
        if not isinstance(ref, str) or not _SLUG.match(ref) or ref in declared:
            raise MemorySnapshotError("invalid_evidence_refs", f"bad or duplicate ref {ref!r}")
        sha = entry.get("sha256")
        length = entry.get("byte_length")
        if not isinstance(sha, str) or not _HEX64.match(sha):
            raise MemorySnapshotError("invalid_evidence_refs", f"{ref}: sha256 invalid")
        if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
            raise MemorySnapshotError("invalid_evidence_refs", f"{ref}: byte_length invalid")
        declared[ref] = entry

    seen_case: set[str] = set()
    seen_episode: set[str] = set()
    referenced: set[str] = set()
    for index, raw in enumerate(episodes):
        episode = _validate_episode_shape(raw, index)
        case_id = episode["case_id"]
        episode_id = episode["episode_id"]
        if case_id in seen_case:
            raise MemorySnapshotError("duplicate_episode_case", case_id)
        if episode_id in seen_episode:
            raise MemorySnapshotError("invalid_episode", f"duplicate episode_id {episode_id}")
        seen_case.add(case_id)
        seen_episode.add(episode_id)
        for ref in episode["evidence_refs"]:
            if ref not in declared:
                raise MemorySnapshotError("unknown_evidence_ref", f"{ref} for {case_id}")
            referenced.add(ref)
    if seen_case & eval_set:
        raise MemorySnapshotError("eval_leakage", ",".join(sorted(seen_case & eval_set)[:5]))
    unknown = sorted(seen_case - train_set)
    if unknown:
        raise MemorySnapshotError("unknown_episode_case", ",".join(unknown[:5]))
    missing = sorted(train_set - seen_case)
    if missing:
        raise MemorySnapshotError("missing_episode", ",".join(missing[:5]))

    if not isinstance(evidence, dict):
        raise MemorySnapshotError("missing_evidence", "evidence bytes must be supplied")
    for ref, entry in declared.items():
        data = evidence.get(ref)
        if not isinstance(data, bytes):
            raise MemorySnapshotError("missing_evidence", f"{ref} bytes not supplied")
        if _sha256(data) != entry["sha256"]:
            raise MemorySnapshotError("evidence_hash_mismatch", ref)
        if len(data) != entry["byte_length"]:
            raise MemorySnapshotError("evidence_size_mismatch", ref)

    return {
        "schema_version": VALIDATION_RECORD_SCHEMA_VERSION,
        "snapshot_id": snapshot["snapshot_id"],
        "snapshot_sha256": expected_hash,
        "episode_count": len(seen_case),
        "train_case_count": len(train),
        "eval_case_count": len(eval_set),
        "evidence_ref_count": len(declared),
        "default_retrieval_policy": DEFAULT_RETRIEVAL_POLICY,
        "checks": {
            "snapshot_kind_schema_valid": True,
            "snapshot_hash_matches": True,
            "train_eval_disjoint": True,
            "eval_cases_absent_from_episodes": True,
            "episode_ids_unique": True,
            "train_episode_coverage_complete": True,
            "provenance_valid": True,
            "all_evidence_refs_declared": True,
            "all_evidence_hashes_match": True,
            "all_evidence_sizes_match": True,
            "binary_only_default_preserved": True,
        },
        "claims": {
            "memory_retrieved": False,
            "candidate_executed": False,
            "verified": False,
            "generalisation_claimed": False,
        },
        "limitations": [
            "Pre-retrieval snapshot validation only: no retrieval, prompt injection, candidate "
            "execution, verification or training/evaluation run is performed here.",
            "Evidence hashes/lengths are checked against caller-supplied bytes; provenance "
            "source_kind/source_sha256/frozen_at are declared fields, not independently attested.",
            "Binary-only remains the required default retrieval policy; other policies require "
            "larger pre-registered evidence and are rejected here.",
            "No fixture/source paths are embedded; snapshot_sha256 binds the canonical snapshot "
            "contents and evidence_refs hashes, not the original corpus.",
        ],
    }
