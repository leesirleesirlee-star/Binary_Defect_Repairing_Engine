"""P2-2 follow-up: validate a declared S5 parent selection and offspring proposal.

Binds a PopulationSelectionV1 to a sealed PopulationArchiveV1 by archive hash,
selects parents only from active archive candidates with contiguous rank
positions, and proposes bounded offspring with mutation hashes and parent
references. Proposals are not evaluated, admitted to the archive, executed or
promoted; no evolution or general capability is claimed.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pipeline.evolve.population_archive import (
    PopulationArchiveError,
    validate_population_archive,
)

SELECTION_SCHEMA_VERSION = "PopulationSelectionV1"
RECORD_SCHEMA_VERSION = "PopulationSelectionRecordV1"
SELECTION_BACKEND_ID = "s5-population-selection@1"
MAX_OFFSPRING = 8
METHODS = ("deterministic_rank", "stochastic_seeded")
_SELECTION_KEYS = {
    "schema_version",
    "selection_id",
    "archive_sha256",
    "method",
    "seed",
    "max_offspring",
    "parents",
    "offspring",
}
_PARENT_KEYS = {"candidate_id", "rank"}
_OFFSPRING_KEYS = {"offspring_id", "parent_ids", "mutation_sha256", "status"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PopulationSelectionError(ValueError):
    """Population selection refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _selection_hash(payload: dict[str, Any]) -> str:
    return _sha256(
        (SELECTION_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(payload).encode("utf-8")
    )


def _slug(value: Any, field: str, code: str = "invalid_selection") -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise PopulationSelectionError(code, f"{field} invalid")
    return value


def _hex64(value: Any, field: str, code: str = "invalid_selection") -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise PopulationSelectionError(code, f"{field} must be 64 lowercase hex")
    return value


def validate_population_selection(archive: Any, selection: Any) -> dict[str, Any]:
    """Validate a declared parent selection / offspring proposal against an archive."""

    try:
        archive_record = validate_population_archive(archive)
    except PopulationArchiveError as exc:
        raise PopulationSelectionError("invalid_archive", str(exc)) from exc
    if not isinstance(selection, dict) or set(selection) != _SELECTION_KEYS:
        raise PopulationSelectionError("invalid_selection", "selection keys mismatch")
    if selection.get("schema_version") != SELECTION_SCHEMA_VERSION:
        raise PopulationSelectionError("invalid_selection", "schema_version mismatch")
    selection_id = _slug(selection.get("selection_id"), "selection_id")
    archive_sha = _hex64(selection.get("archive_sha256"), "archive_sha256")
    if archive_sha != archive_record["archive_sha256"]:
        raise PopulationSelectionError("archive_binding_mismatch", "archive_sha256 mismatch")
    method = selection.get("method")
    if method not in METHODS:
        raise PopulationSelectionError("invalid_method", "method invalid")
    seed = selection.get("seed")
    if not isinstance(seed, int) or isinstance(seed, bool) or seed < 0:
        raise PopulationSelectionError("invalid_selection", "seed must be non-negative integer")
    max_offspring = selection.get("max_offspring")
    if (
        not isinstance(max_offspring, int)
        or isinstance(max_offspring, bool)
        or max_offspring < 1
        or max_offspring > MAX_OFFSPRING
    ):
        raise PopulationSelectionError("invalid_selection", "max_offspring out of range")

    active_ids = {row["candidate_id"] for row in archive_record["active_candidates"]}
    parents = selection.get("parents")
    if not isinstance(parents, list) or not parents or len(parents) > len(active_ids):
        raise PopulationSelectionError(
            "invalid_parents", "parents must be a bounded non-empty list"
        )
    seen_parents: set[str] = set()
    ranks: set[int] = set()
    clean_parents: list[dict[str, Any]] = []
    for raw in parents:
        if not isinstance(raw, dict) or set(raw) != _PARENT_KEYS:
            raise PopulationSelectionError("invalid_parents", "parent shape mismatch")
        candidate_id = _slug(raw.get("candidate_id"), "candidate_id", "invalid_parents")
        if candidate_id in seen_parents:
            raise PopulationSelectionError("invalid_parents", f"duplicate parent {candidate_id}")
        if candidate_id not in active_ids:
            raise PopulationSelectionError("parent_not_active", candidate_id)
        rank = raw.get("rank")
        if not isinstance(rank, int) or isinstance(rank, bool) or rank < 1:
            raise PopulationSelectionError("invalid_ranks", "rank must be positive integer")
        if rank in ranks:
            raise PopulationSelectionError("invalid_ranks", "duplicate rank")
        seen_parents.add(candidate_id)
        ranks.add(rank)
        clean_parents.append({"candidate_id": candidate_id, "rank": rank})
    if ranks != set(range(1, len(clean_parents) + 1)):
        raise PopulationSelectionError("invalid_ranks", "ranks must be contiguous from 1")
    clean_parents.sort(key=lambda row: row["rank"])

    offspring = selection.get("offspring")
    if not isinstance(offspring, list) or not offspring:
        raise PopulationSelectionError("invalid_offspring", "offspring must be non-empty")
    if len(offspring) > max_offspring:
        raise PopulationSelectionError("offspring_limit_exceeded", "offspring exceed max_offspring")
    prohibited_ids = active_ids | {"baseline"}
    seen_offspring: set[str] = set()
    clean_offspring: list[dict[str, Any]] = []
    for raw in offspring:
        if not isinstance(raw, dict) or set(raw) != _OFFSPRING_KEYS:
            raise PopulationSelectionError("invalid_offspring", "offspring shape mismatch")
        offspring_id = _slug(raw.get("offspring_id"), "offspring_id", "invalid_offspring")
        if offspring_id in seen_offspring:
            raise PopulationSelectionError("duplicate_offspring", offspring_id)
        if offspring_id in prohibited_ids:
            raise PopulationSelectionError("offspring_id_collision", offspring_id)
        seen_offspring.add(offspring_id)
        parent_ids = raw.get("parent_ids")
        if (
            not isinstance(parent_ids, list)
            or not parent_ids
            or len(parent_ids) > 2
            or len(set(parent_ids)) != len(parent_ids)
        ):
            raise PopulationSelectionError("invalid_offspring", f"{offspring_id}: parent_ids")
        for parent_id in parent_ids:
            if not isinstance(parent_id, str) or parent_id not in seen_parents:
                raise PopulationSelectionError("unknown_parent", f"{offspring_id}: {parent_id}")
        mutation_sha = _hex64(raw.get("mutation_sha256"), "mutation_sha256", "invalid_offspring")
        if raw.get("status") != "proposed":
            raise PopulationSelectionError(
                "invalid_offspring", f"{offspring_id}: status must be proposed"
            )
        clean_offspring.append(
            {
                "offspring_id": offspring_id,
                "parent_ids": list(parent_ids),
                "mutation_sha256": mutation_sha,
                "status": "proposed",
            }
        )
    clean_offspring.sort(key=lambda row: row["offspring_id"])

    clean_selection = {
        "schema_version": SELECTION_SCHEMA_VERSION,
        "selection_id": selection_id,
        "archive_sha256": archive_sha,
        "method": method,
        "seed": seed,
        "max_offspring": max_offspring,
        "parents": clean_parents,
        "offspring": clean_offspring,
    }
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": SELECTION_BACKEND_ID,
        "selection_id": selection_id,
        "selection_sha256": _selection_hash(clean_selection),
        "archive_id": archive_record["archive_id"],
        "archive_sha256": archive_sha,
        "method": method,
        "seed": seed,
        "max_offspring": max_offspring,
        "parents": clean_parents,
        "parent_ids": [row["candidate_id"] for row in clean_parents],
        "offspring": clean_offspring,
        "offspring_count": len(clean_offspring),
        "checks": {
            "archive_valid": True,
            "archive_binding_matches": True,
            "parents_selected_from_active_candidates": True,
            "parent_ranks_contiguous": True,
            "offspring_within_limit": True,
            "offspring_ids_unique_and_new": True,
            "offspring_parents_selected": True,
            "offspring_status_proposed_only": True,
        },
        "claims": {
            "selection_proposed": True,
            "offspring_proposed": True,
            "offspring_evaluated": False,
            "offspring_admitted_to_archive": False,
            "candidate_executed": False,
            "evolution_executed": False,
            "general_capability_claimed": False,
        },
        "limitations": [
            "Proposal validation only: no candidate is executed, scored, evaluated, admitted, "
            "deployed or merged; archive state and branch/main are not modified.",
            "Parents, ranks, archive hash, mutation hashes and parent links are declared inputs, "
            "not independently derived from an execution or evaluation.",
            "Proposed offspring are not evaluated and carry no fitness, non-regression, safety or "
            "capability claim; future admission still requires the full archive/evaluation gates.",
            "No fixture/source paths are embedded.",
        ],
    }
