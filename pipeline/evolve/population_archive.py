"""P2-2 S5 population-evolution bounded archive validator.

First S5 slice: a hash-bound archive with one frozen baseline and at most two
active candidates. Each candidate binds parent lineage, candidate/config
evaluation hashes, a sealed-holdout split, metrics, evidence refs and human
approval; candidates must not regress against their parent, the archive records
rollback to the baseline and forbids self-scoring/train-eval contamination. It
does not execute, train, score, deploy or modify any branch.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

ARCHIVE_SCHEMA_VERSION = "PopulationArchiveV1"
RECORD_SCHEMA_VERSION = "PopulationArchiveRecordV1"
POPULATION_ID = "s5-population-archive@1"
CONFIG_HASH_FIELDS = ("candidate_sha256", "config_sha256", "evaluation_sha256")
_METRIC_KEYS = {"case_count", "verified_count", "false_accept_count", "regression_count"}
_APPROVAL_KEYS = {"approver_type", "approver"}
_EVIDENCE_KEYS = {"ref", "sha256", "byte_length"}
_BASELINE_KEYS = {
    "candidate_id",
    "candidate_sha256",
    "config_sha256",
    "evaluation_sha256",
    "evaluation_split",
    "metrics",
    "evidence_refs",
    "approval",
}
_CANDIDATE_KEYS = {"candidate_id", "parent_id"} | (_BASELINE_KEYS - {"candidate_id"})
_ROLLBACK_KEYS = {
    "target_candidate_id",
    "target_candidate_sha256",
    "target_evaluation_sha256",
    "approval",
}
_POLICY_KEYS = {
    "max_active_candidates",
    "self_scoring_allowed",
    "train_eval_contamination_allowed",
}
_DESCRIPTOR_KEYS = {
    "schema_version",
    "archive_id",
    "policy",
    "baseline",
    "active_candidates",
    "rollback",
}
_SEALED_KEYS = _DESCRIPTOR_KEYS | {"archive_sha256"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_APPROVERS = {"system", "model", "agent", "automation", "self"}


class PopulationArchiveError(ValueError):
    """S5 population archive refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _archive_hash(payload: dict[str, Any]) -> str:
    body = dict(payload)
    body.pop("archive_sha256", None)
    return _sha256(
        (ARCHIVE_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(body).encode("utf-8")
    )


def _slug(value: Any, field: str, code: str = "invalid_archive") -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise PopulationArchiveError(code, f"{field} invalid")
    return value


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise PopulationArchiveError(code, f"{field} must be 64 lowercase hex")
    return value


def _approval(value: Any, field: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != _APPROVAL_KEYS:
        raise PopulationArchiveError("invalid_approval", f"{field} shape mismatch")
    if value.get("approver_type") != "human":
        raise PopulationArchiveError("human_approval_required", f"{field} must be human")
    approver = _slug(value.get("approver"), f"{field}.approver", "invalid_approval")
    if approver.lower() in _FORBIDDEN_APPROVERS:
        raise PopulationArchiveError("human_approval_required", f"{field} approver forbidden")
    return {"approver_type": "human", "approver": approver}


def _metrics(value: Any, field: str) -> dict[str, int]:
    if not isinstance(value, dict) or set(value) != _METRIC_KEYS:
        raise PopulationArchiveError("invalid_metrics", f"{field} shape mismatch")
    case_count = value.get("case_count")
    if not isinstance(case_count, int) or isinstance(case_count, bool) or case_count <= 0:
        raise PopulationArchiveError("invalid_metrics", f"{field}.case_count invalid")
    out: dict[str, int] = {"case_count": case_count}
    for key in ("verified_count", "false_accept_count", "regression_count"):
        count = value.get(key)
        if not isinstance(count, int) or isinstance(count, bool) or count < 0 or count > case_count:
            raise PopulationArchiveError("invalid_metrics", f"{field}.{key} invalid")
        out[key] = count
    return out


def _evidence_refs(value: Any, field: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise PopulationArchiveError("missing_evidence_refs", field)
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != _EVIDENCE_KEYS:
            raise PopulationArchiveError("invalid_evidence_ref", f"{field} shape mismatch")
        ref = _slug(entry.get("ref"), f"{field}.ref", "invalid_evidence_ref")
        if ref in seen:
            raise PopulationArchiveError("duplicate_evidence_ref", ref)
        seen.add(ref)
        _hex64(entry.get("sha256"), f"{field}.{ref}.sha256", "invalid_evidence_ref")
        length = entry.get("byte_length")
        if not isinstance(length, int) or isinstance(length, bool) or length <= 0:
            raise PopulationArchiveError("invalid_evidence_ref", f"{field}.{ref}.byte_length")
        out.append({"ref": ref, "sha256": entry["sha256"], "byte_length": length})
    return out


def _validate_policy(policy: Any) -> dict[str, Any]:
    if not isinstance(policy, dict) or set(policy) != _POLICY_KEYS:
        raise PopulationArchiveError("invalid_archive", "policy shape mismatch")
    capacity = policy.get("max_active_candidates")
    if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity not in (1, 2):
        raise PopulationArchiveError("invalid_archive", "max_active_candidates must be 1 or 2")
    if (
        policy.get("self_scoring_allowed") is not False
        or policy.get("train_eval_contamination_allowed") is not False
    ):
        raise PopulationArchiveError(
            "policy_violation", "self-scoring and train/eval contamination must be prohibited"
        )
    return {
        "max_active_candidates": capacity,
        "self_scoring_allowed": False,
        "train_eval_contamination_allowed": False,
    }


def _validate_baseline(baseline: Any) -> dict[str, Any]:
    if not isinstance(baseline, dict) or set(baseline) != _BASELINE_KEYS:
        raise PopulationArchiveError("invalid_baseline", "baseline shape mismatch")
    if baseline.get("candidate_id") != "baseline":
        raise PopulationArchiveError("invalid_baseline", "baseline candidate_id must be baseline")
    for key in CONFIG_HASH_FIELDS:
        _hex64(baseline.get(key), f"baseline.{key}", "invalid_baseline")
    if baseline.get("evaluation_split") != "sealed_holdout":
        raise PopulationArchiveError("invalid_evaluation_split", "baseline must use sealed_holdout")
    return {
        "candidate_id": "baseline",
        "candidate_sha256": baseline["candidate_sha256"],
        "config_sha256": baseline["config_sha256"],
        "evaluation_sha256": baseline["evaluation_sha256"],
        "evaluation_split": "sealed_holdout",
        "metrics": _metrics(baseline.get("metrics"), "baseline.metrics"),
        "evidence_refs": _evidence_refs(baseline.get("evidence_refs"), "baseline.evidence_refs"),
        "approval": _approval(baseline.get("approval"), "baseline.approval"),
    }


def _validate_candidates(
    active: Any, baseline: dict[str, Any], capacity: int
) -> list[dict[str, Any]]:
    if not isinstance(active, list):
        raise PopulationArchiveError("invalid_candidate", "active_candidates must be a list")
    if len(active) > capacity:
        raise PopulationArchiveError(
            "population_too_large", f"{len(active)} active candidates exceed capacity {capacity}"
        )
    by_id: dict[str, dict[str, Any]] = {"baseline": dict(baseline, parent_id=None)}
    raw_rows: list[dict[str, Any]] = []
    for index, item in enumerate(active):
        if not isinstance(item, dict) or set(item) != _CANDIDATE_KEYS:
            raise PopulationArchiveError("invalid_candidate", f"candidate #{index} shape mismatch")
        candidate_id = _slug(item.get("candidate_id"), "candidate_id", "invalid_candidate")
        if candidate_id == "baseline":
            raise PopulationArchiveError(
                "candidate_is_baseline", "baseline cannot be active candidate"
            )
        if candidate_id in by_id:
            raise PopulationArchiveError("duplicate_candidate_id", candidate_id)
        parent_id = _slug(item.get("parent_id"), "parent_id", "invalid_candidate")
        for key in CONFIG_HASH_FIELDS:
            _hex64(item.get(key), f"{candidate_id}.{key}", "invalid_candidate")
        if item.get("evaluation_split") != "sealed_holdout":
            raise PopulationArchiveError("invalid_evaluation_split", candidate_id)
        row = {
            "candidate_id": candidate_id,
            "parent_id": parent_id,
            "candidate_sha256": item["candidate_sha256"],
            "config_sha256": item["config_sha256"],
            "evaluation_sha256": item["evaluation_sha256"],
            "evaluation_split": "sealed_holdout",
            "metrics": _metrics(item.get("metrics"), f"{candidate_id}.metrics"),
            "evidence_refs": _evidence_refs(
                item.get("evidence_refs"), f"{candidate_id}.evidence_refs"
            ),
            "approval": _approval(item.get("approval"), f"{candidate_id}.approval"),
        }
        by_id[candidate_id] = row
        raw_rows.append(row)

    active_ids = {row["candidate_id"] for row in raw_rows}
    for row in raw_rows:
        parent_id = row["parent_id"]
        if parent_id != "baseline" and parent_id not in active_ids:
            raise PopulationArchiveError("missing_parent", f"{row['candidate_id']} -> {parent_id}")
        seen: set[str] = set()
        cursor = row
        while cursor["parent_id"] != "baseline":
            if cursor["candidate_id"] in seen:
                raise PopulationArchiveError("lineage_cycle", row["candidate_id"])
            seen.add(cursor["candidate_id"])
            parent = by_id.get(cursor["parent_id"])
            if parent is None or parent["parent_id"] is None:
                raise PopulationArchiveError("invalid_lineage", row["candidate_id"])
            cursor = parent

    for row in raw_rows:
        parent = by_id[row["parent_id"]]
        current = row["metrics"]
        base = parent["metrics"]
        if current["verified_count"] < base["verified_count"]:
            raise PopulationArchiveError("holdout_verified_regressed", row["candidate_id"])
        if current["false_accept_count"] > base["false_accept_count"]:
            raise PopulationArchiveError("false_accept_regressed", row["candidate_id"])
        if current["regression_count"] > base["regression_count"]:
            raise PopulationArchiveError("holdout_regressions_increased", row["candidate_id"])
    return raw_rows


def _validate_rollback(rollback: Any, baseline: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(rollback, dict) or set(rollback) != _ROLLBACK_KEYS:
        raise PopulationArchiveError("invalid_rollback", "rollback shape mismatch")
    if rollback.get("target_candidate_id") != "baseline":
        raise PopulationArchiveError("invalid_rollback", "rollback target must be baseline")
    _hex64(
        rollback.get("target_candidate_sha256"),
        "rollback.target_candidate_sha256",
        "invalid_rollback",
    )
    _hex64(
        rollback.get("target_evaluation_sha256"),
        "rollback.target_evaluation_sha256",
        "invalid_rollback",
    )
    if (
        rollback["target_candidate_sha256"] != baseline["candidate_sha256"]
        or rollback["target_evaluation_sha256"] != baseline["evaluation_sha256"]
    ):
        raise PopulationArchiveError("rollback_target_mismatch", "rollback does not bind baseline")
    return {
        "target_candidate_id": "baseline",
        "target_candidate_sha256": rollback["target_candidate_sha256"],
        "target_evaluation_sha256": rollback["target_evaluation_sha256"],
        "approval": _approval(rollback.get("approval"), "rollback.approval"),
    }


def _validate_descriptor(archive: Any) -> dict[str, Any]:
    if not isinstance(archive, dict) or set(archive) != _DESCRIPTOR_KEYS:
        raise PopulationArchiveError("invalid_archive", "archive keys mismatch")
    if archive.get("schema_version") != ARCHIVE_SCHEMA_VERSION:
        raise PopulationArchiveError("invalid_archive", "schema_version mismatch")
    archive_id = _slug(archive.get("archive_id"), "archive_id")
    policy = _validate_policy(archive.get("policy"))
    baseline = _validate_baseline(archive.get("baseline"))
    candidates = _validate_candidates(
        archive.get("active_candidates"), baseline, policy["max_active_candidates"]
    )
    rollback = _validate_rollback(archive.get("rollback"), baseline)
    return {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "archive_id": archive_id,
        "policy": policy,
        "baseline": baseline,
        "active_candidates": candidates,
        "rollback": rollback,
    }


def seal_population_archive(archive: Any) -> dict[str, Any]:
    clean = _validate_descriptor(archive)
    clean["archive_sha256"] = _archive_hash(clean)
    return clean


def validate_population_archive(archive: Any) -> dict[str, Any]:
    if not isinstance(archive, dict) or set(archive) != _SEALED_KEYS:
        raise PopulationArchiveError("invalid_archive", "sealed archive keys mismatch")
    if archive.get("archive_sha256") != _archive_hash(archive):
        raise PopulationArchiveError("archive_hash_mismatch", "archive_sha256 mismatch")
    clean = _validate_descriptor({key: archive[key] for key in _DESCRIPTOR_KEYS})
    baseline = clean["baseline"]
    candidates = clean["active_candidates"]
    by_id = {"baseline": baseline, **{row["candidate_id"]: row for row in candidates}}

    def depth(row: dict[str, Any] | None) -> int:
        if row is None or row["parent_id"] == "baseline":
            return 1
        return 1 + depth(by_id[row["parent_id"]])

    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "backend_id": POPULATION_ID,
        "archive_id": clean["archive_id"],
        "archive_sha256": archive["archive_sha256"],
        "policy": clean["policy"],
        "baseline": {
            "candidate_sha256": baseline["candidate_sha256"],
            "evaluation_sha256": baseline["evaluation_sha256"],
            "metrics": baseline["metrics"],
            "evidence_ref_count": len(baseline["evidence_refs"]),
        },
        "active_candidates": [
            {
                "candidate_id": row["candidate_id"],
                "parent_id": row["parent_id"],
                "candidate_sha256": row["candidate_sha256"],
                "config_sha256": row["config_sha256"],
                "evaluation_sha256": row["evaluation_sha256"],
                "evaluation_split": "sealed_holdout",
                "verified_count": row["metrics"]["verified_count"],
                "false_accept_count": row["metrics"]["false_accept_count"],
                "regression_count": row["metrics"]["regression_count"],
                "evidence_ref_count": len(row["evidence_refs"]),
                "approved_by": row["approval"]["approver"],
            }
            for row in candidates
        ],
        "lineage": {
            "root": "baseline",
            "candidate_ids": [row["candidate_id"] for row in candidates],
            "max_depth": max((depth(row) for row in candidates), default=0),
            "parent_links": {row["candidate_id"]: row["parent_id"] for row in candidates},
        },
        "rollback": clean["rollback"],
        "capacity": {
            "max_active_candidates": clean["policy"]["max_active_candidates"],
            "active_candidate_count": len(candidates),
        },
        "checks": {
            "archive_hash_matches": True,
            "baseline_present_and_human_approved": True,
            "active_candidates_within_capacity": True,
            "candidate_ids_unique_and_not_baseline": True,
            "lineage_reaches_baseline_without_cycles": True,
            "all_candidates_use_sealed_holdout": True,
            "non_regression_against_parent": True,
            "rollback_target_binds_baseline": True,
            "self_scoring_and_contamination_prohibited": True,
            "human_approval_for_all_entries": True,
        },
        "claims": {
            "archive_applied": False,
            "autonomous_evolution": False,
            "self_scoring": False,
            "model_generated_code_executed": False,
            "human_approval_declared": True,
            "human_approval_independently_attested": False,
            "general_capability_claimed": False,
        },
        "limitations": [
            "Bounded population archive validation only: no candidate is executed, scored, "
            "merged, deployed or rolled back, and no branch or main is modified.",
            "Approvals, metrics, evidence refs and split labels are declared fields; evidence "
            "bytes and external corpus identities are not independently checked here.",
            "Non-regression compares declared sealed-holdout metrics against the parent only; "
            "it does not prove general capability, causality or future holdout performance.",
            "Self-scoring and train/eval contamination are prohibited by policy but cannot be "
            "proven absent by this schema; human/CI review and sealed evaluation are required.",
        ],
    }
