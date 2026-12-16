"""P1-4 follow-up: validate a Scribe-style independent validity-argument record.

Binds a declared validity argument to a ScribeRewriteRecordV1 by hash and
requires an author, two proofs from distinct independent verifiers (behaviour
and compliance), and declared same-size/no-new-segment footprint scope. It is a
structural completeness/independence validator only: proof contents, verifier
identities, outcomes and candidate bytes are declared inputs and are not
verified here; it never executes a candidate or emits a verified verdict.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from pipeline.repair.scribe_backend_poc import SCRIBE_POC_ID, SCRIBE_RECORD_SCHEMA_VERSION

ARGUMENT_SCHEMA_VERSION = "ScribeValidityArgumentV1"
VALIDATED_SCHEMA_VERSION = "ScribeValidityArgumentRecordV1"
ARGUMENT_BACKEND_ID = "scribe-validity-argument@1"
_ARGUMENT_KEYS = {
    "schema_version",
    "argument_id",
    "author",
    "rewrite_record_sha256",
    "source_sha256",
    "candidate_sha256",
    "plan_sha256",
    "behavior_proof",
    "compliance_proof",
    "scope",
    "assumptions",
    "limitations",
}
_PROOF_KEYS = {"proof_sha256", "verifier", "outcome"}
_SCOPE_KEYS = {"footprint_within_declared_functions", "same_size_in_place", "no_new_segments"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_FORBIDDEN_VERIFIERS = {"system", "model", "agent", "automation", "self"}


class ScribeValidityError(ValueError):
    """Scribe validity argument refused with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _rewrite_record_hash(record: dict[str, Any]) -> str:
    return _sha256(
        (SCRIBE_RECORD_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(record).encode("utf-8")
    )


def _argument_hash(argument: dict[str, Any]) -> str:
    return _sha256(
        (ARGUMENT_SCHEMA_VERSION + "\n").encode("utf-8") + _canonical(argument).encode("utf-8")
    )


def _hex64(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise ScribeValidityError(code, f"{field} must be 64 lowercase hex")
    return value


def _slug(value: Any, field: str, code: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise ScribeValidityError(code, f"{field} invalid")
    return value


def _string_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ScribeValidityError("invalid_argument", f"{field} must be non-empty list")
    out: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ScribeValidityError("invalid_argument", f"{field} items must be non-empty")
        out.append(item)
    return out


def _proof(value: Any, field: str, author: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != _PROOF_KEYS:
        raise ScribeValidityError("invalid_proof", f"{field} shape mismatch")
    proof_hash = _hex64(value.get("proof_sha256"), f"{field}.proof_sha256", "invalid_proof")
    verifier = _slug(value.get("verifier"), f"{field}.verifier", "invalid_proof")
    if verifier.lower() in _FORBIDDEN_VERIFIERS:
        raise ScribeValidityError("invalid_proof", f"{field}.verifier cannot be system/model")
    if verifier == author:
        raise ScribeValidityError("self_verification", f"{field}.verifier equals author")
    if value.get("outcome") != "pass":
        raise ScribeValidityError("invalid_proof", f"{field}.outcome must be pass")
    return {"proof_sha256": proof_hash, "verifier": verifier, "outcome": "pass"}


def validate_scribe_validity_argument(rewrite_record: Any, argument: Any) -> dict[str, Any]:
    """Validate a declared P1-4 validity argument bound to a ScribeRewriteRecordV1."""

    if not isinstance(rewrite_record, dict):
        raise ScribeValidityError("invalid_rewrite_record", "record must be object")
    if rewrite_record.get("schema_version") != SCRIBE_RECORD_SCHEMA_VERSION:
        raise ScribeValidityError("invalid_rewrite_record", "schema_version mismatch")
    if rewrite_record.get("backend_id") != SCRIBE_POC_ID:
        raise ScribeValidityError("invalid_rewrite_record", "backend_id mismatch")
    validity = rewrite_record.get("validity")
    if (
        not isinstance(validity, dict)
        or validity.get("candidate_executed") is not False
        or validity.get("verified") is not False
    ):
        raise ScribeValidityError(
            "invalid_rewrite_record", "record must declare candidate_executed=false, verified=false"
        )
    source = rewrite_record.get("source")
    candidate = rewrite_record.get("candidate")
    if not isinstance(source, dict) or not isinstance(candidate, dict):
        raise ScribeValidityError("invalid_rewrite_record", "source/candidate missing")
    source_sha = _hex64(source.get("sha256"), "source.sha256", "invalid_rewrite_record")
    candidate_sha = _hex64(candidate.get("sha256"), "candidate.sha256", "invalid_rewrite_record")
    plan_sha = _hex64(rewrite_record.get("plan_sha256"), "plan_sha256", "invalid_rewrite_record")
    record_hash = _rewrite_record_hash(rewrite_record)

    if not isinstance(argument, dict) or set(argument) != _ARGUMENT_KEYS:
        raise ScribeValidityError("invalid_argument", "argument keys mismatch")
    if argument.get("schema_version") != ARGUMENT_SCHEMA_VERSION:
        raise ScribeValidityError("invalid_argument", "schema_version mismatch")
    argument_id = _slug(argument.get("argument_id"), "argument_id", "invalid_argument")
    author = _slug(argument.get("author"), "author", "invalid_argument")
    bound = {
        "rewrite_record_sha256": _hex64(
            argument.get("rewrite_record_sha256"),
            "rewrite_record_sha256",
            "invalid_argument",
        ),
        "source_sha256": _hex64(argument.get("source_sha256"), "source_sha256", "invalid_argument"),
        "candidate_sha256": _hex64(
            argument.get("candidate_sha256"), "candidate_sha256", "invalid_argument"
        ),
        "plan_sha256": _hex64(argument.get("plan_sha256"), "plan_sha256", "invalid_argument"),
    }
    if bound["rewrite_record_sha256"] != record_hash:
        raise ScribeValidityError("invalid_binding", "rewrite_record_sha256 does not match record")
    if (bound["source_sha256"], bound["candidate_sha256"], bound["plan_sha256"]) != (
        source_sha,
        candidate_sha,
        plan_sha,
    ):
        raise ScribeValidityError("invalid_binding", "source/candidate/plan binding mismatch")

    behavior = _proof(argument.get("behavior_proof"), "behavior_proof", author)
    compliance = _proof(argument.get("compliance_proof"), "compliance_proof", author)
    if behavior["verifier"] == compliance["verifier"]:
        raise ScribeValidityError(
            "verifier_not_independent", "behaviour and compliance verifiers must differ"
        )
    if behavior["proof_sha256"] == compliance["proof_sha256"]:
        raise ScribeValidityError(
            "proofs_not_independent", "behaviour and compliance proof hashes must differ"
        )
    scope = argument.get("scope")
    if not isinstance(scope, dict) or set(scope) != _SCOPE_KEYS:
        raise ScribeValidityError("invalid_scope", "scope shape mismatch")
    if any(scope.get(key) is not True for key in _SCOPE_KEYS):
        raise ScribeValidityError("invalid_scope", "all scope declarations must be true")
    assumptions = _string_list(argument.get("assumptions"), "assumptions")
    limitations = _string_list(argument.get("limitations"), "limitations")

    return {
        "schema_version": VALIDATED_SCHEMA_VERSION,
        "backend_id": ARGUMENT_BACKEND_ID,
        "argument_id": argument_id,
        "argument_sha256": _argument_hash(argument),
        "rewrite_record_sha256": record_hash,
        "source_sha256": source_sha,
        "candidate_sha256": candidate_sha,
        "plan_sha256": plan_sha,
        "author": author,
        "proofs": {"behavior": behavior, "compliance": compliance},
        "scope": {key: True for key in sorted(_SCOPE_KEYS)},
        "assumptions": assumptions,
        "declared_limitations": limitations,
        "checks": {
            "argument_schema_valid": True,
            "rewrite_record_bindings_match": True,
            "author_and_verifiers_distinct": True,
            "two_proofs_independent": True,
            "scope_declared": True,
        },
        "claims": {
            "argument_complete": True,
            "proofs_independently_verified": False,
            "candidate_bytes_revalidated": False,
            "candidate_executed": False,
            "verified": False,
            "general_capability_claimed": False,
        },
        "limitations": [
            "Structural completeness/independence check only: proof contents, verifier "
            "identities, outcomes and candidate bytes are declared inputs and are not verified "
            "here.",
            "Argument completeness is not semantic equivalence, repair correctness or a verified "
            "verdict; the candidate must still pass the two-proof gate and human review.",
            "Larger or size-changing Scribe-style rewrites remain outside this PoC scope.",
            "No fixture/source paths or candidate bytes are embedded.",
        ],
    }
