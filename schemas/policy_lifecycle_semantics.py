"""Reference semantics for policy-authorized contract instantiation (ADR-0020, module:contract).

Policy content is immutable and never self-declares approval. Approval validity is derived
from an explicit TrustContext; without a verifier the authorization fails closed. These
functions are pure reference semantics for schema/hash/gate tests and do not implement a
production trust root, P0-10, or M1 independent verification.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import jsonschema

from schemas import oracle_semantics

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"

POLICY_SCHEMA = "RepairPolicyPackV1"
APPROVAL_SCHEMA = "PolicyApprovalRecordV1"
INTENT_SCHEMA = "RepairIntentV1"
POLICY_VERSION_TAG = "RepairPolicyPackLifecycleV1"
APPROVAL_VERSION_TAG = "PolicyApprovalLifecycleV1"

_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_AREF_RE = re.compile(r"^var/artifacts/sha256/([a-f0-9]{64})$")
_POLICY_ID_RE = re.compile(r"^rpp_[a-f0-9]{16}$")
_APPROVAL_ID_RE = re.compile(r"^par_[a-f0-9]{16}$")


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def domain_sha256(domain: str, value: Any) -> str:
    return hashlib.sha256((domain + "\n" + canonical_json(value)).encode("utf-8")).hexdigest()


def sha256_json_bytes(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def policy_pack_sha256(policy: dict[str, Any]) -> str:
    return domain_sha256(POLICY_SCHEMA, policy)


def policy_approval_record_sha256(record: dict[str, Any]) -> str:
    return domain_sha256(APPROVAL_SCHEMA, record)


def repair_intent_sha256(intent: dict[str, Any]) -> str:
    return domain_sha256(INTENT_SCHEMA, intent)


# First-phase built-in deterministic fixed-template generator descriptor. Policies must bind
# this exact content-addressed descriptor; dynamic code/download is rejected.
FIXED_TEMPLATES_GENERATOR_DESCRIPTOR: dict[str, Any] = {
    "schema_version": "CaseGeneratorDescriptorV1",
    "generator_id": "fixed_templates_v1",
    "generator_version": "1",
    "kind": "content_addressed_fixed_templates",
    "dynamic_code": False,
    "network": False,
}
FIXED_TEMPLATES_GENERATOR_SHA256 = sha256_json_bytes(FIXED_TEMPLATES_GENERATOR_DESCRIPTOR)
ORACLE_EXIT_PROFILE = oracle_semantics.get_normative_profile("OracleExitV1", 1)
ORACLE_EXIT_PROFILE_SHA256 = oracle_semantics.oracle_profile_sha256(ORACLE_EXIT_PROFILE)


@runtime_checkable
class TrustContext(Protocol):
    """Caller-supplied approvalverification/revocation boundary (not a trust root)."""

    trust_root_id: str

    def verify_approval(
        self, approval_record: dict[str, Any], policy_pack: dict[str, Any], now: str
    ) -> bool: ...

    def revocation_state(self, policy_id: str, approval_id: str) -> dict[str, Any]: ...


def load_schema(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def schema_errors(name: str, value: Any) -> list[str]:
    validator = jsonschema.Draft202012Validator(load_schema(name))
    return [e.message for e in validator.iter_errors(value)]


def parse_rfc3339(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _parse_now(now: str | None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return parse_rfc3339(now)


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA_RE.match(value))


def validate_policy_pack_semantics(policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    errors.extend("schema:" + e for e in schema_errors(POLICY_SCHEMA, policy))
    if errors:
        return errors
    if policy.get("schema_version") != POLICY_SCHEMA:
        errors.append("policy_schema_version_invalid")
    if policy.get("policy_version_tag") != POLICY_VERSION_TAG:
        errors.append("policy_version_tag_invalid")
    version = policy["policy_version"]
    supersedes = policy["supersedes_policy_sha256"]
    if version == 1 and supersedes is not None:
        errors.append("policy_v1_must_not_supersede")
    if version > 1 and supersedes is None:
        errors.append("policy_v2_requires_predecessor")
    scope = policy["scope"]
    if (
        scope["risk_tier"] == "high"
        and "high" not in policy["auto_freeze_policy"]["allowed_risk_tiers"]
    ):
        errors.append("high_risk_not_auto_allowed")
    intent = policy["intent_contract"]
    ceiling = set(intent["allowed_edit_ceiling"])
    forbidden = set(intent["forbidden_edits"])
    if ceiling & forbidden:
        errors.append("forbidden_edit_overlaps_ceiling")
    if not set(intent["required_invariants"]):
        errors.append("required_invariants_empty")
    gen = policy["case_generation"]
    if (
        gen["generator_id"] != FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_id"]
        or gen["generator_version"] != FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_version"]
        or gen["generator_artifact_sha256"] != FIXED_TEMPLATES_GENERATOR_SHA256
    ):
        errors.append("generator_not_registered_fixed_templates_v1")
    if gen["deterministic"] is not True:
        errors.append("generator_must_be_deterministic")
    oracle_binding = policy["oracle_binding"]
    if oracle_binding["profile_id"] != "OracleExitV1":
        errors.append("oracle_profile_requires_v2_execution_or_unsupported")
    elif (
        oracle_binding["profile_version"] != 1
        or oracle_binding["profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_exit_profile_binding_mismatch")
    if policy["execution_policy"]["network_policy"] != "deny":
        errors.append("network_policy_must_deny")
    try:
        valid_from = parse_rfc3339(policy["lifecycle"]["valid_from"])
        valid_until = parse_rfc3339(policy["lifecycle"]["valid_until"])
        if valid_until <= valid_from:
            errors.append("policy_validity_window_invalid")
    except ValueError:
        errors.append("policy_timestamp_invalid")
    if (
        policy["auto_freeze_policy"]["enabled"]
        and policy["auto_freeze_policy"]["require_unique_policy_match"] is not True
    ):
        errors.append("unique_policy_match_required")
    return errors


def validate_policy_approval_record_semantics(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    errors.extend("schema:" + e for e in schema_errors(APPROVAL_SCHEMA, record))
    if errors:
        return errors
    try:
        approved = parse_rfc3339(record["approved_at"])
        expires = parse_rfc3339(record["valid_until"])
        if expires <= approved:
            errors.append("approval_validity_window_invalid")
    except ValueError:
        errors.append("approval_timestamp_invalid")
    if record["approval_version_tag"] != APPROVAL_VERSION_TAG:
        errors.append("approval_version_tag_invalid")
    if record["approval_scope"] != "policy_pack_version":
        errors.append("approval_scope_invalid")
    if not record["approved_by"]:
        errors.append("approver_missing")
    return errors


def validate_repair_intent_semantics(intent: dict[str, Any]) -> list[str]:
    errors = ["schema:" + e for e in schema_errors(INTENT_SCHEMA, intent)]
    if errors:
        return errors
    if intent.get("schema_version") != INTENT_SCHEMA:
        errors.append("intent_schema_invalid")
    if not isinstance(intent.get("parameters"), dict):
        errors.append("intent_parameters_must_be_object")
    return errors


def validate_policy_authorization(
    policy: dict[str, Any],
    approval: dict[str, Any],
    trust_context: TrustContext | None,
    now: str | None = None,
) -> list[str]:
    """Fail-closed approval/validity/revocation validation. Never self-trusts JSON fields."""
    errors: list[str] = []
    policy_errors = validate_policy_pack_semantics(policy)
    if policy_errors:
        return ["policy_invalid"] + sorted(set(policy_errors))
    approval_errors = validate_policy_approval_record_semantics(approval)
    if approval_errors:
        return ["approval_invalid"] + sorted(set(approval_errors))
    if (
        approval["policy_id"] != policy["policy_id"]
        or approval["policy_version"] != policy["policy_version"]
        or approval["policy_sha256"] != policy_pack_sha256(policy)
    ):
        errors.append("approval_policy_binding_mismatch")
    if trust_context is None:
        return errors + ["trust_root_unavailable"]
    if not hasattr(trust_context, "verify_approval") or not hasattr(
        trust_context, "revocation_state"
    ):
        return errors + ["trust_root_unavailable"]
    if getattr(trust_context, "trust_root_id", None) != approval["trust_root_id"]:
        errors.append("trust_root_mismatch")
    try:
        current = _parse_now(now)
        approved_at = parse_rfc3339(approval["approved_at"])
        approval_until = parse_rfc3339(approval["valid_until"])
        policy_from = parse_rfc3339(policy["lifecycle"]["valid_from"])
        policy_until = parse_rfc3339(policy["lifecycle"]["valid_until"])
        if current < approved_at:
            errors.append("approval_not_yet_valid")
        if current > approval_until:
            errors.append("approval_expired")
        if current < policy_from:
            errors.append("policy_not_yet_valid")
        if current > policy_until:
            errors.append("policy_expired")
        if approval_until > policy_until:
            errors.append("approval_exceeds_policy_validity")
    except ValueError:
        errors.append("timestamp_invalid")
    try:
        verified = bool(trust_context.verify_approval(approval, policy, now or ""))
    except Exception:  # noqa: BLE001 - trust failure is a closed gate
        verified = False
    if not verified:
        errors.append("approval_unverified")
    try:
        rev = trust_context.revocation_state(policy["policy_id"], approval["approval_id"])
    except Exception:  # noqa: BLE001
        rev = {"revoked": True, "error": "revocation_state_unavailable"}
    if not isinstance(rev, dict):
        rev = {"revoked": True}
    if rev.get("revoked") is True:
        errors.append("policy_revoked")
    current_seq = rev.get("current_revocation_seq")
    if isinstance(current_seq, int) and not isinstance(current_seq, bool):
        if approval["revocation_seq"] < current_seq:
            errors.append("approval_revocation_stale")
    return sorted(set(errors))


def effective_policy_status(
    policy: dict[str, Any],
    approval: dict[str, Any],
    trust_context: TrustContext | None,
    now: str | None = None,
) -> dict[str, Any]:
    errors = validate_policy_authorization(policy, approval, trust_context, now)
    if not errors:
        return {"status": "approved", "reasons": []}
    if "policy_revoked" in errors or "approval_revocation_stale" in errors:
        status = "revoked"
    elif "policy_expired" in errors or "approval_expired" in errors:
        status = "expired"
    elif "policy_not_yet_valid" in errors or "approval_not_yet_valid" in errors:
        status = "not_yet_valid"
    elif (
        "trust_root_unavailable" in errors
        or "trust_root_mismatch" in errors
        or "approval_unverified" in errors
    ):
        status = "unverified"
    elif any(e in errors for e in ("policy_invalid", "approval_invalid")):
        status = "invalid"
    elif "approval_policy_binding_mismatch" in errors:
        status = "invalid"
    else:
        status = "invalid"
    return {"status": status, "reasons": errors}
