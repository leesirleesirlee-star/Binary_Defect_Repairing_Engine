"""ROUND47 W1 Memory Lifecycle Contract v1.2 — contract model selftest

Title: ROUND47 W1 Memory Lifecycle Contract v1.2 — contract model selftest (CONTRACT MODEL SELFTEST ONLY)
Version/Date SGT+UTC: v1.2 / 2027-01-01 01:50 SGT (2026-12-31 17:50 UTC)
Source main/PR heads: main a902564e6c3d5536437787cb512ba89debed6eac; #503 e0906f538e448c3d606a807c734f196f089e4bb7 base current 0 reviews; #484 remote bef0658a2fd223b93d1aa3c98e73472c37a299ec old review 6574610177, local c87c60978c43d933aaebb7c9d65207906dd181d9 not pushed, decision 8256757738 pending; #495 merged 02df92bc7d57aa9b7381dca0524c213ee2532986 R1-R6 open; #501 BLOCKED_ON_484; #510/#485/#493 old REQUEST_CHANGES; #511/#488/#494 locked; D-03 EXPIRED archived; no Owner/M4 written approval.
Evidence SHA-256: ROUND46_MEMORY_LIFECYCLE_CONTRACT.md 69604b8ade11967e6e4fc7a181411f4bfe16aeee72bcc3448600004e26651cc8; memory_lifecycle_contract_v1.json a2f38211037be51eca63fc8d79d8de66ebaf0e7b26b82121a61a8b523b7a7744; contract_model_selftest.py aa5b36dfc896a8e6b2904e5c0c5744a6c12b7b110ad9cee80631c8d9e44f8a64; ROUND46_R1_R6_ENTRY_REVIEW.md 7a1ce66328e208d53e5c85b7de669042fe9ba590e433a1032be48e8c77abeab0; ROUND46_CLOSEOUT.md d3255035cd53e6e50dc080779c7226af85015072dc588a69ed10b31662891a23; ROUND45_MEMORY_R1_R6_FIX_SPECS.md e719d78018ba08e31da2ab6ea8dba0242a3dac4a795bce00baab53fd7f0bae8e; main bridge 7a1ee907c2fdb282914a7b43ef445e0c88daf86fdb968273ae12c5b8209da425; main experience_memory 87627fbc69160b5376f5a088e752e08f31f797acfd3351f995791fa7453821f2.
Responsible M2: model selftest only; no repo code/tests/PR/GitHub writes; no D-03 reliance; no Owner/M4 authorization.
Status: CONTRACT MODEL SELFTEST ONLY — NOT production validation, NOT a fix, NOT M1 acceptance; contract v1.2 is PROPOSED/FROZEN-FOR-REVIEW CANDIDATE and NOT implemented.
Blocker: M1/Owner decisions on dimensions combine/Trust Root classification, R4 all 18 cells + six questions, R5 linearization mechanism/in-flight/retry, R6 EXTEND_REUSE vs REPLACE_WITH_MIGRATION and missing-context/drift rules, R1-R3 parameters, error-registry reserved codes; D-03 EXPIRED; no Owner/M4 written approval.
Next: M1 review of v1.2 and adversarial report; only after written decisions authorize implementation; this script is a model-only scored-check suite (51 model tests + 16 invariants = 67 scored checks) plus an AUXILIARY registry validation gate (NOT scored, NOT production validation).

CONTRACT MODEL SELFTEST ONLY — NOT production validation, NOT a fix, NOT M1 acceptance.
Pure stdlib; loads memory_lifecycle_contract_v1_2.json from its own directory; imports no production modules; mutates no files.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any, Callable

LABEL = "CONTRACT MODEL SELFTEST ONLY — NOT PRODUCTION VALIDATION, NOT A FIX/ACCEPTANCE"
SCORED_LABEL = "SCORED CHECKS: 51 model tests + 16 invariants = 67 (registry validation is an AUXILIARY GATE, not a scored check)"
CONTRACT_PATH = Path(__file__).with_name("memory_lifecycle_contract_v1_2.json")

NOW = "2027-01-01T00:00:00Z"
CREATED = "2026-12-31T00:00:00Z"
PAST = "2026-12-31T12:00:00Z"
EXPIRES = "2027-01-02T00:00:00Z"
LATER = "2027-01-03T00:00:00Z"
LEDGER_SHA = "9a6fa2d6a9538549002315ab829e7b2cfa3412b6afa675fcc7bbaa41d944fff3"
SNAP_SHA = "a" * 64
SRC_SHA = "b" * 64
_UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")

OBSERVED_MODEL_ERROR_CODES: set[str] = set()


class ModelError(Exception):
    """Contract model rejection; NOT a production error."""

    def __init__(self, code: str, detail: str = "") -> None:
        OBSERVED_MODEL_ERROR_CODES.add(code)
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def _expect_reject(code: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    try:
        fn(*args, **kwargs)
    except ModelError as exc:
        assert exc.code == code, f"expected {code}, got {exc.code}"
        return
    raise AssertionError(f"expected rejection {code}, call accepted")


def _expect_reject_any(codes: tuple[str, ...], fn: Callable[..., Any], *args: Any, **kwargs: Any) -> None:
    try:
        fn(*args, **kwargs)
    except ModelError as exc:
        assert exc.code in codes, f"expected one of {codes}, got {exc.code}"
        return
    raise AssertionError(f"expected rejection one of {codes}, call accepted")


def load_contract() -> dict[str, Any]:
    data = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _is_sha64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _ref(kind: str, domain: str, sha: str) -> dict[str, Any]:
    return {"kind": kind, "domain": domain, "subject_sha256": sha}


def _snapshot_ref() -> dict[str, Any]:
    return _ref("experience_snapshot", "experience_memory", SNAP_SHA)


def _library_ref() -> dict[str, Any]:
    return _ref("skill_library", "experience_memory", "c" * 64)


def _ledger_ref() -> dict[str, Any]:
    return {"kind": "gate_ledger", "domain": "gate_ledger", "subject_sha256": LEDGER_SHA, "ledger_revision": 2}


def _ledger_obj() -> dict[str, Any]:
    return {"ledger_id": "ledger-model", "ledger_sha256": LEDGER_SHA, "revision": 2}


def make_anchor(ref: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    # MODEL-ONLY anchor/trust-root parameters; no production key/trust root selected.
    anchor = {
        "anchor_id": "anchor-model-1", "anchor_type": "pinned_manifest",
        "object_kind": ref["kind"], "domain": ref["domain"], "subject_sha256": ref["subject_sha256"],
        "issuer": "m1-trusted-manifest", "trust_source_id": "pre_pinned_manifest", "key_id": "test-key-1",
        "issued_at": CREATED, "expires_at": EXPIRES, "signature": "model-sig-valid",
        "signature_algorithm": "model-signature-v1", "canonicalization": "model-canonical-json",
        "signature_valid": True,
    }
    if "ledger_revision" in ref:
        anchor["ledger_revision"] = ref["ledger_revision"]
    anchor.update(overrides)
    return anchor


def validate_trust_root(trust_root: Any) -> dict[str, Any]:
    if trust_root is None:
        raise ModelError("trust_root_required")
    if not isinstance(trust_root, dict) or trust_root.get("status") == "unavailable":
        raise ModelError("trust_root_unavailable")
    if trust_root.get("pinned") is not True or trust_root.get("trusted") is not True:
        raise ModelError("trust_root_rejected")
    if trust_root.get("signature_valid") is not True or trust_root.get("issuer_allowed") is not True or trust_root.get("key_allowed") is not True:
        raise ModelError("trust_root_rejected")
    return {"status": "VALID"}


def validate_anchor(anchor: Any, ref: dict[str, Any], *, mode: str = "PRODUCTION", now: str = NOW, trust_root: Any = "model_default") -> dict[str, Any]:
    if anchor is None:
        raise ModelError("anchor_required")
    if not isinstance(anchor, dict):
        raise ModelError("anchor_invalid")
    if mode not in ("PRODUCTION", "TEST_ONLY"):
        raise ModelError("production_authority_forbidden")
    if anchor.get("test_only"):
        if mode != "TEST_ONLY":
            raise ModelError("test_anchor_in_production")
    if mode != "PRODUCTION":
        if not anchor.get("test_only"):
            raise ModelError("production_authority_forbidden")
        if anchor.get("subject_sha256") != ref["subject_sha256"]:
            raise ModelError("anchor_subject_mismatch")
        if anchor.get("object_kind") != ref["kind"]:
            raise ModelError("anchor_kind_mismatch")
        if anchor.get("domain") != ref["domain"]:
            raise ModelError("anchor_domain_mismatch")
        return {"accepted": True, "mode": "TEST_ONLY", "test_only": True}
    if trust_root == "model_default":
        validate_trust_root({"pinned": True, "trusted": True, "signature_valid": True, "issuer_allowed": True, "key_allowed": True})
    elif trust_root is not None:
        validate_trust_root(trust_root)
    if anchor.get("object_embedded_provenance_claim"):
        raise ModelError("object_embedded_provenance_not_anchor")
    if anchor.get("self_anchor") or anchor.get("issuer") == "self" or anchor.get("trust_source_id") == "object_embedded":
        raise ModelError("self_anchor_forbidden")
    required = ["anchor_id","anchor_type","object_kind","domain","subject_sha256","issuer","trust_source_id","key_id","issued_at","expires_at","signature","signature_algorithm","canonicalization"]
    if any(k not in anchor for k in required):
        raise ModelError("anchor_invalid")
    if anchor["trust_source_id"] not in ("pre_pinned_manifest","pre_pinned_trust_root","signed_manifest"):
        raise ModelError("anchor_untrusted")
    if anchor["issuer"] != "m1-trusted-manifest":
        raise ModelError("anchor_issuer_not_allowed")
    if anchor["key_id"] != "test-key-1":
        raise ModelError("anchor_unknown_key")
    if anchor["signature_algorithm"] != "model-signature-v1" or anchor.get("signature_valid") is not True:
        raise ModelError("anchor_signature_invalid")
    for vf in ("anchor_id","anchor_type","signature","canonicalization"):
        if not isinstance(anchor.get(vf), str) or not anchor.get(vf):
            raise ModelError("anchor_invalid")
    if anchor["object_kind"] != ref["kind"]:
        raise ModelError("anchor_kind_mismatch")
    if anchor["domain"] != ref["domain"]:
        raise ModelError("anchor_domain_mismatch")
    if anchor["subject_sha256"] != ref["subject_sha256"]:
        raise ModelError("anchor_subject_mismatch")
    if "ledger_revision" in anchor and ref.get("ledger_revision") is not None and anchor["ledger_revision"] != ref["ledger_revision"]:
        raise ModelError("anchor_revision_mismatch")
    if anchor.get("replayed"):
        raise ModelError("anchor_replayed")
    if now < anchor["issued_at"] or now >= anchor["expires_at"]:
        raise ModelError("anchor_expired")
    return {"accepted": True, "mode": "PRODUCTION", "anchor_id": anchor["anchor_id"]}


def bind_ledger(anchor: Any, ledger: dict[str, Any], *, expected_revision: int | None = None, mode: str = "PRODUCTION", now: str = NOW) -> dict[str, Any]:
    if mode == "TEST_ONLY":
        if anchor is None or not isinstance(anchor, dict) or not anchor.get("test_only"):
            raise ModelError("test_anchor_in_production")
        return {"accepted": True, "mode": "TEST_ONLY"}
    if mode != "PRODUCTION":
        raise ModelError("production_authority_forbidden")
    if anchor is None or (isinstance(anchor, dict) and not anchor):
        raise ModelError("ledger_anchor_required")
    if not isinstance(anchor, dict):
        raise ModelError("ledger_hash_mismatch")
    subject = anchor.get("subject_sha256")
    if subject in (None, ""):
        raise ModelError("ledger_hash_mismatch")
    if not _is_sha64(subject):
        raise ModelError("invalid_field")
    if subject != ledger["ledger_sha256"]:
        raise ModelError("ledger_hash_mismatch")
    ref = {"kind": "gate_ledger", "domain": "gate_ledger", "subject_sha256": ledger["ledger_sha256"], "ledger_revision": ledger["revision"]}
    try:
        validate_anchor(anchor, ref, mode="PRODUCTION", now=now)
    except ModelError as exc:
        if exc.code in ("anchor_subject_mismatch", "anchor_kind_mismatch", "anchor_domain_mismatch"):
            raise ModelError("ledger_hash_mismatch") from exc
        if exc.code == "anchor_invalid":
            raise ModelError("invalid_field") from exc
        if exc.code == "anchor_revision_mismatch":
            raise ModelError("ledger_revision_mismatch") from exc
        if exc.code == "anchor_untrusted":
            raise ModelError("ledger_anchor_untrusted") from exc
        if exc.code == "anchor_replayed":
            raise ModelError("ledger_anchor_replayed") from exc
        raise
    if expected_revision is not None and ledger["revision"] != expected_revision:
        raise ModelError("ledger_revision_mismatch")
    if "ledger_revision" in anchor and anchor["ledger_revision"] != ledger["revision"]:
        raise ModelError("ledger_revision_mismatch")
    return {"accepted": True, "ledger_sha256": subject, "revision": ledger["revision"]}


def evaluate_validity(*, created_at: str, expires_at: str | None, trusted_now: str, created_at_trusted: bool = True, caller_now: str | None = None, historical_timestamp: str | None = None, source_expires_at: str | None = None, clock_status: str = "ok", mode: str = "PRODUCTION") -> str:
    if mode not in ("PRODUCTION", "TEST_ONLY"):
        raise ModelError("production_authority_forbidden")
    if not _UTC_RE.fullmatch(created_at) or not _UTC_RE.fullmatch(trusted_now) or (expires_at is not None and not _UTC_RE.fullmatch(expires_at)):
        raise ModelError("invalid_timestamp")
    if mode == "PRODUCTION":
        if caller_now is not None or not created_at_trusted:
            raise ModelError("caller_time_override_forbidden")
        if clock_status != "ok":
            raise ModelError({"rollback":"trusted_clock_rollback","anomaly":"trusted_clock_anomaly","unavailable":"trusted_clock_unavailable","missing":"trusted_clock_required"}.get(clock_status,"trusted_clock_required"))
    if expires_at is not None and expires_at <= created_at:
        raise ModelError("child_expiry_invalid")
    if source_expires_at is not None and (expires_at is None or expires_at > source_expires_at):
        raise ModelError("child_expiry_exceeds_source")
    if trusted_now < created_at:
        raise ModelError("time_skew_exceeded")
    if expires_at is not None and trusted_now >= expires_at:
        if historical_timestamp is not None:
            raise ModelError("historical_time_cannot_restore_expired")
        raise ModelError("memory_expired")
    if historical_timestamp is not None:
        raise ModelError("historical_time_cannot_restore_expired")
    return "ACTIVE"


# ---- Lifecycle state machine (lifecycle only; no UNKNOWN/INVALID/QUARANTINED) ----

def resolve_lifecycle_state(contract: dict[str, Any], states: list[str]) -> str:
    allowed = set(contract["dimensions"]["lifecycle_state"]["values"])
    if not states or any(s not in allowed for s in states):
        raise ModelError("invalid_contract_state")
    precedence = contract["dimensions"]["lifecycle_state"]["precedence_desc"]
    return min(states, key=lambda s: precedence.index(s))


def transition(contract: dict[str, Any], state: str, event: str) -> str:
    allowed_states = set(contract["dimensions"]["lifecycle_state"]["values"])
    if state not in allowed_states:
        raise ModelError("invalid_contract_state")
    if event not in contract["transitions"]["events"]:
        raise ModelError("lifecycle_event_invalid")
    allowed = contract["transitions"]["allowed"].get(state, {})
    if event not in allowed:
        if state == "REVOKED":
            raise ModelError("state_transition_terminal")
        raise ModelError("state_transition_forbidden")
    target = allowed[event]
    if target in contract["transitions"]["forbidden_targets_as_lifecycle"] or target == "DRAFT":
        raise ModelError("state_transition_forbidden")
    return target


def next_head(last_head: str, event_id: str) -> str:
    return f"head:{event_id}:after:{last_head}"


def apply_event(state: str, event: str, *, sequence: int, revision: int, last_sequence: int = 0, last_revision: int = 0, last_head: str = "genesis", event_head: str, event_id: str, payload: str = "payload", seen: dict[str, tuple[int, int, str, str]] | None = None, proof_valid: bool = True, authorized: bool = True, anchor_valid: bool = True, mode: str = "PRODUCTION") -> tuple[str, str]:
    contract = CONTRACT_CACHE[0]
    seen = {} if seen is None else seen
    if event in ("propagate", "cascade") or event not in contract["transitions"]["events"]:
        if event in ("propagate", "cascade"):
            raise ModelError("lifecycle_event_propagation_forbidden")
        raise ModelError("lifecycle_event_invalid")
    if mode == "PRODUCTION":
        if not proof_valid:
            raise ModelError("lifecycle_event_proof_invalid")
        if not authorized or not anchor_valid:
            raise ModelError("lifecycle_event_unauthorized")
    if event_id in seen:
        old_seq, old_rev, old_payload, old_head = seen[event_id]
        if old_payload == payload and old_head == event_head:
            return state, "idempotent_replay"
        raise ModelError("lifecycle_event_conflict")
    if type(sequence) is not int or type(revision) is not int or sequence < 1 or revision < 1:
        raise ModelError("lifecycle_event_invalid")
    if sequence <= last_sequence:
        raise ModelError("lifecycle_event_stale" if sequence < last_sequence else "lifecycle_event_out_of_order")
    if revision <= last_revision:
        raise ModelError("lifecycle_event_revision_mismatch")
    if not isinstance(event_head, str) or not event_head or event_head != next_head(last_head, event_id):
        raise ModelError("lifecycle_event_head_mismatch")
    target = transition(contract, state, event)
    seen[event_id] = (sequence, revision, payload, event_head)
    return target, "applied"


def make_valid_event(state: str, event: str, **overrides: Any) -> tuple[str, dict[str, Any]]:
    event_id = overrides.pop("event_id", "evt-1")
    last_head = overrides.pop("last_head", "genesis")
    base = {"sequence": 1, "revision": 1, "last_sequence": 0, "last_revision": 0, "last_head": last_head, "event_head": next_head(last_head, event_id), "event_id": event_id, "payload": "payload"}
    base.update(overrides)
    return event, base


# ---- Dimensions: validation status, retrieval decision, linearization ----

def all_valid_results(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c: {"status": "VALID", "reasons": []} for c in contract["dimensions"]["validation_status"]["required_components_production"]}


def combine_validation(contract: dict[str, Any], results: dict[str, dict[str, Any]], required: list[str] | None = None) -> str:
    vals = contract["dimensions"]["validation_status"]["values"]
    req = required or contract["dimensions"]["validation_status"]["required_components_production"]
    statuses: list[str] = []
    for comp in req:
        entry = results.get(comp)
        if entry is None:
            statuses.append("NOT_CHECKED")
        else:
            st = entry.get("status")
            if st not in vals:
                raise ModelError("invalid_contract_state")
            statuses.append(st)
    if "INVALID" in statuses:
        return "INVALID"
    if "UNKNOWN" in statuses:
        return "UNKNOWN"
    if "NOT_CHECKED" in statuses:
        return "NOT_CHECKED"
    return "VALID"


def validate_linearization(*, read_point: int | None, revoke_commit_point: int | None, lifecycle_version: int | None, revocation_epoch: int | None, snapshot_version: int | None, snapshot_epoch: int | None, snapshot_sha256: str | None, snapshot_id: str | None, auth_snapshot_version: int | None = None, content_snapshot_version: int | None = None, metadata_snapshot_version: int | None = None, metadata_revocation_epoch: int | None = None, check_then_use: bool = False, in_flight: bool = False) -> dict[str, Any]:
    required = [read_point, revoke_commit_point, lifecycle_version, revocation_epoch, snapshot_version, snapshot_epoch, snapshot_sha256, snapshot_id]
    if any(v is None for v in required) or not _is_sha64(snapshot_sha256):
        raise ModelError("linearization_metadata_required")
    if check_then_use:
        raise ModelError("check_then_use_forbidden")
    binding = [auth_snapshot_version if auth_snapshot_version is not None else snapshot_version,
               content_snapshot_version if content_snapshot_version is not None else snapshot_version,
               metadata_snapshot_version if metadata_snapshot_version is not None else snapshot_version]
    if any(v != snapshot_version for v in binding):
        raise ModelError("snapshot_binding_mismatch")
    if metadata_revocation_epoch is not None and metadata_revocation_epoch != revocation_epoch:
        raise ModelError("revocation_epoch_mismatch")
    if revoke_commit_point <= read_point:
        raise ModelError("retrieval_revoked_state")
    return {
        "linearization_point": read_point, "linearization_kind": "commit_index",
        "lifecycle_version": lifecycle_version, "revocation_epoch": revocation_epoch,
        "snapshot_version": snapshot_version, "snapshot_epoch": snapshot_epoch,
        "snapshot_sha256": snapshot_sha256, "snapshot_id": snapshot_id,
        "pre_revocation": read_point < revoke_commit_point, "in_flight": bool(in_flight),
        "auth_snapshot_version": auth_snapshot_version, "content_snapshot_version": content_snapshot_version,
        "metadata_snapshot_version": metadata_snapshot_version,
    }


def conflict_outcome(*, version_changed: bool, retries_left: int, stale_fallback: bool = False) -> str:
    if stale_fallback:
        raise ModelError("stale_read_forbidden")
    if not version_changed:
        return "no_conflict"
    if retries_left > 0:
        raise ModelError("linearization_conflict_fail_closed")
    raise ModelError("linearization_retry_exhausted")


def lock_failure(kind: str) -> None:
    if kind == "timeout":
        raise ModelError("lock_timeout")
    if kind == "deadlock":
        raise ModelError("deadlock_detected")
    raise ModelError("contract_violation")


def compute_decision(
    contract: dict[str, Any],
    *,
    authority_mode: str = "PRODUCTION",
    compatibility_state: str = "CONTRACT_V1_COMPLETE",
    lifecycle_state: str = "ACTIVE",
    validation_results: dict[str, dict[str, Any]] | None = None,
    drift_checked: bool = True,
    security_hold: bool = False,
    linearization: dict[str, Any] | None = None,
    historical_read: bool = False,
    context_present: bool = True,
    caller_drift_claim: bool = False,
    extra_reasons: list[str] | None = None,
    hints: list[str] | None = None,
) -> dict[str, Any]:
    results = copy.deepcopy(validation_results) if validation_results is not None else all_valid_results(contract)
    validation_status = combine_validation(contract, results)
    reasons: list[str] = list(extra_reasons or [])
    if not context_present:
        reasons.append("lifecycle_context_missing")
    if caller_drift_claim and not drift_checked:
        reasons.append("caller_drift_claim_forbidden")
    if not drift_checked:
        reasons.append("lifecycle_drift_not_checked")
    if authority_mode != "PRODUCTION":
        reasons.append("production_authority_forbidden")
    if compatibility_state == "LEGACY_READ_ONLY":
        reasons.append("legacy_read_only_no_production_authority")
    elif compatibility_state == "UNKNOWN":
        reasons.append("legacy_compatibility_unknown")
    elif compatibility_state != "CONTRACT_V1_COMPLETE":
        raise ModelError("invalid_contract_state")
    allowed_states = set(contract["dimensions"]["lifecycle_state"]["values"])
    if lifecycle_state not in allowed_states:
        raise ModelError("invalid_contract_state")
    if lifecycle_state != "ACTIVE":
        reasons.append({"STALE":"memory_stale","EXPIRED":"memory_expired","REVOKED":"memory_revoked","DRAFT":"retrieval_not_authorized","SUPERSEDED":"retrieval_not_authorized"}[lifecycle_state])
    for comp, entry in results.items():
        for r in entry.get("reasons", []):
            reasons.append(r)
    if validation_status == "NOT_CHECKED":
        reasons.append("validation_not_completed")
    if security_hold:
        reasons.append("security_isolation_hold")
    if linearization is None:
        reasons.append("linearization_metadata_required")
        lin_ok = False
    else:
        if "failure" in linearization:
            reasons.append(linearization["failure"])
            lin_ok = False
        else:
            required_lin = ["linearization_point","lifecycle_version","revocation_epoch","snapshot_version","snapshot_epoch","snapshot_sha256","snapshot_version"]
            if any(k not in linearization for k in required_lin) or not _is_sha64(linearization.get("snapshot_sha256")):
                reasons.append("linearization_metadata_required")
                lin_ok = False
            elif not linearization.get("pre_revocation", False):
                reasons.append("retrieval_revoked_state")
                lin_ok = False
            else:
                lin_ok = True
    if historical_read:
        reasons.append("legacy_read_only_no_production_authority")
    dedup: list[str] = []
    for r in reasons:
        if r not in dedup:
            dedup.append(r)
    hard_deny = bool(
        authority_mode != "PRODUCTION" or compatibility_state != "CONTRACT_V1_COMPLETE" or lifecycle_state != "ACTIVE"
        or validation_status != "VALID" or not drift_checked or not context_present or caller_drift_claim
        or historical_read or not lin_ok or any(r != "security_isolation_hold" for r in dedup)
    )
    if hard_deny:
        decision = "DENY"
    elif security_hold:
        decision = "QUARANTINE"
    else:
        decision = "ALLOW"
    allow_hints = ["hint-model-1"] if hints is None else list(hints)
    return {
        "retrieval_decision": decision, "lifecycle_state": lifecycle_state,
        "validation_status": validation_status, "validation_results": results,
        "compatibility_state": compatibility_state, "security_hold": bool(security_hold),
        "reason_codes": dedup, "authority_mode": authority_mode,
        "linearization_metadata": linearization,
        "hints": allow_hints if decision == "ALLOW" else [],
    }


# ---- Lifecycle context / R6 ----

def make_context() -> dict[str, Any]:
    return {
        "snapshot_sha256": SNAP_SHA, "source_snapshot_sha256": SRC_SHA,
        "ledger_id": "ledger-model", "ledger_sha256": LEDGER_SHA, "ledger_revision": 2,
        "engine_version": "evolve-engine-1", "schema_version": 1,
        "contract_sha256s": {"case-1": "c" * 64}, "binary_sha256s": {"case-1": "d" * 64}, "oracle_sha256s": {"case-1": "e" * 64},
        "gate_rejections": [], "security_advisories": [],
        "policy_sha256": "f" * 64, "event_head": "head-event-2", "event_revision": 2, "event_sequence": 2,
        "evaluated_at": NOW, "trusted_clock_source": "model-trusted-clock",
    }


def evaluate_drift(contract: dict[str, Any], context: Any, observed: dict[str, Any] | None) -> dict[str, Any]:
    lc = contract["lifecycle_context"]
    if context is None:
        raise ModelError("lifecycle_context_missing")
    if not isinstance(context, dict):
        raise ModelError("lifecycle_context_invalid")
    required = set(lc["required_fields"])
    optional = set(lc.get("optional_fields", []))
    if set(context) - (required | optional):
        raise ModelError("lifecycle_context_invalid")
    if required - set(context):
        raise ModelError("lifecycle_context_missing")
    if observed is None:
        return {"drift_checked": False, "status": "NOT_CHECKED", "missing": sorted(lc["required_drift_fields"])}
    for field in lc["drift_fields"]:
        if field in observed and observed[field] != context.get(field):
            if field == "ledger_id":
                raise ModelError("lifecycle_ledger_id_mismatch")
            if field == "ledger_revision":
                raise ModelError("lifecycle_ledger_revision_mismatch")
            if field in ("event_revision", "event_sequence"):
                raise ModelError("lifecycle_event_revision_mismatch")
            if field == "event_head":
                raise ModelError("lifecycle_event_head_mismatch")
            raise ModelError("lifecycle_drift_detected")
    return {"drift_checked": True, "status": "matching", "checked_fields": list(lc["required_drift_fields"])}


def validate_drift_checked(contract: dict[str, Any], context: Any, observed: dict[str, Any] | None, *, declared_drift_checked: bool | None = None) -> dict[str, Any]:
    lc = contract["lifecycle_context"]
    missing = [f for f in lc["required_drift_fields"] if observed is None or f not in observed]
    if declared_drift_checked and (context is None or missing):
        raise ModelError("caller_drift_claim_forbidden")
    if context is None:
        raise ModelError("lifecycle_context_missing")
    if observed is None or missing:
        return {"drift_checked": False, "validation_status": "NOT_CHECKED", "missing": missing}
    return evaluate_drift(contract, context, observed)


def validate_bridge_forwarding(contract: dict[str, Any], supported_entrypoints: list[str]) -> dict[str, Any]:
    required = contract["r6_exact_rules"]["bridge_forwarding_requirement"]["required_entrypoints"]
    missing = set(required) - set(supported_entrypoints)
    if missing:
        raise ModelError("lifecycle_context_bridge_not_forwarded", f"missing={sorted(missing)}")
    return {"forwarded": list(required), "all_required": True}


def map_existing_context(contract: dict[str, Any], legacy_context: Any, *, bridge_fields: Any = None, strategy: str = "EXTEND_REUSE_EXISTING_7KEY", mode: str = "production_complete", bridge_forwarding: bool = True) -> dict[str, Any]:
    recon = contract["r6_exact_rules"]
    existing_keys = recon["existing_experience_memory_api"]["context_keys"]
    existing_set = set(existing_keys)
    strategy_ids = [opt["id"] for opt in recon["reconciliation_strategy"]["options"]]
    if strategy not in strategy_ids:
        raise ModelError("lifecycle_context_mapping_conflict", f"unknown strategy {strategy}")
    if mode not in ("production_complete", "legacy_compat"):
        raise ModelError("lifecycle_context_invalid", f"unknown mapping mode {mode}")
    if legacy_context is None:
        raise ModelError("lifecycle_context_incomplete", "lifecycle_context missing")
    if not isinstance(legacy_context, dict):
        raise ModelError("lifecycle_context_invalid", "legacy_context must be a mapping")
    singular_for = {"contract_sha256s":"contract_sha256","binary_sha256s":"binary_sha256","oracle_sha256s":"oracle_256"}
    singular_for = {"contract_sha256s":"contract_sha256","binary_sha256s":"binary_sha256","oracle_sha256s":"oracle_sha256"}
    allowed_inputs = existing_set | (set(singular_for.values()) if mode == "production_complete" else set())
    unknown = set(legacy_context) - allowed_inputs
    if unknown:
        raise ModelError("lifecycle_context_invalid", f"unknown keys={sorted(unknown)}")
    if mode == "production_complete":
        if not bridge_forwarding:
            raise ModelError("lifecycle_context_bridge_not_forwarded")
        if not isinstance(bridge_fields, dict):
            raise ModelError("lifecycle_context_incomplete", "bridge_fields must be a mapping")
        missing_7 = existing_set - set(legacy_context)
        if missing_7:
            raise ModelError("lifecycle_context_incomplete", f"missing existing 7-key fields={sorted(missing_7)}")
        v1_only = set(contract["lifecycle_context"]["v1_only_fields"])
        overlap = set(bridge_fields) & existing_set
        if overlap:
            raise ModelError("lifecycle_context_mapping_conflict", f"bridge fields overlap 7-key fields={sorted(overlap)}")
        unknown_bridge = set(bridge_fields) - v1_only
        if unknown_bridge:
            raise ModelError("lifecycle_context_invalid", f"unknown bridge fields={sorted(unknown_bridge)}")
        missing_v1 = v1_only - set(bridge_fields)
        if missing_v1:
            raise ModelError("lifecycle_context_incomplete", f"missing bridge v1 fields={sorted(missing_v1)}")
        if "engine_version" in legacy_context and (not isinstance(legacy_context["engine_version"], str) or not legacy_context["engine_version"]):
            raise ModelError("lifecycle_context_invalid", "engine_version invalid")
        if "schema_version" in legacy_context:
            sv = legacy_context["schema_version"]
            if isinstance(sv, bool) or not isinstance(sv, (int, str)):
                raise ModelError("lifecycle_context_invalid", "schema_version invalid")
        for plural_key in singular_for:
            if plural_key in legacy_context:
                mapping = legacy_context[plural_key]
                if not isinstance(mapping, dict):
                    raise ModelError("lifecycle_context_invalid", f"{plural_key} must be a mapping")
                for key, value in mapping.items():
                    if not isinstance(key, str) or not key or not _is_sha64(value):
                        raise ModelError("lifecycle_context_invalid", f"{plural_key}[{key!r}] invalid")
        for gate_field in ("gate_rejections", "security_advisories"):
            if gate_field in legacy_context:
                items = legacy_context[gate_field]
                if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
                    raise ModelError("lifecycle_context_invalid", f"{gate_field} invalid")
        for singular_key in singular_for.values():
            if singular_key in legacy_context and not _is_sha64(legacy_context[singular_key]):
                raise ModelError("lifecycle_context_invalid", f"{singular_key} invalid")
    mapped: dict[str, Any] = {k: copy.deepcopy(legacy_context[k]) for k in existing_keys if k in legacy_context}
    for plural_key, singular_key in singular_for.items():
        plural = mapped.get(plural_key)
        explicit = legacy_context.get(singular_key) if mode == "production_complete" else None
        if explicit is not None and plural:
            if explicit not in plural.values():
                raise ModelError("lifecycle_context_mapping_conflict", f"{singular_key} not in {plural_key} values")
        if explicit is not None:
            mapped[singular_key] = explicit
        if isinstance(plural, dict):
            distinct = set(plural.values())
            if len(distinct) == 1 and explicit is None:
                mapped[singular_key] = next(iter(distinct))
    if mode == "production_complete":
        for key, value in bridge_fields.items():
            mapped[key] = copy.deepcopy(value)
        missing_required = set(contract["lifecycle_context"]["required_fields"]) - set(mapped)
        if missing_required:
            raise ModelError("lifecycle_context_incomplete", f"missing required fields={sorted(missing_required)}")
    checks = {
        "schema_checked": mapped.get("schema_version") is not None,
        "engine_checked": mapped.get("engine_version") is not None,
        "contracts_checked": mapped.get("contract_sha256s") is not None,
        "binaries_checked": mapped.get("binary_sha256s") is not None,
        "oracles_checked": mapped.get("oracle_sha256s") is not None,
        "gate_rejections_checked": bool(mapped.get("gate_rejections")),
        "security_advisories_checked": bool(mapped.get("security_advisories")),
        "drift_checked": mode == "production_complete" or bool(legacy_context),
    }
    return {
        "context": mapped, "checks": checks,
        "compatibility_state": "CONTRACT_V1_COMPLETE" if mode == "production_complete" else "LEGACY_READ_ONLY",
        "v1_complete": mode == "production_complete",
        "production_authority": bool(mode == "production_complete" and bridge_forwarding),
        "strategy": strategy, "mode": mode,
        "preserved_existing_7key": sorted(k for k in existing_keys if k in mapped),
    }


def missing_context_state(contract: dict[str, Any], *, historical_identifiable: bool) -> dict[str, Any]:
    compatibility = "LEGACY_READ_ONLY" if historical_identifiable else "UNKNOWN"
    return {
        "compatibility_state": compatibility, "validation_status": "NOT_CHECKED",
        "drift_checked": False, "fabricated_provenance": False,
        "historical_audit_allowed": compatibility == "LEGACY_READ_ONLY",
        "production_allowed": False,
        "reason_codes": ["lifecycle_context_missing"] + (["legacy_read_only_no_production_authority"] if compatibility == "LEGACY_READ_ONLY" else ["legacy_compatibility_unknown"]),
    }


def require_production_active(compatibility_state: str) -> None:
    if compatibility_state == "LEGACY_READ_ONLY":
        raise ModelError("legacy_read_only_no_production_authority")
    if compatibility_state == "UNKNOWN":
        raise ModelError("legacy_compatibility_unknown")
    if compatibility_state != "CONTRACT_V1_COMPLETE":
        raise ModelError("invalid_contract_state")


# ---- R4 ----

def validate_r4_matrix(contract: dict[str, Any]) -> dict[str, Any]:
    matrix = contract["parent_child_policy"]["cause_matrix"]
    assert len(matrix["rows"]) == 6 and len(matrix["columns"]) == 3
    assert len(matrix["cells"]) == 18
    assert matrix["all_cells_pending"] is True and matrix["m2_defaults_set"] is False
    assert all(c["status"] == "PENDING_M1_OWNER" and c["decision"] == "PENDING_M1_OWNER" and c["m2_default"] is None for c in matrix["cells"])
    assert len(contract["parent_child_policy"]["six_policy_questions"]) == 6
    assert contract["parent_child_policy"]["auto_cascade"] is False
    assert contract["parent_child_policy"]["auto_cascade_is_not_blanket_allow"] is True
    assert contract["parent_child_policy"]["observed_current_behavior"]["label"] == "OBSERVED_ONLY_NOT_POLICY"
    for hook in contract["parent_child_policy"]["hooks"].values():
        assert hook["status"] == "PENDING_M1_OWNER" and hook["selected"] is None and hook["m2_default"] is None
    return matrix


def r4_cell_decision(contract: dict[str, Any], row: str, col: str) -> str:
    cells = {(c["row"], c["column"]): c for c in validate_r4_matrix(contract)["cells"]}
    if (row, col) not in cells:
        raise ModelError("invalid_contract_state")
    return cells[(row, col)]["decision"]


def r4_behavior(contract: dict[str, Any], row: str, col: str, *, auto_cascade_flag: bool = False, propagation: bool = False) -> None:
    validate_r4_matrix(contract)
    if auto_cascade_flag:
        raise ModelError("auto_cascade_forbidden")
    if propagation:
        raise ModelError("propagation_without_policy_forbidden")
    raise ModelError("parent_child_policy_undecided")


# ---- Authority / historical / identity ----

def validate_mode(contract: dict[str, Any], *, mode: str, operation: str, production_claim: bool = False) -> dict[str, Any]:
    modes = contract["authority_modes"]
    if mode not in modes:
        raise ModelError("mixed_authority_modes_forbidden")
    entry = modes[mode]
    if operation not in entry["allowed_operations"]:
        if mode == "LEGACY_READ_ONLY":
            raise ModelError("legacy_read_only_no_production_authority")
        raise ModelError("production_authority_forbidden")
    if mode == "PRODUCTION" and production_claim is not True:
        raise ModelError("production_authority_forbidden")
    if mode != "PRODUCTION" and production_claim:
        raise ModelError("production_authority_forbidden")
    return {"mode": mode, "operation": operation, "production_claim": entry["production_claim"]}


def validate_mode_set(contract: dict[str, Any], modes: set[str]) -> None:
    if "PRODUCTION" in modes and len(modes) > 1:
        raise ModelError("mixed_authority_modes_forbidden")
    if modes - set(contract["authority_modes"]):
        raise ModelError("mixed_authority_modes_forbidden")


def validate_historical_operation(operation: str, *, mode: str = "PRODUCTION") -> dict[str, Any]:
    if operation in ("rewrite", "delete", "rewrite_fixture"):
        raise ModelError("historical_evidence_rewrite_forbidden")
    if operation == "backfill":
        raise ModelError("backfill_forbidden")
    if operation == "promote_without_envelope":
        raise ModelError("legacy_upgrade_requires_new_envelope")
    if operation == "legacy_event_production":
        raise ModelError("legacy_event_requires_context")
    if operation == "audit_read":
        return {"allowed": True, "mode": "LEGACY_READ_ONLY", "production_claim": False, "audit_only": True}
    if operation == "new_production_active":
        raise ModelError("legacy_read_only_no_production_authority")
    if operation == "new_write":
        return {"allowed": True, "contract_version": "v1.2", "production_claim": mode == "PRODUCTION"}
    raise ModelError("production_authority_forbidden")


def require_external_anchor(anchor: Any, kind: str) -> None:
    if not anchor:
        raise ModelError({"snapshot":"snapshot_anchor_required","library":"library_anchor_required","source":"source_anchor_required"}[kind])


def check_object_identity(obj: dict[str, Any], anchor: Any = None, expected_sha: str | None = None) -> dict[str, Any]:
    if obj.get("kind") not in ("experience_snapshot", "skill_library", "gate_ledger"):
        raise ModelError("object_kind_mismatch")
    if not isinstance(obj.get("domain"), str) or not obj["domain"]:
        raise ModelError("object_domain_mismatch")
    sha = obj.get("subject_sha256")
    if not _is_sha64(sha):
        raise ModelError("object_identity_invalid")
    if expected_sha is not None and expected_sha != sha:
        raise ModelError("object_digest_mismatch")
    result = {"structural": True, "identity": f"{obj['kind']}:{sha}", "label_not_authority": True, "production_authority": False}
    if anchor == "object_embedded":
        raise ModelError("object_embedded_provenance_not_anchor")
    return result


CONTRACT_CACHE: list[dict[str, Any]] = []
# ---- Test helpers ----

def require_allow(decision: dict[str, Any]) -> None:
    if decision["retrieval_decision"] != "ALLOW":
        code = decision["reason_codes"][0] if decision["reason_codes"] else "retrieval_not_authorized"
        raise ModelError(code, "retrieval_decision is not ALLOW")


def decode_legacy_status(raw: Any) -> str:
    if raw is None:
        raise ModelError("lifecycle_status_unknown")
    if raw in ("active", "stale", "expired", "revoked", "superseded", "draft"):
        return raw.upper()
    if raw in ("UNKNOWN", "unknown", "not-a-status", None):
        raise ModelError("lifecycle_status_unknown")
    if raw in ("INVALID", "invalid", "QUARANTINED", "quarantined"):
        raise ModelError("invalid_lifecycle")
    raise ModelError("invalid_contract_state")


def lock_serialization(*, exclusive_lock: bool, held_through_return: bool, overlapping_mutation: bool) -> dict[str, Any]:
    if not exclusive_lock or not held_through_return:
        raise ModelError("check_then_use_forbidden")
    if overlapping_mutation:
        raise ModelError("linearization_conflict_fail_closed")
    return {"serialized": True, "overlap": False}


def linear_ok(**overrides: Any) -> dict[str, Any]:
    base = dict(read_point=4, revoke_commit_point=5, lifecycle_version=3, revocation_epoch=7,
                snapshot_version=2, snapshot_epoch=2, snapshot_sha256=SNAP_SHA, snapshot_id="snap-1",
                auth_snapshot_version=2, content_snapshot_version=2, metadata_snapshot_version=2,
                metadata_revocation_epoch=7, check_then_use=False, in_flight=False)
    base.update(overrides)
    return validate_linearization(**base)


def bridge_fields() -> dict[str, Any]:
    return {"snapshot_sha256": SNAP_SHA, "source_snapshot_sha256": SRC_SHA, "ledger_id": "ledger-model",
            "ledger_sha256": LEDGER_SHA, "ledger_revision": 2, "policy_sha256": "9" * 64,
            "event_head": "head-event-2", "event_revision": 2, "event_sequence": 2,
            "evaluated_at": NOW, "trusted_clock_source": "model-trusted-clock"}


def full_legacy_context() -> dict[str, Any]:
    return {"engine_version": "evolve-engine-1", "schema_version": 1,
            "contract_sha256s": {"case-1": "c" * 64, "case-2": "c" * 64},
            "binary_sha256s": {"case-1": "d" * 64, "case-2": "e" * 64},
            "oracle_sha256s": {"case-1": "f" * 64},
            "gate_rejections": [{"gate_sha256": "1" * 64, "snapshot_sha256": SNAP_SHA}],
            "security_advisories": [{"advisory_id": "adv-1", "binary_sha256s": ["d" * 64]}]}


# ---- Positive tests (POS-01..POS-17) ----

def pos_01(contract: dict[str, Any]) -> None:
    for ref in (_snapshot_ref(), _library_ref(), _ledger_ref()):
        validate_anchor(make_anchor(ref), ref, mode="PRODUCTION", now=NOW)
    validate_trust_root({"pinned": True, "trusted": True, "signature_valid": True, "issuer_allowed": True, "key_allowed": True})
    bind_ledger(make_anchor(_ledger_ref(), ledger_revision=2), _ledger_obj(), expected_revision=2)
    assert evaluate_validity(created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW) == "ACTIVE"
    decision = compute_decision(contract, linearization=linear_ok())
    assert decision["retrieval_decision"] == "ALLOW"
    assert decision["lifecycle_state"] == "ACTIVE" and decision["validation_status"] == "VALID"
    assert decision["reason_codes"] == [] and decision["hints"] == ["hint-model-1"]
    assert decision["linearization_metadata"]["pre_revocation"] is True


def pos_02(contract: dict[str, Any]) -> None:
    allow = compute_decision(contract, linearization=linear_ok())
    assert allow["retrieval_decision"] == "ALLOW"
    quarantine = compute_decision(contract, security_hold=True, linearization=linear_ok())
    assert quarantine["retrieval_decision"] == "QUARANTINE"
    assert quarantine["lifecycle_state"] == "ACTIVE" and quarantine["validation_status"] == "VALID"
    assert "security_isolation_hold" in quarantine["reason_codes"] and quarantine["hints"] == []
    invalid_results = all_valid_results(contract)
    invalid_results["authenticity"] = {"status": "INVALID", "reasons": ["anchor_signature_invalid"]}
    invalid = compute_decision(contract, validation_results=invalid_results, linearization=linear_ok())
    assert invalid["retrieval_decision"] == "DENY" and invalid["lifecycle_state"] == "ACTIVE"
    assert invalid["validation_status"] == "INVALID"
    assert "anchor_signature_invalid" in invalid["reason_codes"] and invalid["hints"] == []
    unknown_results = all_valid_results(contract)
    unknown_results["trust_root"] = {"status": "UNKNOWN", "reasons": ["trust_root_unavailable"]}
    unknown = compute_decision(contract, validation_results=unknown_results, linearization=linear_ok())
    assert unknown["retrieval_decision"] == "DENY" and unknown["validation_status"] == "UNKNOWN"
    assert unknown["reason_codes"] == ["trust_root_unavailable"] and unknown["hints"] == []
    not_checked = compute_decision(contract, validation_results=all_valid_results(contract), drift_checked=False, linearization=linear_ok())
    assert not_checked["retrieval_decision"] == "DENY" and "lifecycle_drift_not_checked" in not_checked["reason_codes"] and not_checked["hints"] == []
    both = compute_decision(contract, validation_results=invalid_results, security_hold=True, linearization=linear_ok())
    assert both["retrieval_decision"] == "DENY"
    assert {"anchor_signature_invalid", "security_isolation_hold"} <= set(both["reason_codes"])


def pos_03(contract: dict[str, Any]) -> None:
    assert evaluate_validity(created_at=CREATED, expires_at=EXPIRES, trusted_now=CREATED) == "ACTIVE"
    assert evaluate_validity(created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW) == "ACTIVE"
    assert compute_decision(contract, linearization=linear_ok())["retrieval_decision"] == "ALLOW"


def pos_04(contract: dict[str, Any]) -> None:
    assert evaluate_validity(created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, source_expires_at=EXPIRES) == "ACTIVE"
    earlier = "2026-12-31T06:00:00Z"
    assert evaluate_validity(created_at=CREATED, expires_at=PAST, trusted_now=earlier, source_expires_at=EXPIRES) == "ACTIVE"


def pos_05(contract: dict[str, Any]) -> None:
    transitions = contract["transitions"]["allowed"]
    assert transition(contract, "DRAFT", "activate") == "ACTIVE"
    event, kwargs = make_valid_event("DRAFT", "activate")
    state, outcome = apply_event("DRAFT", event, **kwargs)
    assert state == "ACTIVE" and outcome == "applied"
    for s in ("ACTIVE", "STALE", "EXPIRED", "SUPERSEDED"):
        for ev, target in transitions[s].items():
            assert transition(contract, s, ev) == target
    seen: dict[str, tuple[int, int, str, str]] = {}
    state, _ = apply_event("ACTIVE", "stale", sequence=1, revision=1, event_head=next_head("genesis", "e1"), event_id="e1", seen=seen)
    assert state == "STALE"
    state, _ = apply_event(state, "revoke", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=next_head("genesis", "e1"), event_head=next_head(next_head("genesis", "e1"), "e2"), event_id="e2", seen=seen)
    assert state == "REVOKED"


def pos_06(contract: dict[str, Any]) -> None:
    seen: dict[str, tuple[int, int, str, str]] = {}
    event, kwargs = make_valid_event("ACTIVE", "stale", seen=seen)
    state, outcome = apply_event("ACTIVE", event, **kwargs)
    assert state == "STALE" and outcome == "applied"
    replay_state, replay_outcome = apply_event("ACTIVE", event, **kwargs)
    assert replay_state == "ACTIVE" and replay_outcome == "idempotent_replay"
    event2, kwargs2 = make_valid_event(state, "revoke", event_id="evt-2", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], seen=seen)
    state2, outcome2 = apply_event(state, event2, **kwargs2)
    assert state2 == "REVOKED" and outcome2 == "applied"


def pos_07(contract: dict[str, Any]) -> None:
    context = make_context()
    observed = dict(context)
    result = validate_drift_checked(contract, context, observed)
    assert result["drift_checked"] is True and result["status"] == "matching"
    assert validate_drift_checked(contract, context, observed, declared_drift_checked=True)["drift_checked"] is True
    decision = compute_decision(contract, linearization=linear_ok())
    assert decision["retrieval_decision"] == "ALLOW" and decision["validation_status"] == "VALID"


def pos_08(contract: dict[str, Any]) -> None:
    legacy = full_legacy_context()
    for strategy in ("EXTEND_REUSE_EXISTING_7KEY", "REPLACE_WITH_MIGRATION"):
        mapped = map_existing_context(contract, legacy, bridge_fields=bridge_fields(), strategy=strategy)
        ctx = mapped["context"]
        assert mapped["v1_complete"] is True and mapped["production_authority"] is True
        assert mapped["compatibility_state"] == "CONTRACT_V1_COMPLETE"
        assert mapped["strategy"] == strategy and mapped["preserved_existing_7key"] == sorted(legacy)
        for key in legacy:
            assert ctx[key] == legacy[key], key
        assert ctx["contract_sha256"] == "c" * 64 and "binary_sha256" not in ctx and ctx["oracle_sha256"] == "f" * 64
        assert ctx["gate_rejections"] == legacy["gate_rejections"] and ctx["security_advisories"] == legacy["security_advisories"]
        assert mapped["checks"]["gate_rejections_checked"] is True and mapped["checks"]["security_advisories_checked"] is True
    explicit = dict(legacy); explicit["binary_sha256"] = "d" * 64
    mapped_explicit = map_existing_context(contract, explicit, bridge_fields=bridge_fields())
    assert mapped_explicit["context"]["binary_sha256"] == "d" * 64 and mapped_explicit["context"]["binary_sha256s"] == legacy["binary_sha256s"]
    empty_plural = dict(legacy); empty_plural["oracle_sha256s"] = {}; empty_plural["oracle_sha256"] = "f" * 64
    mapped_empty = map_existing_context(contract, empty_plural, bridge_fields=bridge_fields())
    assert mapped_empty["context"]["oracle_sha256s"] == {} and mapped_empty["context"]["oracle_sha256"] == "f" * 64
    partial = {"engine_version": "evolve-engine-1", "contract_sha256s": {"case-1": "c" * 64}}
    compat = map_existing_context(contract, partial, mode="legacy_compat")
    assert compat["v1_complete"] is False and compat["production_authority"] is False
    assert compat["compatibility_state"] == "LEGACY_READ_ONLY"
    assert validate_bridge_forwarding(contract, ["build_canonical_memory_from_ledger", "verify_bridge_lineage", "retrieve_repair_memory_hints", "retrieve_repair_hints_from_store"])["all_required"] is True


def pos_09(contract: dict[str, Any]) -> None:
    matrix = validate_r4_matrix(contract)
    assert matrix["all_cells_pending"] is True and matrix["m2_defaults_set"] is False
    for cell in matrix["cells"]:
        assert r4_cell_decision(contract, cell["row"], cell["column"]) == "PENDING_M1_OWNER"
    policy = contract["parent_child_policy"]
    assert policy["observed_current_behavior"]["label"] == "OBSERVED_ONLY_NOT_POLICY"
    assert "per-document" in policy["observed_current_behavior"]["summary"]
    assert policy["auto_cascade"] is False and policy["auto_cascade_is_not_blanket_allow"] is True
    assert len(policy["six_policy_questions"]) == 6


def pos_10(contract: dict[str, Any]) -> None:
    lin = linear_ok()
    decision = compute_decision(contract, linearization=lin)
    require_allow(decision)
    md = decision["linearization_metadata"]
    for key in ("linearization_point", "lifecycle_version", "revocation_epoch", "snapshot_version", "snapshot_epoch", "snapshot_sha256", "snapshot_id", "pre_revocation"):
        assert key in md, key
    assert md["linearization_point"] == 4 and md["lifecycle_version"] == 3 and md["revocation_epoch"] == 7
    assert md["snapshot_version"] == 2 and md["snapshot_epoch"] == 2 and md["snapshot_sha256"] == SNAP_SHA
    in_flight = linear_ok(read_point=4, revoke_commit_point=5, in_flight=True)
    assert in_flight["pre_revocation"] is True and in_flight["in_flight"] is True
    decision2 = compute_decision(contract, linearization=in_flight)
    require_allow(decision2)
    assert decision2["lifecycle_state"] == "ACTIVE" and decision2["retrieval_decision"] == "ALLOW"


def pos_11(contract: dict[str, Any]) -> None:
    legacy = missing_context_state(contract, historical_identifiable=True)
    assert legacy["compatibility_state"] == "LEGACY_READ_ONLY" and legacy["validation_status"] == "NOT_CHECKED"
    assert legacy["drift_checked"] is False and legacy["fabricated_provenance"] is False
    assert legacy["historical_audit_allowed"] is True and legacy["production_allowed"] is False
    assert "lifecycle_context_missing" in legacy["reason_codes"]
    unknown = missing_context_state(contract, historical_identifiable=False)
    assert unknown["compatibility_state"] == "UNKNOWN" and unknown["validation_status"] == "NOT_CHECKED"
    assert unknown["historical_audit_allowed"] is False and unknown["production_allowed"] is False
    decision = compute_decision(contract, compatibility_state="LEGACY_READ_ONLY", context_present=False, historical_read=True, linearization=linear_ok())
    assert decision["retrieval_decision"] == "DENY" and decision["hints"] == []
    assert "legacy_read_only_no_production_authority" in decision["reason_codes"] and "lifecycle_context_missing" in decision["reason_codes"]


def pos_12(contract: dict[str, Any]) -> None:
    ref = _snapshot_ref()
    test_anchor = make_anchor(ref, test_only=True)
    assert validate_anchor(test_anchor, ref, mode="TEST_ONLY")["test_only"] is True
    assert evaluate_validity(created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, mode="TEST_ONLY") == "ACTIVE"
    assert validate_mode(contract, mode="TEST_ONLY", operation="test_retrieve", production_claim=False)["production_claim"] is False


def pos_13(contract: dict[str, Any]) -> None:
    result = validate_historical_operation("audit_read")
    assert result["allowed"] is True and result["production_claim"] is False and result["audit_only"] is True
    assert validate_mode(contract, mode="LEGACY_READ_ONLY", operation="historical_audit_read", production_claim=False)["production_claim"] is False
    decision = compute_decision(contract, compatibility_state="LEGACY_READ_ONLY", historical_read=True, linearization=linear_ok())
    assert decision["retrieval_decision"] == "DENY" and decision["hints"] == []


def pos_14(contract: dict[str, Any]) -> None:
    assert resolve_lifecycle_state(contract, ["ACTIVE", "STALE"]) == "STALE"
    assert resolve_lifecycle_state(contract, ["STALE", "EXPIRED"]) == "EXPIRED"
    assert resolve_lifecycle_state(contract, ["EXPIRED", "SUPERSEDED"]) == "SUPERSEDED"
    assert resolve_lifecycle_state(contract, ["SUPERSEDED", "REVOKED"]) == "REVOKED"
    invalid_results = all_valid_results(contract)
    invalid_results["authenticity"] = {"status": "INVALID", "reasons": ["anchor_signature_invalid"]}
    decision = compute_decision(contract, lifecycle_state="STALE", validation_results=invalid_results, security_hold=True, linearization=linear_ok())
    assert decision["lifecycle_state"] == "STALE" and decision["validation_status"] == "INVALID"
    assert decision["retrieval_decision"] == "DENY"
    assert {"memory_stale", "anchor_signature_invalid", "security_isolation_hold"} <= set(decision["reason_codes"])


def pos_15(contract: dict[str, Any]) -> None:
    obj = {"kind": "experience_snapshot", "domain": "experience_memory", "subject_sha256": SNAP_SHA}
    result = check_object_identity(obj)
    assert result["structural"] is True and result["production_authority"] is False and result["label_not_authority"] is True
    assert check_object_identity({**obj, "id": "renamed", "revision": 99})["identity"] == result["identity"]


def pos_16(contract: dict[str, Any]) -> None:
    event, kwargs = make_valid_event("ACTIVE", "supersede")
    state, outcome = apply_event("ACTIVE", event, **kwargs)
    assert state == "SUPERSEDED" and outcome == "applied"
    assert transition(contract, "SUPERSEDED", "revoke") == "REVOKED"
    assert resolve_lifecycle_state(contract, ["ACTIVE"]) == "ACTIVE"


def pos_17(contract: dict[str, Any]) -> None:
    event, kwargs = make_valid_event("ACTIVE", "revoke")
    state, outcome = apply_event("ACTIVE", event, **kwargs)
    assert state == "REVOKED" and outcome == "applied"
    matrix = validate_r4_matrix(contract)
    for cell in matrix["cells"]:
        if cell["row"] == "active_revoke":
            assert cell["status"] == "PENDING_M1_OWNER" and cell["m2_default"] is None


# ---- Negative tests (NEG-01..NEG-26) ----

def neg_01(contract: dict[str, Any]) -> None:
    ref = _snapshot_ref()
    _expect_reject("self_anchor_forbidden", validate_anchor, make_anchor(ref, self_anchor=True, issuer="self"), ref)
    _expect_reject("self_anchor_forbidden", validate_anchor, make_anchor(ref, trust_source_id="object_embedded", issuer="self"), ref)
    _expect_reject("object_embedded_provenance_not_anchor", validate_anchor, make_anchor(ref, object_embedded_provenance_claim=True), ref)
    _expect_reject("object_embedded_provenance_not_anchor", check_object_identity, {"kind": "experience_snapshot", "domain": "experience_memory", "subject_sha256": SNAP_SHA}, "object_embedded")
    _expect_reject("object_digest_mismatch", check_object_identity, {"kind": "experience_snapshot", "domain": "experience_memory", "subject_sha256": SNAP_SHA}, None, "0" * 64)
    invalid = all_valid_results(contract); invalid["authenticity"] = {"status": "INVALID", "reasons": ["self_anchor_forbidden"]}
    decision = compute_decision(contract, validation_results=invalid, linearization=linear_ok())
    assert decision["retrieval_decision"] == "DENY" and decision["lifecycle_state"] == "ACTIVE"


def neg_02(contract: dict[str, Any]) -> None:
    ledger = _ledger_obj()
    _expect_reject("ledger_anchor_required", bind_ledger, None, ledger)
    _expect_reject("ledger_anchor_required", bind_ledger, {}, ledger)
    _expect_reject("ledger_hash_mismatch", bind_ledger, {"subject_sha256": ""}, ledger)
    _expect_reject("snapshot_anchor_required", require_external_anchor, None, "snapshot")
    _expect_reject("library_anchor_required", require_external_anchor, None, "library")
    _expect_reject("source_anchor_required", require_external_anchor, None, "source")


def neg_03(contract: dict[str, Any]) -> None:
    ledger = _ledger_obj()
    _expect_reject("ledger_hash_mismatch", bind_ledger, make_anchor(_ledger_ref(), subject_sha256="0" * 64), ledger)
    _expect_reject("invalid_field", bind_ledger, {"subject_sha256": "not-a-hash"}, ledger)
    _expect_reject("ledger_revision_mismatch", bind_ledger, make_anchor(_ledger_ref(), ledger_revision=2), ledger, expected_revision=3)
    _expect_reject("ledger_revision_mismatch", bind_ledger, make_anchor(_ledger_ref(), ledger_revision=1), ledger)
    _expect_reject("ledger_anchor_untrusted", bind_ledger, make_anchor(_ledger_ref(), trust_source_id="caller-local"), ledger)
    _expect_reject("ledger_anchor_replayed", bind_ledger, make_anchor(_ledger_ref(), replayed=True), ledger)
    assert compute_decision(contract, extra_reasons=["ledger_anchor_required"], linearization=linear_ok())["retrieval_decision"] == "DENY"


def neg_04(contract: dict[str, Any]) -> None:
    ref = _snapshot_ref()
    _expect_reject("test_anchor_in_production", validate_anchor, make_anchor(ref, test_only=True), ref, mode="PRODUCTION")
    _expect_reject("production_authority_forbidden", validate_anchor, make_anchor(ref, test_only=True), ref, mode="LEGACY_READ_ONLY")
    _expect_reject("production_authority_forbidden", validate_mode, contract, mode="TEST_ONLY", operation="production_retrieve", production_claim=True)
    _expect_reject("production_authority_forbidden", validate_mode, contract, mode="PRODUCTION", operation="production_retrieve", production_claim=False)


def neg_05(contract: dict[str, Any]) -> None:
    ref = _snapshot_ref()
    mutations = (
        ("anchor_signature_invalid", {"signature_valid": False}),
        ("anchor_signature_invalid", {"signature_algorithm": "bad"}),
        ("anchor_invalid", {"signature": None}),
        ("anchor_unknown_key", {"key_id": "unknown-key"}),
        ("anchor_issuer_not_allowed", {"issuer": "unknown-issuer"}),
        ("anchor_untrusted", {"trust_source_id": "caller-local"}),
        ("anchor_subject_mismatch", {"subject_sha256": "0" * 64}),
        ("anchor_kind_mismatch", {"object_kind": "skill_library"}),
        ("anchor_domain_mismatch", {"domain": "other"}),
        ("anchor_revision_mismatch", {"ledger_revision": 9}),
        ("anchor_expired", {"expires_at": PAST}),
        ("anchor_replayed", {"replayed": True}),
    )
    for code, overrides in mutations:
        ref_use = _ledger_ref() if code == "anchor_revision_mismatch" else ref
        _expect_reject(code, validate_anchor, make_anchor(ref_use, **overrides), ref_use)
    assert compute_decision(contract, extra_reasons=["anchor_signature_invalid"], linearization=linear_ok())["retrieval_decision"] == "DENY"


def neg_06(contract: dict[str, Any]) -> None:
    _expect_reject("trust_root_required", validate_trust_root, None)
    _expect_reject("trust_root_unavailable", validate_trust_root, {"status": "unavailable"})
    _expect_reject("trust_root_rejected", validate_trust_root, {"pinned": False, "trusted": True, "signature_valid": True, "issuer_allowed": True, "key_allowed": True})
    _expect_reject("trust_root_rejected", validate_trust_root, {"pinned": True, "trusted": True, "signature_valid": False, "issuer_allowed": True, "key_allowed": True})
    _expect_reject("trust_root_rejected", validate_trust_root, {"pinned": True, "trusted": True, "signature_valid": True, "issuer_allowed": False, "key_allowed": True})
    _expect_reject("trust_root_rejected", validate_trust_root, {"pinned": True, "trusted": True, "signature_valid": True, "issuer_allowed": True, "key_allowed": False})
    unknown = all_valid_results(contract); unknown["trust_root"] = {"status": "UNKNOWN", "reasons": ["trust_root_unavailable"]}
    decision = compute_decision(contract, validation_results=unknown, linearization=linear_ok())
    assert decision["retrieval_decision"] == "DENY" and decision["validation_status"] == "UNKNOWN" and decision["lifecycle_state"] == "ACTIVE"


def neg_07(contract: dict[str, Any]) -> None:
    _expect_reject("caller_time_override_forbidden", evaluate_validity, created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, caller_now=CREATED)
    _expect_reject("caller_time_override_forbidden", evaluate_validity, created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, created_at_trusted=False)
    for status, code in (("missing","trusted_clock_required"),("rollback","trusted_clock_rollback"),("anomaly","trusted_clock_anomaly"),("unavailable","trusted_clock_unavailable")):
        _expect_reject(code, evaluate_validity, created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, clock_status=status)


def neg_08(contract: dict[str, Any]) -> None:
    _expect_reject("historical_time_cannot_restore_expired", evaluate_validity, created_at=CREATED, expires_at=PAST, trusted_now=NOW, historical_timestamp=CREATED)
    _expect_reject("memory_expired", evaluate_validity, created_at=CREATED, expires_at=PAST, trusted_now=NOW)
    _expect_reject("memory_expired", evaluate_validity, created_at=CREATED, expires_at=NOW, trusted_now=NOW)
    assert compute_decision(contract, lifecycle_state="EXPIRED", linearization=linear_ok())["lifecycle_state"] == "EXPIRED"


def neg_09(contract: dict[str, Any]) -> None:
    _expect_reject("time_skew_exceeded", evaluate_validity, created_at="2027-01-02T00:00:00Z", expires_at=LATER, trusted_now=NOW)
    _expect_reject("invalid_timestamp", evaluate_validity, created_at="not-a-timestamp", expires_at=EXPIRES, trusted_now=NOW)
    _expect_reject("trusted_clock_rollback", evaluate_validity, created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, clock_status="rollback")
    _expect_reject("trusted_clock_anomaly", evaluate_validity, created_at=CREATED, expires_at=EXPIRES, trusted_now=NOW, clock_status="anomaly")


def neg_10(contract: dict[str, Any]) -> None:
    _expect_reject("child_expiry_exceeds_source", evaluate_validity, created_at=CREATED, expires_at=None, trusted_now=NOW, source_expires_at=EXPIRES)
    _expect_reject("child_expiry_exceeds_source", evaluate_validity, created_at=CREATED, expires_at=LATER, trusted_now=NOW, source_expires_at=EXPIRES)
    _expect_reject("child_expiry_invalid", evaluate_validity, created_at=CREATED, expires_at=CREATED, trusted_now=NOW)


def neg_11(contract: dict[str, Any]) -> None:
    expected = {"DRAFT":"retrieval_not_authorized","STALE":"memory_stale","EXPIRED":"memory_expired","SUPERSEDED":"retrieval_not_authorized","REVOKED":"memory_revoked"}
    for state, code in expected.items():
        decision = compute_decision(contract, lifecycle_state=state, linearization=linear_ok())
        assert decision["retrieval_decision"] == "DENY" and decision["hints"] == []
        assert code in decision["reason_codes"]
        _expect_reject(code, require_allow, decision)
    _expect_reject("legacy_read_only_no_production_authority", require_allow, compute_decision(contract, compatibility_state="LEGACY_READ_ONLY", historical_read=True, linearization=linear_ok()))


def neg_12(contract: dict[str, Any]) -> None:
    _expect_reject("state_transition_terminal", transition, contract, "REVOKED", "activate")
    _expect_reject("state_transition_terminal", transition, contract, "REVOKED", "revoke")
    for bad in ("UNKNOWN", "INVALID", "QUARANTINED"):
        _expect_reject("invalid_contract_state", resolve_lifecycle_state, contract, [bad])
        _expect_reject("invalid_contract_state", transition, contract, bad, "activate")
        _expect_reject("invalid_contract_state", compute_decision, contract, lifecycle_state=bad)
    invalid = all_valid_results(contract); invalid["authenticity"] = {"status": "INVALID", "reasons": ["anchor_signature_invalid"]}
    decision = compute_decision(contract, validation_results=invalid, linearization=linear_ok())
    assert decision["lifecycle_state"] == "ACTIVE" and decision["validation_status"] == "INVALID" and decision["retrieval_decision"] == "DENY"


def neg_13(contract: dict[str, Any]) -> None:
    for state, event in (("DRAFT","stale"),("DRAFT","expire"),("DRAFT","supersede"),("ACTIVE","activate"),("STALE","activate"),("EXPIRED","stale"),("SUPERSEDED","expire")):
        _expect_reject("state_transition_forbidden", transition, contract, state, event)
    _expect_reject("lifecycle_event_invalid", transition, contract, "ACTIVE", "unknown_event")
    _expect_reject("lifecycle_event_invalid", transition, contract, "ACTIVE", "quarantine")
    _expect_reject("lifecycle_event_invalid", transition, contract, "ACTIVE", "invalidate")
    assert resolve_lifecycle_state(contract, ["ACTIVE"]) == "ACTIVE"


def neg_14(contract: dict[str, Any]) -> None:
    seen: dict[str, tuple[int, int, str, str]] = {}
    event, kwargs = make_valid_event("ACTIVE", "stale", seen=seen)
    apply_event("ACTIVE", event, **kwargs)
    conflict = dict(kwargs); conflict["payload"] = "different"
    _expect_reject("lifecycle_event_conflict", apply_event, "ACTIVE", event, **conflict)
    _expect_reject("lifecycle_event_out_of_order", apply_event, "STALE", event="revoke", event_id="evt-x", sequence=1, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-x"), seen=seen, payload="p")
    _expect_reject("lifecycle_event_stale", apply_event, "STALE", event="revoke", event_id="evt-y", sequence=1, revision=3, last_sequence=2, last_revision=2, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-y"), seen=seen, payload="p")
    _expect_reject("lifecycle_event_head_mismatch", apply_event, "STALE", event="revoke", event_id="evt-z", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head="wrong-head", seen=seen, payload="p")
    _expect_reject("lifecycle_event_revision_mismatch", apply_event, "STALE", event="revoke", event_id="evt-r", sequence=2, revision=2, last_sequence=1, last_revision=2, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-r"), seen=seen, payload="p")
    _expect_reject("lifecycle_event_proof_invalid", apply_event, "STALE", event="revoke", event_id="evt-p", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-p"), seen=seen, payload="p", proof_valid=False)
    _expect_reject("lifecycle_event_unauthorized", apply_event, "STALE", event="revoke", event_id="evt-u", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-u"), seen=seen, payload="p", authorized=False)
    _expect_reject("lifecycle_event_invalid", apply_event, "STALE", event="unknown-kind", event_id="evt-k", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head="h", seen=seen, payload="p")


def neg_15(contract: dict[str, Any]) -> None:
    context = make_context()
    _expect_reject("lifecycle_context_missing", evaluate_drift, contract, None, {})
    bad = dict(context); bad.pop("gate_rejections")
    _expect_reject("lifecycle_context_missing", evaluate_drift, contract, bad, {})
    unknown = dict(context); unknown["unknown_key"] = "x"
    _expect_reject("lifecycle_context_invalid", evaluate_drift, contract, unknown, {})
    for field, code in (("ledger_id","lifecycle_ledger_id_mismatch"),("ledger_revision","lifecycle_ledger_revision_mismatch"),("event_head","lifecycle_event_head_mismatch"),("event_revision","lifecycle_event_revision_mismatch"),("event_sequence","lifecycle_event_revision_mismatch"),("ledger_sha256","lifecycle_drift_detected"),("contract_sha256s","lifecycle_drift_detected"),("binary_sha256s","lifecycle_drift_detected"),("oracle_sha256s","lifecycle_drift_detected"),("gate_rejections","lifecycle_drift_detected"),("security_advisories","lifecycle_drift_detected"),("engine_version","lifecycle_drift_detected"),("schema_version","lifecycle_drift_detected")):
        _expect_reject(code, evaluate_drift, contract, context, {field: "changed"})
    partial = {"engine_version": "evolve-engine-1"}
    _expect_reject("caller_drift_claim_forbidden", validate_drift_checked, contract, context, partial, declared_drift_checked=True)
    assert validate_drift_checked(contract, context, partial)["drift_checked"] is False
    decision = compute_decision(contract, drift_checked=False, linearization=linear_ok())
    _expect_reject("lifecycle_drift_not_checked", require_allow, decision)
    _expect_reject("lifecycle_context_bridge_not_forwarded", validate_bridge_forwarding, contract, ["build_canonical_memory_from_ledger", "verify_bridge_lineage", "retrieve_repair_memory_hints"])


def neg_16(contract: dict[str, Any]) -> None:
    _expect_reject("parent_child_policy_undecided", r4_behavior, contract, "active_revoke", "child_state_propagation")
    _expect_reject("parent_child_policy_undecided", r4_behavior, contract, "active_revoke", "child_retrieval_authorization")
    _expect_reject("parent_child_policy_undecided", r4_behavior, contract, "active_revoke", "provenance_risk_propagation")
    _expect_reject("auto_cascade_forbidden", r4_behavior, contract, "active_revoke", "child_state_propagation", auto_cascade_flag=True)
    _expect_reject("propagation_without_policy_forbidden", r4_behavior, contract, "active_revoke", "child_state_propagation", propagation=True)


def neg_17(contract: dict[str, Any]) -> None:
    _expect_reject("retrieval_revoked_state", validate_linearization, read_point=5, revoke_commit_point=5, lifecycle_version=3, revocation_epoch=7, snapshot_version=2, snapshot_epoch=2, snapshot_sha256=SNAP_SHA, snapshot_id="snap-1")
    _expect_reject("retrieval_revoked_state", validate_linearization, read_point=6, revoke_commit_point=5, lifecycle_version=3, revocation_epoch=7, snapshot_version=2, snapshot_epoch=2, snapshot_sha256=SNAP_SHA, snapshot_id="snap-1")
    _expect_reject("check_then_use_forbidden", linear_ok, check_then_use=True)
    _expect_reject("linearization_metadata_required", validate_linearization, read_point=4, revoke_commit_point=5, lifecycle_version=3, revocation_epoch=7, snapshot_version=2, snapshot_epoch=2, snapshot_sha256=SNAP_SHA, snapshot_id=None)
    lin = linear_ok(); lin["failure"] = "retrieval_revoked_state"
    _expect_reject("retrieval_revoked_state", require_allow, compute_decision(contract, linearization=lin))


def neg_18(contract: dict[str, Any]) -> None:
    _expect_reject("legacy_read_only_no_production_authority", validate_mode, contract, mode="LEGACY_READ_ONLY", operation="production_retrieve", production_claim=False)
    _expect_reject("production_authority_forbidden", validate_mode, contract, mode="TEST_ONLY", operation="production_retrieve", production_claim=True)
    _expect_reject("production_authority_forbidden", validate_mode, contract, mode="DEMO_ONLY", operation="production_build", production_claim=True)
    _expect_reject("mixed_authority_modes_forbidden", validate_mode_set, contract, {"PRODUCTION", "TEST_ONLY"})
    _expect_reject("mixed_authority_modes_forbidden", validate_mode_set, contract, {"PRODUCTION", "LEGACY_READ_ONLY"})
    _expect_reject("legacy_read_only_no_production_authority", require_allow, compute_decision(contract, compatibility_state="LEGACY_READ_ONLY", linearization=linear_ok()))
    _expect_reject("legacy_compatibility_unknown", require_allow, compute_decision(contract, compatibility_state="UNKNOWN", linearization=linear_ok()))


def neg_19(contract: dict[str, Any]) -> None:
    _expect_reject("historical_evidence_rewrite_forbidden", validate_historical_operation, "rewrite")
    _expect_reject("historical_evidence_rewrite_forbidden", validate_historical_operation, "delete")
    _expect_reject("backfill_forbidden", validate_historical_operation, "backfill")
    _expect_reject("legacy_upgrade_requires_new_envelope", validate_historical_operation, "promote_without_envelope")
    _expect_reject("legacy_event_requires_context", validate_historical_operation, "legacy_event_production")
    _expect_reject("legacy_read_only_no_production_authority", validate_historical_operation, "new_production_active")


def neg_20(contract: dict[str, Any]) -> None:
    _expect_reject("anchor_required", validate_anchor, None, _snapshot_ref())
    _expect_reject("lifecycle_event_proof_invalid", apply_event, "ACTIVE", "revoke", sequence=1, revision=1, event_head="head:e1:after:genesis", event_id="e1", payload="p", proof_valid=False)
    _expect_reject("lifecycle_event_unauthorized", apply_event, "ACTIVE", "revoke", sequence=1, revision=1, event_head="head:e1:after:genesis", event_id="e1", payload="p", authorized=False)
    _expect_reject("lifecycle_event_unauthorized", apply_event, "ACTIVE", "revoke", sequence=1, revision=1, event_head="head:e1:after:genesis", event_id="e1", payload="p", anchor_valid=False)
    _expect_reject("lifecycle_event_propagation_forbidden", apply_event, "ACTIVE", "propagate", sequence=1, revision=1, event_head="head:e1:after:genesis", event_id="e1", payload="p")
    _expect_reject("propagation_without_policy_forbidden", r4_behavior, contract, "active_revoke", "child_state_propagation", propagation=True)


def neg_21(contract: dict[str, Any]) -> None:
    _expect_reject("invalid_contract_state", resolve_lifecycle_state, contract, ["ACTIVE", "UNKNOWN"])
    _expect_reject("invalid_contract_state", resolve_lifecycle_state, contract, ["INVALID"])
    _expect_reject("invalid_contract_state", resolve_lifecycle_state, contract, ["QUARANTINED"])
    _expect_reject("invalid_contract_state", transition, contract, "NOT_A_STATE", "activate")
    _expect_reject("invalid_contract_state", combine_validation, contract, {"authenticity": {"status": "BOGUS"}})
    _expect_reject("invalid_contract_state", compute_decision, contract, lifecycle_state="UNKNOWN")
    _expect_reject("lifecycle_status_unknown", decode_legacy_status, None)
    _expect_reject("lifecycle_status_unknown", decode_legacy_status, "UNKNOWN")
    _expect_reject("lifecycle_status_unknown", decode_legacy_status, "not-a-status")
    _expect_reject("invalid_lifecycle", decode_legacy_status, "INVALID")
    _expect_reject("invalid_lifecycle", decode_legacy_status, "QUARANTINED")
    not_checked = compute_decision(contract, validation_results=all_valid_results(contract), drift_checked=True, extra_reasons=[], linearization=linear_ok())
    assert not_checked["retrieval_decision"] == "ALLOW"
    validation_not = all_valid_results(contract); validation_not["authenticity"] = {"status": "NOT_CHECKED", "reasons": []}
    decision = compute_decision(contract, validation_results=validation_not, linearization=linear_ok())
    _expect_reject("validation_not_completed", require_allow, decision)


def neg_22(contract: dict[str, Any]) -> None:
    invalid = all_valid_results(contract); invalid["authenticity"] = {"status": "INVALID", "reasons": ["anchor_signature_invalid"]}
    d1 = compute_decision(contract, validation_results=invalid, linearization=linear_ok())
    assert d1["lifecycle_state"] == "ACTIVE" and d1["validation_status"] == "INVALID" and d1["retrieval_decision"] == "DENY" and d1["hints"] == []
    d2 = compute_decision(contract, security_hold=True, linearization=linear_ok())
    assert d2["lifecycle_state"] == "ACTIVE" and d2["retrieval_decision"] == "QUARANTINE" and d2["hints"] == []
    d3 = compute_decision(contract, lifecycle_state="STALE", validation_results=invalid, security_hold=True, linearization=linear_ok())
    assert d3["lifecycle_state"] == "STALE" and d3["validation_status"] == "INVALID" and d3["retrieval_decision"] == "DENY"
    assert {"memory_stale", "anchor_signature_invalid", "security_isolation_hold"} <= set(d3["reason_codes"])
    _expect_reject("memory_stale", require_allow, d3)
    _expect_reject("security_isolation_hold", require_allow, d2)
    for bad in ("UNKNOWN", "INVALID", "QUARANTINED"):
        _expect_reject("invalid_contract_state", resolve_lifecycle_state, contract, [bad])
    _expect_reject("lifecycle_event_invalid", transition, contract, "ACTIVE", "quarantine")
    _expect_reject("lifecycle_event_invalid", transition, contract, "ACTIVE", "invalidate")


def neg_23(contract: dict[str, Any]) -> None:
    legacy = full_legacy_context(); bridge = bridge_fields()
    for dropped in ("gate_rejections", "security_advisories", "engine_version", "schema_version", "contract_sha256s", "binary_sha256s", "oracle_sha256s"):
        incomplete = dict(legacy); del incomplete[dropped]
        _expect_reject("lifecycle_context_incomplete", map_existing_context, contract, incomplete, bridge_fields=bridge)
    bad_bridge = dict(bridge); del bad_bridge["ledger_sha256"]
    _expect_reject("lifecycle_context_incomplete", map_existing_context, contract, legacy, bridge_fields=bad_bridge)
    _expect_reject("lifecycle_context_incomplete", map_existing_context, contract, None, bridge_fields=bridge)
    conflict = dict(legacy); conflict["binary_sha256"] = "0" * 64
    _expect_reject("lifecycle_context_mapping_conflict", map_existing_context, contract, conflict, bridge_fields=bridge)
    _expect_reject("lifecycle_context_mapping_conflict", map_existing_context, contract, legacy, bridge_fields={**bridge, "engine_version": "other"})
    _expect_reject("lifecycle_context_mapping_conflict", map_existing_context, contract, legacy, bridge_fields=bridge, strategy="UNKNOWN_STRATEGY")
    _expect_reject("lifecycle_context_invalid", map_existing_context, contract, {**legacy, "unknown_key": 1}, bridge_fields=bridge)
    _expect_reject("lifecycle_context_invalid", map_existing_context, contract, {**legacy, "gate_rejections": "not-a-list"}, bridge_fields=bridge)
    _expect_reject("lifecycle_context_invalid", map_existing_context, contract, {**legacy, "security_advisories": [1]}, bridge_fields=bridge)
    _expect_reject("lifecycle_context_invalid", map_existing_context, contract, {**legacy, "contract_sha256s": {"case-1": "bad"}}, bridge_fields=bridge)
    _expect_reject("lifecycle_context_bridge_not_forwarded", map_existing_context, contract, legacy, bridge_fields=bridge, bridge_forwarding=False)
    _expect_reject("lifecycle_context_bridge_not_forwarded", validate_bridge_forwarding, contract, ["build_canonical_memory_from_ledger", "verify_bridge_lineage", "retrieve_repair_memory_hints"])
    partial = {"engine_version": "evolve-engine-1", "contract_sha256s": {"case-1": "c" * 64}}
    compat = map_existing_context(contract, partial, mode="legacy_compat")
    assert compat["v1_complete"] is False and compat["production_authority"] is False and compat["compatibility_state"] == "LEGACY_READ_ONLY"
    _expect_reject("lifecycle_context_incomplete", map_existing_context, contract, partial, bridge_fields=bridge, mode="production_complete")


def neg_24(contract: dict[str, Any]) -> None:
    legacy = missing_context_state(contract, historical_identifiable=True)
    unknown = missing_context_state(contract, historical_identifiable=False)
    assert legacy["fabricated_provenance"] is False and unknown["fabricated_provenance"] is False
    _expect_reject("legacy_read_only_no_production_authority", require_production_active, "LEGACY_READ_ONLY")
    _expect_reject("legacy_compatibility_unknown", require_production_active, "UNKNOWN")
    _expect_reject("legacy_read_only_no_production_authority", validate_historical_operation, "new_production_active")
    _expect_reject("lifecycle_context_missing", evaluate_drift, contract, None, None)
    context = make_context()
    _expect_reject("caller_drift_claim_forbidden", validate_drift_checked, contract, context, None, declared_drift_checked=True)
    _expect_reject("caller_drift_claim_forbidden", validate_drift_checked, contract, context, {"engine_version": "evolve-engine-1"}, declared_drift_checked=True)
    partial_result = validate_drift_checked(contract, context, None)
    assert partial_result["drift_checked"] is False and partial_result["validation_status"] == "NOT_CHECKED"
    decision = compute_decision(contract, compatibility_state="LEGACY_READ_ONLY", context_present=False, linearization=linear_ok())
    _expect_reject("lifecycle_context_missing", require_allow, decision)
    decision2 = compute_decision(contract, drift_checked=False, linearization=linear_ok())
    _expect_reject("lifecycle_drift_not_checked", require_allow, decision2)


def neg_25(contract: dict[str, Any]) -> None:
    _expect_reject("linearization_metadata_required", validate_linearization, read_point=None, revoke_commit_point=5, lifecycle_version=3, revocation_epoch=7, snapshot_version=2, snapshot_epoch=2, snapshot_sha256=SNAP_SHA, snapshot_id="snap-1")
    _expect_reject("snapshot_binding_mismatch", linear_ok, content_snapshot_version=3)
    _expect_reject("snapshot_binding_mismatch", linear_ok, auth_snapshot_version=1)
    _expect_reject("revocation_epoch_mismatch", linear_ok, metadata_revocation_epoch=8)
    _expect_reject("linearization_conflict_fail_closed", conflict_outcome, version_changed=True, retries_left=1)
    _expect_reject("linearization_retry_exhausted", conflict_outcome, version_changed=True, retries_left=0)
    _expect_reject("stale_read_forbidden", conflict_outcome, version_changed=True, retries_left=0, stale_fallback=True)
    lin = linear_ok(); lin["pre_revocation"] = False
    _expect_reject("retrieval_revoked_state", require_allow, compute_decision(contract, linearization=lin))
    _expect_reject("linearization_metadata_required", require_allow, compute_decision(contract, linearization=None))


def neg_26(contract: dict[str, Any]) -> None:
    matrix = validate_r4_matrix(contract)
    for cell in matrix["cells"]:
        assert cell["status"] == "PENDING_M1_OWNER" and cell["m2_default"] is None
        _expect_reject("parent_child_policy_undecided", r4_behavior, contract, cell["row"], cell["column"])
    assert contract["parent_child_policy"]["auto_cascade"] is False
    assert contract["parent_child_policy"]["auto_cascade_is_not_blanket_allow"] is True
    _expect_reject("parent_child_policy_undecided", r4_behavior, contract, "active_revoke", "child_state_propagation", auto_cascade_flag=False, propagation=False)


# ---- Concurrency tests (CONC-01..CONC-08) ----

def conc_01(contract: dict[str, Any]) -> None:
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=5, revoke_commit_point=5)
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=6, revoke_commit_point=5)
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=9, revoke_commit_point=5, in_flight=True)
    assert compute_decision(contract, linearization=linear_ok())["retrieval_decision"] == "ALLOW"


def conc_02(contract: dict[str, Any]) -> None:
    lin = linear_ok(read_point=4, revoke_commit_point=5, in_flight=True)
    assert lin["pre_revocation"] is True and lin["in_flight"] is True
    decision = compute_decision(contract, linearization=lin)
    require_allow(decision)
    assert decision["linearization_metadata"]["revocation_epoch"] == 7
    assert decision["linearization_metadata"]["snapshot_sha256"] == SNAP_SHA


def conc_03(contract: dict[str, Any]) -> None:
    _expect_reject("snapshot_binding_mismatch", linear_ok, content_snapshot_version=3)
    _expect_reject("snapshot_binding_mismatch", linear_ok, auth_snapshot_version=1)
    _expect_reject("snapshot_binding_mismatch", linear_ok, metadata_snapshot_version=9)
    _expect_reject("check_then_use_forbidden", linear_ok, check_then_use=True)
    _expect_reject("check_then_use_forbidden", lock_serialization, exclusive_lock=False, held_through_return=False, overlapping_mutation=False)
    _expect_reject("check_then_use_forbidden", lock_serialization, exclusive_lock=True, held_through_return=False, overlapping_mutation=False)


def conc_04(contract: dict[str, Any]) -> None:
    lin = linear_ok(read_point=4, revoke_commit_point=5)
    require_allow(compute_decision(contract, linearization=lin))
    _expect_reject("linearization_conflict_fail_closed", conflict_outcome, version_changed=True, retries_left=2)
    _expect_reject("linearization_retry_exhausted", conflict_outcome, version_changed=True, retries_left=0)
    _expect_reject("stale_read_forbidden", conflict_outcome, version_changed=False, retries_left=0, stale_fallback=True)
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=7, revoke_commit_point=7)


def conc_05(contract: dict[str, Any]) -> None:
    lin = linear_ok(read_point=4, revoke_commit_point=5)
    assert lin["auth_snapshot_version"] == lin["content_snapshot_version"] == lin["metadata_snapshot_version"] == lin["snapshot_version"]
    require_allow(compute_decision(contract, linearization=lin))
    assert lock_serialization(exclusive_lock=True, held_through_return=True, overlapping_mutation=False)["serialized"] is True
    _expect_reject("linearization_conflict_fail_closed", lock_serialization, exclusive_lock=True, held_through_return=True, overlapping_mutation=True)
    assert r4_cell_decision(contract, "active_revoke", "child_state_propagation") == "PENDING_M1_OWNER"


def conc_06(contract: dict[str, Any]) -> None:
    _expect_reject("lock_timeout", lock_failure, "timeout")
    _expect_reject("deadlock_detected", lock_failure, "deadlock")
    _expect_reject("linearization_retry_exhausted", conflict_outcome, version_changed=True, retries_left=0)
    assert linear_ok()["pre_revocation"] is True
    assert contract["linearization"]["mechanism_choice"].startswith("PENDING_M1_OWNER")


def conc_07(contract: dict[str, Any]) -> None:
    seen: dict[str, tuple[int, int, str, str]] = {}
    event, kwargs = make_valid_event("ACTIVE", "stale", seen=seen)
    state, out = apply_event("ACTIVE", event, **kwargs)
    assert state == "STALE" and out == "applied"
    assert apply_event("ACTIVE", event, **kwargs) == ("ACTIVE", "idempotent_replay")
    event2, kwargs2 = make_valid_event(state, "revoke", event_id="evt-c7", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], seen=seen)
    assert apply_event(state, event2, **kwargs2) == ("REVOKED", "applied")
    conflict_seen = dict(seen)
    conflict_event, conflict_kwargs = make_valid_event("ACTIVE", "quarantine", event_id="evt-c7", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], seen=conflict_seen)
    _expect_reject("lifecycle_event_invalid", apply_event, "STALE", conflict_event, **conflict_kwargs)
    _expect_reject("lifecycle_event_conflict", apply_event, "STALE", event="revoke", event_id="evt-c7", sequence=2, revision=2, last_sequence=1, last_revision=1, last_head=kwargs["event_head"], event_head=next_head(kwargs["event_head"], "evt-c7"), seen=seen, payload="other")
    _expect_reject("lifecycle_event_out_of_order", apply_event, "STALE", event="revoke", event_id="evt-c8", sequence=2, revision=2, last_sequence=2, last_revision=2, last_head=kwargs2["event_head"], event_head=next_head(kwargs2["event_head"], "evt-c8"), seen=seen, payload="p")
    _expect_reject("lifecycle_event_stale", apply_event, "STALE", event="revoke", event_id="evt-c9", sequence=1, revision=3, last_sequence=2, last_revision=2, last_head=kwargs2["event_head"], event_head=next_head(kwargs2["event_head"], "evt-c9"), seen=seen, payload="p")


def conc_08(contract: dict[str, Any]) -> None:
    pre = linear_ok(read_point=4, revoke_commit_point=5, in_flight=True)
    assert pre["pre_revocation"] is True
    decision_pre = compute_decision(contract, linearization=pre)
    require_allow(decision_pre)
    assert decision_pre["linearization_metadata"]["linearization_point"] == 4
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=5, revoke_commit_point=5, in_flight=True)
    _expect_reject("retrieval_revoked_state", linear_ok, read_point=6, revoke_commit_point=5, in_flight=True)
    post = compute_decision(contract, linearization={"failure": "retrieval_revoked_state"})
    _expect_reject("retrieval_revoked_state", require_allow, post)


TESTS: dict[str, Callable[[dict[str, Any]], None]] = {
    "POS-01": pos_01, "POS-02": pos_02, "POS-03": pos_03, "POS-04": pos_04, "POS-05": pos_05,
    "POS-06": pos_06, "POS-07": pos_07, "POS-08": pos_08, "POS-09": pos_09, "POS-10": pos_10,
    "POS-11": pos_11, "POS-12": pos_12, "POS-13": pos_13, "POS-14": pos_14, "POS-15": pos_15,
    "POS-16": pos_16, "POS-17": pos_17,
    "NEG-01": neg_01, "NEG-02": neg_02, "NEG-03": neg_03, "NEG-04": neg_04, "NEG-05": neg_05,
    "NEG-06": neg_06, "NEG-07": neg_07, "NEG-08": neg_08, "NEG-09": neg_09, "NEG-10": neg_10,
    "NEG-11": neg_11, "NEG-12": neg_12, "NEG-13": neg_13, "NEG-14": neg_14, "NEG-15": neg_15,
    "NEG-16": neg_16, "NEG-17": neg_17, "NEG-18": neg_18, "NEG-19": neg_19, "NEG-20": neg_20,
    "NEG-21": neg_21, "NEG-22": neg_22, "NEG-23": neg_23, "NEG-24": neg_24, "NEG-25": neg_25, "NEG-26": neg_26,
    "CONC-01": conc_01, "CONC-02": conc_02, "CONC-03": conc_03, "CONC-04": conc_04,
    "CONC-05": conc_05, "CONC-06": conc_06, "CONC-07": conc_07, "CONC-08": conc_08,
}
# ---- Invariant probes I01-I16 ----

def inv_01(contract: dict[str, Any]) -> None:
    pos_15(contract); neg_01(contract)


def inv_02(contract: dict[str, Any]) -> None:
    pos_01(contract); pos_12(contract); neg_01(contract); neg_04(contract); neg_05(contract); neg_06(contract); neg_20(contract)


def inv_03(contract: dict[str, Any]) -> None:
    pos_01(contract); pos_02(contract); neg_02(contract); neg_03(contract)


def inv_04(contract: dict[str, Any]) -> None:
    pos_03(contract); neg_07(contract); neg_08(contract); neg_09(contract)


def inv_05(contract: dict[str, Any]) -> None:
    pos_03(contract); pos_04(contract); neg_08(contract); neg_10(contract)


def inv_06(contract: dict[str, Any]) -> None:
    pos_05(contract); pos_17(contract); neg_11(contract); neg_12(contract); neg_13(contract); neg_21(contract); neg_22(contract)


def inv_07(contract: dict[str, Any]) -> None:
    pos_06(contract); pos_17(contract); neg_14(contract); neg_20(contract); conc_07(contract)


def inv_08(contract: dict[str, Any]) -> None:
    pos_07(contract); pos_08(contract); pos_11(contract); neg_15(contract); neg_23(contract); neg_24(contract)


def inv_09(contract: dict[str, Any]) -> None:
    pos_09(contract); neg_16(contract); neg_22(contract); neg_26(contract)


def inv_10(contract: dict[str, Any]) -> None:
    pos_02(contract); pos_10(contract); neg_11(contract); neg_21(contract); neg_22(contract)


def inv_11(contract: dict[str, Any]) -> None:
    pos_10(contract); pos_11(contract); neg_17(contract); neg_25(contract)
    conc_01(contract); conc_02(contract); conc_03(contract); conc_04(contract); conc_05(contract); conc_06(contract); conc_07(contract); conc_08(contract)


def inv_12(contract: dict[str, Any]) -> None:
    pos_12(contract); pos_13(contract); neg_04(contract); neg_18(contract)


def inv_13(contract: dict[str, Any]) -> None:
    pos_11(contract); pos_13(contract); neg_19(contract); neg_24(contract)


def inv_14(contract: dict[str, Any]) -> None:
    pos_02(contract); pos_14(contract); neg_21(contract); neg_22(contract)


def inv_15(contract: dict[str, Any]) -> None:
    pos_17(contract); neg_12(contract); neg_16(contract); neg_20(contract); neg_22(contract); neg_26(contract)


def inv_16(contract: dict[str, Any]) -> None:
    pos_01(contract); pos_09(contract); neg_01(contract); neg_18(contract)
    assert contract["authority"]["m1_accepted"] is False and contract["authority"]["implemented"] is False
    assert contract["authority"]["candidate_only"] is True
    assert "PROPOSED" in contract["status"] and "FROZEN-FOR-REVIEW" in contract["status"]
    for risk in contract["risk_mapping"].values():
        assert risk["status"] == "OPEN" and risk["clauses"] and risk["invariants"] and risk["error_codes"] and risk["test_ids"]


INVARIANT_CHECKS: dict[str, Callable[[dict[str, Any]], None]] = {
    "I01": inv_01, "I02": inv_02, "I03": inv_03, "I04": inv_04, "I05": inv_05, "I06": inv_06,
    "I07": inv_07, "I08": inv_08, "I09": inv_09, "I10": inv_10, "I11": inv_11, "I12": inv_12,
    "I13": inv_13, "I14": inv_14, "I15": inv_15, "I16": inv_16,
}


def check_contract_structure(contract: dict[str, Any]) -> None:
    for key in ("title", "version", "version_date_sgt_utc", "source_main_pr_heads", "evidence_sha256", "responsible_m2", "status", "blocker", "next"):
        assert contract.get(key), f"missing header {key}"
    assert contract["contract_version"] == "v1.2" and contract["version"] == "v1.2"
    assert "PROPOSED" in contract["status"] and "NOT M1 ACCEPTED" in contract["status"] and "v1.2" in contract["status"]
    assert contract["authority"]["m1_accepted"] is False and contract["authority"]["implemented"] is False
    assert contract["authority"]["production_validation"] is False and contract["authority"]["contract_model_selftest_only"] is True
    required_topics = {"object_identity","parent_child_relationship","anchor_provenance","ledger_binding","validity_interval","revocation_state","lifecycle_event","revision_monotonicity","retrieval_authorization","historical_compatibility"}
    assert required_topics <= set(contract["common_definitions"])
    clauses = {e["clause"] for e in contract["common_definitions"].values()}
    required_clauses = {f"ML-C{i:02d}" for i in range(1, 17)}
    assert required_clauses <= clauses, sorted(required_clauses - clauses)
    dims = contract["dimensions"]
    assert dims["lifecycle_state"]["values"] == ["DRAFT","ACTIVE","STALE","EXPIRED","SUPERSEDED","REVOKED"]
    assert dims["lifecycle_state"]["not_lifecycle_states"] == ["UNKNOWN","INVALID","QUARANTINED"]
    assert dims["validation_status"]["values"] == ["VALID","INVALID","UNKNOWN","NOT_CHECKED"]
    assert dims["retrieval_decision"]["values"] == ["ALLOW","DENY","QUARANTINE"]
    assert dims["compatibility_state"]["values"] == ["CONTRACT_V1_COMPLETE","LEGACY_READ_ONLY","UNKNOWN"]
    for target in contract["transitions"]["event_effects"].values():
        assert target in dims["lifecycle_state"]["values"]
    for mapping in contract["transitions"]["allowed"].values():
        for target in mapping.values():
            assert target in dims["lifecycle_state"]["values"]
    for forbidden in ("UNKNOWN","INVALID","QUARANTINED"):
        assert forbidden not in dims["lifecycle_state"]["values"]
    policy = contract["parent_child_policy"]
    matrix = policy["cause_matrix"]
    assert len(matrix["rows"]) == 6 and len(matrix["columns"]) == 3 and len(matrix["cells"]) == 18
    assert matrix["all_cells_pending"] is True and matrix["m2_defaults_set"] is False
    assert all(c["status"] == "PENDING_M1_OWNER" and c["m2_default"] is None for c in matrix["cells"])
    assert len(policy["six_policy_questions"]) == 6
    assert policy["auto_cascade"] is False and policy["auto_cascade_is_not_blanket_allow"] is True
    assert policy["observed_current_behavior"]["label"] == "OBSERVED_ONLY_NOT_POLICY"
    for hook in policy["hooks"].values():
        assert hook["status"] == "PENDING_M1_OWNER" and hook["selected"] is None and hook["m2_default"] is None
    lin = contract["linearization"]
    assert lin["mechanism_choice"].startswith("PENDING_M1_OWNER")
    for opt in lin["mechanism_options"]:
        assert opt["status"] == "PENDING_M1_OWNER"
    assert set(lin["returned_metadata"]) >= {"linearization_point","lifecycle_version","revocation_epoch","snapshot_version","snapshot_epoch","snapshot_sha256"}
    r6 = contract["r6_exact_rules"]
    assert set(r6["bridge_forwarding_requirement"]["required_entrypoints"]) == {"build_canonical_memory_from_ledger","verify_bridge_lineage","retrieve_repair_memory_hints","retrieve_repair_hints_from_store"}
    assert set(r6["existing_experience_memory_api"]["context_keys"]) == {"engine_version","schema_version","contract_sha256s","binary_sha256s","oracle_sha256s","gate_rejections","security_advisories"}
    assert r6["reconciliation_strategy"]["m1_decision_required"] is True
    assert {o["id"] for o in r6["reconciliation_strategy"]["options"]} == {"EXTEND_REUSE_EXISTING_7KEY","REPLACE_WITH_MIGRATION"}
    assert "legacy" in r6["missing_context_rule"]["rule"].lower() and "never new production active" in r6["missing_context_rule"]["rule"].lower()
    assert "caller" in r6["drift_checked_rule"]["rule"].lower() and "only if every required drift comparison actually completed" in r6["drift_checked_rule"]["rule"].lower()
    counts = {"positive": 17, "negative": 26, "concurrency": 8}
    for group, expected_count in counts.items():
        assert len(contract["test_matrix"][group]) == expected_count, (group, len(contract["test_matrix"][group]))
    matrix_ids = [item["id"] for group in counts for item in contract["test_matrix"][group]]
    assert len(matrix_ids) == 51 and len(set(matrix_ids)) == 51
    assert set(contract["test_expected_error_codes"]) == set(matrix_ids)
    for tid, codes in contract["test_expected_error_codes"].items():
        for code in codes:
            assert code in contract["error_registry"]["codes"], (tid, code)
    inv_ids = [inv["id"] for inv in contract["invariants"]]
    assert inv_ids == [f"I{i:02d}" for i in range(1, 17)]
    pos_ids = {x["id"] for x in contract["test_matrix"]["positive"]}
    neg_ids = {x["id"] for x in contract["test_matrix"]["negative"]}
    conc_ids = {x["id"] for x in contract["test_matrix"]["concurrency"]}
    for inv in contract["invariants"]:
        assert inv["positive_test_ids"] and inv["negative_test_ids"], inv["id"]
        assert set(inv["positive_test_ids"]) <= pos_ids and set(inv["negative_test_ids"]) <= neg_ids, inv["id"]
        assert set(inv.get("concurrency_test_ids", [])) <= conc_ids, inv["id"]
        assert set(inv["test_ids"]) == set(inv["positive_test_ids"]) | set(inv["negative_test_ids"]) | set(inv.get("concurrency_test_ids", []))
        for c in inv["clause"]:
            assert c in clauses, (inv["id"], c)
    assert set(contract["risk_mapping"]) == {"R1","R2","R3","R4","R5","R6"}
    for risk in contract["risk_mapping"].values():
        assert risk["clauses"] and risk["invariants"] and risk["error_codes"] and risk["test_ids"]
        for c in risk["clauses"]:
            assert c in clauses, c
        for t in risk["test_ids"]:
            assert t in set(matrix_ids), t
        for code in risk["error_codes"]:
            assert code in contract["error_registry"]["codes"], code
    reg = contract["error_registry"]
    assert reg["code_count"] == len(reg["codes"]) == 105
    assert "invalid_contract_state" in reg["codes"]
    assert len(reg["historical_error_mapping"]) == 20
    for legacy, target in reg["historical_error_mapping"].items():
        assert isinstance(target, str) and target in reg["codes"], (legacy, target)
    for code, entry in reg["codes"].items():
        assert entry["stage"] in contract["failure_stages"], (code, entry["stage"])
        assert entry["reason_code"] == code and entry["reason_family"] == entry["stage"]
        assert entry["stability"] == "stable_v1_2" and entry["meaning"] and entry["defined_in"]
    assert set(contract["changes_from_v1_1"][i]["id"] for i in range(len(contract["changes_from_v1_1"]))) == {"C1","C2","C3","C4","C5","C6","C7"}
    assert contract["selftest"]["model_test_count"] == 51 and contract["selftest"]["invariant_count"] == 16
    assert contract["selftest"]["scored_checks"] == 67
    assert contract["selftest"]["production_validation"] is False and contract["selftest"]["acceptance"] is False
    assert "AUXILIARY" in " ".join(contract["selftest"]["auxiliary_gates"]).upper()
    assert contract["consistency_check"]["auxiliary_gate"] is True and contract["consistency_check"]["scored_check"] is False
    for test_item in [x for g in counts for x in contract["test_matrix"][g]]:
        for c in test_item["clause"]:
            assert c in clauses, (test_item["id"], c)


def main() -> int:
    print(LABEL)
    print("contract: memory_lifecycle_contract_v1_2.json (contract v1.2 candidate; PROPOSED/FROZEN-FOR-REVIEW; NOT implemented/M1 accepted)")
    contract = load_contract()
    CONTRACT_CACHE[:] = [contract]
    check_contract_structure(contract)
    registry = contract["error_registry"]["codes"]
    reserved = set(contract["error_registry"]["reserved_codes"])
    source_text = Path(__file__).read_text(encoding="utf-8")
    static_codes = set(re.findall(r'ModelError\("([a-z_][a-z0-9_]*)"', source_text))
    unregistered_static = static_codes - set(registry)
    if unregistered_static:
        raise AssertionError(f"selftest ModelError literals not in registry: {sorted(unregistered_static)}")
    failures: list[str] = []
    counts: dict[str, int] = {}
    expected_by_group: dict[str, list[str]] = {}
    for group in ("positive", "negative", "concurrency"):
        expected_by_group[group] = [item["id"] for item in contract["test_matrix"][group]]
    all_expected = [tid for group in expected_by_group for tid in expected_by_group[group]]
    if set(all_expected) != set(TESTS):
        raise AssertionError(f"model test ID mismatch: json={sorted(set(all_expected) - set(TESTS))} py={sorted(set(TESTS) - set(all_expected))}")
    expected_codes_by_test = contract["test_expected_error_codes"]
    for group in ("positive", "negative", "concurrency"):
        passes = 0
        for tid in expected_by_group[group]:
            OBSERVED_MODEL_ERROR_CODES.clear()
            failed = False
            try:
                TESTS[tid](contract)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{tid}: {type(exc).__name__}: {exc}")
                failed = True
            raised = set(OBSERVED_MODEL_ERROR_CODES)
            expected_codes = set(expected_codes_by_test[tid])
            unregistered = raised - set(registry)
            unexpected = raised - expected_codes
            missing_expected = bool(expected_codes) and not raised
            if unregistered:
                failures.append(f"{tid}: unregistered ModelError codes {sorted(unregistered)}")
                failed = True
            if unexpected:
                failures.append(f"{tid}: ModelError codes not in test_expected_error_codes {sorted(unexpected)}")
                failed = True
            if missing_expected:
                failures.append(f"{tid}: expected error code(s) {sorted(expected_codes)} but none raised")
                failed = True
            if not failed:
                passes += 1
        counts[group] = passes
    invariant_ids = [item["id"] for item in contract["invariants"]]
    if set(invariant_ids) != set(INVARIANT_CHECKS):
        raise AssertionError("invariant ID mismatch")
    inv_passes = 0
    for iid in invariant_ids:
        OBSERVED_MODEL_ERROR_CODES.clear()
        failed = False
        try:
            INVARIANT_CHECKS[iid](contract)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"INVARIANT {iid}: {type(exc).__name__}: {exc}")
            failed = True
        if OBSERVED_MODEL_ERROR_CODES - set(registry):
            failures.append(f"INVARIANT {iid}: unregistered ModelError codes {sorted(OBSERVED_MODEL_ERROR_CODES - set(registry))}")
            failed = True
        if not failed:
            inv_passes += 1
    counts["invariants"] = inv_passes
    total_expected = len(all_expected)
    total_passed = sum(counts[g] for g in ("positive", "negative", "concurrency"))
    inv_total = len(invariant_ids)
    scored_total = total_expected + inv_total
    scored_passed = total_passed + inv_passes
    print(SCORED_LABEL)
    print(f"model tests: {total_passed}/{total_expected} passed (positive {counts['positive']}/{len(expected_by_group['positive'])}, negative {counts['negative']}/{len(expected_by_group['negative'])}, concurrency {counts['concurrency']}/{len(expected_by_group['concurrency'])})")
    print(f"invariant checks: {inv_passes}/{inv_total} passed")
    print(f"TOTAL SCORED CHECKS: {scored_passed}/{scored_total} passed, {len(failures)} failed (model tests + invariants only)")
    triggered = set(static_codes) | {c for codes in expected_codes_by_test.values() for c in codes}
    untriggered = sorted(set(registry) - triggered)
    unclassified = sorted(set(untriggered) - reserved)
    extra_reserved = sorted(reserved - set(registry))
    registry_failures: list[str] = []
    if unclassified:
        registry_failures.append(f"defined_but_never_triggered unclassified: {unclassified}")
    if extra_reserved:
        registry_failures.append(f"reserved codes not in registry: {extra_reserved}")
    print(f"AUXILIARY REGISTRY GATE (NOT a scored check; NOT production validation): codes={len(registry)}, static_literals={len(static_codes)}, triggered={len(triggered)}, defined_but_never_triggered={untriggered}, reserved={sorted(reserved)}, unclassified={unclassified}")
    if registry_failures:
        print("AUXILIARY REGISTRY GATE: FAIL — " + "; ".join(registry_failures))
    else:
        print("AUXILIARY REGISTRY GATE: PASS (definition uniqueness/stage/stability/legacy mapping/reserved classification; NOT added to scored checks)")
    if failures:
        for failure in failures:
            print(f"FAILURE {failure}")
        print("RESULT: CONTRACT MODEL SELFTEST ONLY — SCORED FAILURES PRESENT (NOT production validation, NOT a fix, NOT M1 acceptance)")
        return 1
    if registry_failures:
        for failure in registry_failures:
            print(f"AUXILIARY FAILURE {failure}")
        print("RESULT: CONTRACT MODEL SELFTEST ONLY — SCORED CHECKS PASSED BUT AUXILIARY REGISTRY GATE FAILED (NOT production validation)")
        return 1
    print(f"RESULT: CONTRACT MODEL SELFTEST ONLY — ALL {scored_passed}/{scored_total} SCORED CHECKS PASSED + AUXILIARY REGISTRY GATE PASSED (NOT production validation, NOT a fix, NOT M1 acceptance)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
