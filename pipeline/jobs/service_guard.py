"""Jobs Service Guard: trusted authorization, durable claim/intent, reconciliation.

This is the minimal D1-D7 implementation authorized by M1 on 2026-12-24. It is
deliberately not a production trust root, signing authority, Release gate, or
exactly-once proof. All production-reachable execution must enter through the
public execute_s1_job wrapper built here; caller-supplied approval/boolean/
TrustContext/purpose/epoch inputs are never trusted.
"""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.jobs import execution_approval, s1_service
from pipeline.jobs.canonical import canonical_json, sha256_hex
from pipeline.jobs.service_guard_store import (
    ClaimConflict,
    ServiceGuardStoreError,
    SQLiteClaimStore,
    read_store_snapshot_readonly,
)

PURPOSE = "execute_s1"
SERVICE_GUARD_POLICY_VERSION = "D-04-service-guard-v1"
BINDING_DOMAIN = "Rw2JobExecutionBindingV1"
INTENT_DOMAIN = "Rw2ApplyIntentV1"
DEFAULT_LEASE_TTL_S = 300
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_JOB_ID = re.compile(r"^tsk_[a-f0-9]{16,24}$")
_ALLOWED_OPERATOR_ACTIONS = {
    "manual_reconcile",
    "revoke_approval",
    "register_approval",
    "migrate_approval",
    "supersede_approval",
}
_MAX_OPERATOR_FILE_BYTES = 256 * 1024


class ServiceGuardError(RuntimeError):
    """A guard denial or post-intent uncertain outcome; no success result."""

    exit_code = 2

    def __init__(
        self,
        code: str,
        *,
        reason_codes: list[str] | None = None,
        detail: str = "",
        claim: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(detail or code)
        self.code = code
        self.reason_codes = list(dict.fromkeys(reason_codes or [code]))
        self.detail = detail or code
        self.claim = claim

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": "service_guard",
            "code": self.code,
            "reason_codes": self.reason_codes,
        }
        if isinstance(self.claim, dict):
            payload["claim"] = {
                key: self.claim.get(key)
                for key in (
                    "job_id",
                    "claim_id",
                    "state",
                    "version",
                    "fencing_token",
                    "owner_id",
                    "operation_id",
                    "idempotency_key",
                    "approval_version",
                    "revocation_epoch",
                    "reason_codes",
                    "updated_at",
                )
                if key in self.claim
            }
        return payload


class GuardAuthorizationError(ServiceGuardError):
    """Authorization was missing, invalid, revoked, expired, or mismatched."""


class GuardConflictError(ServiceGuardError):
    """A claim/intent/state transition conflicted; no second executor ran."""


class GuardQuarantinedError(ServiceGuardError):
    """Post-intent outcome is unknown/quarantined; never a PASS or auto-retry."""

    exit_code = 3

    def __init__(self, code: str = "quarantined", **kwargs: Any) -> None:
        kwargs.setdefault("reason_codes", [code])
        super().__init__(code, **kwargs)


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _sha_domain(domain: str, value: Any) -> str:
    return sha256_hex(domain + "\n" + canonical_json(value))


def _now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_ts(value: Any) -> int | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("timestamp must be a non-empty string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return int(parsed.timestamp())


# ---------------------------------------------------------------------------
# Execution binding (D1/D2)
# ---------------------------------------------------------------------------
def build_execution_binding(
    job: dict[str, Any],
    strategy: dict[str, Any],
    approval: dict[str, Any],
    approval_digest: str,
    *,
    revocation_epoch: int,
) -> dict[str, Any]:
    """Compute the full execution binding; all inputs come from persisted records."""
    if not isinstance(job, dict) or not _JOB_ID.fullmatch(str(job.get("job_id") or "")):
        raise GuardAuthorizationError("binding_invalid", reason_codes=["job_id_invalid"])
    if not isinstance(strategy, dict):
        raise GuardAuthorizationError("binding_invalid", reason_codes=["strategy_invalid"])
    if not isinstance(approval, dict) or not _is_sha(approval_digest):
        raise GuardAuthorizationError("binding_invalid", reason_codes=["approval_invalid"])
    if not isinstance(revocation_epoch, int) or revocation_epoch < 0:
        raise GuardAuthorizationError("binding_invalid", reason_codes=["revocation_epoch_invalid"])

    provenance = job.get("provenance") if isinstance(job.get("provenance"), dict) else {}
    binary = job.get("binary") if isinstance(job.get("binary"), dict) else {}
    contract = job.get("contract") if isinstance(job.get("contract"), dict) else {}
    cases = job.get("cases") if isinstance(job.get("cases"), dict) else {}
    request = job.get("request") if isinstance(job.get("request"), dict) else {}
    admission = job.get("admission") if isinstance(job.get("admission"), dict) else {}
    execution = job.get("execution") if isinstance(job.get("execution"), dict) else {}

    required = {
        "binary_sha256": binary.get("sha256"),
        "contract_sha256": contract.get("sha256"),
        "case_set_sha256": cases.get("case_set_sha256"),
        "evidence_bundle_sha256": provenance.get("evidence_bundle_sha256"),
        "strategy_sha256": strategy.get("sha256"),
        "request_fingerprint": provenance.get("request_fingerprint"),
    }
    for key, value in required.items():
        if not _is_sha(value):
            raise GuardAuthorizationError("binding_invalid", reason_codes=[key + "_invalid"])
    if (
        provenance.get("binary_sha256") != binary.get("sha256")
        or provenance.get("contract_sha256") != contract.get("sha256")
        or provenance.get("case_set_sha256") != cases.get("case_set_sha256")
    ):
        raise GuardAuthorizationError(
            "binding_invalid", reason_codes=["provenance_binding_mismatch"]
        )
    try:
        descriptor = {
            "artifact_ref": strategy["artifact_ref"],
            "size": strategy["size"],
            "sha256": strategy["sha256"],
            "schema": strategy["schema"],
        }
        if set(strategy) != set(descriptor):
            raise ValueError("unexpected strategy descriptor keys")
    except (KeyError, TypeError, ValueError) as exc:
        raise GuardAuthorizationError(
            "binding_invalid", reason_codes=["strategy_descriptor_invalid"]
        ) from exc

    repair_backend = request.get("repair_backend")
    execution_backend = request.get("execution_backend")
    backend_params = (
        request.get("backend_params") if isinstance(request.get("backend_params"), dict) else {}
    )
    if (
        not isinstance(repair_backend, str)
        or not repair_backend
        or not isinstance(execution_backend, str)
        or not execution_backend
    ):
        raise GuardAuthorizationError(
            "binding_invalid", reason_codes=["environment_backend_invalid"]
        )
    if not isinstance(admission.get("policy_version"), str) or not admission["policy_version"]:
        raise GuardAuthorizationError(
            "binding_invalid", reason_codes=["admission_policy_version_invalid"]
        )

    approval_expires_at = approval.get("expires_at_utc", approval.get("expires_at"))
    if approval_expires_at is not None:
        try:
            _parse_ts(approval_expires_at)
        except (TypeError, ValueError) as exc:
            raise GuardAuthorizationError(
                "binding_invalid", reason_codes=["approval_expiry_invalid"]
            ) from exc

    environment = {
        "repair_backend": repair_backend,
        "execution_backend": execution_backend,
        "backend_params": backend_params,
        "execution": execution,
    }
    oracle = {
        "profile": "OracleExitV1",
        "contract_id": contract.get("contract_id"),
        "criteria_source": contract.get("criteria_source"),
        "stated_criteria": contract.get("stated_criteria"),
        "schema_version": contract.get("schema_version"),
    }
    capability = {
        "repair_backend": repair_backend,
        "execution_backend": execution_backend,
        "backend_params": backend_params,
        "admission_policy_version": admission.get("policy_version"),
        "capability_profile_present": isinstance(request.get("capability_profile"), dict),
        "capability_profile": request.get("capability_profile")
        if isinstance(request.get("capability_profile"), dict)
        else None,
    }
    intent_scope = {
        "purpose": PURPOSE,
        "job_id": job["job_id"],
        "strategy_sha256": strategy["sha256"],
        "forbid_auto_retry_post_intent": True,
        "at_most_once_dispatch": True,
    }
    binding: dict[str, Any] = {
        "schema_version": "Rw2ExecutionBindingV1",
        "purpose": PURPOSE,
        "job_id": job["job_id"],
        "request_fingerprint": provenance["request_fingerprint"],
        "binary_sha256": binary["sha256"],
        "contract_sha256": contract["sha256"],
        "case_set_sha256": cases["case_set_sha256"],
        "evidence_bundle_sha256": provenance["evidence_bundle_sha256"],
        "strategy_descriptor": descriptor,
        "strategy_sha256": strategy["sha256"],
        "strategy_descriptor_sha256": _sha_domain("Rw2StrategyDescriptorV1", descriptor),
        "approval_record_sha256": sha256_hex(canonical_json(approval)),
        "approval_binding_sha256": approval_digest,
        "approval_version": approval_digest,
        "approval_expires_at": approval_expires_at,
        "policy_version": _sha_domain(
            "Rw2PolicyBindingV1",
            {
                "admission_policy_version": admission["policy_version"],
                "service_guard_policy": SERVICE_GUARD_POLICY_VERSION,
            },
        ),
        "revocation_epoch": revocation_epoch,
        "environment": environment,
        "environment_sha256": _sha_domain("Rw2EnvironmentBindingV1", environment),
        "oracle": oracle,
        "oracle_binding_sha256": _sha_domain("Rw2OracleBindingV1", oracle),
        "capability": capability,
        "capability_binding_sha256": _sha_domain("Rw2CapabilityBindingV1", capability),
        "intent_scope": intent_scope,
        "intent_scope_sha256": _sha_domain("Rw2IntentScopeV1", intent_scope),
    }
    binding["binding_sha256"] = _sha_domain(BINDING_DOMAIN, binding)
    return binding


# ---------------------------------------------------------------------------
# Trusted authorization provider (D1/D2)
# ---------------------------------------------------------------------------
class PersistedTaskAuthorizationProvider:
    """Trusted Jobs-owned provider reading the canonical persisted Task approval.

    Caller JSON approval, approved booleans, TrustContext objects, caller
    purposes, and caller epochs are never accepted by this provider. Current
    non-production authority is the canonical persisted human approval. No
    production signing key or trust root is generated or implied.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        validator: Callable[..., dict[str, Any]] | None = None,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.var_root = self.root / "var"
        self._validator = validator or execution_approval.validate_execute_approval
        self._clock = clock or (lambda: int(time.time()))

    def authorize(
        self,
        job: dict[str, Any],
        strategy: dict[str, Any],
        *,
        revocation_epoch: int,
        now: int | None = None,
    ) -> dict[str, Any]:
        now = self._clock() if now is None else now
        approval, digest, errors = execution_approval.load_persisted_approval(
            self.var_root, job, strategy
        )
        if errors or not isinstance(approval, dict) or not isinstance(digest, str):
            codes = list(errors) or ["authorization_required"]
            code = (
                "authorization_required"
                if any(item in {"approval_task_missing", "approval_required"} for item in codes)
                else "authorization_denied"
            )
            raise GuardAuthorizationError(code, reason_codes=codes)
        purpose = approval.get("purpose")
        if purpose is not None and purpose != PURPOSE:
            raise GuardAuthorizationError(
                "authorization_denied", reason_codes=["approval_purpose_mismatch"]
            )
        decision = self._validator(self.root, job, strategy, approval, digest)
        if not isinstance(decision, dict) or decision.get("valid") is not True:
            codes = (
                [
                    str(item)
                    for item in (decision.get("errors") if isinstance(decision, dict) else [])
                ]
                if isinstance(decision, dict)
                else []
            )
            code = (
                "authorization_required" if "approval_required" in codes else "authorization_denied"
            )
            raise GuardAuthorizationError(
                code,
                reason_codes=codes or ["approval_invalid"],
            )
        if decision.get("binding_digest") != digest:
            raise GuardAuthorizationError(
                "authorization_denied", reason_codes=["approval_binding_digest_mismatch"]
            )
        expires_raw = approval.get("expires_at_utc", approval.get("expires_at"))
        expiry = None
        if expires_raw is not None:
            try:
                expiry = _parse_ts(expires_raw)
            except (TypeError, ValueError) as exc:
                raise GuardAuthorizationError(
                    "authorization_denied", reason_codes=["approval_expiry_invalid"]
                ) from exc
            if now >= expiry:
                raise GuardAuthorizationError("approval_expired", reason_codes=["approval_expired"])
        binding = build_execution_binding(
            job, strategy, approval, digest, revocation_epoch=revocation_epoch
        )
        issuer = approval.get("approved_by") or approval.get("actor")
        return {
            "binding": binding,
            "approval": approval,
            "approval_record_sha256": binding["approval_record_sha256"],
            "approval_binding_sha256": digest,
            "approval_version": digest,
            "purpose": PURPOSE,
            "revocation_epoch": revocation_epoch,
            "issuer": issuer
            if isinstance(issuer, str) and issuer.strip()
            else "unattributed-persisted-approval",
            "issuer_attributed": isinstance(issuer, str) and bool(issuer.strip()),
            "expires_at": expires_raw,
            "expires_at_epoch": expiry,
        }


# ---------------------------------------------------------------------------
# Operator authorization file (manual reconcile / revoke)
# ---------------------------------------------------------------------------
def _read_small_regular_json(path: Path, *, root: Path, max_bytes: int) -> dict[str, Any] | None:
    try:
        parent_info = path.parent.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        ) from exc
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_directory_invalid"]
        )
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        )
    try:
        resolved = path.resolve(strict=True)
        if root.resolve() not in resolved.parents:
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_path_escape"]
            )
        data = resolved.read_text(encoding="utf-8")
        after = path.lstat()
    except GuardAuthorizationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        ) from exc
    if (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns) != (
        info.st_ino,
        info.st_dev,
        info.st_size,
        info.st_mtime_ns,
    ):
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_changed"]
        )
    try:
        parsed = json.loads(data)
    except json.JSONDecodeError as exc:
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        ) from exc
    if not isinstance(parsed, dict):
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        )
    return parsed


def resolve_operator_authorization(
    root: str | Path,
    *,
    actor: str,
    action: str,
    job_id: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Resolve an owner-provisioned operator authorization; absent denies all.

    T1-D1 strict mode: every entry is shape/time/id validated, exactly one
    matching entry is required for the requested actor/action/job scope, and
    multiple matches fail closed as operator_authorization_ambiguous. There is
    no first-valid fallback.
    """
    root_path = Path(root).resolve()
    if (
        not isinstance(actor, str)
        or not actor.strip()
        or not isinstance(job_id, str)
        or not _JOB_ID.fullmatch(job_id)
    ):
        raise GuardAuthorizationError(
            "operator_unauthorized", reason_codes=["operator_request_invalid"]
        )
    if action not in _ALLOWED_OPERATOR_ACTIONS:
        raise GuardAuthorizationError(
            "operator_unauthorized", reason_codes=["operator_action_invalid"]
        )
    now = int(time.time()) if now is None else now
    if not isinstance(now, int) or isinstance(now, bool):
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_time_invalid"]
        )
    path = root_path / "var" / "jobs" / "operator-authorizations.json"
    document = _read_small_regular_json(path, root=root_path, max_bytes=_MAX_OPERATOR_FILE_BYTES)
    if document is None:
        raise GuardAuthorizationError(
            "operator_unauthorized", reason_codes=["operator_authorization_missing"]
        )
    if document.get("schema_version") != "OperatorAuthorizationV1" or not isinstance(
        document.get("authorizations"), list
    ):
        raise GuardAuthorizationError(
            "operator_authorization_invalid", reason_codes=["operator_file_invalid"]
        )
    matches: list[tuple[dict[str, Any], int | None, int, str]] = []
    for entry in document["authorizations"]:
        if not isinstance(entry, dict):
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_entry_invalid"]
            )
        entry_actor = entry.get("actor")
        actions = entry.get("actions")
        job_ids = entry.get("job_ids")
        if (
            not isinstance(entry_actor, str)
            or not entry_actor.strip()
            or not isinstance(actions, list)
            or not all(isinstance(item, str) for item in actions)
            or not isinstance(job_ids, list)
            or not all(isinstance(item, str) for item in job_ids)
        ):
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_entry_invalid"]
            )
        try:
            not_before = (
                _parse_ts(entry.get("not_before_utc"))
                if entry.get("not_before_utc") is not None
                else None
            )
            valid_until = _parse_ts(entry.get("valid_until_utc"))
        except (TypeError, ValueError) as exc:
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_time_invalid"]
            ) from exc
        if valid_until is None:
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_time_invalid"]
            )
        auth_id = entry.get("authorization_id")
        if not isinstance(auth_id, str) or not auth_id.strip():
            raise GuardAuthorizationError(
                "operator_authorization_invalid", reason_codes=["operator_id_invalid"]
            )
        if entry_actor.strip() != actor.strip():
            continue
        if action not in actions:
            continue
        if job_id not in job_ids and "*" not in job_ids:
            continue
        matches.append((entry, not_before, valid_until, auth_id.strip()))
    if not matches:
        raise GuardAuthorizationError(
            "operator_unauthorized", reason_codes=["operator_not_authorized"]
        )
    if len(matches) > 1:
        raise GuardAuthorizationError(
            "operator_authorization_ambiguous", reason_codes=["operator_multiple_matches"]
        )
    entry, not_before, valid_until, auth_id = matches[0]
    if now >= valid_until or (not_before is not None and now < not_before):
        raise GuardAuthorizationError(
            "operator_unauthorized", reason_codes=["operator_authorization_expired"]
        )
    return {
        "authorization_id": auth_id,
        "authorization_ref": "op_" + sha256_hex(canonical_json(entry)),
        "actor": actor.strip(),
        "action": action,
        "entry": entry,
    }


# ---------------------------------------------------------------------------
# Guard orchestration
# ---------------------------------------------------------------------------
class ServiceGuard:
    """Durable claim/authorize/intent/apply/terminal guard.

    Public production construction uses SQLiteClaimStore + the persisted Task
    approval provider only. Dependency injection exists for tests; no
    environment flag or production payload can disable the guard.
    """

    def __init__(
        self,
        root: str | Path,
        *,
        store: SQLiteClaimStore | None = None,
        provider: Any | None = None,
        clock: Callable[[], int] | None = None,
        owner_id: str | None = None,
        lease_ttl_s: int = DEFAULT_LEASE_TTL_S,
    ) -> None:
        self.root = Path(root).resolve()
        self.store = store or SQLiteClaimStore(self.root)
        self.provider = provider or PersistedTaskAuthorizationProvider(self.root, clock=clock)
        self._clock = clock or (lambda: int(time.time()))
        self._owner_id = owner_id
        self.lease_ttl_s = lease_ttl_s

    def _now(self) -> int:
        return int(self._clock())

    def _new_owner(self) -> str:
        return self._owner_id or ("worker_" + os.urandom(8).hex())

    def _store_error(
        self, exc: ServiceGuardStoreError, *, record: dict[str, Any] | None = None
    ) -> ServiceGuardError:
        if isinstance(exc, ClaimConflict):
            return GuardConflictError(exc.code, reason_codes=[exc.code], claim=exc.record or record)
        if exc.code in {"apply_unknown", "quarantined"}:
            return GuardQuarantinedError(exc.code, reason_codes=[exc.code], claim=record)
        return ServiceGuardError(exc.code, reason_codes=[exc.code], detail=exc.detail, claim=record)

    def _deny_if_approval_revoked(
        self, job_id: str, binding: dict[str, Any], *, record: dict[str, Any] | None = None
    ) -> None:
        try:
            revoked = self.store.approval_is_revoked(
                job_id,
                binding["approval_binding_sha256"],
                binding.get("approval_record_sha256"),
            )
        except ServiceGuardStoreError as exc:
            raise self._store_error(exc, record=record) from exc
        if revoked:
            if record is not None:
                self._release_quietly(record, reason="approval_revoked")
            raise GuardAuthorizationError(
                "approval_revoked", reason_codes=["approval_revoked"], claim=record
            )

    def _release_quietly(self, record: dict[str, Any], reason: str) -> None:
        try:
            self.store.release(
                record["job_id"],
                record["claim_id"],
                record["owner_id"],
                record["version"],
                record["fencing_token"],
                reason=reason,
                now=self._now(),
            )
        except Exception:
            pass

    def _mark_unknown_and_quarantine(self, record: dict[str, Any], reason: str) -> None:
        now = self._now()
        try:
            unknown = self.store.mark_unknown(
                record["job_id"],
                record["claim_id"],
                record["owner_id"],
                record["version"],
                record["fencing_token"],
                reason,
                now=now,
            )
        except Exception:
            return
        try:
            self.store.quarantine(
                record["job_id"],
                unknown["version"],
                unknown["fencing_token"],
                reason=reason,
                now=now,
            )
        except Exception:
            pass

    def execute(
        self,
        job: Any,
        strategy_artifact: Any,
        *,
        root: str | Path | None = None,
        out_dir: Any = None,
        strategy_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        effective_root = Path(root).resolve() if root is not None else self.root
        if effective_root != self.root:
            raise GuardAuthorizationError("invalid_request", reason_codes=["root_conflict"])
        job = s1_service._validated_job(job)
        strategy = s1_service._strategy_descriptor(strategy_artifact)
        job_id = job["job_id"]
        now = self._now()
        owner = self._new_owner()

        try:
            epoch = self.store.current_epoch(job_id)
            decision = self.provider.authorize(
                job,
                strategy,
                revocation_epoch=epoch,
                now=now,
            )
        except ServiceGuardError:
            raise
        except ServiceGuardStoreError as exc:
            raise self._store_error(exc) from exc

        binding = decision.get("binding") if isinstance(decision, dict) else None
        if not isinstance(binding, dict) or binding.get("job_id") != job_id:
            raise GuardAuthorizationError(
                "binding_invalid", reason_codes=["provider_binding_invalid"]
            )
        if binding.get("purpose") != PURPOSE or binding.get("revocation_epoch") != epoch:
            raise GuardAuthorizationError(
                "binding_invalid", reason_codes=["provider_binding_mismatch"]
            )
        if not _is_sha(binding.get("binding_sha256")):
            raise GuardAuthorizationError(
                "binding_invalid", reason_codes=["provider_binding_sha_invalid"]
            )
        if (
            binding.get("strategy_sha256") != strategy["sha256"]
            or binding.get("request_fingerprint") != job["provenance"]["request_fingerprint"]
        ):
            raise GuardAuthorizationError(
                "binding_invalid", reason_codes=["provider_binding_mismatch"]
            )
        self._deny_if_approval_revoked(job_id, binding)

        # T1 Option A strict: a pre-existing SQLite APPROVED record matching this
        # exact binding/record/version/expiry/current epoch must already exist
        # before recovery/claim/intent/Apply. No implicit bootstrap/registration
        # occurs in execute; missing/expired/revoked/superseded/mismatched rows
        # fail closed with Apply=0.
        try:
            self.store.require_active_approval(binding, now=now)
        except ServiceGuardStoreError as exc:
            if exc.code in {
                "authorization_revoked",
                "approval_revoked",
                "approval_expired",
                "approval_superseded",
                "approval_not_registered",
                "approval_invalid",
                "approval_binding_mismatch",
                "approval_revision_mismatch",
                "binding_mismatch",
            }:
                code = {
                    "approval_expired": "approval_expired",
                    "approval_not_registered": "authorization_required",
                }.get(exc.code)
                if code is None:
                    code = (
                        "authorization_revoked"
                        if exc.code
                        in {"authorization_revoked", "approval_revoked", "approval_superseded"}
                        else "authorization_denied"
                    )
                raise GuardAuthorizationError(code, reason_codes=[exc.code]) from exc
            raise self._store_error(exc) from exc

        # Recovery runs only after successful authorization and binding
        # validation, so an unauthorized/duplicate caller cannot mutate or
        # quarantine another worker's active claim. recover itself only
        # quarantines lease-expired post-intent residue.
        try:
            self.store.recover(job_id, now=now)
        except ServiceGuardStoreError as exc:
            raise self._store_error(exc) from exc

        try:
            record = self.store.acquire(
                binding,
                owner_id=owner,
                lease_ttl_s=self.lease_ttl_s,
                now=now,
            )
        except ServiceGuardStoreError as exc:
            # D3 allows a repeated submission to return the existing terminal
            # state. Return the stored outcome only when the terminal claim is
            # bound to the exact same authorized binding; never re-Apply.
            if (
                isinstance(exc, ClaimConflict)
                and isinstance(exc.record, dict)
                and exc.record.get("state") == "TERMINAL"
                and exc.record.get("binding_sha256") == binding["binding_sha256"]
                and isinstance(exc.record.get("outcome_json"), str)
                and isinstance(exc.record.get("outcome_sha256"), str)
            ):
                try:
                    existing = json.loads(exc.record["outcome_json"])
                except json.JSONDecodeError:
                    existing = None
                if (
                    isinstance(existing, dict)
                    and sha256_hex(canonical_json(existing)) == exc.record["outcome_sha256"]
                ):
                    return existing
            raise self._store_error(exc) from exc

        # Input preparation and verification happen after authorization+claim,
        # before durable intent; failures release the no-intent claim.
        try:
            context = s1_service.prepare_context(
                job,
                strategy_artifact,
                root=self.root,
                strategy_bytes=strategy_bytes,
            )
        except Exception as exc:
            self._release_quietly(record, reason=getattr(exc, "code", "input_prepare_failed"))
            raise

        try:
            s1_service._verify_inputs(job, context, self.root, strategy_bytes=strategy_bytes)
        except Exception:
            self._release_quietly(record, reason="input_integrity_failed")
            try:
                return s1_service._input_integrity_result(context)
            except Exception as exc:
                raise ServiceGuardError(
                    "input_integrity_failed", reason_codes=["input_integrity_failed"], claim=record
                ) from exc

        # Re-validate canonical approval and revocation epoch immediately before
        # the linearization point. Revocation before intent blocks Apply.
        try:
            epoch2 = self.store.current_epoch(job_id)
            decision2 = self.provider.authorize(
                job,
                strategy,
                revocation_epoch=epoch2,
                now=self._now(),
            )
        except ServiceGuardError:
            self._release_quietly(record, reason="authorization_changed")
            raise
        except ServiceGuardStoreError as exc:
            self._release_quietly(record, reason="store_error_before_intent")
            raise self._store_error(exc, record=record) from exc

        binding2 = decision2.get("binding") if isinstance(decision2, dict) else None
        if (
            not isinstance(binding2, dict)
            or binding2.get("binding_sha256") != binding["binding_sha256"]
        ):
            self._release_quietly(record, reason="authorization_binding_changed")
            raise GuardAuthorizationError(
                "authorization_denied", reason_codes=["authorization_binding_changed"], claim=record
            )
        self._deny_if_approval_revoked(job_id, binding, record=record)

        operation_id = (
            "op_"
            + sha256_hex(
                "Rw2OperationV1\n"
                + canonical_json(
                    {
                        "job_id": job_id,
                        "binding_sha256": binding["binding_sha256"],
                        "strategy_sha256": strategy["sha256"],
                    }
                )
            )[:24]
        )
        idempotency_key = (
            "idem_"
            + sha256_hex(
                "Rw2IdempotencyV1\n"
                + canonical_json(
                    {
                        "job_id": job_id,
                        "binding_sha256": binding["binding_sha256"],
                        "strategy_sha256": strategy["sha256"],
                    }
                )
            )[:32]
        )
        attempt_id = (
            "att_"
            + sha256_hex(
                "Rw2AttemptV1\n"
                + canonical_json(
                    {
                        "job_id": job_id,
                        "claim_id": record["claim_id"],
                        "fencing_token": record["fencing_token"],
                    }
                )
            )[:24]
        )
        intent = {
            "schema_version": "Rw2ApplyIntentV1",
            "purpose": PURPOSE,
            "job_id": job_id,
            "claim_id": record["claim_id"],
            "owner_id": record["owner_id"],
            "fencing_token": record["fencing_token"],
            "binding_sha256": binding["binding_sha256"],
            "approval_record_sha256": binding["approval_record_sha256"],
            "approval_binding_sha256": binding["approval_binding_sha256"],
            "approval_version": binding["approval_version"],
            "approval_revision": record["approval_revision"],
            "approval_expires_at": binding.get("approval_expires_at"),
            "revocation_epoch": binding["revocation_epoch"],
            "strategy_sha256": strategy["sha256"],
            "request_fingerprint": binding["request_fingerprint"],
            "binary_sha256": binding["binary_sha256"],
            "contract_sha256": binding["contract_sha256"],
            "case_set_sha256": binding["case_set_sha256"],
            "environment_sha256": binding["environment_sha256"],
            "oracle_binding_sha256": binding["oracle_binding_sha256"],
            "capability_binding_sha256": binding["capability_binding_sha256"],
            "intent_scope_sha256": binding["intent_scope_sha256"],
            "operation_id": operation_id,
            "idempotency_key": idempotency_key,
            "attempt_id": attempt_id,
            "at_most_once_dispatch": True,
            "auto_retry": False,
        }
        try:
            record = self.store.record_intent(
                job_id,
                record["claim_id"],
                record["owner_id"],
                record["version"],
                record["fencing_token"],
                intent,
                now=self._now(),
            )
        except ServiceGuardStoreError as exc:
            if exc.code in {
                "authorization_revoked",
                "approval_revoked",
                "approval_superseded",
                "approval_binding_mismatch",
                "approval_revision_mismatch",
                "binding_mismatch",
            }:
                self._release_quietly(record, reason=exc.code)
                raise GuardAuthorizationError(
                    "authorization_revoked"
                    if exc.code in {
                        "authorization_revoked",
                        "approval_revoked",
                        "approval_superseded",
                        "approval_binding_mismatch",
                        "approval_revision_mismatch",
                    }
                    else "authorization_denied",
                    reason_codes=[exc.code],
                    claim=record,
                ) from exc
            if exc.code == "approval_expired":
                self._release_quietly(record, reason="approval_expired")
                raise GuardAuthorizationError(
                    "approval_expired", reason_codes=[exc.code], claim=record
                ) from exc
            if exc.code in {"approval_not_registered", "approval_invalid"}:
                self._release_quietly(record, reason=exc.code)
                raise GuardAuthorizationError(
                    "authorization_required"
                    if exc.code == "approval_not_registered"
                    else "authorization_denied",
                    reason_codes=[exc.code],
                    claim=record,
                ) from exc
            if isinstance(exc, ClaimConflict) and exc.code in {"claim_expired"}:
                self._release_quietly(record, reason="claim_expired")
                raise self._store_error(exc, record=record) from exc
            raise self._store_error(exc, record=record) from exc

        # From here the intent is durable: no auto rollback, no auto retry.
        try:
            record = self.store.mark_applying(
                job_id,
                record["claim_id"],
                record["owner_id"],
                record["version"],
                record["fencing_token"],
                now=self._now(),
            )
        except ServiceGuardStoreError as exc:
            try:
                self.store.quarantine(
                    job_id,
                    record["version"],
                    record["fencing_token"],
                    reason="apply_start_failed",
                    now=self._now(),
                )
            except Exception:
                pass
            raise GuardQuarantinedError(
                "apply_unknown",
                reason_codes=["apply_start_failed"],
                claim=record,
            ) from exc

        try:
            result = s1_service._execute_prepared(
                job,
                context,
                self.root,
                out_dir=out_dir,
                strategy_bytes=strategy_bytes,
            )
        except Exception as exc:
            self._mark_unknown_and_quarantine(record, "executor_exception")
            raise GuardQuarantinedError(
                "apply_unknown",
                reason_codes=["executor_exception"],
                claim=record,
            ) from exc

        execution = result.get("execution") if isinstance(result, dict) else None
        if not isinstance(execution, dict) or execution.get("status") != "completed":
            self._mark_unknown_and_quarantine(record, "executor_failed_after_intent")
            raise GuardQuarantinedError(
                "apply_unknown",
                reason_codes=["executor_failed_after_intent"],
                claim=record,
            )
        bindings = result.get("bindings") if isinstance(result, dict) else None
        candidate_sha = bindings.get("candidate_sha256") if isinstance(bindings, dict) else None
        if not _is_sha(candidate_sha):
            self._mark_unknown_and_quarantine(record, "outcome_binding_invalid")
            raise GuardQuarantinedError(
                "apply_unknown",
                reason_codes=["outcome_binding_invalid"],
                claim=record,
            )

        try:
            committed = self.store.record_commit(
                job_id,
                record["claim_id"],
                record["owner_id"],
                record["version"],
                record["fencing_token"],
                candidate_sha,
                result,
                now=self._now(),
            )
        except ServiceGuardStoreError as exc:
            self._mark_unknown_and_quarantine(record, "outcome_commit_failed")
            raise self._store_error(exc, record=record) from exc

        try:
            terminal = self.store.finalize_terminal(
                job_id,
                committed["claim_id"],
                committed["owner_id"],
                committed["version"],
                committed["fencing_token"],
                now=self._now(),
            )
        except ServiceGuardStoreError as exc:
            # COMMITTED with a stored outcome may be safely recovered to
            # TERMINAL (no Apply); otherwise fail closed without returning success.
            try:
                recovered = self.store.recover(job_id, now=self._now())
            except Exception:
                recovered = None
            if isinstance(recovered, dict) and recovered.get("state") == "TERMINAL":
                return result
            raise self._store_error(exc, record=committed) from exc
        if terminal.get("state") != "TERMINAL":
            raise ServiceGuardError("terminal_not_reached", claim=terminal)
        return result

    def status(self, job_id: str) -> dict[str, Any] | None:
        try:
            return self.store.get(job_id)
        except ServiceGuardStoreError as exc:
            raise self._store_error(exc) from exc


def execute_guarded_s1_job(
    job: Any,
    strategy_artifact: Any,
    *,
    root: str | Path,
    out_dir: Any = None,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Single public production entry for the guarded Jobs service."""
    guard = ServiceGuard(root)
    return guard.execute(
        job,
        strategy_artifact,
        root=root,
        out_dir=out_dir,
        strategy_bytes=strategy_bytes,
    )


def manual_reconcile(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    resolution: str,
    evidence_digest: str,
    expected_version: int,
    expected_token: int,
    now: int | None = None,
) -> dict[str, Any]:
    now = int(time.time()) if now is None else now
    authorization = resolve_operator_authorization(
        root,
        actor=actor,
        action="manual_reconcile",
        job_id=job_id,
        now=now,
    )
    store = SQLiteClaimStore(root)
    try:
        return store.manual_reconcile(
            job_id,
            actor=actor,
            resolution=resolution,
            evidence_digest=evidence_digest,
            expected_version=expected_version,
            expected_token=expected_token,
            authorization_ref=authorization["authorization_ref"],
            now=now,
        )
    except ServiceGuardStoreError as exc:
        if isinstance(exc, ClaimConflict):
            raise GuardConflictError(exc.code, reason_codes=[exc.code], claim=exc.record) from exc
        raise ServiceGuardError(exc.code, reason_codes=[exc.code], detail=exc.detail) from exc


def _approval_revocation_targets(root: str | Path, job_id: str) -> tuple[str, str]:
    """Read the current canonical persisted approval digest to revoke it.

    Revocation must name the exact approval binding it invalidates; if no
    canonical approval exists, there is nothing to revoke and the operation
    fails closed rather than silently pre-authorizing a later approval.
    """
    root_path = Path(root).resolve()
    if not _JOB_ID.fullmatch(str(job_id or "")):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    tasks_dir = root_path / "var" / "tasks"
    path = tasks_dir / (job_id + ".json")
    try:
        tasks_info = tasks_dir.lstat()
    except FileNotFoundError as exc:
        raise GuardAuthorizationError(
            "approval_task_missing", reason_codes=["approval_task_missing"]
        ) from exc
    except OSError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if stat.S_ISLNK(tasks_info.st_mode) or not stat.S_ISDIR(tasks_info.st_mode):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise GuardAuthorizationError(
            "approval_task_missing", reason_codes=["approval_task_missing"]
        ) from exc
    except OSError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    try:
        resolved = path.resolve(strict=True)
        if root_path not in resolved.parents:
            raise GuardAuthorizationError(
                "approval_task_invalid", reason_codes=["approval_task_invalid"]
            )
        raw = resolved.read_text(encoding="utf-8")
        after = path.lstat()
    except GuardAuthorizationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns) != (
        info.st_ino,
        info.st_dev,
        info.st_size,
        info.st_mtime_ns,
    ):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_changed"]
        )
    try:
        task = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if not isinstance(task, dict) or task.get("id") != job_id:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    approval = task.get("approval")
    digest = task.get("review_binding_digest")
    if (
        not isinstance(approval, dict)
        or not isinstance(digest, str)
        or not _is_sha(digest)
        or approval.get("binding_digest") != digest
        or approval.get("approved") is not True
    ):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    return sha256_hex(canonical_json(approval)), digest


def revoke_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    now: int | None = None,
) -> dict[str, Any]:
    now = int(time.time()) if now is None else now
    authorization = resolve_operator_authorization(
        root,
        actor=actor,
        action="revoke_approval",
        job_id=job_id,
        now=now,
    )
    store = SQLiteClaimStore(root)
    try:
        active = store.active_approval(job_id)
        if active is not None:
            # Registered approvals are revoked solely from the SQLite authority;
            # Task JSON is never consulted once a row exists.
            epoch = store.revoke(
                job_id,
                actor=actor,
                reason=reason,
                evidence_digest=evidence_digest,
                now=now,
            )
        else:
            if store.has_any_approval(job_id):
                raise ServiceGuardStoreError(
                    "approval_not_active", "no active registered approval to revoke"
                )
            # Legacy unregistered bootstrap: canonical validation of the old
            # Task yields an exact revocation tombstone. This path is never
            # used after any approvals row exists.
            record_sha256, binding_sha256 = _approval_revocation_targets(root, job_id)
            epoch = store.revoke(
                job_id,
                actor=actor,
                reason=reason,
                evidence_digest=evidence_digest,
                now=now,
                revoked_approval_binding_sha256=binding_sha256,
                revoked_approval_record_sha256=record_sha256,
            )
    except ServiceGuardStoreError as exc:
        raise ServiceGuardError(exc.code, reason_codes=[exc.code], detail=exc.detail) from exc
    return {
        "job_id": job_id,
        "revocation_epoch": epoch,
        "authorization_ref": authorization["authorization_ref"],
    }
# ---------------------------------------------------------------------------
# T1 explicit approval registration / legacy migration / read-only status
# ---------------------------------------------------------------------------
_T1_CHANNELS = {
    "cli_register_approval",
    "cli_migrate_approval",
    "jobs_api_register_approval",
    "jobs_api_migrate_approval",
}
_T1_MAX_TASK_BYTES = 1024 * 1024


def _t1_service_error(exc: ServiceGuardStoreError) -> ServiceGuardError:
    return ServiceGuardError(exc.code, reason_codes=[exc.code], detail=exc.detail)


def _t1_iso_utc(now: int) -> str:
    return datetime.fromtimestamp(now, UTC).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z"
    )


def _t1_check_channel(channel: Any) -> str:
    if channel not in _T1_CHANNELS:
        raise GuardAuthorizationError(
            "invalid_request", reason_codes=["registration_channel_invalid"]
        )
    return str(channel)


def _t1_validate_reason_evidence(reason: Any, evidence_digest: Any) -> tuple[str, str]:
    if not isinstance(reason, str) or not reason.strip():
        raise GuardAuthorizationError("invalid_request", reason_codes=["reason_required"])
    if not _is_sha(evidence_digest):
        raise GuardAuthorizationError(
            "invalid_request", reason_codes=["evidence_digest_invalid"]
        )
    return reason.strip(), evidence_digest


def _t1_validate_now(now: Any) -> int:
    if now is None:
        return int(time.time())
    if not isinstance(now, int) or isinstance(now, bool):
        raise GuardAuthorizationError("invalid_request", reason_codes=["now_invalid"])
    return now


def _t1_audit_meta(
    source: str,
    *,
    actor: str,
    authorization: dict[str, Any],
    evidence_digest: str,
    reason: str,
    registration_channel: str,
) -> dict[str, str]:
    return {
        "source": source,
        "actor": actor.strip(),
        "authorization_ref": authorization["authorization_ref"],
        "authorization_id": authorization["authorization_id"],
        "evidence_digest": evidence_digest,
        "reason": reason,
        "registration_channel": registration_channel,
    }


def _t1_read_task_record(
    root: str | Path, job_id: Any
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    """Read and shape-check var/tasks/<job_id>.json without writing anything."""
    root_path = Path(root).resolve()
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    tasks_dir = root_path / "var" / "tasks"
    try:
        tasks_info = tasks_dir.lstat()
    except FileNotFoundError as exc:
        raise GuardAuthorizationError(
            "approval_task_missing", reason_codes=["approval_task_missing"]
        ) from exc
    except OSError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if stat.S_ISLNK(tasks_info.st_mode) or not stat.S_ISDIR(tasks_info.st_mode):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    path = tasks_dir / (job_id + ".json")
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise GuardAuthorizationError(
            "approval_task_missing", reason_codes=["approval_task_missing"]
        ) from exc
    except OSError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if (
        stat.S_ISLNK(info.st_mode)
        or not stat.S_ISREG(info.st_mode)
        or info.st_size > _T1_MAX_TASK_BYTES
    ):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    try:
        resolved = path.resolve(strict=True)
        if tasks_dir.resolve() not in resolved.parents:
            raise GuardAuthorizationError(
                "approval_task_invalid", reason_codes=["approval_task_invalid"]
            )
        raw = resolved.read_text(encoding="utf-8")
        after = path.lstat()
    except GuardAuthorizationError:
        raise
    except (OSError, UnicodeDecodeError) as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns) != (
        info.st_ino,
        info.st_dev,
        info.st_size,
        info.st_mtime_ns,
    ):
        raise GuardAuthorizationError(
            "approval_task_changed", reason_codes=["approval_task_changed"]
        )
    try:
        task = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        ) from exc
    if not isinstance(task, dict) or task.get("id") != job_id:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    job = task.get("repair_job")
    strategy = task.get("strategy_artifact")
    approval = task.get("approval")
    digest = task.get("review_binding_digest")
    if (
        not isinstance(job, dict)
        or not isinstance(strategy, dict)
        or not isinstance(approval, dict)
        or not isinstance(digest, str)
        or not _is_sha(digest)
    ):
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_invalid"]
        )
    if job.get("job_id") != job_id or approval.get("job_id") != job_id:
        raise GuardAuthorizationError(
            "approval_task_invalid", reason_codes=["approval_task_job_mismatch"]
        )
    if approval.get("approved") is not True:
        raise GuardAuthorizationError(
            "approval_required", reason_codes=["approval_required"]
        )
    if "purpose" in approval and approval.get("purpose") != PURPOSE:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_purpose_mismatch"]
        )
    if "binding_digest" in approval and approval.get("binding_digest") != digest:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_binding_mismatch"]
        )
    if (
        "strategy_sha256" in approval
        and approval.get("strategy_sha256") != strategy.get("sha256")
    ):
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_strategy_mismatch"]
        )
    fingerprint = (job.get("provenance") or {}).get("request_fingerprint")
    if (
        "job_request_fingerprint" in approval
        and approval.get("job_request_fingerprint") != fingerprint
    ):
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_fingerprint_mismatch"]
        )
    return job, strategy, approval, digest


def _t1_validate_task_approval(
    root: str | Path,
    job: dict[str, Any],
    strategy: dict[str, Any],
    approval: dict[str, Any],
    digest: str,
) -> list[str]:
    decision = execution_approval.validate_execute_approval(root, job, strategy, approval, digest)
    errors: list[str] = []
    if not isinstance(decision, dict) or decision.get("valid") is not True:
        raw_errors = decision.get("errors") if isinstance(decision, dict) else None
        if isinstance(raw_errors, list):
            errors.extend(str(item) for item in raw_errors)
        if not errors:
            errors.append("approval_invalid")
    elif decision.get("binding_digest") != digest:
        errors.append("approval_binding_digest_mismatch")
    strategy_bytes, strategy_errors = execution_approval.read_verified_strategy(root, strategy)
    if strategy_bytes is None or strategy_errors:
        errors.extend(strategy_errors or ["strategy_cas_invalid"])
        if "strategy_cas_missing" not in errors:
            errors.append("strategy_cas_missing")
    return list(dict.fromkeys(errors))


def _t1_task_binding(
    root: str | Path, job_id: Any, now: int
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    str,
    dict[str, Any],
    dict[str, Any],
    int,
    int,
]:
    root_path = Path(root).resolve()
    job, strategy, approval, digest = _t1_read_task_record(root_path, job_id)
    errors = _t1_validate_task_approval(root_path, job, strategy, approval, digest)
    if errors:
        if any(item in {"approval_task_missing", "approval_task_invalid"} for item in errors):
            code = "approval_task_invalid"
        elif "approval_required" in errors:
            code = "approval_required"
        elif any(item.startswith("strategy_cas") for item in errors):
            code = "strategy_cas_missing"
        else:
            code = "approval_invalid"
        raise GuardAuthorizationError(code, reason_codes=errors)
    raw_expiry = approval.get("expires_at_utc", approval.get("expires_at"))
    if raw_expiry is None:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_expiry_missing"]
        )
    try:
        expiry = _parse_ts(raw_expiry)
    except (TypeError, ValueError) as exc:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_expiry_invalid"]
        ) from exc
    if expiry is None:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=["approval_expiry_invalid"]
        )
    if now >= expiry:
        raise GuardAuthorizationError("approval_expired", reason_codes=["approval_expired"])
    try:
        snapshot = read_store_snapshot_readonly(root_path, job_id)
    except ServiceGuardStoreError as exc:
        raise _t1_service_error(exc) from exc
    epoch = int(snapshot["epoch"])
    try:
        binding = build_execution_binding(
            job, strategy, approval, digest, revocation_epoch=epoch
        )
    except GuardAuthorizationError as exc:
        raise GuardAuthorizationError(
            "approval_invalid", reason_codes=exc.reason_codes or ["binding_invalid"]
        ) from exc
    return job, strategy, approval, digest, binding, snapshot, epoch, expiry


def _t1_row_fields(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "approval_record_sha256": row["approval_record_sha256"],
        "approval_binding_sha256": row["approval_binding_sha256"],
        "binding_sha256": row["binding_sha256"],
        "approval_version": row["approval_version"],
        "revision": row["revision"],
        "expires_at": row["expires_at"],
    }


def _register_approval_entry(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    now: int | None = None,
    registration_channel: str,
) -> dict[str, Any]:
    channel = _t1_check_channel(registration_channel)
    effective_now = _t1_validate_now(now)
    reason, evidence_digest = _t1_validate_reason_evidence(reason, evidence_digest)
    (
        job,
        strategy,
        approval,
        digest,
        binding,
        snapshot,
        _epoch,
        _expiry,
    ) = _t1_task_binding(root, job_id, effective_now)
    authorization = resolve_operator_authorization(
        root,
        actor=actor,
        action="register_approval",
        job_id=job_id,
        now=effective_now,
    )
    existing_rows = [
        row
        for row in snapshot["approvals"]
        if row["approval_binding_sha256"] == binding["approval_binding_sha256"]
        and row["approval_record_sha256"] == binding["approval_record_sha256"]
    ]
    if existing_rows:
        row = existing_rows[0]
        if row["status"] == "REVOKED":
            raise GuardAuthorizationError("approval_revoked", reason_codes=["approval_revoked"])
        if row["status"] == "SUPERSEDED":
            raise GuardAuthorizationError(
                "approval_superseded", reason_codes=["approval_superseded"]
            )
        if row["status"] == "APPROVED" and (
            row["binding_sha256"] != binding["binding_sha256"]
            or row["approval_version"] != binding["approval_version"]
        ):
            raise GuardAuthorizationError(
                "approval_invalid", reason_codes=["approval_binding_mismatch"]
            )
    if any(
        item["approval_binding_sha256"] == binding["approval_binding_sha256"]
        and item["approval_record_sha256"] == binding["approval_record_sha256"]
        for item in snapshot["revocations"]
    ):
        raise GuardAuthorizationError("approval_revoked", reason_codes=["approval_revoked"])
    active_rows = [row for row in snapshot["approvals"] if row["status"] == "APPROVED"]
    if len(active_rows) > 1:
        raise GuardAuthorizationError("store_corrupt", reason_codes=["store_corrupt"])
    supersede_authorization: dict[str, Any] | None = None
    if active_rows:
        # Any surviving active row that is not the exact record handled above is a
        # different active approval: explicit supersede_approval authorization is
        # required in addition to register_approval.
        if not existing_rows:
            try:
                supersede_authorization = resolve_operator_authorization(
                    root,
                    actor=actor,
                    action="supersede_approval",
                    job_id=job_id,
                    now=effective_now,
                )
            except GuardAuthorizationError as exc:
                raise GuardAuthorizationError(
                    exc.code,
                    reason_codes=list(
                        dict.fromkeys([*exc.reason_codes, "supersede_approval_required"])
                    ),
                ) from exc
    audit = _t1_audit_meta(
        "explicit_registration",
        actor=authorization["actor"],
        authorization=authorization,
        evidence_digest=evidence_digest,
        reason=reason,
        registration_channel=channel,
    )
    supersede_audit = (
        _t1_audit_meta(
            "explicit_registration",
            actor=supersede_authorization["actor"],
            authorization=supersede_authorization,
            evidence_digest=evidence_digest,
            reason=reason,
            registration_channel=channel,
        )
        if supersede_authorization is not None
        else None
    )
    store = SQLiteClaimStore(root)
    try:
        outcome = store.register_approval_t1(
            binding,
            approval,
            audit=audit,
            now=effective_now,
            supersede_audit=supersede_audit,
        )
    except ServiceGuardStoreError as exc:
        if exc.code == "approval_supersede_required":
            raise GuardAuthorizationError(
                "operator_unauthorized",
                reason_codes=["operator_not_authorized", "supersede_approval_required"],
            ) from exc
        raise _t1_service_error(exc) from exc
    row = outcome["row"]
    result: dict[str, Any] = {
        "status": outcome["status"],
        "job_id": job_id,
        "actor": authorization["actor"],
        "authorization_ref": authorization["authorization_ref"],
        "authorization_id": authorization["authorization_id"],
        "source": "explicit_registration",
        **_t1_row_fields(row),
        "superseded_record_sha256": outcome.get("superseded_record_sha256"),
    }
    return result


def register_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
) -> dict[str, Any]:
    """Public Jobs API: explicitly register the canonical persisted Task approval.

    T1-D4: no caller-injected now. Production time comes from the Jobs runtime;
    deterministic tests use the private _register_approval_entry seam.
    """
    return _register_approval_entry(
        root,
        actor=actor,
        job_id=job_id,
        reason=reason,
        evidence_digest=evidence_digest,
        now=None,
        registration_channel="jobs_api_register_approval",
    )


def _migration_exact_active(
    snapshot: dict[str, Any], binding: dict[str, Any]
) -> dict[str, Any] | None:
    if len(snapshot["approvals"]) != 1:
        return None
    if snapshot["revocations"] or snapshot["epoch_row"] is not None:
        return None
    row = snapshot["approvals"][0]
    if (
        row["status"] == "APPROVED"
        and row["approval_record_sha256"] == binding["approval_record_sha256"]
        and row["approval_binding_sha256"] == binding["approval_binding_sha256"]
        and row["approval_version"] == binding["approval_version"]
        and row["binding_sha256"] == binding["binding_sha256"]
    ):
        return row
    return None


def _migrate_approval_entry(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    dry_run: bool,
    now: int | None = None,
    registration_channel: str,
) -> dict[str, Any]:
    channel = _t1_check_channel(registration_channel)
    if not isinstance(dry_run, bool):
        raise GuardAuthorizationError("invalid_request", reason_codes=["dry_run_invalid"])
    effective_now = _t1_validate_now(now)
    reason, evidence_digest = _t1_validate_reason_evidence(reason, evidence_digest)
    (
        _job,
        _strategy,
        approval,
        _digest,
        binding,
        snapshot,
        _epoch,
        expiry,
    ) = _t1_task_binding(root, job_id, effective_now)
    authorization = resolve_operator_authorization(
        root,
        actor=actor,
        action="migrate_approval",
        job_id=job_id,
        now=effective_now,
    )
    exact_active = _migration_exact_active(snapshot, binding)
    if exact_active is not None:
        result: dict[str, Any] = {
            "status": "dry_run" if dry_run else "already_active",
            "dry_run": dry_run,
            "would_write": False,
            "already_active": True,
            "job_id": job_id,
            "actor": authorization["actor"],
            "authorization_ref": authorization["authorization_ref"],
            "authorization_id": authorization["authorization_id"],
            "source": "legacy_migration",
            **_t1_row_fields(exact_active),
        }
        return result
    if snapshot["approvals"] or snapshot["revocations"] or snapshot["epoch_row"] is not None:
        raise GuardAuthorizationError(
            "migration_conflict", reason_codes=["migration_conflict"]
        )
    base_result: dict[str, Any] = {
        "job_id": job_id,
        "actor": authorization["actor"],
        "authorization_ref": authorization["authorization_ref"],
        "authorization_id": authorization["authorization_id"],
        "source": "legacy_migration",
        "approval_record_sha256": binding["approval_record_sha256"],
        "approval_binding_sha256": binding["approval_binding_sha256"],
        "binding_sha256": binding["binding_sha256"],
        "approval_version": binding["approval_version"],
        "revision": 1,
        "expires_at": expiry,
        "already_active": False,
    }
    if dry_run:
        return {
            **base_result,
            "status": "dry_run",
            "dry_run": True,
            "would_write": True,
        }
    audit = _t1_audit_meta(
        "legacy_migration",
        actor=authorization["actor"],
        authorization=authorization,
        evidence_digest=evidence_digest,
        reason=reason,
        registration_channel=channel,
    )
    store = SQLiteClaimStore(root)
    try:
        outcome = store.migrate_approval_t1(
            binding, approval, audit=audit, now=effective_now
        )
    except ServiceGuardStoreError as exc:
        if exc.code == "migration_conflict":
            raise GuardAuthorizationError(
                "migration_conflict", reason_codes=["migration_conflict"]
            ) from exc
        raise _t1_service_error(exc) from exc
    row = outcome["row"]
    return {
        "status": outcome["status"],
        "dry_run": False,
        "would_write": bool(outcome.get("would_write")),
        "already_active": outcome["status"] == "already_active",
        "job_id": job_id,
        "actor": authorization["actor"],
        "authorization_ref": authorization["authorization_ref"],
        "authorization_id": authorization["authorization_id"],
        "source": "legacy_migration",
        **_t1_row_fields(row),
    }


def migrate_approval(
    root: str | Path,
    *,
    actor: str,
    job_id: str,
    reason: str,
    evidence_digest: str,
    dry_run: bool,
) -> dict[str, Any]:
    """Public Jobs API: per-job legacy migration (dry_run required boolean).

    T1-D4: no caller-injected now; deterministic tests use the private
    _migrate_approval_entry seam.
    """
    return _migrate_approval_entry(
        root,
        actor=actor,
        job_id=job_id,
        reason=reason,
        evidence_digest=evidence_digest,
        dry_run=dry_run,
        now=None,
        registration_channel="jobs_api_migrate_approval",
    )


def _approval_status_impl(root: str | Path, job_id: Any, *, now: int) -> dict[str, Any]:
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        raise GuardAuthorizationError("invalid_request", reason_codes=["job_id_invalid"])
    root_path = Path(root).resolve()
    try:
        snapshot = read_store_snapshot_readonly(root_path, job_id)
    except ServiceGuardStoreError as exc:
        raise _t1_service_error(exc) from exc
    approvals = snapshot["approvals"]
    revocations = snapshot["revocations"]
    epoch = int(snapshot["epoch"])
    active_rows = [row for row in approvals if row["status"] == "APPROVED"]
    if len(active_rows) > 1:
        raise ServiceGuardError("store_corrupt", reason_codes=["store_corrupt"])
    evaluated_at = _t1_iso_utc(now)
    if approvals:
        raw_status = str(approvals[-1]["status"])
    elif revocations or snapshot["epoch_row"] is not None:
        raw_status = "REVOKED"
    else:
        raw_status = "NONE"
    has_approval = bool(approvals or revocations or snapshot["epoch_row"] is not None)
    base: dict[str, Any] = {
        "job_id": job_id,
        "has_approval": has_approval,
        "raw_status": raw_status,
        "persistent_status": raw_status,
        "active": active_rows[0] if active_rows else None,
        "approvals": approvals,
        "revocations": revocations,
        "current_epoch": epoch,
        "schema_version": snapshot["schema_version"],
        "evaluated_at": evaluated_at,
        "evaluated_at_epoch": now,
        "read_only": True,
        "checks": {
            "job": {"ok": True},
            "approval_row": {"ok": False, "status": raw_status},
            "binding": {"ok": False},
            "epoch": {"ok": True, "epoch": epoch},
            "expiry": {"ok": False},
            "strategy_cas": {"ok": False},
            "task_validation": {"ok": False},
            "clock": {"ok": True},
        },
    }
    if not approvals and not revocations and snapshot["epoch_row"] is None:
        base.update(
            {
                "status": "MISSING",
                "effective_status": "MISSING",
                "reason_codes": ["approval_not_registered"],
            }
        )
        return base
    if not active_rows:
        if revocations or any(row["status"] == "REVOKED" for row in approvals):
            effective = "REVOKED"
        elif any(row["status"] == "SUPERSEDED" for row in approvals):
            effective = "SUPERSEDED"
        else:
            effective = "MISSING"
        base.update(
            {
                "status": effective,
                "effective_status": effective,
                "reason_codes": [effective.lower()],
            }
        )
        return base
    active = active_rows[0]
    clock_ok = not (
        now < int(active["issued_at"])
        or now < int(active["updated_at"])
        or (
            active["expires_at"] is not None
            and int(active["expires_at"]) < int(active["issued_at"])
        )
    )
    clock_reasons: list[str] = []
    if not clock_ok:
        clock_reasons.append("clock_anomaly")
    task_errors: list[str] = []
    strategy_errors: list[str] = []
    fields: tuple[dict[str, Any], dict[str, Any], dict[str, Any], str] | None = None
    try:
        fields = _t1_read_task_record(root_path, job_id)
    except GuardAuthorizationError as exc:
        task_errors = list(exc.reason_codes or [exc.code])
    strategy_ok = False
    binding_errors: list[str] = []
    binding_ok = False
    epoch_ok = False
    expiry_ok = active["expires_at"] is None or now < int(active["expires_at"])
    expiry_invalid = False
    approval_expiry: int | None = None
    if active["expires_at"] is not None and not expiry_ok:
        clock_reasons.append("approval_expired")
    if fields is not None:
        job, strategy, approval, digest = fields
        decision = execution_approval.validate_execute_approval(
            root_path, job, strategy, approval, digest
        )
        if not isinstance(decision, dict) or decision.get("valid") is not True:
            raw_errors = decision.get("errors") if isinstance(decision, dict) else None
            if isinstance(raw_errors, list):
                task_errors.extend(str(item) for item in raw_errors)
            if not task_errors:
                task_errors.append("approval_invalid")
        elif decision.get("binding_digest") != digest:
            task_errors.append("approval_binding_digest_mismatch")
        strategy_bytes, strategy_errs = execution_approval.read_verified_strategy(root, strategy)
        strategy_errors.extend(strategy_errs or [])
        if strategy_bytes is None and not strategy_errors:
            strategy_errors.append("strategy_cas_invalid")
        strategy_ok = strategy_bytes is not None and not strategy_errors
        raw_expiry = approval.get("expires_at_utc", approval.get("expires_at"))
        if raw_expiry is not None:
            try:
                approval_expiry = _parse_ts(raw_expiry)
            except (TypeError, ValueError):
                approval_expiry = None
                expiry_invalid = True
            if approval_expiry is None:
                expiry_invalid = True
            else:
                if (
                    active["expires_at"] is not None
                    and int(active["expires_at"]) != approval_expiry
                ):
                    expiry_ok = False
                    binding_errors.append("approval_expiry_mismatch")
                if now >= approval_expiry:
                    expiry_ok = False
        try:
            binding = build_execution_binding(
                job, strategy, approval, digest, revocation_epoch=epoch
            )
        except GuardAuthorizationError as exc:
            binding_errors.extend(exc.reason_codes or ["binding_invalid"])
        else:
            epoch_ok = binding.get("revocation_epoch") == epoch
            if (
                active["binding_sha256"] == binding["binding_sha256"]
                and active["approval_record_sha256"] == binding["approval_record_sha256"]
                and active["approval_binding_sha256"] == binding["approval_binding_sha256"]
                and active["approval_version"] == binding["approval_version"]
            ):
                binding_ok = True
            else:
                binding_errors.append("approval_binding_mismatch")
    task_ok = fields is not None and not task_errors
    exact_tombstone = any(
        item["approval_binding_sha256"] == active["approval_binding_sha256"]
        and item["approval_record_sha256"] == active["approval_record_sha256"]
        for item in revocations
    )
    checks = {
        "job": {
            "ok": fields is not None,
            "job_id": job_id,
            "errors": task_errors if fields is None else [],
        },
        "approval_row": {
            "ok": True,
            "status": "APPROVED",
            "revision": active["revision"],
        },
        "binding": {
            "ok": binding_ok,
            "errors": binding_errors,
            "approval_record_sha256": active["approval_record_sha256"],
            "binding_sha256": active["binding_sha256"],
        },
        "epoch": {"ok": epoch_ok, "epoch": epoch},
        "expiry": {
            "ok": expiry_ok and not expiry_invalid,
            "expires_at": active["expires_at"],
            "approval_expiry_epoch": approval_expiry,
            "evaluated_at_epoch": now,
        },
        "strategy_cas": {"ok": strategy_ok, "errors": strategy_errors},
        "task_validation": {"ok": task_ok, "errors": task_errors},
        "clock": {
            "ok": clock_ok,
            "evaluated_at_epoch": now,
            "issued_at": active["issued_at"],
            "updated_at": active["updated_at"],
        },
    }
    base["checks"] = checks
    reasons = list(dict.fromkeys([*clock_reasons, *binding_errors, *task_errors, *strategy_errors]))
    if not clock_ok:
        effective = "UNKNOWN"
        reasons.append("clock_anomaly")
    elif expiry_invalid:
        effective = "UNKNOWN"
        reasons.append("approval_expiry_invalid")
    elif exact_tombstone:
        effective = "REVOKED"
        reasons.append("approval_revoked")
    elif not expiry_ok:
        effective = "EXPIRED"
        reasons.append("approval_expired")
    elif not task_ok or not strategy_ok or not binding_ok or not epoch_ok:
        effective = "MISMATCH"
        if not reasons:
            reasons.append("approval_binding_mismatch")
    else:
        effective = "ACTIVE"
        reasons = []
    base.update(
        {
            "status": effective,
            "effective_status": effective,
            "reason_codes": list(dict.fromkeys(reasons)),
        }
    )
    return base


def approval_status(root: str | Path, job_id: str) -> dict[str, Any]:
    """Read-only Jobs-derived effective approval status (no caller now)."""
    return _approval_status_impl(root, job_id, now=int(time.time()))
