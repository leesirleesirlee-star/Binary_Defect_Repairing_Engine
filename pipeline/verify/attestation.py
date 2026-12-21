"""Verify-side guest attestation authentication and binding validation (#282).

This is the M3 verify-owned trust boundary for production guest execution
attestations.  It consumes the real primitives from `guest/attestation.py`
(not a copy or a looser re-implementation) while resolving the trusted
orchestrator HMAC key independently from Verify configuration/environment:

* `BDRE_GUEST_ATTESTATION_KEY` (required for authenticated attestations;
  >= 32 bytes; `hex:<hex>` or UTF-8 text; the key is never written into a
  proof, result, log or evidence artifact);
* `BDRE_GUEST_ATTESTATION_KEY_ID` (optional stable key id; default
  `hmac-<sha256(key)[:16]>`, matching the production guest backend policy).

Validation fails closed on: missing/unknown attestation, missing/weak key,
key id mismatch, HMAC mismatch, structure/scope/limitation violations, wrong
or unaccepted attestation level, wrong trust root, stale/future/expired/not-yet-
valid timestamps, wrong pinned image digest/kernel/runtime/runner version/
guest profile, false/missing network/credential/host-mount/cgroup isolation,
reused snapshot/boot/instance ids, unconfirmed per-case cleanup or session
teardown, and any mismatch with the `S1GuestRecordV1` bindings or the frozen
S1 facts (context/binary/candidate/case plan/runner/env/observations/manifests).

It never executes anything, never returns a verdict and never exposes key
material.  The same helper backs `pipeline.verify.behaviour` and the #285
two-proof gate's `resolve_production_attestation_validator` hook so Verify has
one production attestation validator and one key policy.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

ATTESTATION_KEY_ENV_VAR = "BDRE_GUEST_ATTESTATION_KEY"
ATTESTATION_KEY_ID_ENV_VAR = "BDRE_GUEST_ATTESTATION_KEY_ID"
DEFAULT_MAX_ATTESTATION_AGE_SECONDS = 3600
DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60
ALL_ATTESTATION_LEVELS = ("config_record", "signed_runner_claim", "rooted_measurement")
DEFAULT_ALLOWED_ATTESTATION_LEVELS = ALL_ATTESTATION_LEVELS
DEFAULT_EXPECTED_ATTESTATION_LEVEL = "config_record"
CHECKER_ID = "guest_attestation@verify-1"
VERIFICATION_SCHEMA_VERSION = "GuestAttestationVerificationV1"
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_ISO_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def _guest_attestation_module() -> Any | None:
    """Import the real guest attestation primitives, or None when absent."""
    try:
        from guest import attestation as module  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - optional module; fail closed
        return None
    return module


def guest_attestation_available() -> bool:
    module = _guest_attestation_module()
    return module is not None and callable(getattr(module, "validate_attestation", None))


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _parse_iso_z(value: Any) -> datetime | None:
    if not isinstance(value, str) or not _ISO_Z_RE.match(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


def resolve_now(now: Any = None) -> datetime:
    """Resolve a deterministic current time (UTC); raises ValueError on bad input."""
    if now is None:
        return datetime.now(UTC).replace(microsecond=0)
    if isinstance(now, datetime):
        return now if now.tzinfo is not None else now.replace(tzinfo=UTC)
    parsed = _parse_iso_z(now)
    if parsed is None:
        raise ValueError("now must be an ISO-8601 UTC Z timestamp or datetime")
    return parsed


def pinned_guest_environment(*, overrides: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return the frozen production guest environment pins (verify-side policy).

    Pins come from `guest.guest_profile` and the frozen runner version; a
    caller may override expected values explicitly (for example a future
    reviewed profile) but the default is the production Lima/VZ profile.
    """
    from guest import guest_profile, run_cases  # noqa: PLC0415

    environment: dict[str, Any] = {
        "image_digest": guest_profile.IMAGE_DIGEST,
        "kernel": guest_profile.GUEST_KERNEL,
        "runtime": guest_profile.GUEST_RUNTIME,
        "runner_version": run_cases.RUNNER_VERSION,
        "arch": guest_profile.GUEST_ARCH,
        "vm_type": guest_profile.GUEST_VM_TYPE,
        "process_isolation": "cgroup_v2",
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
    }
    if isinstance(overrides, Mapping):
        for key in list(environment):
            if key in overrides:
                environment[key] = overrides[key]
    return environment


def _parse_key_material(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray)):
        key = bytes(value)
    elif isinstance(value, str):
        if value.startswith("hex:"):
            try:
                key = bytes.fromhex(value[4:])
            except ValueError as exc:
                raise ValueError("hex encoding is malformed") from exc
        else:
            key = value.encode("utf-8")
    else:
        raise ValueError("key must be bytes or a string")
    if len(key) < 32:
        raise ValueError("key is weak: at least 32 bytes of key material required")
    return key


def resolve_attestation_key_policy(
    *,
    key: bytes | str | None = None,
    key_id: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve the trusted orchestrator HMAC key and key id from config/env.

    The key stays in memory only; callers must never persist it in proofs or
    artifacts.  Returns {key, key_id, source, errors}; key is None on error.
    """
    env = os.environ if environ is None else environ
    errors: list[str] = []
    resolved_key: bytes | None = None
    source = "missing"
    try:
        if key is not None:
            resolved_key = _parse_key_material(key)
            source = "explicit"
        else:
            raw = env.get(ATTESTATION_KEY_ENV_VAR)
            if not raw:
                errors.append("attestation_key_missing")
            else:
                resolved_key = _parse_key_material(raw)
                source = "environment"
    except ValueError as exc:
        errors.append(f"attestation_key_invalid:{exc}")
    resolved_key_id: str | None = None
    if key_id is not None:
        if not isinstance(key_id, str) or not _KEY_ID_RE.match(key_id):
            errors.append("attestation_key_id_invalid")
        else:
            resolved_key_id = key_id
    elif resolved_key is not None:
        raw_id = (env.get(ATTESTATION_KEY_ID_ENV_VAR) or "").strip()
        if raw_id:
            if not _KEY_ID_RE.match(raw_id):
                errors.append("attestation_key_id_invalid")
            else:
                resolved_key_id = raw_id
        else:
            resolved_key_id = "hmac-" + hashlib.sha256(resolved_key).hexdigest()[:16]
    return {
        "key": resolved_key if not errors else None,
        "key_id": resolved_key_id,
        "source": source,
        "errors": errors,
    }


def _backend_identity(attestation: dict[str, Any]) -> dict[str, Any]:
    backend = attestation.get("guest_backend")
    if not isinstance(backend, dict):
        return {}
    fields = (
        "backend_id",
        "kind",
        "implementation",
        "implementation_version",
        "template",
        "vm_type",
        "arch",
        "image_digest",
        "kernel",
        "runtime",
        "runner_version",
        "runner_script_sha256",
        "limactl_version",
    )
    return {field: backend.get(field) for field in fields}


def verify_guest_attestation(
    attestation: Any,
    *,
    record: Any = None,
    expected_bindings: Mapping[str, Any] | None = None,
    expected_environment: Mapping[str, Any] | None = None,
    key: bytes | str | None = None,
    expected_key_id: str | None = None,
    environ: Mapping[str, str] | None = None,
    expected_trust_root: str | None = None,
    expected_attestation_level: str | None = DEFAULT_EXPECTED_ATTESTATION_LEVEL,
    allowed_attestation_levels: tuple[str, ...] = DEFAULT_ALLOWED_ATTESTATION_LEVELS,
    now: Any = None,
    max_age_seconds: int = DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    max_clock_skew_seconds: int = DEFAULT_MAX_CLOCK_SKEW_SECONDS,
    require_authentication: bool = True,
) -> dict[str, Any]:
    """Independently authenticate and validate one GuestAttestationV1 record."""
    checks: list[dict[str, Any]] = []
    errors: list[str] = []
    result: dict[str, Any] = {
        "schema_version": VERIFICATION_SCHEMA_VERSION,
        "checker": CHECKER_ID,
        "verified": False,
        "errors": [],
        "reason_codes": ["guest_attestation_untrusted"],
        "checks": checks,
        "attestation_sha256": None,
        "attestation_level": None,
        "backend": {},
        "environment": {},
        "trust_root": None,
        "key_id": None,
        "key_source": "missing",
        "hardware_remote_attestation": False,
        "full_security_proof": False,
    }
    module = _guest_attestation_module()
    if module is None or not callable(getattr(module, "validate_attestation", None)):
        errors.append("guest_attestation_module_unavailable")
        _check(checks, "guest_attestation_module_available", False, "guest.attestation missing")
        result["errors"] = _dedupe(errors)
        return result
    expected_level = expected_attestation_level
    if expected_level is None:
        expected_level = getattr(module, "PRODUCTION_ATTESTATION_LEVEL", "config_record")
    try:
        now_dt = resolve_now(now)
    except ValueError as exc:
        errors.append(f"now_invalid:{exc}")
        now_dt = datetime.now(UTC).replace(microsecond=0)

    if not isinstance(attestation, dict):
        errors.append("attestation.not_object")
        _check(checks, "guest_attestation_present", False, "attestation must be an object")
        result["errors"] = _dedupe(errors)
        return result
    _check(checks, "guest_attestation_present", True, "GuestAttestationV1 object")
    sha_obj = getattr(module, "sha_obj", None)
    attestation_sha = sha_obj(attestation) if callable(sha_obj) else None
    result["attestation_sha256"] = attestation_sha
    result["attestation_level"] = attestation.get("attestation_level")
    result["trust_root"] = attestation.get("trust_root")
    result["backend"] = _backend_identity(attestation)
    environment = attestation.get("environment")
    result["environment"] = (
        {
            field: environment.get(field)
            for field in (
                "image_digest",
                "kernel",
                "runtime",
                "runner_version",
                "process_isolation",
                "network_disabled",
                "credentials_isolated",
                "host_mounts",
            )
        }
        if isinstance(environment, dict)
        else {}
    )

    # Key policy / HMAC authentication.
    policy = resolve_attestation_key_policy(
        key=key,
        key_id=expected_key_id,
        environ=environ,
    )
    result["key_id"] = policy["key_id"]
    result["key_source"] = policy["source"]
    key_errors = list(policy["errors"])
    key_bytes = policy["key"]
    if require_authentication and key_bytes is None and not key_errors:
        key_errors.append("attestation_key_missing")
    _check(
        checks,
        "guest_attestation_key_policy_valid",
        not key_errors,
        key_errors[:4] if key_errors else f"key_id={policy['key_id']}",
    )
    errors.extend(key_errors)

    # Real GuestAttestationV1 structure validation (including honest scope).
    structure_errors = list(
        module.validate_attestation_structure(
            attestation, require_authentication=require_authentication
        )
    )
    _check(
        checks,
        "guest_attestation_structure_valid",
        not structure_errors,
        structure_errors[:6] if structure_errors else "structure/scope/quotas/cleanup",
    )
    errors.extend(structure_errors)

    # HMAC-SHA256 over canonical attestation via guest.attestation primitive.
    hmac_errors: list[str] = []
    if require_authentication or attestation.get("authentication") is not None:
        if key_bytes is None:
            hmac_errors.append("authentication.key_missing_or_invalid")
        else:
            try:
                hmac_errors.extend(
                    module.verify_attestation_signature(
                        attestation,
                        key=key_bytes,
                        expected_key_id=policy["key_id"],
                    )
                )
            except Exception as exc:  # noqa: BLE001 - fail closed
                hmac_errors.append(f"attestation_signature_error:{type(exc).__name__}")
    _check(
        checks,
        "guest_attestation_hmac_valid",
        not hmac_errors,
        hmac_errors[:6] if hmac_errors else "hmac-sha256 over canonical payload",
    )
    errors.extend(hmac_errors)

    # Trust root / attestation level.
    expected_root = (
        expected_trust_root
        or (
            expected_environment.get("trust_root")
            if isinstance(expected_environment, Mapping)
            else None
        )
        or getattr(module, "DEFAULT_TRUST_ROOT", None)
    )
    root_ok = (
        isinstance(expected_root, str)
        and bool(expected_root)
        and (attestation.get("trust_root") == expected_root)
    )
    _check(
        checks,
        "guest_attestation_trust_root_matches",
        root_ok,
        "expected trust root matched" if root_ok else "trust_root mismatch",
    )
    if not root_ok:
        errors.append("trust_root.mismatch")

    level = attestation.get("attestation_level")
    allowed = tuple(allowed_attestation_levels)
    level_ok = (
        level in allowed
        and level in ALL_ATTESTATION_LEVELS
        and (expected_level is None or level == expected_level)
    )
    _check(
        checks,
        "guest_attestation_level_expected",
        level_ok,
        f"level={level!r} expected={expected_level!r} allowed={list(allowed)}",
    )
    if not level_ok:
        errors.append("attestation_level.unexpected")

    # Pinned expected guest environment and guest backend identity.
    expected_env = pinned_guest_environment(overrides=expected_environment)
    env_errors: list[str] = []
    backend = attestation.get("guest_backend")
    if not isinstance(environment, dict):
        env_errors.append("environment.missing")
    else:
        for field in (
            "image_digest",
            "kernel",
            "runtime",
            "runner_version",
            "process_isolation",
            "network_disabled",
            "credentials_isolated",
            "host_mounts",
        ):
            if environment.get(field) != expected_env.get(field):
                env_errors.append(f"environment.{field}.mismatch")
    if not isinstance(backend, dict):
        env_errors.append("guest_backend.missing")
    else:
        for field in ("image_digest", "kernel", "runtime", "runner_version", "arch", "vm_type"):
            if backend.get(field) != expected_env.get(field):
                env_errors.append(f"guest_backend.{field}.mismatch")
        if expected_bindings is not None:
            runner_expected = expected_bindings.get("runner_script_sha256")
            if runner_expected is not None and (
                backend.get("runner_script_sha256") != runner_expected
            ):
                env_errors.append("guest_backend.runner_script_sha256.mismatch")
    _check(
        checks,
        "guest_attestation_expected_environment_matches",
        not env_errors,
        env_errors[:6] if env_errors else "pinned image/kernel/runtime/runner/arch/profile",
    )
    errors.extend(env_errors)

    # Freshness / expiry / not-before.
    fresh_errors: list[str] = []
    created = _parse_iso_z(attestation.get("created_at"))
    if created is None:
        fresh_errors.append("created_at.invalid")
    else:
        if (now_dt - created).total_seconds() > max_age_seconds:
            fresh_errors.append("created_at.stale")
        if (created - now_dt).total_seconds() > max_clock_skew_seconds:
            fresh_errors.append("created_at.in_future")
    not_before_raw = attestation.get("not_before")
    if not_before_raw is not None:
        not_before = _parse_iso_z(not_before_raw)
        if not_before is None:
            fresh_errors.append("not_before.invalid")
        elif now_dt < not_before:
            fresh_errors.append("not_before.not_yet_valid")
    expires_raw = attestation.get("expires_at")
    if expires_raw is not None:
        expires = _parse_iso_z(expires_raw)
        if expires is None:
            fresh_errors.append("expires_at.invalid")
        elif now_dt >= expires:
            fresh_errors.append("expires_at.expired")
        elif created is not None and expires <= created:
            fresh_errors.append("expires_at.not_after_created_at")
    sessions = attestation.get("sessions")
    if isinstance(sessions, dict):
        for side in ("original", "candidate"):
            entry = sessions.get(side)
            if not isinstance(entry, dict):
                continue
            session_created = _parse_iso_z(entry.get("created_at"))
            if session_created is None:
                fresh_errors.append(f"sessions.{side}.created_at.invalid")
            else:
                if (session_created - now_dt).total_seconds() > max_clock_skew_seconds:
                    fresh_errors.append(f"sessions.{side}.created_at.in_future")
                if (
                    created is not None
                    and (session_created - created).total_seconds() > max_clock_skew_seconds
                ):
                    fresh_errors.append(f"sessions.{side}.created_at.after_attestation")
    _check(
        checks,
        "guest_attestation_freshness_valid",
        not fresh_errors,
        fresh_errors[:6] if fresh_errors else "created_at/not_before/expires_at",
    )
    errors.extend(fresh_errors)

    # Isolation, fresh snapshot uniqueness, cleanup and teardown confirmation.
    isolation = attestation.get("isolation")
    iso_errors: list[str] = []
    if not isinstance(isolation, dict):
        iso_errors.append("isolation.missing")
    else:
        for field in (
            "fresh_snapshots",
            "snapshot_ids_distinct",
            "network_disabled",
            "credentials_isolated",
            "inputs_read_only",
            "per_case_private_tmp",
        ):
            if isolation.get(field) is not True:
                iso_errors.append(f"isolation.{field}.must_be_true")
        if isolation.get("host_mounts") is not False:
            iso_errors.append("isolation.host_mounts.must_be_false")
        if isolation.get("process_isolation") != "cgroup_v2":
            iso_errors.append("isolation.process_isolation.must_be_cgroup_v2")
        if isolation.get("candidate_executed_on_host") is not False:
            iso_errors.append("isolation.candidate_executed_on_host.must_be_false")
        evidence = isolation.get("host_mount_evidence")
        if not (
            isinstance(evidence, dict)
            and evidence.get("checked") is True
            and evidence.get("detected") == []
        ):
            iso_errors.append("isolation.host_mount_evidence_invalid")
        for field in ("candidate_uid", "candidate_gid"):
            value = isolation.get(field)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                iso_errors.append(f"isolation.{field}.must_be_non_root")
    _check(
        checks,
        "guest_attestation_isolation_valid",
        not iso_errors,
        iso_errors[:6] if iso_errors else "network/credentials/host-mount/cgroup",
    )
    errors.extend(iso_errors)

    snapshot_errors: list[str] = []
    cleanup_errors: list[str] = []
    if not isinstance(sessions, dict) or set(sessions) != {"original", "candidate"}:
        snapshot_errors.append("sessions.must_contain_original_and_candidate")
        cleanup_errors.append("sessions.missing")
    else:
        for field in ("snapshot_id", "instance_name", "boot_id"):
            values = [
                sessions.get(side, {}).get(field) if isinstance(sessions.get(side), dict) else None
                for side in ("original", "candidate")
            ]
            if not all(isinstance(v, str) and v for v in values):
                snapshot_errors.append(f"sessions.{field}.missing")
            elif values[0] == values[1]:
                snapshot_errors.append(f"sessions.{field}.reused")
        for side in ("original", "candidate"):
            entry = sessions.get(side)
            if not isinstance(entry, dict):
                continue
            if entry.get("fresh_snapshot") is not True:
                snapshot_errors.append(f"sessions.{side}.fresh_snapshot.must_be_true")
            teardown = entry.get("teardown")
            if not (isinstance(teardown, dict) and teardown.get("confirmed") is True):
                cleanup_errors.append(f"sessions.{side}.teardown_not_confirmed")
    cleanup = attestation.get("cleanup")
    if not isinstance(cleanup, dict):
        cleanup_errors.append("cleanup.missing")
    else:
        if cleanup.get("per_case_cleanup_confirmed") is not True:
            cleanup_errors.append("cleanup.per_case_cleanup_not_confirmed")
        teardown_map = cleanup.get("session_teardown_confirmed")
        if not (
            isinstance(teardown_map, dict)
            and teardown_map.get("original") is True
            and teardown_map.get("candidate") is True
        ):
            cleanup_errors.append("cleanup.session_teardown_not_confirmed")
    _check(
        checks,
        "guest_attestation_snapshots_distinct",
        not snapshot_errors,
        snapshot_errors[:6] if snapshot_errors else "distinct snapshot/boot/instance ids",
    )
    _check(
        checks,
        "guest_attestation_cleanup_confirmed",
        not cleanup_errors,
        cleanup_errors[:6] if cleanup_errors else "per-case cleanup + teardown confirmed",
    )
    errors.extend(snapshot_errors)
    errors.extend(cleanup_errors)

    # S1GuestRecordV1 binding cross-check (hash, level, environment, sessions,
    # bindings, observations), using the guest attestation primitives.
    record_errors: list[str] = []
    if record is not None:
        if not isinstance(record, dict):
            record_errors.append("record.not_object")
        else:
            if record.get("schema_version") != "S1GuestRecordV1":
                record_errors.append("record.schema_version_invalid")
            if record.get("attestation") != attestation:
                record_errors.append("record.attestation_missing_or_mismatch")
            if attestation_sha is not None and (
                record.get("attestation_sha256") != attestation_sha
            ):
                record_errors.append("record.attestation_sha256_mismatch")
            if record.get("attestation_level") != level:
                record_errors.append("record.attestation_level_mismatch")
            if record.get("host_executed") is not False:
                record_errors.append("record.host_executed_must_be_false")
            if record.get("defines_verdict") is not False or record.get("verdict") is not None:
                record_errors.append("record.must_not_define_verdict")
            try:
                record_errors.extend(
                    module.validate_attestation_against_record(attestation, record)
                )
            except Exception as exc:  # noqa: BLE001 - fail closed
                record_errors.append(f"record_binding_error:{type(exc).__name__}")
    _check(
        checks,
        "guest_attestation_record_binding_matches",
        not record_errors,
        record_errors[:8]
        if record_errors
        else ("no record supplied" if record is None else "S1GuestRecordV1 bindings match"),
    )
    errors.extend(record_errors)

    binding_errors: list[str] = []
    if expected_bindings is not None:
        att_bindings = attestation.get("bindings")
        if not isinstance(att_bindings, dict):
            binding_errors.append("bindings.missing")
        else:
            scalar_fields = (
                "context_sha256",
                "binary_sha256",
                "candidate_sha256",
                "case_plan_sha256",
                "runner_script_sha256",
                "environment_sha256",
            )
            mapping_fields = (
                "input_manifest_sha256",
                "input_manifest_file_sha256",
                "observations_sha256",
            )
            for field in scalar_fields:
                if field in expected_bindings and (
                    att_bindings.get(field) != expected_bindings[field]
                ):
                    binding_errors.append(f"attestation.bindings.{field}.mismatch")
            for field in mapping_fields:
                if field in expected_bindings and (
                    att_bindings.get(field) != expected_bindings[field]
                ):
                    binding_errors.append(f"attestation.bindings.{field}.mismatch")
            if isinstance(record, dict):
                record_fields = (
                    "context_sha256",
                    "binary_sha256",
                    "candidate_sha256",
                    "case_plan_sha256",
                    "runner_script_sha256",
                    "environment_sha256",
                    "input_manifest_sha256",
                    "input_manifest_file_sha256",
                )
                for field in record_fields:
                    if field in expected_bindings and (
                        record.get(field) != expected_bindings[field]
                    ):
                        binding_errors.append(f"record.{field}.mismatch")
                if "observations_sha256" in expected_bindings:
                    expected_obs = expected_bindings["observations_sha256"]
                    observations = record.get("observations")
                    if not isinstance(expected_obs, dict) or not isinstance(observations, dict):
                        binding_errors.append("record.observations.mismatch")
                    else:
                        for side in ("original", "candidate"):
                            meta = observations.get(side)
                            if not isinstance(meta, dict) or (
                                meta.get("sha256") != expected_obs.get(side)
                            ):
                                binding_errors.append(f"record.observations.{side}.sha256.mismatch")
    _check(
        checks,
        "guest_attestation_bindings_match_expected",
        not binding_errors,
        binding_errors[:8] if binding_errors else "frozen facts bound",
    )
    errors.extend(binding_errors)

    errors = _dedupe(errors)
    verified = not errors
    result["verified"] = verified
    result["errors"] = errors
    result["reason_codes"] = [] if verified else ["guest_attestation_untrusted"]
    result["checks"] = checks
    result["attestation_sha256"] = attestation_sha
    return result


def make_gate_attestation_validator(
    *,
    key: bytes | str | None = None,
    expected_key_id: str | None = None,
    environ: Mapping[str, str] | None = None,
    expected_environment: Mapping[str, Any] | None = None,
    expected_trust_root: str | None = None,
    expected_attestation_level: str | None = DEFAULT_EXPECTED_ATTESTATION_LEVEL,
    allowed_attestation_levels: tuple[str, ...] = DEFAULT_ALLOWED_ATTESTATION_LEVELS,
    now: Any = None,
    max_age_seconds: int = DEFAULT_MAX_ATTESTATION_AGE_SECONDS,
    require_authentication: bool = True,
) -> Callable[..., dict[str, Any]] | None:
    """Build the #285 two-proof gate validator from the shared verify policy."""
    if not guest_attestation_available():
        return None

    def _validator(
        attestation: Any,
        *,
        bindings: Mapping[str, Any] | None = None,
        expected: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        expected_env = (
            dict(expected_environment)
            if isinstance(expected_environment, Mapping)
            else (dict(expected) if isinstance(expected, Mapping) else None)
        )
        result = verify_guest_attestation(
            attestation,
            expected_bindings=None,
            expected_environment=expected_env,
            key=key,
            expected_key_id=expected_key_id,
            environ=environ,
            expected_trust_root=expected_trust_root,
            expected_attestation_level=expected_attestation_level,
            allowed_attestation_levels=allowed_attestation_levels,
            now=now,
            max_age_seconds=max_age_seconds,
            require_authentication=require_authentication,
        )
        return {
            "trusted": result["verified"],
            "attestation_level": result["attestation_level"],
            "attestation_sha256": result["attestation_sha256"],
            "reason_codes": result["reason_codes"],
            "errors": result["errors"],
            "backend": result["backend"],
            "checks": result["checks"],
        }

    return _validator
