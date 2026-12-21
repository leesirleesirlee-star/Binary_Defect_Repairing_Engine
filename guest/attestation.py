"""GuestAttestationV1: orchestrator-created execution attestation (module:guest).

The attestation is produced by the *trusted host orchestrator* (the
GuestBackend implementation), never self-reported by the candidate and never
built only from guest-supplied text. It binds the pinned guest image/kernel/
runtime/runner identity, the two independent fresh-session snapshot ids, the
shared guest environment, the isolation declarations and their evidence, the
per-case quotas, the frozen input/observation hashes, cleanup confirmation and
basic execution telemetry.

Honesty contract (Charter V2.0.1 §7.1/§7.6):

* `attestation_level` is declared explicitly. This implementation emits
  `config_record`: a configuration/record-level attestation authenticated by
  an orchestrator-held HMAC-SHA256 key. It is **not** `signed_runner_claim`
  and **not** `rooted_measurement` (no TPM/secure-boot/remote-attestation
  root of trust), and it is **not** a hardware remote attestation or a full
  security proof.
* The trust root is the host orchestrator process, its pinned configuration
  and the macOS/Lima/VZ hypervisor it runs on. A compromised host or host root
  or stolen HMAC key can forge a record; the HMAC only proves that the record
  was produced by a holder of the orchestrator key and was not altered after
  signing. The guest runner and the candidate are not trust roots.
* The HMAC key is held by the orchestrator only and is never copied into the
  guest or exposed to the candidate.

The validator fails closed on any missing/contradictory declaration, any
unsupported level without the corresponding evidence, any claim of hardware
remote attestation or full security proof, any signature mismatch, and any
binding difference against the S1GuestRecordV1 it accompanies.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from guest import run_cases as _runner

ATTESTATION_SCHEMA_VERSION = "GuestAttestationV1"
ATTESTATION_LEVELS = ("config_record", "signed_runner_claim", "rooted_measurement")
PRODUCTION_ATTESTATION_LEVEL = "config_record"

ATTESTATION_LEVEL_MEANINGS = {
    "config_record": (
        "Configuration/record-level attestation: the trusted orchestrator records "
        "pinned guest configuration, observed environment facts and execution logs."
    ),
    "signed_runner_claim": (
        "The guest runner signed its own claim about the execution environment."
    ),
    "rooted_measurement": (
        "An environment measurement or remote attestation with a verifiable root of trust."
    ),
}

DEFAULT_TRUST_ROOT = (
    "host orchestrator process (guest/lima_backend.py) + pinned template/image "
    "configuration + macOS/Lima/VZ hypervisor on the execution host; the guest "
    "runner and the candidate are not trust roots; the HMAC key is held only by "
    "the orchestrator and never enters the guest"
)

REQUIRED_LIMITATIONS = (
    "config_record_not_hardware_rooted",
    "not_a_full_security_proof",
    "guest_arch_and_emulation_declared",
    "host_orchestrator_is_trust_root",
)

SHARED_ENVIRONMENT_FIELDS = (
    "image_digest",
    "kernel",
    "runtime",
    "runner_version",
    "process_isolation",
)

DEFAULT_SCOPE = {
    "binds": [
        "guest image digest and pinned template configuration",
        "guest kernel, python/qemu runtime and runner script/version",
        "two fresh independent snapshot ids and their shared environment",
        "network, credential, host-mount and process-isolation declarations with probe evidence",
        "per-case cgroup v2 memory/pids/cpu quotas, rlimits, output caps and timeouts",
        "frozen input, environment and observation SHA-256 bindings",
        "per-case cleanup and whole-session teardown confirmation",
    ],
    "does_not_prove": [
        "hardware remote attestation or a hardware root of trust",
        "absence of host/hypervisor compromise or a full security proof",
        "that the candidate binary is a correct or security-preserving repair",
        "native x86-64 hardware execution (guest is aarch64 with qemu-user x86-64 binfmt)",
    ],
    "hardware_remote_attestation": False,
    "full_security_proof": False,
    "production_isolation_boundary": (
        "one disposable Lima/VZ VM clone per side (no host mounts) with a root "
        "runner that freezes inputs, runs each candidate case as uid nobody in a "
        "per-case cgroup v2 with per-case network/mount namespaces, and tears the "
        "whole VM down afterwards"
    ),
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ISO_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha_obj(value: object) -> str:
    return sha256_hex(canonical_json(value).encode("utf-8"))


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.match(value))


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _add(errors: list[str], condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)


def _validate_environment(errors: list[str], env: Any) -> None:
    if not isinstance(env, dict):
        errors.append("environment.not_object")
        return
    for field in ("image_digest", "kernel", "runtime", "runner_version"):
        _add(errors, _nonempty_str(env.get(field)), f"environment.{field}.missing")
    _add(
        errors,
        isinstance(env.get("image_digest"), str)
        and bool(_SHA256_DIGEST.match(env["image_digest"])),
        "environment.image_digest.malformed",
    )
    _add(
        errors,
        env.get("process_isolation") == "cgroup_v2",
        "environment.process_isolation.must_be_cgroup_v2",
    )
    _add(errors, env.get("network_disabled") is True, "environment.network_disabled.must_be_true")
    _add(
        errors,
        env.get("credentials_isolated") is True,
        "environment.credentials_isolated.must_be_true",
    )
    _add(errors, env.get("host_mounts") is False, "environment.host_mounts.must_be_false")


def validate_attestation_structure(
    attestation: Any,
    *,
    require_authentication: bool = False,
) -> list[str]:
    """Structural/semantic validation of GuestAttestationV1 (no key needed)."""
    errors: list[str] = []
    if not isinstance(attestation, dict):
        return ["attestation.not_object"]
    _add(
        errors,
        attestation.get("schema_version") == ATTESTATION_SCHEMA_VERSION,
        "schema_version.invalid",
    )
    level = attestation.get("attestation_level")
    _add(errors, level in ATTESTATION_LEVELS, "attestation_level.unsupported")
    if level in ATTESTATION_LEVELS:
        _add(
            errors,
            attestation.get("attestation_level_meaning") == ATTESTATION_LEVEL_MEANINGS[level],
            "attestation_level_meaning.mismatch",
        )
        if level == "signed_runner_claim":
            sig = attestation.get("runner_signature")
            _add(
                errors,
                isinstance(sig, dict)
                and _is_hex64(sig.get("value"))
                and _nonempty_str(sig.get("key_id")),
                "signed_runner_claim.evidence_missing",
            )
        if level == "rooted_measurement":
            root = attestation.get("rooted_measurement")
            _add(
                errors,
                isinstance(root, dict)
                and _nonempty_str(root.get("root_of_trust"))
                and _nonempty_str(root.get("measurement")),
                "rooted_measurement.evidence_missing",
            )
    _add(errors, _nonempty_str(attestation.get("trust_root")), "trust_root.missing")
    created_at = attestation.get("created_at")
    _add(
        errors, isinstance(created_at, str) and bool(_ISO_Z.match(created_at)), "created_at.invalid"
    )
    scope = attestation.get("scope")
    if not isinstance(scope, dict):
        errors.append("scope.missing")
    else:
        _add(
            errors,
            isinstance(scope.get("binds"), list) and bool(scope["binds"]),
            "scope.binds.missing",
        )
        _add(
            errors,
            isinstance(scope.get("does_not_prove"), list) and bool(scope["does_not_prove"]),
            "scope.does_not_prove.missing",
        )
        _add(
            errors,
            scope.get("hardware_remote_attestation") is False,
            "scope.must_not_claim_hardware_remote_attestation",
        )
        _add(
            errors,
            scope.get("full_security_proof") is False,
            "scope.must_not_claim_full_security_proof",
        )
        _add(
            errors,
            _nonempty_str(scope.get("production_isolation_boundary")),
            "scope.production_isolation_boundary.missing",
        )
    producer = attestation.get("producer")
    if not isinstance(producer, dict):
        errors.append("producer.missing")
    else:
        _add(errors, producer.get("role") == "trusted_orchestrator", "producer.role.invalid")
        _add(errors, _nonempty_str(producer.get("component")), "producer.component.missing")
        _add(
            errors,
            _nonempty_str(producer.get("component_version")),
            "producer.component_version.missing",
        )
    host = attestation.get("execution_host")
    if not isinstance(host, dict):
        errors.append("execution_host.missing")
    else:
        for field in ("host_id", "os", "arch"):
            _add(errors, _nonempty_str(host.get(field)), f"execution_host.{field}.missing")
    backend = attestation.get("guest_backend")
    if not isinstance(backend, dict):
        errors.append("guest_backend.missing")
    else:
        for field in (
            "backend_id",
            "kind",
            "implementation",
            "implementation_version",
            "template",
            "vm_type",
            "arch",
            "image_location",
            "kernel",
            "runtime",
            "runner_version",
            "limactl_version",
        ):
            _add(errors, _nonempty_str(backend.get(field)), f"guest_backend.{field}.missing")
        _add(
            errors,
            isinstance(backend.get("image_digest"), str)
            and bool(_SHA256_DIGEST.match(backend["image_digest"])),
            "guest_backend.image_digest.malformed",
        )
        _add(
            errors,
            _is_hex64(backend.get("runner_script_sha256")),
            "guest_backend.runner_script_sha256.malformed",
        )
        _add(errors, backend.get("arch") == "aarch64", "guest_backend.arch.unsupported")
        _add(errors, backend.get("vm_type") == "vz", "guest_backend.vm_type.unsupported")
    _validate_environment(errors, attestation.get("environment"))
    environment = attestation.get("environment")
    if isinstance(backend, dict) and isinstance(environment, dict):
        for field in ("image_digest", "kernel", "runtime", "runner_version"):
            _add(
                errors,
                environment.get(field) == backend.get(field),
                f"environment.{field}.does_not_match_backend",
            )
    sessions = attestation.get("sessions")
    if not isinstance(sessions, dict) or set(sessions) != {"original", "candidate"}:
        errors.append("sessions.must_contain_original_and_candidate")
    else:
        ids: dict[str, str] = {}
        boots: dict[str, str] = {}
        instances: dict[str, str] = {}
        for side in ("original", "candidate"):
            session = sessions.get(side)
            if not isinstance(session, dict):
                errors.append(f"sessions.{side}.not_object")
                continue
            for field in ("snapshot_id", "instance_name", "boot_id", "machine_id"):
                _add(errors, _nonempty_str(session.get(field)), f"sessions.{side}.{field}.missing")
            _add(
                errors,
                session.get("fresh_snapshot") is True,
                f"sessions.{side}.fresh_snapshot.must_be_true",
            )
            _add(
                errors,
                _is_hex64(session.get("environment_sha256")),
                f"sessions.{side}.environment_sha256.malformed",
            )
            _add(
                errors,
                _is_hex64(session.get("probe_sha256")),
                f"sessions.{side}.probe_sha256.malformed",
            )
            _add(
                errors,
                isinstance(session.get("created_at"), str)
                and bool(_ISO_Z.match(session["created_at"])),
                f"sessions.{side}.created_at.invalid",
            )
            teardown = session.get("teardown")
            _add(
                errors,
                isinstance(teardown, dict) and teardown.get("confirmed") is True,
                f"sessions.{side}.teardown_not_confirmed",
            )
            if isinstance(session.get("snapshot_id"), str):
                ids[side] = session["snapshot_id"]
            if isinstance(session.get("boot_id"), str):
                boots[side] = session["boot_id"]
            if isinstance(session.get("instance_name"), str):
                instances[side] = session["instance_name"]
        if len(ids) == 2:
            _add(errors, ids["original"] != ids["candidate"], "sessions.snapshot_id_reused")
        if len(boots) == 2:
            _add(errors, boots["original"] != boots["candidate"], "sessions.boot_id_reused")
        if len(instances) == 2:
            _add(
                errors,
                instances["original"] != instances["candidate"],
                "sessions.instance_name_reused",
            )
    isolation = attestation.get("isolation")
    if not isinstance(isolation, dict):
        errors.append("isolation.missing")
    else:
        for field in (
            "fresh_snapshots",
            "snapshot_ids_distinct",
            "network_disabled",
            "credentials_isolated",
            "inputs_read_only",
            "per_case_private_tmp",
        ):
            _add(errors, isolation.get(field) is True, f"isolation.{field}.must_be_true")
        _add(errors, isolation.get("host_mounts") is False, "isolation.host_mounts.must_be_false")
        _add(
            errors,
            isolation.get("process_isolation") == "cgroup_v2",
            "isolation.process_isolation.must_be_cgroup_v2",
        )
        _add(
            errors,
            isolation.get("candidate_executed_on_host") is False,
            "isolation.candidate_executed_on_host.must_be_false",
        )
        for field in ("network_isolation_method", "credential_isolation_method"):
            _add(errors, _nonempty_str(isolation.get(field)), f"isolation.{field}.missing")
        for field in ("candidate_uid", "candidate_gid"):
            value = isolation.get(field)
            _add(
                errors,
                isinstance(value, int) and not isinstance(value, bool) and value > 0,
                f"isolation.{field}.must_be_non_root",
            )
        evidence = isolation.get("host_mount_evidence")
        _add(
            errors,
            isinstance(evidence, dict)
            and evidence.get("checked") is True
            and evidence.get("detected") == [],
            "isolation.host_mount_evidence_invalid",
        )
    quotas = attestation.get("quotas")
    if not isinstance(quotas, dict):
        errors.append("quotas.missing")
    else:
        _add(
            errors,
            quotas.get("memory_max_bytes") == _runner.CHILD_MEMORY_LIMIT_BYTES,
            "quotas.memory_max_bytes.mismatch",
        )
        _add(
            errors, quotas.get("pids_max") == _runner.CHILD_NPROC_LIMIT, "quotas.pids_max.mismatch"
        )
        _add(errors, quotas.get("cpu_max") == _runner.CHILD_CPU_MAX, "quotas.cpu_max.mismatch")
        _add(
            errors,
            quotas.get("output_cap_bytes_per_stream") == _runner.MAX_OUTPUT_BYTES,
            "quotas.output_cap_bytes_per_stream.mismatch",
        )
        case_timeout = quotas.get("case_timeout_seconds")
        overall_timeout = quotas.get("overall_timeout_seconds")
        _add(
            errors,
            _is_number(case_timeout) and case_timeout > 0,
            "quotas.case_timeout_seconds.invalid",
        )
        _add(
            errors,
            _is_number(overall_timeout)
            and overall_timeout > 0
            and (not _is_number(case_timeout) or overall_timeout >= case_timeout),
            "quotas.overall_timeout_seconds.invalid",
        )
        rlimits = quotas.get("rlimits")
        if not isinstance(rlimits, dict):
            errors.append("quotas.rlimits.missing")
        else:
            _add(
                errors,
                rlimits.get("RLIMIT_AS") == _runner.CHILD_MEMORY_LIMIT_BYTES,
                "quotas.rlimits.RLIMIT_AS.mismatch",
            )
            _add(
                errors,
                rlimits.get("RLIMIT_NPROC") == _runner.CHILD_NPROC_LIMIT,
                "quotas.rlimits.RLIMIT_NPROC.mismatch",
            )
            _add(
                errors,
                rlimits.get("RLIMIT_FSIZE") == _runner.CHILD_FILE_SIZE_LIMIT_BYTES,
                "quotas.rlimits.RLIMIT_FSIZE.mismatch",
            )
            _add(
                errors,
                _is_number(rlimits.get("RLIMIT_CPU")) and rlimits["RLIMIT_CPU"] > 0,
                "quotas.rlimits.RLIMIT_CPU.invalid",
            )
            _add(errors, rlimits.get("RLIMIT_CORE") == 0, "quotas.rlimits.RLIMIT_CORE.mismatch")
        _add(errors, _nonempty_str(quotas.get("enforcement")), "quotas.enforcement.missing")
    bindings = attestation.get("bindings")
    if not isinstance(bindings, dict):
        errors.append("bindings.missing")
    else:
        for field in (
            "context_sha256",
            "binary_sha256",
            "candidate_sha256",
            "case_plan_sha256",
            "runner_script_sha256",
            "environment_sha256",
        ):
            _add(errors, _is_hex64(bindings.get(field)), f"bindings.{field}.malformed")
        for field in ("input_manifest_sha256", "input_manifest_file_sha256", "observations_sha256"):
            value = bindings.get(field)
            _add(
                errors,
                isinstance(value, dict)
                and set(value) == {"original", "candidate"}
                and all(_is_hex64(value.get(side)) for side in ("original", "candidate")),
                f"bindings.{field}.malformed",
            )
    cleanup = attestation.get("cleanup")
    if not isinstance(cleanup, dict):
        errors.append("cleanup.missing")
    else:
        _add(
            errors,
            cleanup.get("per_case_cleanup_confirmed") is True,
            "cleanup.per_case_cleanup_confirmed.must_be_true",
        )
        teardown_map = cleanup.get("session_teardown_confirmed")
        _add(
            errors,
            isinstance(teardown_map, dict)
            and teardown_map.get("original") is True
            and teardown_map.get("candidate") is True,
            "cleanup.session_teardown_confirmed.must_be_true",
        )
    telemetry = attestation.get("telemetry")
    _add(errors, isinstance(telemetry, dict), "telemetry.must_be_object")
    limitations = attestation.get("limitations")
    if not isinstance(limitations, list) or not all(isinstance(x, str) for x in limitations):
        errors.append("limitations.malformed")
    else:
        for code in REQUIRED_LIMITATIONS:
            _add(errors, code in limitations, f"limitations.missing_{code}")
    authentication = attestation.get("authentication")
    if authentication is None:
        _add(errors, not require_authentication, "authentication.missing")
    elif not isinstance(authentication, dict):
        errors.append("authentication.malformed")
    else:
        _add(
            errors,
            authentication.get("scheme") == "hmac-sha256",
            "authentication.scheme_unsupported",
        )
        _add(errors, _nonempty_str(authentication.get("key_id")), "authentication.key_id_missing")
        _add(errors, _nonempty_str(authentication.get("covers")), "authentication.covers_missing")
        _add(errors, _is_hex64(authentication.get("value")), "authentication.value_malformed")
    return errors


def sign_attestation(payload: dict[str, Any], *, key: bytes, key_id: str) -> dict[str, Any]:
    """Attach an HMAC-SHA256 orchestrator authentication to an attestation payload."""
    if not isinstance(payload, dict):
        raise TypeError("attestation payload must be a dict")
    if "authentication" in payload:
        raise ValueError("attestation is already authenticated")
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        raise ValueError("attestation HMAC key must be at least 32 bytes")
    if not _nonempty_str(key_id):
        raise ValueError("attestation key_id must be a non-empty string")
    signature = hmac.new(
        bytes(key), canonical_json(payload).encode("utf-8"), hashlib.sha256
    ).hexdigest()
    signed = dict(payload)
    signed["authentication"] = {
        "scheme": "hmac-sha256",
        "key_id": key_id,
        "covers": "canonical-json(attestation without authentication)",
        "value": signature,
    }
    return signed


def verify_attestation_signature(
    attestation: Any,
    *,
    key: bytes | None = None,
    expected_key_id: str | None = None,
) -> list[str]:
    errors: list[str] = []
    if not isinstance(attestation, dict):
        return ["attestation.not_object"]
    authentication = attestation.get("authentication")
    if not isinstance(authentication, dict):
        return ["authentication.missing"]
    if authentication.get("scheme") != "hmac-sha256":
        errors.append("authentication.scheme_unsupported")
    if not _nonempty_str(authentication.get("key_id")):
        errors.append("authentication.key_id_missing")
    elif expected_key_id is not None and authentication["key_id"] != expected_key_id:
        errors.append("authentication.key_id_mismatch")
    value = authentication.get("value")
    if not _is_hex64(value):
        errors.append("authentication.value_malformed")
        return errors
    if key is None:
        errors.append("authentication.key_missing")
        return errors
    if not isinstance(key, (bytes, bytearray)) or len(key) < 32:
        errors.append("authentication.key_weak")
        return errors
    unsigned = {k: v for k, v in attestation.items() if k != "authentication"}
    try:
        expected = hmac.new(
            bytes(key), canonical_json(unsigned).encode("utf-8"), hashlib.sha256
        ).hexdigest()
    except (TypeError, ValueError):
        return errors + ["authentication.payload_not_canonicalizable"]
    if not hmac.compare_digest(expected, value):
        errors.append("authentication.signature_invalid")
    return errors


def build_guest_attestation(
    *,
    created_at: str,
    execution_host: dict[str, Any],
    guest_backend: dict[str, Any],
    environment: dict[str, Any],
    sessions: dict[str, dict[str, Any]],
    isolation: dict[str, Any],
    quotas: dict[str, Any],
    bindings: dict[str, Any],
    cleanup: dict[str, Any],
    telemetry: dict[str, Any] | None = None,
    attestation_level: str = PRODUCTION_ATTESTATION_LEVEL,
    trust_root: str = DEFAULT_TRUST_ROOT,
) -> dict[str, Any]:
    """Build an unsigned GuestAttestationV1 payload (orchestrator side).

    Only `config_record` is produced by this implementation; claiming
    `signed_runner_claim` or `rooted_measurement` requires evidence this
    orchestrator does not have and is rejected.
    """
    if attestation_level != PRODUCTION_ATTESTATION_LEVEL:
        raise ValueError(
            f"this orchestrator can only emit attestation_level="
            f"{PRODUCTION_ATTESTATION_LEVEL!r}, not {attestation_level!r}"
        )
    payload: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "attestation_level": attestation_level,
        "attestation_level_meaning": ATTESTATION_LEVEL_MEANINGS[attestation_level],
        "trust_root": trust_root,
        "scope": dict(DEFAULT_SCOPE),
        "created_at": created_at,
        "producer": {
            "role": "trusted_orchestrator",
            "component": guest_backend.get("implementation")
            if isinstance(guest_backend, dict)
            else None,
            "component_version": guest_backend.get("implementation_version")
            if isinstance(guest_backend, dict)
            else None,
        },
        "execution_host": execution_host,
        "guest_backend": guest_backend,
        "environment": environment,
        "sessions": sessions,
        "isolation": isolation,
        "quotas": quotas,
        "bindings": bindings,
        "cleanup": cleanup,
        "telemetry": telemetry or {},
        "limitations": list(REQUIRED_LIMITATIONS),
    }
    errors = validate_attestation_structure(payload, require_authentication=False)
    if errors:
        raise ValueError("invalid GuestAttestationV1 payload: " + "; ".join(errors))
    return payload


def validate_attestation_against_record(attestation: Any, record: Any) -> list[str]:
    """Cross-check an attestation against the S1GuestRecordV1 it accompanies."""
    errors: list[str] = []
    if not isinstance(attestation, dict) or not isinstance(record, dict):
        return ["attestation_or_record_not_object"]
    if record.get("attestation") is not None and record.get("attestation") != attestation:
        errors.append("record.attestation_mismatch")
    if record.get("attestation_sha256") is not None:
        _add(
            errors,
            record.get("attestation_sha256") == sha_obj(attestation),
            "record.attestation_sha256_mismatch",
        )
    if record.get("attestation_level") is not None:
        _add(
            errors,
            record.get("attestation_level") == attestation.get("attestation_level"),
            "record.attestation_level_mismatch",
        )
    bindings = attestation.get("bindings")
    if not isinstance(bindings, dict):
        return errors + ["bindings.missing"]
    for field in (
        "context_sha256",
        "binary_sha256",
        "candidate_sha256",
        "case_plan_sha256",
        "runner_script_sha256",
    ):
        _add(errors, bindings.get(field) == record.get(field), f"bindings.{field}.record_mismatch")
    for field in ("input_manifest_sha256", "input_manifest_file_sha256"):
        _add(errors, bindings.get(field) == record.get(field), f"bindings.{field}.record_mismatch")
    _add(
        errors,
        bindings.get("environment_sha256") == record.get("environment_sha256"),
        "bindings.environment_sha256.record_mismatch",
    )
    observations = record.get("observations")
    obs_hashes: dict[str, Any] = {}
    if isinstance(observations, dict):
        for side in ("original", "candidate"):
            meta = observations.get(side)
            if isinstance(meta, dict):
                obs_hashes[side] = meta.get("sha256")
    _add(
        errors,
        bindings.get("observations_sha256") == obs_hashes,
        "bindings.observations_sha256.record_mismatch",
    )
    record_env = record.get("environment")
    attn_env = attestation.get("environment")
    if not isinstance(record_env, dict) or not isinstance(attn_env, dict):
        return errors + ["environment.missing_in_record_or_attestation"]
    for field in SHARED_ENVIRONMENT_FIELDS + (
        "network_disabled",
        "credentials_isolated",
        "host_mounts",
    ):
        _add(
            errors,
            record_env.get(field) == attn_env.get(field),
            f"environment.{field}.record_mismatch",
        )
    backend = attestation.get("guest_backend")
    if isinstance(backend, dict):
        _add(
            errors,
            backend.get("runner_script_sha256") == record.get("runner_script_sha256"),
            "guest_backend.runner_script_sha256.record_mismatch",
        )
        _add(
            errors,
            backend.get("runner_version") == attn_env.get("runner_version"),
            "guest_backend.runner_version.environment_mismatch",
        )
    sessions = record_env.get("sessions")
    attn_sessions = attestation.get("sessions")
    if not isinstance(sessions, dict) or not isinstance(attn_sessions, dict):
        return errors + ["sessions.missing_in_record_or_attestation"]
    snapshot_ids: list[str] = []
    for side in ("original", "candidate"):
        rec_session = sessions.get(side)
        attn_session = attn_sessions.get(side)
        if not isinstance(rec_session, dict) or not isinstance(attn_session, dict):
            errors.append(f"sessions.{side}.missing")
            continue
        _add(
            errors,
            rec_session.get("snapshot_id") == attn_session.get("snapshot_id"),
            f"sessions.{side}.snapshot_id.record_mismatch",
        )
        env = rec_session.get("environment")
        _add(
            errors,
            isinstance(env, dict) and sha_obj(env) == attn_session.get("environment_sha256"),
            f"sessions.{side}.environment_sha256.record_mismatch",
        )
        if isinstance(rec_session.get("snapshot_id"), str):
            snapshot_ids.append(rec_session["snapshot_id"])
        teardown = attn_session.get("teardown")
        _add(
            errors,
            isinstance(teardown, dict) and teardown.get("confirmed") is True,
            f"sessions.{side}.teardown_not_confirmed",
        )
    if len(snapshot_ids) == 2:
        _add(errors, snapshot_ids[0] != snapshot_ids[1], "sessions.snapshot_id_reused")
    return errors


def validate_attestation(
    attestation: Any,
    *,
    key: bytes | None = None,
    expected_key_id: str | None = None,
    record: Any | None = None,
    require_authentication: bool = True,
) -> list[str]:
    """Full fail-closed validation: structure + signature + optional record binding."""
    errors = validate_attestation_structure(
        attestation, require_authentication=require_authentication
    )
    if not isinstance(attestation, dict):
        return errors
    if require_authentication or attestation.get("authentication") is not None:
        errors += verify_attestation_signature(
            attestation, key=key, expected_key_id=expected_key_id
        )
    if record is not None:
        errors += validate_attestation_against_record(attestation, record)
    return errors


def attestation_trust_summary(
    attestation: Any,
    *,
    key: bytes | None = None,
    expected_key_id: str | None = None,
    record: Any | None = None,
) -> dict[str, Any]:
    """Machine-readable trust summary for Verify/consumers; never a verdict."""
    errors = validate_attestation(
        attestation, key=key, expected_key_id=expected_key_id, record=record
    )
    level = attestation.get("attestation_level") if isinstance(attestation, dict) else None
    return {
        "schema_version": "GuestAttestationTrustSummaryV1",
        "valid": not errors,
        "errors": errors,
        "attestation_level": level,
        "trust_root": attestation.get("trust_root") if isinstance(attestation, dict) else None,
        "hardware_remote_attestation": False,
        "full_security_proof": False,
        "scope": attestation.get("scope") if isinstance(attestation, dict) else None,
        "limitations": attestation.get("limitations") if isinstance(attestation, dict) else [],
    }
