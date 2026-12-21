"""Unit tests for GuestAttestationV1 (module:guest).

These are structural/cryptographic unit tests with a synthetic record; they
are NOT isolation evidence. Real guest evidence is under docs/guest/.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lima_test_support import build_attested_record  # noqa: E402

from guest import attestation as ga  # noqa: E402
from guest import run_cases  # noqa: E402

KEY = b"unit-test-orchestrator-key-0123456789"
KEY_ID = "test-key-1"


def _valid() -> dict:
    return build_attested_record(Path("."), key=KEY, key_id=KEY_ID)


def _resign(attestation: dict) -> dict:
    unsigned = {k: v for k, v in attestation.items() if k != "authentication"}
    return ga.sign_attestation(unsigned, key=KEY, key_id=KEY_ID)


def _structure(attestation: dict) -> list[str]:
    return ga.validate_attestation_structure(attestation, require_authentication=False)


def test_valid_attestation_verifies_and_declares_honest_scope() -> None:
    record = _valid()
    att = record["attestation"]
    assert ga.validate_attestation(att, key=KEY, expected_key_id=KEY_ID, record=record) == []
    summary = ga.attestation_trust_summary(att, key=KEY, expected_key_id=KEY_ID, record=record)
    assert summary["valid"] is True
    assert summary["errors"] == []
    assert summary["attestation_level"] == "config_record"
    assert summary["hardware_remote_attestation"] is False
    assert summary["full_security_proof"] is False
    assert summary["trust_root"]
    scope = att["scope"]
    assert scope["hardware_remote_attestation"] is False
    assert scope["full_security_proof"] is False
    assert any("hardware remote attestation" in item for item in scope["does_not_prove"])
    for code in ga.REQUIRED_LIMITATIONS:
        assert code in att["limitations"]
    assert att["producer"]["role"] == "trusted_orchestrator"
    assert att["execution_host"]["host_id"] != att["guest_backend"]["backend_id"]
    assert set(att["sessions"]) == {"original", "candidate"}
    assert att["sessions"]["original"]["snapshot_id"] != att["sessions"]["candidate"]["snapshot_id"]
    assert att["authentication"]["scheme"] == "hmac-sha256"
    assert att["authentication"]["key_id"] == KEY_ID


def test_signature_detects_tampering_wrong_key_and_key_id() -> None:
    record = _valid()
    att = record["attestation"]
    # Tamper any signed field without re-signing -> signature invalid.
    tampered = copy.deepcopy(att)
    tampered["isolation"]["network_disabled"] = False
    tampered["environment"]["network_disabled"] = False
    errors = ga.validate_attestation(tampered, key=KEY)
    assert "authentication.signature_invalid" in errors
    # Wrong key and wrong key id.
    assert "authentication.signature_invalid" in ga.verify_attestation_signature(
        att, key=b"another-key-with-at-least-32-bytes-000"
    )
    assert "authentication.key_id_mismatch" in ga.verify_attestation_signature(
        att, key=KEY, expected_key_id="other-key"
    )
    # Missing key cannot authenticate a signature.
    assert "authentication.key_missing" in ga.verify_attestation_signature(att, key=None)
    # Weak key rejected both when signing and verifying.
    with pytest.raises(ValueError, match="at least 32 bytes"):
        ga.sign_attestation(
            {k: v for k, v in att.items() if k != "authentication"}, key=b"short", key_id="k"
        )
    assert "authentication.key_weak" in ga.verify_attestation_signature(att, key=b"short")
    # Double signing is rejected.
    with pytest.raises(ValueError, match="already authenticated"):
        ga.sign_attestation(att, key=KEY, key_id=KEY_ID)
    # Malformed signature value.
    malformed = copy.deepcopy(att)
    malformed["authentication"]["value"] = "not-hex"
    assert "authentication.value_malformed" in ga.verify_attestation_signature(malformed, key=KEY)
    # Missing authentication fails when required.
    unsigned = {k: v for k, v in att.items() if k != "authentication"}
    assert "authentication.missing" in ga.validate_attestation(unsigned, key=KEY)


def test_structure_rejects_missing_or_contradictory_declarations() -> None:
    base = _valid()["attestation"]
    unsigned = {k: v for k, v in base.items() if k != "authentication"}

    def with_change(mutate) -> dict:
        copy_att = copy.deepcopy(unsigned)
        mutate(copy_att)
        return copy_att

    cases: list[tuple[str, object, str]] = [
        ("not_object", None, "attestation.not_object"),
        (
            "schema",
            lambda a: a.update(schema_version="GuestAttestationV0"),
            "schema_version.invalid",
        ),
        (
            "level_unknown",
            lambda a: a.update(attestation_level="hardware_attestation"),
            "attestation_level.unsupported",
        ),
        (
            "level_meaning",
            lambda a: a.update(attestation_level_meaning="trust me"),
            "attestation_level_meaning.mismatch",
        ),
        ("trust_root", lambda a: a.update(trust_root=""), "trust_root.missing"),
        ("created_at", lambda a: a.update(created_at="yesterday"), "created_at.invalid"),
        (
            "claim_hw",
            lambda a: a["scope"].update(hardware_remote_attestation=True),
            "scope.must_not_claim_hardware_remote_attestation",
        ),
        (
            "claim_proof",
            lambda a: a["scope"].update(full_security_proof=True),
            "scope.must_not_claim_full_security_proof",
        ),
        ("producer", lambda a: a["producer"].update(role="candidate"), "producer.role.invalid"),
        (
            "host_missing",
            lambda a: a["execution_host"].pop("host_id"),
            "execution_host.host_id.missing",
        ),
        (
            "backend_arch",
            lambda a: a["guest_backend"].update(arch="x86_64"),
            "guest_backend.arch.unsupported",
        ),
        (
            "backend_vm",
            lambda a: a["guest_backend"].update(vm_type="wsl2"),
            "guest_backend.vm_type.unsupported",
        ),
        (
            "env_net",
            lambda a: a["environment"].update(network_disabled=False),
            "environment.network_disabled.must_be_true",
        ),
        (
            "env_creds",
            lambda a: a["environment"].update(credentials_isolated=False),
            "environment.credentials_isolated.must_be_true",
        ),
        (
            "env_mount",
            lambda a: a["environment"].update(host_mounts=True),
            "environment.host_mounts.must_be_false",
        ),
        (
            "env_process",
            lambda a: a["environment"].update(process_isolation="process"),
            "environment.process_isolation.must_be_cgroup_v2",
        ),
        (
            "snapshot_reuse",
            lambda a: a["sessions"]["candidate"].update(
                snapshot_id=a["sessions"]["original"]["snapshot_id"]
            ),
            "sessions.snapshot_id_reused",
        ),
        (
            "boot_reuse",
            lambda a: a["sessions"]["candidate"].update(
                boot_id=a["sessions"]["original"]["boot_id"]
            ),
            "sessions.boot_id_reused",
        ),
        (
            "instance_reuse",
            lambda a: a["sessions"]["candidate"].update(
                instance_name=a["sessions"]["original"]["instance_name"]
            ),
            "sessions.instance_name_reused",
        ),
        (
            "fresh_snapshot",
            lambda a: a["sessions"]["candidate"].update(fresh_snapshot=False),
            "sessions.candidate.fresh_snapshot.must_be_true",
        ),
        (
            "teardown_false",
            lambda a: a["sessions"]["original"]["teardown"].update(confirmed=False),
            "sessions.original.teardown_not_confirmed",
        ),
        (
            "iso_mounts",
            lambda a: a["isolation"].update(host_mounts=True),
            "isolation.host_mounts.must_be_false",
        ),
        (
            "iso_mount_evidence",
            lambda a: a["isolation"].update(
                host_mount_evidence={"checked": True, "detected": [{"fstype": "virtiofs"}]}
            ),
            "isolation.host_mount_evidence_invalid",
        ),
        (
            "iso_uid",
            lambda a: a["isolation"].update(candidate_uid=0),
            "isolation.candidate_uid.must_be_non_root",
        ),
        (
            "iso_host_exec",
            lambda a: a["isolation"].update(candidate_executed_on_host=True),
            "isolation.candidate_executed_on_host.must_be_false",
        ),
        (
            "quota_mem",
            lambda a: a["quotas"].update(memory_max_bytes=1024),
            "quotas.memory_max_bytes.mismatch",
        ),
        ("quota_pids", lambda a: a["quotas"].update(pids_max=9999), "quotas.pids_max.mismatch"),
        (
            "quota_cpu",
            lambda a: a["quotas"].update(cpu_max="100000 100000"),
            "quotas.cpu_max.mismatch",
        ),
        (
            "quota_output",
            lambda a: a["quotas"].update(output_cap_bytes_per_stream=1),
            "quotas.output_cap_bytes_per_stream.mismatch",
        ),
        (
            "quota_timeout",
            lambda a: a["quotas"].update(case_timeout_seconds=0),
            "quotas.case_timeout_seconds.invalid",
        ),
        (
            "quota_overall",
            lambda a: a["quotas"].update(case_timeout_seconds=5.0, overall_timeout_seconds=1.0),
            "quotas.overall_timeout_seconds.invalid",
        ),
        (
            "quota_rlimit",
            lambda a: a["quotas"]["rlimits"].update(RLIMIT_AS=1),
            "quotas.rlimits.RLIMIT_AS.mismatch",
        ),
        (
            "binding_missing",
            lambda a: a["bindings"].pop("context_sha256"),
            "bindings.context_sha256.malformed",
        ),
        (
            "binding_obs_missing",
            lambda a: a["bindings"]["observations_sha256"].pop("candidate"),
            "bindings.observations_sha256.malformed",
        ),
        (
            "cleanup_per_case",
            lambda a: a["cleanup"].update(per_case_cleanup_confirmed=False),
            "cleanup.per_case_cleanup_confirmed.must_be_true",
        ),
        (
            "cleanup_teardown",
            lambda a: a["cleanup"]["session_teardown_confirmed"].update(candidate=False),
            "cleanup.session_teardown_confirmed.must_be_true",
        ),
        (
            "limitations_missing",
            lambda a: a["limitations"].remove("not_a_full_security_proof"),
            "limitations.missing_not_a_full_security_proof",
        ),
        ("scope_missing", lambda a: a.pop("scope"), "scope.missing"),
    ]
    assert _structure(base) == []
    for name, mutate, expected in cases:
        if callable(mutate):
            changed = with_change(mutate)
            errors = _structure(changed)
        else:
            errors = _structure(mutate)
        assert expected in errors, (name, expected, errors)


def test_unsupported_levels_require_matching_evidence() -> None:
    base = _valid()["attestation"]
    unsigned = {k: v for k, v in base.items() if k != "authentication"}
    for level, expected in (
        ("signed_runner_claim", "signed_runner_claim.evidence_missing"),
        ("rooted_measurement", "rooted_measurement.evidence_missing"),
    ):
        changed = copy.deepcopy(unsigned)
        changed["attestation_level"] = level
        changed["attestation_level_meaning"] = ga.ATTESTATION_LEVEL_MEANINGS[level]
        errors = _structure(changed)
        assert expected in errors, (level, errors)
    # Builder refuses to emit levels this orchestrator cannot substantiate.
    for level in ("signed_runner_claim", "rooted_measurement"):
        with pytest.raises(ValueError, match="can only emit"):
            ga.build_guest_attestation(
                created_at="2026-12-16T00:00:00Z",
                execution_host={},
                guest_backend={},
                environment={},
                sessions={},
                isolation={},
                quotas={},
                bindings={},
                cleanup={},
                attestation_level=level,
            )
    # Builder rejects structurally invalid payloads too.
    with pytest.raises(ValueError, match="invalid GuestAttestationV1 payload"):
        ga.build_guest_attestation(
            created_at="2026-12-16T00:00:00Z",
            execution_host={"host_id": "h"},
            guest_backend={},
            environment={},
            sessions={},
            isolation={},
            quotas={},
            bindings={},
            cleanup={},
        )


def test_record_cross_checks_reject_tampered_records() -> None:
    base_record = _valid()
    att = base_record["attestation"]

    def check(mutate) -> list[str]:
        record = copy.deepcopy(base_record)
        mutate(record)
        return ga.validate_attestation_against_record(att, record)

    assert ga.validate_attestation_against_record(att, base_record) == []
    assert "bindings.binary_sha256.record_mismatch" in check(
        lambda r: r.update(binary_sha256="e" * 64)
    )
    assert "bindings.observations_sha256.record_mismatch" in check(
        lambda r: r["observations"]["candidate"].update(sha256="f" * 64)
    )
    assert "bindings.environment_sha256.record_mismatch" in check(
        lambda r: r.update(environment_sha256="f" * 64)
    )
    assert "sessions.candidate.snapshot_id.record_mismatch" in check(
        lambda r: r["environment"]["sessions"]["candidate"].update(snapshot_id="other")
    )
    assert "sessions.original.environment_sha256.record_mismatch" in check(
        lambda r: r["environment"]["sessions"]["original"]["environment"].update(kernel="x")
    )
    assert "environment.network_disabled.record_mismatch" in check(
        lambda r: r["environment"].update(network_disabled=False)
    )
    assert "record.attestation_sha256_mismatch" in check(
        lambda r: r.update(attestation_sha256="0" * 64)
    )
    assert "record.attestation_level_mismatch" in check(
        lambda r: r.update(attestation_level="rooted_measurement")
    )
    # Record tamper detected through the combined validator.
    tampered_record = copy.deepcopy(base_record)
    tampered_record["binary_sha256"] = "e" * 64
    errors = ga.validate_attestation(
        tampered_record["attestation"], key=KEY, expected_key_id=KEY_ID, record=tampered_record
    )
    assert "bindings.binary_sha256.record_mismatch" in errors
    # A record whose attestation was replaced by another signed valid attestation
    # must fail the equality and sha bindings.
    unsigned_att = {k: v for k, v in att.items() if k != "authentication"}
    unsigned_att["created_at"] = "2026-12-16T00:00:02Z"
    other_att = ga.sign_attestation(unsigned_att, key=KEY, key_id=KEY_ID)
    replaced = copy.deepcopy(base_record)
    errors = ga.validate_attestation_against_record(other_att, replaced)
    assert "record.attestation_mismatch" in errors
    assert "record.attestation_sha256_mismatch" in errors
    # Host-mount contradiction in a re-signed attestation is still rejected.
    mount_record = build_attested_record(Path("."), key=KEY, key_id=KEY_ID, tamper="host_mounts")
    errors = ga.validate_attestation(
        mount_record["attestation"], key=KEY, expected_key_id=KEY_ID, record=mount_record
    )
    assert "isolation.host_mounts.must_be_false" in errors
    assert "isolation.host_mount_evidence_invalid" in errors
    # Signature tamper on a record whose attestation_sha256 was recomputed.
    sig_record = build_attested_record(Path("."), key=KEY, key_id=KEY_ID, tamper="signature")
    errors = ga.validate_attestation(
        sig_record["attestation"], key=KEY, expected_key_id=KEY_ID, record=sig_record
    )
    assert "authentication.signature_invalid" in errors


def test_attestation_binds_runner_limits_and_snapshot_ids() -> None:
    record = _valid()
    att = record["attestation"]
    assert att["guest_backend"]["runner_script_sha256"] == record["runner_script_sha256"]
    assert att["guest_backend"]["runner_version"] == run_cases.RUNNER_VERSION
    assert att["quotas"]["memory_max_bytes"] == run_cases.CHILD_MEMORY_LIMIT_BYTES
    assert att["quotas"]["pids_max"] == run_cases.CHILD_NPROC_LIMIT
    assert att["quotas"]["cpu_max"] == run_cases.CHILD_CPU_MAX
    assert att["quotas"]["output_cap_bytes_per_stream"] == run_cases.MAX_OUTPUT_BYTES
    assert att["isolation"]["process_isolation"] == "cgroup_v2"
    assert att["isolation"]["candidate_uid"] == 65534
    assert att["isolation"]["candidate_executed_on_host"] is False
    # Original/candidate must not share snapshot ids, boot ids or instances.
    assert (
        att["sessions"]["original"]["environment_sha256"]
        != att["sessions"]["candidate"]["environment_sha256"]
    )
    assert ga.sha_obj(att) == record["attestation_sha256"]
