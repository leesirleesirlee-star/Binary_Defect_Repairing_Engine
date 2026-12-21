"""Verify-side guest attestation/binding/failure-attribution tests (#282).

Uses the real `guest/attestation.py` primitives with an in-process attesting
test-double GuestBackend.  No ELF is executed, no real Lima VM is started and
no guest-marked test is claimed here.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from guest import attestation as guest_attestation
from guest import guest_profile, run_cases
from guest.s1_guest import S1GuestError
from pipeline.verify import attestation as verify_attestation
from pipeline.verify import behaviour
from schemas import oracle_semantics as oracle_sem
from tests.verify import attestation_fixture as att_fixture
from tests.verify.test_behaviour import (
    JOB_ID,
    _attested_env,
    _FakeBackend,
    _FakeSession,
    _make_state,
)

KEY = b"verify-attestation-test-key-0123456789"
KEY_ID = "verify-test-key-1"
NOW = "2026-12-16T14:10:00Z"
PINNED_SESSION_ENV = {
    "image_digest": guest_profile.IMAGE_DIGEST,
    "kernel": guest_profile.GUEST_KERNEL,
    "runtime": guest_profile.GUEST_RUNTIME,
    "runner_version": run_cases.RUNNER_VERSION,
    "process_isolation": "cgroup_v2",
}


class _AttestingSession(_FakeSession):
    def __init__(self, backend: _AttestingBackend, snapshot_id: str, environment: dict) -> None:
        super().__init__(backend, snapshot_id, environment)
        self.teardown: dict[str, Any] | None = None

    def close(self) -> None:
        if self.backend.close_mode == "cleanup_error":
            raise S1GuestError("cleanup_unconfirmed", "instance still listed")
        if self.backend.close_mode == "runtime_error":
            raise RuntimeError("teardown command crashed")
        super().close()
        self.teardown = {
            "confirmed": True,
            "instance_dir_removed": True,
            "attempts": 1,
            "duration_seconds": 0.1,
        }


class _AttestingBackend(_FakeBackend):
    """Test-double GuestBackend that builds real signed GuestAttestationV1."""

    def __init__(
        self,
        *,
        key: bytes = KEY,
        key_id: str = KEY_ID,
        created_at: str = NOW,
        tamper: str | None = None,
        permissive_verify: bool = False,
        close_mode: str | None = None,
        provision_failure: bool = False,
        build_failure: bool = False,
        verify_failure: bool = False,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self.key = key
        self.key_id = key_id
        self.created_at = created_at
        self.tamper = tamper
        self.permissive_verify = permissive_verify
        self.close_mode = close_mode
        self.provision_failure = provision_failure
        self.build_failure = build_failure
        self.verify_failure = verify_failure
        self.attestation: dict[str, Any] | None = None
        self.attestation_context: dict[str, Any] | None = None

    def provision(self, *, side: str) -> _AttestingSession:
        self.provisions.append(side)
        if self.provision_failure:
            raise RuntimeError("guest backend exploded")
        self._counter += 1
        snapshot_id = "snap-shared" if self.same_snapshot else (f"snap-{side}-{self._counter}")
        env = _attested_env(snapshot_id)
        env.update(PINNED_SESSION_ENV)
        env.update(self.env_overrides.get(side, {}))
        session = _AttestingSession(self, snapshot_id, env)
        self.sessions[side] = session
        return session

    def build_attestation(self, *, context: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.build_failure:
            raise S1GuestError("attestation_failed", "orchestrator could not sign")
        if not isinstance(context, dict):
            raise S1GuestError("attestation_failed", "context missing")
        self.attestation_context = context
        record = context["record"]
        env = record["environment"]
        shared = {
            field: env[field] for field in ("image_digest", "kernel", "runtime", "runner_version")
        }
        sessions_overrides: dict[str, Any] = {}
        for side in ("original", "candidate"):
            sctx = context["sessions"][side]
            sessions_overrides[side] = {
                "snapshot_id": sctx["snapshot_id"],
                "instance_name": f"inst-{side}",
                "boot_id": f"boot-{side}",
                "machine_id": "m" * 32,
                "fresh_snapshot": True,
                "created_at": self.created_at,
                "environment_sha256": behaviour._sha_obj(sctx["environment"]),
                "probe_sha256": "7" * 64,
                "teardown": sctx.get("teardown")
                or {
                    "confirmed": True,
                    "instance_dir_removed": True,
                    "attempts": 1,
                    "duration_seconds": 0.1,
                },
            }
        bindings = {
            "context_sha256": record["context_sha256"],
            "binary_sha256": record["binary_sha256"],
            "candidate_sha256": record["candidate_sha256"],
            "case_plan_sha256": record["case_plan_sha256"],
            "runner_script_sha256": record["runner_script_sha256"],
            "input_manifest_sha256": dict(record["input_manifest_sha256"]),
            "input_manifest_file_sha256": dict(record["input_manifest_file_sha256"]),
            "environment_sha256": record["environment_sha256"],
            "observations_sha256": {
                side: record["observations"][side]["sha256"] for side in ("original", "candidate")
            },
        }
        signed = att_fixture.production_attestation(
            bindings=bindings,
            environment=shared,
            key=self.key,
            key_id=self.key_id,
            created_at=self.created_at,
            session_created_at=self.created_at,
            session_overrides=sessions_overrides,
        )
        if self.tamper == "forged_signature":
            signed = copy.deepcopy(signed)
            signed["authentication"]["value"] = "0" * 64
        elif self.tamper == "wrong_trust_root":
            unsigned = {k: v for k, v in signed.items() if k != "authentication"}
            unsigned["trust_root"] = "attacker-controlled trust root"
            signed = guest_attestation.sign_attestation(unsigned, key=self.key, key_id=self.key_id)
        self.attestation = signed
        return signed

    def verify_attestation(self, attestation: Any) -> list[str]:
        if self.permissive_verify:
            return []
        if self.verify_failure:
            return ["authentication.signature_invalid"]
        return guest_attestation.validate_attestation(
            attestation, key=self.key, expected_key_id=self.key_id, require_authentication=True
        )


def _run(
    state: dict[str, Any], tmp_path: Path, monkeypatch: Any, backend: Any, **kwargs: Any
) -> dict[str, Any]:
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend)
    return behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "out",
        **kwargs,
    )


def _direct_attestation(
    *,
    created_at: str = NOW,
    environment_overrides: dict[str, Any] | None = None,
    bindings_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    environment = {
        "image_digest": guest_profile.IMAGE_DIGEST,
        "kernel": guest_profile.GUEST_KERNEL,
        "runtime": guest_profile.GUEST_RUNTIME,
        "runner_version": run_cases.RUNNER_VERSION,
    }
    environment.update(environment_overrides or {})
    bindings = {
        "context_sha256": "1" * 64,
        "binary_sha256": "2" * 64,
        "candidate_sha256": "3" * 64,
        "case_plan_sha256": "4" * 64,
        "runner_script_sha256": "5" * 64,
        "input_manifest_sha256": {"original": "6" * 64, "candidate": "7" * 64},
        "input_manifest_file_sha256": {"original": "8" * 64, "candidate": "9" * 64},
        "environment_sha256": "a" * 64,
        "observations_sha256": {"original": "b" * 64, "candidate": "c" * 64},
    }
    bindings.update(bindings_overrides or {})
    return att_fixture.production_attestation(
        bindings=bindings,
        environment=environment,
        key=KEY,
        key_id=KEY_ID,
        created_at=created_at,
        session_created_at=created_at,
    )


def _resign(attestation: dict[str, Any], **changes: Any) -> dict[str, Any]:
    unsigned = {k: v for k, v in attestation.items() if k != "authentication"}
    unsigned.update(changes)
    return guest_attestation.sign_attestation(unsigned, key=KEY, key_id=KEY_ID)


def _verify_direct(attestation: Any, **kwargs: Any) -> dict[str, Any]:
    kwargs.setdefault("key", KEY)
    kwargs.setdefault("expected_key_id", KEY_ID)
    kwargs.setdefault("now", NOW)
    kwargs.setdefault("environ", {})
    return verify_attestation.verify_guest_attestation(attestation, **kwargs)


# ---------------------------------------------------------------------------
# Production backend resolution and positive attested proof
# ---------------------------------------------------------------------------


def _clear_backend_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "BDRE_GUEST_BACKEND",
        "BDRE_GUEST_ATTESTATION_KEY",
        "BDRE_GUEST_ATTESTATION_KEY_ID",
        "BDRE_GUEST_LIMA_TEMPLATE",
        "BDRE_GUEST_LIMACTL",
    ):
        monkeypatch.delenv(name, raising=False)


def test_resolve_backend_uses_production_resolver_and_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    assert behaviour._resolve_backend() is None
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "unset",
    )
    assert proof["status"] == "not_run"
    assert "guest_backend_unavailable" in proof["reasons"]
    assert proof["attestation"]["verified"] is False

    # Unsupported mode -> UnavailableGuestBackend, provision fails closed.
    monkeypatch.setenv("BDRE_GUEST_BACKEND", "unsupported-mode")
    unavailable = behaviour._resolve_backend()
    assert unavailable is not None
    assert unavailable.failure_code == "backend_mode_unsupported"
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "unsupported",
    )
    assert proof["status"] == "not_run"
    assert any("guest_backend_unavailable" in r for r in proof["reasons"])
    assert "guest_execution_completed" in proof["failed"]

    # lima-vz without the orchestrator HMAC key -> UnavailableGuestBackend.
    monkeypatch.setenv("BDRE_GUEST_BACKEND", "lima-vz")
    no_key = behaviour._resolve_backend()
    assert no_key is not None
    assert no_key.failure_code == "attestation_key_missing"
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "no-key-backend",
    )
    assert proof["status"] == "not_run"
    assert any("guest_backend_unavailable" in r for r in proof["reasons"])

    # Valid env produces the real LimaGuestBackend (resolved, never provisioned
    # here so no limactl/VM is invoked and no ELF runs).
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY", "hex:" + KEY.hex())
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY_ID", KEY_ID)
    resolved = behaviour._resolve_backend()
    assert type(resolved).__name__ == "LimaGuestBackend"
    assert resolved.config.attestation_key_id == KEY_ID
    assert resolved.config.attestation_key == KEY


def test_attested_proof_binds_job_request_oracle_and_attestation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    backend = _AttestingBackend(created_at=NOW)
    proof = _run(
        state,
        tmp_path,
        monkeypatch,
        backend,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "passed"
    assert proof["failed"] == []
    assert backend.provisions == ["original", "candidate"]
    assert backend.attestation is not None

    scope = proof["scope"]
    assert scope["oracle"] == "candidate_exit_code_only"
    assert scope["oracle_profile_id"] == "OracleExitV1"
    assert scope["oracle_profile_version"] == 1
    assert scope["oracle_profile_sha256"] == (proof["oracle_profile"]["sha256"])
    assert scope["required_checks"] == ["exit_code", "signal", "timeout"]
    for not_checked in (
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
        "differential",
    ):
        assert not_checked in scope["not_checked"]
    assert scope["checks_candidate_stdout"] is False
    assert scope["checks_candidate_stderr"] is False
    assert scope["stdout_stderr_recorded_only"] is True
    assert scope["general_equivalence"] is False
    assert scope["attestation"]["required"] is True
    assert scope["attestation"]["verified"] is True
    assert scope["attestation"]["attestation_level"] == "config_record"
    assert scope["attestation"]["backend_id"] == "lima-vz-disposable-v2"
    assert scope["attestation"]["hardware_remote_attestation"] is False
    assert scope["attestation"]["full_security_proof"] is False

    b = proof["bindings"]
    assert b["job_id"] == JOB_ID
    assert b["intake_mode"] == "general_upload"
    assert b["request_fingerprint"] == "7" * 64
    assert b["original_sha256"] == b["binary_sha256"]
    assert b["candidate_sha256"] == state["candidate_sha"]
    assert b["oracle_profile_id"] == "OracleExitV1"
    assert b["oracle_profile_version"] == 1
    assert b["oracle_profile_sha256"] == oracle_sem.oracle_profile_sha256(
        oracle_sem.get_normative_profile("OracleExitV1", 1)
    )
    assert b["attestation_sha256"] == guest_attestation.sha_obj(backend.attestation)
    assert b["attestation_level"] == "config_record"
    assert b["backend_id"] == "lima-vz-disposable-v2"
    assert b["original_observations_sha256"]
    assert b["candidate_observations_sha256"]

    assert proof["attestation"]["verified"] is True
    assert proof["attestation"]["mode"] == "production_attestation"
    assert proof["attestation"]["key_id"] == KEY_ID
    assert proof["backend"]["backend_id"] == "lima-vz-disposable-v2"
    assert proof["backend"]["implementation"] == "guest.lima_backend.LimaGuestBackend"
    assert proof["backend"]["runner_version"] == run_cases.RUNNER_VERSION
    assert proof["backend"]["image_digest"] == guest_profile.IMAGE_DIGEST
    check_ids = {item["id"] for item in proof["checks"]}
    for required_check in (
        "guest_attestation_present",
        "guest_attestation_structure_valid",
        "guest_attestation_hmac_valid",
        "guest_attestation_freshness_valid",
        "guest_attestation_expected_environment_matches",
        "guest_attestation_isolation_valid",
        "guest_attestation_snapshots_distinct",
        "guest_attestation_cleanup_confirmed",
        "guest_attestation_record_binding_matches",
        "guest_attestation_bindings_match_expected",
        "guest_attestation_backend_verified",
        "oracle_profile_scope_explicit",
        "job_request_binding_recomputed",
    ):
        assert required_check in check_ids, required_check
    # Key material must never be persisted in the proof.
    serialized = json.dumps(proof, sort_keys=True)
    assert KEY.hex() not in serialized
    assert KEY.decode() not in serialized


def test_attestation_key_resolved_from_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY", "hex:" + KEY.hex())
    monkeypatch.setenv("BDRE_GUEST_ATTESTATION_KEY_ID", KEY_ID)
    state = _make_state(tmp_path)
    backend = _AttestingBackend(created_at=NOW)
    proof = _run(state, tmp_path, monkeypatch, backend, now=NOW)
    assert proof["status"] == "passed"
    assert proof["attestation"]["verified"] is True
    assert proof["bindings"]["attestation_sha256"]


# ---------------------------------------------------------------------------
# Attestation adversarial cases
# ---------------------------------------------------------------------------


def test_missing_key_or_missing_attestation_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    backend = _AttestingBackend(created_at=NOW)
    proof = _run(state, tmp_path / "nokey", monkeypatch, backend, now=NOW)
    assert proof["status"] == "not_run"
    assert "guest_attestation_key_policy_valid" in proof["failed"]
    assert "guest_attestation_untrusted" in proof["reasons"]
    assert proof["attestation"]["verified"] is False
    assert proof["bindings"]["attestation_sha256"] is None

    # Production/attesting backend with record attestation removed must also
    # fail closed (never pass a record without an attestation).
    backend2 = _AttestingBackend(created_at=NOW)
    original = behaviour.s1_guest.run_s1_observations

    def strip_attestation(**kwargs: Any) -> dict[str, Any]:
        record = original(**kwargs)
        record = {
            k: v
            for k, v in record.items()
            if k not in ("attestation", "attestation_sha256", "attestation_level")
        }
        record_path = Path(kwargs["out_dir"]) / "s1-guest-record.json"
        record_path.write_text(
            json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return record

    monkeypatch.setattr(behaviour.s1_guest, "run_s1_observations", strip_attestation)
    proof2 = _run(
        state,
        tmp_path / "missing",
        monkeypatch,
        backend2,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof2["status"] == "not_run"
    assert "guest_attestation_present" in proof2["failed"]
    assert "guest_attestation_untrusted" in proof2["reasons"]
    assert proof2["attestation"]["verified"] is False

    # A non-attesting test double passes only legacy mode; explicit
    # require_attestation=True fails closed on the missing attestation.
    monkeypatch.setattr(behaviour.s1_guest, "run_s1_observations", original)
    fake = _FakeBackend()
    proof3 = _run(
        state, tmp_path / "required", monkeypatch, fake, require_attestation=True, now=NOW
    )
    assert proof3["status"] == "not_run"
    assert "guest_attestation_present" in proof3["failed"]
    assert "guest_attestation_untrusted" in proof3["reasons"]


def test_forged_signature_and_trust_root_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    # Forged HMAC while the test-double backend's own verifier is permissive:
    # verify-side independent authentication must still reject it.
    forged = _AttestingBackend(created_at=NOW, tamper="forged_signature", permissive_verify=True)
    proof = _run(
        state,
        tmp_path / "forged",
        monkeypatch,
        forged,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "not_run"
    assert "guest_attestation_hmac_valid" in proof["failed"]
    assert "authentication.signature_invalid" in " ".join(proof["reasons"])
    assert proof["attestation"]["verified"] is False

    # A wrong trust root, even if re-signed with the trusted key, is rejected.
    wrong_root = _AttestingBackend(created_at=NOW, tamper="wrong_trust_root")
    proof2 = _run(
        state,
        tmp_path / "trust-root",
        monkeypatch,
        wrong_root,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof2["status"] == "not_run"
    assert "guest_attestation_trust_root_matches" in proof2["failed"]
    assert "trust_root.mismatch" in " ".join(proof2["reasons"])

    # Missing/invalid key id: correct key but expected key id mismatches.
    proof3 = _run(
        state,
        tmp_path / "key-id",
        monkeypatch,
        _AttestingBackend(created_at=NOW),
        attestation_key=KEY,
        attestation_key_id="other-key",
        now=NOW,
    )
    assert proof3["status"] == "not_run"
    assert "guest_attestation_hmac_valid" in proof3["failed"]


def test_stale_future_expired_and_not_before_attestations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    stale = _AttestingBackend(created_at="2026-12-16T12:00:00Z")
    proof = _run(
        state,
        tmp_path / "stale",
        monkeypatch,
        stale,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "not_run"
    assert "guest_attestation_freshness_valid" in proof["failed"]
    assert "created_at.stale" in " ".join(proof["reasons"])

    base = _direct_attestation()
    assert _verify_direct(base)["verified"] is True
    old = _direct_attestation(created_at="2026-12-16T12:00:00Z")
    result = _verify_direct(old)
    assert result["verified"] is False and "created_at.stale" in result["errors"]
    future = _direct_attestation(created_at="2026-12-16T16:00:00Z")
    result = _verify_direct(future)
    assert result["verified"] is False and "created_at.in_future" in result["errors"]
    expired = _resign(base, expires_at="2026-12-16T14:00:00Z")
    result = _verify_direct(expired)
    assert result["verified"] is False and "expires_at.expired" in result["errors"]
    not_yet = _resign(base, not_before="2026-12-16T15:00:00Z")
    result = _verify_direct(not_yet)
    assert result["verified"] is False and "not_before.not_yet_valid" in result["errors"]


@pytest.mark.parametrize(
    "field,bad_value",
    [
        ("image_digest", "sha256:" + "9" * 64),
        ("kernel", "6.8.0-evil"),
        ("runtime", "python-evil"),
        ("runner_version", "evil-runner"),
    ],
)
def test_wrong_pinned_environment_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    bad_value: str,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path / field)
    backend = _AttestingBackend(
        created_at=NOW,
        env_overrides={"original": {field: bad_value}, "candidate": {field: bad_value}},
    )
    proof = _run(
        state,
        tmp_path / field,
        monkeypatch,
        backend,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "not_run"
    assert "guest_attestation_expected_environment_matches" in proof["failed"]
    assert f"{field}.mismatch" in " ".join(proof["reasons"])
    assert proof["attestation"]["verified"] is False


def test_signed_wrong_image_in_attestation_only_is_rejected() -> None:
    bad = _direct_attestation(environment_overrides={"image_digest": "sha256:" + "9" * 64})
    result = _verify_direct(bad)
    assert result["verified"] is False
    assert "environment.image_digest.mismatch" in result["errors"]
    assert "guest_backend.image_digest.mismatch" in result["errors"]

    good = _direct_attestation()
    # Wrong expected level: production expects config_record, not higher claim.
    unsigned = {k: v for k, v in good.items() if k != "authentication"}
    unsigned["attestation_level"] = "signed_runner_claim"
    unsigned["attestation_level_meaning"] = guest_attestation.ATTESTATION_LEVEL_MEANINGS[
        "signed_runner_claim"
    ]
    unsigned["runner_signature"] = {"key_id": "runner", "value": "a" * 64}
    higher = guest_attestation.sign_attestation(unsigned, key=KEY, key_id=KEY_ID)
    result = _verify_direct(higher)
    assert result["verified"] is False
    assert "attestation_level.unexpected" in result["errors"]


def test_attestation_key_policy_validation() -> None:
    assert verify_attestation.resolve_attestation_key_policy(environ={})["errors"] == [
        "attestation_key_missing"
    ]
    weak = verify_attestation.resolve_attestation_key_policy(
        environ={"BDRE_GUEST_ATTESTATION_KEY": "short"}
    )
    assert any("weak" in item for item in weak["errors"])
    malformed = verify_attestation.resolve_attestation_key_policy(
        environ={"BDRE_GUEST_ATTESTATION_KEY": "hex:zz"}
    )
    assert any("malformed" in item for item in malformed["errors"])
    good = verify_attestation.resolve_attestation_key_policy(
        environ={
            "BDRE_GUEST_ATTESTATION_KEY": "hex:" + KEY.hex(),
            "BDRE_GUEST_ATTESTATION_KEY_ID": KEY_ID,
        }
    )
    assert good["errors"] == [] and good["key"] == KEY
    assert good["key_id"] == KEY_ID
    assert good["source"] == "environment"


# ---------------------------------------------------------------------------
# Record / binding / snapshot / cleanup / backend failures
# ---------------------------------------------------------------------------


def test_record_and_expected_binding_mismatches_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    backend = _AttestingBackend(created_at=NOW)
    proof = _run(
        state,
        tmp_path,
        monkeypatch,
        backend,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "passed"
    record_path = tmp_path / "out" / "guest" / "s1-guest-record.json"
    record = json.loads(record_path.read_text(encoding="utf-8"))
    attestation = record["attestation"]
    expected = {
        "context_sha256": proof["bindings"]["context_sha256"],
        "binary_sha256": proof["bindings"]["binary_sha256"],
        "candidate_sha256": proof["bindings"]["candidate_sha256"],
        "case_plan_sha256": proof["bindings"]["case_plan_sha256"],
        "runner_script_sha256": proof["bindings"]["runner_script_sha256"],
        "environment_sha256": proof["bindings"]["environment_sha256"],
        "input_manifest_sha256": proof["bindings"]["input_manifest_sha256"],
        "observations_sha256": {
            "original": proof["bindings"]["original_observations_sha256"],
            "candidate": proof["bindings"]["candidate_observations_sha256"],
        },
    }
    good = _verify_direct(attestation, record=record, expected_bindings=expected)
    assert good["verified"] is True

    wrong_expected = copy.deepcopy(expected)
    wrong_expected["candidate_sha256"] = "0" * 64
    result = _verify_direct(attestation, record=record, expected_bindings=wrong_expected)
    assert result["verified"] is False
    assert "attestation.bindings.candidate_sha256.mismatch" in result["errors"]
    assert "record.candidate_sha256.mismatch" in result["errors"]

    wrong_record = copy.deepcopy(record)
    wrong_record["binary_sha256"] = "0" * 64
    result = _verify_direct(attestation, record=wrong_record, expected_bindings=expected)
    assert result["verified"] is False
    assert any("bindings.binary_sha256" in e for e in result["errors"])

    wrong_hash_record = copy.deepcopy(record)
    wrong_hash_record["attestation_sha256"] = "0" * 64
    result = _verify_direct(attestation, record=wrong_hash_record, expected_bindings=expected)
    assert result["verified"] is False
    assert "record.attestation_sha256_mismatch" in result["errors"]

    wrong_binding_att = copy.deepcopy(attestation)
    wrong_binding_att["bindings"]["candidate_sha256"] = "0" * 64
    result = _verify_direct(wrong_binding_att, record=record, expected_bindings=expected)
    assert result["verified"] is False

    # Original/candidate hash mismatch at the behaviour input boundary: fail
    # closed before any guest provision.
    fresh_backend = _AttestingBackend(created_at=NOW)
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: fresh_backend)
    bad_sha = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256="0" * 64,
        artifact_root=state["root"],
        out_dir=tmp_path / "bad-sha",
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert bad_sha["status"] == "not_run"
    assert "inputs_independently_validated" in bad_sha["failed"]
    assert fresh_backend.provisions == []


def test_snapshot_reuse_partial_run_cleanup_and_backend_crash_are_not_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    cases = [
        ("reuse", _AttestingBackend(same_snapshot=True, created_at=NOW)),
        ("drop", _AttestingBackend(drop_case=True, created_at=NOW)),
        ("cleanup", _AttestingBackend(close_mode="cleanup_error", created_at=NOW)),
        ("close-runtime", _AttestingBackend(close_mode="runtime_error", created_at=NOW)),
        ("provision", _AttestingBackend(provision_failure=True, created_at=NOW)),
        ("build", _AttestingBackend(build_failure=True, created_at=NOW)),
        ("verify", _AttestingBackend(verify_failure=True, created_at=NOW)),
    ]
    for label, backend in cases:
        proof = _run(
            state,
            tmp_path / label,
            monkeypatch,
            backend,
            attestation_key=KEY,
            attestation_key_id=KEY_ID,
            now=NOW,
        )
        assert proof["status"] == "not_run", label
        assert proof["status"] not in ("passed", "failed"), label
        assert proof["attestation"]["verified"] is False, label
        assert proof["failed"], label
        assert "guest_execution_completed" in proof["failed"], label
        assert any(
            r.startswith(("guest_error", "guest_backend_unavailable")) for r in proof["reasons"]
        ), (label, proof["reasons"])


def test_cleanup_failure_attribution_details(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    proof = _run(
        state,
        tmp_path,
        monkeypatch,
        _AttestingBackend(close_mode="cleanup_error", created_at=NOW),
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof["status"] == "not_run"
    assert "guest_cleanup_unconfirmed" in proof["reasons"]
    assert any("cleanup_unconfirmed" in r for r in proof["reasons"])


# ---------------------------------------------------------------------------
# Scope / oracle profile / job-request binding
# ---------------------------------------------------------------------------


def test_oracle_profile_and_job_request_mismatch_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_backend_env(monkeypatch)
    state = _make_state(tmp_path)
    backend = _AttestingBackend(created_at=NOW)
    proof = _run(
        state,
        tmp_path / "req",
        monkeypatch,
        backend,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
        job_request_fingerprint="0" * 64,
    )
    assert proof["status"] == "not_run"
    assert "inputs_independently_validated" in proof["failed"]
    assert any(r.startswith("input_invalid") for r in proof["reasons"])
    assert backend.provisions == []

    # Malformed/missing context request fingerprint fails closed.
    bad_context = copy.deepcopy(state["context"])
    bad_context["provenance"]["job_request_fingerprint"] = "not-a-fingerprint"
    backend2 = _AttestingBackend(created_at=NOW)
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend2)
    proof2 = behaviour.run_s1_behaviour_check(
        context=bad_context,
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "bad-context",
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
    )
    assert proof2["status"] == "not_run"
    assert "inputs_independently_validated" in proof2["failed"]
    assert backend2.provisions == []

    # Oracle profile mismatch: only normative OracleExitV1 is supported here.
    modified = copy.deepcopy(oracle_sem.get_normative_profile("OracleExitV1", 1))
    modified["profile_version"] = 2
    backend3 = _AttestingBackend(created_at=NOW)
    proof3 = _run(
        state,
        tmp_path / "oracle",
        monkeypatch,
        backend3,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
        oracle_profile=modified,
    )
    assert proof3["status"] == "not_run"
    assert any("unsupported_expectation" in r for r in proof3["reasons"])
    assert backend3.provisions == []

    # The explicit canonical OracleExitV1 profile is accepted and bound.
    canonical = oracle_sem.get_normative_profile("OracleExitV1", 1)
    backend4 = _AttestingBackend(created_at=NOW)
    proof4 = _run(
        state,
        tmp_path / "canonical",
        monkeypatch,
        backend4,
        attestation_key=KEY,
        attestation_key_id=KEY_ID,
        now=NOW,
        oracle_profile=canonical,
    )
    assert proof4["status"] == "passed"
    assert proof4["bindings"]["oracle_profile_sha256"] == (
        oracle_sem.oracle_profile_sha256(canonical)
    )


# ---------------------------------------------------------------------------
# Shared production validator / freshness/trust root/level details
# ---------------------------------------------------------------------------


def test_gate_validator_factory_uses_same_policy() -> None:
    attestation = _direct_attestation()
    validator = verify_attestation.make_gate_attestation_validator(
        key=KEY,
        expected_key_id=KEY_ID,
        now=NOW,
    )
    assert validator is not None
    good = validator(attestation, bindings={}, expected={})
    assert good["trusted"] is True
    assert good["attestation_sha256"] == guest_attestation.sha_obj(attestation)
    assert good["attestation_level"] == "config_record"

    validator_key = verify_attestation.make_gate_attestation_validator(
        key=b"z" * 32,
        expected_key_id=KEY_ID,
        now=NOW,
    )
    assert validator_key is not None
    bad = validator_key(attestation, bindings={}, expected={})
    assert bad["trusted"] is False
    assert bad["reason_codes"] == ["guest_attestation_untrusted"]

    # Missing key (env empty) fails closed.
    missing = verify_attestation.make_gate_attestation_validator(environ={}, now=NOW)
    assert missing is not None
    result = missing(attestation, bindings={}, expected={})
    assert result["trusted"] is False
    # Wrong trust root / level / stale via direct helper.
    wrong_root = _resign(attestation, trust_root="attacker root")
    assert _verify_direct(wrong_root)["verified"] is False
    higher = verify_attestation.verify_guest_attestation(
        attestation,
        key=KEY,
        expected_key_id=KEY_ID,
        now=NOW,
        environ={},
        expected_attestation_level="signed_runner_claim",
    )
    assert higher["verified"] is False
    stale = verify_attestation.verify_guest_attestation(
        attestation,
        key=KEY,
        expected_key_id=KEY_ID,
        now="2026-12-16T20:00:00Z",
        environ={},
    )
    assert stale["verified"] is False
