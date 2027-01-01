"""Contract tests for Runner-1 extension ports/DTOs and A1 composition seam."""

from __future__ import annotations

import ast
import copy
from pathlib import Path

import pytest

from pipeline.jobs.repair_runner_contract import RUNNER_ENABLED_DEFAULT, RunnerPorts
from pipeline.jobs.repair_runner_ports import (
    A1_TRANSPORT,
    ADAPTER_OWNER_MATRIX,
    ALL_PORT_NAMES,
    BASE_PORT_NAMES,
    COMPOSITION_KIND,
    MAX_HINT_CHARS,
    MAX_HINTS,
    RUNNER1_ENABLED_DEFAULT,
    MemoryHintsPort,
    ParticipationReaderPort,
    PortTimeoutError,
    ProviderPlanGeneratorPort,
    RunnerPortError,
    VerifierAttestationPort,
    canonical_sha256,
    compose_runner1_ports,
    sha256_text,
    validate_attestation_check,
    validate_attestation_expectations,
    validate_memory_hints_request,
    validate_memory_hints_result,
    validate_participation_read,
    validate_participation_read_request,
    validate_provider_plan_request,
    validate_provider_plan_result,
    validate_runner1_composition,
    validate_verifier_attestation,
)

JOB_ID = "tsk_0123456789abcdef"
FP = "b" * 64
HEX1 = "1" * 64
HEX2 = "2" * 64
HEX3 = "3" * 64
NOW = "2026-12-27T12:00:00Z"


def _provider_request() -> dict:
    return {
        "schema_version": "ProviderPlanRequestV1",
        "job_id": JOB_ID,
        "request_fingerprint": FP,
        "prompt_sha256": HEX1,
        "arm": "evolve",
        "prompt_provenance_sha256": HEX2,
        "provider_policy_ref": "provider-policy-1",
        "allowed_provider_ids": ["provider-a"],
        "budget": {"max_tokens": 1000, "max_usd": 0.5, "timeout_seconds": 30},
        "attempt": 1,
        "now": NOW,
    }


def _provider_result(request: dict, *, real: bool = False) -> dict:
    if real:
        provider = {
            "provider_id": "provider-a",
            "model": "model-x",
            "model_version": "1",
            "sampling": {},
            "usage": {"tokens": 10},
        }
    else:
        provider = {
            "provider_id": "offline-placeholder",
            "model": "offline-demo",
            "model_version": "0",
            "sampling": {},
            "usage": {},
        }
    plan = {"guards": ["guard index"]}
    result = {
        "schema_version": "ProviderPlanResultV1",
        "job_id": request["job_id"],
        "request_fingerprint": request["request_fingerprint"],
        "prompt_sha256": request["prompt_sha256"],
        "arm": request["arm"],
        "provider": provider,
        "real_provider": real,
        "plan": plan,
        "plan_sha256": canonical_sha256(plan),
        "created_at": NOW,
    }
    result["plan_record_sha256"] = canonical_sha256(result)
    return result


def _memory_request() -> dict:
    return {
        "schema_version": "MemoryHintsRequestV1",
        "job_id": JOB_ID,
        "request_fingerprint": FP,
        "binary_sha256": HEX1,
        "contract_sha256": HEX2,
        "case_id": "case-1",
        "defect_class": "cwe-121",
        "now": NOW,
        "expected_snapshot_sha256": HEX3,
        "expected_ledger_sha256": "4" * 64,
        "expected_ledger_revision": 2,
        "timeout_seconds": 10,
    }


def _memory_result(request: dict) -> dict:
    prompt_ids = ["ep-a", "skill-a"]
    block = "Memory hints block: ep-a; skill-a"
    block_sha = sha256_text(block)
    return {
        "schema_version": "MemoryHintsResultV1",
        "job_id": request["job_id"],
        "request_fingerprint": request["request_fingerprint"],
        "snapshot_sha256": request["expected_snapshot_sha256"],
        "skill_library_sha256": None,
        "ledger_sha256": request["expected_ledger_sha256"],
        "ledger_revision": request["expected_ledger_revision"],
        "prompt_hint_ids": prompt_ids,
        "retrieved_hint_ids": prompt_ids,
        "unused_hint_ids": [],
        "hint_kinds": {"ep-a": "episode", "skill-a": "skill"},
        "prompt_block": block,
        "prompt_block_sha256": block_sha,
        "memory_hints_provenance": {
            "memory_hints_applied": True,
            "hint_ids": prompt_ids,
            "block_sha256": block_sha,
        },
        "lifecycle_status": "active",
        "now": NOW,
    }


def _part_request() -> dict:
    return {
        "schema_version": "ParticipationReadRequestV1",
        "job_id": JOB_ID,
        "request_fingerprint": FP,
        "now": NOW,
        "timeout_seconds": 5,
    }


def _part_result(request: dict, *, found: bool = True) -> dict:
    return {
        "schema_version": "ParticipationReadV1",
        "job_id": request["job_id"],
        "request_fingerprint": request["request_fingerprint"],
        "found": found,
        "participation_id": "part-1" if found else None,
        "canonical_sha256": HEX1 if found else None,
        "records": [{"id": "part-1"}] if found else [],
        "unused_hint_ids": [],
        "missing_hint_ids": [],
        "stage_counts": {"entered": 1, "verified": 1, "success": 0},
        "projection_status": {"valid": True, "issues": []},
        "authority": "canonical_store",
        "projection_trusted": False,
    }


def _attestation() -> dict:
    return {
        "schema_version": 1,
        "kind": "VerifierAttestationV1",
        "issuer_id": "issuer-test",
        "key_id": "key-test-1",
        "issued_at": "2026-12-27T11:00:00Z",
        "valid_until": "2026-12-28T11:00:00Z",
        "revocation_ref": "rev-1",
        "verifier_version": "1",
        "policy_version": "policy-1",
        "job_id": JOB_ID,
        "candidate_digest": HEX1,
        "original_binary_digest": HEX2,
        "contract_digest": HEX3,
        "result_digest": "4" * 64,
        "environment_ref": "env-1",
        "signature": "test-hmac-signature",
    }


def _expectations() -> dict:
    return {
        "schema_version": "AttestationExpectationsV1",
        "kind": "AttestationExpectationsV1",
        "job_id": JOB_ID,
        "request_fingerprint": FP,
        "candidate_digest": HEX1,
        "original_binary_digest": HEX2,
        "contract_digest": HEX3,
        "result_digest": "4" * 64,
        "environment_ref": "env-1",
        "expected_issuer_ids": ["issuer-test"],
        "expected_key_ids": ["key-test-1"],
        "trust_policy_ref": "trust-policy-test-only",
        "now": NOW,
    }


def _att_check(*, valid: bool = True) -> dict:
    body = {k: v for k, v in _attestation().items() if k != "signature"}
    if valid:
        return {
            "schema_version": "AttestationCheckV1",
            "kind": "AttestationCheckV1",
            "valid": True,
            "reason_code": "attestation_valid",
            "signed_body_sha256": canonical_sha256(body),
            "issuer_key_trust": "test_only",
            "revocation_status": "not_revoked",
            "trust_policy_ref": "trust-policy-test-only",
            "claims": {"test_only": True, "production_trust_root": False},
        }
    return {
        "schema_version": "AttestationCheckV1",
        "kind": "AttestationCheckV1",
        "valid": False,
        "reason_code": "attestation_revoked",
        "signed_body_sha256": canonical_sha256(body),
        "issuer_key_trust": "test_only",
        "revocation_status": "revoked",
        "trust_policy_ref": "trust-policy-test-only",
        "claims": {"test_only": True, "production_trust_root": False},
    }


# --- fake / failure adapters (test doubles only; no I/O) --------------------


class FakeProviderPlanGenerator:
    ADAPTER_ID = "provider_plan_generator-adapter"
    ADAPTER_VERSION = 1

    def __init__(self, *, real: bool = False, fail: str = "none") -> None:
        self.real = real
        self.fail = fail
        self.calls: list[dict] = []

    def generate_plan(self, request: dict) -> dict:
        req = validate_provider_plan_request(request)
        self.calls.append(copy.deepcopy(req))
        if self.fail == "timeout":
            raise PortTimeoutError("provider_plan_generator", req["budget"]["timeout_seconds"])
        result = _provider_result(req, real=self.real)
        if self.fail == "forged":
            result["plan_sha256"] = "0" * 64
        elif self.fail == "caller_flag":
            result["verified"] = True
        elif self.fail == "fake_real":
            result["provider"] = {
                "provider_id": "offline-placeholder",
                "model": "offline-demo",
                "model_version": "0",
                "sampling": {},
                "usage": {},
            }
            result["real_provider"] = True
            result["plan_record_sha256"] = canonical_sha256(
                {k: v for k, v in result.items() if k != "plan_record_sha256"}
            )
        elif self.fail == "scope":
            result["job_id"] = "tsk_other"
        return validate_provider_plan_result(result, req)


class FakeMemoryHints:
    ADAPTER_ID = "memory_hints-adapter"
    ADAPTER_VERSION = 1

    def __init__(self, *, fail: str = "none") -> None:
        self.fail = fail
        self.calls: list[dict] = []

    def load_memory_hints(self, request: dict) -> dict:
        req = validate_memory_hints_request(request)
        self.calls.append(copy.deepcopy(req))
        if self.fail == "timeout":
            raise PortTimeoutError("memory_hints", float(req.get("timeout_seconds", 10)))
        result = _memory_result(req)
        if self.fail == "forged_block":
            result["prompt_block_sha256"] = "0" * 64
        elif self.fail == "revoked":
            result["lifecycle_status"] = "revoked"
        elif self.fail == "caller_flag":
            result["verified"] = True
        elif self.fail == "scope":
            result["snapshot_sha256"] = "f" * 64
        return validate_memory_hints_result(result, req)


class FakeParticipationReader:
    ADAPTER_ID = "participation_reader-adapter"
    ADAPTER_VERSION = 1

    def __init__(self, *, found: bool = True, fail: str = "none") -> None:
        self.found = found
        self.fail = fail
        self.calls: list[str] = []

    def read(self, request: dict) -> dict:
        req = validate_participation_read_request(request)
        self.calls.append("read")
        if self.fail == "timeout":
            raise PortTimeoutError("participation_reader", float(req.get("timeout_seconds", 30)))
        result = _part_result(req, found=self.found)
        if self.fail == "projection":
            result["authority"] = "derived_projection"
        return validate_participation_read(result, req)

    def validate_index(self, request: dict) -> dict:
        self.calls.append("validate_index")
        return {"schema_version": "ProjectionStatusV1", "kind": "ProjectionStatusV1", "valid": True}

    def rebuild_index(self, request: dict) -> dict:
        self.calls.append("rebuild_index")
        return {"schema_version": "RebuildResultV1", "kind": "RebuildResultV1", "rebuilt": True}

    def summarize_experiment(self, request: dict) -> dict:
        self.calls.append("summarize_experiment")
        return {
            "schema_version": "ExperimentSummaryV1",
            "kind": "ExperimentSummaryV1",
            "counts": {},
        }


class FakeRevocationLookup:
    def __init__(self, status: str = "not_revoked") -> None:
        self.status = status

    def lookup(self, revocation_ref: str, *, now: str) -> dict:
        return {"revocation_ref": revocation_ref, "status": self.status, "now": now}


class FakeVerifierAttestation:
    ADAPTER_ID = "verifier_attestation-adapter"
    ADAPTER_VERSION = 1

    def __init__(self, *, fail: str = "none") -> None:
        self.fail = fail
        self.calls: list[str] = []

    def verify_attestation(
        self,
        attestation: dict,
        *,
        expected: dict,
        trust_policy_ref: str,
        now: str,
        revocation_lookup,
    ) -> dict:
        self.calls.append("verify_attestation")
        if self.fail == "timeout":
            raise PortTimeoutError("verifier_attestation", 15.0)
        validate_verifier_attestation(attestation)
        validate_attestation_expectations(expected)
        if self.fail == "production_claim":
            check = _att_check()
            check["claims"] = {"test_only": False, "production_trust_root": True}
        elif self.fail == "revoked":
            check = _att_check(valid=False)
        else:
            check = _att_check()
        return validate_attestation_check(check)

    def attest(self, verdict: dict, *, key_ref: str) -> dict:
        self.calls.append("attest")
        if not isinstance(verdict, dict) or not isinstance(key_ref, str) or not key_ref:
            raise RunnerPortError("port_invalid_request", "verdict/key_ref invalid")
        return copy.deepcopy(_attestation())


class BasePortStub:
    ADAPTER_VERSION = 1

    def build_prompt(self, request: dict) -> dict:
        return {"prompt": "p"}

    def gated_prompt(self, prompt: dict, request: dict) -> dict:
        return {"prompt": "p"}

    def verify_approval(self, binding: dict) -> dict:
        return {"approval_id": "a", "valid": True}

    def apply(self, intent: dict, idempotency_key: str) -> dict:
        return {"applied": True}

    def collect_guest_evidence(self, applied: dict) -> dict:
        return {"sha256": HEX1}

    def verify(self, guest_evidence: dict) -> dict:
        return {"verifier_verified": True}

    def record_participation(self, verified: dict) -> dict:
        return {"participation_id": "part-1"}


def _composition(*, enabled: bool = False, extensions: bool = True) -> dict:
    adapters: dict[str, dict] = {}
    for port in BASE_PORT_NAMES:
        owner = ADAPTER_OWNER_MATRIX[port]["owner_module"]
        transport = "in_process_jobs" if port == "approval" else A1_TRANSPORT
        adapters[port] = {
            "adapter_id": f"{port}-adapter",
            "owner_module": owner,
            "public_api": f"public-{port}",
            "transport": transport,
        }
    if extensions:
        for port in (
            "provider_plan_generator",
            "memory_hints",
            "participation_reader",
            "verifier_attestation",
        ):
            owner = ADAPTER_OWNER_MATRIX[port]["owner_module"]
            adapters[port] = {
                "adapter_id": f"{port}-adapter",
                "owner_module": owner,
                "public_api": f"public-{port}",
                "transport": A1_TRANSPORT,
            }
    return {
        "schema_version": 1,
        "kind": COMPOSITION_KIND,
        "enabled": enabled,
        "transport": A1_TRANSPORT,
        "default_timeout_seconds": 30,
        "composition_ref": "runner1-test-composition",
        "adapters": adapters,
    }


# --- provider plan port -----------------------------------------------------


def test_provider_request_and_result_success_and_offline_placeholder() -> None:
    req = validate_provider_plan_request(_provider_request())
    offline = FakeProviderPlanGenerator(real=False).generate_plan(req)
    validate_provider_plan_result(offline, req)
    assert offline["real_provider"] is False
    assert offline["provider"]["provider_id"] == "offline-placeholder"
    real = FakeProviderPlanGenerator(real=True).generate_plan(req)
    validate_provider_plan_result(real, req)
    assert real["real_provider"] is True and real["provider"]["provider_id"] == "provider-a"
    # caller flags / secrets / unknown fields in request are rejected.
    for key, value in (
        ("verified", True),
        ("applied", True),
        ("gate_passed", True),
        ("real_provider", True),
    ):
        bad = {**req, key: value}
        with pytest.raises(RunnerPortError):
            validate_provider_plan_request(bad)
    with pytest.raises(RunnerPortError, match="secret_or_sealed"):
        validate_provider_plan_request({**req, "api_key": "x"})
    with pytest.raises(RunnerPortError):
        validate_provider_plan_request(
            {**req, "budget": {"max_tokens": 0, "max_usd": 0, "timeout_seconds": 30}}
        )


def test_provider_forged_fake_real_scope_timeout_and_caller_flags_cannot_succeed() -> None:
    req = validate_provider_plan_request(_provider_request())
    for fail, match in (
        ("forged", "port_evidence_forged"),
        ("caller_flag", "port_caller_flag_forbidden"),
        ("fake_real", "port_evidence_forged"),
        ("scope", "port_scope_mismatch"),
    ):
        with pytest.raises(RunnerPortError, match=match):
            FakeProviderPlanGenerator(fail=fail).generate_plan(req)
    with pytest.raises(PortTimeoutError) as exc:
        FakeProviderPlanGenerator(fail="timeout").generate_plan(req)
    err = exc.value
    assert err.code == "port_timeout"
    assert err.port == "provider_plan_generator"
    assert err.retryable is False and err.outcome_uncertain is True
    assert err.as_dict()["outcome_uncertain"] is True
    # Result-level caller flags and forged hashes are rejected.
    good = _provider_result(req)
    for key, value in (("verified", True), ("applied", True), ("approved", True)):
        bad = {**good, key: value}
        with pytest.raises(RunnerPortError):
            validate_provider_plan_result(bad, req)
    bad = {**good, "plan_sha256": "0" * 64}
    with pytest.raises(RunnerPortError, match="port_evidence_forged"):
        validate_provider_plan_result(bad, req)
    bad = {
        **good,
        "provider": {**good["provider"], "provider_id": "provider-a"},
        "real_provider": True,
    }
    bad["plan_record_sha256"] = canonical_sha256(
        {k: v for k, v in bad.items() if k != "plan_record_sha256"}
    )
    with pytest.raises(RunnerPortError, match="port_evidence_forged"):
        validate_provider_plan_result(bad, req)
    with pytest.raises(RunnerPortError, match="port_scope_mismatch"):
        validate_provider_plan_result({**good, "prompt_sha256": "f" * 64}, req)


# --- memory hints port ------------------------------------------------------


def test_memory_hints_success_scope_lifecycle_and_provenance() -> None:
    req = validate_memory_hints_request(_memory_request())
    fake = FakeMemoryHints()
    result = fake.load_memory_hints(req)
    validate_memory_hints_result(result, req)
    assert result["prompt_hint_ids"] == ["ep-a", "skill-a"]
    assert result["unused_hint_ids"] == []
    # Request caller flags rejected; expected_* pins are legitimate allowlist fields.
    for key in ("verified", "applied", "approved", "success"):
        with pytest.raises(RunnerPortError):
            validate_memory_hints_request({**req, key: True})
    with pytest.raises(RunnerPortError, match="secret_or_sealed"):
        validate_memory_hints_request({**req, "sealed_notes": "x"})
    # Forged/block/evidence/lifecycle/scope failures.
    for fail, match in (
        ("forged_block", "port_evidence_forged"),
        ("revoked", "port_lifecycle_inactive"),
        ("caller_flag", "port_caller_flag_forbidden"),
        ("scope", "port_scope_mismatch"),
    ):
        with pytest.raises(RunnerPortError, match=match):
            FakeMemoryHints(fail=fail).load_memory_hints(req)
    with pytest.raises(PortTimeoutError) as exc:
        FakeMemoryHints(fail="timeout").load_memory_hints(req)
    assert exc.value.code == "port_timeout" and exc.value.port == "memory_hints"
    good = _memory_result(req)
    # Tampered ids/hashes/provenance/missing evidence and success claims fail closed.
    cases = [
        {**good, "prompt_hint_ids": ["ep-a", "ghost"]},
        {**good, "unused_hint_ids": ["skill-a"]},
        {**good, "retrieved_hint_ids": ["ep-a"]},
        {**good, "hint_kinds": {"ep-a": "episode"}},
        {**good, "hint_kinds": {"ep-a": "episode", "skill-a": "unknown"}},
        {**good, "prompt_block": "tampered", "prompt_block_sha256": good["prompt_block_sha256"]},
        {**good, "memory_hints_provenance": {}},
        {**good, "memory_hints_provenance": {"memory_hints_applied": True, "verified": True}},
        {
            **good,
            "memory_hints_provenance": {"memory_hints_applied": True, "success_claimed": True},
        },
        {**good, "lifecycle_status": "expired"},
        {**good, "lifecycle_status": "revoked"},
        {**good, "snapshot_sha256": "f" * 64},
        {**good, "ledger_revision": 99},
        {**good, "verified": True},
    ]
    for bad in cases:
        with pytest.raises(RunnerPortError):
            validate_memory_hints_result(bad, req)


# --- participation reader port ----------------------------------------------


def test_participation_reader_success_and_projection_never_trusted() -> None:
    req = validate_participation_read_request(_part_request())
    fake = FakeParticipationReader()
    result = fake.read(req)
    validate_participation_read(result, req)
    assert result["found"] is True and result["authority"] == "canonical_store"
    assert result["projection_trusted"] is False
    absent = FakeParticipationReader(found=False).read(req)
    validate_participation_read(absent, req)
    assert absent["participation_id"] is None and absent["canonical_sha256"] is None
    assert fake.validate_index(req)["kind"] == "ProjectionStatusV1"
    assert fake.rebuild_index(req)["rebuilt"] is True
    assert fake.summarize_experiment(req)["kind"] == "ExperimentSummaryV1"
    with pytest.raises(RunnerPortError, match="port_evidence_missing"):
        FakeParticipationReader(fail="projection").read(req)
    with pytest.raises(PortTimeoutError):
        FakeParticipationReader(fail="timeout").read(req)
    good = _part_result(req)
    for bad in (
        {**good, "projection_trusted": True},
        {**good, "authority": "derived_projection"},
        {**good, "participation_id": None},
        {**good, "canonical_sha256": None},
        {**good, "found": False},
        {**good, "projection_status": {"valid": True, "verified": True}},
        {**good, "verified": True},
    ):
        with pytest.raises(RunnerPortError):
            validate_participation_read(bad, req)
    with pytest.raises(RunnerPortError, match="port_scope_mismatch"):
        validate_participation_read({**good, "job_id": "tsk_other"}, req)


# --- verifier attestation port (test-only trust boundary) -------------------


def test_attestation_port_test_only_boundary_and_failures() -> None:
    att = validate_verifier_attestation(_attestation())
    exp = validate_attestation_expectations(_expectations())
    fake = FakeVerifierAttestation()
    check = fake.verify_attestation(
        att,
        expected=exp,
        trust_policy_ref="trust-policy-test-only",
        now=NOW,
        revocation_lookup=FakeRevocationLookup(),
    )
    assert validate_attestation_check(check)["valid"] is True
    assert check["claims"]["production_trust_root"] is False
    assert check["issuer_key_trust"] == "test_only"
    revoked = FakeVerifierAttestation(fail="revoked").verify_attestation(
        att,
        expected=exp,
        trust_policy_ref="trust-policy-test-only",
        now=NOW,
        revocation_lookup=FakeRevocationLookup("revoked"),
    )
    assert revoked["valid"] is False and revoked["reason_code"] == "attestation_revoked"
    with pytest.raises(RunnerPortError, match="port_attestation_trust_unproven"):
        FakeVerifierAttestation(fail="production_claim").verify_attestation(
            att,
            expected=exp,
            trust_policy_ref="trust-policy-test-only",
            now=NOW,
            revocation_lookup=FakeRevocationLookup(),
        )
    with pytest.raises(PortTimeoutError):
        FakeVerifierAttestation(fail="timeout").verify_attestation(
            att,
            expected=exp,
            trust_policy_ref="trust-policy-test-only",
            now=NOW,
            revocation_lookup=FakeRevocationLookup(),
        )
    signed = fake.attest({"verdict": "verified"}, key_ref="test-key-1")
    validate_verifier_attestation(signed)
    good = _att_check()
    for bad in (
        {**good, "claims": {"test_only": False, "production_trust_root": True}},
        {**good, "valid": False},
        {**good, "revocation_status": "revoked"},
        {**good, "issuer_key_trust": "untrusted"},
        {**good, "reason_code": "unknown_code"},
        {**good, "signed_body_sha256": "not-hex"},
        {**good, "claims": {"test_only": False, "production_trust_root": False}},
    ):
        with pytest.raises(RunnerPortError):
            validate_attestation_check(bad)
    # Attestation request/tamper failures.
    for bad_att in (
        {**att, "schema_version": 2},
        {**att, "job_id": "bad id"},
        {**att, "candidate_digest": "abc"},
        {**att, "signature": ""},
        {**att, "private_key": "x"},
    ):
        with pytest.raises(RunnerPortError):
            validate_verifier_attestation(bad_att)
    with pytest.raises(RunnerPortError, match="secret_or_sealed"):
        validate_verifier_attestation({**att, "sealed_notes": "x"})


# --- composition root / DI / default off -----------------------------------


def test_composition_default_off_never_invokes_factories() -> None:
    assert RUNNER1_ENABLED_DEFAULT is False
    assert RUNNER_ENABLED_DEFAULT is False
    doc = _composition(enabled=False)
    validated = validate_runner1_composition(doc)
    assert validated["enabled"] is False
    calls: list[str] = []

    def factory(spec: dict) -> object:
        calls.append(spec["adapter_id"])
        return BasePortStub()

    bundle = compose_runner1_ports(
        {k: v for k, v in doc.items() if k != "enabled"}, factories=lambda s: factory(s)
    )
    assert bundle.enabled is False and bundle.base_ports is None
    assert bundle.extensions.provider_plan_generator is None
    assert calls == []
    # Omitted enabled defaults disabled.
    omitted = {k: v for k, v in doc.items() if k != "enabled"}
    assert validate_runner1_composition(omitted)["enabled"] is False


def test_composition_enabled_di_fake_adapters_and_matrix_validation() -> None:
    doc = _composition(enabled=True)
    assert set(ADAPTER_OWNER_MATRIX) == set(ALL_PORT_NAMES)
    assert ADAPTER_OWNER_MATRIX["provider_plan_generator"]["owner_module"] == "ai"
    assert ADAPTER_OWNER_MATRIX["memory_hints"]["owner_module"] == "evolve"
    assert ADAPTER_OWNER_MATRIX["participation_reader"]["owner_module"] == "evolve"
    assert ADAPTER_OWNER_MATRIX["verifier_attestation"]["owner_module"] == "verify"
    assert "jobs" not in {
        v["owner_module"] for k, v in ADAPTER_OWNER_MATRIX.items() if k != "approval"
    }
    calls: list[str] = []
    built: dict[str, object] = {
        "provider_plan_generator-adapter": FakeProviderPlanGenerator(real=True),
        "memory_hints-adapter": FakeMemoryHints(),
        "participation_reader-adapter": FakeParticipationReader(),
        "verifier_attestation-adapter": FakeVerifierAttestation(),
    }

    def factory(spec: dict) -> object:
        calls.append(spec["adapter_id"])
        if spec["adapter_id"] in built:
            return built[spec["adapter_id"]]
        stub = BasePortStub()
        stub.ADAPTER_ID = spec["adapter_id"]
        return stub

    bundle = compose_runner1_ports(doc, factories=factory)
    assert bundle.enabled is True
    assert isinstance(bundle.base_ports, RunnerPorts)
    assert isinstance(bundle.extensions.provider_plan_generator, ProviderPlanGeneratorPort)
    assert isinstance(bundle.extensions.memory_hints, MemoryHintsPort)
    assert isinstance(bundle.extensions.participation_reader, ParticipationReaderPort)
    assert isinstance(bundle.extensions.verifier_attestation, VerifierAttestationPort)
    assert set(calls) == {spec["adapter_id"] for spec in doc["adapters"].values()}
    assert bundle.selected_ports == tuple(p for p in ALL_PORT_NAMES if p in doc["adapters"])
    # Fake port calls work through composed adapters.
    req = validate_provider_plan_request(_provider_request())
    assert bundle.extensions.provider_plan_generator.generate_plan(req)["real_provider"] is True
    mreq = validate_memory_hints_request(_memory_request())
    assert bundle.extensions.memory_hints.load_memory_hints(mreq)["lifecycle_status"] == "active"
    preq = validate_participation_read_request(_part_request())
    assert bundle.extensions.participation_reader.read(preq)["found"] is True
    assert (
        bundle.extensions.verifier_attestation.attest({"verdict": "verified"}, key_ref="k")[
            "job_id"
        ]
        == JOB_ID
    )


def test_composition_rejects_owner_transport_violations_missing_ports_and_caller_flags() -> None:
    doc = _composition(enabled=True)
    # Missing base port.
    bad = copy.deepcopy(doc)
    bad["adapters"].pop("gated_prompt_service")
    with pytest.raises(RunnerPortError, match="missing base ports"):
        validate_runner1_composition(bad)
    # Owner mismatch / non-jobs in_process transport.
    bad = copy.deepcopy(doc)
    bad["adapters"]["provider_plan_generator"]["owner_module"] = "jobs"
    with pytest.raises(RunnerPortError, match="port_owner_mismatch"):
        validate_runner1_composition(bad)
    bad = copy.deepcopy(doc)
    bad["adapters"]["memory_hints"]["transport"] = "in_process_jobs"
    with pytest.raises(RunnerPortError, match="port_owner_transport_violation"):
        validate_runner1_composition(bad)
    bad = copy.deepcopy(doc)
    bad["transport"] = "in_process_jobs"
    with pytest.raises(RunnerPortError, match="port_owner_transport_violation"):
        validate_runner1_composition(bad)
    # Unknown port / unknown fields / caller flag / secret in composition.
    for mutate, match in (
        (lambda d: d["adapters"].__setitem__("unknown_port", {}), "unknown ports"),
        (lambda d: d.__setitem__("verified", True), "port_caller_flag_forbidden"),
        (lambda d: d.__setitem__("api_key", "x"), "secret_or_sealed"),
        (lambda d: d.__setitem__("transport", "unknown"), "transport invalid"),
        (lambda d: d.__setitem__("default_timeout_seconds", 0), "default_timeout_seconds"),
        (lambda d: d.__setitem__("composition_ref", ""), "composition_ref"),
    ):
        bad = copy.deepcopy(doc)
        mutate(bad)
        with pytest.raises(RunnerPortError, match=match):
            validate_runner1_composition(bad)
    # Enabled requires injected factories; missing/none/invalid extension adapters fail.
    with pytest.raises(RunnerPortError, match="port_factories_required"):
        compose_runner1_ports(doc, factories=None)
    with pytest.raises(RunnerPortError, match="port_factory_missing"):
        compose_runner1_ports(doc, factories={})
    with pytest.raises(RunnerPortError, match="port_adapter_missing"):
        compose_runner1_ports(
            doc, factories={s["adapter_id"]: (lambda spec: None) for s in doc["adapters"].values()}
        )
    bad_factories = {
        s["adapter_id"]: (lambda spec: BasePortStub()) for s in doc["adapters"].values()
    }
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_runner1_ports(doc, factories=bad_factories)


def test_runner1_module_import_boundary_is_stdlib_plus_jobs_contract_only() -> None:
    source = Path("pipeline/jobs/repair_runner_ports.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    allowed = {
        "__future__",
        "collections.abc",
        "copy",
        "dataclasses",
        "hashlib",
        "json",
        "math",
        "re",
        "typing",
        "pipeline.jobs.repair_runner_contract",
    }
    assert modules <= allowed, sorted(modules - allowed)
    forbidden = (
        "evolve",
        "pipeline.ai",
        "pipeline.verify",
        "pipeline.repair",
        "pipeline.analyze",
        "subprocess",
        "socket",
        "urllib",
        "requests",
        "os",
    )
    assert not any(part in module for module in modules for part in forbidden)


# --- M1 review 6574165244 regressions: direct composition/nonfinite/caps -----


class _NoVersionPrompt:
    def __init__(self, adapter_id: str) -> None:
        self.ADAPTER_ID = adapter_id

    def build_prompt(self, request: dict) -> dict:
        return {}


class _NoIdPrompt:
    ADAPTER_VERSION = 1

    def build_prompt(self, request: dict) -> dict:
        return {}


class _MethodlessPrompt:
    ADAPTER_VERSION = 1

    def __init__(self, adapter_id: str) -> None:
        self.ADAPTER_ID = adapter_id


def test_direct_composition_cannot_bypass_strict_adapter_checks() -> None:
    doc = _composition(enabled=True)
    prompt_id = doc["adapters"]["prompt_builder"]["adapter_id"]
    # Missing ADAPTER_VERSION (no silent default).
    with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch") as exc:
        compose_runner1_ports(
            doc, factories={prompt_id: lambda spec: _NoVersionPrompt(spec["adapter_id"])}
        )
    assert "ADAPTER_VERSION" in str(exc.value)
    # Missing ADAPTER_ID (no silent default).
    with pytest.raises(RunnerPortError, match="port_adapter_invalid") as exc:
        compose_runner1_ports(doc, factories={prompt_id: lambda spec: _NoIdPrompt()})
    assert "ADAPTER_ID" in str(exc.value)
    # Missing required base method.
    with pytest.raises(RunnerPortError, match="port_adapter_invalid") as exc:
        compose_runner1_ports(
            doc, factories={prompt_id: lambda spec: _MethodlessPrompt(spec["adapter_id"])}
        )
    assert "missing method build_prompt" in str(exc.value)
    # Wrong explicit ID.
    wrong_id = BasePortStub()
    wrong_id.ADAPTER_ID = "wrong-prompt-id"
    with pytest.raises(RunnerPortError, match="port_adapter_invalid"):
        compose_runner1_ports(doc, factories={prompt_id: lambda spec: wrong_id})
    # Bool/float/wrong/null version values rejected by strict type identity.
    for bad_version in (True, 1.0, 2, "1", None):
        stub = BasePortStub()
        stub.ADAPTER_ID = prompt_id
        stub.ADAPTER_VERSION = bad_version  # type: ignore[attr-defined]

        def factory(_spec: dict, _stub: BasePortStub = stub) -> BasePortStub:
            return _stub

        with pytest.raises(RunnerPortError, match="port_adapter_version_mismatch"):
            compose_runner1_ports(doc, factories={prompt_id: factory})


def test_nonfinite_numeric_values_fail_closed() -> None:
    req = _provider_request()
    for bad in (float("nan"), float("inf"), -float("inf")):
        with pytest.raises(RunnerPortError, match="non-finite"):
            validate_provider_plan_request({**req, "budget": {**req["budget"], "max_usd": bad}})
        with pytest.raises(RunnerPortError, match="non-finite"):
            validate_provider_plan_request(
                {**req, "budget": {**req["budget"], "timeout_seconds": bad}}
            )
        with pytest.raises(RunnerPortError, match="non-finite"):
            validate_memory_hints_request({**_memory_request(), "timeout_seconds": bad})
        with pytest.raises(RunnerPortError, match="non-finite"):
            validate_participation_read_request({**_part_request(), "timeout_seconds": bad})
    # Nested non-finite floats are rejected recursively in result documents too.
    good = _provider_result(req)
    bad = copy.deepcopy(good)
    bad["provider"]["usage"] = {"tokens": float("nan")}
    with pytest.raises(RunnerPortError, match="non-finite"):
        validate_provider_plan_result(bad, req)


def test_memory_hints_request_caps_are_enforced_on_results() -> None:
    base = _memory_request()
    two = _memory_result(base)
    block_len = len(two["prompt_block"])
    # Request cap equal to result is accepted; smaller hint cap rejects 2 hints.
    validate_memory_hints_result(two, {**base, "max_hints": 2, "max_hint_chars": block_len})
    with pytest.raises(RunnerPortError, match="prompt hints exceed 1"):
        validate_memory_hints_result(two, {**base, "max_hints": 1, "max_hint_chars": block_len})
    # M1 probe shape: max_hints=1/max_hint_chars=5 rejects 2 hints and long block.
    with pytest.raises(RunnerPortError, match="prompt hints exceed 1"):
        validate_memory_hints_result(two, {**base, "max_hints": 1, "max_hint_chars": 5})
    # Smaller char cap rejects the block even when hint count fits.
    with pytest.raises(RunnerPortError, match="prompt_block exceeds"):
        validate_memory_hints_result(two, {**base, "max_hints": 2, "max_hint_chars": block_len - 1})
    # Exact boundary: one hint and a 4-char block accepted at caps 1/4.
    one = _memory_result(base)
    one["prompt_hint_ids"] = ["ep-a"]
    one["retrieved_hint_ids"] = ["ep-a"]
    one["unused_hint_ids"] = []
    one["hint_kinds"] = {"ep-a": "episode"}
    one["prompt_block"] = "ep-a"
    one["prompt_block_sha256"] = sha256_text("ep-a")
    one["memory_hints_provenance"] = {
        "memory_hints_applied": True,
        "hint_ids": ["ep-a"],
        "block_sha256": sha256_text("ep-a"),
    }
    validate_memory_hints_result(one, {**base, "max_hints": 1, "max_hint_chars": 4})
    with pytest.raises(RunnerPortError, match="prompt_block exceeds 3"):
        validate_memory_hints_result(one, {**base, "max_hints": 1, "max_hint_chars": 3})
    # Request caps above global caps remain invalid; cap == global is accepted.
    with pytest.raises(RunnerPortError):
        validate_memory_hints_request({**base, "max_hints": MAX_HINTS + 1})
    with pytest.raises(RunnerPortError):
        validate_memory_hints_request({**base, "max_hint_chars": MAX_HINT_CHARS + 1})
    validate_memory_hints_result(
        two, {**base, "max_hints": MAX_HINTS, "max_hint_chars": MAX_HINT_CHARS}
    )
