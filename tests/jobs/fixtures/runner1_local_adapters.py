"""Local, credential-free Runner-1 adapters (scratch/test-only; M2-27-05).

These in-memory adapters exercise the Runner-1 Protocols/DTOs without any
provider/model/network/repair/guest/verifier execution. They are NOT production
adapters and carry no production authority: provider is offline placeholder
(real_provider=False), memory/participation are deterministic fixtures, apply
writes zero bytes (in-memory receipt only), and attestation stays test-only.
Pure stdlib + same-module imports only; no filesystem/network/subprocess calls.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from pipeline.jobs.repair_runner_ports import (
    RunnerPortError,
    canonical_sha256,
    sha256_text,
    validate_attestation_check,
    validate_attestation_expectations,
    validate_memory_hints_request,
    validate_memory_hints_result,
    validate_participation_read,
    validate_participation_read_request,
    validate_provider_plan_request,
    validate_provider_plan_result,
    validate_verifier_attestation,
)

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
HEX_E = "e" * 64
HEX_F = "f" * 64
LOCAL_TEST_ONLY = True


class LocalPromptBuilder:
    """In-memory prompt builder (no model call)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-prompt-builder"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def build_prompt(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {
            "prompt_sha256": HEX_A,
            "request_fingerprint": request.get("request_fingerprint"),
        }


class LocalGatedPromptService:
    """In-memory gated prompt/critic/gate fixture (no real critic or gate authority)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-gated-prompt"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def gated_prompt(self, prompt: Mapping[str, Any], request: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        critic = {
            "schema_version": 1,
            "authority": "critic_advisory_not_verifier",
            "mode": "production",
            "judge_called": True,
            "judge_id": "local-test-judge",
            "judge_version": "1",
            "verdict": {"ok": True, "reason": "local test approved", "stage": "judge"},
            "sealed_visible": False,
            "hidden_truth_included": False,
        }
        gate = {"accepted": True, "reasons": ["local test gate fixture accepted"]}
        return {
            "prompt_sha256": prompt.get("prompt_sha256", HEX_A),
            "critic_record": critic,
            "critic_approved": True,
            "gate": gate,
        }


class LocalApprovalPort:
    """In-memory structured approval record (not a production approval authority)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-approval"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def verify_approval(self, binding: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {
            "approval_id": "local-test-approval-1",
            "status": "active",
            "valid": True,
            "approval_binding": {
                "approval_id": "local-test-approval-1",
                "job_id": binding.get("job_id"),
                "request_fingerprint": binding.get("request_fingerprint"),
            },
        }


class LocalApplyPort:
    """In-memory apply receipt only: no files, patches, processes or repair execution."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-apply"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0
        self.keys: list[str] = []
        self.receipts: dict[str, dict[str, Any]] = {}

    def apply(self, intent: Mapping[str, Any], idempotency_key: str) -> dict[str, Any]:
        self.calls += 1
        self.keys.append(idempotency_key)
        if not isinstance(idempotency_key, str) or len(idempotency_key) != 64:
            raise RunnerPortError("port_invalid_request", "idempotency_key must be 64-hex")
        if idempotency_key not in self.receipts:
            self.receipts[idempotency_key] = {
                "applied": True,
                "artifact_sha256": HEX_C,
                "idempotency_key": idempotency_key,
            }
        return copy.deepcopy(self.receipts[idempotency_key])


class LocalGuestEvidencePort:
    """In-memory guest/cloud evidence fixture (not behaviour proof or real guest evidence)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-guest-evidence"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def collect_guest_evidence(self, applied: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {
            "artifact": "local-test-guest-evidence",
            "sha256": HEX_D,
        }


class LocalVerifierPort:
    """In-memory independent-verifier-shaped fixture (not real independent verification)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-verifier"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def verify(self, guest_evidence: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {
            "verifier_verified": True,
            "verified": True,
            "verifier_ref": "local-test-verifier-ref",
            "verdict_sha256": HEX_E,
            "verifier_id": "local-test-verifier",
        }


class LocalParticipationPort:
    """In-memory participation fixture (not the #503 canonical store)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-participation"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0
        self.records: list[dict[str, Any]] = []

    def record_participation(self, verified: Mapping[str, Any]) -> dict[str, Any]:
        self.calls += 1
        record = {
            "participation_id": "local-test-participation-1",
            "job_id": verified.get("job_id") if isinstance(verified, Mapping) else None,
        }
        self.records.append(record)
        return {"participation_id": "local-test-participation-1"}


class LocalProviderPlanGenerator:
    """Offline placeholder plan generator: no provider/model/network call, real_provider=False."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-provider-plan"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def generate_plan(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req = validate_provider_plan_request(request)
        self.calls += 1
        plan = {
            "kind": "LocalTestPlanV1",
            "guards": ["local-test-guard"],
            "local_test_only": True,
        }
        result: dict[str, Any] = {
            "schema_version": "ProviderPlanResultV1",
            "job_id": req["job_id"],
            "request_fingerprint": req["request_fingerprint"],
            "prompt_sha256": req["prompt_sha256"],
            "arm": req["arm"],
            "provider": {
                "provider_id": "offline-placeholder",
                "model": "offline-demo",
                "model_version": "0",
                "sampling": {},
                "usage": {"tokens": 0},
            },
            "real_provider": False,
            "plan": plan,
            "plan_sha256": canonical_sha256(plan),
            "created_at": req["now"],
        }
        result["plan_record_sha256"] = canonical_sha256(result)
        return validate_provider_plan_result(result, req)


class LocalMemoryHints:
    """Deterministic in-memory memory-hints fixture (not the #495/#502 canonical store)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-memory-hints"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls = 0

    def load_memory_hints(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req = validate_memory_hints_request(request)
        self.calls += 1
        snapshot = req.get("expected_snapshot_sha256") or HEX_F
        ledger = req.get("expected_ledger_sha256") or HEX_A
        revision = req.get("expected_ledger_revision")
        revision = revision if isinstance(revision, int) else 1
        prompt_ids = ["local-episode-1", "local-skill-1"]
        block = "Local test memory hints block: local-episode-1; local-skill-1"
        block_sha = sha256_text(block)
        result = {
            "schema_version": "MemoryHintsResultV1",
            "job_id": req["job_id"],
            "request_fingerprint": req["request_fingerprint"],
            "snapshot_sha256": snapshot,
            "skill_library_sha256": None,
            "ledger_sha256": ledger,
            "ledger_revision": revision,
            "prompt_hint_ids": prompt_ids,
            "retrieved_hint_ids": prompt_ids,
            "unused_hint_ids": [],
            "hint_kinds": {"local-episode-1": "episode", "local-skill-1": "skill"},
            "prompt_block": block,
            "prompt_block_sha256": block_sha,
            "memory_hints_provenance": {
                "memory_hints_applied": True,
                "hint_ids": prompt_ids,
                "block_sha256": block_sha,
                "local_test_only": True,
            },
            "lifecycle_status": "active",
            "now": req["now"],
        }
        return validate_memory_hints_result(result, req)


class LocalParticipationReader:
    """Read-only in-memory participation reader fixture (canonical_store authority flag only)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-participation-reader"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.found = True

    def read(self, request: Mapping[str, Any]) -> dict[str, Any]:
        req = validate_participation_read_request(request)
        self.calls.append("read")
        found = self.found
        result = {
            "schema_version": "ParticipationReadV1",
            "job_id": req["job_id"],
            "request_fingerprint": req["request_fingerprint"],
            "found": found,
            "participation_id": "local-test-participation-1" if found else None,
            "canonical_sha256": HEX_B if found else None,
            "records": [{"participation_id": "local-test-participation-1"}] if found else [],
            "unused_hint_ids": [],
            "missing_hint_ids": [],
            "stage_counts": {"entered": 1, "verified": 1, "success": 0},
            "projection_status": {"valid": True, "issues": []},
            "authority": "canonical_store",
            "projection_trusted": False,
        }
        return validate_participation_read(result, req)

    def validate_index(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self.calls.append("validate_index")
        return {
            "schema_version": "ProjectionStatusV1",
            "kind": "ProjectionStatusV1",
            "valid": True,
            "local_test_only": True,
        }

    def rebuild_index(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self.calls.append("rebuild_index")
        return {
            "schema_version": "RebuildResultV1",
            "kind": "RebuildResultV1",
            "rebuilt": True,
            "local_test_only": True,
            "external_effect": False,
        }

    def summarize_experiment(self, request: Mapping[str, Any]) -> dict[str, Any]:
        self.calls.append("summarize_experiment")
        return {
            "schema_version": "ExperimentSummaryV1",
            "kind": "ExperimentSummaryV1",
            "counts": {"entered": 1, "verified": 1},
            "local_test_only": True,
        }


class LocalRevocationLookup:
    """In-memory revocation lookup (never revoked by default; test-only)."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-revocation-lookup"
    ADAPTER_VERSION = 1

    def __init__(self, status: str = "not_revoked") -> None:
        self.status = status
        self.calls = 0

    def lookup(self, revocation_ref: str, *, now: str) -> dict[str, Any]:
        self.calls += 1
        return {
            "revocation_ref": revocation_ref,
            "status": self.status,
            "now": now,
            "local_test_only": True,
        }


class LocalVerifierAttestation:
    """Test-only attestation verifier/signer fixture; never claims production trust root."""

    LOCAL_TEST_ONLY = True
    ADAPTER_ID = "local-test-verifier-attestation"
    ADAPTER_VERSION = 1

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.revocation_status = "not_revoked"

    def verify_attestation(
        self,
        attestation: Mapping[str, Any],
        *,
        expected: Mapping[str, Any],
        trust_policy_ref: str,
        now: str,
        revocation_lookup: Any,
    ) -> dict[str, Any]:
        self.calls.append("verify_attestation")
        att = validate_verifier_attestation(dict(attestation))
        exp = validate_attestation_expectations(dict(expected))
        if not isinstance(trust_policy_ref, str) or not trust_policy_ref.strip():
            raise RunnerPortError("port_invalid_request", "trust_policy_ref required")
        if not isinstance(now, str) or not now.strip():
            raise RunnerPortError("port_invalid_request", "now required")
        body = {key: value for key, value in att.items() if key != "signature"}
        signed_sha = canonical_sha256(body)
        revocation = revocation_lookup.lookup(att["revocation_ref"], now=now)
        status = (
            revocation.get("status", "unknown") if isinstance(revocation, Mapping) else "unknown"
        )
        binding_ok = (
            att["job_id"] == exp["job_id"]
            and att["candidate_digest"] == exp["candidate_digest"]
            and att["original_binary_digest"] == exp["original_binary_digest"]
            and att["contract_digest"] == exp["contract_digest"]
            and att["result_digest"] == exp["result_digest"]
            and att["environment_ref"] == exp["environment_ref"]
            and att["issuer_id"] in exp["expected_issuer_ids"]
            and att["key_id"] in exp["expected_key_ids"]
        )
        if status == "revoked":
            valid, reason, revocation_status = False, "attestation_revoked", "revoked"
        elif not binding_ok:
            valid, reason, revocation_status = False, "attestation_binding_mismatch", "not_revoked"
        elif status != "not_revoked":
            valid, reason, revocation_status = False, "attestation_not_available", "unknown"
        else:
            valid, reason, revocation_status = True, "attestation_valid", "not_revoked"
        check: dict[str, Any] = {
            "schema_version": "AttestationCheckV1",
            "kind": "AttestationCheckV1",
            "valid": valid,
            "reason_code": reason,
            "signed_body_sha256": signed_sha,
            "issuer_key_trust": "test_only",
            "revocation_status": revocation_status,
            "trust_policy_ref": trust_policy_ref,
            "claims": {"test_only": True, "production_trust_root": False},
        }
        return validate_attestation_check(check)

    def attest(self, verdict: Mapping[str, Any], *, key_ref: str) -> dict[str, Any]:
        self.calls.append("attest")
        if not isinstance(verdict, Mapping) or not isinstance(key_ref, str) or not key_ref.strip():
            raise RunnerPortError("port_invalid_request", "verdict/key_ref required")
        attestation = {
            "schema_version": 1,
            "kind": "VerifierAttestationV1",
            "issuer_id": "local-test-issuer",
            "key_id": "local-test-key-1",
            "issued_at": "2026-12-27T00:00:00Z",
            "valid_until": "2026-12-28T00:00:00Z",
            "revocation_ref": "local-test-revocation-1",
            "verifier_version": "local-test-1",
            "policy_version": "local-test-policy-1",
            "job_id": verdict.get("job_id", "tsk_local_test"),
            "candidate_digest": verdict.get("candidate_digest", HEX_C),
            "original_binary_digest": verdict.get("original_binary_digest", HEX_D),
            "contract_digest": verdict.get("contract_digest", HEX_E),
            "result_digest": verdict.get("result_digest", HEX_F),
            "environment_ref": verdict.get("environment_ref", "local-test-env"),
            "signature": "local-test-signature",
        }
        return validate_verifier_attestation(attestation)
