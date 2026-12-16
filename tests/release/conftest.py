"""Shared fixtures for the #286 evidence bundle / signed release envelope tests.

All Ed25519 private keys are generated at test runtime and written only under
pytest's tmp_path; no private key material lives in the repository.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import scripts.evidence_release as er
from schemas.outcome_semantics import (
    build_verification_evidence_bundle,
    map_s1_execution_result_to_outcome_v2,
    validate_outcome_semantics,
    validate_verification_evidence_bundle_semantics,
    verification_evidence_bundle_sha256,
)

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"

NOW = "2026-12-16T12:00:00Z"
TARGET = "demo-host"
APPROVER = "release-approver:carol"
VERIFIER_SIGNER = "verifier:alice"
RELEASE_SIGNER = "release-signer:bob"
APPROVAL_SIGNER = "approval-service:approver-bot"
VERIFIER_KEY_ID = "verifier-key-1"
RELEASE_KEY_ID = "release-key-1"
APPROVAL_KEY_ID = "approval-key-1"


def _load_example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _new_keypair(tmp_path: Path, name: str) -> tuple[Path, str]:
    private_key = Ed25519PrivateKey.generate()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = tmp_path / f"{name}.pem"
    path.write_bytes(pem)
    public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return path, base64.b64encode(public).decode("ascii")


def _key_entry(
    key_id: str,
    public_b64: str,
    purpose: str,
    signer: str,
    *,
    status: str = "active",
    not_before: str | None = "2026-01-01T00:00:00Z",
    not_after: str | None = "2027-01-01T00:00:00Z",
    rotated_from: str | None = None,
    revoked_at: str | None = None,
    revocation_reason: str | None = None,
) -> dict:
    return {
        "key_id": key_id,
        "algorithm": "ed25519",
        "public_key_b64": public_b64,
        "purposes": [purpose],
        "signer": signer,
        "status": status,
        "not_before": not_before,
        "not_after": not_after,
        "rotated_from": rotated_from,
        "revoked_at": revoked_at,
        "revocation_reason": revocation_reason,
    }


def make_registry_doc(
    public_keys: dict[str, str],
    *,
    overrides: dict | None = None,
) -> dict:
    """Build a valid registry policy document from base public keys."""
    doc = {
        "schema_version": "KeyRegistryV1",
        "keys": [
            _key_entry(
                VERIFIER_KEY_ID, public_keys["verification"], "verification",
                VERIFIER_SIGNER,
            ),
            _key_entry(
                RELEASE_KEY_ID, public_keys["release"], "release", RELEASE_SIGNER
            ),
            _key_entry(
                APPROVAL_KEY_ID, public_keys["approval"], "approval",
                APPROVAL_SIGNER,
            ),
        ],
        "authorization": {
            "verification_signers": [VERIFIER_SIGNER],
            "release_signers": [RELEASE_SIGNER],
            "approval_signers": [APPROVAL_SIGNER],
            "release_approvers": [APPROVER],
        },
        "policy": {
            "max_approval_age_seconds": 86400,
            "future_clock_skew_seconds": 300,
        },
    }
    if overrides:
        for key, value in overrides.items():
            if key == "keys":
                doc["keys"] = value
            elif key in ("authorization", "policy"):
                doc[key] = {**doc[key], **value}
            else:
                doc[key] = value
    return doc


def write_registry(tmp_path: Path, doc: dict, name: str = "registry.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


@pytest.fixture
def release_env(tmp_path: Path) -> dict:
    """Build a fully verified OutcomeV2 + frozen bundle + signed verdict/approval."""
    artifact_bytes = b"fixture-candidate-binary-not-executable"
    artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()
    verdict_bytes = er.canonical_bytes({
        "schema_version": "VerifierVerdictRecordV1",
        "job_id": "tsk_0123456789abcdef",
        "claim": "verified",
        "note": "opaque verifier verdict fixture; content binds claim record",
    })
    verdict_sha = hashlib.sha256(verdict_bytes).hexdigest()

    contract_bytes = (EXAMPLES / "RepairContractV1-example.json").read_bytes()
    migration = {
        "contract": json.loads(contract_bytes),
        "contract_artifact_bytes": contract_bytes,
        "contract_freeze": _load_example("RepairContractFreezeV1-example.json"),
        "requirements_draft": _load_example("RepairContractDraftV1-example.json"),
        "case_set": _load_example("CaseSetV2-example.json"),
        "oracle_profile": _load_example("OracleProfileV1-OracleExitV1-example.json"),
        "oracle_validation_record": _load_example(
            "OracleValidationRecordV1-valid-example.json"
        ),
        "original_observation": _load_example(
            "OracleObservationV1-original-example.json"
        ),
        "request_fingerprint": "7" * 64,
        "input_evidence_bundle_sha256": "99" * 32,
        "capability_profile": None,
        "verification_evidence_bundle_sha256": "e" * 64,
    }
    s1 = _load_example("S1ExecutionResultV1-verified.json")
    s1["bindings"]["candidate_sha256"] = artifact_sha
    outcome_preview = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256=verdict_sha
    )
    guest_sha = hashlib.sha256(b"guest-attestation-fixture").hexdigest()
    toolchain_sha = hashlib.sha256(b"toolchain-fixture").hexdigest()
    analysis_sha = hashlib.sha256(b"analysis-facts-fixture").hexdigest()
    provenance_sha = hashlib.sha256(b"model-prompt-fixture").hexdigest()
    bundle_preview = build_verification_evidence_bundle(
        outcome_preview,
        guest_attestation_sha256=guest_sha,
        toolchain_sha256=toolchain_sha,
        analysis_facts_sha256=analysis_sha,
        model_prompt_provenance_sha256=provenance_sha,
        frozen_at="2026-12-16T09:40:00Z",
        verifier_id="verifier:contract-reference",
        verifier_version="OracleSemanticsV1",
    )
    bundle_sha = verification_evidence_bundle_sha256(bundle_preview)
    migration["verification_evidence_bundle_sha256"] = bundle_sha
    outcome = map_s1_execution_result_to_outcome_v2(
        s1, migration=migration, verifier_verdict_sha256=verdict_sha
    )
    assert validate_outcome_semantics(outcome) == []
    assert outcome["bindings"]["verification_evidence_bundle_sha256"] == bundle_sha
    bundle = er.build_bundle(
        outcome,
        verdict_record_bytes=verdict_bytes,
        frozen_at="2026-12-16T09:40:00Z",
        verifier_id="verifier:contract-reference",
        verifier_version="OracleSemanticsV1",
        guest_attestation_sha256=guest_sha,
        toolchain_sha256=toolchain_sha,
        analysis_facts_sha256=analysis_sha,
        model_prompt_provenance_sha256=provenance_sha,
    )
    assert verification_evidence_bundle_sha256(bundle) == bundle_sha
    assert validate_verification_evidence_bundle_semantics(bundle, outcome=outcome) == []

    vp, vpub = _new_keypair(tmp_path, "verifier")
    rp, rpub = _new_keypair(tmp_path, "release")
    ap, apub = _new_keypair(tmp_path, "approval")
    public_keys = {"verification": vpub, "release": rpub, "approval": apub}
    registry_doc = make_registry_doc(public_keys)
    registry_path = write_registry(tmp_path, registry_doc)
    registry = er.load_key_registry(registry_path)
    now = er.parse_now(NOW)
    verifier_signature = er.sign_detached(
        registry,
        key_id=VERIFIER_KEY_ID,
        key_path=vp,
        purpose="verification",
        payload_bytes=verdict_bytes,
        signed_at="2026-12-16T09:30:00Z",
        now=now,
    )
    approval_record = er.build_approval_record(
        bundle,
        approver=APPROVER,
        approved_at="2026-12-16T09:50:00Z",
        target=TARGET,
    )
    approval_record_bytes = er.canonical_bytes(approval_record)
    approval_signature = er.sign_detached(
        registry,
        key_id=APPROVAL_KEY_ID,
        key_path=ap,
        purpose="approval",
        payload_bytes=approval_record_bytes,
        signed_at="2026-12-16T09:50:00Z",
        now=now,
    )
    rollback = {
        "reference": "rollback:uninstall-and-restore-prior-package",
        "artifact_sha256": hashlib.sha256(b"prior-package").hexdigest(),
    }
    return {
        "tmp_path": tmp_path,
        "now": NOW,
        "now_dt": now,
        "target": TARGET,
        "approver": APPROVER,
        "artifact_bytes": artifact_bytes,
        "artifact_sha256": artifact_sha,
        "verdict_bytes": verdict_bytes,
        "verdict_sha256": verdict_sha,
        "outcome": outcome,
        "bundle": bundle,
        "bundle_sha256": bundle_sha,
        "guest_attestation_sha256": guest_sha,
        "toolchain_sha256": toolchain_sha,
        "analysis_facts_sha256": analysis_sha,
        "model_prompt_provenance_sha256": provenance_sha,
        "registry_doc": registry_doc,
        "registry_path": registry_path,
        "registry": registry,
        "public_keys": public_keys,
        "key_paths": {
            "verification": vp,
            "release": rp,
            "approval": ap,
        },
        "key_ids": {
            "verification": VERIFIER_KEY_ID,
            "release": RELEASE_KEY_ID,
            "approval": APPROVAL_KEY_ID,
        },
        "verifier_signature": verifier_signature,
        "approval_record": approval_record,
        "approval_record_bytes": approval_record_bytes,
        "approval_signature": approval_signature,
        "rollback": rollback,
        "created_at_staged": "2026-12-16T10:00:00Z",
        "created_by": "release-controller:dave",
    }


def stage_release(env: dict, **overrides) -> dict:
    """Create a default staged signed release envelope + bound outcome."""
    kwargs = {
        "bundle": env["bundle"],
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "approval_record_bytes": env["approval_record_bytes"],
        "approval_signature": env["approval_signature"],
        "registry": env["registry"],
        "release_status": "staged",
        "release_key_id": env["key_ids"]["release"],
        "release_key_path": env["key_paths"]["release"],
        "created_at": env["created_at_staged"],
        "created_by": env["created_by"],
        "target": env["target"],
        "now": env["now"],
        "rollback": env["rollback"],
        "outcome": None,
    }
    kwargs.update(overrides)
    artifacts = er.create_release(**kwargs)
    bound_outcome = er.bind_outcome_release(env["outcome"], artifacts.envelope)
    return {"artifacts": artifacts, "outcome": bound_outcome}


def verify_release_kwargs(env: dict, envelope: dict, release_signature: dict,
                          outcome: dict, deployment_record_bytes: bytes | None,
                          **overrides) -> dict:
    kwargs = {
        "bundle": env["bundle"],
        "outcome": outcome,
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "approval_record_bytes": env["approval_record_bytes"],
        "approval_signature": env["approval_signature"],
        "release_signature": release_signature,
        "registry": env["registry"],
        "now": env["now"],
        "deployment_record_bytes": deployment_record_bytes,
    }
    kwargs.update(overrides)
    return kwargs


@pytest.fixture
def stage_factory():
    return stage_release


@pytest.fixture
def verify_kwargs():
    return verify_release_kwargs


@pytest.fixture
def registry_doc_factory():
    return make_registry_doc


@pytest.fixture
def registry_writer():
    def _write(doc: dict, tmp_path: Path, name: str = "registry.json") -> Path:
        return write_registry(tmp_path, doc, name)

    return _write


@pytest.fixture
def key_entry():
    return _key_entry
