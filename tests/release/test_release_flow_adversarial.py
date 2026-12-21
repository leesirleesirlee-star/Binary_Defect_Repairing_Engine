"""Positive and adversarial tests for signed release flow, package and transitions."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import scripts.evidence_release as er
from schemas.oracle_semantics import domain_sha256

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "evidence_release.py"
EXAMPLES = ROOT / "schemas" / "examples"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _make_release_registry(
    env: dict, tmp_path: Path, *, mutate=None
) -> tuple[Path, er.KeyRegistry]:
    doc = copy.deepcopy(env["registry_doc"])
    if mutate is not None:
        mutate(doc)
    path = tmp_path / "registry-variant.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path, er.load_key_registry(path)


def _new_key(tmp_path: Path, name: str) -> tuple[Path, str]:
    private_key = Ed25519PrivateKey.generate()
    path = tmp_path / f"{name}.pem"
    path.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return path, base64.b64encode(public).decode("ascii")


# ---------------------------------------------------------------------------
# Positive staged/released/rolled_back flows
# ---------------------------------------------------------------------------


def test_staged_release_positive_and_binding(
    release_env: dict, stage_factory, verify_kwargs
) -> None:
    env = release_env
    staged = stage_factory(env)
    artifacts = staged["artifacts"]
    envelope = artifacts.envelope
    outcome = staged["outcome"]
    assert envelope["schema_version"] == "RepairReleaseEnvelopeV1"
    assert envelope["release_status"] == "staged"
    assert envelope["verification_evidence_bundle_sha256"] == env["bundle_sha256"]
    assert envelope["verification_verdict_record_sha256"] == env["verdict_sha256"]
    assert envelope["deployment"]["status"] == "staged"
    assert (
        envelope["deployment"]["deployment_record_sha256"]
        == hashlib.sha256(artifacts.deployment_record_bytes).hexdigest()
    )
    assert envelope["rollback"] == env["rollback"]
    assert envelope["human_approval"]["approver"] == env["approver"]
    assert envelope["human_approval"]["scope"] == "release_only"
    assert envelope["release_signature"]["signing_purpose"] == "release"
    assert envelope["release_signature"]["algorithm"] == "ed25519"
    assert envelope["release_signature"]["key_id"] == env["key_ids"]["release"]
    assert envelope["release_signature"]["signer"] == "release-signer:bob"
    assert (
        envelope["human_approval"]["approval_record_sha256"]
        == hashlib.sha256(env["approval_record_bytes"]).hexdigest()
    )
    # Envelope never contains proof/candidate data and bundle never contains
    # release metadata.
    for forbidden in ("bindings", "verified_scope", "candidate_sha256"):
        assert forbidden not in envelope
    for forbidden in (
        "human_approval",
        "release_signature",
        "deployment",
        "rollback",
        "release_status",
        "release_envelope_sha256",
    ):
        assert forbidden not in env["bundle"]
    # Original outcome is not mutated; the staged outcome is a new revision.
    assert env["outcome"]["release"] == {
        "status": "not_requested",
        "release_envelope_sha256": None,
        "reason_codes": [],
    }
    assert outcome["claim"] == env["outcome"]["claim"]
    assert outcome["bindings"] == env["outcome"]["bindings"]
    assert outcome["release"]["status"] == "staged"
    assert outcome["release"]["release_envelope_sha256"] == (artifacts.envelope_sha256)
    report = er.verify_release(
        envelope,
        **verify_kwargs(
            env,
            envelope,
            artifacts.release_signature,
            outcome,
            artifacts.deployment_record_bytes,
            expected_envelope_sha256=artifacts.envelope_sha256,
        ),
    )
    assert report["ok"] is True
    assert report["release_status"] == "staged"
    assert report["approver"] == env["approver"]
    assert report["release_target"] == env["target"]
    assert report["verifier_key_id"] == env["key_ids"]["verification"]
    assert report["release_key_id"] == env["key_ids"]["release"]
    assert report["approval_key_id"] == env["key_ids"]["approval"]
    assert report["bundle_sha256"] == env["bundle_sha256"]
    assert report["artifact_sha256"] == env["artifact_sha256"]
    assert report["rollback"] == env["rollback"]
    assert report["deployment_record"]["release_status"] == "staged"
    assert report["deployment_record"]["target"] == env["target"]


def test_approval_pending_staging_and_order_enforcement(
    release_env: dict, stage_factory, verify_kwargs
) -> None:
    env = release_env
    pending = er.create_release(
        env["bundle"],
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        registry=env["registry"],
        release_status="approval_pending",
        release_key_id=env["key_ids"]["release"],
        release_key_path=env["key_paths"]["release"],
        created_at="2026-12-16T09:55:00Z",
        created_by=env["created_by"],
        target=env["target"],
        now=env["now"],
        rollback=None,
    )
    assert pending.envelope["release_status"] == "approval_pending"
    assert pending.envelope["deployment"] == {
        "status": "not_deployed",
        "deployment_record_sha256": None,
        "deployed_at": None,
    }
    assert pending.deployment_record is None
    assert pending.deployment_record_bytes is None
    pending_outcome = er.bind_outcome_release(env["outcome"], pending.envelope)
    report = er.verify_release(
        pending.envelope,
        **verify_kwargs(env, pending.envelope, pending.release_signature, pending_outcome, None),
    )
    assert report["ok"] is True
    assert report["deployment_record"] is None

    # approval_pending has no deployment record and cannot be packaged.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_release_package(
            env["tmp_path"] / "pending-pkg",
            bundle=env["bundle"],
            outcome=pending_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            envelope=pending.envelope,
            release_signature=pending.release_signature,
            deployment_record_bytes=b"",
            artifact_bytes=env["artifact_bytes"],
            registry=env["registry"],
            now=env["now"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
        )
    assert exc.value.code in (
        "package_requires_staged_release",
        "deployment_record_invalid",
        "deployment_record_not_allowed_for_approval_pending",
    )

    # Direct creation of released/rolled_back is refused; must transition.
    for status in ("released", "rolled_back"):
        with pytest.raises(er.EvidenceReleaseError) as exc:
            er.create_release(
                env["bundle"],
                verdict_record_bytes=env["verdict_bytes"],
                verifier_signature=env["verifier_signature"],
                approval_record_bytes=env["approval_record_bytes"],
                approval_signature=env["approval_signature"],
                registry=env["registry"],
                release_status=status,
                release_key_id=env["key_ids"]["release"],
                release_key_path=env["key_paths"]["release"],
                created_at=env["created_at_staged"],
                created_by=env["created_by"],
                target=env["target"],
                now=env["now"],
                rollback=env["rollback"],
            )
        assert exc.value.code == "release_status_requires_transition"

    # approval_pending -> released directly is invalid.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.transition_release(
            pending.envelope,
            pending.release_signature,
            new_status="released",
            bundle=env["bundle"],
            outcome=pending_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at="2026-12-16T09:56:00Z",
            created_by=env["created_by"],
            target=env["target"],
            rollback=env["rollback"],
            now=env["now"],
        )
    assert exc.value.code == "release_transition_invalid"

    # approval_pending -> staged succeeds and produces a new signed envelope.
    transitioned = er.transition_release(
        pending.envelope,
        pending.release_signature,
        new_status="staged",
        bundle=env["bundle"],
        outcome=pending_outcome,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        registry=env["registry"],
        release_key_id=env["key_ids"]["release"],
        release_key_path=env["key_paths"]["release"],
        created_at="2026-12-16T09:56:00Z",
        created_by=env["created_by"],
        target=env["target"],
        rollback=env["rollback"],
        now=env["now"],
    )
    assert transitioned.artifacts.envelope["release_status"] == "staged"
    assert transitioned.artifacts.envelope_sha256 != pending.envelope_sha256
    assert transitioned.previous_envelope_sha256 == pending.envelope_sha256
    assert pending.envelope["release_status"] == "approval_pending"
    assert transitioned.new_outcome["release"]["status"] == "staged"


def test_transitions_released_rolled_back_are_new_envelopes(
    release_env: dict, stage_factory
) -> None:
    env = release_env
    staged = stage_factory(env)
    old_artifacts = staged["artifacts"]
    old_envelope = copy.deepcopy(old_artifacts.envelope)
    old_outcome = staged["outcome"]
    bundle_before = er.canonical_bytes(env["bundle"])
    claim_before = er.canonical_bytes(env["outcome"]["claim"])
    bindings_before = er.canonical_bytes(env["outcome"]["bindings"])

    released = er.transition_release(
        old_artifacts.envelope,
        old_artifacts.release_signature,
        new_status="released",
        bundle=env["bundle"],
        outcome=old_outcome,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        registry=env["registry"],
        release_key_id=env["key_ids"]["release"],
        release_key_path=env["key_paths"]["release"],
        created_at="2026-12-16T10:10:00Z",
        created_by=env["created_by"],
        target=env["target"],
        rollback=env["rollback"],
        now=env["now"],
        previous_deployment_record_bytes=old_artifacts.deployment_record_bytes,
    )
    new_env = released.artifacts.envelope
    assert new_env["release_status"] == "released"
    assert new_env["deployment"]["status"] == "deployed"
    assert new_env["deployment"]["deployed_at"] == "2026-12-16T10:10:00Z"
    assert (
        new_env["deployment"]["deployment_record_sha256"]
        == hashlib.sha256(released.artifacts.deployment_record_bytes).hexdigest()
    )
    assert new_env["rollback"] == env["rollback"]
    assert new_env["verification_evidence_bundle_sha256"] == env["bundle_sha256"]
    assert released.artifacts.envelope_sha256 != old_artifacts.envelope_sha256
    assert released.new_outcome["release"]["status"] == "released"
    assert released.new_outcome["release"]["release_envelope_sha256"] == (
        released.artifacts.envelope_sha256
    )
    assert released.new_outcome["claim"] == env["outcome"]["claim"]
    assert released.new_outcome["bindings"] == env["outcome"]["bindings"]
    # Old envelope/outcome unchanged; frozen bundle and claim bytes unchanged.
    assert old_artifacts.envelope == old_envelope
    assert old_outcome["release"]["status"] == "staged"
    assert er.canonical_bytes(env["bundle"]) == bundle_before
    assert er.canonical_bytes(env["outcome"]["claim"]) == claim_before
    assert er.canonical_bytes(env["outcome"]["bindings"]) == bindings_before
    # Old staged envelope only verifies with the old staged outcome.
    assert (
        er.verify_release(
            old_envelope,
            bundle=env["bundle"],
            outcome=old_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            release_signature=old_artifacts.release_signature,
            registry=env["registry"],
            now=env["now"],
            deployment_record_bytes=old_artifacts.deployment_record_bytes,
        )["release_status"]
        == "staged"
    )
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(
            new_env,
            bundle=env["bundle"],
            outcome=old_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            release_signature=released.artifacts.release_signature,
            registry=env["registry"],
            now=env["now"],
            deployment_record_bytes=released.artifacts.deployment_record_bytes,
        )

    rolled = er.transition_release(
        new_env,
        released.artifacts.release_signature,
        new_status="rolled_back",
        bundle=env["bundle"],
        outcome=released.new_outcome,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        registry=env["registry"],
        release_key_id=env["key_ids"]["release"],
        release_key_path=env["key_paths"]["release"],
        created_at="2026-12-16T10:20:00Z",
        created_by=env["created_by"],
        target=env["target"],
        rollback=env["rollback"],
        now=env["now"],
        previous_deployment_record_bytes=released.artifacts.deployment_record_bytes,
    )
    rolled_env = rolled.artifacts.envelope
    assert rolled_env["release_status"] == "rolled_back"
    assert rolled_env["deployment"]["status"] == "rolled_back"
    assert rolled_env["rollback"] == env["rollback"]
    assert rolled.new_outcome["release"]["status"] == "rolled_back"
    assert rolled.artifacts.envelope_sha256 not in (
        old_artifacts.envelope_sha256,
        released.artifacts.envelope_sha256,
    )
    assert new_env["release_status"] == "released"  # previous record untouched
    report = er.verify_release(
        rolled_env,
        bundle=env["bundle"],
        outcome=rolled.new_outcome,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        release_signature=rolled.artifacts.release_signature,
        registry=env["registry"],
        now=env["now"],
        deployment_record_bytes=rolled.artifacts.deployment_record_bytes,
    )
    assert report["release_status"] == "rolled_back"
    assert report["deployment_record"]["deployment_status"] == "rolled_back"

    # rolled_back is terminal; invalid transitions fail closed.
    for bad_status in ("staged", "released", "rolled_back"):
        with pytest.raises(er.EvidenceReleaseError) as exc:
            er.transition_release(
                rolled_env,
                rolled.artifacts.release_signature,
                new_status=bad_status,
                bundle=env["bundle"],
                outcome=rolled.new_outcome,
                verdict_record_bytes=env["verdict_bytes"],
                verifier_signature=env["verifier_signature"],
                approval_record_bytes=env["approval_record_bytes"],
                approval_signature=env["approval_signature"],
                registry=env["registry"],
                release_key_id=env["key_ids"]["release"],
                release_key_path=env["key_paths"]["release"],
                created_at="2026-12-16T10:30:00Z",
                created_by=env["created_by"],
                target=env["target"],
                rollback=env["rollback"],
                now=env["now"],
                previous_deployment_record_bytes=rolled.artifacts.deployment_record_bytes,
            )
        _assert(exc, "release_transition_invalid")

    # Missing previous deployment record blocks transition verification.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.transition_release(
            released.artifacts.envelope,
            released.artifacts.release_signature,
            new_status="rolled_back",
            bundle=env["bundle"],
            outcome=released.new_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at="2026-12-16T10:40:00Z",
            created_by=env["created_by"],
            target=env["target"],
            rollback=env["rollback"],
            now=env["now"],
            previous_deployment_record_bytes=None,
        )
    _assert(exc, "deployment_record_missing")
    # Rollback reference is mandatory for transitions.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.transition_release(
            released.artifacts.envelope,
            released.artifacts.release_signature,
            new_status="rolled_back",
            bundle=env["bundle"],
            outcome=released.new_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at="2026-12-16T10:40:00Z",
            created_by=env["created_by"],
            target=env["target"],
            rollback=None,
            now=env["now"],
            previous_deployment_record_bytes=released.artifacts.deployment_record_bytes,
        )
    _assert(exc, "rollback_reference_missing")
    # Stale approval blocks transition as well.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.transition_release(
            released.artifacts.envelope,
            released.artifacts.release_signature,
            new_status="rolled_back",
            bundle=env["bundle"],
            outcome=released.new_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at="2026-12-18T10:40:00Z",
            created_by=env["created_by"],
            target=env["target"],
            rollback=env["rollback"],
            now="2026-12-18T10:41:00Z",
            previous_deployment_record_bytes=released.artifacts.deployment_record_bytes,
        )
    _assert(exc, "approval_stale")


def _assert(exc_info, code: str) -> None:
    assert exc_info.value.code == code, str(exc_info.value)


# ---------------------------------------------------------------------------
# Tampering, revoked/rotated keys, signatures, acceptance boundaries
# ---------------------------------------------------------------------------


def test_modified_or_rehashed_bundle_and_envelope_tampering(
    release_env: dict, stage_factory, verify_kwargs
) -> None:
    env = release_env
    staged = stage_factory(env)
    artifacts = staged["artifacts"]
    kwargs = verify_kwargs(
        env,
        artifacts.envelope,
        artifacts.release_signature,
        staged["outcome"],
        artifacts.deployment_record_bytes,
    )

    # Modified bundle (not rehashed) fails bundle/envelope hash checks.
    modified_bundle = copy.deepcopy(env["bundle"])
    modified_bundle["bindings"]["candidate_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(artifacts.envelope, **{**kwargs, "bundle": modified_bundle})

    # Rehashed bundle: envelope still binds the old hash -> mismatch.
    rehashed = copy.deepcopy(env["bundle"])
    rehashed["bindings"]["guest_attestation_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(artifacts.envelope, **{**kwargs, "bundle": rehashed})
    assert exc.value.code in (
        "envelope_bundle_sha256_mismatch",
        "bundle_semantic_invalid",
        "release_outcome_bundle_sha256_mismatch",
        "bundle_outcome_binding_mismatch",
    )
    # Even updating envelope bundle hash without re-signing fails signature.
    forged_envelope = copy.deepcopy(artifacts.envelope)
    forged_envelope["verification_evidence_bundle_sha256"] = er.verification_evidence_bundle_sha256(
        rehashed
    )
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(
            forged_envelope,
            **{**kwargs, "bundle": rehashed, "outcome": None, "expected_envelope_sha256": None},
        )

    # Modified envelope fields break schema/semantics/signature.
    for field, value in (
        ("verification_verdict_record_sha256", "0" * 64),
        ("release_status", "released"),
        ("created_at", "2026-12-16T10:01:00Z"),
        ("created_by", "attacker:mallory"),
    ):
        tampered = copy.deepcopy(artifacts.envelope)
        tampered[field] = value
        with pytest.raises(er.EvidenceReleaseError):
            er.verify_release(tampered, **kwargs)

    tampered = copy.deepcopy(artifacts.envelope)
    tampered["human_approval"]["approver"] = "release-approver:mallory"
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(tampered, **kwargs)
    tampered = copy.deepcopy(artifacts.envelope)
    tampered["rollback"] = None
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(tampered, **kwargs)
    tampered = copy.deepcopy(artifacts.envelope)
    tampered["deployment"]["deployment_record_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(tampered, **kwargs)
    tampered = copy.deepcopy(artifacts.envelope)
    tampered["release_signature"]["signature_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(tampered, **kwargs)
    tampered = copy.deepcopy(artifacts.envelope)
    tampered["release_signature"]["signing_purpose"] = "verification"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(tampered, **kwargs)
    assert exc.value.code in ("envelope_schema_invalid", "envelope_signature_purpose_invalid")

    # Tampered / missing deployment record.
    bad_dep = copy.deepcopy(artifacts.deployment_record)
    bad_dep["target"] = "evil-host"
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(
            artifacts.envelope,
            **{**kwargs, "deployment_record_bytes": er.canonical_bytes(bad_dep)},
        )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(artifacts.envelope, **{**kwargs, "deployment_record_bytes": None})
    _assert(exc, "deployment_record_missing")

    # Tampered signatures and verdicts.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope,
            **{**kwargs, "verdict_record_bytes": env["verdict_bytes"] + b"x"},
        )
    _assert(exc, "verifier_verdict_hash_mismatch")
    bad_sig = copy.deepcopy(artifacts.release_signature)
    bad_sig["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(
            artifacts.envelope,
            **{**kwargs, "release_signature": bad_sig},
        )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(artifacts.envelope, **{**kwargs, "release_signature": None})
    _assert(exc, "signature_invalid")
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(artifacts.envelope, **{**kwargs, "verifier_signature": None})
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(artifacts.envelope, **{**kwargs, "approval_signature": None})

    # Outcome/release consistency: unbound or mismatched outcome is rejected.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope,
            **{**kwargs, "outcome": env["outcome"]},
        )
    assert exc.value.code in (
        "release_outcome_status_mismatch",
        "release_outcome_envelope_sha256_mismatch",
        "envelope_semantic_invalid",
    )
    stale_outcome = copy.deepcopy(staged["outcome"])
    stale_outcome["release"]["release_envelope_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(artifacts.envelope, **{**kwargs, "outcome": stale_outcome})
    nonverified = _example("RepairJobOutcomeV2-unverified-example.json")
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(artifacts.envelope, **{**kwargs, "outcome": nonverified})
    # create_release refuses a non-verified outcome outright.
    with pytest.raises(er.EvidenceReleaseError):
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_status="staged",
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
            outcome=nonverified,
        )


def test_revoked_expired_rotated_keys_and_unauthorized_signers_block_release(
    release_env: dict, stage_factory, tmp_path: Path
) -> None:
    env = release_env
    staged = stage_factory(env)
    artifacts = staged["artifacts"]
    bound = staged["outcome"]

    base_verify = {
        "bundle": env["bundle"],
        "outcome": bound,
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "approval_record_bytes": env["approval_record_bytes"],
        "approval_signature": env["approval_signature"],
        "release_signature": artifacts.release_signature,
        "deployment_record_bytes": artifacts.deployment_record_bytes,
        "now": env["now"],
    }

    def verify_with(registry) -> dict:
        return er.verify_release(artifacts.envelope, registry=registry, **base_verify)

    # Revoked release/verifier/approval keys block verification.
    for index, _key_id, code in (
        (0, "verifier-key-1", "key_revoked"),
        (1, "release-key-1", "key_revoked"),
        (2, "approval-key-1", "key_revoked"),
    ):

        def revoke(doc, idx=index):
            doc["keys"][idx].update(
                {
                    "status": "revoked",
                    "revoked_at": "2026-12-16T11:00:00Z",
                    "revocation_reason": "compromise",
                }
            )

        _, registry = _make_release_registry(env, tmp_path, mutate=revoke)
        with pytest.raises(er.EvidenceReleaseError) as exc:
            verify_with(registry)
        _assert(exc, code)

    # Expired release key blocks verification and new signing.
    def expire_release(doc):
        doc["keys"][1]["not_after"] = "2026-12-16T11:00:00Z"

    _, expired_registry = _make_release_registry(env, tmp_path, mutate=expire_release)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        verify_with(expired_registry)
    assert exc.value.code in ("key_expired", "key_expired_at_signature")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=expired_registry,
            release_status="staged",
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
        )
    assert exc.value.code in ("key_expired", "key_expired_at_signature")

    # Rotated release key: old key retired -> old envelope blocked; re-signed
    # envelope with the new active key verifies.
    new_path, new_pub = _new_key(tmp_path, "release-rotated")

    def rotate(doc):
        doc["keys"][1]["status"] = "retired"
        doc["keys"].append(
            {
                "key_id": "release-key-2",
                "algorithm": "ed25519",
                "public_key_b64": new_pub,
                "purposes": ["release"],
                "signer": "release-signer:bob",
                "status": "active",
                "not_before": "2026-12-01T00:00:00Z",
                "not_after": "2027-06-01T00:00:00Z",
                "rotated_from": "release-key-1",
                "revoked_at": None,
                "revocation_reason": None,
            }
        )

    _, rotated_registry = _make_release_registry(env, tmp_path, mutate=rotate)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        verify_with(rotated_registry)
    _assert(exc, "key_retired")
    new_artifacts = stage_factory(
        env,
        registry=rotated_registry,
        release_key_id="release-key-2",
        release_key_path=new_path,
    )["artifacts"]
    new_bound = er.bind_outcome_release(env["outcome"], new_artifacts.envelope)
    report = er.verify_release(
        new_artifacts.envelope,
        bundle=env["bundle"],
        outcome=new_bound,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        release_signature=new_artifacts.release_signature,
        registry=rotated_registry,
        now=env["now"],
        deployment_record_bytes=new_artifacts.deployment_record_bytes,
    )
    assert report["release_key_id"] == "release-key-2"

    # Verifier key rotation requires re-signing the verdict record.
    verifier_new_path, verifier_new_pub = _new_key(tmp_path, "verifier-rotated")

    def rotate_verifier(doc):
        doc["keys"][0]["status"] = "retired"
        doc["keys"].append(
            {
                "key_id": "verifier-key-2",
                "algorithm": "ed25519",
                "public_key_b64": verifier_new_pub,
                "purposes": ["verification"],
                "signer": "verifier:alice",
                "status": "active",
                "not_before": "2026-12-01T00:00:00Z",
                "not_after": "2027-06-01T00:00:00Z",
                "rotated_from": "verifier-key-1",
                "revoked_at": None,
                "revocation_reason": None,
            }
        )

    _, verifier_rotated = _make_release_registry(env, tmp_path, mutate=rotate_verifier)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope,
            bundle=env["bundle"],
            outcome=bound,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            release_signature=artifacts.release_signature,
            registry=verifier_rotated,
            now=env["now"],
            deployment_record_bytes=artifacts.deployment_record_bytes,
        )
    _assert(exc, "key_retired")
    new_verifier_sig = er.sign_detached(
        verifier_rotated,
        key_id="verifier-key-2",
        key_path=verifier_new_path,
        purpose="verification",
        payload_bytes=env["verdict_bytes"],
        signed_at="2026-12-16T11:30:00Z",
        now=env["now"],
    )
    report = er.verify_bundle(
        env["bundle"],
        outcome=env["outcome"],
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=new_verifier_sig,
        registry=verifier_rotated,
        now=env["now"],
    )
    assert report["verifier_key_id"] == "verifier-key-2"

    # Authorization narrowing: remove verifier signer -> failed verification.
    def drop_verifier(doc):
        doc["authorization"]["verification_signers"] = ["verifier:other"]

    _, narrowed = _make_release_registry(env, tmp_path, mutate=drop_verifier)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            env["bundle"],
            outcome=env["outcome"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            registry=narrowed,
            now=env["now"],
        )
    _assert(exc, "signer_not_authorized")


def test_signing_separation_between_verifier_claim_and_release(release_env: dict) -> None:
    env = release_env
    # Release key cannot be used to create a release envelope via verifier key.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_status="staged",
            release_key_id=env["key_ids"]["verification"],
            release_key_path=env["key_paths"]["verification"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
        )
    _assert(exc, "key_purpose_mismatch")

    # Verifier key file supplied for verifier key id but used for release -> fails.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_status="staged",
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["verification"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
        )
    _assert(exc, "key_public_mismatch")

    # A release-signed payload cannot authenticate a verifier verdict.
    rel_sig_over_verdict = er.sign_detached(
        env["registry"],
        key_id=env["key_ids"]["release"],
        key_path=env["key_paths"]["release"],
        purpose="release",
        payload_bytes=env["verdict_bytes"],
        signed_at="2026-12-16T09:30:00Z",
        now=env["now"],
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=rel_sig_over_verdict,
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            release_status="staged",
            release_key_id=env["key_ids"]["release"],
            release_key_path=env["key_paths"]["release"],
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
        )
    _assert(exc, "signature_purpose_mismatch")


# ---------------------------------------------------------------------------
# Package and integrity
# ---------------------------------------------------------------------------


def _build_pkg(env: dict, staged: dict, package_dir: Path, **overrides) -> dict:
    artifacts = staged["artifacts"]
    kwargs = {
        "bundle": env["bundle"],
        "outcome": staged["outcome"],
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "approval_record_bytes": env["approval_record_bytes"],
        "approval_signature": env["approval_signature"],
        "envelope": artifacts.envelope,
        "release_signature": artifacts.release_signature,
        "deployment_record_bytes": artifacts.deployment_record_bytes,
        "artifact_bytes": env["artifact_bytes"],
        "registry": env["registry"],
        "now": env["now"],
        "created_at": "2026-12-16T10:05:00Z",
        "created_by": env["created_by"],
    }
    kwargs.update(overrides)
    return er.build_release_package(package_dir, **kwargs)


def test_package_build_verify_integrity_and_tamper(
    release_env: dict, stage_factory, tmp_path: Path
) -> None:
    env = release_env
    staged = stage_factory(env)
    pkg = tmp_path / "release-pkg"
    report = _build_pkg(env, staged, pkg)
    assert report["ok"] is True
    manifest = report["manifest"]
    assert manifest["schema_version"] == "ReleasePackageManifestV1"
    assert manifest["release_status"] == "staged"
    assert manifest["release_target"] == env["target"]
    assert manifest["verification_evidence_bundle_sha256"] == env["bundle_sha256"]
    assert manifest["artifact_sha256"] == env["artifact_sha256"]
    assert manifest["release_envelope_sha256"] == (
        er.release_envelope_sha256(staged["artifacts"].envelope)
    )
    expected_files = {
        "artifact.bin",
        "evidence-bundle.json",
        "outcome-v2.json",
        "verifier-verdict.bin",
        "verifier-signature.json",
        "release-approval.json",
        "approval-signature.json",
        "release-envelope.json",
        "release-signature.json",
        "deployment-record.json",
    }
    assert {entry["path"] for entry in manifest["files"]} == expected_files
    assert "verify-package" in manifest["reproducibility_command"]
    assert manifest["reproducibility_notes"]
    for entry in manifest["files"]:
        data = (pkg / entry["path"]).read_bytes()
        assert len(data) == entry["size"]
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]
    verified = er.verify_release_package(pkg, env["registry"], now=env["now"])
    assert verified["ok"] is True
    assert verified["release_status"] == "staged"
    assert (
        verified["package_manifest_sha256"]
        == hashlib.sha256((pkg / "package-manifest.json").read_bytes()).hexdigest()
    )

    # Tampered artifact/evidence files are caught by checksum or parser.
    original_artifact = (pkg / "artifact.bin").read_bytes()
    (pkg / "artifact.bin").write_bytes(original_artifact + b"x")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    _assert(exc, "package_checksum_mismatch")
    (pkg / "artifact.bin").write_bytes(original_artifact)

    bundle_path = pkg / "evidence-bundle.json"
    original_bundle = bundle_path.read_bytes()
    bundle_path.write_bytes(original_bundle.replace(b"binary_repair", b"runtime_mitigation", 1))
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    _assert(exc, "package_checksum_mismatch")
    bundle_path.write_bytes(original_bundle)

    # Extra file is rejected; missing file is rejected.
    extra = pkg / "injected.txt"
    extra.write_text("evil", encoding="utf-8")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    _assert(exc, "package_file_set_mismatch")
    extra.unlink()
    dep_path = pkg / "deployment-record.json"
    saved_dep = dep_path.read_bytes()
    dep_path.unlink()
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    _assert(exc, "package_file_set_mismatch")
    dep_path.write_bytes(saved_dep)

    # Symlink injection is rejected.
    link = pkg / "link.txt"
    link.symlink_to("/etc/hosts")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    assert exc.value.code in (
        "package_file_set_mismatch",
        "package_symlink_or_nonregular_forbidden",
        "package_symlink_forbidden",
    )
    link.unlink()

    # Manifest tamper: changing a file hash/size or metadata fails closed.
    manifest_path = pkg / "package-manifest.json"
    original_manifest = manifest_path.read_bytes()
    manifest = json.loads(original_manifest)
    manifest["files"][0]["sha256"] = "0" * 64
    manifest_path.write_bytes(er.canonical_bytes(manifest))
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    assert exc.value.code in ("package_checksum_mismatch", "package_file_not_canonical")
    manifest = json.loads(original_manifest)
    manifest["release_status"] = "released"
    manifest_path.write_bytes(er.canonical_bytes(manifest))
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    assert exc.value.code in (
        "package_manifest_release_status_mismatch",
        "release_outcome_status_mismatch",
        "envelope_semantic_invalid",
    )
    manifest = json.loads(original_manifest)
    manifest["reproducibility_command"] = "echo skipped"
    manifest_path.write_bytes(er.canonical_bytes(manifest))
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    _assert(exc, "package_reproducibility_command_invalid")
    manifest_path.write_bytes(original_manifest)
    assert er.verify_release_package(pkg, env["registry"], now=env["now"])["ok"] is True

    # Build-time integrity controls.
    reused = tmp_path / "pkg-reused"
    first = _build_pkg(env, staged, reused)
    assert first["ok"] is True
    with pytest.raises(er.EvidenceReleaseError) as exc:
        _build_pkg(env, staged, reused)
    _assert(exc, "package_dir_not_empty")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        _build_pkg(env, staged, tmp_path / "pkg-bad-artifact", artifact_bytes=b"wrong-artifact")
    assert exc.value.code in ("artifact_hash_mismatch", "artifact_read_failed")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        _build_pkg(
            env,
            staged,
            tmp_path / "pkg-bad-outcome",
            outcome=_example("RepairJobOutcomeV2-unverified-example.json"),
        )
    assert exc.value.code in (
        "outcome_invalid",
        "outcome_not_verified",
        "release_outcome_not_verified",
        "bundle_outcome_binding_mismatch",
        "bundle_semantic_invalid",
    )

    # Approval freshness is enforced at package verification as well.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now="2026-12-17T12:00:00Z")
    _assert(exc, "approval_stale")


def test_package_private_key_marker_and_legacy_domains(
    release_env: dict, stage_factory, tmp_path: Path
) -> None:
    env = release_env
    staged = stage_factory(env)
    pkg = tmp_path / "release-pkg"
    _build_pkg(env, staged, pkg)
    # No private key PEM markers in any package or generated artifact.
    pem_markers = (b"-----BEGIN PRIVATE KEY-----", b"PRIVATE KEY")
    for directory in (pkg,):
        for path in directory.iterdir():
            data = path.read_bytes()
            for marker in pem_markers:
                assert marker not in data, path.name
    for value in (
        env["bundle"],
        staged["artifacts"].envelope,
        env["verifier_signature"],
        staged["artifacts"].release_signature,
        env["approval_record"],
    ):
        blob = er.canonical_bytes(value)
        for marker in pem_markers:
            assert marker not in blob
    registry_bytes = env["registry_path"].read_bytes()
    assert b"PRIVATE KEY" not in registry_bytes
    assert "private_key" not in registry_bytes.decode("utf-8")

    # Injecting a private key marker into a package file is rejected even after
    # updating its manifest checksum.
    approval_path = pkg / "release-approval.json"
    tampered = approval_path.read_bytes() + b"\n-----BEGIN PRIVATE KEY-----\n"
    approval_path.write_bytes(tampered)
    manifest_path = pkg / "package-manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    for entry in manifest["files"]:
        if entry["path"] == "release-approval.json":
            entry["sha256"] = hashlib.sha256(tampered).hexdigest()
            entry["size"] = len(tampered)
    manifest_path.write_bytes(er.canonical_bytes(manifest))
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release_package(pkg, env["registry"], now=env["now"])
    assert exc.value.code in (
        "private_key_material_in_package",
        "approval_record_not_canonical",
        "approval_record_invalid_json",
    )

    # Legacy console EvidenceBundleV1 and input-evidence RepairEvidenceBundleV1
    # domains remain untouched and distinct.
    bundle = env["bundle"]
    assert bundle["schema_version"] == "RepairVerificationEvidenceBundleV1"
    assert bundle["schema_version"] != "RepairEvidenceBundleV1"
    input_domain_hash = domain_sha256("RepairEvidenceBundleV1", bundle)
    assert input_domain_hash != env["bundle_sha256"]
    release_schema = json.loads(
        (ROOT / "schemas" / "RepairReleaseEnvelopeV1.schema.json").read_text(encoding="utf-8")
    )
    assert release_schema["title"] == "RepairReleaseEnvelopeV1"
    assert release_schema["properties"]["schema_version"]["const"] == ("RepairReleaseEnvelopeV1")
    legacy = json.loads(
        (ROOT / "schemas" / "EvidenceBundleV1.schema.json").read_text(encoding="utf-8")
    )
    assert legacy["title"] == "EvidenceBundleV1"
    legacy_example = _example("EvidenceBundleV1.example.json")
    with pytest.raises(er.EvidenceReleaseError):
        er.validate_bundle_document(legacy_example)
    # The existing input-evidence field on RepairJobV1 is untouched.
    job_schema = json.loads(
        (ROOT / "schemas" / "RepairJobV1.schema.json").read_text(encoding="utf-8")
    )
    assert "evidence_bundle_sha256" in job_schema["properties"]["provenance"]["properties"]


# ---------------------------------------------------------------------------
# Outcome binding and versioned result consistency
# ---------------------------------------------------------------------------


def test_bind_outcome_release_rules(release_env: dict, stage_factory) -> None:
    env = release_env
    staged = stage_factory(env)
    envelope = staged["artifacts"].envelope
    base = env["outcome"]
    assert base["release"]["status"] == "not_requested"
    bound = er.bind_outcome_release(base, envelope)
    assert base["release"]["status"] == "not_requested"
    assert bound["release"]["status"] == "staged"
    assert bound["release"]["release_envelope_sha256"] == (er.release_envelope_sha256(envelope))
    assert bound is not base
    assert bound["claim"] == base["claim"]
    assert bound["bindings"] == base["bindings"]

    nonverified = _example("RepairJobOutcomeV2-unverified-example.json")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.bind_outcome_release(nonverified, envelope)
    _assert(exc, "outcome_not_verified")

    bad = copy.deepcopy(envelope)
    bad["job_id"] = "tsk_ffffffffffffffff"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.bind_outcome_release(base, bad)
    _assert(exc, "outcome_job_id_mismatch")
    bad = copy.deepcopy(envelope)
    bad["artifact_kind"] = "runtime_mitigation"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.bind_outcome_release(base, bad)
    _assert(exc, "outcome_artifact_kind_mismatch")
    bad = copy.deepcopy(envelope)
    bad["verification_evidence_bundle_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.bind_outcome_release(base, bad)
    _assert(exc, "outcome_bundle_binding_mismatch")
    bad = copy.deepcopy(envelope)
    bad["verification_verdict_record_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.bind_outcome_release(base, bad)
    _assert(exc, "outcome_verdict_binding_mismatch")
    bad = copy.deepcopy(envelope)
    bad["release_status"] = "bogus"
    with pytest.raises(er.EvidenceReleaseError):
        er.bind_outcome_release(base, bad)


# ---------------------------------------------------------------------------
# Mutation tests: weaken contract helper checks -> local controls still hold
# ---------------------------------------------------------------------------


def test_weakened_contract_checks_still_fail_closed(
    release_env: dict, stage_factory, monkeypatch
) -> None:
    env = release_env
    staged = stage_factory(env)
    artifacts = staged["artifacts"]
    # Simulate a weakened/mutated dependency where contract semantic validators
    # were disabled; the infra tool's own checks must still reject tampering.
    monkeypatch.setattr(er, "validate_verification_evidence_bundle_semantics", lambda *a, **k: [])
    monkeypatch.setattr(er, "validate_release_envelope_semantics", lambda *a, **k: [])

    outcome_only_mutations = [
        lambda b: b["bindings"].__setitem__("candidate_sha256", "0" * 64),
    ]
    for mutate in outcome_only_mutations:
        bad = copy.deepcopy(env["bundle"])
        mutate(bad)
        with pytest.raises(er.EvidenceReleaseError):
            er.validate_bundle_document(bad, outcome=env["outcome"])
    bundle_mutations = [
        lambda b: b["bindings"].__setitem__("behaviour_proof_sha256", None),
        lambda b: b["bindings"].__setitem__("oracle_profile_sha256", "0" * 64),
        lambda b: b["verified_scope"].__setitem__("contract_sha256", "0" * 64),
        lambda b: b["verified_scope"].__setitem__("required_checks", ["exit_code"]),
        lambda b: b["verified_scope"].__setitem__("not_checked", []),
        lambda b: b.__setitem__("immutable", False),
        lambda b: b["frozen_by"].__setitem__("role", "jobs"),
        lambda b: b.__setitem__("verification_label", "MITIGATION_VERIFIED"),
    ]
    for mutate in bundle_mutations:
        bad = copy.deepcopy(env["bundle"])
        mutate(bad)
        with pytest.raises(er.EvidenceReleaseError):
            er.validate_bundle_document(bad, outcome=env["outcome"])
        with pytest.raises(er.EvidenceReleaseError):
            er.validate_bundle_document(bad)

    envelope_mutations = [
        lambda e: e.__setitem__("verification_verdict_record_sha256", "0" * 64),
        lambda e: e.__setitem__("verification_evidence_bundle_sha256", "0" * 64),
        lambda e: e["deployment"].__setitem__("status", "deployed"),
        lambda e: e.__setitem__("rollback", None),
        lambda e: e["human_approval"].__setitem__("scope", "correctness"),
        lambda e: e["release_signature"].__setitem__("signing_purpose", "verification"),
        lambda e: e["release_signature"].__setitem__("key_id", "verifier-key-1"),
        lambda e: e.__setitem__("release_status", "released"),
    ]
    for mutate in envelope_mutations:
        bad = copy.deepcopy(artifacts.envelope)
        mutate(bad)
        with pytest.raises(er.EvidenceReleaseError):
            er.verify_release(
                bad,
                bundle=env["bundle"],
                outcome=staged["outcome"],
                verdict_record_bytes=env["verdict_bytes"],
                verifier_signature=env["verifier_signature"],
                approval_record_bytes=env["approval_record_bytes"],
                approval_signature=env["approval_signature"],
                release_signature=artifacts.release_signature,
                registry=env["registry"],
                now=env["now"],
                deployment_record_bytes=artifacts.deployment_record_bytes,
            )
    # key_id is a signature verification concern checked by verify_release;
    # the remaining envelope mutations are rejected even by document validation.
    for mutate in envelope_mutations[:6] + envelope_mutations[-1:]:
        bad = copy.deepcopy(artifacts.envelope)
        mutate(bad)
        with pytest.raises(er.EvidenceReleaseError):
            er.validate_envelope_document(bad, bundle=env["bundle"])

    # Outcome release mismatch is still rejected by local checks.
    bad_outcome = copy.deepcopy(staged["outcome"])
    bad_outcome["release"]["release_envelope_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_release(
            artifacts.envelope,
            bundle=env["bundle"],
            outcome=bad_outcome,
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            release_signature=artifacts.release_signature,
            registry=env["registry"],
            now=env["now"],
            deployment_record_bytes=artifacts.deployment_record_bytes,
        )


# ---------------------------------------------------------------------------
# CLI end-to-end flow
# ---------------------------------------------------------------------------


def _cli(args: list[str], *, env_extra: dict | None = None) -> subprocess.CompletedProcess:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHONIOENCODING": "utf-8",
    }
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_cli_full_flow_and_fail_closed_without_keys(release_env: dict, tmp_path: Path) -> None:
    env = release_env
    work = tmp_path / "cli"
    work.mkdir()
    outcome_path = work / "outcome.json"
    verdict_path = work / "verdict.bin"
    registry_path = work / "registry.json"
    artifact_path = work / "artifact.bin"
    outcome_path.write_bytes(er.canonical_bytes(env["outcome"]))
    verdict_path.write_bytes(env["verdict_bytes"])
    registry_path.write_text(json.dumps(env["registry_doc"]), encoding="utf-8")
    artifact_path.write_bytes(env["artifact_bytes"])
    pem_files = [path.read_bytes() for path in env["key_paths"].values()]
    now = env["now"]

    # validate-registry
    proc = _cli(["validate-registry", "--key-registry", str(registry_path), "--now", now])
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert all(key["usable"] for key in payload["keys"])

    # build-bundle CLI produces the same frozen bundle/hash as the library.
    bundle_path = work / "bundle.json"
    proc = _cli(
        [
            "build-bundle",
            "--outcome",
            str(outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--out",
            str(bundle_path),
            "--frozen-at",
            "2026-12-16T09:40:00Z",
            "--verifier-id",
            "verifier:contract-reference",
            "--verifier-version",
            "OracleSemanticsV1",
            "--guest-attestation-sha256",
            env["guest_attestation_sha256"],
            "--toolchain-sha256",
            env["toolchain_sha256"],
            "--analysis-facts-sha256",
            env["analysis_facts_sha256"],
            "--model-prompt-provenance-sha256",
            env["model_prompt_provenance_sha256"],
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["bundle_sha256"] == env["bundle_sha256"]
    assert json.loads(bundle_path.read_text()) == env["bundle"]

    # sign-verdict + verify-bundle
    vsig_path = work / "verifier-signature.json"
    proc = _cli(
        [
            "sign-verdict",
            "--verdict-record",
            str(verdict_path),
            "--key-id",
            env["key_ids"]["verification"],
            "--key-file",
            str(env["key_paths"]["verification"]),
            "--key-registry",
            str(registry_path),
            "--signed-at",
            "2026-12-16T09:30:00Z",
            "--out",
            str(vsig_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    proc = _cli(
        [
            "verify-bundle",
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--key-registry",
            str(registry_path),
            "--expected-bundle-sha256",
            env["bundle_sha256"],
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True

    # create-approval
    approval_path = work / "approval.json"
    approval_sig_path = work / "approval-signature.json"
    proc = _cli(
        [
            "create-approval",
            "--bundle",
            str(bundle_path),
            "--verdict-record",
            str(verdict_path),
            "--approver",
            env["approver"],
            "--approved-at",
            "2026-12-16T09:50:00Z",
            "--target",
            env["target"],
            "--key-id",
            env["key_ids"]["approval"],
            "--key-file",
            str(env["key_paths"]["approval"]),
            "--key-registry",
            str(registry_path),
            "--out-record",
            str(approval_path),
            "--out-signature",
            str(approval_sig_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert approval_path.read_bytes() == env["approval_record_bytes"]
    assert json.loads(approval_sig_path.read_text()) == env["approval_signature"]

    # create-release staged
    envelope_path = work / "envelope.json"
    release_sig_path = work / "release-signature.json"
    dep_path = work / "deployment-record.json"
    proc = _cli(
        [
            "create-release",
            "--bundle",
            str(bundle_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-status",
            "staged",
            "--release-key-id",
            env["key_ids"]["release"],
            "--release-key-file",
            str(env["key_paths"]["release"]),
            "--key-registry",
            str(registry_path),
            "--created-at",
            env["created_at_staged"],
            "--created-by",
            env["created_by"],
            "--target",
            env["target"],
            "--deployment-record-out",
            str(dep_path),
            "--rollback-reference",
            env["rollback"]["reference"],
            "--rollback-artifact-sha256",
            env["rollback"]["artifact_sha256"],
            "--out-envelope",
            str(envelope_path),
            "--out-signature",
            str(release_sig_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["release_status"] == "staged"

    # bind-outcome + verify-release
    staged_outcome_path = work / "outcome-staged.json"
    proc = _cli(
        [
            "bind-outcome",
            "--outcome",
            str(outcome_path),
            "--envelope",
            str(envelope_path),
            "--out",
            str(staged_outcome_path),
        ]
    )
    assert proc.returncode == 0, proc.stderr
    proc = _cli(
        [
            "verify-release",
            "--envelope",
            str(envelope_path),
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(staged_outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-signature",
            str(release_sig_path),
            "--deployment-record",
            str(dep_path),
            "--key-registry",
            str(registry_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["release_status"] == "staged"

    # verify-release with the unbound pre-release outcome fails.
    proc = _cli(
        [
            "verify-release",
            "--envelope",
            str(envelope_path),
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-signature",
            str(release_sig_path),
            "--deployment-record",
            str(dep_path),
            "--key-registry",
            str(registry_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode != 0
    error = json.loads(proc.stderr)
    assert error["error"] in (
        "release_outcome_status_mismatch",
        "release_outcome_envelope_sha256_mismatch",
        "envelope_semantic_invalid",
    )

    # build-package + verify-package
    pkg = work / "release-pkg"
    proc = _cli(
        [
            "build-package",
            "--package-dir",
            str(pkg),
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(staged_outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--envelope",
            str(envelope_path),
            "--release-signature",
            str(release_sig_path),
            "--deployment-record",
            str(dep_path),
            "--artifact",
            str(artifact_path),
            "--key-registry",
            str(registry_path),
            "--created-at",
            "2026-12-16T10:05:00Z",
            "--created-by",
            env["created_by"],
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    proc = _cli(
        [
            "verify-package",
            "--package-dir",
            str(pkg),
            "--key-registry",
            str(registry_path),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True

    # transition-release staged -> released -> rolled_back
    released_outcome = work / "outcome-released.json"
    released_env = work / "envelope-released.json"
    released_sig = work / "release-signature-released.json"
    released_dep = work / "deployment-record-released.json"
    proc = _cli(
        [
            "transition-release",
            "--previous-envelope",
            str(envelope_path),
            "--previous-release-signature",
            str(release_sig_path),
            "--previous-deployment-record",
            str(dep_path),
            "--new-status",
            "released",
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(staged_outcome_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-key-id",
            env["key_ids"]["release"],
            "--release-key-file",
            str(env["key_paths"]["release"]),
            "--key-registry",
            str(registry_path),
            "--created-at",
            "2026-12-16T10:10:00Z",
            "--created-by",
            env["created_by"],
            "--target",
            env["target"],
            "--deployment-record-out",
            str(released_dep),
            "--rollback-reference",
            env["rollback"]["reference"],
            "--rollback-artifact-sha256",
            env["rollback"]["artifact_sha256"],
            "--out-envelope",
            str(released_env),
            "--out-signature",
            str(released_sig),
            "--out-outcome",
            str(released_outcome),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    released = json.loads(proc.stdout)
    assert released["new_status"] == "released"
    rolled_outcome = work / "outcome-rolled.json"
    rolled_env = work / "envelope-rolled.json"
    rolled_sig = work / "release-signature-rolled.json"
    rolled_dep = work / "deployment-record-rolled.json"
    proc = _cli(
        [
            "transition-release",
            "--previous-envelope",
            str(released_env),
            "--previous-release-signature",
            str(released_sig),
            "--previous-deployment-record",
            str(released_dep),
            "--new-status",
            "rolled_back",
            "--bundle",
            str(bundle_path),
            "--outcome",
            str(released_outcome),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-key-id",
            env["key_ids"]["release"],
            "--release-key-file",
            str(env["key_paths"]["release"]),
            "--key-registry",
            str(registry_path),
            "--created-at",
            "2026-12-16T10:20:00Z",
            "--created-by",
            env["created_by"],
            "--target",
            env["target"],
            "--deployment-record-out",
            str(rolled_dep),
            "--rollback-reference",
            env["rollback"]["reference"],
            "--rollback-artifact-sha256",
            env["rollback"]["artifact_sha256"],
            "--out-envelope",
            str(rolled_env),
            "--out-signature",
            str(rolled_sig),
            "--out-outcome",
            str(rolled_outcome),
            "--now",
            now,
        ]
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["new_status"] == "rolled_back"

    # Fail closed when a release signing key is not configured: no --key-file
    # and no BDRE_RELEASE_SIGNING_KEY_FILE -> no unsigned fallback.
    failing_out = work / "should-not-exist-envelope.json"
    proc = _cli(
        [
            "create-release",
            "--bundle",
            str(bundle_path),
            "--verdict-record",
            str(verdict_path),
            "--verifier-signature",
            str(vsig_path),
            "--approval-record",
            str(approval_path),
            "--approval-signature",
            str(approval_sig_path),
            "--release-status",
            "approval_pending",
            "--release-key-id",
            env["key_ids"]["release"],
            "--key-registry",
            str(registry_path),
            "--created-at",
            "2026-12-16T10:30:00Z",
            "--created-by",
            env["created_by"],
            "--target",
            env["target"],
            "--out-envelope",
            str(failing_out),
            "--out-signature",
            str(work / "should-not-exist-sig.json"),
            "--now",
            now,
        ]
    )
    assert proc.returncode != 0
    assert json.loads(proc.stderr)["error"] == "signing_key_not_configured"
    assert not failing_out.exists()

    # No private key material leaked into any CLI output or generated file.
    stdout_stderr = (
        "".join(
            path.read_text(encoding="utf-8", errors="ignore")
            for path in (
                work / "outcome.json",
                work / "bundle.json",
                work / "envelope.json",
                work / "approval.json",
                work / "release-signature.json",
            )
        ).encode("utf-8")
        + proc.stdout.encode()
        + proc.stderr.encode()
    )
    for pem in pem_files:
        assert pem not in stdout_stderr
        assert b"PRIVATE KEY" in pem  # PEM key fixture, never in artifacts
    for root, _dirs, files in os.walk(pkg):
        for name in files:
            data = (Path(root) / name).read_bytes()
            for pem in pem_files:
                assert pem not in data


def test_runtime_mitigation_bundle_artifact_kind(release_env: dict) -> None:
    """artifact_kind=runtime_mitigation is supported and separated from binary_repair."""
    env = release_env
    verdict_bytes = er.canonical_bytes(
        {
            "schema_version": "VerifierVerdictRecordV1",
            "job_id": "tsk_0123456789abcdef",
            "claim": "mitigation_verified",
        }
    )
    verdict_sha = hashlib.sha256(verdict_bytes).hexdigest()
    outcome = copy.deepcopy(_example("RepairJobOutcomeV2-runtime-mitigation-example.json"))
    outcome["claim"]["verdict_record_sha256"] = verdict_sha
    outcome["bindings"]["verification_evidence_bundle_sha256"] = "e" * 64
    outcome["bindings"]["mitigation_artifact_sha256"] = "b" * 64
    outcome["bindings"]["backend_specific_proof_sha256"] = hashlib.sha256(
        b"mitigation-proof"
    ).hexdigest()
    preview = er.build_verification_evidence_bundle(
        outcome,
        guest_attestation_sha256=env["guest_attestation_sha256"],
        toolchain_sha256=env["toolchain_sha256"],
        frozen_at="2026-12-16T09:40:00Z",
        verifier_id="verifier:contract-reference",
        verifier_version="OracleSemanticsV1",
    )
    bundle_sha = er.verification_evidence_bundle_sha256(preview)
    outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    bundle = er.build_bundle(
        outcome,
        verdict_record_bytes=verdict_bytes,
        frozen_at="2026-12-16T09:40:00Z",
        verifier_id="verifier:contract-reference",
        verifier_version="OracleSemanticsV1",
        guest_attestation_sha256=env["guest_attestation_sha256"],
        toolchain_sha256=env["toolchain_sha256"],
    )
    assert bundle["artifact_kind"] == "runtime_mitigation"
    assert bundle["verification_label"] == "MITIGATION_VERIFIED"
    assert bundle["bindings"]["candidate_sha256"] is None
    assert bundle["bindings"]["behaviour_proof_sha256"] is None
    assert bundle["bindings"]["mitigation_artifact_sha256"] == "b" * 64
    assert er.artifact_sha256_from_bundle(bundle) == "b" * 64
    assert bundle["verified_scope"]["verification_profiles"] == ["backend_specific"]
    report = er.verify_bundle(
        bundle,
        outcome=outcome,
        verdict_record_bytes=verdict_bytes,
        verifier_signature=None,
        registry=None,
        now=env["now"],
    )
    assert report["ok"] is True
    assert report["verification_label"] == "MITIGATION_VERIFIED"
    # A binary_repair outcome label cannot carry runtime mitigation bindings.
    bad = copy.deepcopy(bundle)
    bad["bindings"]["candidate_sha256"] = "8" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(bad, outcome=outcome)


def test_cli_loads_keys_registry_and_now_from_environment(
    release_env: dict, tmp_path: Path
) -> None:
    env = release_env
    work = tmp_path / "cli-env"
    work.mkdir()
    bundle_path = work / "bundle.json"
    verdict_path = work / "verdict.bin"
    registry_path = work / "registry.json"
    bundle_path.write_bytes(er.canonical_bytes(env["bundle"]))
    verdict_path.write_bytes(env["verdict_bytes"])
    registry_path.write_text(json.dumps(env["registry_doc"]), encoding="utf-8")
    record_path = work / "approval.json"
    sig_path = work / "approval-signature.json"
    env_vars = {
        "BDRE_KEY_REGISTRY": str(registry_path),
        "BDRE_APPROVAL_SIGNING_KEY_FILE": str(env["key_paths"]["approval"]),
        "BDRE_RELEASE_NOW": env["now"],
    }
    proc = _cli(
        [
            "create-approval",
            "--bundle",
            str(bundle_path),
            "--verdict-record",
            str(verdict_path),
            "--approver",
            env["approver"],
            "--approved-at",
            "2026-12-16T09:50:00Z",
            "--target",
            env["target"],
            "--key-id",
            env["key_ids"]["approval"],
            "--out-record",
            str(record_path),
            "--out-signature",
            str(sig_path),
        ],
        env_extra=env_vars,
    )
    assert proc.returncode == 0, proc.stderr
    assert record_path.read_bytes() == env["approval_record_bytes"]
    assert json.loads(sig_path.read_text()) == env["approval_signature"]
    # Missing key env and no --key-file fails closed.
    proc = _cli(
        [
            "create-approval",
            "--bundle",
            str(bundle_path),
            "--verdict-record",
            str(verdict_path),
            "--approver",
            env["approver"],
            "--approved-at",
            "2026-12-16T09:50:00Z",
            "--target",
            env["target"],
            "--key-id",
            env["key_ids"]["approval"],
            "--out-record",
            str(work / "approval-2.json"),
            "--out-signature",
            str(work / "approval-sig-2.json"),
        ],
        env_extra={
            "BDRE_KEY_REGISTRY": str(registry_path),
            "BDRE_RELEASE_NOW": env["now"],
        },
    )
    assert proc.returncode != 0
    assert json.loads(proc.stderr)["error"] == "signing_key_not_configured"
