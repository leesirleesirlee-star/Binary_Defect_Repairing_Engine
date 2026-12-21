"""Positive, negative and adversarial tests for bundle assembly, keys and signatures."""

from __future__ import annotations

import argparse
import base64
import copy
import json
from pathlib import Path

import pytest

import scripts.evidence_release as er

EXAMPLES = Path(__file__).resolve().parents[2] / "schemas" / "examples"


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _assert_code(exc_info, code: str) -> None:
    assert exc_info.value.code == code, str(exc_info.value)


def _sign_approval_with(
    env: dict,
    record_bytes: bytes,
    *,
    record: dict | None = None,
    signed_at: str = "2026-12-16T09:50:00Z",
    key_id: str | None = None,
    key_path: Path | None = None,
    purpose: str = "approval",
) -> dict:
    return er.sign_detached(
        env["registry"],
        key_id=key_id or env["key_ids"]["approval"],
        key_path=key_path or env["key_paths"]["approval"],
        purpose=purpose,
        payload_bytes=record_bytes,
        signed_at=signed_at,
        now=env["now"],
    )


# ---------------------------------------------------------------------------
# Bundle build / verify
# ---------------------------------------------------------------------------


def test_build_bundle_and_verify_positive(release_env: dict) -> None:
    env = release_env
    bundle = env["bundle"]
    assert bundle["schema_version"] == "RepairVerificationEvidenceBundleV1"
    assert bundle["verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert bundle["immutable"] is True
    assert bundle["policy_version"] == "EvidenceBundleLifecycleV1"
    assert bundle["frozen_by"] == {
        "role": "verify",
        "verifier_id": "verifier:contract-reference",
        "verifier_version": "OracleSemanticsV1",
    }
    bindings = bundle["bindings"]
    assert bindings["guest_attestation_sha256"] == env["guest_attestation_sha256"]
    assert bindings["toolchain_sha256"] == env["toolchain_sha256"]
    assert bindings["analysis_facts_sha256"] == env["analysis_facts_sha256"]
    assert bindings["model_prompt_provenance_sha256"] == (env["model_prompt_provenance_sha256"])
    assert bindings["verifier_verdict_sha256"] == env["verdict_sha256"]
    assert bindings["candidate_sha256"] == env["artifact_sha256"]
    assert er.verification_evidence_bundle_sha256(bundle) == env["bundle_sha256"]
    # No release metadata leaked into the frozen bundle.
    for forbidden in (
        "human_approval",
        "release_signature",
        "release_status",
        "release_envelope_sha256",
        "deployment",
        "rollback",
    ):
        assert forbidden not in bundle
    report = er.verify_bundle(
        bundle,
        outcome=env["outcome"],
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        registry=env["registry"],
        now=env["now"],
        expected_bundle_sha256=env["bundle_sha256"],
    )
    assert report["ok"] is True
    assert report["bundle_sha256"] == env["bundle_sha256"]
    assert report["verifier_key_id"] == env["key_ids"]["verification"]
    assert report["verifier_signer"] == "verifier:alice"
    assert report["verified_scope"]["required_checks"] == [
        "exit_code",
        "signal",
        "timeout",
    ]
    assert "stderr_bytes" in report["verified_scope"]["not_checked"]


@pytest.mark.parametrize(
    "example",
    [
        "RepairJobOutcomeV2-unverified-example.json",
        "RepairJobOutcomeV2-rejected-example.json",
        "RepairJobOutcomeV2-needs-requirements-example.json",
        "RepairJobOutcomeV2-budget-exhausted-example.json",
        "RepairJobOutcomeV2-uncertain-example.json",
        "RepairJobOutcomeV2-unsupported-example.json",
        "RepairJobOutcomeV2-not-run-example.json",
        "RepairJobOutcomeV2-legacy-verified-mapped-example.json",
    ],
)
def test_build_bundle_refuses_non_verified_outcomes(release_env: dict, example: str) -> None:
    env = release_env
    outcome = _example(example)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(
            outcome,
            verdict_record_bytes=env["verdict_bytes"],
            frozen_at="2026-12-16T09:40:00Z",
            verifier_id="verifier:test",
            verifier_version="v1",
            guest_attestation_sha256=env["guest_attestation_sha256"],
            toolchain_sha256=env["toolchain_sha256"],
        )
    assert exc.value.code in (
        "outcome_invalid",
        "outcome_not_verified",
        "verifier_verdict_hash_mismatch",
    )


def test_build_bundle_rejects_missing_or_mismatched_bindings(release_env: dict) -> None:
    env = release_env
    base = {
        "verdict_record_bytes": env["verdict_bytes"],
        "frozen_at": "2026-12-16T09:40:00Z",
        "verifier_id": "verifier:test",
        "verifier_version": "v1",
        "guest_attestation_sha256": env["guest_attestation_sha256"],
        "toolchain_sha256": env["toolchain_sha256"],
    }
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(env["outcome"], **{**base, "guest_attestation_sha256": None})
    _assert_code(exc, "evidence_hash_missing:guest_attestation")

    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(env["outcome"], **{**base, "toolchain_sha256": None})
    _assert_code(exc, "evidence_hash_missing:toolchain")

    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(
            env["outcome"],
            **{
                **base,
                "guest_attestation_sha256": "1" * 64,
                "guest_attestation_path": env["tmp_path"] / "does-not-exist",
            },
        )
    assert exc.value.code in ("file_read_failed", "guest_attestation_hash_source_conflict")

    tampered_verdict = env["verdict_bytes"] + b" "
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(env["outcome"], **{**base, "verdict_record_bytes": tampered_verdict})
    _assert_code(exc, "verifier_verdict_hash_mismatch")

    bad_outcome = copy.deepcopy(env["outcome"])
    bad_outcome["bindings"]["verification_evidence_bundle_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(bad_outcome, **base)
    _assert_code(exc, "outcome_bundle_binding_mismatch")

    bad_outcome = copy.deepcopy(env["outcome"])
    bad_outcome["bindings"]["candidate_sha256"] = None
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(bad_outcome, **base)
    assert exc.value.code in ("outcome_invalid", "bundle_build_failed")

    bad_outcome = copy.deepcopy(env["outcome"])
    bad_outcome["claim"]["signed_by_verify"] = False
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(bad_outcome, **base)
    assert exc.value.code in ("outcome_invalid", "outcome_claim_not_verified_by_verify")

    bad_outcome = copy.deepcopy(env["outcome"])
    bad_outcome["claim"]["verified_scope"]["contract_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(bad_outcome, **base)
    _assert_code(exc, "outcome_invalid")

    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(
            env["outcome"],
            **{**base, "guest_attestation_sha256": "not-a-sha"},
        )
    _assert_code(exc, "guest_attestation_sha256_invalid")

    guest_file = env["tmp_path"] / "guest-attestation.bin"
    guest_file.write_bytes(b"guest attestation bytes")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.build_bundle(
            env["outcome"],
            **{**base, "guest_attestation_sha256": "1" * 64, "guest_attestation_path": guest_file},
        )
    _assert_code(exc, "guest_attestation_hash_source_conflict")


def test_bundle_verification_detects_mutation_rehash_and_substitution(
    release_env: dict,
) -> None:
    env = release_env
    bundle = env["bundle"]

    # Tampering a binding without re-hash is caught by schema/semantics/outcome.
    mutated = copy.deepcopy(bundle)
    mutated["bindings"]["candidate_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated, outcome=env["outcome"])

    mutated = copy.deepcopy(bundle)
    mutated["bindings"]["guest_attestation_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated, outcome=env["outcome"])

    mutated = copy.deepcopy(bundle)
    mutated["bindings"]["behaviour_proof_sha256"] = None
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(mutated)
    assert exc.value.code in ("bundle_schema_invalid", "bundle_binding_missing")

    mutated = copy.deepcopy(bundle)
    mutated["verified_scope"]["contract_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated)

    mutated = copy.deepcopy(bundle)
    mutated["verified_scope"]["required_checks"] = ["exit_code"]
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated)

    mutated = copy.deepcopy(bundle)
    mutated["verified_scope"]["not_checked"] = []
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated)

    mutated = copy.deepcopy(bundle)
    mutated["bindings"]["oracle_profile_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(mutated)

    mutated = copy.deepcopy(bundle)
    mutated["verification_label"] = "MITIGATION_VERIFIED"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(mutated)
    assert exc.value.code in (
        "bundle_label_mismatch",
        "bundle_schema_invalid",
        "bundle_semantic_invalid",
    )

    # A re-hashed bundle changes the canonical hash; substitution is detected by
    # the external anchor (expected hash / outcome / release envelope).
    rehashed = copy.deepcopy(bundle)
    rehashed["bindings"]["guest_attestation_sha256"] = "0" * 64
    new_hash = er.verification_evidence_bundle_sha256(rehashed)
    assert new_hash != env["bundle_sha256"]
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            rehashed,
            expected_bundle_sha256=env["bundle_sha256"],
            now=env["now"],
        )
    _assert_code(exc, "bundle_expected_hash_mismatch")
    with pytest.raises(er.EvidenceReleaseError):
        er.verify_bundle(rehashed, outcome=env["outcome"])

    # Mutating the frozen bundle file on disk and substituting it into release
    # verification is rejected by envelope/outcome binding checks.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            bundle,
            outcome=env["outcome"],
            verdict_record_bytes=env["verdict_bytes"] + b"x",
            verifier_signature=env["verifier_signature"],
            registry=env["registry"],
            now=env["now"],
        )
    _assert_code(exc, "verifier_verdict_hash_mismatch")

    # A bundle with release metadata injected is never accepted.
    with_release = copy.deepcopy(bundle)
    with_release["human_approval"] = {
        "approver": "x",
        "approved_at": "2026-12-16T09:50:00Z",
        "approval_record_sha256": "0" * 64,
        "scope": "release_only",
    }
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(with_release)
    assert exc.value.code in ("bundle_schema_invalid", "bundle_release_metadata_forbidden")


def test_bundle_signature_authentication_failures(release_env: dict) -> None:
    env = release_env
    kwargs = {
        "outcome": env["outcome"],
        "verdict_record_bytes": env["verdict_bytes"],
        "registry": env["registry"],
        "now": env["now"],
    }
    bad = copy.deepcopy(env["verifier_signature"])
    bad["signature_b64"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(env["bundle"], verifier_signature=bad, **kwargs)
    _assert_code(exc, "signature_invalid")

    bad = copy.deepcopy(env["verifier_signature"])
    bad["signed_sha256"] = "0" * 64
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(env["bundle"], verifier_signature=bad, **kwargs)
    _assert_code(exc, "signature_payload_hash_mismatch")

    bad = copy.deepcopy(env["verifier_signature"])
    bad["purpose"] = "release"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(env["bundle"], verifier_signature=bad, **kwargs)
    _assert_code(exc, "signature_purpose_mismatch")

    bad = copy.deepcopy(env["verifier_signature"])
    bad["key_id"] = env["key_ids"]["release"]
    bad["signer"] = "release-signer:bob"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(env["bundle"], verifier_signature=bad, **kwargs)
    _assert_code(exc, "key_purpose_mismatch")

    bad = copy.deepcopy(env["verifier_signature"])
    bad["signed_at"] = "2026-12-16T13:00:00Z"
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(env["bundle"], verifier_signature=bad, **kwargs)
    _assert_code(exc, "signature_from_future")

    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            env["bundle"],
            outcome=env["outcome"],
            verifier_signature=env["verifier_signature"],
            registry=env["registry"],
            now=env["now"],
        )
    _assert_code(exc, "verdict_record_required_for_verifier_signature")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            registry=None,
            now=env["now"],
        )
    _assert_code(exc, "key_registry_required_for_verifier_signature")


# ---------------------------------------------------------------------------
# Key registry, rotation, revocation, expiry, authorization
# ---------------------------------------------------------------------------


def _bundle_verify_sig(
    env: dict, registry, *, bundle=None, verdict=None, sig=None, now: str | None = None
) -> dict:
    return er.verify_bundle(
        bundle if bundle is not None else env["bundle"],
        outcome=env["outcome"],
        verdict_record_bytes=verdict if verdict is not None else env["verdict_bytes"],
        verifier_signature=sig if sig is not None else env["verifier_signature"],
        registry=registry,
        now=now or env["now"],
    )


def test_key_registry_validation_rejects_malformed_policies(
    release_env: dict, registry_doc_factory, key_entry
) -> None:
    env = release_env
    base = env["registry_doc"]

    def bad_registry(mutator) -> None:
        doc = copy.deepcopy(base)
        mutator(doc)
        with pytest.raises(er.EvidenceReleaseError):
            er.parse_key_registry(doc)

    bad_registry(lambda d: d.update({"schema_version": "KeyRegistryV0"}))
    bad_registry(lambda d: d.update({"keys": []}))
    bad_registry(lambda d: d["keys"].append(copy.deepcopy(d["keys"][0])))
    bad_registry(
        lambda d: d["keys"].append(
            {
                **d["keys"][0],
                "key_id": "dup-pub",
                "purposes": ["verification"],
                "signer": "verifier:other",
            }
        )
    )
    bad_registry(lambda d: d["keys"][0].update({"algorithm": "rsa"}))
    bad_registry(lambda d: d["keys"][0].update({"public_key_b64": base64.b64encode(b"x").decode()}))
    bad_registry(lambda d: d["keys"][0].update({"purposes": ["verification", "release"]}))
    bad_registry(lambda d: d["keys"][0].update({"status": "compromised"}))
    bad_registry(lambda d: d["keys"][0].update({"status": "revoked"}))
    bad_registry(lambda d: d["keys"][0].update({"revocation_reason": "x"}))
    bad_registry(
        lambda d: d["authorization"].update(
            {
                "release_signers": ["verifier:alice"],
            }
        )
    )
    bad_registry(
        lambda d: d["authorization"].update(
            {
                "release_approvers": ["release-signer:bob"],
            }
        )
    )
    bad_registry(lambda d: d["authorization"].pop("approval_signers"))
    bad_registry(lambda d: d["policy"].update({"max_approval_age_seconds": 0}))
    bad_registry(lambda d: d["policy"].update({"future_clock_skew_seconds": -1}))
    bad_registry(lambda d: d["policy"].update({"skip_signatures": True}))
    # Same signer across purposes is rejected even with separate keys.
    extra = key_entry(
        "release-other",
        base64.b64encode(b"\x02" * 32).decode("ascii"),
        "release",
        "verifier:alice",
    )
    bad_registry(lambda d: d["keys"].append(extra))


def test_key_rotation_revocation_expiry_and_authorization(
    release_env: dict,
    stage_factory,
    registry_writer,
    registry_doc_factory,
    key_entry,
    monkeypatch,
) -> None:
    env = release_env
    staged = stage_factory(env)
    artifacts = staged["artifacts"]
    base_kwargs = {
        "bundle": env["bundle"],
        "outcome": staged["outcome"],
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "approval_record_bytes": env["approval_record_bytes"],
        "approval_signature": env["approval_signature"],
        "release_signature": artifacts.release_signature,
        "deployment_record_bytes": artifacts.deployment_record_bytes,
    }

    # Verify baseline passes with the active registry.
    assert (
        er.verify_release(
            artifacts.envelope, registry=env["registry"], now=env["now"], **base_kwargs
        )["ok"]
        is True
    )

    # Revoked release key blocks verification and signing.
    revoked_doc = copy.deepcopy(env["registry_doc"])
    revoked_doc["keys"][1].update(
        {
            "status": "revoked",
            "revoked_at": "2026-12-16T11:00:00Z",
            "revocation_reason": "key compromise drill",
        }
    )
    revoked_path = registry_writer(revoked_doc, env["tmp_path"], "revoked.json")
    revoked_registry = er.load_key_registry(revoked_path)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope, registry=revoked_registry, now=env["now"], **base_kwargs
        )
    _assert_code(exc, "key_revoked")

    # Retired (rotated) release key blocks verification; a new active key works.
    new_release_path = env["tmp_path"] / "release-2.pem"
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    new_priv = Ed25519PrivateKey.generate()
    new_release_path.write_bytes(
        new_priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    new_pub = base64.b64encode(
        new_priv.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    rotated_doc = copy.deepcopy(env["registry_doc"])
    rotated_doc["keys"][1].update({"status": "retired"})
    rotated_doc["keys"].append(
        key_entry(
            "release-key-2",
            new_pub,
            "release",
            "release-signer:bob",
            rotated_from="release-key-1",
        )
    )
    rotated_path = registry_writer(rotated_doc, env["tmp_path"], "rotated.json")
    rotated_registry = er.load_key_registry(rotated_path)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope, registry=rotated_registry, now=env["now"], **base_kwargs
        )
    _assert_code(exc, "key_retired")
    new_artifacts = stage_factory(
        env,
        registry=rotated_registry,
        release_key_id="release-key-2",
        release_key_path=new_release_path,
    )["artifacts"]
    assert new_artifacts.envelope["release_signature"]["key_id"] == "release-key-2"
    new_bound = er.bind_outcome_release(env["outcome"], new_artifacts.envelope)
    report = er.verify_release(
        new_artifacts.envelope,
        registry=rotated_registry,
        now=env["now"],
        bundle=env["bundle"],
        outcome=new_bound,
        verdict_record_bytes=env["verdict_bytes"],
        verifier_signature=env["verifier_signature"],
        approval_record_bytes=env["approval_record_bytes"],
        approval_signature=env["approval_signature"],
        release_signature=new_artifacts.release_signature,
        deployment_record_bytes=new_artifacts.deployment_record_bytes,
    )
    assert report["release_key_id"] == "release-key-2"

    # Rotation with the predecessor still active is rejected.
    invalid_rotation = copy.deepcopy(env["registry_doc"])
    invalid_rotation["keys"].append(
        key_entry(
            "release-key-2b",
            new_pub,
            "release",
            "release-signer:bob",
            rotated_from="release-key-1",
        )
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.parse_key_registry(invalid_rotation)
    _assert_code(exc, "rotation_predecessor_still_active")

    # Expired key and not-yet-valid key block verification/signing.
    expired_doc = copy.deepcopy(env["registry_doc"])
    expired_doc["keys"][1]["not_after"] = "2026-12-16T11:00:00Z"
    expired_path = registry_writer(expired_doc, env["tmp_path"], "expired.json")
    expired_registry = er.load_key_registry(expired_path)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            artifacts.envelope, registry=expired_registry, now=env["now"], **base_kwargs
        )
    assert exc.value.code in ("key_expired", "key_expired_at_signature")

    future_before_doc = copy.deepcopy(env["registry_doc"])
    future_before_doc["keys"][0]["not_before"] = "2026-12-16T13:00:00Z"
    future_before_path = registry_writer(future_before_doc, env["tmp_path"], "future-before.json")
    future_before_registry = er.load_key_registry(future_before_path)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        _bundle_verify_sig(env, future_before_registry)
    _assert_code(exc, "key_not_yet_valid")

    # Unauthorized signer: key is in registry but signer is not authorized.
    unauth_doc = copy.deepcopy(env["registry_doc"])
    unauth_doc["keys"].append(
        key_entry(
            "release-key-mallory",
            new_pub,
            "release",
            "release-signer:mallory",
        )
    )
    unauth_path = registry_writer(unauth_doc, env["tmp_path"], "unauth.json")
    unauth_registry = er.load_key_registry(unauth_path)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            env["bundle"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            registry=unauth_registry,
            release_status="staged",
            release_key_id="release-key-mallory",
            release_key_path=new_release_path,
            created_at=env["created_at_staged"],
            created_by=env["created_by"],
            target=env["target"],
            now=env["now"],
            rollback=env["rollback"],
        )
    _assert_code(exc, "signer_not_authorized")

    # Wrong private key file for a registry key is rejected.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.sign_detached(
            env["registry"],
            key_id=env["key_ids"]["verification"],
            key_path=env["key_paths"]["approval"],
            purpose="verification",
            payload_bytes=env["verdict_bytes"],
            signed_at="2026-12-16T09:30:00Z",
            now=env["now"],
        )
    _assert_code(exc, "key_public_mismatch")

    # Missing key configuration fails closed (never unsigned fallback).
    monkeypatch.delenv("BDRE_RELEASE_SIGNING_KEY_FILE", raising=False)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.sign_detached(
            env["registry"],
            key_id=env["key_ids"]["release"],
            key_path=None,
            purpose="release",
            payload_bytes=b"payload",
            signed_at=env["created_at_staged"],
            now=env["now"],
        )
    _assert_code(exc, "signing_key_not_configured")

    # Wrong-purpose signing key is refused.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.sign_detached(
            env["registry"],
            key_id=env["key_ids"]["verification"],
            key_path=env["key_paths"]["verification"],
            purpose="release",
            payload_bytes=b"payload",
            signed_at=env["created_at_staged"],
            now=env["now"],
        )
    _assert_code(exc, "key_purpose_mismatch")

    # Signer identity overlap across roles is rejected at registry load.
    overlap = copy.deepcopy(env["registry_doc"])
    overlap["authorization"]["release_approvers"] = ["release-signer:bob"]
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.parse_key_registry(overlap)
    _assert_code(exc, "signer_role_overlap")

    # validate-registry CLI reports key status/reasons and public-only info.
    assert (
        er._cmd_validate_registry(
            er.build_parser().parse_args(
                [
                    "validate-registry",
                    "--key-registry",
                    str(revoked_path),
                    "--now",
                    env["now"],
                ]
            )
        )
        == 0
    )


def test_signing_purpose_separation(release_env: dict, stage_factory) -> None:
    env = release_env
    # Release key cannot sign a verification payload.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.sign_detached(
            env["registry"],
            key_id=env["key_ids"]["release"],
            key_path=env["key_paths"]["release"],
            purpose="verification",
            payload_bytes=env["verdict_bytes"],
            signed_at="2026-12-16T09:30:00Z",
            now=env["now"],
        )
    _assert_code(exc, "key_purpose_mismatch")

    # Verifier key cannot sign a release payload.
    staged = stage_factory(env)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.sign_detached(
            env["registry"],
            key_id=env["key_ids"]["verification"],
            key_path=env["key_paths"]["verification"],
            purpose="release",
            payload_bytes=b"release payload",
            signed_at=env["created_at_staged"],
            now=env["now"],
        )
    _assert_code(exc, "key_purpose_mismatch")

    # Approval key cannot sign a release payload or verifier verdict.
    for purpose in ("release", "verification"):
        with pytest.raises(er.EvidenceReleaseError) as exc:
            er.sign_detached(
                env["registry"],
                key_id=env["key_ids"]["approval"],
                key_path=env["key_paths"]["approval"],
                purpose=purpose,
                payload_bytes=b"payload",
                signed_at="2026-12-16T09:50:00Z",
                now=env["now"],
            )
        _assert_code(exc, "key_purpose_mismatch")

    # A valid release-purpose signature over verdict bytes fails purpose check.
    release_sig_over_verdict = er.sign_detached(
        env["registry"],
        key_id=env["key_ids"]["release"],
        key_path=env["key_paths"]["release"],
        purpose="release",
        payload_bytes=env["verdict_bytes"],
        signed_at="2026-12-16T09:30:00Z",
        now=env["now"],
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_bundle(
            env["bundle"],
            outcome=env["outcome"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=release_sig_over_verdict,
            registry=env["registry"],
            now=env["now"],
        )
    _assert_code(exc, "signature_purpose_mismatch")

    # A verifier-purpose signature cannot be supplied as the release signature.
    verifier_sig_over_payload = er.sign_detached(
        env["registry"],
        key_id=env["key_ids"]["verification"],
        key_path=env["key_paths"]["verification"],
        purpose="verification",
        payload_bytes=er.release_envelope_payload(staged["artifacts"].envelope),
        signed_at=env["created_at_staged"],
        now=env["now"],
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.verify_release(
            staged["artifacts"].envelope,
            bundle=env["bundle"],
            outcome=staged["outcome"],
            verdict_record_bytes=env["verdict_bytes"],
            verifier_signature=env["verifier_signature"],
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            release_signature=verifier_sig_over_payload,
            registry=env["registry"],
            now=env["now"],
            deployment_record_bytes=staged["artifacts"].deployment_record_bytes,
        )
    assert exc.value.code in ("signature_purpose_mismatch", "key_purpose_mismatch")


# ---------------------------------------------------------------------------
# Approval record adversarial tests
# ---------------------------------------------------------------------------


def test_approval_adversarial_binding_freshness_and_signature(
    release_env: dict, registry_doc_factory, registry_writer
) -> None:
    env = release_env
    bundle = env["bundle"]
    base = {
        "bundle": bundle,
        "verdict_record_bytes": env["verdict_bytes"],
        "verifier_signature": env["verifier_signature"],
        "registry": env["registry"],
        "release_status": "staged",
        "release_key_id": env["key_ids"]["release"],
        "release_key_path": env["key_paths"]["release"],
        "created_at": env["created_at_staged"],
        "created_by": env["created_by"],
        "target": env["target"],
        "rollback": env["rollback"],
    }

    # Stale approval (older than max_approval_age_seconds).
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=env["approval_signature"],
            now="2026-12-17T12:00:00Z",
        )
    _assert_code(exc, "approval_stale")

    # Expired approval record.
    rec = copy.deepcopy(env["approval_record"])
    rec["expires_at"] = "2026-12-16T11:00:00Z"
    rec_bytes = er.canonical_bytes(rec)
    rec_sig = _sign_approval_with(env, rec_bytes)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=rec_bytes,
            approval_signature=rec_sig,
            now=env["now"],
        )
    assert exc.value.code in ("approval_expired", "approval_expiry_before_approval")
    # Make expiry valid relative to approved_at but in the past relative to now.
    rec = copy.deepcopy(env["approval_record"])
    rec["expires_at"] = "2026-12-16T11:30:00Z"
    rec_bytes = er.canonical_bytes(rec)
    rec_sig = _sign_approval_with(env, rec_bytes)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=rec_bytes,
            approval_signature=rec_sig,
            now=env["now"],
        )
    _assert_code(exc, "approval_expired")

    # Approval from the future.
    rec = copy.deepcopy(env["approval_record"])
    rec["approved_at"] = "2026-12-16T12:06:00Z"
    rec_bytes = er.canonical_bytes(rec)
    rec_sig = _sign_approval_with(env, rec_bytes, signed_at="2026-12-16T09:50:00Z")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=rec_bytes,
            approval_signature=rec_sig,
            now=env["now"],
        )
    _assert_code(exc, "approval_from_future")

    # Wrong target / wrong bundle / verdict / job / artifact bindings.
    cases = [
        ("release_target", "other-host", "approval_target_mismatch"),
        ("verification_evidence_bundle_sha256", "0" * 64, "approval_bundle_sha256_mismatch"),
        ("verification_verdict_record_sha256", "0" * 64, "approval_verdict_sha256_mismatch"),
        ("job_id", "tsk_ffffffffffffffff", "approval_job_id_mismatch"),
        ("artifact_sha256", "0" * 64, "approval_artifact_sha256_mismatch"),
        ("artifact_kind", "runtime_mitigation", "approval_artifact_kind_mismatch"),
        ("release_scope", "correctness", "approval_scope_invalid"),
    ]
    for field, value, expected in cases:
        rec = copy.deepcopy(env["approval_record"])
        rec[field] = value
        rec_bytes = er.canonical_bytes(rec)
        rec_sig = _sign_approval_with(env, rec_bytes)
        kwargs = dict(base)
        kwargs["approval_record_bytes"] = rec_bytes
        kwargs["approval_signature"] = rec_sig
        if field == "release_target":
            pass
        with pytest.raises(er.EvidenceReleaseError) as exc:
            er.create_release(**kwargs, now=env["now"])
        _assert_code(exc, expected)

    for overrides, expected in (
        ({"target": "other-host"}, "approval_target_mismatch"),
        ({"rollback": None}, "rollback_reference_missing"),
    ):
        kwargs = dict(base)
        kwargs["approval_record_bytes"] = env["approval_record_bytes"]
        kwargs["approval_signature"] = env["approval_signature"]
        kwargs.update(overrides)
        with pytest.raises(er.EvidenceReleaseError) as exc:
            er.create_release(**kwargs, now=env["now"])
        _assert_code(exc, expected)

    # Unauthorized approver identity.
    rec = copy.deepcopy(env["approval_record"])
    rec["approver"] = "release-approver:mallory"
    rec_bytes = er.canonical_bytes(rec)
    rec_sig = _sign_approval_with(env, rec_bytes)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=rec_bytes,
            approval_signature=rec_sig,
            now=env["now"],
        )
    _assert_code(exc, "approver_not_authorized")

    # Forged approval: modified bytes without matching signature, missing
    # signature, signature from the wrong purpose, signed-at skew.
    rec = copy.deepcopy(env["approval_record"])
    rec["expires_at"] = "2026-12-17T00:00:00Z"
    forged_bytes = er.canonical_bytes(rec)
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=forged_bytes,
            approval_signature=env["approval_signature"],
            now=env["now"],
        )
    assert exc.value.code in (
        "approval_target_mismatch",
        "signature_payload_hash_mismatch",
        "signature_invalid",
        "approval_bundle_sha256_mismatch",
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=None,
            now=env["now"],
        )
    _assert_code(exc, "approval_missing")

    bad_sig = copy.deepcopy(env["approval_signature"])
    bad_sig["signature_b64"] = base64.b64encode(b"\x01" * 64).decode("ascii")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=bad_sig,
            now=env["now"],
        )
    _assert_code(exc, "signature_invalid")

    # Approval signed with the release key (wrong purpose) is refused.
    with pytest.raises(er.EvidenceReleaseError) as exc:
        _sign_approval_with(
            env,
            env["approval_record_bytes"],
            key_id=env["key_ids"]["release"],
            key_path=env["key_paths"]["release"],
        )
    _assert_code(exc, "key_purpose_mismatch")

    # Approval signature timestamp far from approved_at.
    bad_time = _sign_approval_with(
        env, env["approval_record_bytes"], signed_at="2026-12-16T09:40:00Z"
    )
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.create_release(
            **base,
            approval_record_bytes=env["approval_record_bytes"],
            approval_signature=bad_time,
            now=env["now"],
        )
    _assert_code(exc, "approval_signature_time_mismatch")

    # Forged non-canonical approval bytes are refused.
    pretty = json.dumps(env["approval_record"], indent=2).encode("utf-8")
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.validate_approval_record_bytes(
            pretty,
            bundle=bundle,
            target=env["target"],
            approval_signature=env["approval_signature"],
            registry=env["registry"],
            now=env["now"],
        )
    _assert_code(exc, "approval_record_not_canonical")

    # Same identity for approver and release signer is rejected at registry load.
    overlap = copy.deepcopy(env["registry_doc"])
    overlap["authorization"]["release_approvers"] = ["release-signer:bob"]
    with pytest.raises(er.EvidenceReleaseError) as exc:
        er.parse_key_registry(overlap)
    _assert_code(exc, "signer_role_overlap")


def test_cli_has_no_insecure_bypass_flags() -> None:
    parser = er.build_parser()
    subparsers = next(
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    )
    flags: list[str] = []
    for _name, subparser in subparsers.choices.items():
        for action in subparser._actions:
            flags.extend(action.option_strings)
    for forbidden in ("skip", "insecure", "no-verify", "unsigned", "force", "allow"):
        assert not any(forbidden in flag for flag in flags), (forbidden, flags)
