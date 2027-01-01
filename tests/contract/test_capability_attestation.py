"""Contract tests for independent capability attestation verification (issue #300)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import jsonschema
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from schemas.capability_attestation import (
    ATTESTATION_SCHEMA_VERSION,
    ISSUER_ROLE,
    TRUST_ROOT_SCHEMA_VERSION,
    VERIFIER_ROLE,
    attestation_signed_bytes,
    attestation_signed_sha256,
    capability_attestation_errors,
)
from schemas.capability_semantics import (
    capability_profile_errors,
    capability_profile_sha256,
    derive_capability_status,
    is_supported_within_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"
NOW = "2026-12-17T12:00:00Z"
SIGNED_AT = "2026-12-17T12:00:00Z"
ISSUER_ID = "issuer-alpha"
VERIFIER_ID = "verifier-beta"
EVALUATOR_ID = "evaluator-gamma"


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _validator(name: str):
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def _profile() -> dict:
    return json.loads(
        (EXAMPLES / "CapabilityProfileV1-self-declared-complete-example.json").read_text(
            encoding="utf-8"
        )
    )


def _keypair() -> tuple[Ed25519PrivateKey, str]:
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, base64.b64encode(public).decode("ascii")


def _trust_key(
    *,
    key_id: str,
    public_b64: str,
    identity: str,
    organization: str,
    roles: list[str],
    status: str = "active",
    not_before: str = "2026-01-01T00:00:00Z",
    # Long-lived test window so the omitted-now test remains clock-deterministic;
    # explicit expiry/future tests below override these bounds.
    not_after: str = "2099-01-01T00:00:00Z",
) -> dict:
    return {
        "key_id": key_id,
        "public_key_b64": public_b64,
        "identity": identity,
        "organization": organization,
        "roles": roles,
        "status": status,
        "not_before": not_before,
        "not_after": not_after,
    }


def _trust_root(issuer_public: str, verifier_public: str, **issuer_overrides: object) -> dict:
    issuer_key = _trust_key(
        key_id="issuer-key-1",
        public_b64=issuer_public,
        identity=ISSUER_ID,
        organization="Independent Assurance Lab",
        roles=[ISSUER_ROLE],
    )
    issuer_key.update(issuer_overrides)
    return {
        "schema_version": TRUST_ROOT_SCHEMA_VERSION,
        "keys": [
            issuer_key,
            _trust_key(
                key_id="verifier-key-1",
                public_b64=verifier_public,
                identity=VERIFIER_ID,
                organization="Independent Verification Lab",
                roles=[VERIFIER_ROLE],
            ),
        ],
    }


def _artifacts(tmp_path: Path) -> tuple[Path, list[dict]]:
    root = tmp_path / "artifacts"
    root.mkdir()
    files = {
        "run.json": b'{"run":"held-out-pilot"}\n',
        "report.json": b'{"report":"evaluation-summary"}\n',
    }
    manifest: list[dict] = []
    for index, (name, content) in enumerate(files.items(), start=1):
        path = root / "evidence" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        manifest.append(
            {
                "artifact_id": f"art-{index}",
                "path": f"evidence/{name}",
                "sha256": hashlib.sha256(content).hexdigest(),
                "bytes": len(content),
                "media_type": "application/json",
            }
        )
    return root, manifest


def _evaluation() -> dict:
    return {
        "evaluator_id": EVALUATOR_ID,
        "evaluator_organization": "Independent Evaluation Lab",
        "evaluator_independence": "independent_of_profile_author",
        "dataset_id": "sealed-elf-pilot-v1",
        "dataset_split": "sealed",
        "dataset_commitment_sha256": "a" * 64,
        "development_suite_id": "development-suite-v1",
        "development_test_count": 12,
        "held_out_sample_count": 4,
        "denominator": 4,
        "failure_count": 1,
        "failures": [{"sample_id": "h-3", "reason": "guard missed the boundary case"}],
        "excluded_count": 1,
        "excluded_samples": [{"sample_id": "h-4", "reason": "guest fixture unavailable"}],
        "per_sample_results_sha256": "b" * 64,
        "distinct_binaries": 2,
        "environment_count": 2,
        "cross_environment_results": [
            {
                "environment_id": "env-a",
                "denominator": 4,
                "passed": 2,
                "failed": 1,
                "not_run": 1,
                "results_sha256": "c" * 64,
            },
            {
                "environment_id": "env-b",
                "denominator": 4,
                "passed": 2,
                "failed": 1,
                "not_run": 1,
                "results_sha256": "d" * 64,
            },
        ],
        "cross_sample_results": [
            {
                "sample_group_id": "sample-a",
                "sample_count": 2,
                "passed": 1,
                "failed": 1,
                "not_run": 0,
                "results_sha256": "e" * 64,
            },
            {
                "sample_group_id": "sample-b",
                "sample_count": 2,
                "passed": 1,
                "failed": 0,
                "not_run": 1,
                "results_sha256": "f" * 64,
            },
        ],
        "claim_scope": {
            "format": "elf",
            "architecture": "x86-64",
            "environment": "linux-x86-64-lima",
            "defect_mechanisms": ["stack_buffer_overflow"],
            "repair_backends": ["s1-direct-patch"],
            "excluded_scope": ["PE/Mach-O/WASM", "non-memory-access sites"],
            "assumptions": [
                "frozen OracleExitV1 contract",
                "frozen guest image digest recorded in the profile",
            ],
        },
    }


def _unsigned_attestation(profile: dict, manifest: list[dict]) -> dict:
    return {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "capability_id": profile["capability_id"],
        "version": profile["version"],
        "profile_sha256": capability_profile_sha256(profile),
        "issuer": {
            "identity": ISSUER_ID,
            "organization": "Independent Assurance Lab",
            "role": "independent_issuer",
        },
        "verifier": {
            "identity": VERIFIER_ID,
            "organization": "Independent Verification Lab",
            "role": "independent_verifier",
        },
        "evaluation": _evaluation(),
        "artifacts": copy.deepcopy(manifest),
        "known_limitations": [
            "Pilot evaluation only; no production capability claim.",
            "Single declared Linux x86-64 scope; other binaries/ABIs are not covered.",
        ],
    }


def _sign(
    attestation: dict,
    private_key: Ed25519PrivateKey,
    *,
    key_id: str = "issuer-key-1",
    signer: str = ISSUER_ID,
    signed_at: str = SIGNED_AT,
) -> dict:
    signed = attestation_signed_bytes(attestation)
    signature = private_key.sign(signed)
    result = copy.deepcopy(attestation)
    result["signature"] = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "signer": signer,
        "signed_sha256": hashlib.sha256(signed).hexdigest(),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "signed_at": signed_at,
    }
    return result


def _fixture(tmp_path: Path):
    profile = _profile()
    issuer_private, issuer_public = _keypair()
    verifier_private, verifier_public = _keypair()
    root, manifest = _artifacts(tmp_path)
    attestation = _sign(
        _unsigned_attestation(profile, manifest),
        issuer_private,
        key_id="issuer-key-1",
        signer=ISSUER_ID,
    )
    trust = _trust_root(issuer_public, verifier_public)
    return profile, attestation, root, trust, issuer_private, issuer_public, verifier_public


def _errors(profile, attestation, root, trust, *, now=NOW):
    return capability_attestation_errors(
        attestation,
        profile,
        artifact_root=root,
        trust_root=trust,
        now=now,
    )


def test_schemas_are_valid_and_valid_attestation_verifies(tmp_path: Path) -> None:
    _validator("CapabilityAttestationV1")
    _validator("CapabilityTrustRootV1")
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)
    assert _validator("CapabilityAttestationV1").is_valid(attestation)
    assert _validator("CapabilityTrustRootV1").is_valid(trust)
    assert _errors(profile, attestation, root, trust) == []
    assert attestation_signed_sha256(attestation) == attestation["signature"]["signed_sha256"]
    # Verification primitive does not open SUPPORTED for self-assembled profiles.
    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    assert (
        derive_capability_status(profile, now=NOW, current_dependency_versions=current)
        == "EXPERIMENTAL"
    )
    assert is_supported_within_scope(profile, now=NOW, current_dependency_versions=current) is False
    forged = copy.deepcopy(profile)
    forged["certification"]["derived_status"] = "SUPPORTED"
    errors = capability_profile_errors(forged, now=NOW, current_dependency_versions=current)
    assert "supported_requires_independent_attestation" in errors


def test_omitted_now_uses_actual_utc_and_invalid_now_fails(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)
    assert (
        capability_attestation_errors(attestation, profile, artifact_root=root, trust_root=trust)
        == []
    )
    invalid = capability_attestation_errors(
        attestation, profile, artifact_root=root, trust_root=trust, now="not-a-time"
    )
    assert "invalid_reference_time:now" in invalid


def test_unsigned_forged_and_tampered_attestations_fail_closed(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)
    unsigned = copy.deepcopy(attestation)
    unsigned.pop("signature")
    assert "missing_attestation_field:signature" in _errors(profile, unsigned, root, trust)
    assert "invalid_signature:not_an_object" in _errors(profile, unsigned, root, trust)

    tampered = copy.deepcopy(attestation)
    tampered["evaluation"]["failures"][0]["reason"] = "rewritten failure reason"
    errors = _errors(profile, tampered, root, trust)
    assert "signature_payload_hash_mismatch" in errors
    assert "signature_verification_failed" not in errors  # mismatch fails before verify

    tampered = copy.deepcopy(attestation)
    tampered["known_limitations"].append("after signing")
    errors = _errors(profile, tampered, root, trust)
    assert "signature_payload_hash_mismatch" in errors

    tampered = copy.deepcopy(attestation)
    tampered["signature"]["signature_b64"] = base64.b64encode(b"x" * 64).decode("ascii")
    errors = _errors(profile, tampered, root, trust)
    assert "signature_verification_failed" in errors

    wrong_signer = _sign(
        _unsigned_attestation(profile, copy.deepcopy(attestation["artifacts"])),
        Ed25519PrivateKey.generate(),
        key_id="issuer-key-1",
        signer=VERIFIER_ID,
    )
    errors = _errors(profile, wrong_signer, root, trust)
    assert "signature_signer_not_issuer" in errors
    assert "signature_verification_failed" in errors


def test_trust_root_rejects_unknown_rogue_and_unusable_keys(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)

    unknown = copy.deepcopy(trust)
    unknown["keys"][0]["key_id"] = "other-key-9"
    errors = _errors(profile, attestation, root, unknown)
    assert "trust_key_unknown:issuer-key-1" in errors

    rogue_private, rogue_public = _keypair()
    rogue_trust = _trust_root(rogue_public, trust["keys"][1]["public_key_b64"])
    errors = _errors(profile, attestation, root, rogue_trust)
    assert "signature_verification_failed" in errors

    signed_with_rogue = _sign(
        _unsigned_attestation(profile, copy.deepcopy(attestation["artifacts"])),
        rogue_private,
    )
    errors = _errors(profile, signed_with_rogue, root, trust)
    assert "signature_verification_failed" in errors

    retired = _trust_root(
        trust["keys"][0]["public_key_b64"],
        trust["keys"][1]["public_key_b64"],
        status="retired",
    )
    errors = _errors(profile, attestation, root, retired)
    assert "trust_key_not_active:issuer-key-1" in errors

    expired = _trust_root(
        trust["keys"][0]["public_key_b64"],
        trust["keys"][1]["public_key_b64"],
        not_after="2026-12-01T00:00:00Z",
    )
    errors = _errors(profile, attestation, root, expired)
    assert "trust_key_expired:issuer-key-1" in errors
    assert "signature_outside_key_window:issuer-key-1" in errors

    future = _trust_root(
        trust["keys"][0]["public_key_b64"],
        trust["keys"][1]["public_key_b64"],
        not_before="2027-01-01T00:00:00Z",
        not_after="2028-01-01T00:00:00Z",
    )
    errors = _errors(profile, attestation, root, future)
    assert "trust_key_not_yet_valid:issuer-key-1" in errors

    no_verifier = copy.deepcopy(trust)
    no_verifier["keys"] = [no_verifier["keys"][0]]
    errors = _errors(profile, attestation, root, no_verifier)
    assert "verifier_not_in_trust_root" in errors

    wrong_identity = _trust_root(
        trust["keys"][0]["public_key_b64"],
        trust["keys"][1]["public_key_b64"],
        identity="someone-else",
    )
    errors = _errors(profile, attestation, root, wrong_identity)
    assert "signature_key_identity_mismatch" in errors

    missing_role = _trust_root(
        trust["keys"][0]["public_key_b64"],
        trust["keys"][1]["public_key_b64"],
        roles=[VERIFIER_ROLE],
    )
    errors = _errors(profile, attestation, root, missing_role)
    assert "trust_key_role_missing:issuer-key-1" in errors

    same_identity = copy.deepcopy(attestation)
    same_identity["verifier"]["identity"] = ISSUER_ID
    same_identity["signature"]["signed_sha256"] = attestation_signed_sha256(same_identity)
    assert "issuer_verifier_not_distinct" in _errors(profile, same_identity, root, trust)

    missing_root = _errors(profile, attestation, root, None)
    assert "trust_root_required" in missing_root


def test_signed_at_future_and_bad_trust_root_shapes_fail(tmp_path: Path) -> None:
    profile, attestation, root, trust, private, _public, _verifier = _fixture(tmp_path)
    early = copy.deepcopy(attestation)
    early["signature"]["signed_at"] = "2026-12-20T00:00:00Z"
    early = _sign(
        {key: value for key, value in early.items() if key != "signature"},
        private,
        signed_at="2026-12-20T00:00:00Z",
    )
    assert "signature_in_future" in _errors(profile, early, root, trust)

    broken = copy.deepcopy(trust)
    broken["schema_version"] = "Wrong"
    assert "trust_root_schema_version_invalid" in _errors(profile, attestation, root, broken)

    duplicate = copy.deepcopy(trust)
    duplicate["keys"].append(copy.deepcopy(duplicate["keys"][0]))
    errors = _errors(profile, attestation, root, duplicate)
    assert "trust_root_duplicate_key_id:issuer-key-1" in errors
    assert any("trust_root_duplicate_public_key" in error for error in errors)

    bad_roles = copy.deepcopy(trust)
    bad_roles["keys"][0]["roles"] = ["unknown_role"]
    assert any(
        "trust_root_roles_invalid" in error
        for error in _errors(profile, attestation, root, bad_roles)
    )


def test_profile_binding_mismatches_fail_closed(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)
    wrong_hash = copy.deepcopy(attestation)
    wrong_hash["profile_sha256"] = "0" * 64
    errors = _errors(profile, wrong_hash, root, trust)
    assert "profile_sha256_mismatch" in errors
    assert "signature_payload_hash_mismatch" in errors

    wrong_id = copy.deepcopy(attestation)
    wrong_id["capability_id"] = "other-capability"
    errors = _errors(profile, wrong_id, root, trust)
    assert "capability_id_mismatch" in errors

    wrong_version = copy.deepcopy(attestation)
    wrong_version["version"] = 2
    errors = _errors(profile, wrong_version, root, trust)
    assert "capability_version_mismatch" in errors

    assert "profile_invalid:not_an_object" in _errors(None, attestation, root, trust)


def test_artifact_resolution_and_tampering_fail_closed(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)

    assert "artifact_root_required" in capability_attestation_errors(
        attestation, profile, trust_root=trust, now=NOW
    )

    missing_root = tmp_path / "missing-root"
    errors = _errors(profile, attestation, missing_root, trust)
    assert "artifact_root_not_directory" in errors

    (root / "evidence" / "run.json").write_bytes(b"tampered content\n")
    errors = _errors(profile, attestation, root, trust)
    assert "artifact_sha256_mismatch:art-1" in errors
    assert "artifact_size_mismatch:art-1" in errors

    (root / "evidence" / "report.json").unlink()
    errors = _errors(profile, attestation, root, trust)
    assert "artifact_missing:art-2" in errors

    traversal = copy.deepcopy(attestation)
    traversal["artifacts"][0]["path"] = "evidence/../outside.json"
    assert "artifact_path_invalid:art-1" in _errors(profile, traversal, root, trust)

    duplicate = copy.deepcopy(attestation)
    duplicate["artifacts"][1]["artifact_id"] = "art-1"
    assert "duplicate_artifact_id:art-1" in _errors(profile, duplicate, root, trust)

    outside = root / "outside.json"
    outside.write_text("outside", encoding="utf-8")
    link = root / "evidence" / "link.json"
    link.symlink_to(outside)
    linked = copy.deepcopy(attestation)
    linked["artifacts"][0]["path"] = "evidence/link.json"
    errors = _errors(profile, linked, root, trust)
    assert "artifact_path_is_symlink:art-1" in errors


def test_artifact_parent_directory_symlink_fails_closed(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)

    alias = root / "alias"
    alias.symlink_to(root / "evidence", target_is_directory=True)
    linked = copy.deepcopy(attestation)
    linked["artifacts"][0]["path"] = "alias/run.json"
    errors = _errors(profile, linked, root, trust)
    assert "artifact_path_is_symlink:art-1" in errors


def test_evaluation_standard_rejects_weak_or_incomplete_evidence(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)

    def mutate(function, expected):
        broken = copy.deepcopy(attestation)
        function(broken["evaluation"])
        errors = _errors(profile, broken, root, trust)
        assert expected in errors, (expected, errors)

    mutate(lambda e: e.__setitem__("distinct_binaries", 1), "distinct_binaries_below_minimum")
    mutate(lambda e: e.__setitem__("environment_count", 1), "environment_count_below_minimum")
    mutate(
        lambda e: e.__setitem__("development_suite_id", e["dataset_id"]),
        "development_suite_is_held_out_dataset",
    )
    mutate(lambda e: e.__setitem__("denominator", 3), "denominator_mismatch")
    mutate(lambda e: e.__setitem__("failure_count", 0), "failure_count_mismatch:0!=1")
    mutate(lambda e: e.__setitem__("excluded_count", 0), "excluded_count_mismatch:0!=1")
    mutate(
        lambda e: e.__setitem__("dataset_commitment_sha256", "not-a-hash"),
        "dataset_commitment_sha256_invalid",
    )
    mutate(
        lambda e: e.__setitem__("evaluator_independence", "self_declared"),
        "evaluator_independence_invalid",
    )
    mutate(
        lambda e: e.__setitem__("evaluator_id", ISSUER_ID),
        "evaluator_not_independent_of_issuer_or_verifier",
    )
    mutate(
        lambda e: e["excluded_samples"][0].__setitem__("sample_id", "h-3"),
        "excluded_sample_also_failed:h-3",
    )
    mutate(
        lambda e: e["cross_environment_results"][0].__setitem__("passed", 9),
        "cross_environment_counts_do_not_sum_to_denominator",
    )
    mutate(
        lambda e: e["cross_environment_results"][0].__setitem__("denominator", 3),
        "cross_environment_denominator_mismatch",
    )
    mutate(
        lambda e: e["cross_environment_results"][1].__setitem__("environment_id", "env-a"),
        "cross_environment_duplicate_environment_id:env-a",
    )
    mutate(
        lambda e: e["cross_sample_results"][0].__setitem__("passed", 9),
        "cross_sample_counts_do_not_sum_to_sample_count",
    )
    mutate(
        lambda e: e["cross_sample_results"][0].__setitem__("sample_count", 3),
        "cross_sample_counts_do_not_sum_to_held_out_total",
    )
    mutate(
        lambda e: e["cross_sample_results"][1].__setitem__("sample_group_id", "sample-a"),
        "cross_sample_duplicate_group_id:sample-a",
    )
    mutate(
        lambda e: e["claim_scope"].__setitem__("assumptions", []),
        "claim_scope_assumptions_invalid",
    )
    mutate(
        lambda e: e["claim_scope"].__setitem__("excluded_scope", "PE"),
        "claim_scope_excluded_scope_invalid",
    )
    mutate(lambda e: e.pop("failures"), "missing_evaluation_field:failures")
    mutate(lambda e: e.__setitem__("extra", 1), "unknown_evaluation_field:extra")


def test_schema_rejects_invalid_attestation_shapes(tmp_path: Path) -> None:
    profile, attestation, root, trust, _private, _public, _verifier = _fixture(tmp_path)
    validator = _validator("CapabilityAttestationV1")
    assert validator.is_valid(attestation)

    broken = copy.deepcopy(attestation)
    broken["artifacts"][0]["path"] = "../outside.json"
    assert not validator.is_valid(broken)
    broken = copy.deepcopy(attestation)
    broken["evaluation"]["distinct_binaries"] = 1
    assert not validator.is_valid(broken)
    broken = copy.deepcopy(attestation)
    broken["evaluation"]["cross_environment_results"] = [
        broken["evaluation"]["cross_environment_results"][0]
    ]
    assert not validator.is_valid(broken)
    broken = copy.deepcopy(attestation)
    broken["signature"]["signature_b64"] = "not-base64"
    assert not validator.is_valid(broken)
    broken = copy.deepcopy(attestation)
    broken["extra"] = 1
    assert not validator.is_valid(broken)


def test_checked_in_example_attestation_and_trust_root_verify() -> None:
    profile = _profile()
    attestation = json.loads(
        (EXAMPLES / "CapabilityAttestationV1-example.json").read_text(encoding="utf-8")
    )
    trust = json.loads(
        (EXAMPLES / "CapabilityTrustRootV1-example.json").read_text(encoding="utf-8")
    )
    artifact_root = EXAMPLES / "capability-attestation-artifacts"
    assert _validator("CapabilityAttestationV1").is_valid(attestation)
    assert _validator("CapabilityTrustRootV1").is_valid(trust)
    assert (
        capability_attestation_errors(
            attestation,
            profile,
            artifact_root=artifact_root,
            trust_root=trust,
            now=NOW,
        )
        == []
    )
    # The checked-in example uses ephemeral test-only keys; it is not a
    # production trust root and verification alone does not enable SUPPORTED.
    assert "Example only" in attestation["known_limitations"][0]
    current = copy.deepcopy(profile["certification"]["dependency_versions"])
    assert capability_profile_errors(profile, now=NOW, current_dependency_versions=current) == []
