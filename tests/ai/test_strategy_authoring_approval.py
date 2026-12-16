"""Approval binding (GeneralS1ApprovalV1) tests for Strategy Authoring (#278)."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.ai import strategy_authoring as A

ROOT = Path(__file__).resolve().parents[2]


def _fixture(tmp_path: Path):
    from tests.ai import _strategy_authoring_fixtures as F

    root = tmp_path / "cas"
    root.mkdir()
    request, job, contract = F.build_authoring_request(root)
    result = A.author_strategy(request, root=root, transport=F.make_transport())
    assert result["status"] == "authored", result["errors"]
    return result, request, job, contract, root


def _approval_record(result: dict, job: dict) -> dict:
    descriptor = result["strategy_artifact"]
    binding = result["review"]["binding"]
    return {
        "schema_version": "GeneralS1ApprovalV1",
        "approved": True,
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "strategy_artifact": descriptor,
        "strategy_sha256": descriptor["sha256"],
        "binding_digest": binding["binding_digest"],
        "approver": "human-reviewer",
        "approved_at": "2026-12-16T00:00:00Z",
    }


def _independent_digest(job_id: str, request_fingerprint: str, descriptor: dict) -> str:
    payload = {
        "schema_version": "GeneralS1ApprovalV1",
        "job_id": job_id,
        "job_request_fingerprint": request_fingerprint,
        "strategy_artifact": descriptor,
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(("GeneralS1ApprovalV1\n" + canonical).encode("utf-8")).hexdigest()


def test_approval_digest_matches_the_canonical_runner_formula(tmp_path: Path) -> None:
    result, _request, job, _contract, _root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    fingerprint = job["provenance"]["request_fingerprint"]
    expected = _independent_digest(job["job_id"], fingerprint, descriptor)
    assert A.approval_digest(job["job_id"], fingerprint, descriptor) == expected
    assert result["review"]["binding"]["binding_digest"] == expected
    binding = A.review_binding(job["job_id"], fingerprint, descriptor)
    assert binding == {
        "schema_version": "GeneralS1ApprovalV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": fingerprint,
        "strategy_artifact": descriptor,
        "binding_digest": expected,
    }


def test_approval_digest_is_pure_and_binds_every_field(tmp_path: Path) -> None:
    result, _request, job, _contract, _root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    job_id = job["job_id"]
    fingerprint = job["provenance"]["request_fingerprint"]
    base = A.approval_digest(job_id, fingerprint, descriptor)
    assert A.approval_digest(job_id, fingerprint, descriptor) == base

    other_job = "tsk_fedcba9876543210"
    assert A.approval_digest(other_job, fingerprint, descriptor) != base
    assert A.approval_digest(job_id, "a" * 64, descriptor) != base

    other_sha = "b" * 64
    other_descriptor = dict(descriptor, sha256=other_sha, artifact_ref=A.CAS_PREFIX + other_sha)
    assert A.approval_digest(job_id, fingerprint, other_descriptor) != base
    bigger = dict(descriptor, size=descriptor["size"] + 1)
    assert A.approval_digest(job_id, fingerprint, bigger) != base


@pytest.mark.parametrize(
    "descriptor",
    [
        None,
        [],
        {},
        {"artifact_ref": "var/artifacts/sha256/" + "a" * 64, "size": 1, "sha256": "a" * 64},
        {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": 1,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
            "extra": True,
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": 1,
            "sha256": "a" * 64,
            "schema": "OtherSchema",
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "A" * 64,
            "size": 1,
            "sha256": "A" * 64,
            "schema": "StrategyArtifactV1",
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "b" * 64,
            "size": 1,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": 0,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": True,
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
        {
            "artifact_ref": "var/artifacts/sha256/" + "a" * 64,
            "size": "1",
            "sha256": "a" * 64,
            "schema": "StrategyArtifactV1",
        },
    ],
)
def test_malformed_strategy_descriptors_are_rejected(descriptor) -> None:
    assert A.validate_strategy_descriptor(descriptor), descriptor
    with pytest.raises(A.ApprovalBindingError):
        A.approval_binding_payload("tsk_0123456789abcdef", "a" * 64, descriptor)
    with pytest.raises(A.ApprovalBindingError):
        A.approval_digest("tsk_0123456789abcdef", "a" * 64, descriptor)


def test_approval_binding_validation_accepts_exact_record_and_rejects_tamper(
    tmp_path: Path,
) -> None:
    result, _request, job, _contract, _root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    job_id = job["job_id"]
    fingerprint = job["provenance"]["request_fingerprint"]
    approval = _approval_record(result, job)
    expected = A.approval_digest(job_id, fingerprint, descriptor)
    assert (
        A.validate_approval_binding(
            approval,
            job_id=job_id,
            request_fingerprint=fingerprint,
            strategy_descriptor=descriptor,
            review_binding_digest=expected,
        )
        == []
    )

    tampered = {
        "approved_false": dict(approval, approved=False),
        "binding_digest": dict(approval, binding_digest="0" * 64),
        "strategy_sha256": dict(approval, strategy_sha256="0" * 64),
        "job_request_fingerprint": dict(approval, job_request_fingerprint="0" * 64),
        "job_id": dict(approval, job_id="tsk_fedcba9876543210"),
        "strategy_artifact": dict(
            approval, strategy_artifact=dict(descriptor, size=descriptor["size"] + 1)
        ),
        "schema_version": dict(approval, schema_version="OtherApprovalV1"),
        "missing_approved": {k: v for k, v in approval.items() if k != "approved"},
    }
    for name, record in tampered.items():
        errors = A.validate_approval_binding(
            record,
            job_id=job_id,
            request_fingerprint=fingerprint,
            strategy_descriptor=descriptor,
        )
        assert errors, name
    assert A.validate_approval_binding(
        None, job_id=job_id, request_fingerprint=fingerprint, strategy_descriptor=descriptor
    )
    assert A.validate_approval_binding(
        approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=descriptor,
        review_binding_digest="0" * 64,
    )


def test_changed_input_or_artifact_invalidates_approval(tmp_path: Path) -> None:
    from tests.ai import _strategy_authoring_fixtures as F

    root = tmp_path / "cas"
    root.mkdir()
    request1, job1, contract1 = F.build_authoring_request(root)
    result1 = A.author_strategy(request1, root=root, transport=F.make_transport())
    assert result1["status"] == "authored"
    descriptor1 = result1["strategy_artifact"]
    approval1 = _approval_record(result1, job1)
    fp1 = job1["provenance"]["request_fingerprint"]
    assert (
        A.validate_approval_binding(
            approval1,
            job_id=job1["job_id"],
            request_fingerprint=fp1,
            strategy_descriptor=descriptor1,
        )
        == []
    )

    # 1. Changed contract input -> new job request fingerprint -> stale approval.
    root2 = tmp_path / "cas2"
    root2.mkdir()
    request2, job2, contract2 = F.build_authoring_request(
        root2,
        contract_mutator=lambda c: c["stated_criteria"].update(
            {"valid_behavior": "changed valid behaviour description"}
        ),
    )
    result2 = A.author_strategy(request2, root=root2, transport=F.make_transport())
    assert result2["status"] == "authored"
    descriptor2 = result2["strategy_artifact"]
    fp2 = job2["provenance"]["request_fingerprint"]
    assert fp2 != fp1
    assert descriptor2 != descriptor1
    errors = A.validate_approval_binding(
        approval1,
        job_id=job2["job_id"],
        request_fingerprint=fp2,
        strategy_descriptor=descriptor2,
    )
    assert any("binding_digest" in e for e in errors)
    assert any("strategy_sha256" in e for e in errors)
    assert any("job_request_fingerprint" in e for e in errors)

    # 2. Changed evidence input -> new job request fingerprint -> stale approval.
    root3 = tmp_path / "cas3"
    root3.mkdir()
    request3, job3, _contract3 = F.build_authoring_request(
        root3, evidence_bytes=b'{"note": "changed evidence"}'
    )
    result3 = A.author_strategy(request3, root=root3, transport=F.make_transport())
    assert result3["status"] == "authored"
    fp3 = job3["provenance"]["request_fingerprint"]
    assert fp3 != fp1
    assert A.approval_digest(job3["job_id"], fp3, descriptor1) != approval1["binding_digest"]

    # 3. Changed artifact bytes -> new descriptor -> stale approval.
    changed_artifact = copy.deepcopy(result1["artifact"])
    changed_artifact["expected_invariants"] = ["changed invariant"]
    new_bytes = A.canonical_artifact_bytes(changed_artifact)
    assert new_bytes != (root / descriptor1["artifact_ref"]).read_bytes()
    new_descriptor = A.store_strategy_artifact(root, changed_artifact)
    assert new_descriptor["sha256"] != descriptor1["sha256"]
    assert new_descriptor != descriptor1
    errors_changed_artifact = A.validate_approval_binding(
        approval1,
        job_id=job1["job_id"],
        request_fingerprint=fp1,
        strategy_descriptor=new_descriptor,
    )
    assert any("strategy_sha256" in e for e in errors_changed_artifact)
    assert any("binding_digest" in e for e in errors_changed_artifact)

    # 4. Tampered CAS blob under the approved descriptor -> CAS validation fails.
    tampered_path = root / descriptor1["artifact_ref"]
    tampered_path.write_bytes(tampered_path.read_bytes() + b" ")
    validation = A.validate_approval_with_cas(
        root,
        approval=approval1,
        job_id=job1["job_id"],
        request_fingerprint=fp1,
        strategy_descriptor=descriptor1,
        contract=contract1,
        review_binding_digest=approval1["binding_digest"],
    )
    assert validation["valid"] is False
    assert validation["cas_verified"] is False
    assert any("cas_hash_mismatch" in e or "cas_size_mismatch" in e for e in validation["errors"])


def test_validate_approval_with_cas_checks_binding_schema_and_semantics(
    tmp_path: Path,
) -> None:
    result, _request, job, contract, root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    job_id = job["job_id"]
    fingerprint = job["provenance"]["request_fingerprint"]
    approval = _approval_record(result, job)
    good = A.validate_approval_with_cas(
        root,
        approval=approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=descriptor,
        contract=contract,
        review_binding_digest=approval["binding_digest"],
    )
    assert good["valid"] is True
    assert good["errors"] == []
    assert good["cas_verified"] is True
    assert good["schema_valid"] is True
    assert good["semantic_valid"] is True
    assert good["binding_digest"] == approval["binding_digest"]

    schema_only = A.validate_approval_with_cas(
        root,
        approval=approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=descriptor,
    )
    assert schema_only["valid"] is True
    assert schema_only["cas_verified"] is True
    assert schema_only["schema_valid"] is True
    assert schema_only["semantic_valid"] is None

    pure = A.validate_approval_with_cas(
        None,
        approval=approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=descriptor,
    )
    assert pure["valid"] is True
    assert pure["cas_verified"] is False

    # Schema-invalid artifact stored under a valid content address.
    bad_artifact = copy.deepcopy(result["artifact"])
    bad_artifact["schema_version"] = 99
    bad_bytes = A.canonical_artifact_bytes(bad_artifact)
    bad_sha = hashlib.sha256(bad_bytes).hexdigest()
    bad_path = root / "var" / "artifacts" / "sha256" / bad_sha
    bad_path.write_bytes(bad_bytes)
    bad_descriptor = A.strategy_descriptor_from_bytes(bad_bytes)
    bad = A.validate_approval_with_cas(
        root,
        approval=approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=bad_descriptor,
        contract=contract,
    )
    assert bad["valid"] is False
    assert bad["cas_verified"] is True
    assert bad["schema_valid"] is False

    # Semantically invalid artifact stored under a valid content address.
    semantic_bad = copy.deepcopy(result["artifact"])
    semantic_bad["preconditions"]["defect_class"] = "wrong-class"
    sem_bytes = A.canonical_artifact_bytes(semantic_bad)
    sem_sha = hashlib.sha256(sem_bytes).hexdigest()
    (root / "var" / "artifacts" / "sha256" / sem_sha).write_bytes(sem_bytes)
    sem_descriptor = A.strategy_descriptor_from_bytes(sem_bytes)
    sem_result = A.validate_approval_with_cas(
        root,
        approval=approval,
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=sem_descriptor,
        contract=contract,
    )
    assert sem_result["valid"] is False
    assert sem_result["cas_verified"] is True
    assert sem_result["schema_valid"] is True
    assert sem_result["semantic_valid"] is False

    # Approval binding errors are reported even when the CAS blob is intact.
    stale = A.validate_approval_with_cas(
        root,
        approval=dict(approval, binding_digest="0" * 64),
        job_id=job_id,
        request_fingerprint=fingerprint,
        strategy_descriptor=descriptor,
        contract=contract,
    )
    assert stale["valid"] is False
    assert any("binding_digest" in e for e in stale["errors"])


def _run_cli(args: list[str], payload, *, env: dict[str, str] | None = None):
    environment = os.environ.copy()
    environment.pop("DEEPSEEK_API_KEY", None)
    if env:
        environment.update(env)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, "-m", "pipeline.ai.strategy_authoring", *args],
        cwd=ROOT,
        input=text,
        capture_output=True,
        text=True,
        env=environment,
        timeout=30,
    )


def test_cli_approval_digest_and_validate_approval(tmp_path: Path) -> None:
    result, _request, job, contract, root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    job_id = job["job_id"]
    fingerprint = job["provenance"]["request_fingerprint"]
    approval = _approval_record(result, job)
    expected = _independent_digest(job_id, fingerprint, descriptor)

    digest_proc = _run_cli(
        ["approval-digest"],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": descriptor,
        },
    )
    assert digest_proc.returncode == 0, digest_proc.stderr
    digest_out = json.loads(digest_proc.stdout)
    assert digest_out["binding_digest"] == expected
    assert digest_out["schema_version"] == "GeneralS1ApprovalV1"
    assert digest_out["strategy_artifact"] == descriptor

    resized_digest = _run_cli(
        ["approval-digest"],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": dict(descriptor, size=descriptor["size"] + 1),
        },
    )
    assert resized_digest.returncode == 0
    assert json.loads(resized_digest.stdout)["binding_digest"] != expected

    bad_digest = _run_cli(
        ["approval-digest"],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": dict(descriptor, sha256="0" * 64),
        },
    )
    assert bad_digest.returncode == 2
    assert json.loads(bad_digest.stdout)["error"] == "invalid_request"

    valid_proc = _run_cli(
        ["validate-approval", "--root", str(root)],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": descriptor,
            "approval": approval,
            "review_binding_digest": approval["binding_digest"],
            "contract": contract,
        },
    )
    assert valid_proc.returncode == 0, valid_proc.stdout + valid_proc.stderr
    valid_out = json.loads(valid_proc.stdout)
    assert valid_out["valid"] is True
    assert valid_out["cas_verified"] is True
    assert valid_out["semantic_valid"] is True

    stale_proc = _run_cli(
        ["validate-approval", "--root", str(root)],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": descriptor,
            "approval": dict(approval, approved=False),
            "contract": contract,
        },
    )
    assert stale_proc.returncode == 3
    stale_out = json.loads(stale_proc.stdout)
    assert stale_out["valid"] is False
    assert any("approved" in e for e in stale_out["errors"])

    # Tampered CAS artifact makes the CLI validation fail closed.
    artifact_path = root / descriptor["artifact_ref"]
    artifact_path.write_bytes(artifact_path.read_bytes() + b"X")
    tampered_proc = _run_cli(
        ["validate-approval", "--root", str(root)],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "strategy_artifact": descriptor,
            "approval": approval,
            "contract": contract,
        },
    )
    assert tampered_proc.returncode == 3
    tampered_out = json.loads(tampered_proc.stdout)
    assert tampered_out["valid"] is False
    assert tampered_out["cas_verified"] is False
    assert any("cas_" in e for e in tampered_out["errors"])


def test_cli_accepts_job_request_fingerprint_alias_and_rejects_conflicts(tmp_path: Path) -> None:
    result, _request, job, _contract, root = _fixture(tmp_path)
    descriptor = result["strategy_artifact"]
    job_id = job["job_id"]
    fingerprint = job["provenance"]["request_fingerprint"]
    expected = _independent_digest(job_id, fingerprint, descriptor)
    alias_proc = _run_cli(
        ["approval-digest"],
        {
            "job_id": job_id,
            "job_request_fingerprint": fingerprint,
            "strategy_artifact": descriptor,
        },
    )
    assert alias_proc.returncode == 0, alias_proc.stderr
    assert json.loads(alias_proc.stdout)["binding_digest"] == expected
    conflict = _run_cli(
        ["approval-digest"],
        {
            "job_id": job_id,
            "request_fingerprint": fingerprint,
            "job_request_fingerprint": "0" * 64,
            "strategy_artifact": descriptor,
        },
    )
    assert conflict.returncode == 2
    assert json.loads(conflict.stdout)["error"] == "invalid_request"
