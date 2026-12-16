"""CAS safety and CLI boundary tests for Strategy Authoring (#278)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from pipeline.ai import strategy_authoring as A
from tests.ai import _strategy_authoring_fixtures as F

ROOT = Path(__file__).resolve().parents[2]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


# ---------------------------------------------------------------------------
# Content-addressed store safety
# ---------------------------------------------------------------------------


def test_store_and_load_are_content_addressed_and_idempotent(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    data = b"content-addressed payload"
    descriptor = A.store_cas_blob(root, data)
    sha = _sha(data)
    assert descriptor == {
        "artifact_ref": "var/artifacts/sha256/" + sha,
        "size": len(data),
        "sha256": sha,
    }
    path = root / descriptor["artifact_ref"]
    assert path.read_bytes() == data
    assert A.store_cas_blob(root, data) == descriptor
    assert A.load_cas_blob(root, ref=descriptor["artifact_ref"], sha=sha, size=len(data)) == data
    assert A.verify_cas_blob(root, ref=descriptor["artifact_ref"], sha=sha, size=len(data)) == (
        len(data),
        sha,
    )
    assert [p.name for p in path.parent.iterdir() if p.name.startswith(".")] == []


@pytest.mark.parametrize(
    "ref",
    [
        "../outside",
        "var/artifacts/sha256/../outside",
        "var/artifacts/sha256/../../outside",
        "/etc/passwd",
        "var/artifacts/sha256/" + "a" * 64 + "/..",
        "var/artifacts/sha256/" + "A" * 64,
        "uploads/contract.json",
        "",
        None,
    ],
)
def test_load_cas_rejects_traversal_and_non_cas_refs(tmp_path: Path, ref) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    data = b"payload"
    sha = _sha(data)
    A.store_cas_blob(root, data)
    with pytest.raises(A.CASError) as excinfo:
        A.load_cas_blob(root, ref=ref, sha=sha, size=len(data))
    assert excinfo.value.code == "cas_invalid_ref"
    with pytest.raises(A.CASError):
        A.verify_cas_blob(root, ref=ref, sha=sha, size=len(data))


def test_cas_file_symlink_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    data = b"symlink target payload"
    descriptor = A.store_cas_blob(root, data)
    outside = tmp_path / "outside.bin"
    outside.write_bytes(data)
    target = root / descriptor["artifact_ref"]
    target.unlink()
    os.symlink(outside, target)
    with pytest.raises(A.CASError) as excinfo:
        A.load_cas_blob(
            root,
            ref=descriptor["artifact_ref"],
            sha=descriptor["sha256"],
            size=len(data),
        )
    assert excinfo.value.code == "cas_symlink"
    with pytest.raises(A.CASError) as excinfo2:
        A.store_cas_blob(root, data)
    assert excinfo2.value.code == "cas_symlink"
    assert outside.read_bytes() == data


def test_cas_symlinked_directory_components_are_rejected(tmp_path: Path) -> None:
    data = b"outside directory payload"
    sha = _sha(data)
    ref = "var/artifacts/sha256/" + sha

    # symlinked var/
    root_var = tmp_path / "root_var"
    root_var.mkdir()
    outside_var = tmp_path / "outside_var"
    (outside_var / "artifacts" / "sha256").mkdir(parents=True)
    (outside_var / "artifacts" / "sha256" / sha).write_bytes(data)
    os.symlink(outside_var, root_var / "var")
    with pytest.raises(A.CASError) as excinfo:
        A.load_cas_blob(root_var, ref=ref, sha=sha, size=len(data))
    assert excinfo.value.code == "cas_symlink"
    with pytest.raises(A.CASError) as store_exc:
        A.store_cas_blob(root_var, b"new payload")
    assert store_exc.value.code == "cas_symlink"
    assert not (outside_var / "artifacts" / "sha256" / _sha(b"new payload")).exists()

    # symlinked artifacts/
    root_artifacts = tmp_path / "root_artifacts"
    (root_artifacts / "var").mkdir(parents=True)
    outside_artifacts = tmp_path / "outside_artifacts"
    (outside_artifacts / "sha256").mkdir(parents=True)
    (outside_artifacts / "sha256" / sha).write_bytes(data)
    os.symlink(outside_artifacts, root_artifacts / "var" / "artifacts")
    with pytest.raises(A.CASError) as excinfo_art:
        A.load_cas_blob(root_artifacts, ref=ref, sha=sha, size=len(data))
    assert excinfo_art.value.code == "cas_symlink"
    with pytest.raises(A.CASError) as store_exc_art:
        A.store_cas_blob(root_artifacts, b"new payload")
    assert store_exc_art.value.code == "cas_symlink"
    assert not (outside_artifacts / "sha256" / _sha(b"new payload")).exists()

    # symlinked sha256/
    root_sha = tmp_path / "root_sha"
    (root_sha / "var" / "artifacts").mkdir(parents=True)
    outside_sha = tmp_path / "outside_sha"
    outside_sha.mkdir()
    (outside_sha / sha).write_bytes(data)
    os.symlink(outside_sha, root_sha / "var" / "artifacts" / "sha256")
    with pytest.raises(A.CASError) as excinfo_sha:
        A.load_cas_blob(root_sha, ref=ref, sha=sha, size=len(data))
    assert excinfo_sha.value.code == "cas_symlink"
    with pytest.raises(A.CASError) as store_exc_sha:
        A.store_cas_blob(root_sha, b"new payload")
    assert store_exc_sha.value.code == "cas_symlink"
    assert not (outside_sha / _sha(b"new payload")).exists()


def test_cas_non_regular_target_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    directory = root / "var" / "artifacts" / "sha256"
    directory.mkdir(parents=True)
    data = b"payload"
    sha = _sha(data)
    (directory / sha).mkdir()
    with pytest.raises(A.CASError) as excinfo:
        A.load_cas_blob(root, ref="var/artifacts/sha256/" + sha, sha=sha, size=len(data))
    assert excinfo.value.code == "cas_not_regular"
    with pytest.raises(A.CASError) as store_exc:
        A.store_cas_blob(root, data)
    assert store_exc.value.code == "cas_not_regular"


def test_cas_size_hash_mismatch_and_tamper_are_rejected(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    data = b"tamperable payload"
    descriptor = A.store_cas_blob(root, data)
    ref = descriptor["artifact_ref"]
    sha = descriptor["sha256"]
    with pytest.raises(A.CASError) as size_exc:
        A.load_cas_blob(root, ref=ref, sha=sha, size=len(data) + 1)
    assert size_exc.value.code == "cas_size_mismatch"
    with pytest.raises(A.CASError) as verify_size_exc:
        A.verify_cas_blob(root, ref=ref, sha=sha, size=len(data) + 1)
    assert verify_size_exc.value.code == "cas_size_mismatch"
    (root / ref).write_bytes(b"TAMPERABLE PAYLOAD")
    with pytest.raises(A.CASError) as hash_exc:
        A.load_cas_blob(root, ref=ref, sha=sha, size=len(data))
    assert hash_exc.value.code == "cas_hash_mismatch"
    with pytest.raises(A.CASError) as verify_hash_exc:
        A.verify_cas_blob(root, ref=ref, sha=sha, size=len(data))
    assert verify_hash_exc.value.code == "cas_hash_mismatch"
    with pytest.raises(A.CASError) as store_exc:
        A.store_cas_blob(root, data)
    assert store_exc.value.code == "cas_hash_mismatch"
    # Tampered existing content is never overwritten by a later store.
    assert (root / ref).read_bytes() == b"TAMPERABLE PAYLOAD"


def test_store_refuses_symlink_target_without_touching_outside_file(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    data = b"payload for symlink store test"
    sha = _sha(data)
    directory = root / "var" / "artifacts" / "sha256"
    directory.mkdir(parents=True)
    outside = tmp_path / "outside-sentinel.bin"
    outside.write_bytes(b"sentinel")
    os.symlink(outside, directory / sha)
    with pytest.raises(A.CASError) as excinfo:
        A.store_cas_blob(root, data)
    assert excinfo.value.code == "cas_symlink"
    assert outside.read_bytes() == b"sentinel"
    assert [p.name for p in directory.iterdir() if p.name.startswith(".")] == []


def test_cas_root_missing_or_not_directory_is_rejected(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    data = b"payload"
    sha = _sha(data)
    with pytest.raises(A.CASError) as excinfo:
        A.load_cas_blob(missing, ref="var/artifacts/sha256/" + sha, sha=sha, size=len(data))
    assert excinfo.value.code == "cas_missing"
    with pytest.raises(A.CASError) as store_exc:
        A.store_cas_blob(missing, data)
    assert store_exc.value.code == "cas_missing"
    file_root = tmp_path / "file-root"
    file_root.write_bytes(b"not a dir")
    with pytest.raises(A.CASError):
        A.store_cas_blob(file_root, data)


def test_authoring_rejects_contract_ref_traversal(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    job["contract"]["artifact_ref"] = "../outside-contract.json"
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["input_integrity_failed"]
    assert result["artifact"] is None
    assert calls == []


def test_authoring_rejects_symlinked_input_blob(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    target = root / job["binary"]["artifact_ref"]
    outside = tmp_path / "outside-binary.bin"
    outside.write_bytes(target.read_bytes())
    target.unlink()
    os.symlink(outside, target)
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["input_integrity_failed"]
    assert result["artifact"] is None
    assert calls == []


def test_authoring_rejects_evidence_tamper(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    evidence_path = root / job["evidence"][0]["artifact_ref"]
    evidence_path.write_bytes(b"tampered evidence bytes")
    calls: list = []
    result = A.author_strategy(request, root=root, transport=F.make_transport(calls=calls))
    assert result["status"] == "refused"
    assert result["reason_codes"] == ["input_integrity_failed"]
    assert calls == []


# ---------------------------------------------------------------------------
# CLI boundary (subprocess + in-process transport double)
# ---------------------------------------------------------------------------


def test_cli_preflight_and_author_missing_key(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    original_request = request_path.read_bytes()

    preflight = _run_cli(["preflight", "--root", str(root), "--request", str(request_path)], "")
    assert preflight.returncode == 0, preflight.stderr
    preflight_out = json.loads(preflight.stdout)
    assert preflight_out["status"] == "ready"
    assert preflight_out["prompt"]["prompt_sha256"]

    out_path = tmp_path / "result.json"
    author = _run_cli(
        [
            "author",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(out_path),
        ],
        "",
    )
    assert author.returncode == 3, author.stderr
    author_out = json.loads(author.stdout)
    assert author_out["status"] == "failed"
    assert author_out["reason_codes"] == ["provider_key_missing"]
    assert author_out["artifact"] is None
    assert json.loads(out_path.read_text(encoding="utf-8")) == author_out
    assert request_path.read_bytes() == original_request


def test_cli_author_needs_input_and_secret_not_leaked(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(
        root,
        capability=dict(F.default_capability(), supported=False, reason_codes=["unsupported"]),
    )
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    out_path = tmp_path / "result.json"
    secret = "sk-cli-secret-value-123456"
    proc = _run_cli(
        [
            "author",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(out_path),
        ],
        "",
        env={"DEEPSEEK_API_KEY": secret},
    )
    assert proc.returncode == 3
    result = json.loads(proc.stdout)
    assert result["status"] == "needs_input"
    assert "capability_unsupported" in result["reason_codes"]
    assert result["provenance"]["provider_called"] is False
    assert secret not in proc.stdout
    assert secret not in out_path.read_text(encoding="utf-8")


def test_cli_author_success_through_default_transport_with_test_double(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, job, _contract = F.build_authoring_request(root)
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    original_request = request_path.read_bytes()
    out_path = tmp_path / "result.json"
    secret = "sk-host-only-secret-abcdef"
    monkeypatch.setenv("DEEPSEEK_API_KEY", secret)
    provider_calls: list[dict] = []

    def fake_call_chat(system, user, api_key, model, **kwargs):
        provider_calls.append(
            {
                "system": system,
                "user": user,
                "api_key": api_key,
                "model": model,
                "kwargs": kwargs,
            }
        )
        artifact = F.artifact_from_prompt(SimpleNamespace(user=user))
        return {
            "model": "provider-reported-model-v1",
            "choices": [{"message": {"content": json.dumps(artifact)}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        }

    monkeypatch.setattr(A, "call_chat", fake_call_chat)
    exit_code = A.main(
        [
            "author",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(out_path),
        ]
    )
    captured = capsys.readouterr().out
    result = json.loads(captured)
    assert exit_code == 0
    assert result["status"] == "authored", result["errors"]
    assert json.loads(out_path.read_text(encoding="utf-8")) == result
    assert len(provider_calls) == 1
    call = provider_calls[0]
    assert call["api_key"] == secret
    assert call["model"] == "synthetic-model-v1"
    assert call["kwargs"]["max_tokens"] == request["budgets"]["max_completion_tokens"]
    assert call["kwargs"]["timeout_seconds"] > 0
    assert secret not in call["system"] and secret not in call["user"]
    assert secret not in captured
    assert secret not in out_path.read_text(encoding="utf-8")
    assert request_path.read_bytes() == original_request
    descriptor = result["strategy_artifact"]
    assert (root / descriptor["artifact_ref"]).is_file()
    assert (
        json.loads((root / descriptor["artifact_ref"]).read_text(encoding="utf-8"))
        == result["artifact"]
    )


def test_cli_rejects_malformed_json_and_non_object(tmp_path: Path) -> None:
    bad = _run_cli(["preflight", "--root", str(tmp_path)], "not json")
    assert bad.returncode == 2
    assert json.loads(bad.stdout)["error"] == "invalid_request"
    non_object = _run_cli(["preflight", "--root", str(tmp_path)], "[]")
    assert non_object.returncode == 2
    assert json.loads(non_object.stdout)["error"] == "invalid_request"


def test_cli_protected_output_paths(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    original = request_path.read_bytes()

    inside_fixtures = root / "fixtures" / "out.json"
    proc = _run_cli(
        [
            "preflight",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(inside_fixtures),
        ],
        "",
    )
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["error"] == "invalid_request"
    assert not inside_fixtures.exists()

    same_as_request = _run_cli(
        [
            "preflight",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(request_path),
        ],
        "",
    )
    assert same_as_request.returncode == 2
    assert request_path.read_bytes() == original

    symlink_out = tmp_path / "symlink-out.json"
    os.symlink(tmp_path / "real-out.json", symlink_out)
    symlink_proc = _run_cli(
        [
            "preflight",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(symlink_out),
        ],
        "",
    )
    assert symlink_proc.returncode == 2
    assert not (tmp_path / "real-out.json").exists()


def test_cli_author_rejects_protected_output_before_provider_call(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    request_path = tmp_path / "request.json"
    request_path.write_text(json.dumps(request), encoding="utf-8")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-never-called-key-123456")
    blobs_before = {
        p.name for p in (root / "var" / "artifacts" / "sha256").iterdir() if p.is_file()
    }

    def explode(*args, **kwargs):
        raise AssertionError("provider must not be called for a protected output path")

    monkeypatch.setattr(A, "call_chat", explode)
    inside_fixtures = root / "fixtures" / "out.json"
    exit_code = A.main(
        [
            "author",
            "--root",
            str(root),
            "--request",
            str(request_path),
            "--out",
            str(inside_fixtures),
        ]
    )
    captured = capsys.readouterr().out
    assert exit_code == 2
    assert json.loads(captured)["error"] == "invalid_request"
    assert not inside_fixtures.exists()
    blobs_after = {p.name for p in (root / "var" / "artifacts" / "sha256").iterdir() if p.is_file()}
    assert blobs_after == blobs_before


def test_cli_rejects_protected_input_paths(tmp_path: Path) -> None:
    root = tmp_path / "cas"
    root.mkdir()
    request, _job, _contract = F.build_authoring_request(root)
    protected = tmp_path / "fixtures" / "build" / "request.json"
    protected.parent.mkdir(parents=True)
    protected.write_text(json.dumps(request), encoding="utf-8")
    proc = _run_cli(["preflight", "--root", str(root), "--request", str(protected)], "")
    assert proc.returncode == 2
    assert json.loads(proc.stdout)["error"] == "invalid_request"
    digest_proc = _run_cli(["approval-digest", "--input", str(protected)], "")
    assert digest_proc.returncode == 2
    assert json.loads(digest_proc.stdout)["error"] == "invalid_request"


def test_public_package_exports_authoring_interface() -> None:
    import pipeline.ai as ai

    for name in (
        "author_strategy",
        "preflight_request",
        "approval_digest",
        "validate_approval_binding",
        "validate_strategy_artifact",
        "validate_strategy_descriptor",
        "strategy_descriptor_from_bytes",
        "analysis_facts_digest",
        "authoring_request_fingerprint",
    ):
        assert hasattr(ai, name), name
