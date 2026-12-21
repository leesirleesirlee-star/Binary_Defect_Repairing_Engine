"""WS2b-3 tests: Jobs orchestration, integrity closure and proof gating.

The end-to-end guest backend below is a test double. It synthesizes raw guest
observations and never executes either the original or candidate ELF. It tests
service orchestration and Verify's evidence checks, not production isolation.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from pipeline.jobs import admission, canonical, s1_service
from pipeline.repair import s1_engine
from pipeline.verify import behaviour, contract_compliance

ROOT = Path(__file__).resolve().parents[2]
STRATEGY_PATH = (
    ROOT / "benchmark/b-line/demo-kit/bline-verified/"
    "cwe476-null-deref-stderr-01/strategy-artifact.json"
)
JOB_ID = "tsk_0123456789abcdef"
SITE_VADDR = 0x401194
SITE_FILE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)


def _sha(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def _sha_obj(value: object) -> str:
    return _sha(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def _put(root: Path, data: bytes) -> dict:
    sha = _sha(data)
    path = root / "var/artifacts/sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"artifact_ref": f"var/artifacts/sha256/{sha}", "sha256": sha, "size": len(data)}


def _binary() -> bytes:
    from tests.repair.elf_builder import synthetic_elf_bytes

    image = bytearray(synthetic_elf_bytes())
    image[SITE_FILE_OFFSET : SITE_FILE_OFFSET + 5] = bytes.fromhex("488b009090")
    return bytes(image)


def _contract(binary_sha: str, set_sha: str) -> dict:
    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": binary_sha,
        "case_set_sha256": set_sha,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path exits 0",
            "invalid_behavior": "invalid path exits 0 without crashing",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": "NULL-CHECK: skipped\n",
        },
        "site_binding": {
            "address": hex(SITE_VADDR),
            "instruction_hex": "488b00",
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["WS2b-3 synthetic ELF test"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "WS2b-3 test fixture contract",
        },
    }


def _make_job(root: Path, *, binding_only: bool = False, stdin: bool = False):
    root.mkdir(parents=True, exist_ok=True)
    binary = _binary()
    binary_meta = _put(root, binary)

    cases = []
    case_files = []
    for index, (case_id, kind, argv) in enumerate(
        (
            ("case-valid", "valid_regression", ["guard", "safe"]),
            ("case-invalid", "invalid_poc", ["guard", "null"]),
        )
    ):
        stdin_ref = None
        stdin_sha = None
        if stdin and index == 0:
            stdin_meta = _put(root, b"stdin-payload")
            stdin_ref, stdin_sha = stdin_meta["artifact_ref"], stdin_meta["sha256"]
        case = {
            "case_id": case_id,
            "kind": kind,
            "input": {
                "argv": argv,
                "env": {},
                "stdin_artifact_ref": stdin_ref,
                "stdin_sha256": stdin_sha,
            },
            "expectation": {"exit_code": 0},
        }
        raw = (json.dumps(case, sort_keys=True) + "\n").encode("utf-8")
        raw_meta = _put(root, raw)
        case_files.append(
            {
                "bytes": raw,
                "artifact_ref": raw_meta["artifact_ref"],
                "sha256": raw_meta["sha256"],
            }
        )
        cases.append(case)

    set_sha = canonical.case_set_sha(cases)
    if binding_only:
        contract = {
            "schema_version": "ContractBindingV1",
            "binary_sha256": binary_meta["sha256"],
            "case_set_sha256": set_sha,
        }
    else:
        contract = _contract(binary_meta["sha256"], set_sha)
    contract_bytes = (json.dumps(contract, indent=2, ensure_ascii=False) + "\n").encode()
    contract_meta = _put(root, contract_bytes)

    job = admission.build_general_job(
        job_id=JOB_ID,
        binary_bytes=binary,
        original_name="synthetic.elf",
        binary_ref=binary_meta["artifact_ref"],
        case_files=case_files,
        contract_file={
            "bytes": contract_bytes,
            "artifact_ref": contract_meta["artifact_ref"],
            "sha256": contract_meta["sha256"],
        },
        root=root,
    )
    strategy = json.loads(STRATEGY_PATH.read_text(encoding="utf-8"))
    strategy["reject_plan"] = [
        {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
        {"action": "exit", "code": 0},
    ]
    strategy_bytes = (json.dumps(strategy, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    strategy_meta = _put(root, strategy_bytes)
    strategy_descriptor = {
        "artifact_ref": strategy_meta["artifact_ref"],
        "size": strategy_meta["size"],
        "sha256": strategy_meta["sha256"],
        "schema": "StrategyArtifactV1",
    }
    return job, strategy_descriptor, root


def _attested_env(snapshot_id: str) -> dict:
    return {
        "snapshot_id": snapshot_id,
        "image_digest": "sha256:" + "a" * 64,
        "kernel": "6.18.0-test",
        "runtime": "python3.11",
        "runner_version": "s1-guest-runner-test-double",
        "process_isolation": "cgroup_v2",
        "fresh_snapshot": True,
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
    }


class _FakeSession:
    """No execution: return deterministic, synthetic observations for each case."""

    def __init__(self, side: str, index: int) -> None:
        self.snapshot_id = f"fake-{side}-{index}"
        self.environment = _attested_env(self.snapshot_id)
        self.files: dict[str, bytes] = {}
        self.closed = False

    def copy_in(self, source: Path, destination: str) -> None:
        self.files[destination] = Path(source).read_bytes()

    def run(self, argv: list[str], *, timeout: float):
        input_path = argv[argv.index("--s1-input") + 1]
        elf_path = argv[argv.index("--elf") + 1]
        out_path = argv[argv.index("--out") + 1]
        spec = json.loads(self.files[input_path])
        observations = {
            "schema_version": "S1GuestObservationsV1",
            "side": spec["side"],
            "context_sha256": spec["context_sha256"],
            "binary": {"path": "vuln.elf", "sha256": _sha(self.files[elf_path])},
            "environment": {"env_policy": "explicit_only", "kernel": "6.18.0-test"},
            "started_at": "2026-12-16T00:00:00Z",
            "cases": [
                {
                    "case_id": case["case_id"],
                    "argv": case["argv"],
                    "argv_sha256": _sha_obj(case["argv"]),
                    "env_sha256": _sha_obj(case["env"]),
                    "env_keys": sorted(case["env"]),
                    "stdin_sha256": case["stdin_sha256"],
                    "exit_code": 0,
                    "signal": None,
                    "stdout_b64": base64.b64encode(b"synthetic observation").decode("ascii"),
                    "stderr_b64": "",
                    "duration_ms": 1,
                    "timed_out": False,
                }
                for case in spec["cases"]
            ],
        }
        self.files[out_path] = (json.dumps(observations, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        )

        class Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return Result()

    def copy_out(self, source: str, destination: Path) -> None:
        Path(destination).write_bytes(self.files[source])

    def close(self) -> None:
        self.closed = True


class _FakeBackend:
    def __init__(self) -> None:
        self.sessions: list[_FakeSession] = []

    def provision(self, *, side: str) -> _FakeSession:
        session = _FakeSession(side, len(self.sessions))
        self.sessions.append(session)
        return session


def test_admission_accepts_repair_contract_and_preserves_binding_only(tmp_path: Path) -> None:
    job, strategy, root = _make_job(tmp_path / "full")
    assert job["admission"]["status"] == "accepted"
    assert job["contract"]["schema"] == "RepairContractV1"
    context = s1_service.prepare_context(job, strategy, root=root)
    assert context["contract"]["contract_id"] == "rc_0123456789abcdef"
    assert context["contract"]["size"] > 0

    binding_job, binding_strategy, binding_root = _make_job(tmp_path / "binding", binding_only=True)
    assert binding_job["admission"]["status"] == "accepted"
    assert binding_job["contract"]["schema"] == "ContractBindingV1"
    with pytest.raises(s1_service.S1ServiceInputError, match="ContractBindingV1"):
        s1_service.prepare_context(binding_job, binding_strategy, root=binding_root)


def test_context_bootstrap_discovers_stdin_size_without_job_schema_change(tmp_path: Path) -> None:
    job, strategy, root = _make_job(tmp_path / "stdin", stdin=True)
    context = s1_service.prepare_context(job, strategy, root=root)
    stdin_case = next(
        case
        for case in context["cases"]["records"]
        if case["input"]["stdin_artifact_ref"] is not None
    )
    assert stdin_case["input"]["stdin_size"] == len(b"stdin-payload")
    assert "stdin_size" not in job["cases"]["records"][0]["input"]


def test_integrity_mismatch_returns_closed_result_before_any_downstream_call(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job, strategy, root = _make_job(tmp_path / "tamper")
    original_prepare = s1_service.prepare_context

    def prepare_then_tamper(job_arg, strategy_arg, *, root):
        context = original_prepare(job_arg, strategy_arg, root=root)
        binary_path = root / context["binary"]["artifact_ref"]
        binary_path.write_bytes(b"tampered but still at the declared CAS name")
        return context

    def forbidden(*args, **kwargs):
        raise AssertionError("downstream component must not be called")

    monkeypatch.setattr(s1_service, "prepare_context", prepare_then_tamper)
    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", forbidden)
    monkeypatch.setattr(s1_service.contract_compliance, "check_candidate", forbidden)
    monkeypatch.setattr(s1_service.behaviour, "run_s1_behaviour_check", forbidden)

    result = s1_service.execute_s1_job(job, strategy, root=root)
    assert result["claim_status"] == "unverified"
    assert result["execution"]["status"] == "failed"
    assert result["verdict_reason_codes"] == ["input_integrity_failed"]
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "not_run"
    assert result["bindings"]["candidate_sha256"] is None
    assert result["bindings"]["edit_manifest_sha256"] is None
    assert result["bindings"]["compliance_record_sha256"] is None
    assert result["bindings"]["behaviour_proof_sha256"] is None


def test_strategy_error_maps_only_to_strategy_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job, strategy, root = _make_job(tmp_path / "engine-fail")

    def fail(*args, **kwargs):
        raise s1_engine.StrategyError("free-form message is not a typed unsupported code")

    monkeypatch.setattr(s1_service.s1_engine, "apply_strategy", fail)
    monkeypatch.setattr(
        s1_service.contract_compliance,
        "check_candidate",
        lambda **kwargs: pytest.fail("compliance must not run after engine failure"),
    )
    monkeypatch.setattr(
        s1_service.behaviour,
        "run_s1_behaviour_check",
        lambda **kwargs: pytest.fail("behaviour must not run after engine failure"),
    )
    result = s1_service.execute_s1_job(job, strategy, root=root)
    assert result["verdict_reason_codes"] == ["strategy_failed"]
    assert result["execution"]["status"] == "failed"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "not_run"


def test_successful_engine_without_candidate_is_candidate_generation_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job, strategy, root = _make_job(tmp_path / "no-candidate")
    monkeypatch.setattr(
        s1_service.s1_engine, "apply_strategy", lambda *args, **kwargs: {"status": "applied"}
    )
    monkeypatch.setattr(
        s1_service.contract_compliance,
        "check_candidate",
        lambda **kwargs: pytest.fail("compliance must not run without candidate evidence"),
    )
    monkeypatch.setattr(
        s1_service.behaviour,
        "run_s1_behaviour_check",
        lambda **kwargs: pytest.fail("behaviour must not run without candidate evidence"),
    )
    result = s1_service.execute_s1_job(job, strategy, root=root)
    assert result["verdict_reason_codes"] == ["candidate_generation_failed"]
    assert result["execution"]["status"] == "failed"


def test_real_engine_and_compliance_with_test_double_guest_backend(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    job, strategy, root = _make_job(tmp_path / "e2e")
    backend = _FakeBackend()
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend)

    result = s1_service.execute_s1_job(job, strategy, root=root, out_dir=tmp_path / "out")

    assert result["execution"]["status"] == "completed"
    assert result["bindings"]["candidate_sha256"]
    assert result["bindings"]["edit_manifest_sha256"]
    assert result["proofs"]["compliance"]["checker"] == contract_compliance.CHECKER_ID
    assert result["proofs"]["compliance"]["status"] == "passed"
    assert result["proofs"]["behaviour"]["status"] == "passed"
    assert result["bindings"]["compliance_record_sha256"]
    assert result["bindings"]["behaviour_proof_sha256"]
    assert result["claim_status"] == "verified"
    assert result["verdict_reason_codes"] == ["candidate_generated", "both_proofs_passed"]
    assert len(backend.sessions) == 2
    assert all(session.closed for session in backend.sessions)
