"""WS2b verify-side behaviour proof tests (exit-code oracle, no real guest)."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
from pathlib import Path

from pipeline.verify import behaviour
from schemas.ws2b0_semantics import (
    case_canonical_sha,
    case_set_sha,
    validate_input_context_semantics,
)
from schemas.ws2b0_semantics import (
    context_sha as semantic_context_sha,
)

ROOT = Path(__file__).resolve().parents[2]
JOB_ID = "tsk_0123456789abcdef"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _elf(entry: int = 0x401000) -> bytes:
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 62, 1, entry, 0, 0, 0, 64, 56, 0, 64, 0, 0)


def _put(root: Path, data: bytes) -> tuple[str, str, int]:
    sha = _sha(data)
    path = root / "var/artifacts/sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha, "var/artifacts/sha256/" + sha, len(data)


def _strategy() -> dict:
    return {
        "schema_version": 1,
        "strategy_id": "behaviour-test",
        "strategy_version": "1.0.0",
        "preconditions": {"defect_class": "null-pointer-dereference"},
        "guard": {
            "site": "defect_site",
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "destination"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [{"action": "skip_site"}],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {
            "author": "model",
            "model": "deepseek-flash",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
    }


def _make_state(tmp_path: Path, *, expectation_invalid: int | None = 1) -> dict:
    root = tmp_path / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    original = _elf(0x401000)
    candidate = _elf(0x401001)
    binary_sha, binary_ref, binary_size = _put(root, original)
    stdin_raw = b"\x00\xffstdin\n"
    stdin_sha, stdin_ref, stdin_size = _put(root, stdin_raw)
    r1_sha, r1_ref, r1_size = _put(root, b'{"case":"one"}')
    r2_sha, r2_ref, r2_size = _put(root, b'{"case":"two"}')
    cases = []
    for index, (case_id, argv, raw) in enumerate(
        (
            ("valid-default", ["prog", "A"], (r1_sha, r1_ref, r1_size)),
            ("invalid-null", ["prog", "A" * 64], (r2_sha, r2_ref, r2_size)),
        )
    ):
        record = {
            "case_id": case_id,
            "kind": "valid_regression" if index == 0 else "invalid_poc",
            "validation_status": "valid",
            "input": {
                "argv": argv,
                "stdin_artifact_ref": stdin_ref if index == 1 else None,
                "stdin_sha256": stdin_sha if index == 1 else None,
                "stdin_size": stdin_size if index == 1 else None,
                "env": {"CASE": case_id},
            },
            "expectation": {"exit_code": 0 if index == 0 else expectation_invalid},
            "raw_artifact": {"artifact_ref": raw[1], "size": raw[2], "sha256": raw[0]},
            "canonical_sha256": "",
        }
        record["canonical_sha256"] = case_canonical_sha(record)
        cases.append(record)
    set_sha = case_set_sha(cases)
    contract = {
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
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 128},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {"valid_behavior": "v", "invalid_behavior": "i"},
        "site_binding": {
            "address": "0x401194",
            "instruction_hex": "488b00",
            "target": "load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["behaviour test"],
        },
        "criteria_source": {"kind": "documented_process", "reference": "behaviour test"},
    }
    c_sha, c_ref, c_size = _put(root, json.dumps(contract).encode())
    s_sha, s_ref, s_size = _put(root, json.dumps(_strategy()).encode())
    context = {
        "schema_version": "S1InputContextV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": binary_ref,
            "original_name": "prog.elf",
            "size": binary_size,
            "sha256": binary_sha,
        },
        "cases": {
            "case_set_sha256": set_sha,
            "valid_case_ids": [c["case_id"] for c in cases],
            "records": cases,
        },
        "contract": {
            "artifact_ref": c_ref,
            "size": c_size,
            "sha256": c_sha,
            "schema": "RepairContractV1",
            "contract_id": contract["contract_id"],
            "defect_class": contract["defect_class"],
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
        },
        "strategy": {
            "artifact_ref": s_ref,
            "size": s_size,
            "sha256": s_sha,
            "schema": "StrategyArtifactV1",
        },
        "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
        "provenance": {
            "job_request_fingerprint": "7" * 64,
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
            "contract_sha256": c_sha,
            "strategy_sha256": s_sha,
        },
    }
    assert validate_input_context_semantics(context) == []
    candidate_path = root / "var" / "executions" / "candidate.elf"
    candidate_path.parent.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    return {
        "root": root,
        "context": context,
        "candidate_path": candidate_path,
        "candidate_sha": _sha(candidate),
        "original": original,
        "candidate": candidate,
        "ctx_sha": semantic_context_sha(context),
    }


def _attested_env(snapshot_id: str, **overrides) -> dict:
    env = {
        "snapshot_id": snapshot_id,
        "image_digest": "sha256:" + "a" * 64,
        "kernel": "6.18.0-test",
        "runtime": "python3.11",
        "runner_version": "s1-guest-runner-1",
        "process_isolation": "cgroup_v2",
        "fresh_snapshot": True,
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
    }
    env.update(overrides)
    return env


class _FakeSession:
    def __init__(self, backend: _FakeBackend, snapshot_id: str, environment: dict) -> None:
        self.backend = backend
        self.snapshot_id = snapshot_id
        self.environment = environment
        self.files: dict[str, bytes] = {}
        self.closed = False

    def copy_in(self, source: Path, destination: str) -> None:
        self.files[destination] = Path(source).read_bytes()

    def run(self, argv: list[str], *, timeout: float):
        input_path = argv[argv.index("--s1-input") + 1]
        elf_path = argv[argv.index("--elf") + 1]
        out_path = argv[argv.index("--out") + 1]
        spec = json.loads(self.files[input_path])
        side = spec["side"]
        default = (
            {"valid-default": 0, "invalid-null": 1}
            if side == "candidate"
            else {"valid-default": 0, "invalid-null": -11}
        )
        exit_codes = dict(default)
        exit_codes.update(self.backend.exit_codes.get(side, {}))
        timed_out_map = self.backend.timed_out.get(side, {})
        observations = {
            "schema_version": "S1GuestObservationsV1",
            "side": side,
            "context_sha256": spec["context_sha256"],
            "binary": {"path": "vuln.elf", "sha256": _sha(self.files[elf_path])},
            "environment": {"env_policy": "explicit_only", "kernel": "6.18.0-test"},
            "started_at": "2026-12-16T00:00:00Z",
            "cases": [],
        }
        for case in spec["cases"]:
            code = exit_codes.get(case["case_id"])
            timed_out = bool(timed_out_map.get(case["case_id"], False))
            if timed_out:
                code = None
            signal = None
            if isinstance(code, int) and code < 0:
                signal = "SIGSEGV" if code == -11 else f"SIG{-code}"
            observations["cases"].append(
                {
                    "case_id": case["case_id"],
                    "argv": case["argv"],
                    "argv_sha256": behaviour._sha_obj(case["argv"]),
                    "env_sha256": behaviour._sha_obj(case["env"]),
                    "env_keys": sorted(case["env"]),
                    "stdin_sha256": case["stdin_sha256"],
                    "exit_code": code,
                    "signal": signal,
                    "stdout_b64": base64.b64encode(
                        f"stdout-{side}-{case['case_id']}".encode()
                    ).decode("ascii"),
                    "stderr_b64": "",
                    "duration_ms": 1,
                    "timed_out": timed_out,
                }
            )
        if self.backend.mutate_observation is not None:
            observations = self.backend.mutate_observation(side, observations)
        if self.backend.drop_case:
            observations["cases"] = observations["cases"][:-1]
        self.files[out_path] = json.dumps(observations).encode("utf-8")

        class _Result:
            returncode = 0
            stdout = ""
            stderr = ""

        return _Result()

    def copy_out(self, source: str, destination: Path) -> None:
        Path(destination).write_bytes(self.files[source])

    def close(self) -> None:
        self.closed = True


class _FakeBackend:
    def __init__(
        self,
        *,
        same_snapshot: bool = False,
        env_overrides=None,
        exit_codes=None,
        timed_out=None,
        drop_case: bool = False,
        mutate_observation=None,
    ) -> None:
        self.sessions: dict[str, _FakeSession] = {}
        self.provisions: list[str] = []
        self.same_snapshot = same_snapshot
        self.env_overrides = env_overrides or {}
        self.exit_codes = exit_codes or {}
        self.timed_out = timed_out or {}
        self.drop_case = drop_case
        self.mutate_observation = mutate_observation
        self._counter = 0

    def provision(self, *, side: str) -> _FakeSession:
        self.provisions.append(side)
        self._counter += 1
        snapshot_id = "snap-shared" if self.same_snapshot else f"snap-{side}-{self._counter}"
        env = _attested_env(snapshot_id, **self.env_overrides.get(side, {}))
        session = _FakeSession(self, snapshot_id, env)
        self.sessions[side] = session
        return session


def _run(state: dict, tmp_path: Path, monkeypatch, backend) -> dict:
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend)
    return behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "out",
    )


def test_exit_code_oracle_passed_with_declared_scope(tmp_path: Path, monkeypatch) -> None:
    state = _make_state(tmp_path)
    backend = _FakeBackend()
    proof = _run(state, tmp_path, monkeypatch, backend)
    assert proof["status"] == "passed"
    assert proof["schema_version"] == "BehaviourProofV1"
    assert proof["checker"] == "behaviour@ws2b-verify-1"
    assert proof["failed"] == []
    scope = proof["scope"]
    assert scope["oracle"] == "candidate_exit_code_only"
    assert scope["checks_candidate_exit_code"] is True
    assert scope["checks_candidate_stdout"] is False
    assert scope["checks_candidate_stderr"] is False
    assert scope["general_equivalence"] is False
    assert backend.provisions == ["original", "candidate"]
    b = proof["bindings"]
    assert b["context_sha256"] == state["ctx_sha"]
    assert b["binary_sha256"] == _sha(state["original"])
    assert b["candidate_sha256"] == _sha(state["candidate"])
    for key in (
        "contract_sha256",
        "case_set_sha256",
        "strategy_sha256",
        "guest_record_sha256",
        "environment_sha256",
        "original_observations_sha256",
        "candidate_observations_sha256",
        "case_plan_sha256",
        "runner_script_sha256",
    ):
        assert b[key], key
    results = {item["case_id"]: item for item in proof["case_results"]}
    assert results["valid-default"]["candidate_exit_code"] == 0
    assert results["invalid-null"]["candidate_exit_code"] == 1
    assert results["invalid-null"]["original_signal"] == "SIGSEGV"
    assert results["invalid-null"]["passed"] is True
    proof_file = tmp_path / "out" / "behaviour-proof.json"
    assert proof_file.is_file()
    assert json.loads(proof_file.read_text(encoding="utf-8")) == proof


def test_candidate_exit_signal_timeout_failures(tmp_path: Path, monkeypatch) -> None:
    # Wrong candidate exit code.
    state = _make_state(tmp_path / "exit")
    proof = _run(
        state,
        tmp_path / "exit",
        monkeypatch,
        _FakeBackend(exit_codes={"candidate": {"invalid-null": 2}}),
    )
    assert proof["status"] == "failed"
    assert "case:invalid-null:candidate_exit_code" in proof["failed"]
    # Candidate terminated by signal.
    state = _make_state(tmp_path / "signal")
    proof = _run(
        state,
        tmp_path / "signal",
        monkeypatch,
        _FakeBackend(exit_codes={"candidate": {"invalid-null": -11}}),
    )
    assert proof["status"] == "failed"
    assert "case:invalid-null:candidate_no_signal" in proof["failed"]
    # Candidate times out (even with exit code otherwise expected).
    state = _make_state(tmp_path / "timeout")
    proof = _run(
        state,
        tmp_path / "timeout",
        monkeypatch,
        _FakeBackend(timed_out={"candidate": {"valid-default": True}}),
    )
    assert proof["status"] == "failed"
    assert "case:valid-default:candidate_no_timeout" in proof["failed"]


def test_original_signal_is_recorded_not_judged(tmp_path: Path, monkeypatch) -> None:
    # The fake backend runs the invalid case as SIGSEGV on the original side;
    # this is recorded in case_results and does not fail the proof.
    state = _make_state(tmp_path)
    proof = _run(state, tmp_path, monkeypatch, _FakeBackend())
    assert proof["status"] == "passed"
    item = next(c for c in proof["case_results"] if c["case_id"] == "invalid-null")
    assert item["original_signal"] == "SIGSEGV"
    assert item["original_exit_code"] == -11
    assert item["candidate_signal"] is None
    assert item["candidate_exit_code"] == 1


def test_not_run_and_input_integrity_fail_closed(tmp_path: Path, monkeypatch) -> None:
    state = _make_state(tmp_path / "nobackend")
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: None)
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "nobackend/out",
    )
    assert proof["status"] == "not_run"
    assert "guest_backend_unavailable" in proof["reasons"]
    assert proof["bindings"]["guest_record_sha256"] is None
    # Missing candidate -> not_run.
    state = _make_state(tmp_path / "missing")
    proof = _run(state, tmp_path / "missing", monkeypatch, _FakeBackend())
    assert proof["status"] == "passed"
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=tmp_path / "nope.elf",
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "missing/out2",
    )
    assert proof["status"] == "not_run"
    assert any(r.startswith("input_missing") for r in proof["reasons"])
    # Tampered candidate hash -> not_run (verifier/input failure, not rejected).
    state = _make_state(tmp_path / "cand")
    backend = _FakeBackend()
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend)
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256="0" * 64,
        artifact_root=state["root"],
        out_dir=tmp_path / "cand/out",
    )
    assert proof["status"] == "not_run"
    assert any(r.startswith("input_invalid") for r in proof["reasons"])
    assert "inputs_independently_validated" in proof["failed"]
    assert backend.provisions == []
    # Candidate path symlink inside root -> rejected before guest.
    state = _make_state(tmp_path / "symlink")
    link = state["root"] / "candidate-link.elf"
    link.symlink_to(state["candidate_path"])
    backend = _FakeBackend()
    monkeypatch.setattr(behaviour, "_resolve_backend", lambda: backend)
    proof = behaviour.run_s1_behaviour_check(
        context=state["context"],
        candidate_path=link,
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "symlink/out",
    )
    assert proof["status"] == "not_run"
    assert any(r.startswith("input_invalid") for r in proof["reasons"])
    assert backend.provisions == []
    # Tampered raw case artifact -> failed (inputs independently validated).
    state = _make_state(tmp_path / "raw")
    raw_ref = state["context"]["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    (state["root"] / raw_ref).write_bytes(b"tampered")
    backend = _FakeBackend()
    proof = _run(state, tmp_path / "raw", monkeypatch, backend)
    assert proof["status"] == "not_run"
    assert "inputs_independently_validated" in proof["failed"]
    assert backend.provisions == []
    # Invalid contract (forbid_wx relaxed) -> failed.
    state = _make_state(tmp_path / "contract")
    c_path = state["root"] / state["context"]["contract"]["artifact_ref"]
    contract = json.loads(c_path.read_text(encoding="utf-8"))
    contract["repair_policy"]["segment_permissions"]["forbid_wx"] = False
    data = json.dumps(contract).encode()
    # Re-point context at the relaxed contract with matching hashes so the
    # failure must come from schema/semantic validation, not hash mismatch.
    c_sha, c_ref, c_size = _put(state["root"], data)
    state["context"]["contract"].update({"artifact_ref": c_ref, "size": c_size, "sha256": c_sha})
    state["context"]["provenance"]["contract_sha256"] = c_sha
    backend = _FakeBackend()
    proof = _run(state, tmp_path / "contract", monkeypatch, backend)
    assert proof["status"] == "not_run"
    assert "inputs_independently_validated" in proof["failed"]
    assert backend.provisions == []


def test_isolation_coverage_and_observation_negatives(tmp_path: Path, monkeypatch) -> None:
    # Guest isolation failure is infrastructure, not candidate failure: not_run.
    state = _make_state(tmp_path / "iso")
    proof = _run(
        state,
        tmp_path / "iso",
        monkeypatch,
        _FakeBackend(env_overrides={"original": {"network_disabled": False}}),
    )
    assert proof["status"] == "not_run"
    assert "guest_execution_completed" in proof["failed"]
    assert any(r.startswith("guest_error") for r in proof["reasons"])
    # Reused snapshot -> guest failure, not_run (never rejected).
    state = _make_state(tmp_path / "reuse")
    proof = _run(state, tmp_path / "reuse", monkeypatch, _FakeBackend(same_snapshot=True))
    assert proof["status"] == "not_run"
    # Dropped case observation -> not_run coverage failure.
    state = _make_state(tmp_path / "drop")
    proof = _run(state, tmp_path / "drop", monkeypatch, _FakeBackend(drop_case=True))
    assert proof["status"] == "not_run"

    # Wrong argv hash in candidate observation -> failed frozen-input binding.
    def mutate(side: str, payload: dict) -> dict:
        if side == "candidate":
            payload["cases"][0]["argv_sha256"] = "0" * 64
        return payload

    state = _make_state(tmp_path / "argv")
    proof = _run(state, tmp_path / "argv", monkeypatch, _FakeBackend(mutate_observation=mutate))
    assert proof["status"] == "not_run"
    assert "observations_match_frozen_input_hashes" in proof["failed"]

    # Guest declares a verdict field -> failed structure/record checks.
    def add_verdict(side: str, payload: dict) -> dict:
        payload["verdict"] = "passed"
        return payload

    state = _make_state(tmp_path / "verdict")
    proof = _run(
        state, tmp_path / "verdict", monkeypatch, _FakeBackend(mutate_observation=add_verdict)
    )
    assert proof["status"] == "not_run"
    assert "candidate_observations_structure" in proof["failed"]


def test_unsupported_expectation_is_not_run_never_passed(tmp_path: Path, monkeypatch) -> None:
    state = _make_state(tmp_path, expectation_invalid=None)
    backend = _FakeBackend()
    proof = _run(state, tmp_path, monkeypatch, backend)
    assert proof["status"] == "not_run"
    assert any("unsupported_expectation" in r for r in proof["reasons"])
    assert backend.provisions == []
