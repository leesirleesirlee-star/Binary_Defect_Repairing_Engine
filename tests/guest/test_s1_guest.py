"""WS2b guest prerequisite tests: raw S1 observation runner and orchestrator.

No real ELF is executed and no guest backend is contacted: the disposable
backend is a test double that simulates copy_in/run/copy_out. Helper tests for
guest/run_cases.py use /bin/cat, /usr/bin/printenv and /bin/true only to check
raw stdin bytes and explicit environment passing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lima_test_support import build_attestation_for_record  # noqa: E402

from guest import attestation as guest_attestation  # noqa: E402
from guest import run_cases, s1_guest  # noqa: E402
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


def _make_state(tmp_path: Path) -> dict:
    root = tmp_path / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    original = _elf(0x401000)
    candidate = _elf(0x401001)
    binary_sha, binary_ref, binary_size = _put(root, original)
    stdin_raw = b"\x00\xff\xfeabc\n\x00"
    stdin_sha, stdin_ref, stdin_size = _put(root, stdin_raw)
    raw1 = b'{"case":"one"}'
    raw2 = b'{"case":"two"}'
    r1_sha, r1_ref, r1_size = _put(root, raw1)
    r2_sha, r2_ref, r2_size = _put(root, raw2)
    cases = []
    for index, (case_id, argv, env, raw) in enumerate(
        (
            ("valid-default", ["prog", "A"], {"ONLY": "one"}, (r1_sha, r1_ref, r1_size)),
            ("invalid-null", ["prog", "A" * 64], {"B": "2", "A": "1"}, (r2_sha, r2_ref, r2_size)),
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
                "env": env,
            },
            "expectation": {"exit_code": 0},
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
            "evidence": ["guest test"],
        },
        "criteria_source": {"kind": "documented_process", "reference": "guest test"},
    }
    c_sha, c_ref, c_size = _put(root, json.dumps(contract).encode())
    s_sha, s_ref, s_size = _put(root, b'{"strategy":"frozen"}')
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
    candidate_path = tmp_path / "candidate.elf"
    candidate_path.write_bytes(candidate)
    return {
        "root": root,
        "context": context,
        "candidate_path": candidate_path,
        "candidate_sha": _sha(candidate),
        "original": original,
        "candidate": candidate,
        "stdin_raw": stdin_raw,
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
    def __init__(self, *, snapshot_id: str, environment: dict) -> None:
        self.snapshot_id = snapshot_id
        self.environment = environment
        self.files: dict[str, bytes] = {}
        self.calls: list[list[str]] = []
        self.closed = False

    def copy_in(self, source: Path, destination: str) -> None:
        self.files[destination] = Path(source).read_bytes()

    def run(self, argv: list[str], *, timeout: float):
        self.calls.append(list(argv))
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
                    "argv_sha256": "0" * 64,
                    "env_sha256": "1" * 64,
                    "env_keys": sorted(case["env"]),
                    "stdin_sha256": case["stdin_sha256"],
                    "exit_code": 0,
                    "signal": None,
                    "stdout_b64": base64.b64encode(b"raw\x00out").decode("ascii"),
                    "stderr_b64": "",
                    "duration_ms": 1,
                    "timed_out": False,
                }
                for case in spec["cases"]
            ],
        }
        self.files[out_path] = (json.dumps(observations, indent=2) + "\n").encode("utf-8")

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
        run_returns: int = 0,
        drop_case: bool = False,
    ) -> None:
        self.sessions: dict[str, _FakeSession] = {}
        self.provisions: list[str] = []
        self.same_snapshot = same_snapshot
        self.env_overrides = env_overrides or {}
        self.run_returns = run_returns
        self.drop_case = drop_case
        self._counter = 0

    def provision(self, *, side: str) -> _FakeSession:
        self.provisions.append(side)
        self._counter += 1
        snapshot_id = "snap-shared" if self.same_snapshot else f"snap-{side}-{self._counter}"
        overrides = dict(self.env_overrides.get(side, {}))
        env = _attested_env(snapshot_id, **overrides)
        session = _FakeSession(snapshot_id=snapshot_id, environment=env)
        if self.drop_case:
            original_run = session.run

            def run(argv, *, timeout):
                result = original_run(argv, timeout=timeout)
                out_path = argv[argv.index("--out") + 1]
                payload = json.loads(session.files[out_path])
                payload["cases"] = payload["cases"][:-1]
                session.files[out_path] = json.dumps(payload).encode()
                return result

            session.run = run  # type: ignore[method-assign]
        if self.run_returns != 0:

            def failing_run(argv, *, timeout):
                class _Result:
                    returncode = self.run_returns
                    stdout = ""
                    stderr = "runner boom"

                return _Result()

            session.run = failing_run  # type: ignore[method-assign]
        self.sessions[side] = session
        return session


def _run(state: dict, tmp_path: Path, backend: _FakeBackend, **kwargs) -> dict:
    return s1_guest.run_s1_observations(
        context=state["context"],
        candidate_path=state["candidate_path"],
        candidate_sha256=state["candidate_sha"],
        artifact_root=state["root"],
        out_dir=tmp_path / "out",
        backend=backend,
        **kwargs,
    )


def test_s1_guest_runs_two_fresh_snapshots_and_emits_raw_observations(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    backend = _FakeBackend()
    record = _run(state, tmp_path, backend)
    assert record["schema_version"] == "S1GuestRecordV1"
    assert record["context_sha256"] == state["ctx_sha"]
    assert record["binary_sha256"] == _sha(state["original"])
    assert record["candidate_sha256"] == _sha(state["candidate"])
    assert record["host_executed"] is False
    assert record["verdict"] is None
    assert record["defines_verdict"] is False
    assert backend.provisions == ["original", "candidate"]
    assert backend.sessions["original"].closed and backend.sessions["candidate"].closed
    assert "snapshot_id" in record["environment"]["sessions"]["original"]
    orig_snap = record["environment"]["sessions"]["original"]["snapshot_id"]
    cand_snap = record["environment"]["sessions"]["candidate"]["snapshot_id"]
    assert orig_snap != cand_snap
    assert record["environment"]["network_disabled"] is True
    assert record["environment"]["credentials_isolated"] is True
    assert record["environment"]["host_mounts"] is False
    for side in ("original", "candidate"):
        obs_path = Path(record["observations"][side]["path"])
        assert obs_path.is_file()
        assert _sha(obs_path.read_bytes()) == record["observations"][side]["sha256"]
        payload = json.loads(obs_path.read_text(encoding="utf-8"))
        assert payload["schema_version"] == "S1GuestObservationsV1"
        assert payload["side"] == side
        assert "verdict" not in payload and "passed" not in payload
        assert [c["case_id"] for c in payload["cases"]] == ["valid-default", "invalid-null"]
    # Guest input manifests and raw stdin were copied; candidate binary is candidate.
    orig = backend.sessions["original"]
    cand = backend.sessions["candidate"]
    original_elf = [v for k, v in orig.files.items() if k.endswith("/vuln.elf")][0]
    candidate_elf = [v for k, v in cand.files.items() if k.endswith("/vuln.elf")][0]
    assert original_elf == state["original"]
    assert candidate_elf == state["candidate"]
    stdin_files = [v for k, v in cand.files.items() if k.endswith("/stdin/stdin-1.bin")]
    assert len(stdin_files) == 1 and stdin_files[0] == state["stdin_raw"]
    assert b"raw\x00out" in base64.b64decode(
        json.loads(Path(record["observations"]["candidate"]["path"]).read_text(encoding="utf-8"))[
            "cases"
        ][0]["stdout_b64"]
    )
    assert record["runner_script_sha256"] == _sha((ROOT / "guest/run_cases.py").read_bytes())


def test_isolation_attestation_is_required(tmp_path: Path) -> None:
    cases = [
        ({"original": {"fresh_snapshot": False}}, "isolation_unattested"),
        ({"original": {"network_disabled": False}}, "isolation_unattested"),
        ({"original": {"credentials_isolated": False}}, "isolation_unattested"),
        ({"original": {"host_mounts": True}}, "isolation_unattested"),
        ({"original": {"image_digest": ""}}, "isolation_unattested"),
        ({"candidate": {"network_disabled": False}}, "isolation_unattested"),
    ]
    for index, (overrides, code) in enumerate(cases):
        state = _make_state(tmp_path / f"case{index}")
        backend = _FakeBackend(env_overrides=overrides)
        with pytest.raises(s1_guest.S1GuestError) as exc:
            _run(state, tmp_path / f"case{index}", backend)
        assert exc.value.code == code, (overrides, exc.value.code)
    # Same snapshot id reused for both sides -> snapshot_reused.
    state = _make_state(tmp_path / "reuse")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "reuse", _FakeBackend(same_snapshot=True))
    assert exc.value.code == "snapshot_reused"
    # Shared environment differs between sides -> environment_mismatch.
    state = _make_state(tmp_path / "env")
    backend = _FakeBackend(env_overrides={"candidate": {"kernel": "different"}})
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "env", backend)
    assert exc.value.code == "environment_mismatch"


def test_input_integrity_and_observation_coverage_fail_closed(tmp_path: Path) -> None:
    state = _make_state(tmp_path / "sha")
    backend = _FakeBackend()
    with pytest.raises(s1_guest.S1GuestError) as exc:
        s1_guest.run_s1_observations(
            context=state["context"],
            candidate_path=state["candidate_path"],
            candidate_sha256="0" * 64,
            artifact_root=state["root"],
            out_dir=tmp_path / "sha/out",
            backend=backend,
        )
    assert exc.value.code == "input_integrity"
    # Tampered raw case artifact at the content-addressed path.
    state = _make_state(tmp_path / "raw")
    raw_ref = state["context"]["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    (state["root"] / raw_ref).write_bytes(b"tampered")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "raw", _FakeBackend())
    assert exc.value.code == "input_integrity"
    # Missing stdin artifact.
    state = _make_state(tmp_path / "stdin")
    stdin_ref = state["context"]["cases"]["records"][1]["input"]["stdin_artifact_ref"]
    (state["root"] / stdin_ref).unlink()
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "stdin", _FakeBackend())
    assert exc.value.code == "input_integrity"
    # No frozen strategy -> input_invalid.
    state = _make_state(tmp_path / "nostrat")
    bad = json.loads(json.dumps(state["context"]))
    bad["strategy"] = None
    bad["provenance"]["strategy_sha256"] = None
    with pytest.raises(s1_guest.S1GuestError) as exc:
        s1_guest.run_s1_observations(
            context=bad,
            candidate_path=state["candidate_path"],
            candidate_sha256=state["candidate_sha"],
            artifact_root=state["root"],
            out_dir=tmp_path / "nostrat/out",
            backend=_FakeBackend(),
        )
    assert exc.value.code == "input_invalid"
    # Guest runner dropped a case -> invalid coverage, never accepted.
    state = _make_state(tmp_path / "cover")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "cover", _FakeBackend(drop_case=True))
    assert exc.value.code == "guest_observations_invalid"
    # Guest runner non-zero -> guest_command_failed.
    state = _make_state(tmp_path / "fail")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path / "fail", _FakeBackend(run_returns=1))
    assert exc.value.code == "guest_command_failed"


def test_guest_runner_raw_stdin_bytes_and_explicit_env(tmp_path: Path) -> None:
    cat = shutil.which("cat") or "/bin/cat"
    printenv = shutil.which("printenv") or "/usr/bin/printenv"
    raw = b"\x00\xff\xfe raw stdin\n\x01"
    stdin_file = tmp_path / "stdin.bin"
    stdin_file.write_bytes(raw)
    case = {
        "case_id": "raw-stdin",
        "argv": ["-"],
        "env": {},
        "stdin_path": "stdin.bin",
        "stdin_sha256": _sha(raw),
    }
    obs = run_cases._run_one_s1(Path(cat), case, base_dir=tmp_path, timeout=5.0)
    assert base64.b64decode(obs["stdout_b64"]) == raw
    assert obs["stdin_sha256"] == _sha(raw)
    assert obs["exit_code"] == 0 and obs["timed_out"] is False
    # Explicit env only: the variable is passed, host environment is not.
    monkeypatch_env = os_environ_patch("S1_HOST_LEAK", "must-not-leak")
    try:
        env_case = {
            "case_id": "env",
            "argv": ["S1_TEST_VAR"],
            "env": {"S1_TEST_VAR": "explicit value"},
            "stdin_path": None,
            "stdin_sha256": None,
        }
        obs_env = run_cases._run_one_s1(Path(printenv), env_case, base_dir=tmp_path, timeout=5.0)
        assert base64.b64decode(obs_env["stdout_b64"]) == b"explicit value\n"
        host_case = {
            "case_id": "host-leak",
            "argv": ["S1_HOST_LEAK"],
            "env": {},
            "stdin_path": None,
            "stdin_sha256": None,
        }
        obs_host = run_cases._run_one_s1(Path(printenv), host_case, base_dir=tmp_path, timeout=5.0)
        assert obs_host["exit_code"] != 0
        assert base64.b64decode(obs_host["stdout_b64"]) == b""
    finally:
        monkeypatch_env()
    # Path traversal and stdin sha mismatch are rejected.
    with pytest.raises(ValueError):
        run_cases._safe_relative(tmp_path, "../outside")
    bad_case = dict(case, stdin_path="../outside", stdin_sha256="0" * 64)
    with pytest.raises(ValueError):
        run_cases._run_one_s1(Path(cat), bad_case, base_dir=tmp_path, timeout=5.0)
    bad_sha = dict(case, stdin_sha256="0" * 64)
    with pytest.raises(ValueError):
        run_cases._run_one_s1(Path(cat), bad_sha, base_dir=tmp_path, timeout=5.0)


def test_s1_runner_requires_root_and_cleans_case_state(tmp_path: Path) -> None:
    # Production S1 mode must fail closed outside a root guest: the runner
    # needs root to root-own frozen inputs and drop the candidate to nobody.
    old_geteuid = run_cases.os.geteuid
    run_cases.os.geteuid = lambda: 1000
    try:
        with pytest.raises(ValueError, match="requires root"):
            run_cases._run_s1(
                tmp_path / "guest-input.json", tmp_path / "obs.json", tmp_path / "dummy.elf", 1.0
            )
    finally:
        run_cases.os.geteuid = old_geteuid

    # Per-case process group and fresh working directory: a candidate that
    # leaves a background child and files in its cwd cannot leak into the next
    # case, and the background child is killed when the case ends.
    script = tmp_path / "candidate.sh"
    script.write_text(
        "#!/bin/sh\n"
        "if [ -f prior.txt ]; then echo LEAK > leaked.txt; fi\n"
        "touch prior.txt\n"
        "sleep 30 >/dev/null 2>&1 &\n"
        "echo $! > bg.pid\n"
        "exit 0\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    case = {
        "case_id": "state",
        "argv": ["x"],
        "env": {},
        "stdin_path": None,
        "stdin_sha256": None,
    }
    work1 = tmp_path / "work1"
    work2 = tmp_path / "work2"
    obs1 = run_cases._run_one_s1(
        script, case, base_dir=tmp_path, timeout=5.0, sandbox=run_cases._Sandbox(work_dir=work1)
    )
    assert obs1["exit_code"] == 0 and obs1["timed_out"] is False
    assert (work1 / "prior.txt").is_file()
    bg_pid = int((work1 / "bg.pid").read_text(encoding="utf-8").strip())
    import os
    import time

    dead = False
    for _ in range(50):
        try:
            os.kill(bg_pid, 0)
        except ProcessLookupError:
            dead = True
            break
        time.sleep(0.05)
    assert dead, "background child in candidate process group was not killed"
    obs2 = run_cases._run_one_s1(
        script, case, base_dir=tmp_path, timeout=5.0, sandbox=run_cases._Sandbox(work_dir=work2)
    )
    assert obs2["exit_code"] == 0
    assert not (work2 / "leaked.txt").exists()
    assert (work2 / "prior.txt").is_file()


def os_environ_patch(key: str, value: str):
    import os

    old = os.environ.get(key)

    def restore() -> None:
        if old is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = old

    os.environ[key] = value
    return restore


def test_setgroups_failure_prevents_candidate_start(tmp_path: Path) -> None:
    script = tmp_path / "should-not-run.sh"
    marker = tmp_path / "started.txt"
    script.write_text(f"#!/bin/sh\necho started > {marker}\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    cg = tmp_path / "cg"
    cg.mkdir()
    work = tmp_path / "work"
    case = {"case_id": "x", "argv": ["x"], "env": {}, "stdin_path": None, "stdin_sha256": None}
    old_euid = run_cases.os.geteuid
    old_setgroups = run_cases.os.setgroups
    run_cases.os.geteuid = lambda: 0

    def fail_setgroups(_groups):
        raise OSError("setgroups denied")

    run_cases.os.setgroups = fail_setgroups
    try:
        with pytest.raises(ValueError, match="candidate launch failed"):
            run_cases._run_one_s1(
                script,
                case,
                base_dir=tmp_path,
                timeout=5.0,
                sandbox=run_cases._Sandbox(work_dir=work, uid=65534, gid=65534, cgroup_dir=cg),
            )
    finally:
        run_cases.os.geteuid = old_euid
        run_cases.os.setgroups = old_setgroups
    assert not marker.exists()


def test_output_cap_bounds_capture_and_kills_case(tmp_path: Path) -> None:
    script = tmp_path / "flood.sh"
    script.write_text("#!/bin/sh\nhead -c 2097152 /dev/zero\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    case = {"case_id": "flood", "argv": ["x"], "env": {}, "stdin_path": None, "stdin_sha256": None}
    obs = run_cases._run_one_s1(
        script,
        case,
        base_dir=tmp_path,
        timeout=10.0,
        sandbox=run_cases._Sandbox(work_dir=tmp_path / "w"),
    )
    assert obs["output_limit_exceeded"] is True
    assert obs["stdout_truncated"] is True
    assert len(base64.b64decode(obs["stdout_b64"])) <= run_cases.MAX_OUTPUT_BYTES
    assert obs["exit_code"] is None


def test_child_preexec_enters_cgroup_before_dropping_privileges(tmp_path: Path) -> None:
    cg = tmp_path / "cg"
    cg.mkdir()
    calls: list[str] = []
    old = (run_cases.os.setgroups, run_cases.os.setgid, run_cases.os.setuid)
    old_platform = run_cases.sys.platform
    run_cases.os.setgroups = lambda _g: calls.append("setgroups")
    run_cases.os.setgid = lambda _g: calls.append("setgid")
    run_cases.os.setuid = lambda _u: calls.append("setuid")
    # Avoid applying real rlimits to the pytest process on Linux; this test
    # checks cgroup-before-drop ordering only.
    run_cases.sys.platform = "darwin"
    try:
        preexec = run_cases._make_child_preexec(65534, 65534, cg, 2.0)
        preexec()
    finally:
        run_cases.os.setgroups, run_cases.os.setgid, run_cases.os.setuid = old
        run_cases.sys.platform = old_platform
    assert (cg / "cgroup.procs").read_text(encoding="ascii") == str(run_cases.os.getpid())
    assert calls == ["setgroups", "setgid", "setuid"]


def _fake_empty_cgroup_procs_read(monkeypatch, cg_root: Path) -> None:
    """Emulate the kernel-provided empty cgroup.procs in a fake cgroup root.

    A real cgroup v2 directory always exposes cgroup.procs and can be removed
    with rmdir() even though pseudo-files exist. A plain tmp_path directory has
    neither property, so tests that exercise the real cleanup helper against a
    fake hierarchy need this small simulation.
    """
    orig_read = Path.read_text

    def fake_read(self, *args, **kwargs):
        if self.name == "cgroup.procs" and not self.exists():
            if any(parent == cg_root for parent in self.parents):
                return ""
        return orig_read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fake_read)


def test_procs_read_failure_fails_closed_even_when_directory_is_removable(tmp_path: Path) -> None:
    from unittest import mock

    # The directory has no other contents, so an unguarded rmdir() would
    # succeed; a failed cgroup.procs read must still be reported as unclean.
    removable = tmp_path / "removable-cgroup"
    removable.mkdir()
    orig_read = Path.read_text

    def fail_procs_read(self, *args, **kwargs):
        if self.name == "cgroup.procs":
            raise OSError("procs read denied")
        return orig_read(self, *args, **kwargs)

    with mock.patch.object(Path, "read_text", fail_procs_read):
        assert run_cases._kill_cgroup(removable) is False
    # The failed read must not claim success or remove the unconfirmed cgroup.
    assert removable.exists()

    # Control: when the empty state is actually read successfully, the exact
    # same removable directory is cleaned up and confirmed.
    def empty_procs_read(self, *args, **kwargs):
        if self.name == "cgroup.procs":
            return ""
        return orig_read(self, *args, **kwargs)

    with mock.patch.object(Path, "read_text", empty_procs_read):
        assert run_cases._kill_cgroup(removable) is True
    assert not removable.exists()


def test_cgroup_cleanup_failure_and_limits_are_fail_closed(tmp_path: Path, monkeypatch) -> None:
    # A cgroup directory that cannot be emptied must NOT be reported as clean.
    dirty = tmp_path / "dirty-cgroup"
    dirty.mkdir()
    (dirty / "leftover").write_text("x", encoding="utf-8")
    assert run_cases._kill_cgroup(dirty) is False
    empty = tmp_path / "empty-cgroup"
    empty.mkdir()
    _fake_empty_cgroup_procs_read(monkeypatch, tmp_path)
    assert run_cases._kill_cgroup(empty) is True
    # Controller enablement and aggregate limits are explicit file operations.
    cg = tmp_path / "fake-cgroup"
    cg.mkdir()
    (cg / "cgroup.subtree_control").write_text("", encoding="utf-8")
    run_cases._enable_cgroup_controllers(cg)
    assert (cg / "cgroup.subtree_control").read_text(encoding="utf-8") == "+memory +pids +cpu"
    for name in ("memory.max", "pids.max", "cpu.max"):
        (cg / name).write_text("", encoding="utf-8")
    run_cases._apply_cgroup_limits(cg)
    assert (cg / "memory.max").read_text(encoding="ascii") == str(
        run_cases.CHILD_MEMORY_LIMIT_BYTES
    )
    assert (cg / "pids.max").read_text(encoding="ascii") == str(run_cases.CHILD_NPROC_LIMIT)
    assert (cg / "cpu.max").read_text(encoding="ascii") == run_cases.CHILD_CPU_MAX
    # Missing controller/limit files fail closed.
    missing = tmp_path / "missing-limit"
    missing.mkdir()
    with pytest.raises(ValueError, match="limit file missing"):
        run_cases._apply_cgroup_limits(missing)
    with pytest.raises(ValueError, match="subtree_control"):
        run_cases._enable_cgroup_controllers(missing)


def test_cleanup_exception_branches_never_yield_observation(tmp_path: Path, monkeypatch) -> None:
    from pathlib import Path as _Path
    from unittest import mock

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    (dirty / "cgroup.kill").write_text("", encoding="ascii")
    (dirty / "cgroup.procs").write_text("", encoding="ascii")
    (dirty / "leftover").write_text("x", encoding="utf-8")
    orig_write = _Path.write_text
    orig_read = _Path.read_text

    def fail_kill_write(self, *args, **kwargs):
        if self.name == "cgroup.kill":
            raise PermissionError("kill write denied")
        return orig_write(self, *args, **kwargs)

    with mock.patch.object(_Path, "write_text", fail_kill_write):
        assert run_cases._kill_cgroup(dirty) is False

    def fail_procs_read(self, *args, **kwargs):
        if self.name == "cgroup.procs":
            raise OSError("procs read denied")
        return orig_read(self, *args, **kwargs)

    def allow_kill_write(self, *args, **kwargs):
        if self.name == "cgroup.kill":
            return 1
        return orig_write(self, *args, **kwargs)

    with (
        mock.patch.object(_Path, "write_text", allow_kill_write),
        mock.patch.object(_Path, "read_text", fail_procs_read),
    ):
        assert run_cases._kill_cgroup(dirty) is False

    # If cleanup cannot be confirmed, _run_one_s1 raises and returns no
    # observation (never a normal observation for an unclean case).
    script = tmp_path / "ok.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    case = {"case_id": "x", "argv": ["x"], "env": {}, "stdin_path": None, "stdin_sha256": None}
    monkeypatch.setattr(run_cases, "_kill_cgroup", lambda _d: False)
    with pytest.raises(RuntimeError, match="cleanup could not be confirmed"):
        run_cases._run_one_s1(
            script,
            case,
            base_dir=tmp_path,
            timeout=5.0,
            sandbox=run_cases._Sandbox(work_dir=tmp_path / "w"),
        )


def test_cgroup_init_failure_leaves_no_hierarchy(tmp_path: Path, monkeypatch) -> None:
    cg_root = tmp_path / "cg"
    cg_root.mkdir()
    (cg_root / "cgroup.controllers").write_text("memory pids cpu", encoding="ascii")
    (cg_root / "cgroup.subtree_control").write_text("", encoding="ascii")
    base = tmp_path / "guest"
    base.mkdir()
    elf = base / "vuln.elf"
    elf.write_bytes(b"\x7fELF-not-executed")
    spec = {
        "schema_version": "S1GuestInputV1",
        "side": "original",
        "context_sha256": "c" * 64,
        "binary_sha256": _sha(elf.read_bytes()),
        "cases": [
            {"case_id": "c", "argv": ["x"], "env": {}, "stdin_path": None, "stdin_sha256": None}
        ],
    }
    inp = base / "guest-input.json"
    inp.write_text(json.dumps(spec), encoding="utf-8")
    monkeypatch.setattr(run_cases, "CGROUP_ROOT", cg_root)
    monkeypatch.setattr(run_cases.os, "geteuid", lambda: 0)
    monkeypatch.setattr(run_cases.os, "chown", lambda *a: None)
    monkeypatch.setattr(run_cases, "_cgroup_available", lambda: True)
    _fake_empty_cgroup_procs_read(monkeypatch, cg_root)
    orig = run_cases._enable_cgroup_controllers
    calls = {"n": 0}

    def flaky(d):
        calls["n"] += 1
        if calls["n"] == 2:
            raise ValueError("controller enable failed")
        return orig(d)

    monkeypatch.setattr(run_cases, "_enable_cgroup_controllers", flaky)
    with pytest.raises(ValueError, match="controller enable failed"):
        run_cases._run_s1(inp, tmp_path / "out.json", elf, 2.0)
    assert not list(cg_root.glob("binaryrepair-s1-*"))


def test_case_quota_setup_failure_cleans_child_and_parent_cgroups(
    tmp_path: Path, monkeypatch
) -> None:
    cg_root = tmp_path / "cg"
    cg_root.mkdir()
    (cg_root / "cgroup.controllers").write_text("memory pids cpu", encoding="ascii")
    (cg_root / "cgroup.subtree_control").write_text("", encoding="ascii")
    base = tmp_path / "guest"
    base.mkdir()
    elf = base / "vuln.elf"
    elf.write_bytes(b"\x7fELF-not-executed")
    spec = {
        "schema_version": "S1GuestInputV1",
        "side": "original",
        "context_sha256": "c" * 64,
        "binary_sha256": _sha(elf.read_bytes()),
        "cases": [
            {"case_id": "c", "argv": ["x"], "env": {}, "stdin_path": None, "stdin_sha256": None}
        ],
    }
    inp = base / "guest-input.json"
    inp.write_text(json.dumps(spec), encoding="utf-8")
    monkeypatch.setattr(run_cases, "CGROUP_ROOT", cg_root)
    monkeypatch.setattr(run_cases.os, "geteuid", lambda: 0)
    monkeypatch.setattr(run_cases.os, "chown", lambda *a: None)
    monkeypatch.setattr(run_cases, "_cgroup_available", lambda: True)
    _fake_empty_cgroup_procs_read(monkeypatch, cg_root)
    # The real kernel creates subtree_control/procs files on mkdir; the fake
    # hierarchy only needs controller enablement to succeed for this test.
    monkeypatch.setattr(run_cases, "_enable_cgroup_controllers", lambda _d: None)
    failed_dirs: list[Path] = []

    def fail_limits(case_cgroup: Path) -> None:
        # GUEST-02: inject failure AFTER case_cgroup.mkdir() and inside the
        # quota initialization step, not merely during controller enablement.
        failed_dirs.append(case_cgroup)
        raise ValueError("injected case quota setup failure")

    monkeypatch.setattr(run_cases, "_apply_cgroup_limits", fail_limits)
    with pytest.raises(ValueError, match="injected case quota setup failure"):
        run_cases._run_s1(inp, tmp_path / "out.json", elf, 2.0)
    assert len(failed_dirs) == 1
    case_cgroup = failed_dirs[0]
    run_cgroup = case_cgroup.parent
    assert case_cgroup.name == "case-0"
    assert run_cgroup.name.startswith("binaryrepair-s1-")
    assert not case_cgroup.exists(), "case child cgroup was not removed"
    assert not run_cgroup.exists(), "parent run cgroup was not removed"
    assert not list(cg_root.glob("binaryrepair-s1-*"))
    assert not (tmp_path / "out.json").exists()


TEST_ATTESTATION_KEY = b"unit-test-orchestrator-key-0123456789"
TEST_ATTESTATION_KEY_ID = "test-key-1"


class _AttestingBackend(_FakeBackend):
    """Fake backend with the optional build/verify attestation hook."""

    def __init__(
        self,
        *,
        tamper: str | None = None,
        verifier_mode: str = "ok",
        build_mode: str = "ok",
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.tamper = tamper
        self.verifier_mode = verifier_mode
        self.build_mode = build_mode
        self.attestation_context = None
        self.verified: list[dict] = []

    def build_attestation(self, *, context=None):
        self.attestation_context = context
        if self.build_mode == "raise":
            raise RuntimeError("attestation backend exploded")
        if self.build_mode == "not_dict":
            return ["not", "a", "dict"]
        record = copy.deepcopy(context["record"])
        if self.tamper == "record_binding":
            record["binary_sha256"] = "f" * 64
        att = build_attestation_for_record(
            record,
            key=TEST_ATTESTATION_KEY,
            key_id=TEST_ATTESTATION_KEY_ID,
            case_timeout=context["timeouts"]["case_timeout_seconds"],
            overall_timeout=context["timeouts"]["overall_timeout_seconds"],
        )
        if self.tamper == "signature":
            att["authentication"]["value"] = "0" * 64
        if self.tamper == "structure":
            att["isolation"]["host_mounts"] = True
            att["isolation"]["host_mount_evidence"] = {
                "checked": True,
                "detected": [{"fstype": "virtiofs"}],
                "method": "x",
            }
            unsigned = {k: v for k, v in att.items() if k != "authentication"}
            att = guest_attestation.sign_attestation(
                unsigned, key=TEST_ATTESTATION_KEY, key_id=TEST_ATTESTATION_KEY_ID
            )
        return att

    def verify_attestation(self, attestation):
        self.verified.append(attestation)
        if self.verifier_mode == "error":
            return ["authentication.signature_invalid"]
        return guest_attestation.validate_attestation(
            attestation, key=TEST_ATTESTATION_KEY, expected_key_id=TEST_ATTESTATION_KEY_ID
        )


class _NoVerifyAttestingBackend(_AttestingBackend):
    verify_attestation = None


class _CloseFailingBackend(_FakeBackend):
    def __init__(self, *, close_mode: str = "runtime", **kwargs) -> None:
        super().__init__(**kwargs)
        self.close_mode = close_mode

    def provision(self, *, side: str):
        session = super().provision(side=side)

        def close() -> None:
            if self.close_mode == "runtime":
                raise RuntimeError("teardown could not be confirmed")
            raise s1_guest.S1GuestError("cleanup_unconfirmed", "instance still listed")

        session.close = close  # type: ignore[method-assign]
        return session


def test_attestation_hook_attaches_valid_signed_attestation(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    backend = _AttestingBackend()
    record = _run(state, tmp_path, backend)
    assert backend.attestation_context is not None
    assert backend.attestation_context["record"]["schema_version"] == "S1GuestRecordV1"
    assert backend.attestation_context["timeouts"] == {
        "case_timeout_seconds": 2.0,
        "overall_timeout_seconds": 120.0,
    }
    for side in ("original", "candidate"):
        assert "teardown" in backend.attestation_context["sessions"][side]
        assert backend.attestation_context["sessions"][side]["environment"]
    assert record["attestation_level"] == "config_record"
    att = record["attestation"]
    assert record["attestation_sha256"] == guest_attestation.sha_obj(att)
    assert backend.verified == [att]
    assert (
        guest_attestation.validate_attestation(
            att, key=TEST_ATTESTATION_KEY, expected_key_id=TEST_ATTESTATION_KEY_ID, record=record
        )
        == []
    )
    assert att["bindings"]["context_sha256"] == state["ctx_sha"]
    assert att["bindings"]["candidate_sha256"] == state["candidate_sha"]
    assert att["bindings"]["observations_sha256"] == {
        side: record["observations"][side]["sha256"] for side in ("original", "candidate")
    }
    assert (
        att["sessions"]["original"]["snapshot_id"]
        == record["environment"]["sessions"]["original"]["snapshot_id"]
    )
    assert att["sessions"]["original"]["snapshot_id"] != att["sessions"]["candidate"]["snapshot_id"]
    on_disk = json.loads((tmp_path / "out" / "s1-guest-record.json").read_text(encoding="utf-8"))
    assert on_disk == record
    # Legacy FakeBackend without the hook still produces no attestation field
    # (backward compatibility for #269 tests).
    state2 = _make_state(tmp_path / "legacy")
    legacy = _run(state2, tmp_path / "legacy", _FakeBackend())
    assert "attestation" not in legacy and "attestation_sha256" not in legacy


@pytest.mark.parametrize(
    ("factory", "expected_code", "detail_fragment"),
    [
        (lambda: _AttestingBackend(tamper="signature"), "attestation_invalid", "signature"),
        (lambda: _AttestingBackend(tamper="structure"), "attestation_invalid", "host_mounts"),
        (
            lambda: _AttestingBackend(tamper="record_binding"),
            "attestation_invalid",
            "record_mismatch",
        ),
        (
            lambda: _AttestingBackend(verifier_mode="error"),
            "attestation_invalid",
            "signature_invalid",
        ),
        (lambda: _AttestingBackend(build_mode="raise"), "attestation_failed", "exploded"),
        (lambda: _AttestingBackend(build_mode="not_dict"), "attestation_invalid", "JSON object"),
        (
            lambda: _NoVerifyAttestingBackend(),
            "attestation_invalid",
            "attestation_verifier_missing",
        ),
    ],
)
def test_attestation_hook_failures_are_fail_closed(
    tmp_path: Path, factory, expected_code: str, detail_fragment: str
) -> None:
    state = _make_state(tmp_path)
    backend = factory()
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path, backend)
    assert exc.value.code == expected_code, (exc.value.code, exc.value.detail)
    assert detail_fragment in exc.value.detail
    assert not (tmp_path / "out" / "s1-guest-record.json").exists()


def test_session_teardown_failure_fails_closed(tmp_path: Path) -> None:
    state = _make_state(tmp_path)
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state, tmp_path, _CloseFailingBackend(close_mode="runtime"))
    assert exc.value.code == "cleanup_unconfirmed"
    assert not (tmp_path / "out" / "s1-guest-record.json").exists()
    # An S1GuestError from close preserves its fail-closed code.
    state2 = _make_state(tmp_path / "s1err")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(state2, tmp_path / "s1err", _CloseFailingBackend(close_mode="s1"))
    assert exc.value.code == "cleanup_unconfirmed"
    # A primary failure is never hidden by a teardown failure.
    state3 = _make_state(tmp_path / "primary")
    with pytest.raises(s1_guest.S1GuestError) as exc:
        _run(
            state3, tmp_path / "primary", _CloseFailingBackend(close_mode="runtime", run_returns=1)
        )
    assert exc.value.code == "guest_command_failed"
    # A stale record from an earlier run is cleared before a failing run so it
    # cannot masquerade as the current run's evidence.
    state4 = _make_state(tmp_path / "stale")
    out_dir = tmp_path / "stale" / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    stale = out_dir / "s1-guest-record.json"
    stale.write_text('{"stale": true}', encoding="utf-8")
    with pytest.raises(s1_guest.S1GuestError):
        _run(state4, tmp_path / "stale", _CloseFailingBackend())
    assert not stale.exists()
