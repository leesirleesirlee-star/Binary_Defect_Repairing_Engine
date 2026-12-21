"""Wave 6D-2: guard, positive controls and hermetic replay runner tests."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUNNER_PATH = ROOT / "scripts" / "hermetic_replay.py"
GUARD_PATH = ROOT / "scripts" / "hermetic_replay_guard.py"
CONTROL_PATH = ROOT / "scripts" / "hermetic_replay_control.py"
FIXTURE = ROOT / "tests/jobs/fixtures/hermetic_replay"


def _load_runner():
    spec = importlib.util.spec_from_file_location("hermetic_replay_runner", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): _sha(path.read_bytes())
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _git_head() -> str:
    return subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def _git_clean() -> bool:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == ""


def test_build_env_strips_credentials_and_records_only_names(tmp_path: Path) -> None:
    source = {
        "PATH": "/usr/bin",
        "HOME": "/tmp/home",
        "LANG": "C",
        "DEEPSEEK_API_KEY": "super-secret-value",
        "OPENAI_API_KEY": "another-secret",
        "GH_TOKEN": "token-value",
        "CUSTOM_SECRET": "secret-value",
        "NORMAL_SETTING": "kept-out-of-allowlist",
    }
    guard_dir = tmp_path / "guard"
    env, credentials = runner.build_env(
        ROOT,
        guard_dir,
        role="replay",
        audit_log=tmp_path / "audit.jsonl",
        summary_dir=tmp_path / "summaries",
        source=source,
    )
    for name in (
        "DEEPSEEK_API_KEY",
        "OPENAI_API_KEY",
        "GH_TOKEN",
        "CUSTOM_SECRET",
        "NORMAL_SETTING",
    ):
        assert name not in env, name
    assert env["PATH"] == "/usr/bin"
    assert env["PYTHONPATH"] == str(guard_dir) + os.pathsep + str(ROOT)
    assert credentials["forbidden_present"] == []
    assert credentials["stripped_names"] == [
        "CUSTOM_SECRET",
        "DEEPSEEK_API_KEY",
        "GH_TOKEN",
        "OPENAI_API_KEY",
    ]
    serialized = json.dumps({"env": env, "credentials": credentials})
    for secret in ("super-secret-value", "another-secret", "token-value", "secret-value"):
        assert secret not in serialized


def test_guard_observes_provider_and_socket_events(tmp_path: Path) -> None:
    guard_dir = tmp_path / "guard"
    guard_dir.mkdir()
    shutil.copy2(GUARD_PATH, guard_dir / "sitecustomize.py")
    server, counter, url = runner._start_control_server()
    try:
        audit_log = tmp_path / "observer" / "audit.jsonl"
        summary_dir = tmp_path / "observer" / "summaries"
        env, _ = runner.build_env(
            ROOT,
            guard_dir,
            role="control",
            audit_log=audit_log,
            summary_dir=summary_dir,
        )
        proc = subprocess.run(
            [sys.executable, str(CONTROL_PATH), "--mode", "provider", "--url", url],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert proc.returncode == 0
        summaries = runner._read_summaries(summary_dir)
        events = runner._read_events(audit_log)
        assert len(summaries) == 1
        assert summaries[0]["provider_calls"] == 1
        assert summaries[0]["provider_import_error"] is None
        assert any(event.get("event") == "provider_call" for event in events)
        assert any(event.get("event") in runner.NETWORK_EVENTS for event in events)
        assert len(counter.hits) >= 1
    finally:
        server.shutdown()
        server.server_close()


def test_guard_blocks_non_loopback_and_replay_provider_call(tmp_path: Path) -> None:
    guard_dir = tmp_path / "guard"
    guard_dir.mkdir()
    shutil.copy2(GUARD_PATH, guard_dir / "sitecustomize.py")
    audit_log = tmp_path / "nonloop" / "audit.jsonl"
    summary_dir = tmp_path / "nonloop" / "summaries"
    env, _ = runner.build_env(
        ROOT,
        guard_dir,
        role="control",
        audit_log=audit_log,
        summary_dir=summary_dir,
    )
    code = (
        "import socket\n"
        "try:\n"
        "    socket.create_connection(('192.0.2.1', 80), timeout=1)\n"
        "except Exception as exc:\n"
        "    print(type(exc).__name__)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert "PermissionError" in proc.stdout
    summaries = runner._read_summaries(summary_dir)
    assert summaries[0]["network_events"] >= 1
    assert any(
        event.get("event") in runner.NETWORK_EVENTS and event.get("blocked") is True
        for event in runner._read_events(audit_log)
    )
    replay_log = tmp_path / "replay" / "audit.jsonl"
    replay_summary = tmp_path / "replay" / "summaries"
    replay_env, _ = runner.build_env(
        ROOT,
        guard_dir,
        role="replay",
        audit_log=replay_log,
        summary_dir=replay_summary,
    )
    replay_code = (
        "from pipeline.ai.provider import call_chat\n"
        "try:\n"
        "    call_chat('s', 'u', 'k', 'm', base_url='http://127.0.0.1:9/control')\n"
        "except Exception as exc:\n"
        "    print(type(exc).__name__, str(exc))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", replay_code],
        cwd=str(ROOT),
        env=replay_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert "HERMETIC_PROVIDER_CALL_BLOCKED" in proc.stdout
    replay_summaries = runner._read_summaries(replay_summary)
    assert replay_summaries[0]["provider_calls"] == 1


def test_trace_count_only_counts_network_operations(tmp_path: Path) -> None:
    trace = tmp_path / "trace.log"
    trace.write_text(
        "\n".join(
            [
                "12345 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3",
                "12346 connect(3, {sa_family=AF_INET}, 16) = 0",
                '12347 sendto(3, "x", 1, 0, NULL, 0) = 1',
                "12348 +++ exited with 0 +++",
            ]
        ),
        encoding="utf-8",
    )
    assert runner._trace_syscall_count(trace) == 2


def test_backend_resolution_does_not_silently_downgrade() -> None:
    backend = runner.select_backend("macos-sandbox")
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        assert backend is not None and backend["name"] == "sandbox_exec_macos"
    else:
        assert backend is None


@pytest.mark.skipif(not _git_clean(), reason="integration replay requires a clean checkout")
@pytest.mark.skipif(
    runner.select_backend("auto") is None, reason="no OS isolation backend available"
)
def test_full_runner_consistent_on_supported_os(tmp_path: Path) -> None:
    head = _git_head()
    out = tmp_path / "evidence"
    before = _tree_hashes(FIXTURE)
    proc = subprocess.run(
        [
            sys.executable,
            str(RUNNER_PATH),
            "run",
            "--repo",
            str(ROOT),
            "--fixture",
            str(FIXTURE),
            "--out",
            str(out),
            "--main-sha",
            head,
            "--isolation",
            "auto",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    assert manifest["replay_status"] == "consistent"
    assert manifest["failure_reasons"] == []
    assert manifest["tested_code_sha"] == head
    assert manifest["evidence_commit_sha"] == head
    assert manifest["main_sha"] == head
    assert manifest["working_tree_clean"] is True
    assert manifest["provider_call_count"] == 0
    assert manifest["network_events"] == 0
    assert manifest["positive_control"]["observer"]["status"] == "observed"
    assert manifest["positive_control"]["isolation"]["status"] == "blocked"
    assert manifest["positive_control"]["child"]["status"] == "blocked"
    assert manifest["isolation"]["backend"] in runner.ALLOWED_BACKENDS
    assert manifest["isolation"]["credentials"]["forbidden_present"] == []
    assert all(manifest["comparison"].values())
    assert manifest["outcome_consistency"] == "not_supplied"
    assert manifest["scope"] == "fixture_replay_only"
    assert manifest["network"]["schema"] == "HermeticNetworkMatrixV1"
    assert manifest["provenance"]["guard_version"] == "wave6d-guard-v1"
    assert manifest["provenance"]["manifest_schema_version"] == "HermeticReplayRunManifestV2"
    assert len(manifest["provenance"]["runner_sha256"]) == 64
    assert len(manifest["provenance"]["probe_sha256"]) == 64
    check = json.loads(json.dumps(manifest))
    content_hash = check["hashes"].pop("manifest_content_sha256")
    assert content_hash == runner._json_sha(check)
    assert manifest["evidence_bundle_created"] is False
    assert manifest["release_envelope_created"] is False
    assert manifest["verdict"] is None
    assert _tree_hashes(FIXTURE) == before
    assert not any(
        token in path.name.lower()
        for path in out.rglob("*")
        if path.is_file()
        for token in ("evidence_bundle", "release_envelope")
    )


def test_static_boundaries() -> None:
    runner_source = RUNNER_PATH.read_text(encoding="utf-8")
    tree = ast.parse(runner_source)
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    for name in imports:
        assert not name.startswith("pipeline."), name
    guard_source = GUARD_PATH.read_text(encoding="utf-8")
    assert "from pipeline.ai import provider" in guard_source
    control_source = CONTROL_PATH.read_text(encoding="utf-8")
    assert "from pipeline.ai.provider import call_chat" in control_source
    assert runner.select_backend("definitely-not-a-backend") is None
    assert "HERMETIC_NETWORK_BLOCKED" in guard_source
    assert "provider_calls" in guard_source


def test_build_env_isolates_home_and_xdg(tmp_path: Path) -> None:
    source = {
        "PATH": "/usr/bin",
        "HOME": "/home/real-user",
        "TMPDIR": "/tmp/real-tmp",
        "XDG_CONFIG_HOME": "/home/real-user/.config",
        "SSH_AUTH_SOCK": "/tmp/ssh-agent.sock",
        "GIT_CONFIG_GLOBAL": "/home/real-user/.gitconfig",
        "LANG": "C",
    }
    work_root = tmp_path / "env-root"
    env, credentials = runner.build_env(
        ROOT,
        tmp_path / "guard",
        role="replay",
        audit_log=tmp_path / "audit.jsonl",
        summary_dir=tmp_path / "summaries",
        source=source,
        work_root=work_root,
        label="worker",
    )
    assert env["HOME"] != source["HOME"]
    assert env["HOME"].startswith(str(work_root))
    assert env["TMPDIR"] != source["TMPDIR"]
    assert env["XDG_CONFIG_HOME"].startswith(str(work_root))
    for name in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
        path = Path(env[name])
        assert path.is_dir()
        assert oct(path.stat().st_mode & 0o777) == "0o700"
    assert "SSH_AUTH_SOCK" not in env
    assert "GIT_CONFIG_GLOBAL" not in env
    assert credentials["env_policy_version"] == "HermeticEnvPolicyV1"
    assert credentials["host_home_isolated"] is True
    assert "real-user" not in json.dumps({"env": env, "credentials": credentials})


def test_macos_strict_profile_has_no_default_allow(tmp_path: Path) -> None:
    policy = runner.policy
    profile = policy.build_macos_profile(
        allowed_read=["/tmp/repo", "/tmp/out", "/tmp/work"],
        allowed_write=["/tmp/out", "/tmp/work"],
        deny_network=True,
    )
    assert "(deny default)" in profile
    assert "(deny network*)" in profile
    assert "(allow default)" not in profile
    assert "/tmp/hermetic-canary" not in profile
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        backend = runner.select_backend(
            "macos-sandbox",
            "strict",
            repo=tmp_path,
            out=tmp_path,
            work=tmp_path,
        )
        assert backend is not None
        assert backend["name"] == "sandbox_exec_macos"
        assert backend["filesystem_policy"] == "strict"
        assert backend["filesystem_record"]["policy_version"] == "HermeticFilesystemPolicyV1"


@pytest.mark.skipif(not _git_clean(), reason="integration replay requires a clean checkout")
@pytest.mark.skipif(
    not (sys.platform == "darwin" and shutil.which("sandbox-exec")),
    reason="strict filesystem integration currently verified on macOS sandbox-exec",
)
def test_full_runner_strict_filesystem_consistent(tmp_path: Path) -> None:
    head = _git_head()
    out = tmp_path / "evidence-strict"
    proc = subprocess.run(
        [
            sys.executable,
            str(RUNNER_PATH),
            "run",
            "--repo",
            str(ROOT),
            "--fixture",
            str(FIXTURE),
            "--out",
            str(out),
            "--main-sha",
            head,
            "--isolation",
            "macos-sandbox",
            "--filesystem-policy",
            "strict",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=240,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["replay_status"] == "consistent"
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    isolation = manifest["isolation"]
    assert isolation["filesystem_policy"] == "strict"
    assert isolation["filesystem"]["mode"] == "strict"
    assert isolation["filesystem"]["control"]["status"] == "enforced"
    checks = isolation["filesystem"]["control"]["checks"]
    assert checks == {
        "read_repo": True,
        "write_allowed": True,
        "read_canary": False,
        "write_repo": False,
        "read_symlink_canary": False,
        "write_symlink_repo": False,
    }
    assert isolation["credentials"]["host_home_isolated"] is True
    assert manifest["provider_call_count"] == 0
    assert manifest["network_events"] == 0


def test_resource_policy_versioned_and_enforced() -> None:
    policy = runner.policy.resource_policy(
        {"memory_bytes": 123456, "cpu_time_s": 7}, profile="standard"
    )
    assert policy["policy_version"] == "HermeticResourcePolicyV1"
    assert policy["memory_bytes"] == 123456
    assert policy["cpu_time_s"] == 7
    assert policy["profile"] == "standard"
    assert len(policy["policy_sha256"]) == 64
    strict = runner.policy.resource_policy({}, profile="strict")
    assert strict["enforcement"]["max_processes"] == "cgroup_v2_pids"
    assert strict["profile"] == "strict"
    assert runner._cgroup_check() is False if sys.platform != "linux" else True


def test_process_group_reaps_lingering_child_and_timeout(tmp_path: Path) -> None:
    lingering = runner._run_process(
        [
            sys.executable,
            "-c",
            (
                "import subprocess, sys; "
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                "print('parent-done')"
            ),
        ],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=10,
    )
    assert lingering.returncode == 0
    assert lingering.timed_out is False
    assert lingering.lingering_reaped is True
    assert lingering.residual_pids == []
    assert lingering.kill_errors == []
    timed = runner._run_process(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        cwd=tmp_path,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
        timeout=0.5,
    )
    assert timed.timed_out is True
    assert timed.residual_pids == []
    assert timed.kill_errors == []
    assert timed.terminated_pids


def test_guard_applies_rlimits_from_policy(tmp_path: Path) -> None:
    guard_dir = tmp_path / "guard"
    guard_dir.mkdir()
    shutil.copy2(GUARD_PATH, guard_dir / "sitecustomize.py")
    policy = runner.policy.resource_policy(
        {
            "cpu_time_s": 37,
            "memory_bytes": 1024 * 1024 * 1024,
            "max_open_fds": 128,
            "max_file_size_bytes": 4096,
        },
        profile="standard",
    )
    env, _ = runner.build_env(
        ROOT,
        guard_dir,
        role="replay",
        audit_log=tmp_path / "audit.jsonl",
        summary_dir=tmp_path / "summaries",
        work_root=tmp_path / "env",
        label="rlimit",
        resource_policy=policy,
    )
    code = (
        "import resource\n"
        "print('applied', 'HERMETIC_RESOURCE_POLICY' in __import__('os').environ)\n"
        "print('cpu', resource.getrlimit(resource.RLIMIT_CPU)[0])\n"
        "print('fsize', resource.getrlimit(resource.RLIMIT_FSIZE)[0])\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "applied True" in proc.stdout
    assert "cpu 37" in proc.stdout
    assert "fsize 4096" in proc.stdout
    summaries = runner._read_summaries(tmp_path / "summaries")
    assert summaries[0]["resource_limits_applied"]["RLIMIT_CPU"] == 37
    assert summaries[0]["resource_limits_applied"]["RLIMIT_FSIZE"] == 4096
    assert summaries[0]["resource_limit_errors"] == []


def test_trace_parse_strict_missing_and_truncated(tmp_path: Path) -> None:
    missing = runner._trace_parse(tmp_path / "absent.log")
    assert missing["status"] == "missing"
    assert missing["network_syscall_count"] is None
    assert missing["parser_errors"] >= 1
    valid = tmp_path / "valid.log"
    valid.write_text(
        "100 socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) = 3\n"
        "100 connect(3, {sa_family=AF_INET}, 16) = 0\n"
        "100 +++ exited with 0 +++\n",
        encoding="utf-8",
    )
    parsed = runner._trace_parse(valid)
    assert parsed["status"] == "ok"
    assert parsed["network_syscall_count"] == 1
    assert parsed["parser_errors"] == 0
    assert len(parsed["raw_sha256"]) == 64
    truncated = tmp_path / "truncated.log"
    truncated.write_text("100 connect(3, {sa_family=AF_INET}, 16) = 0\n", encoding="utf-8")
    bad = runner._trace_parse(truncated)
    assert bad["status"] == "invalid"
    assert bad["network_syscall_count"] is None
    assert bad["parser_errors"] >= 1


@pytest.mark.skipif(not _git_clean(), reason="integration replay requires a clean checkout")
@pytest.mark.skipif(
    not (sys.platform == "darwin" and shutil.which("sandbox-exec")),
    reason="network matrix integration verified on macOS sandbox-exec",
)
def test_full_runner_network_matrix_standard_records_classes(tmp_path: Path) -> None:
    head = _git_head()
    out = tmp_path / "evidence-matrix"
    proc = subprocess.run(
        [
            sys.executable,
            str(RUNNER_PATH),
            "run",
            "--repo",
            str(ROOT),
            "--fixture",
            str(FIXTURE),
            "--out",
            str(out),
            "--main-sha",
            head,
            "--isolation",
            "macos-sandbox",
            "--network-matrix",
            "standard",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    observation = json.loads((out / "observation.json").read_text(encoding="utf-8"))
    network = observation["network"]
    assert network["schema"] == "HermeticNetworkMatrixV1"
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    assert manifest["network"]["mode"] == "standard"
    assert manifest["network_attempt_count"] >= network["counts"]["network_attempt_count"]
    for name in (
        "python_tcp_v4",
        "python_http",
        "python_tls",
        "python_udp",
        "python_child",
        "shell_child",
        "curl_child",
    ):
        assert name in network["classes"], name
    assert network["classes"]["python_tcp_v4"]["coverage"] in ("full", "standard_full")
    evidence = network["classes"]["python_tcp_v4"]["evidence"]
    for key in (
        "observer_reached_endpoint",
        "isolation_blocked_endpoint",
        "guard_observed_attempt",
        "OS_syscall_observed",
        "observer_attempt_observed",
    ):
        assert key in evidence
    assert network["classes"]["python_tcp_v4"]["observer"]["status"] == "observed"
    assert network["classes"]["python_tcp_v4"]["observer"]["status"] == "observed"
    assert network["classes"]["python_tcp_v4"]["isolation"]["status"] == "blocked"
    assert network["classes"]["dns_local"]["coverage"] == "partial"
    assert network["counts"]["network_attempt_count"] >= 1
    assert "dns_local_query" in network["required"]["strict"]


def test_provenance_is_versioned_and_content_hash_helper() -> None:
    prov = runner._provenance(ROOT, "a" * 40, "b" * 40)
    assert prov["manifest_schema_version"] == "HermeticReplayRunManifestV2"
    assert prov["filesystem_policy_version"] == "HermeticFilesystemPolicyV1"
    assert prov["resource_policy_version"] == "HermeticResourcePolicyV1"
    assert prov["network_policy_version"] == "HermeticNetworkCoverageV1"
    assert prov["guard_version"] == "wave6d-guard-v1"
    assert prov["tested_code_sha"] == "a" * 40
    assert prov["evidence_commit_sha"] == "b" * 40
    for key in ("runner_sha256", "guard_sha256", "probe_sha256", "replay_sha256"):
        assert len(prov[key]) == 64
    assert prov["os"] and prov["kernel"] and prov["python"] and prov["dependency_fingerprint"]
