"""Linux strict filesystem/resource acceptance tests (module:infra).

These tests exercise real bubblewrap + cgroup v2 only on a disposable Linux
environment; otherwise they skip explicitly (NOT_RUN, not PASS).
"""

from __future__ import annotations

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
FIXTURE = ROOT / "tests/jobs/fixtures/hermetic_replay"


def _load_runner():
    spec = importlib.util.spec_from_file_location("hermetic_replay_strict_linux", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


runner = _load_runner()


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


def _linux_strict_available() -> bool:
    if os.environ.get("BDRE_HERMETIC_STRICT_VM") != "1":
        return False
    if not sys.platform.startswith("linux") or not shutil.which("bwrap"):
        return False
    return bool(runner._cgroup_check())


@pytest.mark.skipif(
    not _linux_strict_available(), reason="Linux bwrap+cgroup not available (NOT_RUN)"
)
def test_linux_cgroup_probe_has_real_cleanup() -> None:
    probe = runner._cgroup_probe()
    assert probe["available"] is True
    assert probe["detail"] == "ok"
    assert probe["cleanup"]["removed"] is True


@pytest.mark.skipif(not _git_clean(), reason="integration replay requires a clean checkout")
@pytest.mark.skipif(
    not _linux_strict_available(), reason="Linux bwrap+cgroup not available (NOT_RUN)"
)
def test_linux_strict_filesystem_and_resource_consistent(tmp_path: Path) -> None:
    head = _git_head()
    out = tmp_path / "linux-strict"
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
            "--filesystem-policy",
            "strict",
            "--resource-profile",
            "strict",
            "--network-matrix",
            "off",
            "--strace",
            "off",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema"] == "HermeticReplayRunManifestV2"
    assert manifest["replay_status"] == "consistent"
    isolation = manifest["isolation"]
    assert isolation["backend"] == "bwrap_netns"
    assert isolation["filesystem_policy"] == "strict"
    assert isolation["filesystem"]["control"]["status"] == "enforced"
    checks = isolation["filesystem"]["control"]["checks"]
    assert checks["read_repo"] is True
    assert checks["write_allowed"] is True
    assert checks["read_canary"] is False
    assert checks["write_repo"] is False
    assert checks["read_symlink_canary"] is False
    assert checks["write_symlink_repo"] is False
    assert isolation["filesystem"]["policy"]["bwrap_execution"] in ("direct", "sudo")
    assert isolation["resource"]["profile"] == "strict"
    assert isolation["resource"]["cgroup_probe"]["available"] is True
    workers = isolation["resource"]["observed"]["workers"]
    assert len(workers) == 2
    for worker in workers:
        assert worker["cgroup"]["available"] is True
        assert worker["cgroup"]["procs_count"] == 0
        assert worker["cgroup"]["memory_max"]
        assert worker["cgroup"]["pids_max"]
        assert worker["cgroup"]["memory_peak_bytes"] is not None
        assert worker["cgroup"]["pids_peak"] is not None
        assert worker["terminated_pids"] == []
        assert worker["residual_pids"] == []
    assert manifest["provider_call_count"] == 0
    assert manifest["network_events"] == 0
    assert manifest["scope"] == "fixture_replay_only"
    assert manifest["verdict"] is None
