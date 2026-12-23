"""Fail-closed routing tests for M2 #418 successor (#418)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "tests" / "app" / "gui_routing_probe.mjs"
BOOT = ROOT / "app" / "static" / "ui" / "chat" / "chat-boot.mjs"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not available")
def test_fail_closed_routing_matrix() -> None:
    proc = subprocess.run(
        ["node", str(PROBE), str(BOOT)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["failed"] == 0, payload
    assert payload["total"] == 16, payload
    assert all(item["pass"] for item in payload["results"])
