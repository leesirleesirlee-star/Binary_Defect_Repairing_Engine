"""Cloud-native acceptance: the six schema-2 fixtures on a GitHub runner.

This file is collected only when GITHUB_ACTIONS=true (see conftest.py). The
runner is a native Linux x86_64 Ubuntu box, so no Lima/qemu is needed: the real
fixture ELFs execute directly, exactly like the local Lima guest does under
qemu. Stack-overflow-01 is the signed G3 replay and is covered by the local
acceptance pack, not re-executed here.

Purpose: satisfy the captain's requirement that the acceptance can run in the
GitHub cloud without any external data/credentials, while keeping the local
Mac acceptance unchanged.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = [
    "heap-overflow-01",
    "null-deref-01",
    "use-after-free-01",
    "format-string-01",
    "double-free-01",
    "over-read-01",
]

pytestmark = [
    pytest.mark.guest,
    pytest.mark.skipif(
        os.environ.get("GITHUB_ACTIONS") != "true"
        or sys.platform != "linux"
        or platform.machine() != "x86_64",
        reason="cloud-native acceptance runs only on the GitHub x86_64 Linux runner",
    ),
]


def _run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )


@pytest.mark.parametrize("fixture_id", FIXTURES)
def test_schema2_fixture_is_verified_in_the_cloud(fixture_id: str, tmp_path: Path) -> None:
    fixture = ROOT / "fixtures" / fixture_id
    work = tmp_path / fixture_id
    work.mkdir(parents=True, exist_ok=True)
    original = work / "original.json"
    candidate_obs = work / "candidate.json"
    verdict_path = work / "verdict.json"

    _run(["guest/run_cases.py", "--fixture", str(fixture), "--out", str(original)])
    _run(["scripts/demo_multiclass.py", "--fixtures", fixture_id])
    artifacts = ROOT / "var" / "demo-multiclass" / fixture_id / "artifacts"
    _run(
        [
            "guest/run_cases.py",
            "--fixture",
            str(fixture),
            "--elf",
            str(artifacts / "candidate.elf"),
            "--out",
            str(candidate_obs),
        ]
    )
    _run(
        [
            "-m",
            "pipeline.verify.verdict",
            "--fixture-dir",
            str(fixture),
            "--contract",
            str(fixture / "contract.json"),
            "--cases",
            str(fixture / "cases" / "cases.json"),
            "--observations",
            str(candidate_obs),
            "--manifest",
            str(artifacts / "edit-manifest.json"),
            "--original-elf",
            str(fixture / "vuln.elf"),
            "--candidate-elf",
            str(artifacts / "candidate.elf"),
            "--out",
            str(verdict_path),
        ]
    )
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    assert verdict["verdict"] == "verified_against_stated_criteria", (
        fixture_id,
        verdict.get("verdict"),
        verdict.get("limitations"),
    )
    statuses = {row["id"]: row["status"] for row in verdict["criteria"]}
    for criterion in (
        "V0-identity",
        "V1-structure",
        "V2-valid-behaviour",
        "V3-invalid-response",
        "V4-static-certificate",
    ):
        assert statuses[criterion] == "pass", (fixture_id, criterion, statuses)
