"""Cloud-only end-to-end test with a real Valgrind report.

Runs on the GitHub ubuntu x86_64 runner (never on the local Mac):

  real ELF -> real Valgrind report -> sanitizer router -> report->prompt
  -> automatic patch -> native original/candidate execution -> case oracle

Target: double-free-01 (bypass_call). The report is produced by valgrind in
this test; no simulated report is used.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = "double-free-01"
SITE = "0x40128f"
TARGET = "free@plt"

pytestmark = [
    pytest.mark.guest,
    pytest.mark.skipif(
        os.environ.get("GITHUB_ACTIONS") != "true"
        or sys.platform != "linux"
        or platform.machine() != "x86_64",
        reason="real Valgrind acceptance runs only on the GitHub x86_64 Linux runner",
    ),
]


def _run(args: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _ensure_valgrind() -> None:
    if shutil.which("valgrind"):
        return
    subprocess.run(
        ["sudo", "apt-get", "update", "-qq"], check=True, capture_output=True, timeout=240
    )
    subprocess.run(
        ["sudo", "apt-get", "install", "-y", "-qq", "valgrind"],
        check=True,
        capture_output=True,
        timeout=240,
    )
    assert shutil.which("valgrind")


def test_real_valgrind_report_drives_an_automatic_repair(tmp_path: Path) -> None:
    _ensure_valgrind()
    fixture = ROOT / "fixtures" / FIXTURE

    report_json = tmp_path / "valgrind.json"
    _run(
        [
            "guest/sanitizer_runner.py",
            "--elf",
            str(fixture / "vuln.elf"),
            "--arg",
            "A" * 32,
            "--out",
            str(report_json),
        ],
        timeout=240,
    )
    report = json.loads(report_json.read_text(encoding="utf-8"))
    finding = report["finding"]
    assert finding["status"] == "routed", finding
    assert finding["defect_class"] == "double-free", finding
    assert finding["mechanism"] == "skip", finding  # #162: primitive field carries the mechanism

    report_text = report.get("report_excerpt") or ""
    assert "Invalid free" in report_text or "free()" in report_text

    from pipeline.verify.case_oracle import verify_cases_only
    from scripts.auto_repair import repair

    out = tmp_path / "auto"
    result = repair(
        binary=fixture / "vuln.elf",
        report_text=report_text,
        cases=fixture / "cases" / "cases.json",
        capacity=None,
        site=SITE,
        target=TARGET,
        out_dir=out,
    )
    assert result["status"] == "patched", result
    assert result["prompt_sha256"]
    candidate = out / "candidate.elf"
    assert candidate.is_file()

    original_obs = tmp_path / "original.json"
    candidate_obs = tmp_path / "candidate.json"
    _run(["guest/run_cases.py", "--fixture", str(fixture), "--out", str(original_obs)])
    _run(
        [
            "guest/run_cases.py",
            "--fixture",
            str(fixture),
            "--elf",
            str(candidate),
            "--out",
            str(candidate_obs),
        ]
    )
    cases = json.loads((fixture / "cases" / "cases.json").read_text(encoding="utf-8"))
    original = json.loads(original_obs.read_text(encoding="utf-8"))
    candidate_data = json.loads(candidate_obs.read_text(encoding="utf-8"))
    verdict = verify_cases_only(cases, original, candidate_data, strict_invalid_messages=False)
    assert verdict["verdict"] == "verified", verdict["problems"]
    assert all(case["status"] == "pass" for case in verdict["cases"])
