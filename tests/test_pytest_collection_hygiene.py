"""Regression guard: fixture sources must not be collected as real tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


def test_no_pytest_collectable_sources_under_tests_fixtures() -> None:
    offenders = [
        path.relative_to(ROOT).as_posix()
        for path in FIXTURES.rglob("*.py")
        if path.name.startswith("test_") or path.name.endswith("_test.py")
    ]
    assert offenders == []


def test_fixture_tree_collects_no_tests() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            str(FIXTURES),
            "-p",
            "no:cacheprovider",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    # pytest returns 5 when no tests are collected; either 0 or 5 is fine as long as
    # no synthetic test_case nodes appear in the collection output.
    assert result.returncode in (0, 5), result.stdout + result.stderr
    assert "test_case_" not in result.stdout
    if result.returncode == 5:
        assert "test_case_" not in result.stderr
