"""Regression tests for the frozen-baseline fixture selection (plan/33 G-01).

The registry carries seven repairable fixtures and two analysis-only Juliet
fixtures.  The legacy replay/demo/formal scripts must not pull the
analysis-only entries into repair acceptance.
"""

from __future__ import annotations

import json
from pathlib import Path

from scripts import accept_local, demo_multiclass, formal_verify

ROOT = Path(__file__).resolve().parents[2]
REPAIRABLE = {
    "stack-overflow-01",
    "heap-overflow-01",
    "null-deref-01",
    "use-after-free-01",
    "format-string-01",
    "double-free-01",
    "over-read-01",
}
ANALYSIS_ONLY = {"juliet-cwe369-divide-01", "juliet-cwe190-overflow-01"}


def _registry() -> dict[str, dict]:
    payload = json.loads((ROOT / "fixtures" / "registry.json").read_text(encoding="utf-8"))
    return {entry["fixture_id"]: entry for entry in payload["fixtures"]}


def test_registry_fixture_sets_are_disjoint() -> None:
    registry = _registry()
    assert set(registry) == REPAIRABLE | ANALYSIS_ONLY
    assert all(registry[name].get("primitives") for name in REPAIRABLE)
    assert all(not registry[name].get("primitives") for name in ANALYSIS_ONLY)


def test_accept_local_default_excludes_analysis_only() -> None:
    replay = accept_local.Replay.__new__(accept_local.Replay)
    replay.registry = list(_registry().values())
    assert set(replay._default_fixtures()) == REPAIRABLE


def test_demo_default_excludes_analysis_only() -> None:
    assert set(demo_multiclass.default_fixture_ids(_registry())) == (
        REPAIRABLE - {"stack-overflow-01"}
    )


def test_formal_verify_certifies_only_repairable_fixtures(tmp_path: Path) -> None:
    assert formal_verify.main(["--out", str(tmp_path)]) == 0
    certificates = json.loads((tmp_path / "certificates.json").read_text(encoding="utf-8"))
    assert {item["fixture_id"] for item in certificates} == REPAIRABLE
    assert all(item["status"] == "proved" for item in certificates)
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert "7/7 certificates proved." in summary
    assert "juliet-cwe190-overflow-01" in summary
    assert "juliet-cwe369-divide-01" in summary
