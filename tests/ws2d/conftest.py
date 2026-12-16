"""Shared fixtures for WS2d acceptance tests."""

from __future__ import annotations

import pytest

from scripts import ws2d_acceptance as harness


@pytest.fixture(scope="session")
def host_evidence() -> dict:
    """Run the deterministic host-level harness once per test session."""
    evidence = harness.run_full_harness(production_guest=False)
    assert evidence["schema_version"] == harness.EVIDENCE_SCHEMA
    return evidence


def attack_by_id(evidence: dict, attack_id: str) -> dict:
    rows = {row["id"]: row for row in evidence["attack_matrix"]}
    assert attack_id in rows, f"missing attack row {attack_id}: {sorted(rows)}"
    return rows[attack_id]
