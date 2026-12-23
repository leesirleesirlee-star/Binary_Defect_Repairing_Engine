"""T04/T05 audit tests for P0-09 execution-entry inventory and open service bypass."""
from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from pipeline.jobs import s1_service

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "docs/jobs/p0-09-execution-entry-inventory.json"

REQUIRED_FIELDS = {
    "entry_id", "module_owner", "caller", "callee", "approval_check",
    "job_binding_check", "intent_binding_check", "claim_check",
    "fencing_check", "side_effect_possible", "test_reference",
}


def test_inventory_covers_required_entrypoints_and_fields() -> None:
    data = json.loads(INVENTORY.read_text(encoding="utf-8"))
    entries = data["entries"]
    assert data["schema_version"] == "p0-09-entry-inventory-v1"
    assert len({e["entry_id"] for e in entries}) == len(entries)
    for entry in entries:
        assert REQUIRED_FIELDS <= set(entry), entry.get("entry_id")
    joined = " ".join(e["caller"] + " " + e["callee"] for e in entries)
    for required in (
        "pipeline/jobs/__main__.py",
        "pipeline/jobs/s1_service",
        "pipeline/repair/s1_engine",
        "pipeline/repair/legacy_s1_cli",
        "scripts/gui_live_repair.py",
        "app/api.py",
    ):
        assert required in joined, required
    bypass = [e for e in entries if e["entry_id"] == "E02"]
    assert len(bypass) == 1
    assert bypass[0]["approval_check"] == "none_direct_service_bypass_open"
    assert bypass[0]["claim_check"] == "none"
    assert bypass[0]["fencing_check"] == "none"


@pytest.mark.xfail(
    strict=True,
    reason="R-W2-02 open: direct execute_s1_job lacks approval gate; blocked on M1 D1-D7",
)
def test_direct_service_signature_has_no_approval_gate_xfail() -> None:
    """Must XPASS once a production approval/claim gate is wired; not coverage today."""
    params = inspect.signature(s1_service.execute_s1_job).parameters
    assert "approval" in params or "trust_context" in params
    assert "claim" in params or "claim_store" in params
