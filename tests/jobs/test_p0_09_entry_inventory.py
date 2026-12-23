"""T04/T05 audit tests for P0-09 execution-entry inventory and closed service bypass."""

from __future__ import annotations

import inspect
import json
from pathlib import Path

from pipeline.jobs import s1_service

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "docs/jobs/p0-09-execution-entry-inventory.json"

REQUIRED_FIELDS = {
    "entry_id",
    "module_owner",
    "caller",
    "callee",
    "approval_check",
    "job_binding_check",
    "intent_binding_check",
    "claim_check",
    "fencing_check",
    "side_effect_possible",
    "test_reference",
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
    assert bypass[0]["approval_check"] == "service_guard_persisted_approval_required"
    assert bypass[0]["claim_check"] == "sqlite_unique_claim_cas"
    assert bypass[0]["fencing_check"] == "monotonic_store_token"
    assert bypass[0]["intent_binding_check"] == "apply_intent_durable"


def test_direct_service_has_no_caller_authority_parameters() -> None:
    """D1: execute_s1_job never accepts caller approval/trust/claim overrides.

    Guard authority comes only from the Jobs-owned persisted Task approval
    provider and the SQLite claim/intent store. Guard behavior (rejection with
    zero Apply, concurrency, quarantine) is tested in test_service_guard.py.
    """
    params = inspect.signature(s1_service.execute_s1_job).parameters
    for forbidden in (
        "approval",
        "approved",
        "trust_context",
        "purpose",
        "approval_required",
        "claim",
        "claim_store",
        "claim_id",
        "fencing_token",
        "owner_id",
        "revocation_epoch",
        "authorization_provider",
    ):
        assert forbidden not in params
    assert set(params) == {"job", "strategy_artifact", "root", "out_dir", "strategy_bytes"}
