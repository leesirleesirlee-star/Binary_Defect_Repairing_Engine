"""Read-only self-evolution (evolve) status for the console.

The self-improvement loop lives in pipeline/evolve (offline held-out gate) and is
demonstrated by scripts/self_improve.py. This module never imports pipeline.evolve
and never writes the ledger; it only reads the committed demo ledger so the
console can show the gate history, accepted skills and routes.

The honest boundary: the loop is offline and is not wired into the repair
pipeline; it is a demo/backfill, not a live autonomous model loop.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LEDGER = ROOT / "docs" / "plan" / "evidence" / "self-improve-2026-12-12" / "ledger.json"


def ledger_path() -> Path:
    override = os.environ.get("BINARYREPAIR_EVOLVE_LEDGER", "").strip()
    return Path(override) if override else DEFAULT_LEDGER


def _rows(history: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in history:
        if not isinstance(item, dict):
            continue
        changes = item.get("accepted_changes")
        changes = changes if isinstance(changes, dict) else {}
        rows.append(
            {
                "revision": item.get("revision"),
                "accepted": bool(item.get("accepted")),
                "baseline_rate": item.get("baseline_rate"),
                "candidate_rate": item.get("candidate_rate"),
                "added_skills": list(changes.get("hypotheses") or []),
                "added_routes": list(changes.get("routes") or []),
                "retired": list(item.get("retired") or []),
                "reasons": list(item.get("reasons") or [])[:4],
                "heldout_id": item.get("heldout_id"),
            }
        )
    return rows


def status() -> dict[str, Any]:
    """Compact evolve status for the console; never fabricates a skill count."""
    path = ledger_path()
    if not path.is_file():
        # Host paths do not cross the API boundary; keep them in the server log.
        return {"available": False, "reason": "ledger_missing"}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"available": False, "reason": "ledger_invalid"}
    if not isinstance(data, dict):
        return {"available": False, "reason": "ledger_invalid"}
    history = data.get("history") if isinstance(data.get("history"), list) else []
    skills = data.get("active_skills") if isinstance(data.get("active_skills"), list) else []
    routes = data.get("routes") if isinstance(data.get("routes"), list) else []
    route_rows: list[dict[str, Any]] = []
    for entry in routes:
        if not isinstance(entry, dict):
            continue
        route = entry.get("route")
        route = route if isinstance(route, dict) else {}
        route_rows.append(
            {
                "cwe": route.get("cwe"),
                "defect_class": route.get("defect_class"),
                "primitive": route.get("primitive"),
            }
        )
    return {
        "available": True,
        "ledger_id": data.get("ledger_id"),
        "schema_version": data.get("schema_version"),
        "revision": data.get("revision"),
        "active_skills": len(skills),
        "retired_skills": len(data.get("retired_skills") or []),
        "routes": len(routes),
        "history": len(history),
        "history_rows": _rows(history),
        "active": [
            {
                "id": item.get("id"),
                "defect_class": item.get("defect_class"),
                "precondition": item.get("precondition"),
                "behavior_change": item.get("behavior_change"),
            }
            for item in skills
            if isinstance(item, dict)
        ],
        "route_rows": route_rows,
        "wired": False,
        "note": "offline held-out gate; not wired into the repair pipeline (demo/backfill)",
    }
