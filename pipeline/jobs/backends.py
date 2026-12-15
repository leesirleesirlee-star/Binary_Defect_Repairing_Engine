"""Backend capabilities for RepairJobV1 admission.

repair_backend is the strategy engine (S1 is implemented). execution_backend is
the execution environment: github-linux is implemented; managed-sandbox and
private-sandbox are declared placeholders (mirrors app/backend.py).
"""

from __future__ import annotations

REPAIR_BACKENDS: dict[str, dict[str, object]] = {
    "s1": {"implemented": True, "description": "S1 Strategy Artifact engine"},
}

EXECUTION_BACKENDS: dict[str, dict[str, object]] = {
    "github-linux": {
        "implemented": True,
        "description": "GitHub Actions Linux (only implemented backend)",
    },
    "managed-sandbox": {
        "implemented": False,
        "description": "managed sandbox placeholder",
    },
    "private-sandbox": {
        "implemented": False,
        "description": "private/air-gapped sandbox placeholder",
    },
}

DEFAULT_REPAIR_BACKEND = "s1"
DEFAULT_EXECUTION_BACKEND = "github-linux"


def backend_reason(kind: str, name: str) -> str | None:
    """Return None when implemented; else a schema reason code."""
    table = REPAIR_BACKENDS if kind == "repair" else EXECUTION_BACKENDS
    entry = table.get(name)
    if entry is None:
        return "backend_not_implemented"
    if not entry.get("implemented"):
        return "backend_unsupported"
    return None
