"""Retired legacy GUI live-repair entrypoint shim (#283-A / #354).

The former independent S1.2 live repair driver has been moved to
tests/legacy/gui_live_repair_reference.py as historical reference material.
Production repair must use RepairJobV1 through the unified Jobs Service.
Invoking this path is always refused; it must never create candidates,
verdicts, or release artifacts.
"""

from __future__ import annotations

import json

LEGACY_RETIRED_CODE = "legacy_gui_live_repair_retired"
LEGACY_REFERENCE_PATH = "tests/legacy/gui_live_repair_reference.py"


def main() -> int:
    payload = {
        "status": "retired",
        "error": LEGACY_RETIRED_CODE,
        "legacy_only": True,
        "production_path_allowed": False,
        "executed": False,
        "message": (
            "scripts/gui_live_repair.py is retired (#354); the legacy reference "
            "lives at " + LEGACY_REFERENCE_PATH + ". Use RepairJobV1 through the "
            "unified Jobs Service for production repair."
        ),
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
