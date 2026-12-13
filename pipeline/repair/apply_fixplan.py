"""LEGACY-V1 compatibility shim (issue #163).

The frozen v1 FixPlanV1 applier moved to pipeline.legacy_v1.repair_apply_fixplan.
This module only re-exports the frozen implementation so the frozen v1 tests,
the golden manifest generator and the legacy run_task dispatch keep working.
New code must not import it: the legacy package is not read by the autonomous
repair path.
"""

from __future__ import annotations

from pipeline.legacy_v1.repair_apply_fixplan import *  # noqa: F401,F403

if __name__ == "__main__":
    from pipeline.legacy_v1.repair_apply_fixplan import main as _legacy_main

    raise SystemExit(_legacy_main())
