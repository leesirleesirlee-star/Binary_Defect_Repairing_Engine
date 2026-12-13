"""LEGACY-V1 compatibility shim (issue #163).

The schema-1 FindingV1 builder moved to pipeline.legacy_v1.analyze_finding.
This module only re-exports the frozen implementation so the frozen v1 tests
and CLIs keep working. New code must not import it: the legacy package is not
read by the autonomous repair path.
"""

from __future__ import annotations

from pipeline.legacy_v1.analyze_finding import build_finding

__all__ = ["build_finding"]
