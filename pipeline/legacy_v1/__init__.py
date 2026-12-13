"""Frozen v1 (single-fixture) implementation, isolated as legacy.

Everything in this package exists only for the frozen stack-overflow-01
schema-1 fixture and the frozen v1 plan/edit-manifest formats:

* the hand-encoded strcpy guard and the v1 patch writer;
* the v1 apply_fixplan / validate_fixture CLIs;
* the schema-1 FindingV1 builder.

The autonomous path must not import this package: new repair work goes through
pipeline.repair.apply_plan (FixPlanV2/V3), pipeline.analyze.detect
(FindingV2/V3) and the pipeline.ai.prompt v2/v3 builders.  The old import paths
keep thin compatibility shims so the frozen v1 tests and CLIs still work.

This package is deliberately excluded from the first-fixture residue grep: it is
where the frozen v1 strcpy/32-byte/boundary constants are allowed to live.
"""

LEGACY_V1 = True

__all__ = ["LEGACY_V1"]
