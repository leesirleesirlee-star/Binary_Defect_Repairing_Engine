# Analysis tests

Owner: M4. Decode known bytes, check the view's facts and assert the serialized
view and prompt contain no source path, source line or key.

P1-1 (#300): `test_capability_support.py` covers fail-closed capability-profile
matching, request validation, selection/ambiguity, registry loading, stale/
blocked/experimental/analysis-only/unsupported handling and support-matrix rows.
