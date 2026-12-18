# Analysis tests

Owner: M4. Decode known bytes, check the view's facts and assert the serialized
view and prompt contain no source path, source line or key.

P1-1 (#300): `test_capability_support.py` covers fail-closed capability-profile
matching, strict complete-request and dependency-snapshot validation,
selection/ambiguity, registry loading, stale/blocked/experimental/analysis-only/
unsupported handling and support-matrix rows. `test_capability_view.py` covers
the persisted CapabilityListViewV1 producer: reference-time normalization,
required complete dependency snapshots, support-matrix parity, no SUPPORTED
rows, expiry/dependency-drift handling, atomic deterministic writes and CLI
success/failure paths.
