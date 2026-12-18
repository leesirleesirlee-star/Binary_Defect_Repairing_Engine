# GUI / Jobs / Evidence status (#283/#355)

## Implemented in PR #359 (head 3de6c2ac, CI green; stacked on #358)
- POST /api/pipeline/live returns 410 legacy_live_repair_retired; independent subprocess/legacy live execution removed from app/api.py.
- app/g4.py no longer advertises pipeline_live_supported; chat-task.mjs live/evolve action and /api/pipeline/live call removed; replay remains.
- Capability projection reads persisted verified_scope.capability_profile + bindings.capability_profile_sha256 and exposes id/version/profile sha/binding sha/errors/note; missing/incomplete/mismatched bindings fail closed; old optional/nullable placeholder removed.
- Workspace UI renders capability fields in Binary & Finding and Evidence & Release.
- tests/app: 274 passed, 123 subtests passed locally; CI modules+test success.

## Still pending for #355 closure
- Update docs/adr/ADR-0012-repair-job-v1.md and ADR-0013-repair-contract-v1-and-s1-job-context.md (module:contract) and docs/gui/unified-workspaces.md wording that still describes the legacy live caller; tracked in #355.
- Full GUI/CLI parity audit over a real persisted RepairJobV1 for all fields (job id, binary/contract/case-set/oracle/capability bindings, strategy/candidate/manifest, proofs/evidence bundle/release/verdict) and the full negative matrix; existing tests cover parts (unsupported, stale approval, cross-job replay, tampered case artifact, capability fail-closed) but a consolidated parity/negative audit remains.
- No GUI verdict computation; no production SUPPORTED claim.
