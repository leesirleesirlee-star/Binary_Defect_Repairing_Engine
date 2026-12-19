# Round 56 Evidence: Replay Immutable Snapshot, R1 Recovery Semantics and Option A GUI Migration Rehearsal (2026-12-19)

**Status: M2 evidence for M1/M3 review; no approval/merge; R1 OPEN; P0-09-4 IN PROGRESS; no production Verified/Release.**

## 1. #400 Replay immutable snapshot (head 816b7bef)

- Branch p0/replay-binding-proof; base main 536f6736; files app/pipeline_replay.py + tests/app/test_pipeline_replay_transport_isolation.py.
- FrozenReplaySnapshotV1 behavior: original, candidate, contract, fixture-manifest, cases.json and edit-manifest are each read once; SHA checks, JSON parsing, guest-executed bytes and recorded bytes all use that one snapshot. Guest runs against a per-run staging directory written from snapshot bytes; after guest, original paths are re-hashed and any change raises ReplayError(changed during replay: <file>) with no verdict written.
- Verified bytes = parsed bytes = executed bytes = recorded bytes for the snapshot; edit-manifest copy and resources hashes also use snapshot.
- Tests: 11 passed (cases/fixture-manifest/candidate/original mutation during guest rejected; incomplete snapshot rejected before guest; tamper before guest rejected; provider calls 0; no verdict on rejects; read-only/no release/approval/outcome state; verdict marks legacy_replay_evidence + claim_status unverified). Ruff OK; CI rerun on 816b7bef.
- Remaining: M3 independent review; GUI/API rendering must not treat legacy verdict field as product Verified (existing GUI/API uses formal Outcome/Verifier claim; add explicit rendering test if needed); P0-09-4 remains IN PROGRESS.

## 2. #397 R1 persistence-uncertain recovery (head b5b259b8)

- Task writes now create sidecar marker tsk_*.json.recovery before replacing Task and remove it only after file fsync + parent-dir fsync + cleanup fsync; failures raise persist_uncertain.
- While marker exists, load/authorize/revoke/check/ordinary update fail closed with authorization_recovery_required; explicit recover_authorization() increments revocation_epoch, revokes/quarantines previous authorization, writes recovered Task and removes marker.
- Tests: 24 passed (x3): failure after replace dir fsync; failure before replace file fsync; simulated restart/rollback to old Task JSON blocked; recovery clears marker; old permit invalid; same approval epoch rejected; fresh explicit epoch allowed; fsync failure test updated to recovery semantics. Ruff OK; CI rerun on b5b259b8.
- Still open: all real Task writers integration (app/tasks.py, app/workspaces.py, scripts/run_task.py, pipeline/jobs), real Verifier Claim/Release downstream gate, dirfd/root replacement hardening, Windows lock, external immutable audit; R1 OPEN; not production-ready.

## 3. Option A GUI test migration rehearsal (M1-2 / M1-7)

- GUI test file: tests/app/test_p0_four_surface_audit.py. Migration: add dual-semantics helper _assert_cli_refused (new Jobs approval_task_invalid vs old main admission error for unauthenticated unsupported/legacy/analysis_only payloads); supported CLI execute paths use validly approved fixtures (prepare_e2e approve=True). Jobs-only strict precedence tests remain in tests/jobs/test_runner_jobs_protocol_compat.py (including task without approval -> approval_task_invalid; unknown fields; forged var_root; missing/unapproved/mismatched; 54 tests/jobs passed).
- Old main 536f6736 + migrated GUI tests: 20 passed (tests/app/test_p0_four_surface_audit.py).
- Refreshed #368 head 9375262b + migrated GUI tests: 33 passed (test_p0_four_surface_audit + test_verified_outcome_cas_revalidation).
- Option A new Jobs prototype (branch p0/jobs-authoritative-task-adapter head ce1dd622; current main + cumulative stack + Option A) + migrated GUI tests: 20 passed; earlier broad suite (tests/jobs + tests/runner/test_run_task.py + tests/ws2d + tests/app/test_unified_workspaces.py + test_p0_four_surface_audit.py) 135 passed, 1 skipped, 0 failed before dual-semantics helper; tests/jobs now 54 passed.
- Conclusion: GUI test migration can pass under both old-main and Option A new-Jobs semantics when GUI tests tolerate either old admission error or new approval error, while Jobs-only tests assert strict approval precedence. This supports M1 recommendation for #368 to carry GUI test migration and a separate Jobs-only PR; M1 decision still pending (#399 comments 7861784508, #395 7861784723).
- Files in #368-scope migration: only GUI-owned test files; no Jobs production code. Option A Jobs-only scope: pipeline/jobs/__main__.py, pipeline/jobs/execution_approval.py, tests/jobs/test_execute_approval.py, tests/jobs/test_runner_jobs_protocol_compat.py (verify final diff; s1_service changes only if required).
- Remaining: M1 approval of GUI test ownership; create/prepare Jobs-only PR on latest main; combined #368 + Option A + full stack rerun after Jobs lands; #384 Runner refresh; reassess #398/#399 leftovers.

## 4. Other status

- #367 c8ca56e7, #368 9375262b, #369 42d6273f: exact-head modules+test success, 0 reviews/approvals; #382 final merged-head audit pending; #355 P0-blocking.
- #384 0d07c8ac rejected; #392 CLOSED; R1 A+C approved; no main/CI/allowlist/CODEOWNERS changes; no approval/merge; P0, R1, #355, Gate A-E remain OPEN; Production Sandbox NOT_CONFIRMED; Production Verified/Release blocked; Release NOT_REQUESTED.
