# Round 57 Evidence: Replay Guest Isolation, R1 Epoch/Linearization Fixes and Option A Jobs-only Preparation (2026-12-19)

**Status: M2 evidence for M1/independent review; no approval/merge; R1 OPEN; P0-09-4 IN PROGRESS; no production Verified/Release.**

## 1. #400 Replay guest input isolation (head a9c307d4)

- Guest Runner source is now in FrozenReplaySnapshotV1: read once, hashed, embedded in both Original and Candidate guest scripts; guest_runner_sha256 recorded in verdict resources; post-guest source re-hash includes GUEST_RUNNER.
- No host-shared staging path: cases.json, contract, fixture-manifest, edit-manifest, Original and Candidate bytes are embedded as base64 from the snapshot inside the guest command and written into a guest-private /tmp directory; guest computes hashes before Runner execution and re-checks all fixture files after Runner (failure exits non-zero -> ReplayError).
- GUI/API consumption: /api/pipeline/replay exposes top-level evidence_class/claim_status; chat pipelineReplayCard renders legacy_replay_evidence/claim_status=unverified as Legacy Replay (非产品 Verified), never product Verified/BINARY_REPAIR_VERIFIED.
- Tests: tests/app/test_pipeline_replay_transport_isolation.py 14 passed (guest script embeds snapshot bytes + runner hash + pre/post hash checks; Runner replacement during replay rejected; snapshot tamper/cases/fixture/candidate/original mutation and no-provider tests retained; API/GUI labeling). Ruff OK; CI rerun.
- Still legacy_replay_evidence/unverified; not P0-09-4 closure or production Verified/Release; independent reviewer still required.

## 2. #397 R1 round 57 (head d5ca02d4)

- Recovery epoch monotonicity: recover_authorization persists minimum_next_approval_epoch = max(prior approval epoch, prior permit epoch, new revocation epoch)+1; authorize rejects lower with approval_epoch_stale. Test: prior approval epoch 5 with no permit -> recovery -> epoch 5 rejected, epoch 6 accepted.
- Recovery marker check uses os.lstat; symlink/FIFO/non-regular markers fail closed with authorization_recovery_required; recover_authorization refuses invalid markers.
- Lock file opened O_NOFOLLOW|O_NONBLOCK with fstat regular-file check; per-job lock wait bounded (timeout_seconds -> lock_timeout).
- Linearization: begin_execution() validates under lock and persists state=executing + execution_started_at in same transaction; revoke after begin quarantines; revoke before begin makes begin fail closed; concurrent begin/revoke test added; check allows executing and rejects revoked/quarantined.
- Tests: 29 passed (x5); ruff OK; CI rerun.
- Still prototype-only: real Task writers, real Apply/Engine call to begin_execution, real Verifier Final Claim/Release quarantine wiring, dirfd anchoring, external audit, Windows lock remain open; R1 OPEN.

## 3. Option A split: repair prerequisite PR #404 and Jobs-only candidate

- New PR #404 (module:repair,type:feat,priority:P0; head be55e544): extracted immutable verified strategy_bytes support in pipeline/repair/s1_engine.py from the Option A prototype; tests/repair/test_s1_engine.py 13 passed; check_modules module:repair OK; base main 536f6736.
- Jobs-only candidate branch p0/option-a-jobs-v1 head a81f0fc1 (based on #404 repair head): pipeline/jobs/__main__.py, execution_approval.py, s1_service.py + tests/jobs; tests/jobs 54 passed; check_modules module:jobs OK; no PR opened yet because full CI fails old main GUI tests: tests/app/test_p0_four_surface_audit.py 6 failed/14 passed until the GUI test migration lands.
- Required landing sequence: #368 GUI test migration first (M1 ownership decision pending), #404 repair prerequisite, then Jobs-only PR based on latest main; after Jobs lands, refresh #384 Runner and reassess #398/#399 leftovers. Dual-semantics GUI helper is migration evidence only; final Jobs tests strictly assert approval precedence.
- No main/CI/allowlist/CODEOWNERS change; no approval/merge; M3 handoff (doc 42) pending M1 response; #367-#369 CI green 0 reviews; #382 final merged-head audit pending; #355 P0-blocking.

## 4. Boundary

- P0, R1, #355, Gate A-E OPEN; P0-09-1/2/3 OPEN; P0-09-4 IN PROGRESS; Production Sandbox NOT_CONFIRMED; production verifier signing/trust root unimplemented; Production Verified/Release blocked; Release NOT_REQUESTED.

## Round 58 addendum (2026-12-19)

- #397 head 92fd8374: _PROTECTED_TASK_KEYS now includes minimum_next_approval_epoch and recovery; ordinary update cannot lower recovery epoch/delete recovery; revoke-before-begin sets state=revoked, no quarantine/no execution_started event, begin rejected, gate denied reason revoked; begin-before-revoke yields started_quarantined with execution_started before quarantine; begin_execution revalidates approval epoch/minimum/revocation epoch/bindings/expiry; gate denies revoked too. Tests 33 passed x5; ruff OK; CI rerun.
- #400 head 002c76b7: guest script fails closed without passwordless sudo; fixture/runner/binaries 0444/0555 owned runner user; out dir chowned nobody; Runner+Candidate run via sudo -n -u nobody; real guest probe on Lima VM binaryrepair: nobody write rc=1, chmod rc=1, out write rc=0, fixture SHA unchanged. Benchmark ELF is x86_64 vs VM aarch64, so full adversarial ELF run still requires x86_64 guest/independent test; 14 tests passed; CI rerun.
- M1 consolidated decision request posted (#399 comment 7862293574): #368 GUI ownership, order #367->#368->#369->#404->Jobs-only, reviewers for #400/#397/#404/#367-369, M3 alternate independent verification, #398/#399 superseded. #398 commented as old-plan artifact (7862293803); #399 not opened as new PR; Jobs-only branch a81f0fc1 remains reference only.
- #402: M2 independent review recorded (COMMENTED) on exact head 05db7c3; M4 formal approval pending; #403 not rebased until #402 merges. No main/CI/allowlist/CODEOWNERS change; no approval/merge; P0/R1/#355/Gate A-E OPEN; Production Verified/Release blocked; Release NOT_REQUESTED.
