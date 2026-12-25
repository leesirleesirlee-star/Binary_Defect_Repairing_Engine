# P0-09 evidence increment — 2026-12-24 (PR #417 archive)

**Status:** Additive dated evidence summary for PR #417. Records the live 2026-12-24 P0-09 / Service Guard (#414) independent-audit-fix evidence, current PR heads/CI/review state, #463 attack-matrix mapping and residual tracking. It is an index/evidence record only: not approval, not M1 acceptance, not P0-09/P0-8 acceptance, not Gate A–E passage, not production Trust Root/Release/Verified, and not exactly-once.

**Date:** 2026-12-24 SGT (generated 2026-12-24 UTC).
**Live main at this increment:** `4263e242be7c7a8a7ded3658debcb56c81701d6f`.
**Open PRs:** 73 (read-only GitHub search `is:pr is:open` at this increment; includes #414/#448/#461/#463–#465/#429 and this archive PR #417).
**Archive base (parent #417 head):** `b821068edede5cd96b9aee92af9b06bf91dff758`; root archive manifest revision 4 SHA-256 `fad0d6c34fb55f55df5eeae431a25c40717feb03201a613cf53f2a7001870b70`; root SHA256SUMS SHA-256 `0cd085d90a07be90fc956c3cf2f23ed3eed99d341e51a8a913cf97fb6e983631` (CI run `51402991671` success for that parent head).
**Increment location:** `docs/evidence/p0-09-1-wave5a/summary/2026-12-24-p0-09-increment/` with this summary, `manifest.json` (dated increment) and `SHA256SUMS`.

## 1. Frozen history and archive integrity (do not rewrite)

- Root archive snapshot base main: `cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0` (Wave 5A, 2026-12-20); evidence snapshot commit `2b97fdd76115cdcef1b13de45a00cca31d850907`.
- Original archive source heads: #414 `0028c38d52dae7a6b8b07e7df403fbc73a83a519`, #409 `8d4d3244bbbbd768f2e17ec5cea2f4b983f06029`; original #423 head recorded in the 2026-12-23e mapping `4402314a3cdf` (all historical; not current heads).
- Root archive revision 4 and all of its 114 content files (including README.md, REPRODUCE.md, the 2026-12-23e/2026-12-24 mapping files, raw evidence and scripts), plus the root manifest.json and root SHA256SUMS, are preserved byte-identical by this increment; earlier revisions 1–3 remain unchanged git history. They are not rehashed, renumbered or rewritten here.
- Prior #414 Service Guard head `5db5ab71016564a56c2bea99f5ec5724c959d808` (exact CI `51387405213` success; 0 formal reviews) is historical and superseded by audit-fix head `0c69af42ed0218a59213f72ae73e4ab23dc9c124`; the old head must not be cited as current or fixed.
- Historical raw evidence was generated on old main `cd8c2cd` and the original PR heads, NOT on main `4263e242` or any later main.

## 2. #414 Service Guard — old head vs new head (separate records)

### 2.1 Old head (superseded historical; do not use as current)

| Field | Value |
|---|---|
| Head | `5db5ab71016564a56c2bea99f5ec5724c959d808` |
| Base | main `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Exact CI | run `51387405213` success (test + modules) |
| Formal reviews | 0 |
| State | OPEN at the time; superseded by `0c69af42...`; not merged |
| Audit result | Independent adversarial audit found DEFECT-1–DEFECT-4 and OBS-1/OBS-2 on this head; do not present this head as fixed or approved |

### 2.2 New head (current for #414)

| Field | Value |
|---|---|
| Head | `0c69af42ed0218a59213f72ae73e4ab23dc9c124` |
| Base | main `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Exact CI | run `51415207955` success (test + modules) |
| Formal reviews | 0 |
| State | OPEN; pending M1 exact-head review; not merged; no approval |
| Local tests (reported for this head) | `tests/jobs` 228 passed (including 110 passed new audit tests; no strict xfail); `ruff check .` clean; `check_modules --base origin/main --labels module:jobs` OK |
| Evidence class | **PR_HEAD_OBSERVED only** — not merged-main evidence, not M1 acceptance, not P0-09 closure |

**Audit defects fixed in `0c69af42`** (old strict xfails converted to normal assertions; no strict xfail remains in the audit tests):

- **DEFECT-1 (High):** unconditional `store.recover()` before authorization could quarantine an active APPLYING/APPLY_INTENT_DURABLE claim under duplicate/unauthorized `execute`; fix moves recovery after authorization + binding validation, restricts post-intent recovery to lease-expired residuals, and leaves active claims intact. Tests cover duplicate concurrent execute, unauthorized execute, and intent-to-APPLYING concurrency.
- **DEFECT-2 (High):** revocation bookkeeping kept only the latest revoked binding/record digest, allowing resurrection of an older revoked approval and wrongly denying fresh same-binding records; fix adds an append-only revoked-approval history keyed by job + binding + record digest, checks the exact record digest, treats a fresh record as new authorization, and keeps old records revoked.
- **DEFECT-3 (Medium):** schema validation omitted required immutability/append-only triggers; fix requires the required trigger/table/column set and fails closed `migration_failed` when missing.
- **DEFECT-4 (Medium):** malformed executor result shape raised `AttributeError` after intent and left the claim APPLYING; fix validates result shape/types and routes malformed results to OUTCOME_UNKNOWN/QUARANTINED.
- **OBS-1:** `record_intent` now checks embedded job/claim/owner/fencing identity against the row.
- **OBS-2:** guard cross-checks provider binding job/strategy/request_fingerprint against the submitted request.

**Local 228 jobs tests / exact CI:** the 228-passed local `tests/jobs` result and 110 audit-test pass count are reported in #414 comment `8005521846` for head `0c69af42`; exact CI run `51415207955` success is authoritative for the PR head. Neither is merged-main evidence or acceptance.

### 2.3 Residuals A414-01..A414-04 (this increment's tracking IDs)

A414-01..A414-04 follow the user-approved A414 residual numbering: A414-01 approval-file vs SQLite non-atomicity (R-1); A414-02 issuer not cryptographically authenticated/unsigned (R-2); A414-03 SQLite trigger not strong tamper protection (R-6; raw DROP trigger / INSERT OR REPLACE, same-UID malicious process threat model); A414-04 E03 `pipeline/repair/s1_engine.py` `apply_strategy` still directly importable / engine-issued permit decision (R-5). They are evidence-tracking IDs only; they do not modify the P0-8 register, P0-09 acceptance, or any Gate. At-most-once != exactly-once (R-3) and post-intent non-rollback (R-4) are kept as separate R-* residual notes below.

| ID | Audit ref | Residual (status) |
|---|---|---|
| **A414-01** | R-1 | **Approval-file vs SQLite non-atomic window (OPEN; M1 decision needed).** Replacement/removal of the persisted Task approval after the final pre-intent re-read and before the intent write is not observed by the SQLite transaction; the test shows Apply=1/TERMINAL is possible in that window. Operator SQLite revocation in the same window increments the epoch and blocks at `record_intent`. A stronger storage boundary requires M1 decision; production trust root/atomic approval store is P0-10/out of scope. |
| **A414-02** | R-2 | **Unsigned/unattributed issuer (OPEN; P0-10 boundary).** Issuer is read from persisted approval/task (`approved_by`/`actor`, or explicit `unattributed-persisted-approval`); no signing key/trust root verifies the approval; `issuer_attributed` is informational. A host writer can forge the Task file; current authority is non-production only. |
| **A414-03** | R-6 | **SQLite trigger not strong tamper protection (OPEN; same-UID malicious process threat model).** Raw SQLite can DROP triggers or use INSERT OR REPLACE; triggers protect API/SQL mistakes and are not a tamper-proof boundary. Host filesystem/SQLite write access is outside the trust boundary; do not claim a tamper-proof DB. |
| **A414-04** | R-5 | **E03 `pipeline/repair/s1_engine.py` `apply_strategy` still directly importable / engine-issued permit decision (OPEN; M1 decision needed).** `pipeline.repair.s1_engine.apply_strategy` (and its module CLI) calls Apply with no guard/permit; `s1_service._execute_s1_core`/`_execute_prepared` are importable unguarded primitives. The production entry graph has no production caller outside guarded `s1_service`; separation is by call-site audit/naming. If M1 requires an engine-issued permit/unforgeability, a separate `module:repair` PR is needed; documented in `docs/jobs/service-guard.md`. |

**Separate R-* residual notes (not part of the A414-01..A414-04 list):**

- **R-3 — At-most-once is not exactly-once (OPEN).** Fencing prevents stale owners from committing/advancing and post-intent ambiguity quarantines without auto-retry, but external executor side effects before a crash cannot be undone; no engine idempotency/dedup proof and no exactly-once claim.
- **R-4 — Post-intent side effects cannot be rolled back (OPEN).** Revocation after durable intent does not undo intent or external effects; post-intent failure quarantines instead of rolling back; manual reconciliation records resolution to TERMINAL without outcome/executor; no automatic compensation, PASS or Verified.
- **R-8 — First-open WAL contention (OPEN availability residual).** First-open WAL under a write lock fails closed `store_busy`; fail-closed, not a safety bypass. **R-13 — Trigger-message/inventory drift.** Documentation/inventory cleanup; no execution path affected. **R-14 — DB/directory permission side effect.** 0700/0600 chmod on open; owner-only boundary noted.

The full independent audit (`docs/jobs/SERVICE_GUARD_INDEPENDENT_AUDIT.md`, §7–§8, R-1..R-14) remains the reference; R-7/R-9 are the OBS-2/OBS-1 findings fixed above, and R-10..R-12 record the operator-auth/store-API trust surface, test-only convention boundary and crash-coverage limits.

**#414 non-claims:** not P0-09 closure; R-W2-01/R-W2-02 are not claimed closed; not exactly-once; not production Trust Root/signing key/Release/production Verified; not M1 acceptance; D-03-EX candidate only (M1 records ledger). The audit tests were merged into #414 rather than a separate PR. After #414 merges, #461 needs a normal rebase and exact-head CI re-run.

## 3. #463 attack matrix mapping — REC-02 remains NOT_RUN on main

- #463 is OPEN; Head `9d0b89d2430448bff06f1ad2691b1ec114286c79`; base main `4263e242`; exact CI run `51415350459` success; 0 formal reviews; not merged; pending M1 exact-head review.
- #463 adds the declarative 15-case P0 attack matrix across 12 categories (12 host-test cases and 3 honest NOT_RUN: GST-02 guest cleanup, REC-02 recovery, REL-02 production trust root), the Gate A–E evidence map (only UNKNOWN/PENDING/FAIL; CI success never becomes PASS; accepted writes rejected), the cross-stage residual risk register (CSR-01..09), the legacy retirement checklist, and the current-main four-surface audit.
- **REC-02 (Recovery)** in the #463 attack matrix (`docs/acceptance/p0-attack-matrix.json` at head `9d0b89d`): `test_node=NOT_RUN`; initial state "Service Guard claim/intent state available on a merged main (PR #414 is open, not merged on main 4263e242)"; injected failure "Crash between durable Apply intent and Apply result, duplicate Apply attempt, or stale/expired claim recovery"; expected state `AT_MOST_ONE_APPLY_OUTCOME_UNKNOWN_NO_AUTO_REPLAY`; `apply_count_required=0`. **REC-02 is NOT_RUN on main and remains NOT_RUN until Service Guard is merged and recovery is exercised on merged main.** PR-head #414 audit tests and local runs cannot be substituted for main evidence.
- The four-surface audit records that #423 already covers ART-04/05/06/EVI-06; local current-main 46+13 tests pass, but this does not change the frozen P0-8 register (36-case denominator; 18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN; ART-04/05/06/EVI-06 remain PARTIAL; P08-R001–R010 `m1_acceptance` PENDING).
- #463's matrix/Gate map are evidence tooling input only: not acceptance, not approval, not a Gate A–E PASS.

## 4. Current state of other P0-09/P0-10-adjacent PRs (live 2026-12-24 SGT)

All rows below are OPEN, have **0 formal reviews**, are **not merged**, and are **not approvals/acceptance**. Exact CI is the success run for the exact listed head only; cancelled/failed/older runs are not counted.

| PR | Role | Head | Base | Exact CI run (success) | Current state / notes |
|---|---|---|---|---|---|
| #448 | CompilerRuntimeSnapshotV1 (contract stack) | `1943914c20ba0549462c83305e71be7a53e92407` | stack parent #447 `1566840de9e52388db44be9ab08be2de39daf3ff` (`feat/contract-instantiation-freeze-v2`), not main | `51388319429` | OPEN; pending M1 review; M1 snapshot decision comment `7999704790`; #448/#449/#450 non-mergeable until M1 review/snapshot gate acceptance; #445–#453 pending snapshot review/reconciliation; base behind main; implementation submitted is not acceptance |
| #461 | #438 Jobs successor fix | `f9c4f7a7bea4179e890a92b80e1061259538533c` | main `4263e242` | `51389586775` | OPEN; pending M1 review; pre-#414 base (needs normal rebase + exact-head CI after #414 merges); #438 supersession only after M1 confirms; not approval/merge |
| #463 | P0 attack matrix, Gate A–E map, residual risk tooling | `9d0b89d2430448bff06f1ad2691b1ec114286c79` | main `4263e242` | `51415350459` | OPEN; pending M1 review; 15-case matrix with REC-02 NOT_RUN on main; Gate A–E map only UNKNOWN/PENDING/FAIL; no acceptance writes |
| #464 | Read-only OutcomeV2 and live-AI evidence audits | `6feb622569fa53df1988e5d1b240b013e5dda7f7` | main `4263e242` | `51415357763` | OPEN; pending M1 review; read-only audits only; reports actual current-main bindings and MISSING gaps for compiler runtime snapshot/guest/backend; live-AI checker treats missing request_id/response_sha256/metadata as MISSING (never backfilled); existing 2026-12-12 records remain MISSING; 7-fixture 2026-12-18 evidence NOT_RUN/MISSING in checkout; no new live run |
| #465 | Read-only GitHub PR audit foundation | `d38c9f261db77f32bfcc4558e5ec55f0f7706377` | main `4263e242` | `51415361597` | OPEN; pending M1 review; read-only API audit; DAG snapshot 70 nodes / 38 main edges / 32 stack edges; base_behind_main 51; broken_stack 3 (#416/#437/#449); superseded 2 (#418←#462, #438←#461); approval_eligible 17 (older parked PRs only); current requested PRs 0 formal reviews; #430 mergeable UNKNOWN; repo hygiene report-only 156 findings (32 high/85 medium/36 low/3 info); docs links 214/0 broken; evidence SHA256SUMS 5/5, manifest 4/4; no review/approval/merge; #414/#448/#461 heads unchanged by #465 |
| #429 | Replay read-only redesign (D6) | `e882d284bb9936ec65b96463d06002f6872927f6` | main `4263e242` | `51403271160` | OPEN; pending M1 review + M1 confirmations on D6 interpretation/`not_run` rule/V2 base; read-only hash/binding replay, no candidate/manifest/Outcome/Evidence/Release writes, no model/provider/verifier calls, no verdict; states matched/not_run/unsupported/invalid/hash_mismatch; committed fixture has no historical Outcome/Evidence -> `not_run`; old apply-based evidence retained as historical non-Replay tests; V2 fixture/schema/CLI/observation changes documented; #430–#437 not yet adapted; local tests/jobs 114 passed reported; not approval/merge; D-03-EX candidate |

Notes:

- #465's DAG snapshot recorded 70 nodes at its capture; the live open-PR count at this increment is 73. Do not treat 70 as the live count.
- All exact heads/CI/reviews above were checked read-only via GitHub API on 2026-12-24 SGT; no GitHub write occurred.

## 5. Unchanged boundaries and non-claims

- **#354 remains OPEN**; #355 CLOSED is not legacy-retirement completion. No PR in this increment closes #354.
- **P0-8 register unchanged:** frozen 36-case denominator; 18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN; P08-R001–R010 `m1_acceptance` remain PENDING. This increment does not edit the register or its Markdown.
- **No P0-09 acceptance change:** no P0-09 closure, no M1 approval/acceptance, no Gate A–E pass; P0 Gate A–E not passed.
- **No production claims:** no production Trust Root/signing key, Release, production Verified, SUPPORTED, or exactly-once claim. D-03 remains temporary active; D-03-EX candidates require M1 ledger records and are not approvals. ADR-0019 remains not effective; R1/#395 remains separate.
- **PR-head observed ≠ main acceptance:** all #414 audit tests, local runs, and PR CI are PR-head observations only. Old root archive evidence was generated on main `cd8c2cd`/original heads, not on main `4263e242`; this increment is a live-state evidence record, not a regeneration of historical evidence on new main.
- **This increment is not:** approval, merge, formal review, M1 acceptance, P0-8 acceptance, P0-09 closure, Gate A–E pass, or release.

## 6. Integrity and verification

- Root archive files (all prior summaries, raw/, scripts/, README.md, REPRODUCE.md, root manifest.json, root SHA256SUMS) are byte-identical to archive head `b821068e...`; no old hash is mutated. Root `shasum -a 256 -c SHA256SUMS` still verifies 115/115 entries (114 content + root manifest).
- This increment has its own `manifest.json` (`manifest_kind: dated-increment`, `increment_id: p0-09-evidence-increment-2026-12-24`) and `SHA256SUMS` in `summary/2026-12-24-p0-09-increment/`. `manifest.files` lists exactly the content file `P0_09_EVIDENCE_INCREMENT_2026-12-24.md`; `SHA256SUMS` lists that file plus `manifest.json` (2 entries), excluding `SHA256SUMS` itself.
- Validate from the increment directory with `shasum -a 256 -c SHA256SUMS` (or `sha256sum -c SHA256SUMS`). The root archive is validated separately from the archive root; do not merge the two checksum sets.
- This increment does not re-run Wave 5A or the #414 audit; it records the current evidence state and references by exact head/CI/comment IDs. Exact CI and the PR-head evidence remain external to this archive.
