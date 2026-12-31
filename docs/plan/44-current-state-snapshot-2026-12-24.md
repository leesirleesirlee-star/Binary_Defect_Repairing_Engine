# Historical snapshot — 2026-12-24 (PA-2 / #342; preserved)

Status: **historical dated tracker input only — not approval, merge, acceptance or production evidence.** This file preserves the 2026-12-24 10:40 SGT snapshot below as history; that section keeps its stated cutoff and is not current state. The 2026-12-25 refresh drafted in #342 before merged Plan 45 was superseded and is **not** duplicated here: for current 2026-12-25 state see [Plan 45 — Current project state 2026-12-25](45-current-project-state-2026-12-25.md); for 2026-12-24b history see [plan/44b](44-current-state-snapshot-2026-12-24b.md). Other post-cutoff merges/decisions (T1 decisions made/implementation pending; docs successors #469–#471 merged and #442–#444 closed; Replay DEFERRED / NOT ACTIVATED; G0 NOT ADOPTED / NOT EFFECTIVE; A414-01 accepted non-production) are recorded in Plan 45. Live GitHub heads, exact-head CI, mergeability and formal reviews remain authoritative.

## Historical snapshot — 2026-12-24 (10:40 SGT; superseded by Plan 45; preserved)

> Original status: dated tracker input only — not approval, merge, acceptance or production evidence. Snapshot recorded 2026-12-24 (10:40 SGT) for #342.

## Baseline

- main: `4263e242be7c7a8a7ded3658debcb56c81701d6f` (`4263e242`).
- Open PRs: **73**; open issues: **28** (from the supplied user baseline; not a fresh GitHub query).
- Current formal approvals: **0** for all PRs listed below. #342 has only an old **DISMISSED** review; it is not reusable and is not a current approval. No self-approval, merge or old-head approval is claimed.

> **Post-cutoff correction (2026-12-25):** at the 2026-12-24 10:40 SGT cutoff this table recorded A414-01 OPEN; **A414-01 is now accepted for current non-production scope** per #414 exact Head `3ff821bf947681d38a293ec75204ca68c63523ef`, M1 review `6497344569`, merged `1cc213962aca476d564005610f1220860f630579`. A414-02/03/04 remain non-production accepted residuals with production open. P0-09 remains open (T1/T2 implementation, module:gui writer, production P0-10). Current state: [Plan 45](45-current-project-state-2026-12-25.md).

## #414 Service Guard — old head vs new head (recorded separately)

| Item | Old head (audited) | New head (follow-up fixes) |
|---|---|---|
| Head | `5db5ab71016564a56c2bea99f5ec5724c959d808` (`5db5ab71`) | `0c69af42ed0218a59213f72ae73e4ab23dc9c124` (`0c69af42`) |
| Base | main `4263e242` | main `4263e242` |
| State | Superseded by the new head; independent adversarial audit at this head found DEFECT-1–4 and OBS-1/2; old-head exact CI run `51387405213` success applies only to `5db5ab71` | Follow-up commit fixes DEFECT-1–4 and OBS-1/2; **0 current formal approvals**; exact-head CI/review for `0c69af42` is not asserted in this snapshot and must be verified live |

**Fixed at new head (`0c69af42`):**

- **DEFECT-1** — advance recovery gating/authorization ordering.
- **DEFECT-2** — revocation history by exact approval record.
- **DEFECT-3** — schema validation includes immutability/append-only triggers.
- **DEFECT-4** — malformed executor result quarantine.
- **OBS-1** — intent identity checks.
- **OBS-2** — provider binding strategy cross-check.

The strict xfail markers were removed and the audit tests now pass at the follow-up head (per the audit report on the #414 branch). The D1–D7 implementation submitted does **not** equal acceptance; old-head CI green and audit fixes are not M1 APPROVED/ACCEPTED.

### Open residuals on #414 (all OPEN)

| ID | Residual | Status | Note |
|---|---|---|---|
| A414-01 | Approval/SQLite non-atomic window | **OPEN** | Persisted Task approval file and SQLite guard store/epoch are not one atomic transaction; an approval file replacement/removal after pre-intent revalidation and before the durable intent write is not observed by SQLite. |
| A414-02 | Issuer unsigned | **OPEN** | Approval authority remains a host-persisted JSON Task approval; issuer attribution is best-effort (`unattributed-persisted-approval`); no signing key, KMS/HSM or production trust root authenticates the issuer. |
| A414-03 | Raw SQLite tamper | **OPEN** | A raw SQLite writer is outside the guard boundary (can drop triggers or use `INSERT OR REPLACE`); SQLite triggers are not a raw-writer boundary. DEFECT-3's schema trigger validation does not make raw tamper-proof. |
| A414-04 | E03 primitive | **OPEN** | `pipeline.repair.s1_engine.apply_strategy` / engine module CLI (E03) and private `_execute_s1_core`/`_execute_prepared` primitives remain importable without guard/permit at the engine layer; no production caller observed, but the engine-issued permit/unforgeability residual remains open (separate `module:repair` work if required). |

No production Trust Root, production key, Release, exactly-once guarantee, or P0-09 acceptance is claimed.

## PR heads at snapshot (0 current formal approvals)

| PR | Head | Topic / note |
|---|---|---|
| #448 | `1943914c20ba0549462c83305e71be7a53e92407` (`1943914c`) | CompilerRuntimeSnapshotV1; base is stack parent #447 `1566840d` and is **behind main** `4263e242` |
| #461 | `f9c4f7a7bea4179e890a92b80e1061259538533c` (`f9c4f7a7`) | #438 Jobs successor (job binding in inspect-outcome CLI) |
| #463 | `9d0b89d2430448bff06f1ad2691b1ec114286c79` (`9d0b89d2`) | current-main four-surface ART-04/05/06 audit |
| #464 | `6feb622569fa53df1988e5d1b240b013e5dda7f7` (`6feb6225`) | read-only OutcomeV2 and live-AI evidence audits |
| #465 | `d38c9f261db77f32bfcc4558e5ec55f0f7706377` (`d38c9f26`) | read-only GitHub PR audit foundation; PA-1 snapshot lands here |
| #429 | `e882d284bb9936ec65b96463d06002f6872927f6` (`e882d284`) | hermetic read-only replay redesign (D6) |
| #454 | `ff2980d3d87f11c7fee143b79e01e962947ed472` (`ff2980d3`) | P0-8 clean-main evidence workflow proposal / owner checklist |
| #460 | `9ea835d34941fec59b5ff58e4d6d4e63ad2ece94` (`9ea835d3`) | legacy isolation matrix extension |
| #462 | `be46f55295b7e288bf63456c71adbaf8795eebce` (`be46f552`) | GUI `preview=1` fail-closed routing successor |
| #417 | `b821068edede5cd96b9aee92af9b06bf91dff758` (`b821068e`) | Wave 5A archive current-state mapping |
| #342 | `1995fc865bfb870a54ed30ea98a5d27cf8982f33` (`1995fc86`) | this snapshot PR; only old **DISMISSED** review (not reusable) |

All listed PRs have **0 current formal approvals**. #414 (old/new heads above) also has 0 current formal approvals.

**R-W2 context:** D1–D7 are DECIDED (#455 comment 7999667354; snapshot decision #448 comment 7999704790), scope limited to the minimum Jobs Service Guard (not production Trust Root/key/Release/exactly-once/P0-09 acceptance). #455 remains the reference/decision pack; #420 is historical decision input superseded by the #455 decision (+ M1 decision), not current authority. Submitted implementation does not equal acceptance.

## Stack, mergeability and issue cautions

- **Broken stacks:** #416, #437, #449 — recorded as broken stacks; do not treat them as intact/merge-ready or as valid dependency bases.
- **#430:** mergeable state **UNKNOWN**; do not assume it is mergeable.
- **#448:** base is **behind main** (head `1943914c`, stack parent #447 `1566840d`, main `4263e242`); rebase/restack is required before merge.
- **#354:** remains **OPEN**.
- **#355:** **CLOSED**; closure is **not** completion and not acceptance.

## Decisions, D-03 and registers

- **D-03 is ACTIVE:** temporary M1+M2 P0 execution/Critical review exception; expiry is the earlier of M4 return or **2026-12-31 23:59:59 SGT**; **P0-only**. D-03-EX numbering/ledger remains by M1; no D-03-EX is claimed by this snapshot.
- **No acceptance/register changes:** this snapshot changes no acceptance status and no register (including P0-8 residual register, P0 acceptance, D-03-EX ledger, or issue closure state). It is a tracker input only.
- **No acceptance claims:** not M1 APPROVED/ACCEPTED, not merged, not P0-09 closure, not R-W2-01/02 closure, not exactly-once, not production Trust Root/key/Release, not production Verified/SUPPORTED, not P0-8 acceptance, and no claim of R1/#395 D4 completion.

## P1/P2 parked assets index — parked; explicitly not duplicate implementation

The following P1/P2 assets are parked and are indexed here for tracking only. This snapshot does not implement, revive, rebase or duplicate them, and no duplicate implementation should be created from this list; any future work remains gated by M1/M4/Owner approvals.

- #310 stack
- #319, #321
- #324–#326
- #331–#335
- #327, #328, #336–#344
- #396
- #411
- #405
- #348
- #197

## Evidence and references

- **PA-1 snapshot reference path:** `docs/evidence/github-pr-state/2026-12-24-current/` (PA-1 landing in #465; at the 2026-12-24 10:40 cutoff #465 was open/unmerged; #465 later merged as febc693, so the path is now on main — historical cutoff note only).
- #465 head `d38c9f26` carries the read-only GitHub PR audit foundation / PA-1 work.
- Historical Plan 37 snapshots — including the 2026-12-24 02:10 SGT snapshot section and all older sections — are preserved unchanged in [Plan 37](37-project-closeout-execution-backlog.md). This file is the newer dated tracker input and does not rewrite them.
- Basis: supplied 2026-12-24 state and user baseline (73 open PRs / 28 open issues), plus the #414 audit report reference; live GitHub remains authoritative for exact heads, CI, mergeability and formal reviews.
