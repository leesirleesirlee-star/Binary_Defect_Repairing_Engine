# 45 — Current project state (2026-12-25)

**Status: live-verified current-state snapshot — documentation only; NOT acceptance, NOT a review, NOT an approval, NOT a merge, and NOT a Gate/Release/Verified/SUPPORTED claim.** Captured **2026-12-25 16:33 SGT (08:33 UTC)** from live GitHub API reads (main ref, Actions run/jobs, open PRs/files/labels/reviews/check-runs, issues) plus repository checks on main `dd6bc071ea53e41655a2b101689dbd044362df0a`. Counts, heads and CI are point-in-time; **re-check GitHub for live state**. This document is the current entry pointer; the dated Plan 37 snapshot/backlog remains history and is not rewritten here (#342 owns its detailed refresh).

> **Plan numbering note:** Plan 40 is **occupied** by open PR #327 (`docs/plan/40-ws6-benchmark-preregistration.md`); 41 is occupied by #339, 42 by #341, 43 by #344, and 44 by #342/#396. Main has no plan/40+ file (its highest plan number is 39; plans 37–39 exist). Per the task fallback (verify on main **and** open PRs; use next free and note), this snapshot uses the next free number, **45**. No existing plan/40–44 file or PR was changed.

## 1. Live snapshot at a glance (captured 2026-12-25 16:33 SGT)

- **Main:** `dd6bc071ea53e41655a2b101689dbd044362df0a` (`fix(jobs): add system auto-contract successor for Jobs admission (#461)`).
- **Latest observed main push CI run:** `51604096640` (`ci`, event `push`, branch `main`, head `dd6bc071`): **`test` completed/success; `modules` completed/skipped** (no PR module-check needed on main push).
- **Open PRs:** **77** at capture (**78** once this new docs PR opens). Open non-PR issues: **27**.
- **Open-PR priority labels:** **37** `priority:P0`, **24** `priority:P1`, **7** `priority:P2`, **9** without any priority label (#418, #442, #443, #444, #466, #467, #469, #470, #471). Also `status:parked` 28, `status:deferred` 11.
- **Batch2A:** 13 PRs (#445–#453, #469–#472) are open with **exact heads below and 0 formal reviews** (no APPROVED/CHANGES_REQUESTED review recorded on any current head at capture).
- **Merged on main vs open/closed:** merged basics #288–#299, #358/#359/#363/#365/#362, and limited-scope #414/#461/#460 plus M1-accepted/closed #354; closed-unmerged #360/#361/#364/#366 are **not** main capability. See §2.
- **P0-A…P0-H** (working grouping for this snapshot): see §4. **P1/P2 queues:** see §5. **Governance:** §6. **M1 decision queue:** §7.

## 2. What is on main, what is not

### 2.1 Merged basics — limited to their recorded scope

| PRs | Observed state | Scope / limit |
|---|---|---|
| **#288–#299** (12 PRs; includes **#294/#295/#296/#297/#298/#299**) | All merged 2026-12-16 | WS2b/WS3/WS2d baseline delivery: legacy S1.1 engine/verify adapters, Charter V2.0.1 source, contract lifecycle/OutcomeV2, infra facade, Strategy Authoring interface, immutable verification evidence bundle + signed release envelope (#294), two-proof gate + coverage matrix (#295), guest backend/attestation (#296), GUI four-workspace surface (#297), guest attestation/BehaviourProof binding (#298), WS2d E2E/adversarial acceptance tests (#299). These are merged baseline implementations/evidence scoped to their recorded fixtures/contracts — not current general acceptance, not P0-09/Gate/Release capability. |
| **#358/#359/#363/#365/#362** | All merged 2026-12-18 | Legacy GUI live path retirement/isolation (#358 shim, #359 default `/api/pipeline/live` 410 + capability view, #363 ADR record); Charter V2.0.1 PDF publication (#365); P0 final acceptance package with honest pending statuses (#362). |
| **#414** | Merged **`1cc213962aca476d564005610f1220860f630579`** at 2026-12-24T14:17:47Z; M1 **APPROVED** exact Head `3ff821bf947681d38a293ec75204ca68c63523ef` (review `6497344569`, D-03-EX-04); 0 formal review on old head remains historical | Jobs Service Guard (D1–D7/AUTH-04): persisted Task approval + SQLite authority/claim/intent/revocation/quarantine; `execute-s1` payload only `root`/`job`/`strategy_artifact` with caller authority rejected. **Limited scope:** implements minimum Service Guard under non-production trusted-host boundary; **does not close P0-09** (bootstrap Option B residual + separate `module:gui` writer PR + production Trust Root/IAM remain open); not exactly-once, not production Trust Root/Verified. |
| **#461** | Merged **`dd6bc071ea53e41655a2b101689dbd044362df0a`** at 2026-12-24T14:24:20Z | Rebased onto `1cc21396` and merged after #414; Jobs-only system provisional `RepairContractV1` auto-contract slice (#438 extraction). **Limited scope:** auto-contract is a system draft only and **requires human approval before any execution**; it is **not** Verified, not execution authorization, not formal approval; GUI/API upload forwarding is a separate pending integration. #461 merge does **not** close P0-09/Gate. |
| **#460** | Merged **`3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7`** at 2026-12-24T07:05:48Z | Legacy isolation regression matrix + audit docs; #354 acceptance reviewed the 17 legacy-isolation/PA-5 tests on this main; limited to legacy isolation/regression scope. |
| **#354** (issue) | **Closed/accepted by M1 at 2026-12-24T14:15:13Z** (comment `8035812683`) | Legacy GUI live path retirement/isolation acceptance (#358/#359/#363/#460 + package); limited to that scope — not P0-09 closure, not a Gate PASS, not a release claim. |

Other merged governance baseline: **#457** (ADR-0018 review-policy clarification) and **#458** (CONTRIBUTING review wording aligned to CODEOWNERS, D-02 successor) merged 2026-12-23; **#456** closed.

### 2.2 Closed-unmerged — NOT main capability

| PR | Why closed-unmerged | Current status |
|---|---|---|
| #360 | P0 live-AI candidates + GitHub-cloud verifier acceptance (#356/#357) | Closed, **not merged**; not main capability; do not cite as delivered. |
| #361 | Bounded-scan asm guard authoring helper (#356) | Closed, **not merged**; not main capability. |
| #364 | Explicit audited V3-guard to legacy EditManifestV1 adapter (#356) | Closed, **not merged**; not main capability. |
| #366 | Safe provider response metadata capture in run_plan (#357) | Closed, **not merged**; not main capability. |

Their branch/history remains, but none is a current main feature, acceptance input or Live-AI evidence.

## 3. Batch2A — 13 PRs, exact heads, CI, 0 formal reviews (captured 2026-12-25 16:33 SGT)

All are open; all had latest exact-head `test` and `modules` completed/success at capture (#469 also `cloud native acceptance` success); **0 formal APPROVED/CHANGES_REQUESTED reviews** on current heads. #445→#446→#447→#448→#449→#450→#451→#452→#453 is a stacked chain; #469–#472 are based on current main `dd6bc071` (with #472 design only). Re-check CI after any push.

| PR | Title (short) | Exact Head | Latest exact-head CI | Formal reviews |
|---|---|---|---|---|
| #445 | docs(contract): ADR-0020 + policy contract instantiation interface | `64e31e0f018231385f5adeaf293c14dbd8128698` | test success; modules success | 0 |
| #446 | feat(contract): policy pack, approval record, repair intent v1 (CL1) | `b883f15ffe05b937d9bbbb5295cc702dfa6025d3` | test success; modules success | 0 |
| #447 | feat(contract): instantiation record and freeze v2 (CL2) | `1c420434463a70a96fe6f760c85eb732ddf10d24` | test success; modules success | 0 |
| #448 | feat(contract): CaseSetV3 + deterministic contract compiler (CL3) | `1da5dd05c698e243bcb3c7c0c28337e94db01309` | test success; modules success | 0 |
| #449 | feat(contract): optional RepairJobV1 lifecycle fields (CL4) | `8b69e66973009cbe0ed7bf53739446c0cb827419` | test success; modules success | 0 |
| #450 | feat(jobs): policy contract lifecycle resolution + S1 gate (J1) | `e30a635b2d53ef3d5a8664097d44c527bdb4c120` | test success; modules success | 0 |
| #451 | fix(contract): rescope CLJ1 #451 (S1 partial; B1–B12 deferred) | `e9197e7b626914df986f15a7504026630d4581b5` | test success; modules success | 0 |
| #452 | fix(jobs): close CLJ1 lifecycle gate + CAS security gaps (S2) | `76589dfd3ae205073ef42817e69dc1505afe0a99` | test success; modules success | 0 |
| #453 | fix(contract): strict lifecycle schemas + oracle bundle (S3) | `a7a622d21457b7e3cc8d8743ea3a6773745b35a8` | test success; modules success | 0 |
| #469 | docs(fixture): current-owner wording (M2 docs-only successor to #442) | `d51cafe0ee481de2a78762d1f0b75d7aa8567e2c` | test success; modules success; cloud native acceptance success | 0 |
| #470 | docs(guest): current-owner wording (M2 docs-only successor to #443) | `c8f5c57a5f2a3240f60b39c6c39216d355dc5f45` | test success; modules success | 0 |
| #471 | docs(verify): current-owner wording (M2 docs-only successor to #444) | `f7cfaa143a37ba2980d09a169dffd5c495c938b0` | test success; modules success | 0 |
| #472 | docs(contract): capability registry consumer + certification gaps (#300) | `e288d143ff8650fb078eefdbdc7180ee0e036dde` | test success; modules success | 0 |

- #469–#471 are M2-authored docs-only successors under M1 written authorization comment `8024303940`; M1 exact-head review requested; originals #442–#444 remain open and untouched (#442 head `a5f3b214`, #443 `a4c7b922`, #444 `4dc40bc7`). They are counted in the 13 Batch2A PRs.
- #472 is the #300 capability-registry design contract (9 M1 decisions D1–D9 pending; P1 design, not implementation; #300 stays open).

## 4. P0-A…P0-H status (working grouping)

| Workstream | Current verified status | Key pointers / blocker |
|---|---|---|
| **P0-A — T1/T2 approval registration & migration** | **Design-pending; not effective on main.** T1 contract PR #468 (head `95ab9383662beecde587f1a6022a35a6860adc8e`, base `dd6bc071`, CI test+modules success, 0 formal reviews) requests **7 decisions + D1–D7**; T2 has no PR/implementation yet. Main retains M1-accepted temporary Option B bootstrap; no explicit `register-approval`/`migrate-approval` CLI; Option A strict is not implemented/effective. | #468; #416/#420 docs; [execute-approval.md](../jobs/execute-approval.md); #455 decision pack. M1 decision required before P0-09 acceptance/production cutover. |
| **P0-B — CLJ1 contract/policy lifecycle** | **9 stacked PRs #445–#453 open, exact heads/CI green, 0 formal reviews; none merged.** #445 ADR-0020; #446–#449 CL1–CL4 schemas; #450 J1 Jobs lifecycle/S1 gate; #451 rescoped S1 partial (B1–B12 deferred); #452 S2 lifecycle/CAS security; #453 S3 strict schemas/oracle bundle. Not production/main capability; M1 exact-head review and merge-order decision pending. | §3 table; #445–#453. |
| **P0-C — Replay activation (Wave 6D)** | **Open stack, not merged/active.** #429 hermetic replay core (`e882d284`), #430 OS-isolation runner (`02ec9d6a`), #431 `985dbdb0`, #432 `23e803ce`, #433 `8d6e7247`, #434 `e67f74bb`, #435 `0af8f844`, #436 `81999a2e`, #437 `641b70d7`; latest exact-head test+modules success; #431–#436 `status:deferred`, #437 P1 deferred. No Replay capability on main; activation/rebase/merge order requires M1 decision. | #429–#437; replay audit docs. |
| **P0-D — GUI** | **Not merged for current Wave 6C/6D scope.** #418 redesign (`bbf5c8af`, old base `cd8c2cd`), #424–#428 stack open CI green, #438 preview open with current-head CI failures, #462 fail-closed successor to #418 (`be46f552`, base `4263e242` which is behind main; CI test+modules green). #462 proposes fail-closed routing and asks M1 to confirm `preview=1` behavior; #418 supersede decision pending. A separate `module:gui` writer PR is **mandatory before P0-09 acceptance/closure**; until then GUI JSON writes are not formal approvals/revocations. | #462/#418/#424–#428/#438; #416 docs; M1 GUI decision. |
| **P0-E — Infra** | **Open audit/acceptance tooling, none merged.** #463 attack matrix/Gate map (`68393b5b`), #464 read-only OutcomeV2/live-AI audits (`931e1ddc`), #465 GitHub PR audit foundation (`7f96766b`), #417 Wave 5A evidence archive (`175ec344`), all on old base `4263e242` with CI green and being refreshed (tasks 15/16); #467 fail-closed legacy acceptance (`3b1cf277`, base `dd6bc071`, CI test+modules+cloud success); #454 P0-8 aggregator (`728b49e6`, base `dd6bc071`, CI green); #466 G0 proposal (`4f46f290`, base `3e85fa1c`, CI green) **NOT EFFECTIVE**; #342 Plan 37 refresh. No P0 closure. | §7; #463–#467, #417, #454, #466, #342. |
| **P0-F — P0-8 clean-main acceptance** | **NOT_RUN / blocked.** #454 aggregator/mapping open; **no real clean-main GitHub API capture has completed**; no `api_capture_verified`/`trusted_capture_attested` claim; P0-8 not passed. Workflow issues remain recorded for Owner/M1: `cloud-acceptance.yml` PR-trigger/green-run risk and `guest-evidence.yml` `|| true` masking; **no workflow files changed**; #454 + P0-8 workflow decision pending M1/Owner. | #454; P0-8 docs; workflow audit in #467 audit doc. |
| **P0-G — Live-AI 7** | **Not delivered/not captured.** The Live-AI 7 acceptance items remain NOT_RUN/blocked; closed-unmerged #360/#361/#364/#366 are **not** main capability; #373 read-only Live-AI design (head `92bdf505`, open; current-head modules check failing) and #464 read-only live-AI/OutcomeV2 audits are open only. No current main live-AI provider execution/verified evidence; no claim of completion or acceptance. | #360/#361/#364/#366 closed; #373/#464. |
| **P0-H — P0-10 Trust Root** | **Blocked / not implemented.** Production Trust Root, signing keys/custody/KMS/HSM, production issuer/approval authentication, and IAM are not implemented on main. Current AUTH-04 SQLite authority operates under the accepted **non-production trusted-host boundary** (A414-02/03/04 residual boundaries); production P0-10 remains separate and blocked. No production Verified/Release/exactly-once claim. | #414/#461 limited scope; M1/governance decisions (#405/#466 not effective). |

**P0-09 is not closed** by #414/#461/#460/#354: bootstrap Option B residual, the mandatory separate `module:gui` writer PR, and production Trust Root/IAM remain open.

## 5. P1 / P2 queues (parked/deferred, not active P0 work)

- **P1 — 24 open PRs:** analysis binary-facts stack #311–#318, #329, #330, #345, #351, #376, #377; repair research #320, #322, #378; infra WS6 #327/#341; evolve #328; P1/P2 acceptance matrix #344; Replay network closure #437; capability-registry design #472. Mostly `status:parked`/`status:deferred`; none merged; not part of current acceptance.
- **P2 — 7 open PRs:** evolve #336, #338, #340, #343; infra docs link hygiene #337; WS7 partner-pilot package #339; Plan 37 snapshot refresh #342. Parked/deferred; no acceptance.
- Queue counts across all open PRs: 28 `status:parked`, 11 `status:deferred`. These queues are not authorization to start P1/P2 work.

## 6. Governance, ownership and active decisions

- **Module owners (main `modules.json`):** M1 (@leesirleesirlee-star) — fixture, guest, verify; M2 (@huajinyao) — contract, infra, gui, jobs, evolve, repair; M4 (@hxw64) — analysis, ai, audit. M3 (@chenfanaichifan) and M5 (@lyz200807) retain seats and approval-pool eligibility without module-owner rows (ADR-0017 / D-01A; D-01A remains an active module-ownership fact).
- **CODEOWNERS / approval pool:** M1 (@leesirleesirlee-star), M3 (@chenfanaichifan), M4 (@hxw64), M5 (@lyz200807) — **any ONE APPROVED review from these four satisfies the formal approval gate for any path**. **M2 (@huajinyao) is implementation owner/ordinary reviewer, NOT a Code Owner/approval gate.** `protect-main` ruleset **id 27712309** requires 1 approval + code-owner review + required checks; no CODEOWNERS/ruleset/approval-pool/owner-of-record change is proposed here.
- **D-02:** Option A (four-person approval pool, any ONE valid APPROVED; consultation is not approval/veto) remains current policy; #457/#458 aligned ADR-0018/CONTRIBUTING; decision issue **#411 remains open** for disposition/closure.
- **D-03:** **ACTIVE temporary** P0 execution/Critical-review exception (#459): M2 + M1 P0 execution/critical-review exception, **expires earlier of M4 return or 2026-12-31 23:59:59 SGT**; no CODEOWNERS/ruleset/approval-pool/owner-of-record change; each Critical P0 used under it requires M1-recorded D-03-EX (e.g., #414 review `6497344569`, D-03-EX-04); M1-only operational approval and exact-head review.
- **G0 (#466):** **NOT EFFECTIVE.** Open PR #466 is a docs-only proposal for two-person execution delegation (head `4f46f290`, base `3e85fa1c`, CI green); it creates no authorization; requires written M1/project-owner decision with effective date/revocation. **#405 ADR-0019:** open, **PROPOSED/BLOCKED/NOT EFFECTIVE** (head `0f7186d2`, current-head modules check failing); no module delegation effective.
- **#354:** accepted/closed by M1 (comment `8035812683`), limited to legacy GUI live path retirement/isolation; not P0-09/Gate acceptance.

## 7. M1 decision queue (open; no decision claimed by this snapshot)

| Item | PR/issue & exact Head | Verified state / CI | Decision requested |
|---|---|---|---|
| T1 approval registration/migration contract | **#468**, head `95ab9383662beecde587f1a6022a35a6860adc8e`, base `dd6bc071` | Open; CI test+modules success; 0 formal reviews | **7 decisions + D1–D7** (Option A strict cutover, operator auth, register/migrate CLI/API, audit/idempotency/conflicts, rollback, T2 contract); T2 not opened; T1 not effective. |
| R-W2 reference/decision pack | **#455**, head `6c3d14d737e422678be6ffb3e9bae836bb798eb8`, base `dd6bc071` | Open; CI test+modules success | D1–D7 already recorded DECIDED (#455 comment `7999667354`; snapshot #448 comment `7999704790`); remaining disposition/next steps. |
| execute-s1 approval docs refresh | **#416**, head `37b053f16b9a13d99927073de64e33d80d0b76f8`, base `dd6bc071` | Open; CI test+modules success; 2 docs files | M1 review/disposition of refreshed current-main boundary docs. |
| Legacy acceptance fail-closed #467 | **#467**, head `3b1cf2777e406a15c8a79be453c0e9f48fa9db69`, base `dd6bc071` | Open; CI test+modules+cloud native acceptance success; 8 files | M1 exact-head review and acceptance/disposition (legacy-only hardening; workflows unchanged; workflow issues recorded for Owner/M1). |
| P0-8 clean-main aggregator | **#454**, head `728b49e6d4effa2d704193472cdec55826332af1`, base `dd6bc071` | Open; CI test+modules success | M1 review; P0-8 real capture remains NOT_RUN; P0-8 workflow decision. |
| R-W2 one-page proposal | **#420**, head `c4e6050e92f8d1e23f3c754ebf283c4b39de6d74`, base `dd6bc071` | Open; CI test+modules success | M1 disposition (superseded/closure); no closure claimed here. |
| G0 two-person delegation | **#466**, head `4f46f29087262d58497ba0475b3b8868b6d1e369`, base `3e85fa1c` | Open; CI test+modules success; **NOT EFFECTIVE** | Written M1/project-owner decision (effective date/revocation); no delegation effective. |
| CLJ1 chain | **#445–#453** exact heads in §3 | All open; CI test+modules success; **0 formal reviews** | M1 exact-head review/formal review and merge-order decision; #451 S1 partial/B1–B12 deferred. |
| GUI / #418 successor | **#462**, head `be46f55295b7e288bf63456c71adbaf8795eebce`, base `4263e242` (behind main) | Open; CI test+modules success; #418/#424–#428/#438 also open | M1 decision on #462 fail-closed routing/`preview=1`, #418 supersede, GUI stack and separate GUI writer path. |
| Replay activation | **#429–#437** (§4 P0-C) | Open; latest test+modules success; #431–#436 deferred, #437 deferred | M1 activation/rebase/merge-order decision; not merged/active. |
| P0-8 workflow | `cloud-acceptance.yml`, `guest-evidence.yml` | **Unchanged**; issues recorded (PR-trigger/green-run risk; `|| true` masking) | Owner/M1 workflow decision; no workflow permission/trigger changes in this PR. |
| Capability registry design | **#472**, head `e288d143ff8650fb078eefdbdc7180ee0e036dde`, base `dd6bc071` | Open; CI test+modules success; 0 formal reviews; P1 design | **D1–D9** M1 decisions; #300 stays open; no SUPPORTED/Release claim. |
| Owner-wording docs successors | **#469** `d51cafe0`, **#470** `c8f5c57a`, **#471** `f7cfaa14` (all base `dd6bc071`) | Open; CI test+modules success; **0 formal reviews**; #469 cloud acceptance success | M1 exact-head review/formal review; originals #442–#444 remain open; closure only after successor merge. |
| E1-01 / D-02 decision issue | **#411** | Open decision issue; D-02 Option A owner decision 2026-12-20; CONTRIBUTING alignment landed via #457/#458 | M1 decision/disposition/closure of #411. |
| Module delegation | **#466**, **#405** | #466 NOT EFFECTIVE; #405 open PROPOSED/BLOCKED/NOT EFFECTIVE | M1/project-owner decision; no delegation effective; no owner-of-record change. |

## 8. Non-claims and snapshot limits

- **No acceptance or gate claim:** this document is a dated snapshot, not a review, approval, merge, acceptance, or release decision. No **P0-09 closure/acceptance**, no Gate A–E PASS, no Release, no production Trust Root/key/IAM, no production **Verified**/**SUPPORTED**, no **exactly-once**, no automatic post-intent rollback, and no R1/#395 D4 completion are claimed.
- **No PR acceptance:** open PRs remain open; 0 formal reviews on Batch2A heads is a factual snapshot, not an approval. #414/#461/#460/#354 are merged/closed with only the limited scope stated in §2.
- **No unreviewed capability:** closed-unmerged #360/#361/#364/#366 are not main capability; P1/P2 and deferred items are not delivered; #466/#405 are not effective; T1/Option A is design-pending and not effective.
- **No workflow/Charter rewrite:** no workflow files or triggers were changed; Plan 37 detail is owned by #342 and preserved; this snapshot uses plan number **45** because 40–44 are occupied by open PRs (#327/#339/#341/#344/#342/#396). Re-check GitHub for live heads, CI, reviews and counts before acting.
- **Current authority pointers:** [Plan 34](34-generality-delivery-plan.md), [Plan 35](35-evidence-ledger.md), [Plan 37](37-project-closeout-execution-backlog.md) (dated detail; #342 refresh), [execute-approval.md](../jobs/execute-approval.md), [service-guard.md](../jobs/service-guard.md), [APPROVAL_AUTHORITY_MODEL.md](../jobs/APPROVAL_AUTHORITY_MODEL.md), [docs/README.md](../README.md), [AGENTS.md](../../AGENTS.md), [START-HERE.md](../../START-HERE.md).

[![](https://img.shields.io/badge/powered_by-dsh-4D6BFE?style=flat-square&logo=deepseek&logoColor=white)](https://github.com/deepseek-ai/deepseek-harness)
