# GitHub PR State Audit Refresh — 2026-12-24-current (PA-1 refresh of #465)

**Status: read-only evidence refresh; every artifact has `accepted=false`.**
This package is the refreshed snapshot/DAG/hygiene evidence for
[A01/A02/A03/A32] and supersedes the state snapshot in
[../2026-12-24/audit.md](../2026-12-24/audit.md) while preserving that older
package unchanged. Nothing in this package approves, merges, labels, closes,
rebases or otherwise mutates any PR, issue, branch or GitHub state. The live
collection used only HTTP GET requests to `https://api.github.com`. The
operator token is supplied only through the `GH_TOKEN` (or `GITHUB_TOKEN`)
environment variable for the command; it is never printed, stored in an
artifact or committed, and no local credential path is recorded in this
package or in the generators.

## 0. Snapshot facts and lead verification checklist

| Fact | Value |
|---|---|
| Repository | `leesirleesirlee-star/Binary_Defect_Repairing_Engine` |
| Branch / base | `feat/infra-github-audit-foundation`, based on `main` `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Snapshot `generated_at` | `2026-12-24T04:04:55Z` (2026-12-24 12:04:55 SGT) |
| Collector cutoff / point-in-time | `collector_cutoff_at=2026-12-24T04:05:55Z` (12:05:55 SGT, observation end); `snapshot_is_point_in_time=true`; `post_snapshot_changes_unknown=true` |
| `main_sha` at snapshot | `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Open PRs (all pages) | **73** |
| PRs audited in `prs[]` | 73 (full open set; requested summary below is a subset) |
| API requests used | 486 GETs, all to `api.github.com`; `authenticated=true`, `read_only=true` |
| Snapshot completeness | `snapshot_is_complete=true`; top-level `unknown_fields=["branch_protection","d03_exception_register","d03_status"]`; no per-PR unknown fields |
| Token / body leakage check | no token, no PR body, no review body, no comment text in any artifact |

Lead verification checklist (checked against the live snapshot):

| Expected | Observed | Status |
|---|---|---|
| 73 open PRs | `open_pr_count=73`, `pr_count=73`; list 311..465 | PASS |
| main `4263e242` | `main_sha=4263e242be7c7a8a7ded3658debcb56c81701d6f` | PASS |
| #414 head `0c69af42` | `head_sha=0c69af42ed02...` (22 files, CURRENT, CI success/success `51415207955`, 0 reviews) | PASS |
| Latest heads | #342 `326abff2073b`, #417 `175ec344049d`, #454 `3e3c4cacb3bb`, #460 `8e765bff58ed`, #463 `21aa9fadb56b`, #464 `931e1ddc00ea`, #465 `e57cd0ab865f` (pre-push/self-head) | PASS |
| #463–#465 present | #463 head `21aa9fadb56b` (10 files, test pending/modules success `51505781381`), #464 `931e1ddc00ea` (7 files, success/success `51494706723`), #465 `e57cd0ab865f` (24 files, success/success `51497479048`); all module:infra, P0, open, blocked, 0 reviews | PASS |
| broken #416/#437/#449 | DAG `broken_stack` = [416, 437, 449]; #416 base `fe4ec3cb76` != #414 head `0c69af42ed`; #437 base `176b891fcc` != #436 head `81999a2eff`; #449 base `36410187ef` != #448 head `1943914c20` | PASS |
| #430 mergeable UNKNOWN | **Observed `dirty`** (API returned `mergeable=false, mergeable_state="dirty"`; the older snapshot's UNKNOWN resolved to dirty). No per-PR unknown fields. UNKNOWN handling is still covered by tests and by the branch-protection probe below. | DEVIATION — actual API value recorded |

Note on #430: the audit records what `GET /pulls/430` returns and never guesses.
At 2026-12-24T04:04:55Z–04:05:55Z (and on repeated probes) the API returned
`mergeable_state="dirty"`; the old package recorded `UNKNOWN` at
2026-12-23T18:54:56Z when GitHub had not computed mergeability. #430 therefore
appears in hygiene as `merge_conflict` (not `ci_not_success`), and its stack
edge is OK (parent #429). If the API returns null/`unknown` again, the
collector records `UNKNOWN` and adds `mergeable_state` to `unknown_fields`
(covered by `test_mergeable_state_unknown_when_missing_or_unknown`).

## 1. Artifacts and evidence integrity

| Artifact | Schema | Role |
|---|---|---|
| [github-pr-state-audit.json](github-pr-state-audit.json) | `github-pr-state-audit-v1` | Sanitized live snapshot: 73 PRs, base/head/files/reviews/current-head test+modules checks, true ancestry, separate stack edges, D-03 overlay, governance probes, embedded freshness overlay |
| [pr-dag.json](pr-dag.json) | `pr-dag-v1` | Deterministic sorted PR DAG with ancestry/stack flags, D-03 counts and propagated freshness |
| [pr-dag.md](pr-dag.md) | `pr-dag-v1` Markdown | Human-readable DAG rendering |
| [repo-hygiene-audit.json](repo-hygiene-audit.json) | `repo-hygiene-audit-v1` | Grouped report-only hygiene audit (freshness baseline old -> current snapshot, evidence hashes, docs links, D-03 overlay summary) |
| [evidence-manifest.json](evidence-manifest.json) | manifest | SHA-256 bound evidence refs mapped to the 25 requested PRs |
| [SHA256SUMS](SHA256SUMS) | SHA256SUMS | SHA-256 of the snapshot, DAG files, this document and the manifest |

`SHA256SUMS` covers `github-pr-state-audit.json`, `pr-dag.json`,
`pr-dag.md`, `audit.md` and `evidence-manifest.json`; the derived
`repo-hygiene-audit.json` is generated from those and is intentionally not
listed in `SHA256SUMS` (it records the SHA-256 of `SHA256SUMS` in
`inputs.sha256sums`). Verify from this directory:

```bash
shasum -a 256 -c SHA256SUMS
```

The older [../2026-12-24/](../2026-12-24/) package is preserved unchanged
(byte-identical; not regenerated). Its snapshot remains a valid 70-PR
point-in-time artifact and is the freshness baseline for this refresh.

## 2. Tools, changes and reproduction

Updated tools (all read-only; GET only; `accepted=false`):

- [scripts/audit/github_pr_state_audit.py](../../../../scripts/audit/github_pr_state_audit.py):
  paginates all open PRs; records base/head/files/reviews/requested reviewers/
  commits/current-head `test`+`modules` checks; adds **true ancestry**
  classification (`CURRENT`/`BEHIND`/`AHEAD`/`DIVERGED`/`UNKNOWN`) via
  GitHub compare API, read-only local git, or an injectable provider; checks
  stacked PRs separately (`child.base_sha == parent.head_sha`); records
  governance probes (branch protection + rulesets, UNKNOWN on failure); adds
  the D-03 overlay; embeds a freshness overlay with `--freshness-from`;
  `UNKNOWN` on API/compare/ruleset failures; never writes GitHub.
- [scripts/audit/pr_dag.py](../../../../scripts/audit/pr_dag.py): deterministic
  DAG using true ancestry and separate stack status; flags
  `base_behind_main`/`base_ahead_of_main`/`base_diverged_from_main` (from
  ancestry), `broken_stack` (from stack status), `superseded`, `merged`;
  propagates embedded freshness and supports `--freshness-from` and
  `--live --snapshot BASELINE`.
- [scripts/audit/repo_hygiene_auditor.py](../../../../scripts/audit/repo_hygiene_auditor.py):
  uses true ancestry and separate stack checks; adds freshness overlay
  (`--freshness-baseline` offline or `--live` injectable provider);
  every issue carries `group`, `disposition` and `security_defect=false`;
  reports `finding_groups` and `d03_overlay_summary`; report-only, no
  auto-fix/approve/merge/label.
- Tests: [tests/infra/](../../../../tests/infra/) — 92 offline tests (fake HTTP,
  no live network): ancestry five states across injectable/compare/local-git
  providers (including shallow-clone rejection), stack checks, freshness/cutoff
  overlays (collector_cutoff_at, point-in-time/post-snapshot fields), D-03
  overlay/register/marker/status/expiry semantics, governance UNKNOWN, finding
  groups, GET-only, token redaction, and artifact scans for local home/token
  patterns in the current evidence package and generators.

Live refresh commands (from repository root; token only via `GH_TOKEN`):

```bash
GH_TOKEN="..." python3 scripts/audit/github_pr_state_audit.py \
  --repo leesirleesirlee-star/Binary_Defect_Repairing_Engine --workers 10 \
  --ancestry-provider auto \
  --freshness-from docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json \
  --out docs/evidence/github-pr-state/2026-12-24-current/github-pr-state-audit.json
python3 scripts/audit/pr_dag.py \
  --snapshot docs/evidence/github-pr-state/2026-12-24-current/github-pr-state-audit.json \
  --out docs/evidence/github-pr-state/2026-12-24-current/pr-dag.json \
  --md docs/evidence/github-pr-state/2026-12-24-current/pr-dag.md
python3 scripts/audit/repo_hygiene_auditor.py \
  --snapshot docs/evidence/github-pr-state/2026-12-24-current/github-pr-state-audit.json \
  --freshness-baseline docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json \
  --sha256sums docs/evidence/github-pr-state/2026-12-24-current/SHA256SUMS \
  --manifest docs/evidence/github-pr-state/2026-12-24-current/evidence-manifest.json \
  --docs-root docs --out docs/evidence/github-pr-state/2026-12-24-current/repo-hygiene-audit.json
```

## 3. Field meanings added by this refresh

### 3.1 True ancestry (`base_ancestry`)

Each PR records `base_ancestry` (`CURRENT`/`BEHIND`/`AHEAD`/`DIVERGED`/
`UNKNOWN`), `base_ancestry_provider`, and `base_ancestry_detail`
(`base_sha`, `main_sha`, `ahead_by`, `behind_by`, `reason`).

- GitHub compare provider: `GET /repos/{repo}/compare/{base_sha}...{main_sha}`;
  compare status maps `identical->CURRENT`, `ahead->BEHIND` (main is ahead of
  base), `behind->AHEAD` (base is ahead of main), `diverged->DIVERGED`.
  `ahead_by` = commits in main not in base; `behind_by` = commits in base not
  in main (compare orientation). Equal SHAs short-circuit to `CURRENT`;
  distinct base SHAs are compared once (cached). Compare failures (HTTP,
  network, unexpected status) become `UNKNOWN` with the reason recorded, never
  a guessed state or a crash.
- Local git provider: read-only `git rev-list --left-right --count base...main`;
  left = commits only in base, right = commits only in main. It runs
  `git rev-parse --is-shallow-repository` first: a **shallow clone truncates
  history**, so the provider returns `UNKNOWN` reason `shallow_repository`
  instead of inventing a divergence. (An initial auto run on this shallow
  checkout exposed that hazard; it was fixed before this evidence run.)
- `auto` provider: local git first, then GitHub compare on `UNKNOWN`; the
  provider that produced the answer is recorded per PR. This live run resolved
  the 13 main-equal PRs via `local_git` (equal-SHA short-circuit) and the other
  60 via `github_compare` (37 distinct non-main base SHAs, cached).
- Stacked PRs are checked **separately** from ancestry: `stack.status` is
  `NOT_STACKED` (base_ref is main), `OK` (parent head SHA == child base SHA),
  `BROKEN` (dangling base_ref, or child base SHA != parent head SHA), or
  `UNKNOWN` (missing data). A stacked child does **not** inherit its root's
  ancestry; it has its own true base-vs-main classification (usually
  `DIVERGED` for a branch with commits, `AHEAD` when the base contains main).

### 3.2 Freshness, collector cutoff and self-head

Every snapshot is **point-in-time**: `generated_at` is when collection started,
`collector_cutoff_at` is when observation ended (the last state the collector
saw; equal to `generated_at` for deterministic fixtures and later for live
runs), `snapshot_is_point_in_time=true`, and
`post_snapshot_changes_unknown=true` — anything that changed after
`collector_cutoff_at` is **unknown** to this snapshot and must be re-collected,
not inferred. The DAG propagates `collector_cutoff_at`,
`snapshot_is_point_in_time` and `post_snapshot_changes_unknown`; the hygiene
report records them in its `snapshot` block.

**#465 self-head:** the snapshot records the PR head that the GitHub API
returned at the cutoff (pre-push `e57cd0ab865f` for #465 at capture time). The
collector does **not** chase its own PR's commit SHA and never fetches local
HEAD: this refresh commit is local-only/pre-push, so #465's post-cutoff head
change is unknown here and is not reconciled against the local branch. After
the lead pushes, #465 will appear as a post-snapshot change on the next
collection (or in a live freshness check).

`freshness` fields: `status` (`FRESH`/`STALE`/`UNKNOWN`), `generated_at`
(baseline snapshot time), `collector_cutoff_at` (baseline cutoff),
`snapshot_is_point_in_time`, `post_snapshot_changes_unknown`, `checked_at`
(the newer snapshot's `collector_cutoff_at`/`generated_at` unless supplied),
`snapshot_age` (seconds from baseline `generated_at` to `checked_at`) and
`snapshot_age_human`, `max_age_seconds`, `age_exceeded`, `main_sha`
(`snapshot`/`current`/`changed`), `open_pr_count`
(`snapshot`/`current`/`changed`), `snapshot_is_complete`,
`current_is_complete`, `stale_snapshot`, `stale_reasons`, `diffs`
(`open_prs_added`, `open_prs_removed`, per-PR `prs[]` with
`head`/`base`/`review`/`ci` diffs and `counts`), `source`, and
`unknown_fields`. `snapshot_is_complete` means `open_pr_count == pr_count ==
len(prs)` with no truncation/missing PRs/subset. `stale_snapshot` is true when
the baseline is incomplete, any diff exists, or age exceeds `max_age_seconds`
(default 3600s). A live-provider failure yields `status=UNKNOWN`,
`stale_snapshot=UNKNOWN`, `diffs=UNKNOWN` (never stale/fresh guess).

### 3.3 D-03 overlay (`d03_overlay`, read-only)

Per PR, derived only from formal current-head reviews, the PR author/labels and
the D-03 (#459) record. No CODEOWNERS, ruleset, approval-pool, branch-protection
or ADR-0019 change is made (all `changes_*=false`; snapshot `governance` and
`d03` blocks assert this; tests assert GET-only).

- `formal_codeowner_approval`: an eligible formal APPROVED review on the
  current head from the approval pool (M1/M3/M4/M5) — same fact as
  `approval_eligible`.
- `m1_exact_head_review`: M1 (`leesirleesirlee-star`) has an eligible formal
  APPROVED review on the current head (old-head/COMMENTED/DISMISSED reviews do
  not count).
- `d03_critical_exception`: D-03 is active at snapshot time, the PR is
  Critical (`priority:P0`/`priority:critical`/`critical` label), authored by
  M2 (`huajinyao`), and no second independent pool reviewer (M3/M4/M5) has an
  eligible current-head approval — i.e. the temporary Critical second-reviewer
  gap applies. M1-authored PRs are outside D-03.
- `d03_expiry`: `2026-12-31T23:59:59+08:00` (rule: earlier of M4 return or
  2026-12-31 23:59:59 SGT; revocable). `d03_active` is the **record-window
  scope** (`effective <= generated_at <= expiry`) unless an authoritative
  status source reports revocation/early return. Wall-clock expiry never
  infers revocation or early return; after expiry the overlay drops the
  M1-only requirement.
- `d03_status_source`, `d03_last_confirmed_at`, `d03_revocation_status`,
  `d03_early_return_status`: authoritative D-03 status metadata. They are
  `UNKNOWN` unless an authoritative `d03_status` record is supplied (via the
  D-03-EX register JSON under `d03_status`); they are **never inferred from
  wall clock or PR/API data**. When an authoritative source reports
  `revocation_status=REVOKED` or `early_return_status=RETURNED`, the exception
  scope ends even inside the wall-clock window. Without a source these four
  remain `UNKNOWN` and the snapshot top-level records `d03_status` in
  `unknown_fields`.
- `operational_review_requirement`: `m1_exact_head_formal_approval` for
  Critical P0 M2-authored PRs under active D-03; `non_author_approval_pool_
  formal_approval` for PRs authored by a pool member; `any_approval_pool_
  formal_approval` otherwise (or after expiry); `UNKNOWN` if author/D-03 data
  is missing.
- `d03_exception_registered`: **`true` ONLY for an authoritative D-03-EX
  register match on this PR number AND the exact current head SHA**. A register
  that is available with no matching entry (PR or head mismatch) gives
  `false`; no usable register gives **`UNKNOWN`** (never guessed false). A
  marker label alone (`d03-ex`) is recorded in `d03_marker_present` and
  `d03_registration_source=marker_only`, and **never makes the registration
  true**. `d03_register_entry_present` is `true`/`false` when a register is
  available and `UNKNOWN` otherwise; `d03_registration_source` is one of
  `register`, `register_no_match`, `marker_only`, `none`, `UNKNOWN`.
  `d03_exception_id` is set only from an authoritative register match. This
  run did not supply a register, so all 73 are `UNKNOWN` and the snapshot
  top-level records `d03_exception_register` in `unknown_fields`;
  `d03.exception_register.status=NOT_PROVIDED`.

### 3.4 Governance probes

`governance` records read-only probes: `GET /repos/{repo}/branches/main/protection`
(UNKNOWN reason `api_error:404` here) and `GET /repos/{repo}/rulesets` +
`/rulesets/{id}` (AVAILABLE here). Failures are `UNKNOWN` and added to
top-level `unknown_fields`; probes are GET-only and never mutate CODEOWNERS,
rulesets, approval pool or branch protection. The observed `protect-main`
ruleset (informational, not a change): `required_approving_review_count=1`,
`dismiss_stale_reviews_on_push=true`, `require_code_owner_review=true`,
`require_last_push_approval=false`, required checks `test`+`modules`,
strict policy `true`, allowed merge methods `["squash"]`, ref
`refs/heads/main`, enforcement `active`.

### 3.5 Hygiene finding groups

Every issue carries `group`, `disposition`, `security_defect` and the report
has `finding_groups`/`summary.group_counts`/`summary.security_defect_findings`.
Groups: `actionable_stack` (broken_stack), `actionable_base` (ancestry
BEHIND/AHEAD/DIVERGED, ancestry/stack UNKNOWN, merge_conflict, behind_main),
`ci_signal_not_security_defect` (ci_not_success/ci_pending/ci_unknown —
explicitly **not security defects**), `ci_evidence` (ci_head_mismatch),
`stale_review` (old-head/outside-pool/overridden/unbound reviews; not counted),
`mapping_low` (issue/PR mapping, low), `superseded_suggestion` (suggestion
only; no close/action), `label_hygiene`, `evidence_integrity`,
`docs_links`, `freshness`, `cross_reference_info`, `other`.
`security_defect_findings=0`: this audit does not security-assess PRs; CI
failures are CI signals, not security defects.

## 4. Live snapshot state (2026-12-24 12:04:55–12:05:55 SGT; cutoff 12:05:55)

### 4.1 Requested PR summary

Requested set: #414, #448, #461, #429, #454, #460, #462, #417, #342,
#445–#453, #430–#437. `base` is `base_ref @ base_sha`; Ancestry is true
base-vs-main ancestry; CI is current-head `test/modules (run_id)`.

| PR | Title | Head | Base | Module | Ancestry | CI | Formal reviews | Mergeable | Flags |
|---|---|---|---|---|---|---|---|---|---|
| #414 | fix(jobs): enforce persisted approval at execute-s1 boundary (P0-0 | `0c69af42ed02` | `main` @ `4263e242be7c` | module:jobs | CURRENT | success/success (`51415207955`) | none | blocked | - |
| #448 | feat(contract): add CaseSetV3 and deterministic contract compiler  | `1943914c20ba` | `feat/contract-instantiation-freeze-v2` @ `1566840de9e5` | module:contract | DIVERGED | success/success (`51388319429`) | none | clean | base_diverged_from_main |
| #461 | fix(jobs): extract Wave 6C Jobs successor from #438 | `f9c4f7a7bea4` | `main` @ `4263e242be7c` | module:jobs | CURRENT | success/success (`51389586775`) | none | blocked | - |
| #429 | feat(jobs): add frozen-fixture hermetic replay core (Wave 6D-1) | `e882d284bb99` | `main` @ `4263e242be7c` | module:jobs | CURRENT | success/success (`51403271160`) | none | blocked | - |
| #454 | feat(infra): add P0-8 clean-main acceptance aggregator and mapping | `3e3c4cacb3bb` | `main` @ `4263e242be7c` | module:infra | CURRENT | pending/success (`51505881159`) | none | blocked | - |
| #460 | test(infra): add legacy isolation regression matrix (#354) | `8e765bff58ed` | `main` @ `4263e242be7c` | module:infra | CURRENT | pending/success (`51505776390`) | none | blocked | - |
| #462 | fix(gui): fail-closed routing successor for #418 | `be46f55295b7` | `main` @ `4263e242be7c` | module:gui | CURRENT | success/success (`51403024288`) | none | blocked | - |
| #417 | docs(infra): archive P0-09-1 Wave 5A execution-safety evidence | `175ec344049d` | `main` @ `4263e242be7c` | module:infra | CURRENT | success/success (`51495459748`) | none | blocked | - |
| #342 | docs(infra): refresh plan/37 closeout snapshot (2026-12-23b) (#287 | `326abff2073b` | `main` @ `4263e242be7c` | module:infra | CURRENT | pending/success (`51504970138`) | hxw64 DISMISSED (old head) | blocked | - |
| #445 | docs(contract): add ADR-0020 and policy contract instantiation int | `775fcb03d331` | `main` @ `505f19150bdd` | module:contract | BEHIND | success/success (`51355327003`) | none | behind | base_behind_main |
| #446 | feat(contract): add policy pack, approval record and repair intent | `ce1039150df9` | `docs/contract-policy-adr` @ `775fcb03d331` | module:contract | DIVERGED | success/success (`51355337023`) | none | clean | base_diverged_from_main |
| #447 | feat(contract): add instantiation record and freeze v2 (CL2) | `1566840de9e5` | `feat/contract-policy-pack-v1` @ `ce1039150df9` | module:contract | DIVERGED | success/success (`51355342698`) | none | clean | base_diverged_from_main |
| #449 | feat(contract): add optional RepairJobV1 lifecycle fields (CL4) | `0455188e453f` | `feat/contract-caseset-v3-compiler` @ `36410187ef72` | module:contract | DIVERGED | success/success (`51355353751`) | none | clean | base_diverged_from_main, broken_stack |
| #450 | feat(jobs): add policy contract lifecycle resolution and S1 gate ( | `ec7669fa2144` | `feat/contract-job-lifecycle-fields` @ `0455188e453f` | module:jobs | DIVERGED | success/success (`51355361272`) | none | clean | base_diverged_from_main |
| #451 | fix(contract): close CLJ1 policy and compiler security gaps (S1) | `90a7431ca453` | `feat/jobs-policy-contract-lifecycle` @ `ec7669fa2144` | module:contract | DIVERGED | success/success (`51355370679`) | none | clean | base_diverged_from_main |
| #452 | fix(jobs): close CLJ1 lifecycle gate and CAS security gaps (S2) | `fd191e0c6237` | `fix/contract-policy-security` @ `90a7431ca453` | module:jobs | DIVERGED | success/success (`51355375954`) | none | clean | base_diverged_from_main |
| #453 | fix(contract): enforce strict lifecycle schemas and oracle bundle  | `2de789e75712` | `fix/jobs-policy-lifecycle-security` @ `fd191e0c6237` | module:contract | DIVERGED | success/success (`51355384844`) | none | clean | base_diverged_from_main |
| #430 | feat(infra): add hermetic replay runner with OS isolation and guar | `02ec9d6a5a70` | `feat/jobs-hermetic-replay` @ `e882d284bb99` | module:infra | AHEAD | success/success (`50804322102`) | none | dirty | base_ahead_of_main |
| #431 | feat(infra): add hermetic credential and filesystem boundary (Wave | `985dbdb0222b` | `feat/infra-hermetic-replay-runner` @ `02ec9d6a5a70` | module:infra | DIVERGED | success/success (`51085415137`) | none | clean | base_diverged_from_main |
| #432 | feat(infra): add hermetic resource and process-tree containment (Wave | `23e803ceeee1` | `feat/infra-hermetic-boundary` @ `985dbdb0222b` | module:infra | DIVERGED | success/success (`51085420121`) | none | clean | base_diverged_from_main |
| #433 | feat(infra): add hermetic network coverage matrix and trace parser (Wa | `8d6e7247ea77` | `feat/infra-hermetic-resource-containment` @ `23e803ceeee1` | module:infra | DIVERGED | success/success (`51085423984`) | none | clean | base_diverged_from_main |
| #434 | feat(jobs): add hermetic replay observation and manifest V2 provenanc | `e67f74bbb4d1` | `feat/infra-hermetic-network-coverage` @ `8d6e7247ea77` | module:jobs | DIVERGED | success/success (`51085428181`) | none | clean | base_diverged_from_main |
| #435 | feat(infra): emit hermetic replay manifest V2 provenance (Wave 6D- | `0af8f844e2a3` | `feat/jobs-replay-manifest-v2` @ `e67f74bbb4d1` | module:infra | DIVERGED | success/success (`51085436834`) | none | clean | base_diverged_from_main |
| #436 | feat(infra): Linux strict filesystem/resource acceptance (Wave 6D-3E) | `81999a2effbc` | `feat/infra-replay-provenance-v2` @ `0af8f844e2a3` | module:infra | DIVERGED | success/success (`51085440095`) | none | clean | base_diverged_from_main |
| #437 | feat(infra): close network matrix evidence dimensions and trace pa | `641b70d73c03` | `feat/infra-hermetic-strict-acceptance` @ `176b891fcc56` | module:infra | DIVERGED | success/success (`51085446593`) | none | clean | base_diverged_from_main, broken_stack |

Exact run ids for the requested rows: #414 `51415207955`, #448 `51388319429`,
#461 `51389586775`, #429 `51403271160`, #454 `51505881159`, #460 `51505776390`,
#462 `51403024288`, #417 `51495459748`, #342 `51504970138`, #445 `51355327003`,
#446 `51355337023`, #447 `51355342698`, #449 `51355353751`,
#450 `51355361272`, #451 `51355370679`, #452 `51355375954`,
#453 `51355384844`, #430 `50804322102`, #431 `51085415137`,
#432 `51085420121`, #433 `51085423984`, #434 `51085428181`,
#435 `51085436834`, #436 `51085440095`, #437 `51085446593`.

Key requested-set observations:

- **Zero eligible approvals on the requested set**: #342's only review is
  `hxw64` DISMISSED on an old head; all other requested PRs have no formal
  reviews. The 17 eligible approvals in the whole snapshot remain the older
  parked PRs #327, #329, #337–#340, #343, #345, #351, #373, #376–#378, #380,
  #395, #396, #405 (all `hxw64`, unchanged from the old snapshot; no review
  changes between snapshots).
- **True ancestry (73 PRs):** CURRENT 13 (#342, #414, #417, #420, #429, #454,
  #455, #460, #461, #462, #463, #464, #465); BEHIND 28 (main-based PRs whose
  base SHA is an ancestor of current main: #311, #320, #322, #327–#330,
  #336–#341, #343–#345, #373, #376, #378, #380, #395, #396, #405, #418,
  #442–#445); AHEAD 2 (#416, #430 — base SHA contains current main plus
  commits); DIVERGED 30 (stacked children with their own commits); UNKNOWN 0.
  The old snapshot's SHA-inequality `base_behind_main` flag (51, with
  inheritance) is replaced by this true-ancestry classification; stacked
  children no longer inherit BEHIND.
- **Stack edges (separate check):** 41 NOT_STACKED, 29 OK, 3 BROKEN
  (#416 base ≠ #414 head; #437 base ≠ #436 head; #449 base ≠ #448 head),
  0 UNKNOWN. #446→#453 chain is OK except #449; #429→#437 chain is OK except
  #437 (#431 base = #430 head, #430 base = #429 head).
- **CI on current heads:** 68/73 test success, 4 test pending
  (#342, #454, #460, #463 — freshly pushed heads where CI was still running at
  the cutoff), 1 test failure (#438). 49/73 modules success (24 modules=failure:
  #311, #320, #322, #327–#330, #336–#341, #343–#345, #373, #376, #378, #380,
  #395, #396, #405, #438; #438 also test=failure). Requested-set CI:
  #342/#454/#460 have test=pending + modules=success; all other requested PRs
  have test+modules success. No missing/UNKNOWN checks
  (`ci_incomplete_count=0`); pending is a CI signal, not failure/success, and
  whether those runs finished after the cutoff is unknown
  (`post_snapshot_changes_unknown=true`). Heads changed since the old snapshot:
  #342, #414, #417, #454, #460 (and #463–#465 were added).
- **Mergeability:** 28 behind, 28 clean, 13 blocked, 2 dirty (#416, #430),
  2 unstable. #430 mergeable_state is dirty (see §0 deviation); #445 behind.
- **Superseded markers (suggestion only):** #418←#462 (`successor for #418`),
  #438←#461 (`successor from #438`); both still open, unchanged.
- **Label hygiene:** #438 has two module labels (`module:gui`, `module:jobs`).
- **Issue/PR title mapping:** 39 PRs lack a `#<number>` reference in the
  title (36 in the old snapshot + the three new PRs #463–#465). This is a
  low-severity informational count; `pr_cross_reference` info applies to
  #420→#414, #461→#438, #462→#418.

### 4.2 D-03 overlay on the live snapshot

D-03 is ACTIVE at snapshot time (`d03_active_at_snapshot=true`, expiry
`2026-12-31T23:59:59+08:00`, expiry rule "earlier of M4 return or
2026-12-31 23:59:59 SGT; revocable"). Overlay summary (73 PRs):

- `formal_codeowner_approval=true`: 17 PRs (the older parked PRs listed
  above; all `hxw64` current-head approvals). `m1_exact_head_review=true`:
  **0 PRs** (no M1 exact-head approval in this snapshot).
- `d03_critical_exception=true`: 34 PRs — #414, #416, #417, #420, #424–#428,
  #429–#436, #445–#453, #454, #455, #460, #461, #462, #463, #464, #465
  (P0, M2-authored, no second independent pool reviewer approval).
  False on the other 39 PRs (non-P0 or M1-authored, e.g. #437 is P1 and
  #418/#438/#442–#444 are M1-authored).
- `operational_review_requirement`: `m1_exact_head_formal_approval` 38 PRs;
  `any_approval_pool_formal_approval` 30; `non_author_approval_pool_formal_
  approval` 5 (#418, #438, #442, #443, #444 — M1-authored, outside D-03).
- `d03_exception_registered`: UNKNOWN for all 73 (no D-03-EX register was
  supplied; top-level unknown `d03_exception_register`). This is deliberately
  UNKNOWN, not false: the audit does not claim no D-03-EX registration exists.
  `d03_marker_present=false` for all 73, `d03_register_entry_present=UNKNOWN`
  for all 73, `d03_registration_source=none` for all 73, and
  `d03_exception_id=null` for all 73. A `d03-ex` marker label alone never
  makes registration true; only an authoritative register entry on PR number +
  exact current head SHA yields true. Register available with no match yields
  false (tested, not the case here).
- `d03_status_source`, `d03_last_confirmed_at`, `d03_revocation_status`,
  `d03_early_return_status`: all UNKNOWN for all 73 (no authoritative
  `d03_status` source supplied; top-level unknown `d03_status`). They are not
  inferred from wall clock: the snapshot is inside the D-03 window so scope is
  active, while revocation/early-return stay UNKNOWN. Authoritative
  `REVOKED`/`RETURNED` would end the scope even inside the window (tested).
- `d03_expiry`: `2026-12-31T23:59:59+08:00` on all overlays; `d03_active`
  is the record-window scope (no authoritative revocation/early return in this
  snapshot).
- No CODEOWNERS/ruleset/approval-pool/branch-protection change: `changes_*`
  are false in every overlay and in the snapshot `d03`/`governance` blocks;
  all requests were GET.

### 4.3 Governance probe results

- `branch_protection`: UNKNOWN, `api_error:404` (`GET
  /repos/{repo}/branches/main/protection`); recorded in snapshot
  `unknown_fields` and never guessed.
- `rulesets`: AVAILABLE, 1 ruleset `protect-main` (active, target branch,
  ref `refs/heads/main`, required approving reviews 1, dismiss stale reviews
  on push true, require code owner review true, required checks `modules` and
  `test` with strict policy true, allowed merge methods [`squash`]).
  Informational only; this audit does not change it.

## 5. Freshness overlay (old 2026-12-24 snapshot -> current snapshot)

Embedded in the current snapshot, propagated to the DAG, and recomputed by
hygiene with `--freshness-baseline` (the overlay in [repo-hygiene-audit.json]
(repo-hygiene-audit.json) has the same values):

| Field | Value |
|---|---|
| `status` / `stale_snapshot` | `STALE` / `true` |
| `generated_at` (baseline) | `2026-12-23T18:54:56Z` |
| `collector_cutoff_at` (baseline) | `2026-12-23T18:54:56Z` (fixture default = generated_at) |
| `checked_at` (current) | `2026-12-24T04:05:55Z` (current snapshot `collector_cutoff_at`) |
| `snapshot_is_point_in_time` / `post_snapshot_changes_unknown` | `true` / `true` |
| `snapshot_age` | `33059` seconds (`9h 10m 59s`); `age_exceeded=true` (max 3600s) |
| `main_sha` | snapshot `4263e242...` = current `4263e242...`, `changed=false` |
| `open_pr_count` | snapshot 70 -> current 73, `changed=true` |
| `snapshot_is_complete` / `current_is_complete` | `true` / `true` |
| `stale_reasons` | `age_exceeded`, `open_pr_count_changed`, `pr_ci_changed`, `pr_head_changed`, `prs_added` |
| PR diffs | added #463, #464, #465; removed none; changed 5: #342, #414, #417, #454, #460 (each `head` + `ci` changed) |
| Other diff counts | `base_changed=0`, `review_changed=0`; head #342 `1995fc865bfb`->`326abff2073b`, #414 `5db5ab710165`->`0c69af42ed02`, #417 `b821068edede`->`175ec344049d`, #454 `ff2980d3d87f`->`3e3c4cacb3bb`, #460 `9ea835d34941`->`8e765bff58ed` |

So: the old snapshot is stale (9h 11m old, 3 new PRs, 5 head+CI changes) while
main SHA and reviews are unchanged; the refreshed snapshot is the replacement
state as of its `collector_cutoff_at` (`2026-12-24T04:05:55Z`). The
latest-head verification passed for #342 `326abff2073b`, #417 `175ec344049d`,
#454 `3e3c4cacb3bb`, #460 `8e765bff58ed`, #463 `21aa9fadb56b`,
#464 `931e1ddc00ea` and #465 `e57cd0ab865f`.

**#465 self-head:** the snapshot records the API head at the cutoff
(`e57cd0ab865f`, pre-push — the lead pushed the previous refresh commit
`e57cd0ab` before this regeneration) and the collector does not chase its own
commit SHA. This Wave B-1 W2 refresh commit is local-only/pre-push, so #465's
post-cutoff head/CI change is unknown here and will appear as a post-snapshot
change on the next collection after the lead pushes. #463/#464 are live
teammate branches and can move independently; anything after the cutoff is
covered only by `post_snapshot_changes_unknown=true` / a new freshness check.

## 6. Hygiene report summary

Inputs: current snapshot, `SHA256SUMS` (5 entries), `evidence-manifest.json`
(4 refs mapped to the 25 requested PRs), `--freshness-baseline` old snapshot,
`--docs-root docs` (bounded 300 files / 200 links per file).

**141 issues — 33 high, 66 medium, 39 low, 3 info; 3 unknowns**
(`snapshot:branch_protection`, `snapshot:d03_exception_register`,
`snapshot:d03_status`); `security_defect_findings=0`; `freshness_status=STALE`
(baseline old stale; no live stale issue because this is a baseline-to-snapshot
overlay). Evidence checks: 5/5 SHA256SUMS entries verified, 4/4 manifest refs
verified, 0 sha256 mismatches, 0 missing/duplicate/escape/unhashed refs, 0
broken PR mappings. Docs link scan: 200 Markdown files, 226 links checked,
0 broken relative links, no truncation.
Policy: `report_only=true`, `auto_fix/auto_approve/auto_merge/auto_label=false`,
`accepted=false`; report-only with no side effects on inputs.

| Group | Count | Checks / disposition |
|---|---|---|
| `actionable_stack` | 3 | `broken_stack` #416, #437, #449 — ACTIONABLE (rebase/update child base; not a security judgement) |
| `actionable_base` | 58 | `base_behind_main` 28 + `behind_main` 28 + `merge_conflict` 2 (#416, #430) — ACTIONABLE base/merge hygiene |
| `ci_signal_not_security_defect` | 28 | `ci_not_success` 24 + `ci_pending` 4 (#342, #454, #460, #463) — **NOT_A_SECURITY_DEFECT** (CI signal only; pending/missing CI is never success; pending is not failure either) |
| `stale_review` | 7 | `review_on_old_head` 7 (#312–#318) — not counted; request exact-head formal review |
| `mapping_low` | 39 | `issue_mapping_missing` 39 (36 old + #463–#465) — LOW_INFORMATIONAL |
| `superseded_suggestion` | 2 | `superseded_open` #418←#462, #438←#461 — SUGGESTION_ONLY, no close/merge/label |
| `label_hygiene` | 1 | `module_label_multiple` #438 — ACTIONABLE_LOW |
| `cross_reference_info` | 3 | #420→#414, #461→#438, #462→#418 — INFORMATIONAL |
| `ci_evidence`, `evidence_integrity`, `docs_links`, `freshness`, `other` | 0 | none |

By severity: high 33 = 24 `ci_not_success` + 7 `review_on_old_head` +
2 `merge_conflict`; medium 66 = 28 `base_behind_main` + 28 `behind_main` +
3 `broken_stack` + 2 `superseded_open` + 1 `module_label_multiple` +
4 `ci_pending`; low 39 = `issue_mapping_missing`; info 3 =
`pr_cross_reference`.
`d03_overlay_summary` in the report mirrors §4.2 (formal approval 17, M1
exact-head 0, critical exception true 34, registered UNKNOWN 73, marker_present
true 0, register_entry_present true/false/UNKNOWN = 0/0/73, registration source
none 73, requirements 38/30/5, status/revocation/early-return UNKNOWN, expiry
`2026-12-31T23:59:59+08:00`; `changes_*=false`).

## 7. Verification performed

- `PYTHONPATH=<venv-site-packages> python3 -m pytest tests/infra -o addopts='' -q`
  — **92 passed** (offline; fake HTTP; no live network). Covers ancestry five
  states (injectable provider, GitHub compare with FakeAPI, read-only local git
  on a temp repo, shallow-clone rejection), stack OK/BROKEN/UNKNOWN/dangling,
  freshness/cutoff (fresh/stale/age/incomplete/unknown/added/removed/head/base/
  review/CI diffs, collector_cutoff_at, point-in-time/post-snapshot fields,
  embedded/--freshness-from/--live/--freshness-baseline), D-03 overlay
  (formal approval, M1 exact-head, critical exception, expiry, marker vs
  register semantics, register true/false/UNKNOWN, register status metadata,
  revocation/early-return UNKNOWN unless authoritative, no wall-clock
  inference, author/labels, no governance changes), governance probes (ruleset
  available, branch protection UNKNOWN/available, ruleset failure), finding
  groups, GET-only across the new endpoints, token redaction, and artifact
  scans for local home/token patterns (current evidence package + generators;
  historical 2026-12-24 package preserved).
- `python3 -m ruff check .` — all checks passed.
- `pytest tests/infra/test_evidence_artifact_scan.py -o addopts='' -q`
  — 4 passed (current evidence package and `scripts/audit/` contain no local
  home paths, temp paths or token-like strings; `audit.md` documents cutoff,
  self-head and generic env-only token; historical 2026-12-24 package present).
- `python3 -m ruff check .` — all checks passed.
- `python3 scripts/check_modules.py --base origin/main --labels module:infra`
  — OK, every changed file is module:infra.
- `python3 scripts/check_import_boundaries.py --base origin/main --labels
  module:infra` — OK (no cross-module imports; see commit report).
- Live refresh: 486 GETs; output has no token, no `body` fields, no comment
  text; `accepted=false` throughout; token supplied only via `GH_TOKEN` env.
- `shasum -a 256 -c SHA256SUMS` — 5/5 OK.

## 8. Limitations and residual unknowns

1. **#430 mergeable_state is `dirty`, not UNKNOWN, in this refresh.** The
   2026-12-24T04:04:55Z–04:05:55Z probe returned `dirty`; the audit records
   the API value. UNKNOWN is recorded only when the API returns null/`unknown`
   or fails (tested).
2. **Branch protection is UNKNOWN** (`api_error:404`); rulesets are readable
   and recorded, but not used to compute approval eligibility. D-03-EX
   registration is UNKNOWN because no register was supplied; a marker label
   alone never makes it true. D-03 status source, last-confirmed time,
   revocation and early-return are UNKNOWN because no authoritative
   `d03_status` source was supplied; they are never inferred from wall clock
   or PR/API data. With such a source, authoritative REVOKED/RETURNED ends the
   exception scope even inside the record window (tested).
3. **Ancestry requires full history.** Local git is refused on shallow clones
   (`UNKNOWN` reason `shallow_repository`); `auto` then uses GitHub compare,
   which can be slow/large and is subject to API failures → `UNKNOWN` (never
   guessed). Equal base/main SHAs are CURRENT without a compare call. Compare
   caching is per base SHA; 60 PRs resolved by compare in this run.
4. **Stack checks use SHAs recorded at snapshot time** (child base vs parent
   head in the same snapshot). A head push after the snapshot changes the
   result; the freshness overlay detects such changes.
5. **#465 self-head is pre-push/cutoff** (`e57cd0ab865f`, the previous
   refresh commit pushed by the lead, recorded from the API at
   `collector_cutoff_at`); the collector never chases its own commit SHA and
   this Wave B-1 W2 refresh commit is local-only, so #465's post-cutoff
   head/CI change is unknown here and will show on the next collection after
   the lead pushes. #463/#464 are live teammate branches and can move
   independently. Snapshots are point-in-time
   (`snapshot_is_point_in_time=true`, `post_snapshot_changes_unknown=true`);
   state after `collector_cutoff_at` is not observed.
6. **CI at cutoff:** #342, #454, #460 and #463 had `test=pending` when the
   snapshot ended; #342/#454/#460/#463 are newly pushed heads whose CI was
   still running. Pending is recorded as pending (never success, not
   `ci_not_success`), surfaced as `ci_pending` (CI signal, not a security
   defect). Whether those runs completed after the cutoff is unknown until a
   new collection. #438 has real test+modules failure; older PRs have
   `modules=failure`. No check is UNKNOWN.
7. **Hygiene severities are advisory**; `security_defect_findings=0` means no
   finding was classified as a security defect (CI failures/pending are
   explicitly CI signals), not that the PRs were security-reviewed. Issue
   mapping is title-only and low.
8. **Freshness in hygiene is baseline-to-snapshot** (old -> current), so
   `stale_snapshot=true` describes the baseline; with `--live` the same
   function flags the audited snapshot as stale and emits `stale_snapshot`,
   and live-provider failures become a freshness UNKNOWN overlay +
   `freshness_unknown` issue (tested). This run used the deterministic
   baseline overlay rather than a second live fetch.
9. **No local home/credential paths in current artifacts or generators.**
   The current evidence package (`docs/evidence/github-pr-state/2026-12-24-current/`)
   and `scripts/audit/` are scanned by `tests/infra/test_evidence_artifact_scan.py`
   for local home paths, local token/credential files, temp paths and
   token-like strings; the token is described only as supplied through the
   `GH_TOKEN` or `GITHUB_TOKEN` environment variables. The historical
   2026-12-24 package is preserved byte-identical and excluded from this scan.
10. **Evidence checks cover listed refs only**; `repo-hygiene-audit.json` is
   derived and not in SHA256SUMS/manifest. Docs link scan is shallow/bounded
   (existence only; no anchors/reference links/HTML links; no truncation here).
11. **Projection is not approval.** `accepted=false` everywhere; no PR is
   approved, merged, closed, relabeled or rebased by this package. Human
   approval-pool and governing decisions remain external.
