# GitHub PR State Audit Foundation — 2026-12-24 (Sprint A PA-1: A01/A02/A03/A32)

**Status: read-only evidence package; every artifact has `accepted=false`.**
Nothing in this package approves, merges, labels, closes, rebases or otherwise
mutates any PR, issue, branch or GitHub state. The live collection used only
HTTP GET requests to `https://api.github.com`. This package is an audit
snapshot and report, not an acceptance, merge authorization or CI gate.

## 0. Snapshot facts

| Fact | Value |
|---|---|
| Repository | `leesirleesirlee-star/Binary_Defect_Repairing_Engine` |
| Branch / base | `feat/infra-github-audit-foundation`, based on `main` `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Snapshot `generated_at` | `2026-12-23T18:54:56Z` (2026-12-24 02:54:56 SGT) |
| `main_sha` at snapshot | `4263e242be7c7a8a7ded3658debcb56c81701d6f` |
| Open PRs (all pages) | 70 |
| PRs audited in `prs[]` | 70 (the full open set; the requested summary below is a subset) |
| API requests used | 423 GETs, all to `api.github.com`, authenticated via `GH_TOKEN` env only |
| Missing requested PRs | none |
| Snapshot `unknown_fields` | none (one PR field is UNKNOWN: #430 `mergeable_state`) |

The live collection token was supplied through the `GH_TOKEN` environment
variable for that command only. The scripts accept a token from `GH_TOKEN` or
`GITHUB_TOKEN` only (never from files); the token is never printed, never
written to output and never committed. Committed artifacts contain no token,
no PR bodies, no review bodies and no comment bodies.

## 1. Artifacts and evidence integrity

| Artifact | Schema | Role |
|---|---|---|
| [github-pr-state-audit.json](github-pr-state-audit.json) | `github-pr-state-audit-v1` | Sanitized live read-only snapshot of all 70 open PRs and their reviews/commits/check-runs/files/stack markers |
| [pr-dag.json](pr-dag.json) | `pr-dag-v1` | Deterministic sorted PR DAG (nodes, stack/main edges, flags, summary) built from the snapshot |
| [pr-dag.md](pr-dag.md) | `pr-dag-v1` (Markdown) | Human-readable rendering of the same DAG |
| [repo-hygiene-audit.json](repo-hygiene-audit.json) | `repo-hygiene-audit-v1` | Report-only hygiene audit over the snapshot, this package's SHA256SUMS/manifest and a bounded docs link scan |
| [evidence-manifest.json](evidence-manifest.json) | manifest | SHA-256 bound evidence refs for snapshot/DAG/this document, with the requested PR list mapped to the snapshot |
| [SHA256SUMS](SHA256SUMS) | SHA256SUMS | SHA-256 of the snapshot, DAG files, this document and the manifest |

`SHA256SUMS` covers `github-pr-state-audit.json`, `pr-dag.json`,
`pr-dag.md`, `audit.md` and `evidence-manifest.json`. The derived
`repo-hygiene-audit.json` is generated from the other files and is intentionally
not listed in `SHA256SUMS` (it records the SHA-256 of the `SHA256SUMS` file it
verified in `inputs.sha256sums`). Verify the package from this directory:

```bash
shasum -a 256 -c SHA256SUMS
```

## 2. Tools, commands and offline guarantees

| Tool | Purpose |
|---|---|
| [scripts/audit/github_pr_state_audit.py](../../../../scripts/audit/github_pr_state_audit.py) | Read-only GitHub REST collector (GET only), schema `github-pr-state-audit-v1` |
| [scripts/audit/pr_dag.py](../../../../scripts/audit/pr_dag.py) | DAG builder from a snapshot or `--live`, schema `pr-dag-v1` JSON/Markdown |
| [scripts/audit/repo_hygiene_auditor.py](../../../../scripts/audit/repo_hygiene_auditor.py) | Report-only hygiene auditor over snapshot + SHA256SUMS/manifests + bounded docs link scan |
| [tests/infra/audit_fixtures.py](../../../../tests/infra/audit_fixtures.py), [test_github_pr_state_audit.py](../../../../tests/infra/test_github_pr_state_audit.py), [test_pr_dag.py](../../../../tests/infra/test_pr_dag.py), [test_repo_hygiene_auditor.py](../../../../tests/infra/test_repo_hygiene_auditor.py) | Offline pytest suite with fake HTTP transport; no live network |

Live refresh commands (run from the repository root; supply `GH_TOKEN` from your
environment, never from a committed file):

```bash
GH_TOKEN="..." python3 scripts/audit/github_pr_state_audit.py \
  --repo leesirleesirlee-star/Binary_Defect_Repairing_Engine --workers 10 \
  --out docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json
python3 scripts/audit/pr_dag.py \
  --snapshot docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json \
  --out docs/evidence/github-pr-state/2026-12-24/pr-dag.json \
  --md docs/evidence/github-pr-state/2026-12-24/pr-dag.md
python3 scripts/audit/repo_hygiene_auditor.py \
  --snapshot docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json \
  --sha256sums docs/evidence/github-pr-state/2026-12-24/SHA256SUMS \
  --manifest docs/evidence/github-pr-state/2026-12-24/evidence-manifest.json \
  --docs-root docs --out docs/evidence/github-pr-state/2026-12-24/repo-hygiene-audit.json
```

Offline verification commands (no network; used for this change):

```bash
PYTHONPATH=/Users/huageorge/Desktop/二进制2/.venv/lib/python3.11/site-packages \
  /Users/huageorge/anaconda3/bin/python3 -m pytest tests/infra -q
/Users/huageorge/anaconda3/bin/python3 -m ruff check .
/Users/huageorge/anaconda3/bin/python3 scripts/check_modules.py --base origin/main --labels module:infra
```

Read-only and safety properties enforced by code and tests:

- The GitHub client only implements GET; tests assert every recorded request is
  `GET` to `api.github.com` and no token is stored in output or error text.
- Transport honors standard `*_proxy` environment variables only. Python's
  default macOS system-proxy discovery stalled these API calls; the client uses
  an explicit env-proxy opener so direct egress works and no OS proxy is read.
- Reviews are fetched formally only. Issue comments are never queried, review
  bodies are never recorded, and COMMENTED reviews never count as approval.
- Missing API data becomes `UNKNOWN` (or an entry in `unknown_fields` /
  `unknowns`), never a guessed success. Any missing or failed check run leaves
  `ci.test`/`ci.modules` as `UNKNOWN`.
- The audit snapshot is written only after a complete run; a rate-limit or
  fatal API error exits non-zero without writing a partial file. Per-PR
  subresource errors degrade that field to `UNKNOWN` and are recorded.
- `repo_hygiene_auditor.py` never edits, fixes, approves, merges or labels
  anything. Tests assert input files are byte-identical after a run.

## 3. Snapshot field meanings (`github-pr-state-audit-v1`)

Top level: `schema`, `generated_at` (UTC), `repo`, `default_branch`,
`main_sha`, `open_pr_count` (all open PRs across all pages),
`pr_count`, `requested_prs` (empty when all open PRs are audited),
`missing_prs`, `approval_pool` (M1/M3/M4/M5 from
[modules.json](../../../../modules.json) and [docs/plan/01-team-ownership.md](../../../plan/01-team-ownership.md)),
`source` (API URL, read-only flag, authenticated flag, request count),
`prs[]`, `unknown_fields`, `accepted` (always `false`).

Per PR: `number`, `title`, `state`, `draft`, `head_ref`, `head_sha`,
`base_ref`, `base_sha`, `labels`, `module_label` (the sole `module:*`
label; `null` when zero or multiple), `module_labels`, `files_fetched`,
`files` (sorted paths), `file_count`, `additions`, `deletions` (PR detail
totals, or summed from files when detail lacks them), `commits`
(`count`, `head_commit_sha`, `head_matches`, `truncated`), `ci`,
`formal_reviews[]`, `approval_eligible`, `eligible_reviewers`,
`requested_reviewers`, `mergeable_state`, `stack_parent_pr`,
`stack_parent_head_ref`, `stack_parent_head_sha`, `superseded`,
`superseded_by`, `superseded_markers`, `unknown_fields`, `accepted`.

### 3.1 Approval semantics

`approval_eligible` counts only a **real APPROVED formal review on the PR's
current `head_sha` by a member of the approval pool** (M1
`leesirleesirlee-star`, M3 `chenfanaichifan`, M4 `hxw64`, M5
`lyz200807`; any ONE counts for any content/path). Each formal review entry
records `id`, `reviewer`, `state`, `commit_id`, `matches_head`,
`reviewer_in_approval_pool`, `submitted_at`, `approval_eligible` and
`eligibility_reason`.

`eligibility_reason` for `approval_eligible=false` is one of:
`not_approved_state` (COMMENTED, DISMISSED, CHANGES_REQUESTED, PENDING, ...),
`missing_commit_id`, `old_head` (`commit_id != head_sha`),
`outside_approval_pool`, `overridden_by_later_review` (the reviewer's latest
decisive review — APPROVED/CHANGES_REQUESTED/DISMISSED — is not an eligible
approval on the head) or `not_latest_approval` (an earlier duplicate approval by
the same reviewer while a newer eligible approval exists; only the latest counts
for that reviewer).

Consequences: COMMENTED/DISMISSED/CHANGES_REQUESTED reviews, approvals on an
older head after new commits, approvals by non-pool reviewers (e.g. M2
`huajinyao`), review/issue comment text, CI success and merged state never
count. A later CHANGES_REQUESTED or DISMISSED overrides that reviewer's earlier
approval; a COMMENTED review does not override an approval. No comment body or
review body is read or stored by the collector, so comment-based approval cannot
be inferred.

### 3.2 CI semantics

The collector fetches `GET /repos/{repo}/commits/{head_sha}/check-runs?filter=all`
(all pages) and considers check runs named `test` and `modules` (the two
`ci.yml` jobs). Check runs are grouped by Actions workflow run id parsed from
the check-run `details_url`/`html_url` (`/actions/runs/<run_id>`). The most
recent group containing **both** `test` and `modules` is selected; if no group
has both, the most recent group with either is used and the missing check stays
`UNKNOWN`. Within a group the latest check run per name is used.

`ci` fields: `test` and `modules` are `success`/`failure`/`skipped`/...
when completed, `pending` while not completed, and `UNKNOWN` when the check run
is missing or the check-runs call failed; `run_id` is the Actions workflow run
id (null if unknown); `head_sha` is the check-run head SHA (the query is on the
PR head); `url` is `https://github.com/{repo}/actions/runs/{run_id}` when known;
`status` is the aggregate check status (`completed`, `in_progress`,
`queued`/`pending`, or `UNKNOWN`); `conclusion` is `success` only when both
`test` and `modules` are `success`, `UNKNOWN` if either is missing/unknown,
`pending` if either is pending, `failure` if either concluded other than
success/neutral/skipped, else `neutral`. `run_ids` shows the parsed run id per
check. Missing CI data is never treated as success.

### 3.3 Other fields

- `mergeable_state`: lowercased value from `GET /pulls/{n}`; null, empty or
  literal `unknown` is stored as `UNKNOWN` and recorded in `unknown_fields`.
- `stack_parent_pr`: another open PR's number when `base_ref` equals that PR's
  `head_ref`; `null` when based on `main` or when no open PR head matches.
  `stack_parent_head_ref`/`stack_parent_head_sha` preserve the matched parent
  head (so a filtered `--pr` snapshot still records the parent).
- `superseded` markers are heuristic and report-only: self labels
  `status:superseded`/`superseded`/`status:obsolete`/`obsolete`, a title
  containing `superseded`/`obsolete` (`superseded_markers`), or another open
  PR whose title says it is the `successor/supersedes/replaces [for|of|from|to]`
  of this PR number (`superseded_by`). This is a marker-based signal, not proof
  of content supersession.
- `unknown_fields`: sorted list of missing/incomplete API data keys for that
  PR (for example `pull_detail`, `mergeable_state`, `formal_reviews`,
  `ci.test`, `ci.modules`, `ci.run_id`, `base_behind_main`, `broken_stack`).
- `accepted`: always `false` at top level and per PR (also in DAG, hygiene and
  the manifest policy block). `accepted=true` is never emitted.

## 4. Live snapshot state (2026-12-24 02:54:56 SGT)

Overall observed state of the 70 open PRs:

- **No eligible approval on any of the requested PRs.** Only 17 PRs in the whole
  open set have an eligible approval: #327, #329, #337, #338, #339, #340, #343,
  #345, #351, #373, #376, #377, #378, #380, #395, #396, #405 (all older parked PRs
  with an APPROVED review by `hxw64` on the current head).
- **Old-head approvals not counted:** #312–#318 each carry `hxw64` APPROVED
  reviews on an older commit (`matches_head=false`, `old_head`).
- **Dismissed reviews not counted:** #311, #320, #322, #328, #330, #336, #341,
  #342, #344 have `hxw64` DISMISSED reviews; #342's only review is DISMISSED.
- **Comment-only history:** #418, #442, #443, #444 have COMMENTED reviews by
  `huajinyao` (non-pool, not approvals); #461/#462 have no reviews.
- **CI:** 69/70 PRs have `test=success`; 46/70 have `modules=success`. The 24
  PRs with `modules=failure` are #311, #320, #322, #327–#330, #336–#341,
  #343–#345, #373, #376, #378, #380, #395, #396, #405, #438; #438 also has
  `test=failure`. All 25 requested PRs have `test=success` and
  `modules=success` on their current head. No requested PR has missing/UNKNOWN
  checks.
- **Mergeability:** #430 `mergeable_state` was `UNKNOWN` at snapshot time
  (recorded in `unknown_fields`); #445 is `behind`; #416 is `dirty`
  (merge conflict); #438 is `unstable`; the remaining requested PRs are
  `blocked`/`clean`.
- **Superseded markers (report-only):** #418 is marked superseded by open PR
  #462 (`successor for #418` in #462's title); #438 is marked superseded by
  open PR #461 (`successor from #438`). Neither is closed or changed by this
  audit.
- **Label hygiene:** #438 has two module labels (`module:gui`, `module:jobs`).
- **Stack breaks:** #416 base is not #414's current head; #437 base is not #436's
  current head; #449 base is not #448's current head (see DAG below).
- **Branch protection:** not fetched/asserted. An optional read probe of
  `GET /repos/{repo}/branches/main/protection` returned HTTP 404 with the
  read-only token, so branch protection/rulesets are `UNKNOWN` and are not used
  in `approval_eligible`; the approval rule here comes only from formal reviews
  by the modules.json approval pool.

### 4.1 Requested PR summary

Requested set: #414, #448, #461, #429, #454, #460, #462, #417, #342,
#445–#453, #430–#437. `base` is `base_ref @ base_sha`; CI is current-head
`test/modules (run_id)`; flags are DAG flags (`- ` = none).

| PR | Title | Head | Base | Module | CI | Formal reviews | Mergeable | Flags |
|---|---|---|---|---|---|---|---|---|
| #414 | fix(jobs): enforce persisted approval at execute-s1 boundary (P0-09-1) | `5db5ab710165` | `main` @ `4263e242be7c` | module:jobs | success/success (`51387405213`) | none | blocked | - |
| #448 | feat(contract): add CaseSetV3 and deterministic contract compiler (CL3) | `1943914c20ba` | `feat/contract-instantiation-freeze-v2` @ `1566840de9e5` | module:contract | success/success (`51388319429`) | none | clean | base_behind_main |
| #461 | fix(jobs): extract Wave 6C Jobs successor from #438 | `f9c4f7a7bea4` | `main` @ `4263e242be7c` | module:jobs | success/success (`51389586775`) | none | blocked | - |
| #429 | feat(jobs): add frozen-fixture hermetic replay core (Wave 6D-1) | `e882d284bb99` | `main` @ `4263e242be7c` | module:jobs | success/success (`51403271160`) | none | blocked | - |
| #454 | feat(infra): add P0-8 clean-main acceptance aggregator and mapping | `ff2980d3d87f` | `main` @ `4263e242be7c` | module:infra | success/success (`51399631884`) | none | blocked | - |
| #460 | test(infra): add legacy isolation regression matrix (#354) | `9ea835d34941` | `main` @ `4263e242be7c` | module:infra | success/success (`51403016045`) | none | blocked | - |
| #462 | fix(gui): fail-closed routing successor for #418 | `be46f55295b7` | `main` @ `4263e242be7c` | module:gui | success/success (`51403024288`) | none | blocked | - |
| #417 | docs(infra): archive P0-09-1 Wave 5A execution-safety evidence | `b821068edede` | `main` @ `4263e242be7c` | module:infra | success/success (`51402991671`) | none | blocked | - |
| #342 | docs(infra): refresh plan/37 closeout snapshot (2026-12-23b) | `1995fc865bfb` | `main` @ `4263e242be7c` | module:infra | success/success (`51403921802`) | hxw64 DISMISSED (old head) | blocked | - |
| #445 | docs(contract): add ADR-0020 and policy contract instantiation interface | `775fcb03d331` | `main` @ `505f19150bdd` | module:contract | success/success (`51355327003`) | none | behind | base_behind_main |
| #446 | feat(contract): add policy pack, approval record and repair intent v1 | `ce1039150df9` | `docs/contract-policy-adr` @ `775fcb03d331` | module:contract | success/success (`51355337023`) | none | clean | base_behind_main |
| #447 | feat(contract): add instantiation record and freeze v2 (CL2) | `1566840de9e5` | `feat/contract-policy-pack-v1` @ `ce1039150df9` | module:contract | success/success (`51355342698`) | none | clean | base_behind_main |
| #449 | feat(contract): add optional RepairJobV1 lifecycle fields (CL4) | `0455188e453f` | `feat/contract-caseset-v3-compiler` @ `36410187ef72` | module:contract | success/success (`51355353751`) | none | clean | base_behind_main, broken_stack |
| #450 | feat(jobs): add policy contract lifecycle resolution and S1 gate (J1) | `ec7669fa2144` | `feat/contract-job-lifecycle-fields` @ `0455188e453f` | module:jobs | success/success (`51355361272`) | none | clean | base_behind_main |
| #451 | fix(contract): close CLJ1 policy and compiler security gaps (S1) | `90a7431ca453` | `feat/jobs-policy-contract-lifecycle` @ `ec7669fa2144` | module:contract | success/success (`51355370679`) | none | clean | base_behind_main |
| #452 | fix(jobs): close CLJ1 lifecycle gate and CAS security gaps (S2) | `fd191e0c6237` | `fix/contract-policy-security` @ `90a7431ca453` | module:jobs | success/success (`51355375954`) | none | clean | base_behind_main |
| #453 | fix(contract): enforce strict lifecycle schemas and oracle bundle (S3) | `2de789e75712` | `fix/jobs-policy-lifecycle-security` @ `fd191e0c6237` | module:contract | success/success (`51355384844`) | none | clean | base_behind_main |
| #430 | feat(infra): add hermetic replay runner with OS isolation and guard | `02ec9d6a5a70` | `feat/jobs-hermetic-replay` @ `e882d284bb99` | module:infra | success/success (`50804322102`) | none | UNKNOWN | - |
| #431 | feat(infra): add hermetic credential and filesystem boundary | `985dbdb0222b` | `feat/infra-hermetic-replay-runner` @ `02ec9d6a5a70` | module:infra | success/success (`51085415137`) | none | clean | - |
| #432 | feat(infra): add hermetic resource and process-tree containment | `23e803ceeee1` | `feat/infra-hermetic-boundary` @ `985dbdb0222b` | module:infra | success/success (`51085420121`) | none | clean | - |
| #433 | feat(infra): add hermetic network coverage matrix and trace parser | `8d6e7247ea77` | `feat/infra-hermetic-resource-containment` @ `23e803ceeee1` | module:infra | success/success (`51085423984`) | none | clean | - |
| #434 | feat(jobs): add hermetic replay observation and manifest V2 provenance | `e67f74bbb4d1` | `feat/infra-hermetic-network-coverage` @ `8d6e7247ea77` | module:jobs | success/success (`51085428181`) | none | clean | - |
| #435 | feat(infra): emit hermetic replay manifest V2 provenance (Wave 6D-3D) | `0af8f844e2a3` | `feat/jobs-replay-manifest-v2` @ `e67f74bbb4d1` | module:infra | success/success (`51085436834`) | none | clean | - |
| #436 | feat(infra): Linux strict filesystem/resource acceptance (Wave 6D-3E) | `81999a2effbc` | `feat/infra-replay-provenance-v2` @ `0af8f844e2a3` | module:infra | success/success (`51085440095`) | none | clean | - |
| #437 | feat(infra): close network matrix evidence dimensions and trace parsing | `641b70d73c03` | `feat/infra-hermetic-strict-acceptance` @ `176b891fcc56` | module:infra | success/success (`51085446593`) | none | clean | broken_stack |

Notes on the requested set:

- **#414/#416:** #414 is OPEN, head `5db5ab710165`, 17 files, CI success, 0
  formal reviews, `approval_eligible=false`. Follow-up #416 (not in the requested
  list, present in the full snapshot) is stacked on #414's old head
  (`base_sha=fe4ec3cb766d` vs #414 head `5db5ab710165`), is `dirty` (merge
  conflict) and has no reviews.
- **#445–#453 (contract stack):** #445 is based on older main `505f19150bdd`
  (`behind`), and all children inherit `base_behind_main`. #446→#447→#448→#449→
  #450→#451→#452→#453 is a valid chain except **#449**: its base
  `feat/contract-caseset-v3-compiler @ 36410187ef72` is not #448's head
  `1943914c20ba` (`broken_stack`). 0 formal reviews across the stack.
- **#429–#437 (hermetic stack):** #429→#430→#431→#432→#433→#434→#435→#436→#437
  is a valid chain except **#437**: its base
  `feat/infra-hermetic-strict-acceptance @ 176b891fcc56` is not #436's head
  `81999a2effbc` (`broken_stack`). #430's `mergeable_state` is UNKNOWN. 0
  formal reviews across the stack.
- **#454/#460/#461/#462/#417:** all based on current main `4263e242be7c`, CI
  test+modules success on current head, 0 formal reviews, `approval_eligible=false`.
  #417 has 116 files (evidence archive). #454 has 16 files; #462 has 22 files;
  #460 has 1 file; #461 has 4 files.
- **#342:** based on current main, CI success, 2 files; its only review is a
  DISMISSED `hxw64` review on an old head, so no approval counts.
- **#448:** requested stack node; valid parent link from #447, based on
  `feat/contract-instantiation-freeze-v2 @ 1566840de9e5`; 13 files; clean
  mergeability; CI success; no approval.

## 5. PR DAG (`pr-dag-v1`)

Built deterministically from the snapshot ([pr-dag.json](pr-dag.json),
[pr-dag.md](pr-dag.md)): nodes sorted by PR number, edges sorted (main edges
first, then stack edges by parent/child), flags and unknown fields sorted, no
wall-clock time beyond the snapshot's `generated_at`. `source.sha256` binds the
snapshot file.

Summary: 70 nodes, 38 main edges (`base_ref == main`), 32 stack edges
(`base_ref` matches another open PR's `head_ref`), `approval_eligible` 17,
CI test success 69, CI modules success 46, CI incomplete 0.

| Flag | Count | Detail |
|---|---|---|
| `base_behind_main` | 51 | main-based PRs whose recorded base SHA differs from current `main_sha`, plus stacked children inheriting a behind root |
| `broken_stack` | 3 | #416 (base ≠ #414 head), #437 (base ≠ #436 head), #449 (base ≠ #448 head) |
| `superseded` | 2 | #418 (superseded_by #462), #438 (superseded_by #461) |
| `merged` | 0 | snapshot contains open PRs only |

Stack chains: #311→#312→#314→#315→#316→#317→#313→#318→{#351, #377};
#414→#416 (broken); #418→#424→#425→#426→#427→#428→#438;
#429→#430→#431→#432→#433→#434→#435→#436→#437 (edge #436→#437 broken);
#445→#446→#447→#448→#449→#450→#451→#452→#453 (edge #448→#449 broken).
The remaining main-based PRs are single nodes with main edges. Edges carry
`from_head_sha`, `to_base_sha`, `head_matches`, `parent_in_snapshot` and
`broken`; main edges carry `main_sha`, `to_base_sha` and `matches_main`.
Flag definitions: `base_behind_main` = base_ref is main and `base_sha != main_sha`
(inherited by stack children from their root); `broken_stack` = base_ref is not
main and either no open PR head matches it or `base_sha != parent head_sha`;
`superseded` = markers above; `merged` = state `merged` or merged/merged_at
set. Undecidable cases stay false and are listed in `unknown_fields`.

## 6. Hygiene audit (`repo-hygiene-audit-v1`)

Inputs: the snapshot, this package's `SHA256SUMS` (5 entries) and
`evidence-manifest.json` (4 evidence refs, mapped to the 25 requested PRs), and
`--docs-root docs` (bounded scan, 300 files / 200 links per file).

Final report ([repo-hygiene-audit.json](repo-hygiene-audit.json)): **156 issues
— 32 high, 85 medium, 36 low, 3 info; 1 unknown field** (#430
`mergeable_state`). Evidence checks: 5/5 SHA256SUMS entries verified, 4/4
manifest refs verified, 0 sha256 mismatches, 0 missing refs, 0 duplicates,
0 path escapes, 0 unhashed refs, 0 broken PR mappings. Docs link scan: 198
Markdown files, 214 links checked, 0 broken relative links, no truncation.
Policy block: `report_only=true`, `auto_fix=false`, `auto_approve=false`,
`auto_merge=false`, `auto_label=false`, `accepted=false`; the report is
sorted by (PR, check, ref, message, evidence) with stable `HYG-0001..` ids.

| Check | Count | Meaning |
|---|---|---|
| `base_behind_main` | 51 | recorded base SHA differs from current main (incl. inherited stack roots) |
| `behind_main` | 28 | GitHub `mergeable_state=behind` |
| `broken_stack` | 3 | #416, #437, #449 |
| `ci_not_success` | 24 | 24 PRs with `modules=failure`; #438 also `test=failure` |
| `review_on_old_head` | 7 | #312–#318 APPROVED reviews on an older commit; not counted |
| `superseded_open` | 2 | #418 (by #462), #438 (by #461) |
| `pr_cross_reference` | 3 | info: title references an open PR (#420→#414, #461→#438, #462→#418) |
| `module_label_multiple` | 1 | #438 (`module:gui`, `module:jobs`) |
| `merge_conflict` | 1 | #416 `mergeable_state=dirty` |
| `issue_mapping_missing` | 36 | low: PR title has no `#<number>` reference; mapping not verifiable from snapshot |

The 25 requested PRs drive the report-only hygiene findings as follows:
#414 issue-mapping only; #416 broken stack + merge conflict + mapping; #417
mapping; #418 base behind + behind + superseded + mapping; #420 cross reference
(#414); #429–#436 mapping (#429's root is based on current main, so the #429–#436
stack is not `base_behind_main`); #437 broken stack
+ mapping; #438 CI failure (test+modules) + duplicate module labels +
superseded + base-behind (inherited from #418 chain) + mapping; #445–#453
base-behind (inherited from #445) and #449 broken stack; #454/#455 mapping;
#460 no issue (#354 reference is not an open PR); #461/#462 cross references
(#438/#418); #342 no PR-state issue. Evidenced details are in the report's
`issues[].evidence` block. No auto-fix, approval, merge, close or label action
was taken; the audit only reads inputs and writes the report.

## 7. Verification performed for this change

- `PYTHONPATH=<venv site-packages> python3 -m pytest tests/infra -q` — 62
  passed (offline; fake HTTP; no live network). Covers: old-head APPROVED not
  counted, COMMENTED/DISMISSED/CHANGES_REQUESTED not counted, comment-based
  approval can't be inferred, missing checks = UNKNOWN, pagination across
  pages, stack parent resolution, token never leaked/redacted, GET-only
  requests, rate-limit abort without partial output, subresource degradation to
  UNKNOWN, accepted always false, DAG flags/edges/determinism, hygiene
  checks/manifest/SHA256SUMS/docs links/report-only no side effects.
- `python3 -m ruff check .` — all checks passed.
- `python3 scripts/check_modules.py --base origin/main --labels module:infra`
  — every changed file belongs to module:infra (single module label).
- Live read-only collection: 423 GET requests; output contains no token, no
  `body` fields, and no comment content (checked). All artifacts are within
  `module:infra` (`scripts/audit/`, `tests/infra/`, `docs/evidence/`).

## 8. Limitations and residual unknowns

1. **Branch protection / rulesets: UNKNOWN.** The optional branch-protection
   probe returned HTTP 404; required reviews/checks, dismissal policy and
   rulesets are not asserted or used. `approval_eligible` reflects only formal
   reviews by the modules.json pool on the current head. D-03 temporary
   exceptions are not encoded.
2. **Point-in-time snapshot.** Values are what the API returned at
   `2026-12-23T18:54:56Z`; `main_sha` is the API's `main` ref at that time.
   CI check runs and mergeability may change after the snapshot. #430
   `mergeable_state` was UNKNOWN and is not inferred from other fields.
3. **No ancestry check for `base_behind_main`.** It compares SHAs
   (`base_sha != main_sha`); it does not fetch or walk git history. A base SHA
   equal to `main_sha` is treated as current; anything else is flagged
   `base_behind_main`; stacked children inherit the root's result. If a parent
   is outside a filtered snapshot, `base_behind_main` stays false + UNKNOWN.
4. **CI selection is check-run based.** The chosen group is the latest workflow
   run id containing both `test` and `modules`; push-only runs leave
   `modules=UNKNOWN` (never success). Check-run annotations, logs, artifacts
   and workflow event names are not audited. `ci.conclusion` is a derived
   summary, not an independent GitHub field.
5. **Reviews:** only review-level state/commit/reviewer/timestamp are kept;
   review bodies and review comments are never stored. A COMMENTED review does
   not override an approval; a later CHANGES_REQUESTED/DISMISSED does. Only the
   latest decisive review per reviewer is eligible, so an older duplicate
   approval by the same reviewer is marked `not_latest_approval`.
6. **Superseded is a title/label marker heuristic**, not a content comparison;
   `#418`/`#438` remain open and untouched. #438's successor #461 only covers
   the Jobs part per its title; the audit does not decide closure.
7. **Hygiene severity is advisory** and `issue_mapping_missing` is intentionally
   low/informational (36 PRs have no `#` in the title). PR cross references can
   point to issues or PRs sharing the same number space; own-number references
   are excluded. `#354` in #460's title is not verified as an issue (no issue
   data is fetched).
8. **Evidence checks cover only listed refs.** SHA256SUMS/manifest verification
   checks listed entries (format, path safety, existence, SHA-256, duplicates,
   manifest PR mapping) but does not require completeness of a directory and
   does not detect unlisted files. `repo-hygiene-audit.json` and `SHA256SUMS`
   are not in the manifest/SHA256SUMS by design (derived/circular inputs).
9. **Docs link scan is shallow and bounded.** It checks existence of relative
   Markdown link targets in `docs/**/*.md` (198 files, 214 links; 0 broken),
   ignoring external URLs, anchors, absolute paths, code fences and inline code;
   it does not check anchors, reference-style links, HTML links or targets
   outside the scanned tree, and skips files/links beyond the configured bounds.
10. **Projection is not approval.** `accepted=false` everywhere; no PR is
    approved, merged, closed, relabeled or rebased by this package. Anything
    requiring a formal approval/merge decision remains with the human approval
    pool and existing governance.
