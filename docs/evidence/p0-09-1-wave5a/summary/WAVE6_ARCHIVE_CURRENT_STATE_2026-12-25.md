# Wave 5A archive — current-state mapping (2026-12-25)

**Status:** Additive current-state index for PR #417 (manifest revision 5). Historical archive, raw evidence bytes, old mapping files and old source SHAs/run IDs remain unchanged. This is an index/mapping + read-only verification record only: it is not an approval, M1 acceptance, clean-main acceptance, P0-8 acceptance or Gate evidence.
**Mapping date:** 2026-12-25 SGT (live observation cutoff 2026-12-25T08:49:05Z UTC). **Live main at this mapping:** `dd6bc071ea53e41655a2b101689dbd044362df0a` (2026-12-24 22:24 +0800).
**Archive validation basis:** root archive revision 4 was verified intact before this revision (SHA256SUMS 115/115 OK; manifest 114 content files / 0 mismatches; raw 87 files unchanged; 2026-12-24 increment 2/2 OK); no provenance blocker was found. This revision preserves all raw bytes and historical mapping files and updates only this mapping + README/REPRODUCE/manifest/SHA256SUMS + the shared `scripts/audit/__init__.py` package marker requested by Lead.

## Frozen historical sources (do not rewrite)

- Archive snapshot base main: `cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0` (Wave 5A, 2026-12-20).
- Original archive source heads in the manifest: PR #414 `0028c38d52dae7a6b8b07e7df403fbc73a83a519`; PR #409 `8d4d3244bbbbd768f2e17ec5cea2f4b983f06029`. Historical #423 head `4402314a3cdf` is not the merged #423 commit `4263e242`.
- Evidence snapshot commit: `2b97fdd76115cdcef1b13de45a00cca31d850907`; historical raw evidence was generated on old main `cd8c2cd` and the original PR heads above, NOT on `4263e242` or `dd6bc071`.
- Frozen historical references recorded in `raw/`: #414 exact CI run `50634901667` at head `0028c38d`; P0-8 JUnit counts (main 45 passed, #414 12 passed, #409 10 passed, P0-5 13 passed); frozen P0-8 counts 18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN; frozen #419 register records historical #417 package head `88f9a2845d38505abcb81987d3ba73cff7e5cac5`.
- Prior current-state mappings are preserved byte-identical: `summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-23e.md` (SHA-256 `fd118bb04b305fd0fac0bed2aa0443c69b1850cf4f7a2764acba961002ae5672`), `summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md` (SHA-256 `fe1fad709c4e58e56b79fe069f60a0ee1049ef3b3d6cf4238e0c8dffb61d5931`), and the 2026-12-24 increment directory (manifest SHA-256 `2b2e35bab5bb9f368b0ec7971cf363009abebca730ffb10f8e8f8f689ee35769`; increment SHA256SUMS 2/2 OK; its `root_archive_snapshot` fields bind manifest revision 4 at parent head `b821068e` and remain historical, not current root revision 5).
- Historical conclusions remain as recorded: R-W2-01/02 reproduced unfixed; #414 `0028c38d` covered only the public CLI approval boundary; T0-07 PARTIAL / NOT ACCEPTED; Stage 0 BLOCKED; M1 D1–D7 were unanswered at archive time. Old #414 heads `5db5ab71` / `0c69af42` are superseded historical heads; do not cite them as current.

## Merged vs unmerged on main (verified)

All merge commits below were verified as ancestors of live main `dd6bc071` via read-only local git; `merged_at` / merge commits were read from GitHub at cutoff. **Merged status is not clean-main acceptance, P0-8 acceptance or M1 acceptance.**

| PR | PR head at API cutoff | Merged at (UTC) | Merge commit | Note |
|---|---|---|---|---|
| #409 | `a83a2eb843e8` (approved by M1) | 2026-12-23T13:20:02Z | `d2777644526af00e4acdcbe535a4757a8b86d404` | not recorded as merged in prior 2026-12-24 mapping; historical archive source head remains `8d4d3244` |
| #415 | `8eca2cc4108b` | 2026-12-23T14:46:01Z | `be5dca23b475ea026be4d0325799e832bdbc808e` | P0-09-1 DAG refresh |
| #419 | `65c68cda76fa` | 2026-12-23T14:55:14Z | `2fd475d4b35c82a3c7a90e8ad409692b65f3ab5f` | frozen P0-8 residual register; prior mapping D-03-EX-02 |
| #423 | `fd46f8c6c441` | 2026-12-23T15:36:55Z | `4263e242be7c7a8a7ded3658debcb56c81701d6f` | job-bound outcome binary/four-surface tests; prior D-03-EX-03 |
| #460 | `2792705f6b9a` | 2026-12-24T07:05:48Z | `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` | legacy isolation regression matrix; new merge since prior mapping |
| #414 | `3ff821bf9476` | 2026-12-24T14:17:47Z | `1cc213962aca476d564005610f1220860f630579` | Service Guard execute-s1 approval boundary; new merge; M1 formal APPROVED `3ff821bf94`; old `0c69af42` / `5db5ab71` / `0028c38d` historical |
| #461 | `d409f76c792d` | 2026-12-24T14:24:20Z | `dd6bc071ea53e41655a2b101689dbd044362df0a` | Jobs auto-contract successor; new merge and current main; M1 formal APPROVED `d409f76c79` |

**Unmerged / pending (no approval or merge claimed):** all 81 open PRs at cutoff, including the tracked sets below. **#354** is now **CLOSED** (closed 2026-12-24T14:15:13Z by M1 `leesirleesirlee-star`; manual close event, not a merge; prior mapping's "OPEN" is superseded). **#395** remains open/deferred. **#459** (D-03) remains open; D-03 still temporary/active to the earlier of M4 return or 2026-12-31 23:59:59 SGT; no new D-03-EX register/ledger entry is claimed by this mapping.

## Batch2A 13 PRs — heads / base / CI / formal review

All 13 are open, 0 formal reviews, `approval_eligible=false`, exact-head CI success/success at cutoff (source: 2026-12-25 snapshot `docs/evidence/github-pr-state/2026-12-25/github-pr-state-audit.json`; no review/approval/merge claim).

| PR | Head | Base (ref @ sha) | Stack/chain | CI run (test/modules) |
|---|---|---|---|---|
| #445 | `64e31e0f0182` | main `dd6bc071ea` | NOT_STACKED | `51730184066` success/success |
| #446 | `b883f15ffe05` | docs/contract-policy-adr `64e31e0f01` | OK → #445 | `51731471352` success/success |
| #447 | `1c420434463a` | feat/contract-policy-pack-v1 `b883f15ffe` | OK → #446 | `51731487739` success/success |
| #448 | `1da5dd05c698` | feat/contract-instantiation-freeze-v2 `1c42043446` | OK → #447 | `51732954197` success/success |
| #449 | `8b69e6697300` | feat/contract-caseset-v3-compiler `1da5dd05c6` | OK → #448 | `51733097999` success/success |
| #450 | `e30a635b2d53` | feat/contract-job-lifecycle-fields `8b69e66973` | OK → #449 | `51735449708` success/success |
| #451 | `e9197e7b6269` | feat/jobs-policy-contract-lifecycle `e30a635b2d` | OK → #450 | `51736906006` success/success |
| #452 | `76589dfd3ae2` | fix/contract-policy-security `e9197e7b62` | OK → #451 | `51739712842` success/success |
| #453 | `a7a622d21457` | fix/jobs-policy-lifecycle-security `76589dfd3a` | OK → #452 | `51740714601` success/success |
| #469 | `d51cafe0ee48` | main `dd6bc071ea` | NOT_STACKED | `51729880254` success/success |
| #470 | `c8f5c57a5f2a` | main `dd6bc071ea` | NOT_STACKED | `51729907287` success/success |
| #471 | `f7cfaa143a37` | main `dd6bc071ea` | NOT_STACKED | `51730007372` success/success |
| #472 | `e288d143ff86` | main `dd6bc071ea` | NOT_STACKED | `51731521175` success/success |

Notes: #445–#453 chain child `base_sha` equals parent `head_sha` (all 9 edges OK; #448 stack parent #447; #448 current head `1da5dd05` supersedes the 2026-12-24 mapping head `1943914c` / base `1566840d` — old head is historical). #469/#470/#471 have no priority label; #472 is `priority:P1`; #445–#453 are P0. #469/#470/#471 are docs-only successors to #442/#443/#444 (superseded suggestion only).

## Other tracked open PRs (#468 / #455 / #416 / #467 / #454 / #420) and audit PRs

| PR | Head | Base | Exact CI run | Formal reviews | Note |
|---|---|---|---|---|---|
| #468 | `95ab9383662b` | main `dd6bc071` | `51725085103` success/success | 0 | T1 approval registration design; pending M1 decisions; not implementation |
| #455 | `6c3d14d737e4` | main `dd6bc071` | `51722184403` success/success | 0 | R-W2 reference pack; M1 D1–D7 decision comment `7999667354` (M1 `leesirleesirlee-star`, 2026-12-23T16:10:30Z, verified) is a design decision, not PR approval |
| #416 | `37b053f16b9a` | main `dd6bc071` | `51722731043` success/success | 0 | execute-s1 docs refresh; now main-based; pending |
| #467 | `3b1cf2777e40` | main `dd6bc071` | `51725776159` success/success | 0 | legacy acceptance fail-closed; labels `module:infra` only (no priority); pending |
| #454 | `728b49e6d4ef` | main `dd6bc071` | `51725847023` success/success | 0 | P0-8 clean-main acceptance tooling; not clean-main capture evidence; pending |
| #420 | `c4e6050e92f8` | main `dd6bc071` | `51605707931` success/success | 0 | R-W2 decision proposal; decision input only; pending |
| #417 | `175ec344049d` (pre-push) | main `4263e242` | `51495459748` success/success | 0 | this archive/mapping PR; new mapping revision 5 commit is local pre-push at capture; final head/CI bound externally; not merged |
| #463 | `68393b5b7fd9` | main `4263e242` | `51510285275` success/success | 0 | BEHIND live main; attack matrix/Gate map; pending |
| #464 | `931e1ddc00ea` | main `4263e242` | `51494706723` success/success | 0 | BEHIND live main; read-only OutcomeV2/live-AI audits; pending |
| #465 | `7f96766b0023` (pre-push) | main `4263e242` | `51506385826` success/success | 0 | BEHIND live main; 2026-12-25 audit refresh PR; pending |
| #342 | `569bd721a1de` | main `dd6bc071` | `51757433816` test pending / modules success | 1 (hxw64 DISMISSED old head; not eligible) | docs refresh; pending CI at cutoff |

**Live open counts at cutoff:** 81 open PRs, 27 open issues; priority P0 41 / P1 24 / P2 7 / unlabeled 9 (PRs), issue priority P0 4 / P1 15 / P2 5 / unlabeled 3. The 2026-12-25 task brief expected 77 open PRs / 37 P0; #473–#476 (4 new P0 PRs) were opened after the brief and before collection, so the live snapshot records 81/41. #473 (#3319a3aa5252), #474 (#468059c608c5), #475 (#a7a6df77c817), #476 (#742073908cc7) are open P0 PRs, 0 formal reviews, CI success/success at cutoff. No trimming to an earlier count is performed.

**PR comment vs formal review (explicit):** review-request comments (e.g. #465/#417/#463/#464/#468/#455 comments by M2 `huajinyao`) are **not** formal reviews and are never counted as APPROVED. Formal review state at cutoff: merged #409/#414/#415/#419/#423/#460/#461 carry M1 formal APPROVED on their PR heads (see table above); #417 has 0 formal reviews; all tracked Batch2A/design/audit PRs above have 0 formal reviews; #342 has 1 DISMISSED review only. M1 decision comments #455 `7999667354` and #448 `7999704790` (both verified authored by M1 `leesirleesirlee-star`) are design/snapshot decisions, not approvals of pending PRs. No PR is approved, merged or accepted by this mapping.

**Skipped vs success CI / API failure (archive-adjacent audit evidence):** #467 addresses legacy acceptance skipped-evidence fail-closed handling; in the 2026-12-25 PR audit, skipped checks are explicitly not success (snapshot records raw `skipped`, overall conclusion neutral, hygiene flags `ci_not_success`, DAG success counts exclude) and API failure becomes UNKNOWN/INCOMPLETE (open/issue/closed lists) or aborts on fatal 401/403/rate-limit; see #465 snapshot/tests. This mapping does not claim #467 is approved/merged.

## Residual mapping (frozen #419 register)

- #419 is merged as `2fd475d4` and introduced the frozen P0-8 residual register at `docs/acceptance/p0-8-residual-register.json` (schema `p0-8-residual-register-v2`); the file is present on main, `current_main_sha=505f19150bdd4e3be09a1f439fe643ffe2d06170` (frozen snapshot; live main `dd6bc071`), frozen denominator 36 and counts 18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN unchanged.
- P08-R001–R010 remain unchanged; residual counts and `m1_acceptance=PENDING` for every residual; M2 does not write M1 acceptance. R008, R009, R010 remain unresolved; no clean-main/P0-8/Gate A–E acceptance is claimed.
- P0 Gate A–E NOT passed; P0 remains OPEN; #354 CLOSED by M1 (2026-12-24T14:15:13Z; manual close, not merge) and does not by itself claim legacy-retirement/P0-09 completion; #395/R1 separate open/deferred; ADR-0019 **not effective** (not in main docs/adr tree: ADR-0000..0018 present; #445's proposed ADR-0020 is unmerged); D-03 temporary active; M1 decisions #455/#448 are decision records only.

## Artifact availability and verification

- **Verified present and intact:** root archive 87 raw files, 5 scripts (3 runnable + 2 .example), 3 increment files, old mappings, manifest revision 4 (114 content files) and root SHA256SUMS 115/115 OK; increment manifest/SHA 2/2 OK; 2026-12-23e/2026-12-24 mapping hashes match their recorded SHA-256; raw bytes unchanged by this revision.
- **Recompute verification run read-only from a /tmp copy:** `rw201_recompute.py --root raw/telemetry` -> status OK, problems [], rounds 25, calls 310, unique attempt_ids 310, unique event_ids 1860, apply_enter/apply_exit 310/310, duplicate_apply_round_count 25, control return_code 2/apply_enter 0/events 2; legacy original -> rounds 20/150/150/150/20 OK; legacy ext -> rounds 5/160/160/160/5 OK; `rw201_integrity_tests.py` -> baseline_clean=true, all_negative_detected=true (7 cases detected). P0-8 records `validation.ok=true`, counts 18/9/4/5. These confirm REPRODUCE/README claims that do not require PDFs.
- **T0-07 availability limitation (documented, not a new provenance failure):** raw/t0_07 contains verification reports, provenance JSON and rendered PNGs, but **PDF binaries are intentionally absent** from the archive/PR (manifest.excluded: 54MB local workspace originals/candidates). Therefore full T0-07 re-verification (PDF hashes/pages/provenance) cannot be re-run from repo bytes alone; status remains historical NOT_VERIFIED/PARTIAL, not accepted. No evidence-availability contradiction was found in the committed archive; historical raw JSON local paths are preserved as documented and are not available locally.
- **Index update for revision 5:** adds this 2026-12-25 mapping; updates README/REPRODUCE; adds shared `scripts/audit/__init__.py` exact content `"\"\"\"Read-only P0 audit tooling (module:infra).\"\"\""`; root manifest revision 5 lists 115 content files and SHA256SUMS has 116 entries (115 content + manifest.json); old raw files, old mappings, increment, manifest rev4 and old root SHA256SUMS are historical and not regenerated. Root SHAs after revision 5: manifest.json / SHA256SUMS values are bound externally (recorded in PR #417 comment/CI; manifest does not self-reference final PR head). Historical revision 4 manifest SHA `fad0d6c34fb55f55df5eeae431a25c40717feb03201a613cf53f2a7001870b70` and revision 4 SHA256SUMS SHA `0cd085d90a07be90fc956c3cf2f23ed3eed99d341e51a8a913cf97fb6e983631` remain recorded in the increment manifest as the parent-head archive snapshot.
- Relative Markdown link check over archive docs: 0 broken; SHA256SUMS verification: see PR #417 comment for exact run. No clean-main/P0-8/M1/approval/merge/Release/Trust-Root claim is made by this mapping.

## Scope and non-claims

- No clean-main acceptance, P0-8 acceptance, P0-09 acceptance, Gate A–E passage, production Trust Root/Release/Verified/SUPPORTED/exactly-once, approval or merge is claimed.
- Historical raw evidence was generated on old main `cd8c2cd` and original PR heads, not on `dd6bc071`; this mapping is an index only and does not re-execute Wave 5A.
- M1 decisions (#455 comment `7999667354`, #448 comment `7999704790`) are not approvals of #414/#448/#461 or closed PRs; merged #414/#460/#461 does not itself close P08-R010 or pass Gate A–E.
- No historical raw evidence, old mapping files, old source SHAs/run IDs, increment files or former manifest/SHA versions were overwritten; only README/REPRODUCE/manifest/SHA index and the new mapping (plus the Lead-requested shared package marker) are added/updated in revision 5.
