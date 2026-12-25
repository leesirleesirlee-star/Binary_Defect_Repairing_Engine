# PR DAG (pr-dag-v1)

- Repository: `leesirleesirlee-star/Binary_Defect_Repairing_Engine`
- Main SHA: `4263e242be7c7a8a7ded3658debcb56c81701d6f`
- Generated at: `2026-12-24T04:04:55Z` (snapshot time); collector_cutoff_at: `2026-12-24T04:05:55Z`; snapshot_is_point_in_time=`True`; post_snapshot_changes_unknown=`True`
- Source: `snapshot` path=`docs/evidence/github-pr-state/2026-12-24-current/github-pr-state-audit.json` sha256=`a43962db277938fcbf0f55cbfe0bec04564feefb8af6e3c3fdaf508dad31e09b`
- Report-only: accepted=false; this document never approves, merges or labels a PR.

## Summary

| Metric | Count |
|---|---|
| PRs | 73 |
| Open | 73 |
| Draft | 0 |
| Merged | 0 |
| Stack edges | 32 |
| Main edges | 41 |
| Approval eligible | 17 |
| CI test success | 68 |
| CI modules success | 49 |
| CI incomplete (UNKNOWN) | 0 |
| base_behind_main (BEHIND) | 28 |
| base_ahead_of_main (AHEAD) | 2 |
| base_diverged_from_main (DIVERGED) | 30 |
| broken_stack | 3 |
| superseded (suggestion only) | 2 |
| merged (flag) | 0 |
| ancestry CURRENT / BEHIND / AHEAD / DIVERGED / UNKNOWN | 13 / 28 / 2 / 30 / 0 |
| stack NOT_STACKED / OK / BROKEN / UNKNOWN | 41 / 29 / 3 / 0 |
| D-03 formal_codeowner_approval / m1_exact_head_review | 17 / 0 |
| D-03 d03_critical_exception | 34 |
| D-03 exception_registered true/false/UNKNOWN | 0 / 0 / 73 |
| D-03 marker_present / register_entry_present true/false/UNKNOWN | 0 / 0 / 0 / 73 |

## Nodes (sorted by PR number)

| PR | Module | Head | Base | Ancestry | Stack | State | CI test | CI modules | Approval | Mergeable | Flags |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 311 | module:analysis | 644a820cd34e | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 312 | module:analysis | eb980f5527a5 | p1/binary-facts | DIVERGED | OK -> #311 | open | success | success | no | clean | base_diverged_from_main |
| 313 | module:analysis | 2ad513046640 | p1/site-facts | DIVERGED | OK -> #317 | open | success | success | no | clean | base_diverged_from_main |
| 314 | module:analysis | 9c566e100993 | p1/elf-symbols | DIVERGED | OK -> #312 | open | success | success | no | clean | base_diverged_from_main |
| 315 | module:analysis | 387dbe5a80f6 | p1/unified-binary-facts | DIVERGED | OK -> #314 | open | success | success | no | clean | base_diverged_from_main |
| 316 | module:analysis | 47e80bb21a00 | p1/abi-facts | DIVERGED | OK -> #315 | open | success | success | no | clean | base_diverged_from_main |
| 317 | module:analysis | 337f13583bc1 | p1/function-boundaries | DIVERGED | OK -> #316 | open | success | success | no | clean | base_diverged_from_main |
| 318 | module:analysis | 45a2055fc52c | p1/elf-relocations | DIVERGED | OK -> #313 | open | success | success | no | clean | base_diverged_from_main |
| 320 | module:repair | f3e441aa0ece | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 322 | module:repair | e4616a1a4204 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 327 | module:infra | 15090cc70995 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 328 | module:evolve | c602e90cf562 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 329 | module:analysis | 81d8515b1467 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 330 | module:analysis | 9ea0f4fc13c6 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 336 | module:evolve | 985d9116af51 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 337 | module:infra | 8cac7eb7fbfb | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 338 | module:evolve | 515774b18bdf | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 339 | module:infra | 406343eece4c | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 340 | module:evolve | c4b0ec1bce3b | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 341 | module:infra | 48d580296789 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 342 | module:infra | 326abff2073b | main | CURRENT | - | open | pending | success | no | blocked | - |
| 343 | module:evolve | e58912a8029f | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 344 | module:infra | d09e2a1ee932 | main | BEHIND | - | open | success | failure | no | behind | base_behind_main |
| 345 | module:analysis | e879c851a4d7 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 351 | module:analysis | f38d33838289 | p1/unified-facts-all | DIVERGED | OK -> #318 | open | success | success | eligible: hxw64 | clean | base_diverged_from_main |
| 373 | module:infra | 92bdf50550bc | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 376 | module:infra | db14143d1d61 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 377 | module:analysis | 2f39308e98b3 | p1/unified-facts-all | DIVERGED | OK -> #318 | open | success | success | eligible: hxw64 | clean | base_diverged_from_main |
| 378 | module:infra | 9c439916a171 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 380 | module:infra | c30edeb832fb | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 395 | module:infra | 0ba16afe5b05 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 396 | module:infra | 397b47a36362 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 405 | module:contract | 0f7186d2a676 | main | BEHIND | - | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 414 | module:jobs | 0c69af42ed02 | main | CURRENT | - | open | success | success | no | blocked | - |
| 416 | module:jobs | 80da843a51c5 | p0/jobs-optiona-post-d01a | AHEAD | BROKEN -> #414 | open | success | success | no | dirty | base_ahead_of_main, broken_stack |
| 417 | module:infra | 175ec344049d | main | CURRENT | - | open | success | success | no | blocked | - |
| 418 | module:gui | bbf5c8af2735 | main | BEHIND | - | open | success | success | no | behind | base_behind_main, superseded |
| 420 | module:jobs | d4e2a55d0087 | main | CURRENT | - | open | success | success | no | blocked | - |
| 424 | module:gui | 86f495ee5aca | feat/ui/redesign-2026-12-20 | DIVERGED | OK -> #418 | open | success | success | no | clean | base_diverged_from_main |
| 425 | module:gui | 883bb168ac3b | feat/gui-settings-parity | DIVERGED | OK -> #424 | open | success | success | no | clean | base_diverged_from_main |
| 426 | module:gui | b5e541148f55 | perf/gui-motion-compositor | DIVERGED | OK -> #425 | open | success | success | no | clean | base_diverged_from_main |
| 427 | module:gui | d8b5336aa44f | fix/gui-responsive-accessibility | DIVERGED | OK -> #426 | open | success | success | no | unstable | base_diverged_from_main |
| 428 | module:gui | c65f6a524563 | perf/gui-state-rendering | DIVERGED | OK -> #427 | open | success | success | no | clean | base_diverged_from_main |
| 429 | module:jobs | e882d284bb99 | main | CURRENT | - | open | success | success | no | blocked | - |
| 430 | module:infra | 02ec9d6a5a70 | feat/jobs-hermetic-replay | AHEAD | OK -> #429 | open | success | success | no | dirty | base_ahead_of_main |
| 431 | module:infra | 985dbdb0222b | feat/infra-hermetic-replay-runner | DIVERGED | OK -> #430 | open | success | success | no | clean | base_diverged_from_main |
| 432 | module:infra | 23e803ceeee1 | feat/infra-hermetic-boundary | DIVERGED | OK -> #431 | open | success | success | no | clean | base_diverged_from_main |
| 433 | module:infra | 8d6e7247ea77 | feat/infra-hermetic-resource-containment | DIVERGED | OK -> #432 | open | success | success | no | clean | base_diverged_from_main |
| 434 | module:jobs | e67f74bbb4d1 | feat/infra-hermetic-network-coverage | DIVERGED | OK -> #433 | open | success | success | no | clean | base_diverged_from_main |
| 435 | module:infra | 0af8f844e2a3 | feat/jobs-replay-manifest-v2 | DIVERGED | OK -> #434 | open | success | success | no | clean | base_diverged_from_main |
| 436 | module:infra | 81999a2effbc | feat/infra-replay-provenance-v2 | DIVERGED | OK -> #435 | open | success | success | no | clean | base_diverged_from_main |
| 437 | module:infra | 641b70d73c03 | feat/infra-hermetic-strict-acceptance | DIVERGED | BROKEN -> #436 | open | success | success | no | clean | base_diverged_from_main, broken_stack |
| 438 | none | 9bb3c0bbff81 | test/gui-performance-accessibility | DIVERGED | OK -> #428 | open | failure | failure | no | unstable | base_diverged_from_main, superseded |
| 442 | module:fixture | a5f3b21489af | main | BEHIND | - | open | success | success | no | behind | base_behind_main |
| 443 | module:guest | a4c7b92263a7 | main | BEHIND | - | open | success | success | no | behind | base_behind_main |
| 444 | module:verify | 4dc40bc724ae | main | BEHIND | - | open | success | success | no | behind | base_behind_main |
| 445 | module:contract | 775fcb03d331 | main | BEHIND | - | open | success | success | no | behind | base_behind_main |
| 446 | module:contract | ce1039150df9 | docs/contract-policy-adr | DIVERGED | OK -> #445 | open | success | success | no | clean | base_diverged_from_main |
| 447 | module:contract | 1566840de9e5 | feat/contract-policy-pack-v1 | DIVERGED | OK -> #446 | open | success | success | no | clean | base_diverged_from_main |
| 448 | module:contract | 1943914c20ba | feat/contract-instantiation-freeze-v2 | DIVERGED | OK -> #447 | open | success | success | no | clean | base_diverged_from_main |
| 449 | module:contract | 0455188e453f | feat/contract-caseset-v3-compiler | DIVERGED | BROKEN -> #448 | open | success | success | no | clean | base_diverged_from_main, broken_stack |
| 450 | module:jobs | ec7669fa2144 | feat/contract-job-lifecycle-fields | DIVERGED | OK -> #449 | open | success | success | no | clean | base_diverged_from_main |
| 451 | module:contract | 90a7431ca453 | feat/jobs-policy-contract-lifecycle | DIVERGED | OK -> #450 | open | success | success | no | clean | base_diverged_from_main |
| 452 | module:jobs | fd191e0c6237 | fix/contract-policy-security | DIVERGED | OK -> #451 | open | success | success | no | clean | base_diverged_from_main |
| 453 | module:contract | 2de789e75712 | fix/jobs-policy-lifecycle-security | DIVERGED | OK -> #452 | open | success | success | no | clean | base_diverged_from_main |
| 454 | module:infra | 3e3c4cacb3bb | main | CURRENT | - | open | pending | success | no | blocked | - |
| 455 | module:jobs | a168c6f69706 | main | CURRENT | - | open | success | success | no | blocked | - |
| 460 | module:infra | 8e765bff58ed | main | CURRENT | - | open | pending | success | no | blocked | - |
| 461 | module:jobs | f9c4f7a7bea4 | main | CURRENT | - | open | success | success | no | blocked | - |
| 462 | module:gui | be46f55295b7 | main | CURRENT | - | open | success | success | no | blocked | - |
| 463 | module:infra | 21aa9fadb56b | main | CURRENT | - | open | pending | success | no | blocked | - |
| 464 | module:infra | 931e1ddc00ea | main | CURRENT | - | open | success | success | no | blocked | - |
| 465 | module:infra | e57cd0ab865f | main | CURRENT | - | open | success | success | no | blocked | - |

## Edges (sorted)

| Kind | From | To | Head matches | Ancestry | Detail |
|---|---|---|---|---|---|
| main | main | 311 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 320 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 322 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 327 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 328 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 329 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 330 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 336 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 337 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 338 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 339 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 340 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 341 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 342 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 343 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 344 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 345 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 373 | no | BEHIND | base_sha=db8c259dc290 main_sha=4263e242be7c |
| main | main | 376 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 378 | no | BEHIND | base_sha=db8c259dc290 main_sha=4263e242be7c |
| main | main | 380 | no | BEHIND | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 395 | no | BEHIND | base_sha=536f67364162 main_sha=4263e242be7c |
| main | main | 396 | no | BEHIND | base_sha=536f67364162 main_sha=4263e242be7c |
| main | main | 405 | no | BEHIND | base_sha=d38101c3eda1 main_sha=4263e242be7c |
| main | main | 414 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 417 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 418 | no | BEHIND | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 420 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 429 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 442 | no | BEHIND | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 443 | no | BEHIND | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 444 | no | BEHIND | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 445 | no | BEHIND | base_sha=505f19150bdd main_sha=4263e242be7c |
| main | main | 454 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 455 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 460 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 461 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 462 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 463 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 464 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 465 | yes | CURRENT | base_sha=4263e242be7c main_sha=4263e242be7c |
| stack | 311 | 312 | yes | - | parent_head=644a820cd34e base_sha=644a820cd34e parent_in_snapshot=True broken=False status=OK |
| stack | 312 | 314 | yes | - | parent_head=eb980f5527a5 base_sha=eb980f5527a5 parent_in_snapshot=True broken=False status=OK |
| stack | 313 | 318 | yes | - | parent_head=2ad513046640 base_sha=2ad513046640 parent_in_snapshot=True broken=False status=OK |
| stack | 314 | 315 | yes | - | parent_head=9c566e100993 base_sha=9c566e100993 parent_in_snapshot=True broken=False status=OK |
| stack | 315 | 316 | yes | - | parent_head=387dbe5a80f6 base_sha=387dbe5a80f6 parent_in_snapshot=True broken=False status=OK |
| stack | 316 | 317 | yes | - | parent_head=47e80bb21a00 base_sha=47e80bb21a00 parent_in_snapshot=True broken=False status=OK |
| stack | 317 | 313 | yes | - | parent_head=337f13583bc1 base_sha=337f13583bc1 parent_in_snapshot=True broken=False status=OK |
| stack | 318 | 351 | yes | - | parent_head=45a2055fc52c base_sha=45a2055fc52c parent_in_snapshot=True broken=False status=OK |
| stack | 318 | 377 | yes | - | parent_head=45a2055fc52c base_sha=45a2055fc52c parent_in_snapshot=True broken=False status=OK |
| stack | 414 | 416 | no | - | parent_head=0c69af42ed02 base_sha=fe4ec3cb766d parent_in_snapshot=True broken=True status=BROKEN |
| stack | 418 | 424 | yes | - | parent_head=bbf5c8af2735 base_sha=bbf5c8af2735 parent_in_snapshot=True broken=False status=OK |
| stack | 424 | 425 | yes | - | parent_head=86f495ee5aca base_sha=86f495ee5aca parent_in_snapshot=True broken=False status=OK |
| stack | 425 | 426 | yes | - | parent_head=883bb168ac3b base_sha=883bb168ac3b parent_in_snapshot=True broken=False status=OK |
| stack | 426 | 427 | yes | - | parent_head=b5e541148f55 base_sha=b5e541148f55 parent_in_snapshot=True broken=False status=OK |
| stack | 427 | 428 | yes | - | parent_head=d8b5336aa44f base_sha=d8b5336aa44f parent_in_snapshot=True broken=False status=OK |
| stack | 428 | 438 | yes | - | parent_head=c65f6a524563 base_sha=c65f6a524563 parent_in_snapshot=True broken=False status=OK |
| stack | 429 | 430 | yes | - | parent_head=e882d284bb99 base_sha=e882d284bb99 parent_in_snapshot=True broken=False status=OK |
| stack | 430 | 431 | yes | - | parent_head=02ec9d6a5a70 base_sha=02ec9d6a5a70 parent_in_snapshot=True broken=False status=OK |
| stack | 431 | 432 | yes | - | parent_head=985dbdb0222b base_sha=985dbdb0222b parent_in_snapshot=True broken=False status=OK |
| stack | 432 | 433 | yes | - | parent_head=23e803ceeee1 base_sha=23e803ceeee1 parent_in_snapshot=True broken=False status=OK |
| stack | 433 | 434 | yes | - | parent_head=8d6e7247ea77 base_sha=8d6e7247ea77 parent_in_snapshot=True broken=False status=OK |
| stack | 434 | 435 | yes | - | parent_head=e67f74bbb4d1 base_sha=e67f74bbb4d1 parent_in_snapshot=True broken=False status=OK |
| stack | 435 | 436 | yes | - | parent_head=0af8f844e2a3 base_sha=0af8f844e2a3 parent_in_snapshot=True broken=False status=OK |
| stack | 436 | 437 | no | - | parent_head=81999a2effbc base_sha=176b891fcc56 parent_in_snapshot=True broken=True status=BROKEN |
| stack | 445 | 446 | yes | - | parent_head=775fcb03d331 base_sha=775fcb03d331 parent_in_snapshot=True broken=False status=OK |
| stack | 446 | 447 | yes | - | parent_head=ce1039150df9 base_sha=ce1039150df9 parent_in_snapshot=True broken=False status=OK |
| stack | 447 | 448 | yes | - | parent_head=1566840de9e5 base_sha=1566840de9e5 parent_in_snapshot=True broken=False status=OK |
| stack | 448 | 449 | no | - | parent_head=1943914c20ba base_sha=36410187ef72 parent_in_snapshot=True broken=True status=BROKEN |
| stack | 449 | 450 | yes | - | parent_head=0455188e453f base_sha=0455188e453f parent_in_snapshot=True broken=False status=OK |
| stack | 450 | 451 | yes | - | parent_head=ec7669fa2144 base_sha=ec7669fa2144 parent_in_snapshot=True broken=False status=OK |
| stack | 451 | 452 | yes | - | parent_head=90a7431ca453 base_sha=90a7431ca453 parent_in_snapshot=True broken=False status=OK |
| stack | 452 | 453 | yes | - | parent_head=fd191e0c6237 base_sha=fd191e0c6237 parent_in_snapshot=True broken=False status=OK |

## Freshness overlay

- Status: `STALE` (stale_snapshot=`True`)
- Baseline generated_at: `2026-12-23T18:54:56Z`; collector_cutoff_at: `2026-12-23T18:54:56Z`; checked_at: `2026-12-24T04:05:55Z`
- snapshot_is_point_in_time=`True`; post_snapshot_changes_unknown=`True`
- Snapshot age: `33059` seconds (9h 10m 59s); max_age_seconds=`3600`; age_exceeded=`True`
- main_sha: snapshot=`4263e242be7c7a8a7ded3658debcb56c81701d6f` current=`4263e242be7c7a8a7ded3658debcb56c81701d6f` changed=`False`
- open_pr_count: snapshot=`70` current=`73` changed=`True`
- snapshot_is_complete=`True`; current_is_complete=`True`
- stale_reasons: age_exceeded, open_pr_count_changed, pr_ci_changed, pr_head_changed, prs_added
- diff counts: base_changed=0, ci_changed=5, head_sha_changed=5, prs_added=3, prs_changed=5, prs_removed=0, review_changed=0
- PRs added: #463, #464, #465; PRs removed: none
- Changed PRs:
  - #342: head, ci
  - #414: head, ci
  - #417: head, ci
  - #454: head, ci
  - #460: head, ci
- source: baseline=`docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json` current=`docs/evidence/github-pr-state/2026-12-24-current/github-pr-state-audit.json`

## Unknown fields

- top-level: branch_protection
- top-level: d03_exception_register
- top-level: d03_status
