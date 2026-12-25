# PR DAG (pr-dag-v1)

- Repository: `leesirleesirlee-star/Binary_Defect_Repairing_Engine`
- Main SHA: `4263e242be7c7a8a7ded3658debcb56c81701d6f`
- Generated at: `2026-12-23T18:54:56Z` (snapshot time)
- Source: `snapshot` path=`docs/evidence/github-pr-state/2026-12-24/github-pr-state-audit.json` sha256=`adfc1e568a84b6b01b0736ee76e6aec63e5aad4e569df7208fc4c8144f9dfc68`
- Report-only: accepted=false; this document never approves, merges or labels a PR.

## Summary

| Metric | Count |
|---|---|
| PRs | 70 |
| Open | 70 |
| Draft | 0 |
| Merged | 0 |
| Stack edges | 32 |
| Main edges | 38 |
| Approval eligible | 17 |
| CI test success | 69 |
| CI modules success | 46 |
| CI incomplete (UNKNOWN) | 0 |
| base_behind_main | 51 |
| broken_stack | 3 |
| superseded | 2 |
| merged (flag) | 0 |

## Nodes (sorted by PR number)

| PR | Module | Head | Base | Base SHA | State | CI test | CI modules | Approval | Mergeable | Flags |
|---|---|---|---|---|---|---|---|---|---|---|
| 311 | module:analysis | 644a820cd34e | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 312 | module:analysis | eb980f5527a5 | p1/binary-facts | 644a820cd34e | open | success | success | no | clean | base_behind_main |
| 313 | module:analysis | 2ad513046640 | p1/site-facts | 337f13583bc1 | open | success | success | no | clean | base_behind_main |
| 314 | module:analysis | 9c566e100993 | p1/elf-symbols | eb980f5527a5 | open | success | success | no | clean | base_behind_main |
| 315 | module:analysis | 387dbe5a80f6 | p1/unified-binary-facts | 9c566e100993 | open | success | success | no | clean | base_behind_main |
| 316 | module:analysis | 47e80bb21a00 | p1/abi-facts | 387dbe5a80f6 | open | success | success | no | clean | base_behind_main |
| 317 | module:analysis | 337f13583bc1 | p1/function-boundaries | 47e80bb21a00 | open | success | success | no | clean | base_behind_main |
| 318 | module:analysis | 45a2055fc52c | p1/elf-relocations | 2ad513046640 | open | success | success | no | clean | base_behind_main |
| 320 | module:repair | f3e441aa0ece | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 322 | module:repair | e4616a1a4204 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 327 | module:infra | 15090cc70995 | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 328 | module:evolve | c602e90cf562 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 329 | module:analysis | 81d8515b1467 | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 330 | module:analysis | 9ea0f4fc13c6 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 336 | module:evolve | 985d9116af51 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 337 | module:infra | 8cac7eb7fbfb | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 338 | module:evolve | 515774b18bdf | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 339 | module:infra | 406343eece4c | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 340 | module:evolve | c4b0ec1bce3b | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 341 | module:infra | 48d580296789 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 342 | module:infra | 1995fc865bfb | main | 4263e242be7c | open | success | success | no | blocked | - |
| 343 | module:evolve | e58912a8029f | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 344 | module:infra | d09e2a1ee932 | main | 7fce867309f4 | open | success | failure | no | behind | base_behind_main |
| 345 | module:analysis | e879c851a4d7 | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 351 | module:analysis | f38d33838289 | p1/unified-facts-all | 45a2055fc52c | open | success | success | eligible: hxw64 | clean | base_behind_main |
| 373 | module:infra | 92bdf50550bc | main | db8c259dc290 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 376 | module:infra | db14143d1d61 | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 377 | module:analysis | 2f39308e98b3 | p1/unified-facts-all | 45a2055fc52c | open | success | success | eligible: hxw64 | clean | base_behind_main |
| 378 | module:infra | 9c439916a171 | main | db8c259dc290 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 380 | module:infra | c30edeb832fb | main | 7fce867309f4 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 395 | module:infra | 0ba16afe5b05 | main | 536f67364162 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 396 | module:infra | 397b47a36362 | main | 536f67364162 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 405 | module:contract | 0f7186d2a676 | main | d38101c3eda1 | open | success | failure | eligible: hxw64 | behind | base_behind_main |
| 414 | module:jobs | 5db5ab710165 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 416 | module:jobs | 80da843a51c5 | p0/jobs-optiona-post-d01a | fe4ec3cb766d | open | success | success | no | dirty | broken_stack |
| 417 | module:infra | b821068edede | main | 4263e242be7c | open | success | success | no | blocked | - |
| 418 | module:gui | bbf5c8af2735 | main | cd8c2cdcf984 | open | success | success | no | behind | base_behind_main, superseded |
| 420 | module:jobs | d4e2a55d0087 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 424 | module:gui | 86f495ee5aca | feat/ui/redesign-2026-12-20 | bbf5c8af2735 | open | success | success | no | clean | base_behind_main |
| 425 | module:gui | 883bb168ac3b | feat/gui-settings-parity | 86f495ee5aca | open | success | success | no | clean | base_behind_main |
| 426 | module:gui | b5e541148f55 | perf/gui-motion-compositor | 883bb168ac3b | open | success | success | no | clean | base_behind_main |
| 427 | module:gui | d8b5336aa44f | fix/gui-responsive-accessibility | b5e541148f55 | open | success | success | no | unstable | base_behind_main |
| 428 | module:gui | c65f6a524563 | perf/gui-state-rendering | d8b5336aa44f | open | success | success | no | clean | base_behind_main |
| 429 | module:jobs | e882d284bb99 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 430 | module:infra | 02ec9d6a5a70 | feat/jobs-hermetic-replay | e882d284bb99 | open | success | success | no | UNKNOWN | - |
| 431 | module:infra | 985dbdb0222b | feat/infra-hermetic-replay-runner | 02ec9d6a5a70 | open | success | success | no | clean | - |
| 432 | module:infra | 23e803ceeee1 | feat/infra-hermetic-boundary | 985dbdb0222b | open | success | success | no | clean | - |
| 433 | module:infra | 8d6e7247ea77 | feat/infra-hermetic-resource-containment | 23e803ceeee1 | open | success | success | no | clean | - |
| 434 | module:jobs | e67f74bbb4d1 | feat/infra-hermetic-network-coverage | 8d6e7247ea77 | open | success | success | no | clean | - |
| 435 | module:infra | 0af8f844e2a3 | feat/jobs-replay-manifest-v2 | e67f74bbb4d1 | open | success | success | no | clean | - |
| 436 | module:infra | 81999a2effbc | feat/infra-replay-provenance-v2 | 0af8f844e2a3 | open | success | success | no | clean | - |
| 437 | module:infra | 641b70d73c03 | feat/infra-hermetic-strict-acceptance | 176b891fcc56 | open | success | success | no | clean | broken_stack |
| 438 | none | 9bb3c0bbff81 | test/gui-performance-accessibility | c65f6a524563 | open | failure | failure | no | unstable | base_behind_main, superseded |
| 442 | module:fixture | a5f3b21489af | main | cd8c2cdcf984 | open | success | success | no | behind | base_behind_main |
| 443 | module:guest | a4c7b92263a7 | main | cd8c2cdcf984 | open | success | success | no | behind | base_behind_main |
| 444 | module:verify | 4dc40bc724ae | main | cd8c2cdcf984 | open | success | success | no | behind | base_behind_main |
| 445 | module:contract | 775fcb03d331 | main | 505f19150bdd | open | success | success | no | behind | base_behind_main |
| 446 | module:contract | ce1039150df9 | docs/contract-policy-adr | 775fcb03d331 | open | success | success | no | clean | base_behind_main |
| 447 | module:contract | 1566840de9e5 | feat/contract-policy-pack-v1 | ce1039150df9 | open | success | success | no | clean | base_behind_main |
| 448 | module:contract | 1943914c20ba | feat/contract-instantiation-freeze-v2 | 1566840de9e5 | open | success | success | no | clean | base_behind_main |
| 449 | module:contract | 0455188e453f | feat/contract-caseset-v3-compiler | 36410187ef72 | open | success | success | no | clean | base_behind_main, broken_stack |
| 450 | module:jobs | ec7669fa2144 | feat/contract-job-lifecycle-fields | 0455188e453f | open | success | success | no | clean | base_behind_main |
| 451 | module:contract | 90a7431ca453 | feat/jobs-policy-contract-lifecycle | ec7669fa2144 | open | success | success | no | clean | base_behind_main |
| 452 | module:jobs | fd191e0c6237 | fix/contract-policy-security | 90a7431ca453 | open | success | success | no | clean | base_behind_main |
| 453 | module:contract | 2de789e75712 | fix/jobs-policy-lifecycle-security | fd191e0c6237 | open | success | success | no | clean | base_behind_main |
| 454 | module:infra | ff2980d3d87f | main | 4263e242be7c | open | success | success | no | blocked | - |
| 455 | module:jobs | a168c6f69706 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 460 | module:infra | 9ea835d34941 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 461 | module:jobs | f9c4f7a7bea4 | main | 4263e242be7c | open | success | success | no | blocked | - |
| 462 | module:gui | be46f55295b7 | main | 4263e242be7c | open | success | success | no | blocked | - |

## Edges (sorted)

| Kind | From | To | Head matches | Detail |
|---|---|---|---|---|
| main | main | 311 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 320 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 322 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 327 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 328 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 329 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 330 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 336 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 337 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 338 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 339 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 340 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 341 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 342 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 343 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 344 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 345 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 373 | no | base_sha=db8c259dc290 main_sha=4263e242be7c |
| main | main | 376 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 378 | no | base_sha=db8c259dc290 main_sha=4263e242be7c |
| main | main | 380 | no | base_sha=7fce867309f4 main_sha=4263e242be7c |
| main | main | 395 | no | base_sha=536f67364162 main_sha=4263e242be7c |
| main | main | 396 | no | base_sha=536f67364162 main_sha=4263e242be7c |
| main | main | 405 | no | base_sha=d38101c3eda1 main_sha=4263e242be7c |
| main | main | 414 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 417 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 418 | no | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 420 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 429 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 442 | no | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 443 | no | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 444 | no | base_sha=cd8c2cdcf984 main_sha=4263e242be7c |
| main | main | 445 | no | base_sha=505f19150bdd main_sha=4263e242be7c |
| main | main | 454 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 455 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 460 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 461 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| main | main | 462 | yes | base_sha=4263e242be7c main_sha=4263e242be7c |
| stack | 311 | 312 | yes | parent_head=644a820cd34e base_sha=644a820cd34e parent_in_snapshot=True broken=False |
| stack | 312 | 314 | yes | parent_head=eb980f5527a5 base_sha=eb980f5527a5 parent_in_snapshot=True broken=False |
| stack | 313 | 318 | yes | parent_head=2ad513046640 base_sha=2ad513046640 parent_in_snapshot=True broken=False |
| stack | 314 | 315 | yes | parent_head=9c566e100993 base_sha=9c566e100993 parent_in_snapshot=True broken=False |
| stack | 315 | 316 | yes | parent_head=387dbe5a80f6 base_sha=387dbe5a80f6 parent_in_snapshot=True broken=False |
| stack | 316 | 317 | yes | parent_head=47e80bb21a00 base_sha=47e80bb21a00 parent_in_snapshot=True broken=False |
| stack | 317 | 313 | yes | parent_head=337f13583bc1 base_sha=337f13583bc1 parent_in_snapshot=True broken=False |
| stack | 318 | 351 | yes | parent_head=45a2055fc52c base_sha=45a2055fc52c parent_in_snapshot=True broken=False |
| stack | 318 | 377 | yes | parent_head=45a2055fc52c base_sha=45a2055fc52c parent_in_snapshot=True broken=False |
| stack | 414 | 416 | no | parent_head=5db5ab710165 base_sha=fe4ec3cb766d parent_in_snapshot=True broken=True |
| stack | 418 | 424 | yes | parent_head=bbf5c8af2735 base_sha=bbf5c8af2735 parent_in_snapshot=True broken=False |
| stack | 424 | 425 | yes | parent_head=86f495ee5aca base_sha=86f495ee5aca parent_in_snapshot=True broken=False |
| stack | 425 | 426 | yes | parent_head=883bb168ac3b base_sha=883bb168ac3b parent_in_snapshot=True broken=False |
| stack | 426 | 427 | yes | parent_head=b5e541148f55 base_sha=b5e541148f55 parent_in_snapshot=True broken=False |
| stack | 427 | 428 | yes | parent_head=d8b5336aa44f base_sha=d8b5336aa44f parent_in_snapshot=True broken=False |
| stack | 428 | 438 | yes | parent_head=c65f6a524563 base_sha=c65f6a524563 parent_in_snapshot=True broken=False |
| stack | 429 | 430 | yes | parent_head=e882d284bb99 base_sha=e882d284bb99 parent_in_snapshot=True broken=False |
| stack | 430 | 431 | yes | parent_head=02ec9d6a5a70 base_sha=02ec9d6a5a70 parent_in_snapshot=True broken=False |
| stack | 431 | 432 | yes | parent_head=985dbdb0222b base_sha=985dbdb0222b parent_in_snapshot=True broken=False |
| stack | 432 | 433 | yes | parent_head=23e803ceeee1 base_sha=23e803ceeee1 parent_in_snapshot=True broken=False |
| stack | 433 | 434 | yes | parent_head=8d6e7247ea77 base_sha=8d6e7247ea77 parent_in_snapshot=True broken=False |
| stack | 434 | 435 | yes | parent_head=e67f74bbb4d1 base_sha=e67f74bbb4d1 parent_in_snapshot=True broken=False |
| stack | 435 | 436 | yes | parent_head=0af8f844e2a3 base_sha=0af8f844e2a3 parent_in_snapshot=True broken=False |
| stack | 436 | 437 | no | parent_head=81999a2effbc base_sha=176b891fcc56 parent_in_snapshot=True broken=True |
| stack | 445 | 446 | yes | parent_head=775fcb03d331 base_sha=775fcb03d331 parent_in_snapshot=True broken=False |
| stack | 446 | 447 | yes | parent_head=ce1039150df9 base_sha=ce1039150df9 parent_in_snapshot=True broken=False |
| stack | 447 | 448 | yes | parent_head=1566840de9e5 base_sha=1566840de9e5 parent_in_snapshot=True broken=False |
| stack | 448 | 449 | no | parent_head=1943914c20ba base_sha=36410187ef72 parent_in_snapshot=True broken=True |
| stack | 449 | 450 | yes | parent_head=0455188e453f base_sha=0455188e453f parent_in_snapshot=True broken=False |
| stack | 450 | 451 | yes | parent_head=ec7669fa2144 base_sha=ec7669fa2144 parent_in_snapshot=True broken=False |
| stack | 451 | 452 | yes | parent_head=90a7431ca453 base_sha=90a7431ca453 parent_in_snapshot=True broken=False |
| stack | 452 | 453 | yes | parent_head=fd191e0c6237 base_sha=fd191e0c6237 parent_in_snapshot=True broken=False |

## Unknown fields

- PR #430: mergeable_state
