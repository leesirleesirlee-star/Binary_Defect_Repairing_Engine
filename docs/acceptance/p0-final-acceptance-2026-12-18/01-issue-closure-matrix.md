# Issue closure matrix

| Issue | Status | Closure condition / evidence | Remaining blocker |
|---|---|---|---|
| #275 Charter V2.0.1 corrections | OPEN | PR #290 merged 11c12ae; source/crosswalk in docs/charter | F10 PDF re-export from reviewed source + residual citation cleanup + provenance + visual QA; M1 acceptance |
| #283 four-workspace GUI | OPEN | PR #297 merged 5332069; #354/#358 legacy retirement; #355/#359 route/capability work | #355 ADR/gui doc updates, full GUI/CLI parity + negative matrix audit, current-head approval |
| #353 7-fixture live AI + GitHub default | OPEN | #356/#357: #360 real provider candidates; #361 guard authoring; cloud run 50243642363 verified 6/7 | stack-overflow-01 legacy/live path; provider request ID/over-read response-hash limitations; approvals |
| #287 P0 coordination tracker | OPEN | This package + tracker comments; P0 Final Acceptance checklist tracked | final audit + M1/owner closure after #275/#283/#353 |
| #354 (283-A) legacy GUI retirement | OPEN | PR #358 head 70d72272, CI green | current-head review/approval + merge; ADR/gui wording in #355 |
| #355 (283-B) GUI capability/evidence + route removal | OPEN | PR #359 head 3de6c2ac, CI green | ADR-0012/0013 (contract) + full parity/negative audit; approval |
| #356 (353-A) 7-fixture live AI authoring | OPEN | PR #361 head 5ecb5e79 (bounded-scan asm guard); PR #360 candidates; heap now verified | stack-overflow-01 legacy EditManifestV1/live path + per-class hardening; approval |
| #357 (353-B) provider/cloud/verifier evidence | OPEN | PR #360 head 71580ef8; cloud run 50243642363 verified 6/7 | stack-overflow-01 cloud verification; complete provenance limitations; approval |

Closed P0 issues: #276-#282, #284-#286. #287 remains open until final acceptance.
