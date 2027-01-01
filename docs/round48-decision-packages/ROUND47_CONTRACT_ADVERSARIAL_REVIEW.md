# ROUND47 W1 — Contract Adversarial Review + v1.2 Candidate

- **Version/Date SGT+UTC:** v1.2 / 2027-01-01 01:50 SGT (2026-12-31 17:50 UTC)
- **Source main/PR heads:** current main a902564e6c3d5536437787cb512ba89debed6eac; #503 e0906f538e448c3d606a807c734f196f089e4bb7 base current 0 reviews; #484 remote bef0658a2fd223b93d1aa3c98e73472c37a299ec old review 6574610177, local c87c60978c43d933aaebb7c9d65207906dd181d9 not pushed, decision 8256757738 pending; #495 merged 02df92bc7d57aa9b7381dca0524c213ee2532986 R1-R6 open; #501 BLOCKED_ON_484; #510/#485/#493 old REQUEST_CHANGES; #511/#488/#494 locked; D-03 EXPIRED at 2026-12-31 23:59:59 SGT (archived history); no Owner/M4 written approval.
- **Evidence SHA-256:** ROUND46_MEMORY_LIFECYCLE_CONTRACT.md 69604b8ade11967e6e4fc7a181411f4bfe16aeee72bcc3448600004e26651cc8; memory_lifecycle_contract_v1.json a2f38211037be51eca63fc8d79d8de66ebaf0e7b26b82121a61a8b523b7a7744; contract_model_selftest.py aa5b36dfc896a8e6b2904e5c0c5744a6c12b7b110ad9cee80631c8d9e44f8a64; ROUND46_R1_R6_ENTRY_REVIEW.md 7a1ce66328e208d53e5c85b7de669042fe9ba590e433a1032be48e8c77abeab0; ROUND46_CLOSEOUT.md d3255035cd53e6e50dc080779c7226af85015072dc588a69ed10b31662891a23; ROUND46_DECISION_STATUS.md ac99ab25645411bc0c061ccd13aeb6c9a62ee2dbebb5d4ff2aa615033c2913ee; ROUND45_MEMORY_R1_R6_FIX_SPECS.md e719d78018ba08e31da2ab6ea8dba0242a3dac4a795bce00baab53fd7f0bae8e; main bridge a902564e 7a1ee907c2fdb282914a7b43ef445e0c88daf86fdb968273ae12c5b8209da425; main experience_memory a902564e 87627fbc69160b5376f5a088e752e08f31f797acfd3351f995791fa7453821f2.
- **Responsible M2:** adversarial review + v1.2 candidate + model/document checks only; no repo code/tests/PR/branch/GitHub writes; no D-03 reliance; no Owner/M4 authorization or M4 writes.
- **Status:** ADVERSARIAL REVIEW COMPLETE — v1.2 CANDIDATE PROPOSED/FROZEN-FOR-REVIEW; NOT M1 accepted, NOT implemented, NOT production validation; R1-R6 remain OPEN; v1.1 left untouched; six freeze-review issues addressed in v1.2 model/document; residual M1 decisions listed below.
- **Blocker:** M1/Owner decisions on v1.2: dimension combine/Trust Root classification/QUARANTINE visibility; R4 all 18 cause-matrix cells + six questions; R5 mechanism choice and in-flight/retry/pre-revocation policy; R6 EXTEND_REUSE_EXISTING_7KEY vs REPLACE_WITH_MIGRATION, missing-context LEGACY_READ_ONLY/UNKNOWN rule, 7-key required/optional + compatibility period, drift coverage signoff; R1 trust root/custody/keys; R2 ledger revision/scope; R3 trusted clock/attestation; error-registry reserved-code/stage/legacy decisions; D-03 EXPIRED; no Owner/M4 written approval; #495 R1-R6 open; #503 awaiting M1; #484/#501 blocked.
- **Next:** M1 review this adversarial report + v1.2 candidate; answer M1 decisions in section 6; only after written decisions authorize R1-R6 implementation under module:evolve with exact-head CI and M1 review. v1.2 selftest/consistency are model/document-only auxiliary checks, not production validation/fix/acceptance; no D-03 reliance, no merge/self-approval.

## 1. Scope and inputs

- **Read (read-only):** ROUND46 v1.1 contract (ROUND46_MEMORY_LIFECYCLE_CONTRACT.md), JSON (memory_lifecycle_contract_v1.json), selftest (contract_model_selftest.py); Round-46 guard PASS/closeout (ROUND46_CLOSEOUT.md); ROUND46_R1_R6_ENTRY_REVIEW.md; ROUND46_DECISION_STATUS.md; ROUND45 specs; current-main bridge/experience_memory at a902564e (read-only via existing git object DB). No production code/test/store/PR/GitHub objects were modified.
- **Deliverables (root + exact copies under BDRE_执行基线_2026-12-20/round-2027-01-01-c/):** this review; ROUND47_MEMORY_LIFECYCLE_CONTRACT.md; memory_lifecycle_contract_v1_2.json; contract_model_selftest_v1_2.py; contract_consistency_check_v1_2.py. **v1.1 files untouched** (same files/hashes as Evidence).
- **Method:** adversarial re-read of v1.1 against the six freeze-review issues, model/document revisions in v1.2, deterministic pure-stdlib model selftest (51 model tests + 16 invariant probes = 67 scored checks; registry validation as separate auxiliary gate), and an independent MD-vs-JSON consistency checker (auxiliary gate). No production validation/fix/acceptance claim.

## 2. Adversarial findings (v1.1) and v1.2 resolutions

### F1 — Dimension collapse (resolved in v1.2 model/document)

**v1.1 defect:** states contained QUARANTINED, UNKNOWN and INVALID alongside lifecycle states; status_precedence collapsed them into one ordered list; validation/authenticity/Trust Root/ledger binding results and security hold were not separate dimensions; retrieval_authorization operated on one status; reason_codes were not modelled as an all-causes aggregate; the freeze issue specifically required UNKNOWN/INVALID not be lifecycle states and precedence only for lifecycle_state.

**v1.2 resolution:**
- lifecycle_state is exactly DRAFT/ACTIVE/STALE/EXPIRED/SUPERSEDED/REVOKED; precedence REVOKED > SUPERSEDED > EXPIRED > STALE > ACTIVE > DRAFT applies only to it. UNKNOWN/INVALID/QUARANTINED are explicitly not_lifecycle_states (tested POS-14, NEG-12, NEG-21, NEG-22).
- validation_status is VALID/INVALID/UNKNOWN/NOT_CHECKED over components authenticity, trust_root, ledger_binding, snapshot_anchor, library_anchor, lifecycle_context, clock, integrity; combine rule INVALID > UNKNOWN > NOT_CHECKED > VALID; Trust Root failure is UNKNOWN (missing/unavailable) or INVALID (reject) => DENY, not QUARANTINE.
- retrieval_decision is ALLOW/DENY/QUARANTINE; ALLOW only when PRODUCTION + compatibility CONTRACT_V1_COMPLETE + lifecycle ACTIVE + validation VALID + drift_checked true + no security hold + valid same-snapshot linearization; QUARANTINE when otherwise allow-eligible + security hold; DENY for any hard condition. Retrieval decision combination DENY > QUARANTINE > ALLOW is only decision strictness, not lifecycle precedence; reason_codes retain every cause; no hints on DENY/QUARANTINE.
- compatibility_state CONTRACT_V1_COMPLETE/LEGACY_READ_ONLY/UNKNOWN and security_hold NONE/HOLD are separate; legacy store quarantined maps to security_isolation_hold + QUARANTINE, not lifecycle state.
- Tests POS-02, POS-14, NEG-11/12/21/22 exercise separation; ML-C14/ML-C09/C12 updated.
- **Remaining M1:** exact Trust Root UNKNOWN vs INVALID classification; DENY vs QUARANTINE visibility/ordering when both reasons exist; QUARANTINE audit/incident exposure; required validation components per mode.

### F2 — R4 policy defaults / blanket allow risk (resolved in v1.2 model/document)

**v1.1 defect:** hooks had selected defaults (remain_active_per_document, reject, etc.) and model tests treated them as default behavior; that could be read as an M2 production default. v1.1 had six questions but no cause-sensitive matrix distinguishing lifecycle-state propagation, retrieval authorization propagation and provenance-risk propagation; auto_cascade=false could be misread as a blanket allow.

**v1.2 resolution:**
- All six hooks now have selected: null, status: PENDING_M1_OWNER, m2_default: null; observed current per-document behavior is pinned ONLY as OBSERVED_ONLY_NOT_POLICY (not production policy).
- Added 6 rows (ordinary expiry, active revoke, authenticity failure, Trust Root failure, Ledger binding failure, QUARANTINED/security isolation) x 3 columns (child state propagation; child retrieval authorization; provenance-risk propagation) = 18 cells, all PENDING_M1_OWNER, m2_default=null, all_cells_pending=true, m2_defaults_set=false.
- auto_cascade=false is explicitly auto_cascade_is_not_blanket_allow=true and authorizes nothing; no cascade code; propagation without written policy forbidden; six questions retained verbatim.
- Tests POS-09, POS-17, NEG-16, NEG-22, NEG-26: matrix completeness/all pending, no M2 defaults, observed baseline non-policy, unapproved child behavior raises parent_child_policy_undecided, cascade/propagation flags forbidden.
- **Remaining M1:** all six questions and all 18 cells must be decided in writing by M1/Owner; whether observed per-document baseline is accepted for E2E; any propagation/cascade design if approved; independent revocation authorization/anchor; scope/atomicity/compat.

### F3 — R5 linearization under-specified (resolved in v1.2 model/document)

**v1.1 defect:** only an "explicit linearization point" and read-before/after-revocation rule; no unique point definition, no same-snapshot binding of authorization/version/content, no in-flight read fate when revocation commits after the point, no returned lifecycle_version/revocation_epoch/snapshot metadata, no mechanism options/failure/retry; model tests compared only read_point vs revoke_point.

**v1.2 resolution:**
- Added ML-C16 + JSON linearization: one unique linearization point per retrieval from a committed total order (up to one per retrieval; no wall time); authorization inputs, lifecycle_version, revocation_epoch, snapshot version/epoch and content bytes/digests all bound to the same committed snapshot/epoch, validated after load and before return; mixed version => snapshot_binding_mismatch/revocation_epoch_mismatch; check-then-use forbidden.
- In-flight semantics: read linearized before revocation commit point may complete after revocation commits with pre-revocation ALLOW + pre-revocation metadata, and revocation never retroactively mutates the result; revocation commit point <= read point => DENY/no hints; lock waiters after revocation lose; no stale hints after revocation point.
- Returned metadata: linearization_point/kind, lifecycle_version, revocation_epoch, snapshot_version/epoch/sha256/id, lifecycle_state, validation_status, retrieval_decision, compatibility_state, reason_codes, security_hold; no hints on DENY/QUARANTINE.
- Mechanism options PENDING_M1_OWNER: store index lock across check/load/use; MVCC snapshot/epoch validated at use; copy-on-write versioned snapshot; none selected by M2. Failure/retry: version/epoch conflict retry bounded or fail closed; lock timeout/deadlock fail closed; no stale fallback; instrumentation recorded; retry/latency/deadlock/fairness policy pending M1.
- Tests POS-10, POS-11, NEG-17, NEG-25, CONC-01..08 exercise unique point, same-snapshot binding, in-flight read-before/at/after revocation, metadata, conflicts, lock timeout/deadlock, retries.
- **Remaining M1:** mechanism choice/cross-process semantics; exact point/total order; retry vs immediate fail-closed and bounds; pre-revocation return/audit policy; whether revocation waits for in-flight reads; instrumentation evidence.

### F4 — R6 missing-context/drift/plural/bridge exactness (resolved in v1.2 model/document)

**v1.1 defect:** missing context had no explicit historical compatibility state (LEGACY_READ_ONLY/UNKNOWN) and risked no provenance fabrication rule; drift_checked could be treated as caller-declared (v1.1 model accepted a drift_checked input; no computed-completion requirement); plural/singular rules existed but did not explicitly forbid silently dropping original fields/gate_rejections/security_advisories in all paths; LEGACY_READ_ONLY wording did not explicitly say "never new production ACTIVE"; bridge four paths/7 keys existed but are now consolidated as exact rules.

**v1.2 resolution:**
- Missing context: explicit compatibility_state LEGACY_READ_ONLY if historical/legacy object identifiable, otherwise UNKNOWN; validation_status NOT_CHECKED; drift_checked=false; no fabricated provenance/anchors/context; historical audit read only; NEVER new production ACTIVE/ALLOW; production bridge fails closed. (ML-C11/ML-C13, tests POS-11, NEG-24.)
- drift_checked is computed true ONLY if all required drift comparisons actually completed; caller-declared/inferred/partial/missing => rejected or false (caller_drift_claim_forbidden/lifecycle_drift_not_checked); required drift fields listed; no priority truncation.
- Plural maps authoritative/preserved; singular derived only for one distinct value; multi-value never synthesized/collapsed; conflict => lifecycle_context_mapping_conflict; empty preserved; explicit singular must match a plural value; original fields and gate_rejections/security_advisories never silently dropped; gate/security both required and preserved (empty truthful); non-empty -> security hold/QUARANTINE, not lifecycle state.
- Four bridge paths (build_canonical_memory_from_ledger, verify_bridge_lineage, retrieve_repair_memory_hints, retrieve_repair_hints_from_store) must accept/forward/require/bind existing 7 keys + extended v1 context; bridge supplies v1 fields; store status must not be called without context; no silent drop.
- M1 EXTEND_REUSE_EXISTING_7KEY (recommended) vs REPLACE_WITH_MIGRATION remains a written M1 decision; both preserve drift checks/forwarding.
- Tests POS-07, POS-08, POS-11, NEG-15, NEG-23, NEG-24; failure test mapping remains NEG-23/24.
- **Remaining M1:** strategy choice; missing-context LEGACY_READ_ONLY vs UNKNOWN exact classification; 7-key required/optional and compatibility period; drift coverage signoff; bridge implementation; event schema migration.

### F5 — Error-registry completeness and count clarification (resolved in v1.2 model/document; M1 review remains)

**v1.1 finding:** registry had 96 unique keys, but no explicit failure-stage mapping, trigger/defined-but-never-triggered detection, reserved classification, or single-target historical mapping; current_error_code_mapping mapped some legacy codes to multiple contract codes (e.g., source_snapshot_not_active to memory_expired/revoked/quarantined/stale/retrieval_not_authorized; memory_not_active to two codes), which can read as conflicting reasons. Also the v1.1 selftest output's auxiliary registry check was misread in review as a potential 64th scored check: **v1.1 scored checks are 47 model tests + 16 invariants = 63; registry validation was an auxiliary gate, never a scored check.**

**v1.2 resolution:**
- Registry is structured: 105 unique code keys, each with exactly one stage (16 failure stages), one reason_code equal to the code, one reason_family equal to stage, stability stable_v1_2, meaningful definition, defined_in, legacy_codes, and reserved flag/reason. Keys unique by object representation and checked.
- Historical mapping: 20 legacy/current codes each map to exactly one contract code (no multi-target/conflicting reasons); checker verifies all targets exist and mapping is unambiguous ("same error cannot map to conflicting reasons").
- Triggered detection: static ModelError literals (79) + test_expected_error_codes + runtime observations; **93 triggered, 12 defined-but-never-triggered**; all 12 are explicitly classified reserved with a written reason and pending M1 review (list in JSON/MD): lifecycle_event_duplicate, lifecycle_event_replay_idempotent, lifecycle_event_terminal_target, lifecycle_revision_mismatch, memory_not_active, memory_quarantined, parent_anchor_required, parent_revoked_existing_child_policy, parent_revoked_new_child_forbidden, retrieval_context_mismatch, retrieval_stale_state, validity_not_started; unclassified=0. Any untriggered unclassified code fails the auxiliary gate.
- New codes added in v1.2: security_isolation_hold, trust_root_required, trust_root_unavailable, trust_root_rejected, legacy_compatibility_unknown, caller_drift_claim_forbidden, snapshot_binding_mismatch, revocation_epoch_mismatch, validation_not_completed (96+9=105).
- Counts clarified: v1.1 = 47+16 = 63 scored checks (registry auxiliary, not 64th); v1.2 selftest output = **51 model tests + 16 invariants = 67 scored checks**; registry validation is printed separately as **AUXILIARY GATE (NOT scored, NOT production validation)**; consistency checker is a separate auxiliary gate. No scored-check inflation.
- Tests NEG-01..26/CONC-01..08 exercise registry codes; POS/expected codes all registered; static literals registered.
- **Remaining M1:** approve/remove the 12 reserved codes; approve stage taxonomy/semantics and legacy mapping; decide whether any reserved code should become an active error or outcome token; registry text versioning policy.

### F6 — Invariant-to-test mapping and consistency checker (resolved in v1.2 model/document)

**v1.1 finding:** invariant-to-test mapping existed (I01-I16 with test_ids), but I15 had only negative tests (NEG-12/20/22) and therefore no positive test; no automated MD-vs-JSON consistency check existed; some invariants' positive/negative polarity was not explicit.

**v1.2 resolution:**
- Every I01-I16 has explicit positive_test_ids and negative_test_ids (non-empty), plus optional concurrency_test_ids; checker and structure validate all IDs exist and polarity matches category. I15 positive is POS-17 (valid authorized revocation), negative NEG-12/16/20/22/26. I11 has POS-10/POS-11 + NEG-17/NEG-25 + CONC-01..08.
- Added tests to cover new requirements: POS-17 (I15), NEG-24/25/26; test matrix now 17 POS + 26 NEG + 8 CONC = 51.
- Added contract_consistency_check_v1_2.py (pure stdlib, auxiliary): parses MD digests and compares headers/evidence, 16 clauses, 16 invariants + polarity, 51 test IDs/clauses/counts, 105-code registry (count/stage/reason/stability/reserved/legacy mapping/untriggered=reserved), R1-R6 mapping (clauses/invariants/error codes/tests), v1.2 changes C1-C7, counts 67=51+16, auxiliary labels. It does not modify files.
- **Remaining:** consistency is document/model-only; production implementation tests remain future work; M1 should review consistency scope and whether report should also be machine-checked.

## 3. v1.2 changes from v1.1 (C1-C7)

- **C1 Separated dimensions:** lifecycle_state/validation_status/retrieval_decision/reason_codes/compatibility_state/security_hold orthogonal; UNKNOWN/INVALID/QUARANTINED not lifecycle states; precedence only lifecycle_state; all causes retained.
- **C2 R4 cause-sensitive pending matrix:** 18 cells all pending, no M2 defaults, observed baseline only, auto_cascade=false not blanket allow, six questions retained.
- **C3 R5 testable linearization:** unique point, same-snapshot binding, in-flight/revocation fate, metadata, mechanism options pending, failure/retry, concurrency tests.
- **C4 R6 exact rules:** missing context => LEGACY_READ_ONLY/UNKNOWN, no fabricated provenance, historical read only, never new production ACTIVE; computed drift_checked; plural/singular/gate/security/original fields never silently dropped; four bridge paths forward/require/bind; EXTEND vs REPLACE M1 question.
- **C5 Error registry completeness:** 105 unique structured codes, stages/reason/stability/legacy, 93 triggered/12 reserved detection, unambiguous historical mapping, auxiliary registry gate, count clarification.
- **C6 Invariant mapping + consistency:** I01-I16 positive+negative, added tests, MD-vs-JSON consistency checker.
- **C7 Score/auxiliary clarification:** scored = model tests + invariants only; registry + consistency are auxiliary gates, never scored (v1.1 63, v1.2 67).

## 4. Verification results and deliverable information

- **Selftest (run from root and from round-c copies; both rc=0):** model tests 51/51 passed (positive 17/17, negative 26/26, concurrency 8/8); invariant checks 16/16 passed; **TOTAL SCORED CHECKS 67/67 passed, 0 failed**; **AUXILIARY REGISTRY GATE (NOT a scored check) PASS**: codes=105, static_literals=79, triggered=93, defined_but_never_triggered=12 (all reserved), unclassified=0. Output label: **CONTRACT MODEL SELFTEST ONLY — NOT production validation, NOT a fix, NOT M1 acceptance**.
- **Consistency checker (run from root and round-c copies; both rc=0):** clauses=16; invariants=16 each with positive+negative; tests=51 (17/26/8); registry=105 (unique, stage/reason/stability/legacy/reserved); untriggered=12 all reserved; R1-R6 mapping; v1.2 changes C1-C7; counts 67=51+16; auxiliary labels; **PASS (AUXILIARY GATE, NOT a scored check, NOT production validation)**.
- **v1.2 deliverable hashes (root; exact copies under round-c):**
  - ROUND47_MEMORY_LIFECYCLE_CONTRACT.md: **a16cb275ee0fd3eb7af4efafa2f24b654c94f8ae6217e9cb73d5f11fad61ce55**
  - memory_lifecycle_contract_v1_2.json: **3c9a8bcf68bea20f9c8ad4807ddc6e612f5f1ce67c030272fe12d67b4635aa90**
  - contract_model_selftest_v1_2.py: **fafb269476abd6e91c1d750c6212675f9b0d60c86aa5ff17ba180e017d89082e**
  - contract_consistency_check_v1_2.py: **469bbf720a9898fb3c31a4e1af43a77cce6fa7e43ab928475e25c7f15b8ef186**
  - This report hash is reported in the final handoff after final write/copy.
- **v1.1 untouched:** ROUND46_MEMORY_LIFECYCLE_CONTRACT.md 69604b8a..., memory_lifecycle_contract_v1.json a2f38211..., contract_model_selftest.py aa5b36df... (same as Evidence).
- No repo code/tests/PR/branch/GitHub writes; only the five v1.2/root files (this report + four) and copies under round-c were written.

## 5. Issues resolved vs remaining

**Resolved in v1.2 model/document (not production):** dimension separation and no lifecycle UNKNOWN/INVALID/QUARANTINED; R4 all-pending cause matrix/no M2 defaults/observed-only; R5 unique-point/same-snapshot/in-flight/metadata/mechanism/failure semantics; R6 missing-context compatibility/computed drift_checked/plural-gate preservation/bridge forwarding; registry structure/uniqueness/stage/legacy/untriggered-reserved detection; count clarification (v1.1 63, v1.2 67; registry auxiliary); I01-I16 positive+negative mapping; consistency checker.

**Remaining / unresolved (M1/Owner):**
1. Dimension combine: Trust Root UNKNOWN vs INVALID; DENY vs QUARANTINE visibility/ordering when both reasons; post-QUARANTINE audit/incident exposure; required validation components per mode.
2. R4: all six questions and all 18 cause-matrix cells; accept/deny observed per-document baseline explicitly; any propagation/cascade design/authorization/atomicity/compat; independent revocation authorization/anchor.
3. R5: mechanism choice (lock/MVCC/CoW), cross-process semantics; exact unique linearization point/total order; retry vs fail-closed/latency/deadlock/fairness bounds; pre-revocation return/audit; revocation waiting on in-flight reads; instrumentation evidence.
4. R6: EXTEND_REUSE_EXISTING_7KEY vs REPLACE_WITH_MIGRATION; missing-context LEGACY_READ_ONLY vs UNKNOWN classification; 7-key required/optional and compatibility period; drift-check coverage signoff; bridge implementation; event schema migration.
5. R1/R2/R3 policy parameters: anchor/trust-root/custody/keys, ledger revision/entrypoints, trusted clock source/skew/attestation.
6. Error registry: approve 12 reserved codes or schedule triggers/removal; approve stage taxonomy, legacy mapping and stable semantics.
7. Authorization: no M1 acceptance, no implementation; D-03 EXPIRED and cannot authorize; no Owner/M4 written approval; R1-R6 OPEN; #503/#484/#501/#495/#510/#485/#493/#511/#488/#494 statuses unchanged.

## 6. M1 decisions requested

1. **Dimensions:** approve ML-C14 separation and combine rules; choose Trust Root UNKNOWN vs INVALID and DENY vs QUARANTINE visibility/ordering; confirm required validation components per mode.
2. **R4 policy:** answer all six questions and decide all 18 cause-matrix cells; explicitly accept or reject observed per-document baseline; confirm auto_cascade=false authorizes nothing and no M2 defaults.
3. **R5:** choose mechanism (store index lock across check+load+use vs MVCC/epoch validate-at-use vs versioned CoW), unique linearization point/total order, same-snapshot binding, in-flight pre-revocation return policy, retry/fail-closed/latency/deadlock/fairness bounds and metadata/instrumentation.
4. **R6:** choose EXTEND_REUSE_EXISTING_7KEY (recommended) vs REPLACE_WITH_MIGRATION; classify missing-context LEGACY_READ_ONLY vs UNKNOWN; decide required/optional 7-key fields and compatibility period; sign off computed drift_checked coverage and bridge forwarding on all four paths.
5. **R1/R2/R3:** anchor envelope/trust-root/custody and Trust Root classification; ledger hash/revision scope and production entrypoints; trusted clock source/skew/rollback/attestation.
6. **Registry:** approve or revise the 12 reserved defined-but-never-triggered codes (trigger or remove), stage taxonomy/historical mapping, and stable semantics; confirm registry/consistency gates remain auxiliary and unscored.
7. **Authorization/deadline:** no implementation before written M1/Owner decisions and new valid authorization; D-03 is expired history and cannot be relied on/extended/retroactively used.

## 7. Nonclaims

- No M1 acceptance, contract approval, implementation, production validation, or fix to current main/any PR; v1.2 is a candidate for review only.
- Selftest 67/67 scored + auxiliary registry gate, and consistency PASS, are contract-model/document checks only, not production tests, not evidence of R1-R6 closure, not a fix.
- No R1-R6 closure/full lifecycle/trust-root coverage; no merge/self-approval; no Owner/M4 authorization; no D-03 reliance.
- No repo/PR/branch/GitHub/write changes; v1.1 files untouched; only assigned v1.2 files/copies under round-c.
- No V2 READY, four-arm GO, D1-D12 signing, P0-09/Linux/Operational/Trust Root/Release/Phase-2/3 completion, or clean-Guest claim.
