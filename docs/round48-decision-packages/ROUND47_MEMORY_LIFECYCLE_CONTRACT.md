# ROUND47 W1 Memory Lifecycle Contract v1.2 (candidate; adversarial-review revision)

- **Version/Date SGT+UTC:** v1.2 / 2027-01-01 01:50 SGT (2026-12-31 17:50 UTC)
- **Source main/PR heads:** main a902564e6c3d5536437787cb512ba89debed6eac; #503 e0906f538e448c3d606a807c734f196f089e4bb7 base current 0 reviews; #484 remote bef0658a2fd223b93d1aa3c98e73472c37a299ec old review 6574610177, local c87c60978c43d933aaebb7c9d65207906dd181d9 not pushed, decision 8256757738 pending; #495 merged 02df92bc7d57aa9b7381dca0524c213ee2532986 R1-R6 open; #501 BLOCKED_ON_484; #510/#485/#493 old REQUEST_CHANGES; #511/#488/#494 locked; D-03 EXPIRED at 2026-12-31 23:59:59 SGT archived history; no Owner/M4 written approval.
- **Evidence SHA-256:** ROUND46_MEMORY_LIFECYCLE_CONTRACT_md 69604b8ade11967e6e4fc7a181411f4bfe16aeee72bcc3448600004e26651cc8; memory_lifecycle_contract_v1_json a2f38211037be51eca63fc8d79d8de66ebaf0e7b26b82121a61a8b523b7a7744; contract_model_selftest_v1_py aa5b36dfc896a8e6b2904e5c0c5744a6c12b7b110ad9cee80631c8d9e44f8a64; ROUND46_R1_R6_ENTRY_REVIEW_md 7a1ce66328e208d53e5c85b7de669042fe9ba590e433a1032be48e8c77abeab0; ROUND46_CLOSEOUT_md d3255035cd53e6e50dc080779c7226af85015072dc588a69ed10b31662891a23; ROUND46_DECISION_STATUS_md ac99ab25645411bc0c061ccd13aeb6c9a62ee2dbebb5d4ff2aa615033c2913ee; ROUND45_MEMORY_R1_R6_FIX_SPECS_md e719d78018ba08e31da2ab6ea8dba0242a3dac4a795bce00baab53fd7f0bae8e; main_bridge_at_a902564e 7a1ee907c2fdb282914a7b43ef445e0c88daf86fdb968273ae12c5b8209da425; main_experience_memory_at_a902564e 87627fbc69160b5376f5a088e752e08f31f797acfd3351f995791fa7453821f2.
- **Responsible M2:** M2 adversarial review + v1.2 contract candidate + model/consistency checks only; no repo code/tests/PR/GitHub writes; no D-03 reliance; no Owner/M4 authorization or M4 writes.
- **Status:** PROPOSED / FROZEN-FOR-REVIEW v1.2 CANDIDATE — NOT M1 ACCEPTED, NOT IMPLEMENTED, NOT PRODUCTION VALIDATION; R1-R6 OPEN; v1.1 historical only.
- **Blocker:** M1/Owner decisions: separated-dimension combine/quarantine/Trust Root classification; R4 cause-sensitive matrix all 18 cells + six policy questions; R5 linearization mechanism choice and in-flight/revocation semantics; R6 EXTEND_REUSE vs REPLACE_WITH_MIGRATION, missing-context compatibility, drift_checked completion/coverage, 7-key required/optional fields; R1 anchor/trust-root/custody; R2 ledger binding; R3 trusted clock; error-registry reserved-code/stage policy; D-03 EXPIRED; no Owner/M4 written approval; #495 R1-R6 open; #503 awaiting M1; #484/#501 blocked.
- **Next:** M1 review of adversarial findings and v1.2 candidate; decide the unresolved M1 questions; only after written decisions authorize R1-R6 PR split/implementation under module:evolve with exact-head CI and M1 review. v1.2 selftest and consistency check are model/document-only, not production validation, not a fix, not acceptance; no D-03 reliance, no merge/self-approval.

## 1. Purpose, authority, and adversarial-review context

This is the **v1.2 candidate** memory lifecycle contract produced by the Round-47 W1 adversarial review. It addresses the six freeze-review issues recorded in ROUND47_CONTRACT_ADVERSARIAL_REVIEW.md: (1) separated lifecycle/validation/retrieval dimensions; (2) R4 cause-sensitive matrix with all cells pending; (3) R5 testable linearization semantics; (4) R6 exact missing-context/drift/plural/bridge rules; (5) error-registry completeness and defined-but-never-triggered detection; (6) invariant-to-test mapping and a MD-vs-JSON consistency checker. **It is PROPOSED / FROZEN-FOR-REVIEW v1.2 CANDIDATE — not M1 accepted, not implemented, not production validation.** The v1.1 files remain untouched. All authority flags are explicit in JSON:

- authority: m1_accepted=False, implemented=False, production_validation=False, contract_model_selftest_only=True, candidate_only=True.
- Read-only baseline inputs: v1.1 contract/JSON/selftest (hashes in Evidence), ROUND46_R1_R6_ENTRY_REVIEW.md, ROUND46_CLOSEOUT.md, ROUND45_MEMORY_R1_R6_FIX_SPECS.md, and current-main bridge/experience_memory at a902564e (hashes in Evidence). No repo/PR/GitHub writes; no D-03 reliance; no Owner/M4 authorization.
- Scored/auxiliary count rule: **scored checks = model tests + invariants only**; registry validation and the consistency checker are **AUXILIARY GATES, never scored checks**. v1.1 had 47 model tests + 16 invariants = 63 scored checks; its registry validation was never a 64th scored check. v1.2 has 51 model tests + 16 invariants = 67 scored checks; registry gate and consistency checker are auxiliary.

## 2. Frozen clauses (ML-C01..ML-C16)

The ten required freeze topics are ML-C01..ML-C11 (historical compatibility), plus fail-closed ML-C12, R6 reconciliation ML-C13, separated dimensions ML-C14, R4 cause matrix ML-C15, and R5 linearization ML-C16.

<!-- CLAUSE_DIGEST_START -->
- ML-C01 — Object identity
- ML-C02 — Parent/child relationship & R4 hooks
- ML-C03 — Anchor provenance & Trust Root
- ML-C04 — Ledger binding
- ML-C05 — Validity interval & trusted time
- ML-C06 — Revocation state
- ML-C07 — Lifecycle event
- ML-C08 — Revision monotonicity & LifecycleContextV1
- ML-C09 — Retrieval authorization (dimensions + R5)
- ML-C10 — Authority modes & security isolation
- ML-C11 — Historical compatibility & LEGACY_READ_ONLY
- ML-C12 — Fail-closed UNKNOWN/INVALID (validation/compat, not lifecycle)
- ML-C13 — R6 existing lifecycle_context reconciliation
- ML-C14 — Separated lifecycle/validation/retrieval dimensions
- ML-C15 — R4 cause-sensitive propagation matrix (all pending)
- ML-C16 — R5 testable linearization semantics
<!-- CLAUSE_DIGEST_END -->

### ML-C01 — Object identity

Object identity is kind + domain + canonical content SHA-256; IDs/labels/revisions are descriptive, not identity or anchor authority.

Rules: subject digest 64 lowercase hex; kind/domain mismatch fails closed; self-consistent digest is structural only; not an anchor; labels/revisions never change identity; object-embedded provenance is data, never authority.

Current-main refs: experience_memory snapshot_sha256/library_sha256; bridge ledger_sha256; canonical helpers. Error codes: object_identity_invalid, object_digest_mismatch, object_kind_mismatch, object_domain_mismatch, object_embedded_provenance_not_anchor.

### ML-C02 — Parent/child relationship & R4 hooks

Lineage is explicit by digest references; no implicit parent, no implicit supersession, no automatic cascade. R4 cause matrix and six questions are ALL PENDING_M1_OWNER; current per-document behavior is OBSERVED ONLY, not production policy.

Rules: parent/source digests recorded; new child derivation requires policy-approved parent state; no implicit parent/supersession/cascade; store head movement never supersedes; all 18 cause-matrix cells pending M1/Owner; no M2 defaults; auto_cascade=false is not a blanket allow and authorizes no behavior; observed baseline: parent revoked -> child active/retrievable, no child event, new derivation rejected (OBSERVED ONLY).

Current-main refs: bridge _store_build_transaction_locked:857-984; _require_source_active:804-826; store events/status 3209-3376; no cascade code. Error codes: parent_child_policy_undecided, parent_revoked_new_child_forbidden, auto_cascade_forbidden, propagation_without_policy_forbidden, parent_anchor_required.

### ML-C03 — Anchor provenance & Trust Root

AnchorBindingV1 is independently trusted evidence binding object kind/domain/subject digest (and optional ledger revision) to issuer/trust source/key/validity/signature, separate from content; Trust Root failure is a validation/trust-root result, never a lifecycle state.

Rules: production anchors verified against pre-pinned trusted manifest/trust root/transport; no self/object-embedded/test anchors in production; test-only distinct; signature, issuer/key allowlist, expiry/replay, subject/kind/domain/revision binding checked; Trust Root missing/unavailable/rejects => validation UNKNOWN/INVALID with trust_root_* codes; retrieval DENY; anchor algorithm/trust-root/custody PENDING_M1_OWNER.

Current-main refs: bridge verify_bridge_lineage:441-556; _apply_bridge_lineage:387-435; build:987-1041; retrieve:1367-1430/1597-1718; R1 gap. Error codes: anchor_required, anchor_invalid, anchor_untrusted, anchor_signature_invalid, anchor_unknown_key, anchor_issuer_not_allowed, anchor_expired, anchor_replayed, anchor_subject_mismatch, anchor_kind_mismatch, anchor_domain_mismatch, anchor_revision_mismatch, self_anchor_forbidden, test_anchor_in_production, object_embedded_provenance_not_anchor, trust_root_required, trust_root_unavailable, trust_root_rejected.

### ML-C04 — Ledger binding

Production build/verify/direct/store require a verified external trusted ledger anchor for canonical ledger hash (and revision/id per policy); internal snapshot ledger_sha256 is not external authority; binding failure is validation INVALID/UNKNOWN/NOT_CHECKED and retrieval DENY, never lifecycle state.

Rules: missing/None/empty/malformed/wrong/untrusted ledger anchor fails closed; revision binding policy pending M1; mismatch fails closed; no fallback to internal field; R1 trusted source required; binding results recorded in validation_results.ledger_binding.

Current-main refs: verify_bridge_lineage:447/411-412; retrieve_repair_memory_hints:1377; retrieve_repair_hints_from_store:1604; build:1017-1028; R2 gap. Error codes: ledger_anchor_required, ledger_hash_mismatch, ledger_revision_mismatch, ledger_anchor_untrusted, ledger_anchor_replayed, snapshot_anchor_required, library_anchor_required, source_anchor_required, invalid_field.

### ML-C05 — Validity interval & trusted time

Validity is UTC half-open [created_at, expires_at) evaluated at trusted time; caller now/created_at never authoritative in production; historical timestamp cannot restore EXPIRED; child expiry <= finite source expiry.

Rules: trusted now >= expires_at => lifecycle EXPIRED (end exclusive); at created_at => interval-active; caller override / backdated/future beyond policy rejected; historical timestamp cannot restore expired; trusted clock source/skew/rollback/evidence PENDING_M1_OWNER.

Current-main refs: build created_at:996/_require_utc:1033/_require_source_active(now=created_at):1057; retrieve now:1410/1622; evaluate_memory_lifecycle:2264-2380; R3 gap. Error codes: trusted_clock_required, trusted_clock_unavailable, trusted_clock_anomaly, trusted_clock_rollback, caller_time_override_forbidden, invalid_timestamp, time_skew_exceeded, historical_time_cannot_restore_expired, validity_not_started, memory_expired, child_expiry_exceeds_source, child_expiry_invalid.

### ML-C06 — Revocation state

REVOKED is the terminal, highest-precedence LIFECYCLE state recorded only by authorized, anchored, proof-bearing revoke event; no reinstatement; per-target revocation does not imply child policy (R4 all pending).

Rules: REVOKED terminal; no un-revoke/reinstatement; lifecycle rank 4 highest; revocation requires valid proof, trusted timestamp, authorization/anchor, monotonic seq/rev/head; no auto-cascade; any child effect is R4 pending cell; auto_cascade=false authorizes nothing; legacy store quarantined maps to security isolation hold/QUARANTINE, not REVOKED.

Current-main refs: store append_lifecycle_event:3209-3291; memory_lifecycle_status:3311-3373; no cascade code; R4 gap. Error codes: memory_revoked, state_transition_terminal, state_transition_forbidden, lifecycle_event_proof_invalid, lifecycle_event_unauthorized, lifecycle_event_propagation_forbidden, auto_cascade_forbidden, propagation_without_policy_forbidden, parent_revoked_new_child_forbidden.

### ML-C07 — Lifecycle event

LifecycleEventV1 transitions ONLY lifecycle_state via activate/stale/expire/supersede/revoke; security hold/validation failure are not lifecycle events and never produce lifecycle UNKNOWN/INVALID/QUARANTINED.

Rules: fields: event_id, idempotency_key, kind, target_kind/target_sha256, lifecycle_state target, reason_code, proof_sha256, trusted_at, sequence, revision, event_head_prev/event_head_sha256, actor, issuer, anchor_binding; kinds: activate, stale, expire, supersede, revoke; legacy statuses active/stale/expired/quarantined/revoked mapped: quarantined => security hold, not lifecycle state; identical replay idempotent; conflicting/out-of-order/stale/head/revision/proof/unauthorized rejected; append-only; propagation/cascade events forbidden without written policy; legacy store events lacking v1 fields are LEGACY_READ_ONLY audit history.

Current-main refs: experience_memory append_lifecycle_event:3209-3291; memory_lifecycle_status:3311-3373; bridge _ensure_active:1264-1286; R6 gap. Error codes: lifecycle_event_invalid, lifecycle_event_duplicate, lifecycle_event_conflict, lifecycle_event_out_of_order, lifecycle_event_stale, lifecycle_event_head_mismatch, lifecycle_event_revision_mismatch, lifecycle_event_proof_invalid, lifecycle_event_unauthorized, lifecycle_event_propagation_forbidden, lifecycle_event_replay_idempotent, lifecycle_event_terminal_target, invalid_lifecycle, lifecycle_status_unknown.

### ML-C08 — Revision monotonicity & LifecycleContextV1

Revisions/events append-only monotonic; LifecycleContextV1 extends and preserves existing experience_memory optional 7-key lifecycle_context + plural maps + gate_rejections/security_advisories + v1 fields; drift_checked=true only if required comparisons actually complete; bridge forward/require/bind on build/verify/direct/store.

Rules: history revisions contiguous 1..revision; no rewrite/delete; event seq/revision/head strict; required existing 7 keys: engine_version, schema_version, contract_sha256s, binary_sha256s, oracle_sha256s, gate_rejections, security_advisories; v1 fields: snapshot/source, ledger id/hash/revision, policy hash, event head/revision/sequence, evaluated_at, trusted_clock_source; optional singular digest fields per ML-C13; drift_checked computed, not caller-declared/inferred; required drift comparisons must complete; drift_checked=false is not full coverage; plural maps authoritative preserved; gate_rejections/security_advisories never dropped/converted; missing context => explicit LEGACY_READ_ONLY/UNKNOWN compatibility state, no fabricated provenance, historical read only, never new production ACTIVE; bridge gap: experience_memory supports 7-key context+drift_checked; bridge does NOT forward it.

Current-main refs: experience_memory _LIFECYCLE_CONTEXT_KEYS:2388-2396; _evaluate_document_lifecycle:2399-2425; evaluate_memory_lifecycle:2264-2380; _lifecycle_check_map:2061-2082; memory_lifecycle_status:3311-3373 (drift_checked:3369); bridge build:987-1041/verify:441-556/retrieve direct:1367-1430/store:1597-1718 (status call :1623-1624 no context); _ensure_active:1264-1286. Error codes: lifecycle_context_missing, lifecycle_context_invalid, lifecycle_context_incomplete, lifecycle_context_mapping_conflict, lifecycle_context_bridge_not_forwarded, lifecycle_revision_mismatch, lifecycle_drift_detected, lifecycle_ledger_id_mismatch, lifecycle_ledger_revision_mismatch, lifecycle_event_head_mismatch, lifecycle_drift_not_checked, caller_drift_claim_forbidden, invalid_lifecycle, lifecycle_status_unknown, invalid_contract_state, backfill_forbidden.

### ML-C09 — Retrieval authorization (dimensions + R5)

Retrieval sees a structured decision over separated dimensions: lifecycle_state, validation_status, retrieval_decision (ALLOW/DENY/QUARANTINE), reason_codes (all causes), compatibility_state, and linearization metadata; hints only on ALLOW.

Rules: ALLOW iff PRODUCTION, compatibility CONTRACT_V1_COMPLETE, lifecycle ACTIVE, validation VALID, drift_checked true, no security hold, same-snapshot linearized read/revocation epoch valid; QUARANTINE iff otherwise allow-eligible but security isolation hold active; no hints (incident/audit only); DENY for any hard condition (non-ACTIVE lifecycle, validation INVALID/UNKNOWN/NOT_CHECKED, non-production/legacy/unknown compat, absent/drift-unchecked context, linearization/revocation conflict, missing metadata); decision DENY > QUARANTINE > ALLOW only for retrieval; reason_codes retain all causes; lifecycle precedence is only for lifecycle_state and never changes validation/decision; no hints on DENY/QUARANTINE; R5 unique linearization point/same-snapshot binding/metadata apply per ML-C16.

Current-main refs: bridge retrieve direct:1367-1430; store:1597-1718 check/load/no index lock; R5 gap; R1/R2/R3/R6 gaps feed validation. Error codes: retrieval_not_authorized, retrieval_stale_state, retrieval_revoked_state, retrieval_context_mismatch, memory_not_active, memory_expired, memory_revoked, memory_stale, linearization_conflict_fail_closed, linearization_retry_exhausted, lock_timeout, deadlock_detected, stale_read_forbidden, check_then_use_forbidden, linearization_metadata_required, security_isolation_hold, trust_root_required, trust_root_unavailable, trust_root_rejected, validation_not_completed.

### ML-C10 — Authority modes & security isolation

PRODUCTION, TEST_ONLY, LEGACY_READ_ONLY, DEMO_ONLY and CONTRACT_MODEL_SELFTEST are isolated; only PRODUCTION can yield production ALLOW; security isolation hold (gate rejection/security advisory/legacy quarantined) maps to retrieval_decision QUARANTINE, never lifecycle state.

Rules: PRODUCTION requires all validation/lifecycle/linearization checks; no test/legacy/demo inputs; TEST_ONLY test anchors/clock isolated, production_claim=false; LEGACY_READ_ONLY historical audit only; never production ALLOW/new production ACTIVE; DEMO_ONLY explicit non-production #484 boundary; no production/cost/P4/canonical writes; CONTRACT_MODEL_SELFTEST model only; not production validation/fix/acceptance; gate_rejection/security_advisory/legacy quarantined => security_hold + QUARANTINE (not lifecycle QUARANTINED).

Current-main refs: #495 bridge has no authority-mode envelope; #484 demo/legacy separate; legacy store status quarantined:3363; contract-v1 modes/types not implemented. Error codes: production_authority_forbidden, mixed_authority_modes_forbidden, legacy_read_only_no_production_authority, test_anchor_in_production, security_isolation_hold, auto_cascade_forbidden.

### ML-C11 — Historical compatibility & LEGACY_READ_ONLY

Historical evidence/objects/events are immutable LEGACY_READ_ONLY audit history; no rewrite/backfill/promotion; missing context yields explicit LEGACY_READ_ONLY (identifiable historical object) or UNKNOWN (unidentifiable) with validation NOT_CHECKED and no fabricated provenance; LEGACY_READ_ONLY allows historical read only, never new production ACTIVE.

Rules: no rewrite/delete/backfill of history/fixtures/events/heads; legacy objects/events read-only audit; no production authority/ALLOW; never new production ACTIVE; missing context => LEGACY_READ_ONLY if historical object identifiable, else UNKNOWN; drift_checked=false; no fabricated provenance; validation NOT_CHECKED; promotion requires explicit new envelope/anchor/activation under M1-approved migration; no silent backfill; existing 7-key callers mapped via ML-C13; partial legacy_compat is non-production; #495 golden fixtures remain compatibility vectors; #484 demo/legacy separate.

Current-main refs: main #495 merged; #484 remote/local boundaries; bridge no lifecycle_context forwarding; legacy store events 3209-3376. Error codes: historical_evidence_rewrite_forbidden, legacy_read_only_no_production_authority, legacy_upgrade_requires_new_envelope, backfill_forbidden, legacy_event_requires_context, mixed_authority_modes_forbidden, legacy_compatibility_unknown, lifecycle_context_missing.

### ML-C12 — Fail-closed UNKNOWN/INVALID (validation/compat, not lifecycle)

UNKNOWN/INVALID are validation_status values and may be compatibility_state UNKNOWN; they are NEVER lifecycle states. Unknown lifecycle kind/status/context/clock/anchor fails closed with typed errors and retrieval DENY; reason_codes retain all causes; no fallback/active-by-default.

Rules: lifecycle_state is only DRAFT/ACTIVE/STALE/EXPIRED/SUPERSEDED/REVOKED; UNKNOWN/INVALID never target/source lifecycle state; validation_status INVALID/UNKNOWN/NOT_CHECKED => retrieval DENY; lifecycle_state unchanged; compatibility_state UNKNOWN => DENY; no fabricated provenance; all failed/unknown/not-checked causes retained in reason_codes; no priority truncation; unknown lifecycle status/kind/context fails closed; diagnostics only in auxiliary fields.

Current-main refs: bridge _ensure_active:1264-1286 shape-only invalid_lifecycle; R6 observed drift_checked=false; no dimension separation in current main. Error codes: lifecycle_status_unknown, invalid_lifecycle, invalid_contract_state, lifecycle_drift_not_checked, validation_not_completed, state_transition_terminal, state_transition_forbidden.

### ML-C13 — R6 existing lifecycle_context reconciliation

experience_memory already supports optional 7-key lifecycle_context + drift_checked; bridge does NOT forward it. Contract requires bridge accept/forward/require/bind on build/verify/direct/store, preserve all 7 keys/plural maps/gate_rejections/security_advisories/original fields, no silent drop, and M1 decision EXTEND_REUSE_EXISTING_7KEY vs REPLACE_WITH_MIGRATION.

Rules: existing 7 keys: engine_version, schema_version, contract_sha256s, binary_sha256s, oracle_sha256s, gate_rejections, security_advisories; drift_checked at memory_lifecycle_status:3369; bridge build_canonical_memory_from_ledger, verify_bridge_lineage, retrieve_repair_memory_hints, retrieve_repair_hints_from_store must accept/forward/require/bind; plural maps authoritative/preserved; singular derived only for exactly one distinct value; multi-value never collapsed; conflict fails closed; gate_rejections/security_advisories preserved exactly (including empty); production complete requires both present; no silent drop; missing context / partial legacy => LEGACY_READ_ONLY/UNKNOWN, non-production; never new production ACTIVE; EXTEND_REUSE_EXISTING_7KEY (recommended) vs REPLACE_WITH_MIGRATION pending M1; both preserve all drift checks.

Current-main refs: experience_memory 2388-2425, 2264-2380, 3311-3373; bridge no context/forwarding in 987-1041/441-556/1367-1430/1597-1718; store status call 1623-1624 without context. Error codes: lifecycle_context_bridge_not_forwarded, lifecycle_context_missing, lifecycle_context_incomplete, lifecycle_context_mapping_conflict, lifecycle_context_invalid, trust_root_required, trust_root_unavailable, trust_root_rejected.

### ML-C14 — Separated lifecycle/validation/retrieval dimensions

lifecycle_state, validation_status, retrieval_decision, reason_codes, compatibility_state and security_hold are separate dimensions; lifecycle precedence applies ONLY to lifecycle_state; validation/decision never collapse into lifecycle state or each other; all causes are retained.

Rules: lifecycle_state set: DRAFT, ACTIVE, STALE, EXPIRED, SUPERSEDED, REVOKED; resolved by precedence REVOKED > SUPERSEDED > EXPIRED > STALE > ACTIVE > DRAFT only; validation_status set: VALID, INVALID, UNKNOWN, NOT_CHECKED; overall combine INVALID > UNKNOWN > NOT_CHECKED > VALID; per-component results (authenticity, trust_root, ledger_binding, snapshot_anchor, library_anchor, lifecycle_context, clock, integrity); retrieval_decision set: ALLOW, DENY, QUARANTINE; combine ALLOW only if all requirements; QUARANTINE if otherwise allow-eligible + security hold; DENY for hard condition; strictest decision DENY > QUARANTINE > ALLOW for retrieval only; reason_codes retain all causes; what retrieval sees: structured decision with dimensions, compatibility_state, reason_codes, versions/epoch/snapshot/linearization metadata; no hints unless ALLOW; unknown/invalid lifecycle kind/status => fail closed, never lifecycle UNKNOWN/INVALID state; M1 unresolved questions recorded (quarantine vs deny ordering, Trust Root classification, validation component requirements).

Current-main refs: current main conflates statuses (memory_lifecycle_status precedence active<stale<expired<quarantined<revoked; invalid_lifecycle shape-only; no validation/decision separation). Error codes: invalid_contract_state, lifecycle_status_unknown, invalid_lifecycle, validation_not_completed, security_isolation_hold, retrieval_not_authorized, trust_root_required, trust_root_unavailable, trust_root_rejected.

### ML-C15 — R4 cause-sensitive propagation matrix (all pending)

Six cause rows (ordinary expiry, active revoke, authenticity failure, Trust Root failure, Ledger binding failure, QUARANTINED/security isolation) by three columns (child state propagation, child retrieval authorization, provenance-risk propagation); distinguish lifecycle status propagation, retrieval authorization propagation, and provenance risk; ALL 18 cells PENDING_M1_OWNER, no M2 defaults.

Rules: all 18 cells status PENDING_M1_OWNER with M2 default=null; no production policy selected; status propagation (lifecycle_state), retrieval authorization propagation (retrieval_decision), provenance risk propagation (validation/trust/provenance risk) are distinct dimensions; observed current per-document baseline only: parent revoked -> child active/retrievable, no child event, new derivation rejected; labeled OBSERVED_ONLY_NOT_POLICY; not production policy; auto_cascade=false is not blanket allow and authorizes nothing; propagation without written policy forbidden; six original questions retained; M1/Owner must decide every cell and implementation; no auto-cascade code.

Current-main refs: bridge parent/source checks 857-984/804-826; store events/status 3209-3376; no cascade code; R4 observed baseline. Error codes: parent_child_policy_undecided, auto_cascade_forbidden, propagation_without_policy_forbidden, parent_revoked_new_child_forbidden, parent_anchor_required.

### ML-C16 — R5 testable linearization semantics

Every production retrieval has one unique linearization point at which authorization, version/revocation epoch and content snapshot are bound to the same committed snapshot; in-flight reads and returned metadata are defined; mechanism choice (lock/MVCC/copy-on-write) is PENDING_M1_OWNER.

Rules: unique linearization point (store commit index/epoch/version, not wall time); exactly one point per retrieval; total order with revocation commits; authorization (anchors/validation/ledger/context/clock), lifecycle_version, revocation_epoch and content bytes/digests must all come from the same committed snapshot/epoch; bind/validate after load and before return; mixed versions => snapshot_binding_mismatch/fail closed; in-flight reads: if read linearization point precedes revocation commit point, read may complete ALLOW pre-revocation with pre-revocation metadata and is not retroactively mutated; if revocation commit point <= read linearization point, DENY/no hints; no stale hints after revocation point; check-then-use forbidden; returned metadata: linearization_point, lifecycle_version, revocation_epoch, snapshot_version, snapshot_epoch, snapshot_sha256, snapshot_id (when available), lifecycle_state, validation_status, retrieval_decision, compatibility_state, reason_codes; no hints on DENY/QUARANTINE; mechanism options pending M1: lock held across check+load+use; MVCC snapshot/epoch validated at use; copy-on-write versioned snapshot; implement one with same semantics and instrumentation; failure/retry: version/epoch conflict => bounded retry or fail closed linearization_conflict_fail_closed/linearization_retry_exhausted; lock timeout/deadlock fail closed; no stale fallback; revocation never waits indefinitely / no deadlock; negative/concurrency tests POS-10, NEG-17, NEG-25, CONC-01..08.

Current-main refs: bridge retrieve store:1597-1718 check/load/no index lock; store index_lock:2592/build lock:1154/:857-984; R5 observed mid-check revoke returned 2 hints. Error codes: retrieval_revoked_state, retrieval_not_authorized, retrieval_stale_state, linearization_conflict_fail_closed, linearization_retry_exhausted, lock_timeout, deadlock_detected, stale_read_forbidden, check_then_use_forbidden, linearization_metadata_required, snapshot_binding_mismatch, revocation_epoch_mismatch, security_isolation_hold.

## 3. Separated dimensions and combination rules (ML-C14 major change)

UNKNOWN and INVALID are **not lifecycle states**; QUARANTINED is also **not a lifecycle state**. Lifecycle precedence applies ONLY to lifecycle_state. Validation status and retrieval decision are orthogonal and never collapse into lifecycle state or each other.

### 3.1 lifecycle_state

Exact set: **DRAFT, ACTIVE, STALE, EXPIRED, SUPERSEDED, REVOKED** (ranks -1,0,1,2,3,4). Precedence (descending): **REVOKED > SUPERSEDED > EXPIRED > STALE > ACTIVE > DRAFT**; this is the only dimension resolved by precedence. UNKNOWN, INVALID and QUARANTINED are explicitly not lifecycle states. Validation failure, security hold, missing context and unknown/invalid validation values do not change lifecycle_state; a lifecycle transition requires a lifecycle event (activate/stale/expire/supersede/revoke).

Legacy current-main mapping: active->ACTIVE, stale->STALE, expired->EXPIRED, revoked->REVOKED; legacy store quarantined is NOT a lifecycle state: it maps to security_isolation_hold + retrieval_decision QUARANTINE while lifecycle_state remains as otherwise determined.

### 3.2 validation_status

Exact set: **VALID, INVALID, UNKNOWN, NOT_CHECKED**. Components: authenticity, trust_root, ledger_binding, snapshot_anchor, library_anchor, lifecycle_context, clock, integrity (production-required set: authenticity, trust_root, ledger_binding, snapshot_anchor, lifecycle_context, clock, integrity). Overall combine: **INVALID if any required component INVALID; else UNKNOWN if any required component UNKNOWN; else NOT_CHECKED if any required component NOT_CHECKED/missing; else VALID**. This is a validation combine rule, not lifecycle precedence, and never changes lifecycle_state.

- Authenticity failure (self/embedded/test/unsigned/unknown key/invalid signature/wrong subject/kind/domain/revision/expired/replayed) => validation INVALID (or UNKNOWN when trust root unavailable) and retrieval DENY; lifecycle_state unchanged.
- Trust Root failure: missing/unavailable => validation UNKNOWN (or NOT_CHECKED if omitted; M1 classification); present but rejects anchor/issuer/key/signature => validation INVALID; retrieval DENY, **not QUARANTINE**.
- Ledger binding failure: missing/None/empty => NOT_CHECKED/INVALID; malformed/wrong/revision mismatch => INVALID; untrusted => UNKNOWN; retrieval DENY; never lifecycle state.
- drift_checked is **computed** true only if every required lifecycle_context drift comparison actually completed; caller-declared/inferred true is rejected; missing/partial checks => NOT_CHECKED/false. drift_checked=false is not full lifecycle coverage.

### 3.3 retrieval_decision

Exact set: **ALLOW, DENY, QUARANTINE**. Combine: ALLOW iff PRODUCTION + compatibility CONTRACT_V1_COMPLETE + lifecycle ACTIVE + validation VALID + drift_checked true + security_hold false + linearization/revocation/version/snapshot valid. Else QUARANTINE iff otherwise ALLOW-eligible and security_hold active (gate_rejection/security_advisory/legacy quarantined/explicit hold). Else DENY. Retrieval decision combination DENY > QUARANTINE > ALLOW is only for non-allow decision strictness, not lifecycle precedence; **reason_codes retain every cause**. QUARANTINE and DENY return no hints; QUARANTINE reason/decision may be surfaced for incident/audit.

### 3.4 reason_codes and what retrieval sees

reason_codes is an ordered deduplicated list of all causes (lifecycle, validation component reasons, compatibility/authority, security hold, drift/context, linearization/revocation), not only the top priority. Retrieval receives a structured decision with lifecycle_state, validation_status, validation_results, retrieval_decision, reason_codes, compatibility_state, security_hold, and linearization/version/snapshot metadata; hints are returned only for ALLOW. Missing/unknown/invalid lifecycle kind/status/context fails closed with typed errors and DENY, never lifecycle UNKNOWN/INVALID.

### 3.5 compatibility_state and security_hold

compatibility_state: **CONTRACT_V1_COMPLETE, LEGACY_READ_ONLY, UNKNOWN**. No lifecycle_context: LEGACY_READ_ONLY if a historical/legacy object is identifiable, otherwise UNKNOWN; validation NOT_CHECKED; drift_checked=false; no fabricated provenance; historical audit read only; never new production ACTIVE/ALLOW. security_hold: NONE/HOLD; sources gate_rejection, security_advisory, legacy quarantined, explicit security isolation; never changes lifecycle_state; co-occurring hard DENY => DENY with all reason_codes.

Unresolved M1 questions for dimensions: DENY vs QUARANTINE visibility/ordering when both reasons exist; Trust Root failure UNKNOWN vs INVALID classification; whether QUARANTINE objects surface in audit/incident APIs; required validation components per mode.

## 4. Canonical lifecycle transitions

| From | Allowed event -> target |
|---|---|
| DRAFT | activate -> ACTIVE; revoke -> REVOKED |
| ACTIVE | stale -> STALE; expire -> EXPIRED; supersede -> SUPERSEDED; revoke -> REVOKED |
| STALE | expire -> EXPIRED; supersede -> SUPERSEDED; revoke -> REVOKED |
| EXPIRED | supersede -> SUPERSEDED; revoke -> REVOKED |
| SUPERSEDED | revoke -> REVOKED |
| REVOKED | none (terminal) |

Events: activate, stale, expire, supersede, revoke. Only lifecycle events in allowed table change lifecycle_state; state never goes to lower rank or DRAFT; DRAFT->ACTIVE activation only; REVOKED terminal UNKNOWN/INVALID are validation_status values (and compatibility_state UNKNOWN); QUARANTINED is not a lifecycle state; security hold/validation failure never transitions lifecycle_state same-state lifecycle events are not transitions; identical event replay is idempotent; conflicting events rejected explicit supersession event required; store head movement/build never marks SUPERSEDED parent revocation does not auto-transition child; R4 all cells pending, no cascade code

## 5. R4 cause-sensitive matrix (all 18 cells PENDING_M1_OWNER; no M2 defaults)

**Observed-only baseline (NOT production policy):** On current main a902564e, lifecycle status/events are per-document: revoking a parent leaves an existing child active/retrievable, creates no child event, and new child derivation/replay from a revoked parent is rejected. This is an observed legacy baseline, not a production policy or M2 default.

auto_cascade=false is **not a blanket allow** and authorizes nothing: auto_cascade=false disables automatic cascade implementation and authorizes nothing; it is NOT a policy meaning children remain allowed/unchanged in production.

| Cause row | Child state propagation (lifecycle_state) | Child retrieval authorization (retrieval_decision) | Provenance-risk propagation (validation/provenance risk) |
|---|---|---|---|
| Ordinary expiry | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |
| Active revoke | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |
| Authenticity failure | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |
| Trust Root failure | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |
| Ledger binding failure | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |
| QUARANTINED/security isolation | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) | PENDING_M1_OWNER (M2 default: None) |

All cells status/decision = PENDING_M1_OWNER; m2_default=null; all_cells_pending=true; m2_defaults_set=false. Columns distinguish lifecycle-state propagation, retrieval-authorization propagation and provenance-risk propagation; they are never collapsed.

### 5.1 Six R4 policy questions (retained, all pending M1/Owner)

- 1. Existing child effect on parent revocation: remain active/retrievable (observed baseline), revoked/quarantined/suspended/other, or audit/mark-only? Immediate or next evaluation? Which status/reason?
- 2. New child derivation/replay from revoked parent/source: reject (observed baseline), allow with warning/override, or blocked window? Parent-lineage/replay/idempotency semantics?
- 3. Existing child retrieval: continue served (observed baseline), denied, warned, audit-only, or require ancestor/lineage check? Revocation warning in hints? Caller contract?
- 4. Propagation events: none vs cascade event/tombstone; schema/status/reason/proof/timestamps/revision/sequence, ordering vs parent event, audit/idempotency, visibility in store/index/API; mandatory or optional?
- 5. Independent authorization/anchor: who may revoke a parent/child (trusted operator/transport vs caller)? Must cascade/propagation require independent authorization/evidence (not self-asserted)? Bind revocation provenance to R1 trusted anchor? M4/Owner authority for M4-owned data? Conflict resolution with an independent child event?
- 6. Scope/atomicity/compatibility: per-document vs cascade in store vs direct; cross-store/foreign parent; partial failure/atomicity; exactly-once/idempotency; backward compatibility for existing children/consumers; docs/release notes; tests/instrumentation proving chosen policy; relationship to R5 linearizability and R6 revision constraints?

## 6. R5 testable linearization semantics

- **Status:** SEMANTICS DEFINED FOR TEST; MECHANISM CHOICE PENDING_M1_OWNER; NOT IMPLEMENTED
- **Unique linearization point:** Exactly one logical linearization point per production retrieval, chosen from a total order of committed store/event/version order (e.g., commit index/epoch/store_version), never wall-clock time. The point orders the read relative to revocation commit(s) and lifecycle/version commits.
- **Same-snapshot binding:** authorization inputs (anchors/validation/ledger binding/lifecycle_context/trusted clock/revocation epoch), lifecycle_version, snapshot_version/epoch and content bytes/digests are all read/validated from the same committed snapshot/epoch at the linearization point validate version/epoch and content digest after load and before return; mismatch => snapshot_binding_mismatch or revocation_epoch_mismatch; fail closed content loaded from a different version/epoch than authorization => fail closed; no mixed-snapshot hints snapshot metadata included in returned decision; no fallback to newer/older version
- **In-flight reads when revocation commits:** Read linearized before revocation commit point may complete after revocation commits and return pre-revocation ALLOW result with pre-revocation snapshot/lifecycle_version/revocation_epoch metadata; revocation does NOT retroactively mutate result. Read linearized at/after revocation commit point => DENY, no hints; lock waiters acquiring after revocation lose. No stale hints after revocation point; in-flight read must not return post-revocation stale data. Linearization ordering must be externally observable in metadata/audit; M1 to choose exact linearization point for mechanism.
- **Returned metadata:** linearization_point, linearization_kind, lifecycle_version, revocation_epoch, snapshot_version, snapshot_epoch, snapshot_sha256, snapshot_id, lifecycle_state, validation_status, retrieval_decision, compatibility_state, reason_codes, security_hold.
- **Mechanism options (choice PENDING_M1_OWNER; none selected by M2):**
  - store_index_lock_across_check_load_use: Hold compatible store/index lock (shared/exclusive as appropriate) across authorization check + content load + hint selection/return; revocation/build/append exclusive lock orders commits. (status=PENDING_M1_OWNER)
  - mvcc_snapshot_epoch_validate_at_use: Read a consistent MVCC snapshot/epoch; bind auth/version/content to that epoch; validate version/revocation epoch at use; conflict retries bounded or fails closed. (status=PENDING_M1_OWNER)
  - copy_on_write_versioned_snapshot: Load immutable versioned snapshot/content; validate against revocation/version commit order and metadata before return; conflicts fail closed/retry. (status=PENDING_M1_OWNER)
- **Failure/retry:** Version/epoch conflict between auth/load/return => retry bounded or fail closed (linearization_conflict_fail_closed/linearization_retry_exhausted); never stale fallback. Lock timeout/deadlock => lock_timeout/deadlock_detected; fail closed; bounded retries and fairness requirements pending M1. Missing metadata => linearization_metadata_required; no ALLOW without metadata. In-flight read linearized before revocation may finish with pre-revocation metadata; after/equal point DENY. Instrumentation: linearization point/version/epoch, revocation event/revision/epoch, check/load/return spans, retry count, conflict outcome, snapshot binding hashes. Retry policy: PENDING_M1_OWNER (bounded retry count vs fail closed; deadline/latency/fairness/deadlock bounds).
- **Tests:** POS-10, NEG-17, NEG-25, CONC-01, CONC-02, CONC-03, CONC-04, CONC-05, CONC-06, CONC-07, CONC-08.
- **Unresolved M1:** mechanism choice (lock/MVCC/CoW) and cross-process lock semantics; exact linearization point definition and total order with revocation commits; retry vs immediate fail-closed, bounds, latency/throughput/fairness; pre-revocation in-flight read return policy/audit and whether revocation waits for in-flight reads; instrumentation fields and verification evidence.

## 7. R6 exact lifecycle_context rules and bridge forwarding

- **Existing experience_memory API (read-only baseline):** optional 7-key lifecycle_context: engine_version, schema_version, contract_sha256s, binary_sha256s, oracle_sha256s, gate_rejections, security_advisories; drift_checked = (lifecycle_context is not None) at memory_lifecycle_status:3369; output checks and reason codes as recorded in JSON. It is NOT missing in experience_memory; the bridge does NOT forward it.
- **Bridge gap (current main):** Bridge has NO lifecycle_context/gate_rejections/security_advisories/drift_checked parameter or forwarding: build_canonical_memory_from_ledger:987-1041, verify_bridge_lineage:441-556, retrieve_repair_memory_hints:1367-1430, retrieve_repair_hints_from_store:1597-1718; store retrieval calls memory_lifecycle_status at :1623-1624 without lifecycle_context; _ensure_active:1264-1286 envelope-only.
- **Required bridge forwarding (all four entrypoints):** build_canonical_memory_from_ledger, verify_bridge_lineage, retrieve_repair_memory_hints, retrieve_repair_hints_from_store. Production bridge MUST accept 7-key/extended context, forward it, require it and bind it on build/verify/direct/store; pass into experience_memory/store lifecycle evaluation; bridge supplies v1-only fields from trusted ledger/source/event/clock; drop/ignore any context field => fail closed; store retrieval must not call memory_lifecycle_status without lifecycle_context.
- **Missing context exact rule:** No lifecycle_context: compatibility_state = LEGACY_READ_ONLY if a historical/legacy object is identifiable; otherwise UNKNOWN. validation_status = NOT_CHECKED; drift_checked = false; no fabricated provenance/anchors/context; historical audit read only; NEVER new production ACTIVE/ALLOW; production bridge fails closed.
- **drift_checked exact rule:** drift_checked = true ONLY if every required drift comparison actually completed against observed trusted current values (component results recorded); caller-declared drift_checked, inferred/assumed completion, partial checks, missing required fields or skipped gate/security comparisons => drift_checked=false; validation lifecycle_context component NOT_CHECKED/UNKNOWN/INVALID; retrieval DENY.
- **Plural-to-singular rules:** Plural maps are authoritative drift sets; preserve every key/value; never collapse/rewrite/truncate/drop entries, including original fields when singular present/derived. Singular may be derived ONLY when plural map is non-empty and has exactly one distinct digest value. Multiple distinct values => singular MUST NOT be synthesized; explicit singular must match at least one plural value else lifecycle_context_mapping_conflict; no collapsing. Empty plural map => preserve empty; no fabricated singular; explicit singular may remain standalone but plural checks truthful. Both plural and explicit singular => preserve both; conflict => lifecycle_context_mapping_conflict; singular never replaces plural checks. Libraries keep oracles_checked=false; engine_version/schema_version preserved exactly.
- **Gate/security preservation rules:** Preserve both lists and every entry/order; never convert to booleans/drop entries. Both keys MUST be present in production complete context; missing => lifecycle_context_incomplete (except explicit legacy_compat). Empty list preserved empty with checked=false truthful; non-empty => checked=true and drift reasons gate_rejection/security_advisory => security_hold + retrieval QUARANTINE (not lifecycle state). Invalid type => lifecycle_context_invalid; dropping/ignoring either list => lifecycle_context_incomplete/lifecycle_context_mapping_conflict; never allowed default.
- **Reconciliation strategy M1 decision:** EXTEND_REUSE_EXISTING_7KEY (RECOMMENDED_FOR_REVIEW; M1 DECISION REQUIRED); REPLACE_WITH_MIGRATION (OPTION; M1 DECISION REQUIRED). Preserve existing 7-key compatibility and all drift checks; never drop gate_rejections/security_advisories/plural maps; bridge forwarding required under both options; no production implementation authorized.
- **M1 question:** R6 reconciliation: EXTEND/REUSE existing 7-key lifecycle_context (recommended) or REPLACE with LifecycleContextV1 plus explicit migration adapter? In both, bridge MUST accept/forward/require/bind on build/verify/direct/store and MUST NOT drop gate_rejections/security_advisories drift checks; which 7-key fields remain required/optional, compatibility period, drift-check coverage signoff?

## 8. R1-R6 exact contract mapping

| Risk | Clauses | Invariants | Tests (key) | Policy decisions / unresolved | Current gap (observed) |
|---|---|---|---|---|---|
| R1 external trusted anchor source/signature/binding + Trust Root | ML-C03, ML-C01, ML-C10, ML-C14, ML-C09 | I02, I03, I12, I16 | POS-01, POS-02, POS-12, NEG-01, NEG-04, NEG-05, NEG-06, NEG-20 | anchor envelope/signature/canonicalization; trusted source/trust root/knowledge and trust-root failure UNKNOWN vs INVALID classification; key rotation/expiry/revocation, issuer/key allowlist; trust-root/key/custody provisioning (Owner/M4; not authorized now); test-only boundary; audit; validation component authenticity/trust_root | R1 observed: self-created object + self-derived anchors accepted across build/verify/retrieve; pinned literals reject only when supplied; no AnchorBindingV1/trust root implemented. |
| R2 required external ledger hash binding on verify/retrieve/store | ML-C04, ML-C09, ML-C14, ML-C03 | I03, I10, I16 | POS-01, POS-02, NEG-02, NEG-03 | unconditional required external ledger hash vs separate test mode; expected_ledger_revision requirement; production entrypoints/consumer scope; legacy caller/record migration; audit; ledger binding validation component | R2 observed: verify_bridge_lineage/retrieve_repair_memory_hints/retrieve_repair_hints_from_store accepted omitted expected_ledger_sha256; build requires anchor. |
| R3 trusted clock / no caller override / historical timestamp cannot restore expired | ML-C05, ML-C02, ML-C09, ML-C14 | I04, I05, I16 | POS-03, POS-04, NEG-07, NEG-08, NEG-09, NEG-10 | trusted time source (monotonic+wall/server/signed/attested); skew/rollback policy; created_at trusted-generated vs audit-only; drop caller now vs typed TimePoint; clock evidence/attestation/custody (Owner/M4); test-clock isolation; clock validation component | R3 observed: backdated/future created_at accepted; caller now bypasses expiry; no trusted clock. |
| R4 revocation parent/child semantics — cause-sensitive matrix all pending | ML-C02, ML-C06, ML-C15, ML-C10, ML-C11 | I09, I12, I15, I16 | POS-09, POS-17, NEG-16, NEG-22, NEG-26 | Answer all six policy questions and all 18 cause-matrix cells in writing; Distinguish lifecycle-state propagation vs retrieval authorization propagation vs provenance-risk propagation; Accept/deny observed per-document baseline as E2E policy explicitly; Propagation event schema/authorization only if approved; no auto-cascade code; Independent revocation authorization/anchor; M4/Owner scope; Relationship to R5/R6 | R4 observed only: parent revoked -> child active/retrievable, no child event, new derivation rejected (OBSERVED_ONLY_NOT_POLICY); no cascade code. All v1.2 cells pending M1/Owner; v1.1 default selections removed as M2 defaults. |
| R5 atomic linearizable retrieval/revocation — testable semantics | ML-C09, ML-C16, ML-C06, ML-C07, ML-C14 | I10, I11, I16 | POS-10, NEG-17, NEG-25, CONC-01, CONC-02, CONC-03, CONC-04, CONC-05, CONC-06, CONC-07, CONC-08 | linearization mechanism choice (lock/MVCC/CoW), cross-process semantics; unique linearization point/total order with revocation commits; same-snapshot binding of authorization/version/content; in-flight read/revocation ordering and pre-revocation return policy; retry vs fail-closed/latency/deadlock/fairness bounds; returned metadata and instrumentation | R5 observed: retrieval check-then-use returned 2 hints after mid-check revocation, post-status revoked; no index lock; no unique linearization point/snapshot binding/metadata; implementation choice pending M1. |
| R6 strict lifecycle event/revision/context rules + missing-context compatibility | ML-C07, ML-C08, ML-C12, ML-C04, ML-C09, ML-C13, ML-C14 | I07, I08, I14, I16 | POS-06, POS-07, POS-08, POS-11, POS-14, NEG-12, NEG-14, NEG-15, NEG-21, NEG-23, NEG-24, CONC-07 | R6 EXISTING 7-KEY CONTEXT: EXTEND_REUSE_EXISTING_7KEY vs REPLACE_WITH_MIGRATION; bridge accept/forward/require/bind all four paths; missing context compatibility_state LEGACY_READ_ONLY vs UNKNOWN exact rule; drift_checked computed completion/coverage and required comparison list; plural/singular conflict, no silent drop of original fields/gate/security; LEGACY_READ_ONLY historical read only, never new production ACTIVE; fail-closed mapping/unknown status; event schema migration; golden fixtures | R6 corrected: experience_memory supports optional 7-key lifecycle_context + drift_checked; bridge does NOT forward/require/bind it (four paths; store status call :1623-1624 lacks context); no 7-key->v1 mapping; drift_checked=false or caller-declared, not computed coverage; missing context has no explicit LEGACY_READ_ONLY/UNKNOWN compatibility state; v1.1 allowed caller-supplied drift_checked and had no computed-completion rule; ledger revision/id drift without event accepted; unknown lifecycle shape-only invalid_lifecycle. |

<!-- RISK_DIGEST_START -->
- R1 | clauses=ML-C03,ML-C01,ML-C10,ML-C14,ML-C09 | invariants=I02,I03,I12,I16 | error_codes=anchor_required,anchor_invalid,anchor_untrusted,anchor_signature_invalid,anchor_unknown_key,anchor_issuer_not_allowed,anchor_expired,anchor_replayed,anchor_subject_mismatch,anchor_kind_mismatch,anchor_domain_mismatch,anchor_revision_mismatch,self_anchor_forbidden,test_anchor_in_production,object_embedded_provenance_not_anchor,trust_root_required,trust_root_unavailable,trust_root_rejected | tests=POS-01,POS-02,POS-12,NEG-01,NEG-04,NEG-05,NEG-06,NEG-20
- R2 | clauses=ML-C04,ML-C09,ML-C14,ML-C03 | invariants=I03,I10,I16 | error_codes=ledger_anchor_required,ledger_hash_mismatch,ledger_revision_mismatch,ledger_anchor_untrusted,ledger_anchor_replayed,snapshot_anchor_required,library_anchor_required,source_anchor_required,invalid_field | tests=POS-01,POS-02,NEG-02,NEG-03
- R3 | clauses=ML-C05,ML-C02,ML-C09,ML-C14 | invariants=I04,I05,I16 | error_codes=trusted_clock_required,trusted_clock_unavailable,trusted_clock_anomaly,trusted_clock_rollback,caller_time_override_forbidden,invalid_timestamp,time_skew_exceeded,historical_time_cannot_restore_expired,validity_not_started,memory_expired,child_expiry_exceeds_source,child_expiry_invalid | tests=POS-03,POS-04,NEG-07,NEG-08,NEG-09,NEG-10
- R4 | clauses=ML-C02,ML-C06,ML-C15,ML-C10,ML-C11 | invariants=I09,I12,I15,I16 | error_codes=parent_child_policy_undecided,parent_revoked_new_child_forbidden,parent_revoked_existing_child_policy,auto_cascade_forbidden,propagation_without_policy_forbidden,parent_anchor_required,lifecycle_event_propagation_forbidden | tests=POS-09,POS-17,NEG-16,NEG-22,NEG-26
- R5 | clauses=ML-C09,ML-C16,ML-C06,ML-C07,ML-C14 | invariants=I10,I11,I16 | error_codes=retrieval_not_authorized,retrieval_stale_state,retrieval_revoked_state,linearization_conflict_fail_closed,linearization_retry_exhausted,lock_timeout,deadlock_detected,stale_read_forbidden,check_then_use_forbidden,linearization_metadata_required,snapshot_binding_mismatch,revocation_epoch_mismatch | tests=POS-10,NEG-17,NEG-25,CONC-01,CONC-02,CONC-03,CONC-04,CONC-05,CONC-06,CONC-07,CONC-08
- R6 | clauses=ML-C07,ML-C08,ML-C12,ML-C04,ML-C09,ML-C13,ML-C14 | invariants=I07,I08,I14,I16 | error_codes=lifecycle_event_invalid,lifecycle_event_duplicate,lifecycle_event_conflict,lifecycle_event_out_of_order,lifecycle_event_stale,lifecycle_event_head_mismatch,lifecycle_event_revision_mismatch,lifecycle_event_proof_invalid,lifecycle_event_unauthorized,lifecycle_context_missing,lifecycle_context_invalid,lifecycle_context_incomplete,lifecycle_context_mapping_conflict,lifecycle_context_bridge_not_forwarded,lifecycle_drift_detected,lifecycle_revision_mismatch,lifecycle_ledger_id_mismatch,lifecycle_ledger_revision_mismatch,lifecycle_event_head_mismatch,lifecycle_drift_not_checked,caller_drift_claim_forbidden,legacy_compatibility_unknown,legacy_read_only_no_production_authority,lifecycle_status_unknown,invalid_lifecycle,validation_not_completed | tests=POS-06,POS-07,POS-08,POS-11,POS-14,NEG-12,NEG-14,NEG-15,NEG-21,NEG-23,NEG-24,CONC-07
<!-- RISK_DIGEST_END -->

All R1-R6 remain OPEN; this contract closes none. Mapping clauses/invariants/tests/error codes match the JSON risk_mapping.

## 9. Test matrix (51 model tests)

- Counts: positive=17, negative=26, concurrency=8; total=51 model tests.
- These are model tests, not production tests; selftest count = 51 model tests + 16 invariants = 67 scored checks; registry validation and consistency checker are auxiliary gates (not scored).

### 9.1 Positive tests (17)

<!-- POS_DIGEST_START -->
- POS-01 | clauses=ML-C03,ML-C04,ML-C09,ML-C14
- POS-02 | clauses=ML-C14,ML-C09,ML-C10
- POS-03 | clauses=ML-C05,ML-C04,ML-C09
- POS-04 | clauses=ML-C05
- POS-05 | clauses=ML-C06,ML-C07,ML-C14
- POS-06 | clauses=ML-C07,ML-C08
- POS-07 | clauses=ML-C08,ML-C13,ML-C14
- POS-08 | clauses=ML-C08,ML-C13
- POS-09 | clauses=ML-C02,ML-C06,ML-C15
- POS-10 | clauses=ML-C09,ML-C16,ML-C14
- POS-11 | clauses=ML-C08,ML-C11,ML-C13
- POS-12 | clauses=ML-C10,ML-C03
- POS-13 | clauses=ML-C10,ML-C11
- POS-14 | clauses=ML-C14,ML-C06
- POS-15 | clauses=ML-C01
- POS-16 | clauses=ML-C07,ML-C02
- POS-17 | clauses=ML-C06,ML-C07,ML-C03,ML-C15
<!-- POS_DIGEST_END -->

| ID | Clauses | Scenario | Expected |
|---|---|---|---|
| POS-01 | ML-C03, ML-C04, ML-C09, ML-C14 | Production object with independently pinned trusted anchors + trusted Trust Root + external ledger binding yields validation components VALID (authenticity, trust_root, ledger_binding, snapshot_anchor, lifecycle_context, clock, integrity); with ACTIVE lifecycle, computed drift_checked=true, valid linearization/snapshot metadata and no security hold, retrieval ALLOW and returns structured dimensions/metadata. | validation_status VALID, lifecycle_state ACTIVE, retrieval_decision ALLOW; metadata lifecycle_version/revocation_epoch/snapshot fields present; no hints on non-ALLOW |
| POS-02 | ML-C14, ML-C09, ML-C10 | Separated dimensions: ACTIVE lifecycle + VALID validation + no hold => ALLOW; ACTIVE + VALID + security hold => QUARANTINE; ACTIVE + INVALID/UNKNOWN/NOT_CHECKED validation => lifecycle_state remains ACTIVE and decision DENY; reason_codes retain every cause (no top-priority truncation); QUARANTINE/DENY expose no hints. | dimensions independent; ALLOW/QUARANTINE/DENY combine as specified; all reasons retained; no hints except ALLOW |
| POS-03 | ML-C05, ML-C04, ML-C09 | Trusted clock at created_at <= now < expires_at (start-inclusive) with current validation => lifecycle ACTIVE; interval-valid read allowed if all other checks pass. | ACTIVE; end-exclusive expiry boundary checked in NEG-08 |
| POS-04 | ML-C05 | Child expiry equal to or earlier than finite source expiry accepted; validated child expiry. | child expiry <= finite source expiry accepted |
| POS-05 | ML-C06, ML-C07, ML-C14 | DRAFT->ACTIVE authorized activate event and allowed monotonic lifecycle transitions (STALE/EXPIRED/SUPERSEDED/REVOKED) reach expected targets; no transition to UNKNOWN/INVALID/QUARANTINED or lower rank. | allowed lifecycle transitions only; lifecycle_state values restricted to DRAFT/ACTIVE/STALE/EXPIRED/SUPERSEDED/REVOKED |
| POS-06 | ML-C07, ML-C08 | Valid LifecycleEventV1 with proof/anchor/authorization and strictly increasing sequence/revision/head; identical replay idempotent with no second effect; event does not change validation/decision dimensions. | event accepted once; replay idempotent; lifecycle transition only |
| POS-07 | ML-C08, ML-C13, ML-C14 | LifecycleContextV1 preserving existing 7-key context (engine/schema, plural maps, gate_rejections/security_advisories) + v1 fields matches observed current trusted values; required drift comparisons actually complete => drift_checked=true; per-field checks truthful; all causes retained. | drift_checked computed true only after completed comparisons; context complete; no drift |
| POS-08 | ML-C08, ML-C13 | Map existing 7-key lifecycle_context + bridge v1 fields into LifecycleContextV1 under EXTEND_REUSE and REPLACE_WITH_MIGRATION; preserve all 7 keys/plural maps/gate/security lists/original fields; singular derived only for one distinct plural value; bridge forwards all four entrypoints; partial legacy callers remain LEGACY_READ_ONLY/non-production. | all 7 keys/plural maps/gate/security preserved; singular rules applied; bridge forwarding validated; v1_complete for full, false for legacy partial |
| POS-09 | ML-C02, ML-C06, ML-C15 | R4 cause-sensitive matrix: 6 rows x 3 columns = 18 cells, all PENDING_M1_OWNER with no M2 defaults; six policy questions retained; observed per-document baseline labeled OBSERVED_ONLY_NOT_POLICY; auto_cascade=false is not a blanket allow; policy evaluation without M1 decision is pending, not allowed. | matrix complete/all pending/no M2 default; observed baseline non-policy; no unapproved behavior authorized |
| POS-10 | ML-C09, ML-C16, ML-C14 | R5 testable linearization: one unique point per retrieval; authorization+version+content bound to same committed snapshot/epoch; read linearized before revocation commit point may complete in-flight ALLOW pre-revocation with pre-revocation metadata even if revocation commits before return; ALLOW returns lifecycle_version/revocation_epoch/snapshot version/epoch/hash metadata; no stale hints. | ALLOW with required metadata; snapshot binding valid; in-flight pre-revocation read preserved; later revoke does not mutate result |
| POS-11 | ML-C08, ML-C11, ML-C13 | Missing lifecycle_context: explicit compatibility_state LEGACY_READ_ONLY when historical object identifiable (UNKNOWN when not); validation_status NOT_CHECKED; drift_checked=false; no fabricated provenance/anchors/context; historical audit read only; never new production ACTIVE or ALLOW. | explicit compatibility state; no fabricated provenance; historical audit only; production DENY |
| POS-12 | ML-C10, ML-C03 | TEST_ONLY mode with test-only anchor/clock/fixture accepted in test mode; production_claim=false; never production authority. | TEST_ONLY accepted only in test mode; production authority forbidden |
| POS-13 | ML-C10, ML-C11 | LEGACY_READ_ONLY historical audit read allowed with non-production label; no production authority/new writes/new production ACTIVE; immutable legacy evidence. | audit read allowed with label; production ALLOW/writes forbidden |
| POS-14 | ML-C14, ML-C06 | Lifecycle precedence only for lifecycle_state: candidate lifecycle states resolve REVOKED > SUPERSEDED > EXPIRED > STALE > ACTIVE > DRAFT; validation_status/retrieval_decision/reason_codes unchanged and all reasons retained; no lifecycle UNKNOWN/INVALID/QUARANTINED. | lifecycle precedence isolated; dimensions not collapsed; all reason_codes retained |
| POS-15 | ML-C01 | Object identity kind+domain+content digest; labels/revision do not affect identity; self-consistent digest structural only; not an anchor/production authority. | structural identity only; labels not authority; digest alone no ALLOW |
| POS-16 | ML-C07, ML-C02 | Explicit trusted supersession event transitions ACTIVE->SUPERSEDED; store head movement/build alone never marks SUPERSEDED. | explicit event transitions; no implicit supersession |
| POS-17 | ML-C06, ML-C07, ML-C03, ML-C15 | Valid authorized, anchored, proof-bearing revocation event accepted; REVOKED terminal/highest lifecycle state; no reinstatement; no automatic child event/cascade (observed baseline; R4 cells remain pending). | REVOKED accepted/terminal; proof/anchor/auth required; no auto child transition; all reasons retained |

### 9.2 Negative tests (26)

<!-- NEG_DIGEST_START -->
- NEG-01 | clauses=ML-C01,ML-C03,ML-C14
- NEG-02 | clauses=ML-C04,ML-C14
- NEG-03 | clauses=ML-C04
- NEG-04 | clauses=ML-C10,ML-C03
- NEG-05 | clauses=ML-C03,ML-C14
- NEG-06 | clauses=ML-C03,ML-C14
- NEG-07 | clauses=ML-C05,ML-C03
- NEG-08 | clauses=ML-C05
- NEG-09 | clauses=ML-C05
- NEG-10 | clauses=ML-C05
- NEG-11 | clauses=ML-C09,ML-C06
- NEG-12 | clauses=ML-C06,ML-C14,ML-C12
- NEG-13 | clauses=ML-C06,ML-C07
- NEG-14 | clauses=ML-C07,ML-C08
- NEG-15 | clauses=ML-C08,ML-C14,ML-C13
- NEG-16 | clauses=ML-C02,ML-C15
- NEG-17 | clauses=ML-C09,ML-C16
- NEG-18 | clauses=ML-C10,ML-C12
- NEG-19 | clauses=ML-C11
- NEG-20 | clauses=ML-C06,ML-C07,ML-C03
- NEG-21 | clauses=ML-C12,ML-C14
- NEG-22 | clauses=ML-C14,ML-C09
- NEG-23 | clauses=ML-C08,ML-C13
- NEG-24 | clauses=ML-C08,ML-C11,ML-C13
- NEG-25 | clauses=ML-C09,ML-C16
- NEG-26 | clauses=ML-C02,ML-C15
<!-- NEG_DIGEST_END -->

| ID | Clauses | Scenario | Expected |
|---|---|---|---|
| NEG-01 | ML-C01, ML-C03, ML-C14 | Self-created/self-derived anchor or object-embedded provenance claimed as authority in production. | self_anchor_forbidden/object_embedded_provenance_not_anchor; validation INVALID; DENY; lifecycle_state unchanged |
| NEG-02 | ML-C04, ML-C14 | Missing/None/empty external ledger anchor on build/verify/direct/store retrieval. | ledger_anchor_required/ledger_hash_mismatch; validation NOT_CHECKED/INVALID; DENY; no fallback |
| NEG-03 | ML-C04 | Wrong/malformed ledger anchor or revision mismatch; internal snapshot ledger_sha is not external authority. | ledger_hash_mismatch/invalid_field/ledger_revision_mismatch; validation INVALID; DENY |
| NEG-04 | ML-C10, ML-C03 | TEST_ONLY anchor/clock/authority used in production; production mode claims test inputs. | test_anchor_in_production/production_authority_forbidden; DENY |
| NEG-05 | ML-C03, ML-C14 | Unsigned/invalid signature/invalid algorithm/unknown key/wrong issuer/untrusted source/wrong subject/kind/domain/expired/replayed anchor. | typed anchor_* / trust_root_* code; validation INVALID/UNKNOWN; DENY; all reasons retained |
| NEG-06 | ML-C03, ML-C14 | Trust Root required but missing; trust root unavailable/unresolvable; trust root rejects anchor/issuer/key/signature. | trust_root_required/unavailable/rejected; validation UNKNOWN (missing/unavailable) or INVALID (reject); DENY (not QUARANTINE) |
| NEG-07 | ML-C05, ML-C03 | Missing trusted clock; caller now/created_at override; clock rollback/anomaly/unavailable in production. | caller_time_override_forbidden/trusted_clock_required/rollback/anomaly/unavailable; DENY |
| NEG-08 | ML-C05 | Backdated created_at or historical timestamp when trusted now is at/after expiry; expired lifecycle cannot be restored. | historical_time_cannot_restore_expired/memory_expired/validity_not_started; lifecycle EXPIRED remains; DENY |
| NEG-09 | ML-C05 | Future created_at beyond skew; clock rollback/anomaly; invalid timestamp shapes. | time_skew_exceeded/trusted_clock_rollback/trusted_clock_anomaly/invalid_timestamp; fail closed |
| NEG-10 | ML-C05 | Child expiry None or greater than finite source expiry; expires_at <= created_at. | child_expiry_exceeds_source/child_expiry_invalid; fail closed |
| NEG-11 | ML-C09, ML-C06 | Retrieval of DRAFT/STALE/EXPIRED/SUPERSEDED/REVOKED lifecycle states (or legacy quarantined as lifecycle). | retrieval_not_authorized/memory_stale/memory_expired/memory_revoked/memory_not_active; DENY, no hints; quarantine is not lifecycle state |
| NEG-12 | ML-C06, ML-C14, ML-C12 | REVOKED terminal/no reinstatement; transition to/from UNKNOWN, INVALID, QUARANTINED as lifecycle states; unknown/invalid validation does not become lifecycle state. | state_transition_terminal/invalid_contract_state/state_transition_forbidden; lifecycle_state unchanged on validation failure |
| NEG-13 | ML-C06, ML-C07 | Disallowed/lower-rank transitions; DRAFT->STALE/EXPIRED/SUPERSEDED; transitions to DRAFT; unknown lifecycle event kind. | state_transition_forbidden/lifecycle_event_invalid; no implicit supersession |
| NEG-14 | ML-C07, ML-C08 | Duplicate conflicting event/out-of-order/stale sequence/head mismatch/revision mismatch/bad proof/unauthorized event/unknown kind; idempotent different payload conflict. | lifecycle_event_conflict/out_of_order/stale/head_mismatch/revision_mismatch/proof_invalid/unauthorized/invalid |
| NEG-15 | ML-C08, ML-C14, ML-C13 | Context drift in any required field; missing/unknown keys; unknown context; caller-declared drift_checked=true without actual comparisons; partial checks; bridge not forwarding context. | lifecycle_context_missing/invalid; drift_*; lifecycle_drift_not_checked; caller_drift_claim_forbidden; lifecycle_context_bridge_not_forwarded |
| NEG-16 | ML-C02, ML-C15 | Unapproved R4 child behavior (revoked parent -> child allow/transition); auto_cascade flag; propagation event without written policy. | parent_child_policy_undecided/auto_cascade_forbidden/propagation_without_policy_forbidden; no blanket allow |
| NEG-17 | ML-C09, ML-C16 | Revocation commit point before/equal read linearization point; in-flight read linearized after revocation; check-then-use; mixed/unsnapshotted read; stale hints after revocation point. | retrieval_revoked_state/check_then_use_forbidden/linearization_metadata_required/snapshot_binding_mismatch; DENY/no hints |
| NEG-18 | ML-C10, ML-C12 | Legacy/demo/test modes claim production authority or mix/downgrade production; legacy/partial context becomes production ACTIVE. | production_authority_forbidden/legacy_read_only_no_production_authority/mixed_authority_modes_forbidden; no silent promotion |
| NEG-19 | ML-C11 | Rewrite/delete historical evidence/fixture/event; backfill legacy; promote legacy to contract-v1 production without new envelope/activation; legacy event used as validated v1 event. | historical_evidence_rewrite_forbidden/backfill_forbidden/legacy_upgrade_requires_new_envelope/legacy_event_requires_context |
| NEG-20 | ML-C06, ML-C07, ML-C03 | Revocation missing/invalid proof, missing authorization/anchor; propagation event without policy; parent anchor missing. | lifecycle_event_proof_invalid/unauthorized/parent_anchor_required/propagation_without_policy_forbidden |
| NEG-21 | ML-C12, ML-C14 | Unknown lifecycle kind/status/context/validation_status; malformed/contradictory state; invalid state identifiers. | lifecycle_status_unknown/invalid_lifecycle/invalid_contract_state; fail closed; never lifecycle UNKNOWN/INVALID |
| NEG-22 | ML-C14, ML-C09 | Dimension collapse attempts: validation INVALID/UNKNOWN/NOT_CHECKED turned into lifecycle UNKNOWN/INVALID; security hold turned into lifecycle QUARANTINED; lifecycle precedence erasing validation/decision causes; QUARANTINE returned as ALLOW; DENY+QUARANTINE loses causes. | lifecycle_state remains orthogonal; reason_codes retain all causes; QUARANTINE/DENY never ALLOW; strictest decision DENY; no lifecycle UNKNOWN/INVALID/QUARANTINED |
| NEG-23 | ML-C08, ML-C13 | R6 mapping drops gate_rejections/security_advisories/required 7-key fields/original fields; plural/singular conflict; unknown keys/bad types; bridge missing forward/entrypoint; partial 7-key production. | lifecycle_context_incomplete/mapping_conflict/invalid/bridge_not_forwarded; plural maps/original fields never silently dropped; no promotion |
| NEG-24 | ML-C08, ML-C11, ML-C13 | Missing context lacks explicit LEGACY_READ_ONLY/UNKNOWN compatibility state or fabricates provenance; missing context becomes new production ACTIVE; caller-declared drift_checked=true; partial checks; legacy partial promoted. | lifecycle_context_missing/legacy_compatibility_unknown/legacy_read_only_no_production_authority/caller_drift_claim_forbidden/lifecycle_drift_not_checked; validation NOT_CHECKED; DENY; historical audit only |
| NEG-25 | ML-C09, ML-C16 | ALLOW without linearization/lifecycle_version/revocation_epoch/snapshot metadata; snapshot binding mismatch; revocation epoch mismatch; retry/fail-closed paths; in-flight after revoke; missing metadata. | linearization_metadata_required/snapshot_binding_mismatch/revocation_epoch_mismatch/linearization_conflict_fail_closed/linearization_retry_exhausted; DENY/no hints |
| NEG-26 | ML-C02, ML-C15 | R4 matrix cell/behavior is treated as M2 default or auto_cascade=false as blanket allow; observed baseline used as production policy; unapproved cell evaluation allowed. | parent_child_policy_undecided; no default/observed authority; auto_cascade false authorizes nothing |

### 9.3 Concurrency tests (8)

<!-- CONC_DIGEST_START -->
- CONC-01 | clauses=ML-C09,ML-C16
- CONC-02 | clauses=ML-C09,ML-C16
- CONC-03 | clauses=ML-C09,ML-C16
- CONC-04 | clauses=ML-C09,ML-C16
- CONC-05 | clauses=ML-C09,ML-C16,ML-C02
- CONC-06 | clauses=ML-C09,ML-C16
- CONC-07 | clauses=ML-C07,ML-C08
- CONC-08 | clauses=ML-C09,ML-C16
<!-- CONC_DIGEST_END -->

| ID | Clauses | Scenario | Expected |
|---|---|---|---|
| CONC-01 | ML-C09, ML-C16 | Revocation commit point <= retrieval linearization point; concurrent read starts/acquires after revocation. | DENY/no hints; retrieval_revoked_state; no stale hints |
| CONC-02 | ML-C09, ML-C16 | Read linearization point < revocation commit point; revocation commits while in-flight read is between load and return. | In-flight read completes ALLOW pre-revocation with pre-revocation metadata; later revocation does not mutate result |
| CONC-03 | ML-C09, ML-C16 | Check-then-use/mixed-version: authorization at version X, content loaded from version Y, or content read without snapshot binding. | snapshot_binding_mismatch/check_then_use_forbidden/fail closed; no hints |
| CONC-04 | ML-C09, ML-C16 | Concurrent revoke/retrieve and version/epoch conflict; bounded retry then exhaustion; conflict fallback. | Retry or linearization_conflict_fail_closed/linearization_retry_exhausted; no stale fallback; no revoked hints after point |
| CONC-05 | ML-C09, ML-C16, ML-C02 | Concurrent build/append/revoke and retrieval: serialized commits/consistent snapshot; auth+version+content same snapshot; no partial state/auto-cascade. | serialized/consistent snapshot; snapshot_binding valid; no partial/auto child state |
| CONC-06 | ML-C09, ML-C16 | Lock timeout/deadlock/retry exhausted/fairness bounds; mechanism option pending M1. | lock_timeout/deadlock_detected/linearization_retry_exhausted; fail closed; mechanism not selected |
| CONC-07 | ML-C07, ML-C08 | Concurrent duplicate/out-of-order event submission targeting same object; monotonic head/revision. | Serialize/order; lifecycle_event_conflict/out_of_order/stale; identical replay idempotent |
| CONC-08 | ML-C09, ML-C16 | In-flight read vs revocation commit at the linearization point: read before commit completes after commit; read at/after commit; post-point revocation cannot return stale hints; metadata ordering observable. | pre-revocation ALLOW with metadata; at/after DENY/no hints; no retroactive mutation; no stale hints after point |

## 10. Invariants I01-I16 and positive/negative mapping

Every invariant is mapped to at least one positive and at least one negative test (concurrency tests additional where applicable).

<!-- INVARIANT_DIGEST_START -->
- I01 | clauses=ML-C01 | positive=POS-15 | negative=NEG-01 | concurrency=
- I02 | clauses=ML-C03,ML-C10 | positive=POS-01,POS-12 | negative=NEG-01,NEG-04,NEG-05,NEG-06,NEG-20 | concurrency=
- I03 | clauses=ML-C04,ML-C03 | positive=POS-01,POS-02 | negative=NEG-02,NEG-03 | concurrency=
- I04 | clauses=ML-C05 | positive=POS-03 | negative=NEG-07,NEG-08,NEG-09 | concurrency=
- I05 | clauses=ML-C05 | positive=POS-03,POS-04 | negative=NEG-08,NEG-10 | concurrency=
- I06 | clauses=ML-C06,ML-C07,ML-C14 | positive=POS-05,POS-17 | negative=NEG-11,NEG-12,NEG-13,NEG-21,NEG-22 | concurrency=
- I07 | clauses=ML-C07 | positive=POS-06,POS-17 | negative=NEG-14,NEG-20 | concurrency=
- I08 | clauses=ML-C08,ML-C13,ML-C14 | positive=POS-07,POS-08,POS-11 | negative=NEG-15,NEG-23,NEG-24 | concurrency=
- I09 | clauses=ML-C02,ML-C06,ML-C15 | positive=POS-09 | negative=NEG-16,NEG-22,NEG-26 | concurrency=
- I10 | clauses=ML-C09,ML-C14 | positive=POS-02,POS-10 | negative=NEG-11,NEG-21,NEG-22 | concurrency=
- I11 | clauses=ML-C09,ML-C16 | positive=POS-10,POS-11 | negative=NEG-17,NEG-25 | concurrency=CONC-01,CONC-02,CONC-03,CONC-04,CONC-05,CONC-06,CONC-07,CONC-08
- I12 | clauses=ML-C10,ML-C03,ML-C04 | positive=POS-12,POS-13 | negative=NEG-04,NEG-18 | concurrency=
- I13 | clauses=ML-C11 | positive=POS-11,POS-13 | negative=NEG-19,NEG-24 | concurrency=
- I14 | clauses=ML-C12,ML-C14 | positive=POS-02,POS-14 | negative=NEG-21,NEG-22 | concurrency=
- I15 | clauses=ML-C06,ML-C03,ML-C15 | positive=POS-17 | negative=NEG-12,NEG-16,NEG-20,NEG-22,NEG-26 | concurrency=
- I16 | clauses=ML-C01,ML-C02,ML-C03,ML-C04,ML-C05,ML-C06,ML-C07,ML-C08,ML-C09,ML-C10,ML-C11,ML-C12,ML-C13,ML-C14,ML-C15,ML-C16 | positive=POS-01,POS-09 | negative=NEG-01,NEG-18 | concurrency=
<!-- INVARIANT_DIGEST_END -->

| ID | Clauses | Invariant | Positive tests | Negative tests | Concurrency tests |
|---|---|---|---|---|---|
| I01 | ML-C01 | Object identity is kind+domain+content digest; IDs/revisions/labels are not identity or anchor authority; self-digest structural only. | POS-15 | NEG-01 |  |
| I02 | ML-C03, ML-C10 | Production anchors/Trust Root are independently trusted; self/object-embedded/test anchors rejected; test only TEST_ONLY; trust root failure classified as validation not lifecycle. | POS-01, POS-12 | NEG-01, NEG-04, NEG-05, NEG-06, NEG-20 |  |
| I03 | ML-C04, ML-C03 | Production build/verify/direct/store require external trusted ledger anchor/binding; no internal fallback; binding failure is validation/decision not lifecycle. | POS-01, POS-02 | NEG-02, NEG-03 |  |
| I04 | ML-C05 | Trusted clock authoritative; caller override rejected; historical timestamp cannot restore expired. | POS-03 | NEG-07, NEG-08, NEG-09 |  |
| I05 | ML-C05 | Validity [created_at, expires_at); end exclusive; child expiry non-null and <= finite source; invalid intervals fail closed. | POS-03, POS-04 | NEG-08, NEG-10 |  |
| I06 | ML-C06, ML-C07, ML-C14 | Only allowed monotonic lifecycle transitions; REVOKED terminal; lifecycle state set excludes UNKNOWN/INVALID/QUARANTINED; validation never changes lifecycle state. | POS-05, POS-17 | NEG-11, NEG-12, NEG-13, NEG-21, NEG-22 |  |
| I07 | ML-C07 | Strict event schema/proof/auth/sequence/revision/head; duplicates/conflicts/out-of-order/stale rejected; identical replay idempotent; propagation forbidden without policy. | POS-06, POS-17 | NEG-14, NEG-20 |  |
| I08 | ML-C08, ML-C13, ML-C14 | Append-only revisions/events; LifecycleContextV1 preserves 7-key context/plural maps/gate/security; drift_checked computed only from completed comparisons; missing context is explicit legacy/unknown; bridge forwards/binds; drift fails closed. | POS-07, POS-08, POS-11 | NEG-15, NEG-23, NEG-24 |  |
| I09 | ML-C02, ML-C06, ML-C15 | Explicit lineage; R4 cause matrix all cells PENDING_M1_OWNER and no M2 defaults; observed baseline only; auto_cascade=false not blanket allow. | POS-09 | NEG-16, NEG-22, NEG-26 |  |
| I10 | ML-C09, ML-C14 | Retrieval sees separated dimensions; ALLOW only with PRODUCTION/compat COMPLETE/ACTIVE/VALID/drift_checked/no hold/valid linearization; non-active/invalid/unknown/legacy denied; no hints on DENY/QUARANTINE. | POS-02, POS-10 | NEG-11, NEG-21, NEG-22 |  |
| I11 | ML-C09, ML-C16 | Unique linearization point; auth/version/content same snapshot; read-before-revoke in-flight ALLOW with metadata; revoke-at/before read point DENY; no check-then-use/stale hints. | POS-10, POS-11 | NEG-17, NEG-25 | CONC-01, CONC-02, CONC-03, CONC-04, CONC-05, CONC-06, CONC-07, CONC-08 |
| I12 | ML-C10, ML-C03, ML-C04 | Authority modes isolated; test/legacy/demo never production ALLOW; mixing/downgrade forbidden; test anchors only TEST_ONLY. | POS-12, POS-13 | NEG-04, NEG-18 |  |
| I13 | ML-C11 | Historical compatibility: no rewrite/backfill/promotion; LEGACY_READ_ONLY historical audit only, never new production ACTIVE; explicit compatibility state; no fabricated provenance. | POS-11, POS-13 | NEG-19, NEG-24 |  |
| I14 | ML-C12, ML-C14 | Fail-closed UNKNOWN/INVALID validation/context/kind; UNKNOWN/INVALID never lifecycle states; all reasons retained; precedence only lifecycle; decisions do not collapse. | POS-02, POS-14 | NEG-21, NEG-22 |  |
| I15 | ML-C06, ML-C03, ML-C15 | Revocation requires valid proof/auth/anchor; terminal/no reinstatement; no automatic child cascade; R4 pending; no unapproved policy behavior. | POS-17 | NEG-12, NEG-16, NEG-20, NEG-22, NEG-26 |  |
| I16 | ML-C01, ML-C02, ML-C03, ML-C04, ML-C05, ML-C06, ML-C07, ML-C08, ML-C09, ML-C10, ML-C11, ML-C12, ML-C13, ML-C14, ML-C15, ML-C16 | R1-R6 each mapped to clauses/invariants/error codes/tests; each invariant I01-I16 has >=1 positive and >=1 negative test; v1.2 is PROPOSED/FROZEN-FOR-REVIEW not M1 accepted/implemented/fixed. | POS-01, POS-09 | NEG-01, NEG-18 |  |

## 11. Error-code registry digest (authoritative for consistency check)

Registry count: **105** unique code keys; failure stages: object_identity, anchor, trust_root, ledger_binding, validity_time, lifecycle_context, lifecycle_event, lifecycle_state, retrieval, linearization, r4_policy, security_isolation, historical_compatibility, authority_mode, input_validation, contract_model. Semantics: Every contract code has exactly one reason_code (equal to the code) and one reason_family; every legacy/current code maps to exactly one contract code, never multiple conflicting reasons; registry keys are unique. Compute triggered = static ModelError literals in selftest + test_expected_error_codes + explicit auxiliary checker/test triggers; any registry code not triggered must be listed in defined_only_reserved with a written reason and M1 review; unclassified never-triggered codes fail the auxiliary registry gate.

Historical/current-code mapping (each legacy code maps to exactly one contract code; never multiple conflicting reasons):

- legacy invalid_lifecycle -> lifecycle_status_unknown
- legacy invalid_lifecycle_event -> lifecycle_event_invalid
- legacy duplicate_lifecycle_event -> lifecycle_event_duplicate
- legacy proof_hash_mismatch -> lifecycle_event_proof_invalid
- legacy memory_revoked -> memory_revoked
- legacy memory_quarantined -> security_isolation_hold
- legacy memory_expired -> memory_expired
- legacy memory_stale -> memory_stale
- legacy memory_not_active -> retrieval_not_authorized
- legacy ledger_anchor_required -> ledger_anchor_required
- legacy ledger_hash_mismatch -> ledger_hash_mismatch
- legacy skill_library_anchor_required -> library_anchor_required
- legacy snapshot_anchor_required -> snapshot_anchor_required
- legacy source_snapshot_anchor_required -> source_anchor_required
- legacy source_snapshot_mismatch -> anchor_subject_mismatch
- legacy snapshot_sha256_mismatch -> anchor_subject_mismatch
- legacy skill_library_sha256_mismatch -> anchor_subject_mismatch
- legacy child_expiry_exceeds_source -> child_expiry_exceeds_source
- legacy source_snapshot_not_active -> retrieval_not_authorized
- legacy invalid_context -> lifecycle_context_invalid

<!-- REGISTRY_DIGEST_START -->
- count=105
- legacy_mappings=20
- reserved_count=12
- unclassified_count=0
- legacy: invalid_lifecycle -> lifecycle_status_unknown
- legacy: invalid_lifecycle_event -> lifecycle_event_invalid
- legacy: duplicate_lifecycle_event -> lifecycle_event_duplicate
- legacy: proof_hash_mismatch -> lifecycle_event_proof_invalid
- legacy: memory_revoked -> memory_revoked
- legacy: memory_quarantined -> security_isolation_hold
- legacy: memory_expired -> memory_expired
- legacy: memory_stale -> memory_stale
- legacy: memory_not_active -> retrieval_not_authorized
- legacy: ledger_anchor_required -> ledger_anchor_required
- legacy: ledger_hash_mismatch -> ledger_hash_mismatch
- legacy: skill_library_anchor_required -> library_anchor_required
- legacy: snapshot_anchor_required -> snapshot_anchor_required
- legacy: source_snapshot_anchor_required -> source_anchor_required
- legacy: source_snapshot_mismatch -> anchor_subject_mismatch
- legacy: snapshot_sha256_mismatch -> anchor_subject_mismatch
- legacy: skill_library_sha256_mismatch -> anchor_subject_mismatch
- legacy: child_expiry_exceeds_source -> child_expiry_exceeds_source
- legacy: source_snapshot_not_active -> retrieval_not_authorized
- legacy: invalid_context -> lifecycle_context_invalid
- object_identity_invalid | stage=object_identity | reason_code=object_identity_invalid | reason_family=object_identity | stability=stable_v1_2 | reserved=false
- object_digest_mismatch | stage=object_identity | reason_code=object_digest_mismatch | reason_family=object_identity | stability=stable_v1_2 | reserved=false
- object_kind_mismatch | stage=object_identity | reason_code=object_kind_mismatch | reason_family=object_identity | stability=stable_v1_2 | reserved=false
- object_domain_mismatch | stage=object_identity | reason_code=object_domain_mismatch | reason_family=object_identity | stability=stable_v1_2 | reserved=false
- anchor_required | stage=anchor | reason_code=anchor_required | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_invalid | stage=anchor | reason_code=anchor_invalid | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_untrusted | stage=anchor | reason_code=anchor_untrusted | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_signature_invalid | stage=anchor | reason_code=anchor_signature_invalid | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_unknown_key | stage=anchor | reason_code=anchor_unknown_key | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_issuer_not_allowed | stage=anchor | reason_code=anchor_issuer_not_allowed | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_expired | stage=anchor | reason_code=anchor_expired | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_replayed | stage=anchor | reason_code=anchor_replayed | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_subject_mismatch | stage=anchor | reason_code=anchor_subject_mismatch | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_kind_mismatch | stage=anchor | reason_code=anchor_kind_mismatch | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_domain_mismatch | stage=anchor | reason_code=anchor_domain_mismatch | reason_family=anchor | stability=stable_v1_2 | reserved=false
- anchor_revision_mismatch | stage=anchor | reason_code=anchor_revision_mismatch | reason_family=anchor | stability=stable_v1_2 | reserved=false
- self_anchor_forbidden | stage=anchor | reason_code=self_anchor_forbidden | reason_family=anchor | stability=stable_v1_2 | reserved=false
- test_anchor_in_production | stage=authority_mode | reason_code=test_anchor_in_production | reason_family=authority_mode | stability=stable_v1_2 | reserved=false
- object_embedded_provenance_not_anchor | stage=object_identity | reason_code=object_embedded_provenance_not_anchor | reason_family=object_identity | stability=stable_v1_2 | reserved=false
- ledger_anchor_required | stage=ledger_binding | reason_code=ledger_anchor_required | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- ledger_hash_mismatch | stage=ledger_binding | reason_code=ledger_hash_mismatch | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- ledger_revision_mismatch | stage=ledger_binding | reason_code=ledger_revision_mismatch | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- ledger_anchor_untrusted | stage=ledger_binding | reason_code=ledger_anchor_untrusted | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- ledger_anchor_replayed | stage=ledger_binding | reason_code=ledger_anchor_replayed | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- snapshot_anchor_required | stage=ledger_binding | reason_code=snapshot_anchor_required | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- library_anchor_required | stage=ledger_binding | reason_code=library_anchor_required | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- source_anchor_required | stage=ledger_binding | reason_code=source_anchor_required | reason_family=ledger_binding | stability=stable_v1_2 | reserved=false
- trusted_clock_required | stage=validity_time | reason_code=trusted_clock_required | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- trusted_clock_unavailable | stage=validity_time | reason_code=trusted_clock_unavailable | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- trusted_clock_anomaly | stage=validity_time | reason_code=trusted_clock_anomaly | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- trusted_clock_rollback | stage=validity_time | reason_code=trusted_clock_rollback | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- caller_time_override_forbidden | stage=validity_time | reason_code=caller_time_override_forbidden | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- invalid_timestamp | stage=validity_time | reason_code=invalid_timestamp | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- time_skew_exceeded | stage=validity_time | reason_code=time_skew_exceeded | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- historical_time_cannot_restore_expired | stage=validity_time | reason_code=historical_time_cannot_restore_expired | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- validity_not_started | stage=validity_time | reason_code=validity_not_started | reason_family=validity_time | stability=stable_v1_2 | reserved=true
- memory_expired | stage=validity_time | reason_code=memory_expired | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- child_expiry_exceeds_source | stage=validity_time | reason_code=child_expiry_exceeds_source | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- child_expiry_invalid | stage=validity_time | reason_code=child_expiry_invalid | reason_family=validity_time | stability=stable_v1_2 | reserved=false
- memory_revoked | stage=lifecycle_state | reason_code=memory_revoked | reason_family=lifecycle_state | stability=stable_v1_2 | reserved=false
- memory_quarantined | stage=security_isolation | reason_code=memory_quarantined | reason_family=security_isolation | stability=stable_v1_2 | reserved=true
- memory_stale | stage=retrieval | reason_code=memory_stale | reason_family=retrieval | stability=stable_v1_2 | reserved=false
- memory_not_active | stage=retrieval | reason_code=memory_not_active | reason_family=retrieval | stability=stable_v1_2 | reserved=true
- state_transition_forbidden | stage=lifecycle_state | reason_code=state_transition_forbidden | reason_family=lifecycle_state | stability=stable_v1_2 | reserved=false
- state_transition_terminal | stage=lifecycle_state | reason_code=state_transition_terminal | reason_family=lifecycle_state | stability=stable_v1_2 | reserved=false
- lifecycle_status_unknown | stage=lifecycle_state | reason_code=lifecycle_status_unknown | reason_family=lifecycle_state | stability=stable_v1_2 | reserved=false
- invalid_lifecycle | stage=lifecycle_state | reason_code=invalid_lifecycle | reason_family=lifecycle_state | stability=stable_v1_2 | reserved=false
- lifecycle_event_invalid | stage=lifecycle_event | reason_code=lifecycle_event_invalid | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_duplicate | stage=lifecycle_event | reason_code=lifecycle_event_duplicate | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=true
- lifecycle_event_conflict | stage=lifecycle_event | reason_code=lifecycle_event_conflict | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_out_of_order | stage=lifecycle_event | reason_code=lifecycle_event_out_of_order | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_stale | stage=lifecycle_event | reason_code=lifecycle_event_stale | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_head_mismatch | stage=lifecycle_event | reason_code=lifecycle_event_head_mismatch | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_revision_mismatch | stage=lifecycle_event | reason_code=lifecycle_event_revision_mismatch | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_proof_invalid | stage=lifecycle_event | reason_code=lifecycle_event_proof_invalid | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_unauthorized | stage=lifecycle_event | reason_code=lifecycle_event_unauthorized | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_propagation_forbidden | stage=lifecycle_event | reason_code=lifecycle_event_propagation_forbidden | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=false
- lifecycle_event_replay_idempotent | stage=lifecycle_event | reason_code=lifecycle_event_replay_idempotent | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=true
- lifecycle_event_terminal_target | stage=lifecycle_event | reason_code=lifecycle_event_terminal_target | reason_family=lifecycle_event | stability=stable_v1_2 | reserved=true
- lifecycle_context_missing | stage=lifecycle_context | reason_code=lifecycle_context_missing | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_context_invalid | stage=lifecycle_context | reason_code=lifecycle_context_invalid | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_revision_mismatch | stage=lifecycle_context | reason_code=lifecycle_revision_mismatch | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=true
- lifecycle_drift_detected | stage=lifecycle_context | reason_code=lifecycle_drift_detected | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_ledger_id_mismatch | stage=lifecycle_context | reason_code=lifecycle_ledger_id_mismatch | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_ledger_revision_mismatch | stage=lifecycle_context | reason_code=lifecycle_ledger_revision_mismatch | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_drift_not_checked | stage=lifecycle_context | reason_code=lifecycle_drift_not_checked | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- parent_child_policy_undecided | stage=r4_policy | reason_code=parent_child_policy_undecided | reason_family=r4_policy | stability=stable_v1_2 | reserved=false
- parent_revoked_new_child_forbidden | stage=r4_policy | reason_code=parent_revoked_new_child_forbidden | reason_family=r4_policy | stability=stable_v1_2 | reserved=true
- parent_revoked_existing_child_policy | stage=r4_policy | reason_code=parent_revoked_existing_child_policy | reason_family=r4_policy | stability=stable_v1_2 | reserved=true
- auto_cascade_forbidden | stage=r4_policy | reason_code=auto_cascade_forbidden | reason_family=r4_policy | stability=stable_v1_2 | reserved=false
- propagation_without_policy_forbidden | stage=r4_policy | reason_code=propagation_without_policy_forbidden | reason_family=r4_policy | stability=stable_v1_2 | reserved=false
- parent_anchor_required | stage=r4_policy | reason_code=parent_anchor_required | reason_family=r4_policy | stability=stable_v1_2 | reserved=true
- retrieval_not_authorized | stage=retrieval | reason_code=retrieval_not_authorized | reason_family=retrieval | stability=stable_v1_2 | reserved=false
- retrieval_stale_state | stage=retrieval | reason_code=retrieval_stale_state | reason_family=retrieval | stability=stable_v1_2 | reserved=true
- retrieval_revoked_state | stage=retrieval | reason_code=retrieval_revoked_state | reason_family=retrieval | stability=stable_v1_2 | reserved=false
- retrieval_context_mismatch | stage=retrieval | reason_code=retrieval_context_mismatch | reason_family=retrieval | stability=stable_v1_2 | reserved=true
- linearization_conflict_fail_closed | stage=linearization | reason_code=linearization_conflict_fail_closed | reason_family=linearization | stability=stable_v1_2 | reserved=false
- linearization_retry_exhausted | stage=linearization | reason_code=linearization_retry_exhausted | reason_family=linearization | stability=stable_v1_2 | reserved=false
- lock_timeout | stage=linearization | reason_code=lock_timeout | reason_family=linearization | stability=stable_v1_2 | reserved=false
- deadlock_detected | stage=linearization | reason_code=deadlock_detected | reason_family=linearization | stability=stable_v1_2 | reserved=false
- stale_read_forbidden | stage=linearization | reason_code=stale_read_forbidden | reason_family=linearization | stability=stable_v1_2 | reserved=false
- check_then_use_forbidden | stage=linearization | reason_code=check_then_use_forbidden | reason_family=linearization | stability=stable_v1_2 | reserved=false
- linearization_metadata_required | stage=linearization | reason_code=linearization_metadata_required | reason_family=linearization | stability=stable_v1_2 | reserved=false
- historical_evidence_rewrite_forbidden | stage=historical_compatibility | reason_code=historical_evidence_rewrite_forbidden | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- legacy_read_only_no_production_authority | stage=historical_compatibility | reason_code=legacy_read_only_no_production_authority | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- legacy_upgrade_requires_new_envelope | stage=historical_compatibility | reason_code=legacy_upgrade_requires_new_envelope | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- backfill_forbidden | stage=historical_compatibility | reason_code=backfill_forbidden | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- legacy_event_requires_context | stage=historical_compatibility | reason_code=legacy_event_requires_context | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- mixed_authority_modes_forbidden | stage=authority_mode | reason_code=mixed_authority_modes_forbidden | reason_family=authority_mode | stability=stable_v1_2 | reserved=false
- production_authority_forbidden | stage=authority_mode | reason_code=production_authority_forbidden | reason_family=authority_mode | stability=stable_v1_2 | reserved=false
- contract_violation | stage=contract_model | reason_code=contract_violation | reason_family=contract_model | stability=stable_v1_2 | reserved=false
- invalid_contract_state | stage=contract_model | reason_code=invalid_contract_state | reason_family=contract_model | stability=stable_v1_2 | reserved=false
- lifecycle_context_bridge_not_forwarded | stage=lifecycle_context | reason_code=lifecycle_context_bridge_not_forwarded | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_context_incomplete | stage=lifecycle_context | reason_code=lifecycle_context_incomplete | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- lifecycle_context_mapping_conflict | stage=lifecycle_context | reason_code=lifecycle_context_mapping_conflict | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- invalid_field | stage=input_validation | reason_code=invalid_field | reason_family=input_validation | stability=stable_v1_2 | reserved=false
- security_isolation_hold | stage=security_isolation | reason_code=security_isolation_hold | reason_family=security_isolation | stability=stable_v1_2 | reserved=false
- trust_root_required | stage=trust_root | reason_code=trust_root_required | reason_family=trust_root | stability=stable_v1_2 | reserved=false
- trust_root_unavailable | stage=trust_root | reason_code=trust_root_unavailable | reason_family=trust_root | stability=stable_v1_2 | reserved=false
- trust_root_rejected | stage=trust_root | reason_code=trust_root_rejected | reason_family=trust_root | stability=stable_v1_2 | reserved=false
- legacy_compatibility_unknown | stage=historical_compatibility | reason_code=legacy_compatibility_unknown | reason_family=historical_compatibility | stability=stable_v1_2 | reserved=false
- caller_drift_claim_forbidden | stage=lifecycle_context | reason_code=caller_drift_claim_forbidden | reason_family=lifecycle_context | stability=stable_v1_2 | reserved=false
- snapshot_binding_mismatch | stage=linearization | reason_code=snapshot_binding_mismatch | reason_family=linearization | stability=stable_v1_2 | reserved=false
- revocation_epoch_mismatch | stage=linearization | reason_code=revocation_epoch_mismatch | reason_family=linearization | stability=stable_v1_2 | reserved=false
- validation_not_completed | stage=retrieval | reason_code=validation_not_completed | reason_family=retrieval | stability=stable_v1_2 | reserved=false
<!-- REGISTRY_DIGEST_END -->

Reserved defined-but-never-triggered codes (explicitly classified, pending M1 review; auxiliary gate passes only because each is classified):

- lifecycle_event_duplicate: Reserved event-layer code; model idempotent replay returns outcome idempotent_replay and conflicting replay raises lifecycle_event_conflict; duplicate distinct event not separately modeled (M1 review to approve/remove).
- lifecycle_event_replay_idempotent: Reserved outcome/status code (not an error); model represents identical replay as non-error idempotent_replay outcome; M1 review to approve as outcome token.
- lifecycle_event_terminal_target: Reserved event-layer code; model terminal transition raises state_transition_terminal; M1 review to approve/remove.
- lifecycle_revision_mismatch: Reserved revision-context alias; model distinguishes lifecycle_ledger_revision_mismatch and lifecycle_event_revision_mismatch; M1 review to approve/remove.
- memory_not_active: Reserved legacy generic retrieval alias; v1.2 uses lifecycle-specific memory_stale/memory_expired/memory_revoked and retrieval_not_authorized; historical mapping maps memory_not_active -> retrieval_not_authorized.
- memory_quarantined: Reserved legacy quarantine status alias; v1.2 maps legacy quarantined -> security_isolation_hold/retrieval_decision QUARANTINE, not lifecycle state.
- parent_anchor_required: Reserved R4 propagation/revocation policy code; all R4 cells pending M1/Owner; no propagation implementation; M1 decision required.
- parent_revoked_existing_child_policy: Reserved R4 policy code for existing-child policy; v1.2 uses parent_child_policy_undecided until M1/Owner decides all cells.
- parent_revoked_new_child_forbidden: Reserved R4 observed-baseline policy code; v1.2 treats new-child behavior as pending M1/Owner and raises parent_child_policy_undecided; M1 decision required.
- retrieval_context_mismatch: Reserved retrieval context alias; v1.2 uses lifecycle_* context/drift codes and snapshot_binding_mismatch; M1 review to approve/remove.
- retrieval_stale_state: Reserved legacy retrieval state alias; v1.2 uses memory_stale/retrieval_not_authorized; M1 review to approve/remove.
- validity_not_started: Reserved validity alias; v1.2 evaluate_validity models trusted_now < created_at as time_skew_exceeded; M1 review to approve/remove or separate code.

## 12. v1.2 changes from v1.1

<!-- CHANGE_DIGEST_START -->
- C1: Separated dimensions
- C2: R4 cause-sensitive pending matrix
- C3: R5 testable linearization semantics
- C4: R6 exact rules
- C5: Error registry completeness
- C6: Invariant-to-test mapping + consistency checker
- C7: Score/auxiliary gate clarification
<!-- CHANGE_DIGEST_END -->

- **C1 — Separated dimensions:** lifecycle_state, validation_status, retrieval_decision, reason_codes are orthogonal; UNKNOWN/INVALID (and QUARANTINED) are not lifecycle states; lifecycle precedence never collapses validation/decision; all causes retained.
- **C2 — R4 cause-sensitive pending matrix:** Six cause rows by three propagation columns (state, retrieval authorization, provenance risk); all 18 cells PENDING_M1_OWNER; no M2 defaults; current per-document behavior pinned only as observed baseline, not production policy; auto_cascade=false is not blanket allow.
- **C3 — R5 testable linearization semantics:** Unique linearization point; authorization+version+content bound to same snapshot/epoch; in-flight reads classified by linearization vs revocation commit; lifecycle_version/revocation_epoch/snapshot metadata; mechanism options pending M1; failure/retry rules; concurrency tests.
- **C4 — R6 exact rules:** Missing context => explicit LEGACY_READ_ONLY/UNKNOWN compatibility state, no fabricated provenance, historical read only, never new production ACTIVE; drift_checked true only when required comparisons actually complete (caller declaration ignored/rejected); plural/singular conflicts fail closed, original 7 keys/gate/security never silently dropped; four bridge paths forward/require/bind.
- **C5 — Error registry completeness:** Structured registry with unique code keys, failure-stage, single reason_code/stability, legacy mapping, defined-but-never-triggered detection, reserved classification; auxiliary registry gate; selftest scored count clarified (v1.1 47+16=63; v1.2 51+16=67).
- **C6 — Invariant-to-test mapping + consistency checker:** I01-I16 each mapped to >=1 positive and >=1 negative test; added missing positive/negative tests; contract_consistency_check_v1_2 checks MD vs JSON clauses/invariants/tests/error registry/R1-R6 mapping/v1.2 changes.
- **C7 — Score/auxiliary gate clarification:** Scored checks = model tests + invariants only; registry validation and consistency checker are auxiliary gates, never counted as scored checks; v1.1 registry validation was never a 64th scored check.

## 13. Verification scope, counts, and nonclaims

Counts: 51 model tests + 16 invariants = 67 scored checks. v1.1 count clarification: v1.1 had 47 model tests + 16 invariants = 63 scored checks; its registry validation was an auxiliary gate, not a 64th scored check.

<!-- COUNT_DIGEST_START -->
- scored_checks=67
- model_tests=51
- invariants=16
- positive=17
- negative=26
- concurrency=8
- registry_gate=auxiliary_not_scored
- consistency_check=auxiliary_not_scored
<!-- COUNT_DIGEST_END -->

Run commands (from root or round-c directory; all five v1.2 files plus copies are byte-identical in both locations):

- python3 contract_model_selftest_v1_2.py — **CONTRACT MODEL SELFTEST ONLY**; expected output 51/51 model tests (positive 17/17, negative 26/26, concurrency 8/8), 16/16 invariants, total 67/67 scored checks; registry validation printed separately as an **AUXILIARY GATE (NOT scored)**; NOT production validation/fix/M1 acceptance.
- python3 contract_consistency_check_v1_2.py — **CONTRACT CONSISTENCY CHECK ONLY (auxiliary, not scored)**; compares this Markdown against memory_lifecycle_contract_v1_2.json for headers/clauses/invariants/tests/error registry/R1-R6 mapping/v1.2 changes/counts.

Observed selftest result during preparation: 51/51 model tests, 16/16 invariants, 67/67 scored checks, 0 failed; auxiliary registry gate: codes=105, static_literals=79, triggered=93, defined_but_never_triggered=12 (all classified reserved), unclassified=0, PASS. The consistency checker result is recorded in ROUND47_CONTRACT_ADVERSARIAL_REVIEW.md and the final handoff.

### Nonclaims
- Contract v1.2 is PROPOSED/FROZEN-FOR-REVIEW CANDIDATE, not M1 accepted/implemented/production validation; selftest/consistency results are model/document-only and are not a production fix or acceptance.
- R1-R6 remain OPEN; no closure/full lifecycle/trust-root coverage; no merge/self-approval; no D-03 reliance; no Owner/M4 authorization or M4 writes.
- No repo code/tests/PR/branch/GitHub changes; only the assigned v1.2 files and copies under round-2027-01-01-c were written; v1.1 files remain untouched.
- No V2 READY, four-arm GO, D1-D12 signing, P0-09/Linux/Operational/Trust Root/Release/Phase-2/3 completion, or clean-Guest claim.
