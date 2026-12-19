# P0 GUI/CLI Four-Surface Parity and Negative Audit (PRE-MERGE)

**Status: DRAFT PRE-MERGE audit (docs-only). Audited open PR heads, not merged final heads; final merged-head rerun remains EVIDENCE_PENDING. No production code is changed in this PR.**

- Audit date: 2026-12-18 (Asia/Singapore).
- PRE-MERGE stage 1 scope: open stack #358 -> #359 -> #367 -> (#368, #369). Current captured heads: #358 70d72272504aba58641f79a7f61051d96ba1366f, #359 c97884d73d741bb0553fe76a15e6419c1422bcf1, #367 e08542c085e0c017b34ebc8de56dd0fab29d4d7d, #368 20093c6352ea90b6e561ebfca6f2050b2f8906fe, #369 9cba38499ee648facd645d9b74ebaca5fdd9b8aa. All open/unmerged at capture; no current-head APPROVED; CI modules/test green at capture; #368 and #369 are sibling PRs on #367, not yet in one tree.
- Stage 2 (final) requires stack merge/rebase, full-app + CLI + four-surface tests on the merged main head, final CI/review/approval; not yet available.
- Test worktrees: #368 stack (/tmp/bdre-p0-cas-gui at 20093c63), #369 stack (/tmp/bdre-p0-cli at 9cba3849). No ELF execution, no artifact mutation.

## 1. Independent verification run

On #368 head 20093c63:
    pytest -q tests/app/test_read_only_boundary.py tests/app/test_verified_outcome_cas_revalidation.py tests/app/test_p0_four_surface_audit.py
Result: 33 passed, 1 warning in 34.18s.

On #369 head 9cba3849:
    pytest -q tests/jobs/test_outcome_evidence_cli.py tests/jobs/test_outcome_integrity.py
Result: 27 passed in 6.60s.

Probe (CLI, #369, EvidenceBundle bound to another job):
    bundle.job_id changed to tsk_ffffffffffffffff, outcome evidence hash rebound, artifacts written under original job id
    outcome-inspect  -> status invalid, errors ['evidence_bundle_job_mismatch']
    evidence-inspect -> status invalid, errors ['evidence_bundle_job_mismatch']

## 2. Four surfaces

### S1 Jobs/Service single entry - PASS (pre-merge)
- tests/app/test_read_only_boundary.py::test_gui_data_layer_has_no_pipeline_or_network_imports passes; app/*.py has no direct pipeline imports except approved public CLI string tokens (app/workspaces.py uses subprocess python -m pipeline.jobs; strategy authoring CLI token); grep confirms no direct pipeline imports in app.
- tests/app/test_p0_four_surface_audit.py::test_architecture_gui_boundaries_and_no_verdict_write and four-surface flows exercise public upload/Jobs/authoring CLIs; legacy route separation covered by #358/#359 and audit tests.
- Caveats: #358/#359 pending merge; legacy GUI live route retirement not yet in merged main.

### S2 CLI - PASS (pre-merge)
- #369 11 CLI tests cover outcome-inspect/outcome-validate/evidence-inspect/evidence-validate: valid, non-verified structural validity, missing, incomplete (bundle missing; bundle without outcome), candidate replaced, internal contract mismatch, verifier-record mismatch, non-legacy capability mismatch, malformed-request exit 2, path traversal/symlink escape rejection, IO errors reported invalid not missing, all four commands leave artifacts byte-identical.
- Status vocabulary valid|invalid|incomplete|missing is explicit; valid is structurally/binding valid, not verifier re-execution; inspect exit 0 for valid/invalid/incomplete/missing; validate exit 0 only valid; invalid request exit 2. Docs/jobs/outcome-evidence-cli.md records this.
- No CLI command generates Verified, executes verifier, writes artifacts or repairs evidence; #369 reuses #367 inspect_verified_outcome_integrity.

### S3 GUI - PASS with coverage gap G-1 (pre-merge)
- #368 12 CAS tests cover matching CAS preserves verified; missing/replaced candidate; missing/mismatched manifest; evidence bundle/contract/capability mismatch; nonlegacy null capability; integrity CLI unavailable; malformed/incomplete CLI JSON x4; non-verified not_applicable; outcome bytes unchanged; DOM no verified label on downgrade.
- Four-surface tests (20 in #368) cover B6/B7: missing/invalid/tampered oracle, missing capability/binding mismatch, missing proof, stale approval, candidate/manifest/contract/admission mismatch, tampered verdict, missing evidence bundle/release envelope, GUI verified label only for verified claim, architecture boundaries.
- G-1: no dedicated GUI regression test for EvidenceBundle bound to another job id. Shared logic exists (#368 calls #367 inspect-outcome; CLI probe above returns invalid evidence_bundle_job_mismatch; GUI downgrades whatever inspect-outcome reports), but a dedicated GUI/DOM test is missing; recommend adding in final merged-head audit or a small test PR. Not a demonstrated bypass.

### S4 Persisted artifacts/claims - PASS for covered cases; G-2/G-3/G-4 open
- Candidate replaced but old Outcome present: #368 test_replaced_candidate_artifact_downgrades; #369 test_candidate_replaced_and_binding_mismatches_are_invalid; #367 candidate tests. PASS.
- EvidenceBundle missing/corrupt/hash mismatch/bound other job: #367/#368/#369 missing/schema/hash/internal mismatch tests; other-job CLI probe invalid; GUI shared path + G-1 coverage gap. PASS with G-1.
- Outcome vs Manifest/Contract/CaseSet/Candidate inconsistency: #367 tests (manifest candidate mismatch, contract/case-set bindings); #368 missing/mismatched manifest, contract/capability mismatch; #369 internal contract/verifier mismatch. PASS.
- Legacy null capability not strict S1 mapping: #367 test_legacy_null_capability_requires_s1_mapped_marker + legacy source missing/tampered/hash/binding tests (requires actual schema-valid S1 artifact bound to outcome); #368 nonlegacy null capability downgrades; #369 nonlegacy capability invalid. PASS; legacy policy M1 decision remains G-4.
- Oracle expired/missing/uncertain: missing/invalid/tampered oracle covered by four-surface B7 tests; OracleProfileV1 has no expiry/valid_until field (schema check in test_b7_expired_oracle_model_gap_and_expiry_analogues_fail_closed); closest expiry controls (capability valid_until, guest attestation expires_at) fail closed. G-2: persisted expired-oracle four-surface scenario is not representable; M1 Oracle expiry policy pending.
- CLI malformed result/missing fields/nonzero exit: #368 test_malformed_incomplete_integrity_cli_output_fails_closed (4 parametrized malformed/incomplete/contradictory results) + integrity CLI unavailable fail closed; #369 invalid-request exit 2 / missing/incomplete/invalid statuses. PASS.
- GUI verified vs persisted evidence: #368 DOM assertions + outcome bytes unchanged; four-surface verified label only when claim.status verified; GUI does not compute Verified. PASS.
- Read/check/validate must not modify artifacts: #369 test_all_four_commands_leave_artifacts_byte_identical covers all four commands; #368 tests assert outcome bytes unchanged; #367 asserts outcome unchanged; app GET read-only boundary. PASS.

## 3. Findings / gaps / status

| ID | Item | Status | Note |
|---|---|---|---|
| G-1 | Dedicated GUI test for EvidenceBundle bound to other Job | GAP (coverage, not bypass) | Shared integrity check + CLI probe invalid; add GUI regression at final merged-head audit or small test PR. |
| G-2 | Persisted expired Oracle four-surface scenario | BLOCKED / GAP (policy) | OracleProfileV1 has no expiry field; expiry analogues (capability/attestation) fail closed; M1 Oracle expiry policy pending. Do not invent expiry fields or mark PASS. |
| G-3 | Final merged-head parity | EVIDENCE_PENDING | #368/#369 are sibling PRs on #367; no single tree contains both + #358/#359; final stack merge/rebase + full tests/CI + four-surface rerun required after approvals. |
| G-4 | Legacy null-capability policy | BLOCKED pending M1 | Strict S1 mapped + authentic source record now required; legacy policy decision remains M1. |
| G-5 | accepted/valid != verified | PASS (documented+tested) | GUI/CLI never upgrade valid/accepted/integrity-valid to verified; verified only when persisted claim verified and integrity passes. |

## 4. Conclusion

- Pre-merge audit: covered negative scenarios have reproducible tests/probes; no demonstrated GUI/CLI bypass, no false verified/SUPPORTED display, no artifact mutation, no verifier re-execution, no Verified generation by GUI/CLI. Tests/evidence are against open heads 20093c63 (#368) and 9cba3849 (#369), not merged final heads.
- GAPS: G-1 coverage; G-2 Oracle expiry policy; G-3 final merged-head parity; G-4 legacy policy. None are marked PASS.
- No production code change in this PR; if a defect is found later, open a minimal fix PR separately. M2 does not self-approve/merge.


## Update 2026-12-19 (main 7fce8673; PRE-MERGE evidence retained)

- Base updated to main 7fce8673 (merge commit e6d83e39); #358/#359 are merged; D1-D3 formally DECIDED by M1 2026-12-18 (30 record); D4 PENDING_FORMAL_M1_D4; R1 OPEN. Original pre-merge audit snapshots above remain historical, not final.
- Current stack heads: #367 308de64392ce071582711c7994c999216934a0f8 (updated to main; CI green; 0 approvals); #368 d5e7955353d8a1e8bd3181460bd3fc57e8e7c0a1 (head d5e79553; base #367 branch; CI green; 0 approvals; dedicated G-1 GUI job-mismatch/EvidenceBundle regression added); #369 9cba3849 (base #367 branch; CI green; 0 approvals). #367/#368/#369 remain unmerged; G-3 final unified-main parity still EVIDENCE_PENDING.
- G-1: dedicated GUI regression test added in #368 (EvidenceBundle bound to another Job; assertions claim_preserved=False, verifier_executed=False, outcome_mutated=False); still requires unified-main rerun after merge. Not final PASS until then.
- G-2: D3 decided by M1 2026-12-18: Oracle authority only declared criterion/profile; M3 verifier sole final claim writer; expired/invalid Oracle -> ORACLE_INVALID/NEEDS_REQUIREMENTS, never Verified; OracleProfileV1 currently has no expiry/valid_until field; expiry/revocation implementation and ADR/interface policy remain follow-up PRs. G-2 is a documented limitation/implementation follow-up, not an invented expiry PASS.
- G-3: pending #367->#368/#369 merge and unified-main four-surface rerun (API/persisted/GUI/CLI same facts; no stale base CI).
- G-4: legacy null-capability policy remains PENDING_FORMAL_M1_D4; M2 does not accept legacy risk; strict S1 mapped/authentic source requirements retained.
- No production code changed; #382 remains PRE-MERGE audit, not final unified-main audit. P0 OPEN; Release NOT_REQUESTED; no production Verified/Release claim.

## Update 2026-12-19 22:15 SGT (main d38101c3; #369 refreshed; PRE-MERGE)

- Current base main: d38101c3eda150b9cc1800cf271c626cdcb215e5 (2026-12-19 20:10:46 SGT). Already merged since the earlier audit: #367 (c8ca56e7c4 -> b81190d9da), #368 (6301f0ad67 -> 79d30b26cf), #404 (d5d1af854c -> 8b52c8c810), #400 (b92fbbe2bf -> d38101c3ed). #369 remains OPEN: head 47dd469f373e8c74789ecf9ec6c548d853ed24df, base d38101c3, only 4 module:jobs files; exact-head test/modules success; reviews empty; M1 Phase 3 review pending; not merged.
- Verification on current main + refreshed #369 integration tree (local pr369-refresh at 47dd469f): targeted four-surface suite (tests/app/test_read_only_boundary.py, test_verified_outcome_cas_revalidation.py, test_p0_four_surface_audit.py, test_unified_workspaces.py, tests/jobs/test_outcome_evidence_cli.py, test_outcome_integrity.py) passed (exit 0); full host suite 2448 passed, 6 skipped, 23 deselected, 123 subtests passed (exit 0); ruff All checks passed; check_modules/check_import_boundaries OK. Local environment, not CI.
- G-1: dedicated GUI job-mismatch regression exists after #368 merge (EvidenceBundle bound to another Job; fail-closed downgrade); final unified-main rerun still required; not final PASS.
- G-2: OracleProfileV1 still has no expiry/valid_until field; D3/M1 Oracle policy and implementation follow-up remain; not PASS.
- G-3: #367/#368/#400 merged; #369 not yet approved/merged; final unified-main four-surface parity remains EVIDENCE_PENDING.
- G-4: legacy null-capability policy remains PENDING_FORMAL_M1_D4; not PASS.
- #404 retrospective audit remains BLOCKED pending an unconflicted authorized decision (M1 disclosure comment 7868177154); #404 not a repair precedent. #402/#403 not merged; #398/#399 old-plan artifacts; #384-#391 remain red/unapproved; #355 remains OPEN; M3 independent verification still HELD.
- This PR remains a PRE-MERGE audit (docs-only). It does not close #355, does not replace final merged-head audit, and does not change P0/Gate/Release status. P0 OPEN; Gate A-E OPEN; Release NOT_REQUESTED.

## Update 2026-12-19 22:40 SGT (main d38101c3; #369 M1 APPROVED, NOT MERGED; PRE-MERGE)

- M1 (@leesirleesirlee-star) submitted independent formal APPROVED for #369 exact Head 47dd469f373e8c74789ecf9ec6c548d853ed24df at 2026-12-19T14:37:29Z (review id 6424231281); exact-head test/modules success; 4 module:jobs files only. M4 also has an APPROVED on that head, recorded as a GitHub fact only (not the P0 approval path under the 2026-12-19 two-person boundary).
- #369 is APPROVED but NOT MERGED. M1 comment 7868950632 (22:39 SGT) states M1 does not merge; the approval is not merge authorization or task acceptance; merge permission/required procedure is pending. Any new commit/rebase/Base change voids the approval. Main revalidation has not been done.
- Therefore G-3 final merged-head parity remains EVIDENCE_PENDING; #355 remains OPEN. This document remains a PRE-MERGE audit and does not replace the final merged-head rerun after #369 (or any other P0 PR) is merged.
- G-1: dedicated GUI job-mismatch regression exists after #368; final merged-head rerun still required; not final PASS.
- G-2: OracleProfileV1 has no expiry/valid_until; M1 Oracle policy/implementation decision remains; not PASS.
- G-4: legacy null-capability policy remains pending M1; not PASS.
- Two-person boundary (2026-12-19 user correction; revised ADR-0019 PR #405 head 0f7186d2): P/M2 is the sole P0 implementer; M1 is the sole P0 technical reviewer, existing Code Owner approver and internal P0 acceptance authority; M3/M4/M5 have no P0 duties. The Independent Verifier remains a mandatory independent software component; no M3 human participation is required and no third-party human audit is claimed.
- #405 (ADR-0019) remains PROPOSED/BLOCKED/NOT EFFECTIVE; project-owner written authorization is pending; M1 has not approved #405. #404 audit remains BLOCKED. This PR authorizes no merge, no cross-module write, and no production/Release claim.
- M1 requested this audit-fact update (comment 7868961542, 22:39:51 SGT); the prior 22:15 update remains above; current #369 Head 47dd469f is approved but not merged; any later change requires fresh facts/CI/review. Request M1 docs review of this updated #382 head; no merge requested.

## Update 2026-12-19 23:55 SGT (main d38101c3; M1 G-2/G-4 and P0-4 decisions; PRE-MERGE)

- **G-2 decision (M1 comment 7869602331, 2026-12-19T15:23:57Z on #355):** current OracleProfileV1 has no valid_until/expiry/revocation field. For the current non-production P0 scope only, M1 formally accepts this as **DEFERRED_WITH_RESIDUAL**, not PASS; no persisted-oracle expiry/revocation claim is permitted. Existing fail-closed semantics remain: missing/invalid/unsupported OracleProfile or OracleValidationRecord -> ORACLE_INVALID/NEEDS_REQUIREMENTS (never Verified); a valid Oracle alone is not Candidate Verified. Production requirement: before any production Verified/Release/Gate-D production claim, a versioned Oracle schema/policy with explicit issuer/version/issued_at/valid_until and revocation semantics, bound to Job/Contract/CaseSet, enforced consistently by service, verifier, GUI and CLI with expired/revoked/invalid negative tests; no runtime-invented expiry; no silent reuse of OracleProfileV1 as production evidence. Production scope remains BLOCKED.
- **G-4 decision (same M1 comment):** M1 accepts only the narrow legacy S1 compatibility exception already implemented by #367: null capability is allowed only for a legacy S1 mapped, verified Outcome whose actual immutable var/artifacts/<job_id>/s1-execution-result.json source exists, satisfies the S1 schema, hashes to mapped_from.source_sha256, matches job/original/candidate/manifest/contract/case-set/strategy/agent proof bindings and has non-empty verified scope. Missing, tampered, unsupported or unauthentic provenance is invalid. Non-legacy null capability is always fail-closed; runtime_mitigation null is not a legacy exception. This exception is for current non-production P0 historical evidence only; general upload/repair, production paths, production Verified and Release must never create or accept null-capability outcomes; no new legacy null-capability producers may be added. **Migration stop (unambiguous cutoff):** exception ends at the earlier of formal P0 acceptance or **2026-12-31 23:59:59 SGT**. The cutoff instant `2026-12-31 23:59:59 SGT` itself is rejected; the last allowed instant is `2026-12-31 23:59:58 SGT`. If formal P0 acceptance occurs at an earlier instant, the exception closes immediately at that instant. At/after the stop, new verification/acceptance must reject null capability; historical null-capability records may remain read-only archive only, never production Verified evidence. G-4 becomes **DECIDED / accepted residual only within that scope**, not a general PASS.
- **P0-4 decision (M1 comment 7869616687, 2026-12-19T15:24:59Z on #353):** default Live-AI authoring across seven fixtures, provider metadata/provenance capture, GitHub-default cloud execution and GUI plan_origin=live_model product path are **DEFERRED_WITH_ACCEPTANCE / RESIDUAL_OPEN** for current non-production P0 (D4 countersign extent); this is not PASS and not P0-4 closure. Non-waivable red lines remain MUST; existing PRs #360/#361/#364/#366/#370/#371/#373 are not merge candidates and not required to be rebuilt under deferred scope; #360 7/7 cloud evidence is controlled historical evidence only; reopen trigger applies.
- **G-1:** dedicated GUI job-mismatch regression exists after #368; final unified-main rerun still required; not final PASS.
- **G-2:** DEFERRED_WITH_RESIDUAL (non-production P0 only); not PASS; production BLOCKED.
- **G-3:** #369 APPROVED (review 6424231281 @ 47dd469f) but NOT MERGED; final unified-main four-surface parity remains EVIDENCE_PENDING.
- **G-4:** DECIDED / accepted residual only within strict legacy scope and sunset; not general PASS; production never null.
- **#369:** M1 APPROVED, exact-head test/modules success, threads 0; M1 does not merge; project-owner merge authorization/required procedure pending; main revalidation not done.
- **#382:** this new Head supersedes the fba690ee snapshot (which remains M1-approved only as the prior PRE-MERGE snapshot); M1 re-review is requested for this exact Head. #355 remains OPEN; P0/Gate/Release unchanged.
- Two-person boundary unchanged: P implements; M1 sole P0 technical reviewer/existing Code Owner approver/internal acceptance; M3/M4/M5 no P0 duties; Independent Verifier software independence; no third-party human audit claimed.

## Update 2026-12-20 (post-merge facts; main babc9486; PRE-MERGE audit)

- Merged in main after the prior snapshot: #369 via squash `429e403b64a0f3c113d925cd86545d1404783d68`; #407 via squash `156a0ebcc9ef38aca34f181d6971ef9cf737c506`; #408 via squash `babc9486c1450b9eaeb161967899f6fcc28e19dd`. #355 remains OPEN; FINAL merged-main acceptance is still pending.
- #407 (GUI-only test migration) is merged; the Jobs-only `module:jobs` PR is the next split step after GUI merge, not yet created.
- #408 G-4 cutoff enforcement is now in main; formal persisted `P0AcceptanceEvent` and GUI display remain residual follow-ups. The cutoff instant `2026-12-31 23:59:59 SGT` is rejected, the last allowed instant is `23:59:58 SGT`, and earlier formal P0 acceptance closes the exception immediately.
- #382 remains a PRE-MERGE docs-only audit. This update does not claim #355 closure, Gate D production PASS, Oracle expiry implemented, or G-4 general PASS.

