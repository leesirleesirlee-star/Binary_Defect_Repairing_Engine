# P0 M1 Review Package (DRAFT - NOT FROZEN, NOT YET READY FOR APPROVAL)

**Status: DRAFT pre-approval package. Do not treat this as a request to approve or merge. Heads/CI in 12-governance-baseline.json and this file must be re-captured and frozen after all pre-approval work packages finish; any push invalidates current-head approvals.**

## 1. Executive summary

- Current PR dependency, merge order, CI/approval, M1 decision and historical-evidence index: **19-current-pr-dependency-and-approval-matrix.md** (single source; refresh/freeze again before approval). See that file for the two separate gates (code merge vs product/policy).

- P0 implementation PRs #268-#274 and #288-#299 are merged to main db8c259dc290b633748c03aa71d0be6d4df63836.
- 7/7 fixtures have real provider candidate evidence and verified on GitHub Ubuntu x86_64 by independent pipeline.verify.verdict out of the cloud-acceptance workflow: run 50246974972 on #360 head 6e3abcba (null-deref-01, over-read-01, format-string-01, double-free-01, use-after-free-01, heap-overflow-01, stack-overflow-01). heap/stack use live asm scan guards from #361; stack uses explicit audited legacy adapter #364 and legacy V4-boundary criterion.
- #275 reviewed Charter PDF is delivered in #365 (fixed build: 61 pages, PDF SHA b358d38a..., source bd1168a9..., checker exit 0 / 0 anomalies; provenance/QA/build script; clean citations); initial 64-page export defects found and fixed; approved 73-page baseline unchanged. M1 publication acceptance pending.
- All P0 closeout PRs currently have CI success (except governance PR #350 modules, which is the expected M3 bootstrap approval gate), no current-head formal reviews, and are open/unmerged.
- P0 is NOT complete; P0 acceptance and closeout are NOT complete; no production SUPPORTED claim.

## 2. P0-01..P0-12 matrix (current, not final)

| ID | Criterion | Current status |
|---|---|---|
| P0-01 | P0 implementation PRs merged; main/merge SHAs traceable | PASS (main db8c259) |
| P0-02 | #275 PDF re-export with provenance | DELIVERED fixed #365 build (61 pages b358d38a..., checker exit 0, 0 anomalies; initial 64-page export defects found/fixed); M1 acceptance pending |
| P0-03 | #275 citation cleanup/doc consistency | DONE in #365; M1 acceptance pending |
| P0-04 | Legacy GUI live path retired/isolated | IMPLEMENTED #358; approval/merge/final check pending |
| P0-05 | GUI displays real Oracle/Profile/Capability/proofs/evidence | IMPLEMENTED #359 capability projection + four-surface audit executed; two GUI defects fixed; explicit gaps listed; final merged-head rerun pending |
| P0-06 | GUI/CLI parity on same persisted RepairJobV1 | EXECUTED on #359: 20 audit tests + app 294 passed/123 subtests; explicit OutcomeV2 CLI/Oracle-expiry/legacy-null/residual-risk gaps; final merged-head rerun pending |
| P0-07 | All 7 fixtures real live AI authoring evidence | PASS for evidence scope #360/#361/#364; product default live-AI path + GUI plan_origin=live_model remain open |
| P0-08 | All 7 fixtures real GitHub cloud run + independent verdict | PASS run 50246974972 (stack legacy V4-boundary) |
| P0-09 | Failure/unsupported/uncertain/not_run honestly retained | PARTIAL: clean-main baseline audit done (2353 passed/6 skipped/0 failed, ruff/docs/evidence OK; invariant map + gaps in 16); final merged-main audit pending |
| P0-10 | #287 updated to current evidence/limits | DONE (body rewritten 2026-12-18) |
| P0-11 | M1/authorized acceptance closes issues | PENDING (not requested yet) |
| P0-12 | Release/claim consistent; no overclaim | PASS (no production SUPPORTED; 7/7 scoped) |

## 3. Delivery map

- #275 publication: #365 (reviewed PDF, provenance, QA, build script); detailed content QA 15.
- #283 GUI/CLI: #358 (legacy retirement), #359 (route retirement + capability fail-closed + UI), #363 (ADR-0012/0013), four-surface audit 13; legacy reference isolated under tests/legacy.
- #353 live AI: #360 (7-fixture evidence + provenance binding + cloud test), #361 (guard_authoring asm scan helper + legacy class fallback), #364 (explicit fail-closed V3-guard -> legacy EditManifestV1 adapter), #366 (provider metadata capture for future calls; module:ai); #357 limits in 14; product-default live-AI/GUI plan_origin integration and full guard-class suite remain open (requires implementation or formal M1 scope decision).
- Governance: #349/#350/#348; baseline 12.
- Docs/acceptance: #362 (this package), #342 Plan 37, #344 matrix.

## 4. Evidence and provenance

- Cloud acceptance: workflow cloud-acceptance run 50246974972 success; log/artifacts retained by GitHub; tests/cloud/test_p0_live_ai_acceptance.py; evidence matrix, provenance-binding.json, per-fixture live-ai.json, candidate.elf, edit-manifest.json, response/plan/report.
- Verification scope: each fixture only within its frozen Contract/CaseSet/Oracle/proof scope; stack-overflow-01 uses ContractV1/EditManifestV1 and V4-boundary; 6 other fixtures use ContractV2/EditManifestV2 and V4-static-certificate.
- Historical failures retained: cloud runs 50240827594, 50241800825 failures; 50245145614 failure (test criterion-name mismatch after verifier passed); earlier candidates/failed runs retained. No failed result rewritten as pass.
- Provenance limits (not hidden): all existing fixtures provider request_id not_captured (raw artifacts contain no provider envelope; #366 capture code applies to future calls only); over-read-01 response_sha256 not stored by run_auto; reconstruction from plan is NOT used as evidence; require real re-call with Cloud re-verification or formal M1 limitation acceptance.

## 5. PR heads and CI (captured in 12-governance-baseline.json)

See 12-governance-baseline.json for exact 40-char head/base SHA, changed files count, labels, per-workflow check runs and review records. Summary at capture time:
- #358 70d72272 (base main); #359 c97884d7 (base #358 head; four-surface audit + fixes); #360 6e3abcba; #361 f2696d29; #362 this package (changes on docs commits; see 12 baseline for capture head); #363 ffb007e1; #364 3d47d74b; #365 e7ab2939 (fixed 61-page PDF); #366 25810f45 (provider metadata capture, module:ai); #342 8ea294b4; #344 ebb27a47.
- #349 bf837e86 (base main, CI success); #350 e93b27ed (base #349, modules failure = expected M3 bootstrap gate; test success).
- No current-head APPROVED reviews. M2 does not self-approve/merge.

## 6. Governance rules

- Current main CODEOWNERS: M1 @leesirleesirlee-star, M3 @chenfanaichifan, M4 @hxw64, M5 @lyz200807; any ONE APPROVED satisfies approval for any path; M2 is not a code owner. File SHA-256 and approval summary in 12-governance-baseline.json.
- #350 (if merged) makes M3 exclusive owner for independent verification/guest paths; approval routing must be re-captured before final approvals.
- #350 bootstrap: base branch lacks governance checker; PR checker fails closed on exclusive_paths_changed until M3 current-head APPROVED; this is expected, not a script defect. #349 should merge first; #350 head may need update/rebase and new M3 approval.
- Every approval binds to exact head; after any push/rebase re-approval required; #359 must be rebased to main after #358 merge.

## 7. Known limitations and explicit non-claims

- 7/7 verified does not mean general vulnerability repair, whole-program security, unknown-vulnerability discovery, or production readiness. No production SUPPORTED claim; #346 is issuer-signed verification primitives only, no production trust root/sealed evaluation/admission wiring.
- stack-overflow-01 uses explicit legacy adapter; not a silent version acceptance and not proof all legacy paths migrated to V3/V2.
- #356 does not yet provide a full per-guard-class schema/compiler/semantic-validator/negative suite; guard_authoring is a bounded-scan helper; stack adapter is explicit compatibility layer.
- #353 product default live-AI path and GUI plan_origin=live_model display are not fully integrated; Cloud evidence alone does not close those requirements.
- #355 four-surface audit executed with explicit residual gaps: no public OutcomeV2/bundle/release CLI emitter/validator; OracleProfileV1 has no expiry field; legacy null-capability verified example policy note; GUI trusts persisted verified claim fields without re-validating candidate CAS for already-verified outcomes (residual risk); registered+supported ELF is legacy_fixture_demo separation.
- Provider request ID and over-read response hash limits as in 14.
- #275 fixed PDF is a 61-page re-typeset vs 73-page baseline (checker pass, 0 anomalies; targeted visual QA); M1 publication acceptance pending.

## 8. Pre-approval checklist (must be complete and frozen before requesting approval)

- [ ] Governance baseline re-captured at final heads; #349/#350 status and CODEOWNERS/ruleset confirmed (baseline 12 refreshed 2026-12-18T08:17Z; final re-capture after all docs pushes required).
- [x] 13 four-surface audit executed (20 tests + app suite 294 passed; explicit residual gaps listed; final merged-head rerun still required).
- [ ] 14 provider provenance closure/limitation formally recorded (PR #366 capture code open; existing request IDs still not_captured; over-read hash limitation); [x] 15 PDF content QA complete (fixed 61-page build checker exit 0, 0 anomalies); 16 P0-09 pre-merge audit partially complete (clean-main baseline + invariant map; gaps listed).
- [ ] #287 body, #283/#353/#275/#354-#357 issue bodies and #362/#342/#344 docs consistent with final heads.
- [ ] No pending pushes; all PR CI green; #359 rebased after #358; final review package frozen with exact SHAs.
- [ ] Then request M1 (or qualified approver per rules) for per-PR exact-head review; M2 does not self-approve/merge.

## 9. Post-approval closeout (for M1/authorized)

- Approve each PR on exact head (M3 for #350); merge in dependency order (#349 -> #350 governance; #358 -> #359 rebase/approve; #361/#364/#360/#363/#365/#362/#342/#344 as applicable).
- Record merge SHA and new main SHA; re-run full host suite, ruff, module/import boundaries, docs/evidence checks, GUI/CLI parity/four-surface audit, Cloud evidence binding checks; update tracker/package; close #275/#283/#353/#287 only after M1/owner acceptance.
