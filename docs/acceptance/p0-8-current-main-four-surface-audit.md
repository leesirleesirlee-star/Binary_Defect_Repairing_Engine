# P0-8 current-main four-surface coverage audit (2026-12-24; current-main refresh 2026-12-25, M2 read-only verification)

Status: M2 evidence/audit only. This document does not change P0-8 residual status, does not mark ART-04/05/06/EVI-06 PASS, and does not claim P0-8 acceptance. The frozen register from #419 remains authoritative for status; M1/Owner acceptance and a merged-main RUN_MAIN rerun are still required.

## 1. Baseline

- main: `febc6936746b6b856f29bef5a063d802f11c35a1` (current main for the 2026-12-25 refresh; live snapshot cutoff 2026-12-25T11:53:33Z: 66 open PRs / 26 open non-PR issues / P0 33 / P1 23 / P2 7; [p0-current-state-snapshot-2026-12-25.json](p0-current-state-snapshot-2026-12-25.json); this audit was originally recorded on 4263e242 at head 1943914c/423-era main). Merged since: #414 `1cc2139` (Service Guard + AUTH-04 SQLite approval authority; A414-01 fixed and accepted within the current non-production boundary by M1 `6497344569`, NOT pending re-review), #461 `dd6bc07`, #460 `3e85fa1` (#354 CLOSED), #468 `39f4da49` (T1 design; implementation PENDING), #469 `95d63e94`, #470 `b216fa54`, #471 `21f26eef`, #473 `a11891b9` (Replay audit only), #475 `e3869f0d`, #476 `1124caac`, #416 `14c5f892`, #417 `48742d71`, #464 `c0ff45a4`, #465 `febc6936` (current main); #442/#443/#444/#420 closed, #411 accepted/closed; Replay DEFERRED / NOT ACTIVATED (M1 `8062697815`); G0/#466 NOT ADOPTED/NOT EFFECTIVE; D-03 P0-only ACTIVE until earlier of M4 return or 2026-12-31 23:59:59 SGT. P0-8 real main capture remains BLOCKED (no p0-8-evidence.yml on main, M2 lacks workflow scope).
- #423 is merged and added tests/app/test_p0_8_residual_four_surface.py plus test_verified_outcome_cas_revalidation.py coverage.
- P0-8 register (docs/acceptance/p0-8-residual-register.json, frozen from #419): 36 cases total, 18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN; ART-04, ART-05, ART-06, EVI-06 remain PARTIAL; P08-R001–R010 m1_acceptance remain PENDING. This audit does not alter those values or the 36-case denominator.

## 2. Existing coverage found (do not duplicate)

| Case | jobs-layer coverage | app/four-surface coverage on current main |
|---|---|---|
| ART-04 missing Candidate CAS | tests/jobs/test_outcome_integrity.py::test_missing_candidate_cas_downgrades | tests/app/test_p0_four_surface_audit.py::test_b7_missing_candidate_cas_four_surfaces; tests/app/test_p0_8_residual_four_surface.py::test_art04_missing_candidate_cas_four_surfaces |
| ART-05 replaced Candidate CAS | tests/jobs/test_outcome_integrity.py::test_replaced_candidate_downgrades | tests/app/test_p0_four_surface_audit.py::test_b7_replaced_candidate_cas_four_surfaces; tests/app/test_p0_8_residual_four_surface.py::test_art05_replaced_candidate_cas_four_surfaces |
| ART-06 Candidate/Manifest conflict | tests/jobs/test_outcome_integrity.py::test_manifest_candidate_mismatch_downgrades | tests/app/test_p0_four_surface_audit.py::test_b7_manifest_candidate_mismatch_four_surfaces; tests/app/test_p0_8_residual_four_surface.py::test_art06_manifest_candidate_conflicts_four_surfaces |
| EVI-06 EvidenceBundle internal binding mismatch | tests/jobs/test_outcome_integrity.py::test_evidence_bundle_binding_mismatch_downgrades | tests/app/test_p0_four_surface_audit.py::test_b7_evidence_bundle_binding_mismatch_four_surfaces; tests/app/test_p0_8_residual_four_surface.py::test_evi06_bundle_internal_binding_mismatch_four_surfaces |

The #423 four-surface tests assert persisted bytes/SHA state, API workspace unverified + issue, public CLI inspect-outcome (with job) integrity_error + issue + no verifier/outcome mutation, DOM without VERIFIED and showing the issue, and Apply=0 via spies. They supplement, not replace, the frozen register fields.

## 3. Current-main verification performed (Mac host, 2026-12-24)

Commands and results:
- PYTHONPATH=/Users/huageorge/Desktop/二进制2/.venv/lib/python3.11/site-packages python3 -m pytest -q -o addopts='' tests/app/test_p0_8_residual_four_surface.py tests/app/test_verified_outcome_cas_revalidation.py tests/app/test_p0_four_surface_audit.py -> 46 passed in 42.61s.
- PYTHONPATH=... python3 -m pytest -q -o addopts='' tests/jobs/test_outcome_integrity.py -k 'candidate or manifest or evidence_bundle' -> 13 passed, 18 deselected in 1.79s.

These are local current-main reruns, not official_observed/clean-main acceptance. No PR or issue acceptance status is changed.

## 4. Remaining genuine gaps (not covered by ART-04/05/06 tests)

1. Frozen register links point to the pre-#423 test nodes; the register itself has not been rerun on merged main and still needs M1/Owner-approved RUN_MAIN evidence mapping (current-state mapping without changing historical source SHAs).
2. Expired Oracle/Capability and stale-evidence downgrade on all four surfaces remain a broader P0-8 limitation (register/audit limits), not an ART-04/05/06 missing-code gap.
3. Unauthorized Release operations and explicit release-envelope UI refusal are not part of #423's ART-04/05/06 coverage; if M1 requires them for P0-8/P0-6, add focused tests under tests/app (module:gui) after checking existing release tests, or under tests/test_p0_... (module:infra) for API-level refusal.
4. No merged-main RUN_MAIN evidence bundle exists for #423's new tests; this is the main reason the cases remain PARTIAL despite local passage.
5. P0-8 real main capture remains BLOCKED by Owner/M1 workflow scope (#454); no PR-head/local result may be substituted.

## 5. Recommendation

- Do not create duplicate ART-04/05/06/EVI-06 tests; #423 coverage is present and passes on current main.
- Add only the genuine missing cases above if M1 asks; any new gui test PR must be module:gui only and must not upgrade register status itself.
- Ask M1 for merged-main RUN_MAIN revalidation procedure/approval; M1/Owner, not M2, changes m1_acceptance or closes residuals.

## 6. Non-claims

Local test success and this audit are not M1 APPROVED/ACCEPTED, P0-8 acceptance, Gate A–E pass, Release readiness, or production Verified. P08-R001–R010 remain PENDING; 18/9/4/5 and 36-case denominator remain unchanged.
