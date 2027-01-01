# #484 Policy Decision Implementation — Option A, P1 Option (b), Historical Demo Carve-out

- **Version/Date SGT+UTC:** v1.0 / 2027-01-01 19:50 SGT (2027-01-01 11:50 UTC)
- **Source:** local branch r49/484-policy-a-fixes from c87c6097; main a902564e unchanged; M1 decisions on #484 policy questions: comment 8275790194; M1 update 8275968705.
- **Status:** IMPLEMENTED ON LOCAL NEW HEAD (not pushed, not merged, not approved); R1-R6 remain OPEN; #501 BLOCKED_ON_484/NOT PASS; D-03 EXPIRED and not relied on; no Owner/M4 written approval.
- **Nonclaims:** no canonical #504 change; no main change; no M4 writes; no push/merge/self-approval/CI claim; no Operational/V2/Trust Root/Release/PASS claim. New-head exact CI and M1 exact-head review remain required.

## 1. Gate-only Option A — real production CriticRecord required

M1 selected Option A, not C/D:

- **Live orchestrator default**: orchestrate_gate(...) / scripts/evolve_gate_orchestrator.py requires a real approved production CriticRecordV1 for an accepted gate. orchestrate_gate(critic_record=None) accepted output raises accepted_gate_requires_production_critic_record before any ledger/output write; the input ledger is not mutated and no gate-result.json/ledger.json/gate-manifest.json is written.
- **CLI**: live CLI accepted runs require --critic-record <file>; missing/invalid critic fails closed exit 2 with no output. Rejected gates do not require a critic.
- **Canonical source binding**: the supplied real production critic record is validated as CriticRecordV1 (require_approved=true) and wrapped into a canonical CriticSourceBindingV1 envelope bound to (a) the exact gate payload/payload proposal and (b) the accepted history entry core hash (gate_history_entry_sha256). The envelope is constructed before append (through apply_gate(..., decision_builder=...)), then whole-ledger canonical validation runs before return. No post-write provenance backfill or unvalidated output remains.
- **No pending provenance exemption**: _has_verifier_backed_production_provenance and the pending_provenance branch are removed. An accepted entry with no decision/critic on a production-compatible ledger fails closed (legacy_direct_production_mixing_forbidden); every revision is canonical-validated; no skipped _validate_produced_ledger_canonical.
- **Production-compatible ledger with accepted entry lacking decision/critic**: no longer reclassified as legacy read-only; boundary returns production-compatible and canonical validation rejects missing_decision_or_payload; canonical source-binding tamper (e.g., modified critic_source_binding) is rejected by canonical validation and produced-ledger validation.
- **Explicit legacy direct read-only test path**: a fresh gate-only accepted write without decision/critic/decision_builder is retained only as an explicit non-production/read-only closed construction marked by top-level legacy_direct_test_only=True (raw canonical validation rejects it; no production bridge/cost/P4/canonical consumption; any later write/mutation fails legacy_direct_read_only; cannot mix with production; no prod ledger is reclassified). It is not used by the live orchestrator/CLI. apply_gate production canonical path requires a decision/critic or builder.
- **Demo provenance not production**: demo/offline/gate-only critic records fail canonical require_approved validation and never satisfy Option A.
- **No canonical #504 change**: canonical ledger_contract.py is untouched; all source binding and validation use existing canonical #504 APIs/contracts.

## 2. P1 participated_cases — Option (b) documented residual

- No local extension and no canonical #504 change. participated_cases is not added to projection or production validator allowlists and is never stripped.
- **Production P1 active health is unsupported in #484**: active and retired active-skill rows carrying participated_cases are rejected by raw canonical validate_gate_ledger and by _validate_produced_ledger_canonical (invalid_skill, unknown key). revoked_skills rows are intentionally minimal in canonical #504 (only id/status checked); without changing canonical #504, the #484 production canonical boundary additionally rejects participated_cases on revoked_skills rows fail-closed; no silent strip/projection. No production P1 active health is claimed.
- **Legacy boundary test remains explicit non-production**: apply_gate participation on a fresh direct legacy construction carries participated_cases only inside the closed non-production legacy read-only ledger, which raw canonical validation rejects and production paths cannot consume. This is not production P1 health.
- **Future work**: production P1 active health requires a separate canonical module:evolve contract change/version with full review and compatibility analysis; not in #484.

## 3. Historical demo replay — narrow explicit carve-out

- **Exact shape only**: ledger_id == self-improve-demo plus closed direct accepted first entry and optional direct rejected second entry (no decision/critic, no cost/P4, complete recorded scope). Any other shape under that ledger id fails closed (mixed_nonproduction_ledger/historical_demo_production_forbidden).
- **Read-only/non-production**: raw canonical validate_gate_ledger still rejects the exact historical ledger; the carve-out only permits historical replay tests/script to construct/read the closed shape. Production paths refuse the ledger-id shape; fresh self-improve-demo accepted with decision/critic/cost/P4/participation/decision_builder is forbidden; fresh rejected-only shape is forbidden; production ledgers with the demo id or demo entries mixed with production fail closed.
- **No authority**: no active production skill, cost, P4, canonical production authority, admission, or production memory authority; the demo script remains physically separate and live_cli_eligible=false.
- **#501 preserved**: historical unscoped evidence still fails closed with historical_demo_missing_recorded_scope; the conditional test_history_demo_fails_closed_when_gate_enforces_recorded_scope still executes and passes (no skip); clean-main rerun remains required after #484 merges.

## 4. Original blockers retained

- **Demo/production isolation**: demo decisions/critics cannot write production ledgers; production cannot write demo ledgers; mixed fail closed; demo provenance not production.
- **Partial scope fail closed**: a binary_sha256-only active skill is never valid canonical; partial/invalid/mismatched scope stays on production canonical validation and is rejected; no local scope repair.
- **Legacy direct no permanent bypass**: fresh direct legacy construction is an explicit marker-gated read-only non-production closed shape; every production revision runs canonical validation; no later write/mutation/mixing.

## 5. Test matrix (see new tests/evolve/test_484_policy_a.py and updated orchestrator tests)

Coverage added/updated:

- production canonical critic provenance success; default orchestrator accepted without critic rejected/no mutation/no outputs; CLI accepted without critic rejected/no outputs; malformed/gate-only/demo/missing-output critic rejected; canonical source-binding tamper rejected;
- production ledger pending/direct accepted entry rejected; pending_provenance exemption regression removed; stripped production decision/critic rejected and not reclassified; marker cannot downgrade canonical production ledger;
- explicit legacy direct test path read-only/closed marker and cannot activate/be consumed as production/cost/P4/canonical;
- P1 participated_cases rejected on canonical active/retired/retired-revoked rows; projection no silent strip; legacy non-production boundary explicit;
- historical demo carve-out exact shape, raw canonical rejects, production/demo id launder rejected, cost/P4/accepted writes refused, closed rejected replay only;
- demo isolation, partial-scope fail closed, scope mismatch and legacy-unscoped canonical tests retained; #501 history demo conditional tests and preview remain executing/passing.

## 6. Unresolved M1/Owner items (not implementation claims)

- M1 exact-head review of the new Head, fresh exact-head CI (test + modules actual success) and merge decision remain pending; this local head is not approved.
- #501 remains BLOCKED_ON_484/NOT PASS until #484 merges and clean-main rerun; #503 review is separate REQUEST_CHANGES; #484 old remote bef0658a remains REQUEST_CHANGES.
- R1-R6 policy decisions and contract v1.2 freeze remain open/pending M1; no Owner/M4 written approval; D-03 EXPIRED and cannot authorize.
- P1 production active health remains unsupported (requires future canonical contract change); historical demo replay remains non-production only; legacy direct path remains explicit test-only.
- Known pre-existing date-boundary G-4 failures (13 tests/jobs) are unrelated to this change and are not fixed here per M1/Lead instruction.

## 7. Follow-up verification notes (new local commit on top of 0692ad58)

- **Raw-canonical rejection assertions are exact, not broadened:** legacy direct marker shape raw-canonical rejection is exactly `invalid_gate_ledger` (unexpected top-level `legacy_direct_test_only`; the entry also lacks decision/payload). A production ledger with accepted entry stripped of decision/critic is raw-canonical rejected as exactly `missing_decision_or_payload`. Tests in `test_scope_fields.py` assert `invalid_gate_ledger` + marker detail; `test_484_policy_a.py` asserts `missing_decision_or_payload` for the production-stripped shape. No broad `in (...)` assertion remains.
- **Fresh self-improve-demo + participation regression:** dedicated test `test_fresh_historical_demo_with_participation_is_forbidden` covers the participation arm of the fresh historical-demo guard (accepted and rejected attempts), with no mutation and no legacy marker.
- **Formatting:** ruff format applied only to the three patch-introduced files (gate.py, test_484_policy_a.py, test_evolve_gate_orchestrator.py); ruff check/format re-run.
