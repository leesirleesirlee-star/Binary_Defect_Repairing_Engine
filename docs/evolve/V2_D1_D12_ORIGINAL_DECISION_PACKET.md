# Batch B1 — D1–D12 ADR-style M1/M4/Owner decision packet

**Date:** 2026-12-26 (Asia/Singapore) · **Task:** task-143 (read-only evidence; no repo/PR edits). **Status: NO DECISIONS MADE; all D1–D12 remain PENDING.** Each item is framed as an ADR question with options, impacts, dependencies, required signer(s), a non-binding recommendation, blocking effect, and explicit evidence needed before M1/M4/Owner can decide. Not approvals, not readiness, not formal V2 evidence.

**Source basis:** round-2026-12-26-m/V2_PREREG_DRAFT_V3.md (DRAFT/NOT FROZEN/NOT EXECUTABLE), round-2026-12-26-j/M1_OWNER_DECISION_INDEX.md (D1–D12, all PENDING), round-2026-12-26-o/M1_REVIEW_DECISION_UPDATE.md, round-2026-12-26-o/SUMMARY-round10.md, round-2026-12-26-q/SUMMARY-round11.md, roadmap-wave2d3-self-evolution.md section 6 / SE-06 / P0-10. New roadmap literal §6.2–§6.8 file was not present at snapshot; reconcile if later supplied. **Current round-11 heads/evidence references are in the final section; B6/B7 are companion round-r files.**

## ADR framing conventions
- **Status:** Proposed / PENDING; recommendation only; no decision recorded.
- **Signers:** M1 = governance/gate/contract owner; M4 = protocol/oracle/benchmark owner where protocol/canonical schema/hash domain/custody changes; Owner = repository/module owner for module-boundary/governance changes. A signer marked "(if ...)" is conditional. No M2 self-approval.
- **Blocking effect** is relative to a formal V2 run/acceptance, not ordinary offline test work.

## D1 — Approve #197 V2 baseline, adopt #485/#498 interface, confirm M1/M4/Owner roles, authorize canonical SE-00 artifacts
- **Question:** Shall M1/M4/Owner formally adopt the #197 PREREGISTRATION_V2 baseline + #485/#488/#493/#494/#498 SE-00/V2 interfaces and confirm (or formally revise) the M1/M4/Owner approval roles, authorizing canonical protocol/corpus artifacts as the only V2 authority?
- **Options:** (A) Approve #197 baseline, adopt #485/#498 required binding fields, confirm current M1/M4/Owner roles, authorize canonical SE-00 artifacts (recommended). (B) Adopt baseline but formally revise roles (e.g., remove/rename M4) before any run. (C) Defer all; keep offline only.
- **Impacts:** fixes the authority chain for D2–D12; no real canonical protocol/corpus artifacts or approval exists now; #485/#498 open; binding fields evolve_protocol_sha256/corpus_manifest_sha256 TBD. Without D1 no formal V2 claim is possible.
- **Dependencies:** #197 baseline; #485 (V2 protocol/corpus/unlock); #488 baseline+raw-run; #493/#494 inventory; #498 binding validator; round-m V3 draft.
- **Required signer:** M1 + M4 + Owner (formal approval roles; M4 not silently dropped).
- **Current recommendation:** Option A (PENDING, not approved).
- **Blocking effect:** Blocks every formal V2 step (prereg freeze, custody, run, acceptance); does not block offline validator/test work already in flight.
- **Explicit evidence needed:** written M1/M4/Owner approval addressing all three roles; real canonical protocol/corpus artifact paths + canonical SHA-256 values (not placeholders); reference to #485/#498 exact heads/CI; role/authority confirmation (or formal revision); recorded in M1 decision/evidence index.

## D2 — binary_family_id ontology and independent-target rules
- **Question:** What canonical binary_family_id ontology and independent-target rule set (lineage/homology, B1 joining 10 existing families, B2/F1a adding ~4 new families, a-line homologous, shared binaries, derived variants, fixtures) shall govern family counts and split independence?
- **Options:** (A) Approve ontology proposal: B1 joins existing families, B2 or F1a adds conditional new families, a-line excluded from supported/independence, family/binary exclusivity across splits per #498 (recommended). (B) Require M1/Owner independent review before adopting any B2/F1a family. (C) Count B1 as new families (rejected: homologous; would inflate independence).
- **Impacts:** family counts 91→95 proposal (B2/F1a) vs B1-only 91 (0 new families); sealed requires ≥2 families × ≥2 classes; family leakage check; a-line cannot satisfy independence. No finalized family IDs/ontology now.
- **Dependencies:** D3, D4, D5, D6; #485 family rules; #498 split/leakage validator; #493/#494 corpus inventory.
- **Required signer:** M1 + Owner (M4 for protocol/benchmark family semantics if changed).
- **Current recommendation:** Option A with explicit family map/lineage evidence (PENDING).
- **Blocking effect:** Blocks final corpus selection/split/custody and any independence/generalization claim; D4 counts cannot be frozen without it.
- **Explicit evidence needed:** canonical family ID table per case with lineage/homology/binary/contract hashes; shared-binary reuse list; split-exclusivity proof (no binary/family crosses fit/validation/sealed); M1/Owner sign-off; updated counts under chosen D4 scenario.

## D3 — a-line inclusion and family assignment
- **Question:** Shall the 60 a-line static_only cases remain excluded from supported/sealed V2 counts pending metadata/license/oracle, or be included/adopted under specified conditions?
- **Options:** (A) Exclude a-line from supported/40+2/corpus-independence now (60 remain hard-pool only); revisit only after D1/D5/D6/D7 evidence (recommended). (B) Include a subset after per-case license/status/oracle/ContractV2 and family assignment. (C) Drop a-line from consideration entirely.
- **Impacts:** a-line 60 static_only, 0 supported/license/oracle, 2 reused fixture binaries; currently contributes 60 to hard pool 109 (105 B1-only) but 0 to supported 46/42; including without evidence would break independence/denominator claims.
- **Dependencies:** D2, D5, D6, D7; #493/#494; per-case metadata.
- **Required signer:** M1 + Owner (M4 if protocol/case status changes).
- **Current recommendation:** Option A (PENDING).
- **Blocking effect:** Blocks final corpus denominator/split if a-line inclusion is proposed; under Option A does not block B1/B2/F1a scenario counts.
- **Explicit evidence needed:** per-case a-line status/license/oracle/ContractV2/input SHA; family assignment/homology analysis; explicit supported/sealed inclusion list if B chosen; M1/Owner decision.

## D4 — Choose +20 expansion path (B1 16 + B2 4 vs B1 16 + F1a 4) or B1-only fallback (+16); authorize M1 fixture/guest/verify work and selector fix
- **Question:** Which corpus expansion scenario shall be the sole basis for final V2 counts and sealed target: B1 16 + B2 4, B1 16 + F1a 4, or B1-only fallback (+16)?
- **Options:** (A) B1 16 + B2 4 (174 total / 109 hard / 46 supported / 40+2 sealed target; 4 spare; B2 4 new families) if B2 file-channel harness approved. (B) B1 16 + F1a 4 (174/109/46/40+2; 4 spare; F1a 4 new independent fixtures) if F1a ownership/license confirmed. (C) B1-only fallback (170/105/42/40+2; 0 spare; 0 new families; explicit limitation) — recommended only as fallback, not preferred primary. **Recommended primary:** B1+B2 if B2 file-channel approved, else B1+F1a, else B1-only fallback.
- **Impacts:** conditional counts differ in new families, spare count, B2 harness/schema needs, F1a fixture ownership/license; any attrition changes counts; no case added yet; selector CURATED 30 vs manifest 41 must be fixed first.
- **Dependencies:** D2, D5, D6, D7, D9, D10; round-l expansion selection; M1 fixture/guest/verify ownership (ADR-0017 / D-01A); #493/#494.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** conditional fallback ladder above (PENDING).
- **Blocking effect:** Blocks D5–D11 finalization and sealed target; no formal V2 prereg/custody/run without chosen scenario.
- **Explicit evidence needed:** written scenario choice; per-case compile/verify/calibration results for all selected cases; selector drift fix; B2 file-channel schema/harness approval or F1a fixture ownership/license confirmation; updated conditional counts; M1 fixture/guest/verify authorization.

## D5 — License/provenance policy and values for selected cases
- **Question:** What license/provenance policy and per-case values apply to B1/B2 (Juliet CC0), F1a (repo MIT/ownership TBD), existing no-license fixtures/synthetic, a-line, CVE cases, and SE-00 provenance mapping?
- **Options:** (A) Per-case provenance policy: B1/B2 Juliet CC0 with per-case source/license mapping; F1a only after Owner/M1 ownership/MIT confirmation; unlicensed/non-supported cases excluded from supported/sealed; existing license 44/154 preserved (recommended). (B) Assume repository-wide license (rejected; not per-case provenance). (C) Exclude all non-CC0/MIT unclear cases from supported/sealed.
- **Impacts:** license currently 44/154 with 110 missing (fixtures 7, b-line 3, a-line 60, CVE 40); supported 46 requires per-case provenance; no fabricated license; affects which cases can enter sealed target.
- **Dependencies:** D2, D4, D6, D8; round-l selection; SE-00 provenance schema (#485).
- **Required signer:** M1 + Owner (M4 where benchmark provenance policy changes).
- **Current recommendation:** Option A (PENDING; F1a ownership not assumed).
- **Blocking effect:** Blocks corpus/protocol freeze and sealed inclusion for any case without cleared provenance.
- **Explicit evidence needed:** per-case license/provenance record and source/license file hashes (NIST Juliet pinned zip/vendored CC0 hash as applicable); F1a Owner confirmation; excluded-case list; SE-00 manifest provenance mapping; M1/Owner approval.

## D6 — Contract/input SHA, prepared/supported/status, CVE eligibility, selector drift, per-case metadata
- **Question:** How shall per-case ContractV2/input SHA, prepared/supported/status, CVE eligibility (incl. CVE-2021-3156 unsupported/detection-only), selector drift (CURATED 30 vs manifest 41), and missing metadata be resolved before freeze?
- **Options:** (A) Require per-case ContractV2/CaseSet/input SHA + reconciled selector manifest + explicit status/CVE eligibility for all selected cases; CVE-2021-3156 remains unsupported/detection-only; unresolved cases excluded (recommended). (B) Freeze with partial metadata/selector drift documented (rejected for formal V2; breaks reproducibility). (C) Drop recalcitrant cases and re-count.
- **Impacts:** contract/input currently 89/154 (missing 65), status conflict 25, not prepared 65, binary missing 40; selector drift breaks case selection reproducibility; +20 all need per-case metadata; no fabricated fields.
- **Dependencies:** D2, D4, D5, D7, D8; #485/#493/#494/#498 schema validators.
- **Required signer:** M1 + Owner (M4 for benchmark/CVE/case-status semantics).
- **Current recommendation:** Option A (PENDING).
- **Blocking effect:** Blocks per-case inclusion, D7 calibration, D8 split/custody, and prereg freeze.
- **Explicit evidence needed:** per-case ContractV2/CaseSet/input SHA 64-hex values; source selector reconciliation (30 vs 41); status/prepared/supported table; CVE-2021-3156 eligibility decision; binary/license/provenance joins; validator/import checks on #485/#493/#494/#498.

## D7 — Oracle version/profile/calibration, metrics, thresholds, power/CI/multiplicity, cost
- **Question:** Which uniform oracle_version/profile/calibration, metric names, primary/secondary/safety thresholds, power/CI/multiplicity policy, and cost definitions shall be pre-registered?
- **Options:** (A) Require uniform oracle_version matching protocol fixed_controls.oracle_version + per-case oracle artifacts/calibration/original observation; align #485 vs #498 primary metric name; pre-register thresholds/CI/power/multiplicity/cost per verified repair (recommended). (B) Set thresholds after a pilot (not acceptable for formal V2 prereg; only separate exploratory/pilot evidence). (C) Use per-case oracle versions (rejected unless protocol versioned and justified).
- **Impacts:** oracle_version currently 0/154, oracle artifacts 18; #485 vs #498 primary metric mismatch (verified_rate_micro); no thresholds/power/multiplicity; thresholds drive sample size (40+2) and pass/fail; B1/B2/F1a need calibration.
- **Dependencies:** D1, D2, D4, D6, D8, D9; #485 protocol metrics; #498 validate_report/report schema; M1 verify ownership for oracle.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A (PENDING).
- **Blocking effect:** Blocks prereg freeze, denominator/CI/power claims, and any accept/reject decision rule.
- **Explicit evidence needed:** uniform oracle_version/profile; per-case oracle artifact hashes + calibration results; canonical metric mapping (#485 ↔ #498); pre-registered thresholds/power/CI/multiplicity/cost formulas; M1/M4/Owner review.

## D8 — Split/custody/freeze/unlock authority and 40+2 allocation
- **Question:** How shall split membership, custody, freeze/unlock authority, and the 40 sealed + 2 fit/validation allocation (4 spare +20, 0 spare B1-only; a-line excluded) be fixed?
- **Options:** (A) 40 sealed_final_test + 2 fit/validation from 46 supported (4 spare) or 42 supported (0 spare), family/binary-exclusive across all splits per #498 stricter rule, a-line excluded; one-time V2 unlock after freeze with custody/access log/expiry (recommended). (B) Different sealed size/allocation with statistical justification. (C) No formal sealed run (offline only).
- **Impacts:** sealed currently 0/40; no labels/custody/access log/freeze/expiry/unlock; ≥2 families × ≥2 classes; any attrition/exclusion breaks 40+2; custody/freeze are preconditions to any sealed read; no assignment now.
- **Dependencies:** D1, D2, D4, D6, D7, D9, D10; #485 V2 unlock schema/state; #498 split/family checks.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A (PENDING; no split/custody assignment authorized).
- **Blocking effect:** Blocks any formal sealed run/unlock and V2 acceptance; also blocks release of sealed case list.
- **Explicit evidence needed:** per-case split assignment table; proof of no binary/family leakage; custody records/custodian/storage/access log/freeze record; split_sha256 + manifest/protocol hashes; approved freeze/unlock event/expiry/nonce and one-time consumption state; M1/M4/Owner authorization.

## D9 — Four-arm fixed controls, budgets, stop rules, seeds/repetitions, guest calibration
- **Question:** What fixed conditions (A0–A3; model/prompt/provider/guest/oracle/engine/case SHA/seeds/repetitions/budgets/stop rules/guest calibration) shall be approved for the four-arm V2 experiment?
- **Options:** (A) Approve complete fixed-control table with real values/hashes: A0–A3; seeds/repetitions integer ≥2 reconciling #485 fixed_controls.repetitions; cost caps/budget; stop flags true (stop_on_budget_exhausted/provider_error/regression; no interim efficacy stopping); guest calibration (recommended). (B) Approve with explicit protocol revision for repetitions=1 (not recommended; #485 requires ≥2). (C) Defer; no formal run.
- **Impacts:** all fixed controls/budgets/limits TBD now; seeds [] and repetitions TBD in template; A0 baseline + A1 binary-only memory + A2 candidate skill + A3 human-approved control; cost caps/tokens/guest seconds/retries/provider calls must be pre-registered; guest calibration required.
- **Dependencies:** D1, D4, D6, D7, D10; #485/#498 prereg validator; #197 baseline; guest/oracle ownership.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A (PENDING).
- **Blocking effect:** Blocks prereg freeze and any formal run (template must remain NOT FROZEN/NOT EXECUTABLE until fixed values are approved).
- **Explicit evidence needed:** complete fixed-control values with real SHA values (engine/case/protocol/corpus), seeds list, repetitions integer ≥2, budget caps, stop rules, guest calibration/outputs, freeze proposal; validation under #498 returning valid only after review.

## D10 — Provider/guest permissions and resource authorization
- **Question:** Which provider/guest resources and M1-owned fixture/guest/verify work shall be authorized, under what caps and boundaries, for B1/B2/F1a preparation and any formal run?
- **Options:** (A) Authorize only M1-owned module:fixture/guest/verify work: selector fix, Juliet source vendoring, guest compile/readelf/deterministic rebuild, CaseSet/ContractV2/oracle/guest calibration; no provider keys/calls in replay unless #197 formally revised; separate provider authorization for any live proposal phase (recommended as scoped). (B) Authorize provider/guest without cap/owner constraints (not recommended). (C) Deny all (blocks preparation).
- **Impacts:** modules fixture/guest/verify are M1-owned (ADR-0017 / D-01A); #197 requires zero provider calls in replay unless formally revised; no provider keys now; resource caps/tokens/guest seconds must be bounded; missing authorization blocks per-case compile/calibration and frozen evidence.
- **Dependencies:** D4, D6, D7, D9; #197 baseline; ADR-0017; modules.json ownership.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A scoped authorization (PENDING; no calls authorized now).
- **Blocking effect:** Blocks B1/B2/F1a preparation/calibration and any formal run requiring guest execution; provider-dependent steps remain blocked.
- **Explicit evidence needed:** written M1 authorization per module/action; no-provider-call boundary statement; resource/cost caps; guest/network safety boundaries; provider key/permission record if later authorized; calibration evidence and ownership confirmation.

## D11 — Freeze/versioning/formal run authorization
- **Question:** When and how shall real canonical protocol/corpus artifacts and hashes be generated, the V2 prereg filled and validated under #498, the plan frozen append-only, and a separate formal run/unlock authorized?
- **Options:** (A) Two-step gate: (1) real canonical artifacts + hashes → fill/VALIDATE v2 prereg under #498 (zero errors) → append-only freeze; (2) separate written formal run/unlock authorization with custody and budget/stop checks (recommended). (B) One combined authorization (rejected; conflates freeze and unlock/run). (C) No formal run; keep offline only.
- **Impacts:** no real hashes/frozen prereg/formal run now; B6/V3 templates fail closed (29 errors each); prereg_version/supersedes TBD; historical 8/10, 0/10, 7/7 rejected; any post-freeze bug needs new final set or prereg version, never sealed reuse; historical evidence never mixed.
- **Dependencies:** D1–D10; #485/#488/#493/#494/#498 current heads; canonical artifacts; M1/M4/Owner authorization.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A (PENDING; no formal run authorized).
- **Blocking effect:** Final gate to any formal V2 run/acceptance; no run may start before freeze + separate written authorization.
- **Explicit evidence needed:** real canonical protocol/corpus artifact files + canonical SHA-256 values; filled prereg using exact schema with zero #498 validation errors; append-only freeze record; custody/split evidence; separate written unlock/run authorization; post-freeze change policy; CI/validator logs and M1/M4/Owner signatures.

## D12 — Cross-schema alignment across #485/#493/#494/#488/#498 and V2 draft
- **Question:** How shall field names, hash domains, metric names, repetitions, split/leakage rules, roles/custody, and CaseSet/ContractV2 mappings be aligned across #485, #493, #494, #488, #498 and the V2 draft before freeze?
- **Options:** (A) Complete a cross-schema mapping matrix + golden/negative fixtures and resolve conflicts (e.g., #485 vs #498 primary metric name; #498 stricter family/binary-exclusive split; repetitions ≥2; baseline/raw-run validation; protocol/corpus binding fields) before freeze (recommended). (B) Freeze incompatible versions separately (rejected; risks inconsistent run/report/acceptance). (C) Defer alignment until after run (rejected).
- **Impacts:** #485 c12f0da6, #488 8ac23abe, #493 d15d1732, #494 47ef6750, #498 12e716cc are open; #498 template/validator requires v2 binding fields and raw-run source_runs verification; #485 V2 unlock/V2 artifacts; mismatches can invalidate reports/audit; no cross-schema matrix in this packet (task-144 B2/B4 planned).
- **Dependencies:** D1–D11; B2/B4 cross-schema matrix (task-144); #485/#488/#493/#494/#498; round-m V3 draft.
- **Required signer:** M1 + M4 + Owner.
- **Current recommendation:** Option A (PENDING).
- **Blocking effect:** Blocks D11 freeze; otherwise a formally run experiment could produce non-canonical or unverifiable evidence.
- **Explicit evidence needed:** §4.4/§5.4-style cross-schema matrix (field/hash/domain/error mapping); golden + negative fixtures accepted/rejected consistently by #485/#493/#494/#488/#498; validator logs on exact heads; written resolution of every conflict; M1/M4/Owner approval.

## Cross-cutting note
All D1–D12 are **PENDING**. No option above is approved; recommendations are advisory only and may be revised on evidence. No external/provider/guest/cloud call, no formal run, no freeze, no custody/split labels, no SUPPORTED/admission/Gate/Release/Trust Root/Verified claim.

## Current round-11 heads / evidence references (snapshot)

Source: round-2026-12-26-q/SUMMARY-round11.md (20:32 SGT), raw-live-round11-final2.json, integration-round11-report.md, independent-verification.md, task-133-evidence.md, M1_DECISION_PACKET_ROUND11.md/task-134. main febc6936746b6b856f29bef5a063d802f11c35a1 unchanged; 23 self-evolution PRs #482–#504 open/unmerged, 0 formal reviews; no merge/approval/close.

| PR | Round-11 final head | Base | Notes |
|---|---|---|---|
| #482 | 47042ef6dc9d3a3b0f05d2a098eabda68dc577ce | main | fit-only isolation; unchanged |
| #483 | 24590e52c504b99cb4501057bc3f0f1c7d63bebe | main | mandatory verifier fail-closed; unchanged |
| #484 | 11a9627f62068454e05b76143f473a61e9701f68 | main | SE-03 gate/critic merge; unchanged |
| #485 | c12f0da6dfa0d8138cd5d7b7468449b6f38b2fa9 | main | SE-00 V2 protocol/corpus/unlock; unchanged |
| #486 | d8e69ad9ccbbb400252f0e283eeac08b42ae64f2 | main | SE-02 proposer; unchanged |
| #487 | 1ca639435f2ecc12b8158d94795cdc0016917c23 | main | F3/concurrency atomic index, fsync, lifecycle; tests green |
| #488 | 8ac23abe8637baca02d77d0ec5d99d3d7004cca1 | main | canonical #197 baseline + raw-run report verification |
| #489 | c222631ca83f3c267a92e2302d31db7b3c78391a | fix/evolve-mandatory-results-fail-closed | gate orchestrator; unchanged |
| #490 | 599fd18e3bcf3a324ef1a7089db979785bc75f21 | main | F1 deep hidden-truth scan + F2 CriticSourceBindingV1 |
| #491 | 328770e97838782c385c0801f08741eabe65c63d | feat/evolve-se05-injection | injection; F2-aligned |
| #492 | f6b748fcc42ac0918489a8996bd7adcbe9392d2a | feat/evolve-experience-memory | memory store; tests green |
| #493 | d15d1732e4d30879d282c002d14d41b25bd15bf0 | main | corpus inventory; unchanged |
| #494 | 47ef6750d40926ad70b5ec3c8a54212740c9e121 | feat/infra-evolve-corpus-inventory | a-line inventory; unchanged |
| #495 | b5f983c7b765cc97379a4f40d84e862d5dd6cb96 | feat/evolve-experience-memory | F3 strict accepted history. Final2 raw shows test in_progress at capture; SUMMARY-round11 reports final heads test+modules green (verify live before reliance). |
| #496 | 767256c13a9e4934af71638592e0c146c462f491 | feat/infra-evolve-repair-bridge | SE-05C CLI; accidentally closed then reopened, reset labels/base intact |
| #497 | f242736b9fa0026691d6081c3165a92905ac8141 | feat/evolve-gate-orchestrator | F2 source binding + 8 required evidence source_* |
| #498 | 12e716cc4cd95e934153f5dcf26af3dbec2a2d3c | feat/infra-se06-v2-experiment-harness | rebased on #488 8ac23abe; SE-06 V2 validator; B6 validation script head |
| #499 | 9b03611b9cae27c1715f09394061c3bfe6f66e4c | main | SE-02/03/00 bridge; unchanged |
| #500 | e261188dd40292b04bd7cb7b68329e9a18239d4c | feat/evolve-se03-critic-loop | pre-gate loop; unchanged |
| #501 | fd8634b12a09acc305b19abaa9ab997cd90d90aa | feat/evolve-gate-orchestrator | D1 history fix; unchanged |
| #502 | 6df391326451df3b627ad3238d46f462da196317 | feat/infra-auto-repair-evolve | SE-05D memory hints; NF-4 operator-trust boundary |
| #503 | abda0427916e657df7bdafe753535282072d2b4e | feat/evolve-ledger-memory-bridge | R-503-IDEMP/LIFECYCLE/CONCURRENCY, reader/recovery, Port/Protocol design only. Final2 raw shows test in_progress at capture; SUMMARY-round11 reports green (verify live before reliance). |
| #504 | f56d772cea7d2d8132e68af6fc3b15c5addc6972 | main | A9 canonical validators in pipeline/evolve/ledger_contract.py + F4 Option B projection; 16 focused tests, 201 evolve; no consumer migration yet |

Open residuals: F1/F2/F3 addressed in round-11 heads above but M1 review/closure pending; F4 Option B recommended (task-134), A9 #504 implements projection, consumer migration pending M1 approval/freeze; #503 Port/Protocol design only; NF-6 / trust root P0-10 pending; no formal V2 evidence. Round-r raw-live-round12.json exists from another task; round-11 references above are the source for this batch. NOTE: a separate new roadmap file with literal §6.2–§6.8 headings was not present in the round evidence; existing roadmap-wave2d3 section 6 (P1 queue/SE-06) and round-m V3 / round-q B3/B5 basis used. Reconcile if a later roadmap differs.
