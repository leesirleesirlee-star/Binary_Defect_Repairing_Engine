# #356/#357 Provider Capture Evidence Boundary Audit

**Status: audit-only; PROVIDER_CAPTURE_EVIDENCE_BOUNDARY: PARTIAL/OPEN. Real-provider evidence for 7 fixtures exists in #360 (open PR), with explicit not_captured/not_returned gaps; provider metadata capture PRs #366/#370/#371 are open/unmerged and have not been exercised in a new real cloud run; no fabricated backfill. Not a P0 closure or production SUPPORTED claim.**

- Date: 2026-12-18 23:15 Asia/Singapore; baseline includes #360 branch head 44bd6c7f, #361 f2696d29, #366 25810f45, #370 81801c98, #371 61f0b7f1; main 0d0ce564867d.
- Sources: tests/cloud/p0_live_ai_2026-12-18/** on #360 branch; #360/#366/#370/#371 PR bodies/diffs; #362 readiness 18; 24 guest audit; #382/#383 audits.

## 1. Evidence matrix (committed #360 live-ai.json)

| Fixture | live_model_call / mock_transport | prompt_sha256 | response_sha256 | provider_request_id | response metadata/usage/model | cloud acceptance (#360) |
|---|---|---|---|---|---|---|
| null-deref-01 | true / false | present | present | null + note: not exposed by existing benchmark tools | model/usage present; request id not captured | verified in cloud run (7/7) |
| stack-overflow-01 | true / false | present | present | null + same note | model/usage present; legacy ContractV1 path | verified in cloud run; legacy path limitation |
| heap-overflow-01 | true / false | present | present | null + same note; provider-record.json exists for guard path | model/usage present; provider-record exists | verified in cloud run |
| over-read-01 | true / false | present | **null** + note: not stored by run_auto; plan/prompt/candidate evidence retained; provider call record not persisted | null + note: not exposed by existing tools | model/prompt/plan/candidates + 3-attempt failure-history present; response_sha256 not captured | verified in cloud run; metadata gap remains |
| format-string-01 | true / false | present | present | null + same note | model/usage present | verified in cloud run |
| double-free-01 | true / false | present | present | null + same note | model/usage present; response files present | verified in cloud run |
| use-after-free-01 | true / false | present | present | null + same note | model/usage present | verified in cloud run |

Cloud acceptance: #360 PR body records run 50264568670 on head 44bd6c7f with 7/7 fixtures verified on GitHub Ubuntu x86_64 via guest/run_cases.py + independent pipeline.verify.verdict; CI cloud native acceptance success at 44bd6c7f. #360 is OPEN/unmerged; cloud evidence is real but not a production SUPPORTED claim.

## 2. Missing-metadata classification (do not conflate)

| Field | State | Reason / evidence | Allowed handling |
|---|---|---|---|
| provider_request_id (all 7 committed records) | **not_captured** at generation time | Existing benchmark tools/run_auto/run_live_repair did not surface/write provider response id; note says "provider response id not exposed by existing benchmark tools" — this is not proof the provider did not return an id | Keep null; do not backfill; re-capture with #366/#370/#371 effective or record as unavailable |
| response_sha256 (over-read-01) | **not_captured** | run_auto path did not persist response hash/provider call record; response_sha256_note and failure-history retained | Keep null; no synthetic hash; re-capture with #370 run_auto capture + new real provider call |
| response_sha256 (other 6) | captured | live-ai.json hashes; response files/candidates retained | usable as recorded provenance for those fixtures |
| response metadata (request_id/finish_reason/created/usage) | partially captured in #360 history (model/usage); request id not captured | #366 extract_response_metadata adds safe fields (provider_request_id/request_id_status/model/usage/finish_reason/created, redacts sensitive keys); #370 infra and #371 AI persist it | capture code exists in open PRs; must be effective/merged and exercised in a new cloud run before claiming completeness |
| provider request id not returned by provider | not_applicable/unavailable case | #366 provider metadata uses request_id_status available/not_provided_by_provider | Only after #370/#371 effective capture may a field be marked not_provided_by_provider; must not be invented now |
| replay | not a new provider call | #389 legacy replay tests assert 0 transport calls; replay evidence must not be presented as new generation | preserve replay/non-generation distinction |

## 3. PR boundary status

| PR | Module | Head | State | Role / gap |
|---|---|---|---|---|
| #360 | infra | 44bd6c7f | open | live candidates + cloud acceptance evidence; provider metadata gaps above; not merged |
| #361 | ai | f2696d29 | open | bounded-scan guard authoring; open |
| #366 | ai | 25810f45 | open | extract_response_metadata + run_plan fields; tests; not merged |
| #370 | infra | 81801c98 | open (base #366 branch) | run_live_repair/run_auto provider-metadata sidecar + tests; modules red pending #372 merged/rebase; not merged |
| #371 | ai | 61f0b7f1 | open (base #361 branch) | guard_authoring metadata persistence; stacked on #366/#361; not merged |
| #372 | infra | 509775cd | open | governance dependency update; blocks #370 modules; not merged |
| #389 | gui | 998b792a | open | replay zero transport sentinel; independent |

## 4. Conclusions / required follow-up

- Real-provider evidence for 7 fixtures exists with explicit limitations; #360 remains OPEN and unmerged. Do not claim provider capture completeness: provider_request_id is not_captured for all committed records and over-read-01 response_sha256 is not_captured.
- After #366/#370/#371 are authorized/merged and #372/#361 dependencies resolved, run a NEW real-provider/cloud re-capture (new run ID, new hashes, no old backfill) to close over-read-01 and provider request ID gaps; until then keep PRODUCTION/complete-provider evidence as OPEN/EVIDENCE_PENDING.
- Do not fabricate provider responses/request IDs/response hashes; do not turn test values into real evidence; do not expand Live-AI production scope before D4.
- Relation to D4: #356/#357/#353 live-AI/provider scope is a candidate DEFERRED_WITH_ACCEPTANCE or P0_BLOCKING decision for M1 in 28-d4-scope-impact-analysis.md; no M2 decision.


## 5. Live-AI read-only inventory 2026-12-19 (main 7fce8673; D4 pending)

- Current PRs: #372 merged dfb859be0f2e; #360 (7/7 cloud evidence, open; base old main); #361 open (base old); #366 open (base old main); #370 open (base #366; modules failure pending rebase); #371 open (base #361); D4 PENDING_FORMAL_M1_D4; provider capture PARTIAL/OPEN.
- Seven fixtures at evidence snapshot: prompt_sha256 7/7; response_sha256 6/7, over-read-01 not_captured; provider_request_id 7/7 not_captured (not not_provided_by_provider); model/usage present.
- Default paths (from #360 evidence): null-deref-01/heap-overflow-01/double-free-01/use-after-free-01/format-string-01 via run_live_repair real provider -> FixPlanV3 -> deterministic apply (format-string also via apply_plan CLI; double-free/use-after-free via apply_bypass_call); stack-overflow-01 legacy ContractV1 path; over-read-01 via run_auto.py --planner live (failure-history 3 attempts; response_sha256 not persisted).
- Guard class schema/compiler/validator: pipeline/ai/guard_authoring.py and guard class schema are NOT present on main; they are introduced/refined by open PRs #361/#371 and docs #373. No main-branch claim of complete guard classes or compiler/validator.
- GUI plan_origin=live_model: current main GUI emits plan_origin=human_template (or null), no live_model product path; #353 product live orchestration remains not implemented; cloud 7/7 evidence is research/acceptance evidence only.
- Provider metadata capture code (extract_response_metadata/run_plan fields) is in open #366/#370/#371, not in merged main; no backfill of old request IDs/response hashes; after D4 scope decision and capture PRs effective, new real provider calls/run IDs required (over-read-01 included).
