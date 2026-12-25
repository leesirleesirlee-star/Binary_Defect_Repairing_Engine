# Live-AI Fixture Evidence Audit (2026-12-24; current-main refresh 2026-12-25, module:infra)

**Status: READ-ONLY EVIDENCE INVENTORY; PROVIDER REQUEST METADATA MISSING/NOT_RUN.**
This document uses existing repository fixture/evidence only. No live/provider call
was made for this audit, no network/model call was made, no evidence was
backfilled or rewritten, and no verifier/Outcome/verdict claim is made here.
Base: current main `dd6bc071ea53e41655a2b101689dbd044362df0a` (audit snapshot main 4263e242); refreshed 2026-12-25. Scope: Sprint A A15/A16.

**Current-main refresh (2026-12-25):** current main is `dd6bc071ea53e41655a2b101689dbd044362df0a`; #414 merged at `1cc2139` (Service Guard + AUTH-04 SQLite approval authority), #461 at `dd6bc07`, #460 at `3e85fa1` (#354 CLOSED); #445-#453 remain open. Live read-only snapshot: 77 open PRs, 27 open non-PR issues, open PR priority P0 37 / P1 24 / P2 7, Batch 2A 13 PRs / 0 formal reviews. Closed-unmerged #360/#361/#364/#366 (and #370/#371) are not main capability; the historical 7/7 Cloud candidate evidence is controlled historical evidence only, NOT current main capability and not a full-verification claim. Missing provider request_id/response_sha256/metadata remain MISSING/not_captured and are never backfilled; no new live/provider run was made. Distinct evidence layers remain distinct: OutcomeV2 direct bindings (binary/candidate/contract/case_set/oracle/strategy/proof_refs/verification_result/job_id/mapped_from) versus binary hash binding, guest observation, and verifier verdict; compiler runtime snapshot, guest identity/attestation and backend identity are NOT direct OutcomeV2 bindings on current main (#448 remains open; merged #414/#461/#460 add no OutcomeV2 fields). No full-verification, P0 acceptance, production Verified/Release or trusted-capture claim.

## 1. Summary

| Item | Status in this checkout | Basis |
|---|---|---|
| Real provider fixture evidence | **PRESENT** for one fixture (null-deref-01, 3 runs, 2026-12-12) | docs/plan/evidence/live-ai-2026-12-12/ |
| Complete Provider request/response evidence | **MISSING** | request ID, explicit response_sha256 field, response metadata, timeout/retry/rate-limit and request content are absent from the saved 2026-12-12 records |
| 7-fixture 2026-12-18 live evidence | **NOT_RUN / MISSING in this checkout** | referenced by acceptance docs as tests/cloud/p0_live_ai_2026-12-18/**, not present in this workspace |
| New provider call / live run | **NOT_RUN** | read-only audit; synthetic fixtures only in tests |
| Overall provider-metadata completeness | **MISSING / NOT_RUN** | missing request ID and explicit response hash; never backfilled |

The existing 2026-12-12 evidence proves that a live-provider fixture run happened
and retains plan/candidate/guest/static-verdict files. It does **not** contain the
complete Provider request/response metadata required by this audit.

## 2. Existing evidence inspected (read-only)

| File | SHA-256 (first 16) | Note |
|---|---|---|
| docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json | c0699032876850a3 | 3 saved run records: plan_sha256, prompt_sha256, model, usage, raw, error |
| docs/plan/evidence/live-ai-2026-12-12/plan.json | 0d9894d17c14019d | chosen run-1 plan (fixture null-deref-01) |
| docs/plan/evidence/live-ai-2026-12-12/candidate.elf | 04115ddd8dfc8f6f | existing candidate (full SHA 04115ddd... in README) |
| docs/plan/evidence/live-ai-2026-12-12/edit-manifest.json | d4525e093b764917 | existing manifest |
| docs/plan/evidence/live-ai-2026-12-12/verdict-static-host.json | 0b10b174235cf328 | existing static-host verdict |
| docs/plan/evidence/live-ai-2026-12-12/guest/verdict.json | 2b1f5c1dbcd54ed8 | existing guest verdict |
| docs/plan/evidence/live-ai-2026-12-12/finding-v3.json | a87f6cb913793751 | frozen role binding |
| docs/plan/evidence/live-ai-2026-12-12/disassembly-view.json | 0e2641a217eb36dd | deterministic prompt input (not the prompt content) |

Related existing records/audits (no new evidence added):

- docs/acceptance/p0-final-acceptance-2026-12-18/06-provider-cloud-provenance.json:
  provider_request_ids is null; limitation "not exposed by existing benchmark tools".
- docs/acceptance/p0-final-acceptance-2026-12-18/14-provider-provenance-completeness.md:
  request IDs not_captured for all 7 fixtures; over-read-01 response_sha256 not
  stored; raw provider envelope metadata not captured by existing tools.
- docs/acceptance/p0-final-acceptance-2026-12-18/18-provider-metadata-review-and-overread-readiness.md:
  capture code (#366/#364/#370/#371) closed unmerged, not on main; old evidence limitations retained,
  not backfilled; over-read-01 raw response must not be reconstructed.
- docs/acceptance/p0-final-acceptance-2026-12-18/27-provider-capture-evidence-boundary-audit.md:
  provider_request_id not_captured all 7; over-read response_sha256 not_captured;
  do not fabricate/backfill; replay is not a new provider call.
- docs/plan/evidence/live-ai-2026-12-12/README.md and docs/plan/evidence/G5-LIVE-AI.md:
  context for the 2026-12-12 null-deref-01 live run.

## 3. Checker result on the existing saved records

Command (read-only, no network/model calls):

    python scripts/audit/live_ai_evidence_check.py --evidence docs/plan/evidence/live-ai-2026-12-12/audit-records-3-runs.json

Exit code: 1. Structured JSON status: **MISSING** (not OK), evidence kind
legacy_audit_records, backfilled: false, network_calls: 0, model_calls: 0.
Missing fields reported: created, endpoint, finish_reason, finished_at,
prompt_content, provider, provider_metadata, rate_limit, request_id,
response_metadata, response_sha256, retry, started_at, timeout_seconds.

| Run | prompt_sha256 | legacy plan_sha256 | sha256(raw) | plan_sha matches raw | request_id | explicit response_sha256 | timeout/retry/rate-limit | response metadata |
|---|---|---|---|---|---|---|---|---|
| 1 | a11ab656... | 675caf0a34ed... | 675caf0a34ed... | yes (audit only) | **MISSING** | **MISSING** | **MISSING** | **MISSING** |
| 2 | a11ab656... | aedd2101476a... | aedd2101476a... | yes (audit only) | **MISSING** | **MISSING** | **MISSING** | **MISSING** |
| 3 | a11ab656... | da511061b9e8... | da511061b9e8... | yes (audit only) | **MISSING** | **MISSING** | **MISSING** | **MISSING** |

plan_sha256 in these legacy records matches sha256(raw) for all three runs, so
the saved raw strings are internally consistent with that field. It is **not**
renamed to response_sha256 and is not used to fill the missing explicit
response hash; the 2026-12-12 records remain legacy evidence.

## 4. Provider metadata completeness

| Field | Status for existing 2026-12-12 records | Notes |
|---|---|---|
| provider identity / endpoint | **MISSING** | saved records carry model only (deepseek-flash), no provider/endpoint |
| model_requested | **MISSING** | only returned model recorded |
| model_returned | present (deepseek-flash) | per run |
| request_id | **MISSING** | not captured; do not infer from plan/candidate/response content |
| request_id_status | **MISSING** | no capture-path status field |
| prompt_sha256 | present (a11ab656...) | all 3 runs |
| prompt content | **MISSING** | prompt content not saved; disassembly-view.json is a prompt input, not the prompt |
| response_sha256 (explicit) | **MISSING** | legacy plan_sha256 is checked against raw but never used as response hash |
| response content (raw) | present | raw response strings in audit records |
| finish_reason / created | **MISSING** | no response envelope metadata |
| usage | present | prompt/completion/total tokens per run |
| timeout_seconds | **MISSING** | no timeout field |
| retry (attempts/retries/retryable/retry_after/history) | **MISSING** | no retry fields |
| rate_limit (limited/limit/remaining/reset/retry_after) | **MISSING** | no rate-limit fields |
| started_at / finished_at | **MISSING** | no timestamps |

## 5. What this means / closure path

- Real provider fixture evidence exists for null-deref-01 (2026-12-12), but
  complete Provider request/response metadata is **MISSING**. The 2026-12-18
  7-fixture evidence referenced by acceptance docs is **NOT_RUN/MISSING in this
  checkout** (the referenced directory is not present here), so it cannot be
  inspected or cited as present evidence from this workspace.
- This audit did not call a provider, did not run a model, did not use the
  network, did not write Outcome/Evidence/CAS, and did not execute a verifier.
- No request ID, response hash, provider metadata, timeout/retry/rate-limit field
  or response content was fabricated, inferred or backfilled.
- Closure requires a **new** real provider call after the capture path is
  effective/merged, persisting a canonical ProviderEvidenceV1 document (the
  strict input shape documented in scripts/audit/live_ai_evidence_check.py)
  with provider, requested/returned model, request_id (and
  request_id_status=available), prompt_sha256 + prompt content, explicit
  response_sha256 + response content, response metadata (finish_reason, created,
  usage), timeout_seconds, retry, rate_limit and timestamps, followed by new
  cloud verification. Existing historical files stay as history; no backfill.

## 6. Tests / synthetic fixture boundary

tests/infra/test_live_ai_evidence_check.py uses synthetic ProviderEvidenceV1
documents only to test completeness, missing request ID/response hash (=> MISSING,
never backfilled), timeout/retry/rate-limit validation, hash mismatches, content
path safety, secret-field redaction, legacy-record handling and no-network/no-write
boundaries. Synthetic documents are test fixtures, not live provider evidence.

## 7. Non-claims

- Not a new live run and not a provider request record.
- Not a provider-metadata completeness PASS: status is MISSING/NOT_RUN.
- Not a verifier, OutcomeV2, release or P0 acceptance claim; no existing
  candidate/guest/verdict evidence was modified or re-verified here.
- The historical 7/7 Cloud candidate evidence (acceptance docs 14/27; #360-era closed-unmerged work) is controlled historical evidence only, not current main capability and not a full-verification claim; #360/#361/#364/#366 (and #370/#371) are closed unmerged, not on main. OutcomeV2 binding, binary hash, guest observation and verifier verdict are distinct evidence layers; no full-verification claim is made.
