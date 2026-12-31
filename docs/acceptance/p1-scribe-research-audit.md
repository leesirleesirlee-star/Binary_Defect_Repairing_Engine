# P1-4 Scribe-style Research-only PoC - Independent Audit

**Status: DRAFT audit (docs-only). No PoC implementation is changed in this PR; no critical code defect was found in the research-only slices, but D3/D5/D6 gaps are recorded as promotion gates.**

- Audit date: 2026-12-18 (Asia/Singapore).
- Audited PR: #322 (p1/scribe-backend-poc), base main aed7cb08ca698f6d1cac00fc10e76ace053f8f14, head f9dab610775f90ffedbe7498ec9fcfd6a6fd5bc9; open/unmerged (not an ancestor of origin/main db8c259). No formal current-head review at capture; CI modules/test green at capture (refresh at approval).
- Audited files: docs/repair/SCRIBE_BACKEND_POC.md, pipeline/repair/README.md, pipeline/repair/scribe_backend_poc.py, pipeline/repair/scribe_validity_argument.py, tests/repair/test_scribe_backend_poc.py, tests/repair/test_scribe_validity_argument.py.
- No execution, no verifier/Outcome/repair-product path change, no contract change.

## 1. Verification run on #322 head f9dab610

Command:
    /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/repair/test_scribe_backend_poc.py tests/repair/test_scribe_validity_argument.py
Result: 6 passed, 1 warning.

Command:
    /tmp/bdre-venv/bin/ruff check pipeline/repair/scribe_backend_poc.py pipeline/repair/scribe_validity_argument.py tests/repair/test_scribe_backend_poc.py tests/repair/test_scribe_validity_argument.py
Result: All checks passed!

## 2. Audit area results

### D1. Research-only isolation - PASS
- scribe_backend_poc / scribe_validity_argument are standalone modules under pipeline/repair/; grep shows no production imports outside tests/docs (only README reference). Not wired into RepairJobV1 admission/apply, Jobs, GUI, Live-AI, verifier or OutcomeV2.
- Records declare validity.candidate_executed=false, validity.verified=false; argument record claims proofs_independently_verified=false, candidate_bytes_revalidated=false, candidate_executed=false, verified=false, general_capability_claimed=false.
- Docs explicitly state research-only, no decompilation/source patch generation/recompilation/retrofit, no execution, no capability/job/outcome integration, no verified claim. Tests never execute ELF; no fixture/source paths in records.

### D2. Candidate strategy vs authorized execution - PASS
- validate_scribe_rewrite(original, candidate, plan) returns only a ScribeRewriteRecordV1 (hashes/counts/ranges/checks); it performs no apply, no approval, no capability/job/outcome integration, no execution, and no authorization decision.
- validate_scribe_validity_argument(rewrite_record, argument) returns only a structural ScribeValidityArgumentRecordV1; it is not an approval, not a verdict, and does not authorize execution/apply. Fail-closed errors for invalid plan/binding/proof/scope/self-verification.
- Tests assert records/invariants and refusal codes only; no code path promotes a proposal to execution/approval.

### D3. Evidence provenance - PARTIAL / promotion gate G-D3
- Plan binds toolchain name/version, source_patch_sha256, decompiler_output_sha256, function_ranges; record binds plan_sha256, source/candidate sha256+length, toolchain, function ranges, changed bytes/ranges; argument binds rewrite_record_sha256 + source/candidate/plan hashes. Tests cover bindings and refusals.
- Gaps: no model/prompt/provider response metadata, generation timestamp, error record or decompiler/tool invocation log; plan source patch/decompiler output hashes are declared inputs, not independently produced/verified by this PoC; no contract/fixture identity binding in record (only hashes). Docs disclose declared inputs; research scope is honest, but full provenance chain is not present for promotion.

### D4. Reproducibility - PASS for footprint/argument validation
- Same-size in-place validation is deterministic: repeated call returns equal record (tests/repair/test_scribe_backend_poc.py::test_same_size_declared_function_rewrite_is_recorded). Canonical plan hash and canonical argument/record hash are deterministic; tests cover deterministic outputs and refusals.
- No model generation/recompilation is performed, so generation reproducibility is outside this slice; uncertainty/limitations are explicitly recorded (declared inputs, proof contents not verified, no semantic equivalence).

### D5. Independent proof: edit scope and behaviour - GAP G-D5 (promotion gate)
- Edit-scope containment is checked against plan-declared executable function ranges (validate_scribe_rewrite): size unchanged, ELF header/PHDR unchanged, no W+X, changed bytes inside declared ranges, overlap/duplicate/outside-executable refusals. The ranges are plan-declared, not derived from a frozen Contract/approved scope.
- validate_scribe_validity_argument is structural only: proof contents, verifier identities, outcomes and candidate bytes are declared inputs and not verified; independence is enforced only by slug distinctness/non-reserved verifier names + distinct proof hashes + outcome string "pass", not by cryptographic/trust-root verification. Claims correctly say proofs_independently_verified=false and candidate_bytes_revalidated=false.
- No independent behaviour-equivalence/edit-range verifier or two-proof gate is wired. Before promotion, independent verification of behaviour and edit scope (and contract-bound ranges) is required; "argument complete" must not be treated as semantic equivalence/correct repair.

### D6. Go/No-go preventing unqualified results entering production - PARTIAL / G-D6
- Fail-closed codes are explicit and tested (invalid_elf, unsupported_elf_type, size_changed, structural_header_changed, wx_segment_present, invalid_plan, duplicate_function_name, overlapping_function_ranges, function_outside_executable_segment, no_changes, undeclared_change; invalid_rewrite_record, invalid_argument, invalid_binding, invalid_proof, self_verification, verifier_not_independent, proofs_not_independent, invalid_scope).
- No production/wiring/approval/verifier route was found; research-only labels and claims block Verified. However docs have "Honest scope" but no explicit Go/No-go promotion checklist. Required before production: contract-bound scope, independent proof/verifier outcome verification, provenance/error logs (D3), explicit Go/No-go gate, two-proof gate and human approval. No critical machine-code correctness defect comparable to P1-3-1 was found in the tested footprint/argument logic.

## 3. Summary

| Area | Result |
|---|---|
| D1 research-only isolation | PASS |
| D2 candidate strategy only, no authorized execution/approval | PASS |
| D3 evidence provenance (inputs/model/prompt/output/version/hashes/errors) | PARTIAL; G-D3: declared plan inputs only, no model/prompt/error/compiler invocation provenance, no contract binding |
| D4 reproducibility | PASS for footprint/argument validation; generation not implemented; limitations declared |
| D5 independent proof of edit scope/behaviour | GAP G-D5: plan-declared ranges; structural slug/proof validation only; no independent behaviour/two-proof verification; claims honestly false |
| D6 Go/No-go / fail-closed | fail-closed codes PASS; explicit promotion Go/No-go missing (G-D6) |

## 4. Follow-up / limitations

- No minimal code-fix PR is opened from this audit: tested footprint/argument logic is fail-closed and does not claim verified/semantic equivalence; D3/D5/D6 are promotion gates, not proof of production readiness.
- Research-only boundary remains; no execution, no verifier/Outcome wiring; all candidate generation/recompilation remains later work.
- #322 is open/unmerged; refresh baseline/CI/review after merge/rebase. M2 does not self-approve/merge.


## Update 2026-12-19 (main 7fce8673; PRE-MERGE research audit)

- Audit doc branch merged main 7fce8673 (merge 419c277e); original findings remain historical.
- #322 (p1/scribe-backend-poc) merged main 7fce8673 and is now head 2e42647cca0b5bc056def0e199f8f5afe73c17ae (base main; tests/repair/test_scribe_backend_poc.py + test_scribe_validity_argument.py 6 passed; module:repair/import/ruff OK; CI rerun; 0 approvals).
- Per Plan 44 P1-4, current #322 remains a footprint/validity-argument PoC, NOT a complete SCRIBE-style Binary-aware Recompile + function retrofit + trace-level differential validation pipeline; decompiler/recompile/retrofit/ABI/relocation/import/independent M3 verification and Go/No-Go remain OPEN/RESEARCH. D1-D3 M1 decisions do not make Scribe PoC verified. P1-4 stays RESEARCH/OPEN.


## Follow-up 2026-12-19

- #322 head e4616a1a adds pipeline/repair/scribe_retrofit.py (ScribeRetrofitPlanV1) and tests/repair/test_scribe_retrofit.py (29 repair tests passed including existing Scribe tests): validates original/unmodified-recompiled/patched-recompiled/candidate hash bindings, toolchain declarations, in-place same-size function replacement, relocation/import policy, ABI policy (calling convention/stack alignment/preserved registers/zero stack delta), and a trace-level differential plan with case IDs and unmodified-vs-original equivalence requirement; fail-closed; returns plan_valid only with candidate_executed=false, verified=false, go_no_go=NOT_EVALUATED.
- Audit position remains PRE-MERGE and research-only: the new module is a plan validator, not actual decompilation/recompilation/retrofit/execution/trace comparison and not M3 verification. D3/D5/D6 gaps and P1-4 RESEARCH/OPEN remain; no Go/No-Go or capability claim. #322 remains an independent open PR requiring current-head review; the earlier footprint/validity PoC limitation is unchanged.
