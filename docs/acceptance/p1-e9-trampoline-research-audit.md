# P1-3 E9 Trampoline Research-only PoC - Independent Audit

**Status: DRAFT audit (docs-only). No PoC implementation is changed in this PR; one correctness defect is recorded for a separate minimal fix PR (#379).**

- Audit date: 2026-12-18 (Asia/Singapore).
- Audited PR: #320 (p1/rewriter-backend-poc), base main aed7cb08ca698f6d1cac00fc10e76ace053f8f14, head 23cb5e3d5f0f440a31318f70fbcadf4e4cb35060; open/unmerged (not an ancestor of current origin/main db8c259). No formal current-head review at capture; CI modules/test green at capture (refresh at approval).
- Audit target files: docs/repair/REWRITER_BACKEND_POC.md, pipeline/repair/README.md, pipeline/repair/rewriter_backend_poc.py, pipeline/repair/rewriter_batch_poc.py, tests/repair/test_rewriter_backend_poc.py, tests/repair/test_rewriter_batch_poc.py.
- No execution of candidate bytes, no verifier/Outcome/repair-product path change, no contract change.
- P1-4 #322 (p1/scribe-backend-poc, head f9dab610) is a separate audit; not covered here.

## 1. Verification run on #320 head 23cb5e3d

Command:
    /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/repair/test_rewriter_backend_poc.py tests/repair/test_rewriter_batch_poc.py
Result: 4 passed, 1 warning.

Command:
    /tmp/bdre-venv/bin/ruff check pipeline/repair/rewriter_backend_poc.py pipeline/repair/rewriter_batch_poc.py tests/repair/test_rewriter_backend_poc.py tests/repair/test_rewriter_batch_poc.py
Result: All checks passed!

## 2. Audit area results

### C1. Research-only boundary - PASS
- PoC files are standalone modules under pipeline/repair/; grep shows no production imports of rewriter_backend_poc/rewriter_batch_poc outside tests/docs (only README reference). They are not wired into RepairJobV1 admission/apply, Jobs, GUI, Live-AI, verifier or OutcomeV2.
- Records set invariants candidate_executed=false and verified=false; docs state research-only, never a verdict writer, no execution/behavioural proof/capability/job/outcome integration/verified claim; no Outcome/EvidenceBundle/ReleaseEnvelope emitted.
- Tests do not execute ELF; fixture is read-only; candidate is returned as bytes and hashes only; no fixture paths embedded.

### C2. Candidate modification range derived from original binary and frozen Contract - PARTIAL / promotion gate G1
- The PoC validates the original ELF image, maps site_vaddr to a file-backed 5-byte site, requires opcode E8, optionally compares expected_site_bytes, and computes original_call_target from original bytes (rewriter_backend_poc.py:52-110).
- However the API accepts caller-supplied site_vaddr/expected_site_bytes; it does not accept or verify a frozen Contract/CaseSet, contract_sha256, defect site or allowed-edit scope, and does not bind the chosen site to a verified defect/caller. Tests pick the site from fixtures/stack-overflow-01/fixture-manifest.json, not from a frozen Contract.
- Research-only scope is honest, but promotion to product/repair path requires a contract-bound site/scope derivation gate; G1 must be closed before production integration.

### C3. Independent verifier: instruction boundaries, jump target, coverage, back-jump - GAP G2 (promotion gate)
- No independent verifier checks the rewrite. Only internal PoC validations exist (ELF parses, entry unchanged, site/trampoline bytes equal expected, RX/no W+X, rel32 range); invariants site_redirect_ok/trampoline_bytes_ok/original_call_preserved are self-reported.
- Tests assert internal byte encoding and redirect/back-jump targets but are not an independent verifier/behaviour proof; candidate_executed=false/verified=false.
- G2: before any fix/verified/production claim, an independent verification path (e.g. pipeline.verify two-proof gate) must validate instruction boundaries, jump/call targets, edit coverage, back-jump behaviour and behavioural equivalence. Not present in #320 (docs correctly defer it).

### C4. Out-of-bounds writes / overwrite / relocation / heuristic-as-fact - DEFECT P1-3-1 (separate fix PR)
Critical defect confirmed by probe: the displaced 5-byte E8 call was copied verbatim into the trampoline at a different vaddr, but E8 rel32 is IP-relative, so its target shifted by (trampoline_vaddr - site_vaddr).
- Probe on fixtures/stack-overflow-01/vuln.elf: site vaddr 0x401194 bytes e8c7feffff -> original target 0x401060; trampoline vaddr 0x405000; copied trampoline call bytes decoded to 0x404ecc (delta 0x3e6c, wrong target). Record still reported invariants original_call_preserved=true/trampoline_bytes_ok=true, and tests only asserted displaced bytes == original site bytes, not the decoded target.
- Batch rewriter chain uses the same single-site rewriter, so all batch trampolines inherited the wrong call target.
- Fix (separate PR #379, module:repair, based on #320): re-encode displaced E8 to original_target from trampoline_vaddr (rel32 range checked), record original_site_bytes vs displaced_call_bytes/target, assert decoded target in single and batch tests, update docs. Do not mark verified/outcome; no verifier wiring.
- Other bounds checks reviewed: site mapping/5-byte bounds, E8 shape, expected bytes, rel32 range for redirect/back-jump, injected RX/no W+X, entry unchanged, injected segment bounds via segment_inject helper; tests cover refusal codes; no out-of-bounds write found in tested paths. PHDR/segment injection is intentional injected-segment metadata; docs disclose it. No heuristic is promoted to a fact, but self-reported original_call_preserved was false (P1-3-1).

### C5. Experimental success not upgraded to repair/verified/releasable - PASS
- Records mark candidate_executed=false and verified=false; docs state no execution/behavioural proof/independent compliance proof/verdict; no capability/job/outcome integration; no verified/Outcome claim.
- No evidence of claiming production fix or release; research-only naming/docs; tests assert hashes/invariants only.
- Note: self-reported original_call_preserved=true was misleading due P1-3-1; fix PR corrects re-encoding and tests.

### C6. Explicit Go/No-go and fail-closed behavior - PARTIAL / G3
- Fail-closed error codes are explicit and tested (invalid_elf, unsupported_elf_type, invalid_site_address, site_not_mapped/out_of_bounds, site_bytes_mismatch, site_not_call_rel32, no_injectable_executable_space, rel32_out_of_range, entry_changed, site_redirect_failed, trampoline_verify_failed, injected_segment_not_rx; batch invalid_sites/duplicate_site/too_many_sites/batch_verify_failed). Unknowns/limits are documented (single shape, fixed 10-byte trampoline, no relocation beyond trampoline, no CFG).
- G3: docs have Honest scope but no explicit Go/No-go promotion checklist. Promotion gate must require at least: contract-bound site/scope (G1), independent verifier/behaviour proof (G2), correct displaced-call re-encoding (P1-3-1 fixed), return-address/stack semantics review (call target observes trampoline+5 as return address before E9 back; equivalence needs proof), no production/Outcome wiring until then. Recommendation: add explicit Go/No-go gate before promotion.

## 3. Summary

| Area | Result |
|---|---|
| C1 research-only boundary (not in RepairJob/Apply/Live; no Outcome) | PASS |
| C2 candidate range from original binary + frozen Contract | PARTIAL; promotion gate G1 (caller-supplied site, no contract binding) |
| C3 independent verifier checks boundaries/targets/coverage/back-jump | GAP G2; internal self-checks only, no independent verifier/behaviour proof |
| C4 out-of-bounds/overwrite/relocation/heuristics | DEFECT P1-3-1: displaced E8 call target not re-encoded; wrong target (0x401060 -> 0x404ecc); batch inherits; fix PR #379 |
| C5 experimental success not upgraded | PASS (verified=false/candidate_executed=false; no Outcome/claim) |
| C6 Go/No-go + fail-closed | fail-closed codes PASS; promotion Go/No-go checklist missing (G3) |

## 4. Follow-up / limitations

- Separate minimal fix PR #379 (module:repair, base #320 branch p1/rewriter-backend-poc, head 8c0c3209...) fixes P1-3-1 re-encoding + tests/docs; audit PR contains no implementation.
- G1/G2/G3 are promotion gates, not claims that the research PoC is product-ready; no repair/verification claim is made.
- #320 is open/unmerged; refresh baseline/CI/review after merge/rebase. M2 does not self-approve/merge.
