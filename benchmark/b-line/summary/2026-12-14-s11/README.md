# S1.1 contract & evidence integrity (2026-12-14)

Response to the PR #248 review: the S1 candidate used an *injected* executable
segment (new_pt_load, 4096 bytes at 0x405000) while the S1 contract text claimed
"zero cave" and listed "new segment" as forbidden. That was a real contract /
implementation / evidence inconsistency (and it also affected the 7 earlier
guard-live cases, whose contracts said "new segment" forbidden although the
audited apply path injected via ADR-0011). Decision A was taken: keep the
documented injection mechanism, formally revise the frozen contracts to
authorize it with audited per-case bounds, enforce it in the engine and
revalidate every case. Historical evidence is preserved untouched; this
directory is the new evidence under the revised contracts.

## What changed

- schemas/ContractV2.schema.json: allowed_edits.injection policy (strict):
  allowed, kinds, max_new_segment_bytes, max_injected_segment_count,
  max_stub_bytes, max_data_bytes, flags=RX, alignment, conditions.
- 8 contracts revised (6 Juliet guard cases, CWE-476 argv, CWE-476 stderr):
  injection explicitly authorized as new_pt_load only, one segment, RX, 4096
  bytes max, page aligned, per-case stub caps (38/38/36/36/33/33/27/90 bytes),
  data caps (0/0/0/0/0/0/0/20 bytes); "unauthorized new segment" is forbidden.
  Original contracts are preserved under
  benchmark/b-line/summary/2026-12-14-s11-contract-revision/contracts/.
- strategy_engine.py (v0.1): reads contract.allowed_edits; prefers a real zero
  cave; injects only when the contract authorizes it and within its bounds;
  fails closed otherwise; verifies binary SHA256, full displaced instruction
  bytes, contract/fixture/artifact SHA256; computes all manifest checks from
  actual bytes (no constants); manifest carries edits + injection delta.
- contract_compliance.py: independent re-derivation: original SHA -> contract
  SHA -> fixture SHA -> instruction bytes -> declared edits -> ELF segment
  delta -> reconstructed candidate -> candidate SHA; injection policy checks
  (kind, RX/no W+X, size cap, alignment, single new PT_LOAD, entry unchanged,
  original loads unchanged); manifest rebuild from original + contract +
  artifact must equal candidate and manifest bytes.
- run_open_strategy.py: binds provenance from the runner (requested_model,
  provider_response_model, model_declared_by_model; the model's self-declared
  string is never the provenance model); separates declared_validation_plan
  from executed_checks (frozen CaseSet).

## S1.1 experiment rerun (same case, new contract, contract-aware engine)

- model: deepseek-flash (provider response model: deepseek-flash; the model
  self-declared "claude"/"gpt-5"/"strategy-author" in its attempts, recorded
  only as model_declared_by_model — exactly the provenance issue the review found);
- 2 attempts: attempt 1 rejected by the strict Artifact schema (extra fields in
  validation_plan; 2,612 tokens), attempt 2 valid + verified (14,542 tokens);
  wall 73.6 s (run after review round 2 hardening);
- strategy: null-deref load guard, predicate destination != 0, atoms
  [write_stream(fd=2), branch_error_block], 3 declared validation experiments;
- cave_path: authorized_injection (new_pt_load, RX, 4096 bytes at 0x405000);
- candidate sha256: 1a2a9b74418b6ca52e0ce72a93e3fae84c0424dce632dc7c657b78d2f3305d4f
- verdict sha256: 6a75984aca7ce6c8e0f5aa9a73d77457321fb6f9393bee1d2b8590ac02ba7aa1
- executed_checks (frozen CaseSet, independent oracle): invalid-null pass,
  valid-default pass, valid-safe pass, verdict verified;
- contract_compliance: compliant=true, failed=[], rebuilt candidate identical +
  rebuilt manifest identical (from original binary + contract + artifact);
- legacy closed set with the same predicate: error_branch / continue_stdout /
  continue / terminate all rejected (stderr diagnostic + error block cannot be
  expressed by the old enum).

## Files

- cases/cwe476-null-deref-stderr-01/: strategy-artifact.json,
  strategy-manifest.json, candidate.elf, prompt.json, response.txt,
  response-meta.json, guest/, result.json, compliance.json.

## Review round 2 hardening (same PR, after review of 299ad2c)

- contract_compliance.py independently whitelists edit regions: exactly one
  patch_site at the frozen site redirecting to the declared stub and one
  stub_code inside the authorized injected segment (or a zero cave of the
  original); extra/duplicate/overlapping/out-of-bounds edits and unlisted names
  fail closed; the program-header delta must be exactly the one authorized
  entry; no-injection candidates must keep binary size and headers; the
  injected segment p_align is checked; contract.binary_sha256 is verified
  independently; strategy manifests missing contract/fixture hashes are
  non-compliant.
- strategy_engine: per-case stub/data caps run on BOTH zero-cave and injection
  paths; cave search uses per-case caps (not CODE_LIMIT) and falls back to
  injection only when no cave satisfies the per-case bound.
- tests: the previously empty special-casing test is now a real malicious
  Artifact rejection test (extra fields, expected output, verdict/oracle
  override, literal payload in write_stream, expected_override in plan); new
  tests cover unlisted edit regions, missing manifest bindings, contract binary
  SHA, p_align and the zero-cave stub-cap helper; 35 unit tests pass.

## Review round 3 (S1.1.2)

- contract_compliance.py now enforces the per-case stub/data caps on BOTH paths
  (shared block, not inside the injection branch; strategy manifests missing
  stub_data_len fail closed) and, for the zero-cave path, independently proves
  the cave lies completely inside an original executable, non-writable PT_LOAD.
- strategy_engine zero-cave search filters caves to original executable,
  non-writable PT_LOADs and re-checks after compilation, failing closed.
- 4 new zero-cave tests: positive compliant case, stub over cap, data over cap,
  cave in writable/non-executable memory; 39 unit tests pass; evidence
  regenerated (S1 compliance 32 checks; 7 guard cases revalidated: compliant +
  verified, 30 checks each).
- Permanent design rule recorded in
  docs/plan/32-independent-verification-redline.md and AGENTS.md rule 11.

## Honest boundary

- The experiment shows AI can compose a previously unregistered atom
  composition under a revised, explicitly authorized contract; it does not show
  autonomous detection of strategy-space insufficiency (the prompt states the
  legacy closed set cannot express the required behaviour) nor transfer to
  other programs; declared_validation_plan is recorded as declared, not
  executed; no weights were trained.
- Historical S1 evidence (2026-12-14-open-strategy) and the guard-live evidence
  (2026-12-14-guard-live) are kept unchanged and marked "historical evidence —
  superseded for contract compliance by S1.1".
