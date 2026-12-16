# WS2b-3: S1 Jobs orchestration service

## Scope

This slice wires an admitted RepairJobV1 to the already-merged S1 engine
(WS2b-1) and the two independent Verify components (WS2b-2). Jobs owns the
orchestration order, frozen context construction, input-integrity gate and
content-addressed result bindings. It does not implement repair algorithms,
run a candidate on the host, or make a verdict independently of the two proofs.

The change is confined to:

- pipeline/jobs/s1_service.py
- pipeline/jobs/admission.py
- tests/jobs/test_s1_service.py
- docs/jobs/WS2B3_S1_SERVICE.md

No schema, interface, ADR, Guest or Verify source is changed by this module:jobs
slice.

## Admission contract rules

admission._parse_contract_file() accepts two distinct types:

- ContractBindingV1 remains a lightweight static admission binding. It can
  produce an accepted WS2a job, but it is not sufficient to enter the S1 service.
- RepairContractV1 is schema- and semantics-validated and persists the same
  existing RepairJobV1.contract summary shape:
  artifact_ref, sha256, schema, binary_sha256, case_set_sha256.

The parser recomputes the SHA-256 from the submitted bytes. A caller-provided
digest is not trusted, and the artifact reference must be
var/artifacts/sha256/<actual-sha256>. build_general_job() then checks the
contract's binary and case-set bindings against the admitted binary and valid
case set. A mismatch is analysis_only, not accepted.

The Jobs PR intentionally does not add contract size, contract_id,
defect_class, or stdin size to RepairJobV1. Those fields belong to the S1
context and are bootstrapped from safely opened content-addressed artifacts.

## Public API

prepare_context(job, strategy_artifact, *, root) -> dict

- job must validate as an accepted general_upload RepairJobV1.
- job.contract.schema must be RepairContractV1; ContractBindingV1 is
  rejected at the S1 boundary.
- strategy_artifact is a frozen descriptor with exactly
  artifact_ref, size, sha256, and schema=StrategyArtifactV1. It is
  not inline strategy JSON, a backend, or a proof provider.
- The contract and strategy artifacts must be safely readable JSON objects
  with valid schemas. Contract semantics are checked before context creation.
- Contract ID/defect class and actual contract size are read from the contract
  artifact. stdin size is obtained from the referenced stdin artifact because
  the existing RepairJobV1 schema intentionally does not carry it.
- The resulting object is validated against S1InputContextV1 and
  validate_input_context_semantics().

execute_s1_job(job, strategy_artifact, *, root, out_dir=None) -> dict

1. Build the context and calculate the canonical S1InputContextV1 hash.
2. Re-open every referenced binary, contract, strategy, raw-case and stdin
   artifact using directory FDs and no-follow opens. Check regular-file type,
   exact size and SHA-256; revalidate the full contract and strategy schemas
   and confirm the contract's binary/case-set bindings.
3. If the second pass fails, return the strict closed
   input_integrity_failed result. The engine, compliance checker and
   behaviour checker are not called.
4. Call the fixed pipeline.repair.s1_engine.apply_strategy(). A
   StrategyError (or an unexpected engine exception) maps to
   strategy_failed; an ostensibly applied result with missing, malformed or
   mismatched candidate/manifest evidence maps to candidate_generation_failed.
   The Jobs service does not inspect error-message text to infer an
   unsupported strategy code.
5. Store candidate and edit manifest in the immutable
   var/artifacts/sha256/<sha256> store and bind the actual byte hashes.
6. Call the independent compliance checker and behaviour checker separately.
   A failure or absence of one proof does not suppress the other checker.
   Persist the complete compliance record and the exact persisted behaviour
   proof bytes as content-addressed artifacts.
7. Mark the claim verified only when engine execution completed, both proof
   statuses are passed, the two proof bindings match the same context and
   candidate, and every required SHA-256 binding is present. Otherwise the
   result remains unverified with the precise missing/failed reason code.
8. Validate the result against S1ExecutionResultV1 and
   validate_execution_result_semantics() before returning it.

## Failure semantics

- A job that is not schema-valid, not accepted, uses a binding-only contract,
  has no valid cases, or cannot bootstrap a legal context is rejected from
  the service entry (S1ServiceInputError).
- Once a legal context has been built, a missing file, symlink, wrong type,
  size mismatch, hash mismatch, or contract/content binding mismatch on the
  second pass produces only input_integrity_failed. Neither proof component
  is called.
- Engine failure results are closed: both proofs remain not_run; candidate,
  manifest and proof hashes remain null; only strategy_failed or
  candidate_generation_failed is emitted.
- Compliance statuses map to passed, failed, unsupported or not_run.
  Behaviour statuses map to passed, failed or not_run. not_run never satisfies
  a proof requirement.
- The result is an evidence record, not a general equivalence claim. The
  current behaviour oracle is the Verify component's frozen case-set
  exit-code oracle; stdout/stderr are captured as observations but are not
  part of that oracle.

## Backend and test boundary

The service has no caller-injectable backend/provider argument. Verify resolves
the production guest backend internally. While no attested production adapter
is configured, _resolve_backend() returns unavailable and the behaviour proof
is not_run; this must remain behaviour_missing, never passed.

The end-to-end test monkeypatches only Verify's internal _resolve_backend()
to a test-double guest backend. That backend synthesizes observations and
never executes either ELF. The test demonstrates orchestration, content binding
and proof gating; it is not evidence that production guest isolation is
deployed or attested.

Jobs imports Verify APIs only; it does not import guest, pipeline.ai, or
pipeline.audit directly and does not implement a repair or verification
algorithm.

## Deferred Guest hardening note

WS2b-3 does not modify Guest. The current Guest runner has per-case cgroup-v2
placement and process-level rlimits, but its cleanup path still needs a
fail-closed confirmation that the cgroup is empty if cgroup.kill/fallback
operations fail. The current rlimits are per-process, not aggregate cgroup
memory.max/pids.max/cpu.max quotas. Therefore this Jobs slice makes no
stronger production isolation or aggregate-resource-limit claim than the
Guest/Verify evidence actually attests.
