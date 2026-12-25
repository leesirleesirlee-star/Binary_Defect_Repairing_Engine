# S4 rollback authorization record (P2-1 follow-up, issue #331)

Owner: M2 `module:evolve`; approval pool M1/M3/M4/M5. Offline authorization record only.

`pipeline/evolve/rollback_authorization.py` complements the P2-1 offline promotion
record by binding a human-authorized rollback from a promoted non-baseline candidate
to the frozen baseline: candidate/config/promotion hashes, baseline candidate and
evaluation hashes, reason, requested_at and a declared human approver.

## Contract (`RollbackAuthorizationV1`)

- `rollback_id` slug; `from_candidate` with non-baseline candidate id, candidate/config/
  promotion-record SHA-256; `to_baseline` with `candidate_id=baseline`, baseline
  candidate SHA-256 and evaluation SHA-256 (distinct from the candidate hash);
- non-empty `reason` and `requested_at`; `approval` with `approver_type=human` and a
  non-system/model/agent/automation/self approver;
- `seal_rollback_authorization` adds `authorization_sha256` over
  `RollbackAuthorizationV1\n` + canonical JSON; `validate_rollback_authorization`
  verifies the hash and returns `RollbackAuthorizationRecordV1` with bindings, checks,
  and claims: `rollback_applied=false`, `autonomous_rollback=false`,
  `service_availability_claimed=false`, `human_authorization_declared=true`,
  `human_authorization_independently_attested=false`, `baseline_restoration_verified=false`;
  plus limitations and no fixture/source paths.

## Fail-closed codes

`invalid_authorization`, `invalid_from_candidate`, `invalid_baseline_target`,
`same_candidate`, `invalid_reason`, `invalid_requested_at`, `invalid_approval`,
`human_approval_required`, `authorization_hash_mismatch`.

## Honest scope

- Authorization record only: no branch/main mutation, file restoration, rollback
  application, deployment or availability check is performed.
- Candidate/config/promotion/baseline hashes and the human approver are declared fields,
  not independently attested against artefacts or identity records.
- Actual rollback execution and post-rollback verification remain a human/CI action;
  this record does not claim baseline restoration, availability or commercial readiness.
- Tests cover valid sealing/validation/determinism, all tamper/target/approval refusals
  (including rehashed records) and sealing refusals.
