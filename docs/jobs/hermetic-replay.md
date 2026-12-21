# Hermetic Replay Core (Wave 6D-1, module:jobs)

Date: 2026-12-21. Scope: module:jobs. Base: main cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0.

## What this module does

`pipeline.jobs.replay` replays one frozen StrategyArtifactV1 against frozen
RepairJobV1/CAS inputs. It reads only a committed fixture, calls the public
`pipeline.jobs.s1_service.prepare_context` and `pipeline.repair.s1_engine.apply_strategy`
path, and produces deterministic `HermeticReplayRecordV1` outputs. It never
imports `pipeline.ai`, never calls a provider, never executes a candidate, never
invokes the verifier, and never creates or edits OutcomeV2, EvidenceBundle or
ReleaseEnvelope. `verdict` is always null.

The OS isolation, observer guards, provider call counting and positive controls
are supplied by the module:infra runner (Wave 6D-2). This core validates and
consumes that observation when assembling the manifest.

## Frozen fixture

Location: `tests/jobs/fixtures/hermetic_replay/`.

- `FROZEN_INPUTS.json`: schema `HermeticReplayFixtureV1`; fixture_id; provenance;
  job file/canonical SHA; strategy file SHA and descriptor; bindings (job_id,
  binary, contract, case_set, strategy, context SHA); frozen toolchain snapshot;
  historical_outcome binding fields; expected output/replay-outcome SHAs;
  evidence_bundle_created=false and release_envelope_created=false.
- `job.json`, `strategy-artifact.json`, and the CAS objects under
  `var/artifacts/sha256/`. The CAS tree is a test fixture and is force-added despite
  the repository-wide runtime `var/` ignore; it is not a runtime store.
- `historical_outcome.sha256` is null with status `not_supplied`: the repository
  has no production persisted RepairJobV1 + OutcomeV2 pair at this commit. The
  fixture is explicitly fixture_only; it does not claim a historical production
  Outcome. The worker accepts an optional `--historical-outcome` file and checks
  the frozen binding fields (job_id, binary, contract, case_set, strategy,
  candidate, edit_manifest) when supplied.
- `tests/jobs/replay_fixture.py` deterministically builds/regenerates the fixture
  from public admission + the recorded benchmark S12 strategy artifact; the
  committed expected hashes are reproducible and asserted by tests.

## CLI

Run from the repository root with the project virtualenv on PYTHONPATH:

- `python -m pipeline.jobs.replay check-fixture --fixture tests/jobs/fixtures/hermetic_replay`
  verifies the SHA chain, CAS bytes, descriptor, context bindings and expected
  hashes; exits 0 only when the fixture is intact.
- `python -m pipeline.jobs.replay replay --fixture DIR --out NEW_DIR [--run-index N]
  [--historical-outcome FILE]` performs one replay in a new output directory and
  writes `replay_record.json` plus the engine outputs. It refuses to overwrite an
  existing output directory and removes partial output on expected mismatch or
  strategy failure.
- `python -m pipeline.jobs.replay manifest --fixture DIR --record-a R1 --record-b R2
  --observation OBS --out MANIFEST` validates two records and the external
  observation and writes `HermeticReplayRunManifestV1`; exits 0 only when
  `replay_status=consistent` (failed statuses still write the manifest and exit 1).

Errors are JSON objects `{error, detail, status}`; request/output errors exit 2,
integrity/determinism failures exit 1.

## Deterministic replay record

`HermeticReplayRecordV1` contains run_index, fixture_id, job_id, the full input SHA
view, runtime toolchain, normalized engine result (no absolute output paths),
candidate/edit_manifest/strategy_artifact output SHAs, the canonical
`HermeticReplayOutcomeV1` object and its `outcome_sha256`, historical-outcome
status, `expected_checked`, `verdict: null`, and the two false evidence flags.
Two independent runs with different run_index must be equal after removing
run_index; candidate bytes, strategy-manifest bytes, strategy-artifact bytes and
the replay outcome object must match. The fixture is never modified.

`outcome_sha256` is the SHA-256 of the deterministic replay outcome record. It is
not a RepairJobOutcomeV2 SHA and carries no verifier meaning.

## Manifest assembly and fail-closed statuses

`HermeticReplayRunManifestV1` includes run_id, main_sha, tested_code_sha,
working_tree_clean, input SHAs, fixture provenance, historical_outcome_sha256,
outcome_sha256, scope, isolation, positive_control, provider_call_count,
network_events, child_processes, syscall_trace, both runs with record SHAs,
comparison booleans, hashes (run_log/observer_evidence/evidence/observation),
evidence_files, toolchain, replay_status, failure_reasons, and explicit
`evidence_bundle_created=false`, `release_envelope_created=false`, `verdict=null`.

Status precedence (first match): dirty_worktree; isolation_unavailable;
observer_invalid; isolation_invalid; child_control_failed; provider_calls_detected;
network_attempt_detected; network_syscall_detected; credentials_present;
replay_mismatch; historical_outcome_mismatch; replay_failed; expected_mismatch;
otherwise consistent.

`consistent` requires both records applied and equal, observation positive
controls observed/blocked/blocked, provider_call_count=0, network_events=0,
syscall trace network count 0 or absent, no forbidden credentials, clean tree,
valid evidence file hashes and expected replay outcome. `scope` is
`fixture_replay_only` when no historical outcome was supplied, otherwise
`historical_outcome_checked`; `outcome_consistency` is `not_supplied` or `matched`.

## Tests

`tests/jobs/test_hermetic_replay.py` covers fixture reproducibility, two-run
determinism, fixture read-only, CAS/job/contract/case/strategy/descriptor/
escape/symlink tamper matrix, expected mismatch, output overwrite, historical
binding match/mismatch, manifest required fields, all failure statuses, observation
validation, CLI exit codes/manifest write, and static import/verdict boundaries.
Existing tests/jobs (including S1 service, CLI, outcome integrity) remain unchanged
and passing.

## Boundaries

- No schemas/ or contract/ADR changes; manifest/record structure is versioned and
  validated in this module.
- No new Job/Approval state machine; no verifier, OutcomeV2, EvidenceBundle or
  ReleaseEnvelope production; no change to P0-8/Gate/Stage 0/Release status.
- Real persisted Job/Outcome replay is supported by supplying a frozen fixture
  plus `--historical-outcome`; the first fixture is explicitly synthetic.

## Wave 6D-3D: Observation/Manifest V2 provenance

The jobs core keeps HermeticReplayObservationV1/ManifestV1 compatibility and adds
HermeticReplayObservationV2/HermeticReplayRunManifestV2. V2 requires
evidence_commit_sha (separate from tested_code_sha), filesystem/resource/network
policy blocks, the network coverage matrix, separated provider_call_count /
network_attempt_count / network_syscall_count, and a provenance block (policy
versions, guard/runner/guard/probe/replay SHA, OS/kernel/Python, dependency
fingerprint). Validation fails closed on unknown schema/version, missing fields,
non-hex hashes, duplicate or escaping evidence paths, evidence hash mismatch or
missing network matrix. Manifest V2 adds provenance, network, evidence_commit_sha,
toolchain diff list and hashes.manifest_content_sha256 (canonical manifest without
that field); it still has verdict=null and creates no OutcomeV2/EvidenceBundle/
ReleaseEnvelope.
