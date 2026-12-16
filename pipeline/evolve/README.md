# `pipeline/evolve` — offline evolution, gates and S3 memory snapshots

Owner: M2 (`evolve` module, lead/implementer under project-owner direction); approval pool M1/M3/M4/M5.

Existing modules (`critic.py`, `gate.py`, `manifest.py`, `mechanism_proposer.py`, `merge.py`,
`proposer.py`, `repair_path.py`) remain unchanged. This README documents the P1-7 slice.

## P1-7 S3 experience-memory snapshot (`memory_snapshot.py`, issue #325)

`memory_snapshot.py` makes S3 memory snapshots immutable, hash-bound and evidence-bound
before retrieval:

- `seal_memory_snapshot(snapshot_id=..., train_cases=[...], episodes=[...], evidence={ref: bytes}, provenance={...})`
  builds a canonical `s3-experience-memory-snapshot-v1` snapshot: train cases and episodes
  sorted, evidence refs bound by SHA-256 and byte length, provenance with source_kind/
  source_sha256/builder/frozen_at, `default_retrieval_policy="binary_only"`, and
  `snapshot_sha256` over `s3-experience-memory-snapshot-v1\n` + canonical JSON.
- `validate_memory_snapshot(snapshot, eval_cases=[...], evidence={ref: bytes})` checks before
  retrieval: kind/schema/exact keys, recomputed snapshot hash, required binary-only policy,
  provenance, unique train/episode ids, episode/outcome/evidence_refs shape, complete
  train↔episode coverage, no train∩eval or episode∩eval overlap, every episode evidence ref
  declared, and every declared evidence file supplied with matching SHA-256 and byte length.
  It returns an `ExperienceMemorySnapshotValidationV1` record with checks and explicit
  `claims`: `memory_retrieved=false`, `candidate_executed=false`, `verified=false`,
  `generalisation_claimed=false`.
- Fail-closed `MemorySnapshotError` codes: `invalid_snapshot`, `invalid_kind`, `invalid_schema`,
  `hash_mismatch`, `invalid_retrieval_policy`, `invalid_provenance`, `invalid_episode`,
  `invalid_isolation`, `train_eval_overlap`, `eval_leakage`, `duplicate_train_case`,
  `duplicate_episode_case`, `unknown_episode_case`, `missing_episode`,
  `invalid_evidence_refs`, `missing_evidence_ref`, `unknown_evidence_ref`,
  `missing_evidence`, `evidence_hash_mismatch`, `evidence_size_mismatch`.

### Honest scope

- Pre-retrieval validation only: no retrieval, prompt injection, candidate execution,
  verification, training or evaluation run is performed.
- Evidence hashes/lengths are checked against caller-supplied bytes; provenance fields are
  declared, not independently attested. Snapshot hash binds canonical snapshot contents and
  evidence_refs hashes, not the original corpus.
- Binary-only remains the required default retrieval policy; other policies are rejected here
  until larger pre-registered evidence supports them.
- Tests (`tests/evolve/test_memory_snapshot.py`) cover sealing/determinism/no-path leakage,
  validation-before-retrieval, tampering, rehashed eval leakage, evidence integrity and sealing
  refusals. No fixture/source paths are embedded.
