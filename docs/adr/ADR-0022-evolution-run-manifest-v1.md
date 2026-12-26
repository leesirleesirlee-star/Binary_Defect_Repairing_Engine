# ADR-0022: EvolutionRunManifestV1 schema — reference/index manifest, fail-closed, no second authority

- **Status:** proposed (pending M1 review; not effective until merged; contract/test-only boundary — no production run/acceptance claim)
- **Date:** 2026-12-26
- **Deciders:** M1 (contract owner); M4/M2 for SE-06/V2 and run-replay consumption; required signer: **M1** for contract/interface; Owner/M4 where run/replay or Jobs/M4 integration ownership is affected.
- **Related:** task-159 / round-13 contract PR; A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`; SE-06 four-arm experiment / SE-10 completion criteria in `round-2026-12-25-g/roadmap-wave2d3-self-evolution.md`; ADR-0015 OutcomeV2; ADR-0021 VerifierAttestationV1; `schemas/EvolutionRunManifestV1.schema.json`; `schemas/examples/EvolutionRunManifestV1.example.json`; `tests/contract/test_evolution_run_manifest_v1_schema.py`.
- **ADR numbering note:** live `docs/adr/` contains ADR-0000..ADR-0018. **ADR-0019** is reserved/not effective in history (PR #405; not in tree) and **ADR-0020** is a proposed unmerged ADR (#445); this ADR uses the next safe number **ADR-0022** (paired with ADR-0021) and does not overwrite/reuse 0019/0020.

## Context

Formal evolution runs (SE-06 four-arm experiments, run-replay, A10 normal RepairJobV1 Runner) need one durable index that answers "which job, code commit, corpus/protocol/contract, baseline/source runs, proposer/critic/merge, gate ledger revision/hash, approval, apply intent/manifest, guest evidence, verifier attestation, canonical participation/memory snapshot+library, stage history/failure/retry/cost and artifacts does this run reference?" Existing canonical authorities already own those bodies: Jobs owns RepairJobV1/approval/execution state; gate/ledger/critic own gate history; repair owns apply manifests; verify owns verdict/proofs/attestations; #487/#495/#503 own canonical memory/participation. A run manifest must be an index/reference-only document, never a second authority, never an embedded verdict/ledger/snapshot, and must fail closed on unknown fields or broken references.

## Options

1. **Option A — reference-only `EvolutionRunManifestV1` schema (chosen).** A strict versioned manifest of identities/digests/revisions/refs/stage transitions/artifacts; all bodies remain in their canonical authorities; canonical manifest digest is SHA-256 of canonical JSON externally; no self-hash field.
2. **Option B — embed canonical bodies/verdict in manifest.** Rejected: creates a second authority, duplication/tamper drift and would invite treating the manifest as acceptance/Verified.
3. **Option C — no manifest; reconstruct from evidence directories.** Rejected: no stable index for replay/audit, error-prone multi-authority joins.

## Decision

1. **Adopt `schemas/EvolutionRunManifestV1.schema.json`** (JSON Schema 2020-12, `additionalProperties: false`, all top-level fields required; nullable references for baseline/non-evolve runs). **Index/reference only; never a second authority.** Field contract:

| Field | Type / rule | References / meaning |
|---|---|---|
| `schema_version` | const `EvolutionRunManifestV1` | Unknown versions rejected. |
| `run_id` | `^run_[a-z0-9][a-z0-9._-]{7,63}$` | Unique run identifier. |
| `job_id` | `^tsk_[a-f0-9]{16}$` | Jobs RepairJobV1 job binding. |
| `code_commit` | 40-hex git commit | Code under test. |
| `corpus_sha256`, `protocol_sha256`, `contract_sha256` | 64-hex SHA-256 | SE-00 corpus/protocol and RepairContractV1 digests. |
| `baseline_id` | slug | Baseline arm/corpus identifier. |
| `source_runs` | array (unique) of run ids | Source/baseline runs; duplicate entries rejected. |
| `proposer_adapter_version` | version slug | Proposer adapter identity/version. |
| `critic_record_id`, `critic_record_hash` | 64-hex | Reference to the canonical critic record (id + hash). |
| `merge_evidence_hash` | 64-hex | Deterministic merge evidence hash. |
| `gate_ledger_revision`, `gate_ledger_hash` | int >= 0 / 64-hex | Gate ledger revision + canonical ledger hash. |
| `approval_record_id`, `approval_record_hash`, `approval_status` | id / 64-hex / enum `approved|rejected|pending|not_required` | Human approval record reference/status; approval body owned by Jobs/M1 record, not this manifest. |
| `apply_intent_ref`, `apply_manifest_ref` | nullable reference slug | Deterministic apply intent/manifest references (body owned by repair/apply evidence). |
| `guest_evidence_ref` | nullable reference | Guest/cloud execution evidence reference. |
| `verifier_attestation_ref` | nullable reference | Reference to `VerifierAttestationV1` artifact (ADR-0021; test-only boundary) or verifier verdict/proof reference; body owned by verify. |
| `participation_id` | null or `^part-[a-f0-9]{16}$` | #503 canonical participation reference; canonical ExperienceMemoryStore is authority. |
| `memory_snapshot_sha256`, `memory_skill_library_sha256` | null or 64-hex | Canonical #487 memory snapshot / skill library digests referenced (not embedded). |
| `stage_transitions` | array, minItems 1; items `{stage, status, at[, attempt, detail]}` | Ordered stage transitions over `admission, snapshot_memory, prompt, provider, approval, apply, guest, verifier, participation, reader, reporting`; status `started|completed|failed|skipped`; RFC 3339 `at`; semantic monotonic non-decreasing times + at most one transition per stage (duplicate stage rejected). |
| `failure` | null or `{code, stage, at, retryable[, detail]}` | Failure record: slug code, stage enum, RFC 3339 time, boolean retryable. |
| `retry` | null or `{attempt, max_attempts, reason}` | Retry state; `attempt <= max_attempts` semantic check. |
| `cost` | `{provider_cost_usd, guest_seconds, tokens}` (all non-negative) | Cost/usage accounting; zero allowed for synthetic/baseline. |
| `artifacts` | array of `{path, kind, digest}` | Referenced artifacts: relative path (absolute/`..` traversal rejected), kind enum (`schema|example|adr|evidence|report|prompt|plan|apply_intent|apply_manifest|guest_evidence|verifier_attestation|participation|ledger|snapshot|skill_library|other`), digest 64-hex; duplicate artifact paths rejected semantically. |

2. **No second authority; no embedding.** The manifest stores only IDs, revision numbers, digests and references. It MUST NOT embed or override canonical bodies/verdicts/ledger/snapshot/attestation/approval; fields such as `ledger`, `canonical_snapshot`, `verdict`, `verified`, `claim`, `acceptance`, `signature`, `trust_root`, `manifest_sha256` are unknown and rejected. Consumers resolve each reference through its canonical authority and fail closed on missing/mismatched/tampered targets. A manifest entry never turns a missing/unverified/rejected authority into success.
3. **Canonicalization and signed/outer boundary.** The canonical manifest digest is SHA-256 of the canonical JSON (UTF-8, sorted keys, compact separators) of the whole manifest; **no self-referential hash field is stored**. Any detached signature/attestation over the manifest is outer metadata (not part of this schema) and must be verified separately; the manifest itself is a signed/unsigned reference index, never an acceptance or Verified claim. Example canonical digest: `a2bf8c28165012f21594c3e5898a695b24a820a948f4643c40566bd9d3a3890b` (tests assert the vector).
4. **Fail-closed validation.** Unknown version/fields (including authority-override fields), missing required fields, invalid hashes/commit/job/run/IDs, bad/expired/out-of-order times, non-monotonic or duplicate stage transitions, duplicate `source_runs`, duplicate artifact paths, absolute/traversal artifact paths, bad artifact kind/digest, negative cost or retry `attempt > max_attempts` are rejected. Semantic cross-field checks (time order, duplicates, retry bound) are enforced by validators in addition to JSON Schema; absence/unknown never becomes success.
5. **Test/contract-only boundary; no formal run/acceptance.** This schema/ADR and tests are contract work only: no formal V2 run, no provider/guest/verifier execution, no acceptance/Verified/Release/P0-10 claim. Actual run manifests are produced only by approved run/replay tooling under M1 review; synthetic example/vector only here. Production witness/attestation of the manifest (e.g. signed run record) remains a separate M1/M4 decision.

## Consequences

- **Positive:** single stable reference/index contract for run replay and cross-authority audit without duplicating authorities; strict validation and canonical digest vector; nullable baseline references allow A0/A1 runs without forged participation/attestation.
- **Negative/risks:** consumers must resolve refs and validate referenced bodies; manifest alone proves nothing about execution/verification. Production signing/attestation/second-authority avoidance requires continued review; any embedded-body convenience is rejected by design.
- **Follow-up:** M1 review/freeze; infra/Jobs/se06 tooling may implement strict validators + canonical digest helpers and emit reference-only manifests; no modules.json/CODEOWNERS change here.

## Affected artifacts and owners

- Contract/schema: `schemas/EvolutionRunManifestV1.schema.json`, `schemas/examples/EvolutionRunManifestV1.example.json`, `tests/contract/test_evolution_run_manifest_v1_schema.py`, this ADR (module:contract).
- Consumers: Jobs/M4 run tooling, SE-06/V2 harness, A10 adapter/participation reader; no code changes in this contract PR; no modules.json/CODEOWNERS edits.

## Links

- Task: task-159 (round-13 contract schemas/ADRs); A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`.
- Related: SE-06 four-arm experiment, SE-10 final criteria, ADR-0015 OutcomeV2, ADR-0021 VerifierAttestationV1, #487/#495/#503 participation/memory authority.
