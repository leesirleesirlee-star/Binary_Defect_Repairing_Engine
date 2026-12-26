# ADR-0021: VerifierAttestationV1 — test-only contract boundary, signed subject, outer metadata, fail-closed

- **Status:** proposed (pending M1 review; not effective until merged; test-only contract boundary — **no production trust root**)
- **Date:** 2026-12-26 (revised 2026-12-27 per M1 round-18 review 6515702929)
- **Required deciders/signers:** **M1 only** for this contract/schema boundary. Production Trust Root, issuer identity/authorization, key generation/storage/custody/rotation/revocation/audit, trust-anchor provisioning/update and independent verifier execution are **Owner/security** responsibilities, not established by this ADR or schema. Any other historical role references in round documents are consultative/historical only and are not required deciders/signers for this contract.
- **Related:** task-159 / round-13 contract PR; round-18 task-190 revision; A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`; P0-10 Trust Root / production identity / key custody (roadmap P0-G); ADR-0015 OutcomeV2; ADR-0017 module ownership; `schemas/VerifierAttestationV1.schema.json`; `schemas/examples/VerifierAttestationV1.example.json`; `tests/contract/test_verifier_attestation_v1_schema.py`.
- **ADR numbering note:** live `docs/adr/` contains ADR-0000..ADR-0018. **ADR-0019** is reserved/not effective in history (proposed PR #405; not in tree; grants no authority), and **ADR-0020** is a proposed unmerged ADR (#445). This ADR uses the next safe numbers **ADR-0021** and **ADR-0022**; neither 0019 nor 0020 is reused or overwritten.
- **Boundary statement:** Merging this schema/ADR **does not create a production trust root** (and does not establish a production issuer, signing key, trust anchor, revocation infrastructure, deployment, Verified, Release or acceptance claim). It is a strict test-only contract; any production Trust Root/issuer/key/rotation/revocation/verification deployment requires a separate Owner/security decision and implementation.

## Context

A10, #503 and run-replay need one stable versioned contract binding an independent verifier attestation to a specific run, job, original binary, candidate, contract, apply intent/manifest, case, oracle, strategy, result and evidence. Today #503 accepts local verifier verdict JSON + proof bytes (hash-bound but not a production attestation); production Trust Root, issuer identity, key custody/rotation/revocation and trust-anchor distribution are **not** established (P0-10 pending), and M1 cannot mint a production Trust Root by comment, schema merge or test key. The schema must bind a sufficiently wide signed subject, keep outer metadata unsigned, fail closed and remain explicitly test-only.

## Options

1. **Option A — revised test-only VerifierAttestationV1 schema with explicit signed subject (chosen).** Add run/apply-intent/apply-manifest/case/oracle/strategy/evidence digests and nonce to the signed payload; update canonical vectors, examples, ADR table and substitution/missing-binding negative tests; keep production Trust Root out of scope. No production trust root, keys or Verified/Release claim.
2. **Option B — defer schema until P0-10 completes.** Blocks A10/run-replay contract work and review of signed-subject binding. Not chosen.
3. **Option C — ship production signing/Trust Root now.** Rejected: production issuer/trust anchor/key custody must be Owner/security responsibility; this contract PR must not create production keys or claim production Verified/acceptance.

## Decision

1. **Adopt `schemas/VerifierAttestationV1.schema.json`** (JSON Schema 2020-12, `additionalProperties: false`, all 24 fields required). Fields:

| Field | Type / rule | Meaning |
|---|---|---|
| `schema_version` | const `VerifierAttestationV1` | Version; unknown versions rejected. |
| `kind` | const `verifier_attestation` | Envelope kind; no production/other kind accepted. |
| `issuer_id` | lowercase slug `^[a-z0-9][a-z0-9._-]{2,63}$` | Test-only issuer identifier; not a production trust-root identity. |
| `key_id` | slug `^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$` | Signing-key reference; key trust decision is outer policy. |
| `issued_at`, `valid_until` | RFC 3339 date-time (bounded pattern) | Validity window; semantic check `issued_at < valid_until` and `issued_at <= now < valid_until`; bad format/order/expired/not-yet-valid rejected. |
| `revocation_ref` | null or reference slug | Optional revocation pointer; content is **not signed** and must be resolved/verified fail-closed. |
| `verifier_version`, `policy_version` | non-empty version slugs | Verifier implementation and verification-policy versions. |
| `job_id` | `^tsk_[a-f0-9]{16}$` | RepairJobV1 job binding. |
| `run_id` | `^run_[a-z0-9][a-z0-9._-]{7,63}$` | Signed run binding (new in round-18 revision). |
| `candidate_digest`, `original_binary_digest`, `contract_digest`, `result_digest` | lowercase 64-hex SHA-256 | Existing signed binding fields retained. |
| `apply_intent_digest`, `apply_manifest_digest` | lowercase 64-hex SHA-256 | Signed apply-intent and deterministic apply-manifest evidence binding (new). |
| `case_digest`, `oracle_digest`, `strategy_digest`, `evidence_digest` | lowercase 64-hex SHA-256 | Signed case set, oracle, strategy and structured verifier evidence/result binding (new; `evidence_digest` is distinct from `result_digest`). |
| `environment_ref` | reference slug | Opaque execution/guest environment reference; not a trust-root attestation. |
| `nonce` | 8–128 chars, slug/hex `^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$` | Replay/substitution nonce or sequence; signed (new). |
| `signature` | opaque string, length 32..4096, base64url-like charset | **Test-only** signature string over canonical signed payload; production algorithm/key verification is not part of this contract. |

2. **Signed payload vs outer metadata.** The **signed payload** is the canonical JSON (UTF-8, sorted keys, compact separators `(",",":")`, `ensure_ascii=False`) of **all fields except `signature`** — all 23 signed fields, including `run_id`, `apply_intent_digest`, `apply_manifest_digest`, `case_digest`, `oracle_digest`, `strategy_digest`, `evidence_digest` and `nonce`. Outer metadata/envelopes (transport wrapper, key lookup/trust-root policy, revocation fetch/content, storage path, request IDs, signatures over envelopes, operator anchors) are **not signed** and must be verified separately against the signed payload fail-closed. Unknown fields are rejected, so outer metadata cannot be smuggled into the signed document. Updated canonical vectors: signed-body SHA-256 `4e1295affb088da6496330ee93a1fbb2f2f09942274577c451e99475e38ffbb2`; full-document canonical SHA-256 `ac5b7659ebb49453b451d7e55a20389f1964ef7bf0c9fc95b6554d3de26fd150`; example `schemas/examples/VerifierAttestationV1.example.json`.
3. **Fail-closed validation.** Unknown version/kind/fields, missing required or new binding fields, uppercase/short/non-hex digests, all-same placeholder digests, invalid RFC 3339 times, invalid job/run/issuer/key/environment/nonce/signature shapes, empty/oversized signatures, invalid validity windows, expired/not-yet-valid attestations, revoked/unknown keys, duplicate/substituted attestations, wrong run/job/candidate/original/contract/apply/case/oracle/strategy/result/evidence binding, and attempts to put authority fields (e.g. `trust_root`, `private_key`, `verified_scope`, `kms_key_id`, `signature_algorithm`, outer metadata) in the document are rejected. Absence/unknown never becomes verified.
4. **Test-only boundary; no production trust root.** This ADR/schema and test vectors are contract/test-only: no production issuer, signing key, KMS/HSM, trust anchor, key rotation/custody, revocation infrastructure, deployment, or production Verified/Release/acceptance claim. Production duties—issuer identity/authorization, key generation/storage/custody/rotation/revocation/audit, trust-anchor provisioning/update, independent verifier execution—are **Owner/security** responsibilities and are not authorized or established here. M1 may approve only the schema/test boundary; M1 cannot create a production Trust Root by comment, schema merge or test key. **Merging this schema does not create a production trust root or imply acceptance beyond the test contract.** P0-10 remains pending; a future production ADR/version is required for any production attestation/trust-root work.
5. **Consumers.** A10 adapter/ports, #503 reader/participation boundary and run-manifest references consume this schema/validators as contract references; until a production trust policy exists they remain operator-trusted/research-boundary and must not label local proof bytes or test signatures as production Verified.

## Consequences

- **Positive:** explicit wider signed subject, canonical vectors, substitution/missing-binding negatives, strict unknown-field rejection, fail-closed validation, clear test-only/no-production-trust-root boundary and governance.
- **Negative/risks:** signatures remain test-only/opaque; consumers must not overclaim cryptographic validity; production signing/key custody/revocation/trust-anchor work remains Owner/security responsibility with separate approval.
- **Follow-up:** separate Owner/security production trust-root/issuer/key/rotation/revocation/verifier deployment decision; integrate validators after M1 review; keep ADR-0019 reserved/not effective and ADR-0020 unmerged proposals untouched.

## Affected artifacts and owners

- Contract/schema: `schemas/VerifierAttestationV1.schema.json`, `schemas/examples/VerifierAttestationV1.example.json`, `tests/contract/test_verifier_attestation_v1_schema.py`, this ADR (module:contract; M1 approval required).
- Jobs/verification/trust-root: no code/keys/trust-root changes in this PR; production trust-root/signing/verification is a separate Owner/security decision; no `modules.json`/CODEOWNERS edits.

## Links

- Task: task-159 (round-13), task-190 (round-18 revision); A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`; M1 round-18 review 6515702929 and decision comment 8097669262.
- Related: P0-10 Trust Root, #503 participation, A9 validators, ADR-0015, ADR-0017.
