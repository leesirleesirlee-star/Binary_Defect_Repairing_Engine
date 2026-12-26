# ADR-0021: VerifierAttestationV1 schema — test-only boundary, signed vs outer metadata, fail-closed

- **Status:** proposed (pending M1 review; not effective until merged; test-only contract boundary — **no production trust root**)
- **Date:** 2026-12-26
- **Deciders:** M1 (contract owner / trust policy); M3 (verifier signing/key custody implementation input); M4 (verifier interface input). Required signer: **M1** for contract/interface; **M3/M1** for any future production signing/trust-root work (P0-10, D4 pending).
- **Related:** task-159 / round-13 contract PR; A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`; P0-10 Trust Root / production identity / key custody (roadmap P0-G); ADR-0015 OutcomeV2; ADR-0017 module ownership; `schemas/VerifierAttestationV1.schema.json`; `schemas/examples/VerifierAttestationV1.example.json`; `tests/contract/test_verifier_attestation_v1_schema.py`.
- **ADR numbering note:** live `docs/adr/` contains ADR-0000..ADR-0018. **ADR-0019** is reserved/not effective in history (proposed PR #405; not in tree; grants no authority), and **ADR-0020** is a proposed unmerged ADR (#445). This ADR therefore uses the next safe numbers **ADR-0021** and **ADR-0022**; neither 0019 nor 0020 is reused or overwritten.

## Context

A10 (RepairJobV1 Port/Protocol adapter design) and SE-05/SE-06/SE-10 require one stable contract for an independent verifier's attestation that can bind a verifier verdict to a specific job, candidate, original binary, contract and result. Today #503 accepts local verifier verdict JSON + proof bytes (hash-bound but unsigned); P0-10 Trust Root, production issuer identity, KMS/HSM key custody, key rotation/revocation and a production `VerifierAttestationV1` signing/verification implementation are **not** complete (D4/P0-10 pending). There is no production trust root and no authority to create one.

We need a versioned, strict, testable schema now for contract/interface work (A10, #503 adapter, run manifest references, downstream validators) without implying production Verified/Release/Trust Root. The schema must distinguish what is signed from outer metadata, be fail-closed, and keep the production boundary open for M1/M3.

## Options

1. **Option A — test-only VerifierAttestationV1 schema + injected-signature adapter (chosen).** Define strict `VerifierAttestationV1` fields, canonical signed payload, and outer-metadata rules. Tests use a test-only injected signature adapter (no real keys/signing service/KMS/HSM); validators and consumers fail closed until a production trust-root policy is approved. No production trust root or Verified/Release claim.
2. **Option B — defer schema until P0-10 completes.** Blocks A10 interface, run manifest references and adapter contract tests; delays review of field/binding semantics. Not chosen.
3. **Option C — ship production signing/trust root now.** Rejected: production issuer/trust anchor/key custody require M1/M3 decisions and P0-10 implementation; contract PR must not create production keys or claim production Verified.

## Decision

1. **Adopt `schemas/VerifierAttestationV1.schema.json`** (JSON Schema 2020-12, `additionalProperties: false`, all fields required). Field contract:

| Field | Type / rule | Meaning |
|---|---|---|
| `schema_version` | const `VerifierAttestationV1` | Version; unknown versions rejected. |
| `kind` | const `verifier_attestation` | Envelope kind; no production/other kind accepted. |
| `issuer_id` | lowercase slug `^[a-z0-9][a-z0-9._-]{2,63}$` | Test-only issuer identifier; not a production trust-root identity. |
| `key_id` | slug `^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$` | Signing-key reference; key lookup/trust decision is outer policy, not proven by this string. |
| `issued_at`, `valid_until` | RFC 3339 date-time (Z or numeric offset) | Validity window; semantic check `issued_at < valid_until` and `issued_at <= now < valid_until`; bad format/order/expired/not-yet-valid rejected. |
| `revocation_ref` | null or reference `^[A-Za-z0-9][A-Za-z0-9._:/-]{2,255}$` | Optional revocation pointer; the referenced content is **not signed** and must be resolved/verified fail-closed by the consumer. |
| `verifier_version`, `policy_version` | non-empty version slugs | Verifier implementation and verification-policy versions. |
| `job_id` | `^tsk_[a-f0-9]{16}$` | RepairJobV1 job binding. |
| `candidate_digest`, `original_binary_digest`, `contract_digest`, `result_digest` | lowercase 64-hex SHA-256 | Bind the candidate artifact, original binary, contract and verification result; all four are inside the signed payload. |
| `environment_ref` | reference slug | Opaque execution/guest environment reference; not a trust-root attestation. |
| `signature` | opaque string, length 32..4096, base64url-like charset `^[A-Za-z0-9+/=_-]+$` | **Test-only** signature string over the canonical signed payload. Production algorithm/key verification is deferred to P0-10/M3; this contract validates shape only and never claims cryptographic validity. |

2. **Signed payload vs outer metadata.** The **signed payload** is the canonical JSON (UTF-8, sorted keys, compact separators `(",",":")`, `ensure_ascii=False`) of **all fields except `signature`** — exactly the 15 `VerifierAttestationV1` fields above. Outer metadata/envelopes (transport wrapper, key-lookup/trust-root policy, revocation fetch/content, storage path, request IDs, signatures over envelopes, operator anchors) are **not signed** by this schema and MUST NOT be treated as attested; consumers verify them separately against the signed payload and an approved trust policy. The schema also rejects unknown fields, so outer metadata cannot be smuggled into the signed document. Canonicalization example in the tests: signed-body SHA-256 `c7230910306dd1e0aa32ae50c0a0fe94fecf23c657101eb966d494be8d6da962` for the example vector; full-document canonical SHA-256 `7f8cf5619d77382b215627db06d894184111e2f649f132ec70d3b2dbf9d7b543`.
3. **Fail-closed validation.** Unknown version/kind/fields, missing required fields, uppercase/short/non-hex digests, invalid RFC 3339 times, invalid job/issuer/key/environment/signature shapes, empty/oversized signatures, invalid validity windows, expired/not-yet-valid attestations, revoked/unknown key or revocation references, unsigned/outer-only claims, and any attempt to put authority fields (e.g. `trust_root`, `private_key`, `verified_scope`, `kms_key_id`, `signature_algorithm`) in the document are rejected. Consumers must re-verify the signed payload hash, issuer/key trust, revocation/expiry and all job/candidate/contract/result bindings; absence/unknown never becomes verified.
4. **Test-only boundary; no production trust root.** This ADR/schema and its test vectors are contract/test-only: no production issuer, no production signing key, no KMS/HSM, no trust anchor, no key rotation/custody claim, no production `Verified`/`Release`/`SUPPORTED` claim, and no P0-10 closure. Production `VerifierAttestationV1` signing, key lifecycle, trust-root pinning, verification and migration remain pending **M1/M3** under P0-10/D4; a future production ADR may version or extend this contract. Tests use a test-only injected signature adapter; no real keys or signer are committed.
5. **Consumers.** A10 adapter/ports, #503 reader/participation boundary and run-manifest references consume the schema/validators as contract references; until production trust policy exists they remain operator-trusted/research-boundary and must not label local proof bytes or test signatures as production Verified.

## Consequences

- **Positive:** stable versioned verifier-attestation contract with explicit signed/outer split, canonicalization vector, strict unknown-field rules and test-only boundary; unblocks A10 interface and run manifest reference fields without touching production trust root.
- **Negative/risks:** signatures remain test-only/opaque; consumers must not overclaim cryptographic validity; production signing/key custody/revocation/trust-root still requires M1/M3 work and an approved policy.
- **Follow-up:** M1/M3 production trust-root/`VerifierAttestationV1` signing/verification ADR + tests; integrate validators in infra/Jobs adapters after M1 review; keep ADR-0019 reserved/not effective and ADR-0020 unmerged proposals untouched.

## Affected artifacts and owners

- Contract/schema: `schemas/VerifierAttestationV1.schema.json`, `schemas/examples/VerifierAttestationV1.example.json`, `tests/contract/test_verifier_attestation_v1_schema.py`, this ADR (module:contract).
- Jobs/M1/M4/M3: no code/keys/trust-root changes in this PR; production signing/verification is a separate M1/M3-approved task. No `modules.json`/CODEOWNERS edits.

## Links

- Task: task-159 (round-13 contract schemas/ADRs); A10 adapter design `round-2026-12-26-r/A10_REPAIRJOBV1_ADAPTER_DESIGN.md`.
- Related: P0-10 Trust Root (D4 pending), #503 participation, A9 validators, ADR-0015, ADR-0017.
