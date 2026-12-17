# CapabilityAttestationV1 and CapabilityTrustRootV1 (H19)

Issue #300 / ADR-0016 follow-up. Status: proposed. This slice adds independent
attestation **verification primitives** only; it does not enable `SUPPORTED`
capability status. Today it provides **issuer-signed attestation integrity and
structural validation** — not a complete independent multi-party certification
chain. See "Scope limitations and admission preconditions" before wiring it
into any admission decision.

## Handoff

| Artifact | Producer | Consumers | Schema | Frozen |
|---|---|---|---|---|
| `CapabilityTrustRootV1` | M1 / independent trust administrator (out of band) | contract verifier, future capability admission, audit | `CapabilityTrustRootV1.schema.json` | proposed (ADR-0016 follow-up) |
| `CapabilityAttestationV1` | independent issuer/evaluator (future) | contract verifier, future capability admission, GUI, audit | `CapabilityAttestationV1.schema.json` | proposed (ADR-0016 follow-up) |

The trust root is pinned public-key material provisioned out of band. Private
signing keys and production key custody are out of scope. The checked-in
example uses ephemeral test-only keys and synthetic artifacts/evidence; it is
**not** a production trust root or production evaluation.

## Signed payload and binding

`CapabilityAttestationV1` binds a `CapabilityProfileV1` hash and identity to
an independent evaluation evidence standard and immutable artifacts:

```text
signed_bytes = b"CapabilityAttestationV1\n" + canonical_json(attestation without "signature")
signed_sha256 = SHA-256(signed_bytes)
signature_b64 = Ed25519(issuer_private_key, signed_bytes)
profile_sha256 = SHA-256("CapabilityProfileV1\n" + canonical_json(profile))
```

`canonical_json` is sorted-key, compact UTF-8 JSON with no NaN, matching the
contract canonical JSON convention. The signature covers every field except
`signature` itself; tampering any evaluation, artifact, identity or limitation
field invalidates `signed_sha256`/the signature.

## CapabilityTrustRootV1

- `schema_version`: `"CapabilityTrustRootV1"`.
- `keys`: non-empty list of public keys; each entry has `key_id`,
  `public_key_b64` (32-byte Ed25519 public key), `identity`,
  `organization`, `roles` (one or both of
  `capability_attestation_issuer`/`capability_attestation_verifier`),
  `status` (`active`/`retired`/`revoked`), `not_before`, `not_after`.
- Key ids and public keys must be unique. Verification requires an active
  issuer-role key whose identity matches `issuer.identity` and a usable
  verifier-role key whose identity matches `verifier.identity`.

## CapabilityAttestationV1

- identity/binding: `capability_id`, `version`, `profile_sha256`;
- `issuer`: `identity`, `organization`, `role: independent_issuer`;
- `verifier`: `identity`, `organization`, `role: independent_verifier`;
- `evaluation`: independent evaluator identity/organization/independence,
  dataset id/split (`held_out` or `sealed`)/commitment SHA-256, development
  suite id/count (distinct from held-out dataset), `held_out_sample_count`,
  `denominator`, `failure_count` + `failures` list,
  `excluded_count` + `excluded_samples` list, `per_sample_results_sha256`,
  `distinct_binaries` (>=2), `environment_count` (>=2),
  `cross_environment_results` (>=2, per-environment counts sum to the
  denominator), `cross_sample_results` (>=2, sample groups sum to the held-out
  total), and `claim_scope` (format/architecture/environment, defect
  mechanisms, repair backends, excluded scope, assumptions);
- `artifacts`: non-empty manifest of `artifact_id`, repository-relative
  `path`, `sha256`, `bytes`, `media_type`;
- `signature`: `algorithm: ed25519`, `key_id`, `signer`,
  `signed_sha256`, `signature_b64`, `signed_at`;
- `known_limitations`: non-empty list.

## Verification rules (fail closed)

`schemas.capability_attestation.capability_attestation_errors(attestation,
profile, artifact_root=..., trust_root=..., now=...) -> list[str]` returns an
empty list only when every check passes. Omitted `now` uses actual current UTC;
an explicit invalid `now` fails closed.

1. Attestation schema shape and required/unknown fields; profile hash,
   capability id and version match the supplied profile.
2. Issuer, verifier and evaluator identities are non-empty and pairwise
   distinct; evaluator declares independence from the profile author.
3. Evaluation standard: development and held-out/sealed datasets are distinct;
   sealed commitment, denominator, failure list, excluded samples and
   per-sample results hash are present; failure/excluded counts match their
   lists and do not overlap; at least two distinct binaries and two
   environments; cross-environment and cross-sample results are internally
   consistent; claim scope declares exclusions and assumptions. A single
   synthetic ELF or single-suite pass fails this standard.
4. Artifacts: `artifact_root` must be supplied and be a directory; every path
   is repository-relative (no absolute path, traversal or backslash), resolves
   inside the root, every path component from the root to the target is
   checked for symlinks (including parent directories, not only the final
   file), the target is a regular non-symlink file, exists, and matches
   declared size and SHA-256. Duplicate artifact ids/paths fail.
5. Trust root: valid schema and unique key ids/public keys; the signing key is
   an active issuer-role key matching `issuer.identity`, within
   `not_before`/`not_after` at both `signed_at` and `now`; `signed_at`
   is not in the future; a usable verifier-role key for `verifier.identity`
   exists.
6. Signature: `signed_sha256` equals the canonical signed bytes hash and the
   Ed25519 signature verifies with the pinned issuer public key.

This function verifies the attestation binding and independent evidence
standard only. It does **not** validate `CapabilityProfileV1` lifecycle
semantics and it does **not** change `derive_capability_status`: a
self-assembled profile remains capped at `EXPERIMENTAL`, a stored `SUPPORTED`
is still rejected with `supported_requires_independent_attestation`, and
verification alone does not make any capability `SUPPORTED`. Wiring a verified
attestation into an admission decision, provisioning a real independent trust
root/issuer and producing real held-out/sealed evaluation evidence remain
separate future work under ADR-0016.

## Example and tests

- `schemas/examples/CapabilityTrustRootV1-example.json` and
  `schemas/examples/CapabilityAttestationV1-example.json` plus
  `schemas/examples/capability-attestation-artifacts/` are schema/verification
  examples using ephemeral test keys; do not treat them as production trust.
- `tests/contract/test_capability_attestation.py` covers valid verification,
  unsigned/forged/tampered attestations, unknown/rogue/retired/expired/future
  keys, profile mismatches, artifact tampering/missing paths/symlink (including
  parent-directory symlink)/traversal, weak evaluation evidence (single binary/environment, merged dev/holdout,
  denominator/failure/excluded mismatches, cross-environment/cross-sample
  inconsistencies, missing assumptions), schema rejection and the checked-in
  example.

## Scope limitations and admission preconditions

This slice implements verification primitives, not an independent certification
authority. There is no production trust root, key custody, issuer service,
evaluation dataset or admission integration here. `SUPPORTED` remains
unreachable; all capability examples/registry rows remain non-`SUPPORTED`.

**What the current verifier establishes:** the supplied attestation is
internally consistent and its issuer signature matches an active issuer key in
the caller-supplied trust root; the profile hash, evaluation standard fields,
identity declarations and artifact hashes/sizes are bound under that signature;
changed path components are checked for symlinks and paths stay inside the
artifact root.

**What the current verifier does not establish (admission wiring preconditions):**

1. **Pinned trust-root provenance.** The trust root is a caller-supplied
   argument. `_trust_root_errors` validates its schema, keys, roles and time
   windows, but the verifier does not prove that this root is the project's
   pre-pinned root. Before any admission wiring, a trusted control plane must
   load the fixed root from trusted configuration and verify its canonical
   SHA-256/identity; untrusted request input must not replace it. Negative tests
   for caller-supplied/forged roots are required.
2. **Independent verifier and evaluator proofs.** Only the issuer signs the
   single attestation. Verifier and evaluator identities are issuer-signed
   declarations, not independent signatures or trusted execution records.
   Future admission needs an independent verifier receipt and an evaluator
   signature/trusted run record bound to the same profile hash, evidence bundle
   hash and evaluation scope.
3. **Independent result recomputation.** Artifact size/SHA-256 checks verify
   artifact integrity against the manifest; they do not parse the held-out
   dataset or recompute per-sample results, cross-environment results or
   cross-sample aggregates. Future artifact roles (dataset manifest, per-sample
   results, environment run records) must bind those values recomputably, with
   dataset commitment / per-sample hash / environment and sample membership
   checked against the actual artifacts.
4. **Admission wiring and capability state.** `capability_attestation_errors`
   returning an empty list is **not** an admission decision and must never be
   used by a caller to write `SUPPORTED`. A separate admission gate, review and
   lifecycle transition are required; `derive_capability_status` is unchanged
   and verified attestations cannot upgrade a capability on their own.

Provisioning a production trust root and key custody, independent
issuer/verifier/evaluator services, real sealed evaluation and the admission
gate remain separate acceptance work under ADR-0016.
