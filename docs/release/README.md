# Evidence bundle and signed release envelope (module:infra, #286)

**Status:** proposed 2026-12-16 for P0-10 (module: `infra`; ADR-0015).
**Owner:** M2 Infra. **Consumers:** M3 Verify (#282/#285 verdict signing),
M2 Jobs/GUI/facade, release governance, audit.
**Related:** Charter V2.0.1 §3.6, §7.10, P0-10; plan/37 P0-10; ADR-0015;
[repair-job-outcome-v2.md](../interfaces/repair-job-outcome-v2.md) §5;
[contract-caseset-oracle-lifecycle-v1.md](../interfaces/contract-caseset-oracle-lifecycle-v1.md).

This directory and `scripts/evidence_release.py` implement the module:infra
half of the frozen evidence/release contract produced by #279 while leaving all
schema definitions in module:contract. The tool never executes a candidate ELF
or fixture binary. It builds, verifies, signs, packages and transitions
post-verification evidence and release records only.

## 1. Frozen identities (F2 naming decision)

| Object | Schema / hash identity | Status |
|---|---|---|
| Input evidence (existing) | `RepairEvidenceBundleV1` canonical hash domain (Jobs request fingerprint / `RepairJobV1.provenance.evidence_bundle_sha256`) | **unchanged**, never reused for post-verification evidence |
| Legacy console evidence | `EvidenceBundleV1` schema/example | **unchanged** legacy report |
| Post-verification immutable bundle | schema `RepairVerificationEvidenceBundleV1`; hash `SHA-256("RepairVerificationEvidenceBundleV1\n" + canonical_json(bundle))` | new (#279 schema, #286 tooling) |
| Release envelope | schema `RepairReleaseEnvelopeV1`; hash `SHA-256("RepairReleaseEnvelopeV1\n" + canonical_json(envelope))` | new (#279 schema, #286 tooling) |

The frozen bundle binds `artifact_kind`, `job_id`/`intake_mode`/
`request_fingerprint`, `verification_label`, all contract/freeze/
requirements/case-set/execution-case-set/oracle/oracle-validation/strategy/
candidate-or-mitigation/edit-manifest/behaviour/compliance/backend-specific
proof hashes, opaque `guest_attestation_sha256`/`toolchain_sha256`/
`analysis_facts_sha256`/`model_prompt_provenance_sha256`, the verifier
verdict record hash, `verified_scope` (required checks, `not_checked`,
excluded criteria, limitations), `frozen_by.role = verify`, `frozen_at`,
`immutable = true` and `policy_version = EvidenceBundleLifecycleV1`.
It contains **no** human approval, release signature, deployment or rollback
field and is never modified by release operations.

The release envelope binds `verification_evidence_bundle_sha256`,
`verification_verdict_record_sha256`, `release_status`,
release-only `human_approval` (approver, approved_at, approval record hash),
`release_signature` (signer, key_id, `signing_purpose = release`, ed25519,
signature hash), `deployment` (status, deployment record hash, deployed_at),
`rollback` `{reference, artifact_sha256}` (rollback or uninstall reference),
`created_at`, `created_by` and `policy_version =
ReleaseEnvelopeLifecycleV1`. OutcomeV2 binds it at
`release.release_envelope_sha256`; `release_status` maps 1:1 to
`RepairJobOutcomeV2.release.status`.

### 1.1 Infra-owned sidecar records (not contract schemas)

These are produced/verified by `scripts/evidence_release.py` and are included
in the release package; they contain no private key material.

- **DetachedSignatureV1** `{schema_version, purpose, key_id, signer, algorithm,
  signed_sha256, signature_b64, signed_at}`. Signature bytes are a 64-byte
  Ed25519 detached signature over domain-separated bytes:
  - `verification`: `b"RepairVerifierVerdictV1\n" + verdict_record_bytes`
  - `approval`: `b"RepairReleaseApprovalV1\n" + approval_record_bytes`
  - `release`: `b"RepairReleaseEnvelopeV1-release-payload\n" +
    canonical_json(envelope without release_signature)`
  `signed_sha256` is the SHA-256 of the exact signed bytes.
- **ReleaseApprovalRecordV1** `{schema_version, release_scope="release_only",
  approver, approved_at, job_id, intake_mode, artifact_kind,
  verification_evidence_bundle_sha256, verification_verdict_record_sha256,
  artifact_sha256, release_target, expires_at}`, canonical JSON bytes. Its
  SHA-256 is `ReleaseEnvelopeV1.human_approval.approval_record_sha256`. Its
  detached approval signature is signed by an approval-purpose key whose signer
  is in `authorization.approval_signers`; the human approver must be in
  `authorization.release_approvers`.
- **DeploymentRecordV1** `{schema_version, job_id, artifact_kind,
  verification_evidence_bundle_sha256, release_status, deployment_status,
  target, result, recorded_at, operator, notes}`, canonical JSON bytes. Its
  SHA-256 is `ReleaseEnvelopeV1.deployment.deployment_record_sha256`.
- **ReleasePackageManifestV1** `{schema_version, policy_version, job_id,
  artifact_kind, release_status, verification_evidence_bundle_sha256,
  verification_verdict_record_sha256, release_envelope_sha256, artifact_sha256,
  release_target, deployment_record_sha256, reproducibility_command,
  reproducibility_notes, files[{path,size,sha256}], created_at, created_by}`.
  Package files are exactly: `artifact.bin`, `evidence-bundle.json`,
  `outcome-v2.json`, `verifier-verdict.bin`, `verifier-signature.json`,
  `release-approval.json`, `approval-signature.json`,
  `release-envelope.json`, `release-signature.json`,
  `deployment-record.json` and `package-manifest.json`.

## 2. Lifecycle

`@
verification completes (M3 Verify, #282/#285)
  -> signed verifier verdict record bytes + DetachedSignatureV1(verification)
  -> verified RepairJobOutcomeV2 binds verdict hash + final bundle hash
  -> build-bundle: RepairVerificationEvidenceBundleV1 frozen (immutable; no release data)
  -> create-approval: release-only human approval record + DetachedSignatureV1(approval)
  -> create-release: signed RepairReleaseEnvelopeV1 (approval_pending or staged)
       staged also creates DeploymentRecordV1(staged) + rollback/uninstall reference
  -> bind-outcome / transition-release: new OutcomeV2 revision with
       release.status + release.release_envelope_sha256 (old outcome untouched)
  -> build-release-package: reproducible package directory with manifest checksums
  -> verify-release / verify-package: independent verification
  -> transition-release: staged -> released -> rolled_back as NEW signed envelopes
`@

Allowed release-status transitions (`ALLOWED_RELEASE_TRANSITIONS`):

| From | Allowed to | Notes |
|---|---|---|
| `approval_pending` | `staged` | approval_pending has `deployment.status = not_deployed`, no deployment record, no package |
| `staged` | `released`, `rolled_back` | each transition creates a new envelope + new DeploymentRecordV1 + new release signature + new OutcomeV2 revision |
| `released` | `rolled_back` | rollback reference required |
| `rolled_back` | - | terminal |

Rules enforced by `create_release` / `transition_release` /
`verify_release`:

- every envelope is signed by an active, authorized release key (purpose
  `release`); only `approval_pending`/`staged` can be created directly,
  `released`/`rolled_back` require a valid transition from the previous
  envelope; previous envelope/outcome files are never modified;
- `staged`/`released`/`rolled_back` require a rollback or uninstall
  reference; `released`/`rolled_back` require the rollback object (schema);
  deployment status is `staged`/`deployed`/`rolled_back` respectively and
  the deployment record hash must match;
- approval record must be canonical, signed by an approval-purpose key, fresh
  (within `policy.max_approval_age_seconds` at creation/transition/verify
  time), not future beyond `future_clock_skew_seconds`, not expired, and bound
  to the exact job/intake/artifact kind/bundle hash/verdict hash/artifact
  hash/release target. Stale or mismatched approval blocks release;
- `RepairJobOutcomeV2` must be verified, its `claim.verdict_record_sha256`
  must equal the verdict record/bundle hash, its
  `bindings.verification_evidence_bundle_sha256` must equal the bundle hash,
  and its `release.status` / `release.release_envelope_sha256` must match
  the envelope. A pre-release (`not_requested`) or stale-binding outcome is
  rejected by verify-release/verify-package.

## 3. Key management, rotation and revocation

### 3.1 Key registry (public-only, outside repo data)

Registry files are explicit admin-controlled paths (`--key-registry` or
`BDRE_KEY_REGISTRY`) and contain **public keys and policy only**:

`@json
{
  "schema_version": "KeyRegistryV1",
  "keys": [
    {
      "key_id": "verifier-key-1",
      "algorithm": "ed25519",
      "public_key_b64": "<raw 32-byte Ed25519 public key, base64>",
      "purposes": ["verification"],
      "signer": "verifier:alice",
      "status": "active",
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2027-01-01T00:00:00Z",
      "rotated_from": null,
      "revoked_at": null,
      "revocation_reason": null
    }
  ],
  "authorization": {
    "verification_signers": ["verifier:alice"],
    "release_signers": ["release-signer:bob"],
    "approval_signers": ["approval-service:approver-bot"],
    "release_approvers": ["release-approver:carol"]
  },
  "policy": {
    "max_approval_age_seconds": 86400,
    "future_clock_skew_seconds": 300
  }
}
`@

Registry validation rules (`parse_key_registry`):

- `schema_version = KeyRegistryV1`; unique `key_id`; `algorithm = ed25519`;
  `public_key_b64` decodes to exactly 32 bytes; no duplicate public key
  material; each key carries **exactly one** purpose from
  `verification`/`release`/`approval`; a signer identity cannot appear
  across multiple key purposes;
- authorization lists are non-empty, duplicate-free and pairwise disjoint:
  `verification_signers`, `release_signers`, `approval_signers` and
  `release_approvers` must not share identities. This enforces Charter §7.10
  separation (verifier vs release keys/identities; human approver identity vs
  signer identities);
- key statuses are `active`, `retired` or `revoked`. `revoked` requires
  `revoked_at` and optional `revocation_reason`; non-revoked keys must not
  carry revocation fields; `not_before <= not_after`;
- `rotated_from` must reference an existing key with the same purpose whose
  status is already `retired` or `revoked` (rotation with an active
  predecessor is rejected);
- `policy.max_approval_age_seconds >= 1` and
  `policy.future_clock_skew_seconds >= 0`; unknown policy fields are rejected;
- malformed registries, wrong-purpose/unauthorized signers and unknown keys
  fail closed. There is no unsigned or "skip verification" flag.

### 3.2 Signing keys (private material outside repo)

Private keys are loaded only from explicit paths (CLI `--key-file` /
`--release-key-file`) or environment variables:

| Purpose | CLI argument | Environment variable | Env registry |
|---|---|---|---|
| verification | `--key-file` (sign-verdict) | `BDRE_VERIFIER_SIGNING_KEY_FILE` | `BDRE_KEY_REGISTRY` |
| approval | `--key-file` (create-approval) | `BDRE_APPROVAL_SIGNING_KEY_FILE` | `BDRE_KEY_REGISTRY` |
| release | `--release-key-file` | `BDRE_RELEASE_SIGNING_KEY_FILE` | `BDRE_KEY_REGISTRY` |

Key files are unencrypted Ed25519 PKCS8 PEM files for this local prototype
(production: use KMS/HSM or an isolated signing service as required by the
Charter). The tool:

- never generates or writes private keys, never includes key bytes in bundles,
  envelopes, approval/deployment records, packages, manifests, logs or test
  artifacts, and never embeds keys in the repository;
- checks the private key's public half matches the registry `public_key_b64`
  for the requested `key_id` (`key_public_mismatch` otherwise);
- requires the key to be active, purpose-matching, signer-authorized, within
  `not_before/not_after` and not future-dated (`signed_at` check);
- fails closed with `signing_key_not_configured` when no explicit path and no
  environment variable is set (never falls back to unsigned output).

### 3.3 Status, expiration, rotation and revocation

| Key state | Signing | Verification | Error code |
|---|---|---|---|
| active within validity window | allowed | allowed | - |
| active, now before `not_before` | refused | refused | `key_not_yet_valid` |
| active, now after `not_after` | refused | refused | `key_expired` |
| active but signature `signed_at` outside key window | refused | refused | `key_expired_at_signature` / `key_not_valid_at_signature` |
| retired | refused | refused | `key_retired` |
| revoked | refused | refused | `key_revoked` |
| signer not in authorization list | refused | refused | `signer_not_authorized` |
| wrong purpose / wrong key file | refused | refused | `key_purpose_mismatch` / `key_public_mismatch` |

Rotation procedure: generate new key pair outside the repo; set the old key
status to `retired` (and `not_after`/rotation notes); add the new active key
with `rotated_from=<old key_id>`; update authorization/signers if changed;
publish the new registry atomically. Old signatures are **not** silently
accepted: any artifact/approval/envelope bound to the retired key fails
verification and must be re-signed/re-created with the active key. Verifier key
rotation requires re-signing the verdict record; release key rotation requires
new release envelopes signed with the new key (expectations/approval bindings
stay hash-bound to the same frozen bundle).

Revocation/compromise procedure: mark the key `revoked` with `revoked_at`
and `revocation_reason`; distribute the updated registry; re-verify or
re-issue affected approvals, verdicts, bundles/envelopes with active keys; do
not reuse a revoked key or key_id. Because the registry is the trust anchor
(explicit path/env), relying parties must pin its location and protect its
integrity through their release controls.

## 4. Trust boundaries, threat model and limitations

**Trusted:** the registry file at its explicit admin path (key material,
authorization lists, policy); the contract schemas/helpers in `schemas/` and
this tool's source; the host filesystem for key files (private keys are not in
the repo, packages, logs or prompts); the reference clock passed via `--now` /
`BDRE_RELEASE_NOW` or system UTC; the human approval identity and approval
signing service; M3 Verify's opaque verdict record semantics.

**Untrusted / assumed adversarial:** candidate or mitigation artifacts; bundle,
verdict, approval, signature, envelope, deployment record and package files in
transit or at rest; AI/agents; candidate code; GUI and Jobs callers that may try
to present unverified results as verified; legacy evidence; network transport.

**Controls:** canonical domain-separated hashes; strict JSON Schema +
independent local + contract semantic checks; Ed25519 detached signatures bound
to purpose-specific domains and purpose-isolated keys; activation/expiry/
revocation/rotation and signer authorization; approval hash bindings, scope,
freshness, expiry and identity separation; immutable output writes; package
manifest file-set and checksum verification; symlink rejection; private-key
marker scan; fail-closed behavior on every missing/bad input.

**Threat scenarios with explicit tests:** modified bundle (not rehashed and
rehashed) invalidates the envelope; forged/rehashed bundle substitution;
wrong verdict record hash/bytes; tampered signature bytes/envelope fields;
stale, expired, future or forged approval; wrong approval target/bundle/verdict/
job/artifact binding; unauthorized approver/signer; unsigned artifacts; wrong
purpose signer; verifier vs release signature confusion; revoked, retired,
expired, not-yet-valid or rotated keys; tampered/missing/extra package files and
symlink injection; deployment/rollback ordering violations; non-verified
outcomes; missing/tampered proof/attestation/scope bindings; private key marker
injection; weakened contract helper mutation tests.

**Limitations / residual risks (documented, not hidden):**

- This is a host-side prototype signing tool: file-based private keys are not a
  KMS/HSM, do not provide hardware root of trust, and cannot protect against a
  compromised host user or root. Production must move verifier/release/approval
  keys into separate signing services/KMS/HSM per Charter §7.10 and keep them
  inaccessible to Agents, Guest, browser and candidate processes.
- The registry file itself is not cryptographically signed here; its integrity
  is a deployment/administrative trust anchor. Revocation takes effect only when
  relying parties load the updated registry.
- The verifier verdict record is opaque canonical bytes supplied by Verify
  (#282/#285). This tool authenticates its hash and signature and binds it to
  OutcomeV2/bundle/envelope, but does not parse its internal claim/proof schema;
  Verify must include job/claim/proof bindings in that record and never sign
  arbitrary caller data. The reference `sign-verdict` command is only a
  handoff/test helper, not a production verifier service.
- Human approval identity proofing, separation of duties inside the approval
  service, and release-operator authentication are organizational controls
  represented here only by authorized signer/approver lists and keys.
- No transparency log, timestamp authority or external anchoring is provided;
  approval max-age and key validity bound acceptance, and historical artifacts
  may require re-approval if the approval window has elapsed at verification
  time (`--now`).
- Package checksums/manifest are integrity convenience; authenticity comes from
  the release envelope signature, approval signature, verifier signature and
  frozen bundle bindings. The package does not execute `artifact.bin` and does
  not itself prove behavioural correctness—that is the frozen contract/proof
  chain from #279/#282/#285.
- in-toto Attestation v1.2 / SLSA Provenance v1.2 are reference models only;
  analysis/toolchain/guest attestation/model provenance are currently opaque
  SHA-256 bindings in the frozen bundle, not full attestation predicates.
- A compromised authorized signing key can sign malicious artifacts; key
  protection, revocation and audit logging are the mitigation, and this tool
  records key_id/signer/signed_at for audit.

## 5. CLI usage

All commands: `python scripts/evidence_release.py <command> --help`.
Exit code 0 = success (JSON report on stdout); non-zero = fail-closed error as
JSON `{ok:false, error, detail}` on stderr. No command has a skip/insecure/
unsigned option.

`@bash
# Validate public key registry/policy and key usability at a reference time
python scripts/evidence_release.py validate-registry \
  --key-registry /secure/keys/registry.json --now 2026-12-16T12:00:00Z

# Freeze the post-verification immutable bundle from a verified OutcomeV2
python scripts/evidence_release.py build-bundle \
  --outcome outcome.json --verdict-record verdict.bin --out evidence-bundle.json \
  --frozen-at 2026-12-16T09:40:00Z --verifier-id verifier:contract-reference \
  --verifier-version OracleSemanticsV1 \
  --guest-attestation guest-attestation.json --toolchain toolchain.json \
  --analysis-facts analysis.json --model-prompt-provenance provenance.json

# Verify a bundle independently (with outcome + verifier signature)
python scripts/evidence_release.py verify-bundle \
  --bundle evidence-bundle.json --outcome outcome.json \
  --verdict-record verdict.bin --verifier-signature verifier-signature.json \
  --key-registry /secure/keys/registry.json \
  --expected-bundle-sha256 <bundle-sha256> --now 2026-12-16T12:00:00Z

# Reference verifier verdict signing (Verify #282/#285 handoff; production uses
# the isolated verifier signing service)
python scripts/evidence_release.py sign-verdict \
  --verdict-record verdict.bin --key-id verifier-key-1 \
  --key-file /secure/keys/verifier.pem \
  --key-registry /secure/keys/registry.json \
  --signed-at 2026-12-16T09:30:00Z --out verifier-signature.json

# Create + sign the release-only human approval record
python scripts/evidence_release.py create-approval \
  --bundle evidence-bundle.json --verdict-record verdict.bin \
  --approver release-approver:carol --approved-at 2026-12-16T09:50:00Z \
  --target demo-host --key-id approval-key-1 --key-file /secure/keys/approval.pem \
  --key-registry /secure/keys/registry.json \
  --out-record approval.json --out-signature approval-signature.json

# Create a signed envelope bound to the exact bundle hash / verdict hash
# (approval_pending or staged; released/rolled_back require transition-release)
python scripts/evidence_release.py create-release \
  --bundle evidence-bundle.json --verdict-record verdict.bin \
  --verifier-signature verifier-signature.json \
  --approval-record approval.json --approval-signature approval-signature.json \
  --release-status staged --target demo-host --created-at 2026-12-16T10:00:00Z \
  --created-by release-controller:dave --release-key-id release-key-1 \
  --release-key-file /secure/keys/release.pem \
  --key-registry /secure/keys/registry.json \
  --rollback-reference rollback:uninstall-and-restore-prior-package \
  --rollback-artifact-sha256 <prior-package-sha256> \
  --deployment-record-out deployment-record.json \
  --out-envelope release-envelope.json --out-signature release-signature.json \
  --now 2026-12-16T12:00:00Z

# Bind a NEW OutcomeV2 revision to the new envelope (old outcome untouched)
python scripts/evidence_release.py bind-outcome \
  --outcome outcome.json --envelope release-envelope.json --out outcome-staged.json

# Full independent verification
python scripts/evidence_release.py verify-release \
  --envelope release-envelope.json --bundle evidence-bundle.json \
  --outcome outcome-staged.json --verdict-record verdict.bin \
  --verifier-signature verifier-signature.json \
  --approval-record approval.json --approval-signature approval-signature.json \
  --release-signature release-signature.json \
  --deployment-record deployment-record.json \
  --key-registry /secure/keys/registry.json --now 2026-12-16T12:00:00Z

# Build and verify the reproducible release package
python scripts/evidence_release.py build-package \
  --package-dir release-pkg --bundle evidence-bundle.json \
  --outcome outcome-staged.json --verdict-record verdict.bin \
  --verifier-signature verifier-signature.json \
  --approval-record approval.json --approval-signature approval-signature.json \
  --envelope release-envelope.json --release-signature release-signature.json \
  --deployment-record deployment-record.json --artifact artifact.bin \
  --key-registry /secure/keys/registry.json \
  --created-at 2026-12-16T10:05:00Z --created-by release-controller:dave \
  --now 2026-12-16T12:00:00Z

python scripts/evidence_release.py verify-package \
  --package-dir release-pkg --key-registry /secure/keys/registry.json \
  --now 2026-12-16T12:00:00Z

# Status transitions (new signed envelopes; previous files untouched)
python scripts/evidence_release.py transition-release \
  --previous-envelope release-envelope.json \
  --previous-release-signature release-signature.json \
  --previous-deployment-record deployment-record.json \
  --new-status released --bundle evidence-bundle.json \
  --outcome outcome-staged.json --verdict-record verdict.bin \
  --verifier-signature verifier-signature.json \
  --approval-record approval.json --approval-signature approval-signature.json \
  --release-key-id release-key-1 --release-key-file /secure/keys/release.pem \
  --key-registry /secure/keys/registry.json \
  --created-at 2026-12-16T10:10:00Z --created-by release-controller:dave \
  --target demo-host --deployment-record-out deployment-record-released.json \
  --rollback-reference rollback:uninstall-and-restore-prior-package \
  --out-envelope envelope-released.json \
  --out-signature release-signature-released.json \
  --out-outcome outcome-released.json --now 2026-12-16T12:00:00Z
`@

Environment fallbacks: `BDRE_KEY_REGISTRY`, `BDRE_VERIFIER_SIGNING_KEY_FILE`,
`BDRE_RELEASE_SIGNING_KEY_FILE`, `BDRE_APPROVAL_SIGNING_KEY_FILE`,
`BDRE_RELEASE_NOW` (reference time for offline/audit verification; never a
substitute for trust in the clock).

## 6. Python API (`scripts/evidence_release.py`)

Key registry/signing: `parse_key_registry`, `load_key_registry`,
`sign_detached`, `verify_detached`, `signing_payload_bytes`.
Bundle: `build_bundle`, `validate_bundle_document`, `verify_bundle`,
`artifact_sha256_from_bundle`, `verification_evidence_bundle_sha256` (contract).
Records: `build_approval_record`, `validate_approval_record_bytes`,
`build_deployment_record`, `validate_deployment_record_bytes`.
Release: `release_envelope_payload`, `validate_envelope_document`,
`create_release`, `verify_release`, `bind_outcome_release`,
`transition_release`, `release_envelope_sha256` (contract).
Package: `build_release_package`, `validate_package_manifest`,
`verify_release_package`.
Errors: all fail-closed failures raise `EvidenceReleaseError` with a stable
`.code` (for example `approval_stale`, `key_revoked`, `key_retired`,
`signer_not_authorized`, `signature_purpose_mismatch`,
`envelope_bundle_sha256_mismatch`, `package_checksum_mismatch`).

### 6.1 Declared dependency on `module:contract`

This tool is owned by `module:infra` and deliberately imports the canonical
Contract/Outcome semantics instead of duplicating them. `modules.json` declares
`infra.may_depend_on = ["contract", "repair", "verify"]`; the release tool uses
these public contract interfaces:

- `schemas.oracle_semantics`: `canonical_json`, `get_normative_profile`,
  `not_checked_checks`, `oracle_profile_sha256`, `required_checks`.
- `schemas.outcome_semantics`: `OutcomeMappingError`,
  `build_verification_evidence_bundle`, `release_envelope_sha256`,
  `validate_outcome_semantics`, `validate_release_envelope_semantics`,
  `validate_verification_evidence_bundle_semantics`,
  `verification_evidence_bundle_sha256`.

These are public helpers of the frozen contract layer (issues #279/#286); the
release library validates against the canonical rules and must not maintain a
second copy of Contract/Outcome semantics. The dependency edge is enforced
automatically by `scripts/check_import_boundaries.py` in the CI `modules` job.

## 7. Handoff

### 7.1 Verify (#282/#285): signed verdict records

Verify must supply:

1. **Opaque verifier verdict record bytes** whose SHA-256 equals
   `OutcomeV2.claim.verdict_record_sha256` and
   `bundle.bindings.verifier_verdict_sha256`. The record content should bind
   job, claim, candidate/mitigation artifact, contract/case-set/oracle/proofs;
   this tool treats it as opaque canonical bytes and must not be asked to sign
   caller-chosen data.
2. A detached **verification-purpose** signature (DetachedSignatureV1) via the
   isolated verifier signing service; `sign-verdict` is the reference/local
   equivalent and must never use a release/approval key.
3. A verified `RepairJobOutcomeV2` whose `claim.writer` is
   `writer=verify, signed_by_verify=true`, `claim.verdict_record_sha256`
   matches the record, `bindings.verification_evidence_bundle_sha256` equals
   the final bundle hash, and `verified_scope` matches the frozen bundle.
   Because OutcomeV2 hashes the bundle hash, freeze the bundle hash first (the
   bundle content does not depend on the placeholder binding), then finalize the
   OutcomeV2 revision with that hash; `build_bundle` fails closed when the
   binding does not match.

### 7.2 Jobs / GUI / release operators

- Jobs/facade: after verification, construct the frozen bundle with
  `build_bundle` and persist it immutably; obtain release-only human approval
  through `create-approval` with an approval-purpose signature; create
  approval_pending/staged envelopes with `create-release`; persist each
  status change as a new envelope/signature/deployment record/outcome revision
  via `transition-release` (never edit prior files or the bundle); build and
  verify packages with `build-package`/`verify-package`. Missing keys or
  registry must fail closed, never emit unsigned artifacts.
- GUI: render `RepairJobOutcomeV2.claim.status` with `verified_scope`
  (required checks, `not_checked`, excluded criteria, limitations) and the
  release envelope status/rollback separately; show NOT_RUN/UNCERTAIN/
  BUDGET_EXHAUSTED/NEEDS_REQUIREMENTS/ORACLE_INVALID/UNVERIFIED explicitly;
  never upgrade a claim or hide that release approval/signature are not
  correctness proofs. Release UI must surface the envelope hash, bundle hash,
  verdict record hash, approver identity, release signer/key_id and rollback
  reference, and must block release when verification fails.
- Legacy paths (`EvidenceBundleV1`, input-evidence `RepairEvidenceBundleV1`)
  are untouched; do not substitute them for the new bundle/envelope.

## 8. Files and verification

Module:infra paths added/changed by #286: `scripts/evidence_release.py`,
`tests/release/conftest.py`, `tests/release/test_bundle_and_signatures.py`,
`tests/release/test_release_flow_adversarial.py`,
`docs/release/README.md`, `requirements.txt` (bounded `cryptography`
dependency). Schema definitions remain in module:contract.

Commands:

`@bash
/tmp/bdre-venv/bin/ruff check .
/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/release
/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m "not guest"
/tmp/bdre-venv/bin/python scripts/check_modules.py \
  --base p0/contract-oracle-lifecycle --labels module:infra
`@

Tests generate Ed25519 keys at runtime under pytest `tmp_path` only; no
private key material is committed to the repository or embedded in artifacts.
