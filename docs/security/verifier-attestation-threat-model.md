# Verifier Attestation and Single-Point Forgery Threat Model (P0-09-2)

**Status: DRAFT threat-model analysis with formal M1 D1 decision record. Decision state: D1 DECIDED by M1 (@leesirleesirlee-star) 2026-12-18 (Ed25519 + domain-separated canonical payload; roles M1 trust policy, M3 signing/key custody, M2 integration; D-E phased gating); D4 is PENDING_FORMAL_M1_D4. Sections below retain the original analysis/historical option framing; the M1 Decision Record at the end is authoritative. Docs-only; no production signature scheme, key custody, schema or implementation is implemented here. Not a PR approval, not production Verified/Release, not P0 closure.**

- Date: 2026-12-18 (Asia/Singapore).
- Sources: P0-09 cross-module audit #383 (PRE-MERGE), 16-p0-09-cross-module-audit.md; two_proof_gate.py signature hooks/tests; OutcomeV2/EvidenceBundle/ReleaseEnvelope schemas; #367/#368/#369 integrity/GUI/CLI checks; #360 evidence limits; #374-#380 P1 audits; #382 parity audit.
- Scope: verifier-result authenticity for persisted verified claims and GUI/CLI projection. Job/approval authorization is handled separately (P0-09-1, #384/#385/#386 stack). Release signing is already distinct (RepairReleaseEnvelopeV1.release_signature, separate purpose/key from verification signing) and does not by itself authenticate a verified Outcome/Evidence display.

## 1. Current facts (as audited)

1. two_proof_gate.validate_two_proof_outcome accepts optional signature/signature_verifier/require_signature; default require_signature=False; signing hook exists and is tested (test_signing_hook_and_signature_validation), with signature metadata (purpose/algorithm/signed record hash/signature_sha256) and optional verifier callback.
2. Product Jobs/GUI persistence/projection does not require or verify a verifier cryptographic signature; OutcomeV2/EvidenceBundle schemas carry no verifier signature field. The claim carries writer=verify, signed_by_verify=true and verdict_record_sha256; GUI/CLI integrity (#367/#368/#369) validates internal consistency/bindings (candidate/manifest CAS, EvidenceBundle inner/outer bindings, contract/case-set/capability, legacy S1 source) but not signer authenticity.
3. ReleaseEnvelope is separate and binds evidence bundle/verdict record/release signature/human approval/deployment/rollback; evidence validity never auto-authorizes release.
4. Therefore a local actor able to write task artifacts/CAS can construct a consistent OutcomeV2 + EvidenceBundle + candidate/manifest/S1 source with writer=verify, signed_by_verify=true, matching hashes, and GUI/CLI integrity will accept the verified display. This is the single-point forgery risk P0-09-2.
5. signed_by_verify=true and signature metadata are assertions, not cryptographic signatures. Changing require_signature default to true alone without a key/trust-root/verification path would not close the local-artifact threat and would break existing unsigned evidence.

## 2. Threat scenarios and security objectives

| Scenario | Actor capability | Objective / risk | Current state |
|---|---|---|---|
| S1 Normal product caller | Calls public Jobs/GUI/CLI with legitimate requests; cannot write server artifacts | Must not forge Verifier results; must not get Verified/SUPPORTED/Release without valid independent evidence + approvals | Structural/binding checks pass; no cryptographic signer check; assume artifacts are trusted |
| S2 Local artifact modifier | Can write var/artifacts (task JSON/CAS/Outcome/EvidenceBundle/S1 source) | Can forge verified Outcome/Evidence display via consistent hashes and signed_by_verify=true | OPEN P0-09-2: integrity detects inconsistency, not forgery |
| S3 Engine/AI compromised | Controls authoring/provider/engine outputs, cannot control verifier keys/trust root | Must not influence verifier identity/result; candidate cannot self-certify | Verifier import boundary and candidate-self-report tests pass; signing not required in product path |
| S4 GUI/CLI tampered | Can alter display/CLI code or local projection | Must not bypass signature verification or fabricate Verified | GUI/CLI read-only + same integrity logic; without signature verification a tampered GUI/CLI can still display verified; display-layer integrity alone is insufficient |
| S5 Key compromise/rotation/revocation | Controls or retires verifier key | Historical results signed by compromised/revoked key must be re-evaluated/withdrawn; new key rotation must not silently invalidate/accept | No production verifier key lifecycle/trust root wired; decision needed |

## 3. Required questions and analysis

### Q1. Is a local artifact modifier in the system threat model?
- Option A (trusted local store): artifacts are trusted only if the deployment enforces filesystem/OS permissions, single-tenant server, no untrusted local write path, and API/CLI are the only entry points. Then S2 is out of scope, but this assumption must be explicit and deployment-verified; current local dev/repo layout does not enforce it by itself.
- Option B (local artifact compromise in scope): artifacts must be treated as untrusted inputs; verified display requires cryptographic verifier authentication. This implies signed evidence and GUI/CLI verification.
- M1 decided on 2026-12-18 (historical question retained for traceability; see M1 Decision Record at end). Recommendation: for any production Verified claim, treat S2 as in scope (Option B) or explicitly restrict deployment and label verified as trust-store-dependent; do not silently assume trusted local storage.

### Q2. What do signed_by_verify=true, signature metadata and a real signature mean?
- signed_by_verify=true is a boolean claim flag; signature metadata (purpose/algorithm/signed_record_sha256/signature_sha256) identifies intended signing parameters but is data; neither proves possession of a verifier key or integrity against an artifact writer.
- A real cryptographic signature is a key-bound authentication over a canonical payload, verified with a trusted public key/trust root, with key identity/validity/revocation and signing-purpose separation. Only real verification can authenticate the verifier.

### Q3. How is verifier identity independently authenticated from Engine, AI and Jobs?
- Verifier signing authority must be separate from Engine/AI/Jobs credentials and keys; verification key must come from a trust root/allowlist not writable by the same artifact writer or generic artifact store.
- Jobs/GUI must not generate or substitute verifier identity; provider/AI outputs and engine reports are untrusted inputs. Verifier implementation/import boundary remains independent (tests pass), but cryptographic key ownership and trust-root administration require M1 governance.

### Q4. What must the signature bind?
At minimum, over a canonical payload and domain-separated purpose:
- Job id / request fingerprint / replay identity;
- Original binary hash (and size), Candidate hash (and size), EditManifest hash;
- Frozen Contract hash, Contract freeze, CaseSet hash, execution case-set hash;
- Strategy/capability/oracle/profile/validation record hashes as applicable;
- Verifier verdict record hash (including claim/proofs/outcome result), OutcomeV2 claim hash/binding and verified_scope;
- EvidenceBundle hash/reference and key id/policy/version.
Signature must cover the exact values used by GUI/CLI and release; partial signing (e.g., only verdict record while Outcome/scope can be rewritten) is insufficient. Replay/verification must re-check bindings, not trust an embedded flag.

### Q5. Must GUI/CLI independently verify signature, key identity and validity?
- Yes under Option B: GUI/CLI (or the shared public Jobs integrity CLI they call) must verify signature against a trusted key/trust root, validate key identity/purpose/time/rotation/revocation, and fail closed. GUI must not trust a persisted boolean or display-only assertion; CLI inspect/validate must expose signature status and not label unauthenticated data verified.
- This is a display/integrity verification, not a re-run of the verifier and not a new verdict.

### Q6. How to handle missing, invalid, unknown-key, rotated and revoked keys?
- Missing signature where required: fail closed (not verified; explicit reason signature_missing/signature_required).
- Invalid signature/payload mismatch: fail closed (invalid).
- Unknown key/trust root: fail closed (unknown_verifier_key); no TOFU.
- Rotated key: new results use new key; old results remain valid only if signed by a key valid at signing time and still trusted by policy; otherwise re-verify/re-sign with explicit audit trail.
- Revoked/compromised key: affected historical results must be marked revoked/untrusted (fail closed for Verified display until re-verified/re-signed); never silently keep verified.
- Key/policy lifecycle (issuance, rotation, revocation, trust-root update) requires M1-governed design; no key storage/algorithm is chosen here.

### Q7. Is require_signature=false allowed for any production verified claim?
- Recommendation: NO for production Verified claims under Option B. require_signature=false may remain for non-production tests/research or explicitly trusted-store deployments only if M1 accepts Option A; it must be an explicit, audited configuration, not a silent default. Do not simply flip the default without signing, trust-root, verification and migration for existing evidence.

## 4. Decision options for M1

| Option | Description | Closes S2? | Cost/impact | Risks | Recommendation |
|---|---|---|---|---|---|
| D-A Trusted artifact store | Explicitly declare local artifact writers out of threat model; enforce deployment isolation; keep optional signature hooks only | Only under enforced deployment assumption | Low code; high governance/ops burden; security claim limited | Any local write path breaks guarantee; GUI/CLI cannot distinguish forged consistent artifacts; hard to prove deployment | Acceptable only for limited/trusted deployments with explicit M1 risk acceptance and UI wording |
| D-B Signed verifier evidence | Require signature bound to Candidate/Original/Contract/CaseSet/Verdict/Outcome/Bundle; GUI/CLI verify via trust root; require_signature=true for production; key lifecycle policy | Yes, if key/trust-root protected | Schema/version + verifier signing + Jobs/GUI/CLI verification + key management + migration/tests | Key management burden; historical unsigned evidence migration; performance; trust-root governance | Recommended target for production Verified claims |
| D-C Release-only signing (status quo + release signature) | Keep verifier signature optional; rely on release signature for release | No for verified display | Low | Single-point forgery of verified display remains; release signing does not authenticate Outcome/Evidence | Insufficient alone |
| D-D Remote attested verifier service | Verifier result produced/attested by service with authenticated identity | Yes (different trust root) | High architecture change; availability/network/latency | New trusted service/key management; scope expansion | Long-term alternative if D-B integration is not viable |
| D-E Phased gating | Interim: verified display requires signature when configured; otherwise show unverified/unsigned with explicit warning; move to D-B | Partial interim | Medium | Must not silently call unverified verified; migration/UX clarity needed | Acceptable transition if M1 decides D-B |

## 5. Historical recommendation options (superseded by M1 Decision Record at end)

- Historical recommendation (superseded by M1 decision record): (1) M1 explicitly decides threat model Option A vs B; (2) if B, require verifier signature verification at persistence and GUI/CLI projection, with separate verifier keys/trust root, full binding payload (Q4), fail-closed key lifecycle (Q6), require_signature=true for production verified claims; (3) treat existing unsigned 7-fixture evidence explicitly per migration policy (not retroactively verified under unsigned mode; mark legacy/unsigned or re-sign/re-verify through authorized process); (4) keep ReleaseEnvelope release signing separate and evidence validity non-authorizing for release; (5) do not claim production SUPPORTED/Verified under Option B until implementation + tests + current-head approvals are complete.
- Decision update: M1 has decided Option B + D-E phased gating with Ed25519 and domain-separated canonical payload; M1 owns trust policy/signer identity/trust-root; M3 owns key custody and signing/verification implementation; M2 owns contract/Jobs/GUI/CLI integration. Implementation, schema/versioned record if needed, key lifecycle, tests, current-head approvals and merged-head evidence remain required; no production Verified/Release is approved. D4 remains PENDING_FORMAL_M1_D4.

## 6. Decision record and follow-ups

- Decision state: **D1 DECIDED by M1 2026-12-18 (Ed25519/domain-separated canonical payload; Option B + D-E phased gating; roles M1/M3/M2); D4 PENDING_FORMAL_M1_D4**.
- M1 decision recorded: Option B + D-E phased gating; Ed25519; M1 trust policy/signer/trust-root, M3 key custody/signing/verification, M2 integration; implementation/schema/key lifecycle/migration PRs and approvals remain required (not yet implemented).
- After decision: open implementation PR(s) per module (M3 verifier signing/verification; M2 contract/Jobs/GUI/CLI integration; schema/versioned signed record if needed; key lifecycle; forgery/unknown-key/revoked/rotated/missing tests); update #367-#369/#374-#383/#362/#381. P0-09-2 remains OPEN and no production signature mechanism is implemented yet.

## M1 Decision Record - D1 (formal decision by M1 @leesirleesirlee-star, 2026-12-18)

Source: #387 issuecomment-7843857469 / #362 issuecomment-7843858524; full D1-D3 record in 30-m1-decision-records-2026-12-18.md. DECIDED_BY: M1 (@leesirleesirlee-star). DATE: 2026-12-18 (Asia/Singapore). BASELINE: main 0d0ce564867de524786e58a65a846864cbe2137b. SCOPE: decision only; not approval of any PR head, not production Verified/Release approval, not capability admission.

- DECISION: Adopt Option B for production Verified: local artifact writers are untrusted; production Verifier attestation MUST be cryptographically signed by a verifier-controlled key and independently verified against a pinned trust root. Adopt D-E phased gating: no production Verified/Release until signing, trust-root, verification and migration are implemented and approved. Option A (trusted-store risk acceptance) is NOT accepted for production Verified/Release; Option C (release-only signing) is insufficient. Existing unsigned evidence including 7/7 cloud evidence remains research/acceptance evidence only; never retroactively production Verified.
- Algorithm and ownership: Ed25519 with domain-separated canonical payload is the baseline. M1 owns trust policy, signer identity and trust-root approval; M3 (verifier owner) owns signing-key custody/use and signing/verification implementation; M2 implements contract/Jobs/GUI/CLI integration. No transfer of formal approval rights or CODEOWNERS.
- Keys: verifier private key only in host-side secret manager/KMS/OS-protected store controlled by verifier; never repo/env/browser/guest/candidate/provider prompt/Job payload/artifact bundle/logs. Separate from Engine/AI/Jobs/release/approval keys. Each key: key_id, signer identity, purpose, not_before/not_after, active/retired/revoked state. Public keys via versioned pinned trust root with provenance/checksum verified by trusted control plane; no TOFU; artifact writer cannot alter it. Rotation overlapping windows/explicit key IDs; revoked/expired fail closed; affected historical results untrusted/revoked until re-signed/re-verified through audited process.
- Signed payload minimum: Job id/request fingerprint/replay identity; original binary hash+size; candidate hash+size; EditManifest hash; Contract hash/freeze; CaseSet/execution case-set hash; strategy/capability/oracle profile/validation record hashes; verifier verdict record hash; OutcomeV2 claim/verified_scope/bindings; EvidenceBundle hash/reference; signature purpose/algorithm/key_id/policy version/timestamp. Partial signing unacceptable; same bound values used by verification, persistence, GUI/CLI and release.
- Independent verification: verify at verifier persistence and again in Jobs/GUI/CLI projection via shared public integrity/verification boundary against pinned trust root; verify key identity/purpose/time/rotation/revocation and recompute payload hashes. Missing/invalid/unknown-key/expired/rotated-untrusted/revoked fail closed -> unverified/signature_required, never Verified. signed_by_verify=true, signature metadata, Artifact integrity or CI green is never cryptographic proof. require_signature=false only tests/research/untrusting display, never production Verified.
- Forbidden until D1 implementation/approval: production Verified claims, production Release/deployment, representing current/legacy/replay evidence as cryptographically authenticated or production Verified, silently flipping defaults without signing/trust-root/verification/migration, retroactively reclassifying unsigned historical evidence as production Verified.
- Follow-ups: update #387/#362/#381; module-owned implementation PRs for verifier signing/verification, trust-root/key policy, schema/versioned signed record if needed, Jobs persistence, GUI/CLI verification, key lifecycle and negative tests (tampered payload, unknown/revoked/rotated keys, missing signature, forged local artifacts). P0-09-2 remains OPEN until implementation/tests/current-head approvals/merged-head audit.
- D4: NOT decided by the M1 record; PROJECT_OWNER_DIRECTION_RECORDED / PENDING_FORMAL_M1_D4 (see 30 D4).
