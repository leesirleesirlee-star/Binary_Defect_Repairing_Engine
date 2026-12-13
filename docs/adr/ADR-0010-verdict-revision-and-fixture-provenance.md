# ADR 0010: VerdictV1 fixture revision, and honest FixtureManifestV2 provenance

- Status: Proposed (pending M1 signature)
- Date: 2026-12-13
- Author: M2 (huajinyao), changes originated in #108 / #117 work (PR #148 review)
- Supersedes: none; extends ADR 0005 / 0007 vocabulary

## Context

Two machine-readable gaps surfaced in the 2026-12-13 close-out batch:

1. VerdictV1 cannot say which revision of a fixture it judged (#108 item 6).
2. FixtureManifestV2.provenance.kind has a single frozen value
   (builder-injected-assembly); the new verbatim-public-corpus fixtures
   (Juliet CWE-369/190, compiled independently with gcc in the Lima guest) do
   not match it, and recording the wrong value would make the field lie.

## Decision

1. VerdictV1 gains an optional fixture_revision: integer >= 1 (only the
   multi-class verifier sets it, from FixtureManifestV2.revision). Optional
   so frozen G1-G5 verdicts remain schema-valid.
2. FixtureManifestV2 gains an optional revision: integer >= 1 with the
   same rationale.
3. FixtureManifestV2.provenance.kind becomes an enum with a second value
   independent-c-build (independent gcc build of verbatim public-corpus C
   sources; provenance.note must name the corpus, licence and toolchain).
   Existing frozen fixtures keep builder-injected-assembly.
4. VerdictV1.original_sha256 stays REQUIRED 64-hex. Error documents do not
   reuse the verdict shape; the write boundary emits a separate error
   document, so no nullable relaxation is introduced.

## Consequences

- Verifier writes fixture_revision on the multi-class path; legacy paths and
  older fixtures omit it.
- Fixtures compiled from public corpora declare independent-c-build truthfully;
  audit/tests check the value against the manifest note.

## Signature

- M1 (leesirleesirlee-star): pending
