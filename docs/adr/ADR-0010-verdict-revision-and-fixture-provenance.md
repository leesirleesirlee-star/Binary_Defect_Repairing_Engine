# ADR 0010: VerdictV1 fixture revision, and honest FixtureManifestV2 provenance

- Status: Accepted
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
   multi-class verifier sets it, from FixtureManifestV2.revision). Absent,
   or null, when the fixture manifest predates the field; the schema
   expresses exactly that (integer >= 1 or null). Frozen G1-G5 verdicts
   remain schema-valid.
2. FixtureManifestV2 gains an optional revision: integer >= 1 with the
   same rationale.
3. FixtureManifestV2.provenance.kind becomes an enum with a second value
   independent-c-build (independent gcc build of verbatim public-corpus C
   sources; provenance.note must name the corpus, licence and toolchain).
   Existing frozen fixtures keep builder-injected-assembly.
4. VerdictV1.original_sha256 stays REQUIRED 64-hex. Error documents do not
   reuse the verdict shape: the write boundary emits
   schemas/ErrorDocumentV1.schema.json ({status: "error", error: string}),
   shipped in the same PR. The verifier PR (#154) converts its error path
   to that document and drops the null-hash path before strict VerdictV1
   meets that code.

5. FixtureManifestV2.repair and ContractV2.allowed_edits use a conditional
   requirement: non-empty primitives keep the full required set
   (default_primitive + static_certificate; resp. redirect / added_code /
   added_data / forbidden); empty primitives (analysis-only) require a
   note (declared_but_unimplemented), so "nothing allowed" is
   machine-distinct from "unknown".

## Consequences

- Verifier writes fixture_revision on the multi-class path; legacy paths and
  older fixtures omit it.
- Fixtures compiled from public corpora declare independent-c-build truthfully;
  audit/tests check the value against the manifest note.

## Signature

- M1 (leesirleesirlee-star): 2026-12-13, review 2026-12-13T06:27:01Z on PR #153, head 86be36c7
