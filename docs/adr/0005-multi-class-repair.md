# ADR 0005 - Multi-class repair: class metadata, a primitive library, and toolchain-free fixtures

**Status:** accepted, 2026-12-03
**Supersedes:** the single-class scope statement in `docs/plan/00-mvp2-roadmap.md`
section 4 only. It does not reopen G0-G4.
**Owners:** M1 (schema, this ADR), M3 (fixtures, verifier), M4 (analysis, prompt),
M5 (repair primitives), M2 (console rendering).

## Context

MVP2 repaired exactly one defect class: a CWE-121 stack buffer overflow with one
repair route and one evidence chain. That narrowness was a deliberate research
choice (it isolates the test-oracle problem), but the course review asks the
project to repair **several classes of binary defect**, and the reviewer's
expectation is that an AI-assisted repair engine should not be structurally
limited to `strcpy` into a fixed-size stack buffer.

Three hard constraints shape this decision:

1. The G1-G4 evidence for `stack-overflow-01` is signed, tagged and quoted in the
   report. Reshaping that fixture, its contract or its verdict would invalidate
   the evidence chain.
2. The analysis host has no C compiler, no Linux guest and no package index. New
   fixtures cannot be produced by `gcc` on this host, and new candidates cannot be
   executed here.
3. The project's central rule is that the model never writes the contract and
   never writes the verdict. Breadth must not become a loop where a plausible
   patch is accepted on the model's word.

## Decision

### 1. Vulnerability class identity is data, not code

Every fixture declares its class in machine-readable metadata:

- `fixture-manifest.json` **schema v2** adds `defect_class`, `cwe`,
  `defect_site`, `parameters`, `repair.primitives`,
  `verification.static_certificate`, `reserved_range` and `functions`.
- `fixtures/registry.json` is the one list the product reads to enumerate
  fixtures, their class, and their evidence status.

No module may branch on a fixture id. A new class is a new fixture directory plus
reuse (or a tested addition) of an existing primitive.

### 2. Three seams, not one monolith

The engine is split where the class actually differs:

| Seam | Question | Owner |
|---|---|---|
| Detection | where is the defect site, and which class is it? | analysis |
| Realization | which audited patch primitive realizes the repair? | repair |
| Certification | which static invariant proves the primitive is in place? | verify |

Dynamic behaviour stays contract- and corpus-driven: the corpus already declares
`expected_original` and `expected_candidate` per case, and the verifier compares
observations against them. That part was never class-specific.

### 3. The model composes audited primitives

The model selects a primitive and its parameters (for example `length_guard`
with `capacity_bytes=32`) and explains the plan. It does **not** author raw
machine code. M5 realizes the primitive with a deterministic encoder; the
verifier certifies the resulting bytes. This is the same separation as MVP2's
"model proposes, M5 implements, verifier decides", extended from one hardcoded
guard to a small, tested library:

| Primitive | Rejects / changes | Classes it can repair |
|---|---|---|
| `length_guard` | source string length at a copy site | CWE-121, CWE-122, CWE-120, CWE-787 |
| `null_guard` | null pointer passed to a call | CWE-476 |
| `bypass_call` | removes a call (for example a premature free) | CWE-416, CWE-415 |
| `format_literalize` | replaces a model format argument with `"%s"` | CWE-134 |

A class whose repair cannot be expressed by an audited primitive is `unsupported`.
It is never patched by guessed bytes.

### 4. New fixtures are built without a C toolchain

The frozen `stack-overflow-01` ELF is a real `gcc` build and stays the
reference. New fixtures are produced by a deterministic builder under
`fixtures/builder/`:

1. load the frozen gcc-built ELF as the skeleton (glibc startup, PLT, dynamic
   linking, section/symbol tables preserved);
2. assemble a small, auditable `handle` function from a checked-in assembly
   listing;
3. place the function in an unused R-X tail, retarget `main`'s `call` to it,
   rewrite the `handle` symbol value and size, and zero-fill an untouched cave
   region for the repair;
4. write `vuln.elf`, `fixture-manifest.json` v2, `SHA256SUMS`, and record the
   base hash, the builder version and the assembly hash;
5. rebuild twice and assert an identical hash.

**Tradeoff, stated plainly:** these fixtures are not independently compiled C
programs, they share one glibc-linked skeleton, and their provenance is the
builder plus assembly source rather than `gcc`. The alternative - declaring
classes with no binary - would be worse: it would make the class claim untestable.
The builder is deterministic, the listing is reviewable, and the limitation is
recorded next to every verdict.

### 5. Two tiers of evidence, never blurred

- **Dynamic** evidence requires guest observations (`ObservationV1`). Without a
  guest, dynamic criteria are `not_run`; a verdict cannot be
  `verified_against_stated_criteria`.
- **Static** evidence is the per-primitive certificate: the verifier decodes the
  candidate, checks the edit manifest replay, checks the site bytes, the stub
  layout, the cave bounds, the reserved range, and the presence of the contract
  message or literal. A static pass is reported as a static pass, never as a
  repair proof.

The support matrix therefore reports two columns per class: `implemented`
(analysis + primitive + static certificate, with tests) and `verified`
(dynamic guest evidence present and bound).

### 6. Compatibility

- ContractV1, FixPlanV1, EditManifestV1, FixtureManifestV1 and the V0-V5 checks
  that bind `stack-overflow-01` are frozen and remain the regression baseline.
- Multi-class documents use ContractV2, FixPlanV2, EditManifestV2 and
  FixtureManifestV2. Selection is by `schema_version`, not by fixture name.
- `docs/plan/07-multi-class.md` holds the class matrix and the fixture specs.

## Consequences

**Positive.** The engine has a class-agnostic seam at each layer; four new
classes exercise it; the model's freedom is bounded by audited primitives; the
signed single-class evidence is untouched; unsupported classes are refused
explicitly instead of being mislabeled.

**Negative.** New classes have no dynamic proof on this host until a Linux guest
runs them; the builder-produced fixtures are a documented deviation from
gcc-built provenance; there are now two schema generations to maintain.

**Neutral.** The test-oracle problem is unchanged. Covering more classes does not
establish that a program is secure, and the limitation text stays next to every
verdict.
