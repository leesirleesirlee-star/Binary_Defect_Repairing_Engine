# Multi-class repair plan (G5)

> **HISTORICAL BASELINE (seven-class G5 increment).** Retained as evidence for
> the frozen controlled-fixture scope. It is not the current generality scope;
> read [33 — progress reset](33-generality-progress-reset.md) and
> [31 — open strategy](31-open-strategy-evolution.md) first.

**Status:** proposal, 2026-12-03. Owner: M1. Supersedes the single-class scope of
`docs/plan/00-mvp2-roadmap.md` section 4; it does not reopen G0-G4.
**Decision record:** `docs/adr/0005-multi-class-repair.md`.
**Interfaces:** `docs/interfaces/multiclass-v2.md`.

## 1. Why this increment exists

G1-G4 proved one chain end to end: one CWE-121 fixture, one `strcpy` call site,
one trampoline guard, one verifier, one console. The review of the course
project was that the deliverable is too narrow: an AI-assisted repair engine
should not be limited to a single defect class.

The honest reading of that feedback is not "patch more binaries". It is:

> the engine must not contain the class in its architecture; the class must be
> data, and the machinery around it must be reusable across classes.

So this increment moves the class identity out of the code and into frozen
metadata, then exercises the same three seams - detection, realization,
certification - with four additional defect classes.

## 2. What "class" means here

A class is a tuple, not a code path:

```text
class = (declared CWE + defect site shape)
        + (audited repair primitive)
        + (static certificate)
        + (contract and corpus the humans freeze)
```

The model's job is to choose a primitive and its parameters for the declared
class and explain the plan. The engine realizes the bytes; the verifier certifies
them; the guest (when there is one) supplies dynamic evidence. Nothing in the
model's output becomes a verdict.

## 3. Class matrix

| Class id | CWE | Fixture | Repair primitive | Static evidence | Dynamic evidence |
|---|---|---|---|---|---|
| `stack-buffer-overflow` | CWE-121 | `stack-overflow-01` (gcc-built, signed) | `length_guard` | V0-V5, G3/G4 signed | guest, tagged `v0.1.0` |
| `heap-buffer-overflow` | CWE-122 | `heap-overflow-01` (builder) | `length_guard` | V0/V1/V4 | CI guest, V2/V3 pass |
| `null-pointer-dereference` | CWE-476 | `null-deref-01` (builder, rev 2) | `null_guard` | V0/V1/V4 | CI guest, V2/V3 pass |
| `use-after-free` | CWE-416 | `use-after-free-01` (builder, rev 2) | `bypass_call` | V0/V1/V4 | CI guest, V2/V3 pass |
| `double-free` | CWE-415 | `double-free-01` (independent cross-gcc, local) | `bypass_call` | V0/V1/V4 | local Lima guest, V2/V3 pass; local V0–V4 verified 2026-12-12 |
| `uncontrolled-format-string` | CWE-134 | `format-string-01` (builder) | `format_literalize` | V0/V1/V4 | CI guest, V2/V3 pass |
| `buffer-over-read` | CWE-125 | `over-read-01` (builder) | `dsl_site_guard` | V0/V1/V4 | Lima guest, V2/V3 pass |

`fixtures/registry.json` is the machine-readable version of this table and adds
the evidence status (`signed_g1_g4`, `guest_verified` or `static_only`). A
fixture may not claim `verified` from a static pass. The seven classes above are
the complete honest repair set; `docs/FINAL-2026-12-14.md` records the
classes this engine does **not** repair (CWE-190/908 and the application-layer
CWE Top-25 categories) and why.

The first dynamic run (2026-12-11) returned `rejected` for CWE-476/416 and
exposed a defect in the two fixture originals (issue #104: an unconditional
`[arg+31]` read; null-deref also used its stack buffer without allocating it).
Fixture revision 2 fixes the originals without touching the contracts, corpus or
primitives; the re-run returns `verified_against_stated_criteria` for all four
classes. The rejected run and the corrected run are both recorded in
`docs/plan/evidence/G5-RECORD.md` sections 0.1/0.2.

### The four primitives

| Primitive | What it does | Reject/change path | Limits |
|---|---|---|---|
| `length_guard` | scans the source for a NUL inside the capacity at a copy call | valid: tail-jump to the original callee; invalid: contract message to fd 2, `exit_group(1)` | code <= 256 B, data <= 64 B |
| `null_guard` | tests the destination pointer before a call | null: same reject path; non-null: tail-jump | same |
| `bypass_call` | rewrites the five-byte call to five NOPs (used to suppress a premature release) | the call never happens | one site, no stub |
| `format_literalize` | rewrites the arguments so a printf-family call uses a fixed `"%s"` literal | user text becomes data, never a format | code <= 256 B, data <= 64 B |

## 4. Scope boundary and unsupported classes

The engine does **not** claim to repair every CWE. A class is in scope only when
all three exist: an audited primitive, a static certificate that a deterministic
verifier can evaluate, and a contract/corpus a human can state. Currently out of
scope, and returned as `unsupported` rather than guessed:

| Class | Why not yet |
|---|---|
| CWE-190 integer overflow | the repair changes a value computation, not one call; no audited primitive and no local static certificate (out of 12/14 scope) |
| CWE-787 out-of-bounds write | layouts vary too much for one primitive; needs a site-shape detector per fixture |
| CWE-78/94 command or code injection | repair would change program semantics, not one memory operation |
| Stack protector / CFI hardening | a different product (build-time hardening), not a byte-level repair |

This boundary is the answer to "can it repair any vulnerability": the pipeline
shape is class-agnostic, but the evidence is not. Widening it means adding a
primitive **with** a certificate and a contract, not adding a prompt sentence.

## 5. Fixture provenance (the toolchain constraint)

The analysis host has no C compiler. The signed `stack-overflow-01` ELF is a real
gcc build and stays the reference. The five builder fixtures are produced by a
deterministic builder
(`fixtures/_builder/`) that:

1. loads the frozen gcc-built ELF as the skeleton (glibc startup, PLT, dynamic
   linking, symbol table preserved);
2. assembles `build/handle.s` with the audited encoder `pipeline/repair/asm64.py`;
3. retargets `main`'s `call handle`, NOP-fills the old body, rewrites the
   `handle` symbol, and zero-fills a reserved R-X range for the repair;
4. writes `vuln.elf`, `fixture-manifest.json` v2 and `SHA256SUMS`, builds twice
   and refuses to proceed if the two runs differ.

The tradeoff is recorded in ADR 0005 and repeated in every fixture README: the
builder fixtures are not independently compiled C, and their provenance is the
builder plus the listing, not `gcc`. `double-free-01` is different: it is an
independent C build compiled with `x86_64-linux-gnu-gcc-13` inside the local
Lima guest (`build/defect.c` + `build/build.sh`, reproducible rebuild).

## 6. Evidence policy for this increment

| Layer | What is claimed | What is not claimed |
|---|---|---|
| Construction | the binary is exactly the assembled listing, hash-pinned, reproducible on rebuild | that it is the only or best fixture |
| Analysis | the defect site exists at the stated address with the stated bytes | that the class was inferred by the model |
| Repair | the candidate differs from the original only in the recorded edits | that the candidate is correct |
| Verification | V0/V1/V4 pass or fail on matching hashes | `verified_against_stated_criteria` without guest observations |
| Dynamic | V2/V3 on a disposable guest (CI earlier; local Lima guest in the 12/14 bundle), bound by hash | a whole-program correctness or security claim |

Offline on the analysis host a `static_only` or `guest_verified` fixture is
expected to be reported as `unverified`, with `V2`/`V3` = `not_run` and the
static certificate passing. That is the correct host result, not a failure to
hide; only the guest run in `guest-evidence` can pass V2/V3, and its verdict is
recorded in `docs/plan/evidence/G5-RECORD.md`.

## 7. Work breakdown

| Workstream | Deliverable | Owner |
|---|---|---|
| W1 class metadata | registry, manifest v2, contract v2, schemas | M1 |
| W2 fixtures | builder, encoder, four fixtures, build facts and tests | M3 (+M5 for the encoder) |
| W3 analysis | view function extents, class detector, CLI | M4 |
| W4 repair | primitive library, plan/manifest v2, apply CLI | M5 |
| W5 verification | multiclass V0-V5, class certificates, verdict dispatch | M3 |
| W6 AI | prompt v2, `FixPlanV2`, provider binding, audit | M4 |
| W7 console | fixture registry, class badge, class-aware copy, upload intake | M2 |
| W8 evidence | demo script, support matrix, not_run record, runbook | M1 |

## 8. Gate G5

**Acceptance:**

- [ ] five fixtures open from the registry; each has a frozen contract, corpus
      and manifest bound by hash;
- [ ] analysis locates each defect site deterministically and emits a
      schema-valid `FindingV2`;
- [ ] repair produces a candidate for each class from a `FixPlanV2` that selects
      only an allowed primitive, with an `EditManifestV2` that replays;
- [ ] verification runs V0/V1/V4 offline and reports `unverified` with
      `not_run` dynamic criteria; with synthetic guest observations it can reach
      `verified_against_stated_criteria`;
- [ ] the signed G1-G4 artifacts are byte-identical;
- [ ] the class matrix and the unsupported list are documented and tested.

**Out of gate:** dynamic guest evidence for the four new fixtures. It needs a
Linux host; the runbook and the exact commands are part of the deliverable.

## 9. Risks

| Risk | Mitigation |
|---|---|
| New fixtures do not run on a real guest | builder self-checks + capstone decoding; every fixture README documents the rebuild; guest runbook ready |
| "AI can fix anything" oversold | the unsupported table, the primitive catalogue and the verdict vocabulary are the answer; no class without a certificate |
| Class metadata drifts from the binary | manifest is generated, contract is cross-checked by tests, registry is validated |
| Static pass mistaken for a repair proof | the verifier cannot emit the success label without observations; the console renders `unverified` |
| Legacy evidence touched | the v1 documents and tests are frozen; new work uses v2 files |
