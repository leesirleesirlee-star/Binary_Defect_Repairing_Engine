# Automatic correctness verification

**Owner:** M1. **Status:** current, 2026-12-06.

This is the project's answer to the brief's third pillar: *automatic correctness
verification*. It says, in one page, how a repaired binary is judged "fixed" and
exactly what that judgment does and does not mean.

## 1. What is verified

A candidate (the patched binary) is compared against the frozen inputs:

- the **contract** — the stated criteria the repair must satisfy;
- the **corpus** — the correct cases (must keep working) and the failing cases
  (must stop crashing);
- the **dynamic observations** — the original's and the candidate's real stdout /
  stderr / exit code / signal, captured on a Linux guest.

The verifier is the **only writer of the verdict**. The model proposes, the
engine patches, the guest executes, the verifier decides.

## 2. The criteria (V0–V5)

| Check | What it proves |
|---|---|
| **V0 identity** | the binary, contract, corpus, manifest and candidate are the frozen, hash-matched bytes |
| **V1 structure** | the candidate is a valid ELF; only the recorded edits changed; no new segment/import/relocation |
| **V2 valid behaviour** | the correct cases still behave as the contract states — *the repair did not break normal function* |
| **V3 invalid response** | the failing cases no longer crash and reject as the contract states — *the defect is closed* |
| **V4 static certificate** | the patch decodes to the whitelist, has exactly one accept tail-jump, the reject path, and fits the size/effect limits |
| **V5 reapply** | optional: re-applying the edits reproduces the candidate byte-for-byte |

V2 and V3 are the dynamic part: they need a Linux guest. V0/V1/V4 are static.

## 3. The verdict vocabulary

| Verdict | Meaning |
|---|---|
| `verified_against_stated_criteria` | V0–V4 pass on matching hashes, scoped to the frozen contract and corpus |
| `rejected` | one or more required criteria failed — a real finding, never hidden |
| `unverified` | the dynamic criteria are `not_run` (no guest), so no success is claimed |
| `unsupported` | the class/input is outside the supported scope |

`verified_against_stated_criteria` is deliberately worded: it is **not**
"secure", "correct" or "proof". It means the written criteria held for this
corpus on this guest.

## 4. The honest boundaries

1. **Scoped, not whole-program.** The verdict covers the frozen contract and
   corpus only; it does not establish whole-program correctness or security.
2. **Not a whole-program formal proof.** The project does not claim
   whole-program equivalence or correctness (undecidable). It does provide a
   **bounded, guard-level SMT certificate** (F1) on top of the contract + corpus +
   differential execution + deterministic verifier; the certificate is scoped to
   the guard semantics and its assumptions, not to the whole program.
3. **Test-oracle risk (overfitting).** A patch can pass the given cases and still
   be wrong. This is inherent to test-driven repair. Mitigations: the generic V4
   certificate constrains the patch *shape*, and more/stronger cases narrow the
   gap. It is never mitigated by a human silently approving a plausible patch.

## 4.5 Formal sidecar (guard-level; part of the local acceptance evidence)

Since 2026-12-12 there is a bounded SMT sidecar: for each recognised guard
shape it proves `accept ⇒ class safety predicate` (null guard ⇒ non-null;
length/read scan ⇒ NUL within the frozen capacity) and partitions accept/reject
with no gap via z3. It is recorded in `formal-certificate.json` and in
`docs/plan/evidence/formal-2026-12-12/`, but it is **not** a V-criterion: the
verdict vocabulary is frozen, and a missing V2/V3 remains `not_run`. The
2026-12-12 local acceptance reruns it (scripts/formal_verify.py, 6/6 proved) and
records the result in `docs/plan/evidence/local-2026-12-12/summary.md`.
F2 (patch-level translation validation) and F3 (bounded relational refinement)
are future work and are **not** claimed for 12/14. Scope and limits:
[`formal-guard.md`](verification/formal-guard.md).

## 5. How it runs

`docs/plan/08-guest-evidence-runbook.md` and the `.github/workflows/guest-evidence.yml`
workflow. The workflow is a **disposable Linux guest**, distinct from the test CI
(`ci.yml` never executes an ELF). It runs `guest/run_cases.py` for the original
and the candidate, then `pipeline.verify.verdict` for the verdict, and uploads the
observations + verdicts as evidence.

## 6. Where this fits the brief

The original brief asks the system to "封堵目标漏洞，同时不破坏程序原有正常功能".
That sentence is exactly V3 (close the defect) plus V2 (preserve normal function).
This page is the operating definition of those two words, with the scope stated
next to every verdict.
