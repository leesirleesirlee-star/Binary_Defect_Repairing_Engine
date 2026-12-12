# Formal guard argument (bounded SMT): scope, certificate and limits

**Status:** implemented as an additional verification sidecar (2026-12-12).
**Code:** [`pipeline/verify/formal_guard.py`](../pipeline/verify/formal_guard.py)
**Tests:** `tests/verify/test_formal_guard.py`
**Certificates:** [`docs/plan/evidence/formal-2026-12-12/certificates.json`](plan/evidence/formal-2026-12-12/certificates.json)
**Reproduce:** `python scripts/formal_verify.py`

## 1. What is proved

For every recognised guard shape the prover checks, with z3, that the guard's
**accept path implies the class safety predicate** and that the guard partitions
the input space with no gap:

| Class | Safety predicate proved on the accept path | Method |
|---|---|---|
| CWE-476 null dereference | `destination != NULL`; the reject path is exactly `destination == NULL` | SMT (bitvector) |
| CWE-121/122 write overflow | a NUL byte exists within the frozen capacity `C`; the reject path means no NUL exists within `C` | SMT over `C` symbolic bytes |
| CWE-125 over-read | same scan predicate, on the read base | SMT over `C` symbolic bytes |
| CWE-416 use-after-free | the dangerous call is suppressed (audited `bypass_call` construction) | construction |
| CWE-134 format string | the format operand is a fixed literal (audited `format_literalize` construction) | construction |

The null/scan certificates include the checks
`accept_implies_safe`, `accept_or_reject_covers_all_inputs`,
`accept_and_reject_are_disjoint` (scan), `reject_implies_safe_complement`.
The solver is z3 (`z3-solver>=5.5`), called in-process with a fixed timeout; the
certificate records the solver version, the normalized guard source SHA-256, the
capacity, the properties and a deterministic certificate SHA-256.

## 2. What is deliberately **not** proved

- **Not whole-binary equivalence.** The proof is over the guard's control-flow
  semantics, not over the full ELF, libc, or the caller's context. Program
  equivalence is undecidable; the project only claims what the formal contract
  and corpus can decide.
- **Not a replacement for V0–V5.** The certificate is a sidecar artifact. The
  verdict remains `verified_against_stated_criteria` only when V0–V5 (including
  guest V2/V3) pass; a missing V2/V3 is still `not_run`/`unverified`.
- **Not a proof of the candidate bytes.** The prover consumes the plan/guard
  source; `V4` and the edit manifest bind the compiled candidate to that source.
- Construction proofs for UAF/format are plan-level, not SMT over the callee body.

## 3. Why a sidecar instead of changing the verdict vocabulary

The V0–V5 vocabulary is frozen and every verdict hash in the G1–G5 records is
bound to it. Adding a sixth mandatory criterion would invalidate the signed
evidence and change every historical verdict hash. The sidecar preserves the
frozen evidence chain while still giving the acceptance reviewers a
machine-checkable formal argument per class; `run_auto` writes
`formal-certificate.json` next to the plan and candidate.

## 4. How it runs

```bash
python scripts/formal_verify.py        # seven certificates + summary.md
python -m pytest -q tests/verify/test_formal_guard.py
python scripts/run_auto.py --fixture fixtures/null-deref-01 \
  --crash-context docs/plan/evidence/auto-localise-2026-12-12/null-deref-01.json \
  --planner template --verify static
# -> var/run-auto/null-deref-01/formal-certificate.json
```

A plan with an unrecognised guard shape, a missing primitive or a capacity
outside the supported range returns `status: "unsupported"` — never `proved`.

## 5. Current result

```text
double-free-01    construction  proved
format-string-01  construction  proved
heap-overflow-01  z3-smt        proved
null-deref-01     z3-smt        proved
over-read-01      z3-smt        proved
stack-overflow-01 z3-smt        proved
use-after-free-01 construction  proved
```

**7/7 registered fixtures have a proved guard-safety certificate** (certificate
table in `docs/plan/evidence/formal-2026-12-12/summary.md`). This is the formal
argument layer; it does not upgrade a `not_run` dynamic criterion.

## 6. Limitations and follow-ups

- The guard semantics are hard-coded per audited primitive/template; new classes
  must add a spec and proof function.
- The scan model is a symbolic byte window of `capacity_bytes`; aliasing and
  caller memory layout are outside it.
- Whole-program relational verification (e.g. bounded symbolic equivalence over
  the fixture's full `handle`) is future work (see roadmap L1); this module is
  intentionally small enough to machine-check and review.
- z3 is an added CI dependency; `requirements.txt` pins a version with wheels
  for Linux x86_64 and macOS arm64.
