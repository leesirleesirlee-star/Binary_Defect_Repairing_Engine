# DSL internal method experiments - summary

**These are internal compiler-method recommendations; M1 owns the route.**

evidence-level: static-only; no ELF executed; no verdict claimed.

| experiment | baseline | candidate | recommendation |
|---|---|---|---|
| jump encoding | fixed rel32 | adaptive rel8/rel32 | saves 45 bytes; long parity 7/7 |
| relocation | single pass | two pass | two-pass 20/20; single-pass 10/20 |
| role binding | shallow | deep validation | 10/10 accepted; 4/4 malformed rejected |

## References

- `docs/interfaces/dsl-v1.md` sections 3-8
- `docs/adr/0007-model-authored-machine-code.md` lines 53-81
- `docs/plan/23-generality-path.md` (PR #160 read-only; not on main)

## Mapping to task selection

- **#157 (non-call instruction guard / byte budget):** adaptive rel8/rel32 is
  the only variant with measured byte savings (45 bytes across the 20 fragments)
  and preserves all long-jump bytes (7/7). It should be prototyped for new
  guards only; existing call-site emission must stay on fixed rel32 to preserve
  C0 parity.
- **#157 (relocation):** two-pass is required for forward labels; single-pass is
  10/20 while two-pass is 20/20 on the same fragments. The current `asm64`
  fixup-then-resolve design already has the two-pass property; do not replace
  it with an incremental single-pass rewrite.
- **#152 (role binding):** deep input validation accepts all 10 frozen role
  maps and rejects 4/4 malformed cases; this is a repair-side validation
  recommendation only. It does not replace M4's required role derivation from
  instruction semantics.
- **#150 (literalize_format):** not in scope of these compiler-internal
  experiments; no recommendation is drawn for it here.

## Caveats

- Jump/relocation cases are DSL compiler fragments; they have no generic
  V4 artifact, so certificate is `unsupported`, not `rejected`.
- Role experiment uses the 10 A-line overread fixtures that carry
  Frozen FindingV3-style roles; the other 50 A-line fixtures do not.
- Gate rows are all `unmeasured`; gate acceptance is not a repair-rate
  result.

## Evidence

- `jump-encoding/`, `relocation/`, `role-binding/` each contain manifest,
  baseline, candidate, heldout, gate-result, ledger, data, summary.
