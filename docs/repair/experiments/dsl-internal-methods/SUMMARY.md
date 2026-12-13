# DSL internal method experiments - summary

**These are internal compiler-method recommendations; M1 owns the route.**

evidence-level: static-only; no ELF executed; no verdict claimed.

| experiment | baseline | candidate | recommendation |
|---|---|---|---|
| jump encoding | fixed rel32 | adaptive rel8/rel32 | saves 59 bytes; long-only parity 5/5; nested 5/5 |
| relocation | single pass | two pass | two-pass 20/20; single-pass 10/20 |
| role binding | shallow | deep validation | 10/10 accepted; 4/4 malformed rejected |

## References

- `docs/interfaces/dsl-v1.md` sections 3-8
- `docs/adr/0007-model-authored-machine-code.md` lines 53-81
- `docs/plan/23-generality-path.md` (PR #160 read-only; not on main)

## Mapping to task selection

- **#157 byte budget:** adaptive rel8/rel32 saves bytes and preserves
  long-jump C0 parity; prototype for new guards only.
- **#157 relocation:** two-pass is required for forward labels; keep the
  current fixup-then-resolve design.
- **#152 role binding:** deep input validation rejects malformed role maps;
  it does not replace M4's semantic role derivation.
- **#150 literalize_format:** not in scope of these compiler-internal
  experiments; no recommendation is drawn here.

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
