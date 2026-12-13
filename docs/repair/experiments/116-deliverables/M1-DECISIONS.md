# M1 decisions for #116 P3 freeze

Decided by M1 on 2026-12-13 in issue #116 (comment 7669649035).

1. **ET_DYN/PIE is in P3 scope, gated.** Only no-absolute /
   no-RIP-relative store shapes; `allow_et_dyn=True` stays default-off
   until the M3 matcher certifies the PIE shape.
2. **Acceptance rule:** static compile + schema-valid manifest +
   repair-side certificate.  V4/guest stays `not_run`/`unverified` until
   the M3 matcher and a real site exist; no verified claim.
3. **Gating flip:** after the M3 V4 matcher accepts the P1 frame and the
   P2 ET_DYN shape on synthetic AND real prepared cases.
4. **sudo source/licence/exact site:** M1/M4 provide; M5 must not invent
   one.  Until a real site + licence exist, sudo stays `unsupported`.
