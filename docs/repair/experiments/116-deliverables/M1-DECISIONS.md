# M1 decisions requested for #116 P3 freeze

M5 prepared the samples; the four items below are M1 decisions, not M5's.

1. **ET_DYN/PIE in P3 patch scope?** M5 recommendation: yes for
   no-absolute/no-RIP store shapes, gated until M3 certifies; sudo itself
   has no exact site and is non-PIE in the vendored build.
2. **Acceptance rule for 8 store-kind + sudo PIE?** M5 recommendation:
   static compile + schema-valid manifest + certificate; V4/guest is
   `not_run`/`unverified` until M3 matcher and a real site exist.
3. **When do gating defaults flip?** After M3's V4 matcher accepts the
   P1 frame and the P2 ET_DYN shape on synthetic + real prepared cases.
4. **Who provides sudo source/licence/exact site?** M1/M4; the repo has
   build.sh + licence but no exact faulting instruction.  M5 must not
   invent one.
