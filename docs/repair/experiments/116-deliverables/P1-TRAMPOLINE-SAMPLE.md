# P1 full save/restore trampoline sample (synthetic-only)

Layout:

```text
pushfq + 15 pushes (all GPRs except rsp)
model-authored guard (may clobber registers)
restore 15 pops + popfq
replay displaced instruction (NOP-padded)
E9 back to site+5
```

- prologue (24 bytes): `9c4157415641554154415341524151415057565553525150`
- epilogue (24 bytes): `58595a5b5d5e5f41584159415a415b415c415d415e415f9d`
- stub code size: 148 bytes
- certificate all_passed: True
- restore-before-replay: true (instruction writes/flags persist)
- rsp: balanced push/pop, not restored from a saved slot

Gating: `compile_instruction_guard(trampoline=True)` only; default stays
replay-first until the M3 V4 matcher certifies the frame.
