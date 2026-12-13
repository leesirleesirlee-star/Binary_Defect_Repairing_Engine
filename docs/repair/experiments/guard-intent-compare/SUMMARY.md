evidence-level: static-only
# Guard intent IR vs mnemonic DSL — comparison

| case | old | new | machine tokens | parity | old/new size |
|---|---|---|---|---|---|---|
| null-check | compiled | compiled | 2/0 | True | 71/71 |
| length-check | compiled | compiled | 6/0 | False | 86/80 |
| overflow-style-sum | unsupported | compiled | None/0 | False | None/85 |

The new surface carries zero machine-encoding tokens; the old
surface carries mnemonic names. Both compile through the same
deterministic encoder. Reg-vs-reg compare (the spec's
`(< (+ a b) a)` example) remains an asm64 encoder gap and is
reported as unsupported, not silently rewritten.

This is data for M1's DSL authoring-surface decision.
