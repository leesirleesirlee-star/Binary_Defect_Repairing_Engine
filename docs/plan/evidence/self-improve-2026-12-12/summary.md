# Self-improvement loop: gate result (offline replay)

Mode: **replayed historical backfill**, not a live autonomous model loop.

| revision | accepted | held-out repair rate |
|---|---|---|
| 1 | True | 0.7143 -> 1.0000 |
| 2 | False | 1.0000 -> 0.8571 |

- accepted skills: skill-double-free-bypass
- routes: buffer-over-read, double-free
- retired after the regressive proposal: skill-overread-capacity

The accepted gate is the historical 7-class backfill (5/7 -> 7/7 on the
held-out seven-class suite). The second gate is a deliberate regressive
proposal and is rejected/retired by the same code path.

Reproduce with: python scripts/self_improve.py demo
