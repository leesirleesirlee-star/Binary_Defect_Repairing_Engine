# DSL experiment baseline and frozen inputs

- Date: 2026-12-13
- Evidence level: **static-only**
- Tags: `exp/A-2026-12-13`, `exp/B-2026-12-13`, `exp/C-2026-12-13`
- Code commit: `39657c965356a21240ad8af16c43f79b3ca4559a`

## 1. Required reading and line references

| Document | Read lines | What was taken from it |
|---|---:|---|
| `docs/adr/0007-model-authored-machine-code.md` | 3, 53–81, 90–110, 116–127 | accepted status; model authors symbolic guard over roles; deterministic encoder; role binding; C0 parity; generic certificate; ownership |
| `docs/interfaces/dsl-v1.md` | 3, 33–47, 49–80, 121–129, 131–153, 154–168, 170–185, 187–201 | role vocabulary; whitelist; degenerate actions; compiler contract; FindingV3 role binding; generic V4 certificate; C0 acceptance |
| `docs/plan/19-benchmark-metrics.md` | 1–5, 12–21, 23–33, 43–49, 54–58 | four buckets; five metrics; tag-before-run protocol; A/B scope |
| `docs/plan/20-self-improvement.md` | 32–41, 47–68, 91–101 | four gate rules; gate implementation; held-out isolation and evidence layout |
| `benchmark/a-line/README.md` | 1–25, 53–77, 100–111, 125–158, 209–235 | 60-case frozen corpus; layout; determinism; validation; limitations |
| `docs/plan/23-generality-path.md` | 8–29, 31–49, 51–62, 64–79, 81–96 | three closed mechanisms; banned anti-patterns; three component generalizations |

### Baseline notes

1. `docs/plan/23-generality-path.md` is **not on main** at the reviewed commit.
   It exists on open PR #160 head `2daed840`; I read that read-only copy and
   did not copy it into the repository. M1 should merge/confirm that document
   as the frozen authority before citing it as a main-branch baseline.
2. `docs/plan/19-benchmark-metrics.md` says it is **superseded as the A-line
   authority** by `benchmark/protocol/metrics.md` (protocol v1). The experiment
   uses the bucket/metric definitions, but the current A-line authority should
   be treated as `benchmark/protocol/metrics.md` where the two differ.
3. No A-line fixture stores a frozen `FindingV3` document. Experiment B therefore
   reports the 10 overread cases that carry `cases/template-guard.json` roles and
   marks the other 50 as `missing_frozen_finding`; it does not re-run analysis or
   invent roles.

## 2. Frozen A-line corpus check

- Corpus: `benchmark/a-line/` (60 cases, 10 per class).
- Manifest: `benchmark/a-line/manifest.json`.
- Manifest SHA-256: `711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92`.
- Verification performed by `pipeline/repair/dsl_experiments.py::verify_corpus`:
  - every case file hash in `manifest.json` matched;
  - every `SHA256SUMS` row matched;
  - 60/60 cases passed before any experiment data was written.

## 3. Frozen held-out split

Twelve cases (two per class), sorted by case id; the tuning/sweep set is the
other 48 cases. The split and its SHA-256 are frozen in
`docs/repair/experiments/HELDOUT.json` before gate evaluation.

```text
a-line-fmt-c127-v02
a-line-fmt-c127-v08
a-line-heap-c128-v03
a-line-heap-c128-v09
a-line-null-c128-v03
a-line-null-c128-v09
a-line-overread-c128-v03
a-line-overread-c128-v09
a-line-stack-c128-v06
a-line-stack-c16-v00
a-line-uaf-c128-v03
a-line-uaf-c128-v09
```

`HELDOUT.json` file SHA-256: `b574cf47060394645115810b0194fb598c3eba9b9980295912e71c473c7a5b94`.
Each experiment manifest records the canonical held-out document hash
`e40e5ac1a28100547367b2315b53cf58ea3c3251bdbdba28d54716cd541684c0`.

## 4. What is not claimed

- No ELF was executed; every result is `unmeasured`.
- No `verified` or `rejected` verdict is claimed.
- No score, weighted score or penalty is used.
- `unsupported` and `unmeasured` are reported separately, never as failure.
- No fixture was created or modified; `benchmark/a-line/` is read-only.
- No `pipeline/analyze`, `pipeline/ai`, `pipeline/verify`, fixture, schema or
  benchmark file was modified.
- The route choice remains M1's; this directory only supplies data and a draft
  recommendation.
