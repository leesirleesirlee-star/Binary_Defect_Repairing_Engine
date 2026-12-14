# B-line evidence index (state at 2026-12-14 evening)

This directory contains several generations of B-line evidence. Read
[`docs/plan/33-generality-progress-reset.md`](../../../docs/plan/33-generality-progress-reset.md)
for the full blockers and denominators. The short map:

| Path | What it is | Current status |
|---|---|---|
| [`2026-12-13-universality/2026-12-13-universality/`](2026-12-13-universality/2026-12-13-universality/) | The **updated** 17-case gate: 17 runnable, 17 verified, gate accepted (baseline 0.0 → candidate 1.0); 42-record index | **Canonical closed-mechanism gate evidence for its 17-case set** |
| [`2026-12-13-universality/`](2026-12-13-universality/) top level | The **older** 16-case overview: 16 runnable, 10 verified, 6 rejected; gate 0.0 → 0.5; 41-record index | Historical; superseded by the nested copy — do not cite 17/17 through this path |
| [`2026-12-13-generality/`](2026-12-13-generality/) | Before/after generality batch measurements on the old 46-case template/live set | Historical snapshot; not current 19-supported gate. `SHA256SUMS` has 2 known mismatches (plan/33 G-05) |
| [`2026-12-14-open-strategy/`](2026-12-14-open-strategy/) | First S1 experiment under the pre-revision contract | Historical; superseded for contract compliance by S1.1 |
| [`2026-12-14-guard-live/`](2026-12-14-guard-live/) | Guard-class live candidates under the pre-revision contracts | Historical; superseded for contract compliance by S1.1 |
| [`2026-12-14-s11/`](2026-12-14-s11/) | S1 stderr composition re-authored under the revised contract; behaviour verified + compliant | Current S1 evidence (one case) |
| [`2026-12-14-s11-contract-revision/`](2026-12-14-s11-contract-revision/) | Eight revised contracts and the seven earlier guard-live candidates revalidated compliant + verified | Current S1.1 evidence |
| [`2026-12-14-s12-live/`](2026-12-14-s12-live/) | GUI live strategy discovery/reuse (`607945f`, PR #250): history-first reuse, no-key reuse, prompted discovery, legacy regression | Current S1.2 evidence for the same CWE-476 stderr case; does not add a new gate denominator |
| `summary.json`, `summary.md`, `LIVE.md`, `SMOKE.md` | Older 46-case template/live summaries (manifest hash `c49db703…`) | Historical; do not use as current manifest numbers |

## Current denominators

- `benchmark/b-line/cases/manifest.json` (SHA-256 `6537a6d3…`): **44 records, 19 supported, 25 unsupported**.
- The 17-case gate above predates the two new supported CWE-476 probes. It covers **17**, not 19.
- Both CWE-476 probes have separate evidence: `cwe476-null-deref-argv-01` via guard-live + S1.1 revalidation; `cwe476-null-deref-stderr-01` via S1/S1.1. Their shared `vuln.elf` means 19 supported records are 18 distinct binaries.
- S1.1 independent compliance currently covers **8** candidates (7 guard-live + the S1 stderr case), not the 10 CWE-134 in-place or the CWE-416 bypass case.
- No unified 19-case gate has been produced. Do not write “19/19 verified”.

New evidence runs should get a new dated run directory with a full SHA256SUMS and an
entry in this index; do not overwrite old evidence in place.
