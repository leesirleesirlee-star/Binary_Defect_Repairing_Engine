# B-line evidence index (WS1 ledger, 2026-12-15)

This directory contains several generations of B-line/S1/S2/S3 evidence. The
**single human-readable ledger** is
[`docs/plan/35-evidence-ledger.md`](../../../docs/plan/35-evidence-ledger.md);
the machine-checked version is [`evidence-index.json`](evidence-index.json).
Run `python scripts/check_evidence_index.py` before quoting any number.

## Canonical map

| Path | What it is | Current status |
|---|---|---|
| [`2026-12-13-universality/2026-12-13-universality/`](2026-12-13-universality/2026-12-13-universality/) | **Updated 17-case gate:** 17 runnable, 17 verified, gate accepted (0.0 → 1.0); 42-record index | **Canonical closed-mechanism gate for its 17-case set** (behaviour only, not independent compliance) |
| [`2026-12-13-universality/`](2026-12-13-universality/) top level | **Older 16-case overview:** 16 runnable, 10 verified, gate 0.0 → 0.5; 41-record index | Historical; superseded by the nested copy — never cite 17/17 through this path |
| [`2026-12-13-generality/`](2026-12-13-generality/) | Old 46-case template/live before-after and in-place re-verification | Historical; not current. SHA256SUMS reconciled 2026-12-15 for two narrative files changed after the original sums |
| [`2026-12-14-open-strategy/`](2026-12-14-open-strategy/) | First S1 experiment under the pre-revision contract | Historical; superseded for compliance by S1.1 |
| [`2026-12-14-guard-live/`](2026-12-14-guard-live/) | Guard-class live candidates under pre-revision contracts | Historical; superseded for compliance by S1.1 |
| [`2026-12-14-s11/`](2026-12-14-s11/) | S1 stderr composition under the revised contract | Current S1 evidence (one case) |
| [`2026-12-14-s11-contract-revision/`](2026-12-14-s11-contract-revision/) | Eight revised contracts and seven earlier guard-live candidates revalidated | Current S1.1 evidence |
| [`2026-12-14-s12-live/`](2026-12-14-s12-live/) | GUI live strategy discovery/reuse (PR #250, `607945f`) | Current S1.2 evidence for the same stderr case; adds no gate denominator |
| [`2026-12-14-s2-blind/`](2026-12-14-s2-blind/) | S2 blind localisation (hidden site, multi-hypothesis evidence, optional blind repair) | Current separate research track; top-1 5/8, top-3 8/8, blind repair 3/8; no sealed holdout |
| [`2026-12-14-s3-memory/`](2026-12-14-s3-memory/) | S3.1 experience memory (episodic store, retrieval, 3-arm experiment) | Current separate research track; n=4 held-out, not sealed |
| [`2026-12-14-s3.2-memory-gating/`](2026-12-14-s3.2-memory-gating/) | S3.2 memory gating, structural similarity, hint budget | Current separate research track; n=4 held-out |
| [`2026-12-14-s3.3-similarity-gate/`](2026-12-14-s3.3-similarity-gate/) | S3.3 similarity ≥0.85 gate experiment on high-similarity different-binary pairs | Current separate research track; no independent benefit beyond `binary_only` in this sample; n=4 |
| `summary.json`, `summary.md`, `LIVE.md`, `SMOKE.md` | Older 46-case template/live summaries (old manifest hash `c49db703…`) | Historical; do not use as current manifest numbers |

## Current denominators (machine-checked)

- `benchmark/b-line/cases/manifest.json` (SHA-256 `6537a6d3…`): **44 records, 19 supported, 25 unsupported**; 43 distinct binaries total, **18 distinct supported binaries**.
- The canonical 17-case gate predates the two new supported CWE-476 probes. It covers **17**, not 19. The two supported cases absent from the gate are `cwe476-null-deref-argv-01` and `cwe476-null-deref-stderr-01`.
- Independent S1.1 compliance covers **8 distinct supported cases** (six Juliet guard cases + the two CWE-476 probes), across 20 compliance records in six 2026-12-14 runs. The other **11** supported cases (10 CWE-134 in-place + `cwe416-uaf-argv-01`) have behaviour-only evidence.
- **No unified 19-case gate exists.** Never write "19/19 verified" or "all supported cases compliant".
- S2/S3 are separate research tracks with small samples, not entries in the 17/19 gate and not sealed holdouts.

**Canonical machine-checked claim line (derived from evidence-index.json):** manifest 44 records / 19 supported / 25 unsupported; 17-case gate 17 verified; post-gate CWE-476 2 cases; compliance-covered 8 cases; behaviour-only 11 cases.

## Checksums and updates

- Every active `2026-12-14-*` directory has a complete `SHA256SUMS`; all `SHA256SUMS` under `summary/` validate.
- New evidence runs must get a new dated directory with a complete `SHA256SUMS`, an entry in `evidence-index.json` `active_evidence_dirs`, and updated numbers in `docs/plan/35-evidence-ledger.md`; never overwrite old evidence in place.
- `python scripts/check_evidence_index.py` fails closed on manifest/gate/compliance drift, unlisted active runs or checksum mismatch. It checks ledger integrity, not experiment quality.
