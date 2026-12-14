# Historical B-line evidence in this directory (WS1, 2026-12-15)

The following files/directories are **historical snapshots**; they are kept
immutable for traceability and are **not** counted in the current denominators:

- `summary.json`, `summary.md`, `LIVE.md`, `SMOKE.md` — the old 46-case
  template/live sweep. `summary.json` records `cases_requested=46` and a stale
  manifest hash `c49db70302c5e86d3bde4ab7945cf19c063b58ad92e921ce66f2ce7471909327`
  with counts 16 supported / 41 total / 25 unsupported. The current manifest is
  `6537a6d3…` (44 total / 19 supported / 25 unsupported).
- `2026-12-13-generality/` — before/after generality batch on the old 46-case
  set. Its `SHA256SUMS` was regenerated at WS1 (2 of 6 entries were stale for
  the blobs committed in 7a1d435; see `docs/plan/35-evidence-ledger.md` section 3
  (Checksum reconciliation detail) for the before/after hashes).
- `2026-12-13-universality/` top level — the older 16-case / 10-verified gate
  snapshot and 41-record summary; superseded by the nested canonical
  `2026-12-13-universality/2026-12-13-universality/` (17-case gate, 17 verified,
  accepted, 42-record summary). See `2026-12-13-universality/HISTORICAL.md`.
- `2026-12-14-open-strategy/` and `2026-12-14-guard-live/` — pre-revision
  contract experiments; superseded for contract compliance by
  `2026-12-14-s11-contract-revision/` and `2026-12-14-s11/`.

Current canonical numbers, compliance coverage and historical pointers are in
[`docs/plan/35-evidence-ledger.md`](../../../docs/plan/35-evidence-ledger.md)
and the machine-readable [`evidence-index.json`](evidence-index.json) (links
resolved from this directory benchmark/b-line/summary/),
verified by `python scripts/check_evidence_index.py`. Do not present any
historical item above as the current manifest result. No historical evidence
file was moved or modified at WS1.
