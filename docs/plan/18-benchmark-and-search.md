# Benchmark harness and candidate search (2026-12-12)

**Status (updated 2026-12-12):** merged into main as **#112** (`e4292b1`).
The harness and the candidate-search prototype are available locally (the
historical "6 fixtures" line in section 1 predates the seventh `double-free-01`
fixture), but on the 2026-12-14 local-only acceptance there is no external corpus: real-CVE evaluation
is **removed from scope**, and the search prototype is demonstrated only as a
bounded prototype, never as a completed combinatorial search. No frozen evidence
or V0–V5 semantics changed.

## 1. External corpus harness

`scripts/run_benchmark.py` scans a directory of frozen fixture-like
directories and reports, per fixture:

- crash→call-site localisation (when a crash context is present);
- the bounded formal guard certificate;
- the V0–V5 verdict when guest observations, a candidate ELF and an edit manifest
  are also present.

Expected layout:

```text
<root>/<fixture_id>/
  contract.json
  fixture-manifest.json
  vuln.elf
  cases/cases.json
  guest/original.json       (optional; enables a verdict)
  guest/candidate.json      (optional)
  edit-manifest.json        (optional)
  candidate.elf             (optional)
  crash.json                (optional; or use --crash-dir <dir>/<fixture_id>.json)
```

Run:

```bash
python scripts/run_benchmark.py --root fixtures \
  --crash-dir docs/plan/evidence/auto-localise-2026-12-12
```

Expected on the repo corpus: 6 fixtures, formal 6/6 proved, localisation 5
captured / 4 exact / 1 documented use-site, verdicts scored 0 (the teaching
fixtures do not carry guest evidence inside their directories). A real-CVE
subset only needs to provide the same layout; the harness then reports the
scored verdicts and denominator without changing the engine.

## 2. Candidate search/ranking prototype

`scripts/search_candidates.py` enumerates a small curated candidate set for
one fixture (the class primitive, a scan variant, a bypass variant and an unsafe
control), proves each with the formal guard module and ranks by:

```text
proved (3) + class/primitive match (2) + z3 solver method (1) + bounded capacity (1)
```

`bash
python scripts/search_candidates.py --fixture fixtures/null-deref-01
# => selected null_guard (score 6), scan_guard (5), unsafe_accept (0, unsupported)
`

This makes the requirement's "constraint solving / combinatorial search" step
concrete and testable, but it is **not** an exhaustive search: the candidate
library is curated and the verifier still decides any actual repair.

## 3. Tests

- `tests/scripts/test_run_benchmark.py` (3): repo corpus summary, a
  fixture with guest evidence scores verified, a broken entry is reported.
- `tests/scripts/test_search_candidates.py` (3): null fixture selects the
  proved null guard, heap selects a proved scan, ranking is deterministic.

Host suite after this batch: 846 passed, 2 skipped, 123 subtests.

## 4. Honest limits

- 20–50 real CVEs are not in the repository; the harness is ready for a corpus
  that the customer/team provides, but it does not fabricate one.
- Candidate search covers a curated library, not the full constraint space; a
  cost-guided enumerator and oracle-in-the-loop selection remain future work.
- Localisation depends on a crash capture; the harness marks missing captures.
- No ELF is executed on the host by either script.
