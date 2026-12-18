# Test report snapshot

## Local validation on closeout PRs (before final merge)
- #358: ruff clean; tests/test_p0_gui_legacy_retirement.py + tests/test_s12_live_strategy.py + tests/legacy_compat/test_legacy_facades.py = 47 passed, 2 skipped; module/import boundaries pass; CI modules+test success.
- #359: ruff clean; full tests/app = 274 passed, 1 warning, 123 subtests passed; module/import boundaries pass; CI modules+test success.
- #360: cloud-acceptance run 50243642363 success; 6/7 verified on GitHub x86_64, stack-overflow-01 pending/xfail; modules success; test in progress at snapshot.
- #361: ruff clean; tests/ai/test_guard_authoring.py = 4 passed; module/import boundaries pass; CI modules+test success.
- Earlier full host suite on P1-2 head 2405a40a: 2400 passed, 7 skipped, 23 deselected, 123 subtests passed (not rerun on every closeout head).
- #365: build script ruff clean; docs link check OK (158 docs/263 links); evidence index OK; module ownership infra OK; CI running. PDF structural/QA results recorded in publication-2026-12-18.json and publication-qa-2026-12-18.md.
- Final full-repo ruff, full host suite, module/import boundaries, docs link check, schema/contract tests, GUI/Jobs E2E and failure-state audit remain to be run on the final merged main and recorded in P0-11/P0-09.
