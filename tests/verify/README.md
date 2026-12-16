# Verify tests

Owner: M3. Tests for the deterministic V0-V5 verifier and the verdict writer.

`test_verifier.py` uses the frozen fixture bytes and synthetic
`ObservationV1`/`EditManifestV1` documents (the manifest is applied in memory;
nothing is executed). It covers the pass path, every failure/`not_run` path, the
`unsupported`/`error` envelopes, the CLI, `VerdictV1` schema validation and the
reproducible `verdict_sha256`. A missing observation must produce `not_run` or
`unverified`, never `verified_against_stated_criteria`.

## Live observations and V4 coverage

The G4.1 live path adds two constraints covered here:

- The committed `docs/plan/evidence/g3/observations-candidate-wsl2.json` must
  validate against `ObservationV1`, bind `binary.sha256` to the G3 candidate
  (`c010c006...b28`), and contain all nine frozen case ids.
- A live-style observation document is still judged by the same V0-V5 rules; a
  candidate-hash mismatch fails V0 and cannot produce
  `verified_against_stated_criteria`.

V4 recognises the two declared guard layouts:

```text
legacy 69-byte guard
G2-selected 90-byte guard (G3 candidate)
```

Any other layout is `not_run`; the verifier then returns `unverified`, never a
pass. `test_unrecognised_guard_layout_makes_v4_not_run` and the selected-plan
tests pin that rule; `live-ai-run-v1` does not weaken it for live plans.


```bash
python -m pytest -q -m "not guest" tests/verify
```

## Legacy ContractV2 compliance tests

`test_legacy_contract_compliance.py` covers the S1.1 compatibility surface in
`pipeline/verify/legacy_contract_compliance.py` without importing the repair
package or legacy wrapper tools:

- positive frozen S1.1 evidence: all seven `2026-12-14-s11-contract-revision`
  guard-manifest candidates (legacy check IDs/order preserved) and the three
  `2026-12-14-s2-blind` site-override candidates with artifact binding and
  `rebuild=True` diagnostics; synthetic zero-cave candidates with and without
  stub data;
- adversarial negatives: forged/self-consistent manifests that move the
  injected segment into the original file, overlap an existing `PT_LOAD`, or
  append trailing bytes; moved patch sites and manifest site claims;
  unauthorized/overlapping/out-of-bounds edits; zero-cave permission, non-zero
  cave, extra-byte and stub/data cap violations; injection W+X, unsupported
  `extend_pt_load` claim, alignment/size/no-policy violations; tampered
  original/contract/fixture/candidate/manifest/artifact; malformed inputs;
  invalid `site_override` shapes and operand maps (empty, non-register,
  malformed role names); forged rebuild/self-report claims and the rule that
  `rebuild` never changes `compliant`;
- result-vocabulary check: legacy `compliant/checks/failed/rebuilt` fields,
  no generic `status`/`schema_version`/`bindings` record, and `rebuild=True`
  never emits a legacy rebuild pass check;
- import-boundary checks: AST assertions on the module source plus a subprocess
  run proving `rebuild=True` loads no `pipeline.repair`, `pipeline.ai`,
  `pipeline.audit`, `benchmark` or `strategy_engine` module.

No test executes an ELF.
