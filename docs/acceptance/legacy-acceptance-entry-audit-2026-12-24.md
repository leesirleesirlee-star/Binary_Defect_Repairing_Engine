# Legacy Acceptance Entry Audit — 2026-12-24 (module:infra)

**Status: M2-authored audit + fail-closed remediation evidence. NOT acceptance, NOT a review, NOT a merge, and NOT a Gate PASS. Rebased onto current main `dd6bc071ea53e41655a2b101689dbd044362df0a` on 2026-12-25; the original audit snapshot was captured at base `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` and is preserved as history below with no behavior change in this refresh. #354 was accepted and closed by M1 on 2026-12-24T14:15:13Z (comment `8035812683`); this audit is not the #354 acceptance record and claims no acceptance. No workflow files were changed (M2 token lacks workflow scope; Owner/M1 action required). No frozen historical evidence and no P0-8 register file was modified.**
**Base main:** `dd6bc071ea53e41655a2b101689dbd044362df0a` (current refresh base; original snapshot base `3e85fa1cfa2fe66bc23f20d4cb55596f084f5bb7` preserved as history).
**Scope:** module:infra only (`scripts/`, `docs/`, `tests/`, `README.md`, `.gitignore`); `.github/workflows/` audited read-only.

## 1. Audit inventory: old acceptance entries are legacy, not a unified Gate

| Entry | What it actually is | Default output / overwrite risk | PASS / Gate risk before remediation | Finding / action in this PR |
|---|---|---|---|---|
| `scripts/accept_local.py` | Legacy frozen 2026-12-14 local replay of seven controlled fixtures (schema-1 G3 replay + six schema-2 Lima guest runs). Not current generality acceptance and not the unified Gate. | Before: default `docs/plan/evidence/local-2026-12-12` (tracked historical evidence); `prepare()` removed a stale `logs/` and wrote into existing directories, risking overwrite of committed evidence. | **High:** `--skip-guest` could exit 0 with summary `status:"pass"`; no result-status vocabulary; no `legacy_only`/`gate_eligible` flags; reproduction hardcoded `--all`. | **Remediated in this PR:** schema `2`; unified `result_status` (`PASS/FAIL/NOT_RUN/INCOMPLETE/UNSUPPORTED/INVALID_EVIDENCE`); `legacy_only=true`/`gate_eligible=false` always; PASS requires no failures/skips, guest `ok` + every guest fixture verified, complete matrix/evidence with valid hashes, clean worktree, non-empty supported selection; `--skip-guest` is `INCOMPLETE` exit 3 with no PASS stdout; failed/unverified guest is `FAIL` exit 1; missing/corrupt evidence is `INVALID_EVIDENCE` (exit 5); unsupported selection is `UNSUPPORTED` (exit 4); guest-not-run/no-schema-2 is `NOT_RUN` (exit 3); default output is a unique untracked `artifacts/acceptance/legacy-local/<run_id>`; `artifacts/` added to `.gitignore`; rejects repo root, existing non-empty out-dir, and paths under `docs/plan/evidence` or `docs/evidence`; records actual argv/selected fixtures/out_dir and reproduction uses actual args; engine/verifier logic untouched. |
| `scripts/demo_multiclass.py` | Offline legacy multi-class demonstration. Deterministic `FixPlanV2` template from the frozen contract; `dsl_site_guard` fixtures use a human-authored `FixPlanV3` guard template; **not model output**. No guest observations -> dynamic criteria `not_run` and verdict `unverified`. | Default `var/demo-multiclass` (untracked). No default tracked-evidence write. | **Medium:** exit 0 could look like a pass; summary did not explicitly declare it is a non-gate legacy demo. | **Remediated metadata only:** `summary.json` now records `legacy_demo=true`, `acceptance_gate=false`, `model_output=false`, `verification_scope="legacy_template_only"`; unverified/template behavior preserved. **Non-gate:** no Guest/dynamic proof. |
| `scripts/formal_verify.py` | Host-side bounded SMT **guard-level** certificates for the seven repairable registered fixtures (analysis-only Juliet entries skipped). No ELF execution, no dynamic behaviour proof, V0–V5 unchanged. Exit 0 = certificates proved only. | Default `docs/plan/evidence/formal-2026-12-12` (**tracked historical evidence**) — default tracked-evidence overwrite risk; **no PASS/gate claim** (report says certificates proved, not acceptance). Left unchanged to preserve the historical default; residual risk recorded in Section 3. | **Medium:** 7/7 certificates could be misread as general acceptance/Gate; summary did not explicitly disclaim gate/general acceptance. | **Remediated summary text:** `summary.md` now explicitly states legacy guard-level certificates only, **NOT general acceptance**, **NOT a Gate**, no dynamic behaviour proof, and exit 0 only means certificates proved; keeps 7/7 certificates and exit semantics. **Non-gate.** |
| `.github/workflows/cloud-acceptance.yml` | GitHub Actions workflow running `pytest -m guest tests/cloud` on Ubuntu with legacy fixtures; uploads artifact `cloud-acceptance-evidence`; `workflow_dispatch` + `pull_request` path trigger (`tests/cloud/**`, `fixtures/**`, `scripts/demo_multiclass.py`, `guest/run_cases.py`, workflow). Not a Gate. | Workflow artifact `cloud-acceptance-evidence` (not repository tracked evidence). | **Medium:** PR-triggered guest run + green workflow could be misread as Gate acceptance; workflow comments say evidence, not repair proof. | **Audit only; no workflow files changed.** Owner/M1 action: demote/replace (Section 2 proposal). |
| `.github/workflows/guest-evidence.yml` | GitHub Actions workflow running four legacy fixtures (`heap-overflow-01`, `null-deref-01`, `use-after-free-01`, `format-string-01`) via `guest/run_cases.py` + `scripts/demo_multiclass.py` + `pipeline.verify.verdict`; `workflow_dispatch` + push `feat/integration/**`; uploads `evidence-<fixture>` with `if: always()`. Not a Gate. | Workflow artifact `evidence-<fixture>` (not repository tracked evidence). | **High:** Verify step ends with `|| true`, masking verifier failure so the job continues and uploads; `Show verdict` cats the file; `if: always()` upload remains. Green workflow/upload does not prove verifier success. | **Audit only; no workflow files changed.** Owner/M1 action: remove `|| true` / explicitly capture and propagate exit code, demote/replace (Section 2 proposal). |
| `scripts/ws2d_acceptance.py` | WS2d end-to-end + adversarial harness (research/acceptance harness, not a production service). Uses a deterministic local test-double authoring transport (no live model key); optional production Lima/VZ guest path; orchestration via public Jobs/Verify/release tools with ephemeral acceptance-only keys; no unified Gate. | `--json-out` default `None` (stdout only). Examples show tracked `docs/e2e/...` path but writing there requires an explicit user-supplied path. | **Low/medium:** named "acceptance harness" and exits 0 on harness success; could be misread as unified Gate, and explicit `--json-out docs/e2e/...` can write tracked evidence. It is harness-orchestrated evidence, not product/Gate behavior. | **Audited, no code change.** Recorded as research/harness evidence; no unified Gate claim; its own honesty notes say harness-orchestrated, test-double authoring, no live model, not a production trust root. |
| `scripts/localise_demo.py` | Read-only localisation comparison demo (offline oracle); reads captured crash JSON + fixture ELF, compares derived site with frozen manifests; no writes. | No output file; default `--crashes-dir` reads tracked `docs/plan/evidence/auto-localise-2026-12-12` (read-only). | **None for writes/PASS**; exit 0 = 3 exact + 1 documented UAF use-site; demo/research only, not a Gate. | **Audited, no code change.** Read-only demo; default tracked input is read-only. |
| `scripts/run_benchmark.py` | Offline benchmark harness over a corpus of frozen fixture directories; reports localisation, formal guards and (when guest evidence exists) deterministic verdicts; never executes ELF on host. | `--out` default `None` -> JSON summary printed to stdout; explicit `--out` writes snapshot (could be a tracked path if user chooses). No default tracked-evidence write. | **Low:** exit 0 when rows exist even if some fixtures are reported invalid; research/benchmark only, not a Gate. | **Audited, no code change.** Recorded as research/benchmark; no PASS/gate claim; explicit path selection is user responsibility. |
| `scripts/case_verdict.py` | Case-only oracle prototype against two observation files; explicitly "does not change the V0-V5 verdict; demonstrates issue #102". | Inputs required explicitly; `--out` default `None` (optional file). No default tracked output. | **None for Gate**; exit 0 verified / 1 rejected / 2 unverified/malformed is prototype semantics, not general acceptance. | **Audited, no code change.** Research/prototype only; not a Gate. |
| `scripts/evaluate_suite.py` | Offline deterministic evaluation snapshot generator from frozen fixtures, committed crash contexts, formal certificates and committed guest verdicts; backbone of historical `docs/FINAL-2026-12-14.md`. | **Default `docs/plan/evidence/local-2026-12-12/evaluation` (tracked historical evidence)**; writes `suite-2026-12-12.json/.md` there and always exits 0. **Default tracked-evidence overwrite risk; no PASS/gate claim.** | **High (real bug found):** default tracked-evidence overwrite risk; always exit 0; and on current main it raised `KeyError: 'juliet-cwe190-overflow-01'` because it iterated all registry entries while `DYNAMIC` only covers the repairable fixtures. This broke the offline chain in a real `accept_local.py --skip-guest` run (evaluate_suite exit 1). | **Minimal fix applied:** skips `static_only`/no-primitive/unmapped fixtures (same repairable selection as demo/formal; keeps the 7 historical rows), records `skipped_fixtures`, and adds explicit legacy/non-Gate text; default tracked output risk remains recorded in Section 3; frozen evidence preserved. **Not a gate.** |
| `scripts/evidence_release.py` | Immutable RepairVerificationEvidenceBundleV1 / RepairReleaseEnvelopeV1 tooling (bundle/verify/sign/approval/release/package). Explicit fail-closed binding/signature/approval checks; never executes candidate ELF or stores private keys in artifacts. | Write commands require explicit `--out`/`--out-record` etc.; verify/validate commands are read-only. No default tracked-evidence write; no unified Gate. | **None for PASS/gate:** release tooling with explicit outputs; fail-closed errors; not a unified acceptance Gate. | **Audited, no code change.** Tooling only; no Gate claim. |

**Workflow files (read-only audit; unchanged by this PR):**
- `.github/workflows/cloud-acceptance.yml` SHA-256: `ea8bf1b8b757ba61dc894a90822a4774ed49de0423f497a15dd57ceaab1225b7`
- `.github/workflows/guest-evidence.yml` SHA-256: `e5917a778227024b8c6d7a55c38764c6f7005a53d3762797ef5e5a2654d20a75`

## 2. Owner/M1 workflow remediation proposal (exact text; not applied)

**No workflow files were changed in this PR.** M2 token lacks workflow scope; the following remediation requires Owner/M1 action (workflow-scoped) and is recorded here so it is not lost. **Owner/M1 remediation proposal:**

```text
Owner/M1 remediation proposal — legacy acceptance workflows (not applied by this PR; no workflow files changed):

1) cloud-acceptance.yml
- Demote or replace this legacy-fixture workflow: it is NOT a Gate and its artifact is legacy evidence only.
- Remove the pull_request trigger (or replace the workflow with the unified general acceptance workflow); keep only explicit workflow_dispatch for legacy reproduction if retained.
- Mark the workflow/artifact name as legacy (e.g. legacy-cloud-acceptance-evidence) and keep read-only permissions; do not treat green runs as Gate acceptance.

2) guest-evidence.yml
- Remove the Verify step's trailing "|| true" so verifier failure can never be masked.
- If failed evidence must still be uploaded, explicitly capture and propagate the verifier exit code:
    - name: Verify (do not mask failure)
      id: verify
      shell: bash
      run: |
        set +e
        python -m pipeline.verify.verdict \
          --fixture-dir fixtures/${{ matrix.fixture }} \
          --contract fixtures/${{ matrix.fixture }}/contract.json \
          --cases fixtures/${{ matrix.fixture }}/cases/cases.json \
          --observations var/eval/${{ matrix.fixture }}/candidate.json \
          --manifest var/demo-multiclass/${{ matrix.fixture }}/artifacts/edit-manifest.json \
          --original-elf fixtures/${{ matrix.fixture }}/vuln.elf \
          --candidate-elf var/demo-multiclass/${{ matrix.fixture }}/artifacts/candidate.elf \
          --out var/eval/${{ matrix.fixture }}/verdict.json
        status=$?
        set -e
        echo "verify_exit_code=$status" >> "$GITHUB_OUTPUT"
        test -f var/eval/${{ matrix.fixture }}/verdict.json
        exit $status
- Keep "Show verdict" guarded and non-masking (display only); never use "|| true" on Verify.
- Keep "if: always()" on Upload evidence only, with a legacy-marked artifact name (e.g. legacy-evidence-<fixture>), so failed evidence is retained while the job still reports failure.
- Demote or replace the legacy-fixture workflow (remove the push feat/integration/** trigger or mark it legacy-only; replace with the unified general acceptance workflow); do not treat an upload or green workflow as Gate acceptance.
```

## 3. Default tracked-evidence PASS/overwrite risks (recorded, not all changed)

- **accept_local.py (fixed here):** default moved from tracked `docs/plan/evidence/local-2026-12-12` to unique untracked `artifacts/acceptance/legacy-local/<run_id>`; historical paths are rejected and existing non-empty outputs are refused (no overwrite).
- **formal_verify.py:** default output remains tracked `docs/plan/evidence/formal-2026-12-12`; it reports guard-level certificates proved (not PASS/Gate) but could overwrite tracked historical files if run without `--out`. Left unchanged to preserve historical reproduction; future Owner/M1 demotion/untracked default recommended.
- **evaluate_suite.py:** default output remains tracked `docs/plan/evidence/local-2026-12-12/evaluation`; always exits 0 and overwrites snapshot files there if run without `--out`. It also had a real current-main failure (KeyError on analysis-only Juliet registry entries) that broke the `accept_local.py --skip-guest` offline chain; minimal repairable-fixture filtering was applied (7 historical rows; `skipped_fixtures` recorded; explicit non-Gate text). Default tracked overwrite risk remains; future Owner/M1 demotion/untracked default recommended.
- **ws2d_acceptance.py / run_benchmark.py / case_verdict.py / evidence_release.py:** no default tracked write (stdout only or explicit output required); explicit user paths can still target tracked locations; not Gate entries.
- **Frozen historical evidence:** no file under `docs/plan/evidence/` or `docs/evidence/` and no P0-8 register file was modified by this PR.

## 4. README and #454 status alignment

- `README.md` "Checks and acceptance today" is updated to demote these legacy entries, document untracked default output, state `--skip-guest` is `INCOMPLETE` exit 3 (never PASS), record old workflows as legacy with Owner/M1 action, and explicitly avoid calling `accept_local.py` a gate.
- **#454 real P0-8 capture remains NOT_RUN/blocked:** #454 is OPEN; no real clean-main GitHub API capture has completed, and `api_capture_verified`/`trusted_capture_attested` are not claimed. Nothing in this PR changes #454 or P0-8 acceptances; no clean-main P0-8 capture result is recorded here. The P0-8 residual register is untouched.

## 5. Non-claims

- This audit and the fail-closed changes are **legacy-entry demotion/hardening evidence only**. They are not a unified acceptance Gate, not general acceptance, not production Verified/Release, not a Guest proof, not a trust-root/signature claim, and not #354/#454 closure.
- `accept_local.py` remains a legacy replay: its `PASS` (only when all strict conditions are met) is legacy local evidence with `legacy_only=true` and `gate_eligible=false`; `--skip-guest` is never a pass.
- `demo_multiclass.py` output is a deterministic template demonstration (`legacy_demo=true`, `acceptance_gate=false`, `model_output=false`, `verification_scope="legacy_template_only"`) with no Guest/dynamic proof.
- `formal_verify.py` provides legacy guard-level certificates only; NOT general acceptance, NOT a Gate, and no dynamic behaviour proof. Exit 0 means the certificates were proved only.
- Workflow remediation is an Owner/M1 action; **no workflow files were changed** in this PR. #454 real P0-8 capture remains NOT_RUN/blocked.

## 6. Local verification (this PR, not CI/acceptance)

- Required tests: `PYTHONPATH=/Users/huageorge/Desktop/二进制2/.venv/lib/python3.11/site-packages /Users/huageorge/anaconda3/bin/python3 -m pytest tests/scripts/test_legacy_acceptance_selection.py tests/scripts/test_legacy_acceptance_fail_closed.py tests/runner/test_demo_multiclass.py -q -o addopts=''` -> **43 passed**.
- `ruff check .` -> All checks passed.
- Real `scripts/accept_local.py --skip-guest --out-dir /tmp/... --quiet` run during development: after the evaluate_suite filtering fix, exit code **3**, `result_status=INCOMPLETE`, no PASS stdout, `legacy_only=true`, `gate_eligible=false`, 0 failures, offline chain all pass (demo/formal/benchmark/case_verdict/evaluate_suite), guest `--skip-guest`, evidence complete with valid hashes (21/21); the dirty working tree recorded from uncommitted development changes also kept it non-PASS. (The first development run exposed the evaluate_suite KeyError on analysis-only fixtures, which was fixed.)
- No workflow, frozen historical evidence or P0-8 register file was changed.
- **Current-main refresh (2026-12-25):** rebased onto `dd6bc071ea53e41655a2b101689dbd044362df0a`; no commits after `3e85fa1c` touched these eight files, so all fixes are preserved unchanged. Re-verified: `tests/scripts/test_legacy_acceptance_fail_closed.py` **34 passed**; combined selection/fail-closed/demo suite **43 passed**; related infra tests `tests/test_import_boundaries.py` + `tests/test_module_map.py` **48 passed** and `tests/test_legacy_isolation_matrix.py` **17 passed**; ruff/check_modules/import boundaries/git diff/link checks clean. Safe CLI smoke in a fresh temp dir: `accept_local.py --skip-guest --out-dir /tmp/... --quiet` -> exit **3**, `result_status=INCOMPLETE`, `legacy_only=true`, `gate_eligible=false`, stdout empty (no PASS), evidence hashes 21/21 valid, baseline pytest pass and offline chain pass, guest `not_run`; dirty-worktree/missing-hash/tracked-evidence/unsupported-fixture rejection are covered by the test suite. Workflow files remain unchanged; #354 closure is M1's separate record (comment `8035812683`); #454 real capture remains NOT_RUN/blocked.
