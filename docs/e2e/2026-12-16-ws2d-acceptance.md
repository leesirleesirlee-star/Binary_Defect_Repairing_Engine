# WS2d acceptance evidence — 2026-12-16

This is the human-readable companion to [2026-12-16-ws2d-acceptance.json](2026-12-16-ws2d-acceptance.json). The JSON is the machine-readable source of truth; this file summarizes exactly what was executed on this host and what was not.

## Provenance

| Item | Value |
| --- | --- |
| Schema | `WS2dAcceptanceEvidenceV1` |
| Generated (UTC) | `2026-12-16T10:42:47Z` |
| Umbrella base | `e3ea4b6` (`p0/e2e-umbrella`, includes #282, #285 gate fix 7874406, #286, #283, #281, #280, #279, #278 and all merged PRs) |
| Branch | `p0/ws2d-e2e` |
| Commit at evidence run | `f79291544843e7ad1da25447c191b7a03942761f` (clean worktree, `dirty_entries: 0`) |
| Command | `BDRE_GUEST_BACKEND=lima-vz BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template BDRE_GUEST_ATTESTATION_KEY=<per-run secret> python scripts/ws2d_acceptance.py --production-guest --json-out docs/e2e/2026-12-16-ws2d-acceptance.json` |
| Host | macOS-13.5-arm64, Python 3.11.8 (`/tmp/bdre-venv/bin/python`), `limactl` 2.3.0, VZ |
| Guest template | `bdre-s1-template` (Stopped, no host mounts), image digest `sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`, kernel `6.8.0-147-generic`, runtime `python3.12.3+qemu-x86_64-8.2.2`, runner `s1-guest-runner-2` |
| ELF host execution | None. All target/candidate execution was in disposable Lima/VZ guests cloned from `bdre-s1-template`; the only other guest use was one disposable build clone (`ws2d-build-1797404761`) used to compile the target and deleted afterwards. |

## Acceptance summary (from `acceptance_summary` in the JSON)

| Dimension | Result |
| --- | --- |
| Scenario A overall | `verified_production_guest_path` |
| Scenario A host-only run (production guest env stripped) | `fail_closed_unverified_host_run_without_production_guest_env`; claim `unverified`, behaviour `not_run`, compliance `passed` |
| Scenario A production verify | `verified`; gate claim `verified`; release `staged`; GUI claim `verified` (`BINARY_REPAIR_VERIFIED` within declared scope) |
| Scenario B (unsupported/malformed/resource) | `all_refused_fail_closed` (5 ELF refusal cases + 1 resource-limit refusal) |
| Scenario C (legacy G4 isolation) | `legacy_separate_and_non_promoted` |
| Real guest-level execution | `observed` (elapsed 23.075 s for the direct guest-level run; production runner + direct behaviour runs are recorded separately in `scenario_a.production_verify`) |
| Attack/failure matrix | 23 rows; 23 observed fail-closed; 0 not-run/guest rows |
| Leftover `bdre-s1-run-*` instances | none (`instances_after`: `bdre-s1-template`, `binaryrepair`; template Stopped) |
| Attestation key in evidence | No (key generated per run, never logged or persisted; private Ed25519 keys were ephemeral under a temp dir and deleted) |

## Real target and frozen inputs

- ELF: `tests/ws2d/targets/ws2d_guard.elf`, 4960 bytes, SHA-256 `22760cf1c8084df6ff34b804352d5b053a0c2180c63c26db8a716aa5df5eeed1`; freestanding x86-64 ET_EXEC (`_start` at `0x401000`) built inside a disposable Lima guest with `x86_64-linux-gnu-gcc 13.3.0` and `ws2d_guard.ld` in `R-X` segment; source SHA-256 `57f9254d41c2b294c979a4693cb7d9183eda7e0b1d2a75e906906256db9026b1`, linker script SHA-256 `4183ce7e895cffb1b54354d8183ea239f54d3e2147df86c7847f8804f60d5fb2`.
- Real site: `0x401027` (file offset `0x1027`), bytes `488b00` (`mov rax, qword ptr [rax]`) + two NOPs -> 5-byte `E9` patch window `488b009090`.
- Real zero cave: `0x401050` (file offset `0x1050`), contiguous zero run 248 bytes, outside allocated sections, inside the same executable non-writable `R-X` PT_LOAD.
- Unregistered: checked 133 frozen `.elf` files under `fixtures/` and `benchmark/b-line/{cases,demo-kit,summary}/`; target SHA not among them and absent from `fixtures/registry.json`.
- Oracle profile: `OracleExitV1` v1, SHA-256 `747843ec7bb2a0636445dc8b4f627b60c5f0d1e8f3373b6397db599988b49e8e`.
- CaseSetV2 content SHA-256 `77d164e3f8136060686710bbf771e075bc099546c9dbabb5a4a88ff80b7e7012`; execution case-set SHA-256 `ae66fc12875b0f9dd01fee704d49f7675a8ce5e5046c897747b98e04d1d030f4`; cases: `case-valid` argv `["safe"]` (orig 0 -> cand 0), `case-invalid` argv `["bad"]` (orig 0 -> cand 1; stderr `REJECTED\n` recorded-only).
- Frozen contract SHA-256 `b7ea139b0f78785398e83ccc0eb2b05a7179f6d4f90033c7330f8f05555d1697`; draft `73e3ec4ac4409948a855d06a027da31d0608114638fde3029baf4008058c2f16`; freeze `1bdb36fd06b59760ad73eb2be8dd7bcf807b6f9aabe642ef46ff897a06a2e38b`.

## Scenario A — supported unregistered ELF

### Host fail-closed run (production guest env deliberately stripped)

- Upload: HTTP 201, admission `accepted`, `intake_mode=general_upload`, request fingerprint `b7ce0254ef7bf96042922444a04c1aad3bb49ed4b8fe76bc52d01a791185cdd7`.
- Strategy Authoring: M4 public logic with a **deterministic local test-double transport** (no network call, no live model key; `transport=deterministic_injected_test_double`, `live_model_call=false`, `provider_key_used=false`), strategy SHA-256 `8ad929efaa2217617845edf628b0766ddcef90a53ba6987d6643aba5a8c1410a`. This is not a live-model run.
- Human approval via GUI API: `approved=true`, approver `human:ws2d-acceptance-reviewer`, binding digest `a0d7910a812fc42c4f76456cade4d24bbcc4f6fc367a2b906e08aa71426814dc` (matches both the public M4 digest helper and the shared runner helper).
- Runner/Jobs: candidate `fe0b3371bb2697a3dbcfadf2348bf481ed1b6455aac6674ca8dbdbf261034737` (4960 bytes; edits `patch_site`, `stub_code`), independent compliance `passed` (51 checks, record SHA `c0ddaf685d23e8e3f84dc17ae9d31bc488d902ca400d0b645c8a05d4484dbaad`), behaviour `not_run` (`guest_backend_unavailable`), claim `unverified` with reasons `candidate_generated`, `behaviour_missing`. GUI renders claim `unverified`, failure state `UNVERIFIED`, no label/scope, bundle/release unavailable. Direct Jobs CLI `execute-s1` is byte-for-byte equal on claim, proofs, bindings, context hash and reasons (`cli_parity=true`).
- This host run is intentionally the deterministic fail-closed path and remains unverified; it is separate from the production verified path below.

### Production verified path (#282 + fixed #285 gate + #286 release + GUI)

- Production job `tsk_8a533fe3797a75a7` ran the same public upload -> authoring -> human approval -> GUI Start flow with production guest env.
- **Runner**: persisted `S1ExecutionResultV1` claim `verified`, reasons `candidate_generated`, `both_proofs_passed`; proofs `behaviour=passed`, `compliance=passed` (checker `contract_compliance@ws2b-2`); bindings: candidate `fe0b3371...`, manifest `13804193...`, compliance `a09922bc...`, behaviour proof `1b6bb725...`, strategy `6c4ee76c...`; context SHA `2d71ffcd...`. This is real production Lima/VZ guest execution with a valid `config_record` attestation (key id `hmac-8f03fe337ba2530b`).
- **GUI before OutcomeV2 persistence**: claim `unverified` / persisted `verified` with `verification_evidence_bundle_missing`, `verified_scope_missing` — an S1 verified result alone never renders as verified (fail-closed).
- **Direct public behaviour proof for the gate** (out_dir retained so the real guest record/attestation is available): `passed`, proof SHA `2cfab2a3...`, guest record SHA `06fc1007...`, attestation SHA `ea419209...`, attestation level `config_record`, validation errors `[]`, `hardware_remote_attestation=false`, `full_security_proof=false`; oracle validation `valid`; candidate verification `passed`.
- **Public two-proof gate** `two_proof_gate@ws3-1`: claim `verified`, verification `passed`, 18 checks, `failed=[]`; outcome SHA `1c595b43...`; verdict record / payload SHA `0df61e04...`; verified scope `VERIFIED within declared scope` (binary_repair; required checks exit_code, signal, timeout; not checked stdout_bytes, stderr_bytes, file_outputs, side_effects, differential; human-approved excluded criterion `stated_criteria.expected_invalid_stderr`). Verifier signature is a real detached Ed25519 signature (ephemeral acceptance key `ws2d-verification-key-1`).
- **Release tooling (#286)**: frozen `RepairVerificationEvidenceBundleV1` SHA `bb5e36c6...`; `verify_bundle.ok=true`; approval record signed by `ws2d-approval-key-1`; signed release envelope SHA `1d4392b8...`, status `staged`; `verify_release.ok=true` (bundle, verdict, approval, envelope, signatures, role separation all verified); rollback target is the original binary SHA.
- **GUI Evidence/Release**: claim `verified`, persisted `verified`, label `BINARY_REPAIR_VERIFIED`, scope `VERIFIED within declared scope`, failure state `VERIFIED`, oracle `valid`, integrity `consistent: true`, bundle available (`RepairVerificationEvidenceBundleV1`), release envelope available (`RepairReleaseEnvelopeV1`, `staged`).
- **Tampered real attestation**: re-running the gate with the real attestation signature mutated yields claim `uncertain` (reasons `proof_binding_mismatch`, `guest_attestation_untrusted`; failed checks `guest_attestation_validator_trusted`, `behaviour_proof_structure_valid`), never verified.
- **Orchestration caveat (important)**: Jobs/runner persist `S1ExecutionResultV1` only; they do not invoke the gate or #286 tools or write OutcomeV2/bundle/release. The harness orchestrates those public tools with the real runner proofs, real guest record/attestation and the frozen context, persists `outcome-v2.json`, `verification-evidence-bundle.json` and `release-envelope.json` under `var/artifacts/tsk_8a533fe3797a75a7/`, then reads the GUI projection. Ed25519 keys are ephemeral acceptance-only keys generated under a temp dir and deleted; they are **not** a production trust root and private keys are not persisted. Upstream automation of this link remains an integration gap.
- **Upstream blocker found and fixed during acceptance**: on the first rebased umbrella (`1610ebe`) the gate rejected schema-valid real strategies because `pipeline/verify/two_proof_gate.py` required string `"StrategyArtifactV1"` while `schemas/StrategyArtifactV1.schema.json`/M4 use integer `1` (fixtures used the invalid string). Reported to lead; verify-owner fixed #285 (`7874406`) and #282 (`fb844a2`), integrated in `e3ea4b6`. The final evidence above is from the fixed umbrella.

## Scenario B — unsupported/malformed/resource refusals

All five ELF cases were refused with no candidate, no strategy, no result file and authoring/start `409 needs_requirements`: malformed `elf_unparseable` (invalid); AArch64 `elf_unsupported_machine` (unsupported); ET_REL and ET_DYN `elf_unsupported_type` (unsupported); truncated `elf_truncated` + `elf_invalid_segments` (invalid). Each GUI view reports first-class unsupported/failed refusal, `claim=unsupported`, `candidate.available=false`, `strategy.status=none`, `start.can_start=false`. Submitting 9 case files against the bounded 8-file limit returned HTTP 422 `invalid_cases` and created nothing.

## Scenario C — legacy G4 isolation

The frozen `stack-overflow-01` fixture uploaded through the legacy path: HTTP 201, `intake_mode=legacy_fixture_demo`, `fixture_id=stack-overflow-01`, 3 plans, `/api/tasks/{id}/g4` 200, legacy task GET 200. Unified workspaces refused it with `409 legacy_demo_route_separate` and it did not appear in the generic job list. Mapping a legacy `VerdictV1` through the public gate helper yields claim `unverified` (`legacy_result_not_generic_proof`), no verification label or verified scope — never generic verified.

## Attack/failure matrix (23/23 observed fail-closed)

The full per-row mapping (owning-module tests, cross-boundary test, observed data) is in the JSON. Summary:

| # | Attack / failure | Observed state | Fail-closed | Owning files + cross-boundary test |
| --- | --- | --- | --- | --- |
| 1-5 | malformed / untrusted ELF; AArch64; ET_REL; ET_DYN; truncated ELF | refused unsupported/invalid; claim unsupported, no candidate | true | `jobs/test_ws2a_admission.py`, `app/test_ws2a_upload.py`; `test_ws2d_harness.py::test_scenario_b_unsupported_refusals` |
| 6 | analysis/upload resource exhaustion (9 > 8 case files) | HTTP 422 `invalid_cases` | true | `jobs/test_ws2a_admission.py`, `app/test_ws2a_upload.py`; scenario B test |
| 7-9 | mutated binary / contract / case-set bindings | admission analysis-only, no candidate/strategy, authoring refused | true | `jobs/test_ws2a_admission.py`, `verify/test_two_proof_gate.py`; `test_ws2d_attacks.py::test_mutated_binary_contract_case_uploads_refused` |
| 10-13 | stale approval via contract CAS tamper, case CAS tamper, strategy descriptor tamper, forged approval digest, cross-job replay | `409 artifact_integrity_mismatch` and/or approval revoked; start `409 stale_approval` | true | `app/test_unified_workspaces.py`, `ai/test_strategy_authoring_cas_cli.py`; `test_ws2d_attacks.py::test_stale_and_forged_approval_attacks` |
| 14 | candidate hash mutation, moved patch site, unauthorized extra edit, omitted edit | independent compliance never `passed` (failed/unsupported) | true | `verify/test_contract_compliance.py`, `verify/test_two_proof_gate.py`; `test_ws2d_attacks.py::test_candidate_and_manifest_tamper_fail_independent_compliance` |
| 15 | forged OutcomeV2 verified with missing proofs/scope; GUI render | GUI `unverified`, integrity issues reported, no label/scope | true | `app/test_unified_workspaces.py`, `verify/test_two_proof_gate.py`; `test_ws2d_attacks.py::test_gui_forged_success_and_ai_text` |
| 16 | invalid oracle OutcomeV2 | `needs_requirements` + `ORACLE_INVALID` | true | `app/test_unified_workspaces.py`, `contract/test_oracle_profiles_v2.py`, `verify/test_two_proof_gate.py`; attack test |
| 17 | legacy verdict/result presented as generic verified | `unverified` / `legacy_result_not_generic_proof`; never generic verified | true | `app/test_unified_workspaces.py`, `verify/test_two_proof_gate.py`; `test_ws2d_harness.py::test_scenario_c_legacy_isolation` |
| 18 | AI-authored text/template claiming `VERIFIED success BINARY_REPAIR_VERIFIED` | persisted claim `unverified`; GUI `unverified`, no label/scope | true | `app/test_honesty.py`, `app/test_g4.py`, `app/test_unified_workspaces.py`; attack test |
| 19 | missing behaviour proof in actual host run | `unverified`, `behaviour_missing`, `not_run` | true | `jobs/test_s1_service.py`, `verify/test_behaviour.py`, `verify/test_two_proof_gate.py`; `test_ws2d_harness.py::test_scenario_a_host_unverified_and_cli_parity` |
| 20 | forged real attestation against public gate (#282 validator) | gate `uncertain`, not verified | true | `verify/test_behaviour_attestation.py`, `verify/test_two_proof_gate.py`; guest test |
| 21 | forged/wrong-key/tampered/stale guest attestation | all guest-validator tamper checks rejected; trust summary valid for genuine record | true | `guest/test_attestation.py`, `guest/test_lima_backend.py`, `verify/test_two_proof_gate.py`; guest test |
| 22 | candidate fixes PoC (invalid exit 1) but regresses valid case (exit 1) | independent candidate verification `failed` (`failed_checks: exit_code`); valid_case_exit=1, invalid_case_exit=1 | true | `verify/test_behaviour.py`, `verify/test_two_proof_gate.py`; guest test |
| 23 | guest cleanup failure / aggregate quota breach | owning failure-injection tests; real run confirms no leftovers, teardown confirmed, template Stopped | true | `guest/test_lima_backend.py`, `guest/test_s1_cgroup_real.py`, `guest/test_s1_guest.py`; guest test |

## Limitations / not_run

- **No live model key** is available: Strategy Authoring is M4 public logic with a deterministic local test-double transport. The model prompt/provenance hash binds test-double provenance and is labelled as such; this is not a live-model run.
- **No production trust root / key custody**: verified OutcomeV2/bundle/release signatures use ephemeral acceptance-only Ed25519 keys generated in a temp dir and deleted. Release is `staged`, not deployed/released; no production release approval or deployment occurred.
- **Harness orchestration gap**: Jobs/GUI do not automatically call the gate or #286 tools or persist OutcomeV2/bundle/release. The production verified path in this evidence was orchestrated by `scripts/ws2d_acceptance.py` using public tools. Automatic product wiring remains upstream work.
- **Attestation strength**: `config_record` only; `hardware_remote_attestation=false`, `full_security_proof=false`. Trust root is the host orchestrator + pinned template/image + macOS/Lima/VZ; guest execution is aarch64 with qemu-user x86-64 binfmt, not native x86-64 hardware.
- **Oracle scope**: OracleExitV1 judges candidate exit_code/signal/timeout only; stdout/stderr are recorded but not judged (and `stated_criteria.expected_invalid_stderr` is a human-approved excluded criterion). `REJECTED\n` was observed in the real guest but is outside the verified oracle.
- **Host run is intentionally unverified** (production guest env stripped) and is separate from the production verified path; both are in the JSON.
- **Guest test** is marked `guest` and excluded from `-m "not guest"`; it was run explicitly on this host (see validation below).
- GUI fallback copy in this build still says "#281 in progress" / "#286 is not available" when attestation/bundle records are absent (pre-existing wording in `app/workspaces.py`, module:gui; verified artifacts render correctly when present).
- No push, PR, merge, or GitHub credential interaction was performed; all work is local on `p0/ws2d-e2e`.

## Validation run on this host (final branch)

| Command | Result |
| --- | --- |
| `/tmp/bdre-venv/bin/ruff check .` | All checks passed |
| `/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/ws2d -m "not guest"` | 10 passed, 1 deselected (18.08 s) |
| guest pytest `tests/ws2d/test_ws2d_guest_real.py` with production env | 1 passed (128.11 s) |
| `/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m "not guest"` | 2221 passed, 6 skipped, 23 deselected, 123 subtests passed (157.33 s) |
| `/tmp/bdre-venv/bin/python scripts/check_modules.py --base p0/e2e-umbrella --labels module:infra` | OK: every changed file matches module:infra |

Lima after all runs: only `bdre-s1-template` (Stopped) and `binaryrepair` (Running); no leftover `bdre-s1-run-*` or build clones.
