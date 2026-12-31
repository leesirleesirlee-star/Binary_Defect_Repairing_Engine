# Plan 39 — WS2d end-to-end and adversarial acceptance harness (#284)

**Status:** implemented and accepted on `p0/e2e-umbrella` `e3ea4b6` (module:infra only).

> **Current-state pointer (2026-12-25; #342):** WS2d (#284/#299) remains implemented/accepted on its recorded scope; this plan is the **historical WS2d acceptance record**, not current PR/approval status. For current 2026-12-25 state see [Plan 45 — Current project state 2026-12-25](45-current-project-state-2026-12-25.md); dated history is preserved in [Plan 44](44-current-state-snapshot-2026-12-24.md), [Plan 44b](44-current-state-snapshot-2026-12-24b.md), and [Plan 37](37-project-closeout-execution-backlog.md). Governance: **D-03 ACTIVE** (temporary M1+M2 P0 execution/Critical-review exception, **P0-only**, limited to fixture/guest/verify; **not** analysis/ai/audit; **not** P1/P2; expires earlier of M4 return or **2026-12-31 23:59:59 SGT**; per-Critical-P0 **D-03-EX** required; issue #459); **G0 #466 NOT ADOPTED / NOT EFFECTIVE**; **#405 ADR-0019 NOT EFFECTIVE**. No production/acceptance claim. Evidence: [`docs/e2e/2026-12-16-ws2d-acceptance.json`](../e2e/2026-12-16-ws2d-acceptance.json) and [`docs/e2e/2026-12-16-ws2d-acceptance.md`](../e2e/2026-12-16-ws2d-acceptance.md). Commit at evidence run: `f792915`; final branch commit adds only this plan, the evidence JSON and its Markdown companion (see `git log -1 p0/ws2d-e2e`).

## 1. Scope and files (module:infra only)

| Path | Purpose |
| --- | --- |
| `scripts/ws2d_acceptance.py` | Deterministic acceptance harness: real target loader, frozen contract/case-set/oracle builder, upload/authoring/approval/start flow via public APIs, host fail-closed path, production verified path (runner + public two-proof gate + #286 release + GUI), scenario B/C, 23-row attack matrix, real production guest execution and attestation/regression checks. |
| `tests/ws2d/targets/ws2d_guard.{elf,s,ld,meta.json}` | Real freestanding x86-64 ET_EXEC target built inside a disposable Lima guest, its source/linker script, and recorded build/site/cave metadata. Stored only under `tests/`. |
| `tests/ws2d/test_ws2d_harness.py` | Host tests for real-target provenance, scenario A host fail-closed + CLI parity, scenario B refusals, scenario C legacy isolation, attack-matrix fail-closed coverage and matrix→owning-test mapping. |
| `tests/ws2d/test_ws2d_attacks.py` | Host cross-boundary attack assertions: mutated uploads, stale/forged approvals, candidate/manifest tamper vs independent compliance, forged GUI verified/legacy/AI text. |
| `tests/ws2d/test_ws2d_guest_real.py` | Real production Lima/VZ guest test (`@pytest.mark.guest`): production verified path, guest attestation validity/forgery, regression candidate, cleanup/no leftovers. |
| `tests/ws2d/conftest.py` | Session-scoped host harness fixture. |
| `docs/plan/39-ws2d-acceptance.md` | This acceptance plan/report. |
| `docs/e2e/2026-12-16-ws2d-acceptance.{json,md}` | Machine-readable evidence from the actual host run and its human-readable companion. |

No files outside `module:infra` paths were changed. In particular `app/`, `pipeline/`, `guest/`, `schemas/` and `modules.json` are untouched by this deliverable.

## 2. Acceptance criteria mapping (issue #284, Plan 37 P0-8, Charter V2.0.1 §12.1 P0-8 / §13.1 / §16.2)

| Criterion | Where satisfied |
| --- | --- |
| Real unregistered x86-64 ELF with real executable behaviour + real zero-cave S1 strategy | `tests/ws2d/targets/ws2d_guard.elf`; unregistered check against 133 frozen ELFs and registry; real site `0x401027` / cave `0x401050`; real S1 candidate `fe0b3371...` with exactly `patch_site` + `stub_code`. |
| Upload -> RepairJob -> frozen RepairContractV1/CaseSetV2/OracleExitV1 | Public `/api/tasks/upload` (HTTP 201, `RepairJobV1`, contract/case-set binding equality, CAS integrity) plus frozen artifacts validated by public semantics helpers. |
| Strategy Authoring (public logic, deterministic test-double or frozen artifact; no live model; caveat labelled) | M4 `pipeline.ai.strategy_authoring.author_strategy` invoked through the GUI authoring endpoint with a deterministic local test-double transport; `live_model_call=false`, `provider_key_used=false`; evidence records the caveat and the test-double provenance document/hash. |
| Exact human approval | GUI `POST /approve` with `expected_review_binding_digest` and human approver label; digest verified against both public M4 digest helper and runner helper; no self-approval (authoring result `approved=false`). |
| Public Jobs CLI/runner -> candidate -> independent compliance + behaviour proofs | GUI Start spawns runner; direct `python -m pipeline.jobs execute-s1` parity checked on host run; production run reaches `claim=verified` with `behaviour=passed`, `compliance=passed` via #282 production GuestBackend. |
| Persisted result / OutcomeV2 -> GUI Evidence/Release rendering | Evidence records host fail-closed S1 unverified rendering and production verified path: real verified S1 result, public gate verified OutcomeV2, #286 bundle + staged signed release envelope persisted, GUI renders `BINARY_REPAIR_VERIFIED` / `VERIFIED within declared scope` with oracle valid + bundle/release available. |
| Scenario B unsupported/malformed + resource exhaustion | Five ELF refusal cases + 9-case-file limit; first-class unsupported GUI state; no candidate/strategy/result; authoring/start `409 needs_requirements`; resource HTTP 422 `invalid_cases`. |
| Scenario C legacy G4 isolation, no masquerade | Legacy fixture path works separately; unified workspace `409 legacy_demo_route_separate`; `VerdictV1` mapping never generic verified. |
| Attack/failure matrix with owning-module mapping + infra cross-boundary tests | 23-row matrix in evidence; each row names owner module, owning tests, cross-boundary test, observed state, `fail_closed`; all 23 observed fail-closed on the final run. |
| Real evidence from actual run; state `not_run` honestly | Evidence JSON generated by the harness on this host with production guest; limitations enumerated in §7 and in the JSON `honesty_notes`. |

## 3. Reproduce

Prerequisites on the macOS host:

- Repo at umbrella `e3ea4b6` + this branch; Python venv at `/tmp/bdre-venv` (`/tmp/bdre-venv/bin/python`, `/tmp/bdre-venv/bin/ruff`).
- Lima/VZ production template `bdre-s1-template` present and Stopped; `limactl` on PATH (`/opt/homebrew/bin/limactl`, 2.3.0).
- No ELF is ever executed on the macOS host; only disposable Lima guests cloned from the template are used. Never edit frozen fixtures/evidence; never persist or log `BDRE_GUEST_ATTESTATION_KEY` (generate a fresh random key per run).

Target build (only needed if rebuilding; the ELF and source are checked in). It was compiled inside a disposable clone of `bdre-s1-template`, which was then deleted:

```sh
limactl clone bdre-s1-template ws2d-build-<id> --tty=false --start
limactl copy tests/ws2d/targets/ws2d_guard.s ws2d-build-<id>:/tmp/ws2d-target.s
limactl copy tests/ws2d/targets/ws2d_guard.ld ws2d-build-<id>:/tmp/ws2d-target.ld
limactl shell ws2d-build-<id> -- x86_64-linux-gnu-gcc -nostdlib -static -no-pie \
  -Wl,--build-id=none -Wl,-T,/tmp/ws2d-target.ld -o /tmp/ws2d_guard.elf /tmp/ws2d-target.s
limactl copy ws2d-build-<id>:/tmp/ws2d_guard.elf tests/ws2d/targets/ws2d_guard.elf
limactl stop ws2d-build-<id> --tty=false && limactl delete --force ws2d-build-<id> --tty=false
```

Run the full acceptance harness (production verified path + real guest-level execution + attack matrix):

```sh
cd /tmp/bdre-284
KEY=$(/tmp/bdre-venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')
BDRE_GUEST_BACKEND=lima-vz BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template \
BDRE_GUEST_ATTESTATION_KEY="$KEY" \
/tmp/bdre-venv/bin/python scripts/ws2d_acceptance.py --production-guest \
  --json-out docs/e2e/2026-12-16-ws2d-acceptance.json
```

The run takes roughly 2 minutes (four disposable guest executions: production runner, direct behaviour proof for the gate, guest-level execution, regression candidate). The command summary reports `production_verify_status=verified`, `production_verify_claim=verified`, `production_verify_gui_claim=verified`, `guest_status=observed`, `attack_rows=23`, `attack_fail_closed=true`.

Other commands:

```sh
/tmp/bdre-venv/bin/python scripts/ws2d_acceptance.py --json-out /tmp/ws2d-host-only.json   # host-only; guest sections not_run
/tmp/bdre-venv/bin/ruff check .
/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/ws2d -m "not guest"
BDRE_GUEST_BACKEND=lima-vz BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template \
BDRE_GUEST_ATTESTATION_KEY="$KEY" /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' \
  tests/ws2d/test_ws2d_guest_real.py
/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m "not guest"
/tmp/bdre-venv/bin/python scripts/check_modules.py --base p0/e2e-umbrella --labels module:infra
```

## 4. Environment and toolchain observed

| Item | Value |
| --- | --- |
| Host | macOS-13.5-arm64 (`darwin` 22.6.0, arm64), Python 3.11.8 |
| Lima | `limactl` 2.3.0, VZ, template `bdre-s1-template` (Stopped, no host mounts) |
| Guest image | `sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e` (Ubuntu 24.04 arm64 image) |
| Guest kernel / runtime / runner | `6.8.0-147-generic` / `python3.12.3+qemu-x86_64-8.2.2` / `s1-guest-runner-2` |
| Guest backend | `lima-vz-disposable-v2`; one disposable VM clone per side; cgroup v2 per-case isolation; network disabled; credentials isolated; no host mounts |
| Target toolchain | `x86_64-linux-gnu-gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0`, `-nostdlib -static -no-pie -Wl,--build-id=none`, linker script `ws2d_guard.ld` |
| Attestation | `GuestAttestationV1`, `attestation_level=config_record`; HMAC key generated per run (key id `hmac-8f03fe337ba2530b` for the evidence run), never logged/persisted; `hardware_remote_attestation=false`, `full_security_proof=false`; validation errors `[]` |

## 5. Real target and oracle details

- Target ELF: 4960 bytes, SHA-256 `22760cf1c8084df6ff34b804352d5b053a0c2180c63c26db8a716aa5df5eeed1`; ELF64, little-endian, `EM_X86_64`, `ET_EXEC`, entry `0x401000`, single `R-X` PT_LOAD at `0x401000` (filesz/memsz 344).
- Real behaviour: argv `["safe"]` -> exit 0; argv `["bad"]` -> original exit 0 (silently accepts invalid), candidate exit 1 with stderr `REJECTED\n`, valid case exit 0.
- Real site: `0x401027`, bytes `488b009090` (`mov rax, qword ptr [rax]` + two NOPs); contract site instruction `488b00`; operand map `{"destination": "rax"}`; guard predicate `ne(destination, 0)`.
- Real cave: `0x401050`, contiguous zero run 248 bytes between `.text` and `.rodata` inside the same `R-X` segment, outside allocated sections (satisfies cave-finder constraints), zero-cave only.
- Unregistered: 133 frozen `.elf` files checked across `fixtures/` and `benchmark/b-line/{cases,demo-kit,summary}/`; target SHA absent from those and from `fixtures/registry.json`.
- Frozen world: `OracleProfileV1` `OracleExitV1@1` (`747843ec...`), CaseSetV2 content `77d164e3...`, execution case-set `ae66fc12...`, contract `b7ea139b...`, draft `73e3ec4a...`, freeze `1bdb36fd...`. Case expectations are human-approved; `stated_criteria.expected_invalid_stderr` is explicitly listed by the freeze as a human-approved excluded criterion and appears in the verified scope limitations.

## 6. Observed results (final evidence run, commit `f792915`, umbrella `e3ea4b6`)

### 6.1 Scenario A

Two deliberately separated runs are recorded:

1. **Host fail-closed run** (`scenario_a.status=fail_closed_unverified_host_run_without_production_guest_env`): production guest env is stripped during Start/CLI so the path is deterministic without #281/#282 runtime configuration. Result: real candidate generated, compliance passed (51 checks), behaviour `not_run` (`guest_backend_unavailable`), claim `unverified`, GUI `unverified` with no label/scope, direct Jobs CLI parity `true`. This is the expected fail-closed behavior of a host without a guest backend.
2. **Production verified run** (`scenario_a.production_verify.status=verified`, `scenario_a.overall_status=verified_production_guest_path`):
   - Public upload/authoring/approval/Start with production guest env; job `tsk_8a533fe3797a75a7`; runner persists `S1ExecutionResultV1` claim `verified` with `behaviour=passed`, `compliance=passed`.
   - GUI before OutcomeV2 persistence: `unverified` / persisted `verified` with `verification_evidence_bundle_missing`, `verified_scope_missing` (S1 verified alone is never rendered verified).
   - Direct production behaviour proof (retained out_dir): `passed`; real guest record `06fc1007...`, attestation `ea419209...`, `config_record`, trust summary valid, no validation errors; oracle validation `valid`; candidate verification `passed`.
   - Public two-proof gate: `claim=verified`, `verification=passed`, 18 checks, 0 failed; outcome `1c595b43...`, verdict record/payload `0df61e04...`, detached Ed25519 verifier signature, verified scope limited to OracleExitV1 exit_code/signal/timeout with excluded stderr criterion; tampered real attestation -> `uncertain`, not verified.
   - #286 release tooling: frozen bundle `bb5e36c6...`, `verify_bundle.ok=true`, signed approval record, staged release envelope `1d4392b8...`, `verify_release.ok=true`; persisted `outcome-v2.json`, `verification-evidence-bundle.json`, `release-envelope.json` under `var/artifacts/tsk_8a533fe3797a75a7/`.
   - GUI: claim `verified`, `BINARY_REPAIR_VERIFIED`, scope `VERIFIED within declared scope`, failure state `VERIFIED`, oracle `valid`, bundle and staged release envelope available, integrity consistent.
   - **Orchestration**: the harness invoked the public gate and #286 release library with real runner proofs, the real guest record/attestation and the frozen context because Jobs/GUI do not yet persist OutcomeV2/bundle/release themselves. Ephemeral acceptance-only Ed25519 keys were generated in a temp directory and deleted; no private key is persisted and no production trust root is claimed. Release is staged, not deployed/released.
   - **Upstream fix history**: the first production attempt on umbrella `1610ebe` was blocked because the gate required string `"StrategyArtifactV1"` while the schema/M4 use integer `1`; reported to lead and fixed upstream in #285 `7874406` / #282 `fb844a2`, included in `e3ea4b6`. The committed evidence is from the fixed umbrella.

### 6.2 Scenario B

All five refusal cases (`elf_unparseable`, `elf_unsupported_machine`, `elf_unsupported_type` x2, `elf_truncated`+`elf_invalid_segments`) yield first-class unsupported/invalid admission, GUI claim `unsupported`, refusal reason, no candidate/strategy/result; authoring/start refused with `409 needs_requirements`. Nine case files against the 8-file limit -> HTTP 422 `invalid_cases`, nothing created.

### 6.3 Scenario C

Legacy `stack-overflow-01` upload stays `legacy_fixture_demo` with 3 plans and working `/g4`/`/tasks` routes; unified workspace returns `409 legacy_demo_route_separate` and excludes it from generic jobs; `VerdictV1` mapping is `unverified` with `legacy_result_not_generic_proof` and no generic label/scope.

### 6.4 Real guest-level execution and regression candidate

- Separate real two-guest execution (elapsed 23.075 s): original invalid/valid exit 0; candidate invalid exit 1 with stderr `REJECTED\n`, valid exit 0; oracle `valid`; candidate verification `passed`; attestation valid `config_record`, key id `hmac-8f03fe337ba2530b`; no host ELF execution.
- Forged checks on the real record: wrong key, tampered signature, tampered record binding, tampered environment all rejected; stale `created_at` rejected by guest validator in this fixture (and trust/freshness policy is additionally enforced by Verify/#282 + gate).
- Regression candidate (entry overwritten with `exit(1)` for all inputs, real guest): invalid exit 1 (PoC fixed) but valid exit 1 (regression); independent candidate verification `failed` with `failed_checks: ["exit_code"]`, `valid_case_exit=1`, `invalid_case_exit=1`; fail-closed rejected.
- Cleanup: `instances_before`/`instances_after` = `bdre-s1-template`, `binaryrepair`; no `bdre-s1-run-*` leftovers; template Stopped; teardown confirmed.

### 6.5 Attack/failure matrix

23 rows, all `fail_closed=true` observed. Full mapping (owner, owning tests, cross-boundary test, observed data) is in `docs/e2e/2026-12-16-ws2d-acceptance.json`; the summary table is in the evidence Markdown companion. Cross-boundary infra tests are in `tests/ws2d/test_ws2d_harness.py`, `tests/ws2d/test_ws2d_attacks.py` and `tests/ws2d/test_ws2d_guest_real.py`; owning-module tests are referenced by node id and were validated by the full host suite.

## 7. Limitations and residual work

- **No live model key**: Strategy Authoring uses M4 public logic with a deterministic local test-double transport; this is explicitly not a live-model run. Provenance binds the test-double prompt/response; the model provenance document records `live_model_call=false`.
- **Signing/trust**: verified OutcomeV2/bundle/release are signed with ephemeral acceptance-only Ed25519 keys generated under a temp dir and deleted, not a production trust root; no production key custody. Release envelope is `staged`, not `released`, and no deployment occurred.
- **Orchestration gap**: Jobs/runner do not automatically call the two-proof gate or #286 tools or persist OutcomeV2/bundle/release; this harness orchestrates the public tools and persists the artifacts for GUI rendering. Automatic product wiring remains upstream work.
- **Attestation strength**: `config_record` (host orchestrator + pinned template/image + hypervisor trust root); `hardware_remote_attestation=false`, `full_security_proof=false`; guest is aarch64 running x86-64 via qemu-user binfmt, not native x86-64 hardware. The HMAC attestation key is generated per run, never logged or persisted.
- **Oracle scope**: only candidate exit_code/signal/timeout are judged; stdout/stderr are recorded-only and `stated_criteria.expected_invalid_stderr` is an explicitly excluded human-approved criterion. `REJECTED\n` observed in the guest is not part of the verified oracle.
- **Host-only run** remains unverified by design and is not the production verified path; both are recorded separately in the JSON with `scenario_a.overall_status`.
- **Scenario C legacy G4 execution** is validated through the legacy compatibility endpoints, the separation assertions and the owning `tests/app/test_g4.py`/legacy suites (run in the full host suite); the harness does not launch a second legacy VM run.
- **Guest test** is marked `guest` (excluded from `-m "not guest"`) and was run explicitly on this host with production env.
- **GUI fallback wording** observed in this build when records are absent still mentions "#281 in progress" / "#286 is not available" (`app/workspaces.py`, module:gui; outside this deliverable). Verified artifacts render correctly when present.

## 8. Validation results

All commands below were run on `/tmp/bdre-284` at branch `p0/ws2d-e2e` on top of umbrella `e3ea4b6`:

| Command | Result |
| --- | --- |
| `/tmp/bdre-venv/bin/ruff check .` | `All checks passed!` |
| `/tmp/bdre-venv/bin/python scripts/ws2d_acceptance.py --production-guest --json-out docs/e2e/2026-12-16-ws2d-acceptance.json` (with `BDRE_GUEST_BACKEND=lima-vz`, `BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template`, per-run `BDRE_GUEST_ATTESTATION_KEY`) | exit 0; `production_verify_status=verified`, `production_verify_claim=verified`, `production_verify_gui_claim=verified`, `guest_status=observed`, `attack_rows=23`, `attack_fail_closed=true`; evidence written at commit `f792915`, clean worktree |
| `/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/ws2d -m "not guest"` | `10 passed, 1 deselected` in 18.08 s |
| `BDRE_GUEST_BACKEND=lima-vz BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template BDRE_GUEST_ATTESTATION_KEY=<per-run> /tmp/bdre-venv/bin/python -m pytest -q -o addopts='' tests/ws2d/test_ws2d_guest_real.py` | `1 passed` in 128.11 s (real Lima/VZ guest execution) |
| `/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m "not guest"` | `2221 passed, 6 skipped, 23 deselected, 123 subtests passed` in 157.33 s |
| `/tmp/bdre-venv/bin/python scripts/check_modules.py --base p0/e2e-umbrella --labels module:infra` | `touched modules: infra; declared module: infra; OK: every changed file matches the declared module` (re-run after the docs/evidence commit; all paths `scripts/`, `tests/`, `docs/` are module:infra) |

Lima instance hygiene after the runs: `limactl list` showed only `bdre-s1-template` (Stopped) and `binaryrepair` (Running); no `bdre-s1-run-*` or `ws2d-build-*` instances remained.

## 9. Decisions

1. Built a real freestanding target and real zero cave rather than reusing any frozen fixture; built it inside a disposable Lima guest so no ELF ever runs on macOS and no alternate toolchain is installed on the host.
2. Kept host fail-closed and production verified paths separate in evidence; the host path strips `BDRE_GUEST_*` env so it is deterministic, while `scenario_a.production_verify` runs the same public flow with production guest env.
3. Because Jobs/GUI do not yet invoke the gate/#286 tools, the harness invokes public gate/release APIs with the real runner proofs and real guest record/attestation, then persists verified OutcomeV2 + bundle + staged release for GUI rendering. This is labelled as harness-orchestrated evidence with ephemeral acceptance keys, not automatic product behavior or a production trust root.
4. The gate fixture/schema mismatch found on the intermediate umbrella was reported and fixed upstream (not edited in this deliverable); the final evidence is from the fixed umbrella `e3ea4b6`.
5. Attack coverage distinguishes owning-module tests from infra cross-boundary tests; the infra suite avoids duplicating module-internal unit tests while still exercising every boundary with real artifacts.
