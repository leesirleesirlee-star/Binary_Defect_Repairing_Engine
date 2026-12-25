# S1 guest observations (generic RepairJobV1 / S1InputContextV1 inputs)

**Module:** guest (M1; formerly M3 before ADR-0017). **Slice:** WS2b guest
prerequisite before the verifier behaviour-proof interface and WS2b-3.

## Purpose and boundary

`guest/s1_guest.py` orchestrates a **disposable guest backend** to execute the
frozen S1 case-set twice (original binary and candidate binary) and record raw
evidence. It never compares original vs candidate, never evaluates
`expected_exit_code` or stdout/stderr expectations and never produces a verdict.
The verifier (currently M1-owned `pipeline/verify` under ADR-0017) owns all
oracle judgement and builds the behaviour proof.

## Isolation contract (attested per session)

A backend implements the `GuestBackend` / `GuestSession` protocols and
provisions two **independent fresh snapshots** (one per side). Each session's
`environment` and `snapshot_id` must attest:

| Field | Required value |
|---|---|
| `fresh_snapshot` | `true` |
| `network_disabled` | `true` |
| `credentials_isolated` | `true` |
| `host_mounts` | `false` |
| `image_digest`, `kernel`, `runtime`, `runner_version` | non-empty strings, identical for both sides |
| `snapshot_id` | non-empty, unique per side (equal to `session.snapshot_id`) |

Missing/false attestations or a reused snapshot fail closed with
`isolation_unattested` / `snapshot_reused` / `environment_mismatch` before any
observations are accepted. The legacy WSL2 driver (`guest/live_guest.py`)
does **not** attest snapshot reset, network or credential isolation and is not
an S1 disposable backend; a production execution backend must supply these
sessions. No host process is used to execute the candidate (`host_executed:
false`).

## Inputs and integrity

`run_s1_observations(context, candidate_path, candidate_sha256, artifact_root,
out_dir, backend, timeout=120, case_timeout=2)`:

- validates the frozen `S1InputContextV1` schema + semantic rules and requires a
  non-null frozen strategy;
- independently loads binary, each case `raw_artifact` and each stdin artifact
  from `var/artifacts/sha256/<sha>` with full parent-symlink/containment,
  regular-file, size and SHA-256 checks;
- requires the candidate's actual SHA-256 to equal `candidate_sha256` and
  both binary and candidate to be ELF64 ET_EXEC x86-64;
- fails closed on any integrity/input error (`input_integrity` / `input_invalid`).

## Production backend and attestation (runner v2)

The concrete production backend and orchestrator-created execution attestation
are documented in
[production-guest-backend.md](production-guest-backend.md). Summary:

- `guest/lima_backend.py` provides `resolve_guest_backend()`
  (`BDRE_GUEST_BACKEND=lima-vz`; unset -> `None`) and `LimaGuestBackend`,
  which clones the pinned no-host-mount Lima/VZ template per side, runs the
  root runner, copies out bounded observations, confirms teardown and builds a
  signed `GuestAttestationV1` via the optional
  `AttestingGuestBackend` hook (`build_attestation(context)` /
  `verify_attestation(attestation)`).
- `guest/attestation.py` defines `GuestAttestationV1` (`config_record` level
  with explicit trust-root/scope caveats and orchestrator HMAC-SHA256
  authentication) plus fail-closed validators and record cross-checks.
- `run_s1_observations` attaches `record["attestation"]`,
  `record["attestation_sha256"]` and `record["attestation_level"]` when the
  backend implements the hook; backends without it (test doubles in #269
  tests) remain unchanged and produce no attestation.
- `session.close()` failures now fail closed with `cleanup_unconfirmed` (or
  the session's `S1GuestError` code) when there is no earlier error; a
  primary error is preserved. A stale `s1-guest-record.json` is removed at
  the start of every run so a failed run can never leave an old record.
- Sessions may expose `guest_work_root` (production:
  `/var/lib/bdre-s1`, on the guest root fs outside `/tmp`); the session
  dir is `<guest_work_root>/s1-guest-<32hex>`. FakeBackend sessions keep
  the historical `/tmp/s1-guest-*` default.

## Guest execution hardening (root runner, unprivileged candidate, case isolation)

S1 mode in @@BT@@run_cases.py@@BT@@ requires the guest runner to execute as **root**
(fail closed otherwise: @@BT@@S1 isolated mode requires root inside the guest@@BT@@):

- Before any candidate runs, frozen inputs are root-owned and frozen:
  input directory 0755 root, manifest and runner script 0400 root, stdin files
  0400 root in root-only directories, candidate/original ELF 0555 root.
- Each case runs the candidate as the unprivileged @@BT@@nobody@@BT@@ uid/gid (fallback
  65534) with @@BT@@setgroups([])@@BT@@ + setgid + setuid in a **fresh per-case work
  directory** owned by that uid (0700), so earlier case files/state are not
  shared and the candidate cannot modify the ELF, stdin files, manifest, runner
  or other frozen inputs.
- Each child is started in its own process group (@@BT@@start_new_session=True@@BT@@) and
  per-case cgroup; on timeout and after normal exit the whole cgroup and
  process group are SIGKILLed so background/setsid-escaped children cannot
  affect later cases.
- **Runner v2 per-case namespaces:** before dropping privileges the child
  unshares an empty network namespace (@@BT@@CLONE_NEWNET@@BT@@: only a down
  loopback, no routes, outbound connect @@BT@@ENETUNREACH@@BT@@) and a private mount
  namespace with fresh tmpfs mounts over @@BT@@/tmp@@BT@@, @@BT@@/var/tmp@@BT@@ and
  @@BT@@/dev/shm@@BT@@, so candidates have no network path and cannot persist state
  across cases. Namespace setup failure aborts the launch (fail closed). The
  S1 observations environment records @@BT@@runner_version: "s1-guest-runner-2"@@BT@@.
  Probe/fake unit tests that run @@BT@@_make_child_preexec@@BT@@ on non-Linux hosts are
  unaffected; the real Linux kernel checks are in
  @@BT@@tests/guest/test_s1_production_real.py@@BT@@ (evidence under
  @@BT@@docs/guest/evidence/2026-12-16-production-guest-backend.md@@BT@@).
- stdin is passed from a root-opened file descriptor (the candidate never needs
  path access to other cases' stdin); env is explicit-only.
- **cgroup v2 per case (required):** S1 mode requires a writable cgroup v2 mount
  at @@BT@@/sys/fs/cgroup@@BT@@ (fail closed otherwise) and backend attestation
  @@BT@@process_isolation="cgroup_v2"@@BT@@. Before privileges are dropped, the child
  registers itself in its per-case cgroup; after timeout/normal exit and on
  output-cap exceedance the runner kills the whole cgroup (@@BT@@cgroup.kill@@BT@@ plus
  @@BT@@cgroup.procs@@BT@@ SIGKILL fallback), so a candidate that calls @@BT@@setsid()@@BT@@ or
  daemonizes is still killed with the case. The process group is also killed.
- **Fail-closed privilege drop:** @@BT@@setgroups([])@@BT@@ failure aborts child launch
  (no @@BT@@except OSError: pass@@BT@@); any cgroup-registration, rlimit, setgroups,
  setgid or setuid failure prevents exec. Tests cover the setgroups failure path.
- **Aggregate per-case quotas:** after the case cgroup is created the runner
  enables the `memory`, `pids` and `cpu` controllers and writes
  `memory.max=536870912` (512 MiB), `pids.max=64` and
  `cpu.max="50000 100000"` (0.5 CPU) on the case cgroup. These are aggregate
  cgroup limits; the RLIMITs below remain additional per-process limits. Real
  Linux root-guest multi-process evidence for all three is recorded in
  [evidence/2026-12-16-cgroup-aggregate-quota.md](evidence/2026-12-16-cgroup-aggregate-quota.md).
- **Cleanup confirmation:** `_kill_cgroup()` returns `True` only after it has
  read an empty `cgroup.procs` and removed the cgroup directory. If reading
  `cgroup.procs` raises, it returns `False` immediately (fail closed); a
  removable directory never turns an unconfirmed empty state into success. Any
  unconfirmed case/run cgroup cleanup raises `RuntimeError` and no observation
  is accepted.
- **Resource limits:** Linux guest children get RLIMIT_CORE=0, RLIMIT_CPU,
  RLIMIT_AS (512 MiB), RLIMIT_FSIZE (16 MiB), RLIMIT_NPROC (64) in addition to
  the wall-clock timeout.
- **Bounded stdout/stderr:** each stream is captured through a bounded reader
  with MAX_OUTPUT_BYTES = 1 MiB per stream. Exceeding the cap kills the case
  tree, records @@BT@@output_limit_exceeded=true@@BT@@ / @@BT@@stdout_truncated@@BT@@ /
  @@BT@@stderr_truncated@@BT@@ and exit_code=null (never a normal pass).

## Guest execution (raw stdin bytes, explicit env, no shell)

`guest/run_cases.py --s1-input guest-input.json --elf ELF --out observations.json`
runs each case with `argv` (no shell), raw stdin bytes copied from a per-case
stdin file, and `env=case.env` exactly (guest environment is never inherited).
The guest emits `S1GuestObservationsV1`: per-case `case_id`, `argv`,
`argv_sha256`, `env_sha256`, `env_keys`, `stdin_sha256`, `exit_code`,
`signal`, base64 raw `stdout`/`stderr`, `duration_ms`, `timed_out`,
plus binary hash, context hash, side and platform environment with
`env_policy=explicit_only`. No passed/failed/verdict field exists.

The orchestrator verifies observation coverage: the observation case ids must
equal the frozen case-plan ids in order with no duplicates; missing/extra cases
fail with `guest_observations_invalid`. It does not judge exit codes,
signals or timeouts; those remain raw facts for Verify.

## Output record

`S1GuestRecordV1` (`out_dir/s1-guest-record.json`) contains:
`context_sha256`, `case_plan_sha256`, `binary_sha256`,
`candidate_sha256`, `runner_script_sha256`, per-side input manifest
SHA-256, per-side observation path + SHA-256, the full environment record (both
sessions/snapshot ids/attestations) + `environment_sha256`,
`host_executed=false`, `verdict=null`, `defines_verdict=false`.

## Tests

`tests/guest/test_s1_guest.py` uses a test-double backend (no real guest) plus
host helper tests (`/bin/cat`, `/usr/bin/printenv`, `/bin/true`) to verify raw
non-UTF-8 stdin bytes, explicit-only env, two fresh snapshots, all isolation
attestation negatives, snapshot reuse, environment mismatch, input integrity
tampering, missing stdin, missing strategy, dropped observation coverage,
runner failure, manifest duplicate/side/binary-hash rejection and that no
verdict/passed field is emitted. `tests/guest/test_s1_guest.py` also covers the
fail-closed `cgroup.procs` read regression (GUEST-01) and the injected
`_apply_cgroup_limits` failure that proves child and parent cgroup cleanup
(GUEST-02).

`tests/guest/test_s1_cgroup_real.py` is marked `guest` and is excluded from
host CI. It must be run as root inside a disposable Linux guest (for example
Lima). It exercises real kernel cgroup v2 aggregate enforcement for
`memory.max` (three 220 MiB processes under a 512 MiB limit), `pids.max`
(multi-process fork workload, `pids.events max`, EAGAIN), `cpu.max` (three
busy processes observed at ~0.5 CPU with throttling), real GUEST-02 case quota
fault injection, and the S1 runner's real per-case cgroup execution/cleanup.
The 2026-12-16 Lima run and raw JSON are in
[evidence/2026-12-16-cgroup-aggregate-quota.md](evidence/2026-12-16-cgroup-aggregate-quota.md).

## Production backend tests (added for #281)

- `tests/guest/test_lima_backend.py` (with `tests/guest/fake_limactl.py` and
  `tests/guest/lima_test_support.py`): unit/orchestration tests only, using a
  fake `limactl`; they are not isolation evidence.
- `tests/guest/test_attestation.py`: attestation structure/signature/record
  binding positives and fail-closed negatives.
- `tests/guest/test_s1_production_real.py` (`guest` marker): real root-guest
  isolation, quotas, dynamic x86-64 ELF and cleanup acceptance inside a fresh
  clone of the pinned template.
- `tests/guest/test_lima_backend_real.py` (`guest` marker): real host-side
  orchestration acceptance using fresh Lima clones.
- `tests/guest/test_s1_cgroup_real.py`: runner base moved to
  `/var/lib/bdre-s1` for runner v2; all five real cgroup tests passed in the
  pinned template clone.

## Not in this PR

- Verify (`pipeline/verify`) wiring of the production backend and attestation
  (#282: `_resolve_backend()` -> `resolve_guest_backend()`, attestation
  validation in the behaviour proof). Until then real general jobs stay
  `not_run`.
- Legacy alias/convergence or GUI changes (WS2b-4 / WS2c).
