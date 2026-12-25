# Production disposable GuestBackend and execution attestation (#281)

**Module:** guest (M1; formerly M3 before ADR-0017). **Status:** implemented and verified on the available
macOS + Lima host (2026-12-16). **Not yet wired into Verify:** #282 must call
`guest.lima_backend.resolve_guest_backend()` from
`pipeline.verify.behaviour._resolve_backend()` and validate
`record["attestation"]` through `guest.attestation`. Until that slice lands,
real general S1 jobs remain behaviour `not_run` / claim `unverified`.

## 1. Substrate decision and threat boundary

**Selected substrate:** a dedicated **Lima/VZ disposable VM clone per side**
(macOS host, Lima 2.3.0, Apple Virtualization.framework, aarch64 Linux guest)
built from a pinned Ubuntu 24.04 cloud image with **no host mounts**
(`mounts: []`) and qemu-user-static binfmt for x86-64 ELFs.

| Property | Pinned value |
|---|---|
| Host prerequisites | macOS 13+ on Apple Silicon, `limactl` **2.3.0**, virtualisation `vz` |
| Template instance | `bdre-s1-template` (Stopped; never `binaryrepair`) |
| Image | `https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-arm64.img` |
| Image digest | `sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e` (also SHA-256 verified against the Lima image cache by preflight) |
| Guest kernel | `6.8.0-147-generic` (aarch64, cgroup v2 mounted at `/sys/fs/cgroup`) |
| Guest runtime | `python3.12.3+qemu-x86_64-8.2.2`; x86-64 dynamic loader via `libc6-amd64-cross 2.39-0ubuntu8cross1` at `/lib64/ld-linux-x86-64.so.2` and `/lib/x86_64-linux-gnu/libc.so.6`; binfmt_misc `qemu-x86_64` (`/usr/libexec/qemu-binfmt/x86_64-binfmt-P`) |
| Guest packages (pinned profile) | `qemu-user-static 1:8.2.2+ds-0ubuntu1.20`, `gcc-x86-64-linux-gnu 4:13.2.0-7ubuntu1`, `libc6-dev-amd64-cross 2.39-0ubuntu8cross1` |
| Runner | `guest/run_cases.py` version `s1-guest-runner-2` (script SHA-256 bound in every record), `guest/guest_probe.py` |
| VM resource profile | 2 vCPU, 2 GiB RAM, 10 GiB disk per side; no host directory mounts |
| Per-case limits | cgroup v2 `memory.max=536870912` (512 MiB), `pids.max=64`, `cpu.max="50000 100000"` (0.5 CPU); RLIMIT_AS=512 MiB, RLIMIT_NPROC=64, RLIMIT_FSIZE=16 MiB, RLIMIT_CPU=timeout+2, RLIMIT_CORE=0; stdout/stderr cap 1 MiB per stream; per-case wall-clock timeout; outer runner timeout + 15 s margin |
| Session scratch root | `/var/lib/bdre-s1/s1-guest-<32hex>` on the exec-capable guest root fs, created 0755 owned by the guest login user (outside `/tmp` so per-case private tmpfs mounts cannot hide the ELF) |

Template source of truth: `guest/lima/template.yaml`. Build once:

```bash
limactl create --name bdre-s1-template --tty=false guest/lima/template.yaml
limactl start  bdre-s1-template --tty=false --timeout 10m
limactl stop   bdre-s1-template          # graceful stop so the template disk flushes
```

The provisioning script is idempotent (it exits immediately when
`/etc/bdre-s1/profile.txt` exists) and writes the pinned profile. After
building/modifying the template always use a **graceful** `limactl stop`
(`--force` can drop unsynced template writes). The template must stay
**Stopped**; clones use `limactl clone ... --start=false --mount-none`.
`binaryrepair` is never started, cloned, stopped or deleted by this module
and is rejected as a template name.

**Threat boundary (what the substrate isolates):**

- **Per-side VM isolation:** original and candidate each run in a *new* VM
  cloned from the pinned template for that side only; instance name, snapshot
  id (`<instance>@<boot_id>`), boot id and guest-side state are unique per
  side. Each VM is deleted after its observations are copied out.
- **Candidate isolation inside the VM (runner v2):** the runner executes as
  root only to freeze inputs and set up isolation; every candidate case runs
  as uid/gid `nobody` (65534) in a **fresh per-case cgroup v2**, a **fresh
  per-case working directory**, a **private mount namespace** with fresh
  tmpfs on `/tmp`, `/var/tmp`, `/dev/shm`, and an **empty network namespace**
  (`CLONE_NEWNET`: `/proc/net/dev` shows only `lo`, no routes, outbound
  connect returns `ENETUNREACH`). The guest management NIC (`eth0`) is used
  only by the trusted orchestrator/runner and is not reachable from a case.
- **Immutable inputs:** before any candidate runs, inputs are root-owned and
  frozen (base dir 0755 root, manifest/runner 0400 root, stdin 0400 root in
  0700 root dirs, ELF 0555 root). A candidate gets `EACCES` writing the ELF
  or reading the manifest.
- **No network / credentials / host mounts:** the template has `mounts: []`
  and the root probe verifies no virtiofs/9p/sshfs/host-path mount exists;
  the candidate has explicit-only environment (no host `PATH`/secrets); no
  host environment, provider key or HF key is copied into the guest; the
  attestation HMAC key never enters the guest or candidate.
- **Cleanup fail-closed:** per-case cgroup cleanup must be confirmed by the
  runner (it raises otherwise) and independently re-checked by the trusted
  cleanup probe (no `binaryrepair-s1-*` cgroups, no `.s1-work` dirs, no
  `nobody` processes). Whole-session teardown (stop + delete + instance dir
  gone) is confirmed from the host, with retries; any unconfirmed teardown
  raises `S1GuestError("cleanup_unconfirmed", ...)` and `s1_guest` never
  emits/keeps a record. Cleanup uncertainty is never success.

**Honest scope and limitations:**

- The guest is **aarch64 Linux**; x86-64 ELFs run under **qemu-user binfmt**.
  Isolation comes from the VM + kernel cgroup v2 + uid drop + namespaces, not
  from qemu-user alone. This is not native x86-64 hardware evidence, and the
  oracle/proof scope (exit-code-only) is unchanged.
- The attestation is **`config_record`** level: a configuration/record
  attestation authenticated by an orchestrator-held HMAC-SHA256 key. It is
  **not** `signed_runner_claim`, **not** `rooted_measurement`, **not** a
  hardware remote attestation and **not** a full security proof. The trust
  root is the host orchestrator process, its pinned configuration and the
  macOS/Lima/VZ hypervisor. A compromised host/host-root or stolen HMAC key
  can forge a record; the HMAC only proves the record was produced by a
  holder of the orchestrator key and not altered afterwards. No TPM/vTPM or
  measured boot is used.
- The Lima VM has a management NIC for the orchestrator's SSH/copy channel;
  "network_disabled" refers to the candidate case network namespace (verified
  by probe/real test), not to removing the host-to-guest management channel.
- The template instance lives on the operator host (`~/.lima/bdre-s1-template`)
  and is not stored in git; it is reproducible from `guest/lima/template.yaml`
  + the pinned image digest. Guest apt package versions are pinned in the
  profile and checked at every provision; rebuilding the template with newer
  packages requires updating `guest/guest_profile.py` pins.
- Stale instances with prefix `bdre-s1-run-` from a crashed orchestration are
  reported as health warnings and removed only by explicit
  `--cleanup-stale` (never automatic; never touches the template,
  `binaryrepair` or instances outside the prefix).
- Verify wiring, behaviour-proof attestation gating and the end-to-end
  two-proof result are **#282** work and not done here.

## 2. Public API for #282 (Verify) and other consumers

All names are exported from module:guest; no Verify files were modified.

`guest/attestation.py`

- `GuestAttestationV1` builder `build_guest_attestation(...)` (only
  `attestation_level="config_record"` can be built; higher levels are refused
  without matching evidence and rejected by validation).
- `sign_attestation(payload, *, key, key_id)` — HMAC-SHA256 over
  `canonical-json(attestation without authentication)`; key >= 32 bytes.
- `verify_attestation_signature(attestation, *, key=None, expected_key_id=None)`.
- `validate_attestation_structure(attestation, *, require_authentication=False)`,
  `validate_attestation_against_record(attestation, record)`,
  `validate_attestation(attestation, *, key=None, expected_key_id=None, record=None, require_authentication=True)` — all return a list of error strings; empty means valid.
- `attestation_trust_summary(attestation, *, key=None, expected_key_id=None, record=None)`
  returns `{valid, errors, attestation_level, trust_root, hardware_remote_attestation: false, full_security_proof: false, scope, limitations}`.
- Constants: `ATTESTATION_SCHEMA_VERSION="GuestAttestationV1"`,
  `ATTESTATION_LEVELS`, `PRODUCTION_ATTESTATION_LEVEL="config_record"`,
  `SHARED_ENVIRONMENT_FIELDS`, `REQUIRED_LIMITATIONS`.
- Rejected by validation: unknown/missing level or meaning, missing trust
  root/scope, any `hardware_remote_attestation`/`full_security_proof` true,
  missing/false isolation declarations, host mounts present, reused snapshot
  or boot id or instance, non-root/zero candidate uid/gid, quota mismatch,
  unconfirmed teardown, missing cleanup confirmation, missing required
  limitation codes, missing/malformed HMAC, wrong key id, HMAC mismatch, and
  any binding or environment mismatch against `S1GuestRecordV1`.

`guest/lima_backend.py`

- `resolve_guest_backend(environ=None)` (alias `resolve_backend`):
  - `BDRE_GUEST_BACKEND` unset/empty -> **`None`** (caller keeps behaviour
    `not_run`);
  - `BDRE_GUEST_BACKEND=lima-vz` -> `LimaGuestBackend` with config from env;
  - unsupported mode or bad config (missing/weak key, invalid/reserved
    template) -> `UnavailableGuestBackend` whose `health()` explains the
    failure and whose `provision()` raises
    `S1GuestError("backend_unavailable", ...)` (Verify maps that code to
    behaviour `not_run`, per #269's existing mapping).
- Environment config (no secrets in logs/reports):
  - `BDRE_GUEST_BACKEND=lima-vz` (required to enable)
  - `BDRE_GUEST_ATTESTATION_KEY` (required; >=32 bytes UTF-8 or `hex:<hex>`;
    orchestrator-held only, never copied into the guest or printed)
  - `BDRE_GUEST_ATTESTATION_KEY_ID` (optional; default `hmac-<key sha256[:16]>`)
  - `BDRE_GUEST_LIMA_TEMPLATE` (default `bdre-s1-template`)
  - `BDRE_GUEST_LIMACTL` (default `limactl`)
- `LimaGuestBackend`: `provision(side)` -> `LimaGuestSession` with
  `snapshot_id`, `environment`, `guest_work_root`, `copy_in`, `run`,
  `copy_out`, `close` (GuestSession protocol), plus:
  - `health(refresh=False)` / `preflight()` -> `GuestBackendHealthV1`:
    `{schema_version, backend_id, ok, failure_codes, warnings, checks[],
    stale_instances[], config (sanitized, no key), execution_host, checked_at}`;
  - `build_attestation(context)` -> signed `GuestAttestationV1` (called by
    `s1_guest.run_s1_observations` after both sides and teardown);
  - `verify_attestation(attestation)` -> list of errors (authenticates with
    the configured key and key id);
  - `teardown_all()` -> best-effort teardown of still-open sessions;
  - `cleanup_stale_instances()` -> stop/delete only `bdre-s1-run-*` leftovers.
- CLI: `python -m guest.lima_backend --health` (alias `--preflight`) prints
  the sanitized health JSON and exits 0 only if `ok`; `--cleanup-stale`
  removes leftover `bdre-s1-run-*` instances. Unconfigured exits 2 with
  `backend_not_configured`.

`guest/s1_guest.py` integration (backward compatible)

- `run_s1_observations(...)` keeps its signature and return
  `S1GuestRecordV1`. If the backend implements the optional
  `AttestingGuestBackend` hook:
  - `s1_guest` calls `backend.build_attestation(context=...)` with
    `{record, sessions{original,candidate}{environment,snapshot_id,teardown},
    timeouts{case_timeout_seconds, overall_timeout_seconds}}`;
  - validates the structure, calls `backend.verify_attestation(attestation)`
    (a backend providing `build_attestation` without `verify_attestation`
    fails closed as `attestation_verifier_missing`), cross-checks every
    binding against the record, and attaches `record["attestation"]`,
    `record["attestation_sha256"]`, `record["attestation_level"]`;
  - any failure raises `attestation_failed` / `attestation_invalid` and no
    record file is written (a pre-existing stale record is unlinked at the
    start of the run).
- Backends without the hook (test doubles such as the FakeBackend used by
  #269 tests) keep working unchanged and produce no attestation field.
- `session.close()` failures now fail closed: if no earlier error, raise
  `S1GuestError("cleanup_unconfirmed"|exc.code, ...)`; if an earlier error
  exists it is preserved. `session.teardown` (if provided) is captured into
  the attestation context.
- Sessions may expose optional `guest_work_root` (validated absolute path);
  production sessions use `/var/lib/bdre-s1`, test doubles default to `/tmp`.

**Consumer checklist (what #282 must do):**

1. `_resolve_backend()` returns `guest.lima_backend.resolve_guest_backend()`;
   `None` keeps existing `not_run` / `guest_backend_unavailable`.
2. `S1GuestError` code `backend_unavailable` -> behaviour proof `not_run`.
3. If the backend implements the attestation hook (or a production backend
   was used), require `record.get("attestation")` and verify it with
   `guest.attestation.validate_attestation(att, key=<configured key>,
   expected_key_id=<configured key id>, record=record) == []` and
   `backend.verify_attestation(att) == []`; missing/invalid attestation ->
   fail closed (never `passed`). Store its hash and `attestation_level` in
   the proof/result and state scope (`config_record`, not hardware remote
   attestation, not full security proof). The HMAC key remains in the
   orchestrator/Verify configuration, never in the guest.
4. Failure codes to map: `backend_unavailable` -> `not_run`;
   `cleanup_unconfirmed` / `attestation_invalid` / `attestation_failed` /
   `isolation_unattested` / `snapshot_reused` / `environment_mismatch` /
   `guest_failure` / `guest_command_failed` / `guest_observations_invalid`
   -> `failed` (never passed, never success).

## 3. Provisioning, copy-in/out, runner and teardown (per side)

1. Preflight (`health`): config/pins, host platform/arch, limactl binary +
   pinned 2.3.0 version, template present + Stopped, template config
   (vmType vz, arch aarch64, Linux, `mounts: []`, pinned image location+digest,
   cpus/memory/disk), image cache SHA-256 equals pinned digest, runner/probe
   files + runner version, attestation key present. Failure ->
   `backend_unavailable` before any clone.
2. Unique instance `bdre-s1-run-<12hex>`; `limactl clone bdre-s1-template
   <instance> --start=false --mount-none --cpus 2 --memory 2 --disk 10
   --tty=false`; `limactl start <instance> --tty=false --timeout 240s`; verify
   status Running and record instance dir.
3. Root env probe (`guest/guest_probe.py --mode env`): pinned profile/kernel/
   arch/runtime, cgroup v2 controllers `memory pids cpu` writable, binfmt
   qemu-x86_64 enabled + interpreter exists, x86-64 loader/libc present, NO
   host mount entries, nobody uid/gid, machine-id/boot-id, resources. Any
   mismatch -> teardown the failed VM and raise `backend_unavailable` with
   the exact issue list (cleanup failure -> `cleanup_unconfirmed`).
4. Create `/var/lib/bdre-s1` (0755, owned by guest login user) via
   `sudo install -d`; snapshot id = `<instance>@<boot_id>`; session
   `environment` binds snapshot/instance/boot/machine id, image/kernel/
   runtime/runner version, process isolation, network/credentials/host-mount
   flags, execution host id, probe and runner hashes.
5. `copy_in`: destination must stay under
   `/var/lib/bdre-s1/s1-guest-<32hex>/...` (traversal/symlink escapes
   rejected); first file creates the session dir freshly (no reuse);
   `limactl copy`.
6. `run(argv)`: argv shape strictly bound to `python3 <session>/run_cases.py
   --s1-input ... --elf ... --out ... --timeout ...` with all paths in the
   session dir; executes as root via `sudo -n`; non-zero return is reported
   to `s1_guest` (`guest_command_failed`); on success the root cleanup probe
   runs and must confirm no leftover cgroups/work dirs/nobody processes
   (`cleanup_unconfirmed` otherwise).
7. `copy_out`: bounded regular file (<= 64 MiB), written through a temp name
   and atomic rename; escapes/symlinks rejected.
8. `close()`: list -> stop --force -> delete --force -> confirm instance not
   listed and instance dir gone, with rollback retries (up to 3 attempts);
   teardown record stored on the session; failure raises
   `cleanup_unconfirmed` (VM stays recorded for `--cleanup-stale` retry).
9. After both sides: s1_guest validates distinct snapshot ids and identical
   shared environment, then backend `build_attestation` builds and HMAC-signs
   the attestation (refusing if sessions are open, teardown unconfirmed,
   cleanup evidence missing, host mounts reported, snapshots/boots/instances
   reused, shared env differs or bindings mismatch); s1_guest validates and
   attaches it to the record.

## 4. Attestation fields (GuestAttestationV1, level `config_record`)

Top-level: `schema_version`, `attestation_level` (`config_record`),
`attestation_level_meaning`, `trust_root`, `scope` (`binds`,
`does_not_prove`, `hardware_remote_attestation: false`,
`full_security_proof: false`, `production_isolation_boundary`), `created_at`,
`producer` (`role: trusted_orchestrator`, component/version),
`execution_host` (host_id, os, os_release, arch, limactl_version, role),
`guest_backend` (backend_id `lima-vz-disposable-v2`, kind, implementation,
template, vm_type, arch, image_location, image_digest,
image_digest_verified_by, kernel, runtime, runner_version,
runner_script_sha256, limactl_version, resource_profile), `environment`
(shared image/kernel/runtime/runner/process_isolation/network_disabled/
credentials_isolated/host_mounts), `sessions.{original,candidate}`
(snapshot_id, instance_name, boot_id, machine_id, fresh_snapshot,
created_at, environment_sha256, probe_sha256, teardown{confirmed,
instance_dir_removed, attempts, duration_seconds}), `isolation`
(fresh_snapshots, snapshot_ids_distinct, network_disabled,
network_isolation_method, credentials_isolated,
credential_isolation_method, host_mounts, host_mount_evidence{checked,
detected, method}, process_isolation `cgroup_v2`, candidate_uid/gid,
inputs_read_only, per_case_private_tmp, candidate_executed_on_host: false),
`quotas` (memory_max_bytes, pids_max, cpu_max, output_cap_bytes_per_stream,
case_timeout_seconds, overall_timeout_seconds, rlimits, enforcement),
`bindings` (context/binary/candidate/case_plan/runner_script/environment
sha256, input_manifest + input_manifest_file + observations sha256 per side),
`cleanup` (per_case_cleanup_confirmed, session_teardown_confirmed,
evidence), `telemetry`, `limitations` (required codes:
`config_record_not_hardware_rooted`, `not_a_full_security_proof`,
`guest_arch_and_emulation_declared`, `host_orchestrator_is_trust_root`),
`authentication` (`hmac-sha256`, key_id, covers, value).

`execution_host` (host_id = sha256-derived host identity, OS/arch/Lima) is
kept separate from `guest_backend` (backend id, template, VM arch, image
digest, kernel, runtime, runner). `record["environment"]["sessions"]` keeps
the full per-session environment; the attestation binds it via
`environment_sha256` / `sessions.*.environment_sha256`.

## 5. Real guest acceptance evidence (2026-12-16)

Full machine-readable evidence:
[evidence/2026-12-16-production-guest-backend.json](evidence/2026-12-16-production-guest-backend.json)
(SHA-256 `a500b3059c0af122afd1fa3ee6c13dc465cc215be73cd2c9f8d7baaa2fcc7cc8`,
40 000 bytes). Summary and exact commands in
[evidence/2026-12-16-production-guest-backend.md](evidence/2026-12-16-production-guest-backend.md).

Observed on the macOS host (Darwin arm64, Lima 2.3.0) with 4 final real guest
runs (two fresh clones `bdre-s1-run-6dde085406d5` and
`bdre-s1-run-c86cdf9ebc4c`; plus one fresh template clone for the in-guest
suite):

- Real two-side run (`run_s1_observations` with original ELF exit 7 and
  candidate ELF exit 0): elapsed 23.8 s; snapshot ids distinct; boot ids
  distinct; shared environment equal and pinned; original observations exit
  `[7, 7]`, candidate `[0, 0]`; attestation
  `sha256:16429556491332702c1cd6560a04ba2be5c6488fcf754a7097976e11b1badf0f`
  valid HMAC, level `config_record`; both teardown attempts=1 confirmed
  (0.285 s / 0.312 s), instance dirs removed; instances before/after exactly
  `['bdre-s1-template', 'binaryrepair']`; no `bdre-s1-run-*` leftovers.
- Backend unavailable: absent config -> `resolve_guest_backend({}) is None`;
  missing key -> `backend_unavailable`; unsupported mode -> `backend_unavailable`;
  missing template -> preflight `template_missing` and
  `run_s1_observations` raises `backend_unavailable` with no clone and no
  record.
- In-guest production suite in a fresh clone of the pinned template (6 tests,
  all passed): probe pinned profile/kernel/runtime/x86-64 libc/no host mounts;
  candidate uid/euid 65534; `/proc/net/dev` only `lo`; no default routes;
  outbound connect errno 101 `ENETUNREACH`; private `/tmp`, `/var/tmp`,
  `/dev/shm` and fresh cwd per case (no pre-existing markers); ELF write and
  manifest read `EACCES`; `PATH` unset; dynamic x86-64 ELF runs (exit 3);
  aggregate memory and pids quotas enforced (exit 42 under 3×220 MiB vs
  512 MiB; fork EAGAIN 11 under `pids.max=64`); cleanup confirmed, no
  leftovers. The existing `test_s1_cgroup_real.py` suite was also run in the
  same fresh clone (5/5 passed: memory OOM, pids, cpu 0.496-0.5 observed and
  throttled, GUEST-02 cleanup, runner memory + cleanup; leftover cgroups []).

## 6. Tests

- `tests/guest/test_attestation.py` — GuestAttestationV1 unit tests:
  valid scope, HMAC signing/tampering/wrong key/id/weak key, structure
  negatives (level, claims, isolation, quotas, bindings, cleanup, limitations,
  teardown), unsupported-level evidence, record cross-check tampering,
  builder refusal of dishonest levels.
- `tests/guest/test_lima_backend.py` — **unit/orchestration only** with a
  fake `limactl` (`tests/guest/fake_limactl.py`), not isolation evidence:
  factory Nones/errors, health/CLI sanitization and failure codes, stale
  cleanup scope (never touches template/`binaryrepair`), full fake orchestr-
  ation with signed attestation, all provision failure paths
  (clone/start/probe/bad probe facts/work-root) with cleanup, copy/runner/
  cleanup-probe/teardown failures, retry and lingering-instance fail-closed,
  path traversal and argv binding.
- `tests/guest/test_s1_guest.py` — existing tests plus attestation hook
  (valid attach, signature/structure/record-binding/verifier/build failures,
  missing verifier, legacy FakeBackend unchanged) and close failure fail-closed
  (`cleanup_unconfirmed`, primary error preserved, stale record removed).
- `tests/guest/test_s1_production_real.py` — **real guest** (`guest`
  marker, run inside a fresh root guest): see section 5.
- `tests/guest/test_lima_backend_real.py` — **real host orchestration**
  (`guest` marker, excluded from host CI): preflight/unavailable, real
  two-fresh-snapshot run + attestation + teardown, and in-guest suites in a
  fresh clone. Never executes an ELF on the host.
- `tests/guest/test_s1_cgroup_real.py` — runner test base moved from `/tmp`
  to `/var/lib/bdre-s1/s1-guest-<uuid>` so it works with runner v2 private
  `/tmp`; all 5 real cgroup tests passed in the pinned template clone.

`FakeBackend` tests remain orchestration tests; they are not isolation
evidence and produce no production attestation.

## 7. Verification commands (host)

```bash
/tmp/bdre-venv/bin/ruff check .
/tmp/bdre-venv/bin/python -m pytest -q -m "not guest"
/tmp/bdre-venv/bin/python -m pytest -q tests/guest/test_s1_guest.py \
  tests/guest/test_attestation.py tests/guest/test_lima_backend.py
/tmp/bdre-venv/bin/python -m pytest -q -m guest --collect-only
/tmp/bdre-venv/bin/python scripts/check_modules.py --base origin/main --labels module:guest
```

Real acceptance (on macOS host with template built and env configured; the key
is a secret generated per run and never written to evidence or logs):

```bash
export BDRE_GUEST_BACKEND=lima-vz
export BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template
export BDRE_GUEST_ATTESTATION_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python tests/guest/test_lima_backend_real.py --json-out /tmp/bdre-lima-backend-evidence.json
```

## 8. Operational diagnostics and failure codes

- Health/preflight: `python -m guest.lima_backend --health` (or
  `--preflight`); JSON contains per-check results and failure codes:
  `config_invalid`, `attestation_key_missing`, `attestation_key_weak`,
  `host_platform_unsupported`, `host_arch_unsupported`, `limactl_unavailable`,
  `limactl_version_mismatch`, `limactl_list_failed`, `template_missing`,
  `template_not_stopped`, `template_mounts_not_empty`,
  `template_config_mismatch`, `image_digest_unverified`, `runner_invalid`,
  plus warnings `stale_instances_present`. CLI exits 0 only when healthy,
  2 otherwise (including `backend_not_configured` when the env var is unset).
- Session/provision failure codes: `backend_unavailable`, `cleanup_unconfirmed`,
  `guest_failure`, `guest_command_failed`, `attestation_failed`,
  `attestation_invalid`, `isolation_unattested`, `snapshot_reused`,
  `environment_mismatch`, `input_integrity`, `input_invalid`,
  `guest_observations_invalid`.
- Telemetry: per-session `vm_clone_seconds`, `vm_boot_seconds`,
  `env_probe_seconds`, `vm_ready_seconds`, `runner_seconds`,
  `runner_returncode`, `cleanup`, guest resources/network interfaces, and
  teardown duration/attempts in the attestation.
- Retry/cleanup: teardown retries; `--cleanup-stale` for crashed-run leftovers;
  stale instances are never deleted automatically and non-prefix instances are
  always skipped. Never log secrets: config public dict/reports exclude the
  HMAC key; evidence asserts key absence.

## 9. What remains for #282 (not in this PR)

- Wire `pipeline.verify.behaviour._resolve_backend()` to
  `guest.lima_backend.resolve_guest_backend()` and map unavailable to
  `not_run`.
- Require and independently verify `record["attestation"]` with the
  orchestrator key and record binding before a passed behaviour proof is
  emitted; include `attestation_level`, signature/key id, trust-root scope
  and limitations in the proof/result/evidence package.
- Decide the operator key provisioning/rotation for production (the key is
  currently an env secret held by the orchestrator; not a KMS/HSM root).
- Optionally extend the attestation level only with real evidence (e.g. a
  signed runner claim or a verifiable measurement root); never relabel
  `config_record`.
- Full end-to-end general two-proof run (Compliance + Behaviour in two fresh
  snapshots) through Jobs/GUI remains downstream work.
