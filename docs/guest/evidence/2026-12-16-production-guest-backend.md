# Real guest evidence: production disposable GuestBackend and attestation (#281)

**Date:** 2026-12-16 (Asia/Singapore). **Module:** guest.
**Scope:** real Lima/VZ disposable clones on the macOS host plus the runner v2
isolation suite inside a fresh clone of the pinned template. This is Guest
substrate/attestation evidence, not a repair-correctness claim and not a
production behaviour proof (Verify wiring is #282).

**Machine-readable evidence:**
[2026-12-16-production-guest-backend.json](2026-12-16-production-guest-backend.json)
(SHA-256 `a500b3059c0af122afd1fa3ee6c13dc465cc215be73cd2c9f8d7baaa2fcc7cc8`,
40 000 bytes). No HMAC key is present in the evidence; only the derived
`attestation_key_id`.

## Host and guest environment

- Host: macOS 13.5 (Darwin 22.6.0) arm64, 10 CPU, 16 GiB RAM; Lima 2.3.0
  (`vmType: vz`, Apple Virtualization.framework); `binaryrepair` instance was
  left running and untouched throughout.
- Pinned template: `bdre-s1-template` (Stopped, 2 vCPU / 2 GiB / 10 GiB,
  `mounts: []`), built from
  `ubuntu-24.04-server-cloudimg-arm64.img` (digest
  `sha256:50e24e1fb79e89116e939d90aa7738f7af48c442fa1bc2510131e0b39c50348e`),
  kernel `6.8.0-147-generic` (aarch64), Python 3.12.3, qemu-user-static
  `1:8.2.2+ds-0ubuntu1.20`, gcc-x86-64-linux-gnu `4:13.2.0-7ubuntu1`,
  libc6-amd64-cross `2.39-0ubuntu8cross1`, binfmt_misc `qemu-x86_64`
  enabled (`/usr/libexec/qemu-binfmt/x86_64-binfmt-P`).
- Source hashes at the time of the run:
  - `guest/run_cases.py`: `d6d8de1e91960f991f8f24a897fda7df7145273d7c41c48360e0d871e1d09544` (runner version `s1-guest-runner-2`)
  - `guest/guest_probe.py`: `68f01188f614464aca9c3caf5633a1cf41b73348a10cbd94eb30da8af79465d1`
  - `guest/guest_profile.py`: `c014ffff1edb96779342a094ee88fb015149bd68f00e14da924cd8a7ec28ae85`
  - `guest/lima_backend.py`: `fe1540d17c1a10b1b3ce11af8860c47e64b084790f3af06a86fec4d1d57ccbaa`
  - `guest/attestation.py`: `92c6456b67c47ca986d85025fe3bf592f49589ac3ca8bc8e5b6e8ae4bcc4c33c`
  - `guest/s1_guest.py`: `871e9f2d8fee70d16f834f8755279048b8ce795b1773a482640f93ea4722b00f`
  - `guest/lima/template.yaml`: `16c46282b0ee7c92befec5bf817ea769f82f9a5d3ed6b9579b35426f74758fbe`

## Commands

```bash
# host unit/orchestration tests and full host suite
/tmp/bdre-venv/bin/python -m pytest -q tests/guest/test_s1_guest.py \
  tests/guest/test_attestation.py tests/guest/test_lima_backend.py
/tmp/bdre-venv/bin/python -m pytest -q -m "not guest"

# real acceptance on the macOS host (orchestrates disposable guests; no ELF runs on the host)
export BDRE_GUEST_BACKEND=lima-vz
export BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template
export BDRE_GUEST_ATTESTATION_KEY="$(/tmp/bdre-venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
/tmp/bdre-venv/bin/python tests/guest/test_lima_backend_real.py \
  --json-out /tmp/bdre-lima-backend-evidence.json
# copied verbatim to docs/guest/evidence/2026-12-16-production-guest-backend.json
```

Inside the acceptance test, the in-guest suites were run in a fresh clone of
the template:

```bash
sudo python3 /opt/bdre-accept/tests/guest/test_s1_production_real.py --json-out /tmp/bdre-production-real.json
sudo python3 /opt/bdre-accept/tests/guest/test_s1_cgroup_real.py --json-out /tmp/bdre-cgroup-real.json
```

The acceptance test created and deleted its own clone
(`bdre-s1-accept-*`); the production backend created and deleted two fresh
clones (`bdre-s1-run-6dde085406d5`, `bdre-s1-run-c86cdf9ebc4c`). After the
run `limactl list` showed only `bdre-s1-template` (Stopped) and
`binaryrepair` (Running).

## Observed results (verbatim values from the evidence JSON)

### 1. Preflight and backend-unavailable fail-closed — passed (1.146 s)

- `resolve_guest_backend({})` -> `None` (behaviour stays `not_run`).
- Missing key -> health `attestation_key_missing`; `provision` raises
  `S1GuestError("backend_unavailable")`.
- Unsupported mode -> `backend_mode_unsupported`; `provision` raises
  `backend_unavailable`.
- Real health: `ok: true`, `failure_codes: []`, all 12 checks passed
  (`config`, `host_platform`, `host_arch`, `limactl_available`,
  `limactl_version`, `template_present`, `template_stopped`,
  `template_no_host_mounts`, `template_config`, `image_digest`, `runner`,
  `limactl_list`); key absent from sanitized report
  (`attestation_key: "configured"`, `attestation_key_id: "hmac-840c613301151046"`,
  `attestation_key_in_evidence: false`).
- Missing template: preflight `template_missing`;
  `run_s1_observations` raises `backend_unavailable`, no clone created, no
  `s1-guest-record.json`.

### 2. Real two fresh snapshots, signed attestation, teardown — passed (24.332 s; run 23.811 s)

- Original ELF (minimal x86-64 `_start` exit 7) and candidate (exit 0) ran in
  two separate fresh VM clones:
  - original: `bdre-s1-run-6dde085406d5@2569e518-19c8-4be6-98cb-37073b8fc68e`
    (boot `2569e518-19c8-4be6-98cb-37073b8fc68e`), teardown confirmed in
    1 attempt (0.285 s), instance dir removed;
  - candidate: `bdre-s1-run-c86cdf9ebc4c@7a56df11-ab09-4217-9668-86cc0af70885`
    (boot `7a56df11-ab09-4217-9668-86cc0af70885`), teardown confirmed in
    1 attempt (0.312 s), instance dir removed.
- Shared environment equal and pinned: image digest
  `sha256:50e24e1f...b6c94`, kernel `6.8.0-147-generic`, runtime
  `python3.12.3+qemu-x86_64-8.2.2`, runner `s1-guest-runner-2`,
  `process_isolation: cgroup_v2`, `network_disabled: true`,
  `credentials_isolated: true`, `host_mounts: false`,
  `fresh_snapshot: true`, `machine_id: f95b481d97ae461bb0f82c2c0736374d`
  (shared image identity), execution host id
  `host-6df057738a78d2b7e9f1b3cd`.
- Observations: original exit codes `[7, 7]`, candidate `[0, 0]`; raw
  `S1GuestObservationsV1` (no verdict/passed field), `env_policy:
  explicit_only`, `runner_version: s1-guest-runner-2`.
- Attestation: level `config_record`, SHA-256
  `16429556491332702c1cd6560a04ba2be5c6488fcf754a7097976e11b1badf0f`;
  `backend.verify_attestation(att) == []`; full record cross-check
  `validate_attestation(att, key, key_id, record) == []`; HMAC key absent
  from the record; isolation declarations + host-mount evidence detected [];
  quotas 512 MiB / 64 pids / 0.5 CPU / 1 MiB per stream / 5 s case / 90 s
  overall; teardown + per-case cleanup confirmed; telemetry recorded
  (clone 0.065-0.066 s, boot 8.2-11.3 s, probe 0.28-0.29 s, runner
  0.14-0.16 s).
- Instances before/after: `['bdre-s1-template', 'binaryrepair']` exactly;
  no `bdre-s1-run-*` leftovers; both clone directories removed. The
  `binaryrepair` instance was untouched.

### 3. In-guest production isolation suite + cgroup suite in a fresh template clone — passed (20.520 s)

`test_s1_production_real.py` (6/6 passed):

| Test | Observed |
|---|---|
| `real_guest_probe_reports_pinned_isolated_environment` | probe uid 0; kernel `6.8.0-147-generic`; image digest pinned; runtime `python3.12.3+qemu-x86_64-8.2.2`; profile `x86_64_libc=libc6-amd64-cross 2.39-0ubuntu8cross1`; cgroup controllers include memory/pids/cpu; binfmt qemu-x86_64 enabled; `host_mounts_present: false`, entries `[]`; nobody 65534 |
| `real_runner_dynamic_x86_64_elf_executes` | dynamically linked x86-64 ELF ran under qemu binfmt as uid 65534, printed `libc_printf_ok=1`, exit 3; no leftover cgroups; cleanup confirmed |
| `real_runner_network_namespace_isolates_candidate` | both cases: uid/euid 65534; `/proc/net/dev` `lo` only; default routes `""`; connect 1.1.1.1:443 and 192.168.5.2:80 -> errno 101 (`ENETUNREACH`); `PATH` unset; ELF write / manifest read `EACCES`; per-case `/tmp` preexisting 0; cleanup confirmed |
| `real_runner_per_case_state_and_immutable_inputs` | case-0 and case-1: uid/euid 65534; cwd `.../.s1-work/case-0` vs `case-1`; `/tmp`, `/var/tmp`, `/dev/shm` and workdir preexisting 0, writable 1; ELF write errno 13, manifest read errno 13; `PATH` unset; cleanup confirmed |
| `real_runner_aggregate_memory_quota_enforced` | 3 × 220 MiB children under 512 MiB cgroup cap: exit code 42 (would be 0 without cap), no timeout/output cap, elapsed 3.852 s, no leftover cgroups |
| `real_runner_aggregate_pids_quota_enforced` | fork workload stopped with EAGAIN (errno 11) well below 100 attempts (spawned varies with qemu-user threads counted in cgroup; observed 32-43 across runs, limit 64), exit 0, cleanup confirmed |

`test_s1_cgroup_real.py` (5/5 passed in the same template clone): memory.max
joint OOM (`oom_kill=1`, `max=1027`, `oom=59`), pids.max (63 children, EAGAIN
errno 11), cpu.max (3 busy procs -> observed 0.5 CPU, 20/20 throttled periods),
GUEST-02 quota-setup failure cleanup, runner aggregate memory run; leftover
cgroups `[]`.

## Notes and limitations

- The host-side real acceptance (`test_lima_backend_real.py`) runs on the
  macOS orchestrator because it drives `limactl`; no ELF executes on the host
  — candidate ELFs run only inside the disposable Lima guests. The in-guest
  suites run as root inside a fresh clone of the pinned template with no host
  mounts.
- Guest is aarch64 + qemu-user binfmt (not native x86-64 hardware). The
  attestation is `config_record` with an orchestrator-held HMAC key; it is
  not hardware remote attestation and not a full security proof.
- The template instance remains locally at `~/.lima/bdre-s1-template`
  (Stopped, ~2.6 GiB) so later slices (#282) can reuse the pinned substrate;
  rebuild with `guest/lima/template.yaml` if absent, or remove with
  `limactl delete --force bdre-s1-template`. All test clones were deleted.
- `binaryrepair` was not modified, stopped or deleted (it has a read-only
  virtiofs host mount and is intentionally rejected as a production template).
- `tests/guest/test_lima_backend.py` and the `FakeBackend` tests in
  `tests/guest/test_s1_guest.py` are unit/orchestration tests with a fake
  `limactl`; they are not isolation evidence.
