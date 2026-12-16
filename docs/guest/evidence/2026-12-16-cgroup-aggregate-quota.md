# Real Linux root-guest cgroup aggregate quota evidence (2026-12-16, #268)

**Scope:** closes the three #268 P0 acceptance items from the Charter V2.0.1
§1.5: GUEST-01 (cgroup.procs read failure fails closed), GUEST-02 (case quota
setup failure cleans child + parent cgroups), and GUEST-03 (real multi-process
aggregate quota enforcement in a real Linux root guest). This is a Guest
execution-hardening acceptance record, not a production GuestBackend or repair
claim.

**Code under test:** commit `d1ba738fefc64acb49b0ee41594cd8eaa508b144` on
`feat/guest-s1-observations` (PR #268), stacked on `ef357cac12b56435cdc110cb92e6b4a8f5668978`.

## Guest environment

- Lima guest `binaryrepair` (VZ, aarch64, 4 vCPU, 6 GiB RAM, no swap):
  `Linux lima-binaryrepair 6.8.0-149-generic #149-Ubuntu SMP PREEMPT_DYNAMIC Fri Oct 23 13:37:55 UTC 2026 aarch64 GNU/Linux`
- Ubuntu 24.04.5 LTS, Python 3.12.3, kernel cgroup v2 mount
  `/sys/fs/cgroup` with controllers `cpuset cpu io memory hugetlb pids rdma misc`.
- Runner tests execute x86-64 ELF test binaries via binfmt_misc
  `qemu-x86_64 8.2.2`; aggregates use native guest processes for the direct
  cgroup workload tests. No candidate/uploaded ELF ran on the macOS host.

## Reproduction

```bash
# from the host: copy the PR worktree's guest/ and the guest test into Lima
tar --no-xattrs -czf /tmp/bdre-268-guest.tgz guest tests/guest/test_s1_cgroup_real.py
limactl copy /tmp/bdre-268-guest.tgz binaryrepair:/tmp/bdre-268-guest.tgz
limactl shell binaryrepair -- bash -lc '
  set -e
  sudo -n rm -rf /opt/bdre-268-test
  sudo -n mkdir -p /opt/bdre-268-test
  sudo -n tar --warning=no-unknown-keyword -C /opt/bdre-268-test -xzf /tmp/bdre-268-guest.tgz
  cd /opt/bdre-268-test
  sudo -n python3 tests/guest/test_s1_cgroup_real.py --json-out /tmp/bdre-268-evidence.json
'
# copied back verbatim as docs/guest/evidence/2026-12-16-cgroup-aggregate-quota.json
```

Host-side regression tests were run from the same commit:

```bash
ruff check .
python -m pytest -q tests/guest/test_s1_guest.py
python -m pytest -q -m "not guest"
python -m pytest -q -m guest --collect-only tests/guest/test_s1_cgroup_real.py
python scripts/check_modules.py --base origin/main --labels module:guest
```

## Observed results (verbatim values from the evidence JSON)

The raw evidence is adjacent at
[2026-12-16-cgroup-aggregate-quota.json](2026-12-16-cgroup-aggregate-quota.json)
(SHA-256 `7613e36a56b41657090ff63d170d7c3be0679bfb25cbd321ae3311ef2762206c`).
The runner script SHA-256 recorded in that JSON is
`6e348f9c3abece546dd9a6e11912d369bbc29bdc2b8a33d668d4023b4a063f80`.

| Test | What was forced | Observed cgroup/kernel fact | Cleanup |
|---|---|---|---|
| `real_memory_max_multiprocess` | 3 processes × 220 MiB (660 MiB joint) under `memory.max=536870912`; each process individually fits | `memory.events.oom_kill=1`, `memory.events.max=54`, one process reaped with return code `-9` (SIGKILL); `memory.current=382992384` at sampling | case and run cgroups removed |
| `real_pids_max_multiprocess` | one parent forks children until failure under `pids.max=64` | 63 children spawned (64 tasks total), fork failed with `EAGAIN` (`errno 11`), `pids.current=64`, `pids.events.max=1`; all 64 member PIDs gone/reaped after teardown | case and run cgroups removed |
| `real_cpu_max_multiprocess` | 3 busy shell loops under `cpu.max="50000 100000"` (0.5 CPU) | `observed_cpus=0.496` over 2.013 s; `nr_periods_delta=20`, `nr_throttled_delta=20`, `throttled_usec` accumulated | case and run cgroups removed |
| `real_case_quota_setup_failure_cleanup` | GUEST-02: real `_run_s1` with `_apply_cgroup_limits` injected to raise after `case-0` mkdir | original `ValueError("injected real case quota setup failure")` surfaced; both `case-0` and its parent `binaryrepair-s1-...` removed | `cgroups_before == cgroups_after == []`, no observation emitted |
| `real_runner_aggregate_memory_and_cleanup` | real S1 runner executes an x86-64 ELF whose 3 children allocate 220 MiB each (660 MiB joint) under the runner's per-case cgroup | observation `exit_code=42`, `signal=null`, no timeout/output-cap; the workload would exit 0 without aggregate OOM | no `binaryrepair-s1-*` cgroup before or after |

All five tests passed and the report's `leftover_cgroups` is `[]`.

## Host-side unit regressions added

- `guest/run_cases.py`: `_kill_cgroup()` now returns `False` immediately when
  reading `cgroup.procs` raises; it never infers an empty cgroup from a
  successful `rmdir()` after an unconfirmed read.
- `tests/guest/test_s1_guest.py`:
  - `test_procs_read_failure_fails_closed_even_when_directory_is_removable`
    (GUEST-01): an otherwise removable directory with a failed read returns
    `False` and is left in place; the same directory returns `True` only when
    the empty state is read successfully.
  - `test_case_quota_setup_failure_cleans_child_and_parent_cgroups`
    (GUEST-02): failure injected inside `_apply_cgroup_limits()` after
    `case_cgroup.mkdir()`; child and parent are removed and no observation is
    emitted.
  - existing cleanup/negative tests updated to model kernel-provided pseudo-files
    rather than assuming a missing `cgroup.procs` is empty.

## Limitations

- This evidence is for the cgroup lifecycle and aggregate quotas only; it does
  not configure a production GuestBackend, signed attestation, network isolation
  or a verified repair claim (#281/#282 remain separate).
- The Lima guest is aarch64; the real runner test executes x86-64 ELF binaries
  through binfmt_misc/qemu-x86_64. Cgroup quota and cleanup semantics are Linux
  kernel semantics, but this is not native x86-64 hardware evidence.
- The host unit tests use a simulated cgroup filesystem and a test double for
  orchestration; they are not isolation evidence. The real-guest results above
  are the isolation/quota evidence.
- No live kernel processes or cgroups were left behind on the guest at the end
  of the run.
