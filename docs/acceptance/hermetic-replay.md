# Hermetic Replay Runner & Provider=0 Evidence (Wave 6D-2, module:infra)

Date: 2026-12-21. Scope: module:infra. Stacked on Wave 6D-1 (module:jobs replay core).

## Purpose

`scripts/hermetic_replay.py` runs the frozen-fixture replay core twice in fresh
worker processes under an OS-level network isolation backend and the observer
guard, verifies positive controls, and asks the jobs manifest CLI to assemble
`HermeticReplayRunManifestV1`. It never imports `pipeline.jobs` directly (it uses
the public `python -m pipeline.jobs.replay` CLI via subprocess), never calls a
real provider, never executes a candidate, never invokes the verifier and never
creates OutcomeV2/EvidenceBundle/ReleaseEnvelope.

## Components

- `scripts/hermetic_replay_guard.py`: copied to a temporary directory as
  `sitecustomize.py`; loaded by every worker/control/Python child. It wraps the
  public `pipeline.ai.provider.call_chat` for provider-call counting (replay-role
  calls are counted and blocked) and installs a Python audit hook for
  socket/HTTP/DNS/subprocess events. Non-loopback network attempts and all
  replay-role network attempts are recorded and blocked. It writes a JSONL audit
  log (event names/addresses only, no secrets) and per-process summary JSON.
- `scripts/hermetic_replay_control.py`: controlled local-endpoint probe.
  `provider` mode makes one wrapped provider call to the runner-owned loopback
  endpoint; `child` mode spawns a fresh Python child that attempts the same path.
- `scripts/hermetic_replay.py`: runner CLI (`run`).

## Isolation backends

- macOS: `sandbox-exec -p '(version 1) (allow default) (deny network*)'`
  (`sandbox_exec_macos`).
- Linux: direct `unshare --net` (`linux_netns`), fallback `sudo -n unshare --net`
  (`linux_netns_sudo`), optional `bwrap --unshare-net --bind / /` (`bwrap_netns`).
  For sudo/bwrap, the minimal worker environment is passed explicitly through
  `/usr/bin/env` because those wrappers reset or sanitize the environment.
- If no requested/auto backend is usable, the runner writes
  `runner_failure.json` with `status=isolation_unavailable`, exits non-zero and
  never emits a consistent manifest. There is no silent downgrade to
  observer-only mode.

## Controls

1. Observer positive control (no OS isolation, guard active, role=control):
   control script calls the provider client against the loopback endpoint; the
   runner requires endpoint hits >= 1, wrapped provider calls >= 1 and at least one
   socket/HTTP audit event. Otherwise `observer_invalid`.
2. Isolation positive control (OS isolation + guard active, role=control, child
   mode): the parent spawns a child that attempts the same local provider/socket
   path. The runner requires zero endpoint hits, a child guard summary with a
   provider attempt, at least one child network audit event, a parent subprocess
   event, and exit code 0. Otherwise `isolation_invalid` or `child_control_failed`.

The guard records subprocess creation and every Python child inherits it; the
OS sandbox/netns applies to all descendants. On Linux, `strace -f -e trace=network`
additionally records network syscalls for both workers when strace is available,
and the manifest counts outbound network operation syscalls (connect/send/recv/
bind/listen/accept). macOS has no unprivileged syscall tracer; its manifest
explicitly reports `syscall_trace.backend=null` and coverage
`observer audit hooks + inherited OS sandbox/netns; no syscall tracer` rather
than claiming syscall-level observation.

## Environment and credentials

Worker/control environments are rebuilt from an allowlist (PATH, HOME, TMPDIR,
LANG, LC_ALL, TZ, plus explicit PYTHONPATH/PYTHONDONTWRITEBYTECODE/HERMETIC_*
internal values). Any `*_API_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD` or known
provider/GitHub variable is dropped. The observation records only allowlist keys,
stripped names and `forbidden_present=[]`; no secret values are written to logs,
evidence or commands.

## Runner workflow

`python scripts/hermetic_replay.py run --repo REPO --fixture DIR --out NEW_DIR
[--main-sha SHA] [--historical-outcome FILE] [--isolation auto|macos-sandbox|linux-netns|bwrap-netns]`

1. Requires a clean git checkout and an output directory outside the repository.
   Records `main_sha` (default origin/main, or explicit) and `tested_code_sha`
   (git HEAD). `evidence_commit_sha` is recorded in the local audit report (it may
   differ only if later evidence-only commits are made; `tested_code_sha` stays
   bound to the code that ran).
2. Resolves the OS backend; fails closed if unavailable.
3. Runs both positive controls; fails closed on any mismatch.
4. Runs two independent replay workers in fresh output directories under OS
   isolation + guard. Requires exit 0, guard summaries present, provider wrapper
   import ok, provider_call_count=0, network_events=0, no forbidden env.
5. Writes `run1.log`/`run2.log`, observer audit logs/summaries, optional strace
   traces, evidence file hashes, `observation.json`; invokes the jobs manifest
   CLI to write `manifest.json`.
6. Verifies the fixture tree is unchanged and that no EvidenceBundle/ReleaseEnvelope
   artifact was created. Exit 0 only for `replay_status=consistent`.

The observation evidence hash is the SHA-256 of canonical JSON over all files
under the output directory except observation/manifest/failure JSON; run_log_sha256
is SHA-256 of run1.log + run2.log bytes; observer_evidence_sha256 is the same
canonical-list hash over observer/ files. The jobs core recomputes
evidence_sha256 and records observation_sha256.

## Honest scope and limits

- The first Wave 6D fixture has no production persisted RepairJobV1/OutcomeV2;
  `scope=fixture_replay_only`, `historical_outcome_sha256=null`, `verdict=null`.
  When a real frozen fixture + historical outcome is supplied, the jobs core
  checks the seven frozen binding fields and sets `historical_outcome_checked`.
- Provider call counting is the wrapped public provider client boundary in every
  guarded Python process; provider calls from native non-Python code are outside
  Python observation and are covered only by OS isolation + (Linux) syscall trace.
- Physical weak/mobile devices, CI Chrome, real verifier/Outcome execution and
  Gate/Stage 0/Release status are out of scope. No EvidenceBundle/ReleaseEnvelope
  is produced or merged.
- Linux evidence is collected in a disposable local Lima VM only when available;
  if not available it is marked NOT_MEASURED and not replaced by macOS results.

## Wave 6D-3A: credential and filesystem boundary

--filesystem-policy standard|strict (default standard) extends the runner:

- All worker/control environments now get dedicated empty HOME, TMPDIR,
  XDG_CONFIG_HOME, XDG_CACHE_HOME and XDG_DATA_HOME directories (0700)
  outside the repository; the real user HOME is not passed. SSH_AUTH_SOCK,
  git credential config, cloud credentials and other non-allowlisted variables
  are dropped. Evidence records path categories, not real HOME paths or values.
- macOS strict: a generated sandbox-exec profile uses (deny default), allows
  only system/Python/repo read and dedicated out/work read-write paths, and
  denies network. A control verifies repo read, allowed out write, and denial of
  a temporary credential canary read and repo write. Profile generation/probe or
  control failure returns isolation_unavailable/filesystem_control_failed;
  strict never falls back to network-only.
- Linux strict: Bubblewrap mount+network namespace (bwrap required; if missing
  strict fails closed). standard keeps the 6D-2 network-only backends and reports
  filesystem.mode=standard / control.status=not_enforced.
- Observation/manifest isolation records filesystem_policy, policy version,
  policy SHA and control checks. This remains fixture-only replay, not production
  verification or a complete host sandbox.

## Wave 6D-3B: resource and process-tree containment

--resource-profile standard|strict (default standard) and optional --resource-config JSON
add HermeticResourcePolicyV1 (wall timeout, CPU, memory/RLIMIT_AS, max open FDs,
file size, max output bytes, temp disk bytes, max processes). The guard applies
CPU/AS/FSIZE/NOFILE/CORE rlimits from HERMETIC_RESOURCE_POLICY in every guarded
Python process; limits are inherited by its children. Runner launches each child
in its own session/process group, enforces wall timeout, kills and reaps the whole
group (TERM then KILL), detects/reaps lingering children, and fails closed on
termination failure. Observed wall time, output/temp bytes and cgroup stats are
recorded separately from policy limits; unobserved fields are null/unavailable,
not zero.

--resource-profile strict requires the Linux cgroup v2 helper (hermetic_replay_cgroup.py
via sudo -n) and fails closed with resource_policy_unavailable where unavailable
(for example macOS); standard records cgroup_v2=not_requested and explicit
unavailable fields. This is resource containment, not a production sandbox or
verifier verdict.

## Wave 6D-3C: network observer coverage matrix

--network-matrix off|standard|strict (default off) runs a loopback probe matrix
classes: Python TCP IPv4, IPv6, UDP, DNS local, HTTP, TLS, Python child, shell
child, curl/wget child, native C socket program (compiled with local cc/gcc; no
compiler -> not_measured). Observer phase has no OS isolation and guard
role=control; isolation phase runs the same loopback probe under OS isolation and
must have zero endpoint hits. Python-level classes are observed by guard audit
hooks; curl/native child classes require strace direct observation on Linux and
are reported as partial on macOS with endpoint-hit+parent-Popen only. External DNS
is not measured without external network and is explicitly limited.

The observation.network block records per-class observer/isolation results,
endpoint hits, guard events, Popen events, direct observer basis, coverage and
limitations; it separates network_attempt_count from syscall trace counts and
provider_call_count. Raw strace traces record SHA/bytes/lines/strace version/
counted syscall set/parser errors; missing, truncated or unparsable traces return
parser_status=invalid and network_syscall_count=null, never 0. --network-matrix
strict fails closed with network_coverage_incomplete if any class is not full.
The V1 manifest keeps legacy network_events; Wave 6D-3D lifts the matrix/counts
into the V2 manifest.

## Wave 6D-3D runner: V2 observation, provenance and verification

The runner now emits HermeticReplayObservationV2 and validates the resulting
HermeticReplayRunManifestV2: tested_code_sha comes from the clean git HEAD while
--evidence-commit-sha (default equal) is recorded separately; provenance records
policy versions, guard version, runner/guard/probe/replay SHA, OS/kernel/Python,
dependency fingerprint and artifact hashes. The network matrix (or an explicit
mode=off placeholder) and separate provider/attempt/syscall counts are included.
After the jobs CLI writes the manifest, the runner recomputes
hashes.manifest_content_sha256, verifies the evidence file set and every file
SHA, rejects unexpected/unregistered files and fails closed if the jobs core does
not emit Manifest V2. This remains fixture-only replay; no OutcomeV2,
EvidenceBundle, ReleaseEnvelope or verdict is created.

## Wave 6D-3E: Linux strict filesystem/resource acceptance

Strict Linux filesystem now resolves bubblewrap directly and falls back to
sudo -n bwrap with explicit --unshare-net/--unshare-pid/--unshare-ipc/--unshare-uts
when the unprivileged probe fails (the observed VM failure was loopback
RTM_NEWADDR EPERM); both paths record bwrap version, policy/mount allowlist,
namespace flags, probe output and execution mode. Strict profile mounts system,
Python and repo read-only, binds only out/work writable, hides /home with tmpfs
and uses a user namespace for uid/gid when available. The filesystem control now
also checks symlink escape to canary/repo (read and write denied). Strict resource
requires a cgroup v2 helper that verifies controller enable, limit files, stats,
kill and removal; the runner sweeps stale hermetic cgroups, puts workers in
per-run cgroups, records memory.peak/pids.peak/cpu.stat/memory.events/pids.events
and fails closed on probe/cleanup errors. sudo bwrap runs as root inside restricted
mount/pid/net namespaces (explicitly recorded; not claimed as uid isolation).
macOS strict resource remains unavailable and standard profiles retain explicit
unavailable fields. Linux strict runs are real VM evidence, not merged-main claims.

## Wave 6D-3F: four-dimension network matrix and trace closure

Each network class now records independent evidence fields:
observer_reached_endpoint, isolation_blocked_endpoint, guard_observed_attempt,
OS_syscall_observed, observer_attempt_observed and isolation_attempt_observed;
coverage is computed from predeclared standard and strict requirement lists
(stored in observation.network.required). Standard coverage requires endpoint,
isolation block and an observed attempt; strict requires the per-class strict
requirement keys (Linux syscall trace required for all strict classes). dns_local
(getaddrinfo audit) remains an explicit partial limitation; dns_local_query uses
an owned loopback UDP DNS responder and connected UDP socket, with external DNS
still not measured. IPv6 TCP and UDP are both probed when ::1 is available; a
missing IPv6 environment is unsupported/not_measured, not zero. native C and
curl/wget probes record compiler/executable paths, versions, argv, source/binary
SHA and stdout/stderr; missing tools are not_measured. The strace parser handles
signal lines, exit markers, unfinished/resumed lines and rejects truncated files
or unrecognized strace versions with parser_errors and network_syscall_count=null.
Strict matrix fails closed on any missing strict-required class; macOS remains
without syscall tracer (OS_syscall_observed=false, network_syscall_count=null).
