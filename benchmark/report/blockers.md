# A-line sweep — blockers and observations

**Status: no sweep blocker.** The recorded full A-line sweep completed with all
60 eligible cases producing an outcome; no case failed at the analysis, plan,
apply, guest or verify stage.

| check | result |
|---|---|
| run command | `scripts/benchmark_sweep.py --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json --out benchmark/report/a-line --now 2026-12-12T00:00:00Z` |
| process exit code | `0` |
| stdout status | `{"status": "ok", "cases": 60, "corpus_errors": 0, "mode": "manifest", ...}` |
| stderr progress | `[benchmark_sweep] 1/60 …` through `60/60` (all 60 lines present, no `guest run timed out`, no `limactl shell failed`) |
| start / end (host UTC) | `2026-12-12T14:24:46Z` / `2026-12-12T14:27:51Z` (`run.host_wall_seconds = 184.449`) |
| eligible / outcomes | 60 / `verified 60, rejected 0, unverified 0, unsupported 0, error 0` |
| `corpus_errors` | 0 |
| guest | `limactl list` → `binaryrepair` Running; preflight passed (`Linux aarch64 6.8.0-149-generic`, guest python 3.12.3, `RUN_CASES_READABLE`); the sweep was the only guest consumer while running (no other teammate was active in the shared task board during the run) |
| host ELF execution | none; only the Lima guest executed `vuln.elf` / `candidate.elf` |

Manifest binding was verified twice: the harness re-hashed the four declared
files of every case before use (`hash_binding = manifest` for all 60 rows), and
an independent re-hash of all 60 × 4 declared file hashes against the corpus
bytes found 0 mismatches.

---

## Observations (documentation-level, no metric affected)

### 1. Pre-flight smoke run with a host `/tmp` output directory fails at the guest stage

Before the recorded run, an environment smoke test was attempted exactly as
written in the task note:

```
"$V" scripts/benchmark_sweep.py --corpus benchmark/a-line \
  --manifest benchmark/a-line/manifest.json --out /tmp/sweep-smoke --limit 2 --now 2026-12-12T00:00:00Z
```

Result: exit 0 with `cases: 2` but **both cases were recorded as
`outcome = "error"`, `stage = "guest"`**, with the exact per-case error:

```
a-line-stack-c16-v00: limactl shell failed (exit 1):
  cp: cannot stat '/private/tmp/sweep-smoke/_work/a-line-stack-c16-v00/fixture/.': No such file or directory
a-line-stack-c24-v01: limactl shell failed (exit 1):
  cp: cannot stat '/private/tmp/sweep-smoke/_work/a-line-stack-c24-v01/fixture/.': No such file or directory
```

Cause: the harness stages each case under `<out>/_work/<case>/fixture` and asks
the guest to copy from that **host** path; Lima shares `$HOME` by default but
not the host `/tmp`, so the path does not exist inside the guest. This is a
configuration/environment failure of the smoke invocation, not a corpus or
harness data defect; the harness honestly recorded it as `error` (never as a
repair). Re-running with `--out benchmark/report/_smoke` (under the shared
worktree) produced 2/2 `verified` in 6.7 s, after which the full sweep ran.

**Action for re-runners:** keep `--out` under the shared worktree (`$HOME`);
see runbook §3 and §6. No metric in the recorded sweep is affected.

### 2. `benchmark/protocol/REPORT-harness.md` records a different harness hash

`benchmark/protocol/REPORT-harness.md` §1 ("Freeze evidence") lists:

```
scripts/benchmark_sweep.py  fd4da9ab0c351e622ebfbd248e73803bb469680a7c7fa8ca54e0c47d7e499121
```

but the harness frozen at the tag commit and used for the recorded sweep is:

```
scripts/benchmark_sweep.py  9fa3b9385222c20b7508793460cb09c884a375b3286f06ace08d641f4016ff57
```

The tag commit tree, the working tree and `summary.json` →
`run.harness.sha256` all agree on `9fa3b93…`, so the recorded numbers are bound
to `9fa3b93…`; the `fd4da9ab…` value in `REPORT-harness.md` is a stale
documentation hash (the harness was linted/finalized before the freeze tag).
`benchmark/protocol/` is outside this task's write scope, so the line was
**not** edited here — the owning task should correct it.

### 3. Frozen tag target nuance

The frozen tag is **annotated**:

| query | value |
|---|---|
| `git cat-file -t a-line-corpus-2026-12-12` | `tag` |
| `git rev-parse a-line-corpus-2026-12-12` | `5fc390ac17f36433cc90e181e723ef0d046de7d4` (tag object) |
| `git rev-parse 'a-line-corpus-2026-12-12^{}'` | `99f1cc967740c91c9e4f4a566973f523d605c0bd` (commit) |
| `git log --oneline -2 'a-line-corpus-2026-12-12^{}'` | `99f1cc9` (tag commit), `2e8f043` (content-freeze commit, its parent) |

The harness/manifest/protocol bytes are byte-identical at `2e8f043` and
`99f1cc9` and in the working tree, so the freeze is not in doubt. An earlier
task note said the tag pointed at `2e8f043`; the corrected fact is recorded in
runbook §1 and honest-report §1/§11.

### 4. `edit_manifest_sha256` is path-bound (not a metric defect)

The edit manifest records the staged `vuln.elf` path (`original.path`), which
contains the `--out` directory; therefore `edit_manifest_sha256` differs between
runs with different `--out` and is **byte-identical for a fixed `--out`**
(verified by rerunning the 2-case slice twice into one directory).
`candidate_sha256` and `verdict_sha256` are identical across three independent
executions. The per-case edit-manifest hash is an evidence binding inside the
recorded run, not a cross-run reproducible value; no metric depends on it.

---

## Determinism evidence (summary)

- Same-`--out` rerun (2 cases, twice): identical `candidate_sha256`,
  `verdict_sha256`, `edit_manifest_sha256`, `input_sha256`, `criteria`, `outcome`.
- Cross-`--out` reruns (full run + rerun + smoke run): identical
  `candidate_sha256` and `verdict_sha256` for the shared cases.
- Guest observation file hashes and measured durations differ per execution and
  are labelled as measurements (protocol §5); they are not part of
  `verdict_sha256`.
- The full 60-case sweep was executed **once**; the determinism evidence is the
  2-case same-`--out`/cross-`--out` checks above plus the protocol guarantee.
  This is stated here so nobody mistakes the two 2-case reruns for a second full
  sweep.
