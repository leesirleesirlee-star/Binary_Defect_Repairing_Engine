# A-line sweep runbook (protocol v1, frozen 2026-12-12)

Runbook for reproducing the **A-line** controlled-corpus sweep of issue
[#126] with the frozen protocol v1
(`benchmark/protocol/metrics.md`) and the frozen 60-case corpus.

Scope: this runbook reproduces the **controlled A-line** numbers only. It makes
**no claim** about B-line (Juliet / real CVE), about live-LLM repair, or about
whole-program correctness. An `unsupported` case is single-listed and is
**never** a failure. Numbers are read from `summary.json`, never estimated.

Hard rule enforced by the harness: **no ELF is executed on the macOS host.**
Original and candidate binaries run only inside the Lima guest
(`limactl shell binaryrepair -- ...`). The host only runs the Python pipeline
(analyze / plan / apply_plan / verify).

---

## 1. Frozen artifacts and their SHA-256

Frozen **before the first sweep** by tag `a-line-corpus-2026-12-12`.
The tag is an **annotated tag**:

| object | value |
|---|---|
| tag (annotated object) | `a-line-corpus-2026-12-12` = `5fc390ac17f36433cc90e181e723ef0d046de7d4` |
| tag -> commit (`tag^{}`) | `99f1cc967740c91c9e4f4a566973f523d605c0bd` |
| content-freeze commit (tag's parent) | `2e8f043` — *feat(benchmark): freeze A-line metrics protocol, sweep harness and 60-case controlled corpus (#123, #124)* |
| tag message | "Frozen A-line corpus for benchmark protocol v1: 60 cases (6 classes x 10), manifest sha256 711ff1fa…; harness scripts/benchmark_sweep.py; metrics doc benchmark/protocol/metrics.md. Tagged before the first sweep run (#123)." |

The frozen files have **byte-identical** SHA-256 at the tag commit, at the
content-freeze commit and in the working tree used for the sweep:

| file | SHA-256 |
|---|---|
| `scripts/benchmark_sweep.py` (harness) | `9fa3b9385222c20b7508793460cb09c884a375b3286f06ace08d641f4016ff57` |
| `benchmark/a-line/manifest.json` (corpus manifest, 60 cases = 6 classes × 10) | `711ff1fafde9236ae11094d1d8a6b2ec25f34c7e541b29831244ab500fb39f92` |
| `benchmark/protocol/metrics.md` (protocol v1, frozen) | `cb5f3b2f8b51ff5f584b1d18855dea168471dcb5a01d1e0b786c96b1b149ba5c` |
| `benchmark/protocol/corpus-manifest.schema.json` | `60b6edfb7cec1d01ca54e26a6129549d4cbd903391b2975e1e827588ace92829` |
| `schemas/VerdictV1.schema.json` | `bb6968048e100b62ad29809dd296a54e62c89b3b8a8d8cbd2cfd9f0c6fe5fe93` |
| `guest/run_cases.py` (guest observation runner) | `1b0621d8bc1888f170992e0dd533880dd422ac06113d8be8e6937f34da004039` |
| `benchmark/a-line/registry.json` | `546f9778ea40b51bd67372754c7d007e7913f7144730e776eac0cd5a54468cdd` |

Corpus classes (10 cases each): `stack-buffer-overflow` (CWE-121),
`heap-buffer-overflow` (CWE-122), `null-pointer-dereference` (CWE-476),
`use-after-free` (CWE-416), `uncontrolled-format-string` (CWE-134),
`buffer-over-read` (CWE-125). Every manifest case declares the SHA-256 of its
four frozen input files (`vuln.elf`, `contract.json`, `cases/cases.json`,
`fixture-manifest.json`) and the harness re-verifies them before every case.

### 1.1 Verify the frozen artifacts (copy-paste)

```bash
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python

# 1) tag exists, is annotated, and dereferences to the frozen commit
git cat-file -t a-line-corpus-2026-12-12                 # -> tag
git rev-parse a-line-corpus-2026-12-12                   # -> 5fc390ac17f36433cc90e181e723ef0d046de7d4
git rev-parse 'a-line-corpus-2026-12-12^{}'              # -> 99f1cc967740c91c9e4f4a566973f523d605c0bd
git log --oneline -2 'a-line-corpus-2026-12-12^{}'       # -> 99f1cc9, 2e8f043

# 2) frozen file bytes at the tag commit match the published hashes
for f in scripts/benchmark_sweep.py benchmark/a-line/manifest.json \
         benchmark/protocol/metrics.md benchmark/protocol/corpus-manifest.schema.json \
         schemas/VerdictV1.schema.json guest/run_cases.py; do
  printf '%s  ' "$f"; git cat-file -p "a-line-corpus-2026-12-12:$f" | shasum -a 256 | cut -d' ' -f1
done

# 3) the tag commit's tree carries the whole frozen corpus
git ls-tree -d --name-only 'a-line-corpus-2026-12-12:benchmark/a-line' | wc -l   # -> 60
git ls-tree -r --name-only 'a-line-corpus-2026-12-12:benchmark/a-line' | wc -l   # -> 496

# 4) the working tree used for the run carries the same frozen bytes
shasum -a 256 scripts/benchmark_sweep.py benchmark/a-line/manifest.json \
              benchmark/protocol/metrics.md benchmark/protocol/corpus-manifest.schema.json

# 5) manifest shape: 60 cases, 6 classes x 10, all four hashes declared per case
"$V" - <<'PY'
import json
from collections import Counter
m = json.load(open("benchmark/a-line/manifest.json"))
print("cases:", len(m["cases"]))
print("classes:", dict(Counter(c["class"] for c in m["cases"])))
assert len(m["cases"]) == 60
assert set(Counter(c["class"] for c in m["cases"]).values()) == {10}
assert all(set(c["sha256"]) == {"vuln.elf", "contract.json", "cases/cases.json", "fixture-manifest.json"} for c in m["cases"])
print("manifest shape OK")
PY
```

Expected: the hash values in table 1, `cases: 60`, six classes of 10, and
`manifest shape OK`. The harness additionally validates the manifest against
`benchmark/protocol/corpus-manifest.schema.json` on every run and exits 2 on a
schema or hash mismatch.

---

## 2. Preconditions

Host (macOS), no ELF execution:

| item | expected |
|---|---|
| host OS / arch | macOS 13.5 (Darwin), `arm64` |
| python `$V` | 3.11.8, with `jsonschema` 4.26.0 |
| `limactl` | 2.3.0 on `PATH` (`/opt/homebrew/bin/limactl`) |
| git | 2.55.0 |

Lima guest (the only place an ELF runs):

| item | expected |
|---|---|
| `limactl list` | `binaryrepair` **Running**, `vz`, `aarch64`, 4 CPUs / 6 GiB |
| guest `uname -s/-m/-r` | `Linux` / `aarch64` / `6.8.0-149-generic` |
| guest `python3` | 3.12.3 |
| guest x86-64 emulation | `qemu-x86_64` 8.2.2 (binfmt_misc registered for x86-64 ELF) |
| guest can read the worktree | `test -r $PWD/guest/run_cases.py` prints `RUN_CASES_READABLE` |

**Guest exclusivity:** the sweep must be the only guest consumer while it runs.
Its per-case guest round copies fixtures to `/tmp/bp-sweep/<fixture_id>` inside
the guest; a concurrent guest run of the same fixtures would collide and can
produce guest timeouts. Do not run another sweep, "just one case", or B-line
work in the guest at the same time.

Guest preflight (harness performs the same probe and fails the run otherwise):

```bash
limactl list | grep -E 'NAME|binaryrepair'
limactl shell binaryrepair -- bash -lc '
  set -euo pipefail
  uname -s; uname -m; uname -r
  python3 -c "import sys; print(sys.version.split()[0])"
  qemu-x86_64 --version | head -1
  test -r "/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12/guest/run_cases.py" \
    && echo RUN_CASES_READABLE'
```

---

## 3. Smoke run (2 cases) — validate the guest path first

```bash
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python

rm -rf benchmark/report/_smoke
"$V" scripts/benchmark_sweep.py \
  --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json \
  --out benchmark/report/_smoke --limit 2 --now 2026-12-12T00:00:00Z
```

Expected: stderr shows `[benchmark_sweep] guest preflight on binaryrepair`,
`1/2 a-line-stack-c16-v00`, `2/2 a-line-stack-c24-v01`; stdout is one JSON
line with `"status": "ok"`, `"cases": 2`, `"corpus_errors": 0`; run wall time
≈ 7 s. Measured in this session: 6.7 s, both cases `verified` with
`precision = 1.0`.

**Chosen out directory matters.** `--out` must live under a path the Lima guest
can see (Lima shares `$HOME` by default, so the worktree and `benchmark/report/`
are visible). An out directory under host `/tmp` (e.g. `--out /tmp/sweep-smoke`)
fails at the guest stage with
`cp: cannot stat '/private/tmp/sweep-smoke/_work/<case>/fixture/.': No such file or directory`
because `/tmp` is not shared with the guest. The harness records that case as
outcome `error` (stage `guest`), not as a repair — it is not a corpus failure.
Keep all outputs under the worktree.

---

## 4. Full sweep (60 cases)

```bash
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python

rm -rf benchmark/report/a-line
"$V" scripts/benchmark_sweep.py \
  --corpus benchmark/a-line \
  --manifest benchmark/a-line/manifest.json \
  --out benchmark/report/a-line \
  --now 2026-12-12T00:00:00Z
```

Notes:

- Run it in the background or with a generous timeout: expected wall time is a
  few minutes on this guest (~3 s/case; the qemu-x86_64 original takes ~2.4 s to
  deliver its SIGSEGV, the candidate is fast). Do **not** kill it on a short
  timeout; a killed run leaves no `summary.json`.
- `--now 2026-12-12T00:00:00Z` is the pinned timestamp that makes
  `verdict_sha256` reproducible. Omitting it still defaults to this value, but
  pass it explicitly so the run record is unambiguous.
- stderr is one progress line per case: `[benchmark_sweep] N/60 <case_id>`.
- The run is deterministic: same corpus + same harness + same guest ⇒ same
  `candidate_sha256` and `verdict_sha256` per case.

Measured on the recorded run: **60/60 cases, 0 corpus errors, host wall
≈ 3 min 4 s** (see `summary.json` → `run.host_wall_seconds`; wall time is
diagnostic only and never enters `cost_per_case`).

Expected outputs:

```text
benchmark/report/a-line/
├── summary.json          # authoritative machine report (protocol §4)
├── summary.md            # human report, rendered by the harness
└── cases/<case_id>/
    ├── analysis/         # pipeline.analyze output (disassembly.json, finding.json)
    ├── plan/             # fix-plan JSON (deterministic template) + finding-v3
    ├── artifacts/        # candidate.elf + edit-manifest.json
    ├── guest/            # original.json + candidate.json (ObservationV1)
    └── verdict.json      # VerdictV1 (+ verdict.sha256 sidecar)
```

`_work/` (staged per-case fixtures) is removed automatically unless
`--keep-work` is passed. `cases/` is kept as evidence.

Exit codes: `0` = summary written and at least one case present; `2` = harness
error (no summary written) or no cases. The stdout JSON reports the four
frozen metrics; treat it as a convenience echo and `summary.json` as
authoritative.

---

## 5. Determinism check (verdict hashes must reproduce)

Two runs over the same frozen inputs must produce identical `candidate_sha256`
and `verdict_sha256` per case; for a **fixed `--out`** the whole per-case row
(including `edit_manifest_sha256`) must be byte-identical. Two cheap checks
(~7 s each on the 2-case slice):

```bash
cd /Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/Bench_2026-12-12
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python

# Check A (cross-out): a second out dir must reproduce candidate + verdict.
rm -rf benchmark/report/_repro
"$V" scripts/benchmark_sweep.py --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json --out benchmark/report/_repro --limit 2 --now 2026-12-12T00:00:00Z
"$V" - <<'PY'
import json
full = {c["case_id"]: c for c in json.load(open("benchmark/report/a-line/summary.json"))["cases"]}
other = {c["case_id"]: c for c in json.load(open("benchmark/report/_repro/summary.json"))["cases"]}
keys = ("candidate_sha256", "verdict_sha256", "input_sha256", "outcome", "verdict", "criteria")
ok = True
for case_id, row in other.items():
    for key in keys:
        if full[case_id][key] != row[key]:
            ok = False
            print("MISMATCH", case_id, key, full[case_id][key], "!=", row[key])
print("CROSS-OUT DETERMINISTIC" if ok else "CROSS-OUT NOT-DETERMINISTIC", "(" + str(len(other)) + " cases)")
PY

# Check B (same-out): rerun twice into ONE out dir; the full row must be identical,
# including edit_manifest_sha256.
rm -rf benchmark/report/_repro2
"$V" scripts/benchmark_sweep.py --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json --out benchmark/report/_repro2 --limit 2 --now 2026-12-12T00:00:00Z >/dev/null 2>&1
cp benchmark/report/_repro2/summary.json /tmp/repro2-run1.json
"$V" scripts/benchmark_sweep.py --corpus benchmark/a-line --manifest benchmark/a-line/manifest.json --out benchmark/report/_repro2 --limit 2 --now 2026-12-12T00:00:00Z >/dev/null 2>&1
"$V" - <<'PY'
import json
r1 = {c["case_id"]: c for c in json.load(open("/tmp/repro2-run1.json"))["cases"]}
r2 = {c["case_id"]: c for c in json.load(open("benchmark/report/_repro2/summary.json"))["cases"]}
keys = ("candidate_sha256", "verdict_sha256", "edit_manifest_sha256", "input_sha256", "outcome", "verdict", "criteria")
ok = all(r1[c][k] == r2[c][k] for c in r1 for k in keys)
print("SAME-OUT DETERMINISTIC" if ok else "SAME-OUT NOT-DETERMINISTIC", "(" + str(len(r1)) + " cases)")
PY

# cleanup the temporary validation runs
rm -rf benchmark/report/_smoke benchmark/report/_repro benchmark/report/_repro2 /tmp/repro2-run1.json
```

Expected: `CROSS-OUT DETERMINISTIC (2 cases)` and
`SAME-OUT DETERMINISTIC (2 cases)`.

Measured nuance: `edit_manifest_sha256` is **path-bound** — the edit manifest
records the staged `vuln.elf` path (`original.path`), which contains the
`--out` directory, so it changes when `--out` changes. That is why Check A
excludes it while Check B (fixed `--out`) proves it is byte-reproducible. It is
a per-run evidence binding, not a metric input; `verdict_sha256` and
`candidate_sha256` are identical across out dirs (measured on three independent
executions: the full run, the cross-out rerun and the smoke run). Guest
observation file hashes, `*_duration_ms`, `guest_wall_seconds` and
`run.host_wall_seconds` are execution-specific measurements and are expected to
differ; `verdict_sha256` does not depend on them (protocol §5).

---

## 6. Failure handling

Never fabricate or estimate a number. If the run cannot produce an honest
report, stop, record the exact case + stderr in
`benchmark/report/blockers.md`, and hand it to the Lead.

| symptom | cause | action |
|---|---|---|
| `limactl: command not found`, `guest preflight failed` | guest not running / python3 or `guest/run_cases.py` unreadable | `limactl start binaryrepair`; re-check §2; abort until green |
| `guest run timed out for <case>` | guest busy or overloaded (concurrent guest task, qemu stall) | make the guest exclusive, re-run the whole sweep; record the case in `blockers.md` |
| `cp: cannot stat '…/_work/…': No such file or directory` (stage `guest`, outcome `error`) | `--out` not visible inside the guest (e.g. host `/tmp`) | move `--out` under the worktree (shared `$HOME`), re-run |
| harness exit 2 with `corpus manifest does not match` / `sha256 mismatch for …` | corpus or manifest was edited | **do not edit the corpus**; restore the frozen bytes from the tag and report to the Lead |
| harness exit 2 with `<case_id>: …` | infrastructure/harness failure for that case | record the full stderr in `blockers.md`; the run is aborted, not partially reported |
| outcome `error` for a case in `summary.json` | guest/verify infrastructure failure for that case | the case stays in the strict denominator as `error`, never as a fix; re-run after fixing the cause and record it |
| outcome `rejected` (stage `analysis`/`plan`/`apply`) | candidate construction failed (compile class) | legitimate result with `verdict: null`, **no `verdict_sha256` is invented**; classify as `compile` |
| outcome `unsupported` | case outside multi-class scope (`schema_version != 2`) | single-listed, **never** a failure, not in `rejected_classification` |

Re-run policy: if a sweep fails part-way, delete the partial
`benchmark/report/a-line` and re-run the **whole** sweep. Do not splice runs.

---

## 7. What the numbers mean (and do not mean)

- `repair_rate = verified / total`; `unsupported` and `error` stay in the
  denominator (conservative, frozen). `repair_rate_supported` is a diagnostic
  rendering and is never substituted.
- `unsupported_rate` is single-listed; `unsupported` counts are never added to
  `rejected`, `rejected_classification`, or any failure count.
- `precision` is measured against the frozen `contract.json` +
  `cases/cases.json` ground truth, independently of `pipeline.verify`; `null`
  means not measurable, never estimated.
- `cost_per_case = tokens + guest_exec_seconds + round_trips`; tokens are 0 for
  the offline deterministic-template path (`provider_calls: 0`).
- Every case row binds the frozen input files, the candidate
  (`candidate_sha256`), the edit manifest, the observation files and the verdict
  (`verdict_sha256`). `verdict_sha256` is reproducible; guest observation file
  hashes and measured durations are not, and are labelled as measurements.

---

## 8. Provenance of the recorded run

- The frozen binding is the **file SHA-256 table in §1** (tag
  `a-line-corpus-2026-12-12`), not the branch tip: the Lead commits on the
  same worktree, so `HEAD` can advance while a run is in flight. Each
  `summary.json` records the `git_commit` observed at run start
  (`run.git_commit`), the harness `run.harness.sha256`, the protocol
  `protocol.metrics_doc_sha256` and the manifest
  `run.corpus.manifest_sha256` — those, plus the frozen hashes, bind the run.
- The recorded A-line run in this report directory was produced with the frozen
  harness `9fa3b93…`, the frozen manifest `711ff1f…`, protocol doc
  `cb5f3b2…`, on guest `binaryrepair` (Linux aarch64, kernel
  `6.8.0-149-generic`, guest python 3.12.3, `qemu-x86_64` 8.2.2), pinned
  `--now 2026-12-12T00:00:00Z`. The authoritative readout is
  `benchmark/report/a-line/summary.json`; the human-readable interpretation is
  `benchmark/report/honest-report.md`.
