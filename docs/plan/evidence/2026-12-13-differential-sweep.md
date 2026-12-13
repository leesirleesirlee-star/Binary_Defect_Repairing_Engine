# Valid-domain differential sweep — guest evidence (2026-12-13)

- **Task / issue:** #121 (P1 valid-domain differential sweep), M1 review blocker 6 evidence for PR #148.
- **Status:** recorded on this branch. The harness and its unit tests live in
  `scripts/differential_sweep.py` and `tests/scripts/test_differential_sweep.py`;
  this file is the reproducible evidence record for the three required scenarios.
- **Binding:** the evidence is bound by SHA-256 hashes below, not by wall-clock or
  durations. Every report is deterministic given the same frozen inputs.

## Environment

| item | value |
|---|---|
| host | macOS arm64; **no ELF is executed on the host** |
| guest | Lima `binaryrepair`: Linux aarch64, kernel `6.8.0-149-generic`, python `3.12.3`, `qemu-x86_64` binfmt for the x86-64 fixture ELFs |
| guest access | only `limactl shell binaryrepair -- ...`; the worktree `/tmp/followups-wt` is **not** guest-visible, so the driver stages the fixture copy, the synthetic valid-only `cases.json` and the candidate under `~/.differential-stage/` (read-only home mount inside the guest) and the guest copies them to `/tmp` before execution |
| harness | `scripts/differential_sweep.py` sha256 `82069e4ea6395a0c3076b1acff41dc820d0f04d8c67ff22b3fea2c0245b6b3a6` |
| pinned verdict timestamp | `--now 2026-12-13T00:00:00Z` |
| branch / worktree HEAD when recorded | `feat/final-followups-2026-12-13` / `8f77269d514c0acd697a37da72acccb8da834ce9` (Lead may amend; the harness SHA-256 above is the binding) |

## What the sweep does

For one fixture it builds a deterministic, bounded valid-input domain from the
contract's own declarations:

1. every frozen `kind=valid` case of `cases/cases.json`;
2. boundary enumeration derived from the declared limit
   (`stated_criteria.parameters.max_valid_input_bytes`, or top-level
   `max_valid_input_bytes` for ContractV1): lengths 0, 1, 2, max-1, max,
   printable-ASCII payloads with `forbidden_byte` excluded; generated inputs
   keep the frozen valid cases' argv shape (e.g. the `argc == 2` usage shape of
   the stdin-driven over-read fixture);
3. optionally AI-generated valid inputs through an injected writer
   (`--valid-writer`, module source hash recorded). **None of the three runs
   below used a writer**: they are the default boundary enumeration only.

The original ELF and the candidate are executed inside the guest on every
sampled input. The compared fields are `exit_code`, `signal`, `stdout`,
`stderr` and `timed_out`; every field must be byte-identical. Any difference
on any input yields `outcome = "rejected"` plus a per-input diff record; full
equality yields `outcome = "verified"`. Durations, `started_at` and the guest
environment are observations, not comparisons, and are excluded from the
reproducible `deterministic_sha256`.

The original and candidate necessarily run from different absolute guest paths,
so occurrences of those two executable paths in stdout/stderr are replaced by
the same `<ELF>` token before comparison (recorded per case in
`normalised_fields`); no other stream byte is normalised.

## Sampled domain (same for all three runs)

| item | value |
|---|---|
| fixture (A/B) | `fixtures/heap-overflow-01`, contract schema 2, channel `argv` |
| fixture (C) | `fixtures/over-read-01`, contract schema 2, channel `stdin` |
| declared max valid input bytes | 31 |
| boundary lengths | `[0, 1, 2, 30, 31]` |
| sampled inputs | 9 = 5 frozen valid cases (`valid-0/1/5/31/punct`) + 4 generated boundary inputs (`boundary-*-1/2/30/31`; length 0 dedupes to the identical frozen `valid-0` shape) |
| canonical argv | `[""]` (preserved from the frozen valid cases so `argc == 2` fixtures stay on their valid path) |
| inputs_sha256 (heap) | `d30d46b0eec9c2b6226267d57c01b42f982ea5ab8e7b797a635319d39929cfc7` |
| inputs_sha256 (over-read) | `96e400ef822837de30301573b0e4d05404bd0bb64a1ff36c3627bac85eed769d` |

## Scenario A — original vs its template candidate: verified, 0 diffs

Candidate: deterministic template FixPlanV2 for `heap-overflow-01` (produced by
`scripts/demo_multiclass.py`; not model output).

`@bash
V=/Users/huageorge/Desktop/AI驱动的二进制漏洞自动修复与正确性验证/binary-repair-gui/.venv/bin/python
cd /tmp/followups-wt
"$V" scripts/demo_multiclass.py --fixtures heap-overflow-01 --out var/demo-multiclass
"$V" scripts/differential_sweep.py \
    --fixture fixtures/heap-overflow-01 \
    --candidate var/demo-multiclass/heap-overflow-01/artifacts/candidate.elf \
    --out var/differential/heap-overflow-01/report.json \
    --now 2026-12-13T00:00:00Z
`@

| field | value |
|---|---|
| outcome | **verified** (behaviour-consistent) |
| inputs compared / diffs | 9 / 0 |
| candidate_sha256 | `ff405f6b373009e4a8fd44329e6c3e5849a2a7505484f412ac869cd92a669ac5` |
| original_sha256 | `811b8b1f4a48fc50d8741d3dea667246346a1b848c6188a2f183d7af4ca23807` |
| contract_sha256 | `abdf0144f112cf91b3e6827cc4e26e3a337d9baab76a1a185634b1d936ac8084` |
| cases_sha256 | `7f3b01c1ac6b110c3ad839e05301062676b1266d6e0f056db700c7f9060cedaa` |
| report sha256 | `a235b223bb189b0a1d486a4f4ab9beba0a4052d4dcb730f568c432e42fb1766e` |
| deterministic_sha256 | `7a774076bf2e88cca6a7893e4ba62716443895d6b86c858aada891e13668cf7f` |

Observation summary: on all 9 sampled inputs the original and the candidate
produced the same exit status 0, no signal, the same stdout (input + LF) and the
same empty stderr. A second identical invocation (fresh guest round) yielded the
**same** `deterministic_sha256`, i.e. the result is reproducible; the raw guest
observation file hashes and durations differed as expected and are excluded.

## Scenario B — constructed behaviour-differing candidate: rejected, 9/9 diffs

Negative control: take the Scenario A candidate and patch one byte so the valid
path can no longer behave the same. The ELF entry point (`e_entry = 0x401090`)
maps to file offset `0x1090` through the containing `PT_LOAD`; the first
instruction byte `0xf3` is replaced by `0xcc` (`int3`), which is a
deliberate, recorded tamper (construction recipe below, no ELF executed on the
host).

`@bash
"$V" - <<'PY'
import struct
from pathlib import Path
data = bytearray(Path("var/demo-multiclass/heap-overflow-01/artifacts/candidate.elf").read_bytes())
e_entry = struct.unpack_from("<Q", data, 0x18)[0]
e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
e_phentsize = struct.unpack_from("<H", data, 0x36)[0]
e_phnum = struct.unpack_from("<H", data, 0x38)[0]
for index in range(e_phnum):
    base = e_phoff + index * e_phentsize
    if struct.unpack_from("<I", data, base)[0] != 1:  # PT_LOAD
        continue
    p_offset = struct.unpack_from("<Q", data, base + 0x08)[0]
    p_vaddr = struct.unpack_from("<Q", data, base + 0x10)[0]
    p_filesz = struct.unpack_from("<Q", data, base + 0x20)[0]
    if p_vaddr <= e_entry < p_vaddr + p_filesz:
        data[p_offset + (e_entry - p_vaddr)] = 0xCC
        break
Path("/tmp/differential-negative-candidate.elf").write_bytes(bytes(data))
PY
"$V" scripts/differential_sweep.py \
    --fixture fixtures/heap-overflow-01 \
    --candidate /tmp/differential-negative-candidate.elf \
    --out var/differential/heap-overflow-01/negative-report.json \
    --now 2026-12-13T00:00:00Z
`@

| field | value |
|---|---|
| outcome | **rejected** |
| inputs compared / diffs | 9 / **9** |
| candidate_sha256 (tampered) | `d0ed3375288dbcadc0f4864b6fcd8aaa498361ae9cb3389defdf36e2444a89c2` |
| tamper | `e_entry 0x401090` → file offset `0x1090`: `0xf3` → `0xcc` (`int3`) |
| report sha256 | `658cbbab043e2a1a7fd53b2e1ab4da5b0852066e591d30d6b19ce363b303c779` |
| deterministic_sha256 | `c18a455468414a338de809e15440415fb4a61232493ce5e2cd1d23475193f61d` |

Observation summary: every sampled input differed. The first diff
(`frozen-valid-0`, stdin empty) records original `exit_code = 0` /
`signal = null` versus candidate `exit_code = -5` / `signal = "SIGTRAP"`
with a non-empty candidate stderr (the guest's trace-trap report), and the
diff_fields are `exit_code`, `signal`, `stdout_b64`, `stderr_b64`. The
`normalised_fields` list is empty here: this is a real behavioural difference,
not the path-normalisation convenience.

## Scenario C — over-read stdin channel: verified, 0 diffs

Candidate: deterministic template FixPlanV3 `dsl_site_guard` for
`over-read-01` (human-authored guard template compiled by
`scripts/demo_multiclass.py`; not model output).

`@bash
"$V" scripts/demo_multiclass.py --fixtures over-read-01 --out var/demo-multiclass
"$V" scripts/differential_sweep.py \
    --fixture fixtures/over-read-01 \
    --candidate var/demo-multiclass/over-read-01/artifacts/candidate.elf \
    --out var/differential/over-read-01/report.json \
    --now 2026-12-13T00:00:00Z
`@

| field | value |
|---|---|
| outcome | **verified** (behaviour-consistent) |
| inputs compared / diffs | 9 / 0 |
| channel | `stdin` (frozen valid cases pass argv `[""]` for `argc == 2` and drive the payload on stdin) |
| candidate_sha256 | `fe8ca73a91ad9117f6462c84d9331cf59e48f33e37594f74361c954d9a0ed816` |
| original_sha256 | `5e1429b2fbb894e458802a929a78857006ffc35cb3c1891149d35bb72e5edf1a` |
| contract_sha256 | `b989e67c20571f8faf5e4a50b3a710a7eb4fd0cc5380f10595a7eb027ce96d3c` |
| cases_sha256 | `c9cae3670a68c5bf1414435d611c2747f6897ee8e609c80803443ba2baee8b93` |
| report sha256 | `e85e086e55f109b7e5779caf8d0eddbcc6290e2f15fea6b2a192a6ab3fc25b78` |
| deterministic_sha256 | `ed08365ce8b0e6a7d1854ce103d9fc57afff54e121c0956171d92e09a02c86ed` |

Observation summary: all 9 sampled stdin lengths (0..31 boundaries plus the
frozen valid cases) produced the same exit status 0, no signal, byte-identical
stdout (stdin bytes + LF) and identical empty stderr on both binaries.

### Correction made during this evidence collection (recorded honestly)

The first over-read attempt was **rejected** for the wrong reason: generated
stdin inputs had been built with `argv = []`, so both binaries printed a usage
line (exit 2) whose stderr embeds their own executable path — a spurious
difference. The harness was corrected before the evidence above was recorded:
generated inputs now preserve the frozen valid argv shape (`[""]`), and only
the two executable paths are normalised in stream comparison. With those two
fixes the Scenario C run above is a clean verified result.

## Reproducibility

- All three reports carry `harness_sha256 = 82069e4e...` (the final harness) and
  a pinned `produced_at = 2026-12-13T00:00:00Z`.
- Re-running Scenario A (fresh guest round) reproduces exactly
  `deterministic_sha256 = 7a774076...`; the determinism is asserted by the
  values recorded here, not by identical raw observation bytes (guest
  durations/started_at are execution-specific).
- The `deterministic_sha256` is a canonical hash over: fixture id, contract /
  cases / original / candidate SHA-256, declared domain, `inputs_sha256`, input
  count, writer binding and the per-input match/diff summary. It excludes
  `produced_at`, durations, environment and the observation file hashes.

## Limitations (also in each report)

- Bounded sampling of the contract-declared valid domain is evidence of
  behaviour consistency on the sampled inputs, **not a proof over the whole
  input space**.
- Only the contract's frozen valid cases and declared boundary lengths are
  sampled by default; non-UTF-8 binary payloads are out of scope for boundary
  enumeration (an injected writer may propose them; none was used here).
- Compared fields are `exit_code`, `signal`, `stdout`, `stderr` and
  `timed_out`; durations and environment are observations only.
- The only stream normalisation is the two executable paths → `<ELF>`; any
  other byte difference is reported as a diff.
- The guest is an emulated x86-64 environment (aarch64 host + `qemu-x86_64`
  binfmt), not a native x86-64 runner; the host never executes an ELF.
- Raw guest observation files and the three report JSONs are kept under the
  gitignored `var/differential/` directory in the worktree; this record pins
  their SHA-256 hashes and the `deterministic_sha256` values, so the numbers can
  be checked by re-running the commands above. If byte-level guest observations
  are required as committed evidence, they must be added separately.

## Artefact checklist

| artefact | sha256 |
|---|---|
| `scripts/differential_sweep.py` | `82069e4ea6395a0c3076b1acff41dc820d0f04d8c67ff22b3fea2c0245b6b3a6` |
| `tests/scripts/test_differential_sweep.py` | `4373e58c1a05d728af63e162ab9cfb2f048ad35bbeaf710bd9b9b4ea0309718f` |
| A report `var/differential/heap-overflow-01/report.json` | `a235b223bb189b0a1d486a4f4ab9beba0a4052d4dcb730f568c432e42fb1766e` |
| A rerun report `var/differential/heap-overflow-01/report-rerun.json` | same `deterministic_sha256` (report bytes differ: guest measurements) |
| B report `var/differential/heap-overflow-01/negative-report.json` | `658cbbab043e2a1a7fd53b2e1ab4da5b0852066e591d30d6b19ce363b303c779` |
| C report `var/differential/over-read-01/report.json` | `e85e086e55f109b7e5779caf8d0eddbcc6290e2f15fea6b2a192a6ab3fc25b78` |

Harness unit tests: `V -m pytest tests/scripts/test_differential_sweep.py -q` →
16 passed (domain declaration/bounds/forbidden byte/channel/dedupe/truncation,
writer injection and writer errors, per-field diff, missing observation, path
normalisation, deterministic result hash bound to the candidate, CLI
domain-only and error exit codes).
