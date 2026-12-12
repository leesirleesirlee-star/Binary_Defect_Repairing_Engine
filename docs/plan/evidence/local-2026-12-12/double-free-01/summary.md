# double-free-01 — local Lima guest evidence (2026-12-12)

Fixture: `fixtures/double-free-01` — class `double-free` (CWE-415),
primitive `bypass_call`. Independent C build (not the `_builder/` assembly
chain); build source and exact recipe are in `fixtures/double-free-01/build/`.
The analysis host never executed or built the ELF.

## Frozen identity and hashes

| Artifact | SHA-256 |
|---|---|
| `vuln.elf` (16 192 bytes) | `bc599680eece749fc65eb9af3874ae6684caa3224b13c21d9d8f95d4893a4e57` |
| `candidate.elf` (16 192 bytes) | `36b79e436a0aec698fc3d8c4a4f78f178dd68ecd2cb02ed212362b15bb323812` |
| `contract.json` | `69327dfb727c3026b27a0a3b0c535b3867fbed6ffaeac3d4160d8e266a375f00` |
| `cases/cases.json` | `620457ab9060edfa8135ba3048bd72fbb8cf3b796cff84f5677efeccc4572cba` |
| `cases/poc.txt` | `343e5e20e286dac1872b65cc26fc875d6083f0724d359ba1b3ef47c2c7fe5aa4` |
| `fixture-manifest.json` | `3961b65c1f4b371724de049b5766496bde10058916e1fa4404dfec412be1f0fa` |
| `edit-manifest.json` | `6c0951d188372d9b69e862d66a3954c57a4613f77cac6c1fff0220b3e7581099` |
| `fix-plan.json` (hand-authored FixPlanV2) | `2f35f321a5d6a1fef02bd4edb98251a77905dc04aad6e891b4c2ee5a8aeae175` |
| observations (original) | `713770a77304f1ede96eebfe6e388d6de5cb72e601a26236131f03ccf1a78bd3` |
| observations (candidate) | `232ecc6bb0982fca7d7876f4fc4a281d593ea065ff6d22f1fa57c550063a2d29` |
| `verdict.json` (file) | `25a88ee8e29345e53723b5ee4b61eabc6986743676ef7b0adc73135d0386a33b` |
| formal certificate (`bypass_call` construction) | `5918ab60bf6c9c89e6be175c2f735f9c357ffd66c02e493c99f22b734afe2c75` |

Two guest builds of `build/defect.c` produced byte-identical `vuln.elf`
(`second_sha256` equals `binary.sha256` in the fixture manifest).

## Environment

Lima guest `binaryrepair`: Ubuntu 24.04 aarch64, kernel `6.8.0-149-generic`,
glibc 2.39; build with `/usr/bin/x86_64-linux-gnu-gcc-13`
(`Ubuntu 13.3.0-6ubuntu2~24.04.1`) and GNU ld 2.42; execution through
`qemu-x86_64` 8.2.2 (binfmt). No network, no credentials. Host macOS never
executes an ELF; `executed_on_host` is `false` in the applied-candidate
record.

## Build (guest only)

```bash
limactl shell binaryrepair -- bash -lc '
  rm -rf /tmp/df01 && mkdir -p /tmp/df01 &&
  cp -r <repo>/fixtures/double-free-01 /tmp/df01/fixture &&
  cd /tmp/df01/fixture/build && sh build.sh &&
  sha256sum ../vuln.elf'
# -> bc599680eece749fc65eb9af3874ae6684caa3224b13c21d9d8f95d4893a4e57
```

Layout facts (see `static-inspection.txt` for the raw readelf/objdump dump):
`ET_EXEC` `EM_X86_64`, entry `0x401100`; `handle` `0x40121f` size 124;
second free is `call free@plt` at `0x40128f` (`e8fcfdffff` -> target
`0x401090`); reserved tail `0x401300..0x401700` is 1024 zero bytes inside the
R-X `PT_LOAD` (`0x401000..0x40170d`).

## Candidate (offline, host never executes)

```bash
python -m pipeline.repair.apply_plan \
  --fixture-dir fixtures/double-free-01 \
  --plan var/double-free-01/plan.json \
  --out-dir var/double-free-01/artifacts --now 2026-12-12T12:58:00Z
```

Self-check `checks_passed`; only 5 bytes changed (file offsets `0x128f`..
`0x1293`): `e8 fc fd ff ff` -> `90 90 90 90 90`. No new import, relocation
or segment; the `bypass_call` candidate is byte-identical whether the plan comes
from the hand-authored offline plan or from `scripts/demo_multiclass.build_plan`
with the registry entry.

## Guest observations

```bash
python3 /tmp/df01/run_cases.py --fixture /tmp/df01/fixture --out /tmp/df01/original.json
python3 /tmp/df01/run_cases.py --fixture /tmp/df01/fixture \
  --elf /tmp/df01/fixture/candidate.elf --out /tmp/df01/candidate.json
```

| case | original | candidate |
|---|---|---|
| `valid-0/1/5/31/punct` | exit 0, argv + LF on stdout | exit 0, argv + LF on stdout |
| `invalid-32/invalid-40/poc-64` | SIGABRT (-6), stderr `free(): double free detected in tcache 2` (plus qemu's own banner) | exit 0, argv + LF on stdout, empty stderr |

The candidate matches every `expected_candidate` entry; the original matches the
frozen `expected_original` (`SIGABRT` on invalid/poc). The qemu banner line in
the original stderr is host-emulation noise, not part of the criteria.

## Verdict

```bash
python -m pipeline.verify.verdict --fixture-dir fixtures/double-free-01 \
  --contract fixtures/double-free-01/contract.json \
  --cases fixtures/double-free-01/cases/cases.json \
  --observations docs/plan/evidence/local-2026-12-12/double-free-01/observations-candidate.json \
  --manifest var/double-free-01/artifacts/edit-manifest.json \
  --original-elf fixtures/double-free-01/vuln.elf \
  --candidate-elf var/double-free-01/artifacts/candidate.elf \
  --out docs/plan/evidence/local-2026-12-12/double-free-01/verdict.json \
  --now 2026-12-12T13:00:00Z
```

**`verified_against_stated_criteria`** (`verdict_sha256` =
`d53cb92fd169a0c1ea5167ba1fe30411d59c84f42e5f53f4725abd22061864da`):

| criterion | required | status |
|---|---|---|
| V0-identity | yes | pass |
| V1-structure | yes | pass |
| V2-valid-behaviour | yes | pass |
| V3-invalid-response | yes | pass |
| V4-static-certificate | yes | pass |
| V5-reapply | no | not_run (no replay artifact supplied) |

Coverage: 8/8 cases run; `V5-reapply` unmeasured by design.

## Formal guard certificate

```bash
python scripts/formal_verify.py --out docs/plan/evidence/local-2026-12-12/double-free-01/formal-registry
```

The registry run proves 7/7 certificates (`formal-registry/summary.md`), with
`double-free-01` at **proved / construction** (certificate
`5918ab60bf6c9c89e6be175c2f735f9c357ffd66c02e493c99f22b734afe2c75`, checks
`primitive_is_bypass_call` and `call_site_identified`). A direct
`prove_pseudo_plan` call with the fixture documents and a synthetic registry
entry yields the same certificate (`formal-double-free-certificate.json`), so
the certificate follows the fixture bytes and metadata, not the registry shape.
The proof is construction-level for `bypass_call`; it is not whole-binary
equivalence.

The acceptance layout also expects canonical `original.json` / `candidate.json`
copies in this directory; they were refreshed from the final guest observations
after the fixture layout was frozen, so their hashes equal the two
`observations-*.json` files above (`bc599680…` original, `36b79e43…`
candidate). A 12:49Z `summary.json` snapshot that hashed the earlier 12:47Z
copies is superseded — regenerate the acceptance summary after the last
integration change.

## Integration state observed during this run

The Lead integrated concurrently: `fixtures/registry.json` gained the
`double-free-01` row, `pipeline/analyze/detect.py` gained
`"double-free": "CWE-415"`, `scripts/evaluate_suite.py` gained the local
verdict row, and `tests/fixture/test_multiclass_build.py` now expects the
registry row. `pipeline.analyze --fixture-dir fixtures/double-free-01` now
emits a `confirmed_by_analysis` FindingV2 at `0x40128f` (`call free@plt`).

Remaining integration points are listed in `.team/415-report.md` under
"integration backlog" (app class catalog + app test count, analysis/demo
parametrised fixture lists, docs tables).

## Scope limitation

The verdict is scoped to the frozen ContractV2 and CaseSetV1 of this fixture and
this guest. It does not prove whole-program correctness, does not add this
fixture to the CI guest matrix (workflow permissions are out of scope), and does
not cover argv inputs longer than the 64-byte corpus (the allocation is 128
bytes).
