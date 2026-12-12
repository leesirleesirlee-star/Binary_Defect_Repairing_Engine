# G5 — CWE-125 over-read fixture and guest verdict (2026-12-12)

**Status:** dynamic evidence record for the sixth multi-class fixture.
**Fixture:** `fixtures/over-read-01` (CWE-125 buffer-over-read, revision 1).
**Scope:** additive; it does not reopen G0–G4 and does not change the five
existing fixtures, their contracts, corpora or verdict vocabulary.

## 1. The defect and the repair

`handle` maps three anonymous pages, marks the third `PROT_NONE` as a guard
page, reads at most 32 bytes from stdin into a buffer placed at the end of the
second page (no NUL terminator is written), then calls `puts(buf)`.

- valid stdin (0..31 bytes): the zero-filled page leaves a NUL after the bytes,
  so `puts` prints the input and the process exits 0;
- invalid stdin (32 or 64 non-NUL bytes): `puts` reads past the 32-byte buffer
  into the guard page → the original takes `SIGSEGV`.

Repair: a model-authored DSL template guard at the `puts@plt` call site
(`0x40145e`) scans for a NUL inside the 32-byte capacity with a bounded loop:
on success it tail-jumps to `puts`, otherwise it writes the contract message to
fd 2 and exits 1. The engine compiles the guard with `pipeline.repair.dsl`;
the generic V4 certificate applies (primitive `dsl_site_guard`).

The plan is a **human template**, not a live AI proposal: it is labelled
`human-authored-template` in the manifest and exists so the class can be
exercised without a provider key. The live AI path for this class is the same
`FixPlanV3` route demonstrated for `null-deref-01` in `G5-LIVE-AI.md`.

## 2. Frozen inputs

| Item | SHA-256 |
|---|---|
| `vuln.elf` | `5e1429b2fbb894e458802a929a78857006ffc35cb3c1891149d35bb72e5edf1a` |
| `contract.json` | (see the committed file) |
| `cases/cases.json` | `c9cae3670a68c5bf1414435d611c2747f6897ee8e609c80803443ba2baee8b93` |

Defect site: `0x40145e`, bytes `e80dfcffff`, target `puts@plt` (`0x401070`).
Candidate SHA-256: `fe8ca73a91ad9117f6462c84d9331cf59e48f33e37594f74361c954d9a0ed816`.

## 3. Guest evidence

Environment: Lima Ubuntu 24.04 aarch64 VM, x86-64 target executed through
`qemu-x86_64` 8.2.2 binfmt (the analysis host is aarch64; a native x86-64 rerun
is recommended before quoting this as canonical). `ulimit -c 0` avoids a
qemu-user core-dump stall on the crash cases.

Commands (inside the guest):

```bash
python3 guest/run_cases.py --fixture fixtures/over-read-01 --timeout 10 --out original.json
python3 guest/run_cases.py --fixture fixtures/over-read-01 \
  --elf candidate.elf --timeout 10 --out candidate.json
```

Host verifier (deterministic, reads bytes only):

```bash
python -m pipeline.verify.verdict --fixture-dir fixtures/over-read-01 \
  --contract fixtures/over-read-01/contract.json \
  --cases fixtures/over-read-01/cases/cases.json \
  --observations guest/candidate.json --manifest edit-manifest.json \
  --original-elf fixtures/over-read-01/vuln.elf --candidate-elf candidate.elf \
  --out guest/verdict.json
```

Observed:

- Original check: `observed_original` / `all_cases_match`.
- Candidate: **`verified_against_stated_criteria`**; V0/V1/V2/V3/V4 pass,
  V5 `not_run`; verdict file sha256 `585dfc93…`.

Artifacts: `docs/plan/evidence/over-read-2026-12-12/` (`candidate.elf`,
`edit-manifest.json`, `template-guard.json`, `guest/*`).

## 4. Boundaries and follow-ups

- One class, one site; the verdict is scoped to the frozen ContractV2 and
  CaseSetV1, never a whole-program correctness claim.
- The guest is emulated x86-64 on aarch64 (native CI rerun recommended). Adding
  this fixture to the `guest-evidence` CI matrix requires a workflow file change
  (the current OAuth token lacks the `workflow` scope); the owner can add the
  matrix entry with a workflow-scoped token.
- The repair guard is a human template for this record; the live-AI evidence for
  the DSL route is in `G5-LIVE-AI.md` (CWE-476). A live-AI over-read run is a
  follow-up, not a claim in this record.
- CWE-415/190/908 are not covered here; see `docs/plan/14-coverage-matrix.md`.

## 5. Live model-authored variant (2026-12-12)

A second run replaced the human template with a **live** DeepSeek-compatible model
call (`deepseek-flash`): the model authored its own guard for the same site, the
engine compiled it to candidate `a5ecfd66d9eb5eda…` (different from this record's
template candidate `fe8ca73a…`), and the guest returned
`verified_against_stated_criteria` with V0–V5 pass. Record and artifacts:
`G5-LIVE-OVER-READ.md`, `live-over-read-2026-12-12/`. That is the second class
with a live model-authored, guest-verified guard.
