# G5 — First fully autonomous repair: crash → localised site → live model guard → guest verdict (2026-12-12)

**Status:** end-to-end autonomous demonstration for `null-deref-01` (CWE-476).
**Scope:** one class, one site; it combines the issue #100 localiser, the
#101 calling-convention role derivation and the #103 live guard-authoring path in
one command. It does not reopen G0–G4 and does not change any frozen fixture.

## 1. What runs

```bash
python scripts/run_auto.py \
  --fixture fixtures/null-deref-01 \
  --crash-context docs/plan/evidence/auto-localise-2026-12-12/null-deref-01.json \
  --planner live --verify guest
```

Steps, all deterministic except the single model call:

1. the captured guest crash is read (signal, registers, stack words);
2. `pipeline.analyze.localise.localise_crash` maps the stack return address
   `0x401437` to the call site `0x401432` and resolves `strcpy@plt` — the
   frozen manifest is **not** read for this step;
3. `pipeline.analyze.roles.derive_roles` derives `{destination: rdi, source: rsi}`
   from the SysV AMD64 calling convention;
4. `pipeline.ai.provider.run_plan(plan_schema_version=3)` makes **one live
   DeepSeek-compatible model call** which authors a `FixPlanV3` guard;
5. `pipeline.repair.apply_plan.apply_guard_plan` compiles the guard and writes
   the candidate + `EditManifestV2` (the frozen fixture is unchanged);
6. the disposable Lima guest runs the original and the candidate on the frozen
   corpus; `pipeline.verify.verdict` writes the verdict.

## 2. Result

| Item | Value |
|---|---|
| Crash | `SIGSEGV`, crash PC `0x2aaaab47d90f` (libc), stack base `0x2aaaab2ab9c8` |
| Localised call site | `0x401432` → `strcpy@plt` |
| Derived roles | `destination=rdi`, `source=rsi` |
| Planner | **live** (model `deepseek-flash`), prompt SHA-256 `f37e9078ba93…` |
| Plan SHA-256 | `53b845b62f95aecd…` |
| Candidate SHA-256 | `04115ddd8dfc8f6f…` (fixture unchanged) |
| Static criteria | V0/V1/V4 pass; V2/V3 `not_run` (host) |
| Guest criteria | **V0–V4 pass**, V5 `not_run` |
| Guest verdict | **`verified_against_stated_criteria`** |

Artifacts: `docs/plan/evidence/auto-live-2026-12-12/` (`auto-report.json`,
`plan.json`, `finding-v3.json`, `candidate.elf`, `edit-manifest.json`,
`guest/original.json`, `guest/candidate.json`, `guest/verdict.json`).

## 3. Boundaries

- The guest is the Lima Ubuntu 24.04 aarch64 VM, x86-64 target under
  `qemu-x86_64` 8.2.2 binfmt; a native x86-64 rerun is recommended before
  quoting this as canonical dynamic evidence.
- One class/site; the localiser refuses classes where the crash call site differs
  from the frozen repair site (for example `use-after-free-01`, whose crash is at
  the later `puts` use while the repair site is the earlier `release` call) —
  `run_auto` returns `unsupported` instead of guessing.
- The verdict is scoped to the frozen ContractV2 + CaseSetV1; the model's guard
  is untrusted display data until the verifier/guest decide.
- The single live call in this demo is one sample; the three-run live audit
  evidence is in `G5-LIVE-AI.md`.
## 4. V0–V5 and corpus binding (re-run on 2026-12-12, later)

The verifier was extended during the acceptance hardening so the autonomous demo
can produce the full required criterion set: V0 now also binds the frozen corpus
(when the caller supplies the raw `cases/cases.json` bytes), and run_auto
re-applies the same plan to give V5 its reapply artifact.

Re-runs (all with the Lima guest):

| run | planner | V0 | V1 | V2 | V3 | V4 | V5 | verdict |
|---|---|---|---|---|---|---|---|---|
| template | human template | pass | pass | pass | pass | pass | **pass** | `verified_against_stated_criteria` |
| live | `deepseek-flash` | pass | pass | pass | pass | pass | **pass** | `verified_against_stated_criteria` |

- Template artifacts: `docs/plan/evidence/auto-template-v5-2026-12-12/`
- Live artifacts: `docs/plan/evidence/auto-live-v5-2026-12-12/`
- Live run: candidate `04115ddd8dfc8f6f…`, reapply sha equal, guest verdict SHA-256
  `31d546239295980f…`, V2/V3/V5 all pass.
- The CI `guest-evidence` workflow still reports V5 `not_run` for its template
  fixtures (V5 is optional and the workflow does not supply a reapply artifact);
  that is stated next to the claim, never folded into it.
