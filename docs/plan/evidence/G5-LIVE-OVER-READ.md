# G5 — Live model-authored CWE-125 over-read guard, guest-verified (2026-12-12)

**Status:** second live model-authored repair instance; supports the "AI authors
machine code" differentiator on a second defect class.
**Fixture:** `fixtures/over-read-01` (CWE-125, revision 1; 32-byte buffer at a
page boundary, `puts` over-read into a `PROT_NONE` guard page).

## 1. Run

```bash
python scripts/run_auto.py \
  --fixture fixtures/over-read-01 \
  --crash-context docs/plan/evidence/auto-localise-2026-12-12/over-read-01.json \
  --planner live --verify guest
```

The captured crash (`SIGSEGV`, crash PC in libc) is localised to the `puts@plt`
call at `0x40145e` (frozen site, exact); the calling-convention role derivation
yields `{destination: rdi}`; a **live** DeepSeek-compatible model call
(`deepseek-flash`) authors the `FixPlanV3` guard; the engine compiles it and the
Lima guest runs original + candidate on the frozen corpus.

## 2. Result

| Item | Value |
|---|---|
| Model / prompt | live `deepseek-flash`; prompt SHA-256 `3d03b4d84a4a…` |
| Plan SHA-256 | `900383d37c3298…` |
| Candidate SHA-256 | `a5ecfd66d9eb5eda…` (fixture unchanged; reapply equal) |
| Static criteria | V0/V1/V4/V5 pass; V2/V3 `not_run` (host) |
| Guest criteria | **V0–V5 all pass** |
| Guest verdict | **`verified_against_stated_criteria`** |
| Verdict SHA-256 | `125428be91ab80…` |

Artifacts: `docs/plan/evidence/live-over-read-2026-12-12/`.

## 3. Why this matters for the differentiator claims

- It is a second class where the model authored the guard itself (not a human
  template), compiled by the deterministic encoder and judged by the verifier.
- The candidate differs from the human-template over-read candidate
  (`fe8ca73a…`), so this is not a replay of the template.
- Limits: one site/class sample; the guest is a Lima aarch64 VM running the
  x86-64 target via `qemu-user`; the verdict is scoped to the frozen
  ContractV2 + CaseSetV1. Not a whole-program proof.
