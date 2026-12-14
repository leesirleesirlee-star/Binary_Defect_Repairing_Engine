# Forward roadmap: autonomous binary repair (no human in the loop)

> **HISTORICAL roadmap.** The current direction and evidence ladder are in
> [31 — Open Strategy Evolution](31-open-strategy-evolution.md); current state
> and blockers are in [33](33-generality-progress-reset.md).

**Status:** proposed — direction corrected 2026-12-06. Owner: M1.
**Supersedes:** the earlier "frozen contract / frozen roles / frozen defect site"
framing. The engine must repair autonomously; the human is not a step in the
pipeline.

## 0. Corrected goal

The only inputs are three files:

- one **binary** (Linux x86-64 ELF);
- **correct cases** — inputs that must keep working after the repair;
- **failing cases** — inputs that trigger the defect and must stop crashing.

Nothing else is provided by a human. The contract, the role binding, the defect
site and the guard are all derived or authored by the system, not written by a
person. This is the project's original brief, taken literally.

## 1. The autonomous pipeline

```text
binary + correct cases + failing cases
        │
        v
[1] localise the defect      run failing cases on the guest; map the crash to
        │                    the defect call site (no frozen manifest)
        v
[2] derive the role binding  read the calling convention at the site from the
        │                    disassembly -> destination / source / size
        v
[3] oracle = the cases       correct cases = valid behaviour, failing cases =
        │                    invalid behaviour (no prose contract)
        v
[4] AI authors the guard     the model reads disassembly + crash + cases and
        │                    writes the guard machine code (dsl-v1)
        v
[5] compile + patch          dsl.py + apply_guard_plan
        │
        v
[6] verify on the guest      candidate passes the correct cases and no longer
        │                    crashes on the failing cases
        v
[7] verdict                  test-driven: fail->pass + pass->pass
```

## 2. What is already built and reused

- guard DSL (`pipeline/repair/dsl.py`) — the model is the machine-code author;
- generic guard certificate (`pipeline/verify/dsl_cert.py`);
- `apply_guard_plan` (`pipeline/repair/apply_plan.py`) — FixPlanV3 + FindingV3
  -> candidate + `EditManifestV2`;
- `guest/run_cases.py` and the V0-V5 verifier.

These carry over unchanged. What changes is the *input layer*: the system now
produces what a human used to freeze.

## 3. What changes (the hard part we now do for real)

| Was (simplified) | Now (autonomous) |
|---|---|
| human freezes the defect site in the manifest | localise the site from the crash |
| human freezes roles in the manifest | derive roles from the calling convention |
| human writes a prose contract | the cases are the oracle |
| human reviews the guard | the certificate + the cases decide |

These four are the real "vulnerability analysis" the brief asks for, and they
are now first-class work, not postponed shortcuts.

## 4. Phases and ownership

| Phase | Task | Owner |
|---|---|---|
| A1 | Localise the defect from failing cases (crash -> site) | M4 analysis + M3 guest |
| A2 | Derive the role binding from the site's calling convention | M4 analysis |
| A3 | Make the verdict case-driven; drop the prose contract | M3 verify |
| A4 | Author the guard from disassembly + crash + cases | M4 ai |
| A5 | End-to-end autonomous integration (one command) | M1 infra |
| A6 | Evaluate on real CVEs (CI Linux runner, small subset) | M1 + M3 |

A1 is the critical path: it is the only step that turns a raw crash into a
patch site without a frozen manifest.

## 5. Risks

| Risk | Mitigation |
|---|---|
| Localisation points at the wrong instruction | crash PC + dynamic trace + human-free cross-check against the patched binary |
| Test overfitting (patch passes the cases but is wrong) | generic certificate constrains the patch shape; more cases |
| Crash does not map to a single call site | refuse as `unsupported`, never guess |

## 6. Explicitly removed

- frozen roles in the fixture manifest;
- frozen defect site in the fixture manifest;
- a human-written prose contract;
- a human guard-review gate.

They were scaffolding that lowered the difficulty. The autonomous pipeline
replaces them with derived metadata and a test oracle.
