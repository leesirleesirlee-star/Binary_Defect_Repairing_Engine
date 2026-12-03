# Team assignments after G5 (static)

**Status:** planning note, 2026-12-03. Owner: M1.
**Baseline:** branch `feat/integration/multiclass-2026-12-03`, commit `064f0cf`,
G5 static record in `docs/plan/evidence/G5-RECORD.md`.
**Rule:** one owner per module and per task; a task is done only with a command,
an artifact and a hash. `not_run` is reported, never hidden.

## 1. Where we are

- Five defect classes are wired through the same chain; four have static
  evidence only and their verdict is `unverified`.
- The console can run a schema-2 task with a human-authored template plan; the
  audit stage records `template_plan_no_ai_audit`.
- `659 passed, 1 skipped` on the host suite; the 2 failures are Windows-only
  environment limitations that the Linux CI does not have.
- Nothing is pushed and no PR exists. No guest observation exists.

## 2. Closure tasks (must finish before any C-phase work)

| ID | Owner | Task | Deliverable | Acceptance |
|---|---|---|---|---|
| W1-1 | M1 | Push the branch and open the integration PR | PR with `module:integration`, CI green, G5 record linked | `ci / test` and `ci / modules` green; CI run is Linux |
| W1-2 | M1 | Re-sign G5 after the merge | `G5-RECORD.md` with the merge commit and the PR link | record contains commit, commands, outputs |
| W1-3 | M3 | Run the guest evidence runbook on a Linux host | `observations-original.json` and `observations-candidate.json` for four classes | each class has a real verdict; `not_run` disappears or is explained |
| W1-4 | M3 | Review the four corpora against the observed behaviour | short report: expected vs observed per case | no corpus edit without a new fixture version |
| W1-5 | M5 | Review the four primitive implementations and their limits | `docs/repair/primitives.md` with byte layouts and limits | each primitive has a static certificate test and a stated limitation |
| W1-6 | M4 | Audit readiness for the five classes | a checklist: provider key, network, model id, prompt v2 hash, three-run plan | a dry run with the mock provider passes; the live run stays `not_run` until a key exists |
| W1-7 | M2 | Console walkthrough of a schema-2 task | screenshots + `docs/gui/g5-walkthrough.md` | create -> select template plan -> approve -> decide -> start -> verdict shown; no success label |

**Critical path:** W1-1 (push/PR) -> W1-3 (guest). Everything else can run in
parallel. W1-3 is the only task that can turn `unverified` into a real verdict,
and it needs a Linux machine.

### Guest evidence vs. AI audit (ownership note)

They are two different evidence questions and neither blocks the other:

- **Guest evidence (W1-3, M3).** Runs `guest/run_cases.py` for the original and
  for the candidate on a Linux host. With the template plan the candidate proves
  that the fixture, the contract and the primitive realization behave as
  specified; it does **not** prove that an AI plan is usable. M4 is not needed
  for this run.
- **AI audit (W1-6, M4).** Produces a `FixPlanV2` per class with three
  independent runs, human scoring and a recorded decision. It needs a provider
  key and network, and it does not execute anything. Its output is a plan, not
  evidence of repair.
- **AI-plan candidate (M5 then M3).** Only if the research claim needs an
  AI-authored plan: M4 audit -> M5 `apply_plan` -> M3 guest run for that
  candidate. That is a second guest cycle, not a prerequisite for W1-3.

Recommended order: W1-3 with the template plan first (it validates the
fixtures and the primitive realizations), then W1-6 if a key is available, then
one more M3 guest run for the AI-plan candidate. If no key exists, W1-6 stays
`not_run` and the report says the AI-plan claim is not established.

## 3. C-phase preparation (only after W1-1 and W1-3 are scheduled)

The C phase is defined in `docs/plan/10-dsl-vision.md`. These tasks produce the
material for the team decision, not the final implementation.

| ID | Owner | Task | Deliverable | Acceptance |
|---|---|---|---|---|
| C0-1 | M1 | Decision record + DSL spec v0.1 | ADR 0006, `docs/interfaces/dsl-v1.md`, `FixPlanV3` schema draft | spec covers actions, predicates, limits, safety rules |
| C0-2 | M5 | DSL compiler and validator prototype | `pipeline/repair/dsl.py` + tests | compiles the four existing repairs to byte-identical or equivalent stubs; validator rejects out-of-whitelist programs |
| C0-3 | M3 | Generic certificate for composed guards | `pipeline/verify/multiclass.py` extension + tests | a composed stub passes V4; a wrong target/message/order fails |
| C0-4 | M4 | Prompt v3 and rubric extension | `prompts/fix-plan.v3.md`, provider validation, rubric dimension "predicate adequacy" | mock-provider run produces schema-valid DSL plans for four classes |
| C0-5 | M2 | Composition rendering | console card: action + checks + compiled stub disassembly | a reviewer can see what the model proposed and what the engine compiled |
| C0-6 | M5 | Parity test: DSL vs primitives | test matrix over four classes | same candidate bytes on disk or a documented, reviewed difference |
| C0-7 | M3 | Proof class fixture for composition | one new fixture that needs two checks (for example CWE-190 size clamp + copy bound) | fixture, contract, corpus frozen before the model is called |

**Budget estimate (person-days, rough):** M1 2, M5 5-6, M3 4-5, M4 3-4, M2 2-3.
The decision gate is C0-2 + C0-3: if the certificate cannot stay deterministic,
the DSL is not worth the risk and we stop at C′ (predicate composition) or stay
with primitives.

## 4. Definition of done for each task

1. The change is inside the owner's module paths.
2. The command and the observed output are recorded next to the artifact.
3. A test covers the positive case and at least one negative case.
4. No signed artifact is edited; a changed criterion is a new version and a new
   gate.
5. The claim states its scope; `not_run` stays `not_run`.

## 5. Risks

| Risk | Owner | Mitigation |
|---|---|---|
| No Linux host for W1-3 | M3 | keep `unverified`; the record already says so; do not simulate guest evidence |
| CI differs from the Windows host | M1 | CI is Ubuntu and excludes guest tests; the 2 Windows-only failures are documented |
| The C phase expands before the guest evidence exists | M1 | W1-3 is a prerequisite for any C-phase gate |
| Model-authored checks are plausible but wrong | M5/M4 | predicate whitelist, role binding from the finding, human review, guest evidence |
| Console template plan mistaken for an AI plan | M2 | provenance card + `template_plan_no_ai_audit` + export limitation |
