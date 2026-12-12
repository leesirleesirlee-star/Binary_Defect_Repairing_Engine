# Binary Defect Repairing Engine

**One contract, one repair primitive, one evidence chain per defect class.**

This repository is a clean redesign of the BinaryRepair project. It repairs a
known defect in a Linux x86-64 ELF without original source, using a repair plan
that a human reviews **before** any patch is applied. A deterministic verifier
compares the original and the candidate against a frozen, human-reviewed
contract and regression corpus, and reports `verified_against_stated_criteria`,
`rejected`, `unverified` or `unsupported`.

The current build covers **seven defect classes**: CWE-121 stack buffer
overflow (the signed reference fixture), CWE-122 heap buffer overflow, CWE-125
buffer over-read, CWE-415 double free (local cross-compiled fixture), CWE-476
NULL pointer dereference, CWE-416 use-after-free and CWE-134 format string
(the additive multi-class increment). Class identity is
frozen data, not a code path; see
[`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md).

The model never writes the contract and never decides the verdict. That
separation is the point of the redesign.

> **Multi-class status (2026-12-12):** the guard DSL (ADR 0007) is wired and the
> `guest-evidence` CI workflow runs the four new classes on a disposable Linux
> guest. The first run (2026-12-11) returned two
> `verified_against_stated_criteria` (CWE-122 heap, CWE-134 format string) and
> two `rejected` on V2 (CWE-476 NULL deref, CWE-416 use-after-free). The rejection
> was traced to the fixture originals (issue #104: an unconditional `[arg+31]`
> read, plus a missing stack-buffer allocation in null-deref), not to the repair
> primitives; fixture revision 2 fixes the originals and **all four** now return
> `verified_against_stated_criteria` (CI guest). Evidence:
> [`docs/plan/evidence/G5-RECORD.md`](docs/plan/evidence/G5-RECORD.md). A first
> **live** model-authored guard run (3/3 schema-valid `FixPlanV3`, real provider)
> is guest-verified for `null-deref-01`: see
> [`docs/plan/evidence/G5-LIVE-AI.md`](docs/plan/evidence/G5-LIVE-AI.md). The
> first **autonomous** end-to-end run (captured crash → localised call site →
> derived roles → live model-authored guard → guest verdict) is recorded in
> [`docs/plan/evidence/G5-AUTO-LIVE.md`](docs/plan/evidence/G5-AUTO-LIVE.md), and
> the sixth class (CWE-125 over-read) is guest-verified in
> [`docs/plan/evidence/G5-OVER-READ.md`](docs/plan/evidence/G5-OVER-READ.md).
> Coverage boundaries — which CWE families this engine can and cannot honestly
> repair — are in [`docs/plan/14-coverage-matrix.md`](docs/plan/14-coverage-matrix.md).
> The requirement→evidence logic chain and the acceptance evaluation are in
> [`docs/plan/16-requirement-evidence-chain.md`](docs/plan/16-requirement-evidence-chain.md)
> and [`docs/evaluation/2026-12-14-evaluation.md`](docs/evaluation/2026-12-14-evaluation.md);
> the bounded SMT guard scheme is [`docs/verification/formal-guard.md`](docs/verification/formal-guard.md).
> The signed single-class chain below is unchanged.
>
> **2026-12-14 local acceptance (2026-12-12):** the five schema-2 fixtures were
> re-run in the local Lima guest and verified (V0–V4 pass; V5 `not_run`), and
> `stack-overflow-01` replays its signed G3 record. Scope is seven controlled
> fixtures only; Huawei assets/business scenarios, real-CVE benchmark, 1900+,
> CI/Valgrind and whole-program equivalence are removed from the 12/14 scope and
> not claimed. Evidence: [`docs/plan/evidence/local-2026-12-12/summary.md`](docs/plan/evidence/local-2026-12-12/summary.md);
> scope: [`docs/plan/19-local-acceptance-2026-12-12.md`](docs/plan/19-local-acceptance-2026-12-12.md).

> **Status (2026-11-24):** **G0-G4 are signed**; tags `g0-bootstrap`, `fixture-v1`,
> `audit-v1`, `candidate-v1` and **`v0.1.0`**. The console delivers the frozen
> fixture end to end and renders the persisted verdict. The verdict is scoped to the
> frozen contract and corpus: **it is not a proof of whole-program correctness or
> security.** The additive **G4.1 live AI chain** is merged; its demo evidence is
> **M2's macOS full-flow run**, with the WSL2 live-guest leg `not_run` — a documented
> limitation, not a claim. It does not change this record.
>
> - **G1** — frozen x86-64 fixture, 9-case corpus, contract, original guest
>   observations: [`docs/plan/evidence/G1-RECORD.md`](docs/plan/evidence/G1-RECORD.md).
> - **G2** — three `deepseek-v4-pro` runs on the fixed prompt, rubric scores
>   (M1 99 / M5 100 on the selected plan), decision **`proceed`**:
>   [`docs/plan/evidence/G2-RECORD.md`](docs/plan/evidence/G2-RECORD.md),
>   [`docs/audit/2026-11-21-audit-01.md`](docs/audit/2026-11-21-audit-01.md).
> - **G3** — candidate `c010c006…` produced from the approved plan by the apply CLI;
>   the V0–V5 verifier returned **`verified_against_stated_criteria`** on the guest
>   observations (9/9 cases, canonical verdict hash `51f29be5…`), reproduced
>   independently: [`docs/plan/evidence/G3-RECORD.md`](docs/plan/evidence/G3-RECORD.md),
>   [evidence bundle](docs/plan/evidence/g3/). The guest runtime was a fresh-boot
>   WSL2 VM; strict disposable-guest isolation is recorded as an open limitation.
> - **G4** — the minimal chat-first console (`#56`), the AI-hosted chat with an
>   honest mode badge (`#73`), the runner with the G2 decision gate and the export
>   bundle (`#57`/`#75`) are merged; the end-to-end demo on the frozen fixture
>   returns `verified_against_stated_criteria` with the live journal panels.
>   Signed record and evidence: [`docs/plan/evidence/G4-RECORD.md`](docs/plan/evidence/G4-RECORD.md);
>   walkthrough: [`docs/gui/g4-walkthrough.md`](docs/gui/g4-walkthrough.md). The
>   runner consumes M3's guest observations and never fabricates a verdict.

## Read first

- [`START-HERE.md`](START-HERE.md) - onboarding for a person or agent opening this folder.
- [`AGENTS.md`](AGENTS.md) - binding rules, safety boundaries, module ownership.
- [`docs/plan/00-mvp2-roadmap.md`](docs/plan/00-mvp2-roadmap.md) - the signed MVP2 scope and gates.
- [`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md) - the multi-class scope, class matrix and G5.
- [`docs/interfaces/multiclass-v2.md`](docs/interfaces/multiclass-v2.md) - class ids and V2 document/CLI contracts.
- [`docs/plan/03-fixture-and-ai-audit-spec.md`](docs/plan/03-fixture-and-ai-audit-spec.md) - fixture, PoC, audit rubric.
- [`docs/gui/conversation-console-plan.md`](docs/gui/conversation-console-plan.md) - the G4 console design (Revision 2.2).
- [`docs/interfaces/gui-events-v1.md`](docs/interfaces/gui-events-v1.md) - runner-to-GUI event contract.
- [`docs/MIGRATION.md`](docs/MIGRATION.md) - what to import from the archive and what not to.

## GUI entry point (fixed URL)

The browser console always opens at **<http://127.0.0.1:8124/welcome>** (archive
at `/ui/`, conversation at `/ui/chat/`). The reference v1.2.2 GUI runs beside it
on <http://127.0.0.1:8125/> and is reachable from the console's「旧版界面」entry
(`/legacy`); the reference GUI links back to the new console.

Double-click `打开GUI.command` (or run `./scripts/open-gui.sh`). The launcher
checks both servers, starts whichever is missing, and opens the fixed URL in the
default browser. Set `BINARYREPAIR_NO_BROWSER=1` to skip opening the page.

## Demo modes

- **Signed replay (default, offline).** The console replays the signed G2 audit,
  applies the frozen plan and verifies against M3's recorded guest observations.
  No key, no WSL2, no network; this is the G4 acceptance path.
- **Live AI chain (G4.1, additive).** A live three-run audit in the API host
  (provider key only in the child environment), a human choice among the three
  plans, then the same deterministic repair and verifier; the WSL2 live-guest
  check is optional and runs only with the toggle on. Demo evidence: **M2's
  macOS full-flow run** (live audit 3/3, plan selection, repair, verify/export
  with the live guest off). The **live-guest leg is `not_run`** because macOS
  cannot host the driver — a documented limitation, not a claim. See
  [`docs/plan/evidence/G4.1-DEMO.md`](docs/plan/evidence/G4.1-DEMO.md) for the
  evidence, the script and the fallbacks.

## The flow

```text
original ELF + PoC + defect text
        │
        v
[1] contract + corpus (M1/M3, frozen before the AI)          G1 signed
        │
        v
[2] disassembly (M4, deterministic)
        │
        v
[3] AI fix plan (M4, model) ──> [4] human review (G2 hard gate)   G2 signed: proceed
                                      │ approved
                                      v
                          [5] binary patch (M5) ──> candidate ELF   in progress
                                      │
                                      v
                          [6] guest runs original vs candidate (M3)
                                      │
                                      v
                          [7] verdict (M3 verifier) ──> [8] conversation console (M2)
```

Step [8] is a minimal chat-first console: an AI assistant hosts the conversation,
the backend runner walks the roadmap path, and the right-side panels show the
live run monitor and event journal.

## Repository layout

```text
app/                  FastAPI + the conversation console (api.py, journal.py, static/ui/)
fixtures/             five defect fixtures + registry.json + _builder/ (toolchain-free builds)
guest/                isolated runner; the only place a binary executes
pipeline/analyze/     ELF facts, disassembly view, class-aware finding (detect.py)
pipeline/ai/          provider transport, prompt v1/v2/v3
pipeline/audit/       three-run audit harness and report
pipeline/repair/      cave finder, asm64 encoder, repair primitives (stubs.py), apply_plan.py
pipeline/verify/      deterministic checks, class certificates (multiclass.py), verdict writer
prompts/              versioned prompt templates (no source material)
schemas/              ContractV1/V2, FixPlanV1/V2/V3, EditManifestV1/V2, FindingV1/V2/V3, ...
scripts/              repository checks, the task runner and demo_multiclass.py
docs/plan/            the current plan, ownership and GitHub rules
docs/adr/             architecture decision records (0001-0007)
docs/interfaces/      frozen handoff contracts between seats
docs/archive/         curated v1.2.2 documents, read-only reference
var/                  runtime artifacts (gitignored; never committed)
```

Every path belongs to exactly one module in [`modules.json`](modules.json). A PR
must carry exactly one `module:<id>` label and must not change files outside that
module.

## Checks

```bash
python -m pip install -r requirements.txt
ruff check .
python -m pytest -q -m "not guest"
python scripts/check_modules.py --base origin/main
```

`guest` tests are excluded here. They run only in the disposable guest with the
frozen fixture; CI never executes an ELF.

Offline multi-class demo (no provider key, no guest, no execution):

```bash
python scripts/demo_multiclass.py
```

It runs analysis -> template plan -> apply -> verify for the four builder
fixtures and prints one row per class. Offline the expected verdict is
`unverified`: V0/V1 and the V4 static certificate pass, V2/V3 are `not_run`. The
dynamic leg runs on CI (`guest-evidence` workflow); after the issue #104 fixture
correction (revision 2) it records `verified_against_stated_criteria` for all
four classes (`docs/plan/evidence/G5-RECORD.md`).

## What this project does not claim

- Not general exploitability, not "the program is secure".
- Not whole-program correctness or a formal proof.
- Not coverage of stripped, real-world or client binaries.
- Not a production product.
- No class outside the five listed above is supported; an unknown class is
  refused as `unsupported`, never patched by a guess.
- All five multi-class fixtures have dynamic guest evidence on the frozen corpus
  (`verified_against_stated_criteria`); the first run was `rejected` for
  CWE-476/416 and led to fixture revision 2 (issue #104), which is recorded
  alongside the rejected run. A static certificate is never a repair proof.
- The engine repairs call-site memory-safety classes (CWE-121/122/125/787/416/476/134);
  CWE-415 is primitive-ready but has no crashing fixture yet, CWE-190/908 are not
  repairable with the current primitives, and application-layer CWE Top-25
  categories are out of scope. See `docs/plan/14-coverage-matrix.md`; no
  unsupported class is claimed as fixed.
- The multi-class fixtures are builder-injected assembly over a frozen gcc-built
  ELF skeleton, not independent C builds; the provenance tradeoff is recorded in
  [`docs/adr/0005-multi-class-repair.md`](docs/adr/0005-multi-class-repair.md).

The full limitations live in [`docs/plan/00-mvp2-roadmap.md`](docs/plan/00-mvp2-roadmap.md)
and [`docs/plan/07-multi-class.md`](docs/plan/07-multi-class.md) and are repeated
next to every verdict.

## Archive

The accepted v1.2.2 project is kept at
<https://github.com/leesirleesirlee-star/Binary_Repair>. It is read-only
reference: its evidence, tags and verdicts do not apply to this repository.

## License

MIT. See [`LICENSE`](LICENSE).
