# Binary Defect Repairing Engine

> **CURRENT STATE UPDATE — 2026-12-19 (authoritative over the dated 2026-12-15 status below).**
> Main is dff3cf90c59b183649ccfae55c1ff0dbe14b0a93 (merged #372/#394/#389/#362/#387/#381/#383). P0 remains OPEN; D1-D4 countersigned by M1 for the current non-production P0 scope (D4 comment 7848007416; #275 CLOSED completed); R1 remains OPEN as an accepted production residual for this non-production scope only; #355 remains P0-blocking; production sandbox NOT_CONFIRMED; production Verified/Release blocked; Release NOT_REQUESTED. The 2026-12-19 execution supplement [Plan 44](docs/plan/44-p0-p1-p2-final-execution-plan-2026-12-19.md) is the DRAFT P0/P1/P2 execution plan with official P0-0..P0-10 / P1-1..P1-8 / P2-1..P2-5 numbering and M2 status map (pending M1/M3 review; not a charter amendment). Current acceptance evidence: [P0 reconciliation](docs/acceptance/p0-final-acceptance-2026-12-18/23-p0-full-clearance-reconciliation.md) and [M1 decision records](docs/acceptance/p0-final-acceptance-2026-12-18/30-m1-decision-records-2026-12-18.md); evidence denominators remain [plan/35](docs/plan/35-evidence-ledger.md). The dated status below is retained as history; re-check GitHub for live PR heads/CI/approvals and do not inherit old-head CI/approvals.
>
**Status — 2026-12-15. Audit baseline: `bc03639`; plan/34 and the WS1 evidence ledger are merged. Current evidence denominators and canonical paths are in [plan/35](docs/plan/35-evidence-ledger.md).**

This repository is a research prototype for repairing known memory-safety
defects in Linux x86-64 ELF binaries without original source. The verifier,
not the model, writes the verdict. The active direction is **open strategy
authoring** (S1): a model authors a declarative Strategy Artifact, a
deterministic engine compiles it, an independent compliance checker re-derives
the edit from the frozen contract and binary, and a guest plus frozen case
oracle decides behaviour.

The repository is **mid-migration**. It still contains the earlier frozen
fixture baseline and the closed three-mechanism path; those are valid evidence
for their scope but are not the current generality claim. Read
[`docs/plan/33-generality-progress-reset.md`](docs/plan/33-generality-progress-reset.md)
before making or reviewing any generality claim. (The audit's blocker register is
§2; G-01 records the broken legacy replay.)

On 2026-12-14 the project owner approved [plan/34 — Generality delivery plan](docs/plan/34-generality-delivery-plan.md): one general upload/task path with the S1 engine + independent compliance as the direct-patch core, a mandatory two-proof gate (behaviour oracle **and** independent compliance), Scribe-style recompilation as a second backend to evaluate, and the frozen seven fixtures as regression/demo only.

The current evidence ledger is [plan/35](docs/plan/35-evidence-ledger.md), backed by [`benchmark/b-line/summary/evidence-index.json`](benchmark/b-line/summary/evidence-index.json) and checked by `python scripts/check_evidence_index.py`. When a number conflicts, the ledger + index win over older summaries.

## Status at a glance

| Track | State on main | What it means |
|---|---|---|
| Signed G0–G4 + frozen seven-class baseline | Evidence preserved; legacy selection repaired here | Controlled fixtures; six local guest runs + a signed G3 replay. Historical delivery baseline, not overall acceptance. Static-only Juliet entries no longer leak into the repair replay; deeper acceptance redesign is in plan/33 |
| Closed-mechanism B-line generality | Gate accepted at **17/17** on the recorded runnable set | The selected 17 cases cover 5 CWE families; 10 of 17 are CWE-134. The manifest now has **19 supported / 25 unsupported** records |
| S1 open Strategy Artifact | **One** composed strategy on one case, behaviour verified + independently compliant | Proves a composition outside the closed enum can pass; does **not** prove autonomous discovery or transfer |
| S1.1 contract-aware injection + evidence integrity | 8 contracts revised; 7 earlier guard-live + 1 S1 candidate revalidated compliant + verified | Closes the contract/injection mismatch for 8 of 19 supported cases |
| S1.2 live discovery/reuse | Merged as `607945f` during cleanup | GUI live history-first reuse + prompted discovery; evidence is the same CWE-476 stderr case, so the 17/19/8 denominators do not change |
| Product/GUI repair path | Still mostly fixture/class lookup and closed mechanism menus; approved plan/34 unifies this path onto the S1 core | The main blocker to generality; see plan/33 §2 and plan/34 WS2 |

> **Do not describe the project as generally capable yet.** The verified results
> are scoped to fixed contracts, fixed defect sites and a small corpus. S1/S1.1
> are the current direction, not a finished general engine.

## Read first

1. **[Generality delivery plan](docs/plan/34-generality-delivery-plan.md)** — approved architecture, two-proof gate, S1 core, Scribe second backend and workstreams.
2. **[Evidence ledger](docs/plan/35-evidence-ledger.md)** — canonical evidence paths, current denominators, allowed/forbidden claim wording and checksum status.
3. **[Generality progress reset and cleanup register](docs/plan/33-generality-progress-reset.md)** — historical blocker register and cleanup record; its numbers are superseded by plan/35.
4. **[Open Strategy Evolution](docs/plan/31-open-strategy-evolution.md)** — active S1/S1.1/S1.2 direction.
5. **[Independent verification red line](docs/plan/32-independent-verification-redline.md)** — binding for every edit channel.
6. **[AGENTS.md](AGENTS.md)** — repository rules for people and coding agents.
7. **[Documentation map](docs/README.md)** — current authority vs historical baseline vs archive.
8. **[FINAL-2026-12-14.md](docs/FINAL-2026-12-14.md)** — the morning local delivery record; historical snapshot, not the current generality report.

## What is proven, and what is not

**Proven within its stated scope**

- The seven controlled fixtures have local/replay evidence and the original
  signed G0–G4 chain is intact. The formal result is guard-level, not
  whole-program equivalence; V5 is `not_run` for the six local guest runs.
- On the recorded B-line runnable set, the closed `guard` / `skip` / `replace`
  baseline has a 17/17 gate-accepted result (updated evidence is the **nested**
  `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/`
  directory).
- Under the revised S1.1 contracts, eight candidates — seven guard-live plus the
  S1 stderr composition — are behaviour-verified and independently compliant.
- S1.2 now wires the open path into the GUI live flow (history reuse → legacy
  baseline → prompted strategy discovery), with evidence in
  `benchmark/b-line/summary/2026-12-14-s12-live/`. It remains the same single
  CWE-476 stderr case; it does not add a new gate denominator.
- The verifier remains the only verdict writer; missing checks stay `not_run`
  or `unverified`; the independent red line is enforced in the S1 checker and
  its negative tests.

**Not proven**

- General repair on arbitrary ELF files, or on classes/sites outside the small
  frozen corpus. `README`/product code still refuses arbitrary patching by
  SHA-256 allow-list.
- A current aggregate result for all 19 supported B-line records. The gate
  covers 17; the two CWE-476 probes were added after it. Independent
  compliance covers 8; the other 11 supported cases still rely on the earlier
  contract/verifier record.
- Autonomous discovery that the strategy space is insufficient, transfer of a
  learned strategy across cases/classes, blind localisation, sealed-holdout
  statistical validity, commercial cost/SLA, or whole-program security.
- Any “19/19”, “general”, “effective on real binaries” or “self-evolving”
  claim beyond the exact wording in plan/33.

## What blocks generality

The short list; evidence and required changes are in
[plan/33 §2](docs/plan/33-generality-progress-reset.md#2-generality-and-effectiveness-blockers):

- the front door and acceptance story are still the frozen seven-fixture baseline;
- the product intake is a hash/class lookup plus hardcoded per-class primitives;
- the open Strategy Artifact engine and independent compliance are benchmark
  sidecars, not the product or acceptance path;
- “verified” has two meanings (legacy V0–V5 vs case oracle + compliance) and only
  8/19 cases have the latter;
- evidence denominators have drifted (17 gate vs 19 supported; a stale top-level
  universality summary vs the updated nested copy);
- the closed three-mechanism/four-reject-mode menu and bounded V4 shape matchers
  still constrain authoring/verification;
- effectiveness is a selected, class-skewed 17-case result with no blind
  localisation or sealed holdout.

## Repository layout

```text
README.md, START-HERE.md, AGENTS.md   front door, onboarding, binding rules
docs/plan/33-generality-progress-reset.md   current state + cleanup register
docs/plan/34-generality-delivery-plan.md    approved delivery plan (one path, S1 core, two proofs)
docs/plan/31-open-strategy-evolution.md     active S1 direction
docs/plan/32-independent-verification-redline.md   binding verification rule
docs/FINAL-2026-12-14.md               morning local acceptance (historical)
docs/README.md                         documentation authority map

app/                                   FastAPI product console; still fixture/class-coupled
pipeline/                              legacy baseline pipeline, verifier, repair primitives
benchmark/b-line/                      B-line corpus, S1 strategy_engine.py, contract_compliance.py, evidence
fixtures/                              frozen seven-class regression fixtures + two static-only fixtures
guest/                                 guest execution and observation
schemas/                               contracts, plans, manifests, verdict schemas
scripts/                               acceptance/demo helpers and live drivers
tests/                                 host and cloud tests (not all run in ci.yml)
docs/plan/evidence/                    frozen G0–G5 and local evidence
docs/archive/                          read-only stub; v1.2.2 lives in the separate archive repo
```

## Checks and acceptance today

Host-side checks:

```bash
python -m pip install -r requirements.txt
ruff check .
python -m pytest -q -m "not guest"
```

`ci.yml` runs ruff and the host tests on PR/main. This includes the S1/S1.1
unit/compliance tests, but it does not execute an ELF and does not rebuild the
B-line gate.

The frozen local replay is **legacy baseline only**, not current general
acceptance. At the audited commit it was broken by registry drift: the two
`static_only` Juliet entries leaked into the default fixture set, so
`demo_multiclass.py` exited 2 and `formal_verify.py` exited 1 with a `TypeError`.
This cleanup fixes that selection in `accept_local.py`, `demo_multiclass.py` and
`formal_verify.py`; `formal_verify.py` now exits 0 with 7/7 guard-level
certificates and the two analysis-only entries are listed as not applicable.
The acceptance is still legacy: `--skip-guest` can exit 0 as PASS, the default
output directory still targets committed evidence, and a full run needs
POSIX/Lima. See [plan/33](docs/plan/33-generality-progress-reset.md) G-01/G-13.
The historical commands remain documented for reproduction only:

```bash
python scripts/accept_local.py --all
```

Its intended seven-class matrix covers the old controlled fixtures and writes a
dated evidence directory; it must be demoted and its PASS/output semantics fixed
before anyone calls it a gate again. The separate cloud/guest workflows
(`cloud-acceptance.yml`, `guest-evidence.yml`) likewise target legacy fixtures.
A unified general acceptance surface is the next P0 task in plan/34 WS2–WS3.

## Historical baseline and archive

- The signed G0–G4 chain, the seven-class increment and the morning local
  acceptance are consolidated in [`docs/FINAL-2026-12-14.md`](docs/FINAL-2026-12-14.md),
  now explicitly marked historical. It is not the current generality report.
- The previous project, v1.2.2, is the read-only archive at
  <https://github.com/leesirleesirlee-star/Binary_Repair>. Its evidence and
  verdicts do not apply here.

## License

MIT. See [`LICENSE`](LICENSE).
