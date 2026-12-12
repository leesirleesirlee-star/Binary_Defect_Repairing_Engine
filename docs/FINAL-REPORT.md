# Final report — AI-assisted binary vulnerability repair with an evidence chain (MVP2)

**Status:** final report for the MVP2 delivery. Gates G0–G4 are signed and `v0.1.0`
is tagged. On 2026-12-03 the verdict was reproduced independently and the
`EvidenceBundleV1` export schema was added.

**2026-12-14 acceptance scope:** the 14 December acceptance is local-only. The
Huawei-designated binaries/business scenarios, the real-CVE benchmark, the
1900+ scale claim, the CI-workflow (CWE-125 matrix / Valgrind) items and
whole-program formal equivalence are **removed from the 12/14 scope** and are
not claimed by it. The acceptance evidence is the local seven-class bundle in
`docs/plan/evidence/local-2026-12-12/`; the scope/deletion ledger is
`docs/plan/19-local-acceptance-2026-12-12.md`.

**2026-12-12 status (evening):** seven defect classes are wired (the multi-class
five plus CWE-125 and the locally built CWE-415 double-free fixture); the model authors machine code
directly (guard DSL, ADR 0007); the `guest-evidence` CI workflow runs the four
multi-class fixtures on a Linux runner, and the new over-read fixture plus the
live/autonomous runs were verified on the disposable Lima guest. The fully
autonomous chain (captured crash → localised call site → derived roles → live
model-authored guard → candidate → guest verdict) now runs as one command for
`null-deref-01`; see section 0.3 and `docs/plan/evidence/G5-AUTO-LIVE.md`.
Coverage boundaries (which CWE families this engine can and cannot honestly
repair) are in `docs/plan/14-coverage-matrix.md`. The first dynamic run (2026-12-11) produced two
`verified_against_stated_criteria` (CWE-122, CWE-134) and two `rejected` on V2
(CWE-476, CWE-416, issue #104). Triage proved the cause was in the two fixture
originals (an unconditional `[arg+31]` read; plus a missing stack-buffer
allocation in null-deref), not in the repair primitives. Fixture revision 2 fixes
the originals and the re-run now returns `verified_against_stated_criteria` for
**all four** classes (run `48956827901`). See `docs/plan/07-multi-class.md`,
`docs/plan/11-forward-roadmap.md` (autonomous repair direction),
`docs/verification-argument.md`, and `docs/plan/evidence/G5-RECORD.md`. The
multi-agent localisation experiment behind the architecture is documented in
`docs/plan/12-multiagent-localization.md` (revision 2 adds the rigor/evidence
pass); its class-by-class scope companion is
`docs/plan/13-generality-positioning.md`.

**Date:** 2026-12-03
**Sources:** `docs/plan/evidence/G1-RECORD.md`, `G2-RECORD.md`, `G3-RECORD.md`,
`G4-RECORD.md`, `docs/audit/`, and the tags `g0-bootstrap`, `fixture-v1`,
`audit-v1`, `candidate-v1`, `v0.1.0`.

## 0. Requirements traceability (brief)

| # | Original requirement | Status |
|---|---|---|
| R1 | 1900+ components; repair in hours, not weeks | out of scope for 12/14 — no real components; only the seven registered local fixtures are claimed |
| R2 | Route 1: AI generates the machine-code patch directly | **done** — the guard DSL; the model authors the machine code |
| R3 | Route 2: decompile → C → recompile → backfill | out of scope (team decision) |
| R4 | Choose the repair by vulnerability type / program structure | partial — crash→call-site localisation and calling-convention role derivation are demonstrated for one class (#100/#101, `G5-AUTO-LOCALISE.md`); automatic route/primitive selection across classes remains future |
| R5 | Micro patch under hard constraints (encoding/ABI/registers/relocation/control flow) | **done** — 5-byte redirect + cave stub; whitelist + generic certificate |
| R6 | Automatic correctness verification | **done (mechanism)** — contract/corpus + guest differential + deterministic verdict + bounded guard-level SMT certificates 7/7; no whole-program proof; see `docs/verification-argument.md` |
| R7 | End-to-end: analysis → repair → patch → verify | partial/advanced — the autonomous chain (crash→localise→roles→live guard→candidate→guest verdict) runs end-to-end for `null-deref-01`; other classes still use the frozen manifest path |
| R8 | Deliverables: prototype, scheme, records, report | mostly — prototype + scheme + G1–G5 records + this report |
| R9 | Huawei-designated binaries + business scenario | out of scope for 12/14 (no assets); external dependency, not claimed |

## 0.1 Class results (2026-12-12)

Seven defect classes are wired through one evidence chain. Static evidence
(V0/V1/V4) exists for all seven; dynamic evidence (V2/V3) exists where a Linux
guest ran the corpus. Source of truth: `docs/plan/evidence/G5-RECORD.md`,
`G5-OVER-READ.md`.

| Fixture | CWE | Static (V0/V1/V4) | Dynamic (V2/V3) | Verdict |
|---|---|---|---|---|
| `stack-overflow-01` | CWE-121 | pass | pass (G3 guest) | `verified_against_stated_criteria` |
| `heap-overflow-01` | CWE-122 | pass | pass (CI guest) | `verified_against_stated_criteria` |
| `format-string-01` | CWE-134 | pass | pass (CI guest) | `verified_against_stated_criteria` |
| `null-deref-01` (rev 2) | CWE-476 | pass | pass (CI guest, rev 2) | `verified_against_stated_criteria` |
| `use-after-free-01` (rev 2) | CWE-416 | pass | pass (CI guest, rev 2) | `verified_against_stated_criteria` |
| `over-read-01` | CWE-125 | pass | pass (Lima guest, 2026-12-12) | `verified_against_stated_criteria` |
| `double-free-01` | CWE-415 | pass | pass (local cross-gcc base + Lima guest, 2026-12-12) | `verified_against_stated_criteria` |

The 2026-12-11 run on fixture revision 1 returned `rejected` for CWE-476/416; the
revision-2 fix (issue #104) is recorded with both runs in G5-RECORD sections
0.1/0.2. The over-read fixture's guest evidence (original oracle
`all_cases_match`, candidate V0–V4 pass) is in `G5-OVER-READ.md`.

Test count: the 2026-12-12 local baseline at commit `e4292b1` collects **852**
non-guest tests with exit 0 (the exact count varies with the installed pytest
version). Historical G5 count: **840** non-guest tests pass (2 skipped, 123
subtests) per G5-RECORD.

### 0.1b Local acceptance evidence (2026-12-12)

The six schema-2 fixtures were re-run locally in the disposable Lima guest
(aarch64 Ubuntu 24.04 + qemu-x86_64) and verified by the deterministic V0–V5
verifier; `stack-overflow-01` replays the signed G3 record. The committed bundle
`docs/plan/evidence/local-2026-12-12/summary.md` records all seven classes, V0–V4
pass for the local runs, V5 `not_run` where not run, and every evidence hash.

## 0.2 Live model-authored guard (2026-12-12)

The guard-DSL route ("the model authors the machine code") had only mock-provider
evidence. A live DeepSeek-compatible run on `null-deref-01` now provides the
first end-to-end instance:

| Step | Result |
|---|---|
| Live audit | 3 independent runs, **3/3 schema-valid `FixPlanV3`**, identical prompt hash, gateway model `deepseek-flash` |
| Model guard | `test {destination}, {destination}; jnz .valid; jmp .reject` (run 1; run 3 identical) |
| Engine compile | candidate `04115ddd8dfc8f6f…`, fixture unchanged, no host execution |
| Guest | original oracle `all_cases_match`; candidate **`verified_against_stated_criteria`** (the §0.3 re-run records V0–V5 all pass) |

Honest caveats: one class and one site; the guest was an aarch64 Ubuntu VM running
the x86-64 target under `qemu-user` binfmt (native x86-64 rerun recommended); the
console's live-audit path still refuses schema-2 classes (follow-up #96); and the
verdict is scoped to the frozen contract/corpus. Record and artifacts:
`docs/plan/evidence/G5-LIVE-AI.md`, `docs/plan/evidence/live-ai-2026-12-12/`.

## 0.3 Autonomous end-to-end and coverage boundaries (2026-12-12)

Three additions on 2026-12-12:

1. **Autonomous chain (CWE-476).** `scripts/run_auto.py` combines the captured
   guest crash, the #100 localiser, the #101 calling-convention role derivation,
   a **live** model-authored `FixPlanV3` guard, the deterministic compiler and
   the guest verdict in one command. On `null-deref-01` it localises the call
   site `0x401432` from the crash stack, derives `destination=rdi/source=rsi`,
   asks the live model for the guard, compiles the candidate
   `04115ddd8dfc8f6f…`, and the guest returns
   `verified_against_stated_criteria` with **V0–V5 all pass** (V0 also binds the
   frozen corpus bytes; V5 re-applies the plan byte-for-byte). Records:
   `G5-AUTO-LIVE.md`, `auto-live-v5-2026-12-12/`, `auto-template-v5-2026-12-12/`.
   The same chain ran live on the second class CWE-125 over-read: the model's
   guard compiled to `a5ecfd66…` and the guest returned
   `verified_against_stated_criteria` with V0–V5 pass
   (`G5-LIVE-OVER-READ.md`, `live-over-read-2026-12-12/`). The four
   differentiator claims and their evidence/caveats are mapped in
   `docs/plan/15-differentiators-evidence.md`; the full requirement→evidence
   chain is `docs/plan/16-requirement-evidence-chain.md`, the acceptance
   evaluation is `docs/evaluation/2026-12-14-evaluation.md`, and the bounded SMT
   guard certificates (7/7 proved, scope-limited) are
   `docs/verification/formal-guard.md`.
2. **Crash localisation (#100)** maps guest stack return addresses to the
   `E8 rel32` call site and resolves the PLT target: exact on 4 fixtures
   (`null-deref`, `heap-overflow`, `format-string`, `over-read`), and the
   `use-after-free` crash is reported as the later use site (`0x401469`) with the
   frozen repair site (`0x401448`) documented, never forced. Record:
   `G5-AUTO-LOCALISE.md`.

**Coverage answer (honest):** this engine repairs call-site memory-safety
classes — CWE-121/122/125/787 (read/write length guards), CWE-416, CWE-476,
CWE-134 — with seven classes now carrying dynamic evidence; CWE-415 was added
locally on 2026-12-12 with an independent cross-compiled base and a
`bypass_call` repair. CWE-190 and CWE-908 are not repairable with the current
call-site primitives; the
application-layer CWE Top-25 categories (injection, access control, session,
path/input, sensitive data, SSRF, resource management) are outside a binary
micro-patch engine and are not claimed. Details:
`docs/plan/14-coverage-matrix.md`.

## 1. What this project is

An AI-driven tool that repairs known binary defects in Linux x86-64 ELF binaries
without original source. Seven defect classes are wired
(CWE-121/122/125/415/476/416/134);
the model authors the repair directly as machine code (the guard DSL, ADR 0007);
a deterministic verifier plus a Linux guest judge the candidate and report one of
six fixed verdicts. The direction of travel is fully autonomous repair: binary +
correct/failing cases in, no human in the loop (see the forward roadmap).

The flow is short on purpose:

```text
original ELF + PoC + defect text
        |
        v
[1] human-reviewed contract + frozen corpus      (before the model)
        |
        v
[2] deterministic disassembly
        |
        v
[3] AI repair plan  ->  [4] human review / G2 decision
        |
        v
[5] byte-level patch -> candidate ELF
        |
        v
[6] guest runs original vs candidate on the corpus
        |
        v
[7] deterministic verdict -> [8] chat-first console
```

The point of the design is separation: **the model proposes, humans approve, the
deterministic verifier decides.** The model never writes the contract and never
produces the verdict.

## 2. Research question and the test-oracle problem

The 2026-11-19 technical assessment identified the central problem: the intended
behaviour of a compiled binary is underdetermined by the binary, one failing input
and a short defect description. Removing the observed crash does not show that
normal functionality survived. If the AI drafts the acceptance criteria, proposes
the repair and is then evaluated against those same criteria, the evidence is
circular.

MVP2 answers with a different order: **freeze a human-reviewed contract and a
regression corpus first, then ask the model for a plan, then verify a candidate
against the frozen oracle.** The verdict is scoped to that oracle, never to "the
program is secure".

## 3. Scope: what is claimed and what is not

| Claimed | Not claimed |
|---|---|
| Seven defect classes (CWE-121/122/125/415/476/416/134) are wired; CWE-121 is the signed reference | General exploit detection or arbitrary binaries |
| The candidate passes the frozen contract on the frozen corpus | Whole-program correctness or a formal proof |
| The verdict is reproducible on matching hashes | "The program is secure" |
| AI produces a usable, implementable plan from disassembly | The model's explanation is evidence |
| Isolated guest execution, never on the host | Stripped / real-world / client binaries |

## 4. The evidence chain (G0–G4)

### G0 — repository bootstrap
Governed skeleton, `modules.json` ownership, CI that never executes an ELF,
schemas v0. Tag `g0-bootstrap`.

### G1 — fixture freeze (2026-11-20, tag `fixture-v1`)

One fixture `fixtures/stack-overflow-01/`: 32-byte buffer, unbounded `strcpy`,
Linux x86-64, non-PIE, symbols kept. ADR 0001 reserves a zero-filled R-X tail
`0x401211–0x402000` (3567 bytes) at build time, so a candidate stays a byte-only
edit. A 9-case corpus (5 valid, 4 invalid) and the contract are frozen together.

Frozen hashes:

| Artifact | SHA-256 |
|---|---|
| `vuln.elf` | `705ab9290094218af7164fb6415cde14bd800b040d52f3fc1e9d1b766b3d9c26` |
| `contract.json` | `856b6ad2dabf69b705836f3a7c6466b534034cb1a4770a43f3fb596a11ce578c` |
| `cases/cases.json` | `fae5efd054358d16610987f5645eadc582ce53ac12debeb356941d6617ceec3d` |

### G2 — AI audit (2026-11-21, tag `audit-v1`)

Three independent `deepseek-v4-pro` runs (temperature 0), one fixed prompt
(`prompts/fix-plan.v1.md`, hash `fb85f91c…`), every output kept. Scores on the
fixed rubric were 98 / 99 / 96; run 2 was selected (M1 99, M5 implementability
100). Decision: **`proceed`**. The selected plan (`plan_sha256 c16d97ba…`)
redirects the 5-byte `call` at `0x401194` to a 90-byte guard at `0x401220`:
bound the source to 31 printable bytes, else write the exact 42-byte error to
fd 2 and exit 1, else tail-jump to `strcpy@plt`.

### G3 — repair and verify (2026-11-22, tag `candidate-v1`)

The approved plan is applied deterministically (no execution on the host):

- `candidate.elf` SHA-256: `c010c006b573b29a683540d128296bc94343e0d0c8bf73fc2c308b95aaa25b28`
- Verdict: **`verified_against_stated_criteria`** (V0–V5 pass, 9/9 cases)
- Canonical verdict SHA-256: `51f29be55aea38070029429b1102eb7a0ee1557dbf99b15cdce64440e5bec45c`

The guest was a fresh-boot WSL2 VM; strict disposable-VM isolation is recorded as
an open limitation, not hidden.

### G4 — console delivery (2026-11-24, tag `v0.1.0`)

A minimal chat-first console at `http://127.0.0.1:8124/welcome`: upload the
fixture, review the contract and signed G2 decision, run
`scripts/run_task.py` (analyze → decision → repair → verify → export), render the
persisted verdict with downloads. The right pane shows the eight-step checklist
and the chronological journal. The host never executes an ELF.

## 5. Results and hashes

| Item | Value |
|---|---|
| Verdict | `verified_against_stated_criteria` |
| Original binary | `705ab929…` |
| Contract | `856b6ad2…` |
| Corpus | `fae5efd0…` |
| Candidate | `c010c006…` |
| Canonical verdict | `51f29be5…` |

## 6. Independent reproduction (2026-12-03)

The repair was re-run from the merged artifacts on a **fresh Ubuntu 24.04 x86-64
VM** (kernel `6.8.0-149-generic`, glibc `2.39`, Python `3.12.3`), not the WSL2
host that produced the original observations.

1. The host reproduced `candidate.elf` from the frozen plan and got
   `c010c006…` — identical.
2. The VM ran `guest/run_cases.py` on the candidate: 9/9 cases recorded; the 5
   valid cases exit 0 with `argv + LF`; the 4 invalid cases exit 1 with empty
   stdout, no signal, and the exact 42-byte `ERROR: input exceeds destination
   capacity\n`.
3. The deterministic verifier returned `verified_against_stated_criteria` with
   canonical hash `51f29be5…`; the verdict file was **byte-identical** to the
   committed G3 evidence (file SHA-256 `07c7529c…`).
4. A full console run also completed (`analyze → decision → repair → verify →
   export`, `run_end.execution = completed`) and reproduced the same canonical
   hash.
5. A no-network replay ran the candidate inside a network namespace
   (`sudo unshare -n`; only `lo` present and down, an outbound probe returned
   `Network is unreachable`) and the verifier again returned `51f29be5…`; the
   verdict file was byte-identical to the committed G3 evidence. Record:
   `docs/plan/evidence/G3-isolation-replay-2026-12-03.md`.

A different kernel, libc and VM still produced the same verdict: the result
depends on the frozen inputs and the verifier, not on one machine.

## 7. Work added on 2026-12-03

- **`schemas/EvidenceBundleV1.schema.json`** — the G4 evidence-bundle format that
  `schemas/README.md` planned but had not published. It binds the task, the
  frozen contract and binary, the final verdict word and hashes, the signed G2
  audit reference, the edit-manifest identity and every exported artifact by
  SHA-256.
- **Example + contract tests**: `schemas/examples/EvidenceBundleV1.example.json`
  (a real snapshot) and closed-vocabulary / required-field / unknown-field
  negatives in `tests/contract/test_schemas.py`.
- **Runner export**: `scripts/run_task.py` now writes a conforming
  `EvidenceBundleV1`, validated against the schema in `tests/runner/`.
- **Platform portability**: two POSIX-only tests are skipped on Windows (file
  mode bits, symlink privilege); they still assert on the Ubuntu CI runner.
- **Tests**: the 2026-12-12 local baseline at `e4292b1` collects 852 non-guest
  tests with exit 0; the historical G5 count was 840 passed / 2 skipped. See
  `docs/plan/evidence/G5-RECORD.md` section 4.

## 8. Limitations

- **Seven defect classes are wired; seven have a dynamic verdict.** CWE-121
  (signed G1-G4), CWE-122/134 and (after fixture revision 2) CWE-476/416 reached
  `verified_against_stated_criteria` on the CI guest; CWE-125 was verified on the
  disposable Lima guest on 2026-12-12 (`G5-OVER-READ.md`); CWE-415 was verified
  locally on 2026-12-12 (`local-2026-12-12/double-free-01/`). The signed CWE-121 case
  remains one fixture, one model, three runs, same-team review.
- **The coverage boundary is explicit.** CWE-415 is included through the local
  independent fixture (single-site second-free suppression); CWE-190/908 are not
  repairable with call-site primitives; application-layer CWE Top-25 categories
  are outside a binary micro-patch engine. See
  `docs/plan/14-coverage-matrix.md` — no unsupported class is claimed as fixed.
- **Strict guest isolation is only partly satisfied.** The original runs used a
  fresh-boot WSL2 VM and a fresh VM. A 2026-12-03 replay executed the candidate
  with no network (network namespace, only `lo` down, outbound probe
  unreachable) and reproduced the same verdict, but a dedicated disposable image
  is still not used, so that part remains open.
- **V4 static recognition is pattern-based.** An unrecognisable guard layout is
  `unverified`, never a pass.
- **The verdict is scoped** to the written contract and corpus; it is not a proof
  of whole-program correctness or security.
- **Only the seven registered fixtures are patchable.** Other ELFs are analysed
  read-only and refused; the host never executes an ELF.
- **AI hosting is scoped**: free-form turns are model-hosted; the guided flow
  narration is deterministic.
- **The live model-authored runs are one class/site, on an emulated guest.**
  The 2026-12-12 live `FixPlanV3` evidence (`G5-LIVE-AI.md`, `G5-AUTO-LIVE.md`)
  ran the x86-64 target under `qemu-user` on aarch64; native x86-64 rerun is
  recommended, and it is not a claim for the other classes or for arbitrary
  binaries.
- **`verified_against_stated_criteria` is not a product claim.** It means the
  written criteria passed on matching hashes.

## 9. Generalisation roadmap (what comes after MVP2)

| Level | Accepts | Missing |
|---|---|---|
| **L0** (this project) | the seven registered fixtures | — |
| **L1** | same fixture family; contract derived from cases | contract derivation, iteration loop, holdout/mutation suites, orchestrator module + ADR |
| **L2** | binaries without a reserved tail | cave finding or segment extension with a cost; the verifier must prove no new segment, no permission change, same mapping page |
| **L3** | stripped binaries | localisation without symbols from behaviour and structure |
| **L4** | non-crashing defects | not designed |

A level is entered only when the previous level's acceptance record exists.
Contract derivation and iteration — not a bigger model — are the hard part of L1.

## 10. Conclusion

For seven defect classes, the project shows that a repair plan — authored by the
model directly as machine code (the guard DSL, ADR 0007) — can be turned into a
byte-level patch that a deterministic verifier accepts against a frozen contract
and corpus, with a reproducible verdict and an honest record of what was and was
not measured. All seven classes reach `verified_against_stated_criteria` after
fixture revision 2 fixed the two originals that the first dynamic run exposed
(issue #104); the rejected first run is kept in the record. On 2026-12-12 the
chain also ran autonomously for CWE-476: captured crash → localised call site →
derived roles → live model-authored guard → candidate → guest verdict
(`G5-AUTO-LIVE.md`). What the engine does **not** claim is equally explicit:
`docs/plan/14-coverage-matrix.md` lists the classes it cannot repair and why.

The value of the effort is not the few repaired binaries. It is the **evidence
discipline**: freeze the oracle before the model, separate proposal from approval
from decision, bind every claim to a hash, and report missing evidence as
missing. That is the reusable part; the fixtures are the smallest honest unit on
which it could be proven.
