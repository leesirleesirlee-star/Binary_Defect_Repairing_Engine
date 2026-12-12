# G5 — multi-class evidence (static gate + dynamic guest addenda)

**Gate:** G5 (additive multi-class increment; it does not reopen G0-G4)
**Date:** 2026-12-03 (static gate); dynamic evidence added 2026-12-11 and corrected 2026-12-12
**Owner / signatory:** M1 (`@leesirleesirlee-star`)
**Branch:** `feat/integration/multiclass-2026-12-03`
**Static-gate commit:** `06b23cd64e6fdc64d1fa2b7eac167710a7dd735c`
**Fixture-correction commit:** `fe29a40` (issue #104)
**Decision record:** ADR 0005 (`docs/adr/0005-multi-class-repair.md`)
**Scope and class matrix:** `docs/plan/07-multi-class.md`

**What the static gate signs:** four additional defect classes are wired through
the same detection -> permanent primitive -> static certificate chain, with frozen
fixtures, contracts and corpora; the offline chain produces candidates and the
verifier returns `unverified` with the dynamic criteria `not_run`.

**What the static gate does not sign:** any dynamic proof. A static certificate
is not a repair proof. The dynamic evidence below is a separate record produced
by executing the frozen corpus on a disposable Linux guest.

## 0. Dynamic evidence (guest-evidence CI workflow)

`.github/workflows/guest-evidence.yml` runs on a disposable `ubuntu-latest`
runner (a GitHub Actions x86-64 VM), executes `guest/run_cases.py` for the
original and the deterministic template-plan candidate, and runs
`pipeline.verify.verdict`. It uploads the observations and verdicts as evidence
artifacts. This is the only place any fixture or candidate executes.

### 0.1 First run (2026-12-11, head `4a720d1`, run `48810156555`): 2 verified, 2 rejected

| Fixture | V0 | V1 | V2 | V3 | V4 | Verdict |
|---|---|---|---|---|---|---|
| `heap-overflow-01` | pass | pass | pass | pass | pass | `verified_against_stated_criteria` |
| `format-string-01` | pass | pass | pass | pass | pass | `verified_against_stated_criteria` |
| `null-deref-01` | pass | pass | **fail** | pass | pass | `rejected` |
| `use-after-free-01` | pass | pass | **fail** | pass | pass | `rejected` |

The two rejections were a real finding, not a hidden failure: the candidate broke
valid inputs. Triage (issue #104, M5) proved the cause was in the **fixture
originals**, not in the repair primitives:

- both `build/handle.s` listings decided the length with an unconditional
  `cmp byte ptr [arg+31], 0`, which reads past the NUL terminator of short valid
  inputs; the original itself faulted or took the long path on valid cases, so no
  candidate could preserve valid behaviour;
- `null-deref-01` additionally used its 32-byte stack buffer without allocating
  it below `rsp`, so on the 31-byte valid input the `strcpy` return address
  overlapped the buffer.

`null_guard` and `bypass_call` were correct and unchanged (M5 review,
PR #90 review 6310654035).

### 0.2 Fixture revision 2 (2026-12-12, head `fe29a40`, run `48956827901`)

Fix (fixture module, executed from the M3 runbook after M5's triage): replace the
unconditional read with a bounded scan of at most 32 bytes that stops at the first
NUL, and allocate the null-deref buffer with `sub rsp, 0x20`. The contract
criteria, the corpus and the repair primitives are unchanged; the binaries, the
listings and the contract hashes changed, so the fixtures are **revision 2** with
a new version and re-recorded evidence (the rule "a changed fixture is a new
version, never an edit to a frozen one").

| Fixture | V0 | V1 | V2 | V3 | V4 | V5 | Verdict |
|---|---|---|---|---|---|---|---|
| `heap-overflow-01` | pass | pass | pass | pass | pass | not_run | `verified_against_stated_criteria` |
| `format-string-01` | pass | pass | pass | pass | pass | not_run | `verified_against_stated_criteria` |
| `null-deref-01` (rev 2) | pass | pass | pass | pass | pass | not_run | `verified_against_stated_criteria` |
| `use-after-free-01` (rev 2) | pass | pass | pass | pass | pass | not_run | `verified_against_stated_criteria` |

Observed on the guest for revision 2:

| Fixture | Original on valid cases | Original on invalid cases | Candidate |
|---|---|---|---|
| `null-deref-01` | exit 0, argv + LF | `SIGSEGV` | exit 0 valid / exit 1 with the contract message invalid |
| `use-after-free-01` | exit 0, argv + LF | `SIGSEGV` | exit 0 valid / prints twice, exit 0 invalid |

Candidate hashes bound by the verdicts: `heap-overflow-01`
`ff405f6b373009e4a8fd44329e6c3e5849a2a7505484f412ac869cd92a669ac5`,
`format-string-01`
`a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80`,
`null-deref-01` (rev 2)
`293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769`,
`use-after-free-01` (rev 2)
`471562fcc3b10333ff91581d5330cdaea2a1c98c761ce890ff761887d6479170`.

All four candidates pass V0-V4 on matching hashes; `V5-reapply` stays
`not_run` (no reapply artifact in the CI path) and never turns a verdict into a
pass. The verdicts are scoped to the frozen `ContractV2` and `CaseSetV1`; they
are not a whole-program correctness or security claim.

**Guest environment:** `ubuntu-latest` (GitHub-hosted x86-64), a fresh VM per
run; the workflow records `uname` and glibc in each observation file.

### 0.3 Live model-authored guard (2026-12-12)

The guard-DSL route had been exercised only with a mock provider. On 2026-12-12
a live DeepSeek-compatible call authored a `FixPlanV3` guard for
`null-deref-01`: **3/3 independent runs were schema-valid** (identical prompt
hash, gateway model `deepseek-flash`, ~9.5k tokens per run). The engine compiled
the selected plan to candidate `04115ddd8dfc8f6f…` (fixture unchanged) and the
disposable guest returned `verified_against_stated_criteria` with V0–V4 pass
and V5 `not_run`; the original oracle matched all cases.

Caveat: the guest was a Lima Ubuntu VM and the x86-64 target ran through its
`qemu-x86_64` binfmt handler because the analysis host is aarch64; a native
x86-64 rerun is recommended before quoting it as the canonical dynamic evidence.
The console's live-audit path still refuses schema-2 classes (follow-up #96).
Full record and artifacts: `docs/plan/evidence/G5-LIVE-AI.md`,
`docs/plan/evidence/live-ai-2026-12-12/`.

### 0.4 Autonomous chain, #100 localisation and CWE-125 (2026-12-12)

Three further additions, all recorded separately:

1. **#100 crash→call-site localisation.** Guest crash captures (Lima Ubuntu VM,
   qemu-x86_64 gdbstub) are mapped from stack return addresses to the `E8 rel32`
   call site and resolved to the PLT target: exact on `null-deref-01`
   (`0x401432`), `heap-overflow-01` (`0x401451`), `format-string-01`
   (`0x401417`) and `over-read-01` (`0x40145e`); `use-after-free-01` returns
   the later use site `0x401469` and documents the frozen repair site
   `0x401448` instead of forcing it. Record: `G5-AUTO-LOCALISE.md`.
2. **Autonomous end-to-end run (live model).** `scripts/run_auto.py` chains the
   captured crash → localiser → role derivation (#101) → live `FixPlanV3`
   authoring (#103) → candidate → guest verdict; on `null-deref-01` the guest
   returns `verified_against_stated_criteria` (V0–V4 pass, V5 `not_run`).
   Record: `G5-AUTO-LIVE.md`.
3. **CWE-125 over-read fixture.** `fixtures/over-read-01` (32-byte buffer at a
   page boundary, `puts` over-read into a `PROT_NONE` guard page) is repaired by
   a `dsl_site_guard` NUL scan; the Lima guest returns
   `verified_against_stated_criteria` (V0–V4 pass, V5 `not_run`). Record:
   `G5-OVER-READ.md`.

4. **Second live class + full V0–V5 (2026-12-12 evening).** The live
   model-authored route also ran on `over-read-01` (candidate `a5ecfd66…`,
   guest `verified_against_stated_criteria`, V0–V5 pass; `G5-LIVE-OVER-READ.md`).
   The autonomous demo was re-run with corpus hash binding in V0 and a reapply
   artifact in V5: template and live runs both report V0–V5 pass
   (`auto-template-v5-2026-12-12/`, `auto-live-v5-2026-12-12/`).

**Coverage boundary (honest):** the engine repairs call-site memory-safety classes
(CWE-121/122/125/787/416/476/134 with dynamic evidence). CWE-415 is
primitive-ready but needs a `free@plt` base for a crashing fixture; CWE-190 and
CWE-908 are not repairable with the current primitives; application-layer CWE
Top-25 categories are out of scope. See `docs/plan/14-coverage-matrix.md`.

The signed single-class (CWE-121) chain and G1-G4 are unchanged.

## 1. Frozen inputs

| Fixture | Class | Binary SHA-256 | Contract SHA-256 | Corpus SHA-256 (prefix) |
|---|---|---|---|---|
| `heap-overflow-01` | CWE-122 heap-buffer-overflow | `811b8b1f4a48fc50d8741d3dea667246346a1b848c6188a2f183d7af4ca23807` | `abdf0144f112cf91b3e6827cc4e26e3a337d9baab76a1a185634b1d936ac8084` | `7f3b01c1ac6b110c3ad839e053010626…` |
| `null-deref-01` (rev 2) | CWE-476 null-pointer-dereference | `8a6c077da79bbcf8e72761d694ff8af5205fbc1129cb9876ebedd9d6a7b1c5c0` | `7acbfebab1c3da8e79f071f7e34dbd33e1a3c20a93b66e6c802985e1339f4948` | `09068c93473043b5420d136f5f5791ba…` |
| `use-after-free-01` (rev 2) | CWE-416 use-after-free | `d03dd57e5b739cea0fcbfced275c7c309bfc484d2ad3866615a0f7e929e8fb5b` | `e6454fb928c80d2dc6d65e7d6a5020e2b920ba4ca4d64af5a101359c98afef6e` | `570217367feb95bd6b4d5a5a40bc7bc9…` |
| `format-string-01` | CWE-134 uncontrolled-format-string | `fb75489c691fcc74510890c3ba13e0946703c66de5fad09caaa39501a1424f37` | `d340db4f55e2b848709e88410ed21c39fd769e9a80be7b9e5aa4d7966df363a4` | `a9dd1b244759e13457bfd8d246827353…` |
| `over-read-01` | CWE-125 buffer-over-read | `5e1429b2fbb894e458802a929a78857006ffc35cb3c1891149d35bb72e5edf1a` | see `fixtures/over-read-01/contract.json` | `c9cae3670a68c5bf1414435d611c2747…` |

Each fixture also records the full corpus/poc/assembly hashes in its
`fixture-manifest.json` and `SHA256SUMS`. All four rebuild deterministically from
`build/handle.s` with `fixtures/_builder/build.py --check`.

The revision-1 hashes recorded before issue #104 are:
`null-deref-01` `8510fef9…` (contract `cebcc631…`),
`use-after-free-01` `c16673a9…` (contract `80106bcc…`). They are kept here so the
rejected run in section 0.1 stays checkable against the bytes it judged.

The signed `stack-overflow-01` fixture, its contract, corpus, manifest, audit
records and G1-G4 evidence are unchanged: the diff against `origin/main` over
`fixtures/stack-overflow-01`, `docs/audit`, `docs/plan/evidence` and the V1
schemas is empty.

## 2. Offline chain evidence

Command (re-runnable, no provider key, no guest, no ELF execution):

```bash
python scripts/demo_multiclass.py
```

Observed 2026-12-03 on the original analysis host; the two revision-2 fixtures
re-observed 2026-12-12 after the #104 correction:

| Fixture | Site | Primitive | Edits | Candidate SHA-256 | V0 | V1 | V2 | V3 | V4 | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|
| `heap-overflow-01` | `0x401451` | `length_guard` | 2 | `ff405f6b373009e4a8fd44329e6c3e5849a2a7505484f412ac869cd92a669ac5` | pass | pass | not_run | not_run | pass | `unverified` |
| `null-deref-01` (rev 2) | `0x401432` | `null_guard` | 2 | `293c9b8321793873ee83ca95754784c78f61c489df6f7bcaa3f9d27ef82a8769` | pass | pass | not_run | not_run | pass | `unverified` |
| `use-after-free-01` (rev 2) | `0x401448` | `bypass_call` | 1 | `471562fcc3b10333ff91581d5330cdaea2a1c98c761ce890ff761887d6479170` | pass | pass | not_run | not_run | pass | `unverified` |
| `format-string-01` | `0x401417` | `format_literalize` | 2 | `a6daa409177dba6c90c020427e2f51169a2d76345228fea9f747d56684d40e80` | pass | pass | not_run | not_run | pass | `unverified` |

The offline verdict is `unverified` because V2/V3 are `not_run` on the analysis
host; only the guest run (section 0) can turn them into a pass. `V5-reapply` is
`not_run` (the CLI has no reapply artifact; the API can supply one). Every
candidate differs from the original only in the edits recorded in its
`edit-manifest.json`; the manifest replays and the fixture bytes are unchanged
(`fixture_unchanged: true`).

The plans used by the demo are deterministic human templates built from the
frozen contract/manifest, not model output; the demo says so in its summary and
the console labels the same provenance.

## 3. Console evidence

The console can create, select, approve, decide and start a schema-2 task for a
frozen registry fixture. Verified with a real `scripts/run_task` subprocess (no
ELF executed):

- task for `null-deref-01`: `supported: true`, `audit_mode: template`,
  `plan_mode: template`, plan cards `[feasible, infeasible, infeasible]`;
- plan file `var/plans/null-deref-01-<contract-prefix>.json` validates against
  `FixPlanV2`; canonical hash recorded on selection;
- audit stage: skipped with error code `template_plan_no_ai_audit` — never
  `satisfied_by_signed_g2`;
- execution: `completed`, seven steps; verifier verdict `unverified` on the host
  (V2/V3 `not_run`); no success label appears in the journal;
- export bundle records `plan_origin: human_template` and the limitation
  `plan origin: human template; no AI audit`.

The legacy `stack-overflow-01` binding digest and default plan path are unchanged
(snapshot digest `ab16f6bb8566cf2ec1b22777733c84bb91c2cf9a843764c4b07b13a0ebc6dca4`,
binding `b910cdf8765438efaf4b2a2dc33ba6215b490bead8dd1eff03cb9d253e52a015`).

## 4. Test evidence

Host suite, `python -m pytest -m "not guest" tests` on 2026-12-12:

- **840 passed, 2 skipped, 123 subtests passed, 0 failed** (Python 3.11.8 on the
  analysis host; one skip is the POSIX-only assertion that Windows skips, the
  other is the Lima-guest integration test that needs `RUN_LIMA_GUEST=1`).
- `ruff check .`: all checks passed.
- `python scripts/check_modules.py --base <main> --labels module:integration`:
  every changed file matches the declared module (touched modules: ai, analysis,
  audit, contract, fixture, guest, gui, infra, repair, verify).
- `fixtures/_builder/build.py --check` passes for all five builder fixtures
  (heap, null-deref, use-after-free, format-string, over-read).

The earlier G5 run recorded 659/729 passed because the suite has grown since; the
number is a count, not a gate. CI is the authoritative Linux run
(`ci / test`, `ci / modules`).

## 5. Not run

| Item | State | Why |
|---|---|---|
| Guest observations for the four classes | **produced** | `guest-evidence` CI workflow on `ubuntu-latest`; sections 0.1/0.2 record both runs |
| CWE-125 over-read guest run | **produced (Lima); re-run locally 2026-12-12** | section 0.4, `G5-OVER-READ.md`; local re-run in `docs/plan/evidence/local-2026-12-12/over-read-01/`. The CI matrix entry is out of the 12/14 scope (workflow permission is external) |
| Crash localisation (#100) | **produced** | section 0.4, `G5-AUTO-LOCALISE.md`; 4 exact + UAF use-site note |
| Live DeepSeek audit for the new classes | **partially run** | `null-deref-01`: 3 live runs, 3/3 schema-valid, guest-verified (section 0.3, `G5-LIVE-AI.md`); console live-audit for schema-2 classes still refused (#96) |
| Browser DOM end-to-end | `not_run` | no browser harness here; the UI modules pass `node --check` and the API tests |
| Live AI audit in the console for v2 classes | refused by design | `app/live_audit.supports_task` keeps live audit on the signed fixture |

## 6. Class support boundary

Supported (analysis + audited primitive + static certificate + dynamic evidence):
`stack-buffer-overflow`, `heap-buffer-overflow`, `buffer-over-read`,
`double-free`, `null-pointer-dereference`, `use-after-free`,
`uncontrolled-format-string`.
The 2026-12-12 local re-run of the five schema-2 fixtures (plus the signed G3
replay) is recorded in `docs/plan/evidence/local-2026-12-12/summary.md`.

Unsupported and refused as `unsupported`: CWE-190, CWE-787, CWE-78/94,
build-time hardening (CWE-415 only if its local fixture is verified; otherwise
not claimed). The reasons are in `docs/plan/07-multi-class.md` section 4.
"Any vulnerability" is not claimed: a class needs an audited primitive **and** a
certificate **and** a contract.

## 7. Limitations to repeat next to every verdict

- The four new fixtures are builder-injected assembly over the frozen gcc-built
  ELF skeleton, not independent C builds (ADR 0005).
- `use-after-free-01`'s repair suppresses the release and accepts a leaked page;
  the process exits immediately and the leak is a recorded limitation.
- A static certificate proves the patch has the expected shape, not that the
  program is correct.
- Dynamic evidence for the four classes exists (section 0): after the #104 fixture
  correction, **all four** reach `verified_against_stated_criteria`. The scope is
  the frozen contract and corpus on the CI guest, never "the program is secure".
- The first dynamic run judged fixture revision 1; its rejections are kept in
  section 0.1 as the finding that motivated revision 2.
- The live model-authored run in section 0.3 executed the x86-64 target under
  `qemu-user` on aarch64 (native x86-64 rerun recommended); it covers one class
  and one site, not the other classes.

## 8. Signature

Signed by M1 as a **static-evidence gate**: the class-generic chain is complete
and reproducible. The dynamic claims are recorded separately in section 0 and are
scoped to the guest/corpus evidence. The #104 fixture correction (revision 2) is
the follow-up that turned the two rejected classes into verified ones; the next
work is the autonomous roadmap (docs/plan/11-forward-roadmap.md).

## 9. Local acceptance re-run (2026-12-12, no CI dependency)

The 2026-12-14 acceptance is local-only. The six schema-2 fixtures were re-run in
the local Lima guest (aarch64 Ubuntu 24.04 + qemu-x86_64) — including the locally
built CWE-415 double-free-01 fixture, whose independent base is cross-compiled
with x86_64-linux-gnu-gcc-13 — and the deterministic verifier returned
verified_against_stated_criteria for every one (V0–V4 pass; V5 not_run for the
local runs). stack-overflow-01 replays the signed G3 record instead of being
re-executed. Evidence and hashes: docs/plan/evidence/local-2026-12-12/summary.md;
scope/deletion ledger: docs/plan/19-local-acceptance-2026-12-12.md. The removed
CI/Huawei/real-CVE items are not claims of this re-run.
