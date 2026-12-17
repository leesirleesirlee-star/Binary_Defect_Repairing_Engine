# 43 — P1/P2 acceptance matrix and batch-review guide (2026-12-17 snapshot)

**Status:** dated status snapshot for approval-pool batch review; not evidence, approval, acceptance
or a capability claim. Live heads, CI, reviews and approvals must be read from GitHub; this
document does not replace PR bodies or the evidence ledger. Main at snapshot: `6e0f8e3b`.
**Owner/module:** M2 infra; reviewers M1/M3/M4/M5 (approval pool; any one APPROVED on the exact
head satisfies the formal gate). M2 has not self-approved any PR.

**Authority and relationship to plan/37:** this matrix is the current dated P1/P2 batch-review
snapshot and PR dependency map for the open batch. [plan/37](37-project-closeout-execution-backlog.md)
remains the execution backlog and release-gate plan; its 2026-12-16 18:39 SGT state is a retained
historical snapshot and must not be read as current PR status. [plan/35](35-evidence-ledger.md) is
canonical for evidence denominators and claim wording. Live GitHub heads, CI, formal reviews and
approvals are authoritative over every dated snapshot; this document is not approval, acceptance,
evidence or a capability claim.

## 1. P0 closeout (complete on main)

- All P0 PRs are merged to main `6e0f8e3b`: #268–#274, #288–#299 (including #292 facade,
  #297 GUI, #299 WS2d E2E); each merged head carried a formal M1 APPROVED review and green CI.
- P0 tracking issues #275–#287 remain open administratively for owner/M1 acceptance closure.
- Clean main verification at `6e0f8e3b`: ruff clean; full host suite 2239 passed / 6 skipped /
  23 deselected / 123 subtests passed; scripts/check_evidence_index.py passes; docs link/index
  check OK (153 docs / 252 relative links / 4 authority plan links).

## 2. Open P1/P2 PRs (35 at snapshot: 33 first-slice + #346 P1-1 follow-up + #347 #198 claim correction; all single-module, local full suite run, CI green on current heads)

### 2.1 P1-1 CapabilityProfileV1 stack (9 PRs; merge order)

| Order | PR | Head | Base | Module | Slice |
|---|---|---|---|---|---|
| 1 | #301 | 507f24e6 | main | contract | CapabilityProfileV1 schemas/semantics/ADR/examples (review fixes: fail-closed lifecycle, self-declared cap, strict request helpers) |
| 2 | #302 | 9db32065 | p1/capability-profile-v1 | analysis | capability support analysis/matrix (strict complete requests, required dependency snapshot) |
| 3 | #303 | 7bf7b046 | p1/capability-support-analysis | verify | OutcomeV2 capability scope binding (retargeted to #302; strict request + lifecycle binding) |
| 4 | #308 | f3080463 | p1/capability-profile-v1 | contract | initial capability registry rows (EXPERIMENTAL/UNSUPPORTED); base fixed to #301 507f24e |
| 5 | #309 | baa7fa43 | p1/capability-registry-data | contract | evidence-derived certification workflow (rebased onto #308 f3080463; actual-UTC/explicit deps) |
| 6 | #304 | 799ced33 | p1/capability-support-analysis | repair | capability repair gate (strict request/lifecycle; self-declared denied) |
| 7 | #305 | 2f77542f | p1/capability-support-analysis | ai | capability AI context (strict request; display-only unsupported context) |
| 8 | #306 | 9453e5ef | p1/capability-support-analysis | gui | persisted capability view/API (rejects SUPPORTED claims/missing snapshot metadata) |
| 9 | #307 | 45ad18f3 | p1/capability-support-analysis | analysis | persisted capability-view producer (requires complete dependency snapshot) |

### 2.1.1 P1-1 follow-up (stacked on #301)

| PR | Head | Base | Module | Slice |
|---|---|---|---|---|
| #346 | b502fdb4 | p1/capability-profile-v1 (#301 507f24e6) | contract | independent capability attestation verification primitives (H19: pinned trust root, Ed25519 signature, immutable artifact SHA-256/size resolution, held-out/sealed evaluation standard); verification only, no SUPPORTED admission wiring |

#346 is a new P1 follow-up within #300's ADR-0016 evidence trust boundary; it does not change
`derive_capability_status` and adds no production trust root/issuer/evaluation. It is stacked on
#301, not on #308/#309, and should merge after #301 once approved.

Merge order above; retarget/restack children as each parent lands and re-request review on new
heads. #303 now targets #302 so its verify binding uses the shared strict-request/lifecycle
helpers instead of inheriting the older #301-only base. Base correction applied 2026-12-17:
#308 was still based on #301 926741d after the #301 schemas README commit; it was rebased onto
#301 507f24e (GitHub base_sha is now 507f24e6; compare 507f24e6...f3080463 is ahead 4/behind 0).
#309 was then rebased onto the new #308 f3080463 (base_sha f3080463; compare
f3080463...baa7fa43 is ahead 2/behind 0). Module ownership and import-boundary checks pass for
both new heads. Review fixes applied 2026-12-17:
self-assembled profiles are capped at EXPERIMENTAL, any stored SUPPORTED is rejected with
supported_requires_independent_attestation, omitted now uses actual UTC, omitted/incomplete
current dependency snapshots fail closed, execution requests require complete normalized scope
fields (missing_scope_fields:<path>, supported/allowed=false), partial matching is display-only,
and the GUI rejects any persisted view claiming SUPPORTED/supported or omitting dependency
snapshot metadata. Independent issuer signatures, artifact resolution and held-out/sealed
evaluation admission remain future work (ADR-0016). No production capability is claimed
SUPPORTED; registry rows are EXPERIMENTAL/UNSUPPORTED.

### 2.2 P1-2 binary-facts linear stack (8 PRs; merge order)

| Order | PR | Head | Base | Slice |
|---|---|---|---|---|
| 1 | #311 | 0303f50e | main | ELF facts (BinaryFactsV1) |
| 2 | #312 | e6872b37 | p1/binary-facts | ELF symbol facts |
| 3 | #314 | f18d46bd | p1/elf-symbols | unified BinaryFactSetV1 |
| 4 | #315 | 61ba8897 | p1/unified-binary-facts | x86-64 ABI facts |
| 5 | #316 | 07887b8c | p1/abi-facts | function boundaries |
| 6 | #317 | fd486814 | p1/function-boundaries | instruction site facts |
| 7 | #313 | b6293219 | p1/site-facts | relocation facts |
| 8 | #318 | a3ae7cfe | p1/elf-relocations | full unified facts aggregation incl. heuristic disassembly candidates + bounded CFG facts (aggregated in BinaryFactSetV1) |

All module:analysis; merge in order and restack children as parents land.

### 2.3 Standalone P1 PRs (8)

| PR | Issue | Head | Module | Slice |
|---|---|---|---|---|
| #320 | #319 | b2677b5e | repair | P1-3 E9 trampoline binary rewriter PoC (single + batch multi-site) |
| #322 | #321 | 352b56c1 | repair | P1-4 Scribe rewrite footprint PoC + validity-argument validator |
| #330 | #323 | 6483877c | analysis | P1-5 evidence-bound root-cause hypothesis review + provenance-checked evidence pack |
| #329 | #324 | daf98ed0 | analysis | P1-6 S2 call/branch/format/memory candidate universe |
| #345 | #324 | b6905e9b | analysis | P1-6 frozen blind-localisation bundle + post-freeze scoring |
| #328 | #325 | 6ca4dffa | evolve | P1-7 hash-bound S3 memory snapshot validation + cross-family memory experiment pre-registration |
| #327 | #326 | 3de4b2d8 | infra | P1-8 WS6 benchmark pre-registration validator |
| #341 | #326 | 445ca469 | infra | P1-8 WS6 run-record validation, computed summaries, and aggregate benchmark report |

A docs-only acceptance-matrix PR (#344, module:infra) accompanies this batch-review guide.

### 2.4 Standalone P2 PRs (7)

| PR | Issue | Head | Module | Slice |
|---|---|---|---|---|
| #336 | #331 | a7a0d583 | evolve | P2-1 S4 offline candidate + human promotion records |
| #343 | #331 | fd94ce18 | evolve | P2-1 human-authorized rollback record |
| #340 | #332 | 364c8132 | evolve | P2-2 bounded S5 population archive + parent selection/offspring proposal validation |
| #338 | #333 | cbae5e1f | evolve | P2-3 S6 training pre-registration/data isolation + declared training run record |
| #339 | #334 | 3826b2c6 | infra | P2-4 WS7 partner-pilot package manifest validator + declared acceptance-record validator |
| #337 | #335 | f56a4bae | infra | P2-5 docs link/index hygiene checker + CI docs-link & evidence-index steps |
| #342 | #335 | 9db768e6 | infra | P2-5 plan/37 current-status refresh + plan/39 merge state + authority alignment (head updated; see review comments) |

### 2.5 Other open follow-up/fix PRs

| PR | Issue | Head | Module | Slice |
|---|---|---|---|---|
| #347 | #198 | 7271651c | infra | Correct provider-called claim in LIVE.md/BEFORE-AFTER.md (9/10 expected action, 1 invalid plan; verified 0/12) and refresh SHA256SUMS; raw JSON untouched |

#347 is a narrative-only evidence correction with checksum refresh; it adds no repair/capability claim.

## 3. What these slices do not claim

- No production capability SUPPORTED claim; capability rows remain EXPERIMENTAL/UNSUPPORTED.
  P1-1 self-assembled profiles are capped at EXPERIMENTAL and stored SUPPORTED is rejected;
  SUPPORTED admission requires future independent verifier/issuer signatures, immutable artifact
  resolution and a held-out/sealed evaluation standard (ADR-0016), none of which is claimed here.
- No live model call, real benchmark run, real training run, real Scribe/E9 toolchain evaluation,
  partner pilot or deployment; validators operate on declared records only.
- No verified repair or generalisation claim from these slices; any eventual repair claim still
  requires capability admission, frozen contract/cases/oracle, independent behaviour + compliance
  proofs on the same hashes and human review.
- No PR is self-approved; old-head CI/approvals are never reused after rebase.

## 4. Review queue and remaining external dependencies

- Review queue comment: #287 comment `7777766249` (add #343, #344, #345 and the updated #320
  head after it); validation evidence: #287 comment `7778089327`.
- Remaining work beyond these slices depends on approvals and external inputs: P1-3/P1-4 real
  rewriter/decompiler toolchain evaluation; P1-6 blind-track wiring and repeated pre-registered
  runs; P1-8 real benchmark execution with model/prompt runs; P2-3 training data/model/compute;
  P2-4 design-partner scenarios; P2-5 ongoing hygiene after merges.

## 5. Reproduce local checks

```
ruff check .
/tmp/bdre-venv/bin/python -m pytest -q -o addopts='' -m 'not guest'
/tmp/bdre-venv/bin/python scripts/check_evidence_index.py
python scripts/check_docs_links.py   # after P2-5 #337 merges
```
