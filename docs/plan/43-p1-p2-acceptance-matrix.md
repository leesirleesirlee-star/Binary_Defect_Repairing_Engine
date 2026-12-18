# 43 — P1/P2 acceptance matrix and batch-review guide (2026-12-18 snapshot)

**Status:** dated status snapshot for approval-pool batch review; not evidence, approval, acceptance
or a capability claim. Live heads, CI, reviews and approvals must be read from GitHub; this
document does not replace PR bodies or the evidence ledger. Main at snapshot: db8c259 (P1-1 core #301–#309 and #346 attestation, plus #347 #198 correction, are merged; see section 1).
**Owner/module:** M2 infra; reviewers M1/M3/M4/M5 (approval pool; any one APPROVED on the exact
head satisfies the formal gate). M2 has not self-approved any PR.

**Authority and relationship to plan/37:** this matrix is the current dated P1/P2 batch-review
snapshot and PR dependency map for the open batch. [plan/37](37-project-closeout-execution-backlog.md)
remains the execution backlog and release-gate plan; its 2026-12-16 18:39 SGT state is a retained
historical snapshot and must not be read as current PR status. [plan/35](35-evidence-ledger.md) is
canonical for evidence denominators and claim wording. Live GitHub heads, CI, formal reviews and
approvals are authoritative over every dated snapshot; this document is not approval, acceptance,
evidence or a capability claim.

## 1. P0/P1 closeout (P0 implementation merged; P0 acceptance/closeout pending; P1-1 core merged)

- All P0 implementation PRs are merged: #268–#274, #288–#299 (including #292 facade, #297 GUI,
  #299 WS2d E2E); each merged head carried a formal M1 APPROVED review and green CI. P0 closeout
  PRs now open (current-head approvals pending; M2 has not self-approved/merged):
  - #358 (#354, head 70d72272, CI test+modules success): legacy gui_live_repair retired to shim,
    reference isolated at tests/legacy, architecture tests + infra docs; #363 (#355 ADR wording,
    head ffb007e1) records ADR-0012/0013 retirement notes.
  - #359 (#355, head c97884d7, stacked on #358, CI test+modules success): /api/pipeline/live ->
    410 legacy_live_repair_retired; chat live/evolve action and g4 advertisement removed;
    capability id/version/sha binding projection fail-closed + UI rendering.
  - #360 (#356/#357, head a52adbc0, CI test+modules+cloud success): real provider candidates for
    7 fixtures; GitHub cloud run 50245428823 verified 7/7 by independent verifier
    (null-deref-01, over-read-01, format-string-01, double-free-01, use-after-free-01,
    heap-overflow-01, stack-overflow-01). stack-overflow-01 uses live asm scan guard + explicit
    audited legacy EditManifestV1 adapter (#364); original V2 artifacts retained; candidate
    8e50aa4a... identical under both applies; previous failed runs retained.
  - #361 (#356, head f2696d29, CI green): bounded-scan asm guard authoring helper (heap + stack)
    with legacy-contract finding class fallback; #364 (#356, head 3d47d74b, module:repair):
    explicit fail-closed V3-guard -> legacy EditManifestV1 adapter; #366 (#357, head 25810f45,
    module:ai) captures provider response metadata (request IDs/timestamps/usage; 20 tests);
    #362 (#287, head b87bec47, docs) records 7/7, run 50246974972, provenance binding,
    four-surface audit results, PDF QA and P0-09 baseline; #365 (#275, head e7ab2939, module:infra)
    publishes the fixed 61-page reviewed PDF (b358d38a..., checker exit 0; initial 64-page export
    defects fixed; source bd1168a9...); M1 publication acceptance pending.
- **P0 acceptance/closeout is NOT complete.** Open P0 issues: #275 (fixed reviewed publication
  PR #365: citation cleanup, 61-page PDF b358d38a..., checker exit 0, provenance/QA/script;
  M1 publication acceptance pending),
  #283 (legacy retirement #354/#358 + GUI route/capability #355/#359 implemented pending approval;
  full parity/negative audit), #353 (7-fixture live AI #356/#361/#364; cloud/verifier evidence
  #357/#360 at 7/7), #287 (coordination tracker; acceptance package #362 updated).
  Closed completed: #276–#282, #284–#286. No production SUPPORTED claim.
- Clean main verification at `6e0f8e3b`: ruff clean; full host suite 2239 passed / 6 skipped /
  23 deselected / 123 subtests passed; scripts/check_evidence_index.py passes; docs link/index
  check OK (153 docs / 252 relative links / 4 authority plan links).
- P1-1 completion (2026-12-18): #301 c52e422, #302 c746ba3, #308 9502e7d, #303 15cf573,
  #304 aed7cb0, #305 4d9aa0b, #306 0e61d07, #307 c180e2a, #309 c77ee49; #346 attestation
  follow-up f225c34; #347 #198 narrative correction db8c259. Main is now db8c259. All P1-1
  first-slice PRs and #346 are merged; no P1-1 PRs remain open. #346 remains issuer-signed
  verification primitives only (no production trust root, sealed evaluation or admission wiring;
  no production SUPPORTED claim).

## 2. Open P1/P2 PRs (27 at snapshot: P1-2 stack 8 + #351 follow-up 1 + standalone P1 8 + standalone P2 7 + governance #349/#350 2 + acceptance-matrix #344 1; heads/base/CI/reviews must be read live from GitHub)

### 2.1 P1-1 CapabilityProfileV1 (complete on main; 0 open)

| PR | State | Head | Base | Module | Slice |
|---|---|---|---|---|---|
| #301 | MERGED c52e422 | 507f24e6 | main | contract | CapabilityProfileV1 schemas/semantics/ADR/examples (review fixes: fail-closed lifecycle, self-declared cap, strict request helpers) |
| #302 | MERGED c746ba3 | 09d35691 | main | analysis | strict capability matching/support matrix (complete requests, required dependency snapshot) |
| #308 | MERGED 9502e7d | 83da95e5 | main | contract | initial capability registry rows (EXPERIMENTAL/UNSUPPORTED) |
| #303 | MERGED 15cf573 | f742b669 | 9502e7dd | verify | OutcomeV2 capability scope binding (strict request + lifecycle binding) |
| #304 | MERGED aed7cb0 | b276a399 | 15cf573 | repair | capability repair gate (strict request/lifecycle; self-declared denied) |
| #305 | MERGED 4d9aa0b | ce5eebe4 | aed7cb08 | ai | capability AI context (strict request; display-only unsupported context) |
| #306 | MERGED 0e61d07 | 0c35bbe4 | 4d9aa0bc | gui | persisted capability view/API (rejects SUPPORTED claims/missing snapshot metadata) |
| #307 | MERGED c180e2a | acb79501 | 0e61d07f | analysis | persisted capability-view producer (requires complete dependency snapshot) |
| #309 | MERGED c77ee49 | 4217fded | c180e2af | contract | evidence-derived certification workflow (actual-UTC/explicit deps) |
| #346 | MERGED f225c34 | f02d5a4b | c77ee49c | contract | independent capability attestation verification primitives (H19); issuer-signed integrity/structural validation only; parent-directory symlink rejected; trust-root pinning, independent verifier/evaluator signatures, result recomputation and admission wiring recorded as preconditions; no SUPPORTED admission |

All P1-1 PRs merged as of 2026-12-18; none open. Review fixes from the 2026-12-17 audit remain
in force: self-assembled profiles are capped at EXPERIMENTAL, stored SUPPORTED is rejected with
supported_requires_independent_attestation, omitted now uses actual UTC, omitted/incomplete
dependency snapshots fail closed, execution requests require complete normalized scope fields
(missing_scope_fields:<path>, supported/allowed=false), partial matching is display-only, and
GUI/views reject any SUPPORTED claim or missing dependency snapshot metadata. #346 is merged as
verification primitives only and does not change derive_capability_status or wire admission; no
production capability is claimed SUPPORTED; registry rows are EXPERIMENTAL/UNSUPPORTED.

### 2.2 P1-2 binary-facts linear stack (8 PRs; merge order)

| Order | PR | Head | Base | Slice |
|---|---|---|---|---|
| 1 | #311 | 987f1a02 | main db8c259 | ELF facts (BinaryFactsV1) |
| 2 | #312 | c7f21730 | p1/binary-facts | ELF symbol facts |
| 3 | #314 | 41614a3d | p1/elf-symbols | unified BinaryFactSetV1 |
| 4 | #315 | 22908d4b | p1/unified-binary-facts | x86-64 ABI facts |
| 5 | #316 | 88eb019f | p1/abi-facts | function boundaries |
| 6 | #317 | 7e3a43ce | p1/function-boundaries | instruction site facts |
| 7 | #313 | ad6bc080 | p1/site-facts | relocation facts |
| 8 | #318 | c7dd9ffa | p1/elf-relocations | full unified facts aggregation incl. heuristic disassembly candidates + bounded CFG facts (aggregated in BinaryFactSetV1) |

All module:analysis; merge in order #311 -> #312 -> #314 -> #315 -> #316 -> #317 -> #313 -> #318
and restack children as parents land. The stack was restacked onto main db8c259 on 2026-12-18
after P1-1 completion (#305/#306/#307/#309/#346/#347 merged); #311 tests/analysis/README conflict
with the newer P1-1 capability-view entry was resolved keeping both, every slice rechecked
(tests/analysis on the top stack 201 passed, 1 skipped; module ownership checks OK; docs
links/evidence OK). Their older hxw64 review objects may still show state APPROVED but have
review_commit_id bound to the pre-restack heads (only #311 shows DISMISSED); current_head_approval
is missing for all eight current heads, so fresh CI and re-review are requested. No
strategy-generation or verifier-replacement claim is made by the analysis layer.

P1-2 acceptance follow-up: #351 (head 2405a40a, base p1/unified-facts-all #318 c7dd9ffa,
module:analysis) adds docs/analysis/binary-facts-acceptance.md (acceptance matrix + provenance,
UNKNOWN/NOT_PRESENT/UNSUPPORTED, reproducibility and non-authorization invariants) and
tests/analysis/test_binary_fact_acceptance.py, and fixes two fact-semantics issues in the P1-2
stack: (a) symbol-table presence uses section types SHT_SYMTAB/SHT_DYNSYM in both ELF and symbol
facts; identity.stripped_status stays "unknown" and full_symbol_table_absent is a structural
proxy, with symtab_present/dynsym_present in features; (b) no executable file-backed PT_LOAD
segment yields segments=[], complete=null and completeness=unknown (never complete/high; unified
decode_complete=null). Unknown relocation types retain raw numeric values (no guessed semantics;
backends must refuse unsupported types); recording an unknown is not a whole-ELF parse failure. ELF extended section numbering
(e_shnum=0 with non-zero e_shoff, count in section header 0 sh_size) is supported within
MAX_SECTION_HEADERS with shnum_encoded/extended_section_numbering fields and fail-closed
truncated/invalid/over-limit handling; PN_XNUM (e_phnum=0xffff) and SHN_XINDEX
(e_shstrndx=0xffff) are explicit unsupported errors, never reported as absent.
validates section header 0 is SHT_NULL, allows e_shstrndx == SHN_UNDEF (0) with empty names,
and now follows the ELF ABI extended-numbering threshold: extended encoding is valid only when
the actual section count is >= SHN_LORESERVE (0xff00, 65280), with e_shnum=0, non-zero e_shoff
and section0 sh_size carrying the count; MAX_SECTION_HEADERS is 65536 (~4 MiB input budget).
Small-count extended encoding fails with elf_invalid_extended_section_count; normal e_shnum >=
SHN_LORESERVE fails with elf_invalid_section_count; section0 non-SHT_NULL fails with
elf_invalid_section_header_zero. tests/analysis 194 passed, 1 skipped (optional host strip
sample); full host suite on a4e67d0f: 2359 passed, 7 skipped, 23 deselected, 123 subtests passed;
CI modules+test success. It merges after #318; if #318 changes, #351 must be rebased and
retested before merge.

### 2.3 Standalone P1 PRs (8)

| PR | Issue | Head | Module | Slice |
|---|---|---|---|---|
| #320 | #319 | 23cb5e3d | repair | P1-3 E9 trampoline binary rewriter PoC (single + batch multi-site); restacked onto main aed7cb08 |
| #322 | #321 | f9dab610 | repair | P1-4 Scribe rewrite footprint PoC + validity-argument validator; restacked onto main aed7cb08 |
| #330 | #323 | 6483877c | analysis | P1-5 evidence-bound root-cause hypothesis review + provenance-checked evidence pack |
| #329 | #324 | daf98ed0 | analysis | P1-6 S2 call/branch/format/memory candidate universe |
| #345 | #324 | b6905e9b | analysis | P1-6 frozen blind-localisation bundle + post-freeze scoring |
| #328 | #325 | 6ca4dffa | evolve | P1-7 hash-bound S3 memory snapshot validation + cross-family memory experiment pre-registration |
| #327 | #326 | 3de4b2d8 | infra | P1-8 WS6 benchmark pre-registration validator |
| #341 | #326 | 445ca469 | infra | P1-8 WS6 run-record validation, computed summaries, and aggregate benchmark report |

A docs-only acceptance-matrix PR (#344, module:infra) accompanies this batch-review guide.

#320 and #322 were restacked onto main aed7cb08 after README conflicts with the merged P1-1
capability-gate sections; targeted repair tests are 9 passed for #320 and 11 passed for #322
(separate PRs, not a 9/11 partial result; no failing targeted tests), module/docs checks OK, and
old hxw64 approvals were dismissed by the restack (fresh review requested). Other standalone
P1/P2 PRs are currently behind main but mergeable; #342 was restacked earlier. PoC-only/
declared-record scope and non-claims are unchanged.

### 2.4 Standalone P2 PRs (7)

| PR | Issue | Head | Module | Slice |
|---|---|---|---|---|
| #336 | #331 | a7a0d583 | evolve | P2-1 S4 offline candidate + human promotion records |
| #343 | #331 | fd94ce18 | evolve | P2-1 human-authorized rollback record |
| #340 | #332 | 364c8132 | evolve | P2-2 bounded S5 population archive + parent selection/offspring proposal validation |
| #338 | #333 | cbae5e1f | evolve | P2-3 S6 training pre-registration/data isolation + declared training run record |
| #339 | #334 | 3826b2c6 | infra | P2-4 WS7 partner-pilot package manifest validator + declared acceptance-record validator |
| #337 | #335 | f56a4bae | infra | P2-5 docs link/index hygiene checker + CI docs-link & evidence-index steps |
| #342 | #335 | see live PR #342 head (updated) | infra | P2-5 plan/37 current-status refresh + plan/39 merge state + authority alignment; restacked onto main db8c259 with refreshed current status (P1-1 complete, 27 open PRs, #349/#350/#351 statuses); fresh review requested |

### 2.5 Other follow-up/fix PRs (0 open; #347 merged)

#347 (#198 narrative correction: provider-called claim in LIVE.md/BEFORE-AFTER.md, 9/10 expected
action, 1 invalid plan; verified 0/12; SHA256SUMS refresh; raw JSON untouched) merged as
db8c259. It adds no repair/capability claim. No other follow-up/fix PRs remain open.

### 2.6 Governance alignment (#348)

| PR | Issue | Head | Base | Module | Slice |
|---|---|---|---|---|---|
| #349 | #348 | bf837e8 | main db8c259 | contract | governance part 1/2: contract test compatibility for current four-owner, M3-only and M3-primary/M1-alternate layouts incl. /tests/fixture/ and governance control-plane paths; /docs/fixture/ ordinary |
| #350 | #348 | e93b27ed | contract/m3-codeowners-test-compat (#349 bf837e8) | infra | governance part 2/2: M3 primary exclusive code owner for /pipeline/verify/, /tests/verify/, /guest/, /tests/guest/, /fixtures/, /tests/fixture/ and governance control-plane paths (/.github/CODEOWNERS, /.github/workflows/, scripts/check_governance_approvals.py, tests/scripts/test_check_governance_approvals.py); M1 designated alternate only for M3-authored PRs; author-conditional CI check in required modules job; workflow extracts and runs the base-branch checker when available (PR copy only for first rollout); CODEOWNERS/AGENTS/modules/plan01/tests/workflow aligned; modules CI expected to fail until M3 approves current head; bootstrap fallback emits bootstrap_trust_exception=manual_M3_review_required and requires explicit M3 manual review of the exact current head (workflow+checker+CODEOWNERS+tests) before merge |

#349/#350 implement the 2026-12-17 assessment recommendation to align formal approval authority
with M3's independent-verification responsibility. They are split to respect one-PR-one-module;
#350 is based on #349 and merges after it. For non-M3-authored PRs, an M3 APPROVED review on the
exact current head satisfies the exclusive code-owner requirement. For M3-authored PRs, an M1
APPROVED review on the exact head is required instead (GitHub disallows self-approval and
CODEOWNERS cannot be conditional on author); M1 is listed on those rules only as the designated
independent alternate. M4/M5 never satisfy exclusive paths, M2 is not a code owner, and M3 cannot
self-approve. scripts/check_governance_approvals.py runs in the required modules CI job (with
pull-requests: read), enforces this author-conditional rule and fails closed on event/API errors;
it re-fetches PR head/author before and after files/reviews via GitHub API and fails closed on
head/author change during the check; it has 20 unit/event-level tests (including
pull_request_review approved/dismissed/head-updated, true event-snapshot race and mid-check
head-change cases). The workflow listens to
pull_request_review (submitted/edited/dismissed) in addition to pull_request; the modules job runs
for both event types, the test job skips review-only events under a distinct name
"test (skipped on review)" (so skipped jobs never publish success under the required "test"
check), and module/import steps run only on pull_request. The concurrency group includes
github.event_name so review events cannot cancel a running code CI. Approval/edit/dismissal
therefore re-evaluates the required modules check without a label toggle or code change. The
governance control plane (CODEOWNERS, all workflows, the approval checker and its tests) is itself
in the exclusive-path set: a PR cannot weaken the mechanism judging it. Because GitHub uses the
PR base branch CODEOWNERS, these protections bind future PRs after landing; #350 itself still
requires M3/M1 review, and its modules job is expected to fail until M3 approves the current head
(this is the intended self-protection bootstrap). Longer-term hardening should move the
authoritative approval decision to a base-branch trusted workflow or GitHub App check. First-rollout bootstrap is explicitly recorded as bootstrap_trust_exception=manual_M3_review_required: base branch has no checker yet, so the PR copy runs; M3 must manually review the exact current head and confirm no bypass path before merge. /tests/fixture/ is included because
it holds ground-truth/regression tests;
/docs/fixture/ remains ordinary documentation under the four-person pool. modules.json top-level
description and per-module notes are aligned; approval routing is distinct from module write
scope. This is approval-routing governance only: no change to module write ownership, two-proof
rule, evidence/capability gates or production/acceptance claims. M3 review is important; M2 cannot
self-approve. The existing protect-main ruleset is not changed by this slice; M1/admin should
confirm ruleset alignment (Require review from Code Owners, stale approval dismissal, required
test/modules checks, squash merge) when merging.

### 2.7 Four-dimension status snapshot (do not collapse dimensions)

| Work | Implementation | Validation | Approval | Release / claim |
|---|---|---|---|---|
| #351 P1-2 acceptance + fact semantics | Implementation complete: acceptance doc/tests + stripped/section-type + no-exec-segment completeness + spec-threshold extended section numbering (SHN_LORESERVE 0xff00, cap 65536) + PN_XNUM/SHN_XINDEX + section0 SHT_NULL + SHN_UNDEF shstrndx | Validation: tests/analysis 201 passed (1 skipped); full host 2400 passed; docs/evidence OK; CI current | Approval: current-head review pending | Merge: blocked by dependency #318; no repair/verification/capability claim; structural symbol fields are not stripping-history proof |
| P1-1 core #301–#309 + #346 | merged on main db8c259 (core) / f225c34 (#346) | CI green on merged heads | formal approvals on merged heads | no production SUPPORTED claim; #346 verification primitives only |
| #346 attestation primitives | merged f225c34 incl. parent-directory symlink rejection and documented preconditions | 42 targeted contract tests at merge; CI green | M1 APPROVED on merged head | no admission wiring, no pinned production trust root, no independent verifier/evaluator signatures, no evaluation recomputation; no SUPPORTED |
| #342/#344 docs/status | implemented | docs link + evidence index checks; CI green on current heads | current-head review pending (old approvals dismissed) | status snapshot only; not approval or capability claim |
| #347 #198 narrative correction | merged db8c259 | evidence-index tests; CI green at merge | M1 APPROVED on merged head | no repair/generalisation claim; raw JSON untouched |
| #349/#350 governance alignment | implemented (author-conditional M3/M1 rule, CI check, governance control-plane self-protection, base-branch checker execution + bootstrap trust exception marker, review-event trigger + concurrency isolation + distinct skipped-test name, API head double-check, tests/fixture scope, modules notes) | 73 targeted tests passed (20 governance incl. control-plane/event/mid-check race); module/docs checks OK; #349 bf837e8 CI green; #350 e93b27ed test/CI pending or green, modules expected failure pending M3 current-head approval | current-head pool/M3 review pending | approval routing only; #350 not merged, main CODEOWNERS unchanged |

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
- #346 verifies issuer-signed attestation integrity and structural consistency only: it does not
  prove the caller-supplied trust root is the project-pinned root, does not include independent
  verifier receipts or evaluator signatures, does not recompute evaluation results from artifacts,
  and must never be used to write SUPPORTED; those are recorded admission-wiring preconditions.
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
