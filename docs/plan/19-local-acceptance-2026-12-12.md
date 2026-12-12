# Local acceptance plan — 2026-12-14 morning (no external dependencies)

**Status:** plan + completion ledger for the 2026-12-14 acceptance, written on
2026-12-12 after the scope decision: the acceptance must run on this Mac with no
network, no external data and no GitHub permissions. Anything whose flow requires
an external input is deleted from the 12/14 scope. This document is the single
scope/evidence reference for the acceptance; older docs keep their history but
their external-dependency items are not acceptance claims anymore.

## 0. Scope decision (what is removed)

| Removed from 12/14 scope | Reason |
|---|---|
| Huawei-designated binaries + business scenarios | no assets were provided; no business oracle |
| Real-CVE benchmark (20–50) / ARVO / OSS-Fuzz / Magma | requires external download, licenses and build environments |
| 1900+ scale and hour-level efficiency metric | no real sample; would be an unsupported claim |
| GitHub Actions CWE-125 matrix + real Valgrind in CI | workflow scope/permissions are external; replaced by local Lima guest evidence |
| Whole-program formal equivalence | undecidable; only a bounded guard-level certificate is claimed |
| General combinatorial search evaluated on a real corpus | needs an external corpus; the bounded prototype stays a demo only |
| CWE-190 new primitive / narrow subclass | local but not completable tonight; out of scope |
| Route 2 (decompile → C → recompile) | already removed by the team-lead decision |
| F2/F3 formal research | research; only the existing F1 guard certificates are claimed |

## 1. What is delivered locally tonight

| ID | Deliverable | Acceptance signal | Status |
|---|---|---|---|
| L1 | Baseline regression | ruff clean; non-guest pytest exit 0; logs in var/local-accept/ | done |
| L2 | Local guest evidence for seven classes | 6 schema-2 fixtures re-run locally (original + candidate) and verified V0–V4; stack-overflow-01 replays the signed G3 record | done |
| L3 | One-command local acceptance | scripts/accept_local.py --all ran offline and wrote the evidence bundle (PASS, about 35 s) | done |
| L4 | Formal guard certificates | scripts/formal_verify.py: 7/7 proved (4 Z3 + 3 construction) | done |
| L5 | Offline chain rerun | demo_multiclass 6/6; run_benchmark (7); case-oracle example; evaluation snapshot (7) | done |
| L6 | CWE-415 fixture | local cross-compiled base + bypass_call candidate + local guest V0–V4 verified (double-free-01) | done |
| L7 | Docs and claim alignment | FINAL-REPORT/README/START-HERE/coverage/plan docs updated; removed items are not claimed | done |
| L8 | Acceptance pack | 10-minute demo script + Chinese results one-pager + evidence index | done |
| L9 | Local commit | clean tree, one local commit, nothing pushed | done (local commit; not pushed) |

## 2. Evidence layout

    docs/plan/evidence/local-2026-12-12/
      summary.json                 machine-readable matrix + hashes
      summary.md                   reviewer-facing summary
      <fixture>/
        original.json              guest observation of the frozen original
        candidate.json             guest observation of the candidate
        verdict.json               deterministic V0–V5 verdict
      g3/                          replayed signed G3 evidence (not re-executed)
      (double-free-01/ if L6 completes)

Guest environment: Lima VM binaryrepair (aarch64 Ubuntu 24.04) with qemu-x86_64
binfmt for x86-64 ELF execution. The host never executes an ELF. Candidate bytes
are produced offline by the deterministic chain; only the disposable guest runs
the original and the candidate.

## 3. Reproduction

Prerequisites: the Lima guest is running; host Python is the local venv with
capstone/pyelftools/jsonschema/pytest/z3 installed. No network is used.

    limactl list
    <venv-python> scripts/accept_local.py --all

Expected: the script prints a per-fixture verdict table, writes the evidence
bundle and exits 0; summary.md shows seven classes with local V0–V4 pass and
V5 not_run (recorded honestly).

## 4. 2026-12-14 demo (10 minutes)

1. Show limactl list and the local venv; state that the demo runs offline.
2. Run scripts/accept_local.py --all; show the summary table.
3. Open docs/plan/evidence/local-2026-12-12/summary.md; walk the seven rows.
4. Run scripts/formal_verify.py; show 7/7 proved and the guard-level scope.
5. Show one verdict.json with V0–V4 pass, V5 not_run, candidate hash.
6. State the removed items and the honest boundary (this section 0 + summary).

## 5. Honest boundaries (must be stated at acceptance)

- The claim is seven controlled fixtures with a frozen contract/corpus and local
  guest evidence — not Huawei acceptance, not 1900+ coverage, not whole-program
  correctness.
- Formal layer is a bounded SMT guard certificate (F1) plus the deterministic
  V0–V5 verifier; no whole-program equivalence proof.
- CWE-190/908 and application-layer CWE Top-25 classes remain unsupported or
  analysis-only; CWE-415 is included only if the local fixture is verified.
- CI/Valgrind/Huawei/real-CVE items are external dependencies and are not part of
  the 12/14 acceptance.

## 6. Link to the earlier documents

- docs/plan/16-requirement-evidence-chain.md — requirement mapping; its external
  gaps are now marked "removed from 12/14 scope".
- docs/plan/17-upgrade-batch-2026-12-12.md and 18-benchmark-and-search.md — the
  upgrade batch is merged (#110/#112); their external-corpus/CI items are not
  acceptance claims.
- docs/acceptance/2026-12-14-demo.md — reviewer script (local-only).
- docs/plan/14-coverage-matrix.md — the class boundary.
