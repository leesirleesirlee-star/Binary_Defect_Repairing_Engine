# 35 — Evidence ledger: canonical paths, denominators and claim wording

- **Status:** current evidence ledger (WS1 of [plan/34](34-generality-delivery-plan.md)), 2026-12-15.
- **Machine companion:** `benchmark/b-line/summary/evidence-index.json`
- **Validator:** `python scripts/check_evidence_index.py` (tests: `tests/scripts/test_evidence_index.py`)
- **Scope:** B-line corpus + S1/S1.1/S1.2/S2/S3 evidence under `benchmark/b-line/summary/`. The seven-fixture frozen baseline (`fixtures/` + `docs/plan/evidence/local-2026-12-12/`) is a separate historical/regression scope and is not counted here.

This is the one place to look up "what number is current?" before writing a claim. It does not replace the evidence files; it points to them and states what they do and do not prove.

## 1. Current numbers in one table

**Canonical machine-checked claim line (derived from evidence-index.json):** manifest 44 records / 19 supported / 25 unsupported; 17-case gate 17 verified; post-gate CWE-476 2 cases; compliance-covered 8 cases; behaviour-only 11 cases.

| Layer | Denominator | Result | What it proves | What it does **not** prove |
|---|---:|---|---|---|
| B-line manifest (`benchmark/b-line/cases/manifest.json`, SHA-256 `6537a6d3…`) | 44 records | **19 supported / 25 unsupported**; 43 distinct binaries total, **18 distinct binaries supported** | The prepared corpus and its declared support boundary | That 19 cases are verified, or that a gate covers them |
| Closed-mechanism B-line gate — **canonical nested copy** `2026-12-13-universality/2026-12-13-universality/` | 17 runnable | **17 verified**, gate accepted, baseline 0.0 → candidate 1.0 | Closed `guard`/`skip`/`replace` baseline on its 17-case set; behaviour oracle + gate | Current 19-case coverage; independent compliance; unseen binaries; any class beyond its five |
| S1.1 independent compliance (`2026-12-14-s11-contract-revision/` + `2026-12-14-s11/`) | 19 supported cases | **8 covered cases / 20 compliance records across six active runs** | Independent contract-aware edit compliance for the six Juliet guard cases + `cwe476-null-deref-argv-01` + `cwe476-null-deref-stderr-01` | That the other 11 supported cases are compliance-checked |
| Behaviour-only supported cases | 19 supported − 8 compliance = **11** | 10 CWE-134 in-place cases + `cwe416-uaf-argv-01` | Behaviour/oracle evidence under earlier contracts | Independent compliance under the revised S1.1 policy |
| S1 open-strategy evidence (`2026-12-14-s11/`) | 1 case | `cwe476-null-deref-stderr-01` composed strategy: verified + compliant | One prompted composition outside the closed enum can pass | Autonomous discovery or cross-class transfer |
| S1.2 GUI live (`2026-12-14-s12-live/`) | same 1 stderr case | history-first reuse, no-key reuse, prompted discovery, legacy regression | Wiring into the GUI live flow for the same case | New gate denominator or cross-case transfer |
| S2 blind localisation (`2026-12-14-s2-blind/`) | 8 guard cases (7 distinct binaries) | top-1 **5/8**, top-3 **8/8**, blind repair accepted **3/8**; 258,887 tokens | Hidden-site localisation with multi-hypothesis evidence on this frozen set | Unseen-program generalisation; different defect classes; a sealed holdout |
| S3.1 experience memory (`2026-12-14-s3-memory/`) | 4 held-out cases | top-1 2/4 → 3/4; repair 1/4 → 2/4; tokens 102,691 → 116,297 | A small memory experiment; gain concentrated in same-binary transfer | A sealed holdout or broad memory benefit |
| S3.2 memory gating (`2026-12-14-s3.2-memory-gating/`) | 4 held-out cases | `binary_only` arm: top-1 3/4, repair 2/4, 6 attempts, 6 guest, 120,485 tokens | Gate/budget mechanics and a conservative arm | Token savings or general memory effect |
| S3.3 similarity gate (`2026-12-14-s3.3-similarity-gate/`) | 4 held-out cases | top-1 3/4, repair 2/4, 6 attempts, 5 guest, 107,762 tokens; outcomes identical to `binary_only` | A fresh arm testing cross-binary high-similarity hints | Any independent behavioural benefit over `binary_only`; it recommends keeping `binary_only` default |

Class composition of the 19 supported records: stack-buffer-overflow 2, heap-buffer-overflow 2, buffer-over-read 2, uncontrolled-format-string 10, use-after-free 1, null-pointer-dereference 2.

## 2. Canonical paths vs historical copies

| Purpose | Canonical path | Historical / do not use as current |
|---|---|---|
| Manifest | `benchmark/b-line/cases/manifest.json` | top-level `benchmark/b-line/manifest.json` is the older preparation manifest, not the case-status source |
| 17-case gate | `benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality/` | `benchmark/b-line/summary/2026-12-13-universality/` top level is the old **16-case / 10-verified / rate 0.5** overview |
| Old generality batch | — | `benchmark/b-line/summary/2026-12-13-generality/` (old 46-case template/live set; manifest hash `c49db703…`) |
| Old sweep summaries | — | `benchmark/b-line/summary/summary.json`, `summary.md`, `LIVE.md`, `SMOKE.md`; `summary.json` still records old manifest hash `c49db703…`, not current `6537a6d3…` |
| Current ledger | `benchmark/b-line/summary/evidence-index.json` + this file | outdated prose copies; the validator must pass |

Canonical direction for claims:

- **17/17** means the closed-mechanism gate on its **17-case runnable set**, using nested path above. It is **behaviour-only** and gate accepted.
- The canonical gate covers the 17 supported cases before the two CWE-476 probes were added; the two missing supported cases are exactly `cwe476-null-deref-argv-01` and `cwe476-null-deref-stderr-01`.
- **19 supported** is the manifest denominator. There is **no unified 19-case gate**. Never write "19/19 verified".
- **8 compliance-covered** is distinct-case coverage across six active runs. It is not "17/17 compliant" or "all supported compliant".
- S2/S3 are separate research tracks. They do not enlarge the gate denominator and are not a sealed holdout.

## 3. What WS1 changed (ledger hygiene)

1. Declared the **nested** universality directory canonical and recorded the top-level 16-case copy as historical — without moving or rewriting hash-bound evidence files.
2. Added complete `SHA256SUMS` to the nine active `2026-12-14-*` evidence directories:
   `open-strategy`, `guard-live`, `s11`, `s11-contract-revision`, `s12-live`, `s2-blind`, `s3-memory`, `s3.2-memory-gating`, `s3.3-similarity-gate`.
3. Reconciled the historical `2026-12-13-generality/SHA256SUMS` mismatch: two narrative files (`BEFORE-AFTER.md`, `live/inplace-2026-12-13/INPLACE.md`) had been edited after the sums were produced (both in commit `7a1d435`), leaving 2/6 mismatches. The sums are regenerated from the current files; all 15 SHA256SUMS files under `summary/` now validate (top-level `SHA256SUMS` plus nine active dirs, five historical/other manifests).
4. Added `benchmark/b-line/summary/evidence-index.json`: manifest hash/counts/sets, canonical and historical gate facts, compliance coverage and active evidence directory inventory.
5. Added `scripts/check_evidence_index.py` and seven tests. The checker fails on: manifest hash/count/set drift, wrong canonical gate, a compliance-set mismatch, an unlisted active evidence directory, missing/incomplete active SHA256SUMS, any checksum mismatch under `summary/`, or stale/incomplete WS1 claim docs (FINAL section 11.5 banner + canonical nested pointer + post-gate CWE-476 correction + no 19/19 wording; summary README pointers and reconciled-checksum wording; both historical marker files).
6. **WS1 follow-up corrections (2026-12-15, second review round):**
   - **Checksum completeness clarification.** A local WS1 verification initially
     saw three active `SHA256SUMS` fail completeness because the working copy
     contained untracked, gitignored arm logs (`*.log`, .gitignore line 17):
     `arms/baseline/baseline-arm.log`, `arms/memory/memory-arm.log` (s3-memory)
     and `arms/gated/gated-arm.log` (s3.2/s3.3). Those logs are local run
     artifacts, not tracked evidence; the merged `SHA256SUMS` (402 file hashes
     across the nine active dirs) are complete over the tracked/clean tree and
     pass in CI. Do not add untracked `*.log` files to checksum manifests; the
     verification here was rerun after removing the untracked local copies, and
     the merged checksums were kept unchanged.
   - added `benchmark/b-line/summary/HISTORICAL.md` and `benchmark/b-line/summary/2026-12-13-universality/HISTORICAL.md` markers (no hash-bound evidence file moved or modified).
   - FINAL section 11.5 now actually carries the WS1 superseded banner, canonical nested link, 44/19/25 + 17-case gate + 2 post-gate CWE-476 + 8 compliance / 11 legacy accounting, and the gate-scoped CWE-476 row correction (the merged WS1 had only updated the top-of-file banner).
   - **marker links and commands fixed (PR #259 review).** Both HISTORICAL.md
     files now point at existing targets only: `docs/plan/35-evidence-ledger.md`,
     `evidence-index.json` and `python scripts/check_evidence_index.py`; the
     non-existent `EVIDENCE-INDEX.md` / `scripts/evidence_index.py` references were
     removed. The checker resolves every Markdown link target and every
     `python scripts/<file>.py` command mentioned in the markers and fails on
     missing targets or stale references.
   - **numeric/semantic guard strengthened (PR #259 review).** The canonical
     claim line is derived from evidence-index.json:
     `manifest 44 records / 19 supported / 25 unsupported; 17-case gate 17 verified;
     post-gate CWE-476 2 cases; compliance-covered 8 cases; behaviour-only 11 cases`.
     It must appear verbatim in FINAL 11.5, the summary README and this ledger;
     the FINAL section must also carry the label-specific Chinese phrases
     (17-case gate, 2 个 post-gate CWE-476 probes, 独立 compliance 覆盖 **8** 个
     cases, 其余 **11** 个 legacy behaviour-only, 19-case gate); swapped numbers
     or labels (e.g. 8 compliance / 11 behaviour-only reversed, 44/19/25
     relabelled, 17-case gate -> 19-case gate) and 19/19 wording fail. Tests
     cover number swaps, label swaps, index-derived drift, broken marker links
     and missing command targets (7 tests).
   - **marker path assertions, root containment and dynamic labels (PR #259
     final review).** The top-level marker's links
     (`../../../../docs/plan/35-evidence-ledger.md` and `../evidence-index.json`)
     resolve correctly from its one-level-deeper directory; the summary marker
     uses `../../../docs/plan/35-evidence-ledger.md` and `evidence-index.json`.
     Tests now assert the exact resolved repo-relative target sets for BOTH
     markers (including the nested canonical directory for the top-level
     marker) and reject the wrong forms in either direction. `_marker_link_errors`
     rejects any link whose resolved target is outside the repository root
     (e.g. an existing `/etc/hosts`) so external files cannot produce a
     false pass. `canonical_claim_phrase` / `semantic_claim_phrases` now
     derive the gate run/verified counts and the post-gate probe count/label
     (from `supported_cases_missing_from_gate` case ids) from
     evidence-index.json, so rebuilding the gate or adding a different-class
     probe changes the required claim line and labels automatically; tests
     cover a rebuilt 19-case gate and a CWE-121 missing probe. 8 tests.
   - **final review fixes (PR #259 review round 3).** Removed the dead
     `2026-12-13-generality/CHECKSUMS-REGEN.md` reference from the summary marker
     (it now points here, section 3 Checksum reconciliation detail);
     `_marker_link_errors` now also validates path-like inline code spans
     (resolved from the marker directory or repo root; must exist and stay
     inside the repo root), so dead backtick paths cannot slip through again.
     Corrected the active SHA256SUMS total from 401 to **402** entries
     (126+10+12+38+29+86+47+26+28). `validate_claim_docs` no longer hardcodes
     CWE-476: the required post-gate token/label comes from the index; tests
     cover a fully consistent CWE-476 -> CWE-121 post-gate probe update across
     FINAL 11.5, README, plan/35 and index (9 tests). Follow-up cleanup:
     validate_claim_docs now requires index (missing index raises TypeError
     instead of falling back to hardcoded CWE-476/labels); 10 tests.

### Checksum reconciliation detail

The historical `2026-12-13-generality/SHA256SUMS` entries were produced before later narrative edits. The two recorded hashes were:

- `live/inplace-2026-12-13/INPLACE.md`: old `859b077e…` → actual `3f11c10f…`
- `BEFORE-AFTER.md`: old `1cdec17d…` → actual `4bb7984b…`

Both files were last changed by `7a1d435`; the regenerated sums describe the current immutable tree. This is a documented checksum re-generation for historical narrative files, not a change to raw evidence or verdicts.

## 4. Claim wording: allowed vs forbidden

Allowed (use these exact scopes):

- "B-line closed-mechanism gate: **17/17 verified** on its 17-case runnable set, gate accepted (behaviour oracle; pool 10/17 CWE-134); not a 19-case or general claim."
- "Current B-line manifest: **44 records / 19 supported / 25 unsupported**, 18 distinct supported binaries."
- "**8 of 19** supported cases have S1.1 independent compliance; the other 11 have behaviour-only evidence."
- "S2 blind localisation: top-1 5/8, top-3 8/8, blind repair 3/8 on 8 guard cases (7 distinct binaries); no sealed holdout."
- "S3.3 similarity gating showed no independent behavioural benefit over `binary_only` in this 4-case sample; `binary_only` remains the conservative default."

Forbidden without a new gate and a new ledger update:

- "19/19 verified", "all supported cases compliant", "17/17 is general", "sealed holdout", "unseen-binary generalisation";
- presenting S2/S3 experiments as product general capability or as the B-line gate;
- quoting the top-level 16-case universality summary as the 17/17 result;
- treating old 46-case summary numbers or old manifest hash as current.

## 5. How to update the ledger

1. Put a new run in a new dated directory under `benchmark/b-line/summary/`; never overwrite an existing evidence run.
2. Generate a complete `SHA256SUMS` for the new directory (all files except `SHA256SUMS`; POSIX relative paths; SHA-256 hex).
3. Add the directory to `active_evidence_dirs` in `evidence-index.json` with its track/status; if it adds compliance records or changes supported coverage, update the `compliance` and `manifest` sections; never edit the verified counts to make the checker pass.
4. Update this ledger's tables and any affected claim wording.
5. Run `python scripts/check_evidence_index.py` and `python -m pytest -q tests/scripts/test_evidence_index.py`. The checker does not judge experiment quality — it enforces ledger/checksum consistency only.

The current index was written against `snapshot_commit = 51eeb3e0a93cc819a6e3dcfd443ea7614f9031bd` (2026-12-15, after S3.3 and the S3.3.1 audit corrections in #258). Future evidence additions must be reconciled here; the snapshot commit will naturally become historical.

## 6. Related authority

- [plan/34 — delivery plan](34-generality-delivery-plan.md) (WS1 scope; two-proof/B-line scope rules)
- [plan/33 — progress reset](33-generality-progress-reset.md) (historical blockers; current numbers superseded by this ledger)
- [plan/31 — open strategy evolution](31-open-strategy-evolution.md) (S1/S1.1/S1.2 evidence)
- [summary evidence index](../../benchmark/b-line/summary/README.md)
- [plan/32 — independent verification red line](32-independent-verification-redline.md)
