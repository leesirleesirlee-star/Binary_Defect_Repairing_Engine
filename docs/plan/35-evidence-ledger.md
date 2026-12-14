# 35 — Evidence ledger: canonical paths, denominators and claim wording

- **Status:** current evidence ledger (WS1 of [plan/34](34-generality-delivery-plan.md)), 2026-12-15.
- **Machine companion:** `benchmark/b-line/summary/evidence-index.json`
- **Validator:** `python scripts/check_evidence_index.py` (tests: `tests/scripts/test_evidence_index.py`)
- **Scope:** B-line corpus + S1/S1.1/S1.2/S2/S3 evidence under `benchmark/b-line/summary/`. The seven-fixture frozen baseline (`fixtures/` + `docs/plan/evidence/local-2026-12-12/`) is a separate historical/regression scope and is not counted here.

This is the one place to look up "what number is current?" before writing a claim. It does not replace the evidence files; it points to them and states what they do and do not prove.

## 1. Current numbers in one table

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
5. Added `scripts/check_evidence_index.py` and six tests. The checker fails on: manifest hash/count/set drift, wrong canonical gate, a compliance-set mismatch, an unlisted active evidence directory, missing/incomplete active SHA256SUMS, or any checksum mismatch under `summary/`.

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
