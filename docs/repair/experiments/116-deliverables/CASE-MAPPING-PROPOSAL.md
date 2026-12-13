# M3 fixture-freeze response: store-kind case mapping

**Status:** M5 proposal for M4/M1 confirmation. This is not an authoritative
corpus mapping and it does not invent case ids.

## 1. The "seven cases" do not exist in the frozen corpus

`benchmark/b-line/cases/manifest.json` contains **5** records with
`defect_site_kind == "store"`, not 7 and not 8:

| case_id | manifest status | recorded site | actual store | store bytes |
|---|---|---|---:|---:|
| `juliet-cwe121-CWE129_fgets-01` | supported | 0x401308 | `mov dword ptr [rbp+rax*4-0x40], 1` | 8 |
| `juliet-cwe121-CWE129_fscanf-01` | supported | 0x4012be | `mov dword ptr [rbp+rax*4-0x30], 1` | 8 |
| `juliet-cwe122-c_CWE129_fgets-01` | supported | 0x4013a3 | `mov dword ptr [rax], 1` | 6 |
| `juliet-cwe122-c_CWE129_fscanf-01` | supported | 0x401359 | `mov dword ptr [rax], 1` | 6 |
| `juliet-cwe121-CWE129_large-01` | unsupported | 0x401287 | `mov dword ptr [rbp+rax*4-0x30], 1` | 8 |

The earlier "7 missing" was M5's error: it scanned only
`summary/live/summary.json`. The corrected gap is **3 absent template
instances**, and those three have **no case_id in the repository**. M3 must
not freeze seven real fixtures from M5's synthetic specs.

## 2. Proposed mapping to the eight generic template specs

These names are generic shapes in
`docs/repair/experiments/116-deliverables/STORE-KIND-TEMPLATES.md`; the corpus
has no authoritative case-to-template table.

| case_id | proposed template | freeze type | contract/cases/provenance source |
|---|---|---|---|
| `juliet-cwe121-CWE129_fgets-01` | `stack-array-store` | real fixture (after M4 #181) | `benchmark/b-line/cases/<id>/` + `cases/manifest.json`; Juliet v1.3 CC0 |
| `juliet-cwe121-CWE129_fscanf-01` | `stack-array-store` | real fixture (after M4 #181) | same |
| `juliet-cwe122-c_CWE129_fgets-01` | `heap-array-store` | real fixture (after M4 #181) | same |
| `juliet-cwe122-c_CWE129_fscanf-01` | `heap-array-store` | real fixture (after M4 #181) | same |
| `juliet-cwe121-CWE129_large-01` | `stack-array-store` | synthetic only | manifest says `unsupported` (no argv/stdin/env channel); do not freeze a real repair fixture |

The other template names (`stack-struct-store`, `heap-struct-store`,
`memcpy-byte-store`, `heap-stride-store`, `stack-byte-store`,
`heap-indexed-store`) are **not represented by any recorded case**; M3 should
treat them as M5 synthetic samples, not real fixtures.

## 3. Which cases are real vs synthetic

- Real fixture candidates: the four `status == "supported"` records above.
  They still need:
  - exact store site from M4 #181 (the recorded address is the preceding load);
  - store instruction length 6-8 bytes, which exceeds the current 5-byte E9
    redirect, so M1 must decide instruction-splitting / longer redirect before
    a real apply is possible;
  - NOP padding or an instruction-splitting plan, plus an RX cave;
  - M1/M4 re-frozen contract/cases at the store site (M5 must not edit
    `benchmark/b-line/**`).
- Synthetic samples: M5 already owns all eight under
  `store-kind-samples/`; they must not be counted as real fixtures.
- `juliet-cwe121-CWE129_large-01`: synthetic only; the manifest marks it
  `unsupported` for the case model.

## 4. Contract/cases/provenance sources

For the four real candidates:

- `benchmark/b-line/cases/<case_id>/contract.json`
- `benchmark/b-line/cases/<case_id>/cases/cases.json`
- `benchmark/b-line/cases/<case_id>/site/target/roles.json`
- `benchmark/b-line/cases/<case_id>/vuln.elf`
- `benchmark/b-line/cases/manifest.json` (site kind/address, hashes)
- `benchmark/b-line/manifest.json` (Juliet v1.3, CC0 provenance)

These are **existing case-model files**; they are not a store-site repair
contract. M1/M4 must re-freeze them at the corrected store site. M5 cannot
supply sudo source/licence/exact site; see `M1-DECISIONS.md`.

## 5. What M3 can freeze now

- Manifest/schema shape from the eight synthetic samples: yes.
- Real fixtures for the five commands above: blocked on M4 #181 + M1 contract
  re-freeze + M1 instruction-splitting decision.
- Seven real fixtures: impossible; only five case ids exist.
