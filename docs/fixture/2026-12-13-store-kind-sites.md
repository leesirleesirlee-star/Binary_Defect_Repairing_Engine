# Store-kind real-site freeze (2026-12-13)

Status: **site evidence frozen; fixture registration is the next M3 step**.

These are the four `status=supported` B-line records whose defect site is a
store.  M4's `localise_store_site` decoded the exact instruction from the
faulting PC; the manifest's old `defect_site_address` pointed at the preceding
index **load**, not at this store.  No ELF was executed on the host to produce
this table.

| case | class | site | instruction | bytes | length | operands |
|---|---|---|---:|---|---:|---|
| `juliet-cwe121-CWE129_fgets-01` | stack-buffer-overflow | `0x40130d` | `mov dword ptr [rbp + rax*4 - 0x40], 1` | `c7 44 85 c0 01 00 00 00` | 8 | destination `rbp`, source `1` |
| `juliet-cwe121-CWE129_fscanf-01` | stack-buffer-overflow | `0x4012c3` | `mov dword ptr [rbp + rax*4 - 0x30], 1` | `c7 44 85 d0 01 00 00 00` | 8 | destination `rbp`, source `1` |
| `juliet-cwe122-c_CWE129_fgets-01` | heap-buffer-overflow | `0x4013b7` | `mov dword ptr [rax], 1` | `c7 00 01 00 00 00` | 6 | destination `rax`, source `1` |
| `juliet-cwe122-c_CWE129_fscanf-01` | heap-buffer-overflow | `0x40136d` | `mov dword ptr [rax], 1` | `c7 00 01 00 00 00` | 6 | destination `rax`, source `1` |

Source records:

```text
benchmark/b-line/cases/juliet-cwe121-CWE129_fgets-01
benchmark/b-line/cases/juliet-cwe121-CWE129_fscanf-01
benchmark/b-line/cases/juliet-cwe122-c_CWE129_fgets-01
benchmark/b-line/cases/juliet-cwe122-c_CWE129_fscanf-01
```

The fifth recorded store (`juliet-cwe121-CWE129_large-01`) is
`status=unsupported` and remains synthetic-only.  The three absent template
instances have no `case_id` and are not invented.

## Correction against the old B-line records

The four `benchmark/b-line/cases/*/fixture-manifest.json` records still carry the
preceding index **load** as `defect_site`.  They must be corrected by their owner
(`benchmark/` is M1/infra), not in this fixture-owned document:

| case | old record | corrected store |
|---|---|---|
| `juliet-cwe121-CWE129_fgets-01` | `0x401308`, `8b45fc` | `0x40130d`, `c74485c001000000` |
| `juliet-cwe121-CWE129_fscanf-01` | `0x4012be`, `8b45f8` | `0x4012c3`, `c74485d001000000` |
| `juliet-cwe122-c_CWE129_fgets-01` | `0x4013a3`, `8b45fc` | `0x4013b7`, `c70001000000` |
| `juliet-cwe122-c_CWE129_fscanf-01` | `0x401359`, `8b45ec` | `0x40136d`, `c70001000000` |

The corrected store is the instruction that follows the index load + `cltq`.
This document freezes the corrected side; it does not rewrite M1's benchmark
records.

## Why the full fixture files are not frozen yet

All four stores are 6–8 bytes.  A 5-byte E9 site redirect cannot cover them.
PR #189 supplies overwrite-5 + replay-full; the real Juliet binaries have no
zero-filled RX cave, so PR #195/#201 inject executable space.  The verifier
acceptance (#208) and the fixture `call|store` union (#216) are now merged.

The remaining sequence is:

```text
M1: correct the four benchmark/b-line fixture-manifest records (infra scope)
M3: generate the four lowercase fixture directories from the frozen cases
M3: register them as static_only and run cave-free V0–V5
```

Until the fixture directories are generated and verified, these four rows stay
**site-frozen / static-only**, not `verified`.
