evidence-level: static-only
# P3 #116 B-line regression availability

Frozen manifest: 41 Juliet cases; 5 records with `defect_site_kind == "store"`; 4 of them have `status == "supported"`.
The plan asks for 8 store-kind cases, so **3** template instances are absent.

## Recorded store-kind cases

| case_id | manifest | recorded site | recorded instruction | actual store | store bytes | patchable | reason |
|---|---|---|---|---|---:|---|---|
| juliet-cwe121-CWE129_fgets-01 | supported | 0x401308 | `mov -0x4(%rbp),%eax` | `mov dword ptr [rbp + rax*4 - 0x40], 1` | 8 | False | `store_longer_than_5_byte_redirect` |
| juliet-cwe121-CWE129_fscanf-01 | supported | 0x4012be | `mov -0x8(%rbp),%eax` | `mov dword ptr [rbp + rax*4 - 0x30], 1` | 8 | False | `store_longer_than_5_byte_redirect` |
| juliet-cwe122-c_CWE129_fgets-01 | supported | 0x4013a3 | `mov -0x4(%rbp),%eax` | `mov dword ptr [rax], 1` | 6 | False | `store_longer_than_5_byte_redirect` |
| juliet-cwe122-c_CWE129_fscanf-01 | supported | 0x401359 | `mov -0x14(%rbp),%eax` | `mov dword ptr [rax], 1` | 6 | False | `store_longer_than_5_byte_redirect` |
| juliet-cwe121-CWE129_large-01 | unsupported | 0x401287 | `mov -0x8(%rbp),%eax` | `-` | - | False | `analysis_only_unsupported` |

The recorded address points at the **load** that computes the index; the
real store follows it and is 6-8 bytes long.  A 5-byte E9 redirect cannot
displace it without instruction splitting or a longer redirect, so every
recorded store case is `unsupported` for the current mechanism.

## sudo

- `localisation.status = manual`
- `repair_status = unsupported`
- binary: ELF64 ET_EXEC EM_X86_64 little-endian non-PIE, with .debug_info, not stripped
- exact faulting instruction: not claimed (no exact site)

## Four-bucket distribution

| verified | rejected | unsupported | unmeasured |
|---:|---:|---:|---:|
| 0 | 0 | 5 | 4 |

5 recorded store cases are unsupported by the current mechanism; 3 absent
store template instances + 1 sudo PIE case stay unmeasured.  No fabricated
fixture, no guest execution, no verdict.

## Why the earlier P3 report said 7 missing

The first report scanned only `summary/live/summary.json` (1 store case)
and assumed 8 - 1 = 7 missing.  That was wrong: the frozen
`cases/manifest.json` carries 5 store records.  This report uses the
manifest as ground truth; the correct gap is 3, not 7.

## Template names

The frozen corpus does not map these case ids to the 8 synthetic template
names in `docs/repair/experiments/116-deliverables`.  Those names are
generic shapes, not corpus identities; M5 will not invent a mapping.

## M1 decisions applied (2026-12-13)

- ET_DYN/PIE is in P3 scope, gated and default-off.
- Acceptance: static compile + schema-valid manifest + repair-side
  certificate; V4/guest stays not_run/unverified.
- Gating flips only after M3 accepts P1 frame and P2 ET_DYN on synthetic
  AND real prepared cases.
- sudo source/licence/exact site is M1/M4-owned; stays unsupported.
