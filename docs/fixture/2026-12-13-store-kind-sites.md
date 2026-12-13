# Store-kind real-site freeze (2026-12-13)

Status: **site evidence frozen; full fixture freeze still gated on #201/#202**.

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

## Why the full fixture files are not frozen yet

All four stores are 6–8 bytes.  A 5-byte E9 site redirect cannot cover them.
PR #189 supplies overwrite-5 + replay-full; the real Juliet binaries have no
zero-filled RX cave, so PR #195/#201 inject executable space.  A cave-free
candidate currently fails V0/V1 because the verifier still requires the
program-header table and `PT_LOAD` count to be byte-identical.

The remaining sequence is:

```text
M1: approve the documented PT_LOAD exception (ADR 0001)
M5: declare the injection delta in the manifest (#201)
M3: accept exactly that delta in V0/V1/V4 (#202) + full V0–V5 test
M3: copy the four case directories into fixtures/ and register them
```

Until #201/#202 land, these four rows stay **site-frozen / static-only**, not
`verified`.
