# S1.1 contract revision: 8 cases revalidated (2026-12-14)

Historical evidence — superseded for contract compliance by S1.1 is preserved
under benchmark/b-line/summary/2026-12-14-open-strategy/ and
benchmark/b-line/summary/2026-12-14-guard-live/ and in git history. This
directory records the revised contracts' audit and the revalidation of the 7
earlier guard-live candidates; the S1 stderr case is re-run under the new
contract in benchmark/b-line/summary/2026-12-14-s11/.

## What was inconsistent

The 7 guard-live candidates and the S1 candidate all used the audited
instruction-guard path with ADR-0011 cave-free injection: the injected kind is
new_pt_load (one PT_NOTE program header converted to an RX PT_LOAD) with a
4096-byte segment appended after EOF. The frozen contracts nevertheless listed
"new segment" as forbidden ("at most 256 bytes in verified-unused RX space" /
"zero cave"). Guest + case oracle verified behaviour, but allowed_edits was
never enforced mechanically. That is fixed here.

## Decision A (authorized documented injection delta)

For each case the revised contract (cases/<case>/contract.json) now carries
allowed_edits.injection with audited, per-case values:

| case | max_stub_bytes | max_data_bytes | max new segment bytes | kinds |
|---|---|---|---|---|
| juliet-cwe121-CWE129_fgets-01 | 38 | 0 | 4096 | new_pt_load |
| juliet-cwe121-CWE129_fscanf-01 | 38 | 0 | 4096 | new_pt_load |
| juliet-cwe122-c_CWE129_fgets-01 | 36 | 0 | 4096 | new_pt_load |
| juliet-cwe122-c_CWE129_fscanf-01 | 36 | 0 | 4096 | new_pt_load |
| juliet-cwe125-CWE129_fgets-01 | 33 | 0 | 4096 | new_pt_load |
| juliet-cwe125-CWE129_fscanf-01 | 33 | 0 | 4096 | new_pt_load |
| cwe476-null-deref-argv-01 | 27 | 0 | 4096 | new_pt_load |
| cwe476-null-deref-stderr-01 | 90 | 20 | 4096 | new_pt_load |

Bounds come from the actual archived manifests (stub code lengths 38/38/36/36/
33/33/27/90 bytes; data lengths 0 except 20 bytes for the stderr diagnostic;
injected segment p_filesz 4096 in every case). Conditions: RX only, no W+X,
page alignment, single injected PT_LOAD, no entry point / original segment /
new import / relocation change; a compliant zero cave is used instead when one
is large enough.

Original contracts are preserved at contracts/<case>/contract-v1.json (old
contract_sha256 recorded in the historical evidence and git history).

## Revalidation of the 7 guard-live candidates under the revised contracts

Tool: benchmark/b-line/tools/contract_compliance.py (independent re-derivation:
original SHA -> contract SHA -> fixture SHA -> instruction bytes -> declared
edits -> ELF segment delta -> reconstructed candidate -> candidate SHA).
Result (cases/<case>/compliance.json, verdict.json, candidate.elf,
edit-manifest.json): all 7 compliant=true, failed=[], and guest+oracle verdict
verified (re-executed 2026-12-14 after the revision). Summary: summary.json.

| case | compliant | verdict |
|---|---|---|
| juliet-cwe121-CWE129_fgets-01 | true | verified |
| juliet-cwe121-CWE129_fscanf-01 | true | verified |
| juliet-cwe122-c_CWE129_fgets-01 | true | verified |
| juliet-cwe122-c_CWE129_fscanf-01 | true | verified |
| juliet-cwe125-CWE129_fgets-01 | true | verified |
| juliet-cwe125-CWE129_fscanf-01 | true | verified |
| cwe476-null-deref-argv-01 | true | verified |

The S1 stderr case was re-authored and re-applied under the new contract:
see benchmark/b-line/summary/2026-12-14-s11/.

## Boundary

The revalidation proves contract compliance of the existing candidates under
the revised contracts and re-confirms the oracle verdict; it does not claim
that the old contract text was satisfied. Old evidence is retained but is not
evidence of compliance with the old contract.


## Review round 2

All 7 candidates were re-checked with the hardened checker (29 checks each: edit
name whitelist, patch_site at the frozen site redirecting to the stub, stub inside
the authorized injected segment, single authorized PHDR delta, contract.binary_sha256,
segment p_align). All remained compliant=true and verified; compliance.json files in
cases/<case>/ were regenerated on 2026-12-14.


## Review round 3 (S1.1.2)

Compliance re-generated with the shared stub/data cap checks (30 checks per case);
all 7 candidates remained compliant=true and verified. The zero-cave path (not used
by these 7 cases) is covered by synthetic positive/negative tests: cave must lie in
an original executable non-writable PT_LOAD; stub/data caps enforced on both paths.
