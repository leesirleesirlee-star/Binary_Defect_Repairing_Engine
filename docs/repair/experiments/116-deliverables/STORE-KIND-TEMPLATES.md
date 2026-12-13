# Eight store-kind template specifications (synthetic samples)

These are **generic shapes**, not a mapping to the five recorded
manifest store cases or the three absent template instances.  The
frozen corpus has no authoritative case->template name table.
Each row has a synthetic candidate + manifest under
`store-kind-samples/<nn>-<name>/`; M3 can freeze the manifest shape, but
the real fixture still needs contract/cases/provenance from M1/M4.

Common guard intent: `cmp {index}, {capacity_bytes}` then `jae .reject`;
`index` binds to `rax`, `capacity_bytes = 32` (placeholder).

| # | template | defect class | instruction | shape |
|---|---|---|---|---|
| 1 | `stack-array-store` | stack-buffer-overflow | `89 44 85 d0` | `mov [rbp+rax*4-0x30], eax` |
| 2 | `stack-struct-store` | stack-buffer-overflow | `48 89 54 c5 d0` | `mov [rbp+rax*8-0x30], rdx` |
| 3 | `heap-array-store` | heap-buffer-overflow | `89 0c 87` | `mov [rdi+rax*4], ecx` |
| 4 | `heap-struct-store` | heap-buffer-overflow | `48 89 34 c7` | `mov [rdi+rax*8], rsi` |
| 5 | `memcpy-byte-store` | heap-buffer-overflow | `88 04 07` | `mov [rdi+rax], al` |
| 6 | `heap-stride-store` | heap-buffer-overflow | `89 0c 47` | `mov [rdi+rax*2], ecx` |
| 7 | `stack-byte-store` | stack-buffer-overflow | `88 44 05 f0` | `mov [rbp+rax-0x10], al` |
| 8 | `heap-indexed-store` | heap-buffer-overflow | `89 14 47` | `mov [rdx+rax*2], edx` |

## Freeze requirements per template

- real contract + frozen cases at the exact site;
- site bytes NOP-padded to the 5-byte redirect or a documented
  instruction-splitting design;
- zero-filled RX cave >= manifest `cave.total_size`;
- analysis-provided semantic binding for `index` and `capacity_bytes`;
- manifest must be validated against `InstructionGuardManifestV1`.
