# P2 ET_DYN / PIE relocation rules (synthetic sample)

The vendored sudo binary is ET_EXEC non-PIE with no exact faulting
instruction, so this is a synthetic ET_DYN shape, not the sudo fixture.

## Rules implemented

1. E9 site redirect is relative and base-independent.
2. Replay contains no absolute address and no RIP-relative operand;
   absolute/RIP forms stay `rip_relative_instruction`/unsupported.
3. No relocation entry is rewritten and no PT_LOAD/header is mutated.
4. ET_DYN is gated behind `allow_et_dyn=True` until the V4 matcher
   certifies the PIE shape.

## Sample

- instruction: `mov [rdi+rax*4], ecx` (`890c87`)
- candidate sha256: `aa5a3b975a6ab864f19dce94348c2f59ca0831284e08e0dd35fb581b83d19660`
- certificate all_passed: True
