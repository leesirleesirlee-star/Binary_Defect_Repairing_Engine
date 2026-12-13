evidence-level: static-only
# Non-call instruction guard boundary report (P0 #116)

The decode/compile path now returns a structured `unsupported_reason`
for every refusal.  This corpus is synthetic-only (no ELF executed) and
is the baseline for the P1/P2 trampoline iterations.

## Supported forms (closed whitelist, unchanged by P0)

| form | bytes | length | fits 5-byte site budget |
|---|---:|---:|---:|
| div rcx | `f7f1` | 2 | True |
| idiv rcx (REX.W) | `48f7f9` | 3 | True |
| imul eax, ebx (0F AF) | `0fafc3` | 3 | True |
| imul ebx, eax, 4 (6B ib) | `6bc304` | 3 | True |
| mov [rbx], al (88) | `8803` | 2 | True |
| mov ebx, eax (89) | `89c3` | 2 | True |
| mov al, [rbx] (8A) | `8a03` | 2 | True |
| mov eax, [rbx] (8B) | `8b03` | 2 | True |

## Refusal codes (countable)

| unsupported_reason | count |
|---|---:|
| `branch_or_return_instruction` | 2 |
| `insufficient_cave_space` | 2 |
| `non_whitelisted_instruction` | 2 |
| `rip_relative_instruction` | 2 |
| `truncated_instruction` | 4 |

Corpus: 20 fragments; supported 8; unsupported 12.

## ELF-level refusals (apply_plan)

| unsupported_reason | trigger | status |
|---|---|---|
| `et_dyn_not_supported` | non-ET_EXEC binary | P2 #116 |
| `insufficient_cave_space` | overlong form or no file-backed R-X cave | counted now |

## P1 status (compiler-internal, gated)

- `asm64.instruction_guard_prologue()` emits `pushfq` + 15 pushes
  (24 bytes); `instruction_guard_epilogue()` emits the reverse 15 pops
  + `popfq` (24 bytes).  `rsp` is preserved by the balanced stack.
- The frame restores context BEFORE replay, so the displaced
  instruction's own register writes and flags persist.
- Limitation: while the frame is active `rsp` points at the saved
  context; a guard that addresses the stack through `rsp` is refused
  with `rsp_relative_guard` (use `rbp`-relative addressing).
- Default compile path remains replay-first for the current V4 matcher;
  `trampoline=True` is the explicit P1 path until M3 catches up
  (M1 correction 3).  CODE_LIMIT overflow returns
  `code_limit_exceeded`, never truncation.

## P1 constraints (M1 review of the trampoline plan)

1. Full save/restore of ALL GPRs + rflags, not only the guard-touched set.
2. Full save/restore + guard + displaced instruction must be <= CODE_LIMIT
   (256 bytes); overflow is an explicit `unsupported`, never truncation.
3. Certificate sequencing: uncertifiable until the M3 V4 matcher catches up;
   keep `unsupported` and do not claim verified before then.

P0 adds no instruction support; every previously passing case still
passes and every refusal now carries a reason code.
