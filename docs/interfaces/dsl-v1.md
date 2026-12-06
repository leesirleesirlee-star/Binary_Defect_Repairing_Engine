# Guard DSL (v1): model-authored machine code

**Status:** proposed 2026-12-05, pending ADR 0007.
**Owner:** M1. Builders/consumers: M5 (`pipeline/repair/dsl.py`), M3 (generic
V4), M4 (prompt v3), M2 (console).

This file is the handoff contract for the model-authored guard. It is the only
place where the dialect, the role binding and the generic certificate are
defined. The model authors the repair as machine instructions; the engine
compiles them to bytes; the verifier certifies them; the human reviews the logic;
the guest decides behaviour.

## 1. Where the guard sits

```text
FindingV3 (roles) + ContractV2 (parameters, message)
        │
        v
FixPlanV3  (model writes the guard program, over roles)
        │  validate dialect -> compile -> patch bytes
        v
candidate ELF  (bytes from pipeline/repair/asm64.py)
        │  generic V4 certificate + V2/V3 guest
        v
verdict
```

The model authors the *checks* (what to compare, in what order, when to accept or
reject). The engine owns the *consequences* (the accept tail-jump and the reject
syscall sequence). The model never writes a role-bound register name, a raw byte
string, or a syscall.

## 2. Vocabulary

| Symbol | Meaning | Source |
|---|---|---|
| `{destination}` | register holding the first argument at the site | `FindingV3.roles` |
| `{source}` | register holding the second argument | `FindingV3.roles` |
| `{size}` | register holding the third argument (optional) | `FindingV3.roles` |
| `{<param>}` | an integer immediate, e.g. `{capacity_bytes}` | `ContractV2.stated_criteria.parameters` |
| `.name` | a local label resolved by the encoder | model-authored |
| `.valid` | reserved: the accept label, defined by the engine | engine |
| `.reject` | reserved: the reject label, defined by the engine | engine |

`{target}` (the original call target) is engine-internal: the model branches to
`.valid` to accept and never names the target. A plan that writes `jmp {target}`,
`jmp target` or any other non-local jump is rejected.

## 3. The dialect (what the model may write)

Whitelisted mnemonics only:

- move/clear: `mov`, `lea`, `xor`
- arithmetic: `add`, `sub`, `inc`, `dec`
- compare/test: `cmp`, `test`
- branch: `jmp`, `je`, `jne`, `jz`, `jnz`, `jb`, `jae`, `ja`, `jbe`, `jl`,
  `jle`, `jg`, `jge`
- `nop`

`endbr64` is not yet encodable by `asm64.py` and is therefore not in the
whitelist; it is added only if CET/IBT support lands later.

Forbidden: `call`, `ret`, `syscall`, `sysenter`, `int`, `loop*`, `push`, `pop`,
`xchg`, `cmpxchg`, `lock`, string ops (`movs*`, `stos*`, ...), and any memory
*write* (`mov [mem], reg`). The guard may read memory (`cmp byte ptr [{source}+rax], 0`,
`mov al, [{source}+rax]`) and may form addresses with `lea`, but it may not store
to the program's memory. The only writes in the final stub are the engine's
reject block, which writes the contract message to fd 2, and `exit_group`.

Operand rules:

- Role-bound registers are referenced only through `{role}` placeholders. A bare
  use of a register that the finding binds to a role — in its 64-bit or 32-bit
  form (e.g. `rdi`/`edi` when `destination = rdi`) — is rejected. Other registers
  (`rax`, `rcx`, `rdx`, ...) are usable as scratch.
- Immediates are decimal/hex integers or `{param}` placeholders that exist in the
  contract. An unknown placeholder is rejected.
- Memory operands `[reg + reg]` and `[reg + imm]` are allowed in read position
  only. `[rip + label]` is engine-only (reject block and literal); the model does
  not reference `rip`.

## 4. Structure and the two exits

The guard has one entry and two exits, and the model writes only the check
portion:

- **Accept:** the model branches to the reserved `.valid` label (for example
  `je .valid`). The engine defines `.valid` as the single accept tail-jump.
- **Reject:** falling off the end of the model's code, or `jmp .reject`, reaches
  the engine's fixed reject block.

The compiler appends, in order: the model's code, the reject block, then
`.valid:` + `jmp target`, then the message data. This mirrors the current
`stubs.py` layout so the existing guards can be reproduced byte-for-byte. The
model may not write `jmp target` or any non-local jump: the accept tail-jump is
engine-owned and there is exactly one of it in the final stub.

### Example: `length_guard` as a `site_guard` (CWE-121/122)

```asm
xor eax, eax
.scan:
  cmp byte ptr [{source}+rax], 0
  je .valid
  inc eax
  cmp eax, {capacity_bytes}
  jb .scan
```

Falls through to the reject block. With `roles.source = rsi` and
`parameters.capacity_bytes = 32`, this compiles to the exact `length_guard` stub
that `pipeline/repair/stubs.py` already emits.

### Example: `null_guard` as a `site_guard` (CWE-476)

```asm
test {destination}, {destination}
jnz .valid
```

### Degenerate site actions (no authored guard)

| action | guard | compiled bytes |
|---|---|---|
| `bypass_call` | (absent) | site becomes five `nop` bytes |
| `literalize_format` | (absent) | `mov rdx,rsi; lea rsi,[rip+literal]; xor eax,eax; jmp target` |

For C0 these two remain fixed engine rewrites; they are re-expressed later if
needed.

## 5. Compiler contract

```python
def compile_guard(source: str, *,
                  roles: dict[str, str],
                  parameters: dict[str, int],
                  target_vaddr: int,
                  entry_vaddr: int,
                  message: bytes) -> StubPlan:
    ...
```

Steps, in order:

1. Validate the dialect (whitelist, no bare role-bound register, known
   placeholders, no non-local jump target).
2. Substitute `{role}` -> register and `{param}` -> immediate.
3. Append the reject block (partial-write loop to fd 2, `exit_group(1)`, `ud2`),
   then `.valid: jmp target`, then the message bytes.
4. Assemble with `pipeline/repair/asm64.assemble`.
5. Enforce `code_size <= 256`, `data_size <= 64`. Return a `StubPlan` identical in
   shape to `stubs.build_stub`.

## 6. FindingV3 role binding

`FindingV3` adds a `roles` object; each value is a 64-bit GPR:

```json
{
  "schema_version": 3,
  "...": "...",
  "roles": { "destination": "rdi", "source": "rsi" }
}
```

At least one role is required; a role the plan uses but the finding does not
declare is a compile error. The role binding is frozen in the fixture manifest
(`FixtureManifestV3.roles`), copied into the finding by analysis, and fixed
before the model is prompted.

## 7. Generic V4 certificate

`pipeline/verify` certifies the *machine*, not the *meaning*:

| Check | Pass condition |
|---|---|
| site | 5-byte `e8` redirect into the reserved range (or five `90` for bypass) |
| decode | stub disassembles to the whitelist only |
| accept | exactly one tail-jump whose target equals the site's original callee |
| reject | the engine reject sequence (`write` loop + `exit_group(1)`) is present exactly once |
| roles | the finding's role map matches the manifest |
| data | bytes at `data_vaddr` equal the contract `invalid_stderr` (or literal) |
| size/effects | code <= 256 B, data <= 64 B, no new import/PLT/GOT, no text relocation |

Any unrecognised layout is `not_run`, never `pass`. A static pass is still never
a repair proof; V2/V3 (guest) and the contract carry semantics.

## 8. Limits and invariants

- code <= 256 B, data <= 64 B, no new import, no PLT/GOT change, no text
  relocation, no memory write except the engine reject block.
- The verifier is the only writer of the verdict; the model never writes the
  contract, the corpus, the role binding or raw bytes.
- The signed v1 chain (`stack-overflow-01`) is untouched.

## 9. C0 acceptance

1. **Parity.** `length_guard` and `null_guard` re-expressed as `site_guard`
   guards compile byte-identical to the current `stubs.py` output.
2. **Five negatives rejected** (compile error or `not_run`, never `pass`):
   1. a bare role-bound register (`test rdi, rdi` when `destination = rdi`);
   2. a role the finding does not declare (`{size}` on a two-argument site);
   3. a non-local jump (`jmp target` — the accept tail-jump is engine-owned);
   4. a forbidden mnemonic (`syscall`/`call`/`ret` in the guard);
   5. a guard whose compiled code exceeds 256 bytes.
