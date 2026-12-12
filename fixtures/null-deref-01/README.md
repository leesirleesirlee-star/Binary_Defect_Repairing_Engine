# null-deref-01 — CWE-476 NULL pointer dereference

**Class:** `null-pointer-dereference` (`CWE-476`)
**Evidence:** static construction/byte-level checks here; the dynamic verdict is
produced by the `guest-evidence` CI workflow on a disposable Linux runner and
recorded in `docs/plan/evidence/G5-RECORD.md`.

## The defect

`handle(argv[1])` measures the argument with a bounded scan of at most 32 bytes.
When the string is 32 bytes or longer it deliberately selects a NULL destination
and calls `strcpy(NULL, input)`. The store through NULL takes `SIGSEGV`.

- length 0..31: the scan reaches the NUL terminator, the copy targets the stack
  buffer and the input is printed.
- length 32 or more: the destination is NULL before the copy.

## Revision 2 (2026-12-12, issue #104)

Revision 1 was rejected by the first dynamic guest run (V2 valid-behaviour
fail, two classes): it decided the length by reading `[rdi+31]` unconditionally
and it used the 32-byte stack buffer without allocating it below `rsp`. Short
valid inputs therefore read past their terminator (misclassifying the input or
faulting), and the 31-byte valid case let the call's return address overlap the
buffer. Revision 2 replaces the unconditional read with a bounded scan that stops
at the first NUL and allocates the buffer with `sub rsp, 0x20`; the contract and
corpus are unchanged, and the repair primitive is unchanged. The binary, the
assembly listing and the contract hash changed, so this is a new fixture revision,
not an edit to a frozen one.

## Frozen contract

`contract.json` (schema v2) states: capacity 32 bytes including the terminator,
max valid input 31 bytes, valid path prints the input and a LF and exits 0,
invalid path must write `ERROR: null destination pointer\n` to fd 2 and exit 1
without crashing.

## Repair primitive

`null_guard`: redirect the `call strcpy@plt` at `0x401432` to a guard that tests
`rdi`; a non-null destination tail-jumps to `strcpy`, a null one writes the
contract message and exits 1.

## Provenance and rebuild

The binary is built from `build/handle.s` by injecting the assembled function
into the frozen gcc-built `stack-overflow-01` ELF (see ADR 0005). `build/` is
build-only; analysis, AI and audit code never read it.

```bash
python fixtures/_builder/build.py --fixture fixtures/null-deref-01 --check
python -m pipeline.analyze --fixture-dir fixtures/null-deref-01 --out-dir var/analysis
```

## What this fixture does not claim

It is not independently compiled C. The verdict recorded by the CI guest is
scoped to the frozen contract and corpus and is not a proof of whole-program
correctness.
