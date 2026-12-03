# null-deref-01 — CWE-476 NULL pointer dereference

**Class:** `null-pointer-dereference` (`CWE-476`)
**Evidence:** `static_only` — construction and byte-level checks; no guest
observation has been recorded on this host.

## The defect

`handle(argv[1])` copies the argument into a 32-byte stack buffer, but when the
argument is 32 bytes or longer (byte 31 is not NUL) it selects a NULL destination
and calls `strcpy(NULL, input)`. The store through NULL takes `SIGSEGV`.

- length 0..31: the copy targets the stack buffer and the input is printed.
- length 32 or more: the destination is NULL before the copy.

## Frozen contract

`contract.json` (schema v2) states: capacity 32 bytes including the terminator,
max valid input 31 bytes, valid path prints the input and a LF and exits 0,
invalid path must write `ERROR: null destination pointer\n` to fd 2 and exit 1
without crashing.

## Repair primitive

`null_guard`: redirect the `call strcpy@plt` at `0x401418` to a guard that tests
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

It is not independently compiled C, and with no guest run there is no dynamic
evidence. `not_run` is not a pass.
