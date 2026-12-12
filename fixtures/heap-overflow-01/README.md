# heap-overflow-01 — CWE-122 heap buffer overflow

**Class:** `heap-buffer-overflow` (`CWE-122`)
**Evidence:** `static_only` — construction and byte-level checks; no guest
observation has been recorded on this host.

## The defect

`handle(argv[1])` maps three anonymous pages, turns the second page into a
`PROT_NONE` guard page, and copies the argument into a 32-byte buffer placed
exactly at the end of the first page:

```text
page 1 (RW)                          page 2 (PROT_NONE)
...... [buf 32 bytes] | boundary | ......
                 ^ strcpy writes here, no bound
```

- length 0..31: 32 bytes including the terminator fit in page 1 — valid.
- length 32 or more: the terminator (and then the rest) lands in the guard page
  and the process takes `SIGSEGV`.

## Frozen contract

`contract.json` (schema v2) states: capacity 32 bytes including the terminator,
max valid input 31 bytes, valid path prints the input and a LF and exits 0,
invalid path must write `ERROR: heap copy exceeds destination capacity\n` to
fd 2 and exit 1 without crashing.

## Repair primitive

`length_guard`: redirect the `call strcpy@plt` at `0x401451` to a guard in the
reserved R-X range; the guard scans the source for a NUL within 32 bytes and
either tail-jumps to `strcpy` (valid) or writes the contract message and exits 1
(invalid).

## Provenance and rebuild

The binary is built from `build/handle.s` by injecting the assembled function
into the frozen gcc-built `stack-overflow-01` ELF (see ADR 0005): the base hash,
the assembly hash and the output hash are recorded in `fixture-manifest.json`.
`build/` is build-only; analysis, AI and audit code never read it.

```bash
python fixtures/_builder/build.py --fixture fixtures/heap-overflow-01 --check
python -m pipeline.analyze --fixture-dir fixtures/heap-overflow-01 --out-dir var/analysis
```

## What this fixture does not claim

It is not a `malloc`-based heap layout, it is not independently compiled C, and
with no guest run there is no dynamic evidence. `not_run` is not a pass.
