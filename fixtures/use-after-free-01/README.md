# use-after-free-01 — CWE-416 use after free

**Class:** `use-after-free` (`CWE-416`)
**Evidence:** `static_only` — construction and byte-level checks; no guest
observation has been recorded on this host.

## The defect

`handle(argv[1])` copies the argument into a mapped page, prints it, releases the
page through `release()` (an `munmap` syscall), and then — when the argument is
32 bytes or longer — prints the released buffer again. The second read touches
an unmapped page and the process takes `SIGSEGV`.

- length 0..31: the buffer is released but not used again; exit 0.
- length 32 or more: the released buffer is read.

## Frozen contract

`contract.json` (schema v2) states: capacity 32 bytes including the terminator,
max valid input 31 bytes, valid path prints the input and a LF and exits 0. The
long-input response must not crash: it prints the input twice (once before the
release point and once at the second use), exits 0, and accepts a leaked page as
a recorded limitation rather than a correctness claim.

## Repair primitive

`bypass_call`: replace the five-byte `call release` at `0x401448` with five NOPs,
so the buffer is never released before the second read.

**Limitation:** the page is leaked. The process exits immediately, so this is
acceptable for the fixture and is written next to the verdict; it is not a
general-purpose fix for use-after-free.

## Provenance and rebuild

The binary is built from `build/handle.s` by injecting the assembled function
into the frozen gcc-built `stack-overflow-01` ELF (see ADR 0005). `build/` is
build-only; analysis, AI and audit code never read it.

```bash
python fixtures/_builder/build.py --fixture fixtures/use-after-free-01 --check
python -m pipeline.analyze --fixture-dir fixtures/use-after-free-01 --out-dir var/analysis
```

## What this fixture does not claim

The release is an `munmap` syscall, not libc `free`. It is not independently
compiled C, and with no guest run there is no dynamic evidence. `not_run` is not
a pass.
