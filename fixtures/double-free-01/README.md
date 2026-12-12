# double-free-01 — CWE-415 double free

**Class:** `double-free` (`CWE-415`)
**Primitive:** `bypass_call`
**Build:** independent C build on the local Lima guest with
`x86_64-linux-gnu-gcc-13` (see `build/build.sh`), not the `_builder/`
assembly-injection chain.

## The defect

`handle(argv[1])` allocates a 128-byte heap buffer, copies the argument into
it, prints it, releases it once through `release_buffer()`, and then — when the
argument is 32 bytes or longer — calls `free()` on the same pointer a second
time. On glibc 2.39 the tcache detects the double free, prints
`free(): double free detected in tcache 2` to stderr and aborts the process
with `SIGABRT`.

- length 0..31: one free only, exits 0.
- length 32 or more: the same pointer is freed twice and the process aborts.

`release_buffer()` is a separate function so the second free in `handle()` is
the only direct `free@plt` call in `handle()`'s body; the `bypass_call` static
certificate requires exactly that shape.

## Frozen contract

`contract.json` (schema v2) states: valid inputs are printable ASCII argv bytes
of length 0..31; the valid path prints the argument and a LF and exits 0. The
invalid response must not crash: it must print the argument and a LF, write
nothing to stderr and exit 0. The frozen corpus caps argv[1] at 64 bytes, so the
128-byte allocation is never overflowed.

## Repair primitive

`bypass_call`: replace the five-byte `call free@plt` at `0x40128f` with five
NOPs, so the second free never happens. The first free through
`release_buffer()` still runs; nothing is leaked and no freed memory is used
afterwards.

## Reserved range

`0x401300..0x401700` is a 1024-byte zero-filled, unreferenced tail inside the
read-execute `PT_LOAD` (the `double_free_reserved` object in `.text`). The
verifier checks that the range is zero-filled and that every edit stays inside
the defect site or this range.

## Provenance and rebuild

`vuln.elf` is compiled from `build/defect.c` by `build/build.sh`; two guest
builds produced byte-identical bytes (recorded as `second_sha256`). The
FixtureManifestV2 schema freezes `provenance.kind` to
`builder-injected-assembly`; this fixture keeps that enum only for schema
compatibility. The note, `base_sha256` (SHA-256 of `build/defect.c`) and
`assembly` (the compiler's own `-S` listing `build/defect.s`) record the true
construction.

```bash
# guest only; the analysis host must not execute or build the fixture
limactl shell binaryrepair -- bash -lc 'cp -r <repo>/fixtures/double-free-01 /tmp/df01 && cd /tmp/df01/build && sh build.sh'
```

## What this fixture does not claim

The original abort message is glibc-specific and is not part of the candidate
criteria. A passing dynamic run is scoped to the frozen contract and corpus, not
to whole-program correctness. Inputs longer than 127 bytes would overflow the
allocation and are outside the contract.
