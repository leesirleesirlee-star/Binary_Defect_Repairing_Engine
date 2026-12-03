# format-string-01 — CWE-134 uncontrolled format string

**Class:** `uncontrolled-format-string` (`CWE-134`)
**Evidence:** `static_only` — construction and byte-level checks; no guest
observation has been recorded on this host.

## The defect

`handle(argv[1])` passes the argument straight to `fprintf` as the format
string. The fixture also supplies a deliberately bogus first variadic argument
(`1`), so an input containing `%s` dereferences address `0x1` and the process
takes `SIGSEGV` on any conversion directive.

- inputs without `%`: printed unchanged to stderr; exit 0.
- inputs with a conversion directive: interpreted as a format, usually a crash.

## Frozen contract

`contract.json` (schema v2) states: valid input is printable ASCII of length
0..63 without the `%` byte; valid path writes the input unchanged to stderr and
exits 0. The long/invalid response is the same literal write: the input is never
interpreted, it does not crash, and nothing goes to stdout.

## Repair primitive

`format_literalize`: redirect the `call fprintf@plt` at `0x401417` to a stub that
moves the user string into the variadic slot (`mov rdx, rsi`), loads a fixed
`"%s"` format (`lea rsi, [rip+literal]`) and tail-jumps to `fprintf`.

## Provenance and rebuild

The binary is built from `build/handle.s` by injecting the assembled function
into the frozen gcc-built `stack-overflow-01` ELF (see ADR 0005). `build/` is
build-only; analysis, AI and audit code never read it.

```bash
python fixtures/_builder/build.py --fixture fixtures/format-string-01 --check
python -m pipeline.analyze --fixture-dir fixtures/format-string-01 --out-dir var/analysis
```

## What this fixture does not claim

The crash is made deterministic by the fixture's own bogus variadic argument; a
real format-string bug may not crash. It is not independently compiled C, and
with no guest run there is no dynamic evidence. `not_run` is not a pass.
