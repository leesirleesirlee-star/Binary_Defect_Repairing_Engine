# over-read-01 — CWE-125 buffer over-read

**Class:** `buffer-over-read` (`CWE-125`)
**Evidence:** static construction and byte-level checks here; the dynamic
verdict is produced by the guest on a disposable Linux host
(`guest/run_cases.py`) and recorded in `docs/plan/evidence/`.
The fixture itself is never executed on the analysis host.

## The defect

`handle(argv[1])` maps three anonymous RW pages, makes the third page
`PROT_NONE` as a guard page, and reads up to 32 bytes from stdin into a buffer
placed exactly at the end of the second page (`base+0x1fe0..base+0x1fff`).
The capacity is 32 bytes *including* the terminator, so the read is not
NUL-terminated. `puts` then scans for a terminator:

- stdin 0..31 bytes: the zero-filled page supplies a NUL inside the buffer;
  `puts` writes the input plus one LF and the process exits 0.
- stdin 32 bytes or longer (the read keeps the first 32 bytes): no NUL fits in
  the buffer, so `puts` reads byte 33 — the first byte of the `PROT_NONE`
  guard page — and the process takes `SIGSEGV`.

`handle` ignores `argv[1]`; `main` still requires `argc == 2`, so every case
passes `argv [""]` and drives the defect through stdin.

## Frozen contract

`contract.json` (schema v2) states: capacity 32 bytes including the terminator,
max valid stdin length 31 bytes, valid path writes the stdin bytes and a LF and
exits 0, invalid path must write `ERROR: input is not NUL-terminated within capacity\n`
to fd 2 and exit 1 without crashing.

## Repair route

The declared primitive is `dsl_site_guard` (the DSL guard route of ADR 0007):
redirect the `call puts@plt` at the frozen defect site to a stub whose check
portion scans `[rdi, rdi+32)` for a NUL. A NUL inside the capacity tail-jumps
back to `puts`; falling off the end of the scan is the reject path, which writes
the contract message to fd 2 and exits 1.

`cases/template-guard.json` holds the human-authored guard template
(`roles_used: ["destination"]`, `destination = rdi`) that
`scripts/demo_multiclass.py` compiles through
`pipeline.repair.dsl.compile_guard`. It is **not** model output and it is not
part of `fixture-manifest.json`; it exists so the offline demo can exercise the
`FixPlanV3` / `FindingV3` action path without a provider key. A live run
replaces it with a provider-authored plan.

## Provenance and rebuild

The binary is built from `build/handle.s` by injecting the assembled function
into the frozen gcc-built `stack-overflow-01` ELF (see ADR 0005). `build/` is
build-only; analysis, AI and audit code never read it.

```bash
python fixtures/_builder/build.py --fixture fixtures/over-read-01
python fixtures/_builder/build.py --fixture fixtures/over-read-01 --check
```

## What this fixture does not claim

It is not independently compiled C, and it is not a general proof that `puts`
over-reads. The verdict, when a guest records one, is scoped to the frozen
contract and corpus. The guard's static certificate proves shape and effects
(no forbidden instruction, one accept tail-jump, exact reject message), never
semantic correctness.
