# `pipeline/analyze` - ELF facts and disassembly view

Owner: M4 (`analysis` module). Gate: G2.

## Input

- `vuln.elf` or `candidate.elf` path.
- `ContractV1` (target function, scope).

## Active path vs frozen legacy v1 (issue #163)

The active analyzers are `detect.py` (FindingV2/V3 from the frozen contract and
fixture manifest, defect-site bytes verified against the view), `view.py` and
`router.py`. PLT stubs in the view are collected generically from `.symtab`
`*@plt` names instead of a per-fixture allow-list.

The schema-1 `FindingV1` builder and the libc-callee role-signature table moved
to `pipeline/legacy_v1/` (`analyze_finding.py`, `roles.py`). The old import
paths `pipeline/analyze/finding.py` and `pipeline/analyze/roles.py` are thin
compatibility shims for the frozen v1 scripts/tests only; the autonomous path
does not import the legacy package.

## Output

- `DisassemblyViewV1`: ELF header facts, segments, symbols, instructions with
  address/bytes/mnemonic/op_str, PLT stubs, sections.
- `FindingV2`/`FindingV3` from the active detector; `FindingV1` only through the
  frozen legacy builder.

## Rules

- Use `pyelftools` for headers/sections/symbols and `capstone` for decoding.
- Slice `handle`, `main` and the PLT stubs the target calls.
- The view contains **no source path, no DWARF line info and no source text**.
- Never read `fixtures/**/build/`.
- No model call, no execution, no network.

## Tests

- Decode known bytes and assert addresses/mnemonics.
- Serialize the view and assert no `.c` path, no `#include`, no source line.
- Feed a fake source path and assert the prompt builder rejects it.
