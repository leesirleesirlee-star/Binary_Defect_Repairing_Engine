# Fixtures

Current owner: M1 (`fixture` module, after ADR-0017 / D-01A; formerly M3). The product opens the fixtures listed in
[`registry.json`](registry.json); the registry also carries each fixture's defect
class and evidence status.

| Fixture | Defect class | CWE | Built with |
|---|---|---|---|
| `stack-overflow-01` | `stack-buffer-overflow` | CWE-121 | gcc (frozen, signed at G1-G4) |
| `heap-overflow-01` | `heap-buffer-overflow` | CWE-122 | `_builder/` from `build/handle.s` |
| `null-deref-01` | `null-pointer-dereference` | CWE-476 | `_builder/` from `build/handle.s` |
| `use-after-free-01` | `use-after-free` | CWE-416 | `_builder/` from `build/handle.s` |
| `format-string-01` | `uncontrolled-format-string` | CWE-134 | `_builder/` from `build/handle.s` |
| `over-read-01` | `buffer-over-read` | CWE-125 | `_builder/` from `build/handle.s` |
| `double-free-01` | `double-free` | CWE-415 | independent C cross-gcc build in the local Lima guest |
| `juliet-cwe369-divide-01` | `divide-by-zero` | CWE-369 | independent cross-gcc build of NIST Juliet 1.3 C source (Lima guest); evidence `static_only` |
| `juliet-cwe190-overflow-01` | `integer-overflow` | CWE-190 | independent cross-gcc build of NIST Juliet 1.3 C source (Lima guest); evidence `static_only` |

```text
stack-overflow-01/            the signed v1 fixture: build/ + vuln.elf + contract + cases
<new>/build/handle.s          assembly listing, BUILD-ONLY
<new>/build/fixture.json      build configuration (addresses, class, parameters)
<new>/vuln.elf                generated original, committed
<new>/fixture-manifest.json   generated build facts + class metadata (schema v2)
<new>/contract.json           frozen contract (schema v2)
<new>/cases/                  cases.json + poc.txt
_builder/                     the deterministic toolchain-free fixture builder
<public-corpus>/build/source.c   verbatim public-corpus C source (Juliet 1.3, CC0), BUILD-ONLY
<public-corpus>/build/support/   public-corpus support headers/sources, BUILD-ONLY
```

## Rules

- Only team-built or public teaching samples. No client binaries, no
  confidential derived content.
- `build/` is build-only. Analysis, AI, audit and repair code must not read it.
  A test enforces that no source path or source text reaches a prompt.
- Every fixture records its provenance: for the gcc fixture the compiler/ld
  versions and command; for the builder fixtures the base fixture hash, the
  assembly hash, the builder version and a twice-built identical hash.
- Keep symbols so the target function is identifiable. Stripping is a later
  variant, not a silent change.
- The fixture and corpus freeze when the contract is frozen. A change is a new
  version and a new gate; never edit a frozen fixture to make a patch look good.
- The binary is committed; do not ignore `*.elf` globally.

## Build and check a builder fixture

```bash
python fixtures/_builder/build.py --fixture fixtures/heap-overflow-01
python fixtures/_builder/build.py --fixture fixtures/heap-overflow-01 --check
```

`--check` rebuilds in memory, compares against the committed `vuln.elf`, and
fails when the binary is stale. Never run a fixture on the analysis host; the
guest under `guest/` is the only executor.
