# Multi-class interfaces (v2)

**Status:** frozen 2026-12-03 for the multi-class work.
**Owner:** M1. Consumers: M4 (analysis, AI), M5 (repair), M3 (verify), M2 (console).

This file is the handoff contract between the multi-class pieces. It is the only
place where the class ids, primitive names and CLI shapes are defined. Changing
one of them needs a new ADR.

## 1. Classes and primitives

| `defect_class` | CWE | Pattern the site exposes | Primitive |
|---|---|---|---|
| `stack-buffer-overflow` | CWE-121 | unbounded copy into a stack buffer | `length_guard` |
| `heap-buffer-overflow` | CWE-122 | unbounded copy into a heap buffer | `length_guard` |
| `null-pointer-dereference` | CWE-476 | a NULL destination reaches a copy call | `null_guard` |
| `use-after-free` | CWE-416 | a buffer is released and then read | `bypass_call` |
| `uncontrolled-format-string` | CWE-134 | argv reaches a printf-family format parameter | `format_literalize` |

A fixture declares its class in `fixture-manifest.json` **v2** (`defect_class`,
`cwe`, `defect_site`, `parameters`, `repair`, `reserved_range`) and in
`contract.json` **v2**. `fixtures/registry.json` lists every fixture and its
evidence status. The legacy `stack-overflow-01` keeps its v1 documents; its
class is declared only in the registry.

The model may only select a primitive listed in `contract.allowed_edits.primitives`
and in the fixture's `repair.primitives`. A class whose repair needs another
primitive is `unsupported`.

## 2. Detection (`pipeline/analyze`)

`build_disassembly_view(elf)` keeps its shape and gains:

- `functions`: `{name: {"address": "0x..", "size": n}}` for every `STT_FUNC`
  symbol with `size > 0` in an executable file-backed segment (the legacy
  `handle`/`main` pair is included);
- `instructions` covering every such function, plus the PLT; sorted by address;
- `plt`: unchanged.

`pipeline/analyze/detect.py` exposes:

```python
def build_finding(view: dict, contract: dict, manifest: dict) -> dict: ...
```

It locates the call at `manifest["defect_site"]["address"]` in `view`, verifies
the bytes and target, and returns a `FindingV2` with the class id, `cwe` from the
contract, and `class_evidence` rows (site address, call target, parameters such
as capacity). It never invents a class: the class comes from the frozen
metadata. A site that is absent or does not match is `UnsupportedInput`.

CLI:

```bash
python -m pipeline.analyze --fixture-dir fixtures/null-deref-01 --out-dir var/analysis
# writes disassembly.json and finding.json (FindingV2 for schema v2 fixtures)
python -m pipeline.analyze --elf fixtures/stack-overflow-01/vuln.elf --fixture-id stack-overflow-01 --out-dir var/analysis
# legacy v1 behaviour, unchanged
```

## 3. Planning (`pipeline/ai`)

`FixPlanV2` (`schemas/FixPlanV2.schema.json`): the model selects
`primitive.name`, `primitive.site_address` and `primitive.parameters`; it writes
a readable `stub_sketch`, not executable bytes. The prompt receives the contract,
the finding, the disassembly view and the primitive catalogue; it never receives
source, the corpus or the hidden expected outputs.

## 4. Repair (`pipeline/repair`)

`pipeline/repair/stubs.py`:

```python
def build_stub(primitive: str, *, entry_vaddr: int, site_vaddr: int,
               target_vaddr: int, parameters: dict, message: bytes | None) -> StubPlan
```

`StubPlan` fields: `blob`, `code_size`, `data_size`, `data_vaddr`, `entry_vaddr`,
`labels`. Primitives:

- `length_guard`: scan `rsi` for NUL in `[0, capacity)`; on NUL tail-`jmp` to the
  original target; otherwise write the contract message to fd 2 (partial-write
  loop) and `exit_group(1)`.
- `null_guard`: `test rdi,rdi`; zero means reject (same reject path); otherwise
  tail-`jmp` to the target.
- `bypass_call`: no stub; the site becomes five `nop` bytes.
- `format_literalize`: `mov rdx,rsi; lea rsi,[rip+literal]; xor eax,eax;
  jmp target`, with `literal = params["literal_format"] + "\0"` (default `"%s"`).

Limits: code ≤ 256 bytes, data ≤ 64 bytes, stub entirely inside
`manifest.reserved_range`.

CLI:

```bash
python -m pipeline.repair.apply_plan --fixture-dir fixtures/null-deref-01 \
  --plan var/plan.json --out-dir var/artifacts
```

Writes `candidate.elf`, `edit-manifest.json` (`EditManifestV2`) and
`candidate-v2.json`, and prints the same summary keys as `apply_fixplan`
(`candidate_written`, `candidate_sha256`, `manifest_file_sha256`,
`manifest_sha256`, `candidate_record_sha256`, `fixture_unchanged`,
`executed_on_host: false`).

## 5. Verification (`pipeline/verify`)

`pipeline/verify/multiclass.py` implements V0-V5 for contract schema 2 and is
selected by `pipeline.verify.verdict` when the contract says `schema_version: 2`.
The legacy contract-1 path is untouched.

CLI (adds one optional argument; the legacy arguments keep their meaning):

```bash
python -m pipeline.verify.verdict --fixture-dir fixtures/null-deref-01 \
  --contract fixtures/null-deref-01/contract.json \
  --cases fixtures/null-deref-01/cases/cases.json \
  --observations var/artifacts/observations-candidate.json \
  --manifest var/artifacts/edit-manifest.json \
  --original-elf fixtures/null-deref-01/vuln.elf \
  --candidate-elf var/artifacts/candidate.elf \
  --out var/artifacts/verdict.json
```

When `--observations` is absent the dynamic criteria (V2, V3) are `not_run` and
the verdict is `unverified`; V0, V1 and the V4 static certificate still run. A
static pass is never rendered as `verified_against_stated_criteria`.

V4 certificates:

| primitive | required static evidence |
|---|---|
| `length_guard` | site is a 5-byte `e8` redirect into the reserved range; stub decodes; contains a capacity comparison; ends in `jmp target`; message bytes at `data_vaddr` |
| `null_guard` | site is a 5-byte `e8` redirect; stub contains `test rdi,rdi`; ends in `jmp target`; message bytes present |
| `bypass_call` | site bytes are five `90`; the function no longer references the release target |
| `format_literalize` | site is a 5-byte `e8` redirect; stub sets `rsi` RIP-relative to the literal; ends in `jmp target`; `data_vaddr` holds `"%s\0"` |

## 6. Invariants every piece must preserve

1. The verifier is the only writer of the verdict; the GUI and the model never
   produce one.
2. `not_run` is never success. With no guest observations the best verdict is
   `unverified`.
3. The model never writes the contract, the corpus or raw patch bytes.
4. The provider key never leaves its host process.
5. The signed v1 chain (`stack-overflow-01`, tags `fixture-v1`, `audit-v1`,
   `v0.1.0`) is untouched: do not edit its contract, cases, manifest or tests.
6. Every claim is dated, hashed and reproducible with a command.
