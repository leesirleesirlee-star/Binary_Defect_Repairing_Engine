# `pipeline/verify` - deterministic checks and verdict writer

Owner: M3 (`verify` module). Gate: G3.

This package is the **only writer of `VerdictV1`**. It reads the frozen contract,
the frozen corpus, the guest observations, the `EditManifestV1` and the original
and candidate ELF bytes. It never executes an ELF, never reads the AI plan and
never imports `pipeline.ai`, `pipeline.audit` or `pipeline.repair`.

```text
pipeline/verify/elf64.py      read-only ELF64 parser (headers, sections, dynamic,
                              relocations); stdlib only
pipeline/verify/canonical.py  canonical JSON, hashes, status vocabulary
pipeline/verify/checks.py     V0-V5 check functions (no verdict label logic)
pipeline/verify/verdict.py    CLI, verdict assembly, success-rule enforcement
pipeline/verify/contract_compliance.py
                              WS2b generic S1 independent compliance
                              (ContractComplianceRecordV1; zero-cave only)
pipeline/verify/legacy_contract_compliance.py
                              S1.1 legacy ContractV2 compliance compatibility
                              (independent; legacy compliant/checks/failed result)
```

Only the existing `jsonschema` dependency is used (to validate inputs against the
frozen schemas and to refuse to write an invalid verdict). `capstone`/`pyelftools`
are not imported: the verifier decodes only the bytes the checks need.

## CLI

Candidate verification (G3 handoff H7 + H8):

```bash
python -m pipeline.verify.verdict \
  --contract fixtures/stack-overflow-01/contract.json \
  --cases fixtures/stack-overflow-01/cases/cases.json \
  --observations var/observations-candidate.json \
  --manifest var/edit-manifest.json \
  --original-elf fixtures/stack-overflow-01/vuln.elf \
  --candidate-elf var/candidate.elf \
  --out var/verdict.json
```

G1 original-binary check (kept for compatibility with
`fixtures/stack-overflow-01/original-check.json`):

```bash
python -m pipeline.verify.verdict --role original \
  --contract fixtures/stack-overflow-01/contract.json \
  --cases fixtures/stack-overflow-01/cases/cases.json \
  --observations fixtures/stack-overflow-01/observations-original.json \
  --out var/original-check.json
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | candidate is `verified_against_stated_criteria`, or the `--role original` check observed the original |
| 1 | a verdict was written but it is `rejected`, `unverified`, `unsupported` or `error` |
| 2 | an input file could not be read/decoded; no verdict was written |

`--now 2026-11-21T12:00:00Z` pins `produced_at` for reproducible test output.

## Legacy ContractV2 compliance (`legacy_contract_compliance.py`)

The S1.1 legacy compliance surface is owned by
`pipeline.verify.legacy_contract_compliance`. It preserves the observed legacy
callable and CLI:

```python
check_candidate(
    *,
    case_dir,
    candidate_path,
    manifest_path,
    artifact_path=None,
    rebuild=False,
    site_override=None,
    parameters=None,
) -> dict
```

```bash
python -m pipeline.verify.legacy_contract_compliance \
  --case-dir <case-dir> --candidate <candidate.elf> --manifest <manifest.json> \
  [--artifact <strategy-artifact.json>] [--rebuild]
```

It independently reads the original ELF, frozen `ContractV2`, fixture manifest,
candidate ELF, edit manifest and optional artifact file. The legacy result keeps
`compliant`, `checks`, `failed`, `rebuilt`, `reconstruct_detail` and the binding
fields; it never emits a generic `ContractComplianceRecordV1` or a generic
`status`/`passed` field. The legacy boolean is not translated into the generic S1
record vocabulary.

What is re-derived independently (the manifest is a claim, never authority):

- identity hashes: original vs fixture/contract, contract/fixture file hashes,
  candidate SHA, artifact canonical SHA when an artifact path is supplied;
  legacy guard manifests are allowlisted by `kind` and the result records the
  bound contract/fixture hashes;
- the manifest `kind` allowlist (`strategy-apply-record` and
  `dsl-instruction-guard-manifest`), contract schema validity and non-empty
  repair primitives;
- site bytes from the frozen fixture defect site (or a validated
  `site_override` address/bytes/non-empty x86-64 `operand_map`), the manifest
  site instruction/address claims, and the patch range mapping uniquely to an
  original executable, non-writable, file-backed `PT_LOAD`;
- replay of the declared edits and injection entry onto the original image,
  requiring byte-exact equality with the candidate, exactly the two legacy edit
  names `patch_site` + `stub_code`, valid non-overlapping ranges, and no changed
  original bytes outside declared edit/PHDR ranges;
- the 5-byte `E9` redirect at the derived site offset to the declared cave;
- zero-cave path: unchanged file size/headers, cave bytes zero in the original,
  cave range mapped uniquely by an executable non-writable file-backed `PT_LOAD`,
  original entry point unchanged;
- injection path: one authorized `new_pt_load` conversion of a `PT_NOTE`
  header, RX/no-W+X across the candidate, contract kind/flag/size/alignment/
  `p_align` policy, original `PT_LOAD` preservation, appended tail hash, stub
  range matches the edit, and independent structural derivation: injected
  segment lies wholly in the page-aligned zero-padded appended tail ending at
  EOF, has a non-overlapping virtual range, and its file bytes outside the stub
  are zero; manifest `cave_path` must agree with the derived path;
- shared per-case stub/data caps (contract policy with frozen legacy fallback
  limits), manifest stub code/data split consistency when those fields exist;
- manifest `checks` claims are recorded as untrusted
  (`engine_declared_checks`, `engine_self_report_trusted=false`); a claimed
  `no_model_bytes_outside_declared_edits` is ANDed with an independent changed
  byte count and never trusted on its own.

M3 independence is hard: this module imports only `pipeline.verify.elf64`
(plus stdlib and `jsonschema`). It does not import `pipeline.repair`,
`pipeline.ai`, `pipeline.audit`, any legacy wrapper tool, `importlib` or
`subprocess`.

### Rebuild diagnostic boundary

`rebuild=True` is diagnostic only. M3 never invokes or imports the M5 repair
engine. With `rebuild=True`, the checker still decides `compliant` solely from
its own derivation, returns `rebuilt: null`, and records a
`rebuild_diagnostic` object (`requested=true`, `performed=false`,
`affects_compliance=false`, facade owner). The M2 compatibility facade may
invoke M5's public CLI as a separate subprocess and append `rebuilt` fields;
rebuild equality (or a forged `rebuilt` record) can never change `compliant`.
The checker also rejects forged manifest `checks`/`rebuilt` claims because they
are ignored for the verdict.

## Checks

| Check | What it proves | Implementation |
|---|---|---|
| V0 identity | original hash = contract = manifest original; candidate hash = observation = manifest `preview.candidate_sha256_if_applied`; observed `argv_sha256` values match the frozen corpus; ELF header (except the entry field), program header table and section header table are byte-identical to the original; every changed byte is covered by a manifest edit range or by the reserved zero-filled tail (derived from the original image as the region after the last executable section of the R-X `PT_LOAD`); the original tail is zero-filled | `check_identity` |
| V1 structure | candidate parses as ELF64 x86-64 `ET_EXEC`; entry unchanged; `PT_LOAD` count/flags unchanged; no W+X; `.dynamic`/`.dynsym`/`.dynstr` and `DT_NEEDED` unchanged; no relocation targets an executable segment (no text relocation); patch site is a declared 5-byte `E8` call whose rel32 target is the declared cave entry; the original call target matches the copy target declared by the manifest; the cave is in the R-X `PT_LOAD`, inside the derived reserved tail, zero-filled in the original and holds exactly the declared trampoline bytes/hash; every edit has a matching preimage and postimage and maps vaddr to file offset; undo edits restore the original hash; applying the edits reproduces the candidate hash | `check_structure` |
| V2 valid behaviour | every `valid` case matches `expected_candidate` exactly: exit code, stdout bytes, stderr bytes, `signal: null`, `timed_out: false` | `check_valid` |
| V3 invalid response | every `invalid`/`poc` case exits 1, writes empty stdout, writes exactly `contract.stated_criteria.invalid_stderr` to stderr, has `signal: null` and no timeout; this includes the frozen 64-byte PoC case `invalid-64` | `check_invalid` |
| V4 boundary | the contract `max_valid_input_bytes` valid case is accepted and the `max_valid_input_bytes + 1` invalid case is rejected by the observations (with `capacity - terminator == max_valid` consistency), **and** static evidence for either recognised guard layout (frozen v1 or G2-selected plan) that the redirect target is inside the declared cave and that a length comparison against the contract-derived boundary precedes the tail jump to the original copy target, with no call to the copy target before the comparison | `check_boundary` |
| V5 reapply reproducibility (optional) | applying the manifest to the original in memory reproduces the candidate sha256 | `check_reapply` |

V4 static evidence is a bounded byte-pattern check over the declared cave code.
It recognises the two guard layouts G3 can hand it:

- the frozen v1 guard layout (capacity-immediate length scan);
- the G2-selected plan's guard (incremented length compared with the
  contract maximum-valid immediate, endbr64 + printable-ASCII scan, tail
  `e9 rel32` to the copy target).

The matcher accepts the register compare-immediate forms
`83 /7 ib`, `48 83 /7 ib`, `81 /7 id`, `48 81 /7 id`, `3d id` and `48 3d id`
whose immediate equals one of the two contract-derived boundary values
(`max_valid_input_bytes`, `max_valid_input_bytes + 1`). It deliberately does
not accept a memory compare or the printable-ASCII comparisons as a length bound. If the cave
code cannot be recognised (no boundary comparison, no tail jump to the copy
target), V4 is `not_run` with a reason, never `pass`. It is not a full
disassembly or a formal proof. The 90-byte selected-plan layout is locked by a
positive test (`test_selected_plan_guard_layout_passes_v4`) and a negative test
that removes the length compare.

## Verdict rules

`verdict` is a pure function of the criterion rows and the hash binding, computed
in one place (`pipeline.verify.verdict._decide`):

| Condition | `verdict` |
|---|---|
| every required check (V0-V4) `pass` and the identity hashes bind | `verified_against_stated_criteria` |
| any required check `fail` | `rejected` |
| any required check `not_run`, or the identity hashes do not bind | `unverified` |
| an input document is outside scope (`fixture_id`, schema/non-ELF64 original, invalid `EditManifestV1`) | `unsupported` |
| the verifier itself fails before a verdict exists | `error` |
| no criterion can be computed at all | `not_run` (never a success) |

`verified_against_stated_criteria` is scoped to the frozen `ContractV1` and
`CaseSetV1` documents bound by hash. It is not a proof of whole-program
correctness or security.

Defence in depth: `verify_candidate` refuses to return success unless the V0 hash
binding is true and every required row is `pass`, and `validate_verdict` refuses
to write a success whose required rows are not all `pass`. The frozen
`VerdictV1` schema is validated before the file is written.

## Missing is not passing

- A missing observation makes the affected V2/V3/V4 case `not_run`; the row
  aggregates to `not_run` and the verdict to `unverified`.
- A missing manifest preview hash makes V0 `not_run` (unverified).
- An unrecognised guard layout makes the V4 static part `not_run`.
- `criteria[].evidence_sha256` is `null` exactly for `not_run` rows; it is the
  sha256 of the canonical-JSON evidence payload for `pass`/`fail` rows.
- Reasons for every `not_run`/`fail` appear in `limitations`, and unmeasured
  cases plus `not_run` criterion ids appear in `coverage.unmeasured`.

## Determinism and reproducibility

- Evidence hashes are sha256 over canonical JSON (sorted keys, compact
  separators, UTF-8); the same inputs produce the same evidence hashes.
- `verdict_sha256` printed on stdout is sha256 over the canonical verdict with
  `produced_at` removed, so two runs on the same inputs agree even at different
  wall-clock times. Tests that need byte-identical files pass `--now`.
- `coverage.cases_run` counts corpus cases that have an observation; every other
  case is listed in `coverage.unmeasured`.

## Safety rules

- Parse bytes only: never execute, never write an ELF, never modify the original.
- Never read `docs/audit/fix-plan-v1.json`, `docs/audit/raw/**` or
  `fixtures/**/build/**`.
- The manifest is untrusted input: every value is re-derived from the ELF bytes
  or compared against the frozen fixture; the manifest's claimed hashes,
  invariants and reversibility are never trusted as evidence.
- `fixtures/stack-overflow-01` is the only in-scope fixture (ADR 0001 reserved
  tail). Another fixture needs a new verifier version and a gate.

## Tests

```bash
python -m pytest -q -m "not guest" tests/verify
```

`tests/verify/test_verifier.py` builds synthetic observations and an
`EditManifestV1`, applies the manifest to the frozen original **in memory** to
produce candidate bytes, and covers the pass path, every V0-V5 failure/not_run
path, the unsupported/error envelopes, the CLI, schema validation of the emitted
`VerdictV1` and the reproducible `verdict_sha256`. No test executes an ELF.
