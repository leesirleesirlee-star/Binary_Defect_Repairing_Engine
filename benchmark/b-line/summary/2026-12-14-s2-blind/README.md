# S2 blind-localisation track: hidden defect_site, AI multi-hypothesis + evidence (2026-12-14)

S2 adds an independent **blind** track on the same 8 frozen guard cases: the
defect site is hidden from the model. The model receives only the binary, the
frozen contract with **all hex addresses in free text redacted**, the frozen
cases, the target function disassembly and a deterministic candidate list of
every memory-access instruction in the target function (derived from the ELF
symbol + capstone, never from fixture-manifest.defect_site/roles/repair). It
returns up to three ranked hypotheses with structured evidence. The hidden
ground truth is read by the evaluator **only after** the model answer exists
and is never fed back; no oracle verdict is given to the localiser. Blind repair
(optional per case) patches the **top-1 hypothesis** with the contract-aware
engine, an independent compliance check and guest + frozen oracle.

This is a separate track/table from the frozen-site S1/S1.2 results. It uses
the same 8 frozen cases (7 distinct binaries: the two CWE-476 cases share the
same `vuln.elf` but have different contracts/cases), so it is **not** an
unseen-program generalisation claim and has no sealed holdout.

## Review fixes (S2.1)

1. **Import path is re-validated (P1).** `--localisation-out` no longer trusts
   the imported `localisation.json`: `verify_imported_localisation` checks the
   case_id, re-validates every hypothesis (rank/order/candidate_id/address/
   instruction) against the **current** candidate table, checks the prompt
   system and prompt facts against the **current** bundle (prompt sha256), and
   checks the raw response sha256 + re-parsed response against the stored
   hypotheses. Imported `evaluation` values are ignored
   (`imported_evaluation_used: false`); top-1/top-3/truth_rank are recomputed
   from the current frozen truth in the evaluator phase. A forged truth address
   rejects the import. On any verification failure the import is rejected and a
   fresh localisation is attempted. Tests tamper the stored top-1, the
   evaluation, the prompt facts, the raw response, the case_id and candidate
   addresses; all are rejected or recomputed. (Boundary: this guarantees
   consistency with the recorded raw prompt/response files; it does not
   authenticate those raw files against an external timestamp.)
2. **Truth is read only after the model answer (P2).** `localise_case` no
   longer accepts or reads `truth`; `verify_imported_localisation` never reads
   it either. The hidden fixture is read by `evaluate_localisation` after the
   model answer (fresh or verified import) exists; a test monkeypatches
   `_truth` to raise and proves both localisation and import verification run
   without touching it, and checks the source order in `main`.
3. **Fallback scans ALL executable PT_LOAD segments (P2).** When the target
   function symbol is absent, extraction now disassembles every executable
   file-backed PT_LOAD (merged disassembly/candidates) instead of returning the
   first one; `target_function.symbol_source = rx_fallback` and `segments`
   lists all ranges. A synthetic two-RX-PT_LOAD ELF test proves candidates from
   both segments are extracted.

## Localisation table (8 hidden-site cases, one call each, deepseek-flash)

| case | top-1 | top-3 | truth rank | predicted (top-3) | truth | tokens |
|---|---|---|---|---|---|---|
| cwe476-null-deref-stderr-01 | yes | yes | 1 | 0x4011f6, 0x401202, 0x401206 | 0x4011f6 | 12,360 |
| cwe476-null-deref-argv-01 | no | yes | 3 | 0x401206, 0x401202, 0x4011f6 | 0x4011f6 | 11,536 |
| juliet-cwe121-CWE129_fgets-01 | yes | yes | 1 | 0x40130d, 0x401302, 0x401308 | 0x40130d | 9,940 |
| juliet-cwe121-CWE129_fscanf-01 | yes | yes | 1 | 0x4012c3, 0x4012be, 0x4012b7 | 0x4012c3 | 8,200 |
| juliet-cwe122-c_CWE129_fgets-01 | yes | yes | 1 | 0x4013b7, 0x40139d, 0x4013a3 | 0x4013b7 | 12,190 |
| juliet-cwe122-c_CWE129_fscanf-01 | yes | yes | 1 | 0x40136d, 0x401359, 0x401366 | 0x40136d | 12,585 |
| juliet-cwe125-CWE129_fgets-01 | no | yes | 3 | 0x40130d, 0x401302, 0x401308 | 0x401308 | 7,235 |
| juliet-cwe125-CWE129_fscanf-01 | no | yes | 2 | 0x4012c3, 0x4012be, 0x4012b7 | 0x4012be | 6,021 |

**Localisation: top-1 5/8 (62.5 %), top-3 8/8 (100 %); 80,067 tokens.**
All 8 imported localisation records were verified by the S2.1 importer
(`imported_cases: 8, imports_verified: true`); their scores were recomputed
from the current truth (they match the original localisation summary).
Case-level caveat: 8 cases / 7 distinct binaries (CWE-476 argv and stderr share
the same binary bytes, different contracts); this is not 8 independent binaries.

Failure analysis:
- CWE-476 argv: the localiser ranked the store 0x401206 first and the truth load
  0x4011f6 third. Guarding the store replays the faulting store before the
  predicate, so the mislocalised patch cannot work (see repair table).
- CWE-125 (over-read, fgets/fscanf): the localiser ranked the actual over-read
  access 0x40130d / 0x4012c3 first; the hidden truth is the earlier index load
  0x401308 / 0x4012be (rank 3 / 2). Guarding the over-read instruction itself is
  semantically late: its replay executes the faulting access before the
  predicate, and the frozen contract chose the index load as the defect site.

## Blind repair table (at the top-1 hypothesis, engine + compliance + guest + oracle)

Acceptance requires oracle verdict verified AND independent compliance
compliant. Compliance here uses the localiser-predicted site as the site
binding (site_binding=blind_localisation_prediction) because the fixed-site
contract cannot name the hidden site; the 32 structural checks (edit whitelist,
site redirect, single authorized PHDR delta / zero-cave, caps, injection
policy, candidate reconstruction, manifest rebuild) are unchanged. Repair was
re-run under the fixed S2.1 code.

| case | repaired site | top-1 hit? | outcome | strategy_id | tokens | failure class |
|---|---|---|---|---|---|---|
| cwe476-null-deref-stderr-01 | 0x4011f6 | yes | **verified** (32 checks, rebuild identical) | cwe476.null-deref.stderr-guard | 8,164 | verified |
| juliet-cwe121-CWE129_fgets-01 | 0x40130d | yes | **verified** (32 checks, rebuild identical) | cwe121-stack-index-upper-bound-guard | 8,177 | verified |
| juliet-cwe121-CWE129_fscanf-01 | 0x4012c3 | yes | **verified** (32 checks, rebuild identical) | cwe121.cwe129-fscanf.oob-index-guard | 10,169 | verified |
| cwe476-null-deref-argv-01 | 0x401206 | no | rejected (invalid case SIGSEGV; replay store before guard) | — | 32,693 | localisation_miss |
| juliet-cwe122-c_CWE129_fgets-01 | 0x4013b7 | yes | rejected: compliance ok, oracle rejected invalid-100 (guard read [rbp-4], not the heap variant's index; invalid candidate behaved like the original) | — | 33,055 | repair_rejected |
| juliet-cwe122-c_CWE129_fscanf-01 | 0x40136d | yes | rejected: same failure mode | — | 32,576 | repair_rejected |
| juliet-cwe125-CWE129_fgets-01 | 0x40130d | no | rejected (guard at over-read instruction; replay SIGSEGV before predicate) | — | 26,621 | localisation_miss |
| juliet-cwe125-CWE129_fscanf-01 | 0x4012c3 | no | rejected (same) | — | 27,276 | localisation_miss |

**Blind repair: attempted 8, accepted 3 (37.5 %); 178,731 tokens. Total S2 tokens
258,798.** Every accepted repair passed the independent compliance check
(32 checks, candidate + manifest rebuilt byte-identically from original +
contract + artifact, site binding blind_localisation_prediction) and the frozen
oracle; the two CWE-122 candidates that were structurally compliant but failed
the oracle were correctly rejected (verdict is never derived from compliance).

## What was added

- benchmark/b-line/tools/blind_localise.py: candidate extraction (target
  function symbol -> disassembly -> memory-access candidates with operand_map /
  mem_access / context; rx_fallback scans all executable PT_LOADs), contract hex
  redaction for prompts, strict localisation schema validation, scoring against
  hidden truth, blind repair prompt (disassembly, stub budget, error-block/atoms
  hint, schema hints).
- benchmark/b-line/strategies/blind-localisation-v1.schema.json: strict output
  schema (1..3 ranked hypotheses, candidate_id/address/instruction must match
  real candidates, non-empty evidence, no extra/override keys).
- benchmark/b-line/tools/run_blind_track.py: localisation loop (2 attempts with
  validator feedback), **verified import** of earlier localisation, evaluator
  phase reading truth after the model answer, optional blind repair (3
  attempts) at top-1, summary table, evidence files.
- Engine/compliance support: strategy_engine.apply_strategy(site_override=...)
  verifies override bytes against the binary and records site_source;
  contract_compliance.check_candidate(site_override=..., parameters=...)
  re-derives the localised-site binding and rebuilds the manifest;
  strategy_engine also recovers the program's own error block from the
  contract diagnostic string when the fixture reject is null (Juliet).
- strategy-artifact-v1.schema.json: strategy_id pattern widened to accept
  uppercase letters (identifiers only; all S1 artifacts remain valid; S1
  evidence rebuild re-verified).
- tests/test_s2_blind.py: 19 host tests (hidden-site hygiene/redaction,
  candidates include truth with no fixture labels, validation/scoring attacks,
  import tamper/recompute attacks, truth-read ordering, multi-RX fallback,
  repair prompt, engine+compliance site_override, Juliet error-block recovery).

## Hidden-site controls (verified by tests)

- fixture-manifest.json is not read by blind_localise and never enters a prompt;
- contract hex addresses are replaced with <addr> (e.g. CWE-476 parameters that
  name the load/store addresses);
- ground_truth_in_prompts=false; localise_case/verify_imported_localisation never
  read truth; evaluate_localisation reads truth only after the model answer;
- localisation output cannot contain verdict/oracle/expected_candidate keys;
- the repair prompt names only the top-1 localised site, not the truth;
- imported localisation is re-validated against current inputs and its
  evaluation is always recomputed; imported evaluation values are ignored.

## Statistical reading and evidence wording

- **Case-level, not program-level generalisation:** 8 cases, 7 distinct binaries
  (two CWE-476 cases share one binary), one model, one effective localisation
  answer per case, no sealed holdout, top-3 hypotheses. This is a preliminary
  result showing the method can find the true site inside a fixed candidate
  universe, top-3 improves coverage, a wrong top-1 can doom repair, and a
  correct site does not guarantee a working guard. It is **not** evidence of
  stable cross-program defect localisation.
- **"Evidence" means model-submitted structured evidence.** The schema requires
  each hypothesis to carry non-empty evidence strings and forces the hypothesis
  to reference a real candidate; it does **not** independently verify that each
  evidence sentence is semantically supported by the disassembly/contract/cases.
  The evidence lists are reviewed qualitatively in the failure analysis, not
  machine-checked. The wording "with evidence" below means "with structured
  evidence fields submitted by the model".

## Boundary

- Localisation is single-sample, one model, 8 cases, top-3 hypotheses; 5/8
  top-1 is modest and the two failure modes are recorded, not hidden.
- The candidate universe is memory-access instructions in the target-function
  symbol; when the symbol is absent it falls back to all executable PT_LOADs
  (tested synthetically here, not on real stripped binaries).
- Blind repair only attempts the top-1 site; it does not try lower-ranked
  hypotheses. Blind repair succeeded 3/8; CWE-122 heap cases failed at the
  guard-predicate/strategy level (not localisation), and CWE-125 / CWE-476 argv
  failed because the top-1 site was a faulting access whose replay runs before
  the predicate.
- No sealed holdout, no unseen-program transfer claim, no weight training.
- Evidence files: localisation-summary.json (original localisation run),
  summary.json (combined S2.1 track; localisation imported + verified,
  evaluation recomputed, repair re-run), cases/<case>/localisation.json (includes
  import_verification), localise/repair prompts and responses,
  repair-result.json, and for accepted repairs candidate.elf,
  strategy-artifact.json, strategy-manifest.json, compliance.json, verdict.json.
