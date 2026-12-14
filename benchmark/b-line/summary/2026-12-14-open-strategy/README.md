# S1 open-strategy evidence (2026-12-14)

> **historical evidence — superseded for contract compliance by S1.1**
> The contract text in force when this evidence was produced listed `new segment`
> as forbidden / required a zero cave, while the candidates used the audited
> ADR-0011 new_pt_load injection (4096-byte RX segment). Behaviour verdicts were
> produced by the frozen guest oracle and remain historical facts; contract
> compliance is now recorded under the revised contracts in
> `benchmark/b-line/summary/2026-12-14-s11-contract-revision/` and
> `benchmark/b-line/summary/2026-12-14-s11/`. Do not cite this file as proof of
> compliance with the old contract.


Experiment: AI (deepseek-flash) authors a declarative **Strategy Artifact** for a
frozen case; the deterministic engine compiles/applies it; the Lima guest runs
original+candidate; the frozen case oracle writes the verdict. The legacy closed
mechanism set is recorded on the same case as negative evidence.

## Case

benchmark/b-line/cases/cwe476-null-deref-stderr-01 — contract variant of the
frozen CWE-476 binary (same vuln.elf and defect site 0x4011f6). On
argv[1]=="null" the invalid path must print stdout "NULL-GUARDED\n", stderr
"NULL-CHECK: skipped\n", exit 0. No legacy reject mode can produce stderr
diagnostic + error block, so the old three-mode enum cannot pass.

## Run (2026-12-14, 1 live model call, 2,087 tokens, 14.0 s)

- strategy_id: null-deref-load-guard-stderr-errorblock
- predicate: destination != 0 ; atoms: [write_stream(fd=2), branch_error_block]
- candidate sha256: 1a2a9b74418b6ca52e0ce72a93e3fae84c0424dce632dc7c657b78d2f3305d4f
- verdict sha256: 6a75984aca7ce6c8e0f5aa9a73d77457321fb6f9393bee1d2b8590ac02ba7aa1
- outcome: verified
- files: strategy-artifact.json, strategy-manifest.json, candidate.elf,
  prompt.json, response.txt, guest/, result.json

Legacy closed set with the same predicate on the same case:

| mode | apply | oracle |
|---|---|---|
| error_branch | applied | rejected (stderr expected NULL-CHECK: skipped, got empty) |
| continue_stdout | applied | rejected (candidate exit -11 SIGSEGV) |
| continue | applied | rejected (candidate exit -11 SIGSEGV) |
| terminate | applied | rejected (exit 1, expected 0) |

Command:

    python benchmark/b-line/tools/run_open_strategy.py --case-id cwe476-null-deref-stderr-01

## Boundary

The model authored a new *composition* of fixed atoms, not a new low-level
primitive; no verdict is written by the model; no model weights were trained.
The strategy engine lives in benchmark tooling (infra); the core dispatcher,
verifier, oracle and the 8 earlier cases are unchanged.