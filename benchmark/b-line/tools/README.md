# B-line S1 tools — compatibility wrappers

`strategy_engine.py` and `contract_compliance.py` are now thin compatibility
wrappers over the package-owned legacy adapters introduced by #276 and #277:

- `strategy_engine.py` re-exports `pipeline.repair.legacy_s1_engine` (M5,
  `module:repair`). There is no second engine implementation in `benchmark/`.
- `contract_compliance.py` forwards compliance to
  `pipeline.verify.legacy_contract_compliance` (M3, `module:verify`) and
  orchestrates the historical diagnostic-only `rebuild=True` comparison by
  invoking the M5 public CLI `python -m pipeline.repair.legacy_s1_cli` in a
  separate subprocess. Rebuild equality/mismatch/failure never changes
  `compliant`/`checks`/`failed`.

Both files remain importable by normal imports and by
`importlib.util.spec_from_file_location`, and keep their historical CLI flags,
stdout shape and error semantics. Existing callers
(`run_open_strategy.py`, `run_blind_track.py`, `run_s3_experiment.py`,
`scripts/gui_live_repair.py`, tests) are unchanged.

The legacy fixture/ContractV2 replay surface is separate from the generic S1
Jobs/upload path; these wrappers do not create a task system or job lifecycle
and never execute a candidate ELF on the host.

See `docs/plan/38-legacy-facade-wrappers.md` for the detailed contract, rebuild
diagnostic fields and differential evidence.
