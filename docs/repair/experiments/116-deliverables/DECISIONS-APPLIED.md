# Decisions applied to the #116 branch

| decision | implementation |
|---|---|
| ET_DYN gated in P3 | `apply_instruction_guard(allow_et_dyn=False)`
  default; true only for no-absolute/no-RIP store shapes; synthetic PIE
  test in `tests/repair/test_instruction_guard_et_dyn.py` |
| static acceptance | `InstructionGuardManifestV1` schema validation +
  repair-side certificate; V4/guest untouched |
| gating flip | `trampoline=False` and `allow_et_dyn=False` defaults;
  flip only after M3 accepts synthetic AND real prepared cases |
| sudo | `benchmark/b-line/cases-cve/CVE-2021-3156` stays unsupported;
  no exact site invented |

No new mechanism, no schema change, no cross-module edit, no verdict.
