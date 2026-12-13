# #116 M5 sample deliverables (synthetic-only)

generated_at: 2026-12-13T09:11:38+00:00Z

Every sample is built on `tests/repair/elf_builder.py`; none is a real
B-line fixture and none was executed.  Freeze only the manifest shape;
the real fixture still needs a contract, cases and provenance from M1/M4.

## Contents

- `store-kind-samples/`: eight template specs, each with candidate.elf,
  edit-manifest.json and SPEC.json.
- `p1-trampoline/sample.json`: full save/restore stub + certificate.
- `p2-sudo-pie-sample/`: synthetic ET_DYN store patch + relocation rules.

## Open M1 decisions

1. Does ET_DYN/PIE enter the P3 patch scope?
2. What is the acceptance rule for the 8 store-kind + sudo PIE fixtures?
3. What condition flips the gated trampoline/ET_DYN paths to default?
4. Who provides the sudo source/licence and the exact site?
