# #116 M5 sample deliverables (synthetic-only)

generated_at: 2026-12-13T09:29:14+00:00Z

Every sample is built on `tests/repair/elf_builder.py`; none is a real
B-line fixture and none was executed.  Freeze only the manifest shape;
the real fixture still needs a contract, cases and provenance from M1/M4.

## Contents

- `store-kind-samples/`: eight template specs, each with candidate.elf,
  edit-manifest.json and SPEC.json.
- `p1-trampoline/sample.json`: full save/restore stub + certificate.
- `p2-sudo-pie-sample/`: synthetic ET_DYN store patch + relocation rules.
- `CASE-MAPPING-PROPOSAL.md`: M3 freeze response for the five recorded store cases and the three absent instances.

## M1 decisions (2026-12-13)

1. ET_DYN/PIE enters P3 scope, gated and default-off.
2. Acceptance is static compile + schema-valid manifest + repair-side
   certificate; V4/guest stays not_run/unverified.
3. Gating flips only after M3 accepts synthetic AND real prepared cases.
4. sudo source/licence/exact site is M1/M4-owned; stays unsupported.

See `M1-DECISIONS.md` and `DECISIONS-APPLIED.md`.

