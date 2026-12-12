# Signed G3 replay (CWE-121 stack-overflow-01)

Replayed, not re-executed. The files in this directory are byte copies of the
signed G3 evidence committed at `docs/plan/evidence/g3`; the replay ran at 2026-12-12T12:55:40Z.

- `verdict.json` sha256 `07c7529cd792e70a505a65dca5621b9956de2578554ad7064d00e690c1527b78` (source `docs/plan/evidence/g3/verdict.json`)
- `observations-candidate-wsl2.json` sha256 `bb02d3d63c695ff198e2c447474015bc7281e4c62c5c205bf129543e471e7c23` (source `docs/plan/evidence/g3/observations-candidate-wsl2.json`)

The fixture is schema 1 (gcc build) and keeps its signed WSL2 guest verdict; it is
included here so the seven-class matrix has a signed reference case. Replaying it does
not execute the ELF on the host or in the Lima guest. See
`docs/plan/evidence/G3-RECORD.md`.
