# Evolution dataset card (offline training input only)

This directory is produced by scripts/export_evolve_dataset.py. It contains
the model-authored plans recorded by this repository together with their
gate outcomes. No weights were trained here; the export exists so a future
offline SFT/DPO run can be evaluated reproducibly and honestly.

| file | rows | meaning |
|---|---|---|
| sft-positive.jsonl | 8 | plans whose guest verdict was verified |
| dpo-negative.jsonl | 6 | plans rejected/errors with their outcome |
| all.jsonl | 39 | complete record |

## Integrity

| file | sha256 |
|---|---|
| sft-positive.jsonl | 4c285f72135aae864afc80bf15056a2bbef4da6150a72145cea45e0f1df84b25 |
| dpo-negative.jsonl | dc4abdd47851b500cf9d606a5aea690499ea9287a784492b8fd6c12164831dad |
| all.jsonl | b0797063f5e42c7f0c54234aa20f500601ef14069c58d4faf017641bc004f5e9 |

## Provenance

- Prompts/plans: benchmark/b-line/summary/**/authoring/ and var/gui-live/**/work/authoring/;
- Outcomes: deterministic case-oracle verdicts (guest/verdict.json);
- Source corpora: generated Juliet cases plus the frozen B-line corpus;
- Model: DeepSeek (recorded per row as model/tokens).

## Boundary

No training was performed. These rows are candidates for a future offline
SFT/DPO run with a held-out family split. Do not describe this export as a
trained model or as evidence of weight-level self-training.
