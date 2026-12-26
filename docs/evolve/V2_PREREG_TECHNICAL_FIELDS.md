# V2 prereg technical fields (template / policy placeholders)

Status: draft technical-fields checklist only. This document and
`V2_PREREG_TECHNICAL_FIELDS.template.json` are placeholders: they are **not** a
preregistration, approval, gate result, or readiness claim. Policy decisions that
remain M1/Owner-owned are marked **TBD_POLICY** with a **TBD_SIGNER** and must
not be replaced by guessed values or fake hashes. The offline linter
`scripts/evolve_readiness_lint.py` only validates caller-supplied JSON; it never
invents evidence, expected counts, or hashes.

## Twelve technical fields

| # | field | requirement | policy decision |
|---|---|---|---|
| 1 | `protocol_baseline` | Bind the frozen protocol/policy baseline by explicit hash in the manifest `protocol_sha256`; unknown/self-declared baselines fail closed. | TBD_POLICY / TBD_SIGNER |
| 2 | `corpus_manifest_binding` | Manifest binds exact SHA-256 of inventory, license register, oracle register, custody tracker and expanded-candidates files (`input_sha256`); tamper fails closed. | TBD_POLICY / TBD_SIGNER |
| 3 | `split_policy` | Splits are exactly fit, validation, sealed_final_test; declared split lists and per-case split must agree; duplicate/conflicting case ids fail closed. | TBD_POLICY / TBD_SIGNER |
| 4 | `denominator_targets` | Explicit positive targets for total/fit/validation/sealed cases, families and expanded candidates; zero denominators fail closed; no implied defaults. | TBD_POLICY / TBD_SIGNER |
| 5 | `binary_digest_binding` | Every case carries non-zero 64-hex `binary_sha256` and `contract_sha256`; missing/malformed/zero hashes fail closed. | TBD_POLICY / TBD_SIGNER |
| 6 | `binary_family_policy` | Every case carries an explicit family; distinct family count is compared with `min_binary_families`; shortfall is a readiness gap, never inferred/filled. | TBD_POLICY / TBD_SIGNER |
| 7 | `oracle_register_policy` | Oracle entries require producer, version, artifact SHA-256, validity, source and binding; case oracle_version must match; absent/invalid oracle leaves the case pending. | TBD_POLICY / TBD_SIGNER |
| 8 | `license_policy` | Closed vocabulary only: verified_license / license_missing / license_ambiguous / restricted. verified_license requires explicit evidence source + SHA-256; absent/pending is license_missing; conflict/duplicate is license_ambiguous; restricted always wins; never infer. | TBD_POLICY / TBD_SIGNER |
| 9 | `custody_policy` | Sealed cases count only real custody evidence (status evidence/verified/recorded with explicit source + SHA-256 and custody metadata); plan/planned-only is pending and does not count toward sealed targets. | TBD_POLICY / TBD_SIGNER |
| 10 | `expanded_candidates_policy` | Check expanded candidates per item against the manifest target (minimum 20); fewer candidates leave the case pending and add a gap; never fill expected numbers. | TBD_POLICY / TBD_SIGNER |
| 11 | `eligibility_and_reasons_policy` | Per-case classification is eligible / pending / excluded with sorted reason codes; pending never becomes eligible by scheduling or default; excluded (e.g. restricted license) is final for that run. | TBD_POLICY / TBD_SIGNER |
| 12 | `output_and_hash_domain_policy` | Deterministic JSON + Markdown output; input file SHA-256 map; report SHA-256 over canonical JSON excluding the SHA field; strict mode fails closed on NOT_READY and malformed input; no wall-clock/random fields. | TBD_POLICY / TBD_SIGNER |

## Offline linter contract (read-only, stdlib only)

Command flags (aliases in parentheses): `--manifest` (`--readiness-manifest`),
`--inventory` (`--cases`), `--license-register` (`--licenses`),
`--oracle-register` (`--oracles`), `--custody-tracker` (`--custody`),
`--expanded-candidates` (`--expanded`), `--out`, **required** `--now` (UTC), `--strict`, `--allow-pending-evidence` (`--audit-pending`).

Inputs are JSON with `schema_version: 1` and fixed kinds
`V2ReadinessManifestV1`, `V2CaseInventoryV1`, `V2LicenseRegisterV1`,
`V2OracleRegisterV1`, `V2CustodyTrackerV1`, `V2ExpandedCandidatesV1`; the
manifest binds the other five files by SHA-256 in `input_sha256`, and the
inventory declares exact `splits` (fit, validation, sealed_final_test) that must
agree with per-case `split`. Targets are explicit
(`min_total_cases`, `min_fit_cases`, `min_validation_cases`, `min_sealed_cases`,
`min_binary_families`, `expanded_candidates_per_item` >= 20).

`--out` writes `evolve-readiness-report.json` and `evolve-readiness-report.md`
(or sibling files if `--out` ends in `.json`/`.md`); JSON is also printed to
stdout. Exit 0 = report produced; exit 1 = `--strict` and readiness is
NOT_READY; exit 2 = malformed/unknown-schema/missing-field/bad-hash/tampered
input (fail closed, no output files written). `--now` is required and accepts UTC `YYYY-MM-DDTHH:MM:SSZ`; oracle/custody
expiry is always enforced against it (omitting `--now` fails closed, never skips
expiry). Oracle `binding` must be strict `case:<case_id>` (must equal the
consuming case), `corpus:<corpus_id>` (must equal manifest corpus) or
`manifest:<manifest_id>` (must equal manifest id); arbitrary formats/unknown
targets/mismatched consuming cases fail closed.

## Policy placeholders (no fake hashes)

- Undecided policy values stay `TBD_POLICY`; the responsible signer stays `TBD_SIGNER`.
- Hash inputs in the JSON template are literal strings `TBD_SHA256` / `TBD_POLICY` placeholders, never 64-hex fake hashes.
- A real preregistration must replace them with signed, externally verifiable references; until then the linter must fail closed on any file that still contains placeholders.
- No corpus, benchmark, sealed-label or evidence file is edited by this template.

## Template

See `docs/evolve/V2_PREREG_TECHNICAL_FIELDS.template.json` for the 12-field
placeholder JSON. It is marked `template_only: true` and `policy_status:
TBD_POLICY` and carries no computed hashes.
