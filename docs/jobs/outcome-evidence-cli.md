# OutcomeV2 / EvidenceBundle read-only CLI inspect and validate

Module: `pipeline/jobs/outcome_evidence_cli.py` (owned by module:jobs), exposed through the existing public Jobs CLI `python -m pipeline.jobs`. The repository has no `bdre` console entry; the public CLI convention is a single subcommand with a JSON payload on stdin.

## Commands

| Command | Payload | Exit code |
| --- | --- | --- |
| `outcome-inspect` | `{"root": "...", "job_id": "tsk_..."}` | 0 for any inspect result (valid/invalid/incomplete/missing); 2 for invalid request |
| `outcome-validate` | same | 0 when `valid`; 1 when `invalid`/`incomplete`/`missing`; 2 for invalid request |
| `evidence-inspect` | same | 0 for any inspect result; 2 for invalid request |
| `evidence-validate` | same | 0 when `valid`; 1 otherwise; 2 for invalid request |

Artifacts are read only from `var/artifacts/<job_id>/outcome-v2.json` and `var/artifacts/<job_id>/verification-evidence-bundle.json` (CAS candidate/manifest at `var/artifacts/sha256/`; legacy S1 source at `var/artifacts/<job_id>/s1-execution-result.json`). No command writes artifacts, runs the verifier, generates a Verified claim, mutates an Outcome or repairs historical evidence.

## Status semantics

- `valid`: the persisted object passes schema/semantic validation and, for a verified OutcomeV2, all read-only integrity checks from `pipeline.jobs.outcome_integrity` (the same rules as `inspect-outcome`). `valid` means structural/binding integrity only; it is NOT a verifier re-execution or a new Verified claim.
- `invalid`: schema/semantics failure, binding mismatch, Candidate CAS missing/replaced, EvidenceBundle internal/outer mismatch, missing authentic legacy S1 source, capability failure, etc.
- `incomplete`: primary artifact exists but a required companion is absent (e.g. verified OutcomeV2 without EvidenceBundle; EvidenceBundle without OutcomeV2).
- `missing`: the requested primary artifact does not exist (or the other document is missing where required).

A non-verified OutcomeV2 can be `valid` structurally with `claim_status` reported as unverified/not_run/etc and warning `claim_not_verified`; it is never presented as verified.

## Path safety and error states

- `root` must resolve to an existing directory; `var/artifacts` and `<job_id>` must resolve inside it (symlinked roots/artifact directories escaping the root are rejected with exit 2 `invalid_request`).
- `job_id` must match `^tsk_[a-f0-9]{16}$`; path traversal tokens are rejected before any file access.
- Artifact JSON files are opened with O_NOFOLLOW; the opened fd is fstat-checked as a regular file, its (st_dev, st_ino) is compared to the non-symlink path inode, and the real path must remain inside the resolved artifact directory (closing resolve-then-open symlink/TOCTOU races). Symlinked artifact files are rejected as invalid without reading their target.
- Exit 2 invalid_request is reserved for malformed request/path-escape inputs; a valid request whose artifact is unreadable returns exit 0/1 with status invalid and *_io_error. The CLI output distinguishes these cases consistently with the docs.
- `missing` is reported only for `FileNotFoundError` (target absent). Permission/I/O failures are reported as `invalid` with `*_io_error` (e.g. `outcome_io_error`, `evidence_bundle_io_error`), never disguised as `missing`.
- A read-only command never creates, repairs, or rewrites any artifact; tests assert byte identity of all files under `var/artifacts` across all four commands.

## Checks (same logic as #367)

- OutcomeV2: RepairJobOutcomeV2 schema + `schemas.outcome_semantics.validate_outcome_semantics`; job_id binding; verified claim uses `inspect_verified_outcome_integrity` (Candidate/Manifest CAS, EvidenceBundle outer/inner bindings, Contract/CaseSet/Capability, legacy S1 source authenticity).
- EvidenceBundle: RepairVerificationEvidenceBundleV1 schema, immutable=true, policy_version, `validate_verification_evidence_bundle_semantics` against the persisted OutcomeV2, outer bundle SHA-256, and `inspect_verified_outcome_integrity` for verified outcomes (bindings/proofs/verifier record/candidate/manifest etc).
- Negative coverage in `tests/jobs/test_outcome_evidence_cli.py` (11 tests): valid inspect/validate; non-verified structural validity; missing artifacts; missing EvidenceBundle -> incomplete; EvidenceBundle without Outcome -> incomplete; Candidate replaced; internal contract mismatch; verifier record mismatch; non-legacy double-null capability; invalid request exit 2; path traversal and symlink escape rejection; permission/IO errors reported as invalid (not missing); all four commands leave artifacts byte-identical.

## Boundary

No Outcome generation/repair, no ReleaseEnvelope emitter, no verifier execution, no #353 Live-AI orchestration. M2 does not self-approve or merge.
