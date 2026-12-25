# P0-8 clean-main aggregator self-review checklist (module:infra)

Status: M2 author self-review only; this is NOT a formal GitHub review or APPROVAL. M2 does not approve its own PR. Formal Code Owner review and M1 acceptance remain required.

## Input completeness
- [x] Mapping has exactly 36 cases; case IDs unique; frozen counts 18/9/4/5 enforced by script; missing case -> exit 2.
- [x] Each mapping case binds frozen status, source PRs, primary/supplemental/required test nodes, owner, environment, blocker, and evidence_refs/local_evidence_refs copied from the pinned #419 register; script rejects mismatch.
- [x] Missing fields are never defaulted to PASS; malformed JSON/schema errors -> exit 2.
- [x] Paths are constrained to safe relative paths under source/evidence roots; .., absolute paths, backslashes, symlink traversal rejected.
- [x] Report records SHA256 of register, mapping, optional matrix/records files and JUnit file names; report_sha256 gives deterministic canonical digest.

## State model
- [x] frozen_status and observed status are separate dimensions; observed is passed/failed/error/skipped/missing/partial/not_run.
- [x] Frozen status is copied verbatim; non-PASS observed pass only yields candidate_for_m1_review, never PASS.
- [x] frozen PASS not observed as passed with all mapped nodes present yields required_pass_incomplete and exit 1; missing source node cannot be main-observed.
- [x] acceptance_decision is always NOT_ACCEPTED_M1_PENDING; caller-injected acceptance/override keys are rejected (exit 2).
- [x] Missing required nodes never fabricate a result; missing M1 input keeps decision pending.

## Report determinism and read-only behavior
- [x] Same inputs produce byte-identical JSON; report_sha256 deterministic; no timestamps/absolute temp paths in logical report.
- [x] No network, no pytest execution, no register/worktree mutation; only explicit --json-out/--markdown-out writes; source and git status verified unchanged by tests.
- [x] PR-head JUnit is only caller-supplied observed evidence, not a main acceptance claim; clean-main candidate must match --candidate-head and optional --main-ref.
- [x] Dirty worktree, HEAD mismatch, base-not-ancestor, main-ref mismatch -> exit 2; matrix/records checksum mismatch -> exit 2.

## Test coverage (tests/test_p0_8_clean_main_acceptance.py)
- 36-case baseline and frozen no-upgrade; missing/skipped/partial; frozen PASS missing -> required_pass_incomplete exit 1.
- Missing source nodes cannot produce candidate_for_m1_review/PASS; 35 cases/duplicate ID/malformed JSON/mapping field mismatch -> exit 2.
- Forged acceptance_decision -> exit 2; matrix/records hash match/mismatch; main-ref mismatch/success; evidence symlink/traversal/hash mismatch -> exit1/2.
- JUnit malformed/duplicate/DTD rejected; unmapped test ignored; deterministic byte-identical output and read-only check.

## Known limitations
- JUnit XML is caller-supplied; this tool does not verify its cryptographic provenance or that it was produced by an official CI run. Official clean-main acceptance must rely on raw workflow logs, exact main SHA and M1 review.
- Static AST node presence proves a function exists in the candidate tree, not test quality or coverage.
- PR-only nodes not present in candidate main are reported not_run/not_on_main; no clean-main PASS is inferred.
- #409/#419/#421/#422/#423 remain unmerged at the time of this checklist; clean-main rerun and M1 acceptance are future work.
- Provenance check (2026-12-23b): verify capture manifest/SHA256SUMS binding and that provenance.state == verified_capture_manifest before treating observed rows as official; if untrusted_observed_input, do not present as official clean-main evidence. Frozen statuses remain unchanged; acceptance still requires M1 decision.
- PA-6 main-capture validator (hardened 2026-12-24, PA6-F01/F02/F03): scripts/verify_p0_8_main_capture.py is a read-only/offline structural check over a capture bundle (main push event, exact main SHA, required p0-8-evidence workflow, unique test+modules success, JUnit/module-scope artifacts, digest/expiry/run ID/unique run mapping, manifest provenance); tests/acceptance/test_p0_8_main_capture.py uses synthetic fixtures for ten rejection classes plus strict JUnit (namespace localname, required non-negative suite attrs/counts, zero failures/errors/skipped, multi-suite aggregation and root totals), module-scope registry truth (scripts/module_registry.py; safe unique files, module/owner equality, touched_modules/declared_module, exactly one touched module, invalid registry rejection) and CLI mode (default acceptance fixes workflow and rejects overrides; synthetic test-only allows overrides; output validation_mode/strict_acceptance/workflow_expected_source). Structural success never claims a real P0-8 capture; #454 workflow scope remains blocked until Owner/M1 lands p0-8-evidence.yml and a real main push run exists.

## Capture trust-boundary and runbook references (Wave B-2, 2026-12-24)
- Trust-boundary matrix: [p0-8-capture-trust-boundary-matrix.md](p0-8-capture-trust-boundary-matrix.md) — five layers; `structural_only != api_capture_verified != trusted_capture_attested`; hash consistency does not prove source authenticity; no production attestation; multi-module main push rejected/NOT_APPLICABLE (not inferred); real capture NOT_RUN.
- Owner/M1 runbook: [p0-8-owner-runbook.md](p0-8-owner-runbook.md) — proposed workflow contents/permissions (Owner/M1 only; M2 token lacks workflow scope; no workflow file added), triggers, inputs/outputs, failure/rollback, log redaction, artifact retention, step-by-step and M2 read-only verification.
- Preflight: [p0-8-main-capture-preflight.json](p0-8-main-capture-preflight.json) — runtime fields NOT_RUN/null; expected main dd6bc071 (pinned to current main; regenerate if main advances); workflow p0-8-evidence / .github/workflows/p0-8-evidence.yml; required checks test+modules; run_id/artifact ids/digests null; status NOT_RUN; accepted false.
- Result template: [p0-8-main-capture-result-template.json](p0-8-main-capture-result-template.json) — every result field NOT_RUN; no positive result; accepted false; m1 acceptance pending.
- Current state (2026-12-25): main `dd6bc071`; workflows on main are only build-fixture.yml, ci.yml, cloud-acceptance.yml and guest-evidence.yml (no p0-8-evidence.yml); current main push run `51604096640` had `test` success and `modules` skipped (not a double-green run); real main capture is BLOCKED/NOT_RUN; proposed workflow content is preserved at historical commit `30dc41c`; P0-8 frozen denominator remains 36 cases (18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN) and the #419 frozen register is unchanged; no acceptance, Verified or Trust Root claim. Current-main refresh tests pin preflight/template expected main dd6bc071 and main push run 51604096640 (test success, modules skipped; not a double-green run) and assert wrong event/PR run/modules skipped fail closed.
- Scope: docs/preflight/template/tests-only refresh for current main dd6bc071 and run 51604096640; no workflow file added; no validator behavior change; no acceptance/register change; P0-8 real capture remains NOT_RUN/BLOCKED pending Owner/M1 workflow scope + main push run.
