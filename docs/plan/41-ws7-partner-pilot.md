# 41 — WS7 partner-pilot package and acceptance protocol (P2-4, issue #334)

**Status:** first P2-4 slice, 2026-12-17; plan/validator only, not a pilot result or commercial claim.
**Owner/module:** M2 infra; human sign-off and release gates remain M1/M3/M4/M5 + partner review.
**Validator:** `python scripts/check_pilot_package.py <manifest.json>`; tests: `tests/scripts/test_pilot_package.py`.

## 1. Narrow first pilot wedge

- Platform/arch: Linux x86-64.
- Target: source-unavailable ELF or bundled library with a known defect where upgrade/reboot is
  not immediately feasible (`upgrade_or_reboot_feasible=false`).
- Every pilot change requires human sign-off; no autonomous deployment, no whole-program
  correctness claim and no commercial-readiness claim before pilot evidence supports it.

## 2. Package manifest (`PilotPackageManifestV1`)

Required artifact roles (role + SHA-256 + byte length, exactly once each):
`candidate`, `contract`, `cases`, `behaviour_proof`, `compliance_proof`, `guest_attestation`,
`support_matrix_row` is represented by `support_status`, plus `human_review_summary`,
`signed_release_artifact`, `rollback_or_uninstall_plan`, `reproducibility_instructions`.

`human_review` requires `approver_type=human`, a non-system/model/agent approver, the review
summary hash and `signed_off=true`. `support_status` declares capability id, status
(`SUPPORTED`/`EXPERIMENTAL`/`UNSUPPORTED`) and a certificate hash when `SUPPORTED`.

Required pilot metrics (predeclared): `time_to_mitigation_minutes`, `verified_rate`,
`false_positive_rate`, `regression_rate`, `review_minutes`, `cost_per_verified_fix_usd`,
`rollback_success`. One to three design-partner scenarios must declare acceptance criteria plus
audit/retention/security/legal requirements.

`claims_policy` must be `autonomous_deployment=false`,
`commercial_readiness_claimed=false`, `whole_program_correctness_claimed=false`,
`human_signoff_required=true`.

## 3. Validator output and limits

`validate_pilot_manifest` returns `PilotPackageManifestRecordV1` with `manifest_sha256`,
wedge, artifact roles, human-review block, support status, metrics, scenarios, checks and
claims (`pilot_executed=false`, `autonomous_deployment=false`,
`commercial_readiness_claimed=false`, `whole_program_correctness_claimed=false`,
`human_signoff_required=true`, `human_signoff_declared=true`,
`human_signoff_independently_attested=false`) plus limitations.

Honest scope: manifest validation only. It does not read artifact bytes, verify signatures,
proofs, guest attestation or hashes against files, run a partner scenario, deploy or execute
rollback; human sign-off and hashes are declared fields. No pilot result, cost-per-fix,
commercial readiness or whole-program correctness is claimed.

## 4. Fail-closed codes

`invalid_manifest`, `invalid_schema`, `invalid_wedge`, `invalid_artifacts`,
`duplicate_artifact_role`, `missing_artifact_role`, `invalid_human_review`,
`human_signoff_required`, `invalid_support_status`, `missing_certificate`, `invalid_metrics`,
`invalid_partner_scenarios`, `invalid_claims_policy`.

## 5. Acceptance-record follow-up (same PR)

`scripts/check_pilot_acceptance.py` validates a declared
`PilotAcceptanceRecordV1` bound to a `PilotPackageManifestV1`:

- validates the manifest via `check_pilot_package.validate_pilot_manifest` and
  binds `pilot_id` + `manifest_sha256`;
- requires scenario results covering **every** predeclared partner scenario
  (no duplicates/unknown/missing scenarios), each with outcome
  `pass|fail|not_run`, the predeclared metric set (rates in [0,1], times/cost
  non-negative, rollback_success bool) and an audit-retention evidence hash;
- requires a human `accept|reject|defer` decision (approver_type=human,
  rejects system/model/agent/automation/self); an `accept` decision is refused
  (`decision_inconsistent`) unless every scenario passed and every rollback
  succeeded; `reject`/`defer` are always allowed;
- returns `PilotAcceptanceRecordValidatedV1` with manifest/acceptance hashes,
  scenario results, decision, computed criteria, checks and explicit claims
  (`pilot_executed_by_validator=false`, `acceptance_record_declared=true`,
  `human_decision_declared=true`,
  `partner_attestation_independently_verified=false`, `release_executed=false`,
  `commercial_readiness_claimed=false`,
  `whole_program_correctness_claimed=false`) plus limitations.

Fail-closed codes: `invalid_manifest`, `invalid_acceptance`,
`manifest_binding_mismatch`, `invalid_scenarios`, `duplicate_scenario`,
`unknown_scenario`, `scenario_coverage_mismatch`, `invalid_metrics`,
`invalid_decision`, `human_approval_required`, `decision_inconsistent`.

Honest scope: declared-record validation only; no artifact read, scenario
execution, deployment, rollback or partner attestation is performed or verified;
manifest hash, metrics/outcomes, evidence hashes and human decision are declared
fields; an accept decision does not establish pilot success, commercial
readiness or whole-program correctness.

Tests: `tests/scripts/test_pilot_acceptance.py`.
