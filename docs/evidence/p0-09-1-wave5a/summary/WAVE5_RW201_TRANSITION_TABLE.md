# WAVE5 R-W2-01 状态机 Transition Table（PROPOSED，待 M1 决定）

**状态：** 仅提案，未实现；不改产品代码。

## 状态

READY, CLAIMED, APPLYING, COMPLETED, FAILED_SAFE, OUTCOME_UNKNOWN, QUARANTINED

## Transitions

| From | To | Event | Guard | 失败/说明 |
|---|---|---|---|---|
| READY | CLAIMED | claim_acquire | valid persisted approval + all bindings + immutable strategy; CAS expected state=READY/version/epoch | EXECUTION_BUSY or CLAIM_CONFLICT or APPROVAL_INVALID; Apply=0 |
| CLAIMED | APPLYING | apply_intent_persisted | pending claim token/epoch matches; approval still valid or per M1 linearization rule; apply intent durable | fail closed; Apply=0 or quarantine if intent ambiguous |
| APPLYING | COMPLETED | apply_result_persisted | known success; candidate/manifest/result artifacts hash-bound and atomically persisted | OUTCOME_UNKNOWN if persistence ambiguous; no auto retry |
| APPLYING | FAILED_SAFE | known_safe_failure | provably no Apply or failure before irreversible Apply frontier with explicit error code | retry only per M1 rule; otherwise QUARANTINED |
| APPLYING | OUTCOME_UNKNOWN | crash_or_timeout_or_storage_error | cannot prove Apply absent | manual/deterministic reconciliation; no auto Apply |
| OUTCOME_UNKNOWN | QUARANTINED | reconciliation_unresolved | manual or deterministic reconciliation cannot prove result | block VERIFIED/Release |
| OUTCOME_UNKNOWN | COMPLETED | reconciliation_proven_completed | attempt/candidate/result/hash reconciliation proves completion | if proof missing remain QUARANTINED |
| QUARANTINED | COMPLETED | authorized_manual_resolution | M1/authorized reconciliation decision with audit record | remain quarantined; no auto path |
| COMPLETED | COMPLETED | replay_read | read persisted outcome only; no Apply | fail closed if result corrupt; no re-Apply |

## Claim 绑定字段

- job_id
- approval_digest
- review_binding_digest
- strategy_sha256
- contract_sha256
- case_set_sha256
- execution_epoch

## Invariants

- only one writer READY->CLAIMED via CAS expected state/version/epoch
- APPLYING is irreversible frontier; no safe retry
- OUTCOME_UNKNOWN/QUARANTINED fail closed and block VERIFIED/Release
- COMPLETED replay reads persisted outcome only
- at-most-one Apply attempt under one execution claim; not exactly-once

## C01–C20

见 WAVE5_RW201_FAILURE_INJECTION_PLAN.md 中 C01–C20 映射；所有期望均在 M1 决定后由真实测试实现。

**未实现、未修改任何代码/PR。**
