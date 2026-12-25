# WAVE5 统一 M1 决策包：R-W2-01 状态机 + R-W2-02 服务边界

**提交对象：** M1 (@leesirleesirlee-star)  
**状态：** 仅决策请求，非批准、非合并、非实现；M2 在 M1 明确决定前不实施相互冲突的锁/撤销/恢复语义。  
**证据：** WAVE5_RW201_EVIDENCE_PACKAGE.md、WAVE5_RW201_TRANSITION_TABLE.md/.json、WAVE5_RW201_FAILURE_INJECTION_PLAN.md、WAVE5_RW201_MIGRATION_PLAN.md、WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.md/.json；PR #414 head 0028c38d 上 310 次调用/310 次 Apply 与无 approval 直接调用复现。

## 1. 已确认事实

- 同一 Job 并发：Wave 5 新遥测 25 轮/310 次独立进程，全部 exit 0，310 次 apply_enter/apply_exit，25/25 轮重复 Apply（每轮 N 次）；control 缺 Task approval exit 2/approval_task_missing/apply 0。原始 310 条 legacy 数据独立复算一致。
- 内部 API：无持久化 Task approval 直接调用 pipeline.jobs.s1_service.execute_s1_job() 仍 completed 并执行一次 Apply（claim unverified）。
- 产品入口 GUI/runner/ws2d 目前经 CLI approval 校验；这只是调用路径约定，不是 service 深度安全边界。
- CI success 仅证明该 head 的检查通过；R-W2-01/02 未修复，不能把 P0-09-1 标为完整安全闭环。

## 2. 推荐方案（待 M1 批准）

### R-W2-01
- job-scoped durable claim + atomic CAS（expected state/version/epoch）+ job 级跨进程锁。
- 状态：READY → CLAIMED → APPLYING → COMPLETED；分支 FAILED_SAFE / OUTCOME_UNKNOWN / QUARANTINED。
- claim 绑定：job_id + approval_digest + review_binding_digest + strategy_sha256 + contract_sha256 + case_set_sha256 + execution_epoch。
- Apply 前持久化 intent；未知结果/崩溃不能证明未 Apply 时 fail-closed（OUTCOME_UNKNOWN/QUARANTINED），禁止自动重放；at-most-one Apply attempt（不承诺绝对 exactly-once）。C01–C20 见故障注入计划。

### R-W2-02
- 推荐 A+C：Service 层强制从权威持久化 Task 读取并验证 approval/bindings/CAS；Apply primitive 私有化/收敛为唯一受控执行入口；CLI 只解析参数；test-only fixture 与生产 import 路径隔离。
- 不接受 caller 传入 approved=True/valid=True/cas_verified=True 作为授权；所有拒绝路径 Apply=0。

## 3. 最少需要 M1 回答的问题

1. 是否批准 A+C 为最终执行边界？execute_s1_job 改为受保护 service 还是移入内部模块并只暴露受控 entry？
2. R-W2-01 状态集/线性化点是否接受：claim → 持久化 Apply intent → Apply？approval 撤销的线性化点是 claim 前、Apply intent 前还是其他明确点？
3. 进入 APPLYING 后撤销/崩溃如何处理 quarantine 与禁止 VERIFIED/Release？谁有权解除 quarantine/reconciliation？
4. 是否允许 lease？lease 到期/stale claim 的处理规则（不得自动重放）？
5. claim/execution record 落现有 Job 持久文件还是新增 schema（需先 module:contract ADR）？旧 completed Job 重放与 execution_epoch 语义？
6. 研究/benchmark/legacy direct service caller 应迁移到独立 non-production interface 还是显式拒绝？内部测试是否迁移为 service-level contract tests？
7. #414 的处置：保持等待、附加修复（会超出现有 8 文件）还是作为增量合并后另开修复 PR？M2 不自行选择/合并/批准。

## 4. 决策前 M2 停止事项

- 不实现 durable claim/lock/CAS/状态机/schema/service 强校验。
- 不把 #414/#409/#415 CI 成功宣称为 P0-09-1 完成或 P0/Gate 通过。
- 不创建包含未决语义的实现 PR；继续只做证据/测试提案/只读审计。

**本决策包不构成批准、合并、Release 或 Stage 0 退出。**