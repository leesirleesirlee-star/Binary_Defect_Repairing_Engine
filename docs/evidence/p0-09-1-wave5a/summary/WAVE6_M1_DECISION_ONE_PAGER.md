# WAVE6 M1 一页决策书（R-W2-01 / R-W2-02）

**致：** M1 @leesirleesirlee-star  
**日期：** 2026-12-20  
**性质：** 决策请求，不是批准/合并/实现。M1 未对 D1–D7 书面答复前，Wave 6B/6C 运行时代码保持 BLOCKED。  
**一句话：** 同一 Job 并发会重复 Apply（310/310 次进入），内部 service 可绕开 approval；#414 只补了 CLI 入口。请先冻结 7 项安全语义，再按 module:jobs（必要时先 module:contract）实施。

## 已确认事实（可独立复算）

- 新遥测 25 轮/310 次调用，310 apply_enter/apply_exit，25/25 轮重复 Apply；control 缺 approval exit 2/0 Apply；6 类日志完整性负例全部检出。
- 无 Task approval 直接调用 s1_service.execute_s1_job 仍 completed 且 Apply 一次；产品入口 GUI/runner/ws2d 经 CLI approval 只是调用路径约定。
- #414 exact-head CI success、无 review；#416 仍 stacked；#409 旧 M4 approval 已 DISMISSED；#405 仍缺 owner 授权。

## 七个必须决定的问题（D1–D7）与风险

| ID | 问题 | 选项/风险 | 被阻塞任务 |
|---|---|---|---|
| D1 | 是否采用 A+C（service 深层审批 + Apply primitive 私有化）？ | 不采用/只做 CLI：内部 API 仍可绕过；仅 B 类型上下文在 Python 不可强制；A+C 改动大但边界清晰 | 6B、6C、#414 后续 |
| D2 | claim → durable intent → Apply 的线性化顺序；approval 撤销在哪点生效？ | 撤销在 claim 前/意图前/Apply 中处理不同；错误选择会导致撤销后仍 Apply 或误杀 | 6C、C01–C20 |
| D3 | APPLYING 崩溃、Apply 已执行但 Outcome 未持久化：OUTCOME_UNKNOWN/QUARANTINED 由谁解除？ | 自动重试可能二次 Apply；仅 timeout 释放不安全；人工 reconciliation 慢但可审计 | 6C、6E、6F |
| D4 | 是否允许 lease；过期如何回收？ | lease 自动回收=重复执行风险；不允许 lease 需处理进程死亡；建议未知即 quarantine | 6C、C16 |
| D5 | 复用现有 Job store 还是先加 module:contract schema/interface？ | 私有状态易成第二 task system；新 schema 需先 contract PR 与 ADR | 6C、可能 6B/6E |
| D6 | idempotency key、attempt_id、重复请求/用户重新确认语义？ | 决定哪些请求是同一意图；错误合并会吞掉合法重试或产生重复 Apply | 6B、6C、C11/C12 |
| D7 | C01–C20、迁移、人工恢复、审计日志与验收标准？ | 缺任何一项都无法证明 at-most-one/崩溃安全；不能以 CI 绿代替 crash/竞态验收 | 6C、6E、6F、#414 完成判定 |

## 推荐（待批准）

- A+C；job-scoped durable claim + atomic CAS + job 级跨进程锁；状态 READY→CLAIMED→APPLYING→COMPLETED + FAILED_SAFE/OUTCOME_UNKNOWN/QUARANTINED。
- 正确性承诺 at-most-one Apply attempt under one execution claim；外部副作用无法与本地状态共同原子提交时不承诺 exactly-once；未知结果 fail-closed，不自动重放。
- 实施顺序：先 module:contract（若需 schema）→ module:jobs 实现 + C01–C20 → exact-head CI/模块/ruff → M1 review + Code Owner approval → merged-main 复验。

## 被阻塞 / 可继续

- **BLOCKED（等 M1 D1–D7）：** 6B service boundary 实现、6C claim/state machine、C01–C20 运行时测试、#414 合并判断、#416 rebase、#415 状态刷新依赖。
- **可继续（无需新决策）：** 证据包独立复核（PR）、P0-8 残余映射、G-2/G-4 语义同步、#409 审查包、#415 变更清单、T0-07 复核包、P0-1/P0-3 replay 协议。

## M1 书面回答需包含

每项：决定（接受/拒绝/修改）、适用范围、决策日期与版本、可复核记录/链接；未回答项保持 BLOCKED，不由 M2 默认。

**附件索引：** 证据包 docs/evidence/p0-09-1-wave5a/（独立 PR）；本地 wave5/WAVE5_M1_DECISION_PACKET.md、WAVE5_RW201_TRANSITION_TABLE.md/.json、WAVE5_RW201_FAILURE_INJECTION_PLAN.md、WAVE6_M1_DECISION_CROSSCHECK.md。