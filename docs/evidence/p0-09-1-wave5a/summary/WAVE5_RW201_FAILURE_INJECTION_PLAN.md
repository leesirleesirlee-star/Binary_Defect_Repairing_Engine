# WAVE5 R-W2-01 故障注入计划（PROPOSED；待 M1 决定后实施）

**说明：** 本文件把方案 C01–C20 映射为可实施的注入点/预期结果；不实现产品代码、不声称已运行崩溃测试。

| Case | 场景/注入 | 预期（fail-closed） | 所需测试层 |
|---|---|---|---|
| C01 | N=2 相同 Job 同时 CLI 执行 | Apply attempt ≤1；仅一个 claim 成功 | module:jobs 并发集成测试 |
| C02 | N=4/8/16/32 独立进程 | 同上；其余 already_running/claim_conflict，无 Apply | jobs 并发 harness |
| C03 | 同一进程多线程 | Apply ≤1；锁为 job 级跨线程/进程 | jobs 单元/集成 |
| C04 | 两个不同 job ID 并发 | 允许并行；不发生全局锁串行化 | jobs 并发 |
| C05 | claim CAS 同时提交 | 只有一个状态版本成功，其余 CAS reject | jobs + 存储 |
| C06 | 相同请求重复提交 | 读回已有执行状态/结果，不再 Apply | jobs |
| C07 | approval 在 claim 前撤销 | Apply=0，claim 失败 | jobs + approval fixture |
| C08 | approval 在 claim 后、Apply 前撤销 | 按 M1 决定的 epoch/lock 语义拒绝 Apply | jobs（依赖 M1 线性化点） |
| C09 | Strategy CAS 在校验前被替换 | Apply=0 | jobs/repair |
| C10 | Strategy bytes 在校验后被外部替换 | 使用已校验不可变 bytes；不重新读取；Apply 次数≤1 | jobs/repair 本地 harness |
| C11 | CLAIMED 前崩溃 | 明确可安全回 READY 的条件；否则保持 READY/无 Apply | 故障注入 |
| C12 | CLAIMED 后、APPLYING 前崩溃 | 依据 journal 确认未 Apply 才可 recover；否则 quarantine | 故障注入 |
| C13 | APPLYING 后、Apply 返回前崩溃 | OUTCOME_UNKNOWN/QUARANTINED；禁止自动重跑 | 故障注入 |
| C14 | Apply 返回后、COMPLETED 写入前崩溃 | 以 attempt/candidate/result reconciliation，不重复 Apply | 故障注入 |
| C15 | COMPLETED 后响应丢失 | 重试读同一结果，Apply=0 | jobs |
| C16 | Lock acquire timeout | EXECUTION_BUSY/fail-closed，Apply=0 | jobs |
| C17 | Lock file symlink/path traversal | fail-closed，Apply=0 | jobs 安全测试 |
| C18 | State file 截断/损坏 | fail-closed，Apply=0 | jobs 安全测试 |
| C19 | Epoch rollback/stale writer | CAS reject，Apply=0 | jobs |
| C20 | 未知 state 字段/版本 | fail-closed，不猜测恢复 | jobs/contract |

## 注入点与安全证明要求

- 注入方式：本地测试进程在持久化状态转换、Apply 调用前后、结果落盘/替换、响应返回前注入 SIGKILL/异常/延迟/文件损坏（或通过可注入故障 hook）；只在测试 fixture 中启用，不能成为生产后门。
- 恢复前提：只有同时证明“无 Apply intent”或“Apply intent 对应 attempt 未执行”才允许回退 READY/CLAIMED；不能仅凭 lock 超时、lease 过期或进程退出推断 Apply 未发生。
- QUARANTINED/OUTCOME_UNKNOWN 必须阻断 VERIFIED/Release，并留待 M1/owner 定义的人工或确定性 reconciliation。
- 每个用例需记录 event/job id/attempt id/状态版本/epoch、Apply 计数、artifact hash 与恢复决策；缺证即 INCOMPLETE_EVIDENCE。
- **未运行任何崩溃注入；当前仅提案与矩阵映射。**