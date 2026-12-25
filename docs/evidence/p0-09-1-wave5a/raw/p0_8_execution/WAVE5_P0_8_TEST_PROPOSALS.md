# WAVE5 P0-8 测试提案（未实施）

本文件只列缺口测试提案；未修改任何产品/测试代码。

| Case | 当前状态 | 模块 | 提案 |
|---|---|---|---|
| ART-04 | PARTIAL | jobs,gui |  |
| ART-05 | PARTIAL | jobs,gui |  |
| ART-06 | PARTIAL | jobs,gui,repair |  |
| APR-01 | PARTIAL | jobs | module:jobs；在 main 合并 #414 后保留 test_execute_s1_rejects_missing_or_invalid_approval_before_service；补充 CLI missing task → exit 2/apply 0 的 harness 断言 |
| APR-03 | REPRODUCED | jobs | module:jobs；新增 service-level 负例：无 Task approval 直接调用 execute_s1 必须 Apply=0（当前 REPRODUCED=1） |
| APR-04 | REPRODUCED | jobs | module:jobs；实现状态机后新增 N=2/4/8/16/32 并发 harness：仅一个 claim、Apply≤1 |
| CON-01 | REPRODUCED | jobs | module:jobs；同一 Job 并发回归测试，基于 durable claim/lock；当前 REPRODUCED |
| CON-02 | REPRODUCED | jobs | module:jobs；N=32 并发回归；当前 REPRODUCED |
| CON-03 | NOT_RUN | jobs | module:jobs；已完成 Job 顺序重放测试：Apply=0、返回持久化 outcome |
| CON-04 | NOT_RUN | jobs | module:jobs；崩溃注入测试：claim 前/后、Apply 中、Completed 前，期望 OUTCOME_UNKNOWN/QUARANTINED 不自动重放 |
| STR-01 | PARTIAL | jobs,repair | module:jobs；PR #414 已有 CAS 替换测试；合并后扩展 approval/strategy 交互矩阵 |
| STR-02 | NOT_RUN | jobs,repair | module:jobs；新增不同 Strategy SHA 与 approval 不匹配的拒绝测试（Apply=0） |
| ENG-01 | NOT_RUN | repair,jobs | 文档/边界测试：明确 research/legacy 直调不属于产品执行门禁，不得作为保护证据 |
| EVI-06 | PARTIAL | jobs,gui,infra |  |
| EVI-07 | PARTIAL | jobs,gui,infra |  |
| GUI-02 | PARTIAL | gui,infra | module:gui；新增 /api/pipeline/live GET/未认证/缺 CSRF/空 body 自动化测试（当前仅本地探查） |
| GUI-07 | PARTIAL | gui | module:gui；#409 合并后把 10 个 legacy scope 测试纳入 main 四表面回归 |
| REL-02 | NOT_RUN | infra,gui,jobs | 治理/证据检查：不得由 CI/测试 PASS 推导 Release/Gate；保留 Stage 0/Gate 状态检查 |

所有新增测试必须：绑定实际 commit；使用可替换 Apply/副作用计数器；对 public entry 做负例；失败时 Apply=0；不修改 protected 模块；按 module:jobs/gui/repair/infra 单模块 PR 拆分；M1 exact-head review 后合并。

**未创建 PR、未改测试。**
