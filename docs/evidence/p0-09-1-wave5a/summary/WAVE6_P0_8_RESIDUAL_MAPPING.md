# WAVE6 P0-8 36-case 残余映射与归属表

**固定分母：** 36 cases（V1 未覆盖；Wave 5 记录：PASS=18、PARTIAL=9、REPRODUCED=4、NOT_RUN=5）。

**原则：** REPRODUCED 不是 PASS；PARTIAL 不冒充公开入口 PASS；PR-head 结果不冒充 merged-main；M1/M4/Owner 模块工作不纳入 M2 PASS 分子。

## 非 PASS 残余（18 项）

| Case | 当前状态 | 类别 | 覆盖层 | 归属 | 阻塞依赖 | 剩余断言/后续工作 | 下一步 |
|---|---|---|---|---|---|---|---|
| ART-04 | PARTIAL | Artifact | COMPONENT |  |  |  |  |
| ART-05 | PARTIAL | Artifact | COMPONENT |  |  |  |  |
| ART-06 | PARTIAL | Artifact | COMPONENT |  |  |  |  |
| APR-01 | PARTIAL | Approval | PUBLIC_ENTRY | module:jobs | M1 D1/D2；main 合并 #414 后 | main 尚无 execution_approval；PR-head 12 passed；合并后重跑缺 approval → exit 2/apply 0 | W6-11/W6-12 |
| APR-03 | REPRODUCED | Approval | PUBLIC_ENTRY | module:jobs | M1 D1(A+C)；service boundary | 无 approval 直接 service 调用 Apply=1；需 service 深度校验与 Apply primitive 私有化；负例目标 Apply=0 | W6-11 |
| APR-04 | REPRODUCED | Approval | PUBLIC_ENTRY | module:jobs | M1 D2-D7；状态机 | 并发同 Job N 次 Apply；需 durable claim/CAS/lock；当前 REPRODUCED，不得计 PASS | W6-12/W6-13 |
| CON-01 | REPRODUCED | Concurrency | PUBLIC_ENTRY | module:jobs | M1 D2-D7 | N=2..16 并发回归；Apply≤1；状态机实现后重跑 | W6-12/W6-13 |
| CON-02 | REPRODUCED | Concurrency | PUBLIC_ENTRY | module:jobs | M1 D2-D7 | N=32 并发回归；Apply≤1；状态机实现后重跑 | W6-12/W6-13 |
| CON-03 | NOT_RUN | Concurrency | NONE | module:jobs | M1 D2-D7；完成态 replay 语义 | 已完成 Job 顺序重放：返回持久化 outcome，Apply=0 | W6-12/W6-13 |
| CON-04 | NOT_RUN | Concurrency | NONE | module:jobs | M1 D3/D4/D7；崩溃/恢复 | 崩溃注入：claim前/后、Apply中、Completed前；OUTCOME_UNKNOWN/QUARANTINED 不自动重放 | W6-12/W6-13 |
| STR-01 | PARTIAL | Strategy | PUBLIC_ENTRY | module:jobs | M1 D1/D2；#414 合并 | PR #414 已有 Strategy CAS 替换测试；合并后扩展 approval/strategy 交互矩阵；当前仅 PR-head | W6-11/W6-12 |
| STR-02 | NOT_RUN | Strategy | NONE | module:jobs | M1 D1/D2；#414 合并 | 新增不同 Strategy SHA 与 approval 不匹配拒绝测试（Apply=0）；当前 NOT_RUN | W6-11/W6-12 |
| ENG-01 | NOT_RUN | Engine | NONE | jobs/repair 文档 | 边界政策（M1） | 明确 research/legacy 直调非产品执行门禁；不得作为保护证据；非运行测试 | 文档/审查 |
| EVI-06 | PARTIAL | Evidence | COMPONENT |  |  |  |  |
| EVI-07 | PARTIAL | Evidence | COMPONENT |  |  |  |  |
| GUI-02 | PARTIAL | GUI_API_CLI | PUBLIC_ENTRY | module:gui | 无架构决策；可本地/测试补 | 新增 /api/pipeline/live GET/未认证/缺 CSRF/空 body 自动化测试（当前仅本地探查） | W6-04/W6-05 或 Wave 6D |
| GUI-07 | PARTIAL | GUI_API_CLI | PUBLIC_ENTRY | module:gui | #409 当前 head 审查/合并 | 把 #409 的 10 个 legacy scope 测试纳入 main 四表面回归；当前仅 PR-head；不能重用旧 approval | W6-05 / #409 |
| REL-02 | NOT_RUN | Release_boundary | NONE | 治理/证据 | M1/Owner 验收政策 | 不得由 CI/测试 PASS 推导 Release/Gate；保留 Stage 0/Gate 状态检查；非运行测试 | W6-16/W6-18 |

## 归属汇总

- module:jobs：APR-01/03/04、CON-01/02/03/04、STR-01/02（共 9 项；全部依赖 M1 D1–D7 或 #414 合并）。
- module:gui：GUI-02、GUI-07（2 项；#409 需当前 head 审查与合并）。
- 跨模块/文档：ENG-01、REL-02（2 项；边界/治理说明）。
- 当前 M2 可立即进一步推进而不依赖新架构决策的：GUI-02 自动化测试提案、#409 审查包（本波只读/包）、P0-8 residual register；实际代码/测试 PR 仍按 M1 决定与 Wave 6E 执行。
- 其余依赖 M1 D1–D7 的 9 项保持 BLOCKED，不伪造完成。

**未修改矩阵/测试/产品代码；未把任何 REPRODUCED 或 PARTIAL 计为 PASS。**
