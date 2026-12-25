# WAVE5 PR #414 审查材料补充：R-W2-01/02 为显式 open blocker

**PR：** #414；head 0028c38d52dae7a6b8b07e7df403fbc73a83a519；base main cd8c2cdc；exact-head CI test+modules success；当前无 review；未合并。

## 1. 本 PR 已证明的范围（public CLI approval binding）

- public CLI execute-s1 的持久化 Task approval 校验、canonical validate-approval、immutable Strategy CAS、未知字段拒绝、旧三字段兼容等由 8 个 module:jobs 文件及 PR-head 测试覆盖。
- #414 head 上 tests/jobs/test_execute_approval.py：12 passed（PR-head evidence，不是 merged-main evidence）。
- 这些证明“CLI 入口的审批绑定”，不构成 P0-09-1 执行安全闭环。

## 2. 显式 open blocker（不以 CI success 隐藏）

1. **R-W2-01 同一 Job 并发重复 Apply：** Wave 5 全事件遥测 25 轮/310 次进程，310 apply_enter/apply_exit，25/25 轮重复 Apply；control 缺 approval exit 2/apply 0。原始 310 条 legacy 数据独立复算一致。未修复，等待 M1 状态机/线性化点/恢复语义决定。
2. **R-W2-02 内部 Python API 绕过 approval：** 无 Task approval 直接调用 s1_service.execute_s1_job() 仍 completed 并执行 Apply（apply_enter=1，claim unverified）；public CLI 的保护不是 service 边界。推荐 A+C，等待 M1 决定。

## 3. 合并条件/建议

- #414 的合并条件不应仅是 CI：M1 需明确处理或拆出 R-W2-01/02 安全语义；在未形成可审计闭环前不得把 P0-09-1 标为完整通过。
- 决策问题见 wave5/WAVE5_M1_DECISION_PACKET.md：状态机/线性化点/quarantine/lease/schema/迁移/研究入口/#414 处置。
- 若 M1 要求修复，按 module:jobs 单模块增量提交；不扩张为 integration PR；每次 push 后旧 review 不继承。
- #416 保持 stacked 于 #414 分支；#414 未合并前不 rebase；#409/#415 当前状态不继承旧 M4 dismissed review。

## 4. 入口分类与负例

- 产品：GUI/runner/ws2d 经 public CLI approval；app/g4.py 不 Apply。
- 内部：execute_s1_job 直接调用可无 approval Apply。
- 研究/benchmark/legacy：直接 apply_strategy/apply_guard_plan，不是产品保护证明。
- 详见 WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.md/.json。

**本文件不是 Review/APPROVED，不改变 PR 状态；未修改代码。**