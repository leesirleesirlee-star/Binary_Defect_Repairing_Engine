# WAVE5 R-W2-02 调用图与信任边界（#414 head 0028c38d）

**事实复核（2026-12-20）：** 在 #414 head 0028c38d 上重新运行无任何持久化 Task approval 的直接调用 s1_service.execute_s1_job：task_file_exists=false、approval_validation_invoked=false、result_present=true、error=null、execution.status=completed、claim_status=unverified、apply_enter=1、apply_exit status=applied（wave5/rw202/rw202_bypass_rerun.log）。公开 CLI 审批边界并不保护内部 Python service；调用路径约定不是安全边界。

## 1. 按入口分类的调用图

| 入口 | 类型 | 到达执行层路径 | Approval 强制? | 可 Apply? | 证据 |
|---|---|---|---|---|---|
| GUI start（scripts/run_task.py） | 产品 | public CLI execute-s1 | 是（CLI execution_approval） | approval 后是 | Wave 3A audit |
| ws2d 执行 | 产品 | public CLI execute-s1 | 是（CLI） | approval 后是 | Wave 3A audit |
| app/g4.py | 产品邻近 | 持久化 RepairJobV1；不调用 execute-s1 | n/a | 否 | Wave 3A audit |
| public CLI execute-s1 | 产品 | validate_execute_approval → execute_s1_job | 是（CLI 边界，#414 head） | approval 后是 | pipeline/jobs/__main__.py:150-210 |
| s1_service.execute_s1_job 直接调用 | 内部 API | 直接 Apply | **否** | **无 approval 也可** | wave5/rw202/rw202_bypass_rerun.log |
| s1_engine.apply_strategy 直接调用 | 引擎 primitive | Apply | 否 | 是（研究/测试） | tests/repair/test_s1_engine.py 等 |
| scripts/run_auto.py、live_evidence.py、legacy_s1_cli | legacy/research | apply_guard_plan/apply_strategy 直调 | 否 | 是 | Wave 3A 静态清单 |
| benchmark/b-line/tools/* | benchmark/research | 本地 apply 函数 | 否 | 是 | Wave 3A 静态清单 |
| tests 直接调用 | test fixture | 直接 | 否 | 是 | tests/jobs/test_s1_service.py |
| scripts/gui_live_repair.py | retired non-product | 无（exit 3） | n/a | 否 | tests/test_p0_gui_legacy_retirement.py |
| POST /api/pipeline/live | retired route | 无（410） | n/a | 否 | app/api.py:1386-1401 |

Machine-readable: WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.json。

## 2. 威胁边界结论

- **产品入口（当前）**：GUI/runner/ws2d → public CLI → approval 校验 → service → Apply；只有 CLI 校验，没有 service 深度防御。
- **内部/测试/研究入口**：直接调用 execute_s1_job 可在无 approval 下 Apply；直接 Apply primitive 在 tests/benchmark/legacy 中大量存在，属于明确非产品路径，不能当作产品保护证明，也不能通过隐式 fallback 写生产 artifact。
- **recommended A+C（待 M1 决定）：** A. execute_s1_job 或受控 service 自身从权威持久化存储读取并校验 approval/bindings/CAS；C. Apply primitive 收敛/私有化，仅受控 service 可调用；不接受 caller 传入的 approved/valid/cas_verified 布尔。研究入口保持独立 non-production interface，不混入产品保证。
- 需 M1 决定：A+C 是否批准；execute_s1_job 改为受保护还是移入内部并暴露受控 entry；approval revoke 的线性化点（claim 前/Apply intent 前/其他）；APPLYING 后撤销的 quarantine 语义；研究/benchmark/legacy 调用方迁移或显式拒绝；测试 fixture 的 test-only 入口如何隔离。

## 3. 负例合同（待实现）

无 Task approval、Task 缺失/篡改、approval 撤销/过期、job id/request fingerprint/strategy descriptor 不匹配、strategy CAS missing/tampered、caller 伪造 approval/valid/cas_verified、未知 backend/provider 字段、symlink storage、跨 Job approval、直接 service 调用、直接 Apply primitive、GUI/runner/ws2d bypass、replay 不触发 provider；所有拒绝路径 Apply=0。正向：合法 persisted approval + bindings + immutable bytes 只执行一次，重复调用读持久化状态（与 R-W2-01 状态机共享）。

**未修改产品代码；未合并/批准；仅复现与提案。**