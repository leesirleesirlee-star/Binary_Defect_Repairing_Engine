# WAVE6 P0-1 / P0-3 回归与 Differential Replay 协议

**基准 main：** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0；只读/测试协议，不修改 protected 模块。  
**当前证据：** Wave 5 在 main 上运行 tests/legacy_compat/test_legacy_facades.py + tests/test_s12_live_strategy.py -> **44 passed, 2 skipped**（wave5/p0_audit_legacy_facades_tests.log）；Wave 5/6 未修改相关代码。

## 1. 目标与边界

- P0-1：legacy S1 engine adapter 的输入/输出/错误语义回归，确认 unsupported strategy 返回 UNSUPPORTED、不自动推断转换、不写 VERIFIED/不签 Release。
- P0-3：legacy facade 只做参数规范化/public Jobs 转发/旧结构映射，不创建第二 Task store、不写 pipeline state、不触碰 candidate/verdict。
- 本协议只定义独立复算/回归方法；不新增产品代码，不改 M1/M4 模块；如发现真实缺陷仅开对应 module:repair 或 module:infra 单模块 PR（需 M1 审查）。

## 2. 环境与命令

- 环境：Python 3.11+；PYTHONPATH 指向仓库依赖；干净 main 检出或 worktree；记录 commit SHA、Python/OS/包版本、开始/结束 UTC。
- 命令：

  python3 -m pytest -q -o addopts='' tests/legacy_compat/test_legacy_facades.py tests/test_s12_live_strategy.py --junitxml=<out.xml>

- 预期基线：44 passed, 2 skipped；任何 failed/error 原样记录，不通过；skip 不计 PASS。

## 3. Provider calls=0 与副作用检查

- 检查测试期间环境无外部 provider 调用（测试使用本地 fixture/golden，不配置 API key；如需更强证明，使用无网络/审计日志）；断言 provider/HTTP 调用计数为 0（测试层或外部代理日志）。
- 运行前后对 var/、runs/、candidate/verified/release 输出路径与仓库 tracked 文件做快照，确认除 JUnit/日志外无生产 artifact 写入；若测试自身产生临时目录，仅限 tmp_path。
- 核对 facade 不写 pipeline state、不创建第二 task store；检查命令输出中无 candidate/verdict/release 伪造。

## 4. Differential / golden replay 清单

- engine shim 与 package API 再导出/importlib 兼容性、历史 golden differential（guard/compliance/S2）、CLI flags/golden/负例、rebuild skip/mismatch/forged manifest/forged engine output 等既有测试覆盖（见 tests/legacy_compat/test_legacy_facades.py）。
- 记录每个测试节点结果（JUnit XML）、耗时、skip 原因、run_id、artifact SHA-256；对比 Wave 5 基线 44 passed/2 skipped；任何差异列出。
- 如后续实施真实缺陷修复：先加负例/回归测试，再改动，再重跑本协议 + 模块检查/ruff/import boundary；PR 限定单模块。

## 5. 失败处理与验收

- 测试失败/skip/环境缺失：如实记录，不掩盖；诊断是否与 M1/M4 所有权相关，若是仅提交接口/bug report，不直接编辑 protected 模块。
- 任何新差异需说明是否来自环境（缺依赖/路径）或代码；不将环境跳过当通过。
- 完成标准：命令可重复、结果与记录绑定 main SHA/run_id、provider calls=0、无越权写入、基线/差异有明确 disposition；P0-1/P0-3 不因此宣称 P0/Gate 完成。

**未修改代码/未新增 PR；本协议不改变 P0 状态。**