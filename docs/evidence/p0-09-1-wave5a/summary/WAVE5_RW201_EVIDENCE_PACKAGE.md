# WAVE5 R-W2-01 证据包（复算 + 全事件序列遥测，2026-12-20）

**状态：** P0 Critical，已复现、未修复。被测提交 #414 head 0028c38d52dae7a6b8b07e7df403fbc73a83a519；当前 main cd8c2cdc 未包含该审批边界。所有结论仅绑定本机实测，不替代 M1 独立复核。

## 1. 原始数据独立复算（Wave 3/4 legacy 310 次）

- 独立脚本 wave5/rw201_recompute.py 从原始 JSONL 重算，不接受手工汇总：
  - Wave 3 原始 20 轮/150 次：status=OK，problems=[]，150 唯一 attempt_id，apply_enter=150、apply_exit=150、duplicate_apply_round_count=20/20。
  - Wave 4 N=32 扩展 5 轮/160 次：status=OK，problems=[]，160 唯一 attempt_id，apply_enter=160、apply_exit=160、duplicate_apply_round_count=5/5。
  - 合计 25 轮/310 次/310 apply_enter/exit；与已封存 summary 一致。
- 限制：legacy 事件格式不含 event_id/invoke_started/result_returned，且 control 未写事件文件（旧 wrapper 仅在 stdout 输出 exit 2/apply 0）；因此 legacy 数据不能证明完整调用序列，仅能复算 Apply 计数与时间/attempt_id 合法性。已通过 Wave 5 新遥测补齐事件序列。

## 2. Wave 5 全事件序列遥测（35 轮/310 次）

新本地 harness：wave5/rw201_telemetry/rw201_repro.py + rw201_cli_wrapper.py；仅本地 monkeypatch，不改仓库产品代码。N=2/4/8/16/32 × 5 轮，同一 Job/approval/Strategy 世界，每轮独立 var root。

| 指标 | 数值 |
|---|---|
| 轮数 / 进程调用 | 25 轮 / 310 次（2+4+8+16+32 各 5 轮） |
| 唯一 attempt_id / 唯一 event_id | 310 / 1860 |
| 事件类型 | invoke_started、approval_validation_started、approval_validation_returned、apply_enter、apply_exit、result_returned |
| apply_enter / apply_exit / apply_error | 310 / 310 / 0 |
| result_returned | 310（全部 exit_code=0） |
| 重复 Apply 轮数 | 25/25（每轮 apply_enter=N） |
| 并发重叠（apply 时间区间） | 0 轮；max_concurrent_apply=1（Apply 极短、微秒级；重复由每轮 N 次进入 Apply 证明，非区间重叠） |
| control（删除 Task approval） | 2 个事件（invoke_started、result_returned exit_code=2）；无 approval_validation 事件（在加载/校验前已拒绝）；apply_enter=0/apply_exit=0 |
| 证据完整性 | rw201_recompute_telemetry.json status=OK，problems=[]；全部 310 个 attempt 均有 invoke_started/validation started+returned/apply_enter/apply_exit/result_returned |

- 每个进程事件：invoke_started → approval_validation_started → approval_validation_returned(valid=true) → apply_enter → apply_exit(status=applied) → result_returned(exit_code=0)。control 没有 approval_validation/apply 事件，符合 approval 缺失在服务调用前 fail closed 的预期；不伪造缺失事件。
- 说明：payload 直接带 approval，CLI 的 load_persisted_approval 兼容分支未触发，因此未出现 approval_load_* 事件；validate_execute_approval 已观测并被调用（每 attempt 一次）。
- 数据完整性负例（rw201_integrity_tests.py）：missing_event、duplicate_event_id、time_reversal、missing_attempt_id、count_mismatch、truncated_log 六类全部返回 INCOMPLETE 信号；有效 baseline 无问题。日志 rw201_integrity_tests.log。

## 3. 文件与哈希

- wave5/rw201_telemetry/rw201_results.json、rw201_logs/（35 轮原始 JSONL）
- wave5/rw201_recompute_legacy150.json、rw201_recompute_legacy160.json、rw201_recompute_telemetry.json
- wave5/rw201_integrity_tests_results.json、rw201_integrity_tests.log
- 脚本：rw201_recompute.py、rw201_integrity_tests.py、rw201_telemetry/rw201_repro.py、rw201_telemetry/rw201_cli_wrapper.py
- 最终 SHA-256 见 wave5/checksums/wave5_sha256_manifest.txt；环境：Python 3.11.8、macOS 13.5 arm64、commit 0028c38d。

## 4. 结论与限制

- 结论：已获合法审批的同一 Job 在 N 路并发下产生 N 次真实 Apply；25/25 轮、310/310 次进入 Apply；缺失 approval 的 control 正确拒绝。问题不是单次审批校验缺失，而是缺少 job 级执行 claim/锁/幂等状态机。
- 限制：未实施状态机/崩溃注入/线程/多机/NFS 测试；未达到方案中每组 100 轮；Windows/Linux 差异未测；control 无 approval_validation 事件仅说明提前拒绝，不等价于验证器事件完整。
- 未修改产品代码；未宣称修复；所有实现等待 M1 对状态机与线性化点决定。