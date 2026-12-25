# WAVE6 #414 评论与 M1 决策材料交叉核对

**核对时间：** 2026-12-20T16:20Z 左右  
**对象：** #414 评论 7889749384（wave5/pr414_comment_wave5.md 与 GitHub 响应）与 wave5 原始证据、决策包、transition table、C01–C20、P0-8 执行记录。  
**原则：** 不改写原记录；任何不一致逐项列出。

## 1. 数字核对

| 项目 | #414 评论 | Wave 5 原始数据/复算 | 结果 |
|---|---|---|---|
| 新遥测轮数 / 进程调用 | 25 rounds / 310 calls | rw201_recompute_telemetry: rounds=25, process_calls=310 | 一致 |
| 唯一 attempt_id | 310 | unique_attempt_ids=310 | 一致 |
| 唯一 event_id | 1,860 | unique_event_ids=1860 | 一致 |
| apply_enter / apply_exit / error | 310 / 310 / 0 | 310 / 310 / 0 | 一致 |
| 重复 Apply 轮数 | 25/25 | duplicate_apply_round_count=25 | 一致 |
| control | exit 2 approval_task_missing, 0 Apply | returncode 2, apply_enter=0, events=2（invoke_started、result_returned） | 一致 |
| legacy 150+160 | 150+160 enters; 20/20 + 5/5 duplicate | recompute_legacy150: 20 轮/150；legacy160: 5 轮/160；20/20、5/5 | 一致 |
| P0-8 main 测试 | 45 mapped tests passed | main_p0_8_tests.log: 45 passed | 一致 |
| #414 PR-head | 12 passed | pr414_approval_tests.log: 12 passed | 一致 |
| #409 PR-head | 10 passed | pr409_label_tests.log: 10 passed | 一致 |
| P0-8 记录分类 | 18/9/4/5 | records counts PASS=18, PARTIAL=9, REPRODUCED=4, NOT_RUN=5 | 一致 |
| 6 类完整性负例 | 6 类全部检出 | rw201_integrity_tests_results.json all_negative_detected=true, baseline_clean=true | 一致 |
| 待决问题 | 7 个 | WAVE5_M1_DECISION_PACKET.md 7 个问题（D1–D7） | 一致 |

**Discrepancies：** 0 项（在上述核对范围内）。

## 2. 未决/不可从评论验证项

- #414 评论未逐字包含所有执行记录细节/完整文件哈希；完整证据由 Wave 6 证据包提供独立复核入口。
- 评论中的 A+C 推荐与状态机仅为提案，M1 尚未回复（#414 当前仅 2 条 huajinyao 评论，无 M1 回复）；不构成批准。
- #414 评论未包含 C01–C20 每项映射；transition table/C01–C20 作为附录归档。

## 3. 证据引用

- wave5/pr414_comment_response.json、wave5/pr414_comment_wave5.md、wave5/WAVE5_M1_DECISION_PACKET.md、wave5/WAVE5_RW201_TRANSITION_TABLE.json、wave5/rw201_recompute_telemetry.json、wave5/p0_8_execution/p0_8_execution_records_v1.json。