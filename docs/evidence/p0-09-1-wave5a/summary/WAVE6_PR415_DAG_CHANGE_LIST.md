# WAVE6 #415 DAG / P0 tracker 变更清单（只读；不提交）

**基准：** #415 head 75095d44b46eff5cf83c74fa8762a9e33bc41754；DAG JSON/MD 从该 head 拉取（wave6/raw/pr415_dag.json/.md）；live 快照 2026-12-20T16:12Z（wave6/raw/）。  
**性质：** 只读差异分析；不修改 #415、不创建/更新 PR。

## 1. 事实字段核对

| 字段 | DAG (#415 head) | Live (2026-12-20T16:12Z) | 是否变化 |
|---|---|---|---|
| main_sha | cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0 | 同左 | 否 |
| NEW-JOBS-OPTIONA (#414) head | 0028c38d52… | 0028c38d52… | 否 |
| #414 status | PR_CREATED_REVIEW_PENDING | OPEN，无 review，CI success；评论 2 条（新增决策请求 7889749384） | 主体状态未变（无 review/merge）；评论不在 DAG 字段内 |
| #414 CI run 50634901667 | test/modules success | 同左 | 否 |
| 旧栈 #384/#385/#386/#390/#391/#398/#399 | SUPERSEDED / OLD_PLAN_ARTIFACT（notes 已写 covered/superseded） | 仍 OPEN（未关闭）；notes 未写 closed | 否 |
| #407 | MERGED（82be43a8 / squash 156a0ebc） | 仍 merged | 否 |
| #369/#382 | MERGED related | 未变 | 否 |
| NEW-JOBS-R1 | PLANNED_R1_OPEN | 未变；无新 commit | 否 |
| #416 | 不在 DAG 节点内（stacked on #414） | 80da843a，stacked，无 review | 不适用（非本 DAG 字段） |

- 结论：**无需要在 #415 立即更新的 main/branch/CI/review/merge 事实字段**；不为刷新日期做空提交。

## 2. 建议留给后续的差异（不自动提交）

1. R-W2-01/02 open blocker：当前 DAG 的 NEW-JOBS-OPTIONA notes 仅描述 CLI approval/CI/无 review，未记录 Wave 5 的 310/310 Apply 重复与内部 service bypass。若 M1 同意，可在下次真实状态变化时新增/更新 risk/notes 字段，明确 R-W2-01/02 unresolved，不把 #414 标成安全闭环；这属于内容补充，不改变当前 status。
2. #414 新增评论 7889749384（决策请求）为事件，不改变 DAG 的 review/merge/status 字段；可在 notes 中记录其存在，但不是必须更新。
3. #416/#409/#412/#413/#405 不在该 13-node DAG 的覆盖范围内；不强行加入，避免把不同范围的事实混入 P0-09-1 DAG。
4. 旧栈关闭仍待 M1/owner；在获得处置决定前保持现有 notes 与 status，当前 DAG 未写 closed，与 live 一致。

## 3. 变更清单

- **必须修改项：** 无。
- **建议但未提交项：** 如未来更新，给 NEW-JOBS-OPTIONA 增加 R-W2-01/02 open blocker 说明（不改 status），并记录 #414 决策评论；需 M1/owner 决定后由 module:infra docs PR 提交并重跑 exact-head CI。
- **未做：** 未修改 #415、未新增评论、未保存/推送任何 DAG 变更；旧栈/其他 PR 未关闭。

**证据：** wave6/raw/pr415_dag.json、pr415_dag.md、pr_414.json/comments、open_prs.json。