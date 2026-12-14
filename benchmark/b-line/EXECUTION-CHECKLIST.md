# B-line 全量执行清单（队长约定变更：验收前完成，立即开跑）

> **HISTORICAL checklist (pre-run).** Kept as execution provenance. For the
> current state and denominators, read
> [`docs/plan/33-generality-progress-reset.md`](../../docs/plan/33-generality-progress-reset.md)
> and [`summary/README.md`](summary/README.md).

**状态：** 准备就绪待触发。语料与编译件在 benchmark/b-line/（Juliet 30 例已编好、
41 个真实 CVE 候选已列）。**触发条件（已变更）：** 立即执行，所有任务必须在 12/14 上午验收前完成（项目验收后结束，不留待办）。PR #113 已合并，语料与清单已在 main。
**负责人：** M3 执行、M1 口径复核、Lead 冻结 tag 与对外汇总。

## 0. 前置 gate（不满足不跑）

- [ ] PR #113 已合入 main（auto_repair 驱动与 #114/#115/#118 wiring 随它落地）
- [ ] 新分支（不碰 #113/#127/#119）；第一次跑前创建 tag，所有数字必须带 tag
- [ ] 口径以 benchmark/protocol/metrics.md v1 为权威；B-line 用 canonical
      buckets（verified/rejected/unsupported/unmeasured）；**B-line 不报 precision**
- [ ] 模型登记：所有 live 步骤记录 model_id + prompt_sha256 + tokens（§4）

## 1. Juliet 30 例（已编译就绪，binaries/cwe-*/）

每例：
1) 定缺陷点：从 bad 分支调用链找到调用点（objdump/readelf；无法自动确认的标注 manual，不许猜）。
2) 冻结 contract + cases：valid = 不触发 bad 分支的参数（对照 good 行为）；invalid = 触发漏洞的参数；先在 guest 实跑 original 锁定 expected_original（oracle 校准，不修任何东西）。
3) 入 B-line manifest（每文件 sha256）。
4) 修复链：sanitizer_runner（真实 Valgrind 报告）→ router → auto_repair（live 模型）→ 候选 → guest 跑 original+candidate → verdict；每例写 cost.json（llm_tokens/guest_seconds/rounds）。
5) 判结果：verified / rejected（reject_reason ∈ certificate/cases/criteria:<ids>）/ unsupported / unmeasured。
6) 构造不出 contract+cases 或形状不支持 → unsupported 单列并写明原因，绝不硬修。

## 2. 真实 CVE 筛选（41 候选 → 可跑子集）

- 只取 ELF64 x86-64 用户态目标（候选池 14 个直接 ELF 优先；kernel/Android 只作参照，不跑）
- PoC 必须先在 Lima guest 里稳定复现崩溃（录 evidence）
- 许可证：只引用链接或只取可 vendor 的内容，未许可 PoC 代码不落库
- 能写出 valid+invalid frozen cases；写不出的标 unsupported（写明原因）
- 每个入选 CVE 生成一个 fixture 目录，流程同 §1 的 2-5 步

## 3. B-line 报告模板

- 四指标 + unmeasured rate（canonical 口径）；precision 不报
- verdict 分布 + reject_reason 分类；unsupported 单列
- **模型与成本块**：model_id/版本、prompt_sha256、tokens 均值、guest 秒均值、rounds 均值；
  成本用双口径直到 live 实测出来：A-line 离线模板基线 3.486 秒/例（tokens=0）+ live
  参考 ~9.5k token/例（G5-LIVE-AI 首跑 9,459 tokens）；**不得合并成一个假数字**（T-D 完成前）
- 每行 candidate_sha256 / verdict_sha256；tag 引用；rejected 分类
- 诚实边界：B-line 也只在受支持 6 类 + ET_EXEC 形状内成立，不等于"任意二进制"

## 4. 模型口径（回答"用了哪个模型"）

- 默认 gateway 模型 **deepseek-flash**（证据：docs/plan/evidence/G5-RECORD.md、
  G5-LIVE-AI 的 gateway model 记录）
- 每个 live case 在 cost.json 里记：model_id、provider、prompt_sha256、tokens
  （prompt/completion/total）
- **换模型 = 新 tag + A/B 两条线重跑**；绝不把不同模型的结果混算一个数
- 离线模板路径（tokens=0）不得宣称是模型修复

## 5. 执行节奏

每 10 例报一次进度（verified/rejected/unsupported 计数 + cost 均值）；全部完成后
Lead 汇总、加 tag、发报告。任何一例需要"手调"都要在报告里标注 manual，与自动结果分开统计。
