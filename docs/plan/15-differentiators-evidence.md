# 四个"超越点"的证据对照（2026-12-12）

> 用途：验收/答辩前的口径核对。四个点来自团队的"我们确实超越现有方法的地方"页面；
> 本文逐条对照仓库里**可复现的证据**、**证据强度**与**需要修正的说法**，避免被追问时过冲。
> 只写仓库能证明的；文献性判断标注为检索性判断，不当作代码证据。二进制的相关文献全景
> 与精确口径见 [`13-generality-positioning.md` §7](13-generality-positioning.md)。

## 结论速览

| # | 页面说法 | 仓库证据强度 | 建议口径 |
|---|---|---|---|
| ① | 无源码、AI 直接写机器码（路线一最直接实现） | **强（受控范围）**：live 模型 3/3 schema-valid，且有端到端 live 候选 guest verified | 说"模型直接产出可编译的 DSL 汇编，确定性编码器落成机器码；目前 live 证据覆盖 CWE-476 与 CWE-125"。不要再说"公开领域几乎没有"——精确口径见 `13-generality-positioning.md` §7：Scribe=反编译-重编译路线、BRAVADO=国防闭源、2026-11 直接改 bits 能力研究（arXiv 2611.35246）报告解码瓶颈；我们以符号 DSL+确定性编码器绕开该瓶颈，且据检索尚无「直接生成机器码补丁+确定性验证」的公开完整系统 |
| ② | 验证纪律：V0–V5 + 哈希绑定 + 通用证书 + verifier 唯一裁决 + 缺失≠通过 | **强（自治 demo 上 V0–V5 全过；CI 模板证据 V5 可选未跑）** | 说"自治 demo 上 V0–V5 逐项 pass：V0 哈希绑定二进制/契约/清单/候选/语料，V4 通用形状证书，verifier 唯一裁决，not_run 永不通过"；不要笼统说"所有证据都 V0–V5"，CI 四条模板证据的 V5 仍是 not_run（可选检查） |
| ③ | 修复形态约束（类→动作映射；A/B 0/2 vs 2/2） | **中（实验记录在仓，原始对话/产物未全部入库）** | 引用 `docs/plan/12-multiagent-localization.md` 的 R6/R10 表；我们自己的 live audit 也复现了"无约束/语义修复不可编译"的定性现象。不要把它说成"仓库代码里可一键复现的 A/B harness" |
| ④ | 零训练数据，小团队可行 | **强（可核对）**：仓库没有训练/微调代码或数据集；模型调用是 prompt-only | 说"我们不做微调/训练：通用 LLM + 冻结映射表 + 确定性验证，零训练数据"；不要延伸成"零模型依赖" |

## ① 无源码、AI 直接写机器码

**仓库证据**
- ADR 0007（`docs/adr/0007-model-authored-machine-code.md`）：模型写 guard-DSL 汇编，确定性编码器 `pipeline/repair/asm64.py` 转字节。
- 三跑 live 审计：3/3 schema-valid `FixPlanV3`，prompt hash 一致，模型 `deepseek-flash`
  （`docs/plan/evidence/G5-LIVE-AI.md`）。
- 端到端 live：`scripts/run_auto.py --planner live --verify guest` 对 `null-deref-01`
  由 live 模型写守卫，候选 `04115ddd…`，guest `verified_against_stated_criteria`
  （`G5-AUTO-LIVE.md`；V0–V5 版记录见 `auto-live-v5-2026-12-12/`）。
- 第二类 live 证据（CWE-125 over-read）：live 模型写出的守卫编译为候选
  `a5ecfd66…`（与人类模板候选 `fe8ca73a…` 不同），guest V0–V5 全过
  （`G5-LIVE-OVER-READ.md`、`live-over-read-2026-12-12/`）。

**证据强度 / 限制**
- 页面上举的具体形状（`test {size},{size}; jz`、`cmp eax,0x3fffffff; ja .reject`）已由
  `tests/repair/test_dsl.py::test_integer_overflow_style_guard_shape_compiles` 证明可以被
  确定性编码器编码（这是形状测试，不等于整数溢出类已修复）。
- 模型产出的是 **DSL 汇编**，由引擎编译，不是裸机器码字节；页面上"亲笔写机器码（DSL+确定性编码器）"的括注是准确的。
- 目前 live 覆盖的类别/站点数量有限（不是"任意二进制"）。
- 文献全景（检索性判断，非代码证据）：Scribe（EuroS&P 2026）走反编译-重编译路线，
  13/14 真实 CVE 无源码修成；BRAVADO 为国防闭源；arXiv 2611.35246（2026-11）是 LLM
  **直接逐位改可执行文件**的能力研究，报告**解码瓶颈**（最强模型 98%、其余 ≤38%）。
  我们的符号 DSL + 确定性编码器恰好绕开该瓶颈。精确表述与引用见
  [`13-generality-positioning.md` §7](13-generality-positioning.md)；正式"首次"主张前
  需完整 related-work 扫描。

## ② 验证纪律比主流严格

**仓库证据**
- `docs/verification-argument.md`：V0–V5、verdict 词汇、not_run≠pass。
- 自治 demo（2026-12-12，`auto-template-v5-2026-12-12/`、`auto-live-v5-2026-12-12/`、
  `live-over-read-2026-12-12/`）：**V0–V5 全部 pass**，guest verdict
  `verified_against_stated_criteria`，含：
  - V0 哈希绑定：二进制/契约/清单/候选/观测 + **corpus `cases_bytes` 哈希**（本轮新加）；
  - V4 通用证书：白名单解码 + 唯一 accept + 拒绝路径；
  - V5 reapply：重新编译候选与首次候选 SHA-256 相同（V5 pass）；
  - verifier 是唯一裁决者；缺失/不可评的检查永远 `not_run`，不转 pass。
- CI 模板证据（guest-evidence 四条）仍是 V0–V4 pass + V5 not_run（V5 是可选检查，未提供 reapply artifact）——口径要分开说。

**限制**
- 不是数学形式化证明；verifier 是确定性差分 + 形状证书（已在 `verification-argument.md` 写明）。
- 语料绑定要求调用方传入原始 cases 字节（CLI/run_auto 已传）；只传解析后 dict 的旧调用不会假装绑定了语料。

## ③ 修复形态约束（类→动作映射）

**仓库证据**
- `docs/plan/12-multiagent-localization.md`（M1 实验记录，已合并）：R6 的 C3 raw-dynamic **0/2** vs C4 playbook **2/2**；
  R10 的 A 路线 **0/2 engine-compatible**（"把乘法改 64 位重算"）vs B 路线 **2/2**（`cmp eax,0x3fffffff; ja reject`）。
- 我们的 live audit 第 2 跑是仓库内可复现的定性例子：模型给出"长度扫描"守卫，语义上仍允许 NULL 目标，
  说明无约束/错误形态不可用；第 1/3 跑给出可编译的 null-guard，说明映射约束有效（`G5-LIVE-AI.md` 里如实记录）。
- 第二类的 live over-read 运行里，模型给出的守卫与人类模板不同但同样可编译、且 V0–V5 全过
  （`G5-LIVE-OVER-READ.md`），说明"约束到引擎词汇表"不是只对单一模板成立。

**限制**
- 实验的原始 prompt/对话/评分产物没有全部提交到仓库；目前仓库里的证据是 M1 的实验记录（含表格与方法）+
  我们的 live audit 记录。答辩时不要说"仓库里有一键 A/B harness"；可说"实验记录见该文档，原始记录可向 M1 索取"。
- n 很小（2 样本/条件），属于机理实验，不是统计显著的 benchmark。

## ④ 零训练数据

**可核对事实**
- 仓库没有训练/微调代码、没有训练数据、没有 fine-tune 依赖；模型调用是 prompt-only
  （`pipeline/ai/provider.py` 的 HTTP 调用；`docs/adr/0007`）。
- 修复决策来自冻结的类→动作映射 + 确定性编译/验证，不是从数据里学出来的策略。

**限制**
- 用的是第三方预训练通用 LLM；"零训练数据"指**我们没有做训练/微调**，不等于不依赖模型或没有模型成本。

## 建议的页面修正（最小改动）

1. ①把"公开领域几乎没有"替换为 `13-generality-positioning.md` §7 的精确口径（Scribe=路线二、
   BRAVADO=闭源、直接改 bits 研究存在解码瓶颈、我们以符号 DSL+编码器绕开、表述限"据检索尚无该组合的公开系统"），并保留 DSL+编码器括注。
2. ②加一句"自治 demo 上 V0–V5 全过；CI 模板证据的 V5 为可选未跑"，避免把可选检查说成全部通过。
3. ③把"A/B 0/2 vs 2/2"标注"实验记录见 `docs/plan/12-multiagent-localization.md` R6/R10"。
4. ④把"零训练数据"明确成"零训练/微调，使用通用预训练 LLM"。

## 相关文件

- `docs/plan/evidence/G5-LIVE-AI.md`（3 跑 live 审计）
- `docs/plan/evidence/G5-AUTO-LIVE.md` + `auto-live-v5-2026-12-12/`（端到端 live + V0–V5）
- `docs/plan/evidence/auto-template-v5-2026-12-12/`（无 key 的 V0–V5 复现路径）
- `docs/plan/evidence/G5-OVER-READ.md`、`live-over-read-2026-12-12/`（第二类 live/guest 证据）
- `docs/verification-argument.md`、`docs/adr/0007-model-authored-machine-code.md`
- `docs/plan/12-multiagent-localization.md`（形态约束实验记录）
