# Binary Defect Repairing Engine｜AI 修复路线复核与下一轮验收建议

**致 M1 · 2026-12-13 · 供技术评审与任务分派使用**

| 复核对象 | 版本及用途 |
|---|---|
| 原审计 | [PR #186](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/186) · [27-repair-route-audit.md](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/e6824569dd24de8426c5203faad0017a8d4bf622/docs/plan/27-repair-route-audit.md)，作为问题清单 |
| 对照基线 | `a21706d`，与 PR 头部的文件差异只有审计文档 |
| 本次代码快照 | [main · 15db97d](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/tree/15db97d4e5c05a4df63862dd26c4beac6737c216)，本文代码链接固定到该提交 |
| 复测证据 | [#161 前后对照](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md#L7-L17) 把复测基线记为 `40d9c1e`，旧基线为 `0ef7783`。两轮均为仓库已有记录，不能当作对 `15db97d` 的现场重跑 |

## 1. 需要 M1 拍板的三件事

**建议保留受约束的二进制修复路线，先用一轮小规模验收证明从计划到候选再到独立验证的完整流程。暂缓扩大付费批测。** 现有证据支持在限定环境、限定缺陷和明确行为标准下继续研发，不能承诺任意二进制自动修复。

1. **调整近期目标。** 把下一个里程碑定为“至少一例此前未通过的冻结 B-line 样本，产生候选、完成独立验证并保留可复查证据”。这是建议目标，尚未达成。不得用新增特制样本替换原失败样本或改变原分母。
2. **先检查可行性，再决定是否调用模型。** 复测中 9 次调用共消耗 487,226 Token，最终都因缺少当前方法要求的补丁空间而终止。应先用已有静态事实排除确定无法应用的任务。研究模式可单独批准和记账。
3. **把角色来源和正确性证据列为合入条件。** 路由、模型、应用模块应使用同一份已确认的角色和约束。无可靠容量、无执行证据、验证范围不足时，保留缺失状态。验证模块独立决定最终结果。

### 目前可以对外陈述的范围

项目已在受控 Linux x86-64 ELF 样本上积累动态证据，已经实现三种机制的路由和部分语义计划编译能力。最近入库的 B-line 复测中，模板路径 46 例和实时路径 12 例都没有产生通过验证的修复。两组样本有重叠，不能相加为 58 个独立样本。

[受控验收记录](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/docs/FINAL-2026-12-14.md#L8-L16) 中七类样本包括六类重新执行和一类签名重放。守卫级证明只覆盖所声明的局部性质。它不能证明全部样本均由实时模型生成，也不能证明整个程序行为等价。

## 2. 先看实验结果，再判断修复模块卡在哪里

### 2.1 同一冻结语料的前后变化

| 指标 | 旧记录 | 新记录 | 解读 |
|---|---:|---:|---|
| 模板路径 verified | 0/46 | 0/46 | 两轮均为 29 例范围外、9 例检测阶段不支持、8 例修复阶段不支持 |
| 实时路径 verified | 0/12 | 0/12 | 17 个可运行案例中选择 12 个，另 5 个未重跑 |
| 实时路径 rejected / unsupported | 10 / 2 | 10 / 2 | 总体结果未变，停止阶段发生变化 |
| 动作不匹配 | 10 | 0 | 这批记录中原问题未再出现 |
| 应用失败 / 计划无效 | 0 / 0 | 9 / 1 | 9 例进入应用阶段，另 1 例未得到有效计划 |
| 有用量记录的调用 | 10 | 10 | 两轮都是同一类格式串案例，不能外推到全部 CWE |
| 总 Token | 653,738 | 547,332 | 减少 106,406，约 16.3% |
| 平均 Token / 有用量的案例 | 65,373.8 | 54,733.2 | 不能据此推算单次成功修复成本 |
| 实时路径 Guest 总秒数 | 19.640 | 24.482 | 统计的是 Guest 时间，不能解释为用户端总等待时间 |

来源见[模板复测](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md#L19-L44)、[实时复测](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md#L46-L91)和[旧实时记录](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/LIVE.md#L36-L73)。两轮都未形成候选后的独立验证结论。报告中的 rejected 是基准统计分类，不能解读成十个补丁执行后均失败。

### 2.2 逐例核对揭示一处需要修订的结论

[新 LIVE.md 的总结](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/LIVE.md#L59-L69) 称所有实际调用都生成了正确动作。逐例报告只能确认其中 **9/10**。建议 M1 同步更正 LIVE.md 和 BEFORE-AFTER.md 的叙述，并保留原始 JSON。

| 复测停止点 | 数量 | Token | 可确认的事实 |
|---|---:|---:|---|
| [应用阶段缺少空间，示例](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/live/cases/juliet-cwe134-char_console_printf-01/repair/live/repair-report.json) | 9 | 487,226 | 记录中有 `literalize_format`，随后报 `no RX zero cave candidate for the replace redirect` |
| [console_vfprintf 计划无效](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/live/cases/juliet-cwe134-char_console_vfprintf-01/repair/live/repair-report.json) | 1 | 60,106 | `rejected_plan_invalid`，记录只说明响应未形成有效 FixPlanV3，未确认动作；具体原因待查 |
| 非调用位置 | 1 | 0 | 当前实时入口不支持该位置类型 |
| CVE-2021-3156 | 1 | 0 | 该次缺少适用的缺陷类别或位置证据，不能推出所有真实 CVE 均无法修复 |

核算方法为按 case_id 去重，避免将 cases/ 和 live/cases/ 中的镜像记录算两次。487,226 + 60,106 = 547,332。前一组占本轮实测 Token 的约 89.0%。这是可优先排查的开销占比，实际节省量需要复测。没有证据证明另一例也已进入应用阶段。

**建议替换原文的结论**

> 实时子集 12 例中有 10 例调用模型。9 例记录了预期动作并因缺少适用空间停止，1 例未形成有效计划，2 例在模型调用前判为不支持。动作不匹配从 10 次降至 0 次，验证成功仍为 0 次。

## 3. PR #186 的 14 项逐一复核

优先级按本次复核建议划分。P0 影响当前证据可信度或阻断下一轮验收，P1 影响覆盖范围和运行成本，P2 用于持续回归。原 PR 中引用的外部论文成绩未在本次复核中独立重现，不用于同口径排名。

| 编号 | 当前判断 | 代码或证据 | 建议 |
|---|---|---|---|
| G1 | 部分隔离，旧表仍可达 | [兼容层](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/analyze/roles.py#L1-L13)重新导出旧函数，[实时入口](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L272-L284)仍会回退调用 | P0，明确标记角色来源，禁止把查表等同于指令语义恢复 |
| G2 | 仍成立 | [Sanitizer 提示构建](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/ai/prompt.py#L365-L395)按类别填角色，[调用方](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L327-L344)只在静态分支直接使用已有角色 | P0，统一参数语义与来源 |
| G3 | 部分解决 | [FindingV1](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/analyze/finding.py)与[旧守卫](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/repair/guard.py)已隔离，[验证边界](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/verify/checks.py#L529-L548)读取合同 | P1，按实际调用关系核验隔离，不按文件名判断 |
| G4 | 主体已完成 | [分析路由](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/analyze/router.py#L19-L50)、[检测分类](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/verify/sanitizer.py#L27-L49)、[模型动作](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/ai/prompt.py#L31-L48)均已采用 guard / skip / replace | P1，补跨模块枚举、未知输入和仅分析状态测试 |
| G5 | 已有编译与应用路径，提示仍冲突 | [实时入口](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L787-L799)要求 intent，[系统提示](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/prompts/fix-plan.v3.md#L58-L64)仍要求 asm | P0，统一实际送模的系统消息、用户消息、Schema 与应用入口 |
| G6 | 非调用位置仍有限 | [#116 静态报告](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/docs/repair/experiments/116-p3-bline/REPORT.md#L1-L33)记录位置不一致，实时复测仍拒绝 store | P1，分开统计定位、应用及验证覆盖 |
| G7 | 安全性待证 | [实验能力声明](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/repair/apply_plan.py#L1264-L1280)明确部分情况缺少 V4 认证 | P0，保持实验开关默认关闭，不能由静态证书推断动态通过 |
| G8 | 缺少触发信号时覆盖有限 | [复测分布](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md#L27-L44)仍有 9 例停在检测阶段 | P1，单列未触发、检测不可用、证据不足，不能推定 9 例同因 |
| C1 | 成本下降，预算控制仍需验收 | [调用位置](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L596-L675)早于适用空间拒绝 | P0，先拦截确定不支持的任务，再做用量优化 |
| C2 | 抽查通过 | [聊天进度组件](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/app/static/ui/chat/chat-progress.mjs#L21-L34)以最终 verdict 决定末阶段状态 | P2，补齐详情、导出、重放、取消与缺失验证的界面回归 |
| C3 | 演示路径只读，客户授权未完整验证 | [app/evolve.py](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/app/evolve.py#L1-L25)读取演示记录 | P1，接入真实任务前验证默认拒绝和数据隔离，未发现泄露证据 |
| E1 | 已有复测，未改善 verified | [#161 对照表](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md#L46-L84) | P0，修正逐例描述，保留原分母和全部未测项 |
| E2 | 编码器有限，缺少声明范围内的完整覆盖证明 | [编码器范围](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/repair/asm64.py#L1-L12)、[相关测试](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/tests/repair/test_asm64.py) | P1，先证明公开支持的语义集合可以稳定编译，评估时不要求覆盖整个指令集 |
| E3 | 最新实时入口已接入替换 | [replace 分支](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L884-L901)已调用编译器 | P0，跟踪适用性和独立验证，关闭“入口完全未实现”的旧描述 |

## 4. 影响验收的代码问题

### 4.1 旧结论应如何更新

与 PR 基线相比，[B-line 实时驱动](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L609-L630)已经先确定机制再构建 Prompt，静态分支也已经写入机制字段。原先“先生成提示、后确定动作”的判断应关闭。[正式应用端](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/repair/apply_plan.py#L919-L940)和[实时 prepared 路径](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L851-L874)均可调用 intent 编译器。此前“实时入口一律拒绝格式串替换”的描述同样应关闭。

仍需保留一个限定条件。实时复测的 10 次计费用例全部属于 replace 家族。即使 9 例进入应用阶段，也不能说明 guard 的语义计划生成质量、skip 的适用性或跨类别泛化能力已经得到验证。

### 4.2 应用可行性检查过晚

驱动在[第 596 行](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L590-L621)已取得候选空间信息，在[第 675 行](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L661-L681)调用模型，随后才在[替换分支](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L884-L898)拒绝空间为空的任务。对明确要求这类空间的路径，这个拒绝条件可以更早判断。

建议由 M5 提供各入口适用条件，M4 在送模前读取检查结果。若当前机制尚未确定，不能把某一机制的条件错误套用到所有任务。若模型生成后才能确定最终大小，保留生成后的完整检查。禁止为提高命中率放宽允许修改的范围。

[写入前的范围检查](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L454-L462)已增加候选区域大小比较，修正了旧版本的一处缺口。但 `if cave_size and ...` 在大小为零或缺失时会跳过该比较。当前正常发现器记录尺寸，未证实复测曾走到异常输入分支。建议补齐缺失、零、越界、与相邻区间冲突的拒绝测试。发现连续空字节只说明存在候选区域，仍需独立确认授权范围及其使用条件。

### 4.3 同一任务的参数角色仍可能不一致

[实时驱动](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L272-L284)可从元数据、类别特例或旧函数签名表取得角色。[Sanitizer 提示](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/ai/prompt.py#L371-L395)会重新构造一套角色。[run_auto.py](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/scripts/run_auto.py#L315-L325)仍调用旧兼容层。同一任务可能出现 AI 看到的角色与应用端实际绑定不同的情况。尚无证据显示它造成了本轮 9 例空间失败，应分开跟踪。

建议每个角色都记录来源、对应位置、可信依据和是否允许用于生成。缺失或冲突时停止依赖该角色的步骤，保留原因。验证端应独立核对最终候选和证据，不能把生成端的声明直接当作证明。

### 4.4 语言与分类接口仍存在两处具体不一致

- **语言冲突。** [V3 用户消息](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/ai/prompt.py#L219-L238)及[派生提示](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/pipeline/ai/prompt.py#L263-L282)要求 intent，但[实际加载的系统消息](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/prompts/fix-plan.v3.md#L58-L64)要求 asm。线下验收应保存脱敏后的最终消息结构和哈希，不能只对拼接函数中的某个片段做断言。
- **类型名称冲突。** 分析路由使用 `divide-by-zero`，检测模块使用 `division-by-zero`。直接把后者作为前者的 error_kind 输入会走未知类别。检测模块又把该类标为 analysis_only。建议统一规范名称、明示兼容别名，并始终保留仅分析限制。该问题来自接口对照，尚未证明在某条生产调用链上实际触发。

### 4.5 容量依据不足，可能影响修复正确性

[模板辅助函数](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/scripts/auto_repair.py#L147-L163)在没有显式容量时取最短失败输入长度。[实时驱动](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/tools/run_live_repair.py#L630-L636)也调用它。失败输入证明某个用例发生异常，无法单独证明目标对象容量。输入编码、终止符、解析转换和触发条件均可能影响长度。

建议只允许可审查的合同约束或独立确认的分析证据作为安全边界。失败样本可用于测试，不能自动提升为可信容量。缺少可靠边界时应记录原因，不能以模型推测补全。该风险与本轮格式串复测的直接失败原因不同。

### 4.6 非调用位置与 PIE 应保留实验边界

[#116 报告](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/docs/repair/experiments/116-p3-bline/REPORT.md)列出 5 条 store 记录，其中 4 条虽在清单标为支持，静态探测仍未确认可应用。另有记录地址与需要分析的位置不一致。该报告与 46 例整批测量分母不同，不能拼接。其验收说明把部分实验限制在静态编译、清单和修复侧证书，V4 或 Guest 仍未确认。

建议 M1 要求分别记录“位置已确认、计划有效、候选已生成、独立验证已完成”四项。控制流完整性风险保留为未闭合的验证义务。本次未复现实际错误跳转，也未证明所有实验路径都存在此错误。

## 5. 下一轮验收清单

以下为建议分工及合入标准，尚未执行。M1 可按模块所有权调整负责人。先完成不消耗模型额度的检查，再评估是否启动获批的真实调用。

| 编号 | 建议负责人 | 用例或检查 | 通过条件 |
|---|---|---|---|
| A01 | M1 / 基准负责人 | 对账新旧汇总和逐例报告 | 按唯一 case_id 汇总，显示 9 + 1 + 2；镜像目录不重复计费；未测 5 例单列 |
| A02 | M4 + M5 | 回放 9 个已知缺少必要空间的案例，替身记录调用次数 | 对确认不具备条件的对应路径，模型调用为 0，记录具体原因；不影响无需该条件的任务 |
| A03 | M4 | 静态与 Sanitizer 两类输入，覆盖 guard、skip、replace | 同一已确认机制对应同一动作、同一角色来源；未知机制不能静默取得修复授权 |
| A04 | M4 + M5 | 比较最终系统消息、用户消息、Schema 和应用器 | 新 guard 统一使用 intent；旧 asm 只在明确兼容范围出现；不支持语言明确拒绝 |
| A05 | M4 + M3 | 缺失、冲突、仅有失败输入的容量证据 | 不据此宣布可信边界；必需条件缺失时不进入成功分支 |
| A06 | M5 + M3 | 缺少区域尺寸、区域大小不符、未确认位置 | 无未经批准的写入，生成明确拒绝原因；静态检查不代替独立验证 |
| A07 | M4 | 无效计划与响应异常分类 | 保留脱敏错误类别和阶段，不捏造动作，能区分解析、结构和业务校验失败 |
| A08 | M3 + GUI 负责人 | 缺少验证、失败、取消、重放和已验证状态 | 页面与导出一致，区分任务结束和修复通过，缺失的必需检查不能显示成功 |
| A09 | M1 + 数据治理负责人 | 模拟客户任务与冻结公共语料 | 默认不把客户材料或派生内容写入共享学习记录，不向外部服务传输未经授权材料 |
| A10 | M1 + M3 | 经审批的冻结子集复测 | 写明提交、驱动哈希、样本分母、调用次数、候选数、独立 verdict 和各阶段拒绝原因；允许真实结果为零 |

### 对数据口径的特别要求

引入预检查后，旧的 apply_failed 可能转为 unsupported。即便 rejected 下降，只要 verified 没提高，就只能报告提前拒绝和节省用量，不应声称修复能力提高。建议同表报告以下指标。

| 指标 | 分母与说明 |
|---|---|
| 实时覆盖率 | 实际纳入实时路径的样本 / 可运行样本，本轮 12/17 |
| 有效动作记录率 | 明确记录预期动作的案例 / 实际调用案例，本轮 9/10 |
| 候选生成率 | 产生候选的案例 / 实时纳入案例，本轮 0/12 |
| 端到端验证率 | 独立验证通过 / 实时纳入案例，本轮 0/12 |
| 候选通过率 | 独立验证通过 / 已生成候选，本轮无分母，记 N/A |
| 每次成功成本 | 总成本 / 已验证修复数，本轮无分母，记 N/A；Token 不能直接当货币成本 |

## 6. 路线决策与结论

**现阶段建议保留不依赖原始源代码、由确定性引擎应用受约束计划的路线。** 它能清晰划分模型建议、允许的改动和独立证据。其实际能力受格式与架构、定位证据、语义约束、可修改范围和行为判据共同限制。即使能够读取某个 ELF，也不能据此承诺可以修复。

本轮失败发生在候选产生前，尚不足以判断替换模型或改用另一条技术路线能提升多少验证成功率。PR 中其他研究的样本、输入权限、目标和验证标准未在本次评审中对齐。建议先对同一冻结集合完成可行性统计，再由 M1 根据实际目标客户样本中可支持的比例，决定是否增加独立研究路线。

**建议的会议结论**：关闭已由当前代码纠正的旧问题描述，保留端到端验收事项。先修正复测叙述、前置能力检查、统一角色和语言约束。下一轮以最终候选和独立验证证据评估效果，单独汇报成本变化。

---

## 附录｜证据来源与复核限制

- 远程版本核对使用 `git ls-remote` 和 `git fetch`。通过独立临时快照读取指定 GitHub 仓库，未以已有开发分支作为依据。
- 通过 `git diff` 确认 PR 基线差异，使用 `git show`、`git grep`、`git ls-tree` 检查源码与报告。用 PowerShell 解析仓库已有 JSON，按案例去重并汇总 Token。未读取模型密钥或向供应商发送样本。
- 本次为静态代码复核和既有实验记录对账。未重新执行项目测试、编译、运行 ELF、启动 Guest、现场调用模型或进行 GUI 实测。未修改代码、变更验证门槛或批准任何修复位置。文中建议项均不能计作已完成实验。
- 主要索引：[审计原文](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/e6824569dd24de8426c5203faad0017a8d4bf622/docs/plan/27-repair-route-audit.md) · [基准统计规则](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/protocol/metrics.md) · [新旧结果](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/BEFORE-AFTER.md) · [实时逐例记录](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/benchmark/b-line/summary/2026-12-13-generality/LIVE.md) · [指令修复静态报告](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/blob/15db97d4e5c05a4df63862dd26c4beac6737c216/docs/repair/experiments/116-p3-bline/REPORT.md)。

