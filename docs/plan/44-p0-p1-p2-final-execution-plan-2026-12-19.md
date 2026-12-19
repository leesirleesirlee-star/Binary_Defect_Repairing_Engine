# BDRE 最终项目任务与详细执行方案


> **Repo integration record (M2, 2026-12-19):** This document is the execution supplement to the approved Technical Charter V2.0.1, integrated from the project owner's 2026-12-19 execution plan. It does NOT amend or replace the Charter; formal P0/P1/P2 numbering is P0-0..P0-10 (11), P1-1..P1-8 (8), P2-1..P2-5 (5); #243/#348/#352 are cross-phase specials, not P1-9/10/11; P3+ items are long-term, not formal P0-P2. Status: **DRAFT execution supplement pending M1/M3 review** (M1 for trust/scope/acceptance, M3 for verifier/guest/proof ownership); not an approval, not a PR approval, not a production Verified/Release claim, not a charter amendment. Current repo baseline: main 536f67364162817ea2da47d3dcf5670951a5337c (merged #372/#394/#389/#362/#387/#381/#383/#388); D1-D4 formally decided/countersigned by M1 for the current non-production P0 scope (D4 comment 7848007416; #275 CLOSED completed); R1 is an accepted production residual for this non-production scope only and remains OPEN; P0 OPEN; #355 remains P0-blocking; production Verified/Supported/Release blocked; Release NOT_REQUESTED. A compact repo status map is appended at the end; it does not change any official status.


**执行基准：** 2026-12-19  
**依据：**《BDRE 项目总体建设说明书 V2.0.1（2026-12-16）》、截至 2026-12-19 可见的仓库主分支/Issue/PR 状态，以及截至该日期可检索的研究成果。  
**文档性质：** V2.0.1 的执行补充稿，不替代或静默修改正式技术宪章。若要修改宪章中的目标、信任边界、验收定义或任务编号，必须走 ADR 和相应审批。

---

## 0. 执行结论

BDRE 的最终定位应保留为：**AI 全流程参与、多工具协同、多后端二进制修复、独立验证、受控持续进化的漏洞发现与修复平台**。项目可以把“任意二进制可接入识别”作为长期愿景，但产品只能对经过能力认证、具有冻结 Contract/Case/Oracle、并通过所有适用独立证明的范围作出修复承诺。

没有任何当前算法或论文能保证任意二进制、任意未知漏洞、任意 ISA/ABI 都可自动修复，也不能保证所有程序都存在可安全验证的补丁。能够工程化保证的是：

1. 不支持、不确定、证据不足或预算耗尽时，不伪造成功；
2. 模型只负责分析、假设、策略和候选生成，不拥有 Verdict、Oracle、Verifier、Holdout、信任根或发布权限；
3. 每一项新算法必须经过可复现 PoC、对照实验、消融、攻击测试和独立验证，才可能进入产品支持矩阵；
4. 只有所有适用正确性证明通过、执行环境保障满足、所有哈希绑定一致时，才可报告 `VERIFIED within declared scope`；
5. 任何升级都必须保留基线能力，并证明没有以新回归换取表面分数提升。

**建议采用的总原则：愿景可以追求通用，产品声明必须有边界；研究可以激进，信任链必须保守。**

## 1. 与 V2.0.1 和上一轮清单的核对结论

### 1.1 V2.0.1 的正式任务编号

V2.0.1 第十二部分的正式任务结构固定为：

| 阶段 | 正式任务 | 数量 | 目标 |
|---|---:|---:|---|
| Stage 0 | P0-0 至 P0-10 | 11 项 | 完成当前工程基础，形成范围明确的 General-repair v1 |
| Stage 2 | P1-1 至 P1-8 | 8 项 | 能力注册、扩大分析、研究多后端、未知漏洞发现、盲定位、经验记忆、正式泛化评估 |
| Stage 3 | P2-1 至 P2-5 | 5 项 | 离线策略进化、种群进化、模型训练、外部试点、仓库与证据治理 |

因此，上一轮将 #243、#348、#352 作为额外 P1 子项编号的处理不够严谨：它们是当前仓库的真实补充工作，但**不是 V2.0.1 的正式 P1-9/P1-10/P1-11**。本方案保留它们，改放到“跨阶段专项补充任务”，并明确其与官方 P0/P1/P2 的关系。

### 1.2 上一轮清单正确之处

- 对 P1 的 8 个主题和 P2 的 5 个主题方向判断基本吻合。
- 注意到了 P1-2 的二进制事实提取、P1-3 的 E9 重写、P1-4 的 SCRIBE 路线、P1-5 的未知根因、P1-6 的盲定位、P1-7 的经验记忆，以及 P1-8 的正式 Benchmark。
- 对旧 PR Base 已过期、堆叠 PR 必须逐层 rebase、重新跑 CI 和重新取得当前 Head 审批的提醒正确。
- 对 E9 PoC 的 E8 rel32 重定位缺陷、Scribe PoC 尚未形成真实反编译/重编译闭环、以及 P2 目前主要是候选/校验器而非已执行的真实进化实验等判断仍然成立。

### 1.3 必须纠正或补充的地方

| 项目 | 上一轮表达的问题 | 本版修正 |
|---|---|---|
| 任务编号 | 把当前补充 Issue 扩写成 P1-9/10/11 | 官方任务严格保留 P1-1 至 P1-8；#243/#348/#352 单列为跨阶段专项 |
| P0 覆盖 | 用户当时只要求 P1/P2，因此没有完整展开 V2.0.1 的 P0-0 至 P0-10 | 本版把 P0 全量纳入，并补入当前 P0-09-1、R1、Live-AI、GUI Evidence 等真实执行缺口 |
| 最新研究 | 需要把 V2.0.1 之后的 2026 研究成果纳入升级 | 将 SCRIBE、PCodeTrans、BIT、BRIDGE、IDFuzz、Lyso、SymBisect、MENTOR、Trivet、EvoAgentBench 逐项映射到任务 |
| 研究与产品边界 | 容易把论文结果或 PoC 描述成平台已具备能力 | 论文只作为候选算法来源；BDRE 必须独立复现、验证和认证 |
| 证据证明 | 需更强调 Guest Attestation 与修复正确性证明的区别 | 正确性证明是四类；Guest Attestation 是执行环境保障，不是第五类正确性证明 |
| 自进化 | 需要防止“进化后平均分提高但旧能力丢失” | S4/S5 增加 preservation-aware、家族级非回归和适用条件检查 |

### 1.4 当前仓库基线与已知状态

截至 2026-12-19，本次重新读取的 `main` 为：

`536f67364162817ea2da47d3dcf5670951a5337c`

该提交包含 D1 威胁模型与 M1 决策记录，但提交说明也明确写出：**尚无生产级签名实现或 Release 授权**。当前公开状态仍为 P0 OPEN、Release NOT_REQUESTED；M1 已 countersign D1-D4（当前非生产 P0 范围；D4 见 #387 comment 7848007416），#275 已 CLOSED completed；R1 仅作为当前非生产范围的已接受残余风险，生产 Verified/Release 前必须实现，R1 仍 OPEN；#355 仍 P0-blocking。

当前 P0 关键 Issue：

- [#287 项目执行协调总跟踪](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/287)
- [#353 全 7 个可运行 Fixture 的 Live-AI 总体目标](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/353)
- [#354 退役/隔离旧 GUI Live Repair 路径](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/354)
- [#355 GUI 能力与证据集成](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/355)
- [#356 全 7 个 Fixture 的 Live-AI Authoring](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/356)
- [#357 Provider、GitHub Cloud、Verifier 和 GUI 的端到端证据](https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/issues/357)

当前 P1 Issue：#243、#300、#310、#319、#321、#323、#324、#325、#326、#348、#352。当前 P2 Issue：#331–#335。

已观察到 7/7 Live-AI 候选与 GitHub Cloud 验证记录，但这不等于 #353/#356/#357 已关闭：默认 GUI/Jobs 路径、GUI 展示 `plan_origin=live_model` 和真实 Provider/Cloud 记录、部分 Provider request ID/response hash 的历史缺失、stack-overflow 的 Legacy Contract 兼容路径等仍需处理或由 M1 对明确残余作正式接受。缺失的 Provider 元数据不得事后猜造。

---

## 2. 目标架构：升级后的 BDRE 端到端算法

### 2.1 总体流程

```text
GUI / CLI / API
      |
      v
Unified Jobs Service (RepairJobV1 唯一任务准入模型)
      |
      v
Binary Intake + Format / ISA / ABI / Environment / Capability Detection
      |
      v
Multi-view Binary Intelligence
  ELF/PE/Mach-O/WASM parsers + disassembly + P-code/VEX/LLVM-lift + CFG/DFG/taint
      |
      v
Finding Hypotheses -> RootCause Hypotheses -> Reproducible Trigger / Falsification
      |
      v
Frozen RepairContract + CaseSet + OracleProfile + Capability Evidence
      |
      v
AI Strategy Authoring (immutable StrategyArtifact; model only proposes)
      |
      v
Backend Router (capability + contract + proof availability + execution environment)
      |
      +--> S1 Direct Patch
      +--> B Binary Rewriter
      +--> C Decompile / Patch / Recompile / Function Retrofit
      +--> D Runtime Mitigation (separate artifact_kind and metric)
      |
      v
Candidate Portfolio (Binary Repair only) / Mitigation Package (separate path)
      |
      v
CEGIS / Counterexample Loop (dev set only; bounded budget)
      |
      v
Independent Verification
  1 Security Validation
  2 Behaviour Regression
  3 Independent Compliance
  4 Backend-specific Binary Integrity / Equivalence where applicable
  + Guest Attestation as execution-environment assurance
      |
      v
RepairEvidenceBundleV1 -> OutcomeV2 -> Human Release Approval
      |
      v
ReleaseEnvelopeV1 -> Signed Package -> Staging -> Rollback
      |
      v
Offline Experience / Strategy Evolution / Benchmark-gated Promotion
```

Runtime Mitigation 不进入 Binary Candidate Portfolio，不计入 Binary Repair Verified Rate；只有独立 `MITIGATION_VERIFIED` 标签和独立分母。

### 2.2 新增算法核心：多视图事实融合，不设单一 IR 真理源

建立 BDRE 自有 Normalized Binary Facts（应通过版本化 Schema/ADR 演进，而不是直接把所有插件输出塞进一个不稳定 JSON）。每条事实至少包含：

- `binary_sha256`、格式/架构/ABI、地址范围；
- `source_tool`、工具版本、工具二进制或容器 Digest；
- `fact_kind`、原始证据、推导过程/规则版本；
- `confidence` 与 `confidence_basis`；
- `cross_checked_by`、一致/冲突/未复核状态；
- `unknown`、`unresolved`、`incomplete` 等明确状态；
- 资源预算、超时、失败原因。

推荐分析视图：

1. **结构事实：** ELF/PE/Mach-O header、sections、segments、symbols、imports、exports、relocations、权限、加载信息。
2. **指令与函数事实：** Capstone、Ghidra P-Code、DDisasm/GTIRB、函数边界、基本块、CFG、调用图。
3. **语义事实：** Ghidra P-Code、angr/VEX、可选 LLVM lift（BIT/BRIDGE 作为实验插件）、ABI/调用约定、寄存器和栈状态。
4. **数据与内存事实：** def-use、数据流、污点、Load/Store、对象范围、别名近似、格式化字符串参数、内存生命周期。
5. **动态事实：** Guest 运行轨迹、分支覆盖、Sanitizer、Fuzz、输入输出、系统调用和环境观察。
6. **约束事实：** SMT 约束、路径条件、反例输入、符号执行结果。

工具间不能简单“多数投票”。例如三个工具共用同一反汇编假设，它们并不是三个独立证据源。事实融合应保留来源谱系；冲突时标记 `CONFLICT/UNRESOLVED`，再安排不同原理的复核。

### 2.3 新增算法核心：证据引导的漏洞发现与根因确认

推荐流水线：

1. 静态分析生成一组 alarms/findings，包含地址、路径、数据流、污点、危险操作和可证伪条件。
2. 对每组 alarm 生成目标路径序列，而非只盯住单个崩溃地址。
3. 由多目标、多步骤定向灰盒 Fuzzing 逐段推进到目标；将输入字段重要性、路径距离、覆盖增长和历史有效变异作为调度信号。
4. 对已触发样本执行最小化（test-case reduction）与 SymBisect 类 under-constrained symbolic execution，定位真正必要的 bug logic，而不是把最近崩溃点直接当根因。
5. 构造可复现触发条件、原始程序异常证据、正常行为风险和可独立检验的安全属性。
6. AI 生成 `RootCauseArtifact`：假设、支持证据、反证、备选原因、置信依据、最小复现输入、falsification plan。
7. 独立复现器确认或证伪；结果只能为 `CONFIRMED / REFUTED / NEEDS_REQUIREMENTS / UNCERTAIN` 等状态，不允许把假设数量当漏洞发现率。

### 2.4 新增算法核心：受约束的 CEGIS 与最小修改搜索

对已冻结 Contract 的修复任务：

1. 从 Contract 得到 allowed edit set、preconditions、security predicates、normal-behaviour properties。
2. AI 只产生 `StrategyArtifact`（谓词 IR、Patch Intent、候选后端、预期不变量、验证计划），不直接决定是否通过。
3. 使用后端生成候选；把编辑范围、指令编码、Relocation、ABI 变化都变成可检查对象。
4. 开发集上运行独立 Fuzz、Sanitizer、Symbolic Execution、Differential Testing、Mutation Testing。
5. 有反例且预算未耗尽：把开发集反例返回策略生成器，形成新的不可变候选；不得修改 Contract/Oracle 来迎合补丁。
6. 搜索完成但没有反例：仅进入独立验证，不构成通过证明。
7. 搜索未完成、基础设施错误、预算耗尽：返回 `UNCERTAIN / NOT_RUN / BUDGET_EXHAUSTED / UNVERIFIED`，不能转换为 Candidate 失败或成功。
8. Holdout 只由评估方持有，禁止把详细 Holdout 反例反馈给优化 Agent。

可研究 MaxSAT/SMT 约束下的最小 Fault Region 与最小 Patch Search。优化目标可以在硬约束满足的前提下最小化补丁规模、语义扰动、证明复杂度和运行成本；但这些目标函数只排序候选，不能取代验证器。

### 2.5 后端路由算法

Router 不得仅按 CWE 标签选后端。每个候选后端先做硬门控：

```text
eligible(backend) =
    architecture_supported
  AND format_supported
  AND ABI_supported
  AND contract_preconditions_satisfied
  AND backend_can_emit_auditable_manifest
  AND independent_proof_available
  AND guest_profile_satisfies_required_assurance
  AND budget_available
```

任一硬门控不满足则拒绝该后端，不能靠模型置信分数绕过。对多个 eligible 后端，再按修复机制匹配、修改范围、预测验证成本、成功先验和可逆性排序。路由结果必须可解释、可追踪；无合格后端则 `UNSUPPORTED / NEEDS_REQUIREMENTS`。

### 2.6 四类正确性证明与 Guest Assurance

**四类修复正确性证明：**

1. Security Validation：修复目标安全条件是否满足；
2. Behaviour Regression：Contract 声明的正常行为是否保持；
3. Independent Compliance：独立推导并验证 Candidate 的允许修改范围；
4. Backend-specific Binary Integrity / Equivalence：后端需要的结构、重定位、控制流或受限等价检查。

**Guest Attestation 是执行环境保障，不是第五类修复正确性证明。** 它回答“本次观察依赖的执行环境是否可信到声明等级”，不能独自证明补丁安全或正常行为保持。

S1 v1 最低要求仍是 Behaviour + Compliance 通过、Guest Assurance 满足声明门槛、原始漏洞/安全证据与冻结 CaseSet 绑定。S1 v1 不宣称完整二进制等价证明；通用 Behaviour 当前若仅验证 Exit code/Signal/Timeout，stdout/stderr 被记录不等于已经被 Oracle 证明。

---

## 3. P0：完成当前工程基础，交付 General-repair v1

P0 正式编号仍为 P0-0 至 P0-10。P0 的完成目标不是“所有功能代码已写”，而是 V2.0.1 Gate A–E 全部满足。

### P0-0：完成 #268–#273 PR 栈与统一 Jobs 基础

**目标：** 将 Guest、Verify、Jobs、CLI、Infra Dispatch、Legacy API/GUI Boundary 统一进入主线。

**依赖顺序：** `#268 -> #269 -> #270 -> #271 -> #272 -> #273`。

**实施：**

- #268 Guest：隔离、资源配额、清理、原始观察 API；补齐 cgroup.procs 读取失败 fail-closed、case quota 初始化失败时 child/parent cgroup 清理、真实 Linux root Guest 多进程 `memory.max/pids.max/cpu.max` 生效实测。
- #269 Verify：原始程序和 Candidate 使用同一输入/CaseSet；Behaviour Verifier 独立重算观察结果。
- #270 Jobs Service：统一调用 Engine、Compliance、Behaviour Proof；RepairJobV1 是唯一任务准入模型。
- #271 Jobs CLI：公开调用边界 `python -m pipeline.jobs execute-s1`。
- #272 Infra Dispatch：通用上传通过公开 Jobs CLI/Service 进入后端，不得直接 import Repair/Verify 内部实现。
- #273 Legacy Boundary：历史接口与通用产品流隔离，保留兼容但不能把 Legacy Replay 冒充通用修复。

**验收：** 每个 PR 最终 Head CI 全绿；阻塞 Review Thread 清零；父 PR 合并后子 PR 必须重新 Base、重查 Diff、重跑 CI、重新获取最终 Head 审批；主分支集成测试和文档同步。

**当前执行要求：** 先核验 #268 的真实 Guest 验收项，而不能只凭 PR 合并或 FakeBackend/文件写入测试推断生产隔离成立。

### P0-1：M5 Legacy S1.1 Engine Adapter

**目标：** 保留旧版 S1.1 API 的可复现语义，避免新 S1 核心破坏历史结果。

**实施：**

1. 建立 M5 package-owned Adapter，统一承接历史 ContractV2、Fixture Manifest、旧 Injection、`site_override`、Strategy Engine API、CLI 参数和返回字段。
2. 不修改历史 Fixture/原始 Candidate，未经批准不重写历史证据。
3. 对 Legacy 与新 S1 的差异建立显式映射表；不允许用“看起来一样”替代语义兼容。
4. 建立 Differential Regression：同一历史输入比较 Candidate SHA、Manifest、状态与接口结构。
5. Legacy Adapter 不读取 M3 Verify 内部实现，不自行写 Verified。

**验收：** 历史 S1.1 案例的 Candidate、Manifest、API/CLI 行为均通过差分回归；Legacy 路径与通用 Jobs 流程隔离。

### P0-2：M3 Independent Legacy Compliance Adapter

**目标：** 旧版合规判定仍然独立，不受 Engine 自报影响。

**实施：**

1. 独立读取 Original ELF、ContractV2、Fixture Manifest、Candidate。
2. 从 Original + Frozen Contract 独立推导允许变更位置和类型，再检查 Candidate 实际差异。
3. 对 Manifest 伪造、越界修改、未授权编辑、缺失/错误哈希做负测试。
4. M3 不调用 M5 Engine 决定合规；不信任 Candidate 自带 Manifest 白名单。
5. 若旧 API 需要 `rebuild=True`，诊断只能由 M2 Facade 通过公开 CLI 子进程调用 M5；重建相同不能改变 M3 Verdict。

**验收：** 篡改 Engine 自报、Manifest 或 Rebuild Equality 不会改变独立 Compliance 结果。

### P0-3：M2 Legacy Facade

**目标：** 消除两套独立修复执行逻辑。

**实施：** 仅作 Legacy Engine/Compliance 转发层；兼容旧 CLI 和返回结构；保留 rebuild 诊断；不输出最终 Verdict；不把旧 Fixture Replay 改名为通用成功；新后端只能经统一 Jobs Service 运行。

**验收：** 旧调用方式可用，新后端进入统一 Jobs；两条路径没有 Verdict、Artifact 或 Fixture 语义污染。

### P0-4：M4 Strategy Authoring

**目标：** AI 在冻结上下文内生成结构化、可审查、不可变的修复策略。

**输入：** Frozen Job、Contract、CaseSet、Oracle Profile、Binary Metadata、Analysis Facts、Finding、Capability。

**输出：** `StrategyArtifactV1`，含 Preconditions、Predicate IR、Reject Plan、Patch Intent、Validation Plan、Expected Invariants、Provenance。

**实施：**

1. Schema Validation + Semantic Validation；策略中的 site、寄存器、指令、编辑类型与 Capability 必须一致。
2. 绑定 Binary/Job/Contract/CaseSet/Oracle/Facts/Capability 的 SHA 和版本。
3. 记录 Provider、请求模型、实际响应模型、Prompt Hash、Response Hash、Context Hash、Usage、时间、工具调用和失败原因；未捕获的字段必须记 `not_captured` 等真实状态，禁止回填猜测值。
4. Strategy 写入 CAS；审批绑定 Job ID、Request Fingerprint、完整 Strategy Descriptor、执行预算与请求主体。
5. 执行时从权威任务记录读取持久化审批；在执行边界重新验证 Strategy 哈希，并把已验证的不可变字节传入 Engine，避免审批与 Apply 之间 CAS 路径被替换（TOCTOU）。
6. 任一输入、Strategy 或依赖变化使旧审批失效。
7. 模型不能调用 Apply、Verify、Release Signing 等越权工具；Apply 由确定性 Engine 执行。

**验收：** 未注册 ELF 在有足够需求和能力时可生成经审查的 Strategy，不依赖手工 Fixture ID；恶意或过期审批不能执行；同一个已批准 Strategy 字节从验证到 Apply 不发生 TOCTOU 替换。

### P0-5：Contract、CaseSet、Oracle 生命周期与 OutcomeV2

**负责关系：** M1 定政策；M2 实现 Contract/Jobs；M3 Verify 共同评审。

**实施：**

1. 冻结 Contract/CaseSet 的创建、修改、版本、Hash 和审批失效规则。
2. 区分用户原始要求、AI 建议、人工批准的规范；AI 不可把自己的假设写成批准标准。
3. 建立 OracleProfileV1 及组合关系：Exit、Output、IO、SideEffect、Differential；多个 Profile 的 Required Checks 取并集；任一 required check unsupported 时不能 Verified。
4. 原始程序必须先在 Guest 中运行，预检原始观察是否符合 Contract；Oracle 无效/冲突/与 Original 不一致 -> `NEEDS_REQUIREMENTS` / `ORACLE_INVALID`，不能判 Candidate REJECTED。
5. 定义缺 Case、冲突 Case、不完整 Contract、无效环境、历史 Contract 映射。
6. 完成 RepairJobOutcomeV2 状态域与 Legacy 映射；Jobs 只组装结果，不可覆盖 Verifier Verdict。
7. 最终 Claim 由 Verifier 写入；Outcome、Evidence、Candidate、Proof、Attestation 全部绑定同一组哈希。

**验收：** 任一关键绑定缺失、过期或不一致均不能 `VERIFIED`；不完整需求进入 `NEEDS_REQUIREMENTS`，不靠模型臆造测试期望。

### P0-6：M2 GUI 最小垂直闭环

**四个工作区：** Job Workspace、Binary & Finding、Patch Review、Evidence & Release。

**实施：**

- 上传任意二进制进入识别；Unsupported 仍可显示 Analysis Only，不因为不能修就拒绝识别。
- 创建 RepairJobV1，展示时间线、Binary Profile、Capability、Finding、Root Cause 状态。
- 展示 StrategyArtifact、审批绑定、候选、差异、Manifest、反例与失败原因。
- 展示 Oracle Profile/Validation、每一类 Proof、Guest Attestation 等级、未验证项、Verification Scope。
- 展示 `artifact_kind`；Binary Repair 与 Runtime Mitigation 产物/指标/标签严格分开。
- 分开展示 RepairEvidenceBundleV1 和 ReleaseEnvelopeV1；展示 Human Approval、签名、Staging、Rollback。
- GUI 只能读持久化 Job/Outcome/Evidence，不得自行判定 Verdict；不能从模型自然语言里提取“成功”变成绿色 Verified。
- GUI、CLI、API 共用同一个 Unified Jobs Service 或其公开边界；禁止 GUI 直连 Repair/Verify/AI 内部实现。

**验收：** 相同 Job 经 GUI/CLI 查询得到相同持久化数据和 Verdict；缺失/错误绑定 Fail Closed；UI 显示 `Verified within declared scope` 与 Scope，不允许孤立绿色 `VERIFIED`。

### P0-7：M3 生产 GuestBackend 与 Attestation

**实施：**

1. 选定真实 Linux Guest Substrate，固定镜像 Digest、Runner 版本、内核/运行参数。
2. 具备网络隔离、凭据隔离、独立只读/快照文件系统、进程隔离、资源和运行时限、输出上限。
3. Original 和 Candidate 使用独立 Snapshot；验证执行结束后进程树、cgroup、挂载和临时资源确实清理。
4. 记录 Guest Attestation Level：`config_record`、`signed_runner_claim`、`rooted_measurement`，带信任根说明和覆盖范围；不得将配置记录宣称为硬件 Rooted Attestation。
5. 先验证 Guest 可用性和 Oracle 有效性，再执行 Candidate；Oracle 失败不归因于 Candidate。
6. 所有原始观察、候选观察、Runner 镜像、输入 Hash 和执行参数进入 Evidence Bundle。
7. Guest 无法提供所需隔离或不能证明清理完成时拒绝执行/返回 NOT_RUN，不可降级为“执行成功”。

**验收：** 真实隔离 Guest 可独立重现 Original/Candidate 观察；能够审计环境 Digest、隔离、限额、清理、Attestation 等级与输入绑定。FakeBackend 只允许单测，不作为生产验收证据。

### P0-8：WS2d End-to-End 与 Attack Test

**端到端用例：** 未注册 ELF -> Upload -> RepairJob -> Frozen Contract/CaseSet/Oracle -> Strategy -> Human Approval -> Jobs Service -> Candidate -> Independent Compliance/Behaviour -> Outcome -> GUI Evidence。

**必须攻击测试：**

- 恶意 ELF/解析器崩溃/超大 CFG/资源耗尽；
- Binary/Contract/CaseSet/Oracle/Strategy/Candidate Hash 错配；
- Contract/CaseSet/Oracle 审批后篡改；
- 伪造 Manifest、越界编辑、未授权 Segment/Import/Relocation/W+X；
- 缺 Proof、错误 Proof、错误 Candidate SHA；
- Oracle 无效/矛盾；Guest 启动/清理/Attestation 失败；
- Verifier 崩溃、超时、返回结构损坏；
- Strategy 审批过期、撤销竞态、重放、并发重复执行；
- Candidate 只使 PoC 失效却破坏正常合法输入；
- GUI/CLI 结果不一致或 GUI 伪造 Verdict；
- Legacy 结果冒充 General Result；
- Runtime Mitigation 冒充 Binary Repair；
- Verifier Signature 被 Release Signature 取代，或密钥误用。

**验收：** 至少一个真实未注册二进制从统一入口走完整流程并获得范围受限的独立 Verdict；另一个超出能力范围的输入给出明确停止理由；Candidate Fail 与 Infrastructure Failure 明确分开；Legacy 兼容；Mitigation 不混入 Binary Repair。

### P0-9：WS3 Proof Gate、Compliance Coverage 与授权执行边界

**实施：**

1. 将四类正确性证明和 Guest Assurance 的状态模型落地；S1 v1 Behaviour + Compliance 必需，Guest 达到声明门槛。
2. Proof 绑定相同 Job、Candidate SHA、Contract SHA、CaseSet SHA、Oracle Profile、Backend、`artifact_kind` 和 Scope。
3. Required Proof 未执行/缺失 -> `UNVERIFIED / NOT_RUN`；错误哈希/伪造 Proof -> Fail Closed。
4. Valid Oracle 下安全条件未满足或正常行为回归 -> `REJECTED`；Oracle 无效 -> `NEEDS_REQUIREMENTS / ORACLE_INVALID`；Guest/Verifier/infra 错误 -> `NOT_RUN / UNCERTAIN`。
5. 每个支持声明输出 Case Coverage Matrix；Unsupported 检查不能转成 Passed。
6. 将审批执行检查放在 Jobs 的公开执行边界：从权威任务 Store 读取 Approval/Binding，验证 Request Fingerprint 和 Strategy 内容寻址对象；不采信调用者单独提供的审批布尔值。
7. 解决审批验证与 Apply 的竞态：单次执行 Permit、明确线性化点、单次消费、防重放；在任务状态/授权状态与执行锁之间定义原子顺序，处理 revoke/execute 并发、Crash、Retry、Duplicate、Lease Expiry。
8. 策略 CAS 在验证后应把不可变的已验证字节传递给服务/Engine，不在下游重新读取一个可能已被替换的路径。
9. 验证器 Mutation Testing：关闭规则、跳过 Hash 检查、绕过 Proof、故意错绑 Candidate、篡改 Oracle 等必须让测试失败。
10. 保持 Verifier 不依赖 Repair；独立性来自代码/数据/控制来源，不来自多 Agent 投票。

**当前专项映射：** P0-09-1 当前堆叠 PR #384–#393；#395 是 R1 设计与 D4 输入，不是 R1 实现；#388 是研究输出与正式 Artifact Root 的边界防护。必须逐个核对新 Head、重跑 CI 和审查，不能把设计 PR 的完成写成原子撤销已经实现。

**验收：** 所有适用 Proof、Guest Assurance、执行授权和数据绑定均满足才可 Verified；授权撤销具备被声明的线性化语义，或由 M1 对明确非生产范围残余风险正式接受并将其列为生产 Release Blocker。不得对生产实时撤销作虚假安全声明。

### P0-10：最小信任根、签名与供应链交付

**实施：**

1. `RepairEvidenceBundleV1` 与 `ReleaseEnvelopeV1` 分离；前者证明“如何得到 Verdict”，后者证明“谁批准发布以及发布什么”。
2. Bundle/Envelope 分别绑定 Candidate SHA、Binary SHA、Contract/CaseSet/Oracle、Strategy、Backend、Toolchain、Guest、Proof、Outcome、Approver、Release Artifact。
3. 引入 in-toto/SLSA 风格来源证明；工具/容器/镜像/依赖/编译器/Fuzzer 版本与 Digest 全记录。
4. Verifier 签名密钥与 Release 签名密钥分离；不同权限、服务和审批身份；Ed25519 可作为基础算法候选，签名对象使用 Domain Separation 和 Canonical Serialization。
5. Verifier 签名仅可签署受约束的 Claim/Proof Bundle；不能任意签名，也不能替代验证逻辑。
6. Release Key 只能在人工审批后的 Release Envelope 上使用；AI/Agent 不接触密钥。
7. 使用 KMS/HSM 或独立隔离签名服务；明文私钥不得放仓库、CI 环境变量、Prompt 或普通配置。
8. 密钥 key_id、算法、签名时间、对象 Hash、轮换/撤销/泄露处置与审计轨迹必须可验证。
9. 完成 G0/G1/G2 审批技术控制：Branch Protection/Rulesets、CODEOWNERS、Dismiss stale approvals、作者冲突替代审查人、PR 绑定精确 Commit SHA。
10. 正式签名实现之前，只能称为“签名策略/Threat Model 已定义”，不得称为生产签名链已完成。

**验收：** 第三方可独立校验 Evidence Bundle 与 Release Envelope；可复算哈希与签名；能确认谁批准、由谁验证、哪个环境运行、用了什么工具链、如何回滚；Verifier 签名与 Release 签名可分别验证。

### P0 跨阶段专项补充（不是新增官方 P0-11 至 P0-15）

| 专项 | 关联仓库任务 | 最终处理位置 | 完成标准 |
|---|---|---|---|
| 旧 GUI 实时修复链路退役 | #354 | P0-0/P0-6 | 默认入口只能 RepairJobV1 + Unified Jobs；Legacy 需显式 opt-in，不能创建正式 Outcome/Release |
| GUI 可信证据与能力投影 | #355、#367–#369 | P0-6/P0-9 | Candidate CAS 在展示 Verified 前重新校验；Outcome/Evidence 只读 CLI/API 可检查；无效绑定显式降级 |
| Live AI 默认产品路径 | #353、#356、#357；#360/#361/#364/#366/#370/#371 | P0-4/P0-6/P0-8 | 每个 Fixture 的默认路径均为真实 AI Strategy -> 确定性 Apply -> GitHub Cloud Guest -> 独立 Verifier；GUI 展示原始真实 Provider/Cloud 证据 |
| 研究输出隔离 | #388 | P0-9/P0-10 | Research/PoC 不可写正式 Artifact/Outcome/Release 根；标记字段只是辅助，不可当作密码学证明 |
| GUI/CLI 四表面审计与冻结 | #381–#383 | P0-8/P0-9 | 审计真正执行并记录差异；文档 Audit 不替代代码与真实 E2E |

### P0 当前边界和禁止宣称

- 当前 S1 修复范围仍是受限 x86-64 ELF 子集；ET_EXEC 是主要端到端证明对象。ET_DYN/PIE 能解析不等于已完成端到端支持认证。
- 当前 Engine 只实现 `patch_site` 与 `stub_code` 两类声明编辑；Schema 的 1–16 编辑数量限制不等于任意编辑能力。
- 不允许新增 Segment、W+X、未经许可的新 Import、Text Relocation。
- `zero_cave` 名称不代表所有 Cave 都经过安全认证；保持 `CAVE_FREE_NOT_CERTIFIED` 边界。
- 通用 Oracle 当前只对已声明范围负责；stdout/stderr 被记录不等于已被验证。
- 当前 Manifest 44/19/25、18 个不同 Supported Binary、17/17 Closed-mechanism gate、8/19 独立 Compliance、S2 Top-1 5/8、Top-3 8/8、S2 接受修复 3/8 等历史数据必须分开，不能合成项目总成功率。

### P0 最终门槛（Gate A–E）

| Gate | 名称 | 必须看到的结果 |
|---|---|---|
| A | Stack Integrated | #268–#273 已按顺序整合，主分支 CI、模块边界与文档通过 |
| B | Legacy Compatible | 历史 S1.1 API/候选/Manifest/行为差分一致 |
| C | Unified General Upload | 未注册 ELF 通过同一上传、冻结、策略、审批、Jobs 和证据路径 |
| D | Production Proof & Assurance | 真实 Guest、Oracle 有效性、独立 Behaviour/Compliance 和适用环境保障满足要求 |
| E | General-repair v1 | 支持矩阵、总体/条件分母、Outcome、Verified Scope、发布和回滚一致 |

A–E 完成才可以称范围明确的 General-repair v1；不意味着任意二进制未知漏洞都能修复。

---

## 4. P1：泛化与多后端扩展（官方 8 项）

P1 可与 P0 的稳定性工作并行开展研究，但所有 P1 PoC 默认属于 Research/Experimental；未经独立验证和能力认证，不进入生产 RepairJob/Apply/Verified。

### P1-1：Capability Registry（#300）

**目标：** 统一能力声明、能力证据和证据驱动的认证状态。

**实施：**

1. 定义 `CapabilityProfileV1`、`CapabilityDeclarationV1`、`CapabilityEvidenceV1`（需 ADR 和版本化 Schema）。
2. 为 Format、ISA、Bitness、Endianness、OS、ABI、Loader、Defect Mechanism、Site Type、Analysis Toolchain、Repair Backend、Oracle/Verification Profile、Guest Profile、Test Kind 建立稳定 ID。
3. 支持等级只能由确定性规则派生：`SUPPORTED / EXPERIMENTAL / ANALYSIS_ONLY / UNSUPPORTED / BLOCKED / STALE`，开发者不得手工声明 SUPPORTED。
4. 记录正例、反例、Attack Test、独立证明、Case Coverage、Known Limitations 和证据 Hash。
5. 生命周期字段：`certification_version`、`certified_at`、`valid_until`、`revoked_at`、`revocation_reason`、`recertification_triggers`、`dependency_versions`。
6. Backend、Verifier、Oracle、Guest 镜像、Parser/Compiler/Fuzzer 或关键依赖变化时，自动 `STALE/BLOCKED`，重新认证前不可宣称 SUPPORTED。
7. GUI 只读呈现能力、证据、依赖版本、失效日期与撤销原因。
8. Registry 负责统一声明和认证，不把历史 Registry 变成通用上传 Gate；所有入口仍通过 RepairJobV1。

**验收：** 任一缺少完整独立证明的能力不能成为 SUPPORTED；每个 SUPPORTED 都有有效期和完整依赖快照；依赖改变/撤销自动失效。当前 #300 虽有 Registry 组件 PR 已并入，但 issue 仍需按全链路证据和 admission wiring 关闭，不能把已实现的数据结构当作生产认证完成。

### P1-2：扩大 Binary Analysis（#310；#311–#318、#351、#377、#376）

**首批范围：** ELF64 ET_EXEC、PIE/ET_DYN、Stripped、编译器/优化级别变体；Call/Branch/Load/Store/Format Sites。

**实施：**

1. 完成确定性 ELF 解析、Symbol/Dynamic Symbol、ABI、Relocation、Function Boundary、Instruction Site、CFG 等分层事实。
2. 组合 Ghidra P-Code、DDisasm/GTIRB、angr CFG/符号执行与 Capstone；研究 BIT/BRIDGE LLVM Lift，但它们是可选实验后端，不是统一事实的唯一来源。
3. 对 stripped/optimized 二进制，函数边界恢复结果必须带置信依据和不确定性；无可靠边界时返回 `UNKNOWN/INCOMPLETE`，不能回退到“全 executable segment 都可当函数”。
4. 增加 ABI/calling convention、栈/寄存器、内存读写、污点、数据依赖和重定位事实。
5. 所有事实绑定输入 Binary SHA、地址、工具/版本/Digest、推导路径、Confidence、Cross-check 状态。
6. 分析容器化，限制文件大小、CFG 节点/边、路径数、反编译时间、内存和 CPU；资源耗尽进入证据。
7. 引入差分分析：同一程序不同编译器、O0–O3、PIE/non-PIE、stripped/unstripped，但程序家族不得被拆成多个“新家族”夸大泛化。
8. 先把 Facts 提供给 Strategy Authoring 作只读上下文；不得让 Binary Facts 自动产生 Repair Authority。

**前沿算法引入：**

- **BIT（CGO 2026）：** 作为 Binary-to-LLVM IR lift 研究插件，评估 IR 语法有效性、语义充分性、下游静态分析和符号执行收益；lift 失败或语义不明则保留 Unknown。
- **BRIDGE（ACL 2026）：** 研究 CFG-aware retrieval、pseudo-probe alignment 和反馈式 lift refinement，优先用于优化后二进制/跨架构分析；必须验证真实二进制运行轨迹和原生执行，不把可重编译性等同于语义等价。
- **Ghidra P-Code / GTIRB / DDisasm / angr：** 作为多视图插件，使用统一事实外壳而不是统一强制 IR。

**验收：** 至少两个不同程序家族，无需修改 BDRE 核心引擎就能生成 Strategy 可使用的、可追溯、带 Unknown 的 Facts；所有缺失/冲突信息可见；独立 Audit 通过。

### P1-3：Backend B Binary Rewriting PoC（#319；#320/#378；#379 修复需重做/合入）

**目标：** 对 S1 无法处理的控制流/函数级任务，评估 E9Patch 或其他 Binary Rewriter。

**实施：**

1. 固定 PoC 样本集和基线，标明 S1 无法适用的原因；记录工具 License、版本、构建环境和参数。
2. 设计独立 Backend Interface 和 `RewriteManifest`，记录修改前后地址、指令、Segment、Section、Relocation、Import、权限、CFG 和重写策略。
3. 重点修复并回归 E8 rel32：复制到 trampoline 的相对调用必须按 trampoline 新地址重新编码，测试解码后的目标地址确实等于原始目标；单个与批量路径都要验证。
4. 检查 return-address/stack semantics：插入跳板后返回地址变化可能影响程序行为；不能只验证 call target 正确。
5. 覆盖 branch displacement、short/near jump 扩展、RIP-relative addressing、异常路径、函数序言/尾声、调用约定、重定位、相邻指令边界和多调用点。
6. 设计与 S1 不同的独立 Compliance：从 Original + Frozen Contract 独立推导允许变更，再检查整个 Rewriter 的重写 footprint；不能复用 S1 的局部 Edit Whitelist。
7. 用独立差分执行、CFG/指令结构检查、Fuzz 和 Negative tests 检查语义和重写副作用。
8. 与 S1 配对比较：覆盖 S1 失败的任务、成功率、回归、误接受、运行成本与人工审查时间。
9. 提交 Go/No-Go：只有在证明范围可信且能力确实扩大时才集成；否则保留 Research-only。

**验收：** 真实解决至少一个 S1 明确不适用且经独立证明的任务；Manifest 完整；E8 rel32、返回地址和 ABI 语义通过。未通过则明确 No-go，不进入生产。

### P1-4：SCRIBE-style Backend C PoC（#321；#322/#380）

**目标：** 研究函数级 Decompile -> Source Patch -> Binary-aware Recompile -> Retrofit 到原二进制。

**实施：**

1. 选取合法、可复现、具有上游修复的真实 CVE 子集；固定原始版本、构建容器、工具链与 License。
2. 目标函数定位要有多证据支持：CFG、调用关系、数据流、调试符号（若存在）、反汇编/反编译边界，不信任单一 decompiler 的函数标注。
3. 反编译之后，保留原始 Binary facts；对 decompiler 的类型、控制流、调用约定、栈布局和语义错误建立显式修复记录。
4. AI 只改源码级函数逻辑；用确定性构建和 Binary-aware Recompilation 修复原二进制中的语义缺失，再进行函数级 retrofit。
5. 绑定 Original Binary、Decompiler、Patch Source、Compiler/Linker、函数替换范围、Relocation、Import、ABI 和 Candidate Hash。
6. 对比 Original、Unmodified Recompiled/Retrofit、Patched Recompiled/Retrofit，分离工具导致的语义差异和补丁导致的差异。
7. 用原生 Guest 同输入差分执行与 trace-level alignment 检查调用序列、内存访问、返回值、副作用和异常行为。
8. 增加 ABI/栈/寄存器/全局状态/Relocation/Import/Segment/函数边界验证；适用时使用受限 Translation Validation。
9. M3 独立确认函数替换范围和行为证明；LLM 解释、decompiler 伪代码和 Backend Manifest 均不能作为自证。
10. 与 S1 配对评估；明确 Reference-assisted、Manual intervention 和自动化步骤。

**前沿算法引入：**

- **SCRIBE（EuroS&P 2026）：** 直接作为本任务的主要实现参考，重点复现 binary-aware recompilation，而非只采用源代码 patch 生成部分。
- **PCodeTrans（ASE 2026）：** 研究函数在原二进制中的 in-situ 替换、trace-level alignment、breakpoint-matched differential trace 和运行时反馈迭代；不能把论文测试集表现外推为 BDRE 保证。
- **Trivet（2026 预印本）：** 可研究用 LLM 生成 Lean proof scaffold，再由 Lean Kernel 对 LLVM transform proof 做独立检查；只作可选 Translation Validation 插件，尚不能成为 BDRE 核心信任根。

**验收：** PoC 真正完成反编译、源码级补丁、Binary-aware Recompile、函数 Retrofit、独立验证全链路；至少解决一类 S1 不适合任务；形成 Go/No-Go。当前 footprint validator 不是完整 SCRIBE 后端，不能据此宣称 Backend C 已完成。

### P1-5：更广泛的未知漏洞发现与根因确认（#323/#330）

**目标：** 从已知漏洞机制检测扩展到有独立复现证据的新根因假设。

**实施：**

1. 扩大已知机制：越界读写、UAF、Double-free、整数溢出、空指针、格式化字符串、竞态、资源释放错误等。
2. 由 Analysis Facts/静态报警生成多条候选路径和共享根因关系。
3. 接入目标导向灰盒 Fuzzing，优先采用多目标、多步骤任务分解；IDFuzz 的输入字段学习/梯度引导、Lyso 的多报警关联与分步骤到达作为可选策略。
4. 对触发样本使用 SymBisect 风格 under-constrained symbolic execution 和最小化定位 bug logic，避免将 crash site 误当 root cause。
5. SMT/MaxSAT 定位最小必要事实/修改区域，向 AI 提供可证伪的结构化约束。
6. 建立 FindingArtifact / RootCauseArtifact：地址、函数、路径、数据流、内存证据、触发输入/约束、Original 运行异常、正常行为影响、安全属性、替代解释、反证条件、证据 Hash。
7. 状态只能是 HYPOTHESIS、CONFIRMED、REFUTED、NEEDS_REQUIREMENTS、UNCERTAIN 等；CONFIRMED 必须有独立复现。
8. 对新根因单独建立修复机制，再用 S1/B/C 对照和独立证明；新类别进入独立 Benchmark，不直接加入支持矩阵。

**前沿算法引入：** IDFuzz（USENIX Security 2025）、Lyso（USENIX Security 2025）、SymBisect（USENIX Security 2024）以及 MENTOR 的 MaxSAT + CEGIS 思路可供研究。MENTOR 的实验对象以 C 语言教学程序为主，不能直接外推到无源码二进制，需要单独验证 binary-lifting 和约束质量。

**验收：** 对真正未见根因产生可复现触发与完整根因证据，独立确认/证伪；不能只统计 AI Hypothesis 数量或 Fuzz crash 数量。

### P1-6：S2 Blind Localisation（#324；#329/#345）

**目标：** 在看不到隐藏真实修复位置的情况下，冻结候选空间并完成可重复定位。

**实施：**

1. 建立统一 Site Candidate Universe：Call、Branch、Load、Store、Format、函数入口/出口等候选点。
2. 候选产生只能依赖 Original Binary 和冻结公开 Facts；不得读取 Fixture Build Source、隐藏真值、上游 Patch、真实故障行号或评估人员标注。
3. 明确 Frozen-site（真值已知但只验证指定位置）与 Blind-localisation（候选空间完整、真值隐藏）的不同指标。
4. 记录 candidate universe hash、生成规则、工具版本、筛选阈值、未知边界；Stripped/no-function-boundary 必须显式记录覆盖缺口。
5. 模型输出完整排序和置信依据后冻结，才允许由独立评估者揭示真实位置。
6. 增加多程序家族、多漏洞类别、Ambiguous/Unsupported、多个独立随机种子和重复运行。
7. 隔离外部 Prompt/Memory/Repo 历史，防止隐藏真值从文件名、路径、注释、模型上下文或经验库泄漏。
8. 报告 Top-1/Top-3、MRR、候选规模、定位成本、错误类型和可修复率；定位正确不等于修复正确。

**验收：** 预注册盲测可复现，真值冻结后揭示，跨家族/类别重复，外部复核无信息泄漏；历史 n=8 证据只能作为早期探索基线。

### P1-7：S3 Experience Memory（#325；#328）

**目标：** 把成功/失败经验转化为可追溯、可安全复用的程序性能力，而不是把相似补丁当事实。

**实施：**

1. 默认 Exact Binary Match；精确命中也必须重新过 Contract/Capability/Independent Verify。
2. 经验记录不可变，绑定 Binary/Contract/CaseSet/Oracle/Strategy/Proof/Outcome/Toolchain/Cost Hash。
3. 严格区分 Train/Eval/Sealed Holdout；AI 不可访问 Holdout 内容。
4. 研究 procedure/ability representation：把成功轨迹拆成工具步骤、必要前置条件、适用范围、拒绝条件、证据出处和失败风险；可构建 Ability Graph，但每条能力必须 trace-grounded、有验证结果。
5. 对比四种 Hint 策略：baseline/no-memory、always-hints、binary-only memory、similarity-gated/procedure memory。
6. 同预算、多随机种子、多家族配对；评估 Verified Rate、总体 Coverage、False Acceptance、Regression、成本和负迁移。
7. 对相似经验加 applicability predicates；程序相似度只能召回候选，不能证明策略适用。

**研究依据：** EvoAgentBench（Findings EMNLP 2026）发现经筛选的程序性能力可转移，但现有自动方法在不同配置下收益不稳定；2026 年 Agent Evolution 研究也观察到部分能力提升伴随旧任务能力丢失和部署成本上涨。因此必须做保留基线的能力回放与负迁移检查。

**验收：** 在未见程序/漏洞家族中多次重复取得收益，或在 Verified Rate 不下降、False Acceptance 不增加的前提下节省成本；否则保留 binary-only 默认。

### P1-8：WS6 正式 Generalization Benchmark（#326；#327/#341）

**目标：** 以可审计、可复现的方式证明 Build/Program/Vulnerability/Architecture 四类泛化能力。

**实施：**

1. 预注册家族归类规则、代码共享证据、样本抽样、任务难度、排除条件、预算与统计方案。
2. 同一源代码库的版本、编译器、优化级别、PIE/stripped 变体不能拆成多个程序家族；不同独立实现也不能随意合并。
3. 建立 Sealed Holdout，由外部评估者保管真值和详细反例。
4. 覆盖 Real-CVE、Frozen-site、Blind-localisation、多版本构建、新程序家族、新根因类别和架构扩展。
5. 基线至少含 S1、Scribe/Backend C（完成后）、Raw LLM、Random、Manual；统一硬件/模型/Token/时间/Guest/人工预算。
6. 多次独立运行；报告 Family Macro/Micro End-to-end Coverage、Conditional Verified Rate、Binary Repair Verified Rate、Runtime Mitigation Verified Rate（单列）、Unsupported、False Acceptance、Regression、Localization、Cost、Reviewer Minutes、Rollback、Reproducibility。
7. 统计效应量、置信区间、多重比较控制、家族级结果和失败类别；任务拒绝、不支持、超时、缺证据均进入总体分母。
8. 对 False Acceptance 构建独立 Ground Truth 无效候选：错误补丁、未经授权修改、正常行为回归、伪造 Manifest、Hash 不匹配、缺 Proof、错误 Oracle、不可信 Guest、损坏 Candidate。
9. 提供全套脚本、环境 Digest、数据清单、结果 Hash 和外部团队独立复现。

**验收：** 外部团队可独立复现家族划分、抽样、总体/条件分母、失败分布、成本与置信区间；Runtime Mitigation 不进入 Binary Repair 指标。

### P1 跨阶段专项补充（非官方新编号）

| 专项 | Issue | 处理原则 |
|---|---|---|
| V4 Guard Shape Recognition | #243 | 把 AI 输出 canonicalize 成 `shape_id + typed DSL`；只有已注册并有 Positive/Negative/Mutation Tests 的形状能编译 Apply；未知形状 `NOT_RUN/UNSUPPORTED`；不允许任意 AI Assembly 直接通过 |
| Verifier/Guest Code Owner Governance | #348、#349、#350 | 通过模块权限与 Rulesets 技术落实 M3 对 Verify/Guest/Fixture 路径的独立审批；核验真实 Branch Ruleset 是否要求 Code Owner、是否 dismiss stale approvals；M3 自己编写时必须有预先指定的非作者替代审查 |
| GUI Live-AI Reference Flow | #352 | 作为 #353/#355 的验收参考，不复制出第二条 UI/修复流程；统一进入 P0 Jobs Service |

---

## 5. P2：受控自主进化与商业化（官方 5 项）

P2 应在 P1 的家族级、盲测、独立验证证据成熟后逐步启用。P2 不是让 Agent 获得任意代码写权限，也不是让 Agent 修改自身的信任根。

### P2-1：S4 Offline Strategy Evolution（#331；#336/#343）

**目标：** AI 自动提出 Prompt、Skill、Strategy、Capability Config、Backend Selection 的候选改进，但不能自行晋级。

**实施：**

1. 每个候选为不可变版本，绑定 Parent Version、变更 Diff、作者/模型、Prompt/Skill/Strategy Hash、生成轨迹与适用条件。
2. 同一个 Frozen Baseline、冻结 Dev/Eval Set 和预算做配对比较；Sealed Holdout 由评估方保管。
3. 指标采用多目标：Family Macro Coverage、Conditional Verified Rate、False Acceptance、Regression、Unsupported、Cost、Human Review。
4. False Acceptance 或关键安全回归作为硬否决门槛；不能通过提高其他指标抵消。
5. 引入 Preservation Replay：历史已通过任务、新漏洞机制、边界与负例必须重新跑；任何新丢失能力必须记录，不允许只展示分数提高。
6. 人工审批后才能 Promote；保留完整 Rollback 版本、回滚授权和回滚后实际状态验证。
7. Evolution Agent 不可修改 Verifier、Oracle、Contract、Holdout、CI Trust Root、Approval Policy、CODEOWNERS 和 Release Policy。

**验收：** 自动生成候选、冻结评估、可重现比较、人工晋级和真实回滚链路成立；只生成 rollback authorization record 不能算真实 Rollback 完成。

### P2-2：S5 Population Evolution（#332；#340）

**目标：** 在 S4 稳定收益基础上，探索有限策略种群。

**实施：**

1. 初始规模固定为一个 baseline、1–2 个活跃候选、一个历史最优版本。
2. 研究 Genetic Strategy Search、Evolution Strategies、Bayesian Optimization、Multi-armed Bandit、Multi-objective Search。
3. 每个个体绑定 parent、strategy/prompt/skill hash、evaluation set、run seeds、metrics、evidence、promotion status。
4. 使用 Pareto Frontier 维护 Verified Coverage、False Acceptance、Regression、成本；不允许 Agent 自评、自我晋级。
5. 自动淘汰只能作用于非生产候选，归档内容保留复现信息；回滚必须真实恢复已知 baseline。
6. 按程序家族与漏洞类别计算收益，避免某个热门家族的训练偏差掩盖其他家族退化。

**验收：** 未见程序家族上重复产生收益；基线和密封评估无破坏；策略种群可回滚且规模受限。

### P2-3：S6 Model Training（#333；#338）

**目标：** 只有确认模型能力是主要瓶颈后，才进行领域模型/工具选择模型/二进制推理模型/修复策略微调。

**开始前条件：** 足够多样的程序家族与漏洞类别、高质量成功/失败轨迹、独立验证记录、密封 Holdout、数据授权/License 清单、失败来源分析证明模型确为主要瓶颈。

**实施：**

1. 训练数据包含成功修复、错误策略、错误根因、失败 Candidate、正常行为回归、Verifier 反例、Unsupported 案例、人工纠正轨迹。
2. 做 Base vs Trained 同模型接口、同工具、同预算、同硬件、同 Holdout 的配对实验。
3. 分别评估 Strategy Quality、Tool Selection、Binary Reasoning、Agent Coordination，避免一次训练变化混入多个变量。
4. 进行 Ablation、重复种子、家族分层、漏洞类别分层、数据泄漏审计和负迁移检查。
5. 任何训练模型都只能产生建议或候选，不得获得 Verifier/Oracle/Release 权限。

**验收：** 在密封未见家族和未见漏洞类别上，以同预算稳定优于 Base；False Acceptance、正常回归和 Unsupported 处理不得恶化。没有达到则不晋级、不替换默认模型。

### P2-4：WS7 Partner Pilot（#334；#339）

**目标：** 在有明确业务价值、原厂修复或升级暂时不可行的真实 Linux x86-64 ELF/共享库场景中验证可部署性。

**实施：**

1. 选择 1–3 个设计合作伙伴；在授权范围内冻结环境、资产、漏洞、维护窗口与回滚条件。
2. 提供 Candidate、Frozen Contract、CaseSet、Oracle、全部适用 Proof、Guest Attestation、Capability Certification、SHA、人工审批、Signed Artifact、Rollback/Uninstall、复现命令。
3. 先 Staging，再人工 Release Approval；不直接自动生产部署。
4. 测量 Time to Mitigation、Verified Rate、False Acceptance、Regression、Reviewer Minutes、Cost per Verified Fix、Rollback Success。
5. 记录客户侧实际结果、异常、停机、依赖和恢复；由合作方签署 Go/No-Go。

**验收：** 至少一个真实场景完成独立复现、Staging、人工批准、部署与回滚演练；没有真实试点不得称商业成熟。

### P2-5：WS8 Repository / Evidence Hygiene（#335；#337/#342）

**目标：** 仓库状态、任务状态、证据和历史记录长期可信。

**实施：**

1. 更新 START-HERE、AGENTS、docs/README、当前 plan 文件与任务索引；索引必须给出最新主分支、PR 状态、Issue 对应关系和证据来源。
2. 自动检查 Markdown 链接、Evidence Index、Hash、Artifact Reference、Branch、CODEOWNERS、Module Labels、PR Base/Head/CI/Approval 状态。
3. 对每个“完成”状态附可复现命令、报告 Hash、工具版本与证据位置；过期截图或过期 CI 不得当作当前证据。
4. 大型 Fuzz/符号执行/Benchmark 结果放受管理 Artifact Store；保留摘要、Hash、运行环境和可复现指令。
5. 保留历史 PR/Issue/失败记录；只清理经确认的临时文件，禁止无确认破坏性清理。
6. 维护正式任务编号与仓库补充 Issue 的映射，防止增加临时任务后官方路线图编号漂移。

**验收：** 无过期状态冒充当前状态、无证据分母漂移、无伪造 Hash、无未授权历史删除；外部人员能从 README/START-HERE 找到权威状态与复现入口。

---

## 6. 前沿研究成果的纳入清单与成熟度

| 研究/论文 | 已核验发表状态 | 推荐落点 | BDRE 如何使用 | 不得作出的推断 |
|---|---|---|---|---|
| SCRIBE, EuroS&P 2026 | 同行评审会议论文 | P1-4 | Binary-aware recompilation、函数级补丁与 retrofit | 论文 CVE 结果不等于 BDRE 已支持同类 CVE |
| PCodeTrans, ASE 2026 | 同行评审会议论文 | P1-4 | 原二进制 in-situ 函数替换、trace-level alignment、动态差分反馈 | Trace 一致不等于全程序语义等价 |
| BIT, CGO 2026 | 同行评审会议论文 | P1-2 | Binary-to-LLVM lift 插件，扩大静态分析/符号执行工具复用 | LLVM IR 成功生成不等于 lift 语义正确 |
| BRIDGE, ACL 2026 | 同行评审长文 | P1-2 | 结构感知检索、pseudo-probe 对齐、迭代验证 | 人工构造 Benchmark 的结果不等于任意优化二进制可恢复 |
| IDFuzz, USENIX Security 2025 | 同行评审会议论文 | P1-5/P1-6 | 学习输入字段重要性、导向变异 | 论文报告的速度提升不能直接写成 BDRE 性能 |
| Lyso, USENIX Security 2025 | 同行评审会议论文 | P1-5 | 多报警关联、多目标多步骤路径引导 | Fuzz 未触发不等于不存在漏洞 |
| SymBisect, USENIX Security 2024 | 同行评审会议论文 | P1-5 | Under-constrained symbolic execution 根因切分 | 单个样本的根因定位不能推出全路径证明 |
| MENTOR, Journal of Systems and Software 2026 | 期刊论文 | P1-5/CEGIS | MaxSAT fault localization + CEGIS 最小修复搜索 | 教学程序修复结果不能直接外推到无源码二进制 |
| Trivet, 2026 preprint | 预印本 | P1-4/P1-2 可选 | LLM 生成证明脚手架，Lean Kernel 独立检查 LLVM transform | 预印本不进入信任根；证明范围只限已建模的 IR 转换 |
| EvoAgentBench, Findings EMNLP 2026 | 同行评审 Findings | P1-7/P2-1 | 将经验表示为可执行能力单元/Ability Graph，评估 routing/uptake | 自动演化方法不保证跨所有配置稳定收益 |
| Beneath the Surface, 2026 | 预印本 | P2-1/P2-2 | Preservation-aware、回放旧能力、检测成本上升和能力丢失 | 预印本发现需由 BDRE 自己复现，不作定律 |

**研究接入流程：** Literature Review -> Artifact/License/Dependency Review -> Reproduce Baseline -> PoC Adapter -> Ablation & Differential Evaluation -> Attack/Mutation Tests -> Independent Proof Design -> Capability Evidence -> ADR + G1/G2 Approval -> Product Admission。

任何论文都可以进入研究候选池，但没有通过上述步骤就不能进入产品支持范围。论文数字只作为外部背景，不能计入 BDRE 自身的成功率或 Capability Evidence。

---

## 7. 统一工程验收、CI 和治理标准

### 7.1 所有任务统一测试层级

1. Unit Test：解析、哈希、编译、数据结构。
2. Schema Test：Contract、Strategy、Outcome、Proof、Capability。
3. Semantic Test：编辑范围、状态转换、哈希绑定、路由门控。
4. Negative Test：越界、缺失、错误类型、失效证书。
5. Mutation Test：人为削弱校验规则，测试必须失败。
6. Module Test：Import 边界、文件写入范围、模块所有权。
7. Integration Test：Jobs/Repair/Verify/Guest。
8. Guest Acceptance：Original/Candidate 真实隔离执行。
9. Attack Test：伪造证据、Prompt Injection、逃逸、资源耗尽、重放/竞态。
10. End-to-End Test：入口到 Outcome/Evidence/Release 的完整闭环。
11. Benchmark：跨程序/跨漏洞/跨架构效果与成本。
12. External Replication：独立团队和独立 Harness。

### 7.2 CI 分层

- CI-1 Host Static/Unit：Ruff、Schema、Unit、Contract、Module；绝不在 Host 执行 Candidate ELF。
- CI-2 Legacy Regression：确保历史 API/Fixture/Manifest 正确。
- CI-3 Guest/Verifier：真实隔离 Guest、独立 Proof、攻击负测。
- CI-4 E2E/Benchmark：端到端流程、配对 Benchmark、外部复现工件。

### 7.3 模块边界

- Verify 不得导入 Repair。
- Analysis 不得读取 Fixture Build Source，也不得依赖 AI/Repair 实现。
- AI 不得读取 Fixture Corpus/Sealed Holdout，不得依赖 Verify。
- Repair 不得读取 Verify 内部实现和隐藏 Case。
- GUI 不得直接导入 Repair/Verify/AI 内部实现。
- Jobs 通过公开接口协调。
- Guest 是执行 Original/Candidate 的唯一正式位置。
- Infra 通过公开 Jobs CLI/API 调用。

模块目录以仓库 `modules.json` 为准；任何模块写入范围或 Schema 依赖变化需 ADR。

### 7.4 信任审批

- G0：普通模块变更，非作者审批。
- G1：Contract Schema、Capability Registry、重要策略等至少两名独立审批人。
- G2：Verifier、Oracle、Holdout、CI、CODEOWNERS、发布信任策略，M1 + M3 参与并有第三方独立审查。
- 作者不得审批自己的修改；M2 永不自我批准。
- M1/M3 作者冲突时必须使用事先指定的非作者替代审查人或外部独立审查人。
- Approval 绑定精确 Commit SHA；Head 变化后旧审批失效。
- GitHub Rulesets/Branch Protection/CODEOWNERS 必须技术落实，文档约定不是强制权限。

---

## 8. 推荐执行顺序与并行安排

### 8.1 P0 顺序

```text
先确认 P0-0 主线栈和 Guest 真实验收
        |
        +--> P0-1 Legacy Engine Adapter ----+
        +--> P0-2 Legacy Compliance Adapter +--> P0-3 Legacy Facade
        +--> P0-5 Contract/Case/Oracle/Outcome --> P0-4 Strategy Authoring
        +--> P0-7 Production Guest/Attestation
                                  |
                                  +--> P0-6 GUI vertical slice
                                  +--> P0-9 Proof Gate + execute approval/R1
                                  +--> P0-8 WS2d E2E/Attack Test
P0-5 + P0-8 + P0-9 --> P0-10 Trust Root/Supply Chain/Release
P0-8 + P0-10 --> Gate A-E
```

建议当前最先收敛的具体栈：

1. M1 已于 2026-12-19 正式 countersign D1-D4（当前非生产 P0 范围；D4 comment 7848007416）；下一步由 M1/M3 审查 32 的 R1 共享边界 A+C 建议并正式决定实施授权。
2. 完成 #384–#393 P0-09-1 授权/不可变 Strategy 字节堆叠栈；每次合并后逐级重基、CI、最终 Head 审查。
3. #388 Research Boundary 已合并（536f6736）；保持实验输出不能进入正式 Artifact/Outcome/Release 根。
4. 收敛 #354 Legacy 路径退役与 #355 GUI 证据/能力/Candidate CAS 校验。
5. 收敛 #353/#356/#357：7/7 已有 Cloud 证据要映射到默认产品路径，GUI 和 Provider provenance 不能留在 demo evidence 目录外。
6. 完成 P0-7 生产 Guest 真验收以及 P0-10 真实签名与密钥分离实现。
7. 统一运行 P0-8 完整攻击矩阵并冻结 Gate A-E 证据。

### 8.2 P1 顺序

1. 先完成 P1-1 Capability Schema/认证规则并提前设计 Benchmark 的家族归类规则。
2. P1-2 Binary Facts Stack 完成并经独立审计；所有 tool_versions/provenance/Unknown 语义一致。
3. P1-3 与 P1-4 可并行 PoC，但 E9 必须先解决相对调用/返回地址语义缺陷；Scribe 必须做真正 decompile/recompile/retrofit。
4. P1-5 建立静态报警 + 定向 Fuzz + Symbolic Confirmation 根因证据链；P1-6 使用独立盲测。
5. P1-7 以 Exact Binary Memory 为默认，对程序性记忆做受限实验。
6. P1-8 预注册和外部保管 Holdout 应尽早启动；真实运行必须等各路线证据成熟后开展。

### 8.3 P2 顺序

1. P2-5 的仓库/证据 Hygiene 可贯穿全程，不必等最后才开始；但保留历史，不做破坏性“清理”。
2. P2-1 S4 必须先稳定；每个 Agent 变更都做 Preservation Replay。
3. P2-2 S5 只能在 S4 多轮稳定收益后启动，种群保持极小。
4. P2-3 S6 最后开展，必须先证明模型确实是瓶颈且数据授权充分。
5. P2-4 Partner Pilot 必须在 P0 Gate A-E 和所需 Capability 认证后开展，生产操作仍需人工 Release Approval。

---

## 9. 最终完成级别与可对外声明

| Level | 定义 | 可以声明 | 不可以声明 |
|---|---|---|---|
| L0 | 历史研究与 Fixture 原型 | 有研究原型、历史案例证据 | 通用自动修复 |
| L1 | General-repair v1 | 在明确认证范围内完成端到端自动修复 | 任意二进制/任意漏洞 |
| L2 | Multi-backend | 多种后端分别通过独立证明 | 所有后端天然互相等价 |
| L3 | Generalization | 在预注册未见程序家族上有可复现收益 | 仅不同 SHA 就算跨家族泛化 |
| L4 | Novel Vulnerability Research | 新根因有可复现触发、独立确认和修复证据 | 模型提出的新猜测等于新漏洞 |
| L5 | Agentic Evolution Platform | 受控进化在密封评估上重复提升，保留基线并可回滚 | Agent 可自行修改信任根或自我晋级 |

每一 Level 都建立在前一 Level 的证据基础上。研究 PoC 可并行推进，但产品支持范围必须由 Capability Certification 和独立证明决定。

## 10. 项目最终“不可妥协”规则

1. AI 可以提出 Finding、Root Cause、Strategy、Test 和 Candidate，不得写 Verifier Verdict。
2. Candidate/Manifest 自报一致不代表符合 Contract；独立 Verifier 必须从 Original + Frozen Contract 推导允许编辑并检查 Candidate。
3. `accepted`、`valid`、`integrity_valid`、`signed`、`human_approved` 均不能单独等于 `VERIFIED`。
4. Guest Attestation 证明执行观察环境的声明等级，不证明补丁正确。
5. 未执行、Unsupported、Uncertain、Budget Exhausted、Oracle Invalid 不能升级成 Passed。
6. Runtime Mitigation 与 Binary Repair 使用独立数据模型、证明和指标。
7. Fuzz 没触发反例不等于无漏洞；测试通过不等于数学证明；范围内 Verified 不等于全程序无漏洞。
8. Holdout 不向优化 Agent 泄漏；数据集家族不能事后重分类。
9. 所有变更保留版本、父节点、Hash、工具链、证据、审批与回滚路径。
10. 任何外部论文结果都不属于 BDRE 自身证据，必须独立复现后才能支撑能力升级。

---

## 11. 关键外部研究参考

- SCRIBE, *Practical Static Binary Patching via Binary-Aware Recompilation of Decompiled Code*, EuroS&P 2026, DOI: https://doi.org/10.1109/EuroSP68448.2026.00079
- PCodeTrans, *Translate Decompiled Pseudocode to Trace-Level Equivalent Source Code*, ASE 2026, DOI: https://doi.org/10.1145/3832783.3837432
- BIT, *Empowering Binary Analysis through the LLVM Toolchain*, CGO 2026, DOI: https://doi.org/10.1109/CGO68049.2026.11395235
- BRIDGE, *Lifting Optimized Binaries to Canonical Compiler IR via Structure-Aware Retrieval and Iterative Verification*, ACL 2026, DOI: https://doi.org/10.18653/v1/2026.acl-long.527
- IDFuzz, USENIX Security 2025: https://www.usenix.org/conference/usenixsecurity25/presentation/chen-yiyang
- Lyso, USENIX Security 2025: https://www.usenix.org/conference/usenixsecurity25/presentation/bao-andrew
- SymBisect, USENIX Security 2024: https://www.usenix.org/conference/usenixsecurity24/presentation/zhang-zheng
- MENTOR, *Journal of Systems and Software*, 2026: https://doi.org/10.1016/j.jss.2025.112690
- Trivet, 2026 preprint: https://arxiv.org/abs/2609.19583
- EvoAgentBench, Findings EMNLP 2026: https://aclanthology.org/2026.findings-emnlp.2344/
- Beneath the Surface, 2026 preprint: https://arxiv.org/abs/2611.07624

## 12. 项目说明书对照位置

- V2.0.1 §0–§3：项目总目标、泛化定义、架构、Job 生命周期、Contract/Capability/Oracle/Outcome/Evidence。
- V2.0.1 §4–§6：Binary Intelligence、多 Agent/权限/Prompt Injection/CEGIS、多后端路由。
- V2.0.1 §7–§9：独立证明、Guest、安全信任根、S3–S6 演进、GUI 工作区。
- V2.0.1 §10–§11：指标、泛化 Benchmark、模块边界和 G0/G1/G2 治理。
- V2.0.1 §12–§13（PDF 第 44–60 页）：正式 P0/P1/P2 任务、依赖图和 Gate A–F。
- V2.0.1 §14–§17（PDF 第 61–69 页）：统一测试、CI、代码结构、近期执行清单和最终 Level 0–5。

**最终建议：** 将本文件作为 V2.0.1 的执行补充版（例如计划文档 `Plan 44 — P0/P1/P2 Final Execution Plan`），先由 M1/M3 对信任根、Gate 与残余风险进行正式审查，再拆分为单模块、单目标、证据充分的 GitHub Issues/PR；不要把本文件直接当成已经批准的技术宪章修订。

---

## 13. P2 完成后的 P3+ 长期升级路线（非 V2.0.1 正式任务）

以下不是现有 Charter 的 P0/P1/P2 编号，也不应提前挤占 P0 可信闭环资源。它们是在 P0–P2 完成并有可靠家族级证据后，可进一步建设的长期方向。

### P3-A：Architecture Expansion / 跨架构与跨格式

- 以 CapabilityProfile 为准逐个引入 AArch64 ELF、PE/x86-64、WASM、Mach-O、JVM/.NET、Firmware；每个 Format/ISA/ABI 独立证据，不因 Parser 能读就标记可修复。
- 每个新架构先达到 Analysis Only，再经过真实 Guest、工具链、ABI、Relocation、Backend、Verifier、Benchmark 证据，逐级到 Experimental/SUPPORTED。
- 对 QEMU、Unicorn、硬件 Guest 或真实目标设备分别声明执行环境差异；模拟执行不等同于目标平台的完整行为。
- 设计 ISA-specific patch DSL 和 backend-specific integrity proof；不要让 x86-64 假设泄漏到 ARM64 或其他 ISA。

### P3-B：Proof-Carrying Binary Patch / 可携带证明的补丁

- Candidate 不只携带 Patch/Manifest，还携带 machine-checkable obligations：允许编辑证明、ABI/CFG 约束、Relocation 约束、Contract 行为性质、Guest Execution Attestation。
- 证明生成器可用 AI 辅助，但最终 Proof Kernel、SMT checker 或独立 Verifier 必须单独维护、独立测试、最小化可信计算基（TCB）。
- 对二进制到 IR、IR 到重编译函数、函数回植三个转换阶段分别做 Translation Validation；每阶段输出单独的 proof/refutation/unknown。
- 无法证明的义务保留 `UNKNOWN/UNVERIFIED`，不得用更弱的另一个证明“补位”。

### P3-C：Verifier Diversity / 多样化独立验证

- 对高风险能力采用不同实现原理的独立 Verifier（例如结构性独立检查 + 动态差分 + SMT/translation validation），并评估共因失效，而不是简单投票。
- 以 Mutation Testing、Differential Verifier Testing、Verifier fuzzing、adversarial candidate corpus 持续验证 Verifier 是否能拒绝无效候选。
- 通过严格接口隔离和独立构建链降低 Verifier 与 Repair Engine 共享 Bug/共享依赖造成的失效相关性。

### P3-D：全链路供应链与证据透明化

- 将模型、Prompt、Skill、工具链、容器、Guest Image、数据集、编译器、Fuzzer、Verifier、签名密钥和 Release Artifact 纳入统一版本化 Provenance Graph。
- 以 append-only transparency log 记录签名、撤销、认证、发布与回滚事件；外部审计方可独立重算并校验事件顺序。
- 研究 reproducible build 与 hermetic analysis；对非确定性组件记录种子、环境、时间和外部依赖状态。
- 把密钥轮换/撤销和 Capability 重新认证连起来；密钥撤销后所有依赖旧信任根的能力/Release 都按政策失效或重新签发。

### P3-E：研究数据与跨组织协作

- 对合作伙伴数据使用明确许可、脱敏、隔离、数据保留策略；在无法共享原始二进制时，研究只共享签名证据、特征或受控执行结果的方案。
- 可研究 Federated Evaluation / Privacy-preserving corpus，但不能让外部数据未经校验写入 Sealed Holdout 或直接训练模型。
- 建立多组织独立复现协议：相同 Artifact/Contract/CaseSet/Toolchain 可在独立环境复现同一结论，并输出差异证据。

### P3+ 的晋级门槛

只有当 P0–P2 已完成、L5 受控 Agentic Evolution 成立、外部团队可复现、真实试点有回滚证据后，才应把上述方向提升为正式路线图。每个新架构/证明系统/供应链能力均需独立 Capability Profile、独立攻击测试和独立认证；不以“平台架构可扩展”作为已支持能力。


---

## 14. M2 repo status map and execution boundary (prepared 2026-12-19; not approval)

**Authority/status:** This map is informational M2 preparation for M1/M3 review; it does not close any issue, change D1-D4, or authorize merges. Official numbering remains P0-0..P0-10, P1-1..P1-8, P2-1..P2-5. Current main baseline: 536f67364162817ea2da47d3dcf5670951a5337c (merged #372/#394/#389/#362/#387/#381/#383/#388). P0 OPEN; D1-D4 decided/countersigned by M1 for current non-production P0 scope (D4 comment 7848007416); R1 is a production residual accepted for this non-production scope only and remains OPEN; production sandbox NOT_CONFIRMED; production Verified/Supported/Release blocked; Release NOT_REQUESTED; #355 remains P0-blocking.

### 14.1 P0 official task status map

| Official task | Current repo evidence / PRs | Status at 2026-12-19 | Next M2-executable step (no approval required) | Approval/decision gate |
|---|---|---|---|---|
| P0-0 #268-#273 unified stack | Historical #268-#273 merged/closed evidence; #268 generic guest confirmed; #384-#393 stack is current execution-boundary continuation | PARTIAL / OPEN for production closure | Keep #268-#273 evidence bounded; do not re-open legacy paths; support P0-9 stack | P0 production closure still open; D4 countersigned for current non-production P0 scope |
| P0-1 M5 Legacy Engine Adapter | Legacy adapter baseline merged; #358/#359/#363 legacy GUI retirement merged | EVIDENCE PRESENT; no production claim | No new legacy feature; ensure regressions on unified main | approvers/current-head verification |
| P0-2 M3 Independent Legacy Compliance | Historical independent compliance evidence; current verifier tests; #387 threat model | PARTIAL; D1 signing implementation not done | D1 follow-up design only where authorized; no production signing by M2 | M1/M3 D1 implementation ownership |
| P0-3 M2 Legacy Facade | Legacy facade/retirement merged; #388 research boundary merged (536f6736) | EVIDENCE PRESENT; keep isolation | Keep research/evidence isolation; Gate 4 verification | no open merge for #388 |
| P0-4 M4 Strategy Authoring | #384-#393 P0-09-1 stack: #393 merged into #392 branch; #392/#391/#390/#386/#385/#384 open; #395 R1 design/D4 sync (head 7907a523); #366/#370/#371 provider capture open; #360 7/7 cloud evidence open; #353/#356/#357 open | OPEN | Complete stack local preview (done); R1 design/test matrix (31) + boundary request (32); keep provider capture PRs | remaining stack #392->#391->#390->#386->#385->#384 approvals; R1 A+C boundary decision |
| P0-5 Contract/Case/Oracle/Outcome | D3 role/authority/state semantics decided; OracleProfileV1 expiry/revocation implementation pending; #367-#369 evidence/CAS/CLI open; #382 parity audit open | PARTIAL / OPEN | Keep D3 state/binding tests; G-2 documented limitation; update final evidence | D3 implementation/ADR follow-up; #367-#369 approvals |
| P0-6 GUI minimal vertical loop | #359 merged; #367/#368/#369 open; #382 parity audit open; #355 issue open; GUI no plan_origin=live_model path | OPEN / P0 BLOCKING | #368/#369 local integration preview done (33/11 tests); update after #367 merge; G-1..G-4 tracking | #367->#368/#369 approvals; G-2/G-4 decisions |
| P0-7 Production Guest/Attestation | Generic guest #268 confirmed; cloud #360 7/7 evidence open; production sandbox NOT_CONFIRMED; tests/guest real files present | PARTIAL / NOT CONFIRMED | Keep scoped evidence; no hardware attestation fabrication; document guest run IDs | M1 D1/D3/D4 countersigned for non-production scope; production trust root/KMS policy; #360 merge decision |
| P0-8 WS2d E2E/Attack | P0-09-1 stack includes #393 ws2d harness; attack matrix/current unified main audit pending; #383 audit file merged as 536f6736 but findings OPEN | OPEN | Maintain E2E/attack test matrix in 29/31; run baseline host suite (2389 passed/6 skipped/23 deselected); full unified-main rerun after merges | approvals; #383 findings/final unified-main audit; #355 P0-blocking |
| P0-9 Proof Gate/Compliance/Authorization | D1 decided (ed25519/domain-separated/D-E gating; implementation pending); D2 accepts R1 as production residual for current non-production P0 (no real-time revocation claim; production requires linearizable permit); R1 OPEN; #395 design/31 + 32 A+C request; #388 merged (536f6736) | OPEN | R1 implementation only after #384 lands and M1/M3 approve A+C boundary; keep 31 matrix and add R1-T16/T17; no bypass | #384-#393 stack; R1 boundary decision + atomic boundary/permit implementation + M1/M3 review |
| P0-10 Trust root/supply chain | #387 merged D1 threat model/decision; no production signature implementation/trust root/key management; Release NOT_REQUESTED | OPEN | No production signing/key work by M2; keep evidence/Release separation; prepare interface requirements only | M1 trust policy/trust root; M3 verifier signing/keys; Release authorization |

### 14.2 P1 official task status map (research/experimental unless certified)

| Official task | Current issues/PRs/evidence | Status | Next safe step |
|---|---|---|---|
| P1-1 Capability Registry | #300 history; registry/certification components; open P1 PRs; admission wiring pending | PARTIAL/RESEARCH | Finish schema/certification/support mapping review; do not claim SUPPORTED |
| P1-2 Expanded Binary Analysis | #311-#318 stack (open; old approvals; base refresh needed); #351/#376/#377; #376 audit; multi-tool/LLVM lift research | OPEN/RESEARCH | Update stack to current main, rerun tests/audit; add provenance/Unknown semantics; no production authority |
| P1-3 Backend B Rewriting | #320 (#319) open; #378; #379 closed/unmerged; E8 rel32/return-address issues | OPEN/RESEARCH | Fix E8 rel32/return/ABI semantics; independent rewrite compliance; Go/No-Go |
| P1-4 SCRIBE Backend C | #322 (#321) open footprint PoC; #380 audit; #373 docs; SCRIBE/PCodeTrans/Trivet research | RESEARCH/PoC only | Build true decompile->patch->binary-aware recompile->retrofit PoC with trace-level diff; not production |
| P1-5 Unknown Vulnerability Discovery | #323/#330, #329, #336 etc open; static/fuzz/symbolic research proposed | RESEARCH/OPEN | Build alarm->directed fuzz->symbolic confirmation->RootCauseArtifact PoC; independent confirmation required |
| P1-6 S2 Blind Localisation | #324/#329/#345; candidate universe/benchmark bundles | PARTIAL/RESEARCH | Pre-register frozen candidate universe/hidden truth; execute cross-family blind tests; report denominators |
| P1-7 S3 Experience Memory | #325/#328; EvoAgentBench/procedural ability research | RESEARCH/PARTIAL | Exact-match default; immutable experiences; applicability predicates; negative-transfer evaluation |
| P1-8 WS6 Generalization Benchmark | #326/#327/#341; #376-#380 audits; pre-registration/run-record validators | PARTIAL/OPEN | Pre-register family rules/Sealed Holdout; real benchmark only after P1 evidence; external replication |

### 14.3 P2 official task status map

| Official task | Current issues/PRs/evidence | Status | Next safe step |
|---|---|---|---|
| P2-1 S4 Offline Strategy Evolution | #331/#336/#343; candidate/offline records; no real promotion/rollback chain | RESEARCH/PARTIAL | Immutable candidates, frozen eval, preservation replay, human promotion, real rollback |
| P2-2 S5 Population Evolution | #332/#340; bounded population validators only | RESEARCH/NOT RUN | Only after S4 stable; population small; Pareto/non-regression |
| P2-3 S6 Model Training | #333/#338; training pre-registration/data isolation validators | NOT RUN | Only after bottleneck evidence/data licensing/sealed holdout; base-vs-trained paired eval |
| P2-4 WS7 Partner Pilot | #334/#339; pilot package manifest validator | NOT RUN | Requires P0 Gate A-E + capability certification + real partner/staging/rollback |
| P2-5 WS8 Repo/Evidence Hygiene | #335/#337/#342; docs link/evidence index validators; this plan integration/status map | ONGOING | Maintain authoritative index, evidence hash, task mapping, history; no destructive cleanup |

### 14.4 Cross-phase specials (not new official P1 numbers)

| Special | Issue | Placement | Current status/next step |
|---|---|---|---|
| V4 Guard Shape Recognition | #243 | Strategy output -> deterministic Apply boundary | Research; canonical shape_id+typed DSL, registered positive/negative/mutation tests; unknown shapes NOT_RUN/UNSUPPORTED; no arbitrary AI assembly |
| M3 Exclusive Code Owner Governance | #348/#349/#350 | Independent verifier/trust governance | #350 modules failure/M3 bootstrap gate; do not weaken; verify real rulesets/CODEOWNERS/stale approval dismissal by authorized humans |
| GUI Live-AI Reference Flow | #352 | #353/#355 acceptance reference | No second UI/repair flow; must map into Unified Jobs; GUI currently no live_model path; D4 countersigned current non-production scope; #355 remains P0-blocking |

### 14.5 What M2 can complete now without approvals

1. Documentation/evidence preparation: R1 design/test matrix (31), D4 decision input (28), acceptance snapshot refresh (19/20/21/23/29), migration/status map (44), provider/guest/publication audits (26/27/24), and baseline checks (host suite/ruff/docs/evidence index) — completed or recorded as open evidence.
2. Current-head CI and review packets for existing PRs; local integration previews (#367->#368/#369; #393->...->#384) — previews only, never substitute for current-head CI/approval.
3. Research/P1/P2 design and PoC work that does not touch trust roots, production signing, D4 scope, or existing approval stacks; must remain Research/Experimental until independently verified/certified.
4. What M2 cannot do: self-approve/merge; decide D1-D4 (D1-D4 countersigned by M1 for current non-production P0 scope); implement production verifier signing/trust root (M1/M3 ownership); claim production Verified/Release; fabricate provider metadata/guest attestation; mark #383 final PASS before unified main; integrate R1 prototype before A+C boundary approval. #355 remains P0-blocking until merged-head parity/G-1..G-4.

### 14.6 Immediate execution order from this plan (M2 view)

1. M1 current-head review of open P0 PRs (#392/#391/#390/#386/#385/#384 stack; #393 already merged into #392 branch; #367, #382, #395 head 7907a523, #396 current); #381 and #383 are already merged. Merge #393 into #392 branch then propagate stack one layer at a time with fresh CI and approvals.
2. After #367 merge, update #368/#369 to main, rerun CI, request current-head approval; complete #382 G-1..G-4 on unified main.
3. M1/M3 formal decision on R1 shared boundary (recommend A+C; 32) and implementation authorization. D4 is already countersigned for current non-production P0 scope; R1 remains OPEN and production Verified/Release require implementation of the atomic authorization/permit boundary after #384 unified main.
4. After required merges: freeze unified main SHA, rerun nine P0 gates, baseline host suite and guest/cloud evidence, update #383 final audit and #362/#381; then request M1 P0 final acceptance. P0 Closed != production Verified/Release Approved.


### 14.7 M2 current-Head refresh ledger (2026-12-19; informational, not acceptance)

- P0 remains blocked on M1 current-head approvals and R1 production-residual implementation; D4 is countersigned (#387 comment 7848007416). Main 536f6736 includes #381, #383 (audit file merged; findings OPEN) and #388; #393 was merged into the #392 branch, not main. Open P0 PRs: stack #392/#391/#390/#386/#385/#384 (#393 merged into #392 branch), #367, #382, #395 (head 7907a523), #396 current. All show 0 current-head approvals at last check; local P0-09-1 propagation preview 122 passed/1 skipped (guest env, not PASS).
- P1-2 stack refreshed onto chain #311 644a820c -> #312 eb980f55 -> #314 9c566e10 -> #315 387dbe5a -> #316 47e80bb2 -> #317 337f1358 -> #313 2ad51304 -> #318 45a2055f -> #351 f38d3383; #377 2f39308e; tests/analysis 158/162/164/167/170/175/178/183/201+1 skipped/183; module:analysis/import OK. Audit #376 db14143d records this and remains PRE-MERGE. Old hxw64 approvals are on old heads and are not valid for the refreshed heads.
- P1-3 #320 f3e441aa: E8 rel32 call-target fix + return-address/stack review; tests 4 passed; CI green; research/open, no Go/No-Go.
- P1-4 #322 2e42647c: main refresh; tests 6 passed; audit #380 033385bd; footprint/validity PoC only, not complete SCRIBE; research/open.
- P1-5 #330 40cb3ca4 (tests 160 passed); P1-6 #329 81d8515b (157); P1-7 #328 672c19ed (154); P1-8 #327 15090cc7 (154); #341 95dd30df (13 benchmark tests); #345 e879c851 (157); #345 blind bundle validation not executed blind test.
- P2-1 #336 454b5a32 (188); P2-2 #340 c4b0ec1b (191); P2-3 #338 515774b1 (191); rollback #343 e58912a8 (188); P2-4 #339 406343ee (8); P2-5 #337 8cac7eb7 (docs links OK); acceptance matrix docs #344 d09e2a1e; all research/open, no real evolution/training/pilot/rollback claim; #342 plan/37 refresh remains divergent and not claimed.
- All refreshed PRs have old-head approvals invalidated by head changes; current-head CI/review is required; no M2 self-approval/merge and no production Verified/Release claim. Base refreshed = current main 536f67364162817ea2da47d3dcf5670951a5337c.


### 14.8 Research increment ledger 2026-12-19 (code/research only; not production/Verified)

- P1-3 #320 f3e441aa: E8 rel32 call-target fix absorbed from closed #379; return-address/stack semantics review documented; 4 repair tests passed; CI green; research/open, no Go/No-Go.
- P1-4 #322 e4616a1a: added pipeline/repair/scribe_retrofit.py (ScribeRetrofitPlanV1 validator: original/unmodified-recompiled/patched-recompiled/candidate hashes, toolchain, same-size function replacement, relocation/import, ABI, trace plan; plan_valid only; candidate_executed=false/verified=false/go_no_go=NOT_EVALUATED); 29 repair tests passed; CI green; footprint/validity PoC only, not complete SCRIBE.
- P1-5 #330 9ea0f4fc: added pipeline/analyze/root_cause_confirmation.py (RootCauseConfirmationV1: falsification checks + independent reproduction, REFUTED/UNCERTAIN/CONFIRMED derived; validator only/no fuzz-symbolic execution); 26 analysis tests passed; CI green; research/open.
- P2-1 #336 985d9116: added pipeline/evolve/preservation_replay.py (PreservationReplayV1: historical/new/boundary categories, lost/gained/preserved denominators, preservation_ok only if no baseline-pass loss; promotion_authorized=false); tests/evolve 207 passed; CI rerun; research/open, no real promotion/rollback claim.
- All increments are research/validator scope; no M1 decision, approval, merge, production Verified/Release, or claim that P0/P1/P2 tasks are complete.
- P1-7 #328 c602e90c: added pipeline/evolve/negative_transfer.py (NegativeTransferEvalV1: source/target domains, applicability exact-match+baseline fallback, target harm before gain, POSITIVE/NEGATIVE/NO_EFFECT/INCONCLUSIVE with denominators; promotion_authorized=false); 20 new tests / tests/evolve 211 passed; CI rerun; research/open (no experiment data yet).
- P1-8 #341 48d58029: WS6 benchmark_report adds explicit all-case-report denominator rates (non_verified/rejected/not_run/unsupported/uncertain/false_accept/regression), rates_denominator, cost_per_verified, and artifact_kind_rates available=false (run record does not distinguish binary repair vs runtime mitigation; no fabricated rates). 14 benchmark tests passed; research/open; report still does not execute benchmarks/verify outcomes/check completeness/emit verdict.
- R1 prototype (P0-09-1-R1): Draft PR #397 (branch p0/r1-auth-prototype head 162a8185; draft=true; 0 approvals) adds standalone app/atomic_authorization.py + 12 tests; full host suite on that branch 2401 passed, 6 skipped, 23 deselected, 123 subtests, exit 0 (skips not PASS; not unified-main acceptance). Review found substantive defects (safe write+dir fsync, symlink-safe lock/read, cross-platform lock, multi-attempt/permit lifecycle, enforced lease validity, immutable audit history, shared transaction for ALL Task JSON writers, downstream enforcement of forbid_verified/forbid_release). NOT integrated/merged; D4/D2 accept R1 as current non-production P0 residual only. M2 recommendation A+C (Jobs-owned boundary via public CLI; contract schema only) is in 32; M1/M3 decision + #384 unification before integration; R1 remains OPEN; #395 head 7907a523. R1-T16/T17 added.


### 14.10 M1 D1-D4 countersign / #383 merge / #275 closure / R1 boundary status sync (2026-12-19)

- **Main:** 536f67364162817ea2da47d3dcf5670951a5337c. It includes merged #381 and #383 (PR #383 merged as 536f6736 at 2026-12-19 12:17 SGT with M1 approval).
- **D1-D4:** M1 countersigned D1-D4 for the current non-production P0 scope in #387 comment 7848007416 (2026-12-19 01:25 SGT); D1-D3 full decisions in comment 7843857469. D4 no longer PENDING; earlier PENDING_FORMAL_M1_D4 statements are historical/superseded.
- **D4 mandatory correction:** #275 is CLOSED completed by M1 on 2026-12-18 after independent verification of the reviewed 61-page PDF (b358d38a..., 2,048,168 bytes; #365 merged). Authoritative status: PUBLICATION_DELIVERY MERGED; PUBLICATION_EVIDENCE_AUDIT COMPLETED_WITH_NOTES; M1 ACCEPTANCE RECORDED; #275 CLOSED. #394 is the checker-limitations follow-up. #275 is P0_NON_BLOCKING/accepted per D4.
- **#383:** audit file merged, but findings remain OPEN; merge is NOT final acceptance and does not close #355/P0-09. Final unified-main audit/rerun remains required.
- **#355:** remains P0-blocking until required merged-head GUI/CLI parity and G-1..G-4 evidence are complete.
- **R1 / D2:** no strong real-time revocation claim for current non-production P0; R1 remains OPEN as a production residual. Before production Verified/Release, multi-tenant or untrusted-writer deployment: atomic authorization boundary, bounded one-time lease/permit, same per-job serialization for revocation and Apply, final authority re-check before Apply/Engine, immutable audit history, quarantine semantics. D2 is not a production waiver.
- **R1 boundary recommendation (M2 technical, not formal approval):** Option A + C in 32-r1-authorization-boundary-decision-request.md: module:jobs owns the single authorization state machine on var/tasks/<job_id>.json; module:gui calls public Jobs services; module:infra runner calls public Jobs CLI (python -m pipeline.jobs execute-s1); module:contract freezes ExecutionAuthorizationV1 schema only. All Task JSON writers must share the same per-job transaction. R1-T16 (concurrent ordinary Task update must not lose Permit/Epoch/Revocation) and R1-T17 (revocation vs final Verifier claim/Release must never yield Verified/Release for a quarantined job).
- **#397 prototype:** Draft, not integrated; 12 tests and branch host suite (2401 passed/6 skipped/23 deselected/123 subtests) are branch evidence only. Review required revisions: complete write loop + parent dir fsync; symlink-safe lock/read; cross-platform lock or documented fail-closed refusal; attempt/epoch/permit lifecycle (R1-T13); enforced bounded lease validity; immutable revocation/authorization event history; single transaction across all Task JSON writes; downstream enforcement/tests for forbid_verified/forbid_release. Do not merge #397 as R1 closure.
- **PR bases:** #395/#396/#397 were refreshed onto current main 536f6736; current-head CI and approvals must be re-checked after refresh; old-head tests/approvals are not inherited. #395 head 44d80fa2; #397 D4/R1 status sync and defect checklist tracked in #397 body.

### 14.11 P0-09-1 stack CI-policy blocker (2026-12-19)

- #393 is merged into the #392 branch (head 58365d0a; test successful). The branch diff spans module:jobs + module:infra + tests and no single module label set passes current CI:
  - module:jobs rejects scripts/ws2d_acceptance.py (infra);
  - module:jobs + module:infra violates exactly-one-module-label;
  - module:integration requires type:test and the explicit allowlist excludes pipeline/jobs/s1_service.py and tests/jobs/test_*.py.
- Recorded in #392 comment 7860892748. Needs M1/CI-governance decision (stack label rule/allowlist, merge order, or split). M2 did not edit workflow/allowlist/CODEOWNERS.
- Lower stack PRs #391/#390/#386/#385/#384 remain red/test-failing from pre-propagation state until the #392 layer lands and they are rerun; those failures are not current-head acceptance evidence.

### 14.12 Validated bottom-up resolution for P0-09-1 stack (2026-12-19, scratch test only)

- Scratch test (no push): from lower-stack head 084fcac6 (#391, containing #384/#385/#386/#390), applying only #393's 3-line scripts/ws2d_acceptance.py fix -> tests/ws2d 10 passed, 1 skipped. Adding #392's jobs-only diff (pipeline/jobs/s1_service.py, tests/jobs/test_execute_approval.py, tests/jobs/test_s1_service.py) -> tests/ws2d + tests/jobs 57 passed, 1 skipped.
- Validated order: (1) land lower stack bottom-up #384 -> #385 -> #386 -> #390 -> #391, each rebased/retargeted onto current main with its own single-module label and current-head approval; (2) separate integration PR for #393's 3-line harness fix onto main as module:integration + type:test (allowlist already covers scripts/ws2d_acceptance.py); (3) rebase #392's jobs-only files onto main + harness fix, module:jobs. No allowlist/CI-policy change needed.
- Recorded in #392 comment 7860969789. Current #392 head 58365d0a (jobs+harness, module:integration/type:fix) must not be merged as-is. M2 has not force-pushed or changed workflow/allowlist/CODEOWNERS; M1 direction on merge order/base retargeting required.

### 14.13 Prepared split Draft PRs for validated bottom-up order (2026-12-19)

- Draft #398 (harness fix): base p0/p0-09-engine-strategy-bytes (084fcac6); head cca76085; only scripts/ws2d_acceptance.py (+3 lines); module:integration + type:test + priority:P0; local tests/ws2d+tests/jobs 56 passed, 1 skipped; CI modules+test success; marked ready for review; no approval/merge.
- Draft #399 (jobs-only split of #392): base #398 branch; head c2353889; only pipeline/jobs/s1_service.py + tests/jobs/test_execute_approval.py + tests/jobs/test_s1_service.py; module:jobs + type:fix + priority:P0; local tests/ws2d+tests/jobs 57 passed, 1 skipped; CI modules+test success; marked ready for review; no approval/merge.
- Intended order: #384 -> #385 -> #386 -> #390 -> #391 bottom-up; then #398; then #399; #392 as-is (58365d0a, jobs+harness) must not be merged as-is and may be superseded/closed by M1. M2 has not force-pushed, changed workflow/allowlist/CODEOWNERS, or requested merge. Recorded in #392 comment 7861019047. Pending M1 confirmation.

### 14.14 Dependency evidence after M1 split authorization (2026-12-19)

- M1 authorized order #384 -> #385 -> #386 -> #390 -> #391 -> #398 -> #399 (comment 7861124009); #392 closed as superseded.
- #384 refreshed onto main 536f6736 (head 0d07c8ac) has modules success but test failure: main pipeline/jobs execute-s1 accepts only {root,job,strategy_artifact}; #384 forwards approval/review_binding_digest/var_root so main rejects (invalid_request); failures in tests/app/test_unified_workspaces, tests/app/test_p0_four_surface_audit, tests/ws2d.
- Scratch checks: main + #386 jobs diff + harness fix -> 66 passed/1 skipped/8 ws2d errors; main + #384 + #386 + harness -> 7 failed/107 passed/1 skipped/7 errors. Fully cumulative tree is green (#398 test green; #399 test green).
- Conclusion: strict bottom-up single-layer green landing is not achievable without a governance-approved coupled landing arrangement or different order; #384 red head was not submitted for approval. Recorded in #384 comment 7861265787 and follow-up comment 7861315475. M2 has not changed workflow/allowlist/CODEOWNERS or merged.

### 14.15 R1 prototype hardening update (2026-12-19, #397 head 915f890a)

- #397 remains Draft/not integrated; R1 OPEN; A+C boundary decision pending.
- Prototype hardening addressed: complete write loop + file/parent-dir fsync; O_NOFOLLOW + store-root symlink refusal; fcntl-unavailable fail-closed lock_unavailable (Windows msvcrt still open); approval_epoch/attempt retry with old-permit invalidation and quarantine supersede/history; check_execution_authorization enforces not_after bounded lease under same lock; authorization_events + execution_authorization_history appended (still in Task JSON); public job_lock exposed.
- Still open: Windows lock implementation/tests; downstream forbid_verified/forbid_release enforcement (R1-T17); all-writer single transaction (R1-T16); app/runner/Jobs integration; production readiness.
- Tests: tests/app/test_atomic_authorization.py 15 passed; ruff OK; module:gui/import checks OK; CI rerun (last observed modules success, test in progress). Not R1 closure.
- Stack status unchanged: M1 authorized split order #384 -> #385 -> #386 -> #390 -> #391 -> #398 -> #399; #384 refreshed head 0d07c8ac failed test because main execute-s1 lacks #386/#390 acceptance; #392 closed as superseded; dependent ordering request pending M1 (comments 7861315475, 7861328246). #398/#399 ready with green CI on cumulative trees.

### 14.16 Protocol-compatibility blocker and formal M1/M3 decision request (2026-12-19)

- Corrective note: sections 14.12 and 14.13 recorded cumulative-stack scratch results; they are NOT proof that the layers are independently mergeable on main. M1's authorized bottom-up order (#384 -> #385 -> #386 -> #390 -> #391 -> #398 -> #399) is suspended pending M1 direction.
- Observed facts: main execute-s1 whitelist is {root, job, strategy_artifact}; #384 (head 0d07c8ac) forwards approval/review_binding_digest/var_root; exact-head CI modules success/test failure. #386 jobs diff alone + harness fix still produced 8 ws2d errors; #384+#386+harness produced 7 failed/7 errors; #398/#399 are green only on cumulative-stack trees. #392 is CLOSED/superseded.
- Formal M1/M3 decision request document: docs/acceptance/p0-final-acceptance-2026-12-18/33-p0-09-integration-blocker-m1-decision-request.md (on #395 branch, head 47f9221e). It consolidates: M1-1 confirm protocol blocker; M1-2 choose Option A (Jobs authoritative Task Store backward-compatible adapter; requires fixed/trusted Task Store binding and var_root trust rules; M2 scratch validation first) or Option B (one-time reviewed exact-scope Integration Bundle with separate governance PR); M1-3 PR dispositions; M1-4/5/6 R1 A+C and R1-T16/T17 ownership; M1-7/8 #355 acceptance plan; M1-9 #383 findings matrix; M1-10 production Verifier signing ownership; M1-11/12 Plan 44 review and blocker record; Gate A-E criteria; non-negotiable red lines.
- M2 continues only research/prototype/scratch work (protocol matrix, trusted Task Store validation, #367-#369 local rehearsal, #397 hardening, Replay no-provider runtime proof, P0-8 attack matrix, Findings Matrix); no main/CI/allowlist/CODEOWNERS changes, no self-approval/merge, no production path, no red-head approval request.
- #384 0d07c8ac is red and must not be approved/merged; #398/#399 remain candidate split work and are not main-independent merge evidence.

### 14.17 P0-09 findings matrix, protocol matrix and Replay PR (2026-12-19)

- P0-09 Findings Matrix and status ledger: docs/acceptance/p0-final-acceptance-2026-12-18/36-p0-09-findings-matrix.md (PR #395 head 9a865ac0). Records P0-09-1/2/3/4 initial problem, current status, exact heads, tests, residual risks, owners, evidence, closure approvers. All four remain OPEN/IN_PROGRESS; PR merge/CI green/hash match/EvidenceBundle presence are not closure.
- Protocol Matrix / Trusted Task Store / Option B file scope: docs/acceptance/p0-final-acceptance-2026-12-18/35-p0-09-1-protocol-matrix-and-option-b-file-scope.md (PR #395 head d8ed5c79).
- Replay P0-09-4: independent PR #400 head 62b16016 (base main 536f6736) adds runtime no-provider proof, frozen binding fail-closed (candidate/original/contract/fixture manifest), read-only/no release-state tests; tests file 7 passed; CI modules+test green; 0 approvals; not merged. #389 prior isolation test remains; research/legacy replay evidence is not production Verified/Release authorization.
- #395 head 9a865ac0 (CI re-triggered); #396 head 273211a5; #397 head 915f890a (Draft, CI green); #400 head 62b16016 (CI green); #398/#399 cumulative green only; #384 0d07c8ac red/unapproved; #392 closed.
- M1/M3 have not yet replied to decision request (comments 7861421659/7861421888/7861422139 and 7861480287/7861480491/7861480699, plus 7861547217). No main/CI/allowlist/CODEOWNERS changes; no approvals/merges; no production claims.

### 14.18 M1/M3 formal decisions and Option A contract migration (2026-12-19)

- M1 formal response recorded at #399 comment 7861555336 and in PR #395 doc 37 (head 040ed7cd):
  - M1-1 CONFIRMED protocol blocker; #384 0d07c8ac rejected for approval/merge.
  - M1-2 Option A APPROVED as primary landing path (scratch first; no main/CI/allowlist/CODEOWNERS changes); Option B not authorized as blanket fallback. Jobs owns canonical Task Store; old 3-field payload compatible by default only with Jobs-side persisted approval validation; var_root omitted or exact canonical root (symlink rejected); caller facts consistency-only; unknown fields rejected; deterministic order schema/unknown fields -> task/approval authorization -> admission/service; unauthenticated old payload returns approval error, not job_not_accepted; unsupported-job job_not_accepted tests must use validly approved fixture and assert no Service call.
  - M1-3 PR dispositions: #384 rejected; #392 closed; #398/#399 candidates to refresh under Option A; old #385/#386/#390/#391 heads unapproved.
  - M1-4/5/6: R1 Option A+C APPROVED; R1-T16/T17 mandatory; R1 OPEN; #397 Draft prototype not completion.
  - M1-7/8: #355 acceptance plan APPROVED (#367 then #368/#369; unified-main four-surface audit; #382 PRE-MERGE not final).
  - M1-9: P0-09-1 M2 under M1 policy; P0-09-2 M3 signing/M2 integration/M1 policy; P0-09-3 M2 evidence integrity/M3 independent; P0-09-4 M2 replay/M3 no-provider check; closure only after merged-main evidence.
  - M1-10: production signing responsibilities confirmed; no production trust root/signing approved; #387 policy baseline only.
  - M1-11/12: Plan 44 accepted as review/execution supplement subject to blocker correction; Gate A-E definitions accepted; all gates OPEN; Release NOT_REQUESTED.
- Option A prototype branch p0/jobs-authoritative-task-adapter head 23faa765 (scratch; based on cumulative c2353889 + main 536f6736) migrated four-surface tests to M1-2 error precedence (approved fixtures for supported execute paths; approval error for unauthenticated unsupported/legacy/analysis_only payloads). Broad targeted suite tests/jobs + tests/runner/test_run_task.py + tests/ws2d + tests/app/test_unified_workspaces.py + tests/app/test_p0_four_surface_audit.py -> 135 passed, 1 skipped, 0 failed.
- Next: prepare refresh/rebased Option A PR plan for #398/#399 under M1 decisions; exact-head CI/approval required; continue #397 R1-T16/T17; #367-#369 local refresh; #400 replay PR review; keep findings matrix current. No self-approval/merge; no main/CI/allowlist/CODEOWNERS change; no production claims.

### 14.19 Option A implementation validation and cross-module test dependency (2026-12-19)

- Option A scratch branch p0/jobs-authoritative-task-adapter head 23faa765: after M1-2 test-contract migration, broad targeted suite tests/jobs + tests/runner/test_run_task.py + tests/ws2d + tests/app/test_unified_workspaces.py + tests/app/test_p0_four_surface_audit.py -> 135 passed, 1 skipped, 0 failed.
- Finding: tests/app/test_p0_four_surface_audit.py must change under M1-2 (approved fixtures; approval errors instead of job_not_accepted/unsupported_intake_mode for unauthenticated old payloads). check_modules reports that file is module:gui while pipeline/jobs and tests/jobs are module:jobs; a single PR touches modules gui,jobs and fails exactly-one-module. M1 direction requested in PR #395 doc 38 (head 6c27887a): narrow reviewed one-time cross-module Option A bundle (exact 5 files) OR GUI owner/#385 coordinated test migration OR other exact mechanism preserving boundaries and green exact-head CI.
- Proposed refresh map: Jobs PR (#399 candidate, module:jobs) with Option A core + tests/jobs; GUI test PR (#385 refresh or new gui test PR) with tests/app/test_p0_four_surface_audit.py; Infra runner PR (#384 refresh, module:infra) coupled/sequenced as M1 directs. #384 0d07c8ac rejected; #392 closed; old heads unapproved.
- No main/CI/allowlist/CODEOWNERS change; no approval/merge; R1 OPEN; production Verified/Release blocked; Release NOT_REQUESTED.

### 14.20 #367-#369 refresh rehearsal and head updates (2026-12-19)

- Pushed refreshed heads under M1-7 direction: #367 c8ca56e7 (base main 536f6736; 4 jobs files; test_outcome_integrity 16 passed); #368 9375262b (base refreshed #367; 7 gui files; verified-outcome CAS + four-surface 33 passed); #369 42d6273f (base refreshed #367; 4 jobs files; outcome-evidence CLI 11 passed). Observed immediately: #367/#368 modules success, tests in progress; #369 CI running; 0 approvals.
- Coordination: #368 changes tests/app/test_p0_four_surface_audit.py, same GUI test file Option A M1-2 error-precedence migration touches; combine and retest when Option A refresh integrates. #382 refresh/final audit pending; #355 P0-blocking. Doc 39 on PR #395 (head 0c031f4c). No main/CI/allowlist/CODEOWNERS change; no approval/merge; production blocked.

### 14.21 Replay cases_sha256 fix, R1 writer inventory and #400/#397 updates (2026-12-19)

- #400 head 0b689b58: _verify_frozen_bindings now checks cases/cases.json sha vs fixture-manifest cases_sha256 before guest and again after guest; negative tests for cases.json tamper, fixture-manifest tamper and during-guest mutation; verdict marks evidence_class=legacy_replay_evidence and claim_status=unverified; tests 9 passed; CI rerun.
- #397 head bae6ab89: parent-dir fsync failure raises persist_uncertain; unconditional quarantine gate; fstat regular-file/FIFO rejection; blocking per-job lock serialization; concurrent revoke/gate test; 22 tests passed. Doc 40 on PR #395 records Task Writer Inventory and R1-A/B/C/D migration plan; all real Task writers and real Verifier/Release wiring remain open; R1 OPEN.
- #367-#369 refreshed heads CI green; 0 reviews/approvals; #382 final merged-head audit pending; #355 P0-blocking.
- M1 decision request posted for Option A GUI test migration ownership (#399 comments 7861784508, #395 7861784723); no reply yet. No main/CI/allowlist/CODEOWNERS change; no approval/merge; production blocked; Release NOT_REQUESTED.

### 14.22 Round 56: replay snapshot, R1 recovery and Option A GUI migration rehearsal (2026-12-19)

- #400 head 816b7bef: immutable FrozenReplaySnapshotV1 (single read per frozen file; hash/parse/execute/record same bytes; staging from snapshot; post-guest source re-hash; changed-during-replay reject); tests 11 passed; M3 review requested.
- #397 head b5b259b8: recovery marker tsk_*.json.recovery; file/dir/cleanup fsync failure -> persist_uncertain; authorization_recovery_required blocks load/authorize/revoke/check/update until explicit recover_authorization() with new revocation epoch/revocation/quarantine; 24 tests passed x3; R1 OPEN.
- Option A GUI test migration rehearsal: migrated four-surface GUI tests pass on old main 536f6736 (20 passed), refreshed #368 9375262b (33 passed), and Option A prototype ce1dd622 new Jobs (20 passed); tests/jobs 54 passed; dual-semantics helper keeps GUI tests valid on old main while Jobs-only tests assert strict approval precedence. M1 GUI ownership decision still pending (comments 7861784508/7861784723).
- #367-#369 exact heads CI green, reviews 0; #382 final merged-head audit pending; #355 P0-blocking. No main/CI/allowlist/CODEOWNERS changes; no approval/merge; production blocked; Release NOT_REQUESTED.

### 14.23 M3 unavailability handoff to M1 (2026-12-19)

- User reports M3 has no computer access for an extended period. All M3-dependent items handed to M1 for direct review/decision or authorized alternate assignment; M2 does not fabricate M3 review/approval/verification and does not take over M3 authority.
- Handoff document: docs/acceptance/p0-final-acceptance-2026-12-18/42-m3-unavailability-handoff-to-m1.md (PR #395 head b39cbe7c).
- Handed items: #400 replay no-provider/snapshot independent review; #367/#368/#369 exact-head reviews and Option A GUI test ownership; R1 A+C verifier quarantine requirements and R1-T17 real Final Claim/Release race interface; P0-09-2 production verifier signing/key custody/canonical payload/verification and D1 trust-root/key lifecycle; P0-09-3 independent verifier-side evidence and unified-main four-surface audit; P0-09-4 no-provider independent check; #355/#367-#369 and Gate A-E independent evidence; #395/#396 docs review.
- M1 requested to: acknowledge M3 unavailability; state which M3 items M1 performs directly vs alternate independent reviewer; decide Option A GUI test ownership; decide #400/#367/#368/#369 dispositions; decide whether P0-09-2 and R1-T17 are held or reassigned; confirm no production Verified/Release or R1 closure without required independent evidence/approval.
- M2 continues only non-M3-authority work: Option A GUI scratch/Jobs-only prep, R1 prototype hardening, #382 audit preparation, findings/plan maintenance, P1/P2 research-only. No main/CI/allowlist/CODEOWNERS change; no approval/merge; all gates/R1/P0 OPEN; Release NOT_REQUESTED.

### 14.24 Round 57: replay guest isolation, R1 epoch/linearization, Jobs-only preparation (2026-12-19)

- #400 head a9c307d4: Guest Runner included in snapshot; guest-private embedded fixture/binary bytes with pre/post guest hash checks; no host-shared staging; /api and chat card label legacy replay/unverified (not product Verified); 14 tests passed; CI rerun.
- #397 head d5ca02d4: minimum_next_approval_epoch recovery monotonicity; lstat marker safety; lock fstat/bounded wait; begin_execution execution_started linearization with revoke race tests; 29 tests passed x5.
- New PR #404 head be55e544 (module:repair): immutable strategy_bytes prerequisite; 13 repair tests passed; base main 536f6736.
- Jobs-only candidate branch p0/option-a-jobs-v1 a81f0fc1 atop #404: tests/jobs 54 passed, module:jobs OK; no PR opened because old main four-surface GUI tests fail 6 until #368 GUI test migration lands. Required order: #368 GUI migration (M1 ownership pending) -> #404 -> Jobs-only PR -> #384 refresh -> reassess #398/#399.
- M3 handoff doc 42 awaiting M1 response; #367-#369 CI green 0 reviews; #382 final merged-head audit pending; #355 P0-blocking. No main/CI/allowlist/CODEOWNERS change; no approval/merge; production blocked; Release NOT_REQUESTED.

### 14.25 Round 58: R1 protected recovery fields, revoke semantics, guest UID isolation and governance status (2026-12-19)

- #397 head 92fd8374: minimum_next_approval_epoch/recovery protected; revoke-before-begin state=revoked/no quarantine/no execution_started; begin-before-revoke quarantined; begin revalidates epoch/bindings/revocation epoch; gate denies revoked; 33 tests x5.
- #400 head 002c76b7: candidate runs as nobody with sudo fail-closed; fixture 0444/0555, out owned nobody; real Lima guest probe validated write/chmod denied and SHA unchanged; full adversarial ELF run needs x86_64 guest; 14 tests.
- M1 consolidated request #399 7862293574 (#368 ownership, order, reviewers, M3 alternates, #398/#399 superseded); #398 marked old-plan (7862293803); Jobs-only branch a81f0fc1 reference only. #404 be55e544 CI green 0 reviews; #367-#369 CI green 0 reviews; #402 M2 review recorded (6421995909), M4 approval pending; #403 waits #402 merge.
- No main/CI/allowlist/CODEOWNERS change; no approval/merge; P0/R1/#355/Gate A-E OPEN; Production Verified/Release blocked; Release NOT_REQUESTED.
