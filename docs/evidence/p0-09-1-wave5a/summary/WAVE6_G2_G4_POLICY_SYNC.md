# WAVE6 G-2 / G-4 政策语义同步记录

**依据：** 既有 M1 决策/Stage 0 证据（G-2 DEFERRED_WITH_RESIDUAL；G-4 仅 strict legacy S1 historical bounded exception，截止 2026-12-31 23:59:59 SGT）与 Wave 5A 审计。  
**性质：** 只读语义同步；不修改政策、不创建 acceptance schema/event、不扩大或关闭例外。

## 1. G-2（Oracle expiry / revocation）

- 当前非生产 P0 范围：**DEFERRED_WITH_RESIDUAL，不是 PASS**。
- 事实：OracleProfileV1 无 valid_until/expires/expiry 字段；GUI/CLI/Jobs 必须显示真实不可用/未实现状态，不推断 expiry、不补签 issuer。
- 影响面：#355 四表面审计的 expired Oracle 场景只能显示 deferred/unavailable（不可伪造 expired 状态）；#409 bounded legacy 展示不能因此升级为 general VERIFIED；P0-8/Gate 的 G-2 项保持 residual，不进入 PASS 分子。
- 生产前需求（仅草案）：OracleProfileV2 issuer/issued_at/valid_until/revocation semantics，service/verifier/GUI/CLI 同源 fail-closed；M1 决定前不实现 production Oracle lifecycle。

## 2. G-4（legacy null-capability）

- 当前严格范围：仅真实 legacy S1 mapped verified 历史记录，且来源/hash binding 可信；非 legacy、runtime mitigation null、来源缺失/篡改、生产路径均拒绝。
- **截止：2026-12-31 23:59:59 SGT** 或正式 P0 acceptance 更早者；cutoff 未放宽。
- legacy_scope=legacy_s1_historical_verified_within_p0_scope 仅在显示层限定，不提升为 general verified/production capability；GUI 不复制第二套 G-4 判定逻辑，只读 Jobs integrity 结果。
- 现有 #408 输出 legacy_policy/legacy_scope 与 #409 当前 head 的只读投影必须保持；#409 旧 M4 approval 已 DISMISSED，不能沿用；#409 合并前相关测试仅 PR-head evidence。
- 正式 P0AcceptanceEvent 仍 PREPARE_ONLY，M1 决定 authority/storage 前不创建 schema/事件/写入 API；G-4 关闭需 M1/Owner 正式接受，M2 不自行签署。

## 3. 对 #355 / audit / acceptance 文档的同步要求

- #355 audit/acceptance 文档把 G-2 标为 DEFERRED_WITH_RESIDUAL、G-4 标为 strict legacy historical exception（含 cutoff）；不得写 PASS/COMPLETE。
- 四表面/GUI 负例：缺时间、naive/未知时区、clock rollback、cutoff 前后、event replay、duplicate event id、unauthorized actor、event main/scope/hash mismatch、event replaced/deleted 等（其中 acceptance event 类为提案测试，未实施）。
- P0-5 canonical field map 与 P0-8 residual 表引用同一语义；G-2/G-4 残余不纳入 M2 PASS 分子，也不因 Wave 6 证据归档改变。
- 若后续 M1 变更政策：需新的决策记录/日期/版本，M2 按新记录更新；本文件不预设变更。

**状态不变：** G-2 DEFERRED_WITH_RESIDUAL；G-4 strict legacy S1 historical bounded exception；P0-4 residual；D-01A-EX-01 永久缺口；未创建事件/未改代码。