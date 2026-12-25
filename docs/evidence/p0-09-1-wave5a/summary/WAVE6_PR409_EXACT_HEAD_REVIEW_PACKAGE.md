# WAVE6 PR #409 精确 Head 审查包（exact-head review package）

**PR：** https://github.com/leesirleesirlee-star/Binary_Defect_Repairing_Engine/pull/409  
**Head：** 8d4d3244bbbbd768f2e17ec5cea2f4b983f06029  
**Base：** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0（当前 main）  
**状态：** OPEN；mergeable_state=blocked；旧 head 2b151781 的 M4 review 6428923815 为 DISMISSED；当前 head 无有效 review；未合并。  
**Exact-head CI：** test success、modules success（run 50639048064）。  
**性质：** 审查证据包，不是 Review/APPROVED，不沿用旧 approval。

## 1. 文件与改动范围

- 5 个 module:gui 文件（Wave 2 记录：app/workspaces.py、tests/app/test_legacy_scope_display.py、tests/app/test_p0_four_surface_audit.py、tests/app/test_unified_workspaces.py、tests/app/test_verified_outcome_cas_revalidation.py）。
- 只读投影 Jobs 的 legacy_scope：仅 claim.status=verified、integrity.ok=true、精确 legacy_s1_historical_verified_within_p0_scope 时，复制 claim 并显示 bounded label/limitations；不修改原 claim/嵌套 scope；GUI 不计算 eligibility/cutoff/verdict。

## 2. 数据流映射（persisted → Jobs integrity → GUI projection → DOM）

| 层 | 字段/行为 | 证据 |
|---|---|---|
| persisted | OutcomeV2 claim/legacy_scope/verified_scope/limitations；persisted_verification_label/persisted_verified_scope 保留 | 既有样例与 #408 完整性输出 |
| Jobs integrity | outcome_integrity 对 legacy null-capability 合法历史证据返回 legacy_scope；production/cutoff/invalid fail closed | #408 merged；tests/jobs/test_outcome_integrity.py |
| GUI projection | 仅精确 eligible legacy_scope 时复制并设置 legacy_scope/verification_label/scope_label/limitations；源对象不变 | #409 head workspaces.py |
| DOM | 只读 claim 字段与 verified_scope 渲染；非 verified 不显示 verified label；不自行计算 | PR-head tests/app/test_legacy_scope_display.py |

## 3. 测试证据（区分 main / PR-head）

- **PR-head 8d4d3244：** tests/app/test_legacy_scope_display.py **10 passed**（wave5/p0_8_execution/pr409_label_tests.log）；覆盖 eligible、missing legacy_scope、integrity failed、unverified、unknown scope、tampered policy、production mode、expired cutoff、unknown future scope、no-mutation。
- **当前 main：** 45 passed（tests/app/test_p0_four_surface_audit.py、tests/jobs/test_outcome_integrity.py、tests/app/test_legacy_live_route_retired.py、tests/test_p0_gui_legacy_retirement.py）与 P0-5 CAS 13 passed；当前 main 不含 #409 的新投影，不能用 main 45 passed 冒充 #409 已验证。
- Exact-head CI test/modules success（run 50639048064）；CI 不等于 M1 技术审查或 Code Owner 批准。

## 4. 负例矩阵（PR-head）

- eligible legacy → bounded label + not general production VERIFIED + persisted 原值保留；
- missing legacy_scope / integrity failed / unverified / unknown scope / tampered policy / production mode / expired cutoff / unknown future scope → 不获得 bounded label、原 claim 不变；
- 证明 projection 返回 copy，不修改输入 claim/嵌套 scope；GUI 只读 persisted + Jobs integrity，不计算 eligibility/cutoff/verdict。

## 5. 审查请求与边界

- 请求 M1 对当前 head 8d4d3244 做 P0 技术审查，并请求有效 Code Owner APPROVED（D-02 四人池中任意一人；不得沿用旧 head 2b151781 的已 dismissed approval）；M2 不自批、不合并、不关闭 #355。
- #409 不把 legacy 例外升级为 general VERIFIED；G-2/G-4/G-4 cutoff 政策见 WAVE6_G2_G4_POLICY_SYNC.md。
- 本波未新增评论/Review；如 M1 要求可再提交。

**未合并/未批准；旧 review 不继承。**