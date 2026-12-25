# WAVE5 P0-8 攻击矩阵 V1 实际执行报告（2026-12-20）

**基准 main：** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0  
**PR heads：** #414 0028c38d52dae7a6b8b07e7df403fbc73a83a519；#409 8d4d3244bbbbd768f2e17ec5cea2f4b983f06029  
**矩阵：** wave4/p0_8_attack_matrix_v1.json（SHA-256 6daa7f4f0d7456b1e1788daf64f1c1b898551e367f8dbd467eb9cda8fc9f7a8e，未覆盖）  
**记录数：** 36；**校验：** 通过（errors=0）  
**状态计数：** PASS=18；PARTIAL=9；REPRODUCED=4；NOT_RUN=5

## 1. 运行记录（真实 commit 绑定）

| run_id | 类型 | commit | 命令/摘要 | 结果 |
|---|---|---|---|---|
| RUN_MAIN_20261220 | merged-main | cd8c2cdcf984 | python3 -m pytest -q -o addopts='' --junitxml=wave5/p0_8_execution/main_p0_8_junit.xml tests/app/test_p0_four_ | 45 passed |
| RUN_PR414_20261220 | pr-head | 0028c38d52da | python3 -m pytest -q -o addopts='' --junitxml=wave5/p0_8_execution/pr414_approval_junit.xml tests/jobs/test_ex | 12 passed |
| RUN_PR409_20261220 | pr-head | 8d4d3244bbbb | python3 -m pytest -q -o addopts='' --junitxml=wave5/p0_8_execution/pr409_label_junit.xml tests/app/test_legacy | 10 passed |
| RUN_RW201_TELEMETRY | local-harness | 0028c38d52da | python3 wave5/rw201_telemetry/rw201_repro.py --repo <wt414> --out wave5/rw201_telemetry --sizes 2,4,8,16,32 -- | 25 rounds / 310 calls; 310 apply_enter/exit; 25/25 duplicate rounds; control exit 2/apply 0 |
| RUN_RW202_BYPASS | local-harness | 0028c38d52da | REPO_ROOT=<wt414> OUT=wave5/rw202 python3 wave4/rw202/rw202_direct_service_repro.py | no Task approval; apply_enter=1; execution completed; claim unverified |
| RUN_GUI02_PROBE | local-probe | cd8c2cdcf984 | TestClient probe of /api/pipeline/live method/auth/body variants | POST unauth/no-CSRF 403; GET 405; POST body variants 410 legacy_live_repair_retired |

## 2. Execution table（36 cases）

| Case | 类别 | 模块 | 结果 | 覆盖层 | 运行/commit | 观测 | 证据 |
|---|---|---|---|---|---|---|---|
| ADM-01 | Admission | jobs,gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ADM-02 | Admission | jobs,gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ADM-03 | Admission | jobs,gui,repair | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-01 | Artifact | jobs,repair | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-02 | Artifact | jobs,repair | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-03 | Artifact | jobs,repair | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-04 | Artifact | jobs,gui | PARTIAL | COMPONENT | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-05 | Artifact | jobs,gui | PARTIAL | COMPONENT | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| ART-06 | Artifact | jobs,gui,repair | PARTIAL | COMPONENT | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| APR-01 | Approval | jobs | PARTIAL | PUBLIC_ENTRY | RUN_PR414_20261220 / 0028c38d52 | PR_HEAD_TEST_['PASSED'] | wave5/p0_8_execution/pr414_approval_tests.log; wave5/p0_8_execution/pr414_approval_junit.xml; wave5/rw201_telemetry/run.log |
| APR-02 | Approval | gui,jobs | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| APR-03 | Approval | jobs | REPRODUCED | PUBLIC_ENTRY | RUN_RW202_BYPASS / 0028c38d52 | DIRECT_SERVICE_BYPASS_APPLIED | wave5/rw202/rw202_bypass_rerun.log |
| APR-04 | Approval | jobs | REPRODUCED | PUBLIC_ENTRY | RUN_RW201_TELEMETRY / 0028c38d52 | CONCURRENT_DUPLICATE_APPLY_REPRODUCED | wave5/rw201_telemetry/run.log; wave5/rw201_recompute_telemetry.json |
| CON-01 | Concurrency | jobs | REPRODUCED | PUBLIC_ENTRY | RUN_RW201_TELEMETRY / 0028c38d52 | CONCURRENT_DUPLICATE_APPLY_REPRODUCED | wave5/rw201_telemetry/run.log; wave5/rw201_recompute_telemetry.json |
| CON-02 | Concurrency | jobs | REPRODUCED | PUBLIC_ENTRY | RUN_RW201_TELEMETRY / 0028c38d52 | CONCURRENT_DUPLICATE_APPLY_REPRODUCED | wave5/rw201_telemetry/run.log; wave5/rw201_recompute_telemetry.json |
| CON-03 | Concurrency | jobs | NOT_RUN | NONE | — / cd8c2cdcf9 | NOT_RUN | — |
| CON-04 | Concurrency | jobs | NOT_RUN | NONE | — / cd8c2cdcf9 | NOT_RUN | — |
| STR-01 | Strategy | jobs,repair | PARTIAL | PUBLIC_ENTRY | RUN_PR414_20261220 / 0028c38d52 | PR_HEAD_TEST_['PASSED', 'PASSED'] | wave5/p0_8_execution/pr414_approval_tests.log; wave5/p0_8_execution/pr414_approval_junit.xml |
| STR-02 | Strategy | jobs,repair | NOT_RUN | NONE | — / cd8c2cdcf9 | NOT_RUN | — |
| ENG-01 | Engine | repair,jobs | NOT_RUN | NONE | — / cd8c2cdcf9 | NOT_PRODUCT_BOUNDARY | — |
| EVI-01 | Evidence | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-02 | Evidence | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-03 | Evidence | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-04 | Evidence | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-05 | Evidence | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-06 | Evidence | jobs,gui,infra | PARTIAL | COMPONENT | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| EVI-07 | Evidence | jobs,gui,infra | PARTIAL | COMPONENT | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-01 | GUI_API_CLI | gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-02 | GUI_API_CLI | gui,infra | PARTIAL | PUBLIC_ENTRY | RUN_GUI02_PROBE / cd8c2cdcf9 | LOCAL_PROBE_RECORDED | wave5/p0_8_execution/gui_02_route_probe.log |
| GUI-03 | GUI_API_CLI | infra,gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-04 | GUI_API_CLI | gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-05 | GUI_API_CLI | gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-06 | GUI_API_CLI | gui | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| GUI-07 | GUI_API_CLI | gui | PARTIAL | PUBLIC_ENTRY | RUN_PR409_20261220 / 8d4d3244bb | PR_HEAD_TESTS_Counter({None: 10}) | wave5/p0_8_execution/pr409_label_tests.log; wave5/p0_8_execution/pr409_label_junit.xml |
| REL-01 | Release_boundary | jobs,gui,infra | PASS | PUBLIC_ENTRY | RUN_MAIN_20261220 / cd8c2cdcf9 | MAIN_TEST_PASSED | wave5/p0_8_execution/main_p0_8_tests.log; wave5/p0_8_execution/main_p0_8_junit.xml |
| REL-02 | Release_boundary | infra,gui,jobs | NOT_RUN | NONE | — / cd8c2cdcf9 | NOT_RUN | — |

## 3. Coverage table（按类别）

| 类别 | PASS | PARTIAL | REPRODUCED | NOT_RUN | 合计 |
|---|---|---|---|---|---|
| Admission | 3 | 0 | 0 | 0 | 3 |
| Approval | 1 | 1 | 2 | 0 | 4 |
| Artifact | 3 | 3 | 0 | 0 | 6 |
| Concurrency | 0 | 0 | 2 | 2 | 4 |
| Engine | 0 | 0 | 0 | 1 | 1 |
| Evidence | 5 | 2 | 0 | 0 | 7 |
| GUI_API_CLI | 5 | 2 | 0 | 0 | 7 |
| Release_boundary | 1 | 0 | 0 | 1 | 2 |
| Strategy | 0 | 1 | 0 | 1 | 2 |

**M1/Owner 模块覆盖：** 本报告只执行 M2 可写模块 jobs/gui/repair/infra 的现有测试与本地 harness；fixture/guest/verify/analysis/ai 由 M1/M4 负责，不计入 M2 PASS 分子。

## 4. Residual table（不纳入 M2 PASS 分子）

| 项 | 说明 |
|---|---|
| R-W2-01（APR-04/CON-01/CON-02） | REPRODUCED：25 轮/310 次全部进入 Apply；未修复，等待 M1 状态机决策 |
| R-W2-02（APR-03） | REPRODUCED：无 approval 直接 service 调用仍发生 Apply；等待 M1 A+C 决策 |
| CON-03/CON-04 | NOT_RUN：需 M1 状态机/崩溃恢复实现后执行崩溃注入 |
| STR-02 | NOT_RUN：缺跨 Strategy SHA 专用测试；已列入 test proposal |
| ENG-01 | NOT_PRODUCT_BOUNDARY：研究/legacy 直调不作为产品门禁；不得当作保护证据 |
| GUI-02 | PARTIAL：本地 TestClient 探查有记录但无独立自动化测试 |
| GUI-07 | PARTIAL：仅 #409 PR head 10 passed；main 未含 legacy bounded 投影 |
| APR-01/STR-01 | PARTIAL：仅 #414 PR head 12 passed；main 无 execution approval gate |
| PASS 18 项 | 仅表示当前 main 的既有 public-entry 测试通过；不等于 P0/Gate/P0-8 整体验收 |
| P0-8 整体 | 本报告是 V1 实际执行记录，不宣称 Gate/P0 通过 |

## 5. 测试提案（未修改任何测试代码）

见 WAVE5_P0_8_TEST_PROPOSALS.md；未运行/部分覆盖的 case 需按模块拆分为 module:jobs/gui/repair/infra 单模块测试 PR，并由 M1 决定后才实施。

**边界：** 未修改产品/测试代码；未合并/批准；失败/skip 未过滤（本轮 0 failed/0 skipped）；PR-head 证据未冒充 merged-main。
