# P0-09-1 Wave 5A 证据包（R-W2-01 / R-W2-02）

**性质：** 证据归档与独立复算入口；不是产品代码、不是 Review/APPROVED、不改变任何 P0/Gate/Stage 0/T0-07/Release 状态。  
**归档时间：** 2026-12-20  
**基准 main：** cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0  
**被测 PR head：** #414 0028c38d52dae7a6b8b07e7df403fbc73a83a519；#409 8d4d3244bbbbd768f2e17ec5cea2f4b983f06029
**证据快照提交（evidence_snapshot_commit）：** 2b97fdd76115cdcef1b13de45a00cca31d850907（引入 112 个内容文件的 PR #417 初始证据提交；不是最终 PR head）
**最终 PR head：** 不在 manifest 内自引用；由 GitHub PR #417 元数据与外部审计记录绑定

## 为什么有这个证据包

Wave 5A 的 R-W2-01/R-W2-02 证据此前只保存在本地工作区，M1/独立复核方无法直接取得原始文件。本目录把 Wave 5A 原始 telemetry、复算脚本、摘要、P0-8 执行记录与 T0-07 核验结果按分层归档并附 SHA-256 manifest，供独立复算与审查。

**重要结论不变（归档时 2026-12-20 结论）：** R-W2-01 已复现未修复（25 轮/310 次调用，310 次进入 Apply，25/25 轮重复 Apply）；R-W2-02 已复现未修复（无 approval 直接调用 service 仍 Apply）。#414（原始 head 0028c38d）仅覆盖 public CLI approval 边界；M1 的 D1–D7 决策在归档时仍未回答（后续 M1 决策与 2026-12-25 当前状态见 summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-25.md；2026-12-24 mapping 保留为历史）；Wave 6B/6C 运行时代码保持 BLOCKED。

## 分层结构

- raw/telemetry/：Wave 5 全事件遥测 35 轮原始 apply-events.jsonl（310 attempts / 1860 events）、rw201_results.json、control、run.log、完整性负例结果。
- raw/legacy_recompute/：Wave 3/4 原始 310 次结果与 JSONL（用于独立复算 150+160、20/20+5/5 重复轮）及复算摘要。
- raw/p0_8_execution/：36-case 执行记录（18 PASS / 9 PARTIAL / 4 REPRODUCED / 5 NOT_RUN）、三表报告、测试提案、main/#414/#409 JUnit/日志、GUI-02 探查、P0-5 CAS 13 passed、legacy facade 44 passed/2 skipped 日志。
- raw/t0_07/：T0-07 加强核验 JSON/报告、参数化复算结果、原始/候选 provenance JSON、p2/p6/p12 等渲染图；**不包含 PDF 二进制**（原件与候选在本地只读保存，按 manifest/脚本复算）。
- summary/：M1 交叉核对、一页决策书、决策索引、P0-8 残余映射、G-2/G-4 语义同步、#409 审查包、#415 变更清单、T0-07 独立复核包、P0-1/P0-3 replay 协议、Wave 5 决策包/transition table/C01–C20/调用图、2026-12-23e/2026-12-24/2026-12-25 current-state mapping。
- scripts/：只读复算脚本（rw201_recompute.py、rw201_integrity_tests.py、t0_07_verify_reference.py）。仓库版 rw201_recompute.py 仅增加相对 log 路径 fallback，逻辑与 Wave 5 一致。telemetry repro/wrapper 归档为 .py.example（避免在 module:infra docs 中静态 import pipeline/tests）；从 raw/ 复算不需要运行它们。
- manifest.json（revision 4）：files[] 只列 114 个内容文件，按相对 POSIX 路径字典序，不含 manifest.json 与 SHA256SUMS；SHA256SUMS：114 个内容文件 + 最终 manifest.json 共 115 项，按字典序，不含自身。REPRODUCE.md 记录复算与校验步骤。

## 独立复算快速入口

~~~
python3 scripts/rw201_recompute.py --root raw/telemetry --out /tmp/recomputed-telemetry.json
~~~

详细命令与预期值见 REPRODUCE.md；脚本会写输出文件，请复制到 /tmp 后运行。

## Manifest v2 与覆盖规则（Wave 6C-0 修正）

- 本证据包最初在 PR #417 提交 2b97fdd 归档；Wave 6B 审计发现 manifest.files 把 manifest 自身列入且记录写入前 bytes/SHA（D-417-01），并导致 113/114 覆盖口径不一致（D-417-02）。Wave 6C-0 仅重建 manifest 与 SHA256SUMS，未改动任何内容文件。
- manifest.files（revision 4）：**114 个内容文件**，不含 manifest.json、不含 SHA256SUMS；无重复/绝对/.. 路径；按 path 字典序。
- SHA256SUMS（revision 4）：**115 项** = 114 个内容文件 + 最终 manifest.json；不含 SHA256SUMS 自身；按 path 字典序；对 manifest.json 的摘要为最终 manifest bytes 的 SHA-256。
- evidence_snapshot_commit = 2b97fdd76115cdcef1b13de45a00cca31d850907（内容快照提交）；manifest 不包含最终 PR head；外部审计记录必须记录 PR number、base SHA、head SHA、CI run ID、manifest SHA、SHA256SUMS SHA 与 evidence_snapshot_commit。
- 旧 manifest（v1，实际 SHA-256 5c5c3ab001e52ae98134ba8da4344b930c260feabc4aae173cd976d9e5402eeb）由 revision 3 manifest 的 supersedes_manifest_sha256 记录；110 个非文档内容文件与 2b97fdd 逐字节相同；README.md 与 REPRODUCE.md 仅补充 manifest v2 覆盖规则与 evidence_snapshot_commit 语义；raw 证据文件未变。当前 114 个内容文件的 bytes/SHA 以本 manifest revision 4 为准；revision 3 的 113 个内容文件全部保留，其中 111 个逐字节相同（含全部 raw 文件与 2026-12-23e mapping），仅 README.md 与 REPRODUCE.md 为 revision 4 索引更新。
- 未变限制：PDF 二进制仍不在 PR；T0-07 仍 PARTIAL / NOT ACCEPTED；Stage 0 仍 BLOCKED；R-W2-01/02 未修复；M1 D1–D7 在归档时（2026-12-20）待答复（M1 决策与 2026-12-24 当前状态见 summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md）；M2 复算不等于 M1 独立验收；本归档不声称 clean-main 验收或 P0-8 验收。

## 已知限制 / 不作为

- 本证据包只归档 Wave 5A 本地实测，不替代 M1/独立方在独立环境复算；本地通过不构成独立验收。
- T0-07 仍 PARTIAL / NOT ACCEPTED，候选 PDF 未替换/未上传/未获独立确认；本包不提交 PDF 二进制，不宣称独立验收。
- P0-8 的 18 个非 PASS（9 PARTIAL/4 REPRODUCED/5 NOT_RUN）保持原状；REPRODUCED 不是 PASS，PR-head 结果不是 merged-main。
- raw JSON 中保留本地路径（/Users/...、/private/tmp/...）以便追溯；未包含凭据/token/私钥；详见 manifest.excluded。
- 本包未修改任何产品代码/测试/schema；未合并/未批准；不改变 P0/Gate/Stage 0/T0-07/Release/D-01A-EX-01/G-2/G-4/P0-4。
- 归档时（2026-12-20）M1 七个决策问题（D1–D7）待回答，证据见 summary/WAVE6_M1_DECISION_ONE_PAGER.md 与 WAVE6_M1_DECISION_CROSSCHECK.md；M1 后续决策（D1–D7 #455 comment 7999667354；snapshot #448 comment 7999704790）与 2026-12-24 当前状态见 summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md，本归档不因此声称 M1 批准或 clean-main 验收。

## Revision 3 (2026-12-23e) current-state mapping

- Adds summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-23e.md and updates README/REPRODUCE; manifest.files now lists 113 content files and SHA256SUMS has 114 entries (113 content + manifest.json). Raw evidence and historical v2 correction details are preserved.
- Historical Wave 5A base remains cd8c2cd; current-state mapping is not clean-main acceptance or P0-8 acceptance.

## Revision 4 (2026-12-24) current-state mapping

- Adds summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md (live main 4263e242; merged #415 be5dca2, #419 2fd475d4 D-03-EX-02, #423 4263e242 D-03-EX-03; pending #414 5db5ab71, #448 1943914c [stack parent #447 1566840d], #461 f9c4f7a7, each exact CI success with 0 review; M1 decisions D1–D7 #455 comment 7999667354 and snapshot #448 comment 7999704790; #417/#455/#420 in progress; #460/#462 rebase in progress; Replay #429–#437 redesign in progress; #445–#453 pending snapshot review/reconciliation; #454 capture blocked; #354 OPEN; ADR-0019 not effective; R1/#395 separate; D-03 temporary active; P0 Gate A–E not passed) and updates README/REPRODUCE; manifest.files now lists 114 content files and SHA256SUMS has 115 entries (114 content + manifest.json). Raw evidence, old mapping files and historical source SHAs/run IDs are unchanged.
- Historical Wave 5A base remains cd8c2cd and old evidence was generated on cd8c2cd/original PR heads, not on current main 4263e242. Current-state mapping is not clean-main acceptance or P0-8 acceptance.

## Revision 5 (2026-12-25) current-state mapping

- Adds summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-25.md (live main dd6bc071; merged #409/#415/#419/#423/#460/#414/#461 verified as main ancestors; #354 CLOSED by M1 2026-12-24T14:15:13Z; pending #417/#455/#420/#416/#467/#454/#468/#463/#464/#465/#342 and Batch2A 13 (#445–#453, #469–#472) heads/base/CI/0 formal reviews; #445–#453 chain OK; review comments vs formal reviews; archive recompute/integrity/T0-07 availability checks; 81 open PRs at cutoff vs 77 brief because #473–#476 opened after brief); updates README/REPRODUCE/manifest/SHA index and adds shared scripts/audit/__init__.py exact content.
- Root manifest revision 5 lists 115 content files; SHA256SUMS has 116 entries (115 content + manifest.json). Raw evidence (87 files), old mappings (2026-12-23e/2026-12-24), the 2026-12-24 increment and historical source SHAs/run IDs remain unchanged. Revision 4 manifest/SHA remain historical and recorded in the increment manifest.
- Historical Wave 5A base remains cd8c2cd and old evidence is not regenerated on current main dd6bc071; current-state mapping is not clean-main/P0-8/P0-09/Gate/M1 acceptance.
