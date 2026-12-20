# WAVE6 T0-07 独立复核包与可复现脚本说明

**状态不变：** T0-07 = PARTIAL / NOT ACCEPTED；Stage 0 = BLOCKED；候选 PDF 未替换、未上传、未获独立确认。本文件提供独立方可复算的步骤与预期值，不代替独立验收。

## 1. 输入（本地只读；不随证据 PR 提交 PDF 二进制）

- source-dir：包含 V3.0.2 五份原件与 provenance 引用 16 个物理文件的目录（本地：/Users/huageorge/Desktop）。
- candidate-dir：包含候选台账 PDF 与候选 provenance 的目录（本地：BDRE_Stage0_执行准备包_2026-12-19/raw/t007_v302_fix_candidate）。
- 文件清单与 SHA-256 见 wave5/t0_07_v5_results.json、wave6/summary/t0_07_reference_results.json；证据包附带 manifest（不附 PDF）。

## 2. 一键复算命令

  python3 t0_07_verify_reference.py --source-dir <dir> --candidate-dir <dir> --out <out.json>

脚本只读输入、计算 SHA/bytes，使用 PyMuPDF (fitz) 抽取所有页双人执行任务台账版本行，比较候选/原始；脚本源码见 wave6/summary/t0_07_verify_reference.py（随证据包发布，参数化路径）。

## 3. 本轮复算实测（wave6/summary/t0_07_reference_results.json）

- 五份原件 SHA 5/5 匹配：主 PDF bcb0197a…（148 页/266 书签）、主源 247c9329…、台账 PDF c9464ac4…（12 页/12 书签）、台账源 5908c339…、provenance 73cecb59…。
- provenance：14 条目 / 16 物理文件 / 16 matches / all_match=true（本地）；版本链文件均存在匹配。
- 候选 PDF：1984503 bytes、SHA a28f4794…（匹配预期）、12 页/12 书签、pages_with_v301=[]、pages_with_v302=[2..12]；p6 渲染目视确认（Wave 5 证据图，原件与候选对照）。
- 候选 provenance：11469 bytes、SHA 76ded0e3…；14 条目/16 物理文件；旧台账 hash 0 次、新台账 hash 2 次、旧 provenance hash 0 次、旧主 PDF hash 2 次（主件未变更）。
- 原台账 PDF p2–p12 仍检出 V3.0.1 页脚（原件缺陷未修复）；候选中 p2–p12 全部 V3.0.2。

## 4. 独立复核步骤（M1/Owner 或独立主体）

1. 用独立环境（不同主机/venv/工具版本）下载/取得原件与候选取证副本，记录工具版本（Python/PyMuPDF）与命令。
2. 运行上述脚本复算并对照全部 SHA/size/pages/bookmarks/页脚结果；对差异记录 MISMATCH，不修改原件。
3. 额外进行 8-10 项人工/渲染检查：p1/p2/p6/p12/末页与主 PDF p1/p148 渲染抽查、字体/嵌入/metadata、全量源↔PDF 文字/表格/章节/附录一致性、provenance 16 文件 canonical path/时间/identity。
4. 独立确认候选 provenance 的旧主 PDF hash 2 次是否属于未变主件（预期），旧台账/旧 provenance hash 不再作为 current reference；检查重复 logical entry、dangling、循环。
5. 核验 V3.0→V3.0.1→V3.0.2 版本链、两份复核报告、T0-07 report；R-04/R-09/R-10/R-07 由独立主体确认。
6. 将独立结果写入 acceptance record（exact SHA/size/pages/bookmarks），由 M1/Owner 决定 candidate 是否替换/上传；替换前保持原件不变；T0-08 不在未签署前写作 COMPLETE。

## 5. NOT_VERIFIED / 边界

- 不宣称独立验收已完成；不提交 PDF 二进制到仓库；不修改原件；不把本地复算当 M1/Owner 接受；不签署 T0-08；不改变 Stage 0/T0-07 状态。
- 若独立环境结果与本地不一致，保留两方结果并标 MISMATCH，按 T0-07 规则不通过。