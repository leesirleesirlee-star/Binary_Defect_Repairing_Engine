# WAVE5 T0-07 加强机械核验报告（本地副本核验，2026-12-20）

**性质：** 对只读副本的本地机械核验；证据分类 MEASURED / INFERRED / NOT_VERIFIED / MISMATCH。不构成 ChatGPT/M1 独立验收，不宣布 T0-07 通过。**T0-07 保持 PARTIAL / NOT ACCEPTED；Stage 0 保持 BLOCKED。**

## 1. 工作区与原件

- 将 V3.0.2 五份原件、provenance 引用的 16 个物理文件、V3.0.1 provenance、两份复核报告、候选 PDF 与候选 provenance 复制到 wave5/t0_07_workspace/；只对副本读取核验，未修改 Desktop 原件（脚本不打开原文件写模式）。
- 五份 V3.0.2 原件副本 SHA-256/字节均与封面单申报值匹配（5/5 MEASURED_MATCH）：主 PDF 15682240 bytes / bcb0197a…、主源 897995 / 247c9329…、台账 PDF 1984496 / c9464ac4…、台账源 56804 / 5908c339…、provenance 11441 / 73cecb59…。
- 主 PDF 148 页 / 266 书签；台账 PDF 12 页 / 12 书签（MEASURED）。

## 2. 原始台账缺陷（MEASURED）

- 全页页眉/页脚文本抽取：原台账 PDF 第 2–12 页检测到 V3.0.1 版本行（第 2–3 页同时有 V3.0.2 标题/版本行；第 4–12 页页脚为 V3.0.1）。
- 渲染抽查：第 6 页原文件左上页眉为 BDRE · V3.0.1，底部署名为 V3.0.2-TWO-PERSON；候选文件同页左上页眉与底部署名均为 V3.0.2。视觉抽查确认原缺陷仍在、候选已修正页眉（本地观察，非独立验收）。
- 抽取/渲染图保存于 wave5/t0_07_workspace/renders/；原件未被修改。

## 3. provenance 闭环（16 physical files）

- 原 provenance：schema_version=2；14 条目 / 16 物理文件；16/16 在副本中存在且 SHA-256/字节匹配（MEASURED_MATCH 16、MISMATCH 0、MISSING 0）；无重复物理文件；provenance 自身不自引用。
- 版本链 V3.0 → V3.0.1 → V3.0.2 的主 PDF/源、台账 PDF/源与三份 provenance 均在副本中存在，hash 与 provenance 引用匹配（MEASURED）。
- 限制：本地副本匹配不等于上传状态/独立复核；V3.0.1 provenance 独立验收状态仍未证明。

## 4. 候选文件（仅本地；未替换/未上传/未获独立确认）

- 候选台账 PDF：1984503 bytes；SHA-256 a28f47948c23d05978ed2a534a388363c51dcedf1eca1bd2fae01af75644bd5f；12 页 / 12 书签；第 2–12 页页眉/页脚全部为 V3.0.2，未检出 V3.0.1（MEASURED；页 6 渲染目视确认）。
- 候选 provenance：11469 bytes；14 条目 / 16 物理文件；16/16 引用文件在副本中匹配（含候选 PDF 新 hash a28f…2 次、主 PDF 原 hash bcb…仍 2 次[主件未变更]、旧台账 hash c946… 0 次、旧 provenance hash 73ce… 0 次）；无重复物理文件/dangling（MEASURED）。
- 候选是否替换原件、是否上传、是否被独立验收：NOT_VERIFIED / 待 owner/M1 决定；候选不得当作已修复原件。

## 5. 仍未验证（NOT_VERIFIED）

- ChatGPT/M1 独立复核、上传后 hash/页数/书签核验；全量源文件↔PDF 文字/表格/章节/附录逐项一致性；R-04 实时 GitHub 对照、R-09 参考文献、R-10 双门审批、R-07 残留措辞独立确认。
- 工具：PyMuPDF (fitz) 文本抽取/渲染 + Python sha256；环境 macOS 13.5 arm64；脚本与完整结果见 wave5/t0_07_enhanced_verify.py、t0_07_v5_results.json。

**最终状态：T0-07 PARTIAL / NOT ACCEPTED；Stage 0 BLOCKED；16 文件本地闭环匹配但独立验收未完成；未替换/上传/修改原件；T0-08 仅草稿未签署。**
