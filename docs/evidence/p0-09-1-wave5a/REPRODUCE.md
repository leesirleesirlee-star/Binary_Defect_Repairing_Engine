# REPRODUCE — Wave 5A 证据复算步骤

**原则：** 只读原始文件；将脚本复制到临时目录执行；不要修改 raw/ 下文件。  
**环境：** Python 3.11+；PyMuPDF (fitz) 用于 T0-07 PDF 检查（无 fitz 时 T0-07 应标 NOT_VERIFIED）。  
**预期（Wave 5A 已报告）：** 25 轮/310 calls；310 唯一 attempt_id；1860 唯一 event_id；310 apply_enter/apply_exit；25/25 重复 Apply；control exit 2/apply 0；legacy 20 轮/150 + 5 轮/160，20/20+5/5 重复；6 类完整性负例全部检出；P0-8 18/9/4/5；T0-07 五原件 5/5、16/16、原 p2–p12 V3.0.1、候选 p2–p12 V3.0.2、候选 SHA a28f4794…。

## 1. R-W2-01 新遥测复算

~~~
rm -rf /tmp/wave5a-repro && mkdir -p /tmp/wave5a-repro && cp -R scripts raw /tmp/wave5a-repro/
cd /tmp/wave5a-repro
python3 scripts/rw201_recompute.py --root raw/telemetry --out /tmp/wave5a-telemetry.json
~~~

预期：status=OK、problems=[]、rounds=25、process_calls=310、unique_attempt_ids=310、unique_event_ids=1860、apply_enter_total=310、apply_exit_total=310、duplicate_apply_round_count=25；control return_code=2、apply_enter=0、events=2。

## 2. R-W2-01 legacy 310 次复算

raw/legacy_recompute 中 original/ext 两套日志分别使用对应 results；按如下准备目录：

~~~
mkdir -p /tmp/wave5a-legacy150 /tmp/wave5a-legacy160
cp -R raw/legacy_recompute/original_logs /tmp/wave5a-legacy150/rw201_logs
cp raw/legacy_recompute/rw201_results_original.json /tmp/wave5a-legacy150/rw201_results.json
cp -R raw/legacy_recompute/ext_logs /tmp/wave5a-legacy160/rw201_logs
cp raw/legacy_recompute/rw201_results_ext.json /tmp/wave5a-legacy160/rw201_results.json
python3 scripts/rw201_recompute.py --root /tmp/wave5a-legacy150 --out /tmp/wave5a-legacy150.json --legacy-schema
python3 scripts/rw201_recompute.py --root /tmp/wave5a-legacy160 --out /tmp/wave5a-legacy160.json --legacy-schema
~~~

预期：150（20 轮，apply 150/150，20 重复轮）；160（5 轮，apply 160/160，5 重复轮）；control 旧 wrapper 无事件文件（missing_event_file 记录，不作为 PASS）。

## 3. 完整性负例

~~~
cp scripts/rw201_integrity_tests.py scripts/rw201_recompute.py /tmp/wave5a-repro/
cd /tmp/wave5a-repro && python3 rw201_integrity_tests.py
~~~

预期：all_negative_detected=true、baseline_clean=true；6 类（missing_event、duplicate_event_id、time_reversal、missing_attempt_id、count_mismatch、truncated_log）全部 detected=true。

## 4. P0-8 记录校验

- raw/p0_8_execution/p0_8_execution_records_v1.json 的 validation.ok=true、counts={PASS:18, PARTIAL:9, REPRODUCED:4, NOT_RUN:5}；对照日志：main 45 passed、#414 12 passed、#409 10 passed、P0-5 13 passed、legacy 44 passed/2 skipped。
- 如需重跑：在干净 main（cd8c2cdc）运行 tests/app/test_p0_four_surface_audit.py、tests/jobs/test_outcome_integrity.py、tests/app/test_legacy_live_route_retired.py、tests/test_p0_gui_legacy_retirement.py；#414 head 运行 tests/jobs/test_execute_approval.py；#409 head 运行 tests/app/test_legacy_scope_display.py。PR-head 结果不冒充 main。上述为 Wave 5A 历史基准 cd8c2cdc 的复现步骤，不代表在 2026-12-24 当前 main 4263e242 上重跑；当前状态见 summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md。

## 5. T0-07 复算

将 scripts/t0_07_verify_reference.py 复制到临时目录；准备本地只读 source-dir（V3.0.2 五原件+16 referenced files）与 candidate-dir（候选 PDF/provenance），执行：

~~~
python3 t0_07_verify_reference.py --source-dir <dir> --candidate-dir <dir> --out /tmp/t0_07.json
~~~

预期：originals_sha_match=true；provenance entries=14/physical=16/matches=16/all_match=true；candidate PDF 1984503 bytes、SHA a28f47948c23d05978ed2a534a388363c51dcedf1eca1bd2fae01af75644bd5f、pages=12、toc_entries=12、pages_with_v301=[]、pages_with_v302=2..12；candidate provenance bytes=11469、SHA 76ded0e33cff31fb9771e9508481fce21684ede74ede831859dc4d6c523e82ee、old ledger hash 0、new 2、old provenance hash 0、old main hash 2。原件台账 p2–p12 仍 V3.0.1（见 T0-07 report）。

## 6. 证据哈希校验

~~~
shasum -a 256 -c SHA256SUMS   # macOS; Linux 可用 sha256sum -c SHA256SUMS
~~~

在证据包根目录执行；SHA256SUMS 列出 115 个内容文件 + 最终 manifest.json（共 116 项），不含自身。manifest.json（revision 5）的 files[] 只列 115 个内容文件，不含 manifest.json/SHA256SUMS；evidence_snapshot_commit=2b97fdd76115cdcef1b13de45a00cca31d850907 是内容快照提交，最终 PR head 由 GitHub 元数据与外部审计记录绑定，不在 manifest 内自引用。

## 7. 不应错误推断的内容

- 本证据不证明 R-W2-01/02 已修复；不构成 M1 批准/Code Owner approval/Gate 通过；不把 PR-head 测试当 main acceptance；不把 T0-07 本地复算当独立验收或候选已接受；不把 2026-12-25 当前 main dd6bc071（或历史 2026-12-24 main 4263e242）的合并状态当作 Wave 5A 旧证据的重新生成或 clean-main/P0-8 验收。

## Revision 3 (2026-12-23e)

Adds the dated current-state mapping file and index updates; 113 content files, 114 SHA256SUMS entries; raw evidence unchanged.

## Revision 4 (2026-12-24)

Adds summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-24.md (current-state mapping for live main 4263e242; historical Wave 5A base remains cd8c2cd and old evidence is not re-generated on new main); 114 content files, 115 SHA256SUMS entries; raw evidence, old mapping files and historical hashes unchanged; current-state mapping is not clean-main acceptance or P0-8 acceptance.

## Revision 5 (2026-12-25)

Adds summary/WAVE6_ARCHIVE_CURRENT_STATE_2026-12-25.md (current-state mapping for live main dd6bc071; historical Wave 5A base remains cd8c2cd and old evidence is not re-generated on new main); 115 content files, 116 SHA256SUMS entries; raw evidence, old mapping files and historical hashes unchanged; current-state mapping is not clean-main/P0-8/P0-09/Gate/M1 acceptance. Root archive recompute/integrity checks were re-run read-only from a /tmp copy and passed (telemetry 25/310/1860/25 duplicate rounds; legacy 150/160; 7/7 integrity cases detected; P0-8 records validation.ok=true); T0-07 PDF binaries remain intentionally excluded from the archive, so full T0-07 PDF re-verification is not available from repo bytes alone (historical NOT_VERIFIED/PARTIAL, not accepted).
