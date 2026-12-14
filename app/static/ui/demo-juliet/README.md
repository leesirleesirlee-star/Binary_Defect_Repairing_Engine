# Juliet 演示套件：CWE-121 栈缓冲区溢出（fgets 索引越界）

来源：NIST SARD Juliet 1.3（CC0 1.0），CWE121_Stack_Based_Buffer_Overflow__CWE129_fgets_01。
该例已在 B-line 全语料验证中实测通过（guard error_branch 机制，guest 真跑，case oracle verified）。

## 文件
- vuln.elf：原始有缺陷二进制（x86_64 ELF）
- valid.json / poc.txt：正确用例 / 错误用例（输入经 stdin，argv 为空）
- verified/candidate.elf：修复后的候选二进制（实测通过）
- verified/edit-manifest.json：补丁清单（改动字节与边界）
- verified/verdict.json：guest 实测裁决（3 个用例全部 pass）
- verified/case-result.json：该例在 universality 运行中的完整结果（outcome=verified）

## 用 GUI 演示

1. 打开 http://127.0.0.1:8124/welcome（拖放页）
2. 把 vuln.elf 拖入 → 识别为 ELF；把 valid.json + poc.txt 拖入 → 自动分析
3. 冻结栈示例（stack-overflow-01）会全自动跑到 verified；Juliet 二进制目前进入只读分析（未在 GUI 冻结 registry 中）
4. 已实测的 Juliet 结果见 verified/ 目录（候选二进制 + 补丁清单 + 裁决）

## 诚实边界

- verified/ 里的产物来自真实管线（apply 真实改字节，guest 真跑 original+candidate，case oracle 判定），不是手工伪造；
- GUI 目前对 Juliet 二进制只做分析、不写补丁；要在 GUI 里跑出 verified，需要把新管线（含 evolve 机制）接入 GUI 验证路径（开发项）。
