import json
import pathlib

# ruff: noqa: E501

root = pathlib.Path("/tmp/bline-wt/benchmark/b-line/cases")
manifest = json.loads((root / "manifest.json").read_text())
lines = [
    "# B-line Juliet cases - final list (2026-12-13)",
    "",
    "Generated from cases/manifest.json by cases/_build/final_list.py.",
    "",
    "Supported cases were recompiled from the full Juliet 1.3 tree (targeted re-selection,",
    "Lead decision C) and guest-calibrated; unsupported cases are hardcoded Juliet variants",
    "that cannot express a valid case under the argv/stdin/env model.",
    "",
    "## Supported (" + str(manifest["counts"]["supported"]) + ")",
    "",
    "| case_id | class | Juliet source | channel | binary sha256 |",
    "|---|---|---|---|---|",
]
for record in manifest["records"]:
    if record["status"] != "supported":
        continue
    lines.append(
        "| "
        + record["case_id"]
        + " | "
        + record["defect_class"]
        + " | "
        + record["juliet_source_rel"]
        + " | "
        + str(record["parameterization"])
        + " | "
        + record["vuln_elf_sha256"]
        + " |"
    )
lines += [
    "",
    "## Unsupported (" + str(manifest["counts"]["unsupported"]) + ")",
    "",
    "Structural reason: Juliet 1.3 hardcoded variant - bad() uses compile-time constants and",
    "main() runs good() then bad() unconditionally; no argv/stdin/env channel selects or",
    "suppresses the bad branch, so a CaseSetV1 valid case cannot be constructed honestly.",
    "",
    "| case_id | class | Juliet source | binary sha256 |",
    "|---|---|---|---|",
]
for record in manifest["records"]:
    if record["status"] != "unsupported":
        continue
    lines.append(
        "| "
        + record["case_id"]
        + " | "
        + record["defect_class"]
        + " | "
        + record["juliet_source_rel"]
        + " | "
        + record["vuln_elf_sha256"]
        + " |"
    )
(root / "FINAL-LIST.md").write_text(chr(10).join(lines) + chr(10))
print("rows:", len(manifest["records"]))
