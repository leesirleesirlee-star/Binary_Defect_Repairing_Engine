#!/usr/bin/env python3
"""B-line targeted re-selection (Lead decision C, 2026-12-13).

Juliet 1.3 standalone test cases are whole programs: main() runs good() then
bad() unconditionally and most hardcoded variants have no argv/stdin channel.
This extension selects additional variants whose *bad()* branch is driven by a
real input channel that CaseSetV1 can express:

  * stdin : CWE129 fgets/fscanf variants (input value selects the index) and
            CWE134 char_console_* variants (stdin line becomes the format),
  * env   : CWE134 char_environment_* variants already compiled by the prep
            pass keep their env field in the frozen case set (custom extension).

It copies the selected sources next to the prep selection under
juliet/sources/ and appends deterministic entries to juliet/selection.json.
Existing entries are never rewritten; running this script twice is a no-op.
"""

# ruff: noqa: E501
# The long lines are frozen (class, source file) selector rows; they are kept
# one-row-per-selection for auditability, so the line-length rule is suppressed.

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

BLINE = Path(__file__).resolve().parents[2]
JULIET = BLINE / "juliet"
SELECTION = JULIET / "selection.json"
SUITE = Path("/tmp/bline-juliet-work/suite")

DEFECT_CLASS = {
    "CWE-121": "stack-buffer-overflow",
    "CWE-122": "heap-buffer-overflow",
    "CWE-125": "buffer-over-read",
    "CWE-134": "uncontrolled-format-string",
}

# (engine_cwe, juliet_class_dir, file_suffix, case_suffix, parameterization)
NEW = [
    (
        "CWE-121",
        "CWE121_Stack_Based_Buffer_Overflow",
        "CWE129_fgets_01.c",
        "CWE129_fgets-01",
        "stdin",
    ),
    (
        "CWE-121",
        "CWE121_Stack_Based_Buffer_Overflow",
        "CWE129_fscanf_01.c",
        "CWE129_fscanf-01",
        "stdin",
    ),
    (
        "CWE-122",
        "CWE122_Heap_Based_Buffer_Overflow",
        "c_CWE129_fgets_01.c",
        "c_CWE129_fgets-01",
        "stdin",
    ),
    (
        "CWE-122",
        "CWE122_Heap_Based_Buffer_Overflow",
        "c_CWE129_fscanf_01.c",
        "c_CWE129_fscanf-01",
        "stdin",
    ),
    ("CWE-125", "CWE126_Buffer_Overread", "CWE129_fgets_01.c", "CWE129_fgets-01", "stdin"),
    ("CWE-125", "CWE126_Buffer_Overread", "CWE129_fscanf_01.c", "CWE129_fscanf-01", "stdin"),
    (
        "CWE-134",
        "CWE134_Uncontrolled_Format_String",
        "char_console_printf_01.c",
        "char_console_printf-01",
        "stdin",
    ),
    (
        "CWE-134",
        "CWE134_Uncontrolled_Format_String",
        "char_console_fprintf_01.c",
        "char_console_fprintf-01",
        "stdin",
    ),
    (
        "CWE-134",
        "CWE134_Uncontrolled_Format_String",
        "char_console_snprintf_01.c",
        "char_console_snprintf-01",
        "stdin",
    ),
    (
        "CWE-134",
        "CWE134_Uncontrolled_Format_String",
        "char_console_vprintf_01.c",
        "char_console_vprintf-01",
        "stdin",
    ),
    (
        "CWE-134",
        "CWE134_Uncontrolled_Format_String",
        "char_console_vfprintf_01.c",
        "char_console_vfprintf-01",
        "stdin",
    ),
]

PARAM_INFO = {
    "stdin": {
        "channel": "stdin",
        "case_model": "good() consumes line 1, bad() consumes line 2 (CWE129) or bad()'s own read is line 2 (console variants)",
    },
    "env": {
        "channel": "env",
        "case_model": "ADD environment variable feeds both goodB2G and bad()",
    },
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    selection = json.loads(SELECTION.read_text(encoding="utf-8"))
    existing = {case["case_id"] for case in selection["cases"]}
    c_root = SUITE / "C"
    if not (c_root / "testcases").is_dir():
        raise SystemExit("full Juliet tree missing at " + str(SUITE))

    added = []
    for engine_cwe, class_dir, suffix, case_suffix, channel in NEW:
        case_id = "juliet-" + engine_cwe.lower().replace("-", "") + "-" + case_suffix
        if case_id in existing:
            continue
        matches = sorted(
            path
            for path in (c_root / "testcases" / class_dir).rglob("*" + suffix)
            if path.is_file()
        )
        if len(matches) != 1:
            raise SystemExit(
                "expected one " + class_dir + "/**/" + suffix + ", found " + str(len(matches))
            )
        src = matches[0]
        rel = src.relative_to(c_root)
        rel_posix = rel.as_posix()
        dst = JULIET / "sources" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        function = src.name[: -len(".c")]
        entry = {
            "case_id": case_id,
            "engine_cwe": engine_cwe,
            "juliet_cwe": class_dir.split("_")[0],
            "juliet_class_dir": class_dir,
            "defect_class": DEFECT_CLASS[engine_cwe],
            "flow_variant": suffix.rsplit("_", 1)[-1].replace(".c", ""),
            "source_rel": rel_posix,
            "vendored_path": "sources/" + rel_posix,
            "testcase_function": function,
            "binary_rel": "binaries/" + engine_cwe.lower() + "/" + case_id + ".elf",
            "sha256": sha256_file(dst),
            "bytes": dst.stat().st_size,
            "parameterization": PARAM_INFO[channel],
            "selection_origin": "b-line targeted re-selection 2026-12-13 (Lead decision C): bad() path driven by "
            + channel,
        }
        added.append(entry)

    # CWE-134 environment variants from the prep pass become env-parameterized.
    env_ids = [
        "juliet-cwe134-char_environment_printf-01",
        "juliet-cwe134-char_environment_fprintf-01",
        "juliet-cwe134-char_environment_snprintf-01",
        "juliet-cwe134-char_environment_vprintf-01",
        "juliet-cwe134-char_environment_vfprintf-01",
    ]
    for case in selection["cases"]:
        if case["case_id"] in env_ids and "parameterization" not in case:
            case["parameterization"] = PARAM_INFO["env"]

    if added:
        selection["cases"].extend(added)
        selection["cases"].sort(key=lambda item: item["case_id"])
        selection["case_count"] = len(selection["cases"])
        counts = {}
        for case in selection["cases"]:
            counts[case["engine_cwe"]] = counts.get(case["engine_cwe"], 0) + 1
        selection["cwe_summary"] = dict(sorted(counts.items()))
        selection["extension"] = {
            "added_on": "2026-12-13",
            "reason": "Lead decision C: hardcoded Juliet variants cannot express valid cases; add stdin/env-driven variants",
            "added_cases": len(added),
            "parameterized_cases": sorted(
                case["case_id"] for case in selection["cases"] if "parameterization" in case
            ),
        }

    SELECTION.write_text(json.dumps(selection, indent=2) + chr(10), encoding="utf-8")
    print("added:", len(added), "total cases:", selection["case_count"])
    for entry in added:
        print("  +", entry["case_id"], entry["parameterization"]["channel"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
