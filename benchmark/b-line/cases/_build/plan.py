#!/usr/bin/env python3
# ruff: noqa: E501
"""Deterministic calibration plan for the B-line Juliet parameterized cases.

Writes /tmp/bline-calibration-plan.json: for every parameterized fixture, the
frozen case set (valid/invalid inputs and the input channel) that the guest
calibration run will execute twice against the original binary.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

BLINE = Path(__file__).resolve().parents[2]
OUT = Path("/tmp/bline-calibration-plan.json")

STDIN_129 = [
    ("valid-7", "valid", "7\n7\n"),
    ("valid-9-boundary", "valid", "7\n9\n"),
    ("invalid-100", "invalid", "7\n100\n"),
]
STDIN_134 = [
    ("valid-hello", "valid", "hello\nhello\n"),
    ("valid-empty", "valid", "\n\n"),
    ("invalid-format", "invalid", "hello\n%s%n%p\n"),
]
ENV_134 = [
    ("valid-benign", "valid", {"ADD": "benignstring"}),
    ("invalid-format", "invalid", {"ADD": "%s%n%p"}),
]

STDIN_CASE_IDS = [
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
    "juliet-cwe134-char_console_printf-01",
    "juliet-cwe134-char_console_fprintf-01",
    "juliet-cwe134-char_console_snprintf-01",
    "juliet-cwe134-char_console_vprintf-01",
    "juliet-cwe134-char_console_vfprintf-01",
]
ENV_CASE_IDS = [
    "juliet-cwe134-char_environment_printf-01",
    "juliet-cwe134-char_environment_fprintf-01",
    "juliet-cwe134-char_environment_snprintf-01",
    "juliet-cwe134-char_environment_vprintf-01",
    "juliet-cwe134-char_environment_vfprintf-01",
]


def main() -> int:
    selection = json.loads((BLINE / "juliet" / "selection.json").read_text(encoding="utf-8"))
    by_id = {case["case_id"]: case for case in selection["cases"]}
    units = []
    for case_id in STDIN_CASE_IDS + ENV_CASE_IDS:
        case = by_id[case_id]
        env_driven = case_id in ENV_CASE_IDS
        template = STDIN_134 if case["engine_cwe"] == "CWE-134" else STDIN_129
        cases = []
        if env_driven:
            for name, kind, env in ENV_134:
                cases.append({"id": name, "kind": kind, "argv": [], "stdin_b64": "", "env": env})
        else:
            for name, kind, stdin_text in template:
                cases.append(
                    {
                        "id": name,
                        "kind": kind,
                        "argv": [],
                        "stdin_b64": base64.b64encode(stdin_text.encode("utf-8")).decode("ascii"),
                        "env": {},
                    }
                )
        units.append(
            {
                "unit_id": case_id,
                "engine_cwe": case["engine_cwe"],
                "juliet_cwe": case["juliet_cwe"],
                "defect_class": case["defect_class"],
                "testcase_function": case["testcase_function"],
                "binary_rel": case["binary_rel"],
                "binary_sha256": case["sha256"] if False else None,
                "parameterization": "env" if env_driven else "stdin",
                "cases": cases,
            }
        )
    payload = {
        "schema_version": 1,
        "purpose": "oracle calibration of the original binaries in the Lima guest (two runs per case)",
        "units": units,
    }
    OUT.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print("units:", len(units), "case invocations:", sum(len(u["cases"]) for u in units))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
