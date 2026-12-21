#!/usr/bin/env python3
"""Validate the frozen P0-8 residual register (Wave 6C-1).

Default scope is the repository root; --evidence-root additionally verifies the
SHA-256 of every PR #417 package evidence ref against an unpacked evidence
package. The validator never changes files and never accesses the network.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "p0-8-residual-register-v1"
MAIN_SHA = "cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0"
MATRIX_SHA = "6daa7f4f0d7456b1e1788daf64f1c1b898551e367f8dbd467eb9cda8fc9f7a8e"
RECORDS_SHA = "d6a802019fa9fc157910e681a58f005bfa6ff2909722064bd114a2cd8306317d"
PR417_HEAD = "88f9a2845d38505abcb81987d3ba73cff7e5cac5"
EXPECTED_IDS = (
    "ADM-01", "ADM-02", "ADM-03", "ART-01", "ART-02", "ART-03", "ART-04", "ART-05", "ART-06",
    "APR-01", "APR-02", "APR-03", "APR-04", "CON-01", "CON-02", "CON-03", "CON-04", "STR-01",
    "STR-02", "ENG-01", "EVI-01", "EVI-02", "EVI-03", "EVI-04", "EVI-05", "EVI-06", "EVI-07",
    "GUI-01", "GUI-02", "GUI-03", "GUI-04", "GUI-05", "GUI-06", "GUI-07", "REL-01", "REL-02",
)
STATUSES = {"PASS", "PARTIAL", "REPRODUCED", "NOT_RUN"}
EXPECTED_COUNTS = {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
EXPECTED_JUNIT = {
    "main_p0_8_junit.xml": 45,
    "pr414_approval_junit.xml": 12,
    "pr409_label_junit.xml": 10,
    "main_p0_5_revalidation_junit.xml": 13,
}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
RELATIVE_SAFE = re.compile(r"^[A-Za-z0-9._/-]+$")

def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def safe_rel(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value or ".." in Path(value).parts:
        return False
    return bool(RELATIVE_SAFE.fullmatch(value))

def validate(root: Path, evidence_root: Path | None = None, check_markdown: bool = False) -> dict:
    root = root.resolve()
    json_path = root / "docs/acceptance/p0-8-residual-register.json"
    md_path = root / "docs/acceptance/p0-8-residual-register.md"
    errors: list[str] = []

    def err(message: str) -> None:
        errors.append(message)

    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "ok": False,
            "errors": ["json_parse_error:" + type(exc).__name__],
            "root": str(root),
        }
    if not isinstance(data, dict):
        return {"ok": False, "errors": ["json_not_object"], "root": str(root)}

    if data.get("schema_version") != SCHEMA:
        err("unexpected_schema_version")
    if data.get("base_main_sha") != MAIN_SHA:
        err("unexpected_base_main_sha")
    if data.get("matrix_sha256") != MATRIX_SHA:
        err("unexpected_matrix_sha256")
    if data.get("records_sha256") != RECORDS_SHA:
        err("unexpected_records_sha256")
    if data.get("frozen_denominator") != 36:
        err("unexpected_frozen_denominator")
    pkg = data.get("evidence_package") or {}
    if (
        not isinstance(pkg, dict)
        or pkg.get("pr") != 417
        or pkg.get("head") != PR417_HEAD
        or pkg.get("base_main_sha") != MAIN_SHA
    ):
        err("unexpected_evidence_package")
    if data.get("counts") != EXPECTED_COUNTS:
        err("unexpected_counts")
    junit = data.get("junit")
    if not isinstance(junit, dict):
        err("junit_not_object")
    else:
        for name, expected in EXPECTED_JUNIT.items():
            row = junit.get(name)
            if (
                not isinstance(row, dict)
                or row.get("tests") != expected
                or row.get("failed") != 0
                or row.get("skipped") != 0
            ):
                err("unexpected_junit:" + name)
        if set(junit) != set(EXPECTED_JUNIT):
            err("unexpected_junit_keys")

    cases = data.get("cases")
    if not isinstance(cases, list):
        return {"ok": False, "errors": errors + ["cases_not_list"], "root": str(root)}
    ids = [c.get("case_id") for c in cases if isinstance(c, dict)]
    if len(cases) != 36:
        err("cases_count_not_36:" + str(len(cases)))
    if len(ids) != len(set(ids)):
        err("duplicate_case_id")
    if set(ids) != set(EXPECTED_IDS):
        err("case_ids_do_not_match_frozen_matrix")
    derived = {s: 0 for s in STATUSES}
    evidence_checked = 0
    for idx, case in enumerate(cases):
        if not isinstance(case, dict):
            err("case_not_object:" + str(idx))
            continue
        cid = case.get("case_id")
        label = str(cid)
        status = case.get("result_status")
        if status not in STATUSES:
            err("unknown_status:" + label)
            continue
        derived[status] += 1
        required = ("category", "requirement", "coverage_level", "module_scope", "owner_module",
                    "blocking_dependency", "unlock_condition", "next_test", "acceptance_predicate",
                    "side_effect_counter")
        for field in required:
            value = case.get(field)
            if field == "module_scope":
                if (
                    not isinstance(value, list)
                    or not value
                    or not all(isinstance(v, str) and v for v in value)
                ):
                    err("missing_or_bad_field:" + label + ":" + field)
            elif not isinstance(value, str) or not value.strip():
                err("missing_or_bad_field:" + label + ":" + field)
        src = case.get("source_commit")
        if (
            not isinstance(src, dict)
            or not HEX40.fullmatch(str(src.get("main_sha")))
            or not HEX40.fullmatch(str(src.get("head_sha")))
        ):
            err("bad_source_commit:" + label)
        if status == "PASS":
            if case.get("run_id") != "RUN_MAIN_20261220":
                err("pass_without_main_run:" + label)
            if (
                not isinstance(src, dict)
                or src.get("main_sha") != MAIN_SHA
                or src.get("head_sha") != MAIN_SHA
            ):
                err("pass_without_main_commit:" + label)
            if case.get("coverage_level") != "PUBLIC_ENTRY":
                err("pass_not_public_entry:" + label)
            if case.get("exit_code") != 0:
                err("pass_nonzero_exit:" + label)
            if not case.get("test_node") or not isinstance(case.get("test_node"), str):
                err("pass_missing_test_node:" + label)
        refs = case.get("evidence_refs")
        if not isinstance(refs, list):
            err("evidence_refs_not_list:" + label)
            refs = []
        if status in {"PASS", "PARTIAL", "REPRODUCED"} and not refs:
            err("missing_evidence_refs:" + label)
        local_refs = case.get("local_evidence_refs", [])
        if not isinstance(local_refs, list):
            err("local_evidence_refs_not_list:" + label)
            local_refs = []
        seen_paths = set()
        for ref in refs + local_refs:
            if not isinstance(ref, dict):
                err("evidence_ref_not_object:" + label)
                continue
            path = ref.get("path")
            digest = ref.get("sha256")
            if not safe_rel(path):
                err("unsafe_evidence_path:" + label + ":" + str(path))
                continue
            if not isinstance(digest, str) or not HEX64.fullmatch(digest):
                err("bad_evidence_sha256:" + label + ":" + str(path))
                continue
            if path in seen_paths:
                err("duplicate_evidence_path:" + label + ":" + str(path))
            seen_paths.add(path)
            if ref in refs:
                if ref.get("package") != "pr417-wave5a":
                    err("bad_evidence_package:" + label + ":" + str(path))
                if evidence_root is not None:
                    evidence_checked += 1
                    target = evidence_root / path
                    if target.is_symlink() or not target.is_file():
                        err("evidence_file_missing:" + str(path))
                    elif sha256(target) != digest:
                        err("evidence_sha_mismatch:" + str(path))
        if status != "PASS" and not isinstance(case.get("note"), str):
            err("missing_note:" + label)

    if derived != EXPECTED_COUNTS:
        err("derived_counts_mismatch:" + json.dumps(derived, sort_keys=True))
    if md_path.exists():
        md = md_path.read_text(encoding="utf-8")
        if check_markdown:
            if "**Counts:** denominator=36; PASS=18; PARTIAL=9; REPRODUCED=4; NOT_RUN=5" not in md:
                err("markdown_counts_drift")
            for case in cases:
                if not isinstance(case, dict):
                    continue
                cid = str(case.get("case_id"))
                if not any(line.startswith("| " + cid + " |") for line in md.splitlines()):
                    err("markdown_missing_case:" + cid)
    elif check_markdown:
        err("markdown_missing")
    report = {
        "ok": not errors,
        "errors": errors,
        "root": str(root),
        "cases": len(cases),
        "derived_counts": derived,
        "declared_counts": data.get("counts"),
        "evidence_checked": evidence_checked,
        "markdown_checked": check_markdown,
        "json_sha256": sha256(json_path),
    }
    return report

def main() -> int:
    parser = argparse.ArgumentParser(description="Validate P0-8 residual register")
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument(
        "--evidence-root", default=None, help="unpacked PR #417 evidence package root"
    )
    parser.add_argument(
        "--check-markdown", action="store_true", help="also verify Markdown register"
    )
    parser.add_argument("--json", action="store_true", help="print JSON report")
    args = parser.parse_args()
    report = validate(
        Path(args.root),
        Path(args.evidence_root) if args.evidence_root else None,
        args.check_markdown,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("OK" if report["ok"] else "FAILED")
        for error in report["errors"]:
            print("- " + error)
        print(
            "cases="
            + str(report.get("cases"))
            + " counts="
            + json.dumps(report.get("derived_counts"))
        )
    return 0 if report["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
