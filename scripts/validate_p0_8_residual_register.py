#!/usr/bin/env python3
"""Validate the frozen P0-8 residual register (Wave 6C-4).

The validator is read-only and network-free. It verifies the register against
the source execution records, the PR #417 evidence package when --evidence-root
is supplied, and the canonical Markdown rendering of the same JSON data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from p0_8_residual_tracking import (  # noqa: E402
    render_residual_markdown,
    validate_residual_tracking,
)

SCHEMA = "p0-8-residual-register-v2"
MAIN_SHA = "cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0"
CURRENT_MAIN_SHA = "505f19150bdd4e3be09a1f439fe643ffe2d06170"
MATRIX_SHA = "6daa7f4f0d7456b1e1788daf64f1c1b898551e367f8dbd467eb9cda8fc9f7a8e"
RECORDS_SHA = "d6a802019fa9fc157910e681a58f005bfa6ff2909722064bd114a2cd8306317d"
PR417_HEAD = "88f9a2845d38505abcb81987d3ba73cff7e5cac5"
PACKAGE_ROOT = "docs/evidence/p0-09-1-wave5a"
EXPECTED_RECORDS_REF = PACKAGE_ROOT + "/raw/p0_8_execution/p0_8_execution_records_v1.json"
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
SUPPLEMENTAL_PACKAGE_REFS = {
    "APR-03": {
        "summary/WAVE5_RW202_CALL_GRAPH_AND_THREAT_BOUNDARY.json": (
            "cc76964e79e493828687dab0a05337cfa78acf1eaf153746e811eb126720b232"
        )
    }
}
LOCAL_ONLY_ARTIFACTS = {"wave5/rw202/rw202_bypass_rerun.log"}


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


def map_artifact(path: str) -> str | None:
    if path.startswith("wave5/p0_8_execution/"):
        name = path[len("wave5/p0_8_execution/"):]
        if name.endswith(".log"):
            name = name[:-4] + "_output.txt"
        return "raw/p0_8_execution/" + name
    if path == "wave5/rw201_telemetry/run.log":
        return "raw/telemetry/run_output.txt"
    if path == "wave5/rw201_recompute_telemetry.json":
        return "raw/telemetry/recomputed_summary.json"
    if path in LOCAL_ONLY_ARTIFACTS:
        return None
    return "__UNMAPPED__"


def resolve_regular_file(base: Path, rel: object) -> tuple[Path | None, str | None]:
    """Resolve a safe relative path under base, rejecting symlinks."""

    if not safe_rel(rel):
        return None, "unsafe_path"
    base = Path(base)
    if base.is_symlink():
        return None, "base_is_symlink"
    if not base.is_dir():
        return None, "base_missing"
    current = base
    parts = str(rel).split("/")
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink():
            return None, "parent_symlink"
        if not current.is_dir():
            return None, "parent_missing"
    target = current / parts[-1]
    if target.is_symlink():
        return None, "target_symlink"
    if not target.is_file():
        return None, "target_not_regular_file"
    try:
        base_resolved = base.resolve()
        target_resolved = target.resolve()
    except OSError:
        return None, "resolve_error"
    if target_resolved != base_resolved and base_resolved not in target_resolved.parents:
        return None, "path_escape"
    return target, None


def _value(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def render_markdown(data: dict[str, Any]) -> str:
    """Canonical Markdown rendering of the entire register JSON."""

    lines: list[str] = []
    lines.append("# P0-8 Residual Register (36-case frozen denominator)")
    lines.append("")
    lines.append("**Schema:** " + _value(data.get("schema_version")))
    lines.append("**Base main:** " + _value(data.get("base_main_sha")))
    lines.append("**Matrix SHA-256:** " + _value(data.get("matrix_sha256")))
    lines.append("**Records SHA-256:** " + _value(data.get("records_sha256")))
    pkg = data.get("evidence_package") if isinstance(data.get("evidence_package"), dict) else {}
    lines.append(
        "**Evidence package:** PR #"
        + _value(pkg.get("pr"))
        + " head "
        + _value(pkg.get("head"))
        + " ("
        + _value(pkg.get("package_root"))
        + ")"
    )
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    lines.append(
        "**Counts:** denominator="
        + _value(data.get("frozen_denominator"))
        + "; PASS="
        + _value(counts.get("PASS"))
        + "; PARTIAL="
        + _value(counts.get("PARTIAL"))
        + "; REPRODUCED="
        + _value(counts.get("REPRODUCED"))
        + "; NOT_RUN="
        + _value(counts.get("NOT_RUN"))
    )
    junit = data.get("junit") if isinstance(data.get("junit"), dict) else {}
    junit_parts = []
    for name in sorted(junit):
        row = junit.get(name) if isinstance(junit.get(name), dict) else {}
        junit_parts.append(
            name
            + "="
            + _value(row.get("tests"))
            + " passed, "
            + _value(row.get("failed"))
            + " failed, "
            + _value(row.get("skipped"))
            + " skipped"
        )
    lines.append("**JUnit:** " + "; ".join(junit_parts))
    lines.append("")
    rules = data.get("rules") if isinstance(data.get("rules"), list) else []
    lines.append("**Rules:**")
    for rule in rules:
        lines.append("- " + _value(rule))
    lines.append("")
    cases = data.get("cases") if isinstance(data.get("cases"), list) else []
    lines.append("## Cases")
    lines.append("")
    for case in cases:
        if not isinstance(case, dict):
            continue
        lines.append("### " + _value(case.get("case_id")))
        fields = (
            "result_status", "category", "requirement", "test_node",
            "source_commit.main_sha", "source_commit.head_sha", "run_id", "exit_code",
            "coverage_level", "junit_refs", "raw_log_refs", "module_scope", "owner_module",
            "blocking_dependency", "unlock_condition", "next_test", "acceptance_predicate",
            "side_effect_counter", "evidence_refs", "local_evidence_refs", "note",
        )
        source = case.get("source_commit") if isinstance(case.get("source_commit"), dict) else {}
        for field in fields:
            if field == "source_commit.main_sha":
                value = source.get("main_sha")
            elif field == "source_commit.head_sha":
                value = source.get("head_sha")
            elif field in {"junit_refs", "raw_log_refs", "module_scope"}:
                items = case.get(field)
                if isinstance(items, list):
                    value = ", ".join(str(item) for item in items)
                else:
                    value = _value(items)
            elif field == "evidence_refs":
                refs = case.get(field)
                parts = []
                if isinstance(refs, list):
                    for ref in refs:
                        if isinstance(ref, dict):
                            parts.append(
                                _value(ref.get("path"))
                                + " sha256="
                                + _value(ref.get("sha256"))
                                + " package="
                                + _value(ref.get("package"))
                            )
                value = "; ".join(parts) if parts else "(none)"
            elif field == "local_evidence_refs":
                refs = case.get(field)
                parts = []
                if isinstance(refs, list):
                    for ref in refs:
                        if isinstance(ref, dict):
                            parts.append(
                                _value(ref.get("path"))
                                + " sha256="
                                + _value(ref.get("sha256"))
                                + " scope="
                                + _value(ref.get("scope"))
                                + " in_pr_417="
                                + _value(ref.get("in_pr_417"))
                            )
                value = "; ".join(parts) if parts else "(none)"
            else:
                value = case.get(field)
            lines.append("- " + field + ": " + _value(value))
        lines.append("")
    lines.extend(render_residual_markdown(data).splitlines())
    return "\n".join(line.rstrip() for line in lines).rstrip("\n") + "\n"


def validate(
    root: Path,
    evidence_root: Path | None = None,
    check_markdown: bool = False,
) -> dict[str, Any]:
    root = Path(root).resolve()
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
    if data.get("records_ref") != EXPECTED_RECORDS_REF:
        err("unexpected_records_ref")
    if data.get("frozen_denominator") != 36:
        err("unexpected_frozen_denominator")
    if data.get("current_main_sha") != CURRENT_MAIN_SHA:
        err("unexpected_current_main_sha")
    if (
        not isinstance(data.get("refreshed_at_utc"), str)
        or not data.get("refreshed_at_utc", "").strip()
    ):
        err("missing_refreshed_at_utc")
    pkg = data.get("evidence_package") or {}
    if (
        not isinstance(pkg, dict)
        or pkg.get("pr") != 417
        or pkg.get("head") != PR417_HEAD
        or pkg.get("base_main_sha") != MAIN_SHA
        or pkg.get("package_root") != PACKAGE_ROOT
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
        seen_paths: set[str] = set()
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
                    target, reason = resolve_regular_file(evidence_root, path)
                    if target is None:
                        err("evidence_path_error:" + label + ":" + str(reason) + ":" + str(path))
                    elif sha256(target) != digest:
                        err("evidence_sha_mismatch:" + str(path))
        if status != "PASS" and not isinstance(case.get("note"), str):
            err("missing_note:" + label)

    if derived != EXPECTED_COUNTS:
        err("derived_counts_mismatch:" + json.dumps(derived, sort_keys=True))

    # Source execution records: resolve, hash, parse and compare every case.
    source_records_checked = False
    source_records_sha256 = None
    source_case_matches = 0
    if evidence_root is not None:
        base: Path = Path(evidence_root)
        if base.is_symlink():
            err("evidence_root_is_symlink")
        prefix = PACKAGE_ROOT + "/"
        if not str(data.get("records_ref", "")).startswith(prefix):
            err("records_ref_not_in_package")
            records_rel = None
        else:
            records_rel = str(data.get("records_ref"))[len(prefix):]
    else:
        base = root
        records_rel = data.get("records_ref")
    if records_rel is not None:
        records_file, reason = resolve_regular_file(base, records_rel)
        if records_file is None:
            err("source_records_missing_or_unsafe:" + str(reason))
        else:
            actual_sha = sha256(records_file)
            source_records_sha256 = actual_sha
            if actual_sha != RECORDS_SHA or actual_sha != data.get("records_sha256"):
                err("source_records_sha_mismatch")
            try:
                source = json.loads(records_file.read_text(encoding="utf-8"))
            except Exception as exc:
                err("source_records_parse_error:" + type(exc).__name__)
                source = None
            if isinstance(source, dict):
                if source.get("schema_version") != "p0-8-execution-v1":
                    err("source_records_schema_mismatch")
                if source.get("matrix_sha256") != MATRIX_SHA:
                    err("source_records_matrix_sha_mismatch")
                if source.get("main_sha") != MAIN_SHA:
                    err("source_records_main_sha_mismatch")
                raw_validation = source.get("validation")
                validation = raw_validation if isinstance(raw_validation, dict) else {}
                if validation.get("ok") is not True:
                    err("source_records_validation_not_ok")
                if source.get("counts") != EXPECTED_COUNTS:
                    err("source_records_counts_mismatch")
                source_cases = source.get("records")
                if not isinstance(source_cases, list):
                    err("source_records_not_list")
                    source_cases = []
                source_by_id: dict[str, dict[str, Any]] = {}
                for rec in source_cases:
                    if isinstance(rec, dict) and isinstance(rec.get("case_id"), str):
                        source_by_id[rec["case_id"]] = rec
                if len(source_cases) != 36 or set(source_by_id) != set(EXPECTED_IDS):
                    err("source_records_case_ids_mismatch")
                if len(source_by_id) != len(source_cases):
                    err("source_records_duplicate_case_id")
                source_records_checked = True
                for case in cases:
                    if not isinstance(case, dict):
                        continue
                    cid = case.get("case_id")
                    rec = source_by_id.get(str(cid))
                    if rec is None:
                        err("source_case_missing:" + str(cid))
                        continue
                    checks = (
                        ("result_status", case.get("result_status"), rec.get("result_status")),
                        ("category", case.get("category"), rec.get("category")),
                        ("test_node", case.get("test_node"), rec.get("pytest_node")),
                        ("run_id", case.get("run_id"), rec.get("run_id")),
                        ("exit_code", case.get("exit_code"), rec.get("exit_code")),
                        ("coverage_level", case.get("coverage_level"), rec.get("coverage_level")),
                    )
                    case_ok = True
                    for field, left, right in checks:
                        if left != right:
                            err("source_case_field_mismatch:" + str(cid) + ":" + field)
                            case_ok = False
                    raw_src = case.get("source_commit")
                    src = raw_src if isinstance(raw_src, dict) else {}
                    for field, source_key in (("main_sha", "main_sha"), ("head_sha", "head_sha")):
                        if src.get(field) != rec.get(source_key):
                            err(
                                "source_case_field_mismatch:"
                                + str(cid)
                                + ":source_commit."
                                + field
                            )
                            case_ok = False
                    raw_scope = rec.get("module_scope") or []
                    expected_scope = ["module:" + str(item) for item in raw_scope]
                    if case.get("module_scope") != expected_scope:
                        err("source_case_field_mismatch:" + str(cid) + ":module_scope")
                        case_ok = False
                    threat = rec.get("threat")
                    requirement = str(case.get("requirement", ""))
                    if not isinstance(threat, str) or threat not in requirement:
                        err("source_case_field_mismatch:" + str(cid) + ":requirement.threat")
                        case_ok = False
                    raw_artifacts = rec.get("artifact_sha256")
                    source_artifacts = raw_artifacts if isinstance(raw_artifacts, dict) else {}
                    mapped_expected: dict[str, str] = {}
                    local_expected: dict[str, str] = {}
                    for artifact_path, artifact_sha in source_artifacts.items():
                        mapped = map_artifact(str(artifact_path))
                        if mapped == "__UNMAPPED__":
                            err("source_artifact_unmapped:" + str(cid) + ":" + str(artifact_path))
                            case_ok = False
                        elif mapped is None:
                            local_expected[str(artifact_path)] = str(artifact_sha)
                        else:
                            mapped_expected[mapped] = str(artifact_sha)
                    package_refs = {
                        str(ref.get("path")): str(ref.get("sha256"))
                        for ref in case.get("evidence_refs", [])
                        if isinstance(ref, dict)
                    }
                    local_refs_map = {
                        str(ref.get("path")): str(ref.get("sha256"))
                        for ref in case.get("local_evidence_refs", [])
                        if isinstance(ref, dict)
                    }
                    for artifact_path, artifact_sha in mapped_expected.items():
                        if package_refs.get(artifact_path) != artifact_sha:
                            err("source_case_evidence_mismatch:" + str(cid) + ":" + artifact_path)
                            case_ok = False
                    for artifact_path, artifact_sha in local_expected.items():
                        if local_refs_map.get(artifact_path) != artifact_sha:
                            err(
                                "source_case_local_evidence_mismatch:"
                                + str(cid)
                                + ":"
                                + artifact_path
                            )
                            case_ok = False
                    allowed_supplement = SUPPLEMENTAL_PACKAGE_REFS.get(str(cid), {})
                    for ref_path, ref_sha in package_refs.items():
                        if ref_path in mapped_expected:
                            continue
                        if allowed_supplement.get(ref_path) != ref_sha:
                            err("unexpected_evidence_ref:" + str(cid) + ":" + ref_path)
                            case_ok = False
                    for ref_path in local_refs_map:
                        if ref_path not in local_expected:
                            err("unexpected_local_evidence_ref:" + str(cid) + ":" + ref_path)
                            case_ok = False
                    if case_ok:
                        source_case_matches += 1
            elif source is not None:
                err("source_records_not_object")
    elif evidence_root is not None:
        err("source_records_path_unresolvable")

    residual_errors, residual_counts, residual_count = validate_residual_tracking(
        data, root, evidence_root, set(EXPECTED_IDS)
    )
    errors.extend(residual_errors)

    if md_path.exists():
        md = md_path.read_text(encoding="utf-8")
        if check_markdown:
            if md != render_markdown(data):
                err("markdown_mismatch")
    elif check_markdown:
        err("markdown_missing")

    report = {
        "ok": not errors,
        "errors": errors,
        "root": str(root),
        "cases": len(cases),
        "residuals": residual_count,
        "derived_residual_counts": residual_counts,
        "derived_counts": derived,
        "declared_counts": data.get("counts"),
        "source_records_checked": source_records_checked,
        "source_records_sha256": source_records_sha256,
        "source_case_matches": source_case_matches,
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
        "--check-markdown", action="store_true", help="also verify canonical Markdown register"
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
            + " source_matches="
            + str(report.get("source_case_matches"))
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
