#!/usr/bin/env python3
"""P0 attack-matrix evidence runner (module:infra, 2026-12-25 current-main refresh).

The declarative cases live in docs/acceptance/p0-attack-matrix.json. Each case
names one whitelisted pytest node under tests/ that asserts the attack's
fail-closed expected state. This runner:

* validates the declarative matrix (required fields, category vocabulary,
  unique case ids, safe evidence_ref, whitelisted pytest node ids);
* executes only those whitelisted node ids with fixed pytest arguments
  (list argv, shell=False, host-only `-m "not guest"`, JUnit XML in a temp
  directory) or marks a case NOT_RUN / UNKNOWN;
* emits JSON or Markdown with initial_state, injected_failure, expected_state,
  observed_state, apply_count, persistent_records, recovery_result,
  evidence_sha256 and status (PASS/FAIL/NOT_RUN/UNKNOWN), plus per-case
  pr_head_status (PR_HEAD_OBSERVED/NOT_RUN/UNKNOWN), main_status
  (PASS/FAIL/NOT_RUN/UNKNOWN), acceptance_status (always PENDING),
  result_class (EXPECTED_SAFE_REJECTION/EXPECTED_RESIDUAL_REPRODUCTION/
  POSITIVE_CONTROL/NOT_RUN/UNKNOWN), residual_ref, residual_status and
  security_interpretation. EXPECTED_RESIDUAL_REPRODUCTION means a passing
  test reproduces a genuinely OPEN residual and is not a safe rejection or
  remediation; such cases require residual_status OPEN,
  security_interpretation RESIDUAL_REPRODUCED and apply_count_required >= 1.
  The current main matrix has no residual-reproduction case: #414 merged at
  1cc2139 and AUTH-04 on current main is the SQLite formal-revoke safe
  rejection (A414-01 fixed and accepted within the current non-production
  boundary by M1 #414 review 6497344569, D-03-EX-04, NOT pending re-review;
  T1 design merged as 39f4da49 with implementation PENDING/not implemented;
  Replay is DEFERRED / NOT ACTIVATED with #473 audit-only; old raw-JSON
  reproduction is historical non-collected evidence);
* never executes a test node that is absent on main or a case declaring
  main_status NOT_RUN: such cases are reported NOT_RUN (never PASS) with
  main_status NOT_RUN; PR_HEAD_OBSERVED remains supported only for historical
  or synthetic PR-head-only cases, never as current main evidence;
* never writes acceptance files or acceptance state. Stdout is the default
  output; --out is rejected inside docs/acceptance.

Exit codes for the CLI: 0 all cases PASS, 1 any FAIL, 2 invalid input/output,
3 incomplete (NOT_RUN/UNKNOWN without FAIL). A PASS in this report is a local
test-node result, not M1 acceptance, a Gate PASS, a merge, or a release claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MATRIX_REL = "docs/acceptance/p0-attack-matrix.json"
ACCEPTANCE_ROOT_REL = "docs/acceptance"
SCHEMA_VERSION = "p0-attack-matrix-v1"
RESULT_SCHEMA_VERSION = "p0-attack-matrix-result-v1"
CATEGORIES = (
    "Admission",
    "Authorization",
    "Replay",
    "Concurrency",
    "CAS",
    "Verifier",
    "Guest",
    "Oracle",
    "GUI",
    "Release",
    "Recovery",
    "Supply Chain",
)
STATUSES = ("PASS", "FAIL", "NOT_RUN", "UNKNOWN")
REQUIRED_CASE_FIELDS = (
    "case_id",
    "category",
    "test_node",
    "initial_state",
    "injected_failure",
    "expected_state",
    "apply_count_required",
    "evidence_ref",
    "pr_head_status",
    "main_status",
    "acceptance_status",
    "result_class",
    "residual_ref",
    "residual_status",
    "security_interpretation",
)
PR_HEAD_STATUSES = ("PR_HEAD_OBSERVED", "NOT_RUN", "UNKNOWN")
MAIN_STATUSES = ("PASS", "FAIL", "NOT_RUN", "UNKNOWN")
ACCEPTANCE_STATUSES = ("PENDING",)
RESULT_CLASSES = (
    "EXPECTED_SAFE_REJECTION",
    "EXPECTED_RESIDUAL_REPRODUCTION",
    "POSITIVE_CONTROL",
    "NOT_RUN",
    "UNKNOWN",
)
SECURITY_INTERPRETATIONS = (
    "SAFE_REJECTION_CONFIRMED",
    "RESIDUAL_REPRODUCED",
    "POSITIVE_CONTROL_CONFIRMED",
    "NOT_RUN",
    "UNKNOWN",
)
RESULT_CLASS_SECURITY = {
    "EXPECTED_SAFE_REJECTION": "SAFE_REJECTION_CONFIRMED",
    "EXPECTED_RESIDUAL_REPRODUCTION": "RESIDUAL_REPRODUCED",
    "POSITIVE_CONTROL": "POSITIVE_CONTROL_CONFIRMED",
    "NOT_RUN": "NOT_RUN",
    "UNKNOWN": "UNKNOWN",
}
CASE_ID_RE = re.compile(r"^[A-Z][A-Z0-9]*-[0-9]{2}$")
NODE_ID_RE = re.compile(
    r"^tests/[A-Za-z0-9_./-]+\.py::(?:[A-Za-z0-9_]+::)?[A-Za-z0-9_]+$"
)
SAFE_REL_RE = re.compile(r"^[A-Za-z0-9._/-]+$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
NOT_MEASURED = "not_measured_by_pytest_node"
FIXED_PYTEST_ARGS = (
    "-q",
    "-o",
    "addopts=",
    "--no-header",
    "--tb=short",
    "-p",
    "no:cacheprovider",
    "-m",
    "not guest",
)


class AttackMatrixError(ValueError):
    """Matrix validation or runner input error; never an acceptance result."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = list(problems)


@dataclass(frozen=True)
class NodeResult:
    """Result of executing one whitelisted pytest node (or an injected fake)."""

    status: str = "UNKNOWN"
    exit_code: int | None = None
    tests: int = 0
    failures: int = 0
    errors: int = 0
    skipped: int = 0
    detail: str = ""
    observed_state: str | None = None
    apply_count: int | None = None
    persistent_records: Any = None
    recovery_result: str | None = None


NodeRunner = Callable[[str, float], NodeResult | dict[str, Any]]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_rel(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value:
        return False
    if ".." in Path(value).parts:
        return False
    return bool(SAFE_REL_RE.fullmatch(value))


def _safe_node_id(node_id: object) -> bool:
    if not isinstance(node_id, str) or not NODE_ID_RE.fullmatch(node_id):
        return False
    path_part = node_id.split("::", 1)[0]
    if "//" in path_part or ".." in Path(path_part).parts:
        return False
    return True


def validate_attack_matrix(data: object) -> list[str]:
    """Return structural problems; absence of a problem is not acceptance."""
    problems: list[str] = []
    if not isinstance(data, dict):
        return ["matrix_not_object"]
    if data.get("schema_version") != SCHEMA_VERSION:
        problems.append("bad_schema_version:" + str(data.get("schema_version")))
    base = data.get("base_main_sha")
    if base is not None and (
        not isinstance(base, str) or not HEX40_RE.fullmatch(base)
    ):
        problems.append("bad_base_main_sha")
    cases = data.get("cases")
    if not isinstance(cases, list) or not cases:
        problems.append("cases_missing_or_empty")
        return problems
    seen: set[str] = set()
    for index, case in enumerate(cases):
        label = f"cases[{index}]"
        if not isinstance(case, dict):
            problems.append(label + ":not_object")
            continue
        case_id = case.get("case_id")
        if isinstance(case_id, str):
            label = case_id
        for field in REQUIRED_CASE_FIELDS:
            if field not in case:
                problems.append(label + ":missing_field:" + field)
        if not isinstance(case_id, str) or not CASE_ID_RE.fullmatch(case_id):
            problems.append(label + ":bad_case_id")
        elif case_id in seen:
            problems.append(label + ":duplicate_case_id")
        if isinstance(case_id, str):
            seen.add(case_id)
        if case.get("category") not in CATEGORIES:
            problems.append(label + ":bad_category:" + str(case.get("category")))
        node = case.get("test_node")
        if node != "NOT_RUN" and not _safe_node_id(node):
            problems.append(label + ":test_node_not_whitelisted:" + str(node))
        for field in ("initial_state", "injected_failure", "expected_state"):
            value = case.get(field)
            if not isinstance(value, str) or not value.strip():
                problems.append(label + ":bad_" + field)
        required = case.get("apply_count_required")
        if isinstance(required, bool) or not isinstance(required, int) or required < 0:
            problems.append(label + ":bad_apply_count_required")
        evidence_ref = case.get("evidence_ref")
        if evidence_ref != "NOT_RUN" and not _safe_rel(evidence_ref):
            problems.append(label + ":bad_evidence_ref:" + str(evidence_ref))
        pr_head_status = case.get("pr_head_status")
        if pr_head_status not in PR_HEAD_STATUSES:
            problems.append(label + ":bad_pr_head_status:" + str(pr_head_status))
        main_status = case.get("main_status")
        if main_status not in MAIN_STATUSES:
            problems.append(label + ":bad_main_status:" + str(main_status))
        if case.get("acceptance_status") not in ACCEPTANCE_STATUSES:
            problems.append(
                label
                + ":acceptance_status_must_be_pending:"
                + str(case.get("acceptance_status"))
            )
        if node == "NOT_RUN" and main_status == "PASS":
            problems.append(label + ":not_run_node_main_status_must_not_be_pass")
        if pr_head_status == "PR_HEAD_OBSERVED":
            pr_head_sha = case.get("pr_head_sha")
            if pr_head_sha is not None and (
                not isinstance(pr_head_sha, str) or not HEX40_RE.fullmatch(pr_head_sha)
            ):
                problems.append(label + ":bad_pr_head_sha:" + str(pr_head_sha))
        result_class = case.get("result_class")
        if result_class not in RESULT_CLASSES:
            problems.append(label + ":bad_result_class:" + str(result_class))
        security = case.get("security_interpretation")
        if security not in SECURITY_INTERPRETATIONS:
            problems.append(label + ":bad_security_interpretation:" + str(security))
        residual_ref = case.get("residual_ref")
        residual_status = case.get("residual_status")
        if result_class == "EXPECTED_RESIDUAL_REPRODUCTION":
            if not isinstance(residual_ref, str) or not residual_ref.strip():
                problems.append(
                    label + ":residual_ref_required_for_residual_reproduction"
                )
            if residual_status != "OPEN":
                problems.append(
                    label
                    + ":residual_status_must_be_open_for_residual_reproduction:"
                    + str(residual_status)
                )
            if security != "RESIDUAL_REPRODUCED":
                problems.append(
                    label
                    + ":residual_reproduction_must_not_be_marked_safe_rejection"
                    + "_or_remediation_closed:"
                    + str(security)
                )
            if (
                isinstance(required, int)
                and not isinstance(required, bool)
                and required < 1
            ):
                problems.append(
                    label + ":residual_reproduction_requires_apply_count_at_least_one"
                )
        elif result_class in RESULT_CLASSES:
            if residual_ref not in (None, ""):
                problems.append(
                    label + ":residual_ref_only_allowed_for_residual_reproduction"
                )
            if residual_status not in (None, ""):
                problems.append(
                    label + ":residual_status_only_allowed_for_residual_reproduction"
                )
            if security != RESULT_CLASS_SECURITY.get(result_class):
                problems.append(
                    label + ":security_interpretation_must_match_result_class:" + str(security)
                )
        if node == "NOT_RUN" and result_class != "NOT_RUN":
            problems.append(label + ":not_run_node_requires_not_run_result_class")
        if result_class == "NOT_RUN" and node != "NOT_RUN":
            problems.append(label + ":not_run_result_class_requires_not_run_node")
    return problems


def _sha256_evidence(root: Path, ref: str) -> tuple[str | None, str | None]:
    """Hash a safe evidence_ref path under root; return (sha, error)."""
    if ref == "NOT_RUN":
        return None, None
    if not _safe_rel(ref):
        return None, "evidence_ref_unsafe"
    base = Path(root).resolve()
    current = base
    parts = ref.split("/")
    for part in parts[:-1]:
        current = current / part
        if current.is_symlink():
            return None, "evidence_ref_symlink"
        if not current.is_dir():
            return None, "evidence_ref_missing"
    target = current / parts[-1]
    if target.is_symlink() or not target.is_file():
        return None, "evidence_ref_missing"
    try:
        resolved = target.resolve()
        resolved.relative_to(base)
        return _sha256_bytes(resolved.read_bytes()), None
    except (OSError, ValueError):
        return None, "evidence_ref_escape"


def _parse_junit(path: Path) -> dict[str, int] | None:
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError):
        return None
    if root.tag == "testsuite":
        suites = [root]
    elif root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
    else:
        return None
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for suite in suites:
        for key in totals:
            try:
                totals[key] += int(suite.attrib.get(key, "0"))
            except ValueError:
                return None
    return totals


def _pytest_command(node_id: str, junit_path: Path) -> list[str]:
    """Construct the fixed pytest argv; the whitelisted node id is last."""
    return [
        sys.executable,
        "-m",
        "pytest",
        *FIXED_PYTEST_ARGS,
        "--junitxml",
        str(junit_path),
        node_id,
    ]


def run_pytest_node(
    node_id: str, timeout: float = 120.0, *, root: Path = ROOT
) -> NodeResult:
    """Execute one whitelisted pytest node with fixed argv (no shell)."""
    if not _safe_node_id(node_id):
        return NodeResult(status="UNKNOWN", detail="node_not_whitelisted")
    with tempfile.TemporaryDirectory(prefix="p0-attack-matrix-") as tmp:
        junit_path = Path(tmp) / "junit.xml"
        try:
            proc = subprocess.run(
                _pytest_command(node_id, junit_path),
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return NodeResult(status="UNKNOWN", detail="pytest_timeout")
        except OSError as error:
            return NodeResult(
                status="UNKNOWN", detail="pytest_exec_error:" + str(error)[:200]
            )
        detail = ((proc.stdout or "")[-300:] + " " + (proc.stderr or "")[-200:]).strip()
        counts = _parse_junit(junit_path)
        if counts is None:
            if proc.returncode == 5:
                return NodeResult(
                    status="NOT_RUN", exit_code=proc.returncode, detail="no_tests_collected"
                )
            return NodeResult(
                status="UNKNOWN",
                exit_code=proc.returncode,
                detail=detail or "junit_missing_or_invalid",
            )
        common = {
            "exit_code": proc.returncode,
            "tests": counts["tests"],
            "failures": counts["failures"],
            "errors": counts["errors"],
            "skipped": counts["skipped"],
            "detail": detail,
        }
        if counts["failures"] or counts["errors"]:
            return NodeResult(status="FAIL", **common)
        if counts["tests"] == 0 or counts["skipped"] == counts["tests"]:
            return NodeResult(status="NOT_RUN", **common)
        if counts["skipped"]:
            return NodeResult(status="UNKNOWN", **common)
        if proc.returncode == 0:
            return NodeResult(status="PASS", **common)
        return NodeResult(status="UNKNOWN", **common)


def _coerce_node_result(value: object) -> NodeResult:
    if isinstance(value, NodeResult):
        result = value
    elif isinstance(value, dict):
        result = NodeResult(
            status=str(value.get("status", "UNKNOWN")).upper(),
            exit_code=value.get("exit_code"),
            tests=int(value.get("tests", 0) or 0),
            failures=int(value.get("failures", 0) or 0),
            errors=int(value.get("errors", 0) or 0),
            skipped=int(value.get("skipped", 0) or 0),
            detail=str(value.get("detail", "") or ""),
            observed_state=value.get("observed_state"),
            apply_count=value.get("apply_count"),
            persistent_records=value.get("persistent_records"),
            recovery_result=value.get("recovery_result"),
        )
    else:
        raise TypeError("node runner must return NodeResult or dict")
    if result.status not in STATUSES:
        return NodeResult(
            status="UNKNOWN",
            exit_code=result.exit_code,
            detail="runner_status_invalid:" + str(result.status),
        )
    return result


def _node_present_on_main(root: Path, node_id: str) -> bool:
    """Return True only when the whitelisted node file/function exists on main.

    PR-head-only tests (for example #414's Service Guard audit tests) are absent
    on main; they must be reported NOT_RUN and can never become PASS on main.
    """
    if not _safe_node_id(node_id):
        return False
    path_part, _, rest = node_id.partition("::")
    test_file = Path(root) / path_part
    if not test_file.is_file():
        return False
    test_name = rest.split("::")[-1]
    try:
        text = test_file.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return f"def {test_name}(" in text


def _run_case(
    case: dict[str, Any],
    root: Path,
    node_runner: NodeRunner,
    timeout: float,
) -> dict[str, Any]:
    evidence_ref = case["evidence_ref"]
    evidence_sha, evidence_error = _sha256_evidence(root, evidence_ref)
    node = case["test_node"]
    if evidence_ref == "NOT_RUN" and node != "NOT_RUN":
        evidence_sha, evidence_error = None, "evidence_ref_not_run"
    if node == "NOT_RUN":
        result = NodeResult(status="NOT_RUN", detail="case_marked_not_run")
    elif not _node_present_on_main(root, node):
        result = NodeResult(status="NOT_RUN", detail="node_absent_on_main")
    elif case.get("main_status") == "NOT_RUN":
        result = NodeResult(status="NOT_RUN", detail="declared_not_run_on_main")
    else:
        try:
            result = _coerce_node_result(node_runner(node, timeout))
        except Exception as error:  # noqa: BLE001 - fail closed on any fake/real runner error
            result = NodeResult(
                status="UNKNOWN",
                detail="runner_error:" + type(error).__name__ + ":" + str(error)[:160],
            )
    status = result.status
    expected = case["expected_state"]
    reasons: list[str] = []
    observed = result.observed_state
    apply_count: int | None = None
    apply_count_basis: str | None = None

    if status == "PASS":
        observed = expected if observed is None else observed
        if observed != expected:
            status = "FAIL"
            reasons.append("observed_state_mismatch")
        if result.apply_count is None:
            apply_count = case["apply_count_required"]
            apply_count_basis = "pytest_node_assertion"
        else:
            apply_count = result.apply_count
            apply_count_basis = "runner_observation"
            if apply_count != case["apply_count_required"]:
                status = "FAIL"
                reasons.append("apply_count_mismatch")
    elif status == "FAIL":
        observed = "UNEXPECTED_STATE" if observed is None else observed
        if result.apply_count is not None:
            apply_count = result.apply_count
            apply_count_basis = "runner_observation"
    elif status == "NOT_RUN":
        observed = "NOT_RUN" if observed is None else observed
        if result.detail:
            reasons.append(result.detail)
    else:
        status = "UNKNOWN"
        observed = "UNKNOWN" if observed is None else observed
        reasons.append(result.detail or "runner_unknown")

    if evidence_error is not None and status in ("PASS", "NOT_RUN"):
        status = "UNKNOWN"
        observed = "UNKNOWN"
        apply_count = None
        apply_count_basis = None
        reasons.append(evidence_error)

    # main_status is the status observed against the main baseline. PR-head-only
    # cases (declared main_status NOT_RUN) and placeholder NOT_RUN cases stay
    # NOT_RUN; every other case mirrors the final fail-closed status.
    declared_main_status = case.get("main_status")
    if declared_main_status == "NOT_RUN" or node == "NOT_RUN":
        main_status_out = "NOT_RUN"
    elif status in MAIN_STATUSES:
        main_status_out = status
    else:
        main_status_out = "UNKNOWN"

    if result.persistent_records is not None:
        persistent: Any = result.persistent_records
    elif status in ("PASS", "FAIL"):
        persistent = NOT_MEASURED
    elif status == "NOT_RUN":
        persistent = "NOT_RUN"
    else:
        persistent = "UNKNOWN"

    if result.recovery_result is not None:
        recovery = result.recovery_result
    elif status in ("PASS", "FAIL"):
        recovery = NOT_MEASURED
    elif status == "NOT_RUN":
        recovery = "NOT_RUN"
    else:
        recovery = "UNKNOWN"

    return {
        "case_id": case["case_id"],
        "category": case["category"],
        "test_node": node,
        "initial_state": case["initial_state"],
        "injected_failure": case["injected_failure"],
        "expected_state": expected,
        "observed_state": observed,
        "apply_count": apply_count,
        "apply_count_required": case["apply_count_required"],
        "apply_count_basis": apply_count_basis,
        "persistent_records": persistent,
        "recovery_result": recovery,
        "evidence_ref": evidence_ref,
        "evidence_sha256": None if evidence_error is not None else evidence_sha,
        "status": status,
        "pr_head_status": case["pr_head_status"],
        "pr_head_sha": case.get("pr_head_sha"),
        "main_status": main_status_out,
        "acceptance_status": "PENDING",
        "result_class": case["result_class"],
        "residual_ref": case.get("residual_ref"),
        "residual_status": case.get("residual_status"),
        "security_interpretation": case["security_interpretation"],
        "reason": ";".join(reason for reason in reasons if reason) or None,
    }


def run_attack_matrix(
    matrix_path: Path | str | None = None,
    *,
    root: Path | str = ROOT,
    node_runner: NodeRunner | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Validate the matrix and run its whitelisted pytest nodes (read-only)."""
    root_path = Path(root)
    path = (
        Path(matrix_path)
        if matrix_path is not None
        else root_path / DEFAULT_MATRIX_REL
    )
    runner = node_runner if node_runner is not None else run_pytest_node
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise AttackMatrixError(["matrix_unreadable:" + str(error)[:160]]) from error
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise AttackMatrixError(["matrix_invalid_json:" + str(error)[:160]]) from error
    problems = validate_attack_matrix(data)
    if problems:
        raise AttackMatrixError(problems)
    results = [_run_case(case, root_path, runner, timeout) for case in data["cases"]]
    counts = {status: 0 for status in STATUSES}
    for row in results:
        counts[row["status"]] += 1
    if counts["FAIL"]:
        aggregate = "FAIL"
    elif counts["UNKNOWN"]:
        aggregate = "UNKNOWN"
    elif counts["NOT_RUN"]:
        aggregate = "NOT_RUN"
    else:
        aggregate = "PASS" if counts["PASS"] == len(results) else "UNKNOWN"
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "matrix_ref": path.as_posix(),
        "matrix_sha256": _sha256_bytes(raw),
        "base_main_sha": data.get("base_main_sha"),
        "acceptance_claims": False,
        "acceptance_writes": False,
        "status_vocabulary": list(STATUSES),
        "pr_head_status_vocabulary": list(PR_HEAD_STATUSES),
        "main_status_vocabulary": list(MAIN_STATUSES),
        "acceptance_status_vocabulary": list(ACCEPTANCE_STATUSES),
        "result_class_vocabulary": list(RESULT_CLASSES),
        "security_interpretation_vocabulary": list(SECURITY_INTERPRETATIONS),
        "categories": list(CATEGORIES),
        "counts": counts,
        "aggregate_status": aggregate,
        "cases": results,
    }


def _md_cell(value: object) -> str:
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    """Render the JSON report as Markdown with every required case field."""
    counts = report["counts"]
    lines = [
        "# P0 Attack Matrix Result",
        "",
        "> Evidence tooling output only: not M1 acceptance, not a Gate PASS, not a",
        "> merge/approval, and no acceptance files are written by this runner.",
        "",
        f"- matrix_ref: `{report['matrix_ref']}`",
        f"- matrix_sha256: `{report['matrix_sha256']}`",
        f"- base_main_sha: `{report.get('base_main_sha')}`",
        f"- generated_at_utc: {report['generated_at_utc']}",
        "- counts: "
        + ", ".join(f"{status}={counts[status]}" for status in STATUSES),
        f"- aggregate_status: {report['aggregate_status']}",
        f"- acceptance_claims: {str(report['acceptance_claims']).lower()}",
        "",
        "| case_id | category | status | result_class | residual_ref | residual_status "
        "| security_interpretation | pr_head_status | main_status | acceptance_status "
        "| initial_state | injected_failure | expected_state | observed_state | apply_count "
        "| persistent_records | recovery_result | evidence_sha256 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | "
        "| --- | --- | --- | --- |",
    ]
    for row in report["cases"]:
        lines.append(
            "| "
            + " | ".join(
                _md_cell(row[key])
                for key in (
                    "case_id",
                    "category",
                    "status",
                    "result_class",
                    "residual_ref",
                    "residual_status",
                    "security_interpretation",
                    "pr_head_status",
                    "main_status",
                    "acceptance_status",
                    "initial_state",
                    "injected_failure",
                    "expected_state",
                    "observed_state",
                    "apply_count",
                    "persistent_records",
                    "recovery_result",
                    "evidence_sha256",
                )
            )
            + " |"
        )
    lines.extend(["", "## Case details", ""])
    for row in report["cases"]:
        lines.append(f"### {row['case_id']} — {row['category']} — {row['status']}")
        lines.append("")
        lines.append(f"- test_node: `{row['test_node']}`")
        for key in (
            "result_class",
            "residual_ref",
            "residual_status",
            "security_interpretation",
            "pr_head_status",
            "pr_head_sha",
            "main_status",
            "acceptance_status",
            "initial_state",
            "injected_failure",
            "expected_state",
            "observed_state",
            "apply_count",
            "persistent_records",
            "recovery_result",
            "evidence_ref",
            "evidence_sha256",
        ):
            lines.append(f"- {key}: {_md_cell(row[key])}")
        if row.get("reason"):
            lines.append(f"- reason: {_md_cell(row['reason'])}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _resolve_output_path(path: Path, root: Path) -> Path:
    """Reject acceptance writes and symlinked output targets."""
    root_resolved = root.resolve()
    acceptance = (root_resolved / ACCEPTANCE_ROOT_REL).resolve()
    candidate = path if path.is_absolute() else (root_resolved / path)
    if candidate.is_symlink():
        raise AttackMatrixError(["output_path_symlink_rejected"])
    resolved = candidate.resolve()
    if resolved == acceptance or acceptance in resolved.parents:
        raise AttackMatrixError(["acceptance_write_forbidden:" + str(path)])
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--matrix",
        default=None,
        help="declarative matrix JSON (default: docs/acceptance/p0-attack-matrix.json)",
    )
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="repository root used to resolve paths and run pytest",
    )
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument(
        "--out", default=None, help="optional output path outside docs/acceptance"
    )
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args(argv)
    root = Path(args.root)
    matrix_path = Path(args.matrix) if args.matrix else root / DEFAULT_MATRIX_REL
    try:
        report = run_attack_matrix(matrix_path, root=root, timeout=args.timeout)
        rendered = (
            json.dumps(report, ensure_ascii=False, indent=2) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.out:
            output = _resolve_output_path(Path(args.out), root)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
    except AttackMatrixError as error:
        print(
            json.dumps({"error": "attack_matrix_invalid", "problems": error.problems}),
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(rendered)
    if report["counts"]["FAIL"]:
        return 1
    if report["counts"]["NOT_RUN"] or report["counts"]["UNKNOWN"]:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
