#!/usr/bin/env python3
"""Gate A-E evidence map builder (module:infra, 2026-12-25 current-main refresh).

Reads the Gate A-E definitions verbatim from
docs/plan/37-project-closeout-execution-backlog.md (never invents requirements),
reads the P0-8 residual register, and optionally reads a PR snapshot. It emits
requirements, evidence, per-gate and aggregate status, missing_items and
owner_decision_required.

Status values are restricted to UNKNOWN, PENDING and FAIL. There is no PASS
status in this tool: CI success, merged PRs, local tests and an APPROVED PR
review are necessary evidence at most, never Gate A-E acceptance. Acceptance is
recorded by M1/owner in the formal review/issue. Any input that claims
acceptance (for example accepted=true or m1_acceptance=ACCEPTED) is rejected,
and --out is rejected inside docs/acceptance and docs/plan. The tool is
read-only and network-free.

Usage:
    python scripts/audit/p0_gate_a_e_evidence_map.py [--pr-snapshot PATH]
        [--main-commit 40-HEX] [--format json|md] [--out PATH]

Exit codes: 0 map built with aggregate UNKNOWN/PENDING, 1 aggregate FAIL,
2 invalid input or rejected write.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PLAN_REL = "docs/plan/37-project-closeout-execution-backlog.md"
DEFAULT_REGISTER_REL = "docs/acceptance/p0-8-residual-register.json"
DEFAULT_MAIN_COMMIT = "dd6bc071ea53e41655a2b101689dbd044362df0a"
SCHEMA_VERSION = "p0-gate-a-e-evidence-map-v1"
STATUSES = ("UNKNOWN", "PENDING", "FAIL")
GATE_LETTERS = ("A", "B", "C", "D", "E")
FORBIDDEN_OUTPUT_ROOTS = ("docs/acceptance", "docs/plan")
GATE_HEADER_RE = re.compile(r"^### Gate ([A-F]): (.+?)\s*$")
RANGE_REF_RE = re.compile(r"#(\d+)[–-]#?(\d+)")
PR_REF_RE = re.compile(r"#(\d+)")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
REQUIRED_EVIDENCE_FIELDS = (
    "required_tests",
    "required_artifacts",
    "required_main_commit",
    "required_external_authorization",
    "missing_evidence",
    "status",
)
FAIL_TOKENS = {
    "failure", "failed", "fail", "error", "errored", "cancelled", "canceled",
    "timed_out", "timeout", "action_required", "startup_failure",
}
PENDING_TOKENS = {
    "pending", "in_progress", "queued", "expected", "waiting", "requested",
}
SUCCESS_TOKENS = {
    "success", "successful", "passed", "pass", "ok", "neutral", "skipped", "completed",
}
ACCEPTANCE_PENDING_TOKENS = {
    "", "pending", "none", "not_accepted", "unknown", "not_applicable",
}


class GateEvidenceError(ValueError):
    """Invalid input, acceptance-claim rejection or forbidden output path."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = list(problems)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_input(path: Path | str | None, root: Path, default_rel: str) -> Path:
    if path is None:
        return root / default_rel
    candidate = Path(path)
    return candidate if candidate.is_absolute() else root / candidate


def extract_pr_refs(text: str) -> list[int]:
    """Extract PR/issue references from plan text, expanding #a–#b ranges."""
    refs: set[int] = set()

    def add_range(match: re.Match[str]) -> str:
        start, end = int(match.group(1)), int(match.group(2))
        if start <= end and end - start <= 50:
            refs.update(range(start, end + 1))
        return " "

    cleaned = RANGE_REF_RE.sub(add_range, text)
    refs.update(int(number) for number in PR_REF_RE.findall(cleaned))
    return sorted(refs)


def parse_gates(plan_path: Path) -> list[dict[str, Any]]:
    """Parse Gate A-E sections verbatim from plan/37; never invent requirements."""
    try:
        lines = plan_path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise GateEvidenceError(["plan_unreadable:" + str(error)[:160]]) from error
    headers: list[tuple[int, str, str]] = []
    for index, line in enumerate(lines):
        match = GATE_HEADER_RE.match(line)
        if match:
            headers.append((index, match.group(1), match.group(2)))
    if not headers:
        raise GateEvidenceError(["plan_gate_sections_missing"])
    gates: list[dict[str, Any]] = []
    for position, (index, letter, title) in enumerate(headers):
        if letter not in GATE_LETTERS:
            continue
        end = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        section = lines[index:end]
        requirements: list[dict[str, Any]] = []
        snapshot_status: str | None = None
        for offset, line in enumerate(section):
            line_no = index + offset + 1
            if line.startswith("- **Snapshot status"):
                snapshot_status = line[2:].strip()
            elif line.startswith("- "):
                text = line[2:].strip()
                if not text:
                    continue
                requirements.append(
                    {
                        "requirement_id": f"{letter}{len(requirements) + 1}",
                        "gate": letter,
                        "text": text,
                        "source_line": line_no,
                    }
                )
        if not requirements:
            raise GateEvidenceError(["gate_requirements_missing:" + letter])
        gates.append(
            {
                "gate": letter,
                "title": title.strip(),
                "section_line": index + 1,
                "requirements": requirements,
                "snapshot_status": snapshot_status,
                "pr_refs": extract_pr_refs("\n".join(section)),
            }
        )
    found = [gate["gate"] for gate in gates]
    if found != list(GATE_LETTERS):
        raise GateEvidenceError(["gate_sections_incomplete:" + ",".join(found)])
    return gates


def _acceptance_claim_problems(value: object, label: str = "input") -> list[str]:
    """Reject inputs that claim acceptance/approval/PASS for a gate."""
    problems: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            child = label + "." + str(key)
            key_lower = str(key).lower()
            if key_lower in {"accepted", "accepted_gates", "accepted_by", "accepted_at"}:
                if item not in (False, None, "", [], {}):
                    problems.append(child + ":acceptance_claim_not_allowed")
            elif key_lower in {"acceptance", "acceptance_status", "m1_acceptance"}:
                if isinstance(item, str):
                    if item.strip().lower() not in ACCEPTANCE_PENDING_TOKENS:
                        problems.append(child + ":acceptance_claim_not_allowed")
                elif item not in (False, None, [], {}):
                    problems.append(child + ":acceptance_claim_not_allowed")
            elif key_lower in {"gate_status", "gate_acceptance"}:
                if item not in STATUSES:
                    problems.append(child + ":acceptance_claim_not_allowed")
            elif key_lower == "acceptance_claims" and item not in (False, None, "", [], {}):
                problems.append(child + ":acceptance_claim_not_allowed")
            problems.extend(_acceptance_claim_problems(item, child))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            problems.extend(_acceptance_claim_problems(item, f"{label}[{index}]"))
    return problems


def _pr_evidence_requirements(
    status: str, main_commit: str, reason: str = "pr"
) -> dict[str, Any]:
    """Static requirements + observed missing evidence for one PR evidence row."""
    missing = ["formal_gate_acceptance", "merged_main_commit_revalidation"]
    if status == "FAIL":
        missing.insert(0, "ci_not_green")
    elif status == "UNKNOWN":
        missing.insert(0, "ci_result_and_review_evidence_missing")
        if reason == "pr_not_in_snapshot":
            missing.insert(0, "pr_not_in_snapshot")
    else:
        missing.insert(0, "exact_head_review_binding_evidence")
    return {
        "required_tests": ["ci:test", "ci:modules"],
        "required_artifacts": [
            "ci_run_id_and_exact_head_sha",
            "ci_test_and_modules_success_records",
            "non_author_approval_review_record",
        ],
        "required_main_commit": main_commit,
        "required_external_authorization": [
            "non-author eligible Code Owner approval review on exact final head",
            "M1 formal Gate acceptance record",
        ],
        "missing_evidence": missing,
    }


def _register_evidence_requirements(
    status: str, main_commit: str, unresolved: list[str]
) -> dict[str, Any]:
    missing = ["p0_8_m1_acceptance_record", "residual_resolution_evidence"]
    if status == "UNKNOWN":
        missing.insert(0, "p0_8_register_or_residual_evidence_missing")
    if unresolved:
        missing.append("p0_8_unresolved_residuals:" + ",".join(unresolved))
    return {
        "required_tests": [
            "P0-8 clean-main RUN_MAIN_* public-entry suite",
            "residual register validator",
        ],
        "required_artifacts": [
            "p0-8-residual-register.json",
            "RUN_MAIN_* JUnit XML",
            "raw p0-8 execution records",
        ],
        "required_main_commit": main_commit,
        "required_external_authorization": [
            "M1 G1-G5 formal acceptance (m1_acceptance remains PENDING)",
            "Owner/M1 clean-main capture workflow scope where applicable",
        ],
        "missing_evidence": missing,
    }


def _empty_gate_pr_evidence(
    number: int, ref: str | None, main_commit: str = DEFAULT_MAIN_COMMIT
) -> dict[str, Any]:
    return {
        "evidence_id": f"PR-{number}",
        "kind": "pr_snapshot",
        "ref": ref,
        "number": number,
        "status": "UNKNOWN",
        "detail": "not provided in snapshot",
        **_pr_evidence_requirements("UNKNOWN", main_commit, reason="pr_not_in_snapshot"),
    }


def _ci_tokens(raw: object) -> list[str]:
    tokens: list[str] = []
    if isinstance(raw, str):
        tokens.append(raw)
    elif isinstance(raw, dict):
        for key in ("conclusion", "status", "state", "result", "ci_status"):
            if isinstance(raw.get(key), str):
                tokens.append(raw[key])
    elif isinstance(raw, list):
        for item in raw:
            tokens.extend(_ci_tokens(item))
    return tokens


def _ci_status(raw: dict[str, Any]) -> str:
    tokens: list[str] = []
    for key in ("statusCheckRollup", "checks", "ci", "conclusion", "ci_status",
                "ci_conclusion", "check_conclusion", "status", "result"):
        if key in raw:
            tokens.extend(_ci_tokens(raw[key]))
    norm = [token.strip().lower() for token in tokens if token and token.strip()]
    if any(token in FAIL_TOKENS for token in norm):
        return "failure"
    if any(token in PENDING_TOKENS for token in norm):
        return "pending"
    if any(token in SUCCESS_TOKENS for token in norm):
        return "success"
    return "unknown"


def _review_summary(raw: dict[str, Any]) -> dict[str, Any]:
    reviews = raw.get("reviews")
    approved = 0
    total: int | None = None
    if isinstance(reviews, list):
        total = len(reviews)
        for review in reviews:
            if isinstance(review, dict):
                state = str(review.get("state") or review.get("status") or "").upper()
                if state == "APPROVED":
                    approved += 1
    elif isinstance(reviews, int) and not isinstance(reviews, bool):
        total = reviews
    decision = raw.get("reviewDecision") or raw.get("review_decision")
    return {
        "total": total,
        "approved": approved if total is not None else None,
        "decision": decision if isinstance(decision, str) else None,
    }


def _normalise_pr(raw: object, fallback_number: int | None = None) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    number = raw.get("number", raw.get("pr", raw.get("id", fallback_number)))
    try:
        number_int = int(str(number).lstrip("#"))
    except (TypeError, ValueError):
        return None
    state = str(raw.get("state") or raw.get("status") or "").upper() or None
    merged = raw.get("merged")
    if not isinstance(merged, bool):
        if raw.get("merged_at") or raw.get("mergedAt") or state == "MERGED":
            merged = True
        elif state in {"OPEN", "CLOSED"}:
            merged = False
        else:
            merged = None
    head = raw.get("headRefOid") or raw.get("head_sha") or raw.get("head")
    base = raw.get("baseRefName") or raw.get("base_sha") or raw.get("base")
    ci = _ci_status(raw)
    if ci == "failure":
        status = "FAIL"
    elif ci == "unknown":
        status = "UNKNOWN"
    else:
        status = "PENDING"
    return {
        "number": number_int,
        "title": raw.get("title"),
        "state": state,
        "merged": merged,
        "head_sha": head if isinstance(head, str) else None,
        "base": base if isinstance(base, str) else None,
        "ci_status": ci,
        "reviews": _review_summary(raw),
        "status": status,
        "raw": raw,
    }


def load_pr_snapshot(
    snapshot_path: Path | None, root: Path
) -> tuple[dict[int, dict[str, Any]], str | None, str | None, list[str]]:
    """Return (prs_by_number, ref, sha256, problems). Missing path = no snapshot."""
    if snapshot_path is None:
        return {}, None, None, []
    try:
        raw = snapshot_path.read_bytes()
    except OSError:
        return {}, None, None, [
            "pr_snapshot_missing_or_unreadable:" + snapshot_path.name
        ]
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GateEvidenceError(["pr_snapshot_invalid_json:" + str(error)[:160]]) from error
    claims = _acceptance_claim_problems(data, "pr_snapshot")
    if claims:
        raise GateEvidenceError(claims)
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        prs = data.get("prs", data.get("pull_requests"))
        if isinstance(prs, list):
            items = prs
        elif isinstance(prs, dict):
            items = [
                dict(value, number=value.get("number", key))
                if isinstance(value, dict)
                else value
                for key, value in prs.items()
            ]
    by_number: dict[int, dict[str, Any]] = {}
    for index, item in enumerate(items):
        normalised = _normalise_pr(item, fallback_number=index + 1 if not isinstance(
            data, list
        ) else None)
        if normalised is None:
            continue
        by_number[normalised["number"]] = normalised
    return by_number, _display_ref(snapshot_path, root), _sha256(raw), []


def _display_ref(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return path.as_posix()


def _pr_evidence(
    pr: dict[str, Any], snapshot_ref: str, main_commit: str = DEFAULT_MAIN_COMMIT
) -> dict[str, Any]:
    reviews = pr["reviews"]
    detail = (
        f"state={pr['state']}; merged={pr['merged']}; ci={pr['ci_status']}; "
        f"reviews={reviews}; head={pr['head_sha']}; base={pr['base']}"
    )
    return {
        "evidence_id": f"PR-{pr['number']}",
        "kind": "pr_snapshot",
        "ref": snapshot_ref,
        "number": pr["number"],
        "title": pr["title"],
        "state": pr["state"],
        "merged": pr["merged"],
        "head_sha": pr["head_sha"],
        "base": pr["base"],
        "ci_status": pr["ci_status"],
        "reviews": reviews,
        "status": pr["status"],
        "detail": detail,
        **_pr_evidence_requirements(pr["status"], main_commit),
    }


def load_register(
    register_path: Path, root: Path, main_commit: str = DEFAULT_MAIN_COMMIT
) -> tuple[dict[str, Any], list[str]]:
    """Read the P0-8 register; missing/unreadable becomes UNKNOWN evidence."""
    ref = _display_ref(register_path, root)
    missing_items: list[str] = []
    try:
        raw = register_path.read_bytes()
    except OSError:
        return {
            "evidence_id": "P08-REGISTER",
            "kind": "p0_8_residual_register",
            "ref": ref,
            "sha256": None,
            "status": "UNKNOWN",
            "detail": "p0-8 register missing or unreadable",
            "unresolved_residual_ids": [],
            **_register_evidence_requirements("UNKNOWN", main_commit, []),
        }, ["p0_8_register_missing"]
    sha = _sha256(raw)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise GateEvidenceError(["p0_8_register_invalid_json:" + str(error)[:160]]) from error
    claims = _acceptance_claim_problems(data, "p0_8_register")
    if claims:
        raise GateEvidenceError(claims)
    if not isinstance(data, dict) or not isinstance(data.get("residuals"), list):
        return {
            "evidence_id": "P08-REGISTER",
            "kind": "p0_8_residual_register",
            "ref": ref,
            "sha256": sha,
            "status": "UNKNOWN",
            "detail": "p0-8 register has no residuals list",
            "unresolved_residual_ids": [],
            **_register_evidence_requirements("UNKNOWN", main_commit, []),
        }, ["p0_8_register_malformed"]
    residuals = [row for row in data["residuals"] if isinstance(row, dict)]
    unresolved: list[str] = []
    for row in residuals:
        residual_id = str(row.get("residual_id") or "UNKNOWN")
        if row.get("status") != "RESOLVED" or row.get("m1_acceptance") != "PENDING":
            unresolved.append(residual_id)
    counts = data.get("residual_counts") if isinstance(data.get("residual_counts"), dict) else {}
    if unresolved:
        missing_items.append("p0_8_residual_m1_acceptance_pending:" + ",".join(unresolved))
    missing_items.append("p0_8_m1_acceptance_pending")
    return {
        "evidence_id": "P08-REGISTER",
        "kind": "p0_8_residual_register",
        "ref": ref,
        "sha256": sha,
        "status": "PENDING",
        "detail": (
            f"{len(residuals)} residuals; unresolved={unresolved}; "
            f"residual_counts={counts}; m1_acceptance remains PENDING"
        ),
        "unresolved_residual_ids": unresolved,
        "residual_counts": counts,
        **_register_evidence_requirements("PENDING", main_commit, unresolved),
    }, missing_items


def _gate_requirements(
    gate: dict[str, Any],
    prs: dict[int, dict[str, Any]],
    snapshot_ref: str | None,
    snapshot_supplied: bool,
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for requirement in gate["requirements"]:
        refs = extract_pr_refs(requirement["text"])
        evidence_ids: list[str] = []
        problems: list[str] = []
        if refs:
            if not snapshot_supplied:
                problems.append("pr_snapshot_not_provided")
                status = "UNKNOWN"
            elif not snapshot_ref:
                problems.append("pr_snapshot_missing_or_unreadable")
                status = "UNKNOWN"
            else:
                statuses: list[str] = []
                for number in refs:
                    evidence_ids.append(f"PR-{number}")
                    pr = prs.get(number)
                    if pr is None:
                        problems.append(f"pr_not_in_snapshot:#{number}")
                        statuses.append("UNKNOWN")
                    else:
                        statuses.append(pr["status"])
                if "FAIL" in statuses:
                    status = "FAIL"
                elif "UNKNOWN" in statuses:
                    status = "UNKNOWN"
                else:
                    status = "PENDING"
                if status == "PENDING":
                    problems.append("formal_acceptance_pending")
        else:
            status = "PENDING"
            problems.append("evidence_not_machine_verifiable")
        rows.append(
            {
                "requirement_id": requirement["requirement_id"],
                "gate": requirement["gate"],
                "text": requirement["text"],
                "source_line": requirement["source_line"],
                "referenced_prs": refs,
                "evidence_ids": evidence_ids,
                "status": status,
                "missing_items": problems,
            }
        )
    return rows


def _gate_status(statuses: list[str]) -> str:
    if "FAIL" in statuses:
        return "FAIL"
    if "UNKNOWN" in statuses:
        return "UNKNOWN"
    return "PENDING"


def build_gate_map(
    *,
    root: Path | str = ROOT,
    plan_path: Path | str | None = None,
    register_path: Path | str | None = None,
    pr_snapshot_path: Path | str | None = None,
    main_commit: str = DEFAULT_MAIN_COMMIT,
) -> dict[str, Any]:
    """Build the Gate A-E evidence map. Read-only; statuses are UNKNOWN/PENDING/FAIL."""
    if not isinstance(main_commit, str) or not HEX40_RE.fullmatch(main_commit):
        raise GateEvidenceError(["bad_required_main_commit:" + str(main_commit)])
    root_path = Path(root)
    plan = _resolve_input(plan_path, root_path, DEFAULT_PLAN_REL)
    register = _resolve_input(register_path, root_path, DEFAULT_REGISTER_REL)
    snapshot = (
        _resolve_input(pr_snapshot_path, root_path, "")
        if pr_snapshot_path is not None
        else None
    )
    try:
        plan_bytes = plan.read_bytes()
    except OSError as error:
        raise GateEvidenceError(["plan_unreadable:" + str(error)[:160]]) from error
    gates_parsed = parse_gates(plan)
    register_evidence, register_missing = load_register(register, root_path, main_commit)
    snapshot_supplied = pr_snapshot_path is not None
    prs, snapshot_ref, snapshot_sha, snapshot_problems = load_pr_snapshot(
        snapshot, root_path
    )
    snapshot_missing: list[str] = [p for p in snapshot_problems]
    gate_reports: list[dict[str, Any]] = []
    all_evidence: dict[str, dict[str, Any]] = {}
    all_requirements: list[dict[str, Any]] = []
    for gate in gates_parsed:
        letter = gate["gate"]
        requirements = _gate_requirements(
            gate, prs, snapshot_ref, snapshot_supplied
        )
        all_requirements.extend(requirements)
        gate_refs = gate["pr_refs"]
        evidence: list[dict[str, Any]] = []
        missing_items: list[str] = []
        if not snapshot_supplied:
            missing_items.append("pr_snapshot_not_provided")
        elif snapshot_ref is None:
            missing_items.extend(snapshot_missing or ["pr_snapshot_missing_or_unreadable"])
        for number in gate_refs:
            pr = prs.get(number)
            if pr is None:
                evidence.append(_empty_gate_pr_evidence(number, snapshot_ref, main_commit))
                missing_items.append(f"pr_not_in_snapshot:#{number}")
            else:
                item = _pr_evidence(pr, snapshot_ref or "", main_commit)
                evidence.append(item)
                all_evidence[item["evidence_id"]] = item
        if snapshot_supplied and snapshot_ref is not None and not gate_refs:
            missing_items.append("no_referenced_pr_evidence")
        for requirement in requirements:
            missing_items.extend(
                f"{requirement['requirement_id']}:{item}"
                for item in requirement["missing_items"]
                if item not in {"formal_acceptance_pending"}
            )
        pr_statuses = [item["status"] for item in evidence]
        req_statuses = [item["status"] for item in requirements]
        if letter in {"D", "E"}:
            evidence.append(register_evidence)
            missing_items.extend(register_missing)
            pr_statuses.append(register_evidence["status"])
        if snapshot_supplied and snapshot_ref is None and gate_refs:
            pr_statuses.append("UNKNOWN")
        status = _gate_status(req_statuses + pr_statuses)
        owner_decisions = [
            f"M1 formal acceptance for Gate {letter} ({gate['title']}) is not "
            "recorded; this tool cannot write an acceptance status",
            "CI success and merged PRs are necessary evidence only, not Gate "
            f"{letter} acceptance",
        ]
        if letter in {"D", "E"}:
            owner_decisions.append(
                "M1 acceptance of P0-8 residual register remains PENDING "
                f"({register_evidence['status']})"
            )
        gate_reports.append(
            {
                "gate": letter,
                "title": gate["title"],
                "source_line": gate["section_line"],
                "referenced_prs": gate_refs,
                "requirements": requirements,
                "evidence": evidence,
                "status": status,
                "missing_items": sorted(set(missing_items)),
                "owner_decision_required": owner_decisions,
                "snapshot_status_text": gate["snapshot_status"],
            }
        )
    status = _gate_status([gate["status"] for gate in gate_reports])
    if register_evidence["status"] == "UNKNOWN" and status != "FAIL":
        status = "UNKNOWN"
    if snapshot_supplied and snapshot_ref is None and status != "FAIL":
        status = "UNKNOWN"
    missing_items = sorted(
        {item for gate in gate_reports for item in gate["missing_items"]}
    )
    missing_items.extend(register_missing)
    if snapshot_supplied and snapshot_ref is None:
        missing_items.extend(snapshot_missing or ["pr_snapshot_missing_or_unreadable"])
    owner_decisions = sorted(
        {item for gate in gate_reports for item in gate["owner_decision_required"]}
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "inputs": {
            "plan_ref": _display_ref(plan, root_path),
            "plan_sha256": _sha256(plan_bytes),
            "p0_8_register_ref": register_evidence["ref"],
            "p0_8_register_sha256": register_evidence["sha256"],
            "pr_snapshot_ref": snapshot_ref,
            "pr_snapshot_sha256": snapshot_sha,
            "pr_snapshot_supplied": snapshot_supplied,
            "required_main_commit": main_commit,
        },
        "gates": gate_reports,
        "requirements": all_requirements,
        "evidence": [register_evidence]
        + [all_evidence[key] for key in sorted(all_evidence)],
        "status": status,
        "status_vocabulary": list(STATUSES),
        "acceptance_claims": False,
        "acceptance_writes": False,
        "missing_items": sorted(set(missing_items)),
        "owner_decision_required": owner_decisions,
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
    lines = [
        "# Gate A–E Evidence Map",
        "",
        "> Evidence map only: not acceptance, not a Gate acceptance, not an approval",
        "> or merge. Status values are restricted to UNKNOWN, PENDING and FAIL; no",
        "> acceptance state is written by this tool.",
        "",
        f"- plan_ref: `{report['inputs']['plan_ref']}`",
        f"- plan_sha256: `{report['inputs']['plan_sha256']}`",
        f"- p0_8_register_ref: `{report['inputs']['p0_8_register_ref']}`",
        f"- pr_snapshot_ref: `{report['inputs']['pr_snapshot_ref']}`",
        f"- required_main_commit: `{report['inputs']['required_main_commit']}`",
        f"- generated_at_utc: {report['generated_at_utc']}",
        f"- status: **{report['status']}**",
        f"- acceptance_claims: {str(report['acceptance_claims']).lower()}",
        "",
        "## Gates",
        "",
        "| gate | title | status | requirements | evidence | missing_items |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for gate in report["gates"]:
        lines.append(
            "| "
            + " | ".join(
                _md_cell(value)
                for value in (
                    gate["gate"],
                    gate["title"],
                    gate["status"],
                    len(gate["requirements"]),
                    len(gate["evidence"]),
                    gate["missing_items"],
                )
            )
            + " |"
        )
    for gate in report["gates"]:
        lines.extend(
            [
                "",
                f"### Gate {gate['gate']} — {gate['title']} — {gate['status']}",
                "",
                "Requirements:",
                "",
            ]
        )
        for requirement in gate["requirements"]:
            lines.append(
                f"- {requirement['requirement_id']} ({requirement['status']}): "
                f"{requirement['text']}"
            )
        lines.extend(["", "Evidence:", ""])
        for item in gate["evidence"]:
            lines.append(
                f"- {item['evidence_id']} ({item['status']}): {item.get('detail', '')}; "
                f"required_tests={item.get('required_tests')}; "
                f"required_artifacts={item.get('required_artifacts')}; "
                f"required_main_commit={item.get('required_main_commit')}; "
                f"required_external_authorization={item.get('required_external_authorization')}; "
                f"missing_evidence={item.get('missing_evidence')}"
            )
        lines.extend(["", "Missing items:", ""])
        for item in gate["missing_items"] or ["—"]:
            lines.append(f"- {item}")
        lines.extend(["", "Owner decision required:", ""])
        for item in gate["owner_decision_required"]:
            lines.append(f"- {item}")
        lines.append("")
    lines.extend(
        [
            "",
            "## Aggregate",
            "",
            f"- status: **{report['status']}**",
            "- missing_items: " + (", ".join(report["missing_items"]) or "—"),
            "- owner_decision_required:",
        ]
    )
    for item in report["owner_decision_required"]:
        lines.append(f"  - {item}")
    return "\n".join(lines).rstrip() + "\n"


def resolve_output_path(path: Path, root: Path) -> Path:
    """Reject writes inside docs/acceptance or docs/plan and symlink targets."""
    root_resolved = root.resolve()
    candidate = path if path.is_absolute() else (root_resolved / path)
    if candidate.is_symlink():
        raise GateEvidenceError(["output_path_symlink_rejected"])
    resolved = candidate.resolve()
    for relative in FORBIDDEN_OUTPUT_ROOTS:
        forbidden = (root_resolved / relative).resolve()
        if resolved == forbidden or forbidden in resolved.parents:
            raise GateEvidenceError(
                ["acceptance_write_forbidden:" + str(path)]
                if relative == "docs/acceptance"
                else ["definitions_write_forbidden:" + str(path)]
            )
    return resolved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        default=str(ROOT),
        help="repository root used to resolve inputs and outputs",
    )
    parser.add_argument(
        "--plan",
        default=None,
        help="Gate A-E source (default: docs/plan/37-project-closeout-execution-backlog.md)",
    )
    parser.add_argument(
        "--register",
        default=None,
        help="P0-8 residual register JSON (default: docs/acceptance/p0-8-residual-register.json)",
    )
    parser.add_argument(
        "--pr-snapshot",
        default=None,
        help="optional read-only PR snapshot JSON",
    )
    parser.add_argument(
        "--main-commit",
        default=DEFAULT_MAIN_COMMIT,
        help="required main commit SHA for evidence (default: current main dd6bc071)",
    )
    parser.add_argument("--format", choices=("json", "md"), default="json")
    parser.add_argument(
        "--out",
        default=None,
        help="optional output path outside docs/acceptance and docs/plan",
    )
    args = parser.parse_args(argv)
    root = Path(args.root)
    try:
        report = build_gate_map(
            root=root,
            plan_path=args.plan,
            register_path=args.register,
            pr_snapshot_path=args.pr_snapshot,
            main_commit=args.main_commit,
        )
        rendered = (
            json.dumps(report, ensure_ascii=False, indent=2) + "\n"
            if args.format == "json"
            else render_markdown(report)
        )
        if args.out:
            output = resolve_output_path(Path(args.out), root)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
    except GateEvidenceError as error:
        print(
            json.dumps(
                {"error": "gate_evidence_map_invalid", "problems": error.problems}
            ),
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(rendered)
    return 1 if report["status"] == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
