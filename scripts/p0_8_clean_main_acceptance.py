#!/usr/bin/env python3
"""Read-only P0-8 clean-main acceptance aggregator (module:infra).

This tool never runs tests, never edits the frozen register, and never promotes
PARTIAL/REPRODUCED/NOT_RUN to PASS. It validates the frozen #419 register, reads
existing JUnit XML and source/worktree state, verifies the candidate clean
checkout HEAD, and reports frozen status separately from observed results.
Acceptance remains pending M1 acceptance until a separate M1/Owner decision.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

try:
    from scripts.p0_8_evidence_capture import validate_capture_bundle
except ImportError:  # direct script execution
    from p0_8_evidence_capture import validate_capture_bundle  # type: ignore[no-redef]
from typing import Any

REGISTER_SCHEMA = "p0-8-residual-register-v1"
MAPPING_SCHEMA = "p0-8-clean-main-mapping-v1"
OUTPUT_SCHEMA = "p0-8-clean-main-acceptance-v3"
DEFAULT_BASE_MAIN = "cd8c2cdcf984ed786b51fa5a4aebf80b2cfaf2c0"
STATUSES = ("PASS", "PARTIAL", "REPRODUCED", "NOT_RUN")
EXPECTED_COUNTS = {"PASS": 18, "PARTIAL": 9, "REPRODUCED": 4, "NOT_RUN": 5}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
REL_SAFE = re.compile(r"^[A-Za-z0-9._/-]+$")
MAX_JUNIT_FILES = 100
MAX_JUNIT_FILE_BYTES = 8 * 1024 * 1024
MAX_JUNIT_TOTAL_BYTES = 64 * 1024 * 1024
MAX_EVIDENCE_BYTES = 64 * 1024 * 1024
DISALLOWED_INPUT_KEYS = (
    "acceptance_decision",
    "accepted",
    "frozen_overrides",
    "override_statuses",
)


class InputError(ValueError):
    pass


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise InputError(f"{path}: root must be a JSON object")
    return value


def _safe_rel(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if value.startswith("/") or "\\" in value or value.startswith("../"):
        return False
    if ".." in Path(value).parts:
        return False
    return bool(REL_SAFE.fullmatch(value))


def _safe_under(base: Path, rel: str) -> Path:
    if not _safe_rel(rel):
        raise InputError("unsafe_relative_path:" + str(rel))
    base_resolved = base.resolve()
    current = base_resolved
    for part in rel.split("/"):
        current = current / part
        if current.is_symlink():
            raise InputError("symlink_not_allowed:" + rel)
    try:
        target_resolved = current.resolve()
    except OSError as exc:
        raise InputError("path_resolve_error:" + rel) from exc
    if base_resolved not in target_resolved.parents:
        raise InputError("path_escapes_base:" + rel)
    return current


def _node_parts(node: Any) -> tuple[str, str, str | None]:
    if not isinstance(node, str) or "::" not in node:
        raise InputError("invalid_test_node:" + str(node))
    parts = node.split("::")
    if len(parts) not in (2, 3):
        raise InputError("invalid_test_node:" + node)
    path, name = parts[0], parts[-1]
    class_name = parts[1] if len(parts) == 3 else None
    if not _safe_rel(path) or not path.startswith("tests/") or not path.endswith(".py"):
        raise InputError("invalid_test_node_path:" + node)
    if not name.isidentifier() or (class_name is not None and not class_name.isidentifier()):
        raise InputError("invalid_test_node_name:" + node)
    return path, name, class_name


def _validate_evidence_ref_list(refs: Any, cid: str, key: str) -> None:
    if not isinstance(refs, list):
        raise InputError("mapping_" + key + "_invalid:" + cid)
    for ref in refs:
        if isinstance(ref, str):
            if not ref.strip():
                raise InputError("mapping_" + key + "_invalid:" + cid)
            continue
        if not isinstance(ref, dict):
            raise InputError("mapping_" + key + "_invalid:" + cid)
        path = ref.get("path")
        sha = ref.get("sha256")
        if not isinstance(path, str) or not _safe_rel(path):
            raise InputError("mapping_" + key + "_path_invalid:" + cid)
        if not isinstance(sha, str) or not HEX64.fullmatch(sha):
            raise InputError("mapping_" + key + "_sha_invalid:" + cid)


def _validate_mapping(mapping: dict[str, Any]) -> None:
    if mapping.get("schema_version") != MAPPING_SCHEMA:
        raise InputError("mapping_schema_version_mismatch")
    if mapping.get("register_pr") != 419:
        raise InputError("mapping_register_pr_mismatch")
    if not isinstance(mapping.get("cases"), list) or not mapping["cases"]:
        raise InputError("mapping_cases_missing")
    seen: set[str] = set()
    for case in mapping["cases"]:
        if not isinstance(case, dict):
            raise InputError("mapping_case_invalid")
        cid = case.get("case_id")
        if not isinstance(cid, str) or not cid or cid in seen:
            raise InputError("mapping_case_id_invalid:" + str(cid))
        seen.add(cid)
        if case.get("frozen_status") not in STATUSES:
            raise InputError("mapping_frozen_status_invalid:" + cid)
        if not isinstance(case.get("primary_test_nodes"), list) or not isinstance(
            case.get("supplemental_test_nodes"), list
        ):
            raise InputError("mapping_test_nodes_invalid:" + cid)
        nodes = case["primary_test_nodes"] + case["supplemental_test_nodes"]
        if len(nodes) != len(set(nodes)):
            raise InputError("mapping_duplicate_test_nodes:" + cid)
        for node in nodes:
            _node_parts(node)
        if case.get("required_test_nodes") != nodes:
            raise InputError("mapping_required_test_nodes_mismatch:" + cid)
        for ref_key in ("evidence_refs", "local_evidence_refs"):
            _validate_evidence_ref_list(case.get(ref_key), cid, ref_key)


def _validate_register_mapping(
    register: dict[str, Any], mapping: dict[str, Any], base_main: str | None
) -> dict[str, dict[str, Any]]:
    _validate_mapping(mapping)
    for doc_name, doc in (("register", register), ("mapping", mapping)):
        for bad_key in DISALLOWED_INPUT_KEYS:
            if bad_key in doc:
                raise InputError("caller_override_not_allowed:" + doc_name + ":" + bad_key)
    if register.get("schema_version") != REGISTER_SCHEMA:
        raise InputError("register_schema_version_mismatch")
    if not HEX40.fullmatch(str(register.get("base_main_sha", ""))):
        raise InputError("register_base_main_sha_invalid")
    if base_main is not None and register["base_main_sha"] != base_main:
        raise InputError("base_main_sha_mismatch")
    if mapping.get("base_main_sha") != register["base_main_sha"]:
        raise InputError("mapping_base_main_sha_mismatch")
    for key in ("matrix_sha256", "records_sha256"):
        if key in register and not HEX64.fullmatch(str(register[key])):
            raise InputError("register_hash_invalid:" + key)
    cases = register.get("cases")
    if not isinstance(cases, list) or len(cases) != 36:
        raise InputError("register_denominator_invalid")
    if register.get("frozen_denominator") != 36:
        raise InputError("register_frozen_denominator_invalid")
    if register.get("counts") != EXPECTED_COUNTS:
        raise InputError("register_frozen_counts_invalid")
    seen: set[str] = set()
    by_id: dict[str, dict[str, Any]] = {}
    counts = {status: 0 for status in STATUSES}
    for case in cases:
        if not isinstance(case, dict):
            raise InputError("register_case_invalid")
        cid = case.get("case_id")
        if not isinstance(cid, str) or not cid or cid in seen:
            raise InputError("register_case_id_invalid:" + str(cid))
        seen.add(cid)
        status = case.get("result_status")
        if status not in STATUSES:
            raise InputError("register_status_invalid:" + cid)
        counts[status] += 1
        by_id[cid] = case
    if counts != EXPECTED_COUNTS:
        raise InputError("register_case_counts_mismatch")
    mapping_by_id = {c["case_id"]: c for c in mapping["cases"]}
    if set(mapping_by_id) != seen or len(mapping["cases"]) != 36:
        raise InputError("mapping_case_set_mismatch")
    if mapping.get("frozen_counts") != EXPECTED_COUNTS:
        raise InputError("mapping_frozen_counts_invalid")
    for cid, register_case in by_id.items():
        mp_case = mapping_by_id[cid]
        if mp_case.get("frozen_status") != register_case["result_status"]:
            raise InputError("mapping_frozen_status_mismatch:" + cid)
        for ref_key in ("evidence_refs", "local_evidence_refs"):
            reg_refs = register_case.get(ref_key) or []
            if not isinstance(reg_refs, list) or mp_case.get(ref_key) != reg_refs:
                raise InputError("mapping_" + ref_key + "_mismatch:" + cid)
    return {cid: {"register": by_id[cid], "mapping": mapping_by_id[cid]} for cid in by_id}


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _check_clean_worktree(
    source_root: Path, candidate_head: str, base_main: str, main_ref: str | None = None
) -> dict[str, Any]:
    if not HEX40.fullmatch(candidate_head):
        raise InputError("candidate_head_invalid")
    if not Hex40(base_main):
        raise InputError("base_main_sha_invalid")
    if not source_root.is_dir():
        raise InputError("source_root_missing")
    inside = _git(source_root, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        raise InputError("source_root_not_git_worktree")
    head = _git(source_root, "rev-parse", "HEAD")
    if head.returncode != 0:
        raise InputError("candidate_head_unavailable")
    actual_head = head.stdout.strip()
    if actual_head != candidate_head:
        raise InputError("candidate_head_mismatch:" + actual_head)
    status = _git(source_root, "status", "--porcelain")
    if status.returncode != 0 or status.stdout.strip():
        raise InputError("candidate_worktree_not_clean")
    if _git(source_root, "cat-file", "-e", base_main + "^{commit}").returncode != 0:
        raise InputError("base_main_commit_missing")
    ancestor = _git(source_root, "merge-base", "--is-ancestor", base_main, candidate_head)
    if ancestor.returncode != 0:
        raise InputError("base_main_not_ancestor")
    resolved_main_ref = None
    if main_ref:
        ref = _git(source_root, "rev-parse", "--verify", main_ref + "^{commit}")
        if ref.returncode != 0:
            raise InputError("main_ref_unavailable:" + main_ref)
        resolved_main_ref = ref.stdout.strip()
        if resolved_main_ref != candidate_head:
            raise InputError("candidate_head_not_main_ref:" + resolved_main_ref)
    return {
        "head": actual_head,
        "clean": True,
        "base_main": base_main,
        "main_ref": main_ref,
        "main_ref_commit": resolved_main_ref,
    }


def Hex40(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX40.fullmatch(value))


def _parse_junit(junit_dir: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    if not junit_dir.is_dir():
        raise InputError("junit_dir_missing")
    files = sorted(p for p in junit_dir.iterdir() if p.name.endswith(".xml"))
    if not files or len(files) > MAX_JUNIT_FILES:
        raise InputError("junit_file_count_invalid")
    results: dict[str, dict[str, Any]] = {}
    used_files: list[str] = []
    total = 0
    for path in files:
        if path.is_symlink() or not path.is_file():
            raise InputError("junit_file_not_regular:" + path.name)
        size = path.stat().st_size
        total += size
        if size > MAX_JUNIT_FILE_BYTES or total > MAX_JUNIT_TOTAL_BYTES:
            raise InputError("junit_too_large:" + path.name)
        data = path.read_bytes()
        upper = data.upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            raise InputError("junit_dtd_not_allowed:" + path.name)
        try:
            root = ET.fromstring(data)
        except ET.ParseError as exc:
            raise InputError("junit_xml_invalid:" + path.name) from exc
        used_files.append(path.name)
        for case in root.iter("testcase"):
            name = case.attrib.get("name")
            classname = case.attrib.get("classname")
            file_attr = case.attrib.get("file")
            if not name:
                raise InputError("junit_testcase_name_missing:" + path.name)
            node = None
            if file_attr and _safe_rel(file_attr) and file_attr.endswith(".py"):
                node = file_attr + "::" + name
            elif classname:
                cls_path = classname
                if cls_path.startswith("tests."):
                    cls_path = cls_path.replace(".", "/") + ".py"
                elif cls_path.endswith(".py") and "/" in cls_path:
                    cls_path = cls_path
                else:
                    cls_path = None
                if cls_path and _safe_rel(cls_path):
                    node = cls_path + "::" + name
            if node is None:
                continue
            if case.find("failure") is not None:
                outcome = "failed"
            elif case.find("error") is not None:
                outcome = "error"
            elif case.find("skipped") is not None:
                outcome = "skipped"
            else:
                outcome = "passed"
            if node in results:
                raise InputError("duplicate_junit_testcase:" + node)
            results[node] = {"outcome": outcome, "file": path.name}
    return results, used_files


def _source_node_presence(source_root: Path, nodes: list[str]) -> dict[str, dict[str, Any]]:
    cache: dict[str, Any] = {}
    out: dict[str, dict[str, Any]] = {}
    for node in nodes:
        rel_path, name, class_name = _node_parts(node)
        try:
            path = _safe_under(source_root, rel_path)
        except InputError:
            out[node] = {"present": False, "reason": "unsafe_source_path"}
            continue
        if rel_path not in cache:
            if not path.is_file():
                cache[rel_path] = None
            else:
                try:
                    tree = ast.parse(path.read_text(encoding="utf-8"))
                    cache[rel_path] = tree
                except (OSError, UnicodeDecodeError, SyntaxError):
                    cache[rel_path] = None
        tree = cache[rel_path]
        if tree is None:
            out[node] = {"present": False, "reason": "source_file_missing_or_unparseable"}
            continue
        present = False
        if class_name is None:
            present = any(
                isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name
                for item in tree.body
            )
        else:
            for item in tree.body:
                if isinstance(item, ast.ClassDef) and item.name == class_name:
                    present = any(
                        isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and sub.name == name
                        for sub in item.body
                    )
        out[node] = {"present": present, "reason": None if present else "test_function_missing"}
    return out


def _verify_evidence(register_case: dict[str, Any], evidence_root: Path | None) -> dict[str, Any]:
    refs = register_case.get("evidence_refs") or []
    if evidence_root is None:
        return {"status": "not_checked", "items": [], "note": "evidence-root not supplied"}
    if not isinstance(refs, list):
        raise InputError("register_evidence_refs_invalid:" + str(register_case.get("case_id")))
    items: list[dict[str, Any]] = []
    errors = 0
    for raw in refs:
        package = None
        if isinstance(raw, dict):
            rel = raw.get("path")
            expected = raw.get("sha256")
            package = raw.get("package")
            if not isinstance(rel, str) or not rel.strip():
                raise InputError("evidence_ref_invalid:" + str(register_case.get("case_id")))
        elif isinstance(raw, str) and raw.strip():
            tokens = raw.split()
            rel = tokens[0]
            expected = None
            for tok in tokens[1:]:
                if tok.startswith("sha256="):
                    expected = tok[len("sha256=") :]
        else:
            raise InputError("evidence_ref_invalid:" + str(register_case.get("case_id")))
        try:
            path = _safe_under(evidence_root, rel)
        except InputError:
            items.append({"ref": rel, "package": package, "status": "unsafe_path"})
            errors += 1
            continue
        if not path.is_file():
            items.append(
                {
                    "ref": rel,
                    "package": package,
                    "status": "missing",
                    "expected_sha256": expected,
                }
            )
            errors += 1
            continue
        if path.stat().st_size > MAX_EVIDENCE_BYTES:
            items.append({"ref": rel, "package": package, "status": "too_large"})
            errors += 1
            continue
        actual = _sha256_file(path)
        if expected is not None and actual != expected:
            items.append(
                {
                    "ref": rel,
                    "package": package,
                    "status": "sha_mismatch",
                    "expected_sha256": expected,
                }
            )
            errors += 1
        else:
            items.append({"ref": rel, "package": package, "status": "verified", "sha256": actual})
    return {"status": "verified" if errors == 0 else "issues", "items": items, "issues": errors}


def _aggregate_observed(
    nodes: list[str], junit: dict[str, dict[str, Any]], presence: dict[str, dict[str, Any]]
) -> tuple[str, list[dict[str, Any]]]:
    observations = []
    outcomes = []
    for node in nodes:
        junit_item = junit.get(node)
        outcome = junit_item["outcome"] if junit_item else "missing"
        outcomes.append(outcome)
        observations.append(
            {
                "node": node,
                "node_present": presence[node]["present"],
                "presence_reason": presence[node]["reason"],
                "observed": outcome,
                "junit_file": junit_item["file"] if junit_item else None,
            }
        )
    if not nodes:
        return "not_run", observations
    if "failed" in outcomes:
        return "failed", observations
    if "error" in outcomes:
        return "error", observations
    if all(o == "passed" for o in outcomes):
        return "passed", observations
    if any(o == "passed" for o in outcomes):
        return "partial", observations
    if "skipped" in outcomes:
        return "skipped", observations
    return "missing", observations


def analyze(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    source_root = Path(args.source_root)
    register_path = Path(args.register)
    mapping_path = Path(args.mapping)
    register = _load_json(register_path)
    mapping = _load_json(mapping_path)
    register_cases = _validate_register_mapping(register, mapping, args.base_main_sha)
    worktree = _check_clean_worktree(
        source_root, args.candidate_head, args.base_main_sha, args.main_ref
    )
    optional_hashes: dict[str, str] = {}
    for arg_name, file_key, register_key in (
        ("matrix_file", "matrix_sha256", "matrix_sha256"),
        ("records_file", "records_sha256", "records_sha256"),
    ):
        supplied = getattr(args, arg_name, None)
        if supplied:
            path = Path(supplied)
            if not path.is_file():
                raise InputError(file_key.replace("_sha256", "") + "_file_missing")
            actual = _sha256_file(path)
            expected = register.get(register_key)
            if not expected or actual != expected:
                raise InputError(file_key + "_mismatch")
            optional_hashes[file_key] = actual
    junit, junit_files = _parse_junit(Path(args.junit_dir))
    evidence_root = Path(args.evidence_root) if args.evidence_root else None
    if evidence_root is not None and not evidence_root.is_dir():
        raise InputError("evidence_root_missing")
    all_nodes = sorted(
        {
            n
            for item in register_cases.values()
            for n in item["mapping"]["primary_test_nodes"]
            + item["mapping"]["supplemental_test_nodes"]
        }
    )
    presence = _source_node_presence(source_root, all_nodes)
    cases_out: list[dict[str, Any]] = []
    frozen_counts = {status: 0 for status in STATUSES}
    observed_counts: dict[str, int] = {}
    delta_counts: dict[str, int] = {}
    regressions: list[str] = []
    candidates: list[str] = []
    for cid, item in register_cases.items():
        reg = item["register"]
        mp = item["mapping"]
        frozen = reg["result_status"]
        frozen_counts[frozen] += 1
        nodes = mp["primary_test_nodes"] + mp["supplemental_test_nodes"]
        aggregate, observations = _aggregate_observed(nodes, junit, presence)
        observed_counts[aggregate] = observed_counts.get(aggregate, 0) + 1
        all_nodes_present = bool(nodes) and all(o["node_present"] for o in observations)
        if frozen == "PASS":
            if aggregate in ("failed", "error"):
                delta = "regression"
                reason = "frozen PASS observed failure/error on candidate; requires investigation"
                regressions.append(cid)
            elif aggregate == "passed" and all_nodes_present:
                delta = "unchanged"
                reason = "frozen PASS control passed on candidate; status copied unchanged"
            else:
                delta = "not_run"
                reason = "frozen PASS was not observed as passed with all mapped nodes present; not upgraded"  # noqa: E501
        else:
            if aggregate == "passed" and all_nodes_present:
                delta = "candidate_for_m1_review"
                reason = "observed passed on candidate, but frozen non-PASS status is NOT upgraded; M1 acceptance required"  # noqa: E501
                candidates.append(cid)
            else:
                delta = "unchanged"
                reason = "frozen non-PASS status copied unchanged"
        delta_counts[delta] = delta_counts.get(delta, 0) + 1
        evidence = _verify_evidence(reg, evidence_root)
        cases_out.append(
            {
                "case_id": cid,
                "category": reg.get("category"),
                "frozen_status": frozen,
                "frozen_status_unchanged": True,
                "observed": aggregate,
                "observations": observations,
                "all_mapped_nodes_present": all_nodes_present,
                "delta_classification": delta,
                "non_promotion_reason": reason,
                "source_prs": mp.get("related_prs"),
                "register_pr": mp.get("register_pr"),
                "primary_test_nodes": mp["primary_test_nodes"],
                "supplemental_test_nodes": mp["supplemental_test_nodes"],
                "register_test_node": mp.get("register_test_node"),
                "surfaces": mp.get("surfaces"),
                "test_environment": mp.get("test_environment"),
                "upgrade_blocker": reg.get("blocking_dependency"),
                "evidence_verification": evidence,
            }
        )
    capture_supplied = bool(args.capture_manifest)
    if capture_supplied:
        manifest_path = Path(args.capture_manifest)
        capture_root = Path(args.capture_root) if args.capture_root else manifest_path.parent
        provenance = validate_capture_bundle(manifest_path, capture_root, args.candidate_head)
    else:
        provenance = {
            "state": "untrusted_observed_input",
            "ok": False,
            "official_observed": False,
            "errors": ["capture_manifest_missing"],
        }
    provenance = {
        "state": provenance.get("state", "untrusted_observed_input"),
        "official_observed": bool(provenance.get("official_observed")),
        "attestation": provenance.get("attestation", "not_available_pending_P0-10"),
        "capture_method": provenance.get("capture_method"),
        "api_base": provenance.get("api_base"),
        "repository_id": provenance.get("repository_id"),
        "workflow_id": provenance.get("workflow_id"),
        "capture_manifest_sha256": provenance.get("capture_manifest_sha256"),
        "workflow": provenance.get("workflow"),
        "required_jobs": provenance.get("required_jobs"),
        "errors": list(provenance.get("errors") or []),
    }
    report = {
        "schema_version": OUTPUT_SCHEMA,
        "provenance": provenance,
        "candidate": {
            "head": worktree["head"],
            "clean_worktree": worktree["clean"],
            "base_main_sha": args.base_main_sha,
            "main_ref": worktree["main_ref"],
            "main_ref_commit": worktree["main_ref_commit"],
            "run_id": args.run_id,
        },
        "inputs": {
            "register_sha256": _sha256_file(register_path),
            "capture_manifest_supplied": capture_supplied,
            "mapping_sha256": _sha256_file(mapping_path),
            "matrix_sha256": optional_hashes.get("matrix_sha256"),
            "records_sha256": optional_hashes.get("records_sha256"),
            "junit_files": junit_files,
            "evidence_root_checked": evidence_root is not None,
        },
        "frozen_denominator": 36,
        "frozen_counts": frozen_counts,
        "observed_counts": dict(sorted(observed_counts.items())),
        "delta_counts": dict(sorted(delta_counts.items())),
        "regressions": sorted(regressions),
        "required_pass_incomplete": sorted(
            case["case_id"]
            for case in cases_out
            if case["frozen_status"] == "PASS" and case["delta_classification"] != "unchanged"
        ),
        "evidence_issues": sum(
            case["evidence_verification"].get("issues", 0) for case in cases_out
        ),
        "candidate_for_m1_review": sorted(candidates),
        "acceptance_decision": "NOT_ACCEPTED_M1_PENDING",
        "acceptance_note": "Frozen statuses are never upgraded by this tool. Clean-main acceptance requires merged PRs, official clean-main rerun, and explicit M1 acceptance.",  # noqa: E501
        "cases": cases_out,
    }
    report["report_sha256"] = _sha256_bytes(_canonical_json(report).encode("utf-8"))
    exit_code = (
        1
        if report["regressions"] or report["required_pass_incomplete"] or report["evidence_issues"]
        else 0
    )
    if capture_supplied and not provenance["official_observed"]:
        exit_code = 3
    return report, exit_code


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# P0-8 clean-main acceptance aggregate (read-only)",
        "",
        f"- candidate_head: {report['candidate']['head']}",
        f"- clean_worktree: {report['candidate']['clean_worktree']}",
        f"- base_main_sha: {report['candidate']['base_main_sha']}",
        f"- run_id: {report['candidate']['run_id']}",
        f"- frozen_denominator: {report['frozen_denominator']}",
        f"- frozen_counts: {report['frozen_counts']}",
        f"- observed_counts: {report['observed_counts']}",
        f"- delta_counts: {report['delta_counts']}",
        f"- required_pass_incomplete: {report['required_pass_incomplete']}",
        f"- evidence_issues: {report['evidence_issues']}",
        f"- report_sha256: {report.get('report_sha256')}",
        f"- acceptance_decision: {report['acceptance_decision']}",
        f"- provenance_state: {report['provenance']['state']}",
        f"- official_observed: {report['provenance']['official_observed']}",
        f"- provenance_attestation: {report['provenance']['attestation']}",
        f"- capture_method: {report['provenance']['capture_method']}",
        f"- provenance_errors: {', '.join(report['provenance']['errors']) or 'none'}",
        "",
        "| Case | Category | Frozen | Observed | Delta | Register PR | Source PRs | Primary node(s) | Non-promotion / regression reason |",  # noqa: E501
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for case in report["cases"]:
        nodes = (
            "<br>".join(case["primary_test_nodes"] + case["supplemental_test_nodes"]) or "(none)"
        )
        lines.append(
            "| {cid} | {cat} | {frozen} | {obs} | {delta} | {rpr} | {spr} | {nodes} | {reason} |".format(  # noqa: E501
                cid=case["case_id"],
                cat=case.get("category") or "",
                frozen=case["frozen_status"],
                obs=case["observed"],
                delta=case["delta_classification"],
                rpr=case.get("register_pr") or "",
                spr=", ".join(case.get("source_prs") or []),
                nodes=nodes.replace("|", "\\|"),
                reason=case["non_promotion_reason"].replace("|", "\\|"),
            )
        )
    lines.append("")
    lines.append(
        "This report never turns PARTIAL/REPRODUCED/NOT_RUN into PASS. M1 acceptance is pending."
    )
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only P0-8 clean-main acceptance aggregator")
    parser.add_argument("--register", default="docs/acceptance/p0-8-residual-register.json")
    parser.add_argument("--mapping", default="docs/acceptance/p0-8-clean-main-mapping.json")
    parser.add_argument("--source-root", required=True)
    parser.add_argument("--candidate-head", required=True)
    parser.add_argument("--base-main-sha", default=DEFAULT_BASE_MAIN)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--junit-dir", required=True)
    parser.add_argument("--evidence-root")
    parser.add_argument("--main-ref")
    parser.add_argument("--matrix-file")
    parser.add_argument("--records-file")
    parser.add_argument("--capture-manifest")
    parser.add_argument("--capture-root")
    parser.add_argument("--json-out")
    parser.add_argument("--markdown-out")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        report, code = analyze(args)
    except InputError as exc:
        print(
            json.dumps({"error": "input_error", "detail": str(exc)}, ensure_ascii=False),
            file=sys.stderr,
        )
        return 2
    text = json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    sys.stdout.write(text)
    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
    if args.markdown_out:
        out = Path(args.markdown_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_render_markdown(report), encoding="utf-8")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
