#!/usr/bin/env python3
"""Check the canonical B-line/S1/S2/S3 evidence ledger and checksums.

The human-readable story is docs/plan/35-evidence-ledger.md.  This script is
the machine check: it compares benchmark/b-line/summary/evidence-index.json
against the manifest, the canonical gate, active compliance files, active
evidence directories and every SHA256SUMS beneath the summary tree.

Usage:
    python scripts/check_evidence_index.py
    python scripts/check_evidence_index.py --json

Exit code 0 means every checked invariant holds; 1 means at least one drift
was found.  A non-zero result must block any new general-repair claim until
the ledger is reconciled again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SUMMARY_REL = Path("benchmark/b-line/summary")
INDEX_REL = SUMMARY_REL / "evidence-index.json"
MANIFEST_REL = Path("benchmark/b-line/cases/manifest.json")
CANONICAL_GATE_REL = SUMMARY_REL / "2026-12-13-universality/2026-12-13-universality"
HISTORICAL_GATE_REL = SUMMARY_REL / "2026-12-13-universality"
ACTIVE_PREFIX = "2026-12-14-"
FINAL_REL = Path("docs/FINAL-2026-12-14.md")
README_REL = SUMMARY_REL / "README.md"
HISTORICAL_MARKERS = [
    SUMMARY_REL / "HISTORICAL.md",
    SUMMARY_REL / "2026-12-13-universality" / "HISTORICAL.md",
]
PLAN35_REL = Path("docs/plan/35-evidence-ledger.md")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path, errors: list[str], label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{label}: cannot read {path}: {exc}")
        return None


def validate_sha256sums_file(path: Path, *, complete: bool = False) -> list[str]:
    """Validate one SHA256SUMS file; optionally require it to list every file."""
    errors: list[str] = []
    if not path.is_file():
        return [f"checksum manifest missing: {path}"]
    listed: set[Path] = set()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return [f"cannot read {path}: {exc}"]
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        parts = line.split(None, 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            errors.append(f"{path}:{lineno}: malformed checksum line")
            continue
        expected, rel_text = parts[0], parts[1].strip()
        if rel_text.startswith(("/", "\\")) or ".." in Path(rel_text).parts:
            errors.append(f"{path}:{lineno}: path escapes directory: {rel_text}")
            continue
        target = (path.parent / rel_text).resolve()
        try:
            target.relative_to(path.parent.resolve())
        except ValueError:
            errors.append(f"{path}:{lineno}: path escapes directory: {rel_text}")
            continue
        if not target.is_file():
            errors.append(f"{path}:{lineno}: missing file: {rel_text}")
            continue
        listed.add(target)
        actual = _sha256_file(target)
        if actual != expected:
            errors.append(f"{path}:{lineno}: sha256 mismatch: {rel_text}")
    if complete and path.parent.is_dir():
        actual_files = {
            item.resolve()
            for item in path.parent.rglob("*")
            if item.is_file() and item.name != "SHA256SUMS"
        }
        base = path.parent.resolve()
        missing = sorted(item.relative_to(base).as_posix() for item in actual_files - listed)
        extra = sorted(item.relative_to(base).as_posix() for item in listed - actual_files)
        if missing:
            errors.append(f"{path}: {len(missing)} file(s) not listed: {missing[:5]}")
        if extra:
            errors.append(f"{path}: {len(extra)} listed file(s) absent: {extra[:5]}")
    return errors


def _post_gate_label(index: dict[str, Any]) -> str:
    """Derive the post-gate probe label (e.g. CWE-476) from missing case ids."""
    gate = index.get("gate") or {}
    labels: set[str] = set()
    for case_id in gate.get("supported_cases_missing_from_gate") or []:
        match = re.search(r"cwe(\d+)", str(case_id), re.IGNORECASE)
        if match:
            labels.add("CWE-" + match.group(1))
        else:
            prefix = str(case_id).split("-", 1)[0]
            if prefix:
                labels.add(prefix)
    return "/".join(sorted(labels)) if labels else "supported"


def canonical_claim_phrase(index: dict[str, Any]) -> str:
    """Canonical claim line derived from evidence-index.json (not hand-copied).

    Gate count/verified count, post-gate probe count/label, compliance and
    behaviour-only counts all come from the index, so rebuilding the gate or
    adding cases changes the required line automatically.
    """
    counts = (index.get("manifest") or {}).get("counts") or {}
    gate = index.get("gate") or {}
    compliance = index.get("compliance") or {}
    post_gate = len(gate.get("supported_cases_missing_from_gate") or [])
    label = _post_gate_label(index)
    return (
        f"manifest {counts.get('total')} records / {counts.get('supported')} supported / "
        f"{counts.get('unsupported')} unsupported; {gate.get('run_cases')}-case gate "
        f"{gate.get('verified_cases')} verified; post-gate {label} {post_gate} cases; "
        f"compliance-covered {compliance.get('covered_case_count')} cases; "
        f"behaviour-only {compliance.get('behaviour_only_case_count')} cases"
    )


def semantic_claim_phrases(index: dict[str, Any]) -> tuple[str, ...]:
    """Label-bound phrases in FINAL 11.5, derived from index values."""
    counts = (index.get("manifest") or {}).get("counts") or {}
    gate = index.get("gate") or {}
    compliance = index.get("compliance") or {}
    post_gate = len(gate.get("supported_cases_missing_from_gate") or [])
    label = _post_gate_label(index)
    return (
        f"{counts.get('total')} records / {counts.get('supported')} supported / "
        f"{counts.get('unsupported')} unsupported",
        f"{gate.get('run_cases')}-case gate",
        f"{post_gate} 个 post-gate {label} probes",
        f"独立 compliance 覆盖 **{compliance.get('covered_case_count')}** 个 cases",
        f"其余 **{compliance.get('behaviour_only_case_count')}** 个",
        "legacy behaviour-only",
        f"{counts.get('supported')}-case gate",
    )


FORBIDDEN_CLAIM_SWAPS = (
    "8 behaviour-only",
    "8 behaviour only",
    "8 legacy",
    "behaviour-only 8",
    "behaviour only 8",
    "legacy 8",
    "11 compliance-covered",
    "11 compliance covered",
    "11 independent compliance",
    "compliance-covered 11",
    "compliance covered 11",
    "independent compliance 11",
    "44 supported",
    "44 unsupported",
    "supported 44",
    "unsupported 44",
    "19 records",
    "19 unsupported",
    "records 19",
    "unsupported 19",
    "25 records",
    "25 supported",
    "records 25",
    "supported 25",
)


def _marker_link_errors(root: Path, rel: str, text: str) -> list[str]:
    errors: list[str] = []
    root_resolved = root.resolve()
    marker_dir = (root / rel).parent
    for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", text):
        target = target.split("#", 1)[0].strip()
        if not target or target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (marker_dir / target).resolve()
        if not resolved.exists():
            errors.append(
                f"docs: historical marker {rel} has broken link {target!r}"
            )
        elif not resolved.is_relative_to(root_resolved):
            errors.append(
                f"docs: historical marker {rel} link {target!r} resolves "
                f"outside repository root ({resolved})"
            )
    # Inline code spans that are markdown link labels (e.g. [`x`](x)) are
    # display text, not standalone path references; drop link constructs first.
    inline_text = re.sub(r"\[[^\]]*\]\([^)]+\)", "", text)
    for span in re.findall(r"`([^`]+)`", inline_text):
        ref = span.strip()
        if not ref or " " in ref or ref.startswith(
                ("http://", "https://", "mailto:")):
            continue
        looks_path = ("/" in ref) or bool(
            re.search(r"\.(md|json|py|log|txt|elf|yml|yaml)$", ref))
        if not looks_path:
            continue
        resolved_ref = None
        for base in (marker_dir, root_resolved):
            candidate = (base / ref).resolve()
            if candidate.exists():
                resolved_ref = candidate
                break
        if resolved_ref is None:
            errors.append(
                f"docs: historical marker {rel} references missing path {ref!r}"
            )
        elif not resolved_ref.is_relative_to(root_resolved):
            errors.append(
                f"docs: historical marker {rel} path {ref!r} resolves outside "
                f"repository root ({resolved_ref})"
            )
    for command in re.findall(r"python\s+(scripts/[A-Za-z0-9_./-]+\.py)", text):
        if not (root / command).is_file():
            errors.append(
                f"docs: historical marker {rel} references missing command "
                f"target {command!r}"
            )
    for stale in ("EVIDENCE-INDEX.md", "scripts/evidence_index.py"):
        if stale in text:
            errors.append(
                f"docs: historical marker {rel} references non-existent "
                f"{stale!r}"
            )
    return errors


def validate_claim_docs(
    final_text: str,
    readme_text: str,
    markers: dict[str, str] | None = None,
    *,
    index: dict[str, Any],
    plan_text: str | None = None,
    root: Path | None = None,
) -> list[str]:
    """WS1: FINAL 11.5 banner/pointer/canonical numbers, README, markers, links.

    The canonical claim line is derived from evidence-index.json and must
    appear verbatim in FINAL 11.5, the summary README and plan/35; swapped
    number/label pairs are rejected explicitly.
    """
    errors: list[str] = []
    start = final_text.find("## 11.5")
    if start == -1:
        errors.append("docs: FINAL section 11.5 is missing")
        section = ""
    else:
        end = final_text.find("\n## ", start + 1)
        section = final_text[start:end if end != -1 else len(final_text)]
    post_token = f"post-gate {_post_gate_label(index)}"
    required = (
        "Superseded", "WS1", CANONICAL_GATE_REL.as_posix(),
        "post-gate", post_token, "plan/35-evidence-ledger.md",
        "evidence-index.json",
    )
    for token in required:
        if token not in section:
            errors.append(f"docs: FINAL 11.5 missing WS1 token {token!r}")
    semantic_phrases = semantic_claim_phrases(index)
    for phrase in semantic_phrases:
        if phrase not in section:
            errors.append(
                f"docs: FINAL 11.5 missing semantic claim phrase {phrase!r}"
            )
    phrase = canonical_claim_phrase(index)
    for label, text in (
        ("FINAL 11.5", section),
        ("summary README", readme_text),
        ("plan/35", plan_text or ""),
    ):
        if phrase not in text:
            errors.append(
                f"docs: {label} missing canonical claim phrase derived from "
                f"evidence-index.json: {phrase!r}"
            )
    for label, text in (
        ("FINAL 11.5", section),
        ("summary README", readme_text),
        ("plan/35", plan_text or ""),
    ):
        for bad in FORBIDDEN_CLAIM_SWAPS:
            if bad in text:
                errors.append(
                    f"docs: {label} contains swapped/inconsistent claim "
                    f"phrase {bad!r}"
                )
    # `19/19` is forbidden in the FINAL 11.5 claim body; README/plan-35 may
    # quote it only inside their explicit "never write" wording rules.
    if "19/19" in section:
        errors.append("docs: FINAL 11.5 contains forbidden 19/19 wording")
    for token in (
        "plan/35-evidence-ledger.md", "evidence-index.json",
        "check_evidence_index.py",
    ):
        if token not in readme_text:
            errors.append(f"docs: summary README missing WS1 pointer {token!r}")
    if "2 known mismatches" in readme_text:
        errors.append(
            "docs: summary README still describes the reconciled SHA256SUMS "
            "as 2 known mismatches"
        )
    for rel, text in (markers or {}).items():
        if "historical" not in text.lower():
            errors.append(f"docs: historical marker {rel} does not say historical")
        if "2026-12-13-universality" not in text:
            errors.append(
                f"docs: historical marker {rel} does not point at the "
                "2026-12-13-universality snapshot or its nested canonical copy"
            )
        if root is not None:
            errors.extend(_marker_link_errors(root, rel, text))
    return errors


def validate_index(index: dict[str, Any], root: Path = ROOT) -> tuple[list[str], dict[str, Any]]:
    """Validate index fields against the actual files under ``root``."""
    errors: list[str] = []
    report: dict[str, Any] = {}
    summary = root / SUMMARY_REL
    if index.get("schema_version") != 1 or index.get("kind") != "b-line-evidence-index":
        errors.append("index: expected schema_version=1 and kind='b-line-evidence-index'")

    manifest_path = root / str(index.get("manifest", {}).get("path", ""))
    manifest = _load_json(manifest_path, errors, "manifest")
    records = manifest.get("records", []) if isinstance(manifest, dict) else []
    supported = sorted(r["case_id"] for r in records if r.get("status") == "supported")
    unsupported = sorted(r["case_id"] for r in records if r.get("status") == "unsupported")
    actual_counts = {
        "total": len(records),
        "supported": len(supported),
        "unsupported": len(unsupported),
    }
    supported_records = [r for r in records if r.get("status") == "supported"]
    actual_by_class = dict(
        sorted(Counter(r["defect_class"] for r in supported_records).items())
    )
    actual_distinct = {
        "total": len({r["vuln_elf_sha256"] for r in records}),
        "supported": len({r["vuln_elf_sha256"] for r in records if r.get("status") == "supported"}),
    }
    expected_manifest = index.get("manifest", {})
    if manifest_path != root / MANIFEST_REL:
        errors.append(f"manifest: unexpected path {expected_manifest.get('path')!r}")
    if manifest_path.is_file() and _sha256_file(manifest_path) != expected_manifest.get("sha256"):
        errors.append("manifest: sha256 differs from index")
    if expected_manifest.get("counts") != actual_counts:
        errors.append(
            f"manifest: counts {expected_manifest.get('counts')} != actual {actual_counts}"
        )
    if expected_manifest.get("supported_cases") != supported:
        errors.append("manifest: supported_cases set/order differs from actual")
    if expected_manifest.get("supported_by_class") != actual_by_class:
        errors.append("manifest: supported_by_class differs from actual")
    if expected_manifest.get("distinct_binaries") != actual_distinct:
        errors.append("manifest: distinct_binaries differs from actual")
    report["manifest"] = {"counts": actual_counts, "distinct_binaries": actual_distinct}

    gate = index.get("gate", {})
    canonical = root / str(gate.get("canonical_path", ""))
    gate_doc = (
        _load_json(canonical / "gate-result.json", errors, "gate")
        if canonical.is_dir()
        else None
    )
    gate_block = gate_doc.get("gate", {}) if isinstance(gate_doc, dict) else {}
    gate_candidate = (
        gate_doc.get("candidate", {}).get("cases", []) if isinstance(gate_doc, dict) else []
    )
    gate_cases = sorted(c["id"] for c in gate_candidate)
    gate_verified = sum(bool(c.get("end_to_end_verified")) for c in gate_candidate)
    if gate.get("canonical_path") != CANONICAL_GATE_REL.as_posix():
        errors.append("gate: canonical_path must be the nested 2026-12-13-universality update")
    if isinstance(gate_doc, dict):
        actual_gate = {
            "decision": gate_doc.get("decision"),
            "accepted": gate_block.get("accepted"),
            "baseline_rate": gate_block.get("baseline_rate"),
            "candidate_rate": gate_block.get("candidate_rate"),
            "run_cases": len(gate_cases),
            "verified_cases": gate_verified,
        }
        for key, value in actual_gate.items():
            if gate.get(key) != value:
                errors.append(f"gate.{key}: index {gate.get(key)!r} != actual {value!r}")
        expected_missing = sorted(set(supported) - set(gate_cases))
        if gate.get("supported_cases_missing_from_gate") != expected_missing:
            errors.append(f"gate: supported_cases_missing_from_gate != {expected_missing}")
    report["gate"] = {"run_cases": len(gate_cases), "verified_cases": gate_verified}

    historical = gate.get("historical", [])
    if not historical:
        errors.append("gate: historical top-level copy must be recorded")
    else:
        hist_path = root / str(historical[0].get("path", ""))
        hist_doc = _load_json(hist_path / "gate-result.json", errors, "historical gate")
        if isinstance(hist_doc, dict):
            hist_cases = hist_doc.get("candidate", {}).get("cases", [])
            hist_verified = sum(bool(c.get("end_to_end_verified")) for c in hist_cases)
            if hist_path == canonical:
                errors.append("gate: historical and canonical paths must differ")
            if (
                historical[0].get("run_cases") != len(hist_cases)
                or historical[0].get("verified_cases") != hist_verified
            ):
                errors.append("gate: historical top-level counts differ from actual")
            hist_rate = hist_doc.get("gate", {}).get("candidate_rate")
            if historical[0].get("candidate_rate") != hist_rate:
                errors.append("gate: historical candidate_rate differs from actual")

    comp_cases: set[str] = set()
    comp_files: list[Path] = []
    comp_dirs: set[str] = set()
    for path in sorted(summary.glob(f"{ACTIVE_PREFIX}*/**/compliance.json")):
        comp_files.append(path)
        comp_dirs.add(path.relative_to(summary).parts[0])
        doc = _load_json(path, errors, "compliance")
        if isinstance(doc, dict):
            case_id = doc.get("case_id")
            if doc.get("compliant") is not True:
                errors.append(f"compliance: non-compliant record at {path.relative_to(root)}")
            if case_id not in supported:
                errors.append(f"compliance: {case_id!r} is not a supported manifest case")
            elif isinstance(case_id, str):
                comp_cases.add(case_id)
    covered = sorted(comp_cases)
    behaviour_only = sorted(set(supported) - comp_cases)
    comp_index = index.get("compliance", {})
    if comp_index.get("covered_cases") != covered:
        errors.append("compliance: covered_cases differs from actual")
    if comp_index.get("covered_case_count") != len(covered):
        errors.append("compliance: covered_case_count differs from actual")
    if comp_index.get("behaviour_only_cases") != behaviour_only:
        errors.append("compliance: behaviour_only_cases differs from actual")
    if comp_index.get("behaviour_only_case_count") != len(behaviour_only):
        errors.append("compliance: behaviour_only_case_count differs from actual")
    if comp_index.get("active_compliance_files") != len(comp_files):
        errors.append("compliance: active_compliance_files differs from actual")
    if comp_index.get("runs_with_compliance") != sorted(comp_dirs):
        errors.append("compliance: runs_with_compliance differs from actual")
    report["compliance"] = {
        "covered_case_count": len(covered),
        "behaviour_only_case_count": len(behaviour_only),
        "active_compliance_files": len(comp_files),
    }

    actual_active = sorted(
        p.name
        for p in summary.iterdir()
        if p.is_dir() and p.name.startswith(ACTIVE_PREFIX)
    )
    indexed_active = sorted(
        Path(str(item.get("path", ""))).name for item in index.get("active_evidence_dirs", [])
    )
    if actual_active != indexed_active:
        errors.append(f"active_evidence_dirs: index {indexed_active} != actual {actual_active}")
    for name in actual_active:
        sums = summary / name / "SHA256SUMS"
        if not sums.is_file():
            errors.append(f"checksum: active evidence dir has no SHA256SUMS: {name}")
        else:
            errors.extend(validate_sha256sums_file(sums, complete=True))

    sums_files = sorted(summary.rglob("SHA256SUMS"))
    for sums in sums_files:
        if sums.parent.name in actual_active:
            continue  # already checked with completeness above
        errors.extend(validate_sha256sums_file(sums, complete=False))
    report["checksums"] = {"files": len(sums_files), "active_dirs": len(actual_active)}

    for item in index.get("historical_evidence", []):
        hist = root / str(item.get("path", ""))
        if not hist.exists():
            errors.append(f"historical_evidence: missing path {item.get('path')}")
    old_summary = summary / "summary.json"
    if old_summary.is_file() and "c49db703" not in old_summary.read_text(encoding="utf-8"):
        errors.append(
            "historical_evidence: old summary.json no longer records the old manifest hash"
        )

    final_path = root / FINAL_REL
    readme_path = root / README_REL
    doc_errors: list[str] = []
    final_text = ""
    readme_text = ""
    if not final_path.is_file():
        doc_errors.append(f"docs: missing {FINAL_REL.as_posix()}")
    else:
        final_text = final_path.read_text(encoding="utf-8")
    if not readme_path.is_file():
        doc_errors.append(f"docs: missing {README_REL.as_posix()}")
    else:
        readme_text = readme_path.read_text(encoding="utf-8")
    marker_texts: dict[str, str] = {}
    for rel in HISTORICAL_MARKERS:
        marker_path = root / rel
        if not marker_path.is_file():
            doc_errors.append(
                f"docs: historical marker missing: {rel.as_posix()}"
            )
        else:
            marker_texts[rel.as_posix()] = marker_path.read_text(encoding="utf-8")
    plan_path = root / PLAN35_REL
    plan_text = ""
    if not plan_path.is_file():
        doc_errors.append(f"docs: missing {PLAN35_REL.as_posix()}")
    else:
        plan_text = plan_path.read_text(encoding="utf-8")
    doc_errors.extend(validate_claim_docs(
        final_text, readme_text, marker_texts, index=index,
        plan_text=plan_text, root=root))
    errors.extend(doc_errors)
    report["docs"] = {
        "final_11_5": "superseded+banner" if not doc_errors else "invalid",
        "historical_markers": len(marker_texts),
        "claim_line": "derived_from_index" if not doc_errors else "invalid",
    }

    return errors, report


def check_evidence_index(
    root: Path = ROOT, index_path: Path | None = None
) -> tuple[list[str], dict[str, Any]]:
    root = root.resolve()
    index_path = index_path or root / INDEX_REL
    errors: list[str] = []
    index = _load_json(index_path, errors, "index")
    if not isinstance(index, dict):
        return errors, {}
    errors2, report = validate_index(index, root)
    return errors + errors2, report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", default=str(ROOT), help="repository root (default: this checkout)"
    )
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    args = parser.parse_args(argv)
    errors, report = check_evidence_index(Path(args.root))
    if args.json:
        print(json.dumps({"ok": not errors, "errors": errors, "report": report}, indent=2))
    else:
        print("evidence index: " + ("OK" if not errors else f"FAILED ({len(errors)} errors)"))
        for key, value in report.items():
            print(f"{key}: {json.dumps(value, ensure_ascii=False)}")
        for error in errors:
            print(f"  ERROR: {error}", file=sys.stderr)
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
