"""Tests for the machine-checked B-line/S1/S2/S3 evidence ledger (plan/35)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from scripts.check_evidence_index import (
    canonical_claim_phrase,
    check_evidence_index,
    validate_claim_docs,
    validate_index,
    validate_sha256sums_file,
)

ROOT = Path(__file__).resolve().parents[2]
INDEX_PATH = ROOT / "benchmark" / "b-line" / "summary" / "evidence-index.json"


def _index() -> dict:
    return json.loads(INDEX_PATH.read_text(encoding="utf-8"))


def test_current_evidence_index_and_checksums_are_consistent() -> None:
    errors, report = check_evidence_index(ROOT)
    assert errors == []
    assert report["manifest"]["counts"] == {
        "total": 44,
        "supported": 19,
        "unsupported": 25,
    }
    assert report["manifest"]["distinct_binaries"] == {"total": 43, "supported": 18}
    assert report["gate"] == {"run_cases": 17, "verified_cases": 17}
    assert report["compliance"] == {
        "covered_case_count": 8,
        "behaviour_only_case_count": 11,
        "active_compliance_files": 20,
    }
    assert report["docs"] == {
        "final_11_5": "superseded+banner",
        "historical_markers": 2,
        "claim_line": "derived_from_index",
    }


def test_manifest_count_tamper_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["manifest"]["counts"]["supported"] = 20
    errors, _ = validate_index(bad, ROOT)
    assert any("manifest: counts" in error for error in errors)


def test_wrong_canonical_gate_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["gate"]["canonical_path"] = "benchmark/b-line/summary/2026-12-13-universality"
    errors, _ = validate_index(bad, ROOT)
    assert any("gate: canonical_path" in error for error in errors)
    assert any("historical and canonical paths must differ" in error for error in errors)


def test_unlisted_active_evidence_dir_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["active_evidence_dirs"] = bad["active_evidence_dirs"][:-1]
    errors, _ = validate_index(bad, ROOT)
    assert any("active_evidence_dirs" in error for error in errors)


def test_compliance_coverage_tamper_is_detected() -> None:
    bad = copy.deepcopy(_index())
    bad["compliance"]["covered_cases"] = bad["compliance"]["covered_cases"][:-1]
    errors, _ = validate_index(bad, ROOT)
    assert any("compliance: covered_cases" in error for error in errors)


def test_checksum_mismatch_is_detected(tmp_path: Path) -> None:
    target = tmp_path / "sample.json"
    target.write_text("{}\n", encoding="utf-8")
    sums = tmp_path / "SHA256SUMS"
    wrong = "0" * 64
    sums.write_text(f"{wrong}  sample.json\n", encoding="utf-8")
    errors = validate_sha256sums_file(sums, complete=True)
    assert any("sha256 mismatch" in error for error in errors)

    right = hashlib.sha256(target.read_bytes()).hexdigest()
    sums.write_text(f"{right}  sample.json\n", encoding="utf-8")
    assert validate_sha256sums_file(sums, complete=True) == []


def test_claim_docs_guard_detects_stale_final_and_markers() -> None:
    index = _index()
    final = (ROOT / "docs/FINAL-2026-12-14.md").read_text(encoding="utf-8")
    readme = (ROOT / "benchmark/b-line/summary/README.md").read_text(
        encoding="utf-8")
    plan = (ROOT / "docs/plan/35-evidence-ledger.md").read_text(
        encoding="utf-8")
    markers = {
        "benchmark/b-line/summary/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/HISTORICAL.md").read_text(
                encoding="utf-8"),
        "benchmark/b-line/summary/2026-12-13-universality/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/2026-12-13-universality"
            / "HISTORICAL.md").read_text(encoding="utf-8"),
    }
    kwargs = {"index": index, "plan_text": plan, "root": ROOT}
    assert validate_claim_docs(final, readme, markers, **kwargs) == []
    phrase = canonical_claim_phrase(index)
    assert phrase == (
        "manifest 44 records / 19 supported / 25 unsupported; 17-case gate "
        "17 verified; post-gate CWE-476 2 cases; compliance-covered 8 cases; "
        "behaviour-only 11 cases")
    assert phrase in final and phrase in readme and phrase in plan
    # FINAL 11.5 banner / pointer tokens are required
    bad = final.replace("Superseded / historical snapshot", "Archived note")
    errs = validate_claim_docs(bad, readme, markers, **kwargs)
    assert any("Superseded" in e for e in errs)
    # canonical nested gate path is required (top-level-only link is rejected)
    bad = final.replace(
        "benchmark/b-line/summary/2026-12-13-universality/"
        "2026-12-13-universality/",
        "benchmark/b-line/summary/2026-12-13-universality/")
    errs = validate_claim_docs(bad, readme, markers, **kwargs)
    assert any("2026-12-13-universality/2026-12-13-universality" in e
               for e in errs)
    # post-gate CWE-476 correction is required
    errs = validate_claim_docs(final.replace("post-gate", "postgate"),
                               readme, markers, **kwargs)
    assert any("post-gate" in e for e in errs)
    # forbidden 19/19 wording in FINAL 11.5 is rejected
    bad = final.replace("不要宣称 19-of-19 verified", "不要宣称 19/19 verified")
    errs = validate_claim_docs(bad, readme, markers, **kwargs)
    assert any("19/19" in e for e in errs)
    # stale README claim ("2 known mismatches") is rejected
    errs = validate_claim_docs(
        final, readme + "\nSHA256SUMS has 2 known mismatches (plan/33 G-05)\n",
        markers, **kwargs)
    assert any("2 known mismatches" in e for e in errs)

    # SWAPPED NUMBERS: 8 compliance <-> 11 behaviour-only breaks the canonical
    # phrase in FINAL, README and plan/35 independently (not just token presence)
    swapped = phrase.replace(
        "compliance-covered 8 cases; behaviour-only 11 cases",
        "compliance-covered 11 cases; behaviour-only 8 cases")
    for doc_name, doc_text in (("FINAL 11.5", final),
                               ("summary README", readme),
                               ("plan/35", plan)):
        mutated = doc_text.replace(phrase, swapped)
        assert mutated != doc_text
        if doc_name == "FINAL 11.5":
            errs = validate_claim_docs(mutated, readme, markers, **kwargs)
        elif doc_name == "summary README":
            errs = validate_claim_docs(final, mutated, markers, **kwargs)
        else:
            errs = validate_claim_docs(
                final, readme, markers, index=index, plan_text=mutated, root=ROOT)
        assert any("canonical claim phrase" in e for e in errs), doc_name
        assert any("swapped/inconsistent" in e for e in errs), doc_name

    # SWAPPED LABELS in manifest counts: 44 supported / 19 records
    swapped_manifest = phrase.replace(
        "manifest 44 records / 19 supported / 25 unsupported",
        "manifest 44 supported / 19 records / 25 unsupported")
    errs = validate_claim_docs(final.replace(phrase, swapped_manifest),
                               readme, markers, **kwargs)
    assert any("canonical claim phrase" in e for e in errs)
    assert any("swapped/inconsistent" in e for e in errs)

    # 17-case gate relabelled as 19-case gate
    swapped_gate = phrase.replace("17-case gate 17 verified",
                                  "19-case gate 17 verified")
    errs = validate_claim_docs(final.replace(phrase, swapped_gate),
                               readme, markers, **kwargs)
    assert any("canonical claim phrase" in e for e in errs)

    # canonical phrase is derived from evidence-index.json: if the index value
    # changes, the existing docs no longer satisfy the guard
    bad_index = copy.deepcopy(index)
    bad_index["compliance"]["covered_case_count"] = 9
    errs = validate_claim_docs(final, readme, markers, index=bad_index,
                               plan_text=plan, root=ROOT)
    assert any("canonical claim phrase" in e for e in errs)

    # historical marker links / commands must resolve
    marker_key = "benchmark/b-line/summary/HISTORICAL.md"
    bad_markers = dict(markers)
    bad_markers[marker_key] = markers[marker_key] + "\n[stale](EVIDENCE-INDEX.md)\n"
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("broken link" in e for e in errs)
    assert any("EVIDENCE-INDEX.md" in e for e in errs)
    bad_markers[marker_key] = markers[marker_key] + "\n[missing](../../../../does-not-exist.md)\n"
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("broken link" in e for e in errs)
    bad_markers[marker_key] = markers[marker_key] + "\npython scripts/evidence_index.py --check\n"
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("scripts/evidence_index.py" in e for e in errs)

    # missing/weak historical markers are rejected
    errs = validate_claim_docs(
        final, readme, {"benchmark/b-line/summary/HISTORICAL.md": ""},
        **kwargs)
    assert any("historical" in e.lower() for e in errs)
    assert any("2026-12-13-universality" in e for e in errs)

    # wrong relative paths for BOTH markers are rejected (broken targets):
    # summary marker must use ../../../docs + evidence-index.json
    summary_key = "benchmark/b-line/summary/HISTORICAL.md"
    top_key = ("benchmark/b-line/summary/2026-12-13-universality/"
               "HISTORICAL.md")
    wrong_summary = markers[summary_key].replace(
        "../../../docs/plan/35-evidence-ledger.md",
        "../../../../docs/plan/35-evidence-ledger.md").replace(
            "(evidence-index.json)", "(../evidence-index.json)")
    bad_markers = dict(markers)
    bad_markers[summary_key] = wrong_summary
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("broken link" in e for e in errs)
    # top-level marker must use ../../../../docs + ../evidence-index.json
    wrong_top = markers[top_key].replace(
        "../../../../docs/plan/35-evidence-ledger.md",
        "../../../docs/plan/35-evidence-ledger.md").replace(
            "(../evidence-index.json)", "(evidence-index.json)")
    bad_markers = dict(markers)
    bad_markers[top_key] = wrong_top
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("broken link" in e for e in errs)

    # a link that exists but resolves OUTSIDE the repository root is rejected
    bad_markers = dict(markers)
    bad_markers[summary_key] = markers[summary_key] + "\n[outside](/etc/hosts)\n"
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("outside repository root" in e for e in errs)

    # path-like inline code spans are validated too: a dead backtick path or an
    # existing path outside the repo root is rejected
    bad_markers = dict(markers)
    bad_markers[summary_key] = markers[summary_key] + (
        "\nsee " + chr(96) + "2026-12-13-generality/CHECKSUMS-REGEN.md"
        + chr(96) + ".\n")
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("references missing path" in e for e in errs)
    bad_markers = dict(markers)
    bad_markers[summary_key] = markers[summary_key] + (
        "\nsee " + chr(96) + "/etc/hosts" + chr(96) + ".\n")
    errs = validate_claim_docs(final, readme, bad_markers, **kwargs)
    assert any("outside repository root" in e for e in errs)

    # canonical claim phrase labels are derived from index fields too:
    # rebuilding the gate (run_cases / missing set) changes the required phrase
    gate_index = copy.deepcopy(index)
    gate_index["gate"]["run_cases"] = 19
    gate_index["gate"]["verified_cases"] = 19
    gate_index["gate"]["supported_cases_missing_from_gate"] = []
    gate_phrase = canonical_claim_phrase(gate_index)
    assert gate_phrase == (
        "manifest 44 records / 19 supported / 25 unsupported; 19-case gate "
        "19 verified; post-gate supported 0 cases; compliance-covered 8 cases; "
        "behaviour-only 11 cases")
    errs = validate_claim_docs(final, readme, markers, index=gate_index,
                               plan_text=plan, root=ROOT)
    assert any("canonical claim phrase" in e for e in errs)
    assert any("19-case gate 19 verified" in e for e in errs)
    # label comes from missing case ids (e.g. a CWE-121 probe -> CWE-121)
    probe_index = copy.deepcopy(index)
    probe_index["gate"]["supported_cases_missing_from_gate"] = [
        "juliet-cwe121-CWE129_fscanf-01"]
    assert "post-gate CWE-121 1 cases" in canonical_claim_phrase(probe_index)


def test_claim_docs_guard_follows_consistent_cwe_probe_update() -> None:
    """A fully consistent post-gate probe change (CWE-476 -> CWE-121) passes.

    The required post-gate token/label and canonical claim line are derived
    from evidence-index.json, so updating index + FINAL 11.5 + README + plan/35
    together must validate with no hardcoded CWE-476 left behind.
    """
    index = _index()
    final = (ROOT / "docs/FINAL-2026-12-14.md").read_text(encoding="utf-8")
    readme = (ROOT / "benchmark/b-line/summary/README.md").read_text(
        encoding="utf-8")
    plan = (ROOT / "docs/plan/35-evidence-ledger.md").read_text(
        encoding="utf-8")
    markers = {
        "benchmark/b-line/summary/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/HISTORICAL.md").read_text(
                encoding="utf-8"),
        "benchmark/b-line/summary/2026-12-13-universality/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/2026-12-13-universality"
            / "HISTORICAL.md").read_text(encoding="utf-8"),
    }
    probe_index = copy.deepcopy(index)
    probe_index["gate"]["supported_cases_missing_from_gate"] = [
        "juliet-cwe121-CWE129_fscanf-01"]
    old_phrase = canonical_claim_phrase(index)
    new_phrase = canonical_claim_phrase(probe_index)
    assert "post-gate CWE-476 2 cases" in old_phrase
    assert "post-gate CWE-121 1 cases" in new_phrase

    def adapt(text: str) -> str:
        text = text.replace(old_phrase, new_phrase)
        text = text.replace("2 个 post-gate CWE-476 probes",
                            "1 个 post-gate CWE-121 probes")
        text = text.replace("post-gate CWE-476", "post-gate CWE-121")
        return text.replace("CWE-476", "CWE-121")

    new_final, new_readme, new_plan = adapt(final), adapt(readme), adapt(plan)
    assert validate_claim_docs(
        new_final, new_readme, markers, index=probe_index,
        plan_text=new_plan, root=ROOT) == []
    # Existing (CWE-476) docs fail against the changed index: the dynamic
    # post-gate token and canonical phrase both point at CWE-121 now.
    errs = validate_claim_docs(final, readme, markers, index=probe_index,
                               plan_text=plan, root=ROOT)
    assert any("post-gate CWE-121" in e for e in errs)
    assert any("canonical claim phrase" in e for e in errs)


def test_historical_marker_links_resolve_to_exact_repo_targets() -> None:
    import re

    expected = {
        "benchmark/b-line/summary/HISTORICAL.md": {
            "docs/plan/35-evidence-ledger.md",
            "benchmark/b-line/summary/evidence-index.json",
        },
        "benchmark/b-line/summary/2026-12-13-universality/HISTORICAL.md": {
            "docs/plan/35-evidence-ledger.md",
            "benchmark/b-line/summary/evidence-index.json",
            "benchmark/b-line/summary/2026-12-13-universality/"
            "2026-12-13-universality",
        },
    }
    root = ROOT.resolve()
    for rel, want in expected.items():
        text = (ROOT / rel).read_text(encoding="utf-8")
        links = re.findall(r"\[[^\]]+\]\(([^)]+)\)", text)
        resolved: set[str] = set()
        for target in links:
            target = target.split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            path = ((ROOT / rel).parent / target).resolve()
            assert path.exists(), f"{rel}: broken link {target!r}"
            assert path.is_relative_to(root), f"{rel}: link outside repo {target!r}"
            resolved.add(path.relative_to(root).as_posix())
        assert resolved == want, rel


def test_claim_docs_requires_index_fail_closed() -> None:
    """Calling validate_claim_docs without the index must fail, not fall back
    to hardcoded CWE-476/label defaults."""
    final = (ROOT / "docs/FINAL-2026-12-14.md").read_text(encoding="utf-8")
    readme = (ROOT / "benchmark/b-line/summary/README.md").read_text(
        encoding="utf-8")
    markers = {
        "benchmark/b-line/summary/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/HISTORICAL.md").read_text(
                encoding="utf-8"),
        "benchmark/b-line/summary/2026-12-13-universality/HISTORICAL.md": (
            ROOT / "benchmark/b-line/summary/2026-12-13-universality"
            / "HISTORICAL.md").read_text(encoding="utf-8"),
    }
    with pytest.raises(TypeError):
        validate_claim_docs(final, readme, markers)  # type: ignore[call-arg]
