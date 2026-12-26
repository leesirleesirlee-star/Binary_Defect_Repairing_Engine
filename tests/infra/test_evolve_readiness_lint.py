"""Offline V2 readiness lint + prereg template tests (synthetic, no network)."""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "evolve_readiness_lint.py"
DOC = ROOT / "docs" / "evolve" / "V2_PREREG_TECHNICAL_FIELDS.md"
TEMPLATE = ROOT / "docs" / "evolve" / "V2_PREREG_TECHNICAL_FIELDS.template.json"
ROLES = (
    "inventory",
    "license_register",
    "oracle_register",
    "custody_tracker",
    "expanded_candidates",
)


def _h(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _canon(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


def _base_docs() -> dict[str, Any]:
    case_specs = [
        ("fit-case", "fit", "fam-a", "lic-a", "ora-a"),
        ("val-case", "validation", "fam-b", "lic-b", "ora-b"),
        ("sealed-case", "sealed_final_test", "fam-a", "lic-c", "ora-c"),
    ]
    cases = []
    splits: dict[str, list[str]] = {"fit": [], "validation": [], "sealed_final_test": []}
    for case_id, split, family, license_id, oracle_id in case_specs:
        splits[split].append(case_id)
        cases.append(
            {
                "case_id": case_id,
                "binary_sha256": _h(f"binary:{case_id}"),
                "contract_sha256": _h(f"contract:{case_id}"),
                "oracle_version": "OracleExitV1",
                "family": family,
                "split": split,
                "license_id": license_id,
                "oracle_id": oracle_id,
            }
        )
    licenses = []
    for _case_id, _split, _family, license_id, _oracle_id in case_specs:
        licenses.append(
            {
                "license_id": license_id,
                "status": "verified_license",
                "restricted": False,
                "evidence": [
                    {
                        "source": f"license-doc:{license_id}",
                        "sha256": _h(f"license-evidence:{license_id}"),
                    }
                ],
            }
        )
    oracles = []
    for case_id, _split, _family, _license_id, oracle_id in case_specs:
        oracles.append(
            {
                "oracle_id": oracle_id,
                "producer": "oracle-producer-v1",
                "version": "OracleExitV1",
                "artifact_sha256": _h(f"oracle-artifact:{oracle_id}"),
                "validity": "valid",
                "source": f"oracle-source:{oracle_id}",
                "binding": f"case:{case_id}",
            }
        )
    custody = [
        {
            "record_id": "custody-sealed",
            "case_id": "sealed-case",
            "split": "sealed_final_test",
            "status": "evidence",
            "custody_person": "custodian-a",
            "timestamp": "2026-12-25T00:00:00Z",
            "expiry": "2026-12-27T00:00:00Z",
            "evidence": {
                "source": "custody-evidence:sealed-case",
                "sha256": _h("custody-evidence:sealed-case"),
            },
            "access_log": [
                {"actor": "custodian-a", "action": "freeze", "timestamp": "2026-12-25T00:00:00Z"}
            ],
        }
    ]
    items = []
    for case_id, _split, _family, _license_id, _oracle_id in case_specs:
        items.append(
            {
                "item_id": case_id,
                "candidates": [
                    {
                        "candidate_id": f"cand-{index:02d}",
                        "content_sha256": _h(f"candidate:{case_id}:{index:02d}"),
                    }
                    for index in range(20)
                ],
            }
        )
    manifest = {
        "schema_version": 1,
        "kind": "V2ReadinessManifestV1",
        "manifest_id": "v2-readiness-test-1",
        "corpus_id": "v2-synthetic",
        "protocol_sha256": _h("protocol-baseline:v1"),
        "policy_status": "TBD_POLICY",
        "targets": {
            "min_total_cases": 3,
            "min_fit_cases": 1,
            "min_validation_cases": 1,
            "min_sealed_cases": 1,
            "min_binary_families": 2,
            "expanded_candidates_per_item": 20,
            "required_license_status": "verified_license",
        },
    }
    return {
        "manifest": manifest,
        "inventory": {
            "schema_version": 1,
            "kind": "V2CaseInventoryV1",
            "corpus_id": "v2-synthetic",
            "splits": splits,
            "cases": cases,
        },
        "license_register": {
            "schema_version": 1,
            "kind": "V2LicenseRegisterV1",
            "corpus_id": "v2-synthetic",
            "licenses": licenses,
        },
        "oracle_register": {
            "schema_version": 1,
            "kind": "V2OracleRegisterV1",
            "corpus_id": "v2-synthetic",
            "oracles": oracles,
        },
        "custody_tracker": {
            "schema_version": 1,
            "kind": "V2CustodyTrackerV1",
            "corpus_id": "v2-synthetic",
            "records": custody,
        },
        "expanded_candidates": {
            "schema_version": 1,
            "kind": "V2ExpandedCandidatesV1",
            "corpus_id": "v2-synthetic",
            "items": items,
        },
    }


def _write_bundle(tmp_path: Path, docs: dict[str, Any]) -> dict[str, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    shas: dict[str, str] = {}
    for role in ROLES:
        path = tmp_path / f"{role}.json"
        data = json.dumps(docs[role], indent=2, sort_keys=True) + "\n"
        path.write_text(data, encoding="utf-8")
        paths[role] = path
        shas[role] = hashlib.sha256(data.encode("utf-8")).hexdigest()
    manifest = copy.deepcopy(docs["manifest"])
    manifest["input_sha256"] = shas
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["manifest"] = mpath
    return paths


def _argv(
    paths: dict[str, Path], out: Path | str | None, extra: list[str] | None = None
) -> list[str]:
    args = [
        "--manifest",
        str(paths["manifest"]),
        "--inventory",
        str(paths["inventory"]),
        "--license-register",
        str(paths["license_register"]),
        "--oracle-register",
        str(paths["oracle_register"]),
        "--custody-tracker",
        str(paths["custody_tracker"]),
        "--expanded-candidates",
        str(paths["expanded_candidates"]),
    ]
    if out is not None:
        args += ["--out", str(out)]
    args += extra or []
    return args


def _run(
    paths: dict[str, Path], out: Path | str | None, extra: list[str] | None = None
) -> subprocess.CompletedProcess:
    extra = list(extra or [])
    if not any(item == "--now" or item.startswith("--now=") for item in extra):
        extra = ["--now", "2026-12-26T00:00:00Z", *extra]
    return subprocess.run(
        [sys.executable, str(SCRIPT), *_argv(paths, out, extra)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _error(proc: subprocess.CompletedProcess) -> dict[str, Any]:
    assert proc.returncode == 2, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "error"
    return payload


def test_valid_bundle_ready_deterministic_json_markdown_hashes_and_aliases(tmp_path: Path) -> None:
    docs = _base_docs()
    paths = _write_bundle(tmp_path / "a", docs)
    out = tmp_path / "out"
    proc = _run(paths, out)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["readiness"] == "READY"
    assert report["gaps"] == []
    assert report["eligibility"]["eligible"] == ["fit-case", "sealed-case", "val-case"]
    assert report["eligibility"]["pending"] == [] and report["eligibility"]["excluded"] == []
    assert report["counts"]["sealed_final_test_verified_cases"] == 1
    assert report["counts"]["families"] == ["fam-a", "fam-b"]
    assert report["claims"]["no_expected_number_filling"] is True
    assert report["claims"]["sealed_plan_is_not_evidence"] is True
    # Report SHA over canonical JSON excluding report_sha256.
    body = {key: value for key, value in report.items() if key != "report_sha256"}
    assert report["report_sha256"] == _canon(body)
    # Input file SHAs match actual files and are in JSON + Markdown.
    for role in ("manifest", *ROLES):
        actual = hashlib.sha256(paths[role].read_bytes()).hexdigest()
        assert report["inputs"][role]["sha256"] == actual
    json_text = (out / "evolve-readiness-report.json").read_text(encoding="utf-8")
    md_text = (out / "evolve-readiness-report.md").read_text(encoding="utf-8")
    assert json_text == proc.stdout
    assert report["report_sha256"] in md_text
    assert "fit-case" in md_text and "val-case" in md_text and "sealed-case" in md_text
    for role in ("manifest", *ROLES):
        assert report["inputs"][role]["sha256"] in md_text
    # Determinism across a second independent run/bundle.
    (tmp_path / "b").mkdir()
    paths2 = _write_bundle(tmp_path / "b", docs)
    out2 = tmp_path / "out2"
    proc2 = _run(paths2, out2)
    assert proc2.returncode == 0
    assert proc2.stdout == proc.stdout
    assert (out2 / "evolve-readiness-report.json").read_bytes() == (
        out / "evolve-readiness-report.json"
    ).read_bytes()
    assert (out2 / "evolve-readiness-report.md").read_bytes() == (
        out / "evolve-readiness-report.md"
    ).read_bytes()
    # Sensible aliases produce the same report (manifest/input paths differ only in file names).
    alias_args = [
        "--readiness-manifest",
        str(paths["manifest"]),
        "--cases",
        str(paths["inventory"]),
        "--licenses",
        str(paths["license_register"]),
        "--oracles",
        str(paths["oracle_register"]),
        "--custody",
        str(paths["custody_tracker"]),
        "--expanded",
        str(paths["expanded_candidates"]),
        "--now",
        "2026-12-26T00:00:00Z",
        "--out",
        str(tmp_path / "alias-out"),
    ]
    alias = subprocess.run(
        [sys.executable, str(SCRIPT), *alias_args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert alias.returncode == 0, alias.stdout + alias.stderr
    assert json.loads(alias.stdout)["report_sha256"] == report["report_sha256"]


def test_missing_license_and_verified_without_evidence_are_pending_only(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["license_register"]["licenses"] = [
        row for row in docs["license_register"]["licenses"] if row["license_id"] != "lic-a"
    ]
    docs["license_register"]["licenses"][0][
        "evidence"
    ] = []  # lic-b verified claim without evidence
    paths = _write_bundle(tmp_path, docs)
    proc = _run(paths, tmp_path / "out")
    assert proc.returncode == 0
    report = json.loads(proc.stdout)
    by_id = {case["case_id"]: case for case in report["cases"]}
    assert by_id["fit-case"]["eligibility"] == "pending"
    assert by_id["fit-case"]["license_status"] == "license_missing"
    assert "license_missing" in by_id["fit-case"]["reasons"]
    assert by_id["val-case"]["eligibility"] == "pending"
    assert by_id["val-case"]["license_status"] == "license_missing"
    assert "verification_evidence_missing" in by_id["val-case"]["reasons"]
    assert by_id["sealed-case"]["eligibility"] == "eligible"
    assert "fit-case" not in report["eligibility"]["eligible"]
    assert "val-case" not in report["eligibility"]["eligible"]
    assert report["readiness"] == "NOT_READY"
    strict = _run(paths, tmp_path / "strict-out", ["--strict"])
    assert strict.returncode == 1
    assert json.loads(strict.stdout)["readiness"] == "NOT_READY"


def test_ambiguous_restricted_and_license_conflict_classification(tmp_path: Path) -> None:
    docs = _base_docs()
    # lic-a: duplicate conflicting entries -> license_ambiguous.
    docs["license_register"]["licenses"] = [
        row for row in docs["license_register"]["licenses"] if row["license_id"] != "lic-a"
    ]
    docs["license_register"]["licenses"].extend(
        [
            {
                "license_id": "lic-a",
                "status": "verified_license",
                "evidence": [{"source": "doc:a", "sha256": _h("a")}],
            },
            {"license_id": "lic-a", "status": "license_missing"},
        ]
    )
    for row in docs["license_register"]["licenses"]:
        if row["license_id"] == "lic-b":
            row["restricted"] = True
    # lic-c: verified_license with conflict flag -> ambiguous.
    for row in docs["license_register"]["licenses"]:
        if row["license_id"] == "lic-c":
            row["conflict"] = True
    paths = _write_bundle(tmp_path, docs)
    proc = _run(paths, tmp_path / "out")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    by_id = {case["case_id"]: case for case in report["cases"]}
    assert by_id["fit-case"]["license_status"] == "license_ambiguous"
    assert by_id["fit-case"]["eligibility"] == "pending"
    assert "license_ambiguous" in by_id["fit-case"]["reasons"]
    assert by_id["val-case"]["license_status"] == "restricted"
    assert by_id["val-case"]["eligibility"] == "excluded"
    assert "license_restricted" in by_id["val-case"]["reasons"]
    assert by_id["sealed-case"]["license_status"] == "license_ambiguous"
    assert report["eligibility"]["excluded"] == ["val-case"]
    assert set(case["license_status"] for case in report["cases"]) <= {
        "verified_license",
        "license_missing",
        "license_ambiguous",
        "restricted",
    }
    assert report["readiness"] == "NOT_READY"


def test_oracle_missing_invalid_version_and_required_fields(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["oracle_register"]["oracles"] = [
        row for row in docs["oracle_register"]["oracles"] if row["oracle_id"] != "ora-a"
    ]
    for row in docs["oracle_register"]["oracles"]:
        if row["oracle_id"] == "ora-b":
            row["validity"] = "expired"
    for case in docs["inventory"]["cases"]:
        if case["case_id"] == "sealed-case":
            case["oracle_version"] = "OracleExitV2"
    docs["manifest"]["input_sha256"] = {}
    paths = _write_bundle(tmp_path, docs)
    proc = _run(paths, tmp_path / "out")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    by_id = {case["case_id"]: case for case in json.loads(proc.stdout)["cases"]}
    assert (
        by_id["fit-case"]["eligibility"] == "pending"
        and "oracle_missing" in by_id["fit-case"]["reasons"]
    )
    assert (
        by_id["val-case"]["eligibility"] == "pending"
        and "oracle_not_valid:expired" in by_id["val-case"]["reasons"]
    )
    assert (
        by_id["sealed-case"]["eligibility"] == "pending"
        and "oracle_version_mismatch" in by_id["sealed-case"]["reasons"]
    )
    # Malformed oracle entry (missing required producer) fails closed.
    bad = _base_docs()
    del bad["oracle_register"]["oracles"][0]["producer"]
    bad_paths = _write_bundle(tmp_path / "bad", bad)
    err = _error(_run(bad_paths, tmp_path / "bad-out"))
    assert "producer" in err["reason"]
    # Zero oracle artifact hash fails closed.
    bad2 = _base_docs()
    bad2["oracle_register"]["oracles"][0]["artifact_sha256"] = "0" * 64
    (tmp_path / "bad2").mkdir()
    err2 = _error(_run(_write_bundle(tmp_path / "bad2", bad2), tmp_path / "bad2-out"))
    assert "degenerate_hash" in err2["reason"]


def test_duplicate_case_and_split_conflict_fail_closed(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["inventory"]["cases"].append(copy.deepcopy(docs["inventory"]["cases"][0]))
    (tmp_path / "dup").mkdir()
    assert (
        "duplicate_case_id"
        in _error(_run(_write_bundle(tmp_path / "dup", docs), tmp_path / "dup-out"))["reason"]
    )
    docs2 = _base_docs()
    docs2["inventory"]["cases"][0]["split"] = "validation"
    (tmp_path / "split").mkdir()
    assert (
        "split_conflict"
        in _error(_run(_write_bundle(tmp_path / "split", docs2), tmp_path / "split-out"))["reason"]
    )
    docs3 = _base_docs()
    docs3["inventory"]["splits"]["sealed_final_test"] = []
    (tmp_path / "split2").mkdir()
    assert (
        "split_conflict"
        in _error(_run(_write_bundle(tmp_path / "split2", docs3), tmp_path / "split2-out"))[
            "reason"
        ]
    )


def test_family_shortfall_is_readiness_gap_not_inference(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["manifest"]["targets"]["min_binary_families"] = 3
    paths = _write_bundle(tmp_path, docs)
    proc = _run(paths, tmp_path / "out")
    assert proc.returncode == 0
    report = json.loads(proc.stdout)
    gap = next(gap for gap in report["gaps"] if gap["code"] == "binary_family_shortfall")
    assert gap == {"code": "binary_family_shortfall", "actual": 2, "required": 3}
    assert report["readiness"] == "NOT_READY"
    assert report["counts"]["families"] == ["fam-a", "fam-b"]
    assert report["eligibility"]["eligible"] == ["fit-case", "sealed-case", "val-case"]
    assert _run(paths, tmp_path / "strict", ["--strict"]).returncode == 1


def test_sealed_plan_only_never_counts_until_real_evidence(tmp_path: Path) -> None:
    docs = _base_docs()
    record = docs["custody_tracker"]["records"][0]
    record["status"] = "planned"
    record.pop("evidence")
    paths = _write_bundle(tmp_path / "plan", docs)
    proc = _run(paths, tmp_path / "plan-out")
    assert proc.returncode == 0
    report = json.loads(proc.stdout)
    sealed = next(case for case in report["cases"] if case["case_id"] == "sealed-case")
    assert sealed["eligibility"] == "pending"
    assert sealed["custody_status"] == "plan_only"
    assert "sealed_custody_plan_only_not_evidence" in sealed["reasons"]
    assert report["counts"]["sealed_final_test_verified_cases"] == 0
    codes = [gap["code"] for gap in report["gaps"]]
    assert "sealed_final_test_shortfall" in codes
    assert "sealed_custody_plan_only_not_evidence" in codes
    assert report["readiness"] == "NOT_READY"
    # Real evidence with source+SHA makes the sealed case count/eligible again.
    docs2 = _base_docs()
    paths2 = _write_bundle(tmp_path / "evidence", docs2)
    proc2 = _run(paths2, tmp_path / "evidence-out")
    report2 = json.loads(proc2.stdout)
    assert report2["readiness"] == "READY"
    assert report2["counts"]["sealed_final_test_verified_cases"] == 1
    assert "sealed-case" in report2["eligibility"]["eligible"]


def test_expanded_candidates_shortfall_no_expected_filling(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["expanded_candidates"]["items"][0]["candidates"] = docs["expanded_candidates"]["items"][0][
        "candidates"
    ][:19]
    docs["expanded_candidates"]["items"] = [
        item for item in docs["expanded_candidates"]["items"] if item["item_id"] != "val-case"
    ]
    paths = _write_bundle(tmp_path, docs)
    proc = _run(paths, tmp_path / "out")
    assert proc.returncode == 0
    report = json.loads(proc.stdout)
    by_id = {case["case_id"]: case for case in report["cases"]}
    fit = by_id["fit-case"]
    assert fit["eligibility"] == "pending"
    assert fit["candidates_count"] == 19 and fit["candidates_required"] == 20
    assert fit["candidates_met"] is False
    assert "expanded_candidates_shortfall:19/20" in fit["reasons"]
    val = by_id["val-case"]
    assert val["eligibility"] == "pending"
    assert val["candidates_count"] == 0
    assert "expanded_candidates_missing:20" in val["reasons"]
    assert by_id["sealed-case"]["eligibility"] == "eligible"
    gaps = [gap for gap in report["gaps"] if gap["code"] == "expanded_candidates_shortfall"]
    assert {gap["item_id"]: gap["actual"] for gap in gaps} == {"fit-case": 19, "val-case": 0}
    assert report["counts"]["candidate_counts"]["fit-case"] == 19  # no expected-number filling
    assert report["eligibility"]["eligible"] == ["sealed-case"]
    assert report["readiness"] == "NOT_READY"
    # Duplicate candidate id / unknown item / minimum below 20 fail closed.
    bad = _base_docs()
    bad["expanded_candidates"]["items"][0]["candidates"][1]["candidate_id"] = "cand-00"
    (tmp_path / "dup").mkdir()
    assert (
        "duplicate_candidate_id"
        in _error(_run(_write_bundle(tmp_path / "dup", bad), tmp_path / "dup-out"))["reason"]
    )
    bad2 = _base_docs()
    bad2["expanded_candidates"]["items"][0]["item_id"] = "unknown-item"
    (tmp_path / "unk").mkdir()
    assert (
        "unknown_candidate_item"
        in _error(_run(_write_bundle(tmp_path / "unk", bad2), tmp_path / "unk-out"))["reason"]
    )
    bad3 = _base_docs()
    bad3["manifest"]["targets"]["expanded_candidates_per_item"] = 19
    (tmp_path / "min").mkdir()
    assert (
        "expanded_candidates_minimum_invalid"
        in _error(_run(_write_bundle(tmp_path / "min", bad3), tmp_path / "min-out"))["reason"]
    )


def test_unknown_schema_malformed_json_missing_fields_and_unknown_flags(tmp_path: Path) -> None:
    for role, key in (
        ("manifest", "kind"),
        ("inventory", "schema_version"),
        ("license_register", "kind"),
        ("oracle_register", "schema_version"),
        ("custody_tracker", "kind"),
        ("expanded_candidates", "schema_version"),
    ):
        docs = _base_docs()
        docs[role][key] = "UnknownV9" if key == "kind" else 2
        d = tmp_path / f"unknown-{role}"
        d.mkdir()
        assert "unknown_schema" in _error(_run(_write_bundle(d, docs), d / "out"))["reason"]
    docs = _base_docs()
    (tmp_path / "malformed").mkdir()
    paths = _write_bundle(tmp_path / "malformed", docs)
    paths["inventory"].write_text("{not-json\n", encoding="utf-8")
    # Tampered/malformed input still fails closed; parser reports invalid_json first.
    assert "invalid_json" in _error(_run(paths, tmp_path / "malformed-out"))["reason"]
    # Malformed JSON with matching manifest binding also fails as invalid_json.
    manifest = json.loads(paths["manifest"].read_text())
    manifest["input_sha256"]["inventory"] = hashlib.sha256(
        paths["inventory"].read_bytes()
    ).hexdigest()
    paths["manifest"].write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")
    assert "invalid_json" in _error(_run(paths, tmp_path / "malformed-out2"))["reason"]
    bad = _base_docs()
    del bad["inventory"]["cases"][0]["family"]
    (tmp_path / "missing-field").mkdir()
    assert (
        "missing_required_field"
        in _error(_run(_write_bundle(tmp_path / "missing-field", bad), tmp_path / "mf-out"))[
            "reason"
        ]
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--manifest", "x", "--unknown-flag"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2


def test_missing_zero_degenerate_hash_and_zero_denominator(tmp_path: Path) -> None:
    for mutate, expected in (
        (lambda c: c.pop("binary_sha256"), "missing_required_field"),
        (lambda c: c.__setitem__("binary_sha256", "0" * 64), "degenerate_hash"),
        (lambda c: c.__setitem__("contract_sha256", "not-a-sha"), "invalid_hash"),
    ):
        docs = _base_docs()
        mutate(docs["inventory"]["cases"][0])
        d = tmp_path / f"hash-{expected}"
        d.mkdir(exist_ok=True)
        assert expected in _error(_run(_write_bundle(d, docs), d / "out"))["reason"]
    docs = _base_docs()
    docs["manifest"]["protocol_sha256"] = "0" * 64
    (tmp_path / "proto").mkdir()
    assert (
        "degenerate_hash"
        in _error(_run(_write_bundle(tmp_path / "proto", docs), tmp_path / "proto-out"))["reason"]
    )
    docs = _base_docs()
    docs["manifest"]["targets"]["min_total_cases"] = 0
    (tmp_path / "zero").mkdir()
    assert (
        "zero_denominator"
        in _error(_run(_write_bundle(tmp_path / "zero", docs), tmp_path / "zero-out"))["reason"]
    )
    docs = _base_docs()
    docs["inventory"]["cases"] = []
    docs["inventory"]["splits"] = {"fit": [], "validation": [], "sealed_final_test": []}
    (tmp_path / "zero2").mkdir()
    assert (
        "zero_denominator"
        in _error(_run(_write_bundle(tmp_path / "zero2", docs), tmp_path / "zero2-out"))["reason"]
    )


def test_input_tamper_fails_closed_without_output(tmp_path: Path) -> None:
    docs = _base_docs()
    paths = _write_bundle(tmp_path, docs)
    out = tmp_path / "tamper-out"
    # Tamper inventory after manifest pinned SHA.
    paths["inventory"].write_text(
        paths["inventory"].read_text(encoding="utf-8").replace("fam-b", "fam-z"), encoding="utf-8"
    )
    err = _error(_run(paths, out))
    assert "input_sha256_mismatch" in err["reason"]
    assert not out.exists()
    # Tamper manifest's own binding for expanded candidates.
    docs2 = _base_docs()
    paths2 = _write_bundle(tmp_path / "two", docs2)
    manifest = json.loads(paths2["manifest"].read_text())
    manifest["input_sha256"]["expanded_candidates"] = _h("wrong-binding")
    paths2["manifest"].write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    assert "input_sha256_mismatch" in _error(_run(paths2, tmp_path / "two-out"))["reason"]


def test_unknown_custody_and_evidence_requirements(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["custody_tracker"]["records"][0]["case_id"] = "unknown-case"
    (tmp_path / "unk").mkdir()
    assert (
        "unknown_custody_case"
        in _error(_run(_write_bundle(tmp_path / "unk", docs), tmp_path / "unk-out"))["reason"]
    )
    docs2 = _base_docs()
    docs2["custody_tracker"]["records"][0]["status"] = "evidence"
    docs2["custody_tracker"]["records"][0].pop("evidence")
    (tmp_path / "ev").mkdir()
    assert (
        "custody_evidence_required"
        in _error(_run(_write_bundle(tmp_path / "ev", docs2), tmp_path / "ev-out"))["reason"]
    )
    docs3 = _base_docs()
    docs3["custody_tracker"]["records"][0]["status"] = "maybe"
    (tmp_path / "st").mkdir()
    assert (
        "invalid_custody_status"
        in _error(_run(_write_bundle(tmp_path / "st", docs3), tmp_path / "st-out"))["reason"]
    )


def test_now_expiry_and_no_pending_to_eligible_promotion(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["oracle_register"]["oracles"][0]["expires_at"] = "2026-12-24T00:00:00Z"
    docs["custody_tracker"]["records"][0]["expiry"] = "2026-12-24T00:00:00Z"
    paths = _write_bundle(tmp_path, docs)
    before = _run(paths, tmp_path / "before", ["--now", "2026-12-23T00:00:00Z"])
    after = _run(paths, tmp_path / "after", ["--now", "2026-12-26T00:00:00Z"])
    assert before.returncode == 0 and after.returncode == 0
    r_before = json.loads(before.stdout)
    r_after = json.loads(after.stdout)
    assert "fit-case" in r_before["eligibility"]["eligible"]
    assert "fit-case" in r_after["eligibility"]["pending"]
    assert "sealed-case" in r_after["eligibility"]["pending"]
    assert (
        "oracle_expired_at_now"
        in next(c for c in r_after["cases"] if c["case_id"] == "fit-case")["reasons"]
    )
    assert "fit-case" not in r_after["eligibility"]["eligible"]
    # Re-run after: pending stays pending; never promoted to eligible.
    again = json.loads(_run(paths, tmp_path / "again", ["--now", "2026-12-26T00:00:00Z"]).stdout)
    assert again["eligibility"] == r_after["eligibility"]
    assert again["report_sha256"] == r_after["report_sha256"]
    assert r_after["readiness"] == "NOT_READY"


def test_stdlib_only_no_unmerged_imports_and_template_policy_placeholders() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imports.append((node.module or "").split(".")[0])
    assert set(imports) <= {
        "__future__",
        "argparse",
        "hashlib",
        "json",
        "os",
        "re",
        "sys",
        "tempfile",
        "pathlib",
        "typing",
    }
    source = SCRIPT.read_text(encoding="utf-8")
    assert "pipeline." not in source and "scripts." not in source and "subprocess" not in source
    doc = DOC.read_text(encoding="utf-8")
    for index in range(1, 13):
        assert f"| {index} |" in doc
    template = json.loads(TEMPLATE.read_text(encoding="utf-8"))
    assert template["template_only"] is True
    assert template["policy_status"] == "TBD_POLICY"
    assert template["signer"] == "TBD_SIGNER"
    fields = template["technical_fields"]
    assert len(fields) == 12
    for field in fields:
        assert field["policy_status"] == "TBD_POLICY"
        assert field["signer"] == "TBD_SIGNER"
        assert field["value"] in ("TBD_POLICY", "TBD_SHA256")
        assert not re.fullmatch(r"[0-9a-f]{64}", str(field["value"]))
    assert not re.search(r"[0-9a-f]{64}", json.dumps(template))


def test_pending_evidence_audit_mode_classifies_absent_fields_without_fabrication(
    tmp_path: Path,
) -> None:
    docs = _base_docs()
    docs["inventory"]["splits"] = {
        "fit": [],
        "validation": [],
        "sealed_final_test": [],
        "unassigned": ["fit-case", "val-case", "sealed-case"],
    }
    docs["inventory"]["cases"][0]["binary_sha256"] = "PENDING_EVIDENCE"
    docs["inventory"]["cases"][0]["contract_sha256"] = "PENDING_EVIDENCE"
    for case in docs["inventory"]["cases"]:
        case["family"] = "PENDING_EVIDENCE"
        case["split"] = "unassigned"
        case["oracle_version"] = "PENDING_EVIDENCE"
        case["oracle_id"] = "oracle-pending"
    docs["oracle_register"]["oracles"] = []
    docs["custody_tracker"]["records"] = []
    docs["expanded_candidates"]["items"] = []
    for row in docs["license_register"]["licenses"]:
        row["status"] = "license_missing"
        row["evidence"] = []
    docs["manifest"]["targets"]["min_total_cases"] = 3
    docs["manifest"]["targets"]["min_sealed_cases"] = 40
    docs["manifest"]["evidence_context"] = {"prepared": 0, "supported": 0, "license_present": 0}
    paths = _write_bundle(tmp_path, docs)
    # Default strict input remains fail-closed on sentinel hashes/splits.
    assert _run(paths, tmp_path / "strict-out").returncode == 2
    proc = _run(paths, tmp_path / "pending-out", ["--allow-pending-evidence"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["readiness"] == "NOT_READY"
    assert report["counts"]["families"] == []
    assert report["counts"]["license_status_counts"]["license_missing"] == 3
    assert report["eligibility"]["pending"] == ["fit-case", "sealed-case", "val-case"]
    assert report["eligibility"]["eligible"] == []
    reasons = {case["case_id"]: set(case["reasons"]) for case in report["cases"]}
    assert {
        "binary_sha_missing",
        "contract_sha_missing",
        "family_not_explicit",
        "split_unassigned",
        "oracle_version_missing",
        "oracle_missing",
        "expanded_candidates_missing:20",
    } <= reasons["fit-case"]
    gap_codes = {gap["code"] for gap in report["gaps"]}
    assert {
        "binary_sha_missing",
        "contract_sha_missing",
        "family_not_explicit",
        "oracle_version_missing",
        "split_assignment_missing",
        "sealed_final_test_shortfall",
        "expanded_candidates_shortfall",
    } <= gap_codes
    assert report["evidence_context"] == {"prepared": 0, "supported": 0, "license_present": 0}
    assert (tmp_path / "pending-out" / "evolve-readiness-report.md").read_text(
        encoding="utf-8"
    ).count("Evidence context") == 1
    assert "pending-out" not in proc.stdout


def test_now_required_and_expired_evidence_cannot_skip_expiry(tmp_path: Path) -> None:
    docs = _base_docs()
    docs["oracle_register"]["oracles"][0]["expires_at"] = "2020-01-01T00:00:00Z"
    docs["custody_tracker"]["records"][0]["expiry"] = "2020-01-01T00:00:00Z"
    paths = _write_bundle(tmp_path, docs)
    # Direct CLI invocation without --now must fail closed (argparse required arg).
    missing_now = subprocess.run(
        [sys.executable, str(SCRIPT), *_argv(paths, tmp_path / "no-now-out")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_now.returncode == 2
    assert "--now" in (missing_now.stderr + missing_now.stdout)
    assert not (tmp_path / "no-now-out").exists()
    # With --now, expired oracle and custody evidence are enforced, never skipped.
    proc = _run(paths, tmp_path / "now-out")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    report = json.loads(proc.stdout)
    assert report["now"] == "2026-12-26T00:00:00Z"
    assert report["readiness"] == "NOT_READY"
    by_id = {case["case_id"]: case for case in report["cases"]}
    assert by_id["fit-case"]["eligibility"] == "pending"
    assert "oracle_expired_at_now" in by_id["fit-case"]["reasons"]
    assert by_id["sealed-case"]["eligibility"] == "pending"
    assert "sealed_custody_evidence_invalid" in by_id["sealed-case"]["reasons"]
    assert report["eligibility"]["eligible"] == ["val-case"]
    # Before expiry both are valid under explicit --now.
    early = _run(paths, tmp_path / "early-out", ["--now", "2019-12-31T23:59:59Z"])
    assert early.returncode == 0
    early_report = json.loads(early.stdout)
    assert early_report["readiness"] == "READY"
    assert early_report["eligibility"]["eligible"] == ["fit-case", "sealed-case", "val-case"]


def test_oracle_binding_strict_case_corpus_manifest_and_tamper(tmp_path: Path) -> None:
    # Unknown case target and arbitrary/unknown formats fail closed.
    for binding, expected in (
        ("case:tampered-other", "oracle_binding_unknown_target"),
        ("tampered", "invalid_oracle_binding"),
        ("other:fit-case", "invalid_oracle_binding"),
        ("corpus:wrong-corpus", "oracle_binding_mismatch"),
        ("manifest:wrong-manifest", "oracle_binding_mismatch"),
    ):
        docs = _base_docs()
        docs["oracle_register"]["oracles"][0]["binding"] = binding
        d = tmp_path / f"binding-{expected}-{binding.replace(':', '_')}"
        assert expected in _error(_run(_write_bundle(d, docs), d / "out"))["reason"]
    # Known case target but mismatched consuming case fails closed.
    docs = _base_docs()
    docs["oracle_register"]["oracles"][0]["binding"] = "case:val-case"
    d = tmp_path / "binding-cross-case"
    assert "oracle_binding_mismatch" in _error(_run(_write_bundle(d, docs), d / "out"))["reason"]
    # Missing binding remains a malformed-input failure.
    docs = _base_docs()
    docs["oracle_register"]["oracles"][0].pop("binding")
    d = tmp_path / "binding-missing"
    assert "missing_required_field" in _error(_run(_write_bundle(d, docs), d / "out"))["reason"]
    # Explicit corpus and manifest bindings are accepted when they match exactly.
    for binding in ("corpus:v2-synthetic", "manifest:v2-readiness-test-1"):
        docs = _base_docs()
        for oracle in docs["oracle_register"]["oracles"]:
            oracle["binding"] = binding
        d = tmp_path / f"valid-{binding.split(':')[0]}"
        proc = _run(_write_bundle(d, docs), d / "out")
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert json.loads(proc.stdout)["readiness"] == "READY"
