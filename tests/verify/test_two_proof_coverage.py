"""Tests for the published per-case two-proof coverage matrix (M3 verify).

Verify every published denominator against the frozen B-line corpus metadata,
assert explicit not_run/unsupported/unknown statuses, ensure no legacy record
inflates current generic two-proof coverage, and check that only complete
verifier-signed RepairJobOutcomeV2 evidence can raise current coverage.
"""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from pipeline.verify import two_proof_coverage as cov
from tests.verify import two_proof_fixtures as gate_fx

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "benchmark/b-line/cases/manifest.json"
INDEX = ROOT / "benchmark/b-line/summary/evidence-index.json"
GATE_DIR = ROOT / "benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality"
SNAPSHOT = ROOT / cov.COVERAGE_RELATIVE_PATH
GENERIC_EVIDENCE = ROOT / cov.GENERIC_EVIDENCE_RELATIVE_PATH
LEGACY_VERDICT = ROOT / "schemas/examples/VerdictV1.example.json"


def _snapshot() -> dict[str, Any]:
    return json.loads(SNAPSHOT.read_text(encoding="utf-8"))


def _manifest() -> dict[str, Any]:
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _index() -> dict[str, Any]:
    return json.loads(INDEX.read_text(encoding="utf-8"))


def test_committed_snapshot_matches_deterministic_generator() -> None:
    builder = cov.build_coverage_matrix()
    committed = _snapshot()
    assert committed == builder
    assert SNAPSHOT.read_text(encoding="utf-8") == cov.canonical_snapshot_text(builder)
    assert cov.main(["--check"]) == 0
    # Generator reads only frozen metadata; generic evidence registry is empty.
    generic = json.loads(GENERIC_EVIDENCE.read_text(encoding="utf-8"))
    assert generic["schema_version"] == "CurrentGenericTwoProofEvidenceV1"
    assert generic["records"] == []


def test_published_denominators_match_frozen_sources_exactly() -> None:
    snapshot = _snapshot()
    manifest = _manifest()
    index = _index()
    historic = snapshot["historic_denominators"]
    records = manifest["records"]
    supported = [record for record in records if record["status"] == "supported"]
    unsupported = [record for record in records if record["status"] == "unsupported"]

    assert len(records) == 44
    assert len(supported) == 19
    assert len(unsupported) == 25
    assert len({record["vuln_elf_sha256"] for record in records}) == 43
    assert len({record["vuln_elf_sha256"] for record in supported}) == 18
    assert manifest["counts"] == {"total": 44, "supported": 19, "unsupported": 25}
    manifest_block = historic["manifest"]
    assert manifest_block["sha256"] == index["manifest"]["sha256"]
    assert manifest_block["total"] == len(records) == 44
    assert manifest_block["supported"] == 19
    assert manifest_block["unsupported"] == 25
    assert manifest_block["distinct_binaries_total"] == 43
    assert manifest_block["distinct_binaries_supported"] == 18
    assert manifest_block["supported_by_class"] == index["manifest"]["supported_by_class"]

    gate = historic["closed_mechanism_gate"]
    assert gate["canonical_path"] == cov.GATE_DIR_RELATIVE_PATH
    assert gate["run_cases"] == 17
    assert gate["verified_cases"] == 17
    assert gate["accepted"] is True
    assert gate["decision"] == "accepted"
    assert gate["baseline_rate"] == 0.0
    assert gate["candidate_rate"] == 1.0
    assert gate["is_generic_two_proof"] is False
    assert gate["is_behaviour_only"] is True
    assert gate["supported_cases_missing_from_gate"] == [
        "cwe476-null-deref-argv-01",
        "cwe476-null-deref-stderr-01",
    ]
    assert index["gate"]["verified_cases"] == 17
    assert index["gate"]["run_cases"] == 17
    gate_index = json.loads((GATE_DIR / "cases-index.json").read_text(encoding="utf-8"))
    gate_verified = {
        case["case_id"] for case in gate_index["cases"] if case.get("outcome") == "verified"
    }
    assert len(gate_verified) == 17
    assert gate_verified <= {record["case_id"] for record in supported}

    compliance = historic["s11_independent_compliance"]
    assert compliance["supported_total"] == 19
    assert compliance["covered_case_count"] == 8
    assert compliance["behaviour_only_case_count"] == 11
    assert compliance["active_compliance_files"] == 20
    assert compliance["runs_with_compliance"] == index["compliance"]["runs_with_compliance"]
    assert len(compliance["runs_with_compliance"]) == 6
    supported_ids = {record["case_id"] for record in supported}
    covered = set(compliance["covered_cases"])
    behaviour_only = set(compliance["behaviour_only_cases"])
    assert len(covered) == 8
    assert len(behaviour_only) == 11
    assert covered.isdisjoint(behaviour_only)
    assert covered | behaviour_only == supported_ids
    assert covered == set(index["compliance"]["covered_cases"])
    assert behaviour_only == set(index["compliance"]["behaviour_only_cases"])

    current = snapshot["current_generic_two_proof"]
    assert current["manifest_cases_total"] == 44
    assert current["supported_cases_total"] == 19
    assert current["unsupported_cases_total"] == 25
    assert current["verified_cases"] == 0
    assert current["supported_verified_cases"] == 0
    assert current["behaviour_passed_cases"] == 0
    assert current["compliance_passed_cases"] == 0
    assert current["behaviour_not_run_cases"] == 19
    assert current["compliance_not_run_cases"] == 19
    assert current["generic_support_unknown_cases"] == 19
    assert current["generic_support_unsupported_cases"] == 25
    assert current["legacy_records_counted_as_generic_proof"] == 0
    assert current["generic_evidence_records_valid"] == 0
    assert current["generic_evidence_records_rejected"] == 0
    assert historic["legacy_evidence_is_not_generic_proof"] is True
    assert historic["legacy_records_counted_as_current_generic_proof"] == 0


def test_per_case_rows_have_explicit_statuses_and_no_legacy_inflation() -> None:
    snapshot = _snapshot()
    manifest = _manifest()
    rows = snapshot["cases"]
    manifest_ids = [record["case_id"] for record in manifest["records"]]
    assert len(rows) == 44
    assert [row["case_id"] for row in rows] == sorted(manifest_ids)
    assert len({row["case_id"] for row in rows}) == 44
    gate_verified = set(
        snapshot["historic_denominators"]["closed_mechanism_gate"][
            "supported_cases_missing_from_gate"
        ]
    )
    compliance_covered = set(
        snapshot["historic_denominators"]["s11_independent_compliance"]["covered_cases"]
    )
    behaviour_only = set(
        snapshot["historic_denominators"]["s11_independent_compliance"]["behaviour_only_cases"]
    )
    for row in rows:
        legacy = row["legacy_evidence"]
        current = row["current_generic"]
        assert legacy["is_historic_only"] is True
        assert legacy["is_generic_two_proof"] is False
        assert legacy["vocabulary_isolated"] is True
        assert legacy["counted_as_current_generic_proof"] is False
        assert current["two_proof_verified"] is False
        assert current["verified_scope"] is None
        assert current["evidence_source"] == "none_current"
        case_id = row["case_id"]
        if row["manifest_status"] == "supported":
            assert current["generic_support"] == "unknown"
            assert current["generic_support_reason"] == (
                "no_generic_repair_contract_v1_case_set_admission_recorded"
            )
            assert current["behaviour_proof"]["status"] == "not_run"
            assert current["compliance_proof"]["status"] == "not_run"
            assert current["behaviour_proof"]["proof_sha256"] is None
            assert current["compliance_proof"]["proof_sha256"] is None
            assert current["two_proof_claim_status"] == "unverified"
            assert "legacy_result_not_generic_proof" in current["reason_codes"]
            assert legacy["closed_mechanism_gate"]["status"] in (
                "verified",
                "not_in_gate",
            )
            assert legacy["s11_independent_compliance"]["status"] in (
                "compliant",
                "not_covered",
            )
            assert legacy["s11_independent_compliance"]["status"] == (
                "compliant" if case_id in compliance_covered else "not_covered"
            )
            if case_id in gate_verified:
                assert legacy["closed_mechanism_gate"]["status"] == "not_in_gate"
            if case_id in behaviour_only:
                expected_class = (
                    "closed_mechanism_gate_behaviour_only"
                    if legacy["closed_mechanism_gate"]["status"] == "verified"
                    else "behaviour_only_legacy"
                )
                assert legacy["behaviour_evidence_class"] == expected_class
        else:
            assert row["manifest_status"] == "unsupported"
            assert current["generic_support"] == "unsupported"
            assert current["generic_support_reason"] == "manifest_record_is_unsupported"
            assert current["behaviour_proof"]["status"] == "unsupported"
            assert current["compliance_proof"]["status"] == "unsupported"
            assert current["two_proof_claim_status"] == "unsupported"
            assert legacy["closed_mechanism_gate"]["status"] == "not_applicable"
            assert legacy["s11_independent_compliance"]["status"] == "not_applicable"
            assert legacy["behaviour_evidence_class"] == "none_recorded"
    # Explicit vocabulary presence: not_run (supported), unsupported (manifest),
    # unknown (generic support of legacy-supported cases).
    statuses = {row["current_generic"]["behaviour_proof"]["status"] for row in rows}
    assert statuses == {"not_run", "unsupported"}
    assert {row["current_generic"]["generic_support"] for row in rows} == {
        "unknown",
        "unsupported",
    }


def test_legacy_records_cannot_inflate_current_two_proof_coverage() -> None:
    snapshot = _snapshot()
    manifest = _manifest()
    case_id = manifest["records"][0]["case_id"]
    legacy_verdict = json.loads(LEGACY_VERDICT.read_text(encoding="utf-8"))
    legacy_compliance = json.loads(
        (
            ROOT / "benchmark/b-line/summary/2026-12-14-s11-contract-revision/cases/"
            "cwe476-null-deref-argv-01/compliance.json"
        ).read_text(encoding="utf-8")
    )
    old_s1_result = json.loads(
        (ROOT / "schemas/examples/S1ExecutionResultV1-verified.json").read_text(encoding="utf-8")
    )
    entries = [
        # Legacy VerdictV1 as a would-be outcome.
        {"case_id": case_id, "outcome": legacy_verdict, "verdict_record": None},
        # Legacy VerdictV1-mapped outcome is non-verified and rejected.
        {"case_id": case_id, "outcome": legacy_verdict, "verdict_record": {}},
        # S1.1 compliance record is not a RepairJobOutcomeV2.
        {"case_id": case_id, "outcome": legacy_compliance, "verdict_record": None},
        # Old S1ExecutionResultV1 is not an OutcomeV2.
        {"case_id": case_id, "outcome": old_s1_result, "verdict_record": None},
        # Malformed / forged entry.
        {
            "case_id": case_id,
            "outcome": {"schema_version": "RepairJobOutcomeV2"},
            "verdict_record": None,
        },
        "not-an-entry",
    ]
    matrix = cov.build_coverage_matrix(generic_records=entries)
    current = matrix["current_generic_two_proof"]
    assert current["verified_cases"] == 0
    assert current["supported_verified_cases"] == 0
    assert current["behaviour_passed_cases"] == 0
    assert current["compliance_passed_cases"] == 0
    assert current["legacy_records_counted_as_generic_proof"] == 0
    assert current["generic_evidence_records_valid"] == 0
    assert current["generic_evidence_records_rejected"] == len(entries)
    for row in matrix["cases"]:
        assert row["current_generic"]["two_proof_verified"] is False
        assert row["current_generic"]["behaviour_proof"]["status"] in (
            "not_run",
            "unsupported",
        )
    assert [row["current_generic"] for row in matrix["cases"]] == [
        row["current_generic"] for row in snapshot["cases"]
    ]
    # Rejected entries are explicitly accounted, never silently converted.
    rejected = matrix["current_generic_two_proof"]["rejected_generic_evidence"]
    assert len(rejected) == len(entries)
    assert all("reason" in item for item in rejected)


def test_only_complete_verifier_signed_outcome_raises_current_coverage(
    tmp_path: Path,
) -> None:
    world = gate_fx.build_world(tmp_path)
    result = gate_fx.gate.evaluate_two_proof_gate(**gate_fx.base_gate_kwargs(world))
    assert result["claim_status"] == "verified"
    case_id = _manifest()["records"][0]["case_id"]
    valid_entry = {
        "case_id": case_id,
        "outcome": result["outcome"],
        "verdict_record": result["verdict_record"],
    }
    matrix = cov.build_coverage_matrix(generic_records=[valid_entry])
    current = matrix["current_generic_two_proof"]
    assert current["verified_cases"] == 1
    assert current["supported_verified_cases"] == 1
    assert current["behaviour_passed_cases"] == 1
    assert current["compliance_passed_cases"] == 1
    assert current["generic_evidence_records_valid"] == 1
    assert current["generic_evidence_records_rejected"] == 0
    row = next(row for row in matrix["cases"] if row["case_id"] == case_id)
    assert row["current_generic"]["two_proof_verified"] is True
    assert row["current_generic"]["two_proof_claim_status"] == "verified"
    assert row["current_generic"]["verified_scope"] is not None
    assert row["legacy_evidence"]["counted_as_current_generic_proof"] is False

    # Forged outcome (Jobs writer / broken verdict record) is rejected.
    forged = copy.deepcopy(valid_entry)
    forged["outcome"]["claim"]["writer"] = "jobs"
    forged["outcome"]["claim"]["signed_by_verify"] = False
    forged["outcome"]["claim"]["verdict_record_sha256"] = None
    matrix2 = cov.build_coverage_matrix(generic_records=[forged])
    assert matrix2["current_generic_two_proof"]["verified_cases"] == 0
    assert matrix2["current_generic_two_proof"]["generic_evidence_records_rejected"] == 1

    # Valid outcome with a mismatched/tampered verdict record is rejected.
    tampered_record = copy.deepcopy(valid_entry)
    tampered_record["verdict_record"]["claim"]["status"] = "unverified"
    matrix3 = cov.build_coverage_matrix(generic_records=[tampered_record])
    assert matrix3["current_generic_two_proof"]["verified_cases"] == 0
    assert matrix3["current_generic_two_proof"]["generic_evidence_records_rejected"] == 1

    # Unknown manifest case ids are rejected.
    unknown_case = copy.deepcopy(valid_entry)
    unknown_case["case_id"] = "not-in-manifest"
    matrix4 = cov.build_coverage_matrix(generic_records=[unknown_case])
    assert matrix4["current_generic_two_proof"]["verified_cases"] == 0
    assert matrix4["current_generic_two_proof"]["generic_evidence_records_rejected"] == 1


def test_denominator_drift_in_sources_fails_closed(tmp_path: Path) -> None:
    root = tmp_path / "root"
    for relative in (
        cov.MANIFEST_RELATIVE_PATH,
        cov.EVIDENCE_INDEX_RELATIVE_PATH,
        cov.GATE_CASES_INDEX_RELATIVE_PATH,
        cov.GATE_RESULT_RELATIVE_PATH,
    ):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    # Baseline copy builds successfully.
    assert cov.build_coverage_matrix(root)["current_generic_two_proof"]["verified_cases"] == 0
    # Manifest declared counts drift => CoverageError, no snapshot emitted.
    manifest_path = root / cov.MANIFEST_RELATIVE_PATH
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["counts"]["supported"] = 20
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(cov.CoverageError):
        cov.build_coverage_matrix(root)
    # Restore manifest; evidence-index gate drift fails closed.
    shutil.copy2(ROOT / cov.MANIFEST_RELATIVE_PATH, manifest_path)
    index_path = root / cov.EVIDENCE_INDEX_RELATIVE_PATH
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["gate"]["verified_cases"] = 16
    index_path.write_text(json.dumps(index), encoding="utf-8")
    with pytest.raises(cov.CoverageError):
        cov.build_coverage_matrix(root)
