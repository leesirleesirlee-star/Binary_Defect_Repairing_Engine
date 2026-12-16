"""Tests for P1-5 provenance-checked root-cause evidence pack."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from pipeline.analyze.root_cause_pack import (
    PACK_RECORD_SCHEMA_VERSION,
    PACK_SCHEMA_VERSION,
    RootCausePackError,
    review_pack_with_hypotheses,
    validate_evidence_pack,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _artifacts() -> list[dict]:
    return [
        {"artifact_id": "art-static", "sha256": "a" * 64, "kind": "static_fact"},
        {"artifact_id": "art-contract", "sha256": "b" * 64, "kind": "contract_binding"},
        {"artifact_id": "art-crash", "sha256": "c" * 64, "kind": "behaviour_observation"},
        {"artifact_id": "art-guard", "sha256": "d" * 64, "kind": "oracle_result"},
    ]


def _evidence() -> list[dict]:
    return [
        {
            "evidence_id": "ev-static",
            "kind": "site_instruction_fact",
            "source_kind": "static_fact",
            "summary": "call to strcpy@plt at site",
            "artifact_sha256": "a" * 64,
        },
        {
            "evidence_id": "ev-criteria",
            "kind": "contract_criterion",
            "source_kind": "contract_binding",
            "summary": "stated criteria require bounded copy",
            "artifact_sha256": "b" * 64,
        },
        {
            "evidence_id": "ev-crash",
            "kind": "crash_observation",
            "source_kind": "behaviour_observation",
            "summary": "crash observed after copy of overlong input",
            "artifact_sha256": "c" * 64,
        },
        {
            "evidence_id": "ev-guard",
            "kind": "negative_test",
            "source_kind": "oracle_result",
            "summary": "guard oracle rejects overlong input",
            "artifact_sha256": "d" * 64,
        },
    ]


def _pack() -> dict:
    return {
        "schema_version": PACK_SCHEMA_VERSION,
        "case_id": "stack-overflow-01",
        "artifacts": _artifacts(),
        "evidence": _evidence(),
        "policy": {"hidden_truth_used": False},
    }


def _site_facts() -> dict:
    data = FIXTURE.read_bytes()
    return {
        "schema_version": "RootCauseSiteFactsV1",
        "binary": {"sha256": hashlib.sha256(data).hexdigest(), "byte_length": len(data)},
        "site_vaddr": "0x401194",
        "site_kind": "call",
        "mnemonic": "call",
        "op_str": "0x401060 <strcpy@plt>",
        "instruction_bytes": "e8c7feffff",
        "function_start": "0x401176",
        "function_end": "0x4011a8",
        "hidden_truth_used": False,
    }


def _hypotheses() -> list[dict]:
    return [
        {
            "hypothesis_id": "h-unbounded",
            "mechanism": "unbounded_copy",
            "site_vaddr": "0x401194",
            "supporting_evidence_ids": ["ev-static", "ev-crash"],
            "counter_evidence_ids": [],
            "falsification_conditions": [
                "a valid bound check proves length <= destination capacity"
            ],
        },
        {
            "hypothesis_id": "h-format",
            "mechanism": "uncontrolled_format",
            "site_vaddr": "0x401194",
            "supporting_evidence_ids": ["ev-criteria"],
            "counter_evidence_ids": [],
            "falsification_conditions": ["the format argument is proven constant at the site"],
        },
    ]


def test_valid_evidence_pack_pairs_artifacts_and_feeds_review() -> None:
    record = validate_evidence_pack(_pack())
    assert record["schema_version"] == PACK_RECORD_SCHEMA_VERSION
    assert record["backend_id"] == "root-cause-evidence-pack@1"
    assert record["case_id"] == "stack-overflow-01"
    assert len(record["pack_sha256"]) == 64
    assert record["tiers"] == {"static_or_contract": 2, "behavioural_or_oracle": 2}
    assert len(record["evidence"]) == 4
    assert record["evidence"][0] == _evidence()[0]
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "hidden_truth_used": False,
        "artifact_bytes_read": False,
        "candidate_executed": False,
        "evidence_independently_verified": False,
        "root_cause_confirmed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "vuln.elf" not in dumped
    assert validate_evidence_pack(_pack()) == record

    combined = review_pack_with_hypotheses(_pack(), _site_facts(), _hypotheses())
    assert combined["pack"] == record
    assert combined["review"]["schema_version"] == "RootCauseHypothesisReviewV1"
    assert combined["review"]["claims"]["root_cause_confirmed"] is False
    assert combined["review"]["claims"]["hypothesis_verified"] is False


def test_pack_artifacts_policy_and_evidence_refusals_fail_closed() -> None:
    def expect(pack: object, code: str) -> None:
        with pytest.raises(RootCausePackError) as err:
            validate_evidence_pack(pack)
        assert err.value.code == code

    expect(None, "invalid_pack")
    bad = _pack()
    bad["extra"] = 1
    expect(bad, "invalid_pack")
    bad = _pack()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_pack")
    bad = _pack()
    bad["case_id"] = "bad id"
    expect(bad, "invalid_pack")
    bad = _pack()
    bad["policy"] = {"hidden_truth_used": True}
    expect(bad, "hidden_truth_forbidden")
    bad = _pack()
    bad["policy"] = {}
    expect(bad, "invalid_policy")
    bad = _pack()
    bad["artifacts"] = []
    expect(bad, "invalid_artifacts")
    bad = _pack()
    bad["artifacts"][0]["kind"] = "unknown_kind"
    expect(bad, "invalid_artifacts")
    bad = _pack()
    bad["artifacts"][0]["sha256"] = "bad"
    expect(bad, "invalid_artifacts")
    bad = _pack()
    bad["artifacts"][1]["artifact_id"] = "art-static"
    expect(bad, "duplicate_artifact_id")
    bad = _pack()
    bad["evidence"] = []
    expect(bad, "invalid_evidence")
    bad = _pack()
    bad["evidence"][0]["kind"] = "unknown_kind"
    expect(bad, "invalid_evidence")
    bad = _pack()
    bad["evidence"][0]["source_kind"] = "behaviour_observation"
    expect(bad, "source_kind_mismatch")
    bad = _pack()
    bad["evidence"][2]["source_kind"] = "static_fact"
    expect(bad, "source_kind_mismatch")
    bad = _pack()
    bad["evidence"][0]["summary"] = " "
    expect(bad, "invalid_evidence")
    bad = _pack()
    bad["evidence"][0]["artifact_sha256"] = "bad"
    expect(bad, "invalid_evidence")
    bad = _pack()
    bad["evidence"][0]["artifact_sha256"] = "e" * 64
    expect(bad, "unknown_artifact")
    bad = _pack()
    bad["artifacts"][1]["kind"] = "static_fact"
    expect(bad, "artifact_kind_mismatch")
    bad = _pack()
    bad["evidence"][1]["evidence_id"] = "ev-static"
    expect(bad, "duplicate_evidence_id")


def test_review_errors_propagate_from_pack_validator() -> None:
    hypotheses = copy.deepcopy(_hypotheses())
    hypotheses[0]["supporting_evidence_ids"].append("ev-missing")
    with pytest.raises(RootCausePackError) as err:
        review_pack_with_hypotheses(_pack(), _site_facts(), hypotheses)
    assert err.value.code == "unknown_evidence_reference"

    site = _site_facts()
    site["hidden_truth_used"] = True
    with pytest.raises(RootCausePackError) as err:
        review_pack_with_hypotheses(_pack(), site, _hypotheses())
    assert err.value.code == "hidden_truth_forbidden"
