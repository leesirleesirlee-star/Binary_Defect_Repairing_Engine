"""Tests for P1-5 root-cause hypothesis evidence review."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.analyze.root_cause import (
    REVIEW_SCHEMA_VERSION,
    RootCauseError,
    review_root_cause_hypotheses,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _site_facts() -> dict:
    data = FIXTURE.read_bytes()
    return {
        "schema_version": "RootCauseSiteFactsV1",
        "binary": {
            "sha256": hashlib.sha256(data).hexdigest(),
            "byte_length": len(data),
        },
        "site_vaddr": "0x401194",
        "site_kind": "call",
        "mnemonic": "call",
        "op_str": "0x401060 <strcpy@plt>",
        "instruction_bytes": "e8c7feffff",
        "function_start": "0x401176",
        "function_end": "0x4011a8",
        "hidden_truth_used": False,
    }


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
            "hypothesis_id": "h-oob",
            "mechanism": "out_of_bounds_access",
            "site_vaddr": "0x401194",
            "supporting_evidence_ids": ["ev-static"],
            "counter_evidence_ids": ["ev-guard"],
            "falsification_conditions": [
                "an independent access check rejects out-of-bounds addresses"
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


def test_evidence_bound_hypotheses_are_ranked_without_confirmation() -> None:
    record = review_root_cause_hypotheses(
        site_facts=_site_facts(), evidence=_evidence(), hypotheses=_hypotheses()
    )
    assert record["schema_version"] == REVIEW_SCHEMA_VERSION
    assert record["backend_id"] == "root-cause-hypothesis-review@1"
    assert record["site"] == {
        "binary": _site_facts()["binary"],
        "site_vaddr": "0x401194",
        "site_kind": "call",
        "mnemonic": "call",
        "op_str": "0x401060 <strcpy@plt>",
        "instruction_bytes": "e8c7feffff",
        "function_start": "0x401176",
        "function_end": "0x4011a8",
    }
    assert record["evidence"]["count"] == 4
    assert record["evidence"]["ids"] == [
        "ev-crash",
        "ev-criteria",
        "ev-guard",
        "ev-static",
    ]
    assert record["evidence"]["by_source_kind"] == {
        "behaviour_observation": 1,
        "contract_binding": 1,
        "oracle_result": 1,
        "static_fact": 1,
    }
    by_id = {row["hypothesis_id"]: row for row in record["assessments"]}
    assert by_id["h-unbounded"]["assessment_status"] == ("behaviourally_supported_hypothesis")
    assert by_id["h-unbounded"]["evidence_tier"] == "behavioural_or_oracle"
    assert by_id["h-unbounded"]["supporting_count"] == 2
    assert by_id["h-unbounded"]["behavioural_or_oracle_support_count"] == 1
    assert by_id["h-unbounded"]["static_support_count"] == 1
    assert by_id["h-oob"]["assessment_status"] == "weakened_by_counter_evidence"
    assert by_id["h-oob"]["counter_count"] == 1
    assert by_id["h-format"]["assessment_status"] == "static_hypothesis_only"
    assert by_id["h-format"]["evidence_tier"] == "static_only"
    assert record["ranking"]["ordered_hypothesis_ids"] == [
        "h-unbounded",
        "h-format",
        "h-oob",
    ]
    assert record["ambiguity"] == {
        "active_hypothesis_ids": ["h-unbounded", "h-format"],
        "weakened_hypothesis_ids": ["h-oob"],
        "multiple_active_candidates": True,
        "requires_discriminating_evidence": True,
    }
    for row in record["assessments"]:
        assert row["open_questions"]
        assert row["falsification_conditions"]
        assert row["verified"] is False
        assert row["root_cause_confirmed"] is False
        assert row["requires_independent_verification"] is True
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "root_cause_confirmed": False,
        "hypothesis_verified": False,
        "candidate_executed": False,
        "hidden_truth_used": False,
        "edit_proposed": False,
    }
    assert record["limitations"]
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    again = review_root_cause_hypotheses(
        site_facts=_site_facts(), evidence=_evidence(), hypotheses=_hypotheses()
    )
    assert again == record


def test_single_active_candidate_and_single_static_hypothesis() -> None:
    site = _site_facts()
    evidence = _evidence()
    single = review_root_cause_hypotheses(
        site_facts=site,
        evidence=evidence,
        hypotheses=[_hypotheses()[0]],
    )
    assert single["ambiguity"] == {
        "active_hypothesis_ids": ["h-unbounded"],
        "weakened_hypothesis_ids": [],
        "multiple_active_candidates": False,
        "requires_discriminating_evidence": False,
    }

    static = review_root_cause_hypotheses(
        site_facts=site,
        evidence=evidence,
        hypotheses=[
            {
                "hypothesis_id": "h-unknown",
                "mechanism": "unknown",
                "site_vaddr": "0x401194",
                "supporting_evidence_ids": ["ev-static"],
                "counter_evidence_ids": [],
                "falsification_conditions": ["a behavioural test distinguishes mechanisms"],
            }
        ],
    )
    row = static["assessments"][0]
    assert row["assessment_status"] == "static_hypothesis_only"
    assert row["mechanism"] == "unknown"
    assert static["ranking"]["ordered_hypothesis_ids"] == ["h-unknown"]
    assert static["ambiguity"]["multiple_active_candidates"] is False


def test_site_facts_and_evidence_refusals_fail_closed() -> None:
    def expect(
        code: str, *, site: object = None, evidence: object = None, hyps: object = None
    ) -> None:
        with pytest.raises(RootCauseError) as err:
            review_root_cause_hypotheses(
                site_facts=_site_facts() if site is None else site,
                evidence=_evidence() if evidence is None else evidence,
                hypotheses=_hypotheses() if hyps is None else hyps,
            )
        assert err.value.code == code

    bad = _site_facts()
    bad["hidden_truth_used"] = True
    expect("hidden_truth_forbidden", site=bad)
    bad = _site_facts()
    bad["extra"] = 1
    expect("invalid_site_facts", site=bad)
    bad = _site_facts()
    bad["site_kind"] = "other"
    expect("invalid_site_facts", site=bad)
    bad = _site_facts()
    bad["instruction_bytes"] = "XYZ"
    expect("invalid_site_facts", site=bad)
    bad = _site_facts()
    bad["function_start"] = "0x401200"
    expect("invalid_site_facts", site=bad)
    bad = _site_facts()
    bad["binary"]["sha256"] = "bad"
    expect("invalid_site_facts", site=bad)

    expect("invalid_evidence", evidence=[])
    bad_ev = _evidence()
    bad_ev[0]["source_kind"] = "hidden_truth"
    expect("invalid_evidence", evidence=bad_ev)
    bad_ev = _evidence()
    bad_ev[0]["artifact_sha256"] = "bad"
    expect("invalid_evidence", evidence=bad_ev)
    bad_ev = _evidence()
    bad_ev[1]["evidence_id"] = bad_ev[0]["evidence_id"]
    expect("duplicate_evidence_id", evidence=bad_ev)

    expect("no_hypotheses", hyps=[])
    bad_h = _hypotheses()
    bad_h[0]["mechanism"] = "magic"
    expect("unknown_mechanism", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["site_vaddr"] = "0x401195"
    expect("site_mismatch", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[1]["hypothesis_id"] = bad_h[0]["hypothesis_id"]
    expect("duplicate_hypothesis_id", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["supporting_evidence_ids"] = []
    expect("invalid_hypothesis", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["supporting_evidence_ids"] = ["ev-missing"]
    expect("unknown_evidence_reference", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["counter_evidence_ids"] = ["ev-missing"]
    expect("unknown_evidence_reference", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["counter_evidence_ids"] = ["ev-static"]
    expect("contradictory_evidence_reference", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["falsification_conditions"] = []
    expect("missing_falsification_conditions", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["falsification_conditions"] = ["same", "same"]
    expect("missing_falsification_conditions", hyps=bad_h)
    bad_h = _hypotheses()
    bad_h[0]["extra"] = 1
    expect("invalid_hypothesis", hyps=bad_h)
