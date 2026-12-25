"""Tests for P1-6 frozen blind-localisation bundle and post-freeze scoring."""

from __future__ import annotations

import copy
import json

import pytest

from pipeline.analyze.blind_bundle import (
    BUNDLE_SCHEMA,
    BlindBundleError,
    build_blind_bundle,
    score_blind_localisation,
    validate_blind_bundle,
)


def _universe() -> dict:
    return {
        "schema_version": "SiteCandidateUniverseV1",
        "source": {"kind": "elf_bytes", "sha256": "a" * 64, "byte_length": 16016},
        "policy": {
            "no_all_executable_fallback": True,
            "hidden_truth_used": False,
            "truncation_allowed": False,
        },
        "claims": {
            "executed": False,
            "verified": False,
            "hidden_truth_used": False,
            "candidate_is_proof": False,
        },
        "candidates": [
            {
                "site_vaddr": "0x401194",
                "site_kind": "call",
                "instruction_bytes": "e8c7feffff",
                "target": "0x401060",
            },
            {"site_vaddr": "0x401176", "site_kind": "branch", "instruction_bytes": "7402"},
            {
                "site_vaddr": "0x401100",
                "site_kind": "memory_access",
                "instruction_bytes": "488b05d12f0000",
            },
        ],
    }


def _bundle() -> dict:
    return build_blind_bundle("case-1", _universe())


def test_bundle_is_frozen_hash_bound_and_truth_free() -> None:
    bundle = _bundle()
    assert bundle["schema_version"] == BUNDLE_SCHEMA
    assert bundle["case_id"] == "case-1"
    assert len(bundle["bundle_sha256"]) == 64
    assert bundle["universe_source"] == {"sha256": "a" * 64, "byte_length": 16016}
    assert [row["site_vaddr"] for row in bundle["candidate_table"]] == [
        "0x401100",
        "0x401176",
        "0x401194",
    ]
    assert set(bundle["candidate_table"][0]) == {
        "site_vaddr",
        "site_kind",
        "instruction_bytes",
    }
    record = validate_blind_bundle(bundle)
    assert record["schema_version"] == "BlindLocalisationBundleRecordV1"
    assert record["backend_id"] == "s2-blind-localisation-bundle@1"
    assert record["case_id"] == "case-1"
    assert record["bundle_sha256"] == bundle["bundle_sha256"]
    assert record["candidate_count"] == 3
    assert record["checks"] and all(record["checks"].values())
    assert record["claims"] == {
        "model_called": False,
        "hidden_truth_used": False,
        "localisation_claimed": False,
        "repair_verified": False,
    }
    assert record["limitations"]
    dumped = json.dumps(bundle)
    assert "is_defect" not in dumped
    assert "hidden_truth" not in dumped
    assert "fixtures/" not in dumped
    assert _bundle() == bundle


def test_truth_injection_and_universe_refusals_fail_closed() -> None:
    def expect(universe: dict, code: str, **kwargs: object) -> None:
        with pytest.raises(BlindBundleError) as err:
            build_blind_bundle("case-1", universe, **kwargs)
        assert err.value.code == code

    bad = _universe()
    bad["candidates"][0]["is_defect"] = True
    expect(bad, "hidden_truth_in_candidates")
    bad = _universe()
    bad["hidden_truth"] = {"site_vaddr": "0x401194"}
    expect(bad, "hidden_truth_in_candidates")
    bad = _universe()
    bad["candidates"][1]["target"] = {"label": "defect"}
    expect(bad, "hidden_truth_in_candidates")
    bad = _universe()
    bad["policy"]["hidden_truth_used"] = True
    expect(bad, "hidden_truth_used")
    bad = _universe()
    bad["claims"]["hidden_truth_used"] = True
    expect(bad, "hidden_truth_used")
    bad = _universe()
    bad["policy"]["no_all_executable_fallback"] = False
    expect(bad, "invalid_universe")
    bad = _universe()
    bad["policy"]["truncation_allowed"] = True
    expect(bad, "invalid_universe")
    bad = _universe()
    bad["schema_version"] = "Other"
    expect(bad, "invalid_universe")
    bad = _universe()
    bad["source"]["sha256"] = "bad"
    expect(bad, "invalid_universe")
    bad = _universe()
    bad["candidates"] = []
    expect(bad, "invalid_universe")
    bad = _universe()
    bad["candidates"][0]["site_vaddr"] = "401194"
    expect(bad, "invalid_candidate")
    bad = _universe()
    bad["candidates"][0]["site_kind"] = "other"
    expect(bad, "invalid_candidate")
    bad = _universe()
    bad["candidates"][0]["instruction_bytes"] = "XYZ"
    expect(bad, "invalid_candidate")
    bad = _universe()
    bad["candidates"][1] = copy.deepcopy(bad["candidates"][0])
    expect(bad, "duplicate_candidate")
    expect(_universe(), "candidate_limit_exceeded", max_candidates=2)
    with pytest.raises(BlindBundleError) as err:
        build_blind_bundle("bad id", _universe())
    assert err.value.code == "invalid_bundle"
    with pytest.raises(BlindBundleError) as err:
        build_blind_bundle("case-1", _universe(), max_candidates=0)
    assert err.value.code == "invalid_bundle"


def test_post_freeze_scoring_reports_rank_topk_and_refusals() -> None:
    bundle = _bundle()
    top1 = score_blind_localisation(
        bundle,
        {"ranked_sites": ["0x401194", "0x401176"]},
        {"site_vaddr": "0x401194"},
    )
    assert top1["schema_version"] == "BlindLocalisationScoreV1"
    assert top1["case_id"] == "case-1"
    assert top1["bundle_sha256"] == bundle["bundle_sha256"]
    assert top1["candidate_count"] == 3
    assert top1["truth_in_candidates"] is True
    assert top1["hidden_truth_site_vaddr"] == "0x401194"
    assert top1["truth_rank"] == 1
    assert top1["top1"] is True
    assert top1["top3"] is True
    assert top1["localised"] is True
    assert len(top1["output_sha256"]) == 64
    assert top1["checks"] and all(top1["checks"].values())
    assert top1["claims"] == {
        "model_called": False,
        "truth_used_in_prompt": False,
        "truth_used_for_scoring": True,
        "localisation_result_computed": True,
        "repair_verified": False,
        "general_capability_claimed": False,
    }
    assert top1["limitations"]

    top3 = score_blind_localisation(
        bundle,
        {"ranked_sites": ["0x401194", "0x401176"]},
        {"site_vaddr": "0x401176"},
    )
    assert top3["truth_rank"] == 2
    assert top3["top1"] is False
    assert top3["top3"] is True
    assert top3["localised"] is True

    miss = score_blind_localisation(
        bundle, {"ranked_sites": ["0x401194"]}, {"site_vaddr": "0x401176"}
    )
    assert miss["truth_rank"] is None
    assert miss["localised"] is False
    assert miss["truth_in_candidates"] is True

    outside = score_blind_localisation(
        bundle, {"ranked_sites": ["0x401194"]}, {"site_vaddr": "0x402000"}
    )
    assert outside["truth_in_candidates"] is False
    assert outside["truth_rank"] is None
    assert outside["localised"] is False

    def expect(output: object, truth: object, code: str) -> None:
        with pytest.raises(BlindBundleError) as err:
            score_blind_localisation(bundle, output, truth)
        assert err.value.code == code

    expect({"ranked_sites": ["0x402000"]}, {"site_vaddr": "0x401194"}, "unknown_output_site")
    expect(
        {"ranked_sites": ["0x401194", "0x401194"]},
        {"site_vaddr": "0x401194"},
        "duplicate_output_site",
    )
    expect({"ranked_sites": "0x401194"}, {"site_vaddr": "0x401194"}, "invalid_output")
    empty = score_blind_localisation(bundle, {"ranked_sites": []}, {"site_vaddr": "0x401194"})
    assert empty["truth_rank"] is None
    assert empty["localised"] is False
    assert empty["truth_in_candidates"] is True
    expect({"ranked_sites": ["bad"]}, {"site_vaddr": "0x401194"}, "invalid_output")
    expect({"ranked_sites": []}, {"site_vaddr": "bad"}, "invalid_hidden_truth")
    expect({"ranked_sites": []}, {"site_vaddr": "0x401194", "extra": 1}, "invalid_hidden_truth")

    tampered = copy.deepcopy(bundle)
    tampered["candidate_table"][0]["instruction_bytes"] = "90"
    with pytest.raises(BlindBundleError) as err:
        validate_blind_bundle(tampered)
    assert err.value.code == "bundle_hash_mismatch"
    tampered = copy.deepcopy(bundle)
    tampered["extra"] = 1
    with pytest.raises(BlindBundleError) as err:
        validate_blind_bundle(tampered)
    assert err.value.code == "invalid_bundle"
