"""S2 blind-localisation track tests (host checks; no guest/network)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
CASES = ROOT / "benchmark" / "b-line" / "cases"
BLIND_CASES = [
    "cwe476-null-deref-argv-01",
    "cwe476-null-deref-stderr-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
]
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def blind():
    return _load("blind_localise_t", TOOLS / "blind_localise.py")


@pytest.fixture(scope="module")
def engine():
    return _load("strategy_engine_s2_t", TOOLS / "strategy_engine.py")


@pytest.fixture(scope="module")
def compliance():
    return _load("contract_compliance_s2_t", TOOLS / "contract_compliance.py")


def _truth(case_id: str) -> dict:
    fixture = json.loads((CASES / case_id / "fixture-manifest.json").read_text(encoding="utf-8"))
    return fixture["defect_site"]


def _artifact() -> dict:
    return {
        "schema_version": 1,
        "strategy_id": "s2-test-stderr-guard",
        "strategy_version": "1.0.0",
        "preconditions": {"defect_class": "null-pointer-dereference"},
        "guard": {
            "site": "defect_site",
            "predicate_ir": {"op": "ne",
                             "lhs": {"kind": "operand", "name": "destination"},
                             "rhs": {"kind": "constant", "value": 0}},
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {"author": "model", "model": "deepseek-flash",
                       "prompt_sha256": "0" * 64, "response_sha256": "1" * 64},
    }


def _valid_doc(bundle, truth_address: str) -> dict:
    candidate = next(c for c in bundle["candidates"]
                     if c["address"].lower() == truth_address.lower())
    return {
        "schema_version": 1,
        "case_id": bundle["case_id"],
        "hypotheses": [{
            "rank": 1,
            "candidate_id": candidate["candidate_id"],
            "address": candidate["address"],
            "instruction": candidate["instruction"],
            "confidence": 0.9,
            "evidence": ["contract forbids out-of-bounds access on the indexed access"],
        }],
    }


def test_default_cases_are_the_eight_guard_cases():
    track = _load("run_blind_track_t", TOOLS / "run_blind_track.py")
    assert track.DEFAULT_CASES == BLIND_CASES
    for case_id in BLIND_CASES:
        assert (CASES / case_id / "contract.json").is_file()
        assert (CASES / case_id / "cases" / "cases.json").is_file()


@pytest.mark.parametrize("case_id", BLIND_CASES)
def test_blind_bundle_hides_site_and_exposes_candidates(blind, case_id):
    bundle = blind.case_bundle(CASES / case_id)
    truth = _truth(case_id)
    addresses = [c["address"].lower() for c in bundle["candidates"]]
    truth_addr = truth["address"].lower()
    assert truth_addr in addresses
    assert len(bundle["candidates"]) >= 8
    assert bundle["target_function"]["symbol_source"] == "elf_symbol"
    # the hidden-site labels never enter the public bundle or prompt
    dump = json.dumps(bundle)
    assert "defect_site" not in dump
    assert '"roles"' not in dump
    assert '"reserved_range"' not in dump
    prompt = blind.build_localise_prompt(bundle)
    assert "defect_site" not in prompt
    assert '"roles"' not in prompt
    # free-text hex addresses in the contract are redacted
    raw_contract = json.loads(
        (CASES / case_id / "contract.json").read_text(encoding="utf-8"))
    import re
    raw_hex = set(re.findall(r"0x[0-9a-fA-F]+", json.dumps(raw_contract)))
    for address in raw_hex:
        assert address not in json.dumps(bundle["contract"])
    # every candidate is a real instruction address from the disassembly
    disasm_addresses = {i["address"] for i in bundle["disassembly"]}
    assert all(c["address"] in disasm_addresses for c in bundle["candidates"])
    # truth candidate metadata is derived from bytes, not from fixture roles
    truth_candidate = next(c for c in bundle["candidates"]
                           if c["address"].lower() == truth_addr)
    assert truth_candidate["bytes"] == truth["bytes"]
    assert truth_candidate["instruction"] and truth_candidate["mem_access"] in {
        "load", "store", "read_write"}
    assert set(truth_candidate["operand_map"]) <= {"destination", "index", "source", "base"}


def test_blind_contract_redacts_476_parameters(blind):
    bundle = blind.case_bundle(CASES / "cwe476-null-deref-stderr-01")
    criteria = json.dumps(bundle["contract"]["stated_criteria"])
    assert "0x4011f6" not in criteria
    assert "<addr>" in criteria
    raw = json.loads((CASES / "cwe476-null-deref-stderr-01" / "contract.json")
                     .read_text(encoding="utf-8"))
    assert "0x4011f6" in json.dumps(raw["stated_criteria"])


def test_localisation_validation_and_scoring(blind):
    case_id = "cwe476-null-deref-stderr-01"
    bundle = blind.case_bundle(CASES / case_id)
    truth = _truth(case_id)
    doc = _valid_doc(bundle, truth["address"])
    validated = blind.validate_localisation(doc, bundle, case_id=case_id)
    assert validated["hypotheses"][0]["address"] == truth["address"]
    score = blind.score_localisation(doc["hypotheses"], truth["address"])
    assert score["top1_hit"] is True and score["truth_rank"] == 1

    candidates = bundle["candidates"]
    first, second, third = candidates[0], candidates[1], candidates[2]
    top3 = {
        "schema_version": 1, "case_id": case_id,
        "hypotheses": [
            {"rank": i + 1, "candidate_id": c["candidate_id"], "address": c["address"],
             "instruction": c["instruction"], "confidence": 0.5,
             "evidence": ["e"]}
            for i, c in enumerate((first, second, third))
        ],
    }
    # top-3 hit when truth is ranked second or third, miss when absent
    ordered = [h for h in top3["hypotheses"]]
    truth_c = next(c for c in candidates
                   if c["address"].lower() == truth["address"].lower())
    if truth_c["candidate_id"] not in {first["candidate_id"], second["candidate_id"],
                                       third["candidate_id"]}:
        hyp = {"rank": 3, "candidate_id": truth_c["candidate_id"],
               "address": truth_c["address"], "instruction": truth_c["instruction"],
               "confidence": 0.4, "evidence": ["e"]}
        top3["hypotheses"][2] = hyp
        score = blind.score_localisation(top3["hypotheses"], truth["address"])
        assert score["truth_rank"] == 3 and score["top3_hit"] is True
        assert score["top1_hit"] is False
    miss = blind.score_localisation(ordered, "0xdeadbeef")
    assert miss["top1_hit"] is False and miss["truth_rank"] is None

    bad = [
        # fabricated address / candidate not in list
        {**doc, "hypotheses": [{**doc["hypotheses"][0], "candidate_id": "c999",
                                "address": "0xdeadbeef"}]},
        # instruction mismatch
        {**doc, "hypotheses": [{**doc["hypotheses"][0], "instruction": "nop"}]},
        # empty evidence
        {**doc, "hypotheses": [{**doc["hypotheses"][0], "evidence": []}]},
        # extra override key
        {**doc, "verdict": "verified"},
        {**doc, "hypotheses": [{**doc["hypotheses"][0], "expected_candidate": "x"}]},
        # wrong case id
        {**doc, "case_id": "another-case"},
        # rank not starting at 1
        {**doc, "hypotheses": [{**doc["hypotheses"][0], "rank": 2}]},
    ]
    for candidate_doc in bad:
        with pytest.raises(ValueError):
            blind.validate_localisation(candidate_doc, bundle, case_id=case_id)
    too_many = {
        "schema_version": 1, "case_id": case_id,
        "hypotheses": [
            {"rank": i + 1, "candidate_id": c["candidate_id"], "address": c["address"],
             "instruction": c["instruction"], "confidence": 0.2, "evidence": ["e"]}
            for i, c in enumerate(candidates[:4])
        ],
    }
    with pytest.raises(ValueError):
        blind.validate_localisation(too_many, bundle, case_id=case_id)


def test_repair_site_and_prompt_are_blind(blind):
    case_id = "juliet-cwe121-CWE129_fgets-01"
    bundle = blind.case_bundle(CASES / case_id)
    truth = _truth(case_id)
    doc = _valid_doc(bundle, truth["address"])
    site = blind.repair_site(bundle, doc["hypotheses"][0])
    assert site["address"] == truth["address"]
    assert site["source"] == "blind_localisation_prediction"
    assert site["operand_map"].get("index") == "rax"
    prompt = blind.build_repair_prompt(bundle, site)
    assert truth["address"] in prompt  # the localised site is the patch target
    assert "defect_site" not in prompt
    assert '"roles"' not in prompt
    assert "operand_map" in prompt and "parameters" in prompt
    assert '"bound": 10' in prompt
    params = bundle["repair_parameters"]
    assert params == {"bound": 10, "array_bytes": 40, "element_bytes": 4}


def test_engine_and_compliance_site_override(blind, engine, compliance, tmp_path):
    case_id = "cwe476-null-deref-stderr-01"
    case_dir = CASES / case_id
    bundle = blind.case_bundle(case_dir)
    truth = _truth(case_id)
    candidate = next(c for c in bundle["candidates"]
                     if c["address"].lower() == truth["address"].lower())
    site = {
        "address": candidate["address"], "bytes": candidate["bytes"],
        "operand_map": candidate["operand_map"],
    }
    params = bundle["repair_parameters"]
    applied = engine.apply_strategy(
        _artifact(), case_dir=case_dir, out_dir=tmp_path / "override",
        parameters=params, site_override=site,
    )
    manifest = json.loads((tmp_path / "override" / "strategy-manifest.json").read_text(
        encoding="utf-8"))
    assert manifest["site_source"] == "blind_localisation_prediction"
    assert manifest["site_vaddr"] == candidate["address"]
    assert manifest["site_instruction"] == candidate["bytes"]
    default_applied = engine.apply_strategy(
        _artifact(), case_dir=case_dir, out_dir=tmp_path / "default", parameters=params)
    assert applied["candidate_sha256"] == default_applied["candidate_sha256"]

    result = compliance.check_candidate(
        case_dir=case_dir, candidate_path=tmp_path / "override" / "candidate.elf",
        manifest_path=tmp_path / "override" / "strategy-manifest.json",
        artifact_path=tmp_path / "override" / "strategy-artifact.json",
        rebuild=True, site_override=site, parameters=params,
    )
    assert result["compliant"] is True, result["failed"]
    assert result["site_binding"] == "blind_localisation_prediction"
    assert result["rebuilt"]["candidate_identical"] is True
    assert "localised_site_matches_binary_and_manifest" in [
        c["id"] for c in result["checks"]]

    wrong = {"address": "0x401206", "bytes": "c7002a000000",
             "operand_map": {"destination": "rax", "source": "rax", "base": "rax"}}
    mismatch = compliance.check_candidate(
        case_dir=case_dir, candidate_path=tmp_path / "override" / "candidate.elf",
        manifest_path=tmp_path / "override" / "strategy-manifest.json",
        site_override=wrong,
    )
    assert mismatch["compliant"] is False
    assert "localised_site_matches_binary_and_manifest" in mismatch["failed"]
    assert "patch_site_is_frozen_site_redirect_to_stub" in mismatch["failed"]


def test_site_override_rejects_bytes_not_in_binary(engine, tmp_path):
    case_dir = CASES / "cwe476-null-deref-stderr-01"
    bad_site = {"address": "0x4011f6", "bytes": "90" * 8,
                "operand_map": {"destination": "rax"}}
    with pytest.raises(engine.StrategyError, match="site_override"):
        engine.apply_strategy(_artifact(), case_dir=case_dir,
                              out_dir=tmp_path / "bad", site_override=bad_site)

def test_blind_repair_prompt_has_budget_disassembly_and_error_block(blind):
    case_dir = CASES / "juliet-cwe121-CWE129_fgets-01"
    bundle = blind.case_bundle(case_dir)
    truth = _truth(case_dir)
    doc = _valid_doc(bundle, truth["address"])
    site = blind.repair_site(bundle, doc["hypotheses"][0])
    prompt = blind.build_repair_prompt(bundle, site)
    assert '"max_stub_bytes": 38' in prompt
    assert '"disassembly"' in prompt
    assert '"program_error_block"' in prompt
    assert '"schema_hints"' in prompt
    assert "ERROR: Array index is out-of-bounds\\n" in prompt
    assert "on stdout and exit 0" not in json.dumps(
        json.loads(prompt[prompt.find("{"):])["contract"]["reject_message"])


def _juliet_artifact() -> dict:
    return {
        "schema_version": 1,
        "strategy_id": "CWE121-Blind-Index-Guard",
        "strategy_version": "1.0.0",
        "preconditions": {"defect_class": "stack-buffer-overflow"},
        "guard": {
            "site": "defect_site",
            "predicate_ir": {
                "op": "and",
                "lhs": {"op": "ge", "lhs": {"kind": "memory", "base": "source",
                                            "offset": -4},
                        "rhs": {"kind": "constant", "value": 0}},
                "rhs": {"op": "lt", "lhs": {"kind": "memory", "base": "source",
                                            "offset": -4},
                        "rhs": {"kind": "parameter", "name": "bound"}},
            },
        },
        "reject_plan": [{"action": "branch_error_block"}],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid", "inputs": {"stdin": "x\n7\n"}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {"author": "model", "model": "deepseek-flash",
                       "prompt_sha256": "0" * 64, "response_sha256": "1" * 64},
    }


def test_engine_recovers_juliet_error_block_for_blind_repair(
    blind, engine, compliance, tmp_path
):
    case_id = "juliet-cwe121-CWE129_fgets-01"
    case_dir = CASES / case_id
    bundle = blind.case_bundle(case_dir)
    truth = _truth(case_id)
    doc = _valid_doc(bundle, truth["address"])
    site = blind.repair_site(bundle, doc["hypotheses"][0])
    params = bundle["repair_parameters"]
    # fixture reject is null for this case; the engine must recover the program's
    # own error block from the contract diagnostic string in the binary
    applied = engine.apply_strategy(
        _juliet_artifact(), case_dir=case_dir, out_dir=tmp_path / "juliet",
        parameters=params, site_override=site,
    )
    manifest = json.loads((tmp_path / "juliet" / "strategy-manifest.json").read_text(
        encoding="utf-8"))
    assert manifest["site_source"] == "blind_localisation_prediction"
    assert manifest["reject_atoms"] == ["branch_error_block"]
    assert manifest["stub_code_len"] <= 38
    result = compliance.check_candidate(
        case_dir=case_dir, candidate_path=tmp_path / "juliet" / "candidate.elf",
        manifest_path=tmp_path / "juliet" / "strategy-manifest.json",
        artifact_path=tmp_path / "juliet" / "strategy-artifact.json",
        rebuild=True, site_override=site, parameters=params,
    )
    assert result["compliant"] is True, result["failed"]
    assert result["rebuilt"]["candidate_identical"] is True
    assert result["rebuilt"]["manifest_identical"] is True
    assert applied["candidate_sha256"] == result["candidate_sha256"]
