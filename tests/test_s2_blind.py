"""S2 blind-localisation track tests (host checks; no guest/network)."""

from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
import struct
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
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "destination"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid-default", "inputs": {"argv": []}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {
            "author": "model",
            "model": "deepseek-flash",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
    }


def _valid_doc(bundle, truth_address: str) -> dict:
    candidate = next(
        c for c in bundle["candidates"] if c["address"].lower() == truth_address.lower()
    )
    return {
        "schema_version": 1,
        "case_id": bundle["case_id"],
        "hypotheses": [
            {
                "rank": 1,
                "candidate_id": candidate["candidate_id"],
                "address": candidate["address"],
                "instruction": candidate["instruction"],
                "confidence": 0.9,
                "evidence": ["contract forbids out-of-bounds access on the indexed access"],
            }
        ],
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
    raw_contract = json.loads((CASES / case_id / "contract.json").read_text(encoding="utf-8"))
    import re

    raw_hex = set(re.findall(r"0x[0-9a-fA-F]+", json.dumps(raw_contract)))
    for address in raw_hex:
        assert address not in json.dumps(bundle["contract"])
    # every candidate is a real instruction address from the disassembly
    disasm_addresses = {i["address"] for i in bundle["disassembly"]}
    assert all(c["address"] in disasm_addresses for c in bundle["candidates"])
    # truth candidate metadata is derived from bytes, not from fixture roles
    truth_candidate = next(c for c in bundle["candidates"] if c["address"].lower() == truth_addr)
    assert truth_candidate["bytes"] == truth["bytes"]
    assert truth_candidate["instruction"] and truth_candidate["mem_access"] in {
        "load",
        "store",
        "read_write",
    }
    assert set(truth_candidate["operand_map"]) <= {"destination", "index", "source", "base"}


def test_blind_contract_redacts_476_parameters(blind):
    bundle = blind.case_bundle(CASES / "cwe476-null-deref-stderr-01")
    criteria = json.dumps(bundle["contract"]["stated_criteria"])
    assert "0x4011f6" not in criteria
    assert "<addr>" in criteria
    raw = json.loads(
        (CASES / "cwe476-null-deref-stderr-01" / "contract.json").read_text(encoding="utf-8")
    )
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
        "schema_version": 1,
        "case_id": case_id,
        "hypotheses": [
            {
                "rank": i + 1,
                "candidate_id": c["candidate_id"],
                "address": c["address"],
                "instruction": c["instruction"],
                "confidence": 0.5,
                "evidence": ["e"],
            }
            for i, c in enumerate((first, second, third))
        ],
    }
    # top-3 hit when truth is ranked second or third, miss when absent
    ordered = [h for h in top3["hypotheses"]]
    truth_c = next(c for c in candidates if c["address"].lower() == truth["address"].lower())
    if truth_c["candidate_id"] not in {
        first["candidate_id"],
        second["candidate_id"],
        third["candidate_id"],
    }:
        hyp = {
            "rank": 3,
            "candidate_id": truth_c["candidate_id"],
            "address": truth_c["address"],
            "instruction": truth_c["instruction"],
            "confidence": 0.4,
            "evidence": ["e"],
        }
        top3["hypotheses"][2] = hyp
        score = blind.score_localisation(top3["hypotheses"], truth["address"])
        assert score["truth_rank"] == 3 and score["top3_hit"] is True
        assert score["top1_hit"] is False
    miss = blind.score_localisation(ordered, "0xdeadbeef")
    assert miss["top1_hit"] is False and miss["truth_rank"] is None

    bad = [
        # fabricated address / candidate not in list
        {
            **doc,
            "hypotheses": [
                {**doc["hypotheses"][0], "candidate_id": "c999", "address": "0xdeadbeef"}
            ],
        },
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
        "schema_version": 1,
        "case_id": case_id,
        "hypotheses": [
            {
                "rank": i + 1,
                "candidate_id": c["candidate_id"],
                "address": c["address"],
                "instruction": c["instruction"],
                "confidence": 0.2,
                "evidence": ["e"],
            }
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
    candidate = next(
        c for c in bundle["candidates"] if c["address"].lower() == truth["address"].lower()
    )
    site = {
        "address": candidate["address"],
        "bytes": candidate["bytes"],
        "operand_map": candidate["operand_map"],
    }
    params = bundle["repair_parameters"]
    applied = engine.apply_strategy(
        _artifact(),
        case_dir=case_dir,
        out_dir=tmp_path / "override",
        parameters=params,
        site_override=site,
    )
    manifest = json.loads(
        (tmp_path / "override" / "strategy-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["site_source"] == "blind_localisation_prediction"
    assert manifest["site_vaddr"] == candidate["address"]
    assert manifest["site_instruction"] == candidate["bytes"]
    default_applied = engine.apply_strategy(
        _artifact(), case_dir=case_dir, out_dir=tmp_path / "default", parameters=params
    )
    assert applied["candidate_sha256"] == default_applied["candidate_sha256"]

    result = compliance.check_candidate(
        case_dir=case_dir,
        candidate_path=tmp_path / "override" / "candidate.elf",
        manifest_path=tmp_path / "override" / "strategy-manifest.json",
        artifact_path=tmp_path / "override" / "strategy-artifact.json",
        rebuild=True,
        site_override=site,
        parameters=params,
    )
    assert result["compliant"] is True, result["failed"]
    assert result["site_binding"] == "blind_localisation_prediction"
    assert result["rebuilt"]["candidate_identical"] is True
    assert "localised_site_matches_binary_and_manifest" in [c["id"] for c in result["checks"]]

    wrong = {
        "address": "0x401206",
        "bytes": "c7002a000000",
        "operand_map": {"destination": "rax", "source": "rax", "base": "rax"},
    }
    mismatch = compliance.check_candidate(
        case_dir=case_dir,
        candidate_path=tmp_path / "override" / "candidate.elf",
        manifest_path=tmp_path / "override" / "strategy-manifest.json",
        site_override=wrong,
    )
    assert mismatch["compliant"] is False
    assert "localised_site_matches_binary_and_manifest" in mismatch["failed"]
    assert "patch_site_is_frozen_site_redirect_to_stub" in mismatch["failed"]


def test_site_override_rejects_bytes_not_in_binary(engine, tmp_path):
    case_dir = CASES / "cwe476-null-deref-stderr-01"
    bad_site = {"address": "0x4011f6", "bytes": "90" * 8, "operand_map": {"destination": "rax"}}
    with pytest.raises(engine.StrategyError, match="site_override"):
        engine.apply_strategy(
            _artifact(), case_dir=case_dir, out_dir=tmp_path / "bad", site_override=bad_site
        )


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
        json.loads(prompt[prompt.find("{") :])["contract"]["reject_message"]
    )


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
                "lhs": {
                    "op": "ge",
                    "lhs": {"kind": "memory", "base": "source", "offset": -4},
                    "rhs": {"kind": "constant", "value": 0},
                },
                "rhs": {
                    "op": "lt",
                    "lhs": {"kind": "memory", "base": "source", "offset": -4},
                    "rhs": {"kind": "parameter", "name": "bound"},
                },
            },
        },
        "reject_plan": [{"action": "branch_error_block"}],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [{"name": "valid", "inputs": {"stdin": "x\n7\n"}}],
        "expected_invariants": ["valid path unchanged"],
        "provenance": {
            "author": "model",
            "model": "deepseek-flash",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
    }


def test_engine_recovers_juliet_error_block_for_blind_repair(blind, engine, compliance, tmp_path):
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
        _juliet_artifact(),
        case_dir=case_dir,
        out_dir=tmp_path / "juliet",
        parameters=params,
        site_override=site,
    )
    manifest = json.loads(
        (tmp_path / "juliet" / "strategy-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["site_source"] == "blind_localisation_prediction"
    assert manifest["reject_atoms"] == ["branch_error_block"]
    assert manifest["stub_code_len"] <= 38
    result = compliance.check_candidate(
        case_dir=case_dir,
        candidate_path=tmp_path / "juliet" / "candidate.elf",
        manifest_path=tmp_path / "juliet" / "strategy-manifest.json",
        artifact_path=tmp_path / "juliet" / "strategy-artifact.json",
        rebuild=True,
        site_override=site,
        parameters=params,
    )
    assert result["compliant"] is True, result["failed"]
    assert result["rebuilt"]["candidate_identical"] is True
    assert result["rebuilt"]["manifest_identical"] is True
    assert applied["candidate_sha256"] == result["candidate_sha256"]


def _write_import(
    tmp_path,
    case_id,
    bundle,
    doc,
    *,
    response_doc=None,
    user_override=None,
    prompt_sha_override=None,
    response_sha_override=None,
    evaluation=None,
    case_id_override=None,
):
    src = tmp_path / "src" / "cases" / case_id
    src.mkdir(parents=True, exist_ok=True)
    track = _load("run_blind_track_import_helper", TOOLS / "run_blind_track.py")
    current_prompt = track.blind_localise.build_localise_prompt(bundle, None)
    user = user_override if user_override is not None else current_prompt
    prompt = {"system": track.blind_localise.SYSTEM, "user": user}
    (src / "localise-prompt-1.json").write_text(
        json.dumps(prompt, ensure_ascii=False), encoding="utf-8"
    )
    response_text = json.dumps(
        response_doc if response_doc is not None else doc, ensure_ascii=False
    )
    (src / "localise-response-1.txt").write_text(response_text, encoding="utf-8")
    prompt_sha = hashlib.sha256((prompt["system"] + "\n" + user).encode()).hexdigest()
    if prompt_sha_override is not None:
        prompt_sha = prompt_sha_override
    response_sha = hashlib.sha256(response_text.encode()).hexdigest()
    if response_sha_override is not None:
        response_sha = response_sha_override
    record = {
        "case_id": case_id_override or case_id,
        "track": "S2-blind-localisation",
        "status": "localised",
        "hypotheses": doc["hypotheses"],
        "notes": doc.get("notes"),
        "provenance": {
            "model": "deepseek-flash",
            "requested_model": "deepseek-flash",
            "provider_response_model": "deepseek-flash",
            "prompt_sha256": prompt_sha,
            "response_sha256": response_sha,
            "attempt": 1,
        },
        "attempts": [{"attempt": 1, "valid": True}],
        "tokens": 123,
        "elapsed_ms": 10,
        "evaluation": evaluation
        or {
            "truth_address": "0x0",
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": 9,
            "predicted_count": 1,
        },
    }
    (src / "localisation.json").write_text(
        json.dumps(record, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return src, record


def test_import_revalidation_rejects_tampering_and_recomputes(blind, tmp_path):
    track = _load("run_blind_track_import_t", TOOLS / "run_blind_track.py")
    case_id = "juliet-cwe121-CWE129_fgets-01"
    case_dir = CASES / case_id
    bundle = blind.case_bundle(case_dir)
    truth = _truth(case_id)
    truth_addr = truth["address"].lower()
    doc = _valid_doc(bundle, truth["address"])
    wrong_candidate = next(c for c in bundle["candidates"] if c["address"].lower() != truth_addr)
    wrong_doc = {
        "schema_version": 1,
        "case_id": case_id,
        "hypotheses": [
            {
                "rank": 1,
                "candidate_id": wrong_candidate["candidate_id"],
                "address": wrong_candidate["address"],
                "instruction": wrong_candidate["instruction"],
                "confidence": 0.8,
                "evidence": ["wrong hypothesis"],
            }
        ],
    }

    # 1) valid import: evaluation is recomputed, imported evaluation never used
    src, _ = _write_import(
        tmp_path / "valid",
        case_id,
        bundle,
        doc,
        evaluation={
            "truth_address": truth["address"],
            "top1_hit": False,
            "top3_hit": False,
            "truth_rank": 9,
        },
    )
    local, meta = track.verify_imported_localisation(src, case_id, bundle)
    assert meta["verified"] is True
    assert meta["imported_evaluation_used"] is False
    assert local["hypotheses"][0]["address"] == truth["address"]
    score = track.evaluate_localisation(case_dir, local)
    assert score["top1_hit"] is True
    assert score["truth_rank"] == 1
    assert score["evaluation_recomputed"] is True
    assert track.import_truth_matches(meta, truth["address"]) is True

    # 2) tampering only the stored top-1 (raw response unchanged) is rejected
    src, record = _write_import(tmp_path / "tamper_top1", case_id, bundle, wrong_doc)
    record["hypotheses"] = doc["hypotheses"]
    record["evaluation"] = {
        "truth_address": truth["address"],
        "top1_hit": True,
        "top3_hit": True,
        "truth_rank": 1,
    }
    (src / "localisation.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="raw model response"):
        track.verify_imported_localisation(src, case_id, bundle)

    # 3) forged evaluation on a genuinely wrong answer: import is schema-valid
    # but the recomputed score must still be a miss
    src, _ = _write_import(
        tmp_path / "forged_eval",
        case_id,
        bundle,
        wrong_doc,
        evaluation={
            "truth_address": truth["address"],
            "top1_hit": True,
            "top3_hit": True,
            "truth_rank": 1,
        },
    )
    local, meta = track.verify_imported_localisation(src, case_id, bundle)
    score = track.evaluate_localisation(case_dir, local)
    assert score["top1_hit"] is False
    assert score["truth_rank"] is None
    assert meta["imported_evaluation_used"] is False
    bad_meta = {"imported_truth_address": "0xdeadbeef"}
    assert track.import_truth_matches(bad_meta, truth["address"]) is False

    # 4) tampered prompt facts with matching hash are still rejected
    base_user = track.blind_localise.build_localise_prompt(bundle, None)
    forged_user = base_user.replace('"case_id": "' + case_id + '"', '"case_id": "tampered"')
    src, _ = _write_import(
        tmp_path / "tamper_prompt", case_id, bundle, doc, user_override=forged_user
    )
    with pytest.raises(ValueError, match="prompt facts"):
        track.verify_imported_localisation(src, case_id, bundle)

    # 5) modified raw response fails sha256 provenance
    src, _ = _write_import(tmp_path / "tamper_response", case_id, bundle, doc)
    resp = src / "localise-response-1.txt"
    resp.write_text(resp.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ValueError, match="sha256"):
        track.verify_imported_localisation(src, case_id, bundle)

    # 6) wrong case_id rejected
    src, _ = _write_import(
        tmp_path / "tamper_case", case_id, bundle, doc, case_id_override="other-case"
    )
    with pytest.raises(ValueError, match="case_id"):
        track.verify_imported_localisation(src, case_id, bundle)

    # 7) stored address/instruction not matching candidates rejected
    broken = {
        "schema_version": 1,
        "case_id": case_id,
        "hypotheses": [{**doc["hypotheses"][0], "address": "0xdeadbeef"}],
    }
    src, _ = _write_import(tmp_path / "tamper_candidate", case_id, bundle, broken)
    with pytest.raises(ValueError):
        track.verify_imported_localisation(src, case_id, bundle)


def test_hidden_truth_is_not_read_before_model_answer(blind, tmp_path):
    track = _load("run_blind_track_order_t", TOOLS / "run_blind_track.py")
    case_id = "cwe476-null-deref-stderr-01"
    case_dir = CASES / case_id
    bundle = blind.case_bundle(case_dir)
    truth = _truth(case_id)
    doc = _valid_doc(bundle, truth["address"])

    assert "truth" not in inspect.signature(track.localise_case).parameters
    src, _ = _write_import(tmp_path / "order", case_id, bundle, doc)
    original_truth = track._truth

    def forbidden_truth(_case_dir):
        raise AssertionError("hidden truth read outside the evaluator phase")

    track._truth = forbidden_truth
    try:
        local, meta = track.verify_imported_localisation(src, case_id, bundle)
        assert meta["verified"] is True
        response_text = json.dumps(doc, ensure_ascii=False)
        track.call_chat = lambda *a, **k: {
            "model": "deepseek-flash",
            "usage": {"total": 5},
            "choices": [{"message": {"content": response_text}}],
        }
        fresh = track.localise_case(
            case_id=case_id,
            case_dir=case_dir,
            out=tmp_path / "fresh",
            key="dummy",
            model="deepseek-flash",
            bundle=bundle,
        )
        assert fresh["status"] == "localised"
        assert "evaluation" not in fresh
        assert fresh["hypotheses"][0]["address"] == truth["address"]
    finally:
        track._truth = original_truth
    score = track.evaluate_localisation(case_dir, fresh)
    assert score["top1_hit"] is True
    source = (TOOLS / "run_blind_track.py").read_text(encoding="utf-8")
    main_src = source[source.index("def main(") :]
    assert main_src.index("local = localise_case(") < main_src.index("truth = _truth(case_dir)")
    assert main_src.index("truth = _truth(case_dir)") < main_src.index(
        "evaluate_localisation(case_dir, local)"
    )


def test_fallback_scans_all_executable_pt_load_segments(blind, tmp_path):
    case_dir = tmp_path / "synthetic-multi-rx"
    (case_dir / "cases").mkdir(parents=True)
    code1 = bytes.fromhex("488b84c5e0fdffff")
    code2 = bytes.fromhex("8b00")
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    header = e_ident + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 2, 0, 0, 0
    )

    def phdr(offset, vaddr, filesz):
        return struct.pack("<IIQQQQQQ", 1, 5, offset, vaddr, vaddr, filesz, filesz, 0x1000)

    image = bytearray(header)
    image += phdr(0x100, 0x401000, len(code1))
    image += phdr(0x200, 0x402000, len(code2))
    if len(image) < 0x202:
        image += b"\x00" * (0x202 - len(image))
    image[0x100 : 0x100 + len(code1)] = code1
    image[0x200 : 0x200 + len(code2)] = code2
    (case_dir / "vuln.elf").write_bytes(bytes(image))
    (case_dir / "contract.json").write_text(
        json.dumps(
            {
                "target_function": "no_such_symbol",
                "defect_class": "test",
                "cwe": "CWE-0",
                "stated_criteria": {},
                "allowed_edits": {},
            }
        ),
        encoding="utf-8",
    )
    (case_dir / "cases" / "cases.json").write_text(json.dumps({"cases": []}), encoding="utf-8")
    bundle = blind.case_bundle(case_dir)
    assert bundle["target_function"]["symbol_source"] == "rx_fallback"
    assert len(bundle["target_function"]["segments"]) == 2
    addresses = {c["address"] for c in bundle["candidates"]}
    assert "0x401000" in addresses
    assert "0x402000" in addresses
    assert len(bundle["candidates"]) >= 2
    disasm_addresses = {i["address"] for i in bundle["disassembly"]}
    assert {"0x401000", "0x402000"} <= disasm_addresses
