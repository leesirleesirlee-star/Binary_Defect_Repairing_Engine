"""Differential and adversarial tests for the package-owned legacy S1.1 engine.

The golden snapshots under `tests/repair/golden/legacy_s1/` were generated once
from the pre-extraction implementation at f68b93e. These tests compare the
package adapter against those recorded outputs and the frozen historical
evidence; they never rewrite either.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.repair import legacy_s1_engine as engine

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "golden" / "legacy_s1"
CASES_ROOT = ROOT / "benchmark/b-line/cases"
SUMMARY_ROOT = ROOT / "benchmark/b-line/summary"
LEGACY_TOOL_SCHEMA = ROOT / "benchmark/b-line/strategies/strategy-artifact-v1.schema.json"

EXPECTED_RESULT_KEYS = {
    "status",
    "candidate",
    "candidate_sha256",
    "manifest",
    "atoms",
    "entry_vaddr",
    "stub_size",
    "reject_message_len",
    "cave_path",
    "injection",
}
BLIND_PARAMETERS = {"bound": 10, "array_bytes": 40, "element_bytes": 4}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha(path.read_bytes())


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _golden() -> dict:
    return _load_json(GOLDEN / "golden.json")


def _golden_scenarios() -> list[dict]:
    return _golden()["cases"]


def _error_scenarios() -> list[dict]:
    return _load_json(GOLDEN / "errors.json")["errors"]


def _copy_case(case_id: str, tmp_path: Path, *, source_root: Path | None = None) -> Path:
    source = (source_root or (GOLDEN / "inputs")) / case_id
    target = tmp_path / case_id
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("build"))
    return target


def _normalize_result(result: dict, out: Path) -> dict:
    normalized = copy.deepcopy(result)
    prefix = str(out) + "/"
    for key in ("candidate", "manifest"):
        assert normalized[key].startswith(prefix), (key, normalized[key])
        normalized[key] = "<OUT>" + normalized[key][len(str(out)) :]
    return normalized


def _set_path(doc, path: list[str], value) -> None:
    current = doc
    for part in path[:-1]:
        current = current[int(part)] if isinstance(current, list) else current[part]
    last = path[-1]
    if isinstance(current, list):
        current[int(last)] = value
    else:
        current[last] = value


def _del_path(doc, path: list[str]) -> None:
    current = doc
    for part in path[:-1]:
        current = current[int(part)] if isinstance(current, list) else current[part]
    last = path[-1]
    if isinstance(current, list):
        del current[int(last)]
    else:
        del current[last]


def _prepare_error_scenario(scenario: dict, tmp_path: Path):
    case_id = scenario["base_case"]
    case = _copy_case(case_id, tmp_path)
    artifact = _load_json(GOLDEN / scenario["base_artifact"])
    fixture = _load_json(case / "fixture-manifest.json")
    contract = _load_json(case / "contract.json")
    for op in scenario.get("artifact_set", []):
        _set_path(artifact, op["path"], copy.deepcopy(op["value"]))
    for op in scenario.get("artifact_delete", []):
        _del_path(artifact, op["path"])
    if "replace_artifact" in scenario:
        artifact = copy.deepcopy(scenario["replace_artifact"])
    for op in scenario.get("contract_set", []):
        _set_path(contract, op["path"], copy.deepcopy(op["value"]))
    for op in scenario.get("contract_delete", []):
        _del_path(contract, op["path"])
    for op in scenario.get("fixture_set", []):
        _set_path(fixture, op["path"], copy.deepcopy(op["value"]))
    for op in scenario.get("fixture_delete", []):
        _del_path(fixture, op["path"])
    if scenario.get("binary_append_byte"):
        binary_path = case / "vuln.elf"
        binary_path.write_bytes(binary_path.read_bytes() + b"\x00")
    if scenario.get("binary_corrupt_elf"):
        bad = b"not-an-elf64-image"
        (case / "vuln.elf").write_bytes(bad)
        new_sha = _sha(bad)
        fixture["binary"]["sha256"] = new_sha
        fixture["binary"]["size"] = len(bad)
        contract["binary_sha256"] = new_sha
    _write_json(case / "fixture-manifest.json", fixture)
    _write_json(case / "contract.json", contract)
    return case, tmp_path / "out", artifact


# ---------------------------------------------------------------------------
# Public API / signature compatibility
# ---------------------------------------------------------------------------


def test_strategy_error_is_value_error_with_default_code() -> None:
    exc = engine.StrategyError("boom")
    assert isinstance(exc, ValueError)
    assert str(exc) == "boom"
    assert exc.code == "strategy_error"
    assert "strategy_error" in engine.ERROR_CODES
    assert "invalid_artifact" in engine.ERROR_CODES
    assert len(set(engine.ERROR_CODES)) == len(engine.ERROR_CODES)


def test_public_api_signatures_preserved() -> None:
    sig = inspect.signature(engine.validate_contract)
    assert list(sig.parameters) == ["contract"]
    assert sig.parameters["contract"].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD

    sig = inspect.signature(engine.validate_artifact)
    assert list(sig.parameters) == ["artifact", "fixture_manifest", "case_id"]
    assert sig.parameters["artifact"].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert sig.parameters["fixture_manifest"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["case_id"].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["case_id"].default is None

    sig = inspect.signature(engine.apply_strategy)
    assert list(sig.parameters) == [
        "artifact",
        "case_dir",
        "out_dir",
        "parameters",
        "site_override",
    ]
    assert sig.parameters["artifact"].kind is inspect.Parameter.POSITIONAL_OR_KEYWORD
    for name in ("case_dir", "out_dir", "parameters", "site_override"):
        assert sig.parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert sig.parameters["parameters"].default is None
    assert sig.parameters["site_override"].default is None

    sig = inspect.signature(engine.enforce_stub_bounds)
    assert list(sig.parameters) == ["contract", "stub_code_len", "stub_data_len"]

    required = {
        "StrategyError",
        "validate_contract",
        "validate_artifact",
        "apply_strategy",
        "enforce_stub_bounds",
        "main",
    }
    assert required <= set(engine.__all__)
    for name in engine.__all__:
        assert hasattr(engine, name), name


def test_validate_contract_positive_returns_none() -> None:
    for case_id in (
        "cwe476-null-deref-stderr-01",
        "cwe476-null-deref-argv-01",
        "juliet-cwe121-CWE129_fgets-01",
        "zero-cave-synthetic",
    ):
        contract = _load_json(GOLDEN / "inputs" / case_id / "contract.json")
        assert engine.validate_contract(contract) is None


def test_validate_artifact_positive_summary() -> None:
    fixture = _load_json(GOLDEN / "inputs/cwe476-null-deref-stderr-01/fixture-manifest.json")
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    summary = engine.validate_artifact(artifact, fixture_manifest=fixture)
    assert summary == {
        "valid": True,
        "strategy_id": artifact["strategy_id"],
        "atoms": ["write_stream", "branch_error_block"],
        "case_id": None,
    }
    summary_with_case = engine.validate_artifact(
        artifact, fixture_manifest=fixture, case_id="case-x"
    )
    assert summary_with_case["case_id"] == "case-x"


@pytest.mark.parametrize(
    "key",
    [
        "verdict",
        "oracle",
        "oracle_edit",
        "test_override",
        "expected_candidate",
        "expected_output_override",
        "skip_verification",
    ],
)
def test_forbidden_keys_are_rejected_inside_nested_objects(key: str) -> None:
    fixture = _load_json(GOLDEN / "inputs/cwe476-null-deref-stderr-01/fixture-manifest.json")
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    artifact["guard"]["predicate_ir"][key] = "tamper"
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.validate_artifact(artifact, fixture_manifest=fixture)
    assert excinfo.value.code == "forbidden_artifact_key"
    assert str(excinfo.value) == f"forbidden key 'guard.predicate_ir.{key}' in artifact"


# ---------------------------------------------------------------------------
# Differential golden scenarios
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario", _golden_scenarios(), ids=lambda scenario: scenario["id"]
)
def test_golden_scenarios_match_pre_extraction_outputs(scenario: dict, tmp_path: Path) -> None:
    case = _copy_case(scenario["input_case"], tmp_path)
    artifact = _load_json(GOLDEN / scenario["artifact"])
    out = tmp_path / "out"
    result = engine.apply_strategy(
        artifact,
        case_dir=case,
        out_dir=out,
        parameters=scenario["parameters"],
        site_override=scenario["site_override"],
    )
    expected = scenario["expected"]
    assert set(result) == EXPECTED_RESULT_KEYS
    normalized = _normalize_result(result, out)
    assert normalized == expected["result"]
    assert normalized["cave_path"] == expected["cave_path"]
    assert normalized["atoms"] == expected["atoms"]

    candidate = (out / "candidate.elf").read_bytes()
    manifest_bytes = (out / "strategy-manifest.json").read_bytes()
    artifact_bytes = (out / "strategy-artifact.json").read_bytes()
    assert candidate == (GOLDEN / expected["candidate_file"]).read_bytes()
    assert manifest_bytes == (GOLDEN / expected["manifest_file"]).read_bytes()
    assert artifact_bytes == (GOLDEN / expected["artifact_file"]).read_bytes()
    assert _sha(candidate) == expected["candidate_sha256"]
    assert len(candidate) == expected["candidate_size"]
    assert _sha(manifest_bytes) == expected["manifest_file_sha256"]
    assert _sha(artifact_bytes) == expected["artifact_file_sha256"]

    manifest = json.loads(manifest_bytes)
    assert manifest["candidate_sha256"] == expected["candidate_sha256"]
    assert manifest["verdict"] is None
    assert manifest["executed_on_host"] is False
    assert manifest["checks"] and all(manifest["checks"].values())
    assert manifest["contract_sha256"] == _sha_file(case / "contract.json")
    assert manifest["fixture_manifest_sha256"] == _sha_file(case / "fixture-manifest.json")
    assert manifest["original_sha256"] == _sha_file(case / "vuln.elf")

    # Deterministic across runs and output directories.
    out2 = tmp_path / "out2"
    result2 = engine.apply_strategy(
        artifact,
        case_dir=case,
        out_dir=out2,
        parameters=scenario["parameters"],
        site_override=scenario["site_override"],
    )
    assert (out2 / "candidate.elf").read_bytes() == candidate
    assert (out2 / "strategy-manifest.json").read_bytes() == manifest_bytes
    assert (out2 / "strategy-artifact.json").read_bytes() == artifact_bytes
    assert _normalize_result(result2, out2) == normalized


def test_golden_scenario_manifest_and_mode_invariants() -> None:
    scenarios = {scenario["id"]: scenario for scenario in _golden_scenarios()}
    stderr_manifest = _load_json(
        GOLDEN / "expected/stderr_s11_injection/strategy-manifest.json"
    )
    assert stderr_manifest["cave_path"] == "authorized_injection"
    assert stderr_manifest["injection"]["kind"] == "new_pt_load"
    assert stderr_manifest["injection"]["injected"]["p_flags"] == "RX"
    assert "site_source" not in stderr_manifest
    assert stderr_manifest["reject_atoms"] == ["write_stream", "branch_error_block"]
    assert stderr_manifest["limits"] == {"max_stub_bytes": 90, "max_data_bytes": 20}

    juliet_manifest = _load_json(
        GOLDEN / "expected/juliet_blind_site_override/strategy-manifest.json"
    )
    assert juliet_manifest["site_source"] == "blind_localisation_prediction"
    assert juliet_manifest["reject_atoms"] == ["branch_error_block"]
    assert juliet_manifest["site_vaddr"] == scenarios["juliet_blind_site_override"][
        "site_override"
    ]["address"]

    zero_manifest = _load_json(GOLDEN / "expected/zero_cave_stderr/strategy-manifest.json")
    assert zero_manifest["cave_path"] == "zero_cave"
    assert "injection" not in zero_manifest
    assert zero_manifest["stub_code_len"] == 70
    assert zero_manifest["stub_data_len"] == 20


def test_running_golden_scenarios_does_not_rewrite_golden_files(tmp_path: Path) -> None:
    files = sorted(path for path in GOLDEN.rglob("*") if path.is_file())
    before = {path: _sha_file(path) for path in files}
    scenario = _golden_scenarios()[0]
    case = _copy_case(scenario["input_case"], tmp_path)
    artifact = _load_json(GOLDEN / scenario["artifact"])
    engine.apply_strategy(
        artifact,
        case_dir=case,
        out_dir=tmp_path / "out",
        parameters=scenario["parameters"],
    )
    after = {path: _sha_file(path) for path in files}
    assert after == before


# ---------------------------------------------------------------------------
# Recorded historical evidence differential checks (never rewritten)
# ---------------------------------------------------------------------------


def test_reproduces_recorded_s11_open_strategy_evidence(tmp_path: Path) -> None:
    evidence = SUMMARY_ROOT / "2026-12-14-s11/cases/cwe476-null-deref-stderr-01"
    tracked = ("candidate.elf", "strategy-manifest.json", "strategy-artifact.json", "result.json")
    before = {name: _sha_file(evidence / name) for name in tracked}
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path, source_root=CASES_ROOT)
    artifact = _load_json(evidence / "strategy-artifact.json")
    out = tmp_path / "out"
    result = engine.apply_strategy(
        artifact, case_dir=case, out_dir=out, parameters=BLIND_PARAMETERS
    )
    assert (out / "candidate.elf").read_bytes() == (evidence / "candidate.elf").read_bytes()
    assert (out / "strategy-manifest.json").read_bytes() == (
        evidence / "strategy-manifest.json"
    ).read_bytes()
    historical = _load_json(evidence / "result.json")
    assert result["candidate_sha256"] == historical["apply"]["candidate_sha256"]
    assert result["entry_vaddr"] == historical["apply"]["entry_vaddr"]
    assert result["stub_size"] == historical["apply"]["stub_size"]
    assert result["reject_message_len"] == historical["apply"]["reject_message_len"]
    assert result["cave_path"] == historical["apply"]["cave_path"] == "authorized_injection"
    assert result["injection"] == historical["apply"]["injection"]
    assert {name: _sha_file(evidence / name) for name in tracked} == before


def test_reproduces_recorded_s2_blind_evidence(tmp_path: Path) -> None:
    evidence = SUMMARY_ROOT / "2026-12-14-s2-blind/cases/juliet-cwe121-CWE129_fgets-01"
    tracked = (
        "candidate.elf",
        "strategy-manifest.json",
        "strategy-artifact.json",
        "repair-result.json",
    )
    before = {name: _sha_file(evidence / name) for name in tracked}
    case = _copy_case("juliet-cwe121-CWE129_fgets-01", tmp_path, source_root=CASES_ROOT)
    artifact = _load_json(evidence / "strategy-artifact.json")
    repair_result = _load_json(evidence / "repair-result.json")
    site = repair_result["site"]
    out = tmp_path / "out"
    result = engine.apply_strategy(
        artifact,
        case_dir=case,
        out_dir=out,
        parameters=BLIND_PARAMETERS,
        site_override=site,
    )
    assert (out / "candidate.elf").read_bytes() == (evidence / "candidate.elf").read_bytes()
    assert (out / "strategy-manifest.json").read_bytes() == (
        evidence / "strategy-manifest.json"
    ).read_bytes()
    manifest = _load_json(out / "strategy-manifest.json")
    assert manifest["site_source"] == "blind_localisation_prediction"
    assert manifest["site_vaddr"] == site["address"]
    assert manifest["site_instruction"] == site["bytes"]
    assert result["candidate_sha256"] == manifest["candidate_sha256"]
    assert {name: _sha_file(evidence / name) for name in tracked} == before


# ---------------------------------------------------------------------------
# Negative / adversarial scenarios with exact historical messages and codes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "scenario", _error_scenarios(), ids=lambda scenario: scenario["id"]
)
def test_error_scenarios_match_pre_extraction_messages_and_codes(
    scenario: dict, tmp_path: Path
) -> None:
    case, out, artifact = _prepare_error_scenario(scenario, tmp_path)
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.apply_strategy(
            artifact,
            case_dir=case,
            out_dir=out,
            parameters=scenario.get("parameters") or {},
            site_override=scenario.get("site_override"),
        )
    exc = excinfo.value
    expected = scenario["expected"]
    assert type(exc) is engine.StrategyError
    assert type(exc).__name__ == expected["exception"]
    assert exc.code == expected["code"]
    assert exc.code in engine.ERROR_CODES
    actual_message = str(exc).replace(str(case), "<CASE_DIR>")
    assert actual_message == expected["message"]
    assert not (out / "candidate.elf").exists()
    assert not (out / "strategy-manifest.json").exists()
    assert not (out / "strategy-artifact.json").exists()


def test_tampered_fixture_and_contract_bindings_fail_closed(tmp_path: Path) -> None:
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path / "fixture-tamper")
    fixture = _load_json(case / "fixture-manifest.json")
    fixture["binary"]["sha256"] = "0" * 64
    _write_json(case / "fixture-manifest.json", fixture)
    with pytest.raises(engine.StrategyError, match="fixture-manifest.binary.sha256") as excinfo:
        engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "out1", parameters={})
    assert excinfo.value.code == "binary_sha_mismatch"

    case2 = _copy_case("cwe476-null-deref-stderr-01", tmp_path / "contract-tamper")
    contract = _load_json(case2 / "contract.json")
    contract["binary_sha256"] = "a" * 64
    _write_json(case2 / "contract.json", contract)
    with pytest.raises(engine.StrategyError, match="contract.binary_sha256") as excinfo:
        engine.apply_strategy(artifact, case_dir=case2, out_dir=tmp_path / "out2", parameters={})
    assert excinfo.value.code == "binary_sha_mismatch"


# ---------------------------------------------------------------------------
# Capability / boundary coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("plan", "data_len"),
    [
        ([{"action": "skip_site"}], 0),
        ([{"action": "exit", "code": 7}], 0),
        (
            [
                {"action": "write_stream", "fd": 1, "message_ref": "contract.reject_message"},
                {"action": "skip_site"},
            ],
            20,
        ),
        (
            [
                {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
                {"action": "exit", "code": 7},
            ],
            20,
        ),
    ],
)
def test_supported_atoms_apply_and_preserve_manifest_checks(
    plan: list[dict], data_len: int, tmp_path: Path
) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    artifact["reject_plan"] = plan
    expected_atoms = [atom["action"] for atom in plan]
    first = engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "a", parameters={})
    second = engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "b", parameters={})
    assert first["status"] == "applied"
    assert first["atoms"] == expected_atoms
    assert first["candidate_sha256"] == second["candidate_sha256"]
    assert (tmp_path / "a/candidate.elf").read_bytes() == (
        tmp_path / "b/candidate.elf"
    ).read_bytes()
    assert (tmp_path / "a/strategy-manifest.json").read_bytes() == (
        tmp_path / "b/strategy-manifest.json"
    ).read_bytes()
    manifest = _load_json(tmp_path / "a/strategy-manifest.json")
    assert manifest["reject_atoms"] == expected_atoms
    assert manifest["stub_data_len"] == data_len
    assert manifest["stub_code_len"] <= manifest["limits"]["max_stub_bytes"]
    assert all(manifest["checks"].values())
    assert manifest["cave_path"] == "authorized_injection"
    assert manifest["injection"]["kind"] == "new_pt_load"


def test_predicate_lower_failure_has_stable_code_and_historical_message(tmp_path: Path) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    artifact["guard"]["predicate_ir"] = {
        "op": "ne",
        "lhs": {"kind": "operand", "name": "missing"},
        "rhs": {"kind": "constant", "value": 0},
    }
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.apply_strategy(artifact, case_dir=case, out_dir=tmp_path / "out", parameters={})
    assert excinfo.value.code == "predicate_lower_failed"
    assert str(excinfo.value).startswith("predicate lower failed: operand 'missing'")
    assert not (tmp_path / "out/candidate.elf").exists()


def test_unsupported_instruction_fails_closed_in_compile(tmp_path: Path) -> None:
    from pipeline.repair.elf64 import ELF64

    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    image = (GOLDEN / "inputs/cwe476-null-deref-stderr-01/vuln.elf").read_bytes()
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.compile_strategy_stub(
            artifact,
            elf=ELF64(image),
            instruction=b"\xe8\x00\x00\x00\x00",
            site_vaddr=0x4011F6,
            message=b"x\n",
            error_block_vaddr=0x401235,
            operand_map={"destination": "rax"},
            parameters={},
            entry_vaddr=0x401260,
        )
    assert excinfo.value.code == "unsupported_instruction"
    assert str(excinfo.value) == "control-flow cannot be relocated"


def test_enforce_stub_bounds_shared_by_both_paths() -> None:
    contract = _load_json(GOLDEN / "inputs/cwe476-null-deref-stderr-01/contract.json")
    assert engine.enforce_stub_bounds(contract, 90, 20) == {
        "max_stub_bytes": 90,
        "max_data_bytes": 20,
    }
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.enforce_stub_bounds(contract, 91, 20)
    assert excinfo.value.code == "stub_bounds_exceeded"
    assert str(excinfo.value) == (
        "strategy stub code 91 bytes exceeds the contract max_stub_bytes 90"
    )
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.enforce_stub_bounds(contract, 90, 21)
    assert excinfo.value.code == "stub_bounds_exceeded"
    assert str(excinfo.value) == (
        "strategy stub data 21 bytes exceeds the contract max_data_bytes 20"
    )

    bare = copy.deepcopy(contract)
    bare["allowed_edits"].pop("injection")
    limits = engine.enforce_stub_bounds(bare, 10, 0)
    assert limits == {"max_stub_bytes": engine.CODE_LIMIT, "max_data_bytes": engine.DATA_LIMIT}
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.enforce_stub_bounds(bare, 100000, 0)
    assert excinfo.value.code == "stub_bounds_exceeded"


def test_zero_cave_is_preferred_even_when_injection_is_not_authorized(tmp_path: Path) -> None:
    case = _copy_case("zero-cave-synthetic", tmp_path)
    contract = _load_json(case / "contract.json")
    contract["allowed_edits"].pop("injection")
    _write_json(case / "contract.json", contract)
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    result = engine.apply_strategy(
        artifact, case_dir=case, out_dir=tmp_path / "out", parameters=BLIND_PARAMETERS
    )
    assert result["cave_path"] == "zero_cave"
    assert result["injection"] is None
    manifest = _load_json(tmp_path / "out/strategy-manifest.json")
    assert manifest["cave_path"] == "zero_cave"
    assert "injection" not in manifest
    assert all(manifest["checks"].values())
    assert len((tmp_path / "out/candidate.elf").read_bytes()) == len(
        (case / "vuln.elf").read_bytes()
    )


def test_site_override_success_matches_default_and_records_site_source(tmp_path: Path) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    fixture = _load_json(case / "fixture-manifest.json")
    site = {
        "address": fixture["defect_site"]["address"],
        "bytes": fixture["defect_site"]["bytes"],
        "operand_map": {"destination": "rax"},
    }
    default_out = tmp_path / "default"
    override_out = tmp_path / "override"
    default_result = engine.apply_strategy(
        artifact, case_dir=case, out_dir=default_out, parameters={}
    )
    override_result = engine.apply_strategy(
        artifact,
        case_dir=case,
        out_dir=override_out,
        parameters={},
        site_override=site,
    )
    assert default_result["candidate_sha256"] == override_result["candidate_sha256"]
    assert (default_out / "candidate.elf").read_bytes() == (
        override_out / "candidate.elf"
    ).read_bytes()
    default_manifest = _load_json(default_out / "strategy-manifest.json")
    override_manifest = _load_json(override_out / "strategy-manifest.json")
    assert "site_source" not in default_manifest
    assert override_manifest["site_source"] == "blind_localisation_prediction"
    reduced = copy.deepcopy(override_manifest)
    reduced.pop("site_source")
    assert reduced == default_manifest


def test_site_override_rejects_binary_byte_mismatch_and_missing_fields(tmp_path: Path) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    bad_site = {
        "address": "0x4011f6",
        "bytes": "90" * 8,
        "operand_map": {"destination": "rax"},
    }
    with pytest.raises(engine.StrategyError) as excinfo:
        engine.apply_strategy(
            artifact,
            case_dir=case,
            out_dir=tmp_path / "bad",
            site_override=bad_site,
        )
    assert excinfo.value.code == "site_override_mismatch"
    assert str(excinfo.value) == "site_override bytes do not match the binary at its address"
    assert not (tmp_path / "bad/candidate.elf").exists()


# ---------------------------------------------------------------------------
# Import / ownership boundary
# ---------------------------------------------------------------------------


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def test_module_import_boundary_no_benchmark_verify_or_generic_engine() -> None:
    engine_path = Path(engine.__file__)
    cli_path = engine_path.with_name("legacy_s1_cli.py")
    for path in (engine_path, cli_path):
        source = path.read_text(encoding="utf-8")
        assert "benchmark" not in source
        assert "pipeline.verify" not in source
        assert "pipeline/verify" not in source
        imported = _imported_modules(path)
        assert not any(
            module == "benchmark" or module.startswith("benchmark.") for module in imported
        )
        assert not any(
            module == "pipeline.verify" or module.startswith("pipeline.verify.")
            for module in imported
        )
    engine_imports = _imported_modules(engine_path)
    assert "pipeline.repair.s1_engine" not in engine_imports
    assert "pipeline.repair.s1_engine" not in _imported_modules(cli_path)
    assert "pipeline.repair.legacy_s1_engine" in _imported_modules(cli_path)
    assert "schemas/ContractV2.schema.json" in engine_path.read_text(encoding="utf-8")


def test_import_does_not_load_benchmark_or_verify_modules() -> None:
    code = (
        "import sys, pipeline.repair.legacy_s1_engine, pipeline.repair.legacy_s1_cli\n"
        "loaded = sorted(m for m in sys.modules if m == 'benchmark' or m.startswith('benchmark.')\n"
        "    or m == 'pipeline.verify' or m.startswith('pipeline.verify.'))\n"
        "print('\\n'.join(loaded))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == ""


def test_package_strategy_schema_matches_historical_legacy_schema() -> None:
    package_schema = Path(engine.__file__).with_name(
        "legacy_s1_strategy_artifact_v1.schema.json"
    )
    assert package_schema.read_bytes() == LEGACY_TOOL_SCHEMA.read_bytes()
    provenance = _golden()["provenance"]
    assert _sha_file(package_schema) == provenance["package_strategy_schema_sha256"]
    assert _sha_file(LEGACY_TOOL_SCHEMA) == provenance["source_strategy_schema_sha256"]
    assert engine.STRATEGY_SCHEMA_PATH == package_schema


def test_generic_s1_engine_remains_a_distinct_surface() -> None:
    from pipeline.repair import s1_engine

    assert s1_engine is not engine
    assert s1_engine.StrategyError is not engine.StrategyError
    generic_params = list(inspect.signature(s1_engine.apply_strategy).parameters)
    legacy_params = list(inspect.signature(engine.apply_strategy).parameters)
    assert generic_params[:3] == ["context", "artifact", "out_dir"]
    assert legacy_params[:3] == ["artifact", "case_dir", "out_dir"]
    assert "legacy_s1_engine" not in Path(s1_engine.__file__).read_text(encoding="utf-8")
