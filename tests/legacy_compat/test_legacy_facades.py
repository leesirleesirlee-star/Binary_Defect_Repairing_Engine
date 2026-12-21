"""Differential and boundary tests for the legacy compatibility facades (#280).

Covers:
  * the benchmark strategy engine shim: package re-export identity, __all__,
    importlib-by-file-path and normal-import callers, historical candidate /
    manifest / result and CLI differential against pre-extraction goldens;
  * the benchmark contract-compliance facade: M3 result forwarding, historical
    guard and S2 blind compliance/checks/failed/rebuilt differential and CLI
    output differential, rebuild=True M5 CLI subprocess success/mismatch/
    engine-rejection/forged-engine-output/forged-rebuild/timeout cases;
  * import boundaries: verify never imports repair, the facade never imports
    M5 in-process and never bypasses M3, no candidate ELF is executed on the
    host, and legacy fixture/replay stays separate from the generic S1 path.

No candidate or original ELF is executed from these tests.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import inspect
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "benchmark" / "b-line" / "tools"
CASES = ROOT / "benchmark" / "b-line" / "cases"
SUMMARY = ROOT / "benchmark" / "b-line" / "summary"
ENGINE_SHIM = TOOLS / "strategy_engine.py"
COMPLIANCE_FACADE = TOOLS / "contract_compliance.py"
GOLDEN = Path(__file__).resolve().parent / "golden"
OLD_REBUILD_CHECK = "manifest_rebuilt_from_original_contract_artifact_and_equals"
FACADE_OWNER = "M2 legacy compatibility facade"
S2_OPERAND_MAP = {"destination": "rax", "index": "rax", "source": "rbp", "base": "rbp"}
BLIND_PARAMETERS = {"bound": 10, "array_bytes": 40, "element_bytes": 4}
REVISION_CASES = [
    "cwe476-null-deref-argv-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
]
S2_CASES = [
    "cwe476-null-deref-stderr-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
]
S11_EVIDENCE = SUMMARY / "2026-12-14-s11" / "cases" / "cwe476-null-deref-stderr-01"
S2_EVIDENCE_ROOT = SUMMARY / "2026-12-14-s2-blind" / "cases"
REVISION_EVIDENCE_ROOT = SUMMARY / "2026-12-14-s11-contract-revision" / "cases"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def engine_shim():
    return _load("legacy_shim_engine_under_test", ENGINE_SHIM)


@pytest.fixture(scope="module")
def package_engine():
    from pipeline.repair import legacy_s1_engine

    return legacy_s1_engine


@pytest.fixture(scope="module")
def facade():
    return _load("legacy_facade_compliance_under_test", COMPLIANCE_FACADE)


@pytest.fixture(scope="module")
def m3_checker():
    from pipeline.verify import legacy_contract_compliance

    return legacy_contract_compliance


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _load_json(path: Path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _golden_text(name: str) -> str:
    return (GOLDEN / name).read_text(encoding="utf-8")


def _golden_meta() -> dict:
    return _load_json(GOLDEN / "metadata.json")


def _imported_modules(source: str) -> set[str]:
    tree = ast.parse(source)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _copy_case(case_id: str, tmp_path: Path) -> Path:
    target = tmp_path / case_id
    shutil.copytree(CASES / case_id, target, ignore=shutil.ignore_patterns("build"))
    return target


def _env_without_pythonpath() -> dict[str, str]:
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    return env


def _env_with_root() -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT) + (os.pathsep + existing if existing else "")
    return env


def _run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None):
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _s2_site(manifest: dict) -> dict:
    return {
        "address": manifest["site_vaddr"],
        "bytes": manifest["site_instruction"],
        "operand_map": dict(S2_OPERAND_MAP),
    }


def _assert_legacy_projection(new: dict, old: dict, *, strict_passed: bool = True) -> None:
    """Compare the facade result against a pre-extraction / historical record.

    With strict_passed=False (negative scenarios), an old passing check may
    become failing under M3's stronger independent derivation, but an old
    failure must remain a failure.
    """
    for key in (
        "compliant",
        "case_id",
        "candidate_sha256",
        "manifest_sha256",
        "contract_sha256",
        "fixture_manifest_sha256",
        "original_sha256",
        "reconstruct_detail",
    ):
        assert new[key] == old[key], key
    if "site_binding" in old:
        assert new["site_binding"] == old["site_binding"]
    if "site_vaddr" in old:
        assert new["site_vaddr"] == old["site_vaddr"]
    assert set(old["failed"]) <= set(new["failed"])
    assert new["failed"] == [c["id"] for c in new["checks"] if not c["passed"]]
    old_checks = [c for c in old["checks"] if c["id"] != OLD_REBUILD_CHECK]
    old_ids = [c["id"] for c in old_checks]
    new_ids = [c["id"] for c in new["checks"]]
    assert [check_id for check_id in new_ids if check_id in old_ids] == old_ids
    old_passed = {c["id"]: c["passed"] for c in old_checks}
    new_passed = {c["id"]: c["passed"] for c in new["checks"]}
    for check_id, passed in old_passed.items():
        if strict_passed or not passed:
            assert new_passed[check_id] is passed, check_id
    assert OLD_REBUILD_CHECK not in new_ids


# ---------------------------------------------------------------------------
# Strategy engine shim
# ---------------------------------------------------------------------------


def test_engine_shim_reexports_package_api_and_has_no_second_implementation(
    engine_shim, package_engine
) -> None:
    assert engine_shim.__all__ == package_engine.__all__
    for name in package_engine.__all__:
        assert getattr(engine_shim, name) is getattr(package_engine, name), name
    assert engine_shim.StrategyError is package_engine.StrategyError
    assert engine_shim.main is package_engine.main
    assert engine_shim.apply_strategy.__module__ == package_engine.__name__
    assert engine_shim.ROOT == ROOT
    assert engine_shim.STRATEGY_SCHEMA_PATH == package_engine.STRATEGY_SCHEMA_PATH
    assert engine_shim._decode_non_call_instruction is package_engine._decode_non_call_instruction

    source = ENGINE_SHIM.read_text(encoding="utf-8")
    tree = ast.parse(source)
    defined = {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }
    assert defined <= {"__getattr__"}
    imports = _imported_modules(source)
    assert "pipeline.repair.legacy_s1_engine" in imports
    assert not any(
        name == "pipeline.verify" or name.startswith("pipeline.verify.") for name in imports
    )
    assert "pipeline.repair.s1_engine" not in imports
    assert not any(name == "benchmark" or name.startswith("benchmark.") for name in imports)


def test_engine_shim_importlib_loading_matches_gui_and_script_callers(tmp_path: Path) -> None:
    out = tmp_path / "out"
    gui_reference_driver = str(
        ROOT / "tests" / "legacy" / "gui_live_repair_reference.py"
    )
    script = "\n".join(
        [
            "import importlib.util, json",
            "from pathlib import Path",
            "spec = importlib.util.spec_from_file_location(",
            f"    'gui_strategy_engine', {str(ENGINE_SHIM)!r})",
            "engine = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(engine)",
            "assert engine.apply_strategy.__module__ == 'pipeline.repair.legacy_s1_engine'",
            "assert engine.StrategyError.__module__ == 'pipeline.repair.legacy_s1_engine'",
            "artifact = json.loads(Path(",
            f"    {str(S11_EVIDENCE / 'strategy-artifact.json')!r}).read_text())",
            "result = engine.apply_strategy(",
            "    artifact,",
            f"    case_dir={str(CASES / 'cwe476-null-deref-stderr-01')!r},",
            f"    out_dir={str(out)!r},",
            f"    parameters={BLIND_PARAMETERS!r},",
            ")",
            "print(json.dumps({'status': result['status'], 'sha': result['candidate_sha256']}))",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "applied"
    assert payload["sha"] == _sha(S11_EVIDENCE / "candidate.elf")
    assert (out / "candidate.elf").read_bytes() == (S11_EVIDENCE / "candidate.elf").read_bytes()

    case_fixture = str(CASES / "cwe476-null-deref-stderr-01" / "fixture-manifest.json")
    script = "\n".join(
        [
            "import importlib.util, json",
            "spec = importlib.util.spec_from_file_location(",
            f"    'gui_live_repair_probe', {gui_reference_driver!r})",
            "driver = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(driver)",
            "engine = driver.load_tool('gui_strategy_engine', 'strategy_engine.py')",
            "compliance = driver.load_tool('gui_contract_compliance', 'contract_compliance.py')",
            "fixture = json.loads(open(",
            f"    {case_fixture!r}, encoding='utf-8').read())",
            "artifact = json.loads(open(",
            f"    {str(S11_EVIDENCE / 'strategy-artifact.json')!r}, encoding='utf-8').read())",
            "summary = engine.validate_artifact(artifact, fixture_manifest=fixture)",
            "result = compliance.check_candidate(",
            f"    case_dir={str(CASES / 'cwe476-null-deref-stderr-01')!r},",
            f"    candidate_path={str(S11_EVIDENCE / 'candidate.elf')!r},",
            f"    manifest_path={str(S11_EVIDENCE / 'strategy-manifest.json')!r},",
            f"    artifact_path={str(S11_EVIDENCE / 'strategy-artifact.json')!r},",
            ")",
            "print(json.dumps({'valid': summary['valid'], 'compliant': result['compliant']}))",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == {"valid": True, "compliant": True}


def test_engine_shim_normal_import_and_benchmark_callers(tmp_path: Path) -> None:
    script = "\n".join(
        [
            "import sys",
            f"sys.path.insert(0, {str(TOOLS)!r})",
            "import strategy_engine",
            "import contract_compliance",
            "from strategy_engine import StrategyError, apply_strategy, validate_artifact",
            "assert strategy_engine.StrategyError is StrategyError",
            "assert strategy_engine.apply_strategy is apply_strategy",
            "assert strategy_engine.validate_artifact is validate_artifact",
            "import run_open_strategy, run_blind_track, run_s3_experiment",
            "assert run_open_strategy.StrategyError is StrategyError",
            "assert run_blind_track.strategy_engine is strategy_engine",
            "assert run_blind_track.contract_compliance is contract_compliance",
            "assert run_s3_experiment.strategy_engine is strategy_engine",
            "print('ok')",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"


def test_engine_shim_historical_candidate_manifest_and_result_differential(
    engine_shim, package_engine, tmp_path: Path
) -> None:
    evidence = S11_EVIDENCE
    tracked = ("candidate.elf", "strategy-manifest.json", "strategy-artifact.json", "result.json")
    before = {name: _sha(evidence / name) for name in tracked}
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = _load_json(evidence / "strategy-artifact.json")
    shim_out = tmp_path / "shim-out"
    pkg_out = tmp_path / "pkg-out"
    shim_result = engine_shim.apply_strategy(
        artifact, case_dir=case, out_dir=shim_out, parameters=BLIND_PARAMETERS
    )
    pkg_result = package_engine.apply_strategy(
        artifact, case_dir=case, out_dir=pkg_out, parameters=BLIND_PARAMETERS
    )
    for name in ("candidate.elf", "strategy-manifest.json", "strategy-artifact.json"):
        assert (shim_out / name).read_bytes() == (evidence / name).read_bytes()
        assert (pkg_out / name).read_bytes() == (shim_out / name).read_bytes()
    historical = _load_json(evidence / "result.json")["apply"]
    for key in (
        "candidate_sha256",
        "entry_vaddr",
        "stub_size",
        "reject_message_len",
        "cave_path",
        "injection",
    ):
        assert shim_result[key] == historical[key] == pkg_result[key], key
    assert shim_result["status"] == pkg_result["status"] == "applied"
    assert {name: _sha(evidence / name) for name in tracked} == before


def test_engine_shim_cli_matches_historical_golden_and_package_cli(tmp_path: Path) -> None:
    golden = _golden_text("engine_cli_historical_stdout.txt")
    meta = _golden_meta()["engine_cli_historical"]
    work = tmp_path / "work"
    work.mkdir()
    args = [
        "--artifact",
        str(S11_EVIDENCE / "strategy-artifact.json"),
        "--case-dir",
        str(CASES / "cwe476-null-deref-stderr-01"),
        "--out",
        "out",
        "--parameters",
        json.dumps(BLIND_PARAMETERS),
    ]
    proc = _run([sys.executable, str(ENGINE_SHIM), *args], cwd=work)
    assert proc.returncode == meta["exit_code"] == 0
    assert proc.stderr == ""
    assert proc.stdout == golden
    assert _sha(work / "out" / "candidate.elf") == meta["candidate_sha256"]
    assert _sha(work / "out" / "strategy-manifest.json") == meta["manifest_sha256"]

    shutil.rmtree(work / "out")
    pkg = _run(
        [sys.executable, "-m", "pipeline.repair.legacy_s1_engine", *args],
        cwd=work,
        env=_env_with_root(),
    )
    assert pkg.returncode == 0, pkg.stderr
    assert pkg.stdout == golden
    assert _sha(work / "out" / "candidate.elf") == meta["candidate_sha256"]
    assert _sha(work / "out" / "strategy-manifest.json") == meta["manifest_sha256"]


def test_engine_shim_negative_error_semantics(tmp_path: Path) -> None:
    artifact = _load_json(S11_EVIDENCE / "strategy-artifact.json")
    artifact["provenance"]["author"] = "human"
    bad_artifact = tmp_path / "bad-artifact.json"
    bad_artifact.write_text(json.dumps(artifact), encoding="utf-8")
    work = tmp_path / "work"
    work.mkdir()
    args = [
        "--artifact",
        str(bad_artifact),
        "--case-dir",
        str(CASES / "cwe476-null-deref-stderr-01"),
        "--out",
        "out",
    ]
    shim_proc = _run([sys.executable, str(ENGINE_SHIM), *args], cwd=work)
    pkg_proc = _run(
        [sys.executable, "-m", "pipeline.repair.legacy_s1_engine", *args],
        cwd=work,
        env=_env_with_root(),
    )
    assert shim_proc.returncode != 0 and pkg_proc.returncode != 0
    assert shim_proc.returncode == pkg_proc.returncode
    assert shim_proc.stdout == pkg_proc.stdout == ""
    assert "StrategyError" in shim_proc.stderr and "StrategyError" in pkg_proc.stderr
    assert "artifact schema violation at provenance.author" in shim_proc.stderr
    shim_last = shim_proc.stderr.strip().splitlines()[-1].split("StrategyError: ", 1)[1]
    pkg_last = pkg_proc.stderr.strip().splitlines()[-1].split("StrategyError: ", 1)[1]
    assert shim_last == pkg_last
    assert not (work / "out" / "candidate.elf").exists()


def test_engine_shim_cli_preserves_historical_flags(tmp_path: Path) -> None:
    proc = _run([sys.executable, str(ENGINE_SHIM), "--help"], cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    for flag in ("--artifact", "--case-dir", "--out", "--parameters"):
        assert flag in proc.stdout
    bad = _run([sys.executable, str(ENGINE_SHIM), "--not-a-flag"], cwd=tmp_path)
    assert bad.returncode == 2


# ---------------------------------------------------------------------------
# Contract-compliance facade: API forwarding, historical differential, CLI
# ---------------------------------------------------------------------------


def test_facade_signature_public_helpers_and_m3_forwarding(
    facade, m3_checker, monkeypatch
) -> None:
    signature = inspect.signature(facade.check_candidate)
    assert list(signature.parameters) == [
        "case_dir",
        "candidate_path",
        "manifest_path",
        "artifact_path",
        "rebuild",
        "site_override",
        "parameters",
    ]
    for name in signature.parameters:
        assert signature.parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert signature.parameters["artifact_path"].default is None
    assert signature.parameters["rebuild"].default is False
    assert signature.parameters["site_override"].default is None
    assert signature.parameters["parameters"].default is None
    assert signature.parameters["case_dir"].default is inspect.Parameter.empty
    assert signature.parameters["candidate_path"].default is inspect.Parameter.empty
    assert signature.parameters["manifest_path"].default is inspect.Parameter.empty
    assert facade.check_contract is m3_checker.check_contract
    with pytest.raises(ValueError):
        facade.check_contract({})

    evidence = REVISION_EVIDENCE_ROOT / "cwe476-null-deref-argv-01"
    kwargs = {
        "case_dir": CASES / "cwe476-null-deref-argv-01",
        "candidate_path": evidence / "candidate.elf",
        "manifest_path": evidence / "edit-manifest.json",
    }
    assert facade.check_candidate(**kwargs) == m3_checker.check_candidate(**kwargs)

    calls: dict = {}
    sentinel = {
        "compliant": False,
        "checks": [{"id": "sentinel", "passed": False, "evidence": ""}],
        "failed": ["sentinel"],
        "rebuilt": None,
        "marker": "from-m3",
    }

    def fake_check_candidate(**fake_kwargs):
        calls.update(fake_kwargs)
        return dict(sentinel)

    monkeypatch.setattr(m3_checker, "check_candidate", fake_check_candidate)
    result = facade.check_candidate(
        **kwargs,
        artifact_path=evidence / "edit-manifest.json",
        rebuild=False,
        site_override=None,
        parameters=None,
    )
    assert result == sentinel
    assert calls == {
        **kwargs,
        "artifact_path": evidence / "edit-manifest.json",
        "rebuild": False,
        "site_override": None,
        "parameters": None,
    }

    def boom(**fake_kwargs):
        raise RuntimeError("m3 failure")

    monkeypatch.setattr(m3_checker, "check_candidate", boom)
    with pytest.raises(RuntimeError, match="m3 failure"):
        facade.check_candidate(**kwargs)


@pytest.mark.parametrize("case_id", REVISION_CASES)
def test_historical_guard_compliance_differential(facade, case_id: str) -> None:
    evidence = REVISION_EVIDENCE_ROOT / case_id
    old = _load_json(evidence / "compliance.json")
    before = {name: _sha(evidence / name) for name in ("candidate.elf", "edit-manifest.json")}
    result = facade.check_candidate(
        case_dir=CASES / case_id,
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
    )
    assert result["compliant"] is True
    assert result["failed"] == []
    assert result["rebuilt"] is None
    assert result["checker"] == "legacy_contract_compliance@m3"
    assert result["engine_self_report_trusted"] is False
    assert result["rebuild_diagnostic"]["requested"] is False
    assert result["rebuild_diagnostic"]["performed"] is False
    _assert_legacy_projection(result, old)
    assert {name: _sha(evidence / name) for name in before} == before


@pytest.mark.parametrize("case_id", S2_CASES)
def test_historical_s2_compliance_and_rebuild_differential(facade, case_id: str) -> None:
    evidence = S2_EVIDENCE_ROOT / case_id
    old = _load_json(evidence / "compliance.json")
    tracked = ("candidate.elf", "strategy-manifest.json", "strategy-artifact.json")
    before = {name: _sha(evidence / name) for name in tracked}
    manifest = _load_json(evidence / "strategy-manifest.json")
    kwargs = {
        "case_dir": CASES / case_id,
        "candidate_path": evidence / "candidate.elf",
        "manifest_path": evidence / "strategy-manifest.json",
        "artifact_path": evidence / "strategy-artifact.json",
        "site_override": _s2_site(manifest),
        "parameters": dict(BLIND_PARAMETERS),
    }
    baseline = facade.check_candidate(**kwargs, rebuild=False)
    assert baseline["rebuilt"] is None
    assert baseline["rebuild_diagnostic"]["requested"] is False
    _assert_legacy_projection(baseline, old)

    result = facade.check_candidate(**kwargs, rebuild=True)
    _assert_legacy_projection(result, old)
    assert result["compliant"] == baseline["compliant"] is True
    assert result["checks"] == baseline["checks"]
    assert result["failed"] == baseline["failed"] == []
    assert OLD_REBUILD_CHECK not in [c["id"] for c in result["checks"]]
    rebuilt = result["rebuilt"]
    for key in (
        "candidate_identical",
        "manifest_identical",
        "rebuilt_candidate_sha256",
        "rebuilt_manifest_sha256",
    ):
        assert rebuilt[key] == old["rebuilt"][key], key
    assert rebuilt["status"] == "matched"
    assert rebuilt["performed"] is True
    assert rebuilt["affects_compliance"] is False
    assert rebuilt["error_code"] is None
    assert rebuilt["error"] is None
    assert rebuilt["returncode"] == 0
    diagnostic = result["rebuild_diagnostic"]
    assert diagnostic["requested"] is True
    assert diagnostic["performed"] is True
    assert diagnostic["owner"] == FACADE_OWNER
    assert diagnostic["status"] == "matched"
    assert diagnostic["candidate_identical"] is True
    assert diagnostic["manifest_identical"] is True
    assert diagnostic["affects_compliance"] is False
    assert diagnostic["artifact_path_provided"] is True
    assert diagnostic["parameters_provided"] is True
    assert {name: _sha(evidence / name) for name in tracked} == before


def test_facade_cli_matches_historical_golden_outputs(tmp_path: Path, facade) -> None:
    meta = _golden_meta()
    work = tmp_path / "guard"
    work.mkdir()
    evidence = REVISION_EVIDENCE_ROOT / "cwe476-null-deref-argv-01"
    args = [
        "--case-dir",
        str(CASES / "cwe476-null-deref-argv-01"),
        "--candidate",
        str(evidence / "candidate.elf"),
        "--manifest",
        str(evidence / "edit-manifest.json"),
    ]
    proc = _run([sys.executable, str(COMPLIANCE_FACADE), *args], cwd=work)
    assert proc.returncode == meta["compliance_cli_guard"]["exit_code"] == 0
    assert proc.stderr == ""
    parsed = json.loads(proc.stdout)
    assert proc.stdout == json.dumps(parsed, indent=1) + "\n"
    old = json.loads(_golden_text("compliance_cli_guard_stdout.txt"))
    _assert_legacy_projection(parsed, old)
    api_result = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-argv-01",
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
    )
    assert parsed == api_result

    work = tmp_path / "rebuild"
    work.mkdir()
    args = [
        "--case-dir",
        str(CASES / "cwe476-null-deref-stderr-01"),
        "--candidate",
        str(S11_EVIDENCE / "candidate.elf"),
        "--manifest",
        str(S11_EVIDENCE / "strategy-manifest.json"),
        "--artifact",
        str(S11_EVIDENCE / "strategy-artifact.json"),
        "--rebuild",
    ]
    proc = _run([sys.executable, str(COMPLIANCE_FACADE), *args], cwd=work)
    assert proc.returncode == meta["compliance_cli_strategy_rebuild"]["exit_code"] == 0
    assert proc.stderr == ""
    parsed = json.loads(proc.stdout)
    assert proc.stdout == json.dumps(parsed, indent=1) + "\n"
    old = json.loads(_golden_text("compliance_cli_strategy_rebuild_stdout.txt"))
    _assert_legacy_projection(parsed, old)
    for key in (
        "candidate_identical",
        "manifest_identical",
        "rebuilt_candidate_sha256",
        "rebuilt_manifest_sha256",
    ):
        assert parsed["rebuilt"][key] == old["rebuilt"][key], key
    assert parsed["rebuilt"]["status"] == "matched"
    assert parsed["rebuilt"]["performed"] is True
    api_result = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=S11_EVIDENCE / "strategy-manifest.json",
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
        rebuild=True,
    )
    assert parsed == api_result


def test_facade_cli_negative_differential(tmp_path: Path, facade) -> None:
    meta = _golden_meta()
    work = tmp_path / "tampered"
    work.mkdir()
    tampered = work / "candidate.elf"
    data = bytearray((S11_EVIDENCE / "candidate.elf").read_bytes())
    data[0x100] ^= 0xFF
    tampered.write_bytes(bytes(data))
    args = [
        "--case-dir",
        str(CASES / "cwe476-null-deref-stderr-01"),
        "--candidate",
        str(tampered),
        "--manifest",
        str(S11_EVIDENCE / "strategy-manifest.json"),
    ]
    proc = _run([sys.executable, str(COMPLIANCE_FACADE), *args], cwd=work)
    assert proc.returncode == meta["compliance_cli_tampered"]["exit_code"] == 1
    assert proc.stderr == ""
    parsed = json.loads(proc.stdout)
    assert proc.stdout == json.dumps(parsed, indent=1) + "\n"
    old = json.loads(_golden_text("compliance_cli_tampered_stdout.txt"))
    _assert_legacy_projection(parsed, old, strict_passed=False)
    assert parsed["compliant"] is False
    assert set(old["failed"]) <= set(parsed["failed"])

    work = tmp_path / "manifest-mismatch"
    work.mkdir()
    evidence = REVISION_EVIDENCE_ROOT / "cwe476-null-deref-argv-01"
    manifest = _load_json(evidence / "edit-manifest.json")
    manifest["contract_sha256"] = "0" * 64
    bad_manifest = work / "bad-manifest.json"
    bad_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args = [
        "--case-dir",
        str(CASES / "cwe476-null-deref-argv-01"),
        "--candidate",
        str(evidence / "candidate.elf"),
        "--manifest",
        str(bad_manifest),
    ]
    proc = _run([sys.executable, str(COMPLIANCE_FACADE), *args], cwd=work)
    assert proc.returncode == meta["compliance_cli_manifest_mismatch"]["exit_code"] == 1
    assert proc.stderr == ""
    parsed = json.loads(proc.stdout)
    assert proc.stdout == json.dumps(parsed, indent=1) + "\n"
    old = json.loads(_golden_text("compliance_cli_manifest_mismatch_stdout.txt"))
    _assert_legacy_projection(parsed, old, strict_passed=False)
    assert parsed["compliant"] is False
    assert set(old["failed"]) <= set(parsed["failed"])


def test_facade_cli_preserves_historical_flags(tmp_path: Path) -> None:
    proc = _run([sys.executable, str(COMPLIANCE_FACADE), "--help"], cwd=tmp_path)
    assert proc.returncode == 0, proc.stderr
    for flag in ("--case-dir", "--candidate", "--manifest", "--artifact", "--rebuild"):
        assert flag in proc.stdout
    bad = _run([sys.executable, str(COMPLIANCE_FACADE), "--not-a-flag"], cwd=tmp_path)
    assert bad.returncode == 2


# ---------------------------------------------------------------------------
# rebuild=True diagnostic: subprocess boundary, mismatch, forged records, errors
# ---------------------------------------------------------------------------


def _s11_kwargs(evidence: Path = S11_EVIDENCE) -> dict:
    return {
        "case_dir": CASES / "cwe476-null-deref-stderr-01",
        "candidate_path": evidence / "candidate.elf",
        "manifest_path": evidence / "strategy-manifest.json",
        "artifact_path": evidence / "strategy-artifact.json",
    }


def test_rebuild_skip_conditions_are_explicit(facade) -> None:
    evidence = REVISION_EVIDENCE_ROOT / "cwe476-null-deref-argv-01"
    base = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-argv-01",
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
    )
    skipped = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-argv-01",
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
        rebuild=True,
    )
    assert skipped["rebuilt"] is None
    assert skipped["compliant"] == base["compliant"] is True
    assert skipped["checks"] == base["checks"]
    diagnostic = skipped["rebuild_diagnostic"]
    assert diagnostic["requested"] is True
    assert diagnostic["performed"] is False
    assert diagnostic["status"] == "skipped"
    assert diagnostic["owner"] == FACADE_OWNER
    assert diagnostic["affects_compliance"] is False

    base_with_artifact = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-argv-01",
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
        artifact_path=evidence / "edit-manifest.json",
    )
    with_artifact = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-argv-01",
        candidate_path=evidence / "candidate.elf",
        manifest_path=evidence / "edit-manifest.json",
        artifact_path=evidence / "edit-manifest.json",
        rebuild=True,
    )
    assert with_artifact["rebuilt"] is None
    assert with_artifact["rebuild_diagnostic"]["status"] == "skipped"
    assert with_artifact["rebuild_diagnostic"]["performed"] is False
    assert with_artifact["checks"] == base_with_artifact["checks"]
    assert with_artifact["compliant"] == base_with_artifact["compliant"]


def test_rebuild_mismatch_is_diagnostic_only(facade, tmp_path: Path) -> None:
    manifest = _load_json(S11_EVIDENCE / "strategy-manifest.json")
    appended = json.loads(json.dumps(manifest))
    appended["diagnostic_note"] = "extra"
    appended_path = tmp_path / "manifest-extra.json"
    appended_path.write_text(
        json.dumps(appended, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    base = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=appended_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
    )
    assert base["compliant"] is True, base["failed"]
    result = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=appended_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
        rebuild=True,
    )
    assert result["compliant"] == base["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["failed"] == base["failed"] == []
    rebuilt = result["rebuilt"]
    assert rebuilt["candidate_identical"] is True
    assert rebuilt["manifest_identical"] is False
    assert rebuilt["status"] == "mismatch"
    assert rebuilt["performed"] is True
    assert rebuilt["affects_compliance"] is False
    assert rebuilt["rebuilt_candidate_sha256"] == manifest["candidate_sha256"]
    assert rebuilt["rebuilt_manifest_sha256"] == _golden_meta()[
        "compliance_cli_strategy_rebuild"
    ]["rebuilt"]["rebuilt_manifest_sha256"]
    diagnostic = result["rebuild_diagnostic"]
    assert diagnostic["status"] == "mismatch"
    assert diagnostic["performed"] is True
    assert diagnostic["candidate_identical"] is True
    assert diagnostic["manifest_identical"] is False
    assert diagnostic["affects_compliance"] is False


def test_forged_manifest_rebuild_record_is_ignored_for_verdict(facade, tmp_path: Path) -> None:
    manifest = _load_json(S11_EVIDENCE / "strategy-manifest.json")
    forged = json.loads(json.dumps(manifest))
    forged["rebuilt"] = {
        "candidate_identical": True,
        "manifest_identical": True,
        "rebuilt_candidate_sha256": manifest["candidate_sha256"],
    }
    forged["checks"][OLD_REBUILD_CHECK] = True
    forged_path = tmp_path / "forged-manifest.json"
    forged_path.write_text(
        json.dumps(forged, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    plain = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=forged_path,
    )
    assert plain["compliant"] is True, plain["failed"]
    assert plain["rebuilt"] is None
    assert OLD_REBUILD_CHECK not in [c["id"] for c in plain["checks"]]
    plain_with_artifact = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=forged_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
    )
    assert plain_with_artifact["compliant"] is True

    rebuilt_result = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=forged_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
        rebuild=True,
    )
    assert rebuilt_result["compliant"] is True
    assert rebuilt_result["checks"] == plain_with_artifact["checks"]
    assert rebuilt_result["failed"] == plain_with_artifact["failed"] == []
    assert rebuilt_result["rebuilt"]["candidate_identical"] is True
    assert rebuilt_result["rebuilt"]["manifest_identical"] is False
    assert rebuilt_result["rebuilt"]["status"] == "mismatch"
    assert rebuilt_result["rebuild_diagnostic"]["affects_compliance"] is False

    tampered = tmp_path / "tampered.elf"
    data = bytearray((S11_EVIDENCE / "candidate.elf").read_bytes())
    data[0x100] ^= 0xFF
    tampered.write_bytes(bytes(data))
    non_compliant = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=tampered,
        manifest_path=forged_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
        rebuild=True,
    )
    assert non_compliant["compliant"] is False
    assert non_compliant["failed"]
    assert OLD_REBUILD_CHECK not in [c["id"] for c in non_compliant["checks"]]
    assert non_compliant["rebuilt"]["candidate_identical"] is False
    assert non_compliant["rebuilt"]["status"] == "mismatch"
    assert non_compliant["rebuild_diagnostic"]["affects_compliance"] is False


def test_rebuild_equality_never_overrides_non_compliant_manifest_claim(
    facade, tmp_path: Path
) -> None:
    manifest = _load_json(S11_EVIDENCE / "strategy-manifest.json")
    tampered = json.loads(json.dumps(manifest))
    tampered["candidate_sha256"] = "0" * 64
    tampered_path = tmp_path / "bad-claim-manifest.json"
    tampered_path.write_text(
        json.dumps(tampered, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    base = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=tampered_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
    )
    assert base["compliant"] is False
    assert "candidate_sha256_matches_manifest" in base["failed"]
    result = facade.check_candidate(
        case_dir=CASES / "cwe476-null-deref-stderr-01",
        candidate_path=S11_EVIDENCE / "candidate.elf",
        manifest_path=tampered_path,
        artifact_path=S11_EVIDENCE / "strategy-artifact.json",
        rebuild=True,
    )
    assert result["compliant"] is False
    assert result["checks"] == base["checks"]
    assert result["failed"] == base["failed"]
    assert result["rebuilt"]["candidate_identical"] is True
    assert result["rebuilt"]["manifest_identical"] is False
    assert result["rebuilt"]["performed"] is True


def test_rebuild_engine_rejection_is_explicit_and_diagnostic_only(
    facade, tmp_path: Path
) -> None:
    manifest = _load_json(S11_EVIDENCE / "strategy-manifest.json")
    bad_artifact = tmp_path / "bad-artifact.json"
    bad_doc = {"strategy_id": "bad"}
    bad_artifact.write_text(json.dumps(bad_doc), encoding="utf-8")
    bad_sha = hashlib.sha256(
        json.dumps(bad_doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    patched = json.loads(json.dumps(manifest))
    patched["artifact_sha256"] = bad_sha
    patched_path = tmp_path / "patched-manifest.json"
    patched_path.write_text(
        json.dumps(patched, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    kwargs = {
        "case_dir": CASES / "cwe476-null-deref-stderr-01",
        "candidate_path": S11_EVIDENCE / "candidate.elf",
        "manifest_path": patched_path,
        "artifact_path": bad_artifact,
    }
    base = facade.check_candidate(**kwargs)
    assert base["compliant"] is True, base["failed"]
    result = facade.check_candidate(**kwargs, rebuild=True)
    assert result["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["failed"] == base["failed"] == []
    rebuilt = result["rebuilt"]
    assert rebuilt["status"] == "engine_rejected"
    assert rebuilt["error_code"] == "invalid_artifact"
    assert rebuilt["performed"] is False
    assert rebuilt["candidate_identical"] is False
    assert rebuilt["manifest_identical"] is False
    assert rebuilt["rebuilt_candidate_sha256"] is None
    assert rebuilt["rebuilt_manifest_sha256"] is None
    assert rebuilt["returncode"] == 1
    assert "schema violation" in rebuilt["error"]
    assert rebuilt["affects_compliance"] is False
    diagnostic = result["rebuild_diagnostic"]
    assert diagnostic["requested"] is True
    assert diagnostic["performed"] is False
    assert diagnostic["status"] == "engine_rejected"
    assert diagnostic["error_code"] == "invalid_artifact"
    assert diagnostic["affects_compliance"] is False


def test_rebuild_forged_engine_output_is_not_trusted(facade, monkeypatch, tmp_path: Path) -> None:
    supplied_candidate_sha = _sha(S11_EVIDENCE / "candidate.elf")

    def forged_run(cmd, **kwargs):
        out = Path(cmd[cmd.index("--out") + 1])
        out.mkdir(parents=True, exist_ok=True)
        forged_bytes = b"forged-candidate-bytes"
        (out / "candidate.elf").write_bytes(forged_bytes)
        (out / "strategy-manifest.json").write_text(
            json.dumps({"forged": True}), encoding="utf-8"
        )
        envelope = {
            "schema_version": 1,
            "kind": "legacy-s1-cli-result",
            "ok": True,
            "error_code": None,
            "error": None,
            "result": {
                "status": "applied",
                "candidate": str(out / "candidate.elf"),
                "candidate_sha256": supplied_candidate_sha,
                "manifest": str(out / "strategy-manifest.json"),
            },
        }
        return subprocess.CompletedProcess(cmd, 0, json.dumps(envelope), "")

    monkeypatch.setattr(facade.subprocess, "run", forged_run)
    base = facade.check_candidate(**_s11_kwargs())
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["failed"] == base["failed"] == []
    rebuilt = result["rebuilt"]
    assert rebuilt["status"] == "mismatch"
    assert rebuilt["candidate_identical"] is False
    assert rebuilt["manifest_identical"] is False
    assert rebuilt["rebuilt_candidate_sha256"] == hashlib.sha256(
        b"forged-candidate-bytes"
    ).hexdigest()
    assert rebuilt["rebuilt_candidate_sha256"] != supplied_candidate_sha
    assert rebuilt["affects_compliance"] is False
    assert result["rebuild_diagnostic"]["affects_compliance"] is False

    def missing_output_run(cmd, **kwargs):
        envelope = {
            "schema_version": 1,
            "kind": "legacy-s1-cli-result",
            "ok": True,
            "error_code": None,
            "error": None,
            "result": {"status": "applied", "candidate_sha256": supplied_candidate_sha},
        }
        return subprocess.CompletedProcess(cmd, 0, json.dumps(envelope), "")

    monkeypatch.setattr(facade.subprocess, "run", missing_output_run)
    missing = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert missing["compliant"] is True
    assert missing["checks"] == base["checks"]
    assert missing["failed"] == []
    assert missing["rebuilt"]["status"] == "invalid_output"
    assert missing["rebuilt"]["error_code"] == "rebuild_missing_output"
    assert missing["rebuilt"]["performed"] is False
    assert missing["rebuilt"]["candidate_identical"] is False
    assert missing["rebuilt"]["manifest_identical"] is False
    assert missing["rebuild_diagnostic"]["performed"] is False


def test_rebuild_subprocess_failures_have_explicit_diagnostics(
    facade, monkeypatch
) -> None:
    base = facade.check_candidate(**_s11_kwargs())

    def timeout_run(cmd, **kwargs):
        assert kwargs["timeout"] == facade.REBUILD_TIMEOUT_SECONDS
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    monkeypatch.setattr(facade.subprocess, "run", timeout_run)
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["failed"] == []
    rebuilt = result["rebuilt"]
    assert rebuilt["status"] == "timeout"
    assert rebuilt["error_code"] == "rebuild_timeout"
    assert rebuilt["performed"] is False
    assert rebuilt["candidate_identical"] is False
    assert rebuilt["manifest_identical"] is False
    assert rebuilt["returncode"] is None
    assert rebuilt["affects_compliance"] is False
    assert result["rebuild_diagnostic"]["status"] == "timeout"
    assert result["rebuild_diagnostic"]["performed"] is False

    def os_error_run(cmd, **kwargs):
        raise OSError("spawn failed")

    monkeypatch.setattr(facade.subprocess, "run", os_error_run)
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["rebuilt"]["status"] == "subprocess_error"
    assert result["rebuilt"]["error_code"] == "rebuild_subprocess_error"
    assert result["rebuilt"]["performed"] is False

    def nonzero_raw_run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 2, "not json", "boom")

    monkeypatch.setattr(facade.subprocess, "run", nonzero_raw_run)
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["compliant"] is True
    assert result["rebuilt"]["status"] == "engine_error"
    assert result["rebuilt"]["error_code"] == "rebuild_nonzero_exit"
    assert result["rebuilt"]["returncode"] == 2
    assert "boom" in result["rebuilt"]["error"]
    assert result["rebuilt"]["performed"] is False


def test_rebuild_real_timeout_is_explicit_and_fail_closed(
    facade, monkeypatch
) -> None:
    base = facade.check_candidate(**_s11_kwargs())
    monkeypatch.setattr(facade, "REBUILD_TIMEOUT_SECONDS", 0.01)
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["compliant"] is True
    assert result["checks"] == base["checks"]
    assert result["failed"] == []
    rebuilt = result["rebuilt"]
    assert rebuilt["status"] == "timeout"
    assert rebuilt["error_code"] == "rebuild_timeout"
    assert rebuilt["performed"] is False
    assert rebuilt["candidate_identical"] is False
    assert rebuilt["manifest_identical"] is False
    assert rebuilt["returncode"] is None
    assert rebuilt["timeout_seconds"] == 0.01
    assert rebuilt["affects_compliance"] is False
    diagnostic = result["rebuild_diagnostic"]
    assert diagnostic["requested"] is True
    assert diagnostic["performed"] is False
    assert diagnostic["status"] == "timeout"
    assert diagnostic["error_code"] == "rebuild_timeout"
    assert diagnostic["affects_compliance"] is False


def test_rebuild_subprocess_command_never_executes_candidate(
    facade, monkeypatch
) -> None:
    captured: dict = {}
    real_run = subprocess.run

    def spy_run(cmd, **kwargs):
        captured["cmd"] = list(cmd)
        captured["kwargs"] = dict(kwargs)
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(facade.subprocess, "run", spy_run)
    result = facade.check_candidate(**_s11_kwargs(), rebuild=True)
    assert result["rebuilt"]["status"] == "matched"
    cmd = captured["cmd"]
    assert cmd[0] == sys.executable
    assert cmd[1:3] == ["-m", "pipeline.repair.legacy_s1_cli"]
    assert "--artifact" in cmd and "--case-dir" in cmd and "--out" in cmd
    assert "--parameters" in cmd
    assert str(S11_EVIDENCE / "candidate.elf") not in cmd
    assert not any(arg.endswith("candidate.elf") for arg in cmd)
    assert not any(arg.endswith("vuln.elf") for arg in cmd)
    assert captured["kwargs"]["cwd"] == str(ROOT)
    assert captured["kwargs"]["timeout"] == facade.REBUILD_TIMEOUT_SECONDS


# ---------------------------------------------------------------------------
# Import boundaries, independence and no host ELF execution
# ---------------------------------------------------------------------------


def test_facade_imports_only_stdlib_and_m3(tmp_path: Path) -> None:
    source = COMPLIANCE_FACADE.read_text(encoding="utf-8")
    imports = _imported_modules(source)
    assert "pipeline.verify.legacy_contract_compliance" in imports
    assert not any(
        name == "pipeline.repair" or name.startswith("pipeline.repair.") for name in imports
    )
    assert not any(
        name == "pipeline.verify.contract_compliance"
        or name == "pipeline.repair.s1_engine"
        or name == "pipeline.jobs"
        or name.startswith("pipeline.jobs.")
        or name == "pipeline.ai"
        or name.startswith("pipeline.ai.")
        or name == "pipeline.audit"
        or name.startswith("pipeline.audit.")
        or name == "app"
        or name.startswith("app.")
        for name in imports
    )
    assert "importlib" not in imports
    assert "subprocess" in imports
    assert "strategy_engine" not in imports

    script = "\n".join(
        [
            "import importlib.util, json, sys",
            "spec = importlib.util.spec_from_file_location(",
            f"    'facade_runtime_probe', {str(COMPLIANCE_FACADE)!r})",
            "facade = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(facade)",
            "result = facade.check_candidate(",
            f"    case_dir={str(CASES / 'cwe476-null-deref-stderr-01')!r},",
            f"    candidate_path={str(S11_EVIDENCE / 'candidate.elf')!r},",
            f"    manifest_path={str(S11_EVIDENCE / 'strategy-manifest.json')!r},",
            f"    artifact_path={str(S11_EVIDENCE / 'strategy-artifact.json')!r},",
            "    rebuild=True,",
            ")",
            "forbidden = sorted(name for name in sys.modules if (",
            "    name == 'pipeline.repair' or name.startswith('pipeline.repair.')",
            "    or name == 'pipeline.jobs' or name.startswith('pipeline.jobs.')",
            "    or name == 'pipeline.verify.contract_compliance'",
            "    or name == 'strategy_engine' or name == 'contract_compliance'",
            "    or name == 'benchmark' or name.startswith('benchmark.')",
            "    or name == 'app' or name.startswith('app.')",
            "))",
            "print(json.dumps({",
            "    'compliant': result['compliant'],",
            "    'status': result['rebuilt']['status'],",
            "    'forbidden': forbidden,",
            "}))",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload == {
        "compliant": True,
        "status": "matched",
        "forbidden": [],
    }


def test_engine_shim_import_boundary_and_no_verify_import(tmp_path: Path) -> None:
    script = "\n".join(
        [
            "import importlib.util, json, sys",
            "spec = importlib.util.spec_from_file_location(",
            f"    'engine_runtime_probe', {str(ENGINE_SHIM)!r})",
            "engine = importlib.util.module_from_spec(spec)",
            "spec.loader.exec_module(engine)",
            "forbidden = sorted(name for name in sys.modules if (",
            "    name == 'pipeline.verify' or name.startswith('pipeline.verify.')",
            "    or name == 'pipeline.repair.s1_engine'",
            "    or name == 'pipeline.jobs' or name.startswith('pipeline.jobs.')",
            "    or name == 'pipeline.ai' or name.startswith('pipeline.ai.')",
            "    or name == 'benchmark' or name.startswith('benchmark.')",
            "))",
            "print(json.dumps({",
            "    'forbidden': forbidden,",
            "    'legacy_loaded': 'pipeline.repair.legacy_s1_engine' in sys.modules,",
            "}))",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout) == {"forbidden": [], "legacy_loaded": True}


def test_m3_verify_checker_never_imports_repair_or_facade(tmp_path: Path) -> None:
    script = "\n".join(
        [
            "import json, sys",
            "from pipeline.verify import legacy_contract_compliance as lc",
            "result = lc.check_candidate(",
            f"    case_dir={str(CASES / 'cwe476-null-deref-stderr-01')!r},",
            f"    candidate_path={str(S11_EVIDENCE / 'candidate.elf')!r},",
            f"    manifest_path={str(S11_EVIDENCE / 'strategy-manifest.json')!r},",
            f"    artifact_path={str(S11_EVIDENCE / 'strategy-artifact.json')!r},",
            "    rebuild=True,",
            ")",
            "forbidden = sorted(name for name in sys.modules if (",
            "    name == 'pipeline.repair' or name.startswith('pipeline.repair.')",
            "    or name == 'pipeline.verify.contract_compliance'",
            "    or name == 'benchmark' or name.startswith('benchmark.')",
            "    or name == 'strategy_engine' or name == 'contract_compliance'",
            "))",
            "print(json.dumps({",
            "    'compliant': result['compliant'],",
            "    'rebuilt': result['rebuilt'],",
            "    'forbidden': forbidden,",
            "}))",
        ]
    )
    proc = _run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        env=_env_without_pythonpath(),
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload == {"compliant": True, "rebuilt": None, "forbidden": []}
