"""CLI compatibility and facade-subprocess tests for the legacy S1.1 adapter."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.repair import legacy_s1_cli, legacy_s1_engine

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).resolve().parent / "golden" / "legacy_s1"
ENVELOPE_KEYS = {"schema_version", "kind", "ok", "error_code", "error", "result"}


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _golden() -> dict:
    return _load_json(GOLDEN / "golden.json")


def _scenario(scenario_id: str) -> dict:
    for scenario in _golden()["cases"]:
        if scenario["id"] == scenario_id:
            return scenario
    raise AssertionError(f"missing golden scenario {scenario_id}")


def _copy_case(case_id: str, tmp_path: Path) -> Path:
    source = GOLDEN / "inputs" / case_id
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


def _run_cli(args: list[str], *, module: str = "pipeline.repair.legacy_s1_cli"):
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=120,
    )


def _assert_files_match_expected(out: Path, expected: dict) -> None:
    assert (out / "candidate.elf").read_bytes() == (
        GOLDEN / expected["candidate_file"]
    ).read_bytes()
    assert (out / "strategy-manifest.json").read_bytes() == (
        GOLDEN / expected["manifest_file"]
    ).read_bytes()
    assert (out / "strategy-artifact.json").read_bytes() == (
        GOLDEN / expected["artifact_file"]
    ).read_bytes()


# ---------------------------------------------------------------------------
# Historical legacy CLI (main) compatibility
# ---------------------------------------------------------------------------


def test_legacy_cli_main_preserves_flags_and_stdout(capsys, tmp_path: Path) -> None:
    scenario = _scenario("stderr_s11_injection")
    case = _copy_case(scenario["input_case"], tmp_path)
    out = tmp_path / "out"
    code = legacy_s1_engine.main(
        [
            "--artifact",
            str(GOLDEN / scenario["artifact"]),
            "--case-dir",
            str(case),
            "--out",
            str(out),
            "--parameters",
            json.dumps(scenario["parameters"]),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.err == ""
    parsed = json.loads(captured.out)
    assert _normalize_result(parsed, out) == scenario["expected"]["result"]
    _assert_files_match_expected(out, scenario["expected"])


def test_legacy_cli_default_parameters_flag(capsys, tmp_path: Path) -> None:
    scenario = _scenario("argv_injection_branch_error_block")
    case = _copy_case(scenario["input_case"], tmp_path)
    out = tmp_path / "out"
    code = legacy_s1_engine.main(
        [
            "--artifact",
            str(GOLDEN / scenario["artifact"]),
            "--case-dir",
            str(case),
            "--out",
            str(out),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    parsed = json.loads(captured.out)
    assert _normalize_result(parsed, out) == scenario["expected"]["result"]
    _assert_files_match_expected(out, scenario["expected"])


def test_legacy_cli_module_subprocess(tmp_path: Path) -> None:
    scenario = _scenario("stderr_s11_injection")
    case = _copy_case(scenario["input_case"], tmp_path)
    out = tmp_path / "out"
    proc = _run_cli(
        [
            "--artifact",
            str(GOLDEN / scenario["artifact"]),
            "--case-dir",
            str(case),
            "--out",
            str(out),
            "--parameters",
            json.dumps(scenario["parameters"]),
        ],
        module="pipeline.repair.legacy_s1_engine",
    )
    assert proc.returncode == 0, proc.stderr
    parsed = json.loads(proc.stdout)
    assert _normalize_result(parsed, out) == scenario["expected"]["result"]
    _assert_files_match_expected(out, scenario["expected"])


def test_legacy_cli_main_keeps_uncaught_strategy_error_semantics(tmp_path: Path) -> None:
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    artifact["provenance"]["author"] = "human"
    bad_artifact = tmp_path / "bad-artifact.json"
    bad_artifact.write_text(json.dumps(artifact), encoding="utf-8")
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    out = tmp_path / "out"
    with pytest.raises(legacy_s1_engine.StrategyError) as excinfo:
        legacy_s1_engine.main(
            [
                "--artifact",
                str(bad_artifact),
                "--case-dir",
                str(case),
                "--out",
                str(out),
            ]
        )
    assert excinfo.value.code == "invalid_artifact"
    assert not (out / "candidate.elf").exists()


# ---------------------------------------------------------------------------
# Structured facade CLI (legacy_s1_cli)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("scenario", _golden()["cases"], ids=lambda scenario: scenario["id"])
def test_structured_cli_matches_golden_for_all_scenarios(scenario: dict, tmp_path: Path) -> None:
    case = _copy_case(scenario["input_case"], tmp_path)
    out = tmp_path / "out"
    args = [
        "--artifact",
        str(GOLDEN / scenario["artifact"]),
        "--case-dir",
        str(case),
        "--out",
        str(out),
        "--parameters",
        json.dumps(scenario["parameters"]),
    ]
    if scenario["site_override"] is not None:
        args.extend(["--site-override", json.dumps(scenario["site_override"])])
    proc = _run_cli(args)
    assert proc.returncode == 0, proc.stderr
    assert proc.stderr == ""
    envelope = json.loads(proc.stdout)
    assert set(envelope) == ENVELOPE_KEYS
    assert envelope["schema_version"] == legacy_s1_cli.CLI_SCHEMA_VERSION
    assert envelope["kind"] == legacy_s1_cli.CLI_KIND
    assert envelope["ok"] is True
    assert envelope["error_code"] is None
    assert envelope["error"] is None
    assert _normalize_result(envelope["result"], out) == scenario["expected"]["result"]
    _assert_files_match_expected(out, scenario["expected"])


def test_structured_cli_site_override_file(tmp_path: Path) -> None:
    scenario = _scenario("juliet_blind_site_override")
    case = _copy_case(scenario["input_case"], tmp_path)
    site_path = tmp_path / "site-override.json"
    site_path.write_text(json.dumps(scenario["site_override"]), encoding="utf-8")
    out = tmp_path / "out"
    proc = _run_cli(
        [
            "--artifact",
            str(GOLDEN / scenario["artifact"]),
            "--case-dir",
            str(case),
            "--out",
            str(out),
            "--parameters",
            json.dumps(scenario["parameters"]),
            "--site-override-file",
            str(site_path),
        ]
    )
    assert proc.returncode == 0, proc.stderr
    envelope = json.loads(proc.stdout)
    assert envelope["ok"] is True
    assert _normalize_result(envelope["result"], out) == scenario["expected"]["result"]
    _assert_files_match_expected(out, scenario["expected"])


def test_structured_cli_rejects_with_stable_strategy_error_envelope(tmp_path: Path) -> None:
    artifact = _load_json(GOLDEN / "artifacts/stderr_s11.json")
    artifact["provenance"]["author"] = "human"
    bad_artifact = tmp_path / "bad-artifact.json"
    bad_artifact.write_text(json.dumps(artifact), encoding="utf-8")
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    out = tmp_path / "out"
    proc = _run_cli(
        [
            "--artifact",
            str(bad_artifact),
            "--case-dir",
            str(case),
            "--out",
            str(out),
        ]
    )
    assert proc.returncode == legacy_s1_cli.EXIT_STRATEGY_ERROR
    assert proc.stderr == ""
    envelope = json.loads(proc.stdout)
    assert set(envelope) == ENVELOPE_KEYS
    assert envelope["ok"] is False
    assert envelope["error_code"] == "invalid_artifact"
    assert envelope["error"] == (
        "artifact schema violation at provenance.author: 'model' was expected"
    )
    assert envelope["result"] is None
    assert not (out / "candidate.elf").exists()


def test_structured_cli_site_override_mismatch_rejection(tmp_path: Path) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    out = tmp_path / "out"
    bad_site = {
        "address": "0x4011f6",
        "bytes": "90" * 8,
        "operand_map": {"destination": "rax"},
    }
    proc = _run_cli(
        [
            "--artifact",
            str(GOLDEN / "artifacts/stderr_s11.json"),
            "--case-dir",
            str(case),
            "--out",
            str(out),
            "--site-override",
            json.dumps(bad_site),
        ]
    )
    assert proc.returncode == legacy_s1_cli.EXIT_STRATEGY_ERROR
    envelope = json.loads(proc.stdout)
    assert envelope["ok"] is False
    assert envelope["error_code"] == "site_override_mismatch"
    assert envelope["error"] == "site_override bytes do not match the binary at its address"
    assert not (out / "candidate.elf").exists()


def test_structured_cli_request_errors_emit_json_and_exit_2(tmp_path: Path) -> None:
    case = _copy_case("cwe476-null-deref-stderr-01", tmp_path)
    artifact = str(GOLDEN / "artifacts/stderr_s11.json")
    base = ["--artifact", artifact, "--case-dir", str(case), "--out", str(tmp_path / "out")]
    cases = [
        (
            [*base, "--parameters", "{"],
            "invalid_json",
        ),
        (
            [*base, "--parameters", "[]"],
            "invalid_request",
        ),
        (
            [*base, "--parameters", "null"],
            None,  # null is accepted like None by legacy apply_strategy
        ),
        (
            [
                "--artifact",
                str(tmp_path / "missing-artifact.json"),
                "--case-dir",
                str(case),
                "--out",
                str(tmp_path / "out-missing-artifact"),
            ],
            "io_error",
        ),
        (
            [
                "--artifact",
                artifact,
                "--case-dir",
                str(tmp_path / "missing-case"),
                "--out",
                str(tmp_path / "out-missing-case"),
            ],
            "io_error",
        ),
        (
            [*base, "--bogus-flag"],
            "usage_error",
        ),
        (
            ["--artifact", artifact, "--case-dir", str(case)],
            "usage_error",
        ),
        (
            [*base, "--site-override", "{}", "--site-override-file", str(tmp_path / "s.json")],
            "usage_error",
        ),
        (
            [*base, "--site-override", "{"],
            "invalid_json",
        ),
        (
            [*base, "--site-override-file", str(tmp_path / "missing-site-override.json")],
            "io_error",
        ),
    ]
    for args, expected_code in cases:
        proc = _run_cli(args)
        assert proc.stdout, (args, proc.stderr)
        envelope = json.loads(proc.stdout)
        assert set(envelope) == ENVELOPE_KEYS
        if expected_code is None:
            assert proc.returncode == 0, (args, proc.stderr, proc.stdout)
            assert envelope["ok"] is True
        else:
            assert proc.returncode == legacy_s1_cli.EXIT_REQUEST_ERROR, (args, proc.stdout)
            assert envelope["ok"] is False
            assert envelope["error_code"] == expected_code, (args, envelope)
            assert envelope["result"] is None
    # Invalid JSON artifact file.
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    proc = _run_cli(
        ["--artifact", str(bad_json), "--case-dir", str(case), "--out", str(tmp_path / "out-bad")]
    )
    assert proc.returncode == legacy_s1_cli.EXIT_REQUEST_ERROR
    envelope = json.loads(proc.stdout)
    assert envelope["error_code"] == "invalid_json"


def test_structured_cli_internal_and_input_errors_are_fail_closed(
    monkeypatch, capsys, tmp_path: Path
) -> None:
    args = [
        "--artifact",
        str(GOLDEN / "artifacts/stderr_s11.json"),
        "--case-dir",
        str(tmp_path),
        "--out",
        str(tmp_path / "out"),
    ]

    def raise_internal(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(legacy_s1_cli, "apply_strategy", raise_internal)
    code = legacy_s1_cli.main(args)
    envelope = json.loads(capsys.readouterr().out)
    assert code == legacy_s1_cli.EXIT_INTERNAL_ERROR
    assert envelope["ok"] is False
    assert envelope["error_code"] == "internal_error"
    assert envelope["error"] == "RuntimeError: boom"
    assert envelope["result"] is None

    def raise_value(*_args, **_kwargs):
        raise ValueError("bad input")

    monkeypatch.setattr(legacy_s1_cli, "apply_strategy", raise_value)
    code = legacy_s1_cli.main(args)
    envelope = json.loads(capsys.readouterr().out)
    assert code == legacy_s1_cli.EXIT_REQUEST_ERROR
    assert envelope["ok"] is False
    assert envelope["error_code"] == "invalid_input"
    assert envelope["error"] == "bad input"
    assert envelope["result"] is None


def test_structured_cli_does_not_accept_benchmark_or_verify_modules() -> None:
    source = (Path(legacy_s1_cli.__file__)).read_text(encoding="utf-8")
    assert "benchmark" not in source
    assert "pipeline.verify" not in source
    assert "import subprocess" not in source
    assert "from subprocess" not in source
