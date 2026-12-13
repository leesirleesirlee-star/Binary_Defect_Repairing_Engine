"""Tests for the valid-domain differential sweep (issue #121).

These are host-safe unit tests: the sweep's guest execution is covered by the
manual guest smoke (see the task report); nothing here executes an ELF.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from scripts import differential_sweep as ds

ROOT = Path(__file__).resolve().parents[2]
HEAP = ROOT / "fixtures" / "heap-overflow-01"
STACK = ROOT / "fixtures" / "stack-overflow-01"
FORMAT = ROOT / "fixtures" / "format-string-01"
OVER_READ = ROOT / "fixtures" / "over-read-01"


def _fixture(fixture: Path) -> tuple[dict, dict, list[dict]]:
    contract, _ = ds.load_contract(fixture, None)
    cases_doc, valid = ds.load_valid_cases(fixture, None)
    return contract, cases_doc, valid


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _case(case_id: str, **overrides) -> dict:
    row = {
        "id": case_id,
        "argv_sha256": "a" * 64,
        "exit_code": 0,
        "signal": None,
        "stdout_b64": _b64("out"),
        "stderr_b64": "",
        "duration_ms": 1,
        "timed_out": False,
    }
    row.update(overrides)
    return row


def _observations(cases: list[dict], binary_sha: str = "b" * 64) -> dict:
    return {"schema_version": 1, "binary": {"path": "x", "sha256": binary_sha}, "cases": cases}


# ---------------------------------------------------------------------------
# Declared domain
# ---------------------------------------------------------------------------
def test_declared_limits_contract_v2() -> None:
    contract, _, valid = _fixture(HEAP)
    assert ds.declared_max_valid_length(contract) == 31
    assert ds.declared_forbidden_byte(contract) is None
    assert ds.infer_channel(contract, valid) == "argv"
    assert ds.boundary_lengths(31, []) == [0, 1, 2, 30, 31]


def test_declared_limits_contract_v1_top_level() -> None:
    contract, _, valid = _fixture(STACK)
    assert contract["schema_version"] == 1
    assert ds.declared_max_valid_length(contract) == 31
    assert ds.infer_channel(contract, valid) == "argv"


def test_channel_inference_stdin_domain() -> None:
    contract, _, valid = _fixture(OVER_READ)
    assert "stdin" in ds._valid_domain_text(contract)
    assert ds.infer_channel(contract, valid) == "stdin"


def test_forbidden_byte_is_excluded_from_boundary_payloads() -> None:
    contract, cases_doc, valid = _fixture(FORMAT)
    assert ds.declared_forbidden_byte(contract) == 37
    domain = ds.build_domain(contract, FORMAT, cases_doc=cases_doc, valid_cases=valid)
    boundary = [item for item in domain["inputs"] if item["id"].startswith("boundary-")]
    assert boundary, "format-string domain should generate boundary inputs"
    assert all("%" not in item["argv"][0] for item in boundary)
    assert 63 in domain["declared"]["boundary_lengths"]


# ---------------------------------------------------------------------------
# Domain construction
# ---------------------------------------------------------------------------
def test_domain_is_deterministic_bounded_and_deduped() -> None:
    contract, cases_doc, valid = _fixture(HEAP)
    first = ds.build_domain(contract, HEAP, cases_doc=cases_doc, valid_cases=valid)
    second = ds.build_domain(contract, HEAP, cases_doc=cases_doc, valid_cases=valid)
    assert first["inputs_sha256"] == second["inputs_sha256"]
    assert first["inputs"] == second["inputs"]
    assert len(first["inputs"]) <= ds.DEFAULT_MAX_INPUTS
    ids = [item["id"] for item in first["inputs"]]
    assert len(ids) == len(set(ids))
    assert ids[0].startswith("frozen-valid")
    keys = [(tuple(item["argv"]), item["stdin"]) for item in first["inputs"]]
    assert len(keys) == len(set(keys))

    limited = ds.build_domain(contract, HEAP, cases_doc=cases_doc, valid_cases=valid, max_inputs=3)
    assert len(limited["inputs"]) == 3
    assert limited["truncated"] is True


def test_domain_stdin_channel_generates_stdin_payloads() -> None:
    contract, cases_doc, valid = _fixture(OVER_READ)
    domain = ds.build_domain(contract, OVER_READ, cases_doc=cases_doc, valid_cases=valid)
    boundary = [item for item in domain["inputs"] if item["id"].startswith("boundary-")]
    assert boundary
    # generated stdin payloads keep the frozen valid argv shape (argc == 2 for
    # over-read-01) and carry the payload on stdin; length 0 is a valid boundary
    assert domain["declared"]["canonical_argv"] == [""]
    assert all(item["argv"] == [""] for item in boundary)
    generated_lengths = {len(item["stdin"]) for item in boundary if item["stdin"]}
    assert generated_lengths
    assert generated_lengths <= set(domain["declared"]["boundary_lengths"])
    assert max(generated_lengths) == domain["declared"]["max_valid_input_bytes"]


def test_writer_injection_is_hash_bound(tmp_path: Path) -> None:
    contract, cases_doc, valid = _fixture(HEAP)
    writer = tmp_path / "writer.py"
    writer.write_text(
        "def generate(contract, cases_doc):"
        + chr(10)
        + "    return [{'id': 'ai-1', 'argv': ['from-writer'], 'stdin': ''}]"
        + chr(10),
        encoding="utf-8",
    )
    domain = ds.build_domain(
        contract, HEAP, cases_doc=cases_doc, valid_cases=valid, writer_path=writer
    )
    assert domain["writer"]["sha256"]
    ids = [item["id"] for item in domain["inputs"]]
    assert "writer-ai-1" in ids
    by_id = {item["id"]: item for item in domain["inputs"]}
    assert by_id["writer-ai-1"]["argv"] == ["from-writer"]


def test_writer_without_generate_is_rejected(tmp_path: Path) -> None:
    contract, cases_doc, valid = _fixture(HEAP)
    writer = tmp_path / "writer.py"
    writer.write_text("VALUE = 1" + chr(10), encoding="utf-8")
    with pytest.raises(ds.WriterError):
        ds.build_domain(contract, HEAP, cases_doc=cases_doc, valid_cases=valid, writer_path=writer)


# ---------------------------------------------------------------------------
# Comparison
# ---------------------------------------------------------------------------
def test_compare_observations_exact_match() -> None:
    inputs = [{"id": "a", "argv": [], "stdin": ""}]
    original = _observations([_case("a")])
    candidate = _observations([_case("a")])
    rows = ds.compare_observations(original, candidate, inputs)
    assert rows[0]["match"] is True
    assert rows[0]["diff_fields"] == []
    assert rows[0]["stdin_sha256"] == ds.sha256_bytes(b"")


def test_compare_observations_detects_each_field() -> None:
    inputs = [{"id": "a", "argv": [], "stdin": ""}, {"id": "b", "argv": [], "stdin": ""}]
    original = _observations([_case("a"), _case("b")])
    candidate = _observations(
        [_case("a", stdout_b64=_b64("different")), _case("b", exit_code=1, signal="SIGSEGV")]
    )
    rows = {row["id"]: row for row in ds.compare_observations(original, candidate, inputs)}
    assert rows["a"]["match"] is False
    assert rows["a"]["diff_fields"] == ["stdout_b64"]
    assert rows["b"]["match"] is False
    assert set(rows["b"]["diff_fields"]) == {"exit_code", "signal"}


def test_compare_observations_normalises_only_the_elf_paths() -> None:
    inputs = [{"id": "a", "argv": [], "stdin": ""}]
    original = _observations(
        [_case("a", stderr_b64=_b64("usage: /tmp/run/orig/vuln.elf <input>" + chr(10)))]
    )
    candidate = _observations(
        [_case("a", stderr_b64=_b64("usage: /tmp/run/cand/candidate.elf <input>" + chr(10)))]
    )
    rules = [("/tmp/run/orig/vuln.elf", "<ELF>"), ("/tmp/run/cand/candidate.elf", "<ELF>")]
    rows = ds.compare_observations(original, candidate, inputs, normalisations=rules)
    assert rows[0]["match"] is True
    assert rows[0]["diff_fields"] == []
    assert rows[0]["normalised_fields"] == ["stderr_b64"]
    # a genuine stderr difference is still reported after normalisation
    other = _observations([_case("a", stderr_b64=_b64("real difference" + chr(10)))])
    rows = ds.compare_observations(other, candidate, inputs, normalisations=rules)
    assert rows[0]["match"] is False
    assert rows[0]["diff_fields"] == ["stderr_b64"]


def test_compare_observations_missing_row_is_a_diff() -> None:
    inputs = [{"id": "a", "argv": [], "stdin": ""}]
    rows = ds.compare_observations(_observations([_case("a")]), _observations([]), inputs)
    assert rows[0]["match"] is False
    assert rows[0]["diff_fields"] == ["missing_observation"]


# ---------------------------------------------------------------------------
# Reproducible result hash
# ---------------------------------------------------------------------------
def _build_result(tmp_path: Path, candidate: bytes, original_sha: str = "b" * 64):
    contract, cases_doc, valid = _fixture(HEAP)
    domain = ds.build_domain(contract, HEAP, cases_doc=cases_doc, valid_cases=valid, max_inputs=4)
    candidate_path = tmp_path / "candidate.elf"
    candidate_path.write_bytes(candidate)
    observations = {
        "original": _observations([_case(item["id"]) for item in domain["inputs"]], original_sha),
        "candidate": _observations(
            [_case(item["id"]) for item in domain["inputs"]], ds.sha256_bytes(candidate)
        ),
    }
    guest = {"uname_s": "Linux", "machine": "aarch64"}
    return ds.build_result(
        fixture=HEAP,
        contract=contract,
        contract_path=HEAP / "contract.json",
        cases_path=HEAP / "cases" / "cases.json",
        candidate=candidate_path,
        domain=domain,
        observations=observations,
        guest=guest,
        now="2026-12-13T00:00:00Z",
    )


def test_result_hash_is_reproducible_and_candidate_bound(tmp_path: Path) -> None:
    first = _build_result(tmp_path, b"candidate-bytes")
    second = _build_result(tmp_path, b"candidate-bytes")
    assert first["outcome"] == "verified"
    assert first["deterministic_sha256"] == second["deterministic_sha256"]
    changed = _build_result(tmp_path, b"other-candidate-bytes")
    assert changed["deterministic_sha256"] != first["deterministic_sha256"]


# ---------------------------------------------------------------------------
# CLI (host-safe modes only)
# ---------------------------------------------------------------------------
def test_cli_domain_only_writes_preview(tmp_path: Path, capsys) -> None:
    out = tmp_path / "domain.json"
    code = ds.main(
        [
            "--fixture",
            str(HEAP),
            "--candidate",
            str(tmp_path / "missing.elf"),
            "--out",
            str(out),
            "--domain-only",
        ]
    )
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["kind"] == "valid_domain_preview_v1"
    assert payload["domain"]["inputs"]
    printed = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert printed["mode"] == "domain-only"


def test_cli_requires_candidate_without_domain_only() -> None:
    code = ds.main(["--fixture", str(HEAP)])
    assert code == 2


def test_cli_rejects_missing_candidate_file(tmp_path: Path) -> None:
    code = ds.main(
        [
            "--fixture",
            str(HEAP),
            "--candidate",
            str(tmp_path / "missing.elf"),
            "--out",
            str(tmp_path / "r.json"),
        ]
    )
    assert code == 2
