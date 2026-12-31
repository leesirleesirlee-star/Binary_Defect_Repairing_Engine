"""Strict JSON-boolean auto_contract boundary tests (module:jobs)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from pipeline.jobs import admission
from tests.jobs.test_jobs_successor_parity import (
    JOB_ID,
    _cli,
    _contract_doc,
    _files,
    _general_payload,
)

INVALID_AUTO_CONTRACT_VALUES = [
    pytest.param("true", id="string-true"),
    pytest.param("false", id="string-false"),
    pytest.param(1, id="int-1"),
    pytest.param(0, id="int-0"),
    pytest.param(None, id="null"),
    pytest.param([], id="list-empty"),
    pytest.param(["true"], id="list-truthy"),
    pytest.param({}, id="object-empty"),
    pytest.param({"value": True}, id="object-truthy"),
    pytest.param(1.0, id="float-1"),
    pytest.param("", id="string-empty"),
]


def _tree(root: Path) -> dict[str, tuple[bool, int | None, int]]:
    return {
        path.relative_to(root).as_posix(): (
            path.is_dir(),
            None if path.is_dir() else path.stat().st_size,
            path.stat().st_mtime_ns,
        )
        for path in root.rglob("*")
    }


def _admission_args(root: Path, payload: dict[str, Any]) -> dict[str, Any]:
    binary_bytes = (root / payload["binary_ref"]).read_bytes()
    case_files = []
    for item in payload["case_files"]:
        raw = (root / item["artifact_ref"]).read_bytes()
        case_files.append(
            {
                "name": item["name"],
                "bytes": raw,
                "artifact_ref": item["artifact_ref"],
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
        )
    return {
        "job_id": JOB_ID,
        "binary_bytes": binary_bytes,
        "original_name": "sample.bin",
        "binary_ref": payload["binary_ref"],
        "case_files": case_files,
        "evidence_files": [],
        "contract_file": None,
        "request": {},
        "root": root,
        "defect": "null pointer dereference in parser",
    }


def test_build_general_auto_contract_true_and_false_cli(tmp_path: Path) -> None:
    for value in (True, False):
        root = tmp_path / ("true" if value else "false")
        payload, binary_sha = _general_payload(root, auto_contract=value)
        before = _tree(root)
        proc = _cli("build-general", payload)
        assert proc.returncode == 0, proc.stdout + proc.stderr
        job = json.loads(proc.stdout)
        assert job["job_id"] == JOB_ID
        assert job["execution"] == {"status": "not_started"}
        assert job["proofs"]["behaviour"]["status"] == "not_run"
        assert job["proofs"]["compliance"]["status"] == "not_run"
        assert "verdict" not in job and "outcome" not in job
        if value:
            assert job["admission"]["status"] == "accepted"
            assert job["contract"]["schema"] == "RepairContractV1"
            contract_ref = job["contract"]["artifact_ref"]
            assert (root / contract_ref).is_file()
            doc = _contract_doc(root, job)
            assert doc["criteria_source"]["kind"] == "documented_process"
            assert "human approval is required" in doc["criteria_source"]["reference"]
            assert doc["binary_sha256"] == binary_sha
            assert _files(root) - _files_from_tree(before) == {contract_ref}
        else:
            assert job["admission"]["status"] == "analysis_only"
            assert "contract_missing" in job["admission"]["reason_codes"]
            assert job["contract"] is None
            assert _tree(root) == before


def test_build_general_auto_contract_missing_defaults_false_cli(tmp_path: Path) -> None:
    payload, _binary_sha = _general_payload(tmp_path, auto_contract=False)
    payload.pop("auto_contract")
    before = _tree(tmp_path)
    proc = _cli("build-general", payload)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    job = json.loads(proc.stdout)
    assert job["admission"]["status"] == "analysis_only"
    assert job["contract"] is None
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("bad_value", INVALID_AUTO_CONTRACT_VALUES)
def test_cli_build_general_auto_contract_invalid_types_reject_without_artifacts(
    tmp_path: Path, bad_value: Any
) -> None:
    payload, _binary_sha = _general_payload(tmp_path)
    payload["auto_contract"] = bad_value
    before = _tree(tmp_path)
    proc = _cli("build-general", payload)
    assert proc.returncode == 2
    assert json.loads(proc.stdout) == {"error": "invalid_request"}
    assert proc.stdout.strip() == '{"error": "invalid_request"}'
    assert _tree(tmp_path) == before


@pytest.mark.parametrize("bad_value", INVALID_AUTO_CONTRACT_VALUES)
def test_admission_build_general_job_rejects_non_bool_auto_contract(
    tmp_path: Path, bad_value: Any
) -> None:
    payload, _binary_sha = _general_payload(tmp_path)
    args = _admission_args(tmp_path, payload)
    before = _tree(tmp_path)
    with pytest.raises(admission.AdmissionInputError) as exc:
        admission.build_general_job(**args, auto_contract=bad_value)
    assert exc.value.code == "invalid_request"
    assert _tree(tmp_path) == before


def test_admission_build_general_job_legal_booleans_and_missing(tmp_path: Path) -> None:
    for value in (True, False):
        root = tmp_path / ("true" if value else "false")
        payload, binary_sha = _general_payload(root)
        args = _admission_args(root, payload)
        before = _files(root)
        job = admission.build_general_job(**args, auto_contract=value)
        assert job["execution"] == {"status": "not_started"}
        assert job["proofs"]["behaviour"]["status"] == "not_run"
        assert job["proofs"]["compliance"]["status"] == "not_run"
        if value:
            assert job["admission"]["status"] == "accepted"
            assert job["contract"]["schema"] == "RepairContractV1"
            contract_ref = job["contract"]["artifact_ref"]
            assert (root / contract_ref).is_file()
            doc = _contract_doc(root, job)
            assert doc["criteria_source"]["kind"] == "documented_process"
            assert "human approval is required" in doc["criteria_source"]["reference"]
            assert doc["binary_sha256"] == binary_sha
            assert _files(root) - before == {contract_ref}
        else:
            assert job["admission"]["status"] == "analysis_only"
            assert job["contract"] is None
            assert _files(root) == before
    root = tmp_path / "missing"
    payload, _binary_sha = _general_payload(root)
    job = admission.build_general_job(**_admission_args(root, payload))
    assert job["admission"]["status"] == "analysis_only"
    assert job["contract"] is None
    assert "verdict" not in job and "outcome" not in job


def _files_from_tree(tree: dict[str, tuple[bool, int | None, int]]) -> set[str]:
    return {path for path, (is_dir, _size, _mtime) in tree.items() if not is_dir}
