"""Unified four-workspace tests over the public Jobs/runner/authoring boundaries (#283)."""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import journal, tasks, workspaces
from app.main import app
from pipeline.ai import analysis_facts_digest
from pipeline.ai import strategy_authoring as sa
from pipeline.jobs import canonical
from schemas import outcome_semantics as osem

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
SITE_VADDR = 0x401194


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ELF_BUILDER = _load_module("unified_elf_builder", ROOT / "tests" / "repair" / "elf_builder.py")
AUTHORING_FIXTURES = _load_module(
    "unified_authoring_fixtures", ROOT / "tests" / "ai" / "_strategy_authoring_fixtures.py"
)
RUN_TASK = _load_module("unified_run_task_readonly", ROOT / "scripts" / "run_task.py")


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def _case(case_id: str, kind: str, argv: list[str]) -> dict:
    return {
        "case_id": case_id,
        "kind": kind,
        "input": {"argv": argv, "env": {}},
        "expectation": {"exit_code": 0},
    }


def _normalized_cases(cases: list[dict]) -> list[dict]:
    return [
        {
            "case_id": item["case_id"],
            "kind": item["kind"],
            "input": {
                "argv": list(item["input"]["argv"]),
                "stdin_artifact_ref": None,
                "stdin_sha256": None,
                "env": dict(item["input"].get("env") or {}),
            },
            "expectation": {"exit_code": item["expectation"]["exit_code"]},
        }
        for item in cases
    ]


def _case_files(cases: list[dict]) -> list[dict]:
    return [
        {"name": f"{item['case_id']}.json", "content_base64": _b64(json.dumps(item).encode())}
        for item in cases
    ]


def _synthetic_binary() -> bytes:
    image = bytearray(ELF_BUILDER.synthetic_elf_bytes())
    offset = 0x1000 + (SITE_VADDR - 0x401000)
    image[offset : offset + 5] = bytes.fromhex("488b009090")
    return bytes(image)


def _repair_contract(binary: bytes, cases: list[dict]) -> dict:
    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": hashlib.sha256(binary).hexdigest(),
        "case_set_sha256": canonical.case_set_sha(_normalized_cases(cases)),
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path exits 0",
            "invalid_behavior": "invalid path exits 0 without crashing",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": "NULL-CHECK: skipped\n",
        },
        "site_binding": {
            "address": hex(SITE_VADDR),
            "instruction_hex": "488b00",
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["synthetic test ELF site"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "unified workspace test contract",
        },
    }


def _general_payload(
    *,
    binary: bytes | None = None,
    contract_doc: dict | None = None,
    contract: dict | None = None,
    cases: list[dict] | None = None,
    name: str = "synthetic.elf",
) -> dict:
    binary = binary if binary is not None else _synthetic_binary()
    cases = (
        cases
        if cases is not None
        else [
            _case("case-valid", "valid_regression", ["guard", "safe"]),
            _case("case-invalid", "invalid_poc", ["guard", "null"]),
        ]
    )
    contract_doc = contract_doc if contract_doc is not None else _repair_contract(binary, cases)
    payload = {
        "binary_name": name,
        "binary_base64": _b64(binary),
        "case_files": _case_files(cases),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }
    if contract is not False:
        document = contract if contract is not None else contract_doc
        payload["contract_name"] = "contract.json"
        payload["contract_base64"] = _b64(json.dumps(document, indent=2).encode())
    return payload


def _static_binding_payload() -> dict:
    binary = _minimal_elf()
    cases = [_case("case-001", "valid_regression", ["sample", "A"])]
    binding = {
        "schema_version": "ContractBindingV1",
        "binary_sha256": hashlib.sha256(binary).hexdigest(),
        "case_set_sha256": canonical.case_set_sha(_normalized_cases(cases)),
    }
    return {
        "binary_name": "sample.bin",
        "binary_base64": _b64(binary),
        "case_files": _case_files(cases),
        "contract_name": "contract.json",
        "contract_base64": _b64(json.dumps(binding).encode()),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }


def _authoring_request(job: dict) -> dict:
    contract = json.loads((ROOT / job["contract"]["artifact_ref"]).read_text(encoding="utf-8"))
    facts = {
        "schema_version": "StrategyAuthoringAnalysisFactsV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": job["contract"]["sha256"],
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "analyzer_version": job["provenance"]["analyzer_version"],
        "sufficient_evidence": True,
        "binary_facts": {
            "class": job["binary"]["elf"]["class"],
            "endianness": job["binary"]["elf"]["endianness"],
            "machine": job["binary"]["elf"]["machine"],
            "type": job["binary"]["elf"]["type"],
            "os_abi": job["binary"]["elf"]["os_abi"],
            "entry": "0x401000",
            "segments": [{"vaddr": "0x401000", "filesz": 4096, "memsz": 4096, "flags": "R-X"}],
        },
        "finding": {
            "defect_class": contract["defect_class"],
            "cwe": "CWE-476",
            "function": contract["site_binding"]["function"],
            "address": contract["site_binding"]["address"],
            "instruction": "mov rax, qword ptr [rbx]",
            "instruction_hex": contract["site_binding"]["instruction_hex"],
            "confidence": 0.9,
            "status": "confirmed_by_analysis",
            "evidence": ["synthetic site matches frozen contract"],
        },
        "site_window": [
            {
                "address": contract["site_binding"]["address"],
                "bytes": contract["site_binding"]["instruction_hex"],
                "mnemonic": "mov",
                "op_str": "rax, qword ptr [rbx]",
            },
            {
                "address": hex(SITE_VADDR + 3),
                "bytes": "90",
                "mnemonic": "nop",
                "op_str": "",
            },
        ],
        "operand_map": dict(contract["site_binding"]["operand_map"]),
    }
    return {
        "schema_version": "StrategyAuthoringRequestV1",
        "job": job,
        "analysis_facts": facts,
        "analysis_facts_sha256": analysis_facts_digest(facts),
        "capability": AUTHORING_FIXTURES.default_capability(),
        "budgets": AUTHORING_FIXTURES.default_budgets(),
        "provider": AUTHORING_FIXTURES.default_provider(),
    }


def _install_authoring_double(monkeypatch, *, mutate_result=None):
    def run_author(request_path: Path, result_path: Path):
        request = json.loads(Path(request_path).read_text(encoding="utf-8"))
        result = sa.author_strategy(
            request, root=ROOT, transport=AUTHORING_FIXTURES.make_transport()
        )
        if mutate_result is not None:
            result = mutate_result(result)
        result_path.write_text(json.dumps(result), encoding="utf-8")
        code = 0 if result.get("status") == "authored" else 3
        return subprocess.CompletedProcess(["author"], code, json.dumps(result), "")

    monkeypatch.setattr(workspaces, "_run_authoring_author", run_author)


def _upload(client: TestClient, payload: dict) -> dict:
    response = client.post("/api/tasks/upload", json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def _prepare_e2e(client: TestClient, monkeypatch, *, approve: bool = False) -> dict:
    _install_authoring_double(monkeypatch)
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    request = _authoring_request(job)
    saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
    assert saved.status_code == 200, saved.text
    authored = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert authored.status_code == 200, authored.text
    data = authored.json()
    assert data["authored"] is True, data
    prepared = {
        "job_id": job_id,
        "job": job,
        "request": request,
        "descriptor": data["strategy_artifact"],
        "digest": data["review_binding_digest"],
        "authoring_result": data["authoring_result"],
    }
    if approve:
        approved = client.post(
            f"/api/workspaces/jobs/{job_id}/approve",
            json={
                "expected_review_binding_digest": prepared["digest"],
                "approver": "human:reviewer-1",
            },
        )
        assert approved.status_code == 200, approved.text
        prepared["approval"] = approved.json()["approval"]
    return prepared


def _workspace(client: TestClient, job_id: str) -> dict:
    response = client.get(f"/api/workspaces/jobs/{job_id}")
    assert response.status_code == 200, response.text
    return response.json()


def _wait_terminal(client: TestClient, job_id: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = _workspace(client, job_id)
        if last["execution"].get("terminal"):
            return last
        time.sleep(0.2)
    raise AssertionError(f"job did not terminate: {last and last['execution']}")


def _write_task_artifact(job_id: str, name: str, document: dict) -> Path:
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Workspace projections, static-only refusal and unsupported inputs
# ---------------------------------------------------------------------------


def test_upload_unregistered_elf_projects_four_workspaces(client: TestClient) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    assert job["intake_mode"] == "general_upload"
    assert "fixture_id" not in job
    view = _workspace(client, job_id)
    assert view["schema_version"] == "UnifiedWorkspaceViewV1"
    assert view["job_id"] == job_id
    assert view["path"] == "general_s1"
    assert view["is_legacy_demo"] is False
    assert {"job_workspace", "binary_finding", "patch_review", "evidence_release"} <= set(view)
    job_ws = view["job_workspace"]
    assert job_ws["lifecycle_state"] == "ready_for_authoring"
    assert job_ws["static_only"] is False
    assert job_ws["supported"] is True
    assert job_ws["refusal"] is None
    assert job_ws["contract"]["available"] is True
    assert job_ws["contract"]["schema"] == "RepairContractV1"
    assert job_ws["contract"]["document"]["contract_id"] == "rc_0123456789abcdef"
    assert job_ws["case_set"]["counts"] == {"valid": 2, "invalid": 0, "total": 2}
    assert sorted(job_ws["case_set"]["valid_case_ids"]) == ["case-invalid", "case-valid"]
    assert job_ws["case_set"]["case_set_sha256"] == job["cases"]["case_set_sha256"]
    reqs = {row["code"]: row["satisfied"] for row in job_ws["requirements"]}
    assert reqs["binary_elf_in_envelope"] is True
    assert reqs["contract_repair_contract_v1"] is True
    assert reqs["strategy_artifact_frozen"] is False
    assert reqs["strategy_approval_current"] is False
    binary_ws = view["binary_finding"]
    assert binary_ws["binary_profile"]["sha256"] == job["binary"]["sha256"]
    assert binary_ws["binary_profile"]["format"] == "ELF64"
    assert binary_ws["binary_profile"]["architecture"] == "EM_X86_64"
    assert binary_ws["finding"]["status"] == "not_run"
    assert binary_ws["finding"]["reason_codes"] == ["analysis_finding_not_persisted"]
    assert binary_ws["support"]["supported"] is True
    assert binary_ws["oracle"]["available"] is False
    assert binary_ws["oracle"]["state"] == "not_run"
    assert binary_ws["oracle"]["display"] == "NOT_RUN"
    patch = view["patch_review"]
    assert patch["strategy"]["status"] == "none"
    assert patch["review"]["status"] == "no_strategy"
    assert patch["review"]["can_approve"] is False
    assert patch["review"]["approve_disabled_reasons"] == ["strategy_required"]
    assert patch["start"]["can_start"] is False
    assert "strategy_required" in patch["start"]["disabled_reasons"]
    assert patch["candidate"]["available"] is False
    assert patch["manifest"]["available"] is False
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "not_run"
    assert ev["claim"]["persisted_status"] is None
    assert ev["claim"]["verified_scope"] is None
    assert ev["failure_attribution"]["state"] == "NOT_RUN"
    assert ev["artifact_kind"] == "binary_repair"
    assert ev["oracle"]["state"] == "not_run"
    assert ev["evidence_bundle"]["available"] is False
    assert ev["evidence_bundle"]["concept"] == "RepairVerificationEvidenceBundleV1"
    assert "#286" in ev["evidence_bundle"]["unavailable_reason"]
    assert ev["release_envelope"]["available"] is False
    assert ev["release_envelope"]["concept"] == "RepairReleaseEnvelopeV1"
    assert "#286" in ev["release_envelope"]["unavailable_reason"]
    assert ev["release"]["status"] == "not_requested"
    assert ev["attestation"]["available"] is False
    assert ev["attestation"]["attestation_level"] == "not_available"
    assert ev["provenance"]["sources"] == []
    listing = client.get("/api/workspaces/jobs").json()
    assert any(row["job_id"] == job_id for row in listing["jobs"])
    assert listing["legacy_separate"] is True


def test_static_binding_is_never_promoted_to_executable(client: TestClient) -> None:
    body = _upload(client, _static_binding_payload())
    job_id = body["job_id"]
    view = _workspace(client, job_id)
    job_ws = view["job_workspace"]
    assert job_ws["admission"]["status"] == "accepted"
    assert job_ws["static_only"] is True
    assert job_ws["lifecycle_state"] == "admitted_static"
    assert job_ws["executable"] is False
    reqs = {row["code"]: row["satisfied"] for row in job_ws["requirements"]}
    assert reqs["contract_repair_contract_v1"] is False
    claim = view["evidence_release"]["claim"]
    assert claim["status"] == "not_run"
    assert claim["reason_codes"] == ["static_only_contract_binding"]
    assert view["evidence_release"]["failure_attribution"]["state"] == "NOT_RUN"
    for path, payload in (
        (f"/api/workspaces/jobs/{job_id}/authoring", {}),
        (f"/api/workspaces/jobs/{job_id}/approve", {"expected_review_binding_digest": "0" * 64}),
        (f"/api/workspaces/jobs/{job_id}/start", {"expected_review_binding_digest": "0" * 64}),
    ):
        response = client.post(path, json=payload, headers={"Idempotency-Key": "static-key"})
        assert response.status_code == 409, (path, response.text)
        assert response.json()["detail"]["code"] == "static_only_contract_binding", path
    assert view["patch_review"]["candidate"]["available"] is False
    assert view["patch_review"]["strategy"]["status"] == "none"


def test_unsupported_and_invalid_elf_refusals_have_no_candidate(client: TestClient) -> None:
    for payload, admission_status, lifecycle in (
        (
            _general_payload(binary=_minimal_elf(etype=3), name="pie.elf", contract=False),
            "unsupported",
            "unsupported",
        ),
        (
            _general_payload(binary=b"not an elf", name="broken.elf", contract=False),
            "invalid",
            "failed",
        ),
    ):
        body = _upload(client, payload)
        job_id = body["job_id"]
        view = _workspace(client, job_id)
        job_ws = view["job_workspace"]
        assert job_ws["admission"]["status"] == admission_status
        assert job_ws["lifecycle_state"] == lifecycle
        assert job_ws["supported"] is False
        assert job_ws["refusal"]["refused"] is True
        assert job_ws["refusal"]["candidate_generated"] is False
        assert job_ws["refusal"]["reason_codes"] == job_ws["admission"]["reason_codes"]
        assert view["binary_finding"]["finding"]["status"] == "unsupported"
        ev = view["evidence_release"]
        assert ev["claim"]["status"] == "unsupported"
        assert ev["failure_attribution"]["state"] == "UNSUPPORTED"
        assert ev["candidate"]["available"] is False
        assert ev["proofs"]["behaviour"]["status"] == "not_run"
        assert ev["proofs"]["compliance"]["status"] == "not_run"
        assert view["patch_review"]["candidate"]["available"] is False
        assert view["patch_review"]["strategy"]["status"] == "none"
        authoring = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
        assert authoring.status_code == 409
        assert authoring.json()["detail"]["code"] == "needs_requirements"
        assert authoring.json()["detail"]["reason_codes"] == job_ws["admission"]["reason_codes"]


def test_analysis_only_contract_and_case_requirements_are_first_class(client: TestClient) -> None:
    body = _upload(client, _general_payload(contract=False))
    job_id = body["job_id"]
    view = _workspace(client, job_id)
    assert view["job_workspace"]["lifecycle_state"] == "needs_contract"
    assert view["evidence_release"]["claim"]["status"] == "needs_requirements"
    assert view["evidence_release"]["claim"]["reason_codes"] == ["contract_missing"]
    assert view["evidence_release"]["failure_attribution"]["state"] == "NEEDS_REQUIREMENTS"
    assert view["binary_finding"]["finding"]["status"] == "needs_requirements"
    assert view["patch_review"]["start"]["can_start"] is False
    authoring = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert authoring.status_code == 409
    assert authoring.json()["detail"]["code"] == "needs_requirements"

    # No valid cases: needs_cases rather than contract.
    bad = _general_payload(
        contract=False,
        cases=[
            {
                "case_id": "c1",
                "kind": "valid_regression",
                "input": {"argv": ["x", "A"], "env": {}},
                "expectation": {"exit_code": 0},
            }
        ],
    )
    bad["case_files"] = [{"name": "case-bad.json", "content_base64": _b64(b"{bad")}]
    bad_body = _upload(client, bad)
    bad_view = _workspace(client, bad_body["job_id"])
    assert bad_view["job_workspace"]["lifecycle_state"] == "needs_cases"
    assert "no_valid_cases" in bad_view["evidence_release"]["claim"]["reason_codes"]


# ---------------------------------------------------------------------------
# Authoring request, authoring CLI boundary, human approval and cancellation
# ---------------------------------------------------------------------------


def test_authoring_request_validation_and_needs_input_result(
    client: TestClient, monkeypatch
) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    request = _authoring_request(job)

    missing = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert missing.status_code == 409
    assert missing.json()["detail"]["code"] == "needs_requirements"
    assert missing.json()["detail"]["reason_codes"] == ["authoring_request_missing"]

    other_job = json.loads(json.dumps(job))
    other_job["job_id"] = "tsk_ffffffffffffffff"
    wrong_request = {**request, "job": other_job}
    wrong = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=wrong_request)
    assert wrong.status_code == 422
    assert wrong.json()["detail"]["code"] == "authoring_request_job_mismatch"

    key_request = json.loads(json.dumps(request))
    key_request["provider"] = {
        "name": "deepseek",
        "requested_model": "deepseek-flash",
        "api_key": "should-never-be-accepted",
    }
    bad_provider = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=key_request)
    assert bad_provider.status_code == 422
    assert bad_provider.json()["detail"]["code"] == "authoring_request_invalid"

    unknown = json.loads(json.dumps(request))
    unknown["unexpected"] = True
    bad_shape = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=unknown)
    assert bad_shape.status_code == 422
    assert bad_shape.json()["detail"]["code"] == "authoring_request_invalid"

    saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
    assert saved.status_code == 200
    assert saved.json()["saved"] is True
    view = _workspace(client, job_id)
    assert view["patch_review"]["strategy"]["authoring_request"]["available"] is True
    assert view["patch_review"]["strategy"]["authoring_request"]["schema_version"] == (
        "StrategyAuthoringRequestV1"
    )

    def needs_input(result):
        return {
            **result,
            "status": "needs_input",
            "reason_codes": ["insufficient_evidence"],
            "errors": [{"code": "insufficient_evidence", "message": "site window missing"}],
            "artifact": None,
            "strategy_artifact": None,
        }

    _install_authoring_double(monkeypatch, mutate_result=needs_input)
    response = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["authored"] is False
    assert data["status"] == "needs_input"
    assert data["reason_codes"] == ["insufficient_evidence"]
    view = _workspace(client, job_id)
    assert view["job_workspace"]["lifecycle_state"] == "ready_for_authoring"
    assert view["patch_review"]["strategy"]["status"] == "none"
    assert view["patch_review"]["strategy"]["last_authoring_status"] == "needs_input"
    assert view["patch_review"]["strategy"]["last_authoring_reason_codes"] == [
        "insufficient_evidence"
    ]
    assert view["patch_review"]["review"]["can_approve"] is False
    assert view["evidence_release"]["claim"]["status"] == "not_run"
    result_ref = ROOT / "var" / "artifacts" / job_id / "strategy-authoring-result.json"
    assert result_ref.is_file()
    assert json.loads(result_ref.read_text(encoding="utf-8"))["status"] == "needs_input"


def test_authoring_rejects_self_approved_and_forged_cas_result(
    client: TestClient, monkeypatch
) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    request = _authoring_request(job)
    saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
    assert saved.status_code == 200

    def self_approved(result):
        forged = json.loads(json.dumps(result))
        forged["review"] = {"approved": True, "required": True}
        return forged

    _install_authoring_double(monkeypatch, mutate_result=self_approved)
    response = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert response.status_code == 502
    assert response.json()["detail"]["code"] == "authoring_result_invalid"
    view = _workspace(client, job_id)
    assert view["patch_review"]["strategy"]["status"] == "none"
    assert "strategy_artifact" not in tasks.get(job_id)


def test_authoring_and_human_approval_binding_flow(client: TestClient, monkeypatch) -> None:
    prepared = _prepare_e2e(client, monkeypatch)
    job_id = prepared["job_id"]
    descriptor = prepared["descriptor"]
    digest = prepared["digest"]
    assert set(descriptor) == {"artifact_ref", "size", "sha256", "schema"}
    assert descriptor["schema"] == "StrategyArtifactV1"
    assert descriptor["artifact_ref"] == f"var/artifacts/sha256/{descriptor['sha256']}"
    cas_path = ROOT / descriptor["artifact_ref"]
    assert cas_path.is_file()
    assert hashlib.sha256(cas_path.read_bytes()).hexdigest() == descriptor["sha256"]
    assert cas_path.stat().st_size == descriptor["size"]
    assert prepared["authoring_result"]["review"]["approved"] is False

    view = _workspace(client, job_id)
    patch = view["patch_review"]
    assert view["job_workspace"]["lifecycle_state"] == "strategy_pending_review"
    assert patch["strategy"]["status"] == "authored"
    assert (
        patch["strategy"]["artifact"]["strategy_id"]
        == (prepared["authoring_result"]["artifact"]["strategy_id"])
    )
    assert patch["strategy"]["descriptor"] == descriptor
    assert patch["strategy"]["provenance"] is not None
    assert patch["review"]["status"] == "pending_review"
    assert patch["review"]["approved"] is False
    assert patch["review"]["can_approve"] is True
    assert patch["review"]["approval_binding_digest"] == digest
    assert patch["start"]["can_start"] is False
    assert "approval_required_or_stale" in patch["start"]["disabled_reasons"]
    assert view["evidence_release"]["claim"]["status"] == "not_run"

    # Start before approval and stale expected digest are refused.
    start_before = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "before-approval"},
    )
    assert start_before.status_code == 409
    assert start_before.json()["detail"]["code"] == "approval_required"
    approve_wrong = client.post(
        f"/api/workspaces/jobs/{job_id}/approve",
        json={"expected_review_binding_digest": "0" * 64, "approver": "human:a"},
    )
    assert approve_wrong.status_code == 409
    assert approve_wrong.json()["detail"]["code"] == "stale_approval"
    assert approve_wrong.json()["detail"]["current_review_binding_digest"] == digest
    approve_ai = client.post(
        f"/api/workspaces/jobs/{job_id}/approve",
        json={"expected_review_binding_digest": digest, "approver": "model"},
    )
    assert approve_ai.status_code == 422
    assert approve_ai.json()["detail"]["code"] == "invalid_approver"
    approve_no_digest = client.post(
        f"/api/workspaces/jobs/{job_id}/approve", json={"approver": "human:a"}
    )
    assert approve_no_digest.status_code == 409
    assert approve_no_digest.json()["detail"]["code"] == "stale_approval"

    approved = client.post(
        f"/api/workspaces/jobs/{job_id}/approve",
        json={"expected_review_binding_digest": digest, "approver": "human:alice"},
    )
    assert approved.status_code == 200, approved.text
    approval = approved.json()["approval"]
    assert approval["approved"] is True
    assert approval["approver"] == "human:alice"
    assert approval["strategy_sha256"] == descriptor["sha256"]
    assert (
        approval["job_request_fingerprint"] == prepared["job"]["provenance"]["request_fingerprint"]
    )
    assert approval["strategy_artifact"] == descriptor
    assert approval["schema_version"] == "GeneralS1ApprovalV1"
    assert approval["binding_digest"] == digest
    # Canonical digest matches the shared runner implementation byte-for-byte.
    runner_digest = RUN_TASK._general_s1_approval_digest(
        prepared["job"],
        descriptor,
        request_fingerprint=prepared["job"]["provenance"]["request_fingerprint"],
    )
    assert digest == runner_digest
    replay = client.post(
        f"/api/workspaces/jobs/{job_id}/approve",
        json={"expected_review_binding_digest": digest, "approver": "human:alice"},
    )
    assert replay.status_code == 200
    assert replay.json()["approval"]["binding_digest"] == digest
    view = _workspace(client, job_id)
    patch = view["patch_review"]
    assert views_lifecycle(view) == "approved"
    assert patch["review"]["status"] == "approved"
    assert patch["review"]["approved"] is True
    assert patch["review"]["approval_current"] is True
    assert patch["review"]["approval"]["approver"] == "human:alice"
    assert patch["start"]["can_start"] is True
    assert patch["start"]["disabled_reasons"] == []
    record = journal.read_records(job_id)
    approvals = [
        row
        for row in record
        if row["type"] == "user_response" and row["payload"].get("kind") == "general_s1_approval"
    ]
    assert len(approvals) == 1
    assert approvals[0]["payload"]["binding_digest"] == digest
    assert approvals[0]["payload"]["approver"] == "human:alice"


def views_lifecycle(view: dict) -> str:
    return view["business_lifecycle"]["lifecycle_state"]


def test_approval_replay_forgery_and_wrong_binding_are_revoked(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    task = tasks.get(job_id)
    # Forge an approval record with an unrelated digest.
    forged = dict(task["approval"])
    forged["binding_digest"] = "f" * 64
    forged["approved"] = True
    task["approval"] = forged
    tasks.update(task)
    view = _workspace(client, job_id)
    patch = view["patch_review"]
    assert patch["review"]["approved"] is False
    assert patch["review"]["status"] == "stale_approval"
    assert patch["review"]["approval_errors"]
    assert patch["start"]["can_start"] is False
    stored = tasks.get(job_id)
    assert stored["approval"]["approved"] is False
    assert stored["approval"]["revoked"] is True
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": prepared["digest"]},
        headers={"Idempotency-Key": "after-forged"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "stale_approval"


def test_changed_strategy_descriptor_or_cas_clears_approval(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    descriptor = prepared["descriptor"]
    task = tasks.get(job_id)
    changed = dict(task["strategy_artifact"])
    changed["sha256"] = "a" * 64
    changed["artifact_ref"] = f"var/artifacts/sha256/{'a' * 64}"
    task["strategy_artifact"] = changed
    tasks.update(task)
    view = _workspace(client, job_id)
    assert view["patch_review"]["review"]["approved"] is False
    assert view["patch_review"]["strategy"]["status"] == "invalid_artifact"
    assert view["patch_review"]["start"]["can_start"] is False
    stored = tasks.get(job_id)
    assert stored["approval"]["approved"] is False
    assert stored["approval"]["revoked"] is True
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": descriptor["sha256"]},
        headers={"Idempotency-Key": "changed-strategy"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "stale_approval"

    # Tamper the CAS bytes of the strategy blob for another approved task.
    prepared2 = _prepare_e2e(client, monkeypatch, approve=True)
    job2 = prepared2["job_id"]
    descriptor2 = prepared2["descriptor"]
    cas_path = ROOT / descriptor2["artifact_ref"]
    original = cas_path.read_bytes()
    try:
        cas_path.write_bytes(original + b"tampered")
        view2 = _workspace(client, job2)
        assert view2["patch_review"]["review"]["approved"] is False
        assert view2["patch_review"]["strategy"]["status"] == "invalid_artifact"
        stored2 = tasks.get(job2)
        assert stored2["approval"]["approved"] is False
        assert stored2["approval"]["revoked"] is True
        start2 = client.post(
            f"/api/workspaces/jobs/{job2}/start",
            json={"expected_review_binding_digest": prepared2["digest"]},
            headers={"Idempotency-Key": "tampered-cas"},
        )
        assert start2.status_code == 409
        assert start2.json()["detail"]["code"] == "stale_approval"
    finally:
        cas_path.write_bytes(original)


def test_changed_contract_or_job_artifacts_clear_approval_fail_closed(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    contract_path = ROOT / prepared["job"]["contract"]["artifact_ref"]
    original = contract_path.read_bytes()
    try:
        contract_path.write_bytes(original + b"tampered")
        response = client.get(f"/api/workspaces/jobs/{job_id}")
        assert response.status_code == 409
        assert response.json()["detail"]["code"] == "artifact_integrity_mismatch"
        stored = tasks.get(job_id)
        assert stored["approval"]["approved"] is False
        assert stored["approval"]["revoked"] is True
        assert any(
            "artifact_integrity_mismatch" in item
            for item in stored["approval"].get("revoked_reason", [])
        )
        start = client.post(
            f"/api/workspaces/jobs/{job_id}/start",
            json={"expected_review_binding_digest": prepared["digest"]},
            headers={"Idempotency-Key": "tampered-contract"},
        )
        assert start.status_code == 409
        assert start.json()["detail"]["code"] == "artifact_integrity_mismatch"
    finally:
        contract_path.write_bytes(original)
    after = _workspace(client, job_id)
    assert after["patch_review"]["review"]["approved"] is False
    assert after["patch_review"]["start"]["can_start"] is False
    start_after = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": prepared["digest"]},
        headers={"Idempotency-Key": "after-tamper-restore"},
    )
    assert start_after.status_code == 409
    assert start_after.json()["detail"]["code"] == "stale_approval"

    # Changing the frozen job request fingerprint in the task snapshot fails closed.
    prepared2 = _prepare_e2e(client, monkeypatch, approve=True)
    job2 = prepared2["job_id"]
    task2 = tasks.get(job2)
    task2["repair_job"]["provenance"]["request_fingerprint"] = "b" * 64
    tasks.update(task2)
    response2 = client.get(f"/api/workspaces/jobs/{job2}")
    assert response2.status_code == 409
    assert response2.json()["detail"]["code"] == "artifact_integrity_mismatch"
    stored2 = tasks.get(job2)
    assert stored2["approval"]["approved"] is False


def test_start_duplicate_concurrent_cancel_and_timeout(client: TestClient, monkeypatch) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    digest = prepared["digest"]
    spawns: list[list[str]] = []

    class FakeProcess:
        pid = os.getpid()

    def fake_popen(command):
        spawns.append(list(command))
        return FakeProcess()

    monkeypatch.setattr(workspaces, "_spawn_runner", fake_popen)
    first = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "run-key-1"},
    )
    assert first.status_code == 200, first.text
    run_id = first.json()["run_id"]
    assert first.json()["idempotency_replayed"] is False
    assert len(spawns) == 1
    assert spawns[0][:3] == [sys.executable, "-m", "scripts.run_task"]
    assert "--task" in spawns[0] and job_id in spawns[0]
    replay = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "run-key-1"},
    )
    assert replay.status_code == 200
    assert replay.json()["run_id"] == run_id
    assert replay.json()["idempotency_replayed"] is True
    assert len(spawns) == 1
    second = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "run-key-2"},
    )
    assert second.status_code == 409
    assert second.json()["detail"]["code"] in {"execution_already_running", "stale_approval"}
    assert len(spawns) == 1
    active = _workspace(client, job_id)
    assert active["execution"]["run_id"] == run_id
    assert active["execution"]["terminal"] is False
    assert active["patch_review"]["start"]["can_start"] is False
    assert "execution_already_running" in active["patch_review"]["start"]["disabled_reasons"]

    wrong_cancel = client.post(
        f"/api/workspaces/jobs/{job_id}/cancel", json={"run_id": "run_wrong"}
    )
    assert wrong_cancel.status_code == 409
    assert wrong_cancel.json()["detail"]["code"] == "invalid_transition"
    cancelled = client.post(f"/api/workspaces/jobs/{job_id}/cancel", json={"run_id": run_id})
    assert cancelled.status_code == 200
    assert cancelled.json()["phase"] == "cancelling"
    view_cancelling = _workspace(client, job_id)
    assert view_cancelling["execution"]["status"] == "cancelling"
    assert view_cancelling["execution"]["cancel_requested"] is True
    assert view_cancelling["execution"]["terminal"] is False

    # Runner ends cancelled: cancellation is visible and never a success state.
    journal.append_event(
        job_id,
        "run_end",
        {
            "execution": "cancelled",
            "duration_ms": 10,
            "steps_taken": 0,
            "files_changed": 0,
            "ai": {"calls": None, "tokens": None, "cost_usd": None},
            "evaluation_id": None,
        },
        source="runner",
        run_id=run_id,
    )
    view_cancelled = _workspace(client, job_id)
    assert view_cancelled["execution"]["status"] == "cancelled"
    assert view_cancelled["execution"]["terminal"] is True
    assert view_cancelled["execution"]["reason_code"] == "user_cancelled"
    assert views_lifecycle(view_cancelled) == "cancelled"
    assert view_cancelled["evidence_release"]["claim"]["status"] == "unverified"
    assert view_cancelled["evidence_release"]["claim"]["status"] != "verified"
    assert "user_cancelled" in view_cancelled["evidence_release"]["claim"]["reason_codes"]
    assert view_cancelled["evidence_release"]["failure_attribution"]["state"] == "UNVERIFIED"
    again = client.post(f"/api/workspaces/jobs/{job_id}/cancel", json={"run_id": run_id})
    assert again.status_code == 200
    after_terminal = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "run-key-3"},
    )
    assert after_terminal.status_code == 409
    assert after_terminal.json()["detail"]["code"] == "execution_already_terminal"

    # Timeout is persisted visibly and cannot become a success state.
    prepared2 = _prepare_e2e(client, monkeypatch, approve=True)
    job2 = prepared2["job_id"]
    spawns.clear()
    first2 = client.post(
        f"/api/workspaces/jobs/{job2}/start",
        json={"expected_review_binding_digest": prepared2["digest"]},
        headers={"Idempotency-Key": "timeout-key"},
    )
    assert first2.status_code == 200, first2.text
    run2 = first2.json()["run_id"]
    journal.append_event(
        job2,
        "error",
        {"code": "s1_service_timeout", "correlation_id": "repair", "retry": {"kind": "manual"}},
        source="runner",
        run_id=run2,
    )
    journal.append_event(
        job2,
        "command",
        {
            "command_id": "s1-service-1",
            "label_code": "jobs",
            "display_cwd": "artifacts",
            "phase": "output",
            "text": "timeout after 900s\n",
            "truncated": False,
        },
        source="runner",
        run_id=run2,
    )
    journal.append_event(
        job2,
        "run_end",
        {
            "execution": "failed",
            "duration_ms": 900000,
            "steps_taken": 1,
            "files_changed": 0,
            "ai": {"calls": None, "tokens": None, "cost_usd": None},
            "evaluation_id": None,
        },
        source="runner",
        run_id=run2,
    )
    timeout_view = _workspace(client, job2)
    assert timeout_view["execution"]["status"] == "failed"
    assert timeout_view["execution"]["terminal"] is True
    assert timeout_view["execution"]["timed_out"] is True
    assert timeout_view["execution"]["reason_code"] == "s1_service_timeout"
    assert views_lifecycle(timeout_view) == "failed"
    ev = timeout_view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["status"] != "verified"
    assert ev["candidate"]["available"] is False
    assert "s1_service_timeout" in ev["claim"]["reason_codes"]
    cancel_timeout = client.post(f"/api/workspaces/jobs/{job2}/cancel", json={"run_id": run2})
    assert cancel_timeout.status_code == 409
    assert cancel_timeout.json()["detail"]["code"] == "invalid_transition"


def test_concurrent_start_dispatches_one_runner(monkeypatch) -> None:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        prepared = _prepare_e2e(test_client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    digest = prepared["digest"]
    spawns: list[int] = []

    class FakeProcess:
        pid = os.getpid()

    def fake_popen(command):
        spawns.append(1)
        time.sleep(0.05)
        return FakeProcess()

    monkeypatch.setattr(workspaces, "_spawn_runner", fake_popen)

    def attempt(key: str):
        try:
            return workspaces.start(
                job_id,
                tasks.get(job_id),
                {"expected_review_binding_digest": digest},
                key,
            )
        except workspaces.WorkspaceError as error:
            return {"error_status": error.status, "error_code": error.code}

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ["parallel-a", "parallel-b"]))
    successes = [row for row in results if "run_id" in row]
    failures = [row for row in results if "error_code" in row]
    assert len(successes) == 1, results
    assert len(failures) == 1, results
    assert failures[0]["error_status"] == 409
    assert len(spawns) == 1
    stored = tasks.get(job_id)
    assert stored["execution"]["run_id"] == successes[0]["run_id"]


# ---------------------------------------------------------------------------
# Real GUI run, CLI parity, evidence rendering, UI and boundaries
# ---------------------------------------------------------------------------


def test_real_gui_start_persists_unverified_result_and_matches_cli_parity(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    digest = prepared["digest"]
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "real-run-key"},
    )
    assert start.status_code == 200, start.text
    run_id = start.json()["run_id"]
    assert start.json()["execution"]["pid"]
    view = _wait_terminal(client, job_id)
    assert view["execution"]["run_id"] == run_id
    assert view["execution"]["status"] == "completed"
    assert view["execution"]["terminal"] is True
    assert views_lifecycle(view) == "completed"
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["status"] != "verified"
    assert ev["claim"]["persisted_status"] == "unverified"
    assert ev["claim"]["verified_scope"] is None
    assert "behaviour_missing" in ev["claim"]["reason_codes"]
    assert ev["verification"]["proofs"]["behaviour"]["status"] == "not_run"
    assert ev["verification"]["proofs"]["compliance"]["status"] == "passed"
    assert ev["verification"]["oracle_profile"] is None
    assert ev["oracle"]["state"] == "not_run"
    assert ev["attestation"]["available"] is False
    assert ev["attestation"]["attestation_level"] == "not_available"
    assert "No production GuestBackend attestation" in ev["attestation"]["note"]
    assert ev["proofs"]["behaviour"]["reasons"] == ["guest_backend_unavailable"]
    assert ev["proofs"]["compliance"]["record_available"] is True
    assert ev["proofs"]["compliance"]["record"]["schema_version"] == ("ContractComplianceRecordV1")
    patch = view["patch_review"]
    assert patch["candidate"]["available"] is True
    result_path = ROOT / "var" / "artifacts" / job_id / "s1-execution-result.json"
    assert result_path.is_file()
    result = json.loads(result_path.read_text(encoding="utf-8"))
    assert result["schema_version"] == "S1ExecutionResultV1"
    assert result["claim_status"] == "unverified"
    assert result["proofs"]["behaviour"]["status"] == "not_run"
    assert result["proofs"]["compliance"]["status"] == "passed"
    assert ev["provenance"]["result_persisted"] is True
    assert ev["provenance"]["outcome_v2_persisted"] is False
    assert ev["provenance"]["result_sha256"] == hashlib.sha256(result_path.read_bytes()).hexdigest()
    assert patch["candidate"]["sha256"] == result["bindings"]["candidate_sha256"]
    assert patch["manifest"]["available"] is True
    assert patch["manifest"]["sha256"] == result["bindings"]["edit_manifest_sha256"]
    assert patch["diff"]["available"] is True
    assert patch["diff"]["changed_ranges"]
    assert patch["candidate_proofs"] == {
        "behaviour": "not_run",
        "compliance": "passed",
        "backend_specific": "not_run",
    }
    # The same public Jobs CLI on the same frozen job emits the same claim/proofs/bindings.
    payload = {
        "root": str(ROOT),
        "job": prepared["job"],
        "strategy_artifact": prepared["descriptor"],
    }
    proc = subprocess.run(
        [sys.executable, "-m", "pipeline.jobs", "execute-s1"],
        cwd=ROOT,
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_result = json.loads(proc.stdout)
    for key in (
        "schema_version",
        "job_id",
        "intake_mode",
        "input_context_sha256",
        "bindings",
        "proofs",
        "claim_status",
        "verdict_reason_codes",
    ):
        assert cli_result[key] == result[key], key
    assert cli_result["claim_status"] == "unverified"
    # Persisted candidate/manifest evidence exists at the content-addressed refs.
    for sha_key in (
        "candidate_sha256",
        "edit_manifest_sha256",
        "compliance_record_sha256",
        "behaviour_proof_sha256",
    ):
        sha = result["bindings"][sha_key]
        assert sha and (ROOT / "var" / "artifacts" / "sha256" / sha).is_file()


def _write_matching_bundle(document: dict, bindings: dict, job_id: str) -> None:
    claim = document.get("claim") if isinstance(document.get("claim"), dict) else {}
    scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
    bundle = json.loads(
        (EXAMPLES / "RepairVerificationEvidenceBundleV1-example.json").read_text(encoding="utf-8")
    )
    bundle["job_id"] = document["job"]["job_id"]
    bundle["intake_mode"] = document["job"]["intake_mode"]
    bundle["request_fingerprint"] = document["job"]["request_fingerprint"]
    bundle["artifact_kind"] = document.get("artifact_kind")
    bundle["verification_label"] = claim.get("verification_label")
    bundle["verified_scope"] = copy.deepcopy(claim.get("verified_scope"))
    for key, value in bindings.items():
        if key in bundle["bindings"]:
            bundle["bindings"][key] = value
    oracle = scope.get("oracle_profile") if isinstance(scope.get("oracle_profile"), dict) else {}
    bundle["bindings"]["oracle_profile_id"] = oracle.get(
        "profile_id", bundle["bindings"].get("oracle_profile_id")
    )
    bundle["bindings"]["oracle_profile_version"] = oracle.get(
        "profile_version", bundle["bindings"].get("oracle_profile_version")
    )
    bundle["bindings"]["verifier_verdict_sha256"] = claim.get("verdict_record_sha256")
    if document.get("artifact_kind") == "binary_repair" and not isinstance(
        bundle["bindings"].get("candidate_sha256"), str
    ):
        bundle["bindings"]["candidate_sha256"] = "0" * 64
    bindings["verification_evidence_bundle_sha256"] = osem.verification_evidence_bundle_sha256(
        bundle
    )
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "verification-evidence-bundle.json").write_text(
        json.dumps(bundle, indent=2) + "\n", encoding="utf-8"
    )


def _write_legacy_s1_source(document: dict, bindings: dict, job_id: str) -> None:
    job = document["job"]
    source = {
        "schema_version": "S1ExecutionResultV1",
        "job_id": job["job_id"],
        "intake_mode": job["intake_mode"],
        "input_context_sha256": "1" * 64,
        "bindings": {
            "binary_sha256": bindings["binary_sha256"],
            "case_set_sha256": bindings["case_set_sha256"],
            "contract_sha256": bindings["contract_sha256"],
            "strategy_sha256": bindings["strategy_sha256"],
            "candidate_sha256": bindings["candidate_sha256"],
            "edit_manifest_sha256": bindings["edit_manifest_sha256"],
            "compliance_record_sha256": "2" * 64,
            "behaviour_proof_sha256": bindings["behaviour_proof_sha256"],
        },
        "execution": {
            "backend": "github-linux",
            "status": "completed",
            "started_at": "2026-12-18T00:00:00Z",
        },
        "proofs": {
            "behaviour": {"status": "passed"},
            "compliance": {"status": "passed", "checker": "test-checker"},
        },
        "claim_status": "verified",
        "verdict_reason_codes": ["both_proofs_passed"],
    }
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "s1-execution-result.json").write_text(
        json.dumps(source, sort_keys=True), encoding="utf-8"
    )
    document["mapped_from"] = {
        "source_schema": "S1ExecutionResultV1",
        "source_sha256": osem.domain_sha256_for("S1ExecutionResultV1", source),
        "source_status": "verified",
    }


def _ensure_verified_outcome_cas(document: dict, *, current_capability: bool = False) -> dict:
    """Attach real candidate/manifest CAS objects to a verified example outcome."""
    if (
        not isinstance(document, dict)
        or document.get("schema_version") != "RepairJobOutcomeV2"
        or document.get("artifact_kind") not in ("binary_repair", "runtime_mitigation")
    ):
        return document
    claim = document.get("claim") if isinstance(document.get("claim"), dict) else {}
    if claim.get("status") != "verified":
        return document
    bindings = document.get("bindings")
    if not isinstance(bindings, dict):
        return document
    job_id = str((document.get("job") or {}).get("job_id") or "fixture")
    cas_dir = ROOT / "var" / "artifacts" / "sha256"
    cas_dir.mkdir(parents=True, exist_ok=True)
    if document.get("artifact_kind") == "runtime_mitigation":
        mitigation = ("mitigation-fixture:" + job_id).encode()
        mitigation_sha = hashlib.sha256(mitigation).hexdigest()
        path = cas_dir / mitigation_sha
        if not path.is_file():
            path.write_bytes(mitigation)
        bindings["mitigation_artifact_sha256"] = mitigation_sha
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        cap_sha = hashlib.sha256(("capability-fixture:" + job_id).encode()).hexdigest()
        scope["capability_profile"] = {
            "capability_id": "cap-test-legacy",
            "version": "1",
            "sha256": cap_sha,
        }
        bindings["capability_profile_sha256"] = cap_sha
        _write_matching_bundle(document, bindings, job_id)
        return document
    candidate = ("candidate-fixture:" + job_id).encode()
    candidate_sha = hashlib.sha256(candidate).hexdigest()
    manifest = json.loads(
        (
            ROOT
            / "benchmark/protocol/smoke/manifest/cases/heap-overflow-01"
            / "artifacts"
            / "edit-manifest.json"
        ).read_text(encoding="utf-8")
    )
    manifest["preview"]["candidate_sha256_if_applied"] = candidate_sha
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    for digest, data in ((candidate_sha, candidate), (manifest_sha, manifest_bytes)):
        path = cas_dir / digest
        if not path.is_file():
            path.write_bytes(data)
    bindings["candidate_sha256"] = candidate_sha
    bindings["edit_manifest_sha256"] = manifest_sha
    if current_capability:
        scope = claim.get("verified_scope") if isinstance(claim.get("verified_scope"), dict) else {}
        cap_sha = hashlib.sha256(("capability-fixture:" + job_id).encode()).hexdigest()
        scope["capability_profile"] = {
            "capability_id": "cap-test",
            "version": "1",
            "sha256": cap_sha,
        }
        bindings["capability_profile_sha256"] = cap_sha
    if document.get("mapped_from") is not None:
        _write_legacy_s1_source(document, bindings, job_id)
    _write_matching_bundle(document, bindings, job_id)
    return document


def _persisted_job_binary_sha256(job_id: str) -> str | None:
    path = ROOT / "var" / "tasks" / (job_id + ".json")
    try:
        task = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    job = task.get("repair_job") if isinstance(task, dict) else None
    if not isinstance(job, dict):
        return None
    binary = job.get("binary") if isinstance(job.get("binary"), dict) else {}
    sha = binary.get("sha256")
    return sha if isinstance(sha, str) and len(sha) == 64 else None


def _outcome(
    name: str, job_id: str, *, mutate=None, current_capability: bool = False
) -> dict:
    document = json.loads((EXAMPLES / name).read_text(encoding="utf-8"))
    document["job"]["job_id"] = job_id
    bindings = document.get("bindings") if isinstance(document.get("bindings"), dict) else {}
    binary_sha = _persisted_job_binary_sha256(job_id)
    if binary_sha is not None:
        bindings["binary_sha256"] = binary_sha
    if mutate is not None:
        mutate(document)
    return _ensure_verified_outcome_cas(document, current_capability=current_capability)


def test_persisted_outcome_states_render_honestly(client: TestClient) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]

    def write(name: str, document: dict) -> None:
        _write_task_artifact(job_id, name, document)

    # Verified OutcomeV2 with matching label/scope renders with scope + limitations.
    outcome = _outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, current_capability=True
    )
    write("outcome-v2.json", outcome)
    view = _workspace(client, job_id)
    ev = view["evidence_release"]
    claim = ev["claim"]
    assert claim["status"] == "verified"
    assert claim["state"] == "VERIFIED"
    assert claim["verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert claim["verified_scope"]["scope_label"] == "VERIFIED within declared scope"
    assert claim["persisted_verification_label"] == "BINARY_REPAIR_VERIFIED"
    assert claim["persisted_verified_scope"]["scope_label"] == "VERIFIED within declared scope"
    assert claim["verified_scope"]["artifact_kind"] == "binary_repair"
    assert claim["verified_scope"]["not_checked"]
    assert claim["verified_scope"]["excluded_criteria"] == [
        "stated_criteria.expected_invalid_stderr"
    ]
    assert claim["verified_scope"]["limitations"] == [
        "Oracle profile OracleExitV1 checks exit_code, signal, timeout; not checked: "
        "stdout_bytes, stderr_bytes, file_outputs, side_effects, differential.",
        "Human-approved excluded criteria: stated_criteria.expected_invalid_stderr",
    ]
    assert ev["artifact_kind"] == "binary_repair"
    assert ev["oracle"]["state"] == "valid"
    assert ev["oracle"]["profile_id"] == "OracleExitV1"
    assert ev["oracle"]["profile_version"] == 1
    assert ev["oracle"]["required_checks"] == ["exit_code", "signal", "timeout"]
    assert ev["oracle"]["not_checked"] == [
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
        "differential",
    ]
    assert ev["verification"]["status"] == "passed"
    assert ev["proofs"]["behaviour"]["status"] == "passed"
    assert ev["proofs"]["compliance"]["status"] == "passed"
    assert ev["failure_attribution"]["state"] == "VERIFIED"
    # The verified fixture attaches a matching EvidenceBundle (required by the
    # read-only integrity check); the separate release envelope is still absent.
    assert ev["evidence_bundle"]["available"] is True
    assert ev["release_envelope"]["available"] is False
    assert ev["release"]["status"] == "not_requested"

    # Persisted bundles are displayed separately from claim and never override it.
    bundle = json.loads(
        (ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json").read_text(
            encoding="utf-8"
        )
    )
    release = json.loads(
        (EXAMPLES / "RepairReleaseEnvelopeV1-staged-example.json").read_text(encoding="utf-8")
    )
    release["job_id"] = job_id
    write("verification-evidence-bundle.json", bundle)
    write("release-envelope.json", release)
    ev_bundle = _workspace(client, job_id)["evidence_release"]
    assert ev_bundle["claim"]["status"] == "verified"
    assert ev_bundle["evidence_bundle"]["available"] is True
    assert ev_bundle["evidence_bundle"]["record"]["schema_version"] == (
        "RepairVerificationEvidenceBundleV1"
    )
    assert ev_bundle["release_envelope"]["available"] is True
    assert ev_bundle["release_envelope"]["record"]["schema_version"] == ("RepairReleaseEnvelopeV1")
    assert ev_bundle["release_envelope"]["record"]["release_status"] == "staged"

    # Invalid oracle => needs_requirements + ORACLE_INVALID, never rejected/verified.
    for name in ("outcome-v2.json", "verification-evidence-bundle.json", "release-envelope.json"):
        (ROOT / "var" / "artifacts" / job_id / name).unlink(missing_ok=True)
    write(
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-needs-requirements-example.json", job_id),
    )
    ev_oracle = _workspace(client, job_id)["evidence_release"]
    assert ev_oracle["claim"]["status"] == "needs_requirements"
    assert ev_oracle["failure_attribution"]["state"] == "NEEDS_REQUIREMENTS"
    assert ev_oracle["failure_attribution"]["oracle_invalid"] is True
    assert ev_oracle["failure_attribution"]["oracle_label"] == "ORACLE_INVALID"
    assert ev_oracle["oracle"]["state"] == "ORACLE_INVALID"
    assert ev_oracle["oracle"]["oracle_invalid"] is True
    assert ev_oracle["claim"]["verified_scope"] is None

    # Rejected requires a failed required proof under a valid oracle.
    write(
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-rejected-example.json", job_id),
    )
    ev_rejected = _workspace(client, job_id)["evidence_release"]
    assert ev_rejected["claim"]["status"] == "rejected"
    assert ev_rejected["failure_attribution"]["state"] == "REJECTED"
    assert ev_rejected["verification"]["status"] == "failed"
    assert ev_rejected["oracle"]["state"] == "valid"
    assert ev_rejected["proofs"]["behaviour"]["status"] == "failed"

    # Forged rejected claim (no failed bound proof) fails closed to uncertain.
    def forge_rejected(doc: dict) -> None:
        doc["verification"]["proofs"]["behaviour"]["status"] = "not_run"
        doc["verification"]["proofs"]["compliance"]["status"] = "not_run"
        doc["verification"]["status"] = "not_run"

    write(
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-rejected-example.json", job_id, mutate=forge_rejected),
    )
    ev_forged = _workspace(client, job_id)["evidence_release"]
    assert ev_forged["claim"]["status"] == "uncertain"
    assert ev_forged["failure_attribution"]["state"] == "UNCERTAIN"
    assert "rejected_requires_valid_failed_proof" in ev_forged["claim"]["integrity"]["issues"]

    # Forged verified claim (missing label/scope) fails closed to unverified.
    def forge_verified(doc: dict) -> None:
        doc["claim"]["verified_scope"] = None
        doc["claim"]["verification_label"] = None

    write(
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-verified-example.json", job_id, mutate=forge_verified),
    )
    ev_forged_v = _workspace(client, job_id)["evidence_release"]
    assert ev_forged_v["claim"]["status"] == "unverified"
    assert ev_forged_v["claim"]["persisted_status"] == "verified"
    assert ev_forged_v["failure_attribution"]["state"] == "UNVERIFIED"
    assert "verified_claim_incomplete" in ev_forged_v["claim"]["integrity"]["issues"]
    assert ev_forged_v["claim"]["verified_scope"] is None

    # Unsupported and unverified outcomes are first-class.
    write("outcome-v2.json", _outcome("RepairJobOutcomeV2-unsupported-example.json", job_id))
    ev_unsupported = _workspace(client, job_id)["evidence_release"]
    assert ev_unsupported["claim"]["status"] == "unsupported"
    assert ev_unsupported["failure_attribution"]["state"] == "UNSUPPORTED"
    write("outcome-v2.json", _outcome("RepairJobOutcomeV2-unverified-example.json", job_id))
    ev_unverified = _workspace(client, job_id)["evidence_release"]
    assert ev_unverified["claim"]["status"] == "unverified"
    assert ev_unverified["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev_unverified["claim"]["verified_scope"] is None


def test_s1_result_verified_alone_is_not_rendered_as_verified(client: TestClient) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    result = json.loads(
        (EXAMPLES / "S1ExecutionResultV1-verified.json").read_text(encoding="utf-8")
    )
    result["job_id"] = job_id
    _write_task_artifact(job_id, "s1-execution-result.json", result)
    view = _workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["persisted_status"] == "verified"
    assert ev["claim"]["status"] == "unverified"
    assert ev["claim"]["verification_label"] is None
    assert ev["claim"]["verified_scope"] is None
    assert "verification_evidence_bundle_missing" in ev["claim"]["reason_codes"]
    assert "verified_scope_missing" in ev["claim"]["reason_codes"]
    assert ev["failure_attribution"]["state"] == "UNVERIFIED"
    assert ev["oracle"]["profile_id"] is None
    assert ev["oracle"]["state"] == "not_run"
    assert ev["evidence_bundle"]["available"] is False

    unverified = json.loads(
        (EXAMPLES / "S1ExecutionResultV1-unverified.json").read_text(encoding="utf-8")
    )
    unverified["job_id"] = job_id
    _write_task_artifact(job_id, "s1-execution-result.json", unverified)
    ev2 = _workspace(client, job_id)["evidence_release"]
    assert ev2["claim"]["status"] == "unverified"
    assert ev2["proofs"]["behaviour"]["status"] == "not_run"
    assert ev2["proofs"]["compliance"]["status"] == "not_run"
    assert ev2["oracle"]["state"] == "not_run"


def test_legacy_g4_demo_route_stays_separate(client: TestClient) -> None:
    fixture = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
    response = client.post(
        "/api/tasks/upload",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": _b64(fixture.read_bytes()),
            "defect": "overflow",
            "case_files": [
                {
                    "name": "regression.json",
                    "content_base64": _b64(json.dumps({"valid": ["", "A"]}).encode()),
                },
                {
                    "name": "poc.json",
                    "content_base64": _b64(json.dumps({"invalid": ["A" * 64]}).encode()),
                },
            ],
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    job_id = body["job_id"]
    assert body["task"]["intake_mode"] == "legacy_fixture_demo"
    legacy = client.get(f"/api/workspaces/jobs/{job_id}")
    assert legacy.status_code == 409
    assert legacy.json()["detail"]["code"] == "legacy_demo_route_separate"
    listing = client.get("/api/workspaces/jobs").json()
    assert all(row["job_id"] != job_id for row in listing["jobs"])
    assert client.get(f"/api/tasks/{job_id}").status_code == 200
    assert client.get(f"/api/tasks/{job_id}/g4").status_code == 200
    # Old general routes stay closed on the G4 route (WS2a compatibility).
    general = _upload(client, _static_binding_payload())
    gid = general["job_id"]
    digest = general["task"]["review_binding_digest"]
    old_start = client.post(
        f"/api/tasks/{gid}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "old-route"},
    )
    assert old_start.status_code == 409
    assert old_start.json()["detail"]["code"] == "execution_not_wired"


def test_h11_journal_ordering_and_invalid_journal_fail_closed(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    spawns: list[int] = []

    class FakeProcess:
        pid = os.getpid()

    monkeypatch.setattr(
        workspaces,
        "_spawn_runner",
        lambda command: (spawns.append(1), FakeProcess())[1],
    )
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": prepared["digest"]},
        headers={"Idempotency-Key": "journal-key"},
    )
    assert start.status_code == 200, start.text
    records = journal.read_records(job_id)
    assert [row["seq"] for row in records] == list(range(1, len(records) + 1))
    kinds = [row["payload"].get("kind") for row in records if row["type"] == "user_response"]
    assert kinds == [
        "strategy_authoring",
        "general_s1_approval",
        "general_s1_execution_requested",
    ]
    view = _workspace(client, job_id)
    timeline = view["job_workspace"]["timeline"]
    assert [row["seq"] for row in timeline] == [row["seq"] for row in records]
    assert all(
        timeline[index]["ts"] <= timeline[index + 1]["ts"] for index in range(len(timeline) - 1)
    )
    path = journal.journal_path(job_id)
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not-json}\n")
    broken = client.get(f"/api/workspaces/jobs/{job_id}")
    assert broken.status_code == 409
    assert broken.json()["detail"]["code"] == "journal_invalid"


def test_workspace_api_requires_session_and_csrf() -> None:
    with TestClient(app) as anonymous:
        assert anonymous.get("/api/workspaces/jobs").status_code == 401
        assert anonymous.get("/api/workspaces/jobs/tsk_0123456789abcdef").status_code == 401
    with TestClient(app) as session_only:
        session = session_only.get("/api/session")
        assert session.status_code == 200
        # Missing CSRF header on mutating routes.
        for method, path in (
            ("put", "/api/workspaces/jobs/tsk_0123456789abcdef/authoring-request"),
            ("post", "/api/workspaces/jobs/tsk_0123456789abcdef/authoring"),
            ("post", "/api/workspaces/jobs/tsk_0123456789abcdef/approve"),
            ("post", "/api/workspaces/jobs/tsk_0123456789abcdef/start"),
            ("post", "/api/workspaces/jobs/tsk_0123456789abcdef/cancel"),
        ):
            response = getattr(session_only, method)(path, json={})
            assert response.status_code == 403, (path, response.text)
            assert response.json()["detail"]["code"] == "request_forbidden"


def test_workspaces_module_never_imports_forbidden_pipeline_modules() -> None:
    code = "\n".join(
        [
            "import sys",
            "import app.workspaces",
            "loaded = sorted(name for name in sys.modules if (",
            "    name == 'pipeline' or name.startswith('pipeline.')",
            "    or name == 'app.backend'))",
            "print('|'.join(loaded))",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == ""


def test_workspaces_ui_page_and_assets(client: TestClient) -> None:
    page = client.get("/workspaces")
    assert page.status_code == 200
    html = page.text
    assert '<base href="/ui/">' in html
    assert "workspaces/workspaces.css" in html
    assert "workspaces/workspaces.mjs" in html
    for asset in ("workspaces/workspaces.css", "workspaces/workspaces.mjs"):
        response = client.get("/ui/" + asset)
        assert response.status_code == 200, asset
    script = client.get("/ui/workspaces/workspaces.mjs").text
    for marker in (
        "Job Workspace",
        "Binary & Finding",
        "Patch Review",
        "Evidence & Release",
        "not_run",
        "unverified",
        "unsupported",
        "needs_requirements",
        "ORACLE_INVALID",
        "REJECTED",
        "UNVERIFIED",
        "VERIFIED within declared scope",
        "BINARY_REPAIR_VERIFIED",
        "RepairVerificationEvidenceBundleV1",
        "RepairReleaseEnvelopeV1",
        "canStart",
        "canApprove",
        "disabled",
    ):
        assert marker in script, marker
    assert "innerHTML" not in script
    # Rollback / release envelope concepts are separate; #286 unavailability is explicit.
    assert "tooling" in json.dumps(
        _workspace(client, _upload(client, _general_payload())["job_id"])
    )


def test_no_strategy_and_wrong_descriptor_variants_are_rejected(
    client: TestClient, monkeypatch
) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    job = body["repair_job"]
    request = _authoring_request(job)
    approve_missing = client.post(
        f"/api/workspaces/jobs/{job_id}/approve",
        json={"expected_review_binding_digest": "0" * 64, "approver": "human:a"},
    )
    assert approve_missing.status_code == 409
    assert approve_missing.json()["detail"]["code"] == "strategy_required"
    start_missing = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": "0" * 64},
        headers={"Idempotency-Key": "no-strategy"},
    )
    assert start_missing.status_code == 409
    assert start_missing.json()["detail"]["code"] == "strategy_required"
    saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
    assert saved.status_code == 200

    def variant_mutator(kind: str):
        def mutate(result):
            forged = json.loads(json.dumps(result))
            descriptor = forged["strategy_artifact"]
            if kind == "schema":
                descriptor["schema"] = "StrategyArtifactV2"
            elif kind == "ref":
                descriptor["artifact_ref"] = "var/artifacts/sha256/" + "0" * 64
            elif kind == "size":
                descriptor["size"] = int(descriptor["size"]) + 1
            elif kind == "sha":
                descriptor["sha256"] = "0" * 64
                descriptor["artifact_ref"] = "var/artifacts/sha256/" + "0" * 64
            return forged

        return mutate

    for kind in ("schema", "ref", "size", "sha"):
        _install_authoring_double(monkeypatch, mutate_result=variant_mutator(kind))
        response = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
        assert response.status_code == 502, (kind, response.text)
        assert response.json()["detail"]["code"] == "authoring_result_invalid", kind
        stored = tasks.get(job_id)
        assert "strategy_artifact" not in stored, kind
    view = _workspace(client, job_id)
    assert view["patch_review"]["strategy"]["status"] == "none"
    assert view["patch_review"]["review"]["approved"] is False
    assert view["patch_review"]["start"]["can_start"] is False


def test_cross_job_approval_replay_is_rejected(client: TestClient, monkeypatch) -> None:
    task_a = _prepare_e2e(client, monkeypatch, approve=True)
    task_b = _prepare_e2e(client, monkeypatch, approve=True)
    stored_b = tasks.get(task_b["job_id"])
    stored_a = tasks.get(task_a["job_id"])
    stored_a["strategy_artifact"] = stored_b["strategy_artifact"]
    stored_a["approval"] = stored_b["approval"]
    stored_a["review_binding_digest"] = stored_b["review_binding_digest"]
    stored_a["workspace_binding"] = stored_b["workspace_binding"]
    tasks.update(stored_a)
    view = _workspace(client, task_a["job_id"])
    assert view["patch_review"]["review"]["approved"] is False
    assert view["patch_review"]["review"]["status"] == "stale_approval"
    assert view["patch_review"]["review"]["approval_errors"]
    assert view["patch_review"]["start"]["can_start"] is False
    stored = tasks.get(task_a["job_id"])
    assert stored["approval"]["approved"] is False
    assert stored["approval"]["revoked"] is True
    start = client.post(
        f"/api/workspaces/jobs/{task_a['job_id']}/start",
        json={"expected_review_binding_digest": task_b["digest"]},
        headers={"Idempotency-Key": "replayed-approval"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "stale_approval"


def test_changed_case_artifact_clears_approval_fail_closed(client: TestClient, monkeypatch) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    case_ref = prepared["job"]["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    case_path = ROOT / case_ref
    original = case_path.read_bytes()
    try:
        case_path.write_bytes(original + b"tampered")
        response = client.get(f"/api/workspaces/jobs/{job_id}")
        assert response.status_code == 409
        assert response.json()["detail"]["code"] == "artifact_integrity_mismatch"
        assert any(
            "case " in item for item in tasks.get(job_id)["approval"].get("revoked_reason", [])
        )
        stored = tasks.get(job_id)
        assert stored["approval"]["approved"] is False
        assert stored["approval"]["revoked"] is True
    finally:
        case_path.write_bytes(original)
    after = _workspace(client, job_id)
    assert after["patch_review"]["review"]["approved"] is False
    assert after["patch_review"]["start"]["can_start"] is False
    start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": prepared["digest"]},
        headers={"Idempotency-Key": "case-tamper-restore"},
    )
    assert start.status_code == 409
    assert start.json()["detail"]["code"] == "stale_approval"


def test_verified_outcome_shows_bindings_capability_and_separate_release(
    client: TestClient,
) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    outcome = _outcome(
        "RepairJobOutcomeV2-verified-example.json", job_id, current_capability=True
    )
    bundle = json.loads(
        (ROOT / "var" / "artifacts" / job_id / "verification-evidence-bundle.json").read_text(
            encoding="utf-8"
        )
    )
    bundle_sha = outcome["bindings"]["verification_evidence_bundle_sha256"]
    release = json.loads(
        (EXAMPLES / "RepairReleaseEnvelopeV1-staged-example.json").read_text(encoding="utf-8")
    )
    release["job_id"] = job_id
    release["verification_evidence_bundle_sha256"] = bundle_sha
    _write_task_artifact(job_id, "outcome-v2.json", outcome)
    _write_task_artifact(job_id, "verification-evidence-bundle.json", bundle)
    _write_task_artifact(job_id, "release-envelope.json", release)
    view = _workspace(client, job_id)
    ev = view["evidence_release"]
    assert ev["claim"]["status"] == "verified"
    assert ev["bindings"] == outcome["bindings"]
    capability = outcome["claim"]["verified_scope"]["capability_profile"]
    assert ev["capability"]["available"] is True
    assert ev["capability"]["errors"] == []
    assert ev["capability"]["capability_id"] == "cap-test"
    assert ev["capability"]["version"] == "1"
    assert ev["capability"]["profile_sha256"] == capability["sha256"]
    assert ev["capability"]["capability_profile_sha256"] == capability["sha256"]
    assert ev["capability"]["note"] is None
    persisted_scope = outcome["claim"]["verified_scope"]
    assert ev["verified_scope"]["scope_label"] == "VERIFIED within declared scope"
    assert ev["verified_scope"]["artifact_kind"] == persisted_scope["artifact_kind"]
    assert ev["verified_scope"]["not_checked"] == persisted_scope["not_checked"]
    assert ev["verified_scope"]["excluded_criteria"] == persisted_scope["excluded_criteria"]
    assert ev["verified_scope"]["limitations"] == persisted_scope["limitations"]
    assert "Oracle profile OracleExitV1" in " ".join(ev["verified_scope"]["limitations"])
    assert ev["claim"]["persisted_verified_scope"] == persisted_scope
    assert ev["limitations"]
    assert ev["not_checked"]
    assert ev["excluded_criteria"] == ["stated_criteria.expected_invalid_stderr"]
    assert ev["evidence_bundle"]["available"] is True
    assert ev["evidence_bundle"]["record"]["schema_version"] == (
        "RepairVerificationEvidenceBundleV1"
    )
    assert "release_status" not in ev["evidence_bundle"]["record"]
    assert "human_approval" not in ev["evidence_bundle"]["record"]
    assert ev["release_envelope"]["available"] is True
    assert ev["release_envelope"]["record"]["schema_version"] == "RepairReleaseEnvelopeV1"
    assert ev["release_envelope"]["record"]["rollback"]["reference"] == (
        "rollback-plan:restore-prior-package"
    )
    assert (
        ev["release_envelope"]["record"]["verification_evidence_bundle_sha256"]
        == (outcome["bindings"]["verification_evidence_bundle_sha256"])
    )
    assert ev["release"]["status"] == "not_requested"
    assert ev["claim"]["status"] == "verified"


def test_capability_binding_projection_and_fail_closed(client: TestClient) -> None:
    """#355: GUI reads persisted capability id/version/sha and fails closed on mismatch."""
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    outcome = _outcome("RepairJobOutcomeV2-verified-example.json", job_id)
    profile_sha = "c" * 64
    capability_profile = {
        "capability_id": "cap-elf64-x86-64-zero-cave",
        "version": "1",
        "sha256": profile_sha,
    }
    outcome["claim"]["verified_scope"]["capability_profile"] = capability_profile
    outcome["bindings"]["capability_profile_sha256"] = profile_sha
    _write_task_artifact(job_id, "outcome-v2.json", outcome)
    view = _workspace(client, job_id)
    for capability in (
        view["binary_finding"]["capability"],
        view["evidence_release"]["capability"],
    ):
        assert capability["available"] is True
        assert capability["capability_id"] == capability_profile["capability_id"]
        assert capability["version"] == "1"
        assert capability["capability_profile_sha256"] == profile_sha
        assert capability["profile_sha256"] == profile_sha
        assert capability["errors"] == []
        assert capability["note"] is None
        assert capability["capability_profile"] == capability_profile

    outcome["bindings"]["capability_profile_sha256"] = "d" * 64
    _write_task_artifact(job_id, "outcome-v2.json", outcome)
    mismatched = _workspace(client, job_id)["evidence_release"]["capability"]
    assert mismatched["available"] is False
    assert "capability_profile_binding_mismatch" in mismatched["errors"]
    assert mismatched["capability_id"] == capability_profile["capability_id"]
    assert mismatched["capability_profile_sha256"] == "d" * 64

    outcome["claim"]["verified_scope"]["capability_profile"] = None
    _write_task_artifact(job_id, "outcome-v2.json", outcome)
    missing = _workspace(client, job_id)["binary_finding"]["capability"]
    assert missing["available"] is False
    assert missing["errors"] == ["capability_profile_missing"]
    assert missing["capability_id"] is None
    assert "CapabilityProfileV1 binding is missing or invalid" in missing["note"]


def test_reauthoring_changes_strategy_and_clears_old_approval(
    client: TestClient, monkeypatch
) -> None:
    prepared = _prepare_e2e(client, monkeypatch, approve=True)
    job_id = prepared["job_id"]
    old_digest = prepared["digest"]

    def run_author(request_path: Path, result_path: Path):
        request = json.loads(Path(request_path).read_text(encoding="utf-8"))

        def mutate(artifact, payload):
            artifact["strategy_id"] = "synthetic-strategy-v2"
            artifact["strategy_version"] = "2"

        result = sa.author_strategy(
            request,
            root=ROOT,
            transport=AUTHORING_FIXTURES.make_transport(mutate=mutate),
        )
        result_path.write_text(json.dumps(result), encoding="utf-8")
        code = 0 if result.get("status") == "authored" else 3
        return subprocess.CompletedProcess(["author"], code, json.dumps(result), "")

    monkeypatch.setattr(workspaces, "_run_authoring_author", run_author)
    response = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["authored"] is True
    assert data["strategy_artifact"]["sha256"] != prepared["descriptor"]["sha256"]
    view = _workspace(client, job_id)
    assert view["patch_review"]["review"]["approved"] is False
    assert view["patch_review"]["review"]["status"] == "pending_review"
    assert (
        view["patch_review"]["review"]["approval_binding_digest"] == data["review_binding_digest"]
    )
    assert view["patch_review"]["review"]["approval_binding_digest"] != old_digest
    assert view["patch_review"]["start"]["can_start"] is False
    stored = tasks.get(job_id)
    assert stored["approval"]["approved"] is False
    assert stored["strategy_artifact"]["sha256"] != prepared["descriptor"]["sha256"]
    old_start = client.post(
        f"/api/workspaces/jobs/{job_id}/start",
        json={"expected_review_binding_digest": old_digest},
        headers={"Idempotency-Key": "old-approval-after-reauthor"},
    )
    assert old_start.status_code == 409
    assert old_start.json()["detail"]["code"] in {"approval_required", "stale_approval"}


def test_legacy_mapped_outcome_and_other_claims_render_truthfully(
    client: TestClient,
) -> None:
    body = _upload(client, _general_payload())
    job_id = body["job_id"]
    _write_task_artifact(
        job_id,
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-runtime-mitigation-example.json", job_id),
    )
    ev = _workspace(client, job_id)["evidence_release"]
    assert ev["artifact_kind"] == "runtime_mitigation"
    assert ev["claim"]["status"] == "verified"
    assert ev["claim"]["verification_label"] == "MITIGATION_VERIFIED"
    assert ev["claim"]["verified_scope"]["artifact_kind"] == "runtime_mitigation"
    assert ev["failure_attribution"]["state"] == "VERIFIED"

    _write_task_artifact(
        job_id,
        "outcome-v2.json",
        _outcome("RepairJobOutcomeV2-legacy-verified-mapped-example.json", job_id),
    )
    legacy = _workspace(client, job_id)["evidence_release"]
    assert legacy["claim"]["status"] == "unverified"
    assert legacy["claim"]["status"] != "verified"
    assert legacy["claim"]["verification_label"] is None
    assert legacy["claim"]["verified_scope"] is None
    assert legacy["failure_attribution"]["state"] == "UNVERIFIED"
    assert "legacy_result_not_generic_proof" in legacy["claim"]["reason_codes"]

    for name, status, state in (
        (
            "RepairJobOutcomeV2-budget-exhausted-example.json",
            "budget_exhausted",
            "BUDGET_EXHAUSTED",
        ),
        ("RepairJobOutcomeV2-not-run-example.json", "not_run", "NOT_RUN"),
    ):
        _write_task_artifact(job_id, "outcome-v2.json", _outcome(name, job_id))
        current = _workspace(client, job_id)["evidence_release"]
        assert current["claim"]["status"] == status
        assert current["failure_attribution"]["state"] == state
        assert current["claim"]["verified_scope"] is None
