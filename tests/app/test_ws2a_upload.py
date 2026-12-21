"""WS2a acceptance tests for /api/tasks/upload and RepairJobV1 admission."""

from __future__ import annotations

import base64
import json
import os
import secrets
import struct
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import jsonschema
import pytest
from fastapi.testclient import TestClient

from app import g4
from app.main import app
from pipeline.jobs import canonical

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "schemas" / "RepairJobV1.schema.json").read_text(encoding="utf-8"))
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    """A valid ELF64 little-endian x86-64 file NOT in fixtures/registry.json."""
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def descriptor(
    case_id: str,
    kind: str = "valid_regression",
    argv: list[str] | None = None,
    exit_code: int | None = 0,
) -> dict:
    return {
        "case_id": case_id,
        "kind": kind,
        "input": {"argv": argv or [case_id, "input"], "env": {}},
        "expectation": {"exit_code": exit_code},
    }


def case_files(items: list[dict | bytes]) -> list[dict]:
    result = []
    for index, item in enumerate(items, start=1):
        raw = item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")
        result.append(
            {
                "name": f"case-{index:03d}.json",
                "content_base64": _b64(raw),
            }
        )
    return result


def valid_case_objects(items: list[dict | bytes]) -> list[dict]:
    objects = []
    for item in items:
        if (
            isinstance(item, dict)
            and isinstance(item.get("input"), dict)
            and isinstance(item["input"].get("argv"), list)
            and isinstance(item.get("expectation"), dict)
            and "exit_code" in item["expectation"]
        ):
            objects.append(item)
    return objects


def set_sha_for(items: list[dict | bytes]) -> str:
    objects = []
    for item in valid_case_objects(items):
        inp = item["input"]
        stdin_ref = inp.get("stdin_artifact_ref")
        stdin_sha = inp.get("stdin_sha256")
        if inp.get("stdin_base64") is not None:
            data = base64.b64decode(inp["stdin_base64"], validate=True)
            stdin_sha = canonical.sha256_hex(data)
            stdin_ref = f"var/artifacts/sha256/{stdin_sha}"
        objects.append(
            {
                "case_id": item["case_id"],
                "kind": item["kind"],
                "input": {
                    "argv": list(inp["argv"]),
                    "stdin_artifact_ref": stdin_ref,
                    "stdin_sha256": stdin_sha,
                    "env": dict(inp.get("env") or {}),
                },
                "expectation": {"exit_code": item["expectation"]["exit_code"]},
            }
        )
    return canonical.case_set_sha(objects)


def contract_doc(elf: bytes, set_sha: str) -> dict:
    return {
        "schema_version": "ContractBindingV1",
        "binary_sha256": canonical.sha256_hex(elf),
        "case_set_sha256": set_sha,
    }


def base_payload(
    elf: bytes,
    items: list[dict | bytes],
    *,
    name: str = "sample.bin",
    contract: dict | bytes | None | str = "bound",
    extra: dict | None = None,
) -> dict:
    payload: dict = {
        "binary_name": name,
        "binary_base64": _b64(elf),
        "case_files": case_files(items),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }
    if contract == "bound":
        raw = json.dumps(contract_doc(elf, set_sha_for(items))).encode("utf-8")
        payload["contract_name"] = "contract.json"
        payload["contract_base64"] = _b64(raw)
    elif contract is not None:
        payload["contract_name"] = "contract.json"
        raw = contract if isinstance(contract, bytes) else json.dumps(contract).encode("utf-8")
        payload["contract_base64"] = _b64(raw)
    if extra:
        payload.update(extra)
    return payload


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def schema_errors(job: dict) -> list[str]:
    return [e.message for e in jsonschema.Draft202012Validator(SCHEMA).iter_errors(job)]


def test_unregistered_elf_accepted_end_to_end(client: TestClient) -> None:
    """Key WS2a E2E: registry SHA is no longer a gate for general uploads."""
    elf = minimal_elf()
    items = [
        descriptor("case-001", "valid_regression", ["sample", "A"]),
        descriptor("case-002", "invalid_poc", ["sample", "A" * 64], 1),
    ]
    payload = base_payload(
        elf,
        items,
        extra={
            "evidence_files": [
                {
                    "name": "asan.log",
                    "kind": "sanitizer_evidence",
                    "content_base64": _b64(b"sanitizer evidence"),
                }
            ],
        },
    )
    response = client.post("/api/tasks/upload", json=payload)
    assert response.status_code == 201, response.text
    body = response.json()
    job = body["repair_job"]
    assert schema_errors(job) == []
    assert job["intake_mode"] == "general_upload"
    assert job["admission"]["status"] == "accepted"
    assert job["admission"]["reason_codes"] == []
    assert body["admission"]["status"] == "accepted"
    # no fake fixture id anywhere; task.fixture_id is None
    assert "fixture_id" not in job
    assert "legacy_catalog_ref" not in job
    assert body["task"]["fixture_id"] is None
    assert body["fixture_id"] is None
    assert body["task"]["g4"]["fixture_id"] is None
    assert "upload-" not in json.dumps(body)
    # both backends recorded and implemented
    assert job["request"]["repair_backend"] == "s1"
    assert job["request"]["execution_backend"] == "github-linux"
    # traceability: hashes and artifacts
    prov = job["provenance"]
    assert prov["binary_sha256"] == canonical.sha256_hex(elf)
    assert prov["binary_sha256"] == job["binary"]["sha256"]
    assert prov["case_bundle_sha256"] == job["cases"]["case_bundle_sha256"]
    assert prov["case_set_sha256"] == job["cases"]["case_set_sha256"]
    assert prov["contract_sha256"] == job["contract"]["sha256"]
    binary_path = ROOT / job["binary"]["artifact_ref"]
    assert binary_path.is_file()
    assert canonical.sha256_hex(binary_path.read_bytes()) == prov["binary_sha256"]
    for record in job["cases"]["records"]:
        raw = record["raw_artifact"]
        path = ROOT / raw["artifact_ref"]
        assert path.is_file()
        assert canonical.sha256_hex(path.read_bytes()) == raw["sha256"]
        assert record["raw_sha256"] == raw["sha256"]
    assert (ROOT / job["contract"]["artifact_ref"]).is_file()
    assert (ROOT / job["evidence"][0]["artifact_ref"]).is_file()
    # no execution/proof promotion; no verified status
    assert job["execution"] == {"status": "not_started"}
    assert job["proofs"] == {
        "behaviour": {"status": "not_run"},
        "compliance": {"status": "not_run"},
    }
    assert "verified" not in json.dumps(job)
    assert body["task"]["phase"] == "accepted"
    fetched = client.get(f"/api/tasks/{job['job_id']}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["repair_job"]["admission"]["status"] == "accepted"


def test_registered_fixture_uses_same_entry_with_legacy_demo_label(
    client: TestClient,
) -> None:
    valid = {"valid": ["", "A"]}
    poc = {"invalid": ["A" * 64]}
    response = client.post(
        "/api/tasks/upload",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": _b64(FIXTURE.read_bytes()),
            "defect": "overflow",
            "case_files": [
                {"name": "regression.json", "content_base64": _b64(json.dumps(valid).encode())},
                {"name": "poc.json", "content_base64": _b64(json.dumps(poc).encode())},
            ],
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    job = body["repair_job"]
    assert schema_errors(job) == []
    assert job["intake_mode"] == "legacy_fixture_demo"
    assert job["legacy_catalog_ref"] == "stack-overflow-01"
    assert job["admission"]["status"] == "accepted"
    assert body["fixture_id"] == "stack-overflow-01"
    assert body["task"]["intake_mode"] == "legacy_fixture_demo"
    assert job["execution"] == {"status": "not_started"}
    assert job["proofs"]["behaviour"]["status"] == "not_run"


def test_content_not_extension_decides_and_corrupt_is_invalid(
    client: TestClient,
) -> None:
    items = [descriptor("case-001")]
    elf = minimal_elf()
    # valid ELF content under a non-.elf name is still parsed as ELF
    ok = client.post("/api/tasks/upload", json=base_payload(elf, items, name="payload.txt"))
    assert ok.status_code == 201, ok.text
    assert ok.json()["admission"]["status"] == "accepted"
    # corrupt bytes under a .elf name become an invalid RepairJob (not 422)
    bad = client.post(
        "/api/tasks/upload", json=base_payload(b"not an elf", items, name="broken.elf")
    )
    assert bad.status_code == 201, bad.text
    body = bad.json()
    assert body["admission"]["status"] == "invalid"
    assert body["repair_job"]["admission"]["reason_codes"] == ["elf_unparseable"]
    assert body["task"]["fixture_id"] is None
    assert "upload-" not in json.dumps(body)


def test_well_formed_elf_outside_matrix_is_unsupported(client: TestClient) -> None:
    items = [descriptor("case-001")]
    for elf in (minimal_elf(etype=3), minimal_elf(machine=183)):
        response = client.post("/api/tasks/upload", json=base_payload(elf, items))
        assert response.status_code == 201, response.text
        job = response.json()["repair_job"]
        assert schema_errors(job) == []
        assert job["admission"]["status"] == "unsupported"
        assert job["admission"]["reason_codes"]
        assert job["admission"]["status"] != "accepted"


def test_valid_elf_without_contract_is_analysis_only(client: TestClient) -> None:
    items = [descriptor("case-001")]
    response = client.post(
        "/api/tasks/upload", json=base_payload(minimal_elf(), items, contract=None)
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["admission"]["status"] == "analysis_only"
    assert body["repair_job"]["admission"]["reason_codes"] == ["contract_missing"]
    assert body["task"]["phase"] == "analysis_only"
    assert body["repair_job"]["contract"] is None


def test_mixed_cases_are_preserved_and_valid_subset_admitted(
    client: TestClient,
) -> None:
    items: list[dict | bytes] = [
        descriptor("case-001", "valid_regression", ["sample", "A"]),
        descriptor("case-002", "invalid_poc", ["sample", "A" * 64], 1),
        b"{not valid json",
    ]
    response = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), items))
    assert response.status_code == 201, response.text
    body = response.json()
    job = body["repair_job"]
    assert schema_errors(job) == []
    assert job["admission"]["status"] == "accepted"
    records = job["cases"]["records"]
    assert len(records) == 3
    assert job["cases"]["valid_case_ids"] == ["case-001", "case-002"]
    assert len(job["cases"]["invalid_case_ids"]) == 1
    invalid = [r for r in records if r["validation_status"] == "invalid"]
    assert invalid[0]["reason_code"] == "case_invalid_format"
    assert invalid[0]["canonical_sha256"] is None
    assert invalid[0]["raw_artifact"]["artifact_ref"]
    # invalid_poc + valid is a normal case, not an invalid record
    poc = next(r for r in records if r["case_id"] == "case-002")
    assert poc["kind"] == "invalid_poc" and poc["validation_status"] == "valid"
    assert (
        canonical.case_set_sha([r for r in records if r["validation_status"] == "valid"])
        == job["cases"]["case_set_sha256"]
    )


def test_all_invalid_or_no_cases_is_analysis_only_with_reasons(
    client: TestClient,
) -> None:
    bad_cases = client.post(
        "/api/tasks/upload", json=base_payload(minimal_elf(), [b"{bad", b"[]"], contract=None)
    )
    assert bad_cases.status_code == 201, bad_cases.text
    body = bad_cases.json()
    assert body["admission"]["status"] == "analysis_only"
    assert body["repair_job"]["admission"]["reason_codes"] == ["no_valid_cases"]
    assert len(body["repair_job"]["cases"]["invalid_case_ids"]) == 2
    assert all(r["reason_code"] for r in body["repair_job"]["cases"]["records"])
    no_cases = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [], contract=None))
    assert no_cases.status_code == 201, no_cases.text
    assert no_cases.json()["admission"]["status"] == "analysis_only"
    assert no_cases.json()["repair_job"]["admission"]["reason_codes"] == ["no_cases"]


def test_contract_binding_mismatch_blocks_admission(client: TestClient) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    wrong_binary = contract_doc(elf, set_sha_for(items))
    wrong_binary["binary_sha256"] = "a" * 64
    wrong_set = contract_doc(elf, "f" * 64)
    bad_shape = {"schema_version": "ContractBindingV1", "binary_sha256": canonical.sha256_hex(elf)}
    for contract, reason in (
        (wrong_binary, "contract_binding_mismatch"),
        (wrong_set, "contract_binding_mismatch"),
        (bad_shape, "contract_invalid"),
    ):
        response = client.post(
            "/api/tasks/upload", json=base_payload(elf, items, contract=contract)
        )
        assert response.status_code == 201, response.text
        job = response.json()["repair_job"]
        assert schema_errors(job) == []
        assert job["admission"]["status"] == "analysis_only"
        assert reason in job["admission"]["reason_codes"]
        assert job["admission"]["status"] != "accepted"


def test_artifact_mutation_fails_closed_on_read(client: TestClient) -> None:
    elf = minimal_elf()
    response = client.post("/api/tasks/upload", json=base_payload(elf, [descriptor("case-001")]))
    assert response.status_code == 201, response.text
    job = response.json()["repair_job"]
    path = ROOT / job["binary"]["artifact_ref"]
    original = path.read_bytes()
    try:
        path.write_bytes(original + b"mutated")
        failed = client.get(f"/api/tasks/{job['job_id']}")
        assert failed.status_code == 409, failed.text
        assert failed.json()["detail"]["code"] == "artifact_integrity_mismatch"
    finally:
        path.write_bytes(original)
    assert client.get(f"/api/tasks/{job['job_id']}").status_code == 200


def test_idempotency_same_job_and_conflict(client: TestClient) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    key = "idem-key-" + secrets.token_hex(6)
    payload = base_payload(elf, items, extra={"idempotency_key": key})
    first = client.post("/api/tasks/upload", json=payload)
    assert first.status_code == 201, first.text
    job_id = first.json()["job_id"]
    second = client.post("/api/tasks/upload", json=payload)
    assert second.status_code == 201, second.text
    assert second.json()["job_id"] == job_id
    assert second.json()["idempotency_replayed"] is True
    # same key, different input -> conflict; old job untouched
    other_cases = [descriptor("case-001", argv=["sample", "DIFFERENT"])]
    conflict = client.post(
        "/api/tasks/upload", json=base_payload(elf, other_cases, extra={"idempotency_key": key})
    )
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["detail"]["code"] == "idempotency_conflict"
    old = client.get(f"/api/tasks/{job_id}")
    assert old.status_code == 200
    assert old.json()["repair_job"]["cases"]["valid_case_ids"] == ["case-001"]
    # a different key with the same input creates a new job
    fresh = client.post(
        "/api/tasks/upload", json=base_payload(elf, items, extra={"idempotency_key": key + "-2"})
    )
    assert fresh.status_code == 201, fresh.text
    assert fresh.json()["job_id"] != job_id


def test_placeholder_or_unknown_backend_never_accepted(client: TestClient) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    for backend, expected in (
        ("managed-sandbox", "unsupported"),
        ("private-sandbox", "unsupported"),
        ("unknown-box", "unsupported"),
    ):
        payload = base_payload(elf, items)
        payload["execution_backend"] = backend
        response = client.post("/api/tasks/upload", json=payload)
        assert response.status_code == 201, response.text
        job = response.json()["repair_job"]
        assert schema_errors(job) == []
        assert job["admission"]["status"] == expected, backend
        assert (
            "backend_not_implemented" in job["admission"]["reason_codes"]
            or "backend_unsupported" in job["admission"]["reason_codes"]
        )
    payload = base_payload(elf, items)
    payload["repair_backend"] = "s2"
    response = client.post("/api/tasks/upload", json=payload)
    assert response.status_code == 201
    job = response.json()["repair_job"]
    assert job["admission"]["status"] == "unsupported"
    assert job["admission"]["status"] != "accepted"


def test_backend_params_omitted_and_empty_same_fingerprint(
    client: TestClient,
) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    without = base_payload(elf, items)
    with_empty = base_payload(elf, items, extra={"backend_params": {}})
    with_params = base_payload(elf, items, extra={"backend_params": {"planner": "s1"}})
    r1 = client.post("/api/tasks/upload", json=without)
    r2 = client.post("/api/tasks/upload", json=with_empty)
    r3 = client.post("/api/tasks/upload", json=with_params)
    assert r1.status_code == r2.status_code == r3.status_code == 201
    fp1 = r1.json()["repair_job"]["provenance"]["request_fingerprint"]
    fp2 = r2.json()["repair_job"]["provenance"]["request_fingerprint"]
    fp3 = r3.json()["repair_job"]["provenance"]["request_fingerprint"]
    assert fp1 == fp2
    assert fp3 != fp1
    assert r1.json()["admission"]["status"] == "accepted"


def test_upload_request_shape_errors_stay_422(client: TestClient) -> None:
    assert client.post("/api/tasks/upload", json={}).status_code == 422
    bad64 = client.post(
        "/api/tasks/upload", json={"binary_name": "x.elf", "binary_base64": "not-base64!"}
    )
    assert bad64.status_code == 422
    good = base_payload(minimal_elf(), [descriptor("case-001")])
    payload = dict(good, backend_params=[])
    assert client.post("/api/tasks/upload", json=payload).status_code == 422
    bad_contract = dict(good, contract_name="contract.json", contract_base64="not-base64!")
    assert client.post("/api/tasks/upload", json=bad_contract).status_code == 422
    bad_evidence = dict(good, evidence_files=[{"name": "ev.log", "content_base64": "not-base64!"}])
    assert client.post("/api/tasks/upload", json=bad_evidence).status_code == 422


def test_stdin_content_is_stored_verified_and_tamper_protected(
    client: TestClient,
) -> None:
    stdin = b"stdin bytes for the regression case"
    stdin_sha = canonical.sha256_hex(stdin)
    item = {
        "case_id": "case-stdin",
        "kind": "valid_regression",
        "input": {
            "argv": ["sample", "input"],
            "env": {},
            "stdin_base64": base64.b64encode(stdin).decode("ascii"),
            "stdin_name": "input.txt",
        },
        "expectation": {"exit_code": 0},
    }
    response = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [item]))
    assert response.status_code == 201, response.text
    job = response.json()["repair_job"]
    assert schema_errors(job) == []
    assert job["admission"]["status"] == "accepted"
    rec = job["cases"]["records"][0]
    assert rec["input"]["stdin_sha256"] == stdin_sha
    assert rec["input"]["stdin_artifact_ref"] == f"var/artifacts/sha256/{stdin_sha}"
    stored = ROOT / rec["input"]["stdin_artifact_ref"]
    assert stored.is_file() and stored.read_bytes() == stdin
    original = stored.read_bytes()
    try:
        stored.write_bytes(stdin + b"tampered")
        failed = client.get(f"/api/tasks/{job['job_id']}")
        assert failed.status_code == 409, failed.text
        assert failed.json()["detail"]["code"] == "artifact_integrity_mismatch"
    finally:
        stored.write_bytes(original)
    assert client.get(f"/api/tasks/{job['job_id']}").status_code == 200


def test_explicit_stdin_ref_missing_or_mismatch_never_accepted(
    client: TestClient,
) -> None:
    stdin = b"explicit stdin bytes"
    sha = canonical.sha256_hex(stdin)
    ref = f"var/artifacts/sha256/{sha}"
    item = {
        "case_id": "case-stdin",
        "kind": "valid_regression",
        "input": {
            "argv": ["sample", "input"],
            "env": {},
            "stdin_artifact_ref": ref,
            "stdin_sha256": sha,
        },
        "expectation": {"exit_code": 0},
    }
    path = ROOT / ref
    existed = path.is_file()
    old = path.read_bytes() if existed else None
    try:
        if existed:
            path.unlink()
        missing = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [item]))
        assert missing.status_code == 201, missing.text
        body = missing.json()
        assert body["admission"]["status"] == "analysis_only"
        assert body["repair_job"]["cases"]["records"][0]["validation_status"] == "invalid"
        assert body["repair_job"]["cases"]["records"][0]["canonical_sha256"] is None
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"wrong stdin content")
        mismatch = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [item]))
        assert mismatch.status_code == 201, mismatch.text
        assert mismatch.json()["admission"]["status"] == "analysis_only"
        path.write_bytes(stdin)
        good = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [item]))
        assert good.status_code == 201, good.text
        assert good.json()["admission"]["status"] == "accepted"
    finally:
        if existed and old is not None:
            path.write_bytes(old)
        elif path.is_file():
            path.unlink()


def test_fake_contract_v2_is_rejected_not_mislabelled(client: TestClient) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    fake_v2 = {
        "schema_version": "ContractV2",
        "binary_sha256": canonical.sha256_hex(elf),
        "case_set_sha256": set_sha_for(items),
    }
    for contract in (
        fake_v2,
        {
            "schema_version": "ContractBindingV1",
            "binary_sha256": canonical.sha256_hex(elf),
            "case_set_sha256": set_sha_for(items),
            "extra": 1,
        },
        {
            "schema_version": "ContractBindingV2",
            "binary_sha256": canonical.sha256_hex(elf),
            "case_set_sha256": set_sha_for(items),
        },
    ):
        response = client.post(
            "/api/tasks/upload", json=base_payload(elf, items, contract=contract)
        )
        assert response.status_code == 201, response.text
        job = response.json()["repair_job"]
        assert schema_errors(job) == []
        assert job["admission"]["status"] == "analysis_only"
        assert job["admission"]["reason_codes"] == ["contract_invalid"]
        assert job["contract"] is None


def test_evidence_changes_fingerprint_and_idempotency(client: TestClient) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    key = f"idem-evidence-{secrets.token_hex(6)}"
    ev_a = base64.b64encode(b"evidence A").decode("ascii")
    ev_b = base64.b64encode(b"evidence B").decode("ascii")
    payload_a = base_payload(
        elf,
        items,
        extra={
            "idempotency_key": key,
            "evidence_files": [
                {"name": "asan.log", "kind": "sanitizer_evidence", "content_base64": ev_a}
            ],
        },
    )
    first = client.post("/api/tasks/upload", json=payload_a)
    assert first.status_code == 201, first.text
    job_a = first.json()["repair_job"]
    replay = client.post("/api/tasks/upload", json=payload_a)
    assert replay.status_code == 201
    assert replay.json()["job_id"] == job_a["job_id"]
    # same key + same binary/cases/contract but different evidence -> conflict
    payload_b = dict(payload_a)
    payload_b["evidence_files"] = [
        {"name": "asan.log", "kind": "sanitizer_evidence", "content_base64": ev_b}
    ]
    conflict = client.post("/api/tasks/upload", json=payload_b)
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["detail"]["code"] == "idempotency_conflict"
    assert client.get(f"/api/tasks/{job_a['job_id']}").status_code == 200
    # different key -> new job with a different evidence/fingerprint
    payload_c = dict(payload_b, idempotency_key=key + "-2")
    fresh = client.post("/api/tasks/upload", json=payload_c)
    assert fresh.status_code == 201, fresh.text
    job_b = fresh.json()["repair_job"]
    assert job_b["job_id"] != job_a["job_id"]
    assert (
        job_b["provenance"]["evidence_bundle_sha256"]
        != job_a["provenance"]["evidence_bundle_sha256"]
    )
    assert job_b["provenance"]["request_fingerprint"] != job_a["provenance"]["request_fingerprint"]


def test_general_upload_old_execution_routes_are_closed(client: TestClient) -> None:
    elf = minimal_elf()
    response = client.post("/api/tasks/upload", json=base_payload(elf, [descriptor("case-001")]))
    assert response.status_code == 201, response.text
    body = response.json()
    task = body["task"]
    task_id = task["id"]
    digest = task["review_binding_digest"]
    for path, payload, headers in (
        (f"/api/tasks/{task_id}/approve", {"expected_review_binding_digest": digest}, None),
        (f"/api/tasks/{task_id}/decision", {"decision": "proceed"}, None),
        (
            f"/api/tasks/{task_id}/start",
            {"expected_review_binding_digest": digest},
            {"Idempotency-Key": "gen-start-" + task_id},
        ),
        (f"/api/tasks/{task_id}/audit/live", {}, None),
        (f"/api/tasks/{task_id}/audit/signed", {}, None),
    ):
        resp = client.post(path, json=payload, headers=headers)
        assert resp.status_code == 409, (path, resp.text)
        assert resp.json()["detail"]["code"] == "execution_not_wired", path


def test_general_upload_argv_env_constraints(client: TestClient) -> None:
    bad = [
        {
            "case_id": "c-empty-argv",
            "kind": "valid_regression",
            "input": {"argv": [], "env": {}},
            "expectation": {"exit_code": 0},
        },
        {
            "case_id": "c-nul",
            "kind": "valid_regression",
            "input": {"argv": ["sample", "A\x00B"], "env": {}},
            "expectation": {"exit_code": 0},
        },
        {
            "case_id": "c-env-key",
            "kind": "valid_regression",
            "input": {"argv": ["sample"], "env": {"BAD=KEY": "x"}},
            "expectation": {"exit_code": 0},
        },
    ]
    response = client.post(
        "/api/tasks/upload", json=base_payload(minimal_elf(), bad, contract=None)
    )
    assert response.status_code == 201, response.text
    job = response.json()["repair_job"]
    assert job["admission"]["status"] == "analysis_only"
    assert job["admission"]["reason_codes"] == ["no_valid_cases"]
    assert len(job["cases"]["invalid_case_ids"]) == 3
    assert all(
        r["validation_status"] == "invalid" and r["canonical_sha256"] is None
        for r in job["cases"]["records"]
    )
    good = {
        "case_id": "c-good",
        "kind": "valid_regression",
        "input": {"argv": ["sample", "A"], "env": {"LC_ALL": "C"}},
        "expectation": {"exit_code": 0},
    }
    ok = client.post("/api/tasks/upload", json=base_payload(minimal_elf(), [good]))
    assert ok.status_code == 201, ok.text
    assert ok.json()["admission"]["status"] == "accepted"


def test_normal_et_rel_and_bad_elf_version_via_upload(client: TestClient) -> None:
    items = [descriptor("case-001")]
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr_rel = struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0)
    rel = client.post(
        "/api/tasks/upload", json=base_payload(ident + ehdr_rel, items, name="object.o")
    )
    assert rel.status_code == 201, rel.text
    rel_job = rel.json()["repair_job"]
    assert schema_errors(rel_job) == []
    assert rel_job["admission"]["status"] == "unsupported"
    assert "elf_unsupported_type" in rel_job["admission"]["reason_codes"]
    bad_version = bytearray(minimal_elf())
    bad_version[20:24] = struct.pack("<I", 2)
    bad = client.post(
        "/api/tasks/upload", json=base_payload(bytes(bad_version), items, name="old-version.elf")
    )
    assert bad.status_code == 201, bad.text
    bad_job = bad.json()["repair_job"]
    assert schema_errors(bad_job) == []
    assert bad_job["admission"]["status"] == "invalid"
    assert "elf_invalid_headers" in bad_job["admission"]["reason_codes"]


def test_concurrent_same_idempotency_key_creates_one_job(tmp_path: Path) -> None:
    elf = minimal_elf()
    items = [descriptor("case-001")]
    key = f"idem-concurrent-{secrets.token_hex(6)}"
    payload = base_payload(elf, items, extra={"idempotency_key": key})
    contract_raw = base64.b64decode(payload["contract_base64"])

    def run(_: int) -> str:
        result = g4.create_task(
            binary_name=payload["binary_name"],
            binary_base64=payload["binary_base64"],
            case_files=payload["case_files"],
            contract_name="contract.json",
            contract_base64=base64.b64encode(contract_raw).decode("ascii"),
            repair_backend="s1",
            execution_backend="github-linux",
            idempotency_key=key,
        )
        return result["job_id"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        job_ids = list(pool.map(run, range(4)))
    assert len(set(job_ids)) == 1
    # exactly one persisted task carries this idempotency key
    from app.tasks import _TASK_ROOT

    matching = 0
    for path in _TASK_ROOT.glob("tsk_*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if (data.get("repair_job") or {}).get("idempotency_key") == key:
            matching += 1
    assert matching == 1


def test_idempotency_guard_is_cross_process_exclusive(tmp_path: Path) -> None:
    counter = tmp_path / "counter.txt"
    counter.write_text("0", encoding="utf-8")
    code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from app import tasks\n"
        "counter = Path(sys.argv[2])\n"
        "with tasks.idempotency_guard():\n"
        "    value = int(counter.read_text(encoding='utf-8'))\n"
        "    time.sleep(0.2)\n"
        "    counter.write_text(str(value + 1), encoding='utf-8')\n"
    )
    procs = [
        subprocess.Popen([sys.executable, "-c", code, str(ROOT), str(counter)]) for _ in range(2)
    ]
    for proc in procs:
        assert proc.wait(timeout=30) == 0
    assert counter.read_text(encoding="utf-8") == "2"


def test_write_all_helpers_handle_short_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import tasks as app_tasks

    payload = b"0123456789abcdefghijklmnopqrstuvwxyz" * 5
    for module, label in ((app_tasks, "tasks"), (g4, "g4")):
        path = tmp_path / f"{label}.bin"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        real_write = os.write
        calls: list[int] = []

        def short_write(
            fd_arg: int,
            data: bytes | memoryview,
            *,
            _real=real_write,
            _target=fd,
            _calls=calls,
        ) -> int:
            if fd_arg == _target:
                chunk = bytes(data)[:3]
                written = _real(fd_arg, chunk)
                _calls.append(written)
                return written
            return _real(fd_arg, data)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(os, "write", short_write)
                module._write_all(fd, payload)
        finally:
            os.close(fd)
        assert path.read_bytes() == payload, label
        assert len(calls) > 1 and all(n <= 3 for n in calls)


def test_file_lock_falls_back_to_windows_msvcrt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app import tasks as app_tasks

    class FakeMsvcrt:
        LK_LOCK = 1
        LK_UNLCK = 0

        def __init__(self) -> None:
            self.calls: list[tuple[int, int]] = []

        def locking(self, fd: int, mode: int, nbytes: int) -> None:
            self.calls.append((mode, nbytes))

    fake = FakeMsvcrt()
    monkeypatch.setattr(app_tasks, "fcntl", None)
    monkeypatch.setattr(app_tasks, "msvcrt", fake)
    lock_path = tmp_path / "idem.lock"
    with open(lock_path, "a+", encoding="utf-8") as handle:
        with app_tasks._lock_file(handle):
            assert fake.calls == [(1, 1)]
            assert lock_path.read_text(encoding="utf-8") == "0"
    assert fake.calls == [(1, 1), (0, 1)]


def test_tasks_module_imports_when_fcntl_is_unavailable() -> None:
    code = (
        "import sys, types\n"
        "sys.modules['fcntl'] = None\n"
        "fake = types.ModuleType('msvcrt')\n"
        "fake.LK_LOCK = 1\n"
        "fake.LK_UNLCK = 0\n"
        "calls = []\n"
        "fake.locking = lambda fd, mode, n: calls.append((mode, n))\n"
        "sys.modules['msvcrt'] = fake\n"
        "import app.tasks as t\n"
        "with t.idempotency_guard():\n"
        "    pass\n"
        "print('OK', calls)\n"
    )
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "OK [(1, 1), (0, 1)]"
