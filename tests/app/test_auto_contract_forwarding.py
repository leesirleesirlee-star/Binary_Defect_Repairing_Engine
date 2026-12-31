"""Strict Boolean auto_contract forwarding for GUI uploads (M2 GUI successor)."""

from __future__ import annotations

import base64
import json
import struct

import pytest
from fastapi.testclient import TestClient

from app import g4
from app.main import app


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    """A valid ELF64 little-endian x86-64 file not in fixtures/registry.json."""
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack(
        "<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def descriptor(case_id: str, kind: str, argv: list[str], exit_code: int = 0) -> dict:
    return {
        "case_id": case_id,
        "kind": kind,
        "input": {"argv": argv, "env": {}},
        "expectation": {"exit_code": exit_code},
    }


def case_files(items: list[dict]) -> list[dict]:
    return [
        {
            "name": f"case-{index:03d}.json",
            "content_base64": _b64(json.dumps(item).encode("utf-8")),
        }
        for index, item in enumerate(items, start=1)
    ]


def upload_payload(*, auto_contract: object = None, include: bool = True) -> dict:
    payload: dict = {
        "binary_name": "sample.bin",
        "binary_base64": _b64(minimal_elf()),
        "case_files": case_files(
            [
                descriptor("case-ok", "valid_regression", ["sample", "ok"], 0),
                descriptor("case-bad", "invalid_poc", ["sample", "bad"], 1),
            ]
        ),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }
    if include:
        payload["auto_contract"] = auto_contract
    return payload


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


@pytest.mark.parametrize("bad", ["true", "false", 1, 0, None, [], {}])
def test_upload_rejects_non_boolean_auto_contract(
    client: TestClient, bad: object
) -> None:
    response = client.post(
        "/api/tasks/upload", json=upload_payload(auto_contract=bad)
    )
    assert response.status_code == 422, response.text
    assert response.json()["detail"]["code"] == "invalid_request"


def test_upload_true_auto_contract_generates_provisional_contract(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/tasks/upload", json=upload_payload(auto_contract=True)
    )
    assert response.status_code == 201, response.text
    body = response.json()
    job = body["repair_job"]
    assert job["intake_mode"] == "general_upload"
    assert job["admission"]["status"] == "accepted"
    assert job["contract"]["schema"] == "RepairContractV1"
    assert job["contract"]["sha256"] == job["provenance"]["contract_sha256"]
    assert body["task"]["phase"] == "accepted"


def test_upload_false_auto_contract_is_forwarded_without_generating_contract(
    client: TestClient,
) -> None:
    response = client.post(
        "/api/tasks/upload", json=upload_payload(auto_contract=False)
    )
    assert response.status_code == 201, response.text
    job = response.json()["repair_job"]
    assert job["intake_mode"] == "general_upload"
    assert job["contract"] is None
    assert job["admission"]["status"] == "analysis_only"
    assert "contract_missing" in job["admission"]["reason_codes"]


def test_upload_omitted_auto_contract_defaults_to_false(client: TestClient) -> None:
    response = client.post(
        "/api/tasks/upload", json=upload_payload(include=False)
    )
    assert response.status_code == 201, response.text
    job = response.json()["repair_job"]
    assert job["contract"] is None
    assert job["admission"]["status"] == "analysis_only"


@pytest.mark.parametrize("bad", ["true", "false", 1, 0, None, [], {}])
def test_create_task_rejects_non_boolean_auto_contract_directly(bad: object) -> None:
    with pytest.raises(g4.G4Error) as excinfo:
        g4.create_task(
            binary_name="sample.bin",
            binary_base64=None,
            case_files=[],
            repair_backend="s1",
            execution_backend="github-linux",
            auto_contract=bad,
        )
    assert excinfo.value.status == 422
    assert excinfo.value.code == "invalid_request"
