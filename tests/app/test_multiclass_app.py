"""Multi-class console tests: registry, fixture binding, class copy and dispatch.

Every test here is offline: no ELF is executed, the provider is never called and
the runner's child processes are faked.  The frozen ``stack-overflow-01``
behaviour is asserted to be unchanged next to the new schema-2 behaviour.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from fastapi.testclient import TestClient

from app import api as api_module
from app import assistant, classes, g4, template_plan
from app import fixture as fixture_module
from app.main import app
from scripts import run_task

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "fixtures"
STACK = FIXTURES / "stack-overflow-01"
V2_FIXTURE_ID = "null-deref-01"
V2 = FIXTURES / V2_FIXTURE_ID
TASK_ID = "tsk_ab12cd34ef56ab78cd90ef12"

# Pinned before the multi-class increment; these must never move.
LEGACY_BINDING_DIGEST = "b910cdf8765438efaf4b2a2dc33ba6215b490bead8dd1eff03cb9d253e52a015"
LEGACY_SNAPSHOT_SHA256 = "ab16f6bb8566cf2ec1b22777733c84bb91c2cf9a843764c4b07b13a0ebc6dca4"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_sha(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def _upload(client: TestClient, fixture: Path, **extra: Any) -> Any:
    cases = _read(fixture / "cases" / "cases.json")
    valid = [case["argv"][0] for case in cases["cases"] if case["kind"] == "valid"]
    invalid = [case["argv"][0] for case in cases["cases"] if case["kind"] == "invalid"]
    payload = {
        "binary_name": "vuln.elf",
        "binary_base64": _b64((fixture / "vuln.elf").read_bytes()),
        "defect": "multi-class console test",
        "case_files": [
            {
                "name": "valid.json",
                "content_base64": _b64(json.dumps({"valid": valid}).encode("utf-8")),
            },
            {
                "name": "poc.json",
                "content_base64": _b64(json.dumps({"invalid": invalid}).encode("utf-8")),
            },
        ],
    }
    payload.update(extra)
    return client.post("/api/tasks/upload", json=payload)


def _finding_v2() -> dict[str, Any]:
    return {
        "schema_version": 2,
        "fixture_id": V2_FIXTURE_ID,
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "function": "handle",
        "address": "0x401418",
        "instruction": "call strcpy@plt",
        "confidence": 0.9,
        "status": "confirmed_by_analysis",
        "evidence": ["call at 0x401418 targets strcpy@plt"],
        "view_sha256": "b" * 64,
        "class_evidence": [
            {"label": "site", "value": "0x401418"},
            {"label": "call_target", "value": "strcpy@plt"},
            {"label": "capacity_bytes", "value": "32"},
        ],
    }


def _fake_analyze_v2(output: dict[str, Any]) -> Any:
    def analyze(binary: Path, out_dir: Path, *, fixture_dir: Path | None = None) -> dict[str, Any]:
        output["fixture_dir"] = fixture_dir
        out_dir.mkdir(parents=True, exist_ok=True)
        finding = _finding_v2()
        (out_dir / "finding.json").write_text(json.dumps(finding) + "\n", encoding="utf-8")
        (out_dir / "disassembly.json").write_text("{}\n", encoding="utf-8")
        return {
            "finding": finding,
            "view": {"functions": []},
            "finding_sha256": _sha(out_dir / "finding.json"),
            "view_sha256": _sha(out_dir / "disassembly.json"),
            "analysis_status": "ok",
            "unsupported_detail": None,
        }

    return analyze


# ---------------------------------------------------------------------------
# A. Registry-driven fixture selection
# ---------------------------------------------------------------------------
def test_registry_module_is_validated_data() -> None:
    registry = classes.registry()
    schema = _read(REPO / "schemas" / "FixtureRegistryV1.schema.json")
    jsonschema.validate(registry, schema)
    ids = [entry["fixture_id"] for entry in classes.entries()]
    # The registry grows across branches (B-line corpus rows land in #158);
    # the console surface must mirror the registry.json ids exactly, never a
    # hardcoded count. Juliet-specific assertions belong to #158.
    registry_ids = [entry["fixture_id"] for entry in registry["fixtures"]]
    assert ids == registry_ids
    assert len(ids) >= 7
    assert classes.defect_class("stack-overflow-01") == "stack-buffer-overflow"
    assert classes.defect_class(V2_FIXTURE_ID) == "null-pointer-dereference"
    assert classes.supported_classes()["null-pointer-dereference"] == "null_guard"
    budget = classes.class_budget("null-pointer-dereference")
    assert budget["primitive"] == "null_guard"
    assert (
        budget["code_bytes"],
        budget["data_bytes"],
        budget["sites"],
        budget["redirect_bytes"],
    ) == (256, 64, 1, 5)
    assert "guest" in classes.evidence_zh(V2_FIXTURE_ID)
    assert classes.evidence_zh("stack-overflow-01") != classes.evidence_zh(V2_FIXTURE_ID)
    with pytest.raises(classes.UnknownFixtureError):
        classes.entry("no-such-fixture")
    with pytest.raises(classes.UnknownClassError):
        classes.class_info("integer-overflow")


def test_registry_drift_is_rejected_by_the_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = _read(FIXTURES / "registry.json")
    del broken["fixtures"][1]["cwe"]
    path = tmp_path / "registry.json"
    path.write_text(json.dumps(broken), encoding="utf-8")
    monkeypatch.setattr(classes, "REGISTRY_PATH", path)
    classes.reset_cache()
    try:
        with pytest.raises(classes.RegistryError):
            classes.entries()
    finally:
        classes.reset_cache()


def test_fixtures_endpoint_lists_classes_and_evidence(client: TestClient) -> None:
    response = client.get("/api/fixtures")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["default_fixture_id"] == "stack-overflow-01"
    assert len(body["fixtures"]) >= 7
    # Only rows present in this branch's registry.json are asserted; juliet
    # rows are added by #158 and covered there, never here.
    over_read = next(item for item in body["fixtures"] if item["fixture_id"] == "over-read-01")
    assert over_read["defect_class"] == "buffer-over-read"
    assert over_read["cwe"] == "CWE-125"
    assert over_read["evidence"] == "guest_verified"
    assert over_read["primitive"] == "dsl_site_guard"
    null_deref = next(item for item in body["fixtures"] if item["fixture_id"] == V2_FIXTURE_ID)
    assert null_deref["defect_class"] == "null-pointer-dereference"
    assert null_deref["cwe"] == "CWE-476"
    assert null_deref["evidence"] == "guest_verified"
    assert "guest" in null_deref["evidence_zh"]
    assert "空指针" in null_deref["class_name_zh"]
    assert "空指针" in null_deref["display_name_zh"]
    assert null_deref["primitive"] == "null_guard"
    stack = next(item for item in body["fixtures"] if item["fixture_id"] == "stack-overflow-01")
    assert stack["evidence"] == "signed_g1_g4"
    assert "G1-G4" in stack["evidence_zh"]
    assert body["supported_classes"]["use-after-free"] == "bypass_call"


def test_fixtures_endpoint_requires_the_session() -> None:
    with TestClient(app) as anonymous:
        response = anonymous.get("/api/fixtures")
    assert response.status_code == 401


def test_task_creation_with_a_schema2_fixture(client: TestClient) -> None:
    response = client.post("/api/tasks", json={"fixture_id": V2_FIXTURE_ID})
    assert response.status_code == 201, response.text
    created = response.json()
    assert created["fixture_id"] == V2_FIXTURE_ID
    assert created["defect_class"] == "null-pointer-dereference"

    task = client.get(f"/api/tasks/{created['id']}").json()
    assert task["fixture_id"] == V2_FIXTURE_ID
    assert task["defect_class"] == "null-pointer-dereference"
    assert task["contract"]["fixture_id"] == V2_FIXTURE_ID
    assert task["contract_revision"] == 2
    assert task["contract_sha256"] == _sha(V2 / "contract.json")
    assert task["corpus"]["total"] == len(_read(V2 / "cases" / "cases.json")["cases"])
    assert (
        task["review_binding_digest"]
        == fixture_module.snapshot(V2_FIXTURE_ID)["review_binding_digest"]
    )
    assert task["binary"]["sha256"] == _read(V2 / "fixture-manifest.json")["binary"]["sha256"]

    listed = client.get("/api/tasks").json()["tasks"]
    row = next(item for item in listed if item["id"] == created["id"])
    assert row["fixture_id"] == V2_FIXTURE_ID
    assert row["defect_class"] == "null-pointer-dereference"


def test_task_creation_defaults_to_the_legacy_fixture(client: TestClient) -> None:
    created = client.post("/api/tasks", json={}).json()
    assert created["fixture_id"] == "stack-overflow-01"
    assert created["defect_class"] == "stack-buffer-overflow"
    task = client.get(f"/api/tasks/{created['id']}").json()
    assert task["contract_revision"] == 1
    assert "defect_class" not in fixture_module.snapshot()


def test_task_creation_rejects_an_unknown_fixture(client: TestClient) -> None:
    response = client.post("/api/tasks", json={"fixture_id": "no-such-fixture"})
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == "unknown_fixture"
    assert detail["fixture_id"] == "no-such-fixture"
    assert "stack-overflow-01" in detail["fixtures"]
    bad = client.post("/api/tasks", json={"fixture_id": 7})
    assert bad.status_code == 422
    assert bad.json()["detail"]["code"] == "invalid_fixture_id"


def test_preview_is_limited_to_the_signed_fixture(client: TestClient) -> None:
    refused = client.post("/api/tasks", json={"preview": True, "fixture_id": V2_FIXTURE_ID})
    assert refused.status_code == 422
    assert refused.json()["detail"]["code"] == "preview_requires_default_fixture"
    assert client.post("/api/tasks", json={"preview": True}).status_code == 201


# ---------------------------------------------------------------------------
# A. Snapshot and binding (legacy byte-identical, v2 class-aware)
# ---------------------------------------------------------------------------
def test_legacy_snapshot_and_digest_are_unchanged() -> None:
    legacy = fixture_module.snapshot()
    assert legacy == fixture_module.snapshot("stack-overflow-01")
    assert _canonical_sha(legacy) == LEGACY_SNAPSHOT_SHA256
    assert legacy["review_binding_digest"] == LEGACY_BINDING_DIGEST
    assert fixture_module.binding_digest() == LEGACY_BINDING_DIGEST
    payload = fixture_module.binding_payload()
    assert set(payload) == {"revision", "contract_sha256", "corpus_sha256", "binary_sha256"}
    assert payload["revision"] == 1
    assert "defect_class" not in legacy
    assert legacy["contract_revision"] == 1
    assert legacy["fixture_id"] == "stack-overflow-01"


def test_schema2_snapshot_binds_the_class() -> None:
    snapshot = fixture_module.snapshot(V2_FIXTURE_ID)
    assert snapshot["fixture_id"] == V2_FIXTURE_ID
    assert snapshot["defect_class"] == "null-pointer-dereference"
    assert snapshot["contract_revision"] == 2
    payload = fixture_module.binding_payload(V2_FIXTURE_ID)
    assert payload["defect_class"] == "null-pointer-dereference"
    assert payload["revision"] == 2
    assert payload["binary_sha256"] == _read(V2 / "fixture-manifest.json")["binary"]["sha256"]
    assert fixture_module.binding_digest(V2_FIXTURE_ID) == _canonical_sha(payload)
    # The class is part of the v2 binding: the same payload without it differs.
    without_class = {key: payload[key] for key in payload if key != "defect_class"}
    assert _canonical_sha(without_class) != snapshot["review_binding_digest"]
    assert snapshot["corpus"]["counts"]["valid"] >= 1
    assert snapshot["corpus"]["total"] == len(snapshot["corpus"]["cases"])


def test_snapshot_rejects_an_unknown_fixture_id() -> None:
    with pytest.raises(fixture_module.UnknownFixtureError):
        fixture_module.snapshot("no-such-fixture")


# ---------------------------------------------------------------------------
# C. Class-aware plan copy and upload intake
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("defect_class", "primitive_zh", "parameters", "must_contain", "forbidden"),
    [
        (
            "heap-buffer-overflow",
            "长度守卫",
            {"capacity_bytes": 32, "max_valid_input_bytes": 31},
            ["堆目标容量 32 字节", "length_guard", "fd 2"],
            ["strcpy", "尾部守卫跳板"],
        ),
        (
            "null-pointer-dereference",
            "空指针守卫",
            {"capacity_bytes": 32},
            ["rdi", "null_guard", "fd 2"],
            ["strcpy", "31 字节", "尾部守卫跳板"],
        ),
        (
            "use-after-free",
            "调用旁路",
            {},
            ["NOP", "bypass_call", "泄漏"],
            ["strcpy", "31 字节", "尾部守卫跳板"],
        ),
        (
            "uncontrolled-format-string",
            "格式字面量化",
            {"max_valid_input_bytes": 63, "forbidden_byte": 37},
            ['"%s"', "format_literalize", "转换指令"],
            ["strcpy", "31 字节", "尾部守卫跳板"],
        ),
    ],
)
def test_plan_cards_are_class_aware(
    defect_class: str,
    primitive_zh: str,
    parameters: dict[str, Any],
    must_contain: list[str],
    forbidden: list[str],
) -> None:
    finding = {
        "function": "handle",
        "address": "0x401418",
        "instruction": "call strcpy@plt",
        "cwe": classes.class_info(defect_class)["cwe"],
        "evidence": ["site"],
        "class_evidence": [{"label": "site", "value": "0x401418"}],
    }
    plans = g4.build_plans(
        finding,
        False,
        defect_class=defect_class,
        parameters=parameters,
        literal_format="%s" if defect_class == "uncontrolled-format-string" else None,
        fixture_in_scope=True,
    )
    assert len(plans) == 3
    plan = plans[0]
    assert plan["feasible"] is False
    assert plan["reason_code"] == "class_plan_not_wired"
    assert plan["facts"]["defect_class"] == defect_class
    assert plan["facts"]["budget"]["sites"] == 1
    assert plan["facts"]["budget"]["code_bytes"] <= 256
    assert plan["facts"]["budget"]["data_bytes"] <= 64
    assert primitive_zh in plan["title_zh"]
    copy = plan["summary_zh"] + plan["title_zh"] + plan["scope_zh"]
    for text in must_contain:
        assert text in copy, text
    for text in forbidden:
        assert text not in plan["summary_zh"], text
    assert [item["feasible"] for item in plans[1:]] == [False, False]
    assert plans[1]["reason_code"] == "insufficient_code_space"
    assert plans[2]["reason_code"] == "behaviour_change_risk"


def test_legacy_plan_copy_is_unchanged() -> None:
    finding = {
        "function": "handle",
        "address": "0x401194",
        "instruction": "call strcpy@plt",
        "cwe": "CWE-121",
        "evidence": ["strcpy@plt call"],
    }
    plans = g4.build_plans(finding, True)
    assert plans[0]["title_zh"] == "方案 A · 尾部守卫跳板（G2 已批准计划的策略）"
    assert "≤ 31 字节" in plans[0]["summary_zh"]
    assert plans[0]["feasible"] is True
    assert plans[0]["plan_path"] == "docs/audit/fix-plan-v1.json"
    assert plans[1]["id"] == "inline_length_check"


def test_upload_wires_a_feasible_template_plan_for_a_schema2_fixture(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(g4, "analyze_binary", _fake_analyze_v2(seen))
    response = _upload(client, V2, declared_class="null-pointer-dereference")
    assert response.status_code == 201, response.text
    body = response.json()
    assert seen["fixture_dir"] == V2
    assert body["supported"] is True
    assert body["fixture_in_scope"] is True
    assert body["fixture_id"] == V2_FIXTURE_ID
    assert body["defect_class"] == "null-pointer-dereference"
    assert body["primitive"] == "null_guard"
    assert body["cwe"] == "CWE-476"
    assert body["analysis"]["defect_class"] == "null-pointer-dereference"
    assert body["analysis"]["class_evidence"]

    task = body["task"]
    assert task["fixture_id"] == V2_FIXTURE_ID
    assert task["defect_class"] == "null-pointer-dereference"
    assert task["audit_mode"] == "template"
    assert task["g4"]["fixture_in_scope"] is True
    assert task["g4"]["supported"] is True
    assert task["g4"]["plan_mode"] == "template"
    assert task["contract_sha256"] == _sha(V2 / "contract.json")
    assert (
        task["review_binding_digest"]
        == fixture_module.snapshot(V2_FIXTURE_ID)["review_binding_digest"]
    )

    plans = body["plans"]
    assert len(plans) == 3
    assert [plan["feasible"] for plan in plans] == [True, False, False]
    plan_card = plans[0]
    contract_sha = _sha(V2 / "contract.json")
    expected_path = f"var/plans/{V2_FIXTURE_ID}-{contract_sha[:8]}.json"
    assert plan_card["plan_path"] == expected_path
    assert not Path(plan_card["plan_path"]).is_absolute()
    assert plan_card["provenance"] == "human_template"
    assert "非 AI 提案" in plan_card["provenance_zh"]
    assert "未做 G2 审计" in plan_card["provenance_zh"]
    assert "非 AI 提案" in plan_card["summary_zh"]
    assert "空指针守卫" in plan_card["title_zh"]
    assert "rdi" in plan_card["summary_zh"]
    assert "fd 2" in plan_card["summary_zh"]
    for card in plans[1:]:
        assert card["reason_code"] in {"insufficient_code_space", "behaviour_change_risk"}
        assert card["plan_path"] is None
    for card in plans:
        assert "strcpy" not in card["summary_zh"]
        assert "31 字节" not in card["summary_zh"]

    plan_path = REPO / plan_card["plan_path"]
    assert plan_path.is_file()
    plan = _read(plan_path)
    schema = _read(REPO / "schemas" / "FixPlanV2.schema.json")
    jsonschema.Draft202012Validator(schema).validate(plan)
    assert plan["fixture_id"] == V2_FIXTURE_ID
    assert plan["defect_class"] == "null-pointer-dereference"
    assert plan["contract_sha256"] == contract_sha
    assert plan["primitive"]["name"] == "null_guard"
    fixture_manifest = _read(V2 / "fixture-manifest.json")
    assert plan["primitive"]["site_address"] == fixture_manifest["defect_site"]["address"]
    assert plan["model"]["provider"] == "human-authored-template"
    assert any("not a model proposal" in item for item in plan["assumptions"])
    assert any("template_plan_no_ai_audit" in item for item in plan["uncertainties"])

    g4_state = client.get(f"/api/tasks/{task['id']}/g4").json()
    assert g4_state["defect_class"] == "null-pointer-dereference"
    assert g4_state["fixture_in_scope"] is True
    assert g4_state["supported"] is True
    assert g4_state["plan_mode"] == "template"
    audit = client.get(f"/api/tasks/{task['id']}/audit").json()
    assert audit["audit_mode"] == "template"
    # Live AI audit stays limited to the signed stack fixture.
    assert audit["class_supported"] is False


@pytest.mark.parametrize(
    "fixture_id",
    ["heap-overflow-01", "null-deref-01", "use-after-free-01", "format-string-01"],
)
def test_template_plan_builder_covers_every_v2_class(fixture_id: str) -> None:
    root = FIXTURES / fixture_id
    contract_bytes = (root / "contract.json").read_bytes()
    contract = _read(root / "contract.json")
    manifest = _read(root / "fixture-manifest.json")
    site = manifest["defect_site"]
    finding = {
        "function": "handle",
        "address": site["address"],
        "instruction": f"call {site['target']}",
        "cwe": contract["cwe"],
        "evidence": [f"call at {site['address']} targets {site['target']}"],
    }
    plan = template_plan.build_template_plan(
        fixture_id=fixture_id,
        defect_class=contract["defect_class"],
        cwe=contract["cwe"],
        contract=contract,
        manifest=manifest,
        finding=finding,
        contract_bytes=contract_bytes,
    )
    schema = _read(REPO / "schemas" / "FixPlanV2.schema.json")
    jsonschema.Draft202012Validator(schema).validate(plan)
    assert plan["primitive"]["name"] == manifest["repair"]["default_primitive"]
    assert plan["primitive"]["name"] in contract["allowed_edits"]["primitives"]
    assert plan["primitive"]["site_address"] == site["address"]
    assert plan["cwe"] == contract["cwe"]
    assert plan["contract_sha256"] == hashlib.sha256(contract_bytes).hexdigest()
    assert plan["plan_id"] == f"template-{fixture_id}-{plan['contract_sha256'][:8]}"
    assert plan["model"]["provider"] == "human-authored-template"


def _fake_popen(processes: list[Any]) -> Any:
    import subprocess as _subprocess

    class FakeProcess:
        pid = 4242

    real_popen = _subprocess.Popen

    def popen(command: list[str], **kwargs: Any) -> Any:
        # Let the WS2a RepairJob admission CLI run for real; only the runner
        # process under test is faked.
        if isinstance(command, (list, tuple)) and "-m" in command and "pipeline.jobs" in command:
            return real_popen(command, **kwargs)
        processes.append(list(command))
        return FakeProcess()

    return popen


def test_template_plan_select_approve_and_start_permits_the_run(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(g4, "analyze_binary", _fake_analyze_v2({}))
    processes: list[Any] = []
    monkeypatch.setattr(api_module.subprocess, "Popen", _fake_popen(processes))
    body = _upload(client, V2, declared_class="null-pointer-dereference").json()
    task_id = body["task"]["id"]
    plan_card = body["plans"][0]
    plan = _read(REPO / plan_card["plan_path"])

    selected = client.post(f"/api/tasks/{task_id}/g4/select", json={"option_id": plan_card["id"]})
    assert selected.status_code == 200, selected.text
    selected_task = selected.json()["task"]
    assert selected_task["plan"] == plan_card["plan_path"]
    assert selected_task["phase"] == "plan_selected"
    assert selected_task["selected_plan"]["source"] == "template"
    assert selected_task["selected_plan"]["plan_path"] == plan_card["plan_path"]
    assert selected_task["selected_plan"]["path"] == plan_card["plan_path"]
    assert selected_task["selected_plan"]["canonical_sha256"] == (
        template_plan.canonical_sha256(plan)
    )
    assert selected_task["selected_plan"]["file_sha256"] == _sha(REPO / plan_card["plan_path"])

    digest = selected_task["review_binding_digest"]
    canonical = selected_task["selected_plan"]["canonical_sha256"]
    approved = client.post(
        f"/api/tasks/{task_id}/approve",
        json={
            "expected_review_binding_digest": digest,
            "expected_plan_sha256": canonical,
            "reviewer_label": "M2-G4",
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["plan_sha256"] == canonical

    decided = client.post(
        f"/api/tasks/{task_id}/decision",
        json={"request_id": "g4-template", "decision": "proceed"},
    )
    assert decided.status_code == 200, decided.text

    started = client.post(
        f"/api/tasks/{task_id}/start",
        json={"expected_review_binding_digest": digest},
        headers={"Idempotency-Key": "g4-template-" + task_id},
    )
    assert started.status_code == 200, started.text
    assert started.json()["run_id"].startswith("run_")
    assert processes, "the console did not spawn the runner"
    runner = processes[0]
    assert "scripts.run_task" in runner
    assert "--task" in runner and runner[runner.index("--task") + 1] == task_id

    stored = client.get(f"/api/tasks/{task_id}").json()
    assert stored["plan"] == plan_card["plan_path"]
    assert stored["execution"]["run_id"] == started.json()["run_id"]


def test_legacy_stack_task_keeps_the_signed_plan_path(client: TestClient) -> None:
    body = _upload(client, STACK).json()
    assert body["supported"] is True
    task = body["task"]
    assert task["audit_mode"] == "signed"
    assert "plan_mode" not in task["g4"]
    assert body["plans"][0]["plan_path"] == "docs/audit/fix-plan-v1.json"
    assert task["review_binding_digest"] == LEGACY_BINDING_DIGEST

    selected = client.post(
        f"/api/tasks/{task['id']}/g4/select", json={"option_id": "guard_trampoline"}
    )
    assert selected.status_code == 200, selected.text
    selected_task = selected.json()["task"]
    assert selected_task["plan"] == "docs/audit/fix-plan-v1.json"
    assert selected_task.get("selected_plan") is None
    assert selected_task["audit_mode"] == "signed"


def test_probe_marks_a_frozen_v2_fixture_as_template_repairable(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(g4, "analyze_binary", _fake_analyze_v2({}))
    response = client.post(
        "/api/tasks/probe",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": _b64((V2 / "vuln.elf").read_bytes()),
            "declared_class": "null-pointer-dereference",
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["supported"] is False  # the signed scope is still the stack fixture
    assert body["fixture_in_scope"] is True
    assert body["plan_mode"] == "template"
    assert body["defect_class"] == "null-pointer-dereference"


def test_analyze_binary_dispatches_a_schema2_fixture_dir(tmp_path: Path) -> None:
    """The console's schema-2 analysis child is the real ``--fixture-dir`` CLI."""
    result = g4.analyze_binary(V2 / "vuln.elf", tmp_path / "analysis", fixture_dir=V2)
    assert result["analysis_status"] == "ok"
    finding = result["finding"]
    assert finding["schema_version"] == 2
    assert finding["fixture_id"] == V2_FIXTURE_ID
    assert finding["defect_class"] == "null-pointer-dereference"
    assert finding["cwe"] == "CWE-476"
    assert finding["class_evidence"]
    assert (tmp_path / "analysis" / "finding.json").is_file()
    assert (tmp_path / "analysis" / "disassembly.json").is_file()


def test_declared_class_never_turns_an_unknown_binary_into_support(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(g4, "analyze_binary", _fake_analyze_v2({}))
    cases = {"valid": [""], "invalid": ["A" * 64]}
    payload = {
        "binary_name": "unknown.elf",
        "binary_base64": _b64((STACK / "vuln.elf").read_bytes() + b"\n"),
        "declared_class": "null-pointer-dereference",
        "case_files": [
            {"name": "valid.json", "content_base64": _b64(json.dumps(cases).encode("utf-8"))},
        ],
    }
    response = client.post("/api/tasks/upload", json=payload)
    assert response.status_code == 201, response.text
    body = response.json()
    # WS2a general upload path: no registry match, no synthetic fixture id,
    # honest admission status (legacy oracle JSON is not a structured case and
    # no contract was supplied); no G4 plans are fabricated for general jobs.
    assert body["supported"] is False
    assert body["fixture_in_scope"] is False
    assert body["fixture_id"] is None
    assert body["plans"] == []
    assert body["admission"]["status"] == "analysis_only"
    assert body["repair_job"]["intake_mode"] == "general_upload"
    assert "upload-" not in json.dumps(body)


def test_upload_refuses_an_unsupported_declared_class(client: TestClient) -> None:
    response = _upload(client, STACK, declared_class="integer-overflow")
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == "unsupported_class"
    assert detail["declared_class"] == "integer-overflow"
    assert "null-pointer-dereference" in detail["supported"]


def test_upload_refuses_a_class_that_contradicts_the_fixture(client: TestClient) -> None:
    response = _upload(client, STACK, declared_class="null-pointer-dereference")
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert detail["code"] == "class_mismatch"
    assert detail["fixture_id"] == "stack-overflow-01"
    assert detail["defect_class"] == "stack-buffer-overflow"


def test_fixture_payload_is_registry_driven(client: TestClient) -> None:
    response = client.get(f"/api/g4/fixture?fixture_id={V2_FIXTURE_ID}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["fixture_id"] == V2_FIXTURE_ID
    assert body["defect_class"] == "null-pointer-dereference"
    assert base64.b64decode(body["binary_base64"]) == (V2 / "vuln.elf").read_bytes()
    decoded = [json.loads(base64.b64decode(item["content_base64"])) for item in body["case_files"]]
    assert any(item.get("valid") for item in decoded)
    assert any(item.get("invalid") for item in decoded)
    missing = client.get("/api/g4/fixture?fixture_id=no-such-fixture")
    assert missing.status_code == 404
    assert missing.json()["detail"]["code"] == "fixture_missing"


# ---------------------------------------------------------------------------
# B. Runner dispatch by manifest schema (fake child processes)
# ---------------------------------------------------------------------------
def _runner_task(fixture_id: str, *, task_id: str = TASK_ID) -> dict[str, Any]:
    root = FIXTURES / fixture_id
    manifest = _read(root / "fixture-manifest.json")
    cases = _read(root / "cases" / "cases.json")
    counts = {"valid": 0, "invalid": 0, "poc": 0}
    for case in cases["cases"]:
        counts[case["kind"]] += 1
    binding = "f" * 64
    return {
        "id": task_id,
        "fixture_id": fixture_id,
        "defect_class": classes.defect_class(fixture_id),
        "phase": "approved",
        "binary": {
            "path": manifest["binary"]["path"],
            "sha256": manifest["binary"]["sha256"],
            "size": manifest["binary"]["size"],
        },
        "corpus": {
            "counts": counts,
            "total": len(cases["cases"]),
            "cases_sha256": _sha(root / "cases" / "cases.json"),
        },
        "contract_sha256": _sha(root / "contract.json"),
        "review_binding_digest": binding,
        "approval": {"approved": True, "binding_digest": binding},
        "decision": "proceed",
        "execution": {"run_id": "run_test", "status": "running"},
    }


def _write_task(var_root: Path, task: dict[str, Any]) -> None:
    path = var_root / "tasks" / f"{task['id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(task), encoding="utf-8")


def _journal(var_root: Path, task_id: str = TASK_ID) -> list[dict[str, Any]]:
    path = var_root / "events" / f"{task_id}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _fake_cli(calls: list[list[str]], *, record_name: str):
    """Fake pipeline child processes for both schema generations."""

    def run(command: list[str], *, repo_root: Path, timeout: float, should_cancel=None):
        calls.append(list(command))
        module = command[2]
        args = command[3:]

        def value(flag: str) -> str:
            return args[args.index(flag) + 1]

        if module == "pipeline.analyze":
            out = Path(value("--out-dir"))
            out.mkdir(parents=True, exist_ok=True)
            (out / "disassembly.json").write_text("{}\n", encoding="utf-8")
            (out / "finding.json").write_text("{}\n", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, json.dumps({"out_dir": str(out)}), "")
        if module in {"pipeline.repair.apply_fixplan", "pipeline.repair.apply_plan"}:
            out = Path(value("--out-dir"))
            out.mkdir(parents=True, exist_ok=True)
            candidate = out / "candidate.elf"
            candidate.write_bytes(b"\x7fELF fake candidate")
            manifest = out / "edit-manifest.json"
            manifest.write_text("{}\n", encoding="utf-8")
            record = out / record_name
            record.write_text("{}\n", encoding="utf-8")
            summary = {
                "candidate_written": True,
                "candidate_sha256": _sha(candidate),
                "manifest_file_sha256": _sha(manifest),
                "manifest_sha256": "a" * 64,
                "candidate_record_sha256": _sha(record),
                "fixture_unchanged": True,
                "executed_on_host": False,
            }
            return subprocess.CompletedProcess(command, 0, json.dumps(summary), "")
        if module == "pipeline.verify.verdict":
            out = Path(value("--out"))
            out.parent.mkdir(parents=True, exist_ok=True)
            verdict = {
                "schema_version": 1,
                "verdict": "unverified",
                "produced_at": "2026-12-03T00:00:00Z",
            }
            out.write_text(json.dumps(verdict) + "\n", encoding="utf-8")
            summary = {"verdict": "unverified", "verdict_sha256": _sha(out)}
            return subprocess.CompletedProcess(command, 1, json.dumps(summary), "")
        raise AssertionError(f"unexpected module: {module}")

    return run


def _write_plan(fixture_id: str) -> tuple[str, Path]:
    """A task-relative plan path inside the repo (the runner stays repo-bound)."""
    directory = REPO / "var" / "test-plans"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"fix-plan-{fixture_id}-{uuid.uuid4().hex[:8]}.json"
    path.write_text(json.dumps({"fixture_id": fixture_id, "schema_version": 2}), encoding="utf-8")
    return path.relative_to(REPO).as_posix(), path


def test_runner_dispatches_schema2_with_exact_cli_args(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plan_relative, plan_path = _write_plan(V2_FIXTURE_ID)
    try:
        task = _runner_task(V2_FIXTURE_ID)
        task["plan"] = plan_relative
        _write_task(tmp_path, task)
        calls: list[list[str]] = []
        monkeypatch.setattr(
            run_task, "_run_cli_process", _fake_cli(calls, record_name="candidate-v2.json")
        )
        code = run_task.main(
            ["--task", TASK_ID, "--var-root", str(tmp_path), "--repo-root", str(REPO)]
        )
        assert code == 0
        summary = json.loads(capsys.readouterr().out)
    finally:
        plan_path.unlink(missing_ok=True)

    fixture = REPO / "fixtures" / V2_FIXTURE_ID
    artifacts = tmp_path / "artifacts" / TASK_ID
    assert calls[0] == [
        sys.executable,
        "-m",
        "pipeline.analyze",
        "--fixture-dir",
        str(fixture),
        "--out-dir",
        str(artifacts),
    ]
    assert calls[1] == [
        sys.executable,
        "-m",
        "pipeline.repair.apply_plan",
        "--fixture-dir",
        str(fixture),
        "--plan",
        str((REPO / plan_relative).resolve()),
        "--out-dir",
        str(artifacts),
    ]
    assert calls[2] == [
        sys.executable,
        "-m",
        "pipeline.verify.verdict",
        "--fixture-dir",
        str(fixture),
        "--contract",
        str(fixture / "contract.json"),
        "--cases",
        str(fixture / "cases" / "cases.json"),
        "--manifest",
        str(artifacts / "edit-manifest.json"),
        "--original-elf",
        str(fixture / "vuln.elf"),
        "--candidate-elf",
        str(artifacts / "candidate.elf"),
        "--out",
        str(artifacts / "verdict.json"),
    ]
    assert "--observations" not in calls[2]
    assert summary["execution"] == "completed"
    assert summary["reason_code"] is None
    verdict = _read(artifacts / "verdict.json")
    assert verdict["verdict"] == "unverified"
    records = _journal(tmp_path)
    assert "verified_against_stated_criteria" not in json.dumps(records)
    evaluations = [record["payload"] for record in records if record["type"] == "verification"]
    assert evaluations and evaluations[0]["verdict"] == "unverified"
    assert (artifacts / "candidate-v2.json").is_file()
    assert not (artifacts / "candidate-v1.json").exists()
    bundle = _read(artifacts / "export" / "bundle-manifest.json")
    assert bundle["verdict"] == "unverified"
    names = {item["name"] for item in bundle["artifacts"]}
    assert "candidate-v2.json" in names
    assert "verdict.json" in names


def test_runner_passes_observations_only_when_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    plan_relative, plan_path = _write_plan(V2_FIXTURE_ID)
    try:
        task = _runner_task(V2_FIXTURE_ID)
        task["plan"] = plan_relative
        _write_task(tmp_path, task)
        artifacts = tmp_path / "artifacts" / TASK_ID
        artifacts.mkdir(parents=True)
        (artifacts / "observations-candidate.json").write_text("{}", encoding="utf-8")
        calls: list[list[str]] = []
        monkeypatch.setattr(
            run_task, "_run_cli_process", _fake_cli(calls, record_name="candidate-v2.json")
        )
        assert (
            run_task.main(
                ["--task", TASK_ID, "--var-root", str(tmp_path), "--repo-root", str(REPO)]
            )
            == 0
        )
        capsys.readouterr()
    finally:
        plan_path.unlink(missing_ok=True)

    verify = calls[2]
    assert verify[verify.index("--observations") + 1] == str(
        artifacts / "observations-candidate.json"
    )
    assert verify.index("--observations") > verify.index("--cases")
    assert verify.index("--observations") < verify.index("--manifest")


def test_runner_schema2_without_plan_refuses_before_repair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    task = _runner_task(V2_FIXTURE_ID)  # no task.plan: never reuse FixPlanV1
    _write_task(tmp_path, task)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        run_task, "_run_cli_process", _fake_cli(calls, record_name="candidate-v2.json")
    )
    assert (
        run_task.main(["--task", TASK_ID, "--var-root", str(tmp_path), "--repo-root", str(REPO)])
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["reason_code"] == "repair_plan_missing"
    assert len(calls) == 1  # analysis only; no repair/verify child was spawned
    assert not (tmp_path / "artifacts" / TASK_ID / "candidate.elf").exists()


def test_runner_legacy_schema1_cli_is_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _write_task(tmp_path, _runner_task("stack-overflow-01"))
    calls: list[list[str]] = []
    monkeypatch.setattr(
        run_task, "_run_cli_process", _fake_cli(calls, record_name="candidate-v1.json")
    )
    assert (
        run_task.main(["--task", TASK_ID, "--var-root", str(tmp_path), "--repo-root", str(REPO)])
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["reason_code"] == "verify_observations_missing"

    fixture = REPO / "fixtures" / "stack-overflow-01"
    artifacts = tmp_path / "artifacts" / TASK_ID
    assert calls[0] == [
        sys.executable,
        "-m",
        "pipeline.analyze",
        "--elf",
        str(fixture / "vuln.elf"),
        "--out-dir",
        str(artifacts),
    ]
    assert calls[1] == [
        sys.executable,
        "-m",
        "pipeline.repair.apply_fixplan",
        "--elf",
        str(fixture / "vuln.elf"),
        "--plan",
        str((REPO / "docs/audit/fix-plan-v1.json").resolve()),
        "--out-dir",
        str(artifacts),
        "--fixture-id",
        "stack-overflow-01",
    ]
    assert len(calls) == 2  # v1 verify still skips when observations are missing
    records = _journal(tmp_path)
    errors = {
        record["payload"]["correlation_id"]: record["payload"]["code"]
        for record in records
        if record["type"] == "error"
    }
    assert errors["verify"] == "verify_observations_missing"


# ---------------------------------------------------------------------------
# C/D. Assistant fallback, class flag and invariants
# ---------------------------------------------------------------------------
def test_assistant_fallback_is_class_aware_and_legacy_text_is_unchanged() -> None:
    cases_sha = _sha(V2 / "cases" / "cases.json")
    corpus = [
        {
            "type": "corpus_update",
            "payload": {
                "fixture_id": V2_FIXTURE_ID,
                "counts": {"valid": 5, "invalid": 2},
                "total": 7,
                "cases_sha256": cases_sha,
            },
        }
    ]
    class_envelope = assistant.respond(
        {"id": "tsk_1", "defect_class": "null-pointer-dereference"},
        corpus,
        "开始",
        locale="zh-Hans",
    )
    assert "空指针解引用" in class_envelope["reply"]
    assert "CWE-476" in class_envelope["reply"]
    assert "空指针守卫" in class_envelope["reply"]
    assert "not_run" in class_envelope["reply"]
    assert "31 字节" not in class_envelope["reply"]

    legacy_envelope = assistant.respond(
        {"id": "tsk_2", "defect_class": "stack-buffer-overflow"},
        corpus,
        "开始",
        locale="zh-Hans",
    )
    assert "空指针" not in legacy_envelope["reply"]
    assert "CWE-476" not in legacy_envelope["reply"]
    context = assistant._context({"id": "tsk_1", "defect_class": "use-after-free"}, [], [])
    assert context["defect_class"] == "use-after-free"
    assert context["cwe"] == "CWE-416"
    assert context["primitive"] == "bypass_call"


def test_app_layer_never_imports_the_pipeline() -> None:
    pattern = re.compile(r"^\s*(?:from|import)\s+pipeline(?:\.|\b)", re.MULTILINE)
    for source in sorted((REPO / "app").glob("*.py")):
        text = source.read_text(encoding="utf-8")
        assert not pattern.search(text), source.name


def test_provider_key_never_reaches_the_task_snapshot_or_journal(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sentinel = "sk-multiclass-test-should-never-be-persisted"
    monkeypatch.setenv("DEEPSEEK_API_KEY", sentinel)
    created = client.post("/api/tasks", json={"fixture_id": V2_FIXTURE_ID}).json()
    task = client.get(f"/api/tasks/{created['id']}").json()
    assert sentinel not in json.dumps(task)
    journal = client.get(f"/api/tasks/{created['id']}/journal").json()
    assert sentinel not in json.dumps(journal)
    for row in client.get("/api/tasks").json()["tasks"]:
        assert sentinel not in json.dumps(row)


def test_live_audit_is_limited_to_the_signed_class(client: TestClient) -> None:
    legacy = client.post("/api/tasks", json={}).json()
    audit = client.get(f"/api/tasks/{legacy['id']}/audit").json()
    assert audit["class_supported"] is True
    assert audit["defect_class"] == "stack-buffer-overflow"
    v2 = client.post("/api/tasks", json={"fixture_id": V2_FIXTURE_ID}).json()
    blocked = client.post(f"/api/tasks/{v2['id']}/audit/live", json={})
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["code"] == "audit_unsupported"
