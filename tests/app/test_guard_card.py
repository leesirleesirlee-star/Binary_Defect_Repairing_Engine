"""Console guard-card rendering for schema-3 plans (#97).

Schema-3 tasks render the model-authored guard card (action, guard source,
roles_used, compiled stub bytes/disassembly and the approval wording).
Template and AI plans never render a guard card and never carry a success
label: only a persisted verdict can produce one.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import guard_card, template_plan
from app import tasks as tasks_module
from app.main import app
from app.render import MISSING, SUCCESS_OUTCOME

ROOT = Path(__file__).resolve().parents[2]
V3_EXAMPLE = ROOT / "schemas" / "examples" / "FixPlanV3.example.json"
STUB_RECORD = {
    "bytes_hex": "48 85 ff 75 03",
    "disassembly": ["48 85 ff        test rdi, rdi", "75 03           jne +3"],
}


@pytest.fixture()
def client() -> TestClient:
    with TestClient(app) as test_client:
        session = test_client.get("/api/session")
        assert session.status_code == 200
        test_client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
        yield test_client


def _v3_plan() -> dict:
    return json.loads(V3_EXAMPLE.read_text(encoding="utf-8"))


def _template_plan() -> dict:
    return {
        "schema_version": 2,
        "model": {
            "provider": template_plan.TEMPLATE_MODEL["provider"],
            "name": template_plan.TEMPLATE_MODEL["name"],
            "prompt_sha256": "a" * 64,
        },
    }


def _ai_plan() -> dict:
    return {
        "schema_version": 2,
        "model": {"provider": "deepseek", "name": "deepseek-v4-pro", "prompt_sha256": "b" * 64},
    }


def test_schema3_guard_card_renders_action_source_roles_and_compiled_stub() -> None:
    html = guard_card.render_guard_card(_v3_plan(), STUB_RECORD)
    assert "site_guard" in html
    assert "test {destination}, {destination}" in html
    assert "jnz .valid" in html
    assert "roles_used: destination" in html
    assert "48 85 ff 75 03" in html
    assert "test rdi, rdi" in html
    assert guard_card.GUARD_APPROVAL_WORDING in html
    assert "success" not in html
    assert SUCCESS_OUTCOME not in html


def test_guard_card_without_persisted_stub_is_missing_not_success() -> None:
    html = guard_card.render_guard_card(_v3_plan(), None)
    assert MISSING in html
    assert guard_card.GUARD_APPROVAL_WORDING in html
    assert "success" not in html
    assert SUCCESS_OUTCOME not in html


def test_guard_card_escapes_model_authored_text() -> None:
    """M1 review (PR #148): every model-authored string is HTML-escaped.

    The guard source, the roles_used list and the compiled stub record are
    model/persisted text; the card must never emit them as raw markup.
    """
    plan = {
        "schema_version": 3,
        "action": "site_guard",
        "guard": {
            "language": "asm",
            "source": '<script>alert("x")</script> jnz .valid',
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination", "<img src=x onerror=alert(1)>"],
    }
    hostile_stub = {
        "bytes_hex": "<b>48</b> 85 ff",
        "disassembly": ["<i>test</i> rdi, rdi & jne"],
    }
    html = guard_card.render_guard_card(plan, hostile_stub)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "<img" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<b>" not in html
    assert "&lt;b&gt;48&lt;/b&gt;" in html
    assert "<i>" not in html
    assert "&lt;i&gt;test&lt;/i&gt;" in html
    assert "&amp; jne" in html
    assert guard_card.GUARD_APPROVAL_WORDING in html
    assert "success" not in html
    assert SUCCESS_OUTCOME not in html


def test_template_plan_has_no_success_label() -> None:
    template = _template_plan()
    assert guard_card.render_plan_note(template) == template_plan.PROVENANCE_EN
    html = guard_card.render_guard_card(template, STUB_RECORD)
    assert guard_card.GUARD_APPROVAL_WORDING not in html
    assert template_plan.PROVENANCE_EN in html
    assert "success" not in html
    assert SUCCESS_OUTCOME not in html


def test_ai_plan_has_no_success_label() -> None:
    ai = _ai_plan()
    assert guard_card.render_plan_note(ai) == MISSING
    html = guard_card.render_guard_card(ai, STUB_RECORD)
    assert guard_card.GUARD_APPROVAL_WORDING not in html
    assert "success" not in html
    assert SUCCESS_OUTCOME not in html


def test_guard_card_facts_are_honest_for_missing_fields() -> None:
    facts = guard_card.guard_card_facts({})
    assert facts == {
        "action": MISSING,
        "guard_source": MISSING,
        "roles_used": MISSING,
        "estimated_size_bytes": MISSING,
    }
    facts = guard_card.guard_card_facts(_v3_plan())
    assert facts["action"] == "site_guard"
    assert facts["roles_used"] == "destination"
    assert facts["guard_source"].startswith("test {destination}, {destination}")


def test_compiled_stub_facts_validates_the_record_shape() -> None:
    assert guard_card.compiled_stub_facts(None) == {
        "bytes_hex": MISSING,
        "disassembly": MISSING,
    }
    assert guard_card.compiled_stub_facts({"bytes_hex": "", "disassembly": []}) == {
        "bytes_hex": MISSING,
        "disassembly": MISSING,
    }
    assert guard_card.compiled_stub_facts({"bytes_hex": "ab", "disassembly": ["line"]}) == {
        "bytes_hex": "ab",
        "disassembly": "line",
    }
    assert guard_card.compiled_stub_facts({"bytes_hex": "ab", "disassembly": "oops"}) == {
        "bytes_hex": "ab",
        "disassembly": MISSING,
    }


def test_plan_card_endpoint_renders_the_schema3_guard_card(client: TestClient) -> None:
    response = client.post("/api/tasks", json={})
    assert response.status_code == 201
    task_id = response.json()["id"]
    try:
        plan_path = ROOT / "var" / "plans" / "guard-card-v3-test.json"
        plan_path.parent.mkdir(parents=True, exist_ok=True)
        plan_path.write_text(json.dumps(_v3_plan(), sort_keys=True), encoding="utf-8")
        stub_dir = ROOT / "var" / "artifacts" / task_id
        stub_dir.mkdir(parents=True, exist_ok=True)
        (stub_dir / "guard-stub.json").write_text(
            json.dumps(STUB_RECORD), encoding="utf-8"
        )
        task = tasks_module.get(task_id)
        task["plan"] = "var/plans/guard-card-v3-test.json"
        tasks_module.update(task)

        payload = client.get(f"/api/tasks/{task_id}/plan-card").json()
        assert payload["task_id"] == task_id
        assert payload["schema_version"] == 3
        assert payload["approval_wording"] == guard_card.GUARD_APPROVAL_WORDING
        assert payload["plan_note"] == guard_card.GUARD_APPROVAL_WORDING
        assert payload["facts"]["action"] == "site_guard"
        assert payload["facts"]["roles_used"] == "destination"
        assert payload["compiled_stub"]["bytes_hex"] == "48 85 ff 75 03"
        assert payload["compiled_stub"]["disassembly"].startswith("48 85 ff")
        html = payload["guard_card"]
        assert "site_guard" in html
        assert "test {destination}, {destination}" in html
        assert "48 85 ff 75 03" in html
        assert guard_card.GUARD_APPROVAL_WORDING in html
        assert "success" not in html
        assert SUCCESS_OUTCOME not in html
    finally:
        client.delete(f"/api/tasks/{task_id}")


def test_plan_card_endpoint_template_plan_has_no_success_label(
    client: TestClient,
) -> None:
    response = client.post("/api/tasks", json={})
    assert response.status_code == 201
    task_id = response.json()["id"]
    try:
        plan_path = ROOT / "var" / "plans" / "guard-card-template-test.json"
        plan_path.parent.mkdir(parents=True, exist_ok=True)
        plan_path.write_text(json.dumps(_template_plan(), sort_keys=True), encoding="utf-8")
        task = tasks_module.get(task_id)
        task["plan"] = "var/plans/guard-card-template-test.json"
        tasks_module.update(task)

        payload = client.get(f"/api/tasks/{task_id}/plan-card").json()
        assert payload["schema_version"] == 2
        assert payload["guard_card"] is None
        assert payload["approval_wording"] is None
        assert payload["plan_note"] == template_plan.PROVENANCE_EN
        assert SUCCESS_OUTCOME not in payload["plan_note"]
        assert "success" not in payload["plan_note"].lower()
        assert payload["facts"]["action"] == MISSING
    finally:
        client.delete(f"/api/tasks/{task_id}")


def test_guard_card_renders_predicate_ir_intent_source() -> None:
    """A FixPlanV3 intent plan (guard.source as a JSON string) renders indented (#169)."""
    predicate = {
        "op": "not",
        "child": {
            "op": "eq",
            "lhs": {"kind": "operand", "name": "destination"},
            "rhs": {"kind": "constant", "value": 0},
        },
    }
    plan = {
        "schema_version": 3,
        "plan_id": "p",
        "action": "site_guard",
        "guard": {
            "language": "intent",
            "source": json.dumps(predicate),
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination"],
    }
    facts = guard_card.guard_card_facts(plan)
    assert facts["guard_source"] != MISSING
    assert '"op"' in facts["guard_source"]
    assert "destination" in facts["guard_source"]
    assert "\n" in facts["guard_source"]  # pretty-printed, not one long line
    card = guard_card.render_guard_card(plan)
    assert '"op"' in card
    assert "destination" in card
    assert "<script" not in card


def test_guard_card_malformed_intent_source_shown_verbatim() -> None:
    """A malformed intent source is shown verbatim, never hidden (#174 review)."""
    plan = {
        "schema_version": 3,
        "action": "site_guard",
        "guard": {
            "language": "intent",
            "source": "<script>alert(1)</script> not-json",
            "estimated_size_bytes": 24,
        },
        "roles_used": [],
    }
    facts = guard_card.guard_card_facts(plan)
    assert facts["guard_source"] == "<script>alert(1)</script> not-json"
    card = guard_card.render_guard_card(plan)
    assert "<script>" not in card
    assert "&lt;script&gt;" in card
