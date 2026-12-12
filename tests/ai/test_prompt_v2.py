"""Tests for the multi-class prompt builder and FixPlanV2 provider binding."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from unittest import mock

import jsonschema
import pytest

from pipeline.ai.prompt import build_prompt_v2, load_system_prompt_v2
from pipeline.ai.provider import ProviderError, run_plan
from pipeline.analyze import build_disassembly_view

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "fixtures" / "null-deref-01"
CONTRACT = json.loads((FIXTURE_DIR / "contract.json").read_text(encoding="utf-8"))
MANIFEST = json.loads(
    (FIXTURE_DIR / "fixture-manifest.json").read_text(encoding="utf-8")
)
POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}
CONTRACT_SHA = hashlib.sha256((FIXTURE_DIR / "contract.json").read_bytes()).hexdigest()
OUTPUT_SCHEMA = json.loads(
    (ROOT / "schemas" / "FixPlanV2.schema.json").read_text(encoding="utf-8")
)
SOURCE_MARKERS = (
    "vuln.c",
    "#include",
    "__attribute__",
    "static void",
    "char buf[",
    "fixtures/",
    "build/",
)


def _view_sha256(view: dict) -> str:
    return hashlib.sha256(json.dumps(view, sort_keys=True).encode("utf-8")).hexdigest()


def _finding(view: dict) -> dict:
    """Build a finding from the fixture manifest, not from a guess."""
    site = MANIFEST["defect_site"]
    return {
        "schema_version": 2,
        "fixture_id": MANIFEST["fixture_id"],
        "defect_class": MANIFEST["defect_class"],
        "cwe": MANIFEST["cwe"],
        "function": CONTRACT["target_function"],
        "address": site["address"],
        "instruction": f"call {site['target']}",
        "confidence": 1.0,
        "status": "confirmed_by_analysis",
        "evidence": [f"call at {site['address']} targets {site['target']}"],
        "view_sha256": _view_sha256(view),
        "class_evidence": [{"label": "site", "value": site["address"]}],
    }


def _plan() -> dict:
    """Build a well-formed FixPlanV2 from the fixture manifest."""
    site = MANIFEST["defect_site"]
    return {
        "schema_version": 2,
        "plan_id": "plan-null-guard-01",
        "fixture_id": MANIFEST["fixture_id"],
        "defect_class": MANIFEST["defect_class"],
        "cwe": MANIFEST["cwe"],
        "contract_sha256": "0" * 64,
        "model": {"provider": "unknown", "name": "unknown", "prompt_sha256": "0" * 64},
        "diagnosis": {
            "function": CONTRACT["target_function"],
            "address": site["address"],
            "instruction": f"call {site['target']}",
            "cwe": MANIFEST["cwe"],
            "confidence": 0.9,
            "evidence": ["the destination pointer can be NULL at this call"],
        },
        "root_cause": "a NULL destination reaches the copy call",
        "primitive": {
            "name": MANIFEST["repair"]["default_primitive"],
            "site_address": site["address"],
            "parameters": {},
        },
        "stub_sketch": {
            "language": "asm",
            "source": "test rdi,rdi; je reject; jmp target",
            "estimated_size_bytes": 48,
        },
        "valid_path": "a non-NULL destination continues to the original call target",
        "invalid_path": "NULL is rejected with the contract message and exit 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "write the message and exit 1"}
        ],
        "assumptions": [],
        "uncertainties": ["the guest observation is not available on this host"],
        "verification_proposal": [
            "run the PoC in the guest",
            "run the 31/32 boundary cases",
        ],
    }


@pytest.fixture(scope="module")
def view() -> dict:
    return build_disassembly_view(FIXTURE_DIR / "vuln.elf")


@pytest.fixture(scope="module")
def finding(view: dict) -> dict:
    return _finding(view)


def _provider_record(
    plan: dict,
    view: dict,
    finding: dict,
    *,
    contract: dict = CONTRACT,
    plan_schema_version: int | None = None,
) -> tuple[str, dict]:
    content = json.dumps(plan)
    response = {
        "choices": [{"message": {"content": content}}],
        "model": "deepseek-chat",
        "usage": {"total_tokens": 9},
    }
    with mock.patch("pipeline.ai.provider.call_chat", return_value=response):
        record = run_plan(
            contract,
            view,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            finding=finding,
            plan_schema_version=plan_schema_version,
        )
    return content, record


def test_fixplan_v2_schema_accepts_a_manifest_plan() -> None:
    jsonschema.validate(_plan(), OUTPUT_SCHEMA)


def test_finding_matches_finding_v2_schema(view: dict, finding: dict) -> None:
    schema = json.loads(
        (ROOT / "schemas" / "FindingV2.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(finding, schema)


def test_system_prompt_names_the_primitive_catalogue() -> None:
    system = load_system_prompt_v2()
    assert "FixPlanV2" in system
    assert "allowed_edits.primitives" in system
    for primitive in (
        "length_guard",
        "null_guard",
        "bypass_call",
        "format_literalize",
    ):
        assert primitive in system


def test_prompt_hash_is_stable(view: dict, finding: dict) -> None:
    first = build_prompt_v2(CONTRACT, finding, view, POC)
    second = build_prompt_v2(CONTRACT, finding, view, POC)
    assert first == second
    expected = hashlib.sha256(
        (first["system"] + "\n\n" + first["user"]).encode("utf-8")
    ).hexdigest()
    assert first["prompt_sha256"] == expected
    assert len(first["prompt_sha256"]) == 64


def test_user_payload_has_class_primitives_and_schema(view: dict, finding: dict) -> None:
    prompt = build_prompt_v2(CONTRACT, finding, view, POC)
    payload = json.loads(prompt["user"])
    assert payload["defect_class"] == CONTRACT["defect_class"]
    assert payload["cwe"] == CONTRACT["cwe"]
    assert payload["target_function"] == CONTRACT["target_function"]
    assert payload["allowed_primitives"] == CONTRACT["allowed_edits"]["primitives"]
    assert payload["stated_criteria"] == CONTRACT["stated_criteria"]
    assert payload["finding"]["address"] == MANIFEST["defect_site"]["address"]
    assert payload["disassembly_view"]["schema_version"] == 1
    assert payload["output_schema"]["title"] == "FixPlanV2"
    assert isinstance(payload["instruction"], str) and payload["instruction"]


def test_prompt_has_no_source_markers(view: dict, finding: dict) -> None:
    prompt = build_prompt_v2(CONTRACT, finding, view, POC)
    text = prompt["system"] + "\n" + prompt["user"]
    for marker in SOURCE_MARKERS:
        assert marker not in text


def test_prompt_rejects_a_source_path_injected_through_the_view(
    view: dict, finding: dict
) -> None:
    injected = json.loads(json.dumps(view))
    injected["elf"]["sha256"] = "fixtures/null-deref-01/build/vuln.c"
    with pytest.raises(ValueError, match="source material"):
        build_prompt_v2(CONTRACT, finding, injected, POC)


def test_prompt_rejects_a_source_path_injected_through_the_finding(
    view: dict, finding: dict
) -> None:
    injected = dict(finding)
    injected["notes"] = "the assembly listing lives in build/handle.s"
    with pytest.raises(ValueError, match="source material"):
        build_prompt_v2(CONTRACT, injected, view, POC)


def test_prompt_rejects_a_source_buffer_declaration(view: dict, finding: dict) -> None:
    injected = dict(finding)
    injected["notes"] = "char buf[32]; strcpy(buf, argv[1]);"
    with pytest.raises(ValueError, match="source material"):
        build_prompt_v2(CONTRACT, injected, view, POC)


def test_provider_binds_v2_identity_and_keeps_the_raw_response(
    view: dict, finding: dict
) -> None:
    plan = _plan()
    plan["fixture_id"] = "wrong-fixture"
    plan["defect_class"] = "use-after-free"
    plan["cwe"] = "CWE-416"
    plan["contract_sha256"] = "f" * 64
    content, record = _provider_record(plan, view, finding)
    assert record["schema_valid"] is True
    assert record["raw"] == content
    assert record["response_sha256"] == hashlib.sha256(content.encode("utf-8")).hexdigest()
    bound = record["plan"]
    assert bound["fixture_id"] == CONTRACT["fixture_id"]
    assert bound["defect_class"] == CONTRACT["defect_class"]
    assert bound["cwe"] == CONTRACT["cwe"]
    assert bound["contract_sha256"] == CONTRACT_SHA
    assert bound["model"]["prompt_sha256"] == record["prompt_sha256"]
    assert record["prompt_sha256"] == build_prompt_v2(
        CONTRACT, finding, view, POC
    )["prompt_sha256"]


def test_provider_rejects_a_primitive_outside_the_contract(
    view: dict, finding: dict
) -> None:
    plan = _plan()
    plan["primitive"]["name"] = "length_guard"
    _, record = _provider_record(plan, view, finding)
    assert record["schema_valid"] is False
    assert record["plan"]["primitive"]["name"] == "length_guard"


def test_contract_v2_requires_a_finding(view: dict) -> None:
    with pytest.raises(ProviderError, match="finding"):
        run_plan(
            CONTRACT,
            view,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
        )


def test_explicit_plan_schema_version_selects_v2(view: dict, finding: dict) -> None:
    contract = {
        key: value for key, value in CONTRACT.items() if key != "schema_version"
    }
    _, record = _provider_record(
        _plan(), view, finding, contract=contract, plan_schema_version=2
    )
    assert record["schema_valid"] is True
