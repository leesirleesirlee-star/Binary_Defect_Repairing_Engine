"""Tests for the FixPlanV3 guard-authoring path in the provider (issue #96).

The model authors a guard program over roles; the provider must bind the trusted
identity, validate the plan against FixPlanV3, reject a role the finding does not
bind, and leave the guard compilable by ``dsl.compile_guard``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from unittest import mock

import jsonschema
import pytest

from pipeline.ai.prompt import build_prompt_v3
from pipeline.ai.provider import ProviderError, load_fixplan_schema, run_plan
from pipeline.repair.dsl import compile_guard

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "null-deref-01"
CONTRACT_BYTES = (FIXTURE / "contract.json").read_bytes()
CONTRACT = json.loads(CONTRACT_BYTES)
MANIFEST = json.loads((FIXTURE / "fixture-manifest.json").read_text(encoding="utf-8"))
FINDING = json.loads(
    (ROOT / "schemas" / "examples" / "FindingV3.example.json").read_text(encoding="utf-8")
)
CONTRACT_SHA = hashlib.sha256(CONTRACT_BYTES).hexdigest()

VIEW = {"schema_version": 1, "instructions": [], "functions": {}}
POC = {"input": "A" * 64, "observed_output": {"signal": "SIGSEGV"}}
GUARD = "test {destination}, {destination}\njnz .valid\n"


def _parameters() -> dict[str, int]:
    return {
        key: value
        for key, value in MANIFEST["parameters"].items()
        if isinstance(value, int) and not isinstance(value, bool)
    }


def _plan() -> dict:
    return {
        "schema_version": 3,
        "plan_id": "plan-null-guard-v3",
        "fixture_id": "null-deref-01",
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "contract_sha256": "0" * 64,
        "model": {
            "provider": "deepseek",
            "name": "deepseek-chat",
            "prompt_sha256": "0" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": "0x401418",
            "instruction": "call 0x401060",
            "cwe": "CWE-476",
            "confidence": 0.9,
            "evidence": ["a NULL destination can reach this call"],
        },
        "root_cause": "a NULL destination reaches the copy call",
        "action": "site_guard",
        "guard": {
            "language": "asm",
            "source": GUARD,
            "estimated_size_bytes": 24,
        },
        "roles_used": ["destination"],
        "accept": "tail_jump_site_target",
        "reject": {"message_criterion": "invalid_stderr", "exit_code": 1},
        "valid_path": "a non-NULL destination continues to the original call target",
        "invalid_path": "NULL is rejected with the contract message and exit 1",
        "stated_criteria_coverage": [
            {"criterion": "invalid_response", "how": "write the message and exit 1"}
        ],
        "assumptions": [],
        "uncertainties": ["no guest observation on this host"],
        "verification_proposal": ["run the PoC in the guest"],
    }


def _provider_record(
    plan: dict,
    *,
    contract: dict = CONTRACT,
    finding: dict | None = FINDING,
    plan_schema_version: int | None = 3,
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
            VIEW,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            finding=finding,
            plan_schema_version=plan_schema_version,
        )
    return content, record


def test_fixplan_v3_is_a_known_schema_generation() -> None:
    assert load_fixplan_schema(3)["title"] == "FixPlanV3"


def test_the_finding_role_binding_validates_against_the_v3_schema() -> None:
    schema = json.loads(
        (ROOT / "schemas" / "FindingV3.schema.json").read_text(encoding="utf-8")
    )
    jsonschema.validate(FINDING, schema)


def test_v3_provider_binds_identity_and_validates_the_guard_plan() -> None:
    plan = _plan()
    plan["fixture_id"] = "wrong-fixture"
    plan["defect_class"] = "use-after-free"
    plan["cwe"] = "CWE-416"
    content, record = _provider_record(plan)
    assert record["schema_valid"] is True
    assert record["raw"] == content
    bound = record["plan"]
    assert bound["fixture_id"] == CONTRACT["fixture_id"]
    assert bound["defect_class"] == CONTRACT["defect_class"]
    assert bound["cwe"] == CONTRACT["cwe"]
    assert bound["contract_sha256"] == CONTRACT_SHA
    assert bound["model"]["prompt_sha256"] == record["prompt_sha256"]
    assert record["prompt_sha256"] == build_prompt_v3(
        CONTRACT, FINDING, VIEW, POC
    )["prompt_sha256"]


def test_mock_provider_guard_compiles_with_the_manifest_binding() -> None:
    _, record = _provider_record(_plan())
    source = record["plan"]["guard"]["source"]
    message = MANIFEST["repair"]["error_message"].encode("utf-8")
    stub = compile_guard(
        source,
        roles=MANIFEST["roles"],
        parameters=_parameters(),
        entry_vaddr=int(MANIFEST["reserved_range"]["start"], 16),
        target_vaddr=int(MANIFEST["defect_site"]["target_vaddr"], 16),
        message=message,
    )
    assert stub.code_size > 0
    assert stub.data_size == len(message)
    assert len(stub.blob) == stub.code_size + stub.data_size
    again = compile_guard(
        source,
        roles=MANIFEST["roles"],
        parameters=_parameters(),
        entry_vaddr=int(MANIFEST["reserved_range"]["start"], 16),
        target_vaddr=int(MANIFEST["defect_site"]["target_vaddr"], 16),
        message=message,
    )
    assert stub == again


def test_v3_rejects_a_plan_without_a_guard() -> None:
    plan = _plan()
    del plan["guard"]
    _, record = _provider_record(plan)
    assert record["schema_valid"] is False


def test_v3_rejects_a_role_the_finding_does_not_bind() -> None:
    plan = _plan()
    plan["roles_used"] = ["size"]
    plan["guard"]["source"] = "test {size}, {size}\njz .valid\n"
    _, record = _provider_record(plan)
    assert record["schema_valid"] is False


def test_v3_accepts_a_role_the_finding_binds() -> None:
    plan = _plan()
    plan["roles_used"] = ["size"]
    plan["guard"]["source"] = "test {size}, {size}\njnz .valid\n"
    finding = dict(FINDING)
    finding["roles"] = {"destination": "rdi", "source": "rsi", "size": "rdx"}
    _, record = _provider_record(plan, finding=finding)
    assert record["schema_valid"] is True


def test_a_non_guard_action_is_not_role_checked() -> None:
    plan = _plan()
    plan["action"] = "bypass_call"
    plan["roles_used"] = ["size"]
    del plan["guard"]
    _, record = _provider_record(plan)
    # Only a site_guard authors a guard over roles; the primitive actions do not.
    assert record["schema_valid"] is True


def test_v3_requires_a_finding() -> None:
    with pytest.raises(ProviderError, match="finding"):
        run_plan(
            CONTRACT,
            VIEW,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            plan_schema_version=3,
        )


def test_a_contract_never_selects_v3_implicitly() -> None:
    _, record = _provider_record(_plan(), plan_schema_version=None)
    # A ContractV2 without an explicit version still validates FixPlanV2.
    assert record["schema_valid"] is False
    assert record["plan"]["schema_version"] == 3


def test_an_unknown_plan_schema_version_is_refused() -> None:
    with pytest.raises(ProviderError, match="unsupported FixPlan schema version"):
        run_plan(
            CONTRACT,
            VIEW,
            POC,
            api_key="x",
            model="deepseek-chat",
            contract_sha256=CONTRACT_SHA,
            finding=FINDING,
            plan_schema_version=4,
        )


def test_v3_without_a_key_never_calls_the_provider() -> None:
    with (
        mock.patch.dict(os.environ, {}, clear=True),
        mock.patch("pipeline.ai.provider.call_chat") as chat,
    ):
        with pytest.raises(ProviderError, match="DEEPSEEK_API_KEY"):
            run_plan(
                CONTRACT,
                VIEW,
                POC,
                contract_sha256=CONTRACT_SHA,
                finding=FINDING,
                plan_schema_version=3,
            )
    chat.assert_not_called()
