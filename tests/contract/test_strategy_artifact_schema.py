"""Contract tests for the contract-owned StrategyArtifactV1 schema (WS2b schema promotion)."""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "StrategyArtifactV1.schema.json"
ADR_PATH = ROOT / "docs" / "adr" / "ADR-0013-repair-contract-v1-and-s1-job-context.md"


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def test_strategy_artifact_schema_is_valid_and_frozen_in_contract_module() -> None:
    schema = _schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["title"] == "StrategyArtifactV1"
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["required"] == [
        "schema_version",
        "strategy_id",
        "strategy_version",
        "preconditions",
        "guard",
        "reject_plan",
        "patch_intent",
        "validation_plan",
        "expected_invariants",
        "provenance",
    ]
    assert schema["properties"]["schema_version"] == {"const": 1}
    # A strategy artifact never carries a verdict/oracle/test override field.
    for forbidden in (
        "verdict",
        "oracle",
        "oracle_edit",
        "test_override",
        "expected_candidate",
        "expected_output_override",
        "skip_verification",
    ):
        assert forbidden not in schema["properties"], forbidden
    pre = schema["properties"]["preconditions"]
    assert "defect_class" in pre["required"]
    guard = schema["properties"]["guard"]
    assert "site" in guard["required"] and "predicate_ir" in guard["required"]
    assert "reject_plan" in schema["required"]


def test_adr_records_contract_owned_schema_and_repair_dependency() -> None:
    text = ADR_PATH.read_text(encoding="utf-8")
    assert "schemas/StrategyArtifactV1.schema.json" in text
    assert "benchmark/b-line/strategies/strategy-artifact-v1.schema.json" in text
    assert "may_depend_on" in text
    assert "contract-owned" in text
