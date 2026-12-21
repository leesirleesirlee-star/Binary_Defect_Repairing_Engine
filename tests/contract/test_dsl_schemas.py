"""Contract tests for the guard-DSL schemas (FixPlanV3, FindingV3)."""

from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _schema(name: str) -> dict:
    return _load(SCHEMAS / f"{name}.schema.json")


def _example(name: str) -> dict:
    return _load(EXAMPLES / f"{name}.example.json")


def test_fixplan_v3_schema_and_example() -> None:
    Draft202012Validator.check_schema(_schema("FixPlanV3"))
    errors = list(
        Draft202012Validator(_schema("FixPlanV3")).iter_errors(_example("FixPlanV3"))
    )
    assert not errors, [str(error) for error in errors]


def test_finding_v3_schema_and_example() -> None:
    Draft202012Validator.check_schema(_schema("FindingV3"))
    errors = list(
        Draft202012Validator(_schema("FindingV3")).iter_errors(_example("FindingV3"))
    )
    assert not errors, [str(error) for error in errors]


def test_fixplan_v3_action_vocabulary_is_closed() -> None:
    actions = set(_schema("FixPlanV3")["properties"]["action"]["enum"])
    assert actions == {"site_guard", "bypass_call", "literalize_format"}


def test_fixplan_v3_role_vocabulary_is_closed() -> None:
    roles = set(_schema("FixPlanV3")["properties"]["roles_used"]["items"]["enum"])
    assert roles == {"destination", "source", "size"}


def test_finding_v3_role_registers_are_gprs() -> None:
    gprs = set(_schema("FindingV3")["$defs"]["gpr"]["enum"])
    assert "rdi" in gprs and "rsi" in gprs and "rax" in gprs
    assert "eip" not in gprs and "rip" not in gprs


def test_finding_v3_requires_roles() -> None:
    payload = _example("FindingV3")
    del payload["roles"]
    assert list(Draft202012Validator(_schema("FindingV3")).iter_errors(payload))


def test_dsl_examples_carry_no_source_material() -> None:
    for name in ("FixPlanV3", "FindingV3"):
        text = (EXAMPLES / f"{name}.example.json").read_text(encoding="utf-8")
        assert "vuln.c" not in text
        assert "#include" not in text
        assert "char buf[" not in text
        assert "fixtures/" not in text
