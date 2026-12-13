"""Tests for the schema-3 audit path (issue #96, remaining sub-item)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from pipeline.audit.harness import run_audit

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "null-deref-01"

_GUARD_SOURCE = "test {destination}, {destination}\njnz .valid\n"


def _mock_v3_record() -> dict:
    return {
        "prompt_sha256": "a" * 64,
        "response_sha256": "b" * 64,
        "model": "deepseek-v4-pro",
        "usage": {"total_tokens": 100},
        "schema_valid": True,
        "plan": {
            "action": "site_guard",
            "guard": {
                "language": "asm",
                "source": _GUARD_SOURCE,
                "estimated_size_bytes": 24,
            },
        },
        "raw": "{}",
        "error": None,
    }


def test_audit_v3_mock_guard_compiles_via_dsl() -> None:
    from pipeline.repair.dsl import compile_guard

    with mock.patch("pipeline.audit.harness.run_plan", return_value=_mock_v3_record()) as rp:
        records = run_audit(
            {"schema_version": 2},
            {"schema_version": 1},
            {"input": "A"},
            runs=1,
            plan_schema_version=3,
            finding={"roles": {"destination": "rdi"}},
            contract_sha256="c" * 64,
            fixture_id="null-deref-01",
            api_key="x",
            model="deepseek-v4-pro",
        )
    kwargs = rp.call_args.kwargs
    assert kwargs["plan_schema_version"] == 3
    assert kwargs["finding"] == {"roles": {"destination": "rdi"}}
    assert records[0]["schema_valid"] is True

    guard = records[0]["plan"]["guard"]
    stub = compile_guard(
        guard["source"],
        roles={"destination": "rdi"},
        parameters={},
        entry_vaddr=0x401400,
        target_vaddr=0x401060,
        message=b"ERROR: input exceeds destination capacity\n",
    )
    assert isinstance(stub.blob, bytes) and stub.blob


def test_audit_cli_v3_requires_a_finding() -> None:
    from pipeline.audit import __main__ as audit_main

    with pytest.raises(SystemExit) as excinfo:
        audit_main.main(
            [
                "--fixture-dir",
                str(FIXTURE),
                "--plan-schema-version",
                "3",
                "--runs",
                "1",
            ]
        )
    assert "requires --finding" in str(excinfo.value)
