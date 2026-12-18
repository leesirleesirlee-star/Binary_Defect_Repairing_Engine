"""Tests for scan guard-class authoring (#356)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.ai import guard_authoring

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "over-read-01"
PLAN = ROOT / "docs" / "plan" / "evidence" / "live-over-read-2026-12-12" / "plan.json"


def _finding() -> dict:
    return {
        "defect_class": "buffer-over-read",
        "cwe": "CWE-125",
        "function": "handle",
        "address": "0x40145e",
        "instruction": "call puts@plt",
        "confidence": 0.95,
        "status": "confirmed_by_analysis",
        "evidence": ["frozen fixture site"],
        "roles": {"destination": "rdi"},
        "roles_used": ["destination"],
        "primitive": "dsl_site_guard",
    }


def _localisation() -> dict:
    return {
        "primary_call_site": "0x40145e",
        "primary_target_symbol": "puts@plt",
        "call_site": "0x40145e",
        "instruction": "call puts@plt",
        "function": "handle",
    }


def test_scan_prompt_requests_bounded_asm_scan_without_reserved_labels() -> None:
    cases = json.loads((FIXTURE / "cases" / "cases.json").read_text())["cases"]
    prompt = guard_authoring.build_scan_guard_prompt(
        _finding(), {"functions": []}, cases, _localisation()
    )
    payload = json.loads(prompt["user"])
    instruction = payload["instruction"]
    assert "guard.language=asm" in instruction
    assert "do NOT define .valid or .reject labels" in instruction
    assert "capacity_bytes" in instruction
    assert "{source}" in instruction
    assert payload["guard_class"] == "buffer-over-read"
    expected = hashlib.sha256(
        (prompt["system"] + "\n\n" + prompt["user"]).encode("utf-8")
    ).hexdigest()
    assert prompt["prompt_sha256"] == expected
    assert "fixtures/over-read-01/build" not in prompt["system"] + prompt["user"]


def test_scan_prompt_rejects_non_scan_class() -> None:
    finding = _finding()
    finding["defect_class"] = "null-pointer-dereference"
    with pytest.raises(ValueError, match="scan guard classes"):
        guard_authoring.build_scan_guard_prompt(
            finding, {"functions": []}, [], _localisation()
        )


def test_author_scan_guard_binds_valid_asm_plan(monkeypatch) -> None:
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    content = json.dumps(plan)
    calls: list[tuple[str, str, str, str]] = []

    def fake_chat(system: str, user: str, key: str, model: str):
        calls.append((system, user, key, model))
        return {
            "model": "deepseek-flash",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
        }

    record = guard_authoring.author_scan_guard(
        fixture_dir=FIXTURE,
        finding=_finding(),
        model="deepseek-chat",
        api_key="test-key-not-logged",
        chat_fn=fake_chat,
    )
    assert record["schema_valid"] is True, record["error"]
    assert len(calls) == 1
    assert calls[0][2] == "test-key-not-logged"
    assert record["response_sha256"] == hashlib.sha256(content.encode()).hexdigest()
    bound = record["plan"]
    assert bound["fixture_id"] == "over-read-01"
    assert bound["action"] == "site_guard"
    assert bound["guard"]["language"] == "asm"
    assert bound["model"]["prompt_sha256"] == record["prompt_sha256"]
    assert bound["contract_sha256"] == hashlib.sha256(
        (FIXTURE / "contract.json").read_bytes()
    ).hexdigest()
    assert "test-key-not-logged" not in json.dumps(record)


def test_author_scan_guard_rejects_invalid_json_without_retry() -> None:
    def fake_chat(system: str, user: str, key: str, model: str):
        return {"model": "deepseek-flash", "choices": [{"message": {"content": "not json"}}]}

    record = guard_authoring.author_scan_guard(
        fixture_dir=FIXTURE,
        finding=_finding(),
        api_key="test-key",
        chat_fn=fake_chat,
    )
    assert record["schema_valid"] is False
    assert record["plan"] is None
    assert record["error"]


def test_author_scan_guard_legacy_contract_uses_finding_class(monkeypatch) -> None:
    stack = ROOT / "fixtures" / "stack-overflow-01"
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    content = json.dumps(plan)

    def fake_chat(system: str, user: str, key: str, model: str):
        return {
            "model": "deepseek-flash",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

    finding = _finding()
    finding.update(
        {
            "defect_class": "stack-buffer-overflow",
            "cwe": "CWE-121",
            "address": "0x401194",
            "instruction": "call strcpy@plt",
            "roles": {"destination": "rdi", "source": "rsi"},
            "roles_used": ["destination", "source"],
        }
    )
    record = guard_authoring.author_scan_guard(
        fixture_dir=stack,
        finding=finding,
        site="0x401194",
        target_symbol="strcpy@plt",
        function="handle",
        api_key="test-key",
        chat_fn=fake_chat,
    )
    assert record["schema_valid"] is True, record["error"]
    assert record["plan"]["defect_class"] == "stack-buffer-overflow"
    assert record["plan"]["cwe"] == "CWE-121"
    assert record["plan"]["fixture_id"] == "stack-overflow-01"
    assert record["plan"]["contract_sha256"] == hashlib.sha256(
        (stack / "contract.json").read_bytes()
    ).hexdigest()
