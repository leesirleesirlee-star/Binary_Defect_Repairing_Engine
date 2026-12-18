"""Provider metadata capture tests for guard_authoring (#357)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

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


def test_guard_authoring_persists_safe_provider_metadata() -> None:
    plan = json.loads(PLAN.read_text(encoding="utf-8"))
    content = json.dumps(plan)

    def fake_chat(system: str, user: str, key: str, model: str):
        return {
            "id": "req-guard-001",
            "model": "deepseek-flash",
            "choices": [{"finish_reason": "stop", "message": {"content": content}}],
            "usage": {
                "prompt_tokens": 10,
                "completion_tokens": 20,
                "total_tokens": 30,
                "api_key": "sk-secret",
            },
            "headers": {"Authorization": "Bearer sk-secret"},
            "created": 1700000000,
        }

    record = guard_authoring.author_scan_guard(
        fixture_dir=FIXTURE,
        finding=_finding(),
        model="deepseek-chat",
        api_key="sk-test-key-not-logged",
        chat_fn=fake_chat,
    )
    assert record["schema_valid"] is True, record["error"]
    assert record["provider_request_id"] == "req-guard-001"
    assert record["request_id_status"] == "available"
    assert record["response_metadata"]["provider_request_id"] == "req-guard-001"
    assert record["response_metadata"]["model"] == "deepseek-flash"
    assert record["response_metadata"]["finish_reason"] == "stop"
    assert record["response_metadata"]["usage"]["total_tokens"] == 30
    assert "api_key" not in record["response_metadata"]["usage"]
    assert record["response_sha256"] == hashlib.sha256(content.encode()).hexdigest()
    serialized = json.dumps(record)
    assert "sk-secret" not in serialized
    assert "sk-test-key-not-logged" not in serialized
    assert "Bearer" not in serialized
    # Strategy artifact / plan binding semantics stay unchanged.
    assert record["plan"]["action"] == "site_guard"
    assert record["plan"]["guard"]["language"] == "asm"


def test_guard_authoring_missing_id_and_malformed_response_are_explicit() -> None:
    def no_id_chat(system: str, user: str, key: str, model: str):
        return {
            "model": "deepseek-flash",
            "choices": [{"message": {"content": "not json"}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2, "total_tokens": 3},
        }

    record = guard_authoring.author_scan_guard(
        fixture_dir=FIXTURE,
        finding=_finding(),
        api_key="test-key",
        chat_fn=no_id_chat,
    )
    assert record["schema_valid"] is False
    assert record["provider_request_id"] is None
    assert record["request_id_status"] == "not_provided_by_provider"
    assert record["response_metadata"]["provider_request_id"] is None
    assert record["response_sha256"] == hashlib.sha256(b"not json").hexdigest()

    def malformed_chat(system: str, user: str, key: str, model: str):
        return {
            "id": "req-guard-malformed",
            "choices": [],
            "model": "deepseek-flash",
            "usage": {"total_tokens": 1},
        }

    malformed = guard_authoring.author_scan_guard(
        fixture_dir=FIXTURE,
        finding=_finding(),
        api_key="test-key",
        chat_fn=malformed_chat,
    )
    assert malformed["schema_valid"] is False
    assert malformed["error"] == "malformed provider response"
    assert malformed["provider_request_id"] == "req-guard-malformed"
    assert malformed["request_id_status"] == "available"
    assert malformed["response_metadata"]["provider_request_id"] == "req-guard-malformed"
    assert malformed["response_sha256"] is None
