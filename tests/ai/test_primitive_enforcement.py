"""Tests for deterministic primitive enforcement (P0-1, the B-line live fix)."""

from __future__ import annotations

import json

from pipeline.ai.prompt import (
    build_prompt_from_sanitizer,
    build_prompt_v3_derived,
    required_action,
    validate_primitive,
)

VIEW = ["0x401400: push rbp", "0x401448: call free@plt", "0x40144e: ret"]
CASES = [{"argv": ["x"]}]
LOC = {
    "function": "handle",
    "primary_call_site": "0x401448",
    "instruction": "call",
    "crash_pc": "0x401448",
}


def _finding(primitive: str | None) -> dict:
    return {
        "defect_class": "use-after-free",
        "cwe": "CWE-416",
        "primitive": primitive,
        "function": "handle",
        "address": "0x401448",
        "instruction": "call",
        "confidence": 0.9,
        "evidence": ["Invalid read of size 8 ... free'd"],
        "roles": {"destination": "rdi", "source": "rsi"},
        "error_kind": "heap-use-after-free",
        "repair_move": "remove-or-defer-deallocation",
    }


def test_required_action_mapping() -> None:
    assert required_action("length_guard") == "site_guard"
    assert required_action("null_guard") == "site_guard"
    assert required_action("dsl_site_guard") == "site_guard"
    assert required_action("bypass_call") == "bypass_call"
    assert required_action("format_literalize") == "literalize_format"
    assert required_action(None) == "site_guard"  # backward-compatible fallback


def test_validate_primitive_accepts_match_and_rejects_mismatch() -> None:
    assert validate_primitive({"action": "bypass_call"}, "bypass_call")["ok"] is True
    result = validate_primitive({"action": "site_guard"}, "bypass_call")
    assert result["ok"] is False
    assert result["expected"] == "bypass_call"
    assert result["actual"] == "site_guard"


def test_derived_prompt_uses_bypass_action_not_hardcoded_site_guard() -> None:
    prompt = build_prompt_v3_derived(_finding("bypass_call"), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=bypass_call" in payload["instruction"]
    assert "action=site_guard" not in payload["instruction"]


def test_derived_prompt_defaults_to_site_guard_without_primitive() -> None:
    prompt = build_prompt_v3_derived(_finding(None), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=site_guard" in payload["instruction"]


def test_sanitizer_prompt_carries_bypass_action() -> None:
    prompt = build_prompt_from_sanitizer(_finding("bypass_call"), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=bypass_call" in payload["instruction"]
