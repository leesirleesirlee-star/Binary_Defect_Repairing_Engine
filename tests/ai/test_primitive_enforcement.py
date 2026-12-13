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
        # #162: the closed mechanism (guard | skip | replace), not a per-class
        # primitive; error_kind stays as AI context.
        "mechanism": "skip",
    }


def test_required_action_mapping() -> None:
    # #162: the router/sanitizer emit exactly three mechanisms; the per-class
    # primitive names (length_guard/null_guard/dsl_site_guard/...) were removed
    # from the dispatch vocabulary and only keep the unknown-mechanism fallback.
    assert required_action("guard") == "site_guard"
    assert required_action("skip") == "bypass_call"
    assert required_action("replace") == "literalize_format"
    assert required_action(None) == "site_guard"  # backward-compatible fallback
    assert required_action("length_guard") == "site_guard"  # legacy, never dispatched


def test_validate_primitive_accepts_match_and_rejects_mismatch() -> None:
    assert validate_primitive({"action": "bypass_call"}, "skip")["ok"] is True
    result = validate_primitive({"action": "site_guard"}, "skip")
    assert result["ok"] is False
    assert result["expected"] == "bypass_call"
    assert result["actual"] == "site_guard"


def test_derived_prompt_uses_bypass_action_not_hardcoded_site_guard() -> None:
    prompt = build_prompt_v3_derived(_finding("skip"), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=bypass_call" in payload["instruction"]
    assert "action=site_guard" not in payload["instruction"]


def test_derived_prompt_maps_guard_and_replace_mechanisms() -> None:
    # #162: guard stays site_guard; replace maps to literalize_format.
    guard_prompt = json.loads(
        build_prompt_v3_derived(_finding("guard"), VIEW, CASES, LOC)["user"]
    )
    assert "action=site_guard" in guard_prompt["instruction"]
    replace_prompt = json.loads(
        build_prompt_v3_derived(_finding("replace"), VIEW, CASES, LOC)["user"]
    )
    assert "action=literalize_format" in replace_prompt["instruction"]


def test_derived_prompt_defaults_to_site_guard_without_primitive() -> None:
    prompt = build_prompt_v3_derived(_finding(None), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=site_guard" in payload["instruction"]


def test_sanitizer_prompt_carries_bypass_action() -> None:
    # #162: the sanitizer finding carries the "skip" mechanism, not a primitive.
    prompt = build_prompt_from_sanitizer(_finding("skip"), VIEW, CASES, LOC)
    payload = json.loads(prompt["user"])
    assert "action=bypass_call" in payload["instruction"]
