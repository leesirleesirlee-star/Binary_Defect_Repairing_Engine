"""Tests for the sanitizer-report -> prompt builder (report->prompt wiring)."""

from __future__ import annotations

import json

import pytest

from pipeline.ai.prompt import build_prompt_from_sanitizer

FINDING = {
    "defect_class": "double-free",
    "cwe": "CWE-415",
    # #162: the finding carries the closed repair mechanism (guard | skip |
    # replace), not a per-class primitive; error_kind stays as AI context.
    "primitive": "skip",
    "mechanism": "skip",
    "error_kind": "InvalidFree",
    "sanitizer": "valgrind",
    "confidence": 0.9,
    "evidence": [],
}
VIEW = {"schema_version": 1}
CASES = [{"id": "invalid-64", "argv": ["A" * 64]}]
LOCALISATION = {
    "function": "handle",
    "primary_call_site": "0x40128f",
    "instruction": "call",
}


def test_sanitizer_prompt_embeds_the_finding() -> None:
    prompt = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    payload = json.loads(prompt["user"])
    assert payload["sanitizer_finding"] == FINDING
    assert payload["finding"]["status"] == "confirmed_by_sanitizer"
    assert prompt["prompt_sha256"]
    assert "stated_criteria" not in payload


def test_sanitizer_prompt_hash_is_stable() -> None:
    a = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    b = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assert a["prompt_sha256"] == b["prompt_sha256"]


@pytest.mark.parametrize(
    "marker",
    [
        "Invalid free() / delete / delete[] in handle (vuln.c:12)",
        "build/handle.s",
        "char buf[32]",
    ],
)
def test_sanitizer_prompt_rejects_source_markers_in_the_report(marker: str) -> None:
    finding = dict(FINDING, evidence=[marker])
    with pytest.raises(ValueError, match="source material"):
        build_prompt_from_sanitizer(finding, VIEW, CASES, LOCALISATION)
