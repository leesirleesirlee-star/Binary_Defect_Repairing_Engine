"""Tests for the automatic sanitizer-report -> prompt -> patch prototype."""

from __future__ import annotations

from pathlib import Path

from pipeline.verify.case_oracle import verify_cases_only
from scripts.auto_repair import (
    NOP5,
    _segments,
    _vaddr_to_offset,
    repair,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
EVIDENCE = ROOT / "docs" / "plan" / "evidence" / "local-2026-12-12"

OVER_READ_REPORT = """==1== Invalid read of size 1
==1==    at 0x40145E: handle
==1==  Address 0x4 is 0 bytes after a block of size 32
"""

NULL_REPORT = "AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x401432)\n"

DOUBLE_FREE_REPORT = """==2== Invalid free() / delete / delete[] / realloc()
==2==    at 0x40128F: handle
==2==  Address 0x4 is 0 bytes inside a block of size 32 free'd
"""


def _repair(
    fixture: str,
    report: str,
    *,
    site: str | None,
    target: str | None,
    capacity: int = 32,
    out: Path,
    triage_only: bool = False,
) -> dict:
    binary = FIXTURES / fixture / "vuln.elf"
    report_path = out / "report.txt"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8")
    return repair(
        binary=binary,
        report_text=report,
        cases=FIXTURES / fixture / "cases" / "cases.json",
        capacity=capacity,
        site=site,
        target=target,
        out_dir=out,
        triage_only=triage_only,
    )


def test_over_read_report_is_routed_and_patched(tmp_path: Path) -> None:
    result = _repair(
        "over-read-01",
        OVER_READ_REPORT,
        site="0x40145e",
        target="puts@plt",
        out=tmp_path / "over-read",
    )
    assert result["status"] == "patched"
    assert result["finding"]["error_kind"] == "buffer-over-read"
    assert result["primitive"] == "dsl_site_guard"
    assert result["roles"] == {"destination": "rdi"}
    candidate = (tmp_path / "over-read" / "candidate.elf").read_bytes()
    offsets = _vaddr_to_offset(0x40145E, _segments(candidate))
    assert candidate[offsets] == 0xE8
    assert result["candidate_sha256"] != result["original_sha256"]


def test_double_free_report_uses_bypass_patch(tmp_path: Path) -> None:
    result = _repair(
        "double-free-01",
        DOUBLE_FREE_REPORT,
        site="0x40128f",
        target="free@plt",
        out=tmp_path / "double-free",
    )
    assert result["status"] == "patched"
    assert result["finding"]["error_kind"] == "double-free"
    assert result["primitive"] == "bypass_call"
    candidate = (tmp_path / "double-free" / "candidate.elf").read_bytes()
    offset = _vaddr_to_offset(0x40128F, _segments(candidate))
    assert candidate[offset : offset + 5] == NOP5


def test_null_report_is_patched(tmp_path: Path) -> None:
    result = _repair(
        "null-deref-01",
        NULL_REPORT,
        site="0x401432",
        target="strcpy@plt",
        out=tmp_path / "null",
    )
    assert result["status"] == "patched"
    assert result["primitive"] == "null_guard"
    candidate = (tmp_path / "null" / "candidate.elf").read_bytes()
    offset = _vaddr_to_offset(0x401432, _segments(candidate))
    assert candidate[offset] == 0xE8


def test_triage_only_assembles_prompt_without_patching(tmp_path: Path) -> None:
    result = _repair(
        "null-deref-01",
        NULL_REPORT,
        site="0x401432",
        target="strcpy@plt",
        out=tmp_path / "triage",
        triage_only=True,
    )
    assert result["status"] == "triaged"
    prompt = result["prompt"]
    assert "sanitizer_finding" in prompt["user"]
    assert "SEGV" in prompt["user"]
    assert "no human contract was used" in prompt["user"]
    assert not (tmp_path / "triage" / "candidate.elf").exists()


def test_unsupported_report_is_refused(tmp_path: Path) -> None:
    result = repair(
        binary=FIXTURES / "null-deref-01" / "vuln.elf",
        report_text="random text without sanitizer syntax",
        cases=FIXTURES / "null-deref-01" / "cases" / "cases.json",
        capacity=None,
        site=None,
        target=None,
        out_dir=tmp_path / "bad",
    )
    assert result["status"] == "unsupported"
    assert "reason" in result


def test_relaxed_case_oracle_accepts_a_different_invalid_message() -> None:
    import json

    cases = json.loads((FIXTURES / "over-read-01" / "cases" / "cases.json").read_text())
    original = json.loads((EVIDENCE / "over-read-01" / "original.json").read_text())
    candidate = json.loads((EVIDENCE / "over-read-01" / "candidate.json").read_text())
    candidate["cases"] = [dict(case) for case in candidate["cases"]]
    for case in candidate["cases"]:
        if case["id"] == "invalid-32":
            case["stderr_b64"] = "ZGlmZmVyZW50IG1lc3NhZ2UK"
    strict = verify_cases_only(cases, original, candidate)
    relaxed = verify_cases_only(cases, original, candidate, strict_invalid_messages=False)
    assert strict["verdict"] == "rejected"
    assert relaxed["verdict"] == "verified"


def test_poc_case_kind_is_accepted_by_the_oracle() -> None:
    import json

    cases = json.loads((FIXTURES / "double-free-01" / "cases" / "cases.json").read_text())
    original = json.loads((EVIDENCE / "double-free-01" / "original.json").read_text())
    candidate = json.loads((EVIDENCE / "double-free-01" / "candidate.json").read_text())
    result = verify_cases_only(cases, original, candidate, strict_invalid_messages=False)
    assert result["verdict"] == "verified"
    assert any(case["kind"] == "poc" for case in cases["cases"])
