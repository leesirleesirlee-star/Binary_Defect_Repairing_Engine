"""Tests for P0-A (#129): evolve wiring into the repair path.

The two regressions that must never break:

- an empty ledger (or a disabled flag) assembles a prompt byte-identical to
  today's build_prompt_from_sanitizer output;
- verify_cases_only without probe_cases returns a result identical to the
  pre-evolve oracle (same result_sha256).
"""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from pipeline.ai.prompt import build_prompt_from_sanitizer
from pipeline.evolve.gate import (
    EvolveError,
    evaluate_gate,
    extract_mandatory_cases,
    new_ledger,
)
from pipeline.evolve.repair_path import (
    assemble_expert_prompt,
    assemble_probe_set,
    attention_points_for,
    mandatory_results_from_verdict,
    probe_cases_for,
)
from pipeline.verify.case_oracle import verify_cases_only

FINDING = {
    "defect_class": "double-free",
    "cwe": "CWE-415",
    "primitive": "bypass_call",
    "error_kind": "InvalidFree",
    "repair_move": "bypass_call",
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


def _ledger() -> dict:
    ledger = new_ledger("wiring-test")
    ledger["active_skills"] = [
        {
            "id": "skill-double-free-bypass",
            "defect_class": "double-free",
            "precondition": "second free on the same allocation",
            "behavior_change": "suppress the second free call",
            "status": "active",
            "added_revision": 1,
        },
        {
            "id": "skill-overread-capacity",
            "defect_class": "buffer-over-read",
            "precondition": "read length can exceed the destination capacity",
            "behavior_change": "scan destination for NUL within capacity before the call",
            "status": "active",
            "added_revision": 1,
        },
        {
            "id": "skill-retired",
            "defect_class": "double-free",
            "precondition": "old precondition",
            "behavior_change": "old move",
            "status": "retired",
            "retired_revision": 2,
        },
    ]
    return ledger


def _sweep() -> dict:
    return {
        "cases": [
            {
                "id": "sweep-cwe-415",
                "defect_class": "double-free",
                "result": "rejected",
                "input_sha256": "a" * 64,
                "argv": ["A" * 64],
                "stdin": "x" * 8,
            },
            {
                "id": "sweep-ok",
                "defect_class": "double-free",
                "result": "verified",
                "input_sha256": "b" * 64,
                "argv": ["ok"],
            },
        ]
    }


# --- (a) attention points -> expert prompt ---------------------------------


def test_empty_ledger_prompt_is_byte_identical_to_today() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assembled = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=new_ledger("empty"), enabled=True
    )
    assert assembled["system"] == baseline["system"]
    assert assembled["user"] == baseline["user"]
    assert assembled["prompt_sha256"] == baseline["prompt_sha256"]


def test_disabled_flag_and_missing_ledger_are_byte_identical() -> None:
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    for kwargs in (
        {},
        {"enabled": False},
        {"ledger": _ledger(), "enabled": False},
        {"ledger": None, "enabled": True},
    ):
        assembled = assemble_expert_prompt(FINDING, VIEW, CASES, LOCALISATION, **kwargs)
        assert assembled["user"] == baseline["user"]
        assert assembled["prompt_sha256"] == baseline["prompt_sha256"]


def test_active_skill_routed_by_defect_class_reaches_the_prompt() -> None:
    assembled = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=_ledger(), enabled=True
    )
    payload = json.loads(assembled["user"])
    points = payload["attention_points"]
    assert [point["skill_id"] for point in points] == ["skill-double-free-bypass"]
    assert points[0]["precondition"] == "second free on the same allocation"
    assert points[0]["behavior_change"] == "suppress the second free call"
    # The ledger skill text is literally present in the assembled prompt.
    assert "suppress the second free call" in assembled["user"]
    # Skills of other classes and retired skills never leak in.
    assert "scan destination for NUL" not in assembled["user"]
    assert "old move" not in assembled["user"]
    # An injected prompt is a new prompt version, not the baseline hash.
    baseline = build_prompt_from_sanitizer(FINDING, VIEW, CASES, LOCALISATION)
    assert assembled["prompt_sha256"] != baseline["prompt_sha256"]


def test_attention_points_are_deterministic() -> None:
    first = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=_ledger(), enabled=True
    )
    second = assemble_expert_prompt(
        FINDING, VIEW, CASES, LOCALISATION, ledger=_ledger(), enabled=True
    )
    assert first["prompt_sha256"] == second["prompt_sha256"]


def test_attention_point_with_source_marker_is_rejected() -> None:
    ledger = _ledger()
    ledger["active_skills"][0]["behavior_change"] = "copy vuln.c lines into the buffer"
    with pytest.raises(ValueError, match="source material"):
        assemble_expert_prompt(
            FINDING, VIEW, CASES, LOCALISATION, ledger=ledger, enabled=True
        )


def test_invalid_ledger_raises() -> None:
    with pytest.raises(EvolveError, match="invalid ledger"):
        attention_points_for({"revision": 0}, "double-free")


# --- (b) mandatory cases -> verifier probe run ------------------------------


def test_mandatory_cases_keep_raw_inputs_and_become_probe_rows() -> None:
    mandatory = extract_mandatory_cases(_sweep())
    assert [case["id"] for case in mandatory] == ["mandatory-sweep-cwe-415"]
    assert mandatory[0]["argv"] == ["A" * 64]
    assert mandatory[0]["stdin"] == "x" * 8
    rows = probe_cases_for(mandatory)
    assert rows[0]["id"] == "mandatory-sweep-cwe-415"
    assert rows[0]["kind"] == "poc"
    assert rows[0]["fail_to_pass"] is True
    assert rows[0]["argv"] == ["A" * 64]
    assert rows[0]["expected_candidate"] == {}


def test_probe_rows_resolve_raw_input_from_the_sweep() -> None:
    mandatory = [
        {
            "id": "mandatory-sweep-cwe-415",
            "from_sweep_case": "sweep-cwe-415",
            "kind": "fail_to_pass",
        }
    ]
    rows = probe_cases_for(mandatory, sweep=_sweep())
    assert rows[0]["argv"] == ["A" * 64]
    assert rows[0]["stdin"] == "x" * 8


def test_mandatory_case_without_runnable_input_errors() -> None:
    with pytest.raises(EvolveError, match="no runnable argv"):
        probe_cases_for(
            [{"id": "mandatory-x", "kind": "fail_to_pass"}], sweep={"cases": []}
        )


def test_probe_set_assembly_is_default_off_and_additive() -> None:
    cases_doc = {
        "fixture_id": "x",
        "cases": [
            {
                "id": "valid-0",
                "kind": "valid",
                "argv": [],
                "expected_original": {"exit_code": 0},
                "expected_candidate": {"exit_code": 0},
            }
        ],
    }
    mandatory = extract_mandatory_cases(_sweep())
    merged_off = assemble_probe_set(cases_doc, mandatory)
    assert merged_off == cases_doc
    assert json.dumps(merged_off, sort_keys=True) == json.dumps(cases_doc, sort_keys=True)
    merged_on = assemble_probe_set(cases_doc, mandatory, enabled=True)
    assert len(merged_on["cases"]) == 2
    assert merged_on["cases"][0] == cases_doc["cases"][0]
    probe = merged_on["cases"][-1]
    assert probe["id"] == "mandatory-sweep-cwe-415"
    assert probe["fail_to_pass"] is True


def _argv_sha256(argv: list[str]) -> str:
    return hashlib.sha256(
        json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _observation(
    case_id: str,
    argv: list[str],
    *,
    exit_code: int | None = 0,
    signal: str | None = None,
    timed_out: bool = False,
    stdout: bytes = b"",
) -> dict:
    return {
        "id": case_id,
        "argv_sha256": _argv_sha256(argv),
        "exit_code": exit_code,
        "signal": signal,
        "stdout_b64": base64.b64encode(stdout).decode("ascii"),
        "stderr_b64": base64.b64encode(b"").decode("ascii"),
        "timed_out": timed_out,
        "duration_ms": 1,
    }


def _corpus_case() -> dict:
    return {
        "id": "valid-0",
        "kind": "valid",
        "argv": [],
        "expected_original": {"exit_code": 0, "stdout": "orig\n"},
        "expected_candidate": {"exit_code": 0, "stdout": "cand\n"},
    }


def _probe_documents(candidate_crashes: bool = False) -> tuple[dict, dict, dict, list]:
    cases_doc = {"fixture_id": "x", "cases": [_corpus_case()]}
    mandatory = extract_mandatory_cases(_sweep())
    rows = probe_cases_for(mandatory)
    original = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"orig\n"),
            _observation(
                "mandatory-sweep-cwe-415",
                ["A" * 64],
                exit_code=None,
                signal="SIGSEGV",
            ),
        ]
    }
    candidate_probe = (
        _observation(
            "mandatory-sweep-cwe-415", ["A" * 64], exit_code=None, signal="SIGSEGV"
        )
        if candidate_crashes
        else _observation(
            "mandatory-sweep-cwe-415", ["A" * 64], exit_code=0, stdout=b"safe\n"
        )
    )
    candidate = {
        "cases": [
            _observation("valid-0", [], exit_code=0, stdout=b"cand\n"),
            candidate_probe,
        ]
    }
    return cases_doc, original, candidate, rows


def test_verifier_decides_fail_to_pass_probe_rows() -> None:
    cases_doc, original, candidate, rows = _probe_documents(candidate_crashes=False)
    result = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    assert result["verdict"] == "verified"
    probe_row = next(
        row for row in result["cases"] if row["id"] == "mandatory-sweep-cwe-415"
    )
    assert probe_row["probe"] is True
    assert probe_row["status"] == "pass"
    assert [check["id"] for check in probe_row["checks"]] == [
        "argv_matches_case",
        "original_fails_for_probe",
        "candidate_matches_expected_candidate",
    ]
    assert result["coverage"]["probe_cases"] == 1
    assert result["coverage"]["all_covered"] is True
    assert mandatory_results_from_verdict(result) == {"mandatory-sweep-cwe-415": True}


def test_verifier_rejects_a_candidate_crash_on_a_mandatory_case() -> None:
    cases_doc, original, candidate, rows = _probe_documents(candidate_crashes=True)
    result = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    assert result["verdict"] == "rejected"
    probe_row = next(
        row for row in result["cases"] if row["id"] == "mandatory-sweep-cwe-415"
    )
    assert probe_row["status"] == "fail"
    assert any("crashed" in problem for problem in probe_row["checks"][2]["problems"])
    assert mandatory_results_from_verdict(result) == {"mandatory-sweep-cwe-415": False}


def test_verifier_original_passing_a_probe_input_is_unverified() -> None:
    cases_doc, original, candidate, rows = _probe_documents(candidate_crashes=False)
    original["cases"][1] = _observation(
        "mandatory-sweep-cwe-415", ["A" * 64], exit_code=0
    )
    result = verify_cases_only(cases_doc, original, candidate, probe_cases=rows)
    assert result["verdict"] == "unverified"
    assert any("did not fail" in problem for problem in result["problems"])


def test_verify_probe_param_default_is_byte_identical() -> None:
    cases_doc, original, candidate, rows = _probe_documents(candidate_crashes=False)
    today = verify_cases_only(cases_doc, original, candidate)
    via_none = verify_cases_only(cases_doc, original, candidate, probe_cases=None)
    via_empty = verify_cases_only(cases_doc, original, candidate, probe_cases=[])
    assert via_none == today
    assert via_empty == today
    assert via_none["result_sha256"] == today["result_sha256"]


def test_gate_accepts_only_verifier_confirmed_mandatory_cases() -> None:
    heldout = {"cases": [{"id": "h-1", "defect_class": "x"}]}
    baseline = {"cases": [{"id": "h-1", "defect_class": "x", "repaired": True}]}
    candidate = {"cases": [{"id": "h-1", "defect_class": "x", "repaired": True}]}
    sweep = _sweep()
    mandatory = extract_mandatory_cases(sweep)

    cases_doc, original, candidate_obs, rows = _probe_documents(candidate_crashes=False)
    verdict = verify_cases_only(cases_doc, original, candidate_obs, probe_cases=rows)
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=mandatory_results_from_verdict(verdict),
    )
    assert gate.accepted is True

    _, _, crashing, _ = _probe_documents(candidate_crashes=True)
    failing = verify_cases_only(cases_doc, original, crashing, probe_cases=rows)
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=mandatory,
        mandatory_results=mandatory_results_from_verdict(failing),
    )
    assert gate.accepted is False
    assert gate.mandatory_failed == ["mandatory-sweep-cwe-415"]
