"""Contract tests for ADR-0014 OracleProfileV1 semantics and recomputation.

Covers normative profiles (OracleExitV1 as the current generic S1 exit/signal/
timeout scope), inheritance/composition/conflict rules, determinism fail-closed
rules, independent recomputation of oracle validity and candidate verification,
and negative/adversarial tests for every extension profile (output bytes, files,
side effects, differential).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import jsonschema

from schemas.lifecycle_semantics import validate_case_set_semantics
from schemas.oracle_semantics import (
    PROFILE_IDS,
    case_set_sha256,
    closure_checks,
    compose_oracle_profiles,
    get_normative_profile,
    not_checked_checks,
    oracle_profile_sha256,
    recompute_candidate_verification,
    recompute_oracle_validation,
    validate_case_expectations_coverage,
    validate_oracle_profile,
)

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "schemas"
EXAMPLES = SCHEMAS / "examples"

PROFILE_HASHES = {
    "OracleExitV1": "747843ec7bb2a0636445dc8b4f627b60c5f0d1e8f3373b6397db599988b49e8e",
    "OracleOutputV1": "b8d4920b15988939f00ad75fb771efa45bd24428108f82715e338c02a80b07fa",
    "OracleIOV1": "270f34f579f627482d9483b990851a9ea4366740b643ca4f9ee25af6f2c9c15d",
    "OracleSideEffectV1": "a5efa24a46b8bd8958bd70c3621a0a2b2597ceecd3666d4bf42a14472f93a398",
    "OracleDifferentialV1": "4c741c5eb29d1138b2b7ad5a4a34bf44faaff2d52bb76a966ea0a347b2025065",
}
CANDIDATE_SHA = "8" * 64


def _schema(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def _errors(name: str, doc: dict) -> list[str]:
    schema = _schema(name)
    jsonschema.Draft202012Validator.check_schema(schema)
    return [e.message for e in jsonschema.Draft202012Validator(schema).iter_errors(doc)]


def _example(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _profile(profile_id: str = "OracleExitV1") -> dict:
    return get_normative_profile(profile_id, 1)


def _contract() -> dict:
    return _example("RepairContractV1-example.json")


def _base_case_set() -> dict:
    return _example("CaseSetV2-example.json")


def _bind_profile(case_set: dict, profile: dict) -> dict:
    case_set["oracle_profile"] = {
        "profile_id": profile["profile_id"],
        "profile_version": profile["profile_version"],
        "profile_sha256": oracle_profile_sha256(profile),
    }
    return case_set


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _observation(
    profile: dict,
    case_set: dict,
    *,
    role: str,
    cases: list[dict],
    binary_sha256: str | None = None,
) -> dict:
    if binary_sha256 is None:
        binary_sha256 = "a" * 64 if role == "original" else CANDIDATE_SHA
    return {
        "schema_version": "OracleObservationV1",
        "role": role,
        "binary_sha256": binary_sha256,
        "case_set_sha256": case_set_sha256(case_set),
        "oracle_profile_sha256": oracle_profile_sha256(profile),
        "verifier_version": "contract-oracle-reference@v1",
        "observed_at": "2026-12-16T10:00:00Z",
        "cases": cases,
    }


def _obs_case(
    case_id: str,
    *,
    exit_code: int | None = 0,
    signal: str | None = None,
    timed_out: bool = False,
    stdout: bytes = b"",
    stderr: bytes = b"",
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
    files: list[dict] | None = None,
    side_effects: list[dict] | None = None,
) -> dict:
    record = {
        "case_id": case_id,
        "exit_code": exit_code,
        "signal": signal,
        "timed_out": timed_out,
        "stdout_b64": _b64(stdout),
        "stderr_b64": _b64(stderr),
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
    }
    if files is not None:
        record["files"] = files
    if side_effects is not None:
        record["side_effects"] = side_effects
    return record


def _validate(
    profile: dict,
    case_set: dict,
    original: dict | None,
    *,
    contract: dict | None = None,
) -> dict:
    return recompute_oracle_validation(
        profile,
        contract if contract is not None else _contract(),
        case_set,
        original,
        contract_sha256="c31b5bdcf11f9cc71b40e06397e0265487ecd746d94519a2fd2abd1ee3e2e6c5",
        contract_freeze_sha256=None,
        job_request_fingerprint=None,
        verifier_id="verifier:test",
        verifier_version="OracleSemanticsTestV1",
        validated_at="2026-12-16T10:01:00Z",
    )


def _verify(
    profile: dict,
    case_set: dict,
    original: dict,
    candidate: dict,
    record: dict,
    *,
    candidate_sha256: str = CANDIDATE_SHA,
) -> dict:
    return recompute_candidate_verification(
        profile,
        _contract(),
        case_set,
        original,
        candidate,
        record,
        candidate_sha256=candidate_sha256,
    )


def _exit_fixture() -> tuple[dict, dict, dict]:
    profile = _profile("OracleExitV1")
    case_set = _base_case_set()
    original = _example("OracleObservationV1-original-example.json")
    candidate = _example("OracleObservationV1-candidate-example.json")
    return profile, case_set, original, candidate


# ---------------------------------------------------------------------------
# Profile registry, schema, inheritance, determinism and composition
# ---------------------------------------------------------------------------


def test_normative_profiles_and_hash_vectors() -> None:
    assert list(PROFILE_IDS) == [
        "OracleExitV1",
        "OracleOutputV1",
        "OracleIOV1",
        "OracleSideEffectV1",
        "OracleDifferentialV1",
    ]
    for pid in PROFILE_IDS:
        profile = _profile(pid)
        assert _errors("OracleProfileV1", profile) == []
        assert validate_oracle_profile(profile) == []
        assert oracle_profile_sha256(profile) == PROFILE_HASHES[pid]
        expected_checks = {
            "OracleExitV1": ["exit_code", "signal", "timeout"],
            "OracleOutputV1": [
                "exit_code",
                "signal",
                "timeout",
                "stdout_bytes",
                "stderr_bytes",
            ],
            "OracleIOV1": [
                "exit_code",
                "signal",
                "timeout",
                "stdout_bytes",
                "stderr_bytes",
                "file_outputs",
            ],
            "OracleSideEffectV1": ["exit_code", "signal", "timeout", "side_effects"],
            "OracleDifferentialV1": ["exit_code", "signal", "timeout", "differential"],
        }[pid]
        assert closure_checks(profile) == expected_checks
        assert profile["required_checks"] == expected_checks
        assert profile["legacy_oracle_compatible"] is False
    exit_profile = _profile("OracleExitV1")
    assert not_checked_checks(exit_profile) == [
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
        "differential",
    ]


def test_profile_schema_and_determinism_fail_closed() -> None:
    base = _profile("OracleExitV1")

    bad = copy.deepcopy(base)
    bad["legacy_oracle_compatible"] = True
    assert _errors("OracleProfileV1", bad) != []

    bad = copy.deepcopy(base)
    bad["oracle_family"] = "legacy_v0_v5"
    assert _errors("OracleProfileV1", bad) != []

    bad = copy.deepcopy(base)
    del bad["determinism"]
    assert _errors("OracleProfileV1", bad) != []
    assert "determinism_missing" in validate_oracle_profile(bad, require_normative=False)

    # Declared tolerance cannot silently pass: the reference fails closed.
    bad = copy.deepcopy(base)
    bad["determinism"]["tolerance"] = {"mode": "declared", "description": "ignore stderr"}
    assert _errors("OracleProfileV1", bad) == []
    errors = validate_oracle_profile(bad, require_normative=False)
    assert "unsupported_tolerance_policy" in errors
    assert "profile_not_normative" in validate_oracle_profile(bad)

    bad = copy.deepcopy(base)
    bad["determinism"]["randomness"] = {"mode": "fixed_seed", "seed": 7}
    assert _errors("OracleProfileV1", bad) == []
    assert "unsupported_randomness_policy:fixed_seed" in validate_oracle_profile(
        bad, require_normative=False
    )

    bad = copy.deepcopy(base)
    bad["determinism"]["clock"] = {"mode": "fixed", "time_utc": "2026-12-16T00:00:00Z"}
    assert _errors("OracleProfileV1", bad) == []
    assert "unsupported_clock_policy:fixed" in validate_oracle_profile(bad, require_normative=False)

    bad = copy.deepcopy(base)
    bad["determinism"]["retry"] = {"max_attempts": 2, "retry_on": ["infrastructure_failure"]}
    assert _errors("OracleProfileV1", bad) == []
    assert "unsupported_retry_policy" in validate_oracle_profile(bad, require_normative=False)

    bad = copy.deepcopy(base)
    bad["determinism"]["environment"] = {"mode": "case_declared_only", "inherit_ambient": True}
    assert _errors("OracleProfileV1", bad) != []

    bad = copy.deepcopy(base)
    bad["required_checks"] = ["exit_code", "signal"]
    assert "required_checks_not_closure" in validate_oracle_profile(bad, require_normative=False)

    bad = copy.deepcopy(base)
    bad["comparison"]["stdout_bytes"] = copy.deepcopy(
        _profile("OracleOutputV1")["comparison"]["stdout_bytes"]
    )
    errors = validate_oracle_profile(bad, require_normative=False)
    assert "comparison_checks_mismatch" in errors


def test_composition_unions_required_checks_and_fails_closed_on_conflicts() -> None:
    output = _profile("OracleOutputV1")
    io_profile = _profile("OracleIOV1")
    side = _profile("OracleSideEffectV1")
    composed = compose_oracle_profiles([output, io_profile])
    assert composed["valid"] is True
    assert composed["required_checks"] == closure_checks(io_profile)
    assert composed["not_checked"] == ["side_effects", "differential"]

    composed = compose_oracle_profiles([_profile("OracleExitV1"), side])
    assert composed["valid"] is True
    assert composed["required_checks"] == [
        "exit_code",
        "signal",
        "timeout",
        "side_effects",
    ]

    conflicting = copy.deepcopy(output)
    conflicting["comparison"]["stdout_bytes"]["mode"] = "prefix_bytes"
    result = compose_oracle_profiles([output, conflicting])
    assert result["valid"] is False
    assert any(
        c.get("check_id") == "stdout_bytes" and c.get("detail") == "conflicting_rule"
        for c in result["conflicts"]
    )
    assert any("unsupported_comparison_rule:stdout_bytes:mode" in e for e in result["errors"])

    unsupported = copy.deepcopy(output)
    unsupported["comparison"]["stderr_bytes"]["max_capture_bytes"] = 0
    result = compose_oracle_profiles([unsupported])
    assert result["valid"] is False
    assert result["errors"]

    assert compose_oracle_profiles([])["valid"] is False


def test_non_normative_profile_cannot_validate_an_oracle() -> None:
    profile, case_set, original, _ = _exit_fixture()
    bad = copy.deepcopy(profile)
    bad["scope_note"] = "Custom unregistered oracle semantics."
    assert validate_oracle_profile(bad, require_normative=False) == []
    assert "profile_not_normative" in validate_oracle_profile(bad, require_normative=True)
    record = _validate(bad, case_set, original)
    assert record["status"] == "invalid"
    assert "oracle_invalid" in record["reason_codes"]
    assert _errors("OracleValidationRecordV1", record) == []


# ---------------------------------------------------------------------------
# OracleExitV1: current generic S1 scope
# ---------------------------------------------------------------------------


def test_exit_oracle_validation_and_candidate_verification_positive() -> None:
    profile, case_set, original, candidate = _exit_fixture()
    record = _validate(profile, case_set, original)
    assert record["status"] == "valid", record
    assert record["reason_codes"] == ["oracle_valid"]
    assert _errors("OracleValidationRecordV1", record) == []
    assert [c["status"] for c in record["case_results"]] == ["matched", "matched"]
    evaluation = _verify(profile, case_set, original, candidate, record)
    assert evaluation["status"] == "passed"
    assert evaluation["reason_codes"] == ["oracle_checks_passed"]
    assert evaluation["required_checks"] == ["exit_code", "signal", "timeout"]
    assert evaluation["not_checked"] == [
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
        "side_effects",
        "differential",
    ]
    assert all(
        all(check == "passed" for check in case["checks"].values()) for case in evaluation["cases"]
    )


def test_exit_oracle_original_mismatch_is_oracle_invalid_not_candidate_rejected() -> None:
    profile, case_set, original, candidate = _exit_fixture()
    bad_original = copy.deepcopy(original)
    bad_original["cases"][0]["exit_code"] = 2
    record = _validate(profile, case_set, bad_original)
    assert record["status"] == "invalid"
    assert "oracle_invalid" in record["reason_codes"]
    assert "oracle_original_mismatch" in record["reason_codes"]
    assert record["contradictions"]
    assert _errors("OracleValidationRecordV1", record) == []
    evaluation = _verify(profile, case_set, bad_original, candidate, record)
    assert evaluation["status"] == "not_run"
    assert evaluation["reason_codes"] == ["oracle_invalid"]
    assert evaluation["status"] != "failed"


def test_exit_oracle_validation_infrastructure_failures_are_not_oracle_invalid() -> None:
    profile, case_set, original, _ = _exit_fixture()
    record = _validate(profile, case_set, None)
    assert record["status"] == "not_run"
    assert record["reason_codes"] == ["oracle_validation_missing"]
    assert _errors("OracleValidationRecordV1", record) == []

    bad = copy.deepcopy(original)
    bad["binary_sha256"] = "b" * 64
    record = _validate(profile, case_set, bad)
    assert record["status"] == "not_run"
    assert "input_integrity_failed" in record["reason_codes"]
    assert "oracle_invalid" not in record["reason_codes"]
    assert _errors("OracleValidationRecordV1", record) == []

    bad = copy.deepcopy(original)
    bad["role"] = "candidate"
    record = _validate(profile, case_set, bad)
    assert record["status"] == "not_run"
    assert "input_integrity_failed" in record["reason_codes"]

    bad = copy.deepcopy(original)
    bad["case_set_sha256"] = "c" * 64
    record = _validate(profile, case_set, bad)
    assert record["status"] == "not_run"
    assert "input_integrity_failed" in record["reason_codes"]

    missing = copy.deepcopy(original)
    missing["cases"] = missing["cases"][:1]
    record = _validate(profile, case_set, missing)
    assert record["status"] == "not_run"
    assert "input_integrity_failed" in record["reason_codes"]

    extra = copy.deepcopy(original)
    extra["cases"].append(copy.deepcopy(extra["cases"][0]))
    extra["cases"][-1]["case_id"] = "case-999"
    record = _validate(profile, case_set, extra)
    assert record["status"] == "not_run"
    assert "input_integrity_failed" in record["reason_codes"]


def test_exit_oracle_records_but_does_not_judge_stdout_stderr() -> None:
    profile, case_set, original, candidate = _exit_fixture()
    original_loud = copy.deepcopy(original)
    candidate_loud = copy.deepcopy(candidate)
    for record in (original_loud, candidate_loud):
        for case in record["cases"]:
            case["stdout_b64"] = _b64(b"unexpected diagnostics\n")
            case["stderr_b64"] = _b64(b"error noise\n")
    record = _validate(profile, case_set, original_loud)
    assert record["status"] == "valid"
    evaluation = _verify(profile, case_set, original_loud, candidate_loud, record)
    assert evaluation["status"] == "passed"
    assert "stdout_bytes" not in evaluation["required_checks"]
    assert "stdout_bytes" in evaluation["not_checked"]

    # The same stdout/stderr expectations cannot be smuggled into an exit-bound
    # case set: they are rejected as uncovered rather than silently ignored.
    smuggled = copy.deepcopy(case_set)
    smuggled["cases"][0]["expected_candidate"]["stdout_b64"] = _b64(b"ok\n")
    assert any(
        "stdout_b64_expected_but_oracle_profile_does_not_check_stdout_bytes" in e
        for e in validate_case_expectations_coverage(smuggled, profile)
    )
    assert any(
        "oracle_scope_insufficient" in e
        for e in validate_case_set_semantics(smuggled, oracle_profile=profile)
    )
    record = _validate(profile, smuggled, original)
    assert record["status"] == "invalid"
    assert "oracle_invalid" in record["reason_codes"]


def test_candidate_verification_negative_and_infrastructure_paths() -> None:
    profile, case_set, original, candidate = _exit_fixture()
    record = _validate(profile, case_set, original)

    regression = copy.deepcopy(candidate)
    regression["cases"][1]["exit_code"] = 0
    evaluation = _verify(profile, case_set, original, regression, record)
    assert evaluation["status"] == "failed"
    assert evaluation["failed_checks"] == ["exit_code"]
    failed_case = next(c for c in evaluation["cases"] if c["case_id"] == "case-002")
    assert failed_case["status"] == "failed"
    assert failed_case["checks"]["exit_code"] == "failed"

    signalled = copy.deepcopy(candidate)
    signalled["cases"][0].update({"exit_code": None, "signal": "SIGSEGV"})
    evaluation = _verify(profile, case_set, original, signalled, record)
    assert evaluation["status"] == "failed"

    timed_out = copy.deepcopy(candidate)
    timed_out["cases"][0].update({"exit_code": None, "timed_out": True})
    evaluation = _verify(profile, case_set, original, timed_out, record)
    assert evaluation["status"] == "failed"

    wrong_binary = copy.deepcopy(candidate)
    wrong_binary["binary_sha256"] = "b" * 64
    evaluation = _verify(profile, case_set, original, wrong_binary, record)
    assert evaluation["status"] == "not_run"
    assert "input_integrity_failed" in evaluation["reason_codes"]

    wrong_candidate_sha = "9" * 64
    evaluation = _verify(
        profile,
        case_set,
        original,
        candidate,
        record,
        candidate_sha256=wrong_candidate_sha,
    )
    assert evaluation["status"] == "not_run"
    assert "input_integrity_failed" in evaluation["reason_codes"]

    missing_case = copy.deepcopy(candidate)
    missing_case["cases"] = missing_case["cases"][:1]
    evaluation = _verify(profile, case_set, original, missing_case, record)
    assert evaluation["status"] == "not_run"
    assert "input_integrity_failed" in evaluation["reason_codes"]

    # A record bound to different frozen inputs must never yield passed/failed.
    tampered_record = copy.deepcopy(record)
    tampered_record["bindings"]["case_set_sha256"] = "d" * 64
    evaluation = _verify(profile, case_set, original, candidate, tampered_record)
    assert evaluation["status"] == "uncertain"
    assert evaluation["reason_codes"] == ["oracle_binding_mismatch"]

    invalid_record = copy.deepcopy(record)
    invalid_record["status"] = "invalid"
    invalid_record["reason_codes"] = ["oracle_invalid"]
    evaluation = _verify(profile, case_set, original, candidate, invalid_record)
    assert evaluation["status"] == "not_run"
    assert evaluation["reason_codes"] == ["oracle_invalid"]

    unsupported_record = copy.deepcopy(record)
    unsupported_record["status"] = "unsupported"
    unsupported_record["reason_codes"] = ["oracle_unsupported_check"]
    unsupported_record["unsupported_checks"] = ["exit_code"]
    evaluation = _verify(profile, case_set, original, candidate, unsupported_record)
    assert evaluation["status"] == "unsupported"
    assert evaluation["reason_codes"] == ["oracle_unsupported_check"]

    evaluated = _verify(profile, case_set, original, candidate, {})
    assert evaluated["status"] == "not_run"
    assert evaluated["reason_codes"] == ["oracle_validation_missing"]


# ---------------------------------------------------------------------------
# Extension profiles: output bytes, files, side effects, differential
# ---------------------------------------------------------------------------


_OUTPUT_CASES = {
    "case-001": {"orig": (b"", b""), "cand": (b"ok\n", b"")},
    "case-002": {"orig": (b"", b""), "cand": (b"", b"ERROR: rejected input\n")},
}


def _output_fixture(profile_id: str = "OracleOutputV1"):
    profile = _profile(profile_id)
    case_set = _bind_profile(_base_case_set(), profile)
    for case in case_set["cases"]:
        cid = case["case_id"]
        outs = _OUTPUT_CASES[cid]
        case["expected_original"]["stdout_b64"] = _b64(outs["orig"][0])
        case["expected_original"]["stderr_b64"] = _b64(outs["orig"][1])
        case["expected_candidate"]["stdout_b64"] = _b64(outs["cand"][0])
        case["expected_candidate"]["stderr_b64"] = _b64(outs["cand"][1])
    original = _observation(
        profile,
        case_set,
        role="original",
        cases=[
            _obs_case("case-001"),
            _obs_case("case-002"),
        ],
    )
    candidate = _observation(
        profile,
        case_set,
        role="candidate",
        cases=[
            _obs_case("case-001", stdout=b"ok\n"),
            _obs_case("case-002", exit_code=1, stderr=b"ERROR: rejected input\n"),
        ],
    )
    return profile, case_set, original, candidate


def test_output_profile_exact_bytes_positive_and_negative() -> None:
    profile, case_set, original, candidate = _output_fixture()
    assert validate_case_set_semantics(case_set, oracle_profile=profile) == []
    record = _validate(profile, case_set, original)
    assert record["status"] == "valid", record
    evaluation = _verify(profile, case_set, original, candidate, record)
    assert evaluation["status"] == "passed", evaluation
    assert "stdout_bytes" in evaluation["required_checks"]
    assert evaluation["not_checked"] == ["file_outputs", "side_effects", "differential"]

    wrong_stdout = copy.deepcopy(candidate)
    wrong_stdout["cases"][0]["stdout_b64"] = _b64(b"ok\nx")
    evaluation = _verify(profile, case_set, original, wrong_stdout, record)
    assert evaluation["status"] == "failed"
    assert "stdout_bytes" in evaluation["failed_checks"]

    wrong_stderr = copy.deepcopy(candidate)
    wrong_stderr["cases"][1]["stderr_b64"] = _b64(b"ERROR: other\n")
    evaluation = _verify(profile, case_set, original, wrong_stderr, record)
    assert evaluation["status"] == "failed"
    assert "stderr_bytes" in evaluation["failed_checks"]

    unexpected_stderr = copy.deepcopy(candidate)
    unexpected_stderr["cases"][0]["stderr_b64"] = _b64(b"warning\n")
    evaluation = _verify(profile, case_set, original, unexpected_stderr, record)
    assert evaluation["status"] == "failed"

    # Truncated capture cannot be treated as an equal prefix.
    truncated = copy.deepcopy(candidate)
    truncated["cases"][0]["stdout_truncated"] = True
    evaluation = _verify(profile, case_set, original, truncated, record)
    assert evaluation["status"] == "unsupported"
    assert evaluation["reason_codes"] == ["oracle_unsupported_check"]
    assert evaluation["unsupported_checks"] == ["stdout_bytes"]

    # Capture limit exceeded also fails closed as unsupported.
    huge = copy.deepcopy(candidate)
    huge["cases"][0]["stdout_b64"] = _b64(b"x" * 5000)
    evaluation = _verify(profile, case_set, original, huge, record)
    assert evaluation["status"] == "unsupported"

    # Original stdout mismatch invalidates the oracle, not just the candidate.
    bad_original = copy.deepcopy(original)
    bad_original["cases"][0]["stdout_b64"] = _b64(b"unexpected\n")
    record = _validate(profile, case_set, bad_original)
    assert record["status"] == "invalid"
    assert "oracle_original_mismatch" in record["reason_codes"]
    assert "stdout_bytes" in record["case_results"][0]["failed_checks"]


def test_output_profile_rejects_missing_or_malformed_expectations() -> None:
    profile, case_set, _, _ = _output_fixture()
    missing = copy.deepcopy(case_set)
    del missing["cases"][0]["expected_candidate"]["stdout_b64"]
    errors = validate_case_expectations_coverage(missing, profile)
    assert any("expectation_missing_stdout_b64" in e for e in errors)

    malformed = copy.deepcopy(case_set)
    malformed["cases"][0]["expected_candidate"]["stderr_b64"] = "not base64!!!"
    errors = validate_case_expectations_coverage(malformed, profile)
    assert any("invalid_stderr_b64_encoding" in e for e in errors)

    # Output expectations under the exit-only profile are rejected, never dropped.
    smuggled = _bind_profile(_base_case_set(), _profile("OracleExitV1"))
    smuggled["cases"][0]["expected_candidate"]["stdout_b64"] = _b64(b"ok\n")
    assert validate_case_set_semantics(smuggled, oracle_profile=_profile("OracleExitV1")) != []


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _io_fixture():
    profile = _profile("OracleIOV1")
    case_set = _output_fixture("OracleOutputV1")[1]
    _bind_profile(case_set, profile)
    candidate_files = {
        "case-001": [
            {"path": "out/result.txt", "kind": "file", "size": 5, "sha256": _sha("hello")},
            {"path": "out/logs", "kind": "dir", "size": None, "sha256": None},
        ],
        "case-002": [
            {"path": "out/reject.log", "kind": "file", "size": 5, "sha256": _sha("ERROR")},
        ],
    }
    for case in case_set["cases"]:
        cid = case["case_id"]
        case["expected_original"]["files"] = []
        case["expected_candidate"]["files"] = candidate_files[cid]
    original = _observation(
        profile,
        case_set,
        role="original",
        cases=[
            _obs_case("case-001", files=[]),
            _obs_case("case-002", files=[]),
        ],
    )
    candidate = _observation(
        profile,
        case_set,
        role="candidate",
        cases=[
            _obs_case("case-001", stdout=b"ok\n", files=candidate_files["case-001"]),
            _obs_case(
                "case-002",
                exit_code=1,
                stderr=b"ERROR: rejected input\n",
                files=candidate_files["case-002"],
            ),
        ],
    )
    return profile, case_set, original, candidate


def test_io_profile_files_positive_and_negative() -> None:
    profile, case_set, original, candidate = _io_fixture()
    assert validate_case_set_semantics(case_set, oracle_profile=profile) == []
    record = _validate(profile, case_set, original)
    assert record["status"] == "valid", record
    evaluation = _verify(profile, case_set, original, candidate, record)
    assert evaluation["status"] == "passed", evaluation
    assert evaluation["required_checks"] == [
        "exit_code",
        "signal",
        "timeout",
        "stdout_bytes",
        "stderr_bytes",
        "file_outputs",
    ]

    missing_file = copy.deepcopy(candidate)
    missing_file["cases"][0]["files"] = missing_file["cases"][0]["files"][:1]
    evaluation = _verify(profile, case_set, original, missing_file, record)
    assert evaluation["status"] == "failed"
    assert "file_outputs" in evaluation["failed_checks"]

    extra_file = copy.deepcopy(candidate)
    extra_file["cases"][1]["files"].append(
        {
            "path": "out/extra.bin",
            "kind": "file",
            "size": 1,
            "sha256": _sha("x"),
        }
    )
    evaluation = _verify(profile, case_set, original, extra_file, record)
    assert evaluation["status"] == "failed"

    wrong_hash = copy.deepcopy(candidate)
    wrong_hash["cases"][0]["files"][0]["sha256"] = _sha("HELLO")
    evaluation = _verify(profile, case_set, original, wrong_hash, record)
    assert evaluation["status"] == "failed"

    traversal = copy.deepcopy(candidate)
    traversal["cases"][1]["files"].append(
        {
            "path": "../escape.log",
            "kind": "file",
            "size": 5,
            "sha256": _sha("ERROR"),
        }
    )
    evaluation = _verify(profile, case_set, original, traversal, record)
    assert evaluation["status"] == "failed"

    not_observed = copy.deepcopy(candidate)
    del not_observed["cases"][0]["files"]
    evaluation = _verify(profile, case_set, original, not_observed, record)
    assert evaluation["status"] == "unsupported"
    assert "file_outputs" in evaluation["unsupported_checks"]

    bad_original = copy.deepcopy(original)
    bad_original["cases"][0]["files"] = [
        {
            "path": "out/result.txt",
            "kind": "file",
            "size": 5,
            "sha256": _sha("hello"),
        }
    ]
    record = _validate(profile, case_set, bad_original)
    assert record["status"] == "invalid"
    assert "oracle_original_mismatch" in record["reason_codes"]


def test_io_expectation_path_and_record_validation() -> None:
    profile, case_set, _, _ = _io_fixture()
    traversal = copy.deepcopy(case_set)
    traversal["cases"][0]["expected_candidate"]["files"][0]["path"] = "../out.txt"
    assert any(
        "unsafe_expected_file_path" in e or "oracle_scope_insufficient" in e
        for e in validate_case_set_semantics(traversal, oracle_profile=profile)
    )
    duplicate = copy.deepcopy(case_set)
    duplicate["cases"][0]["expected_candidate"]["files"].append(
        copy.deepcopy(duplicate["cases"][0]["expected_candidate"]["files"][0])
    )
    assert any(
        "duplicate_expected_file_path" in e
        for e in validate_case_expectations_coverage(duplicate, profile)
    )
    bad_dir = copy.deepcopy(case_set)
    bad_dir["cases"][0]["expected_candidate"]["files"][1]["size"] = 10
    assert any(
        "dir_expectation_size_or_sha_not_null" in e
        for e in validate_case_expectations_coverage(bad_dir, profile)
    )


def _side_effect_fixture():
    profile = _profile("OracleSideEffectV1")
    case_set = _bind_profile(_base_case_set(), profile)
    for case in case_set["cases"]:
        case["expected_original"]["side_effects"] = []
        if case["case_id"] == "case-001":
            case["expected_candidate"]["side_effects"] = [
                {"kind": "log", "target": "audit.log", "count": 1},
            ]
        else:
            case["expected_candidate"]["side_effects"] = []
    original = _observation(
        profile,
        case_set,
        role="original",
        cases=[
            _obs_case("case-001", side_effects=[]),
            _obs_case("case-002", side_effects=[]),
        ],
    )
    candidate = _observation(
        profile,
        case_set,
        role="candidate",
        cases=[
            _obs_case(
                "case-001",
                side_effects=[{"kind": "log", "target": "audit.log", "count": 1}],
            ),
            _obs_case("case-002", exit_code=1, side_effects=[]),
        ],
    )
    return profile, case_set, original, candidate


def test_side_effect_profile_positive_and_negative() -> None:
    profile, case_set, original, candidate = _side_effect_fixture()
    assert validate_case_set_semantics(case_set, oracle_profile=profile) == []
    record = _validate(profile, case_set, original)
    assert record["status"] == "valid", record
    evaluation = _verify(profile, case_set, original, candidate, record)
    assert evaluation["status"] == "passed", evaluation
    assert evaluation["required_checks"] == [
        "exit_code",
        "signal",
        "timeout",
        "side_effects",
    ]

    extra_effect = copy.deepcopy(candidate)
    extra_effect["cases"][0]["side_effects"].append(
        {
            "kind": "network_attempt",
            "target": "10.0.0.1:80",
            "count": 1,
        }
    )
    evaluation = _verify(profile, case_set, original, extra_effect, record)
    assert evaluation["status"] == "failed"
    assert "side_effects" in evaluation["failed_checks"]

    wrong_count = copy.deepcopy(candidate)
    wrong_count["cases"][0]["side_effects"][0]["count"] = 2
    evaluation = _verify(profile, case_set, original, wrong_count, record)
    assert evaluation["status"] == "failed"

    wrong_target = copy.deepcopy(candidate)
    wrong_target["cases"][0]["side_effects"][0]["target"] = "other.log"
    evaluation = _verify(profile, case_set, original, wrong_target, record)
    assert evaluation["status"] == "failed"

    not_observed = copy.deepcopy(candidate)
    del not_observed["cases"][0]["side_effects"]
    evaluation = _verify(profile, case_set, original, not_observed, record)
    assert evaluation["status"] == "unsupported"
    assert "side_effects" in evaluation["unsupported_checks"]

    bad_original = copy.deepcopy(original)
    bad_original["cases"][0]["side_effects"] = [
        {"kind": "file_write", "target": "tmp/x", "count": 1},
    ]
    record = _validate(profile, case_set, bad_original)
    assert record["status"] == "invalid"
    assert "oracle_original_mismatch" in record["reason_codes"]

    duplicate = copy.deepcopy(case_set)
    duplicate["cases"][0]["expected_candidate"]["side_effects"].append(
        {"kind": "log", "target": "audit.log", "count": 1}
    )
    assert any(
        "duplicate_side_effect" in e
        for e in validate_case_expectations_coverage(duplicate, profile)
    )


def _differential_fixture():
    profile = _profile("OracleDifferentialV1")
    case_set = _bind_profile(_base_case_set(), profile)
    original = _observation(
        profile,
        case_set,
        role="original",
        cases=[_obs_case("case-001"), _obs_case("case-002")],
    )
    candidate = _observation(
        profile,
        case_set,
        role="candidate",
        cases=[_obs_case("case-001"), _obs_case("case-002", exit_code=1)],
    )
    return profile, case_set, original, candidate


def test_differential_profile_positive_and_negative() -> None:
    profile, case_set, original, candidate = _differential_fixture()
    assert validate_case_set_semantics(case_set, oracle_profile=profile) == []
    record = _validate(profile, case_set, original)
    assert record["status"] == "valid", record
    evaluation = _verify(profile, case_set, original, candidate, record)
    assert evaluation["status"] == "passed", evaluation
    assert "differential" in evaluation["required_checks"]
    assert "stdout_bytes" in evaluation["not_checked"]

    valid_changed = copy.deepcopy(candidate)
    valid_changed["cases"][0]["exit_code"] = 1
    evaluation = _verify(profile, case_set, original, valid_changed, record)
    assert evaluation["status"] == "failed"
    details = evaluation["cases"][0]["details"]
    assert any("valid_case_changed:exit_code" in d for d in details)

    defect_not_fixed = copy.deepcopy(candidate)
    defect_not_fixed["cases"][1]["exit_code"] = 0
    evaluation = _verify(profile, case_set, original, defect_not_fixed, record)
    assert evaluation["status"] == "failed"

    # Vacuous differential scope: an invalid case whose expected candidate equals
    # expected original proves nothing and is rejected as oracle-contradictory.
    vacuous = copy.deepcopy(case_set)
    vacuous["cases"][1]["expected_candidate"]["termination"]["exit_code"] = 0
    assert any(
        "differential_scope_vacuous" in e
        for e in validate_case_expectations_coverage(vacuous, profile)
    )
    assert any(
        "oracle_scope_insufficient" in e
        for e in validate_case_set_semantics(vacuous, oracle_profile=profile)
    )
    record = _validate(profile, vacuous, original)
    assert record["status"] == "invalid"
    assert "oracle_invalid" in record["reason_codes"]
    assert any("differential_scope_vacuous" in c for c in record["contradictions"])

    valid_differs = copy.deepcopy(case_set)
    valid_differs["cases"][0]["expected_candidate"]["termination"]["exit_code"] = 1
    assert any(
        "valid_case_expectation_differs_from_original" in e
        for e in validate_case_expectations_coverage(valid_differs, profile)
    )
    assert any(
        "oracle_scope_insufficient" in e
        for e in validate_case_set_semantics(valid_differs, oracle_profile=profile)
    )


def test_extension_profiles_are_separate_from_legacy_oracle_checks() -> None:
    # OracleExitV1 must not silently inherit stdout/stderr judgments: changing
    # those bytes under the exit profile does not change the pass result, while
    # the case-set coverage validator rejects declaring output expectations.
    profile, case_set, original, candidate = _exit_fixture()
    record = _validate(profile, case_set, original)
    changed = copy.deepcopy(candidate)
    changed["cases"][0]["stderr_b64"] = _b64(b"legacy check would fail here\n")
    evaluation = _verify(profile, case_set, original, changed, record)
    assert evaluation["status"] == "passed"
    assert "stderr_bytes" in evaluation["not_checked"]
