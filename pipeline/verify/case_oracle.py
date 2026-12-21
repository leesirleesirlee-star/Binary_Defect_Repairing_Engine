"""Case-only oracle prototype (#102): decide a candidate from the case set alone.

The frozen CaseSetV1 already carries, per case, the expected original and the
expected candidate behaviour. This module turns that into a verdict without the
prose ContractV2:

- every case must be present in both observation files with the right argv;
- the original run must match expected_original (otherwise the oracle is not
  validated);
- the candidate run must match expected_candidate and must not crash/time out.

It is a prototype decision path: the default verifier (V0-V5) remains the
authority. The result is marked criteria_source = "cases-only" so the two
sources can never be confused.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from typing import Any

SCHEMA_VERSION = 1
VERDICT_VERIFIED = "verified"
VERDICT_REJECTED = "rejected"
VERDICT_UNVERIFIED = "unverified"
EVIDENCE_SCHEMA = "case-evidence-v1"


class CaseOracleError(Exception):
    """Raised when the case or observation documents are malformed."""


def _b64(value: object, label: str) -> bytes:
    if not isinstance(value, str):
        raise CaseOracleError(f"{label} is not a base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise CaseOracleError(f"{label} is not valid base64: {exc}") from exc


def _sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _argv_sha256(argv: list[str]) -> str:
    payload = json.dumps(argv, ensure_ascii=False, separators=(",", ":"))
    return _sha256_bytes(payload.encode("utf-8"))


def _case_map(cases_doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if not isinstance(cases_doc, dict) or not isinstance(cases_doc.get("cases"), list):
        raise CaseOracleError("cases document has no cases list")
    result: dict[str, dict[str, Any]] = {}
    for case in cases_doc["cases"]:
        if not isinstance(case, dict):
            raise CaseOracleError("case is not an object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise CaseOracleError("case has no id")
        if case_id in result:
            raise CaseOracleError(f"duplicate case id {case_id!r}")
        kind = case.get("kind")
        if kind not in ("valid", "invalid", "poc"):
            raise CaseOracleError(f"case {case_id!r} has unknown kind {kind!r}")
        argv = case.get("argv")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise CaseOracleError(f"case {case_id!r} has no string argv list")
        if not isinstance(case.get("expected_original"), dict):
            raise CaseOracleError(f"case {case_id!r} has no expected_original object")
        if not isinstance(case.get("expected_candidate"), dict):
            raise CaseOracleError(f"case {case_id!r} has no expected_candidate object")
        result[case_id] = case
    if not result:
        raise CaseOracleError("cases document is empty")
    return result


def _observation_map(observations: dict[str, Any], label: str) -> dict[str, dict[str, Any]]:
    if not isinstance(observations, dict) or not isinstance(observations.get("cases"), list):
        raise CaseOracleError(f"{label} observations have no cases list")
    result: dict[str, dict[str, Any]] = {}
    for observed in observations["cases"]:
        if not isinstance(observed, dict):
            raise CaseOracleError(f"{label} observation is not an object")
        case_id = observed.get("id")
        if not isinstance(case_id, str) or not case_id:
            raise CaseOracleError(f"{label} observation has no id")
        if case_id in result:
            raise CaseOracleError(f"{label} duplicate observation id {case_id!r}")
        result[case_id] = observed
    return result


def _expected_match(
    expected: dict[str, Any],
    observed: dict[str, Any],
    *,
    ignore: tuple[str, ...] = (),
) -> list[str]:
    """Compare the fields present in expected against one observation."""
    problems: list[str] = []
    if "exit_code" in expected and observed.get("exit_code") != expected["exit_code"]:
        problems.append(
            f"exit_code expected {expected['exit_code']} got {observed.get('exit_code')}"
        )
    if "signal" in expected and observed.get("signal") != expected["signal"]:
        problems.append(f"signal expected {expected['signal']} got {observed.get('signal')}")
    for key in ("stdout", "stderr"):
        if key in ignore:
            continue
        if key in expected:
            b64_key = key + "_b64"
            expected_bytes = (
                expected[key].encode("utf-8") if isinstance(expected[key], str) else None
            )
            actual_bytes = _b64(observed.get(b64_key, ""), b64_key) if b64_key in observed else None
            if expected_bytes is None or actual_bytes is None:
                problems.append(f"{key} not comparable")
            elif actual_bytes != expected_bytes:
                problems.append(f"{key} expected {expected_bytes!r} got {actual_bytes!r}")
    if "timed_out" in expected and observed.get("timed_out") is not expected["timed_out"]:
        problems.append("timed_out differs")
    return problems


def _candidate_case_check(
    case: dict[str, Any],
    observed: dict[str, Any],
    *,
    strict_invalid_messages: bool = True,
) -> list[str]:
    ignore: tuple[str, ...] = ()
    if case.get("kind") in ("invalid", "poc") and not strict_invalid_messages:
        ignore = ("stderr",)
    problems = _expected_match(case.get("expected_candidate", {}), observed, ignore=ignore)
    if observed.get("signal") is not None:
        problems.append(f"candidate crashed with signal {observed.get('signal')}")
    if observed.get("timed_out") is True:
        problems.append("candidate timed out")
    return problems


def _probe_map(
    probe_cases: list[dict[str, Any]], existing: set[str]
) -> dict[str, dict[str, Any]]:
    """Validate the additive fail-to-pass probe rows (evolve P0-A, #129).

    A probe row must declare ``id`` (unique against the corpus cases and the
    other probe rows), ``kind`` "poc", ``argv`` and ``fail_to_pass: true``.
    Malformed rows raise :class:`CaseOracleError`: a probe can never be
    skipped silently.
    """
    if not isinstance(probe_cases, list):
        raise CaseOracleError("probe_cases is not a list")
    result: dict[str, dict[str, Any]] = {}
    for probe in probe_cases:
        if not isinstance(probe, dict):
            raise CaseOracleError("probe case is not an object")
        probe_id = probe.get("id")
        if not isinstance(probe_id, str) or not probe_id:
            raise CaseOracleError("probe case has no id")
        if probe_id in result or probe_id in existing:
            raise CaseOracleError(f"duplicate probe case id {probe_id!r}")
        if probe.get("fail_to_pass") is not True:
            raise CaseOracleError(f"probe case {probe_id!r} is not fail-to-pass")
        if probe.get("kind") != "poc":
            raise CaseOracleError(f"probe case {probe_id!r} must be kind poc")
        argv = probe.get("argv")
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise CaseOracleError(f"probe case {probe_id!r} has no string argv list")
        if not isinstance(probe.get("expected_candidate", {}), dict):
            raise CaseOracleError(
                f"probe case {probe_id!r} expected_candidate is not an object"
            )
        if not isinstance(probe.get("expected_original", {}), dict):
            raise CaseOracleError(f"probe case {probe_id!r} expected_original is not an object")
        result[probe_id] = probe
    return result


def verify_cases_only(
    cases_doc: dict[str, Any],
    original_observations: dict[str, Any],
    candidate_observations: dict[str, Any],
    *,
    strict_invalid_messages: bool = True,
    probe_cases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return a case-derived verdict without reading a prose contract.

    With strict_invalid_messages=False the candidate may use its own reject
    message for invalid/poc cases (an arbitrary binary's message is unknown);
    exit code/stdout/no-crash checks still apply.

    ``probe_cases`` is an additive, opt-in parameter for the evolve loop
    (P0-A, #129; M3 review): a list of fail-to-pass probe rows the verifier
    judges in the same decision pass. The original must fail the input
    (non-zero exit, a signal or a timeout); the candidate must not crash or
    time out and must match the row's declared ``expected_candidate`` fields.
    ``None`` or an empty list leaves the result byte-identical to the
    pre-evolve oracle.
    """
    cases = _case_map(cases_doc)
    probes = _probe_map(probe_cases, set(cases)) if probe_cases else {}
    original = _observation_map(original_observations, "original")
    candidate = _observation_map(candidate_observations, "candidate")
    case_ids = set(cases)
    probe_ids = set(probes)
    original_ids = set(original)
    candidate_ids = set(candidate)
    problems: list[str] = []
    rows: list[dict[str, Any]] = []
    if case_ids - original_ids:
        problems.append(f"original missing cases: {sorted(case_ids - original_ids)}")
    if case_ids - candidate_ids:
        problems.append(f"candidate missing cases: {sorted(case_ids - candidate_ids)}")
    if probe_ids - original_ids:
        problems.append(f"original missing probe cases: {sorted(probe_ids - original_ids)}")
    if probe_ids - candidate_ids:
        problems.append(f"candidate missing probe cases: {sorted(probe_ids - candidate_ids)}")
    if original_ids - case_ids - probe_ids:
        problems.append(
            f"original unknown cases: {sorted(original_ids - case_ids - probe_ids)}"
        )
    if candidate_ids - case_ids - probe_ids:
        problems.append(
            f"candidate unknown cases: {sorted(candidate_ids - case_ids - probe_ids)}"
        )
    for case_id in sorted(cases):
        case = cases[case_id]
        row: dict[str, Any] = {
            "id": case_id,
            "kind": case["kind"],
            "status": "not_run",
            "checks": [],
        }
        original_observed = original.get(case_id)
        candidate_observed = candidate.get(case_id)
        if original_observed is None or candidate_observed is None:
            rows.append(row)
            continue
        expected_argv = _argv_sha256(case["argv"])
        row["checks"].append(
            {
                "id": "argv_matches_case",
                "passed": original_observed.get("argv_sha256") == expected_argv
                and candidate_observed.get("argv_sha256") == expected_argv,
            }
        )
        original_problems = _expected_match(case.get("expected_original", {}), original_observed)
        row["checks"].append(
            {
                "id": "original_matches_case_oracle",
                "passed": not original_problems,
                "problems": original_problems,
            }
        )
        candidate_problems = _candidate_case_check(
            case, candidate_observed, strict_invalid_messages=strict_invalid_messages
        )
        row["checks"].append(
            {
                "id": "candidate_matches_expected_candidate",
                "passed": not candidate_problems,
                "problems": candidate_problems,
            }
        )
        row["status"] = "pass" if all(check["passed"] for check in row["checks"]) else "fail"
        rows.append(row)
    for probe_id in sorted(probes):
        probe = probes[probe_id]
        row = {
            "id": probe_id,
            "kind": probe["kind"],
            "probe": True,
            "fail_to_pass": True,
            "status": "not_run",
            "checks": [],
        }
        original_observed = original.get(probe_id)
        candidate_observed = candidate.get(probe_id)
        if original_observed is None or candidate_observed is None:
            rows.append(row)
            continue
        expected_argv = _argv_sha256(probe["argv"])
        row["checks"].append(
            {
                "id": "argv_matches_case",
                "passed": original_observed.get("argv_sha256") == expected_argv
                and candidate_observed.get("argv_sha256") == expected_argv,
            }
        )
        original_failed = not (
            original_observed.get("exit_code") == 0
            and original_observed.get("signal") is None
            and original_observed.get("timed_out") is not True
        )
        row["checks"].append(
            {
                "id": "original_fails_for_probe",
                "passed": original_failed,
                "problems": (
                    []
                    if original_failed
                    else ["original did not fail the fail-to-pass input"]
                ),
            }
        )
        candidate_problems = _candidate_case_check(
            probe, candidate_observed, strict_invalid_messages=strict_invalid_messages
        )
        row["checks"].append(
            {
                "id": "candidate_matches_expected_candidate",
                "passed": not candidate_problems,
                "problems": candidate_problems,
            }
        )
        row["status"] = "pass" if all(check["passed"] for check in row["checks"]) else "fail"
        rows.append(row)
    integrity_problems: list[str] = []
    for row in rows:
        if len(row["checks"]) != 3:
            integrity_problems.append(f"{row['id']}: missing observation checks")
            continue
        if not row["checks"][0]["passed"]:
            integrity_problems.append(f"{row['id']}: argv does not match the case")
        if not row["checks"][1]["passed"]:
            if row["checks"][1].get("id") == "original_fails_for_probe":
                integrity_problems.append(
                    f"{row['id']}: original did not fail the fail-to-pass input"
                )
            else:
                integrity_problems.append(
                    f"{row['id']}: original does not match expected_original"
                )
    integrity_ok = bool(rows) and not integrity_problems
    if integrity_problems:
        problems.extend(integrity_problems)
    if problems or not integrity_ok:
        verdict = VERDICT_UNVERIFIED
    elif all(row["status"] == "pass" for row in rows):
        verdict = VERDICT_VERIFIED
    else:
        verdict = VERDICT_REJECTED
    if probes:
        coverage = {
            "cases": len(cases),
            "probe_cases": len(probes),
            "original_covered": len(original_ids & case_ids),
            "candidate_covered": len(candidate_ids & case_ids),
            "original_probe_covered": len(original_ids & probe_ids),
            "candidate_probe_covered": len(candidate_ids & probe_ids),
            "all_covered": (
                len(original_ids & case_ids) == len(cases) == len(candidate_ids & case_ids)
                and len(original_ids & probe_ids)
                == len(probes)
                == len(candidate_ids & probe_ids)
            ),
        }
    else:
        coverage = {
            "cases": len(cases),
            "original_covered": len(original_ids & case_ids),
            "candidate_covered": len(candidate_ids & case_ids),
            "all_covered": (
                len(original_ids & case_ids) == len(cases) == len(candidate_ids & case_ids)
            ),
        }
    limitations = [
        "The case set, not a prose contract, is the oracle; held-out cases are "
        "not covered.",
        "The expected_candidate field is part of the frozen CaseSetV1 and was "
        "reviewed before the model.",
        "This prototype does not change the V0-V5 verdict; it demonstrates the "
        "#102 case-driven path.",
    ]
    if probes:
        limitations.append(
            "Fail-to-pass probe rows are judged by the no-crash/no-timeout rule "
            "plus the declared expected_candidate fields; the original must fail "
            "the input or the result is unverified."
        )
    result = {
        "schema_version": SCHEMA_VERSION,
        "evidence_schema": EVIDENCE_SCHEMA,
        "fixture_id": cases_doc.get("fixture_id"),
        "criteria_source": "cases-only",
        "verdict": verdict,
        "problems": problems,
        "coverage": coverage,
        "cases": rows,
        "limitations": limitations,
    }
    result["result_sha256"] = _sha256_bytes(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return result
