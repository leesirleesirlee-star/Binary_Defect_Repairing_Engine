"""Normative OracleProfileV1 semantics and independent oracle recomputation.

This module is the machine-checked reference for ADR-0014/ADR-0015:

* the five registered normative profiles (OracleExitV1 is the current generic
  S1 scope: exit_code, signal and timeout only; stdout/stderr are recorded but
  not judged);
* inheritance/closure and composition rules (union of required checks,
  conflicting rules fail closed, an unsupported required check can never
  produce a pass);
* independent recomputation of the original-observation oracle-validity
  precheck (OracleValidationRecordV1) and of candidate verification from raw
  OracleObservationV1 documents and frozen CaseSetV2 expectations.

It deliberately does not read files, execute binaries or call the guest; the
verify module MUST apply equivalent checks and fail closed on any mismatch.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
from typing import Any

ALL_CHECKS = (
    "exit_code",
    "signal",
    "timeout",
    "stdout_bytes",
    "stderr_bytes",
    "file_outputs",
    "side_effects",
    "differential",
)
PROFILE_IDS = (
    "OracleExitV1",
    "OracleOutputV1",
    "OracleIOV1",
    "OracleSideEffectV1",
    "OracleDifferentialV1",
)
SIDE_EFFECT_KINDS = (
    "file_write",
    "file_delete",
    "network_attempt",
    "process_spawn",
    "log",
)
PROOF_KINDS = ("behaviour", "compliance", "backend_specific")
DIFFERENTIAL_COMPARE_CHECKS = (
    "exit_code",
    "signal",
    "timeout",
    "stdout_bytes",
    "stderr_bytes",
)
ZERO_SHA = "0" * 64


def canonical_json(value: Any) -> str:
    """ADR-0012/ADR-0013 canonical JSON: sorted keys, compact, UTF-8, no NaN."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def domain_sha256(domain: str, value: Any) -> str:
    """Domain-separated canonical content hash: SHA-256(domain + newline + json)."""
    payload = (domain + "\n" + canonical_json(value)).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def oracle_profile_sha256(profile: dict) -> str:
    return domain_sha256("OracleProfileV1", profile)


def oracle_observation_sha256(observation: dict) -> str:
    return domain_sha256("OracleObservationV1", observation)


def oracle_validation_record_sha256(record: dict) -> str:
    return domain_sha256("OracleValidationRecordV1", record)


def case_set_sha256(case_set: dict) -> str:
    return domain_sha256("CaseSetV2", case_set)


def _byte_rule() -> dict:
    return {
        "mode": "exact_bytes",
        "encoding": "raw_bytes_base64",
        "max_capture_bytes": 4096,
        "truncation_policy": "unsupported_if_truncated",
        "normalization": "none",
        "tolerance": "none",
    }


def _base_determinism() -> dict:
    return {
        "randomness": {"mode": "none"},
        "clock": {"mode": "not_observed"},
        "timezone": "not_observed",
        "environment": {"mode": "case_declared_only", "inherit_ambient": False},
        "filesystem": {"mode": "not_observed"},
        "retry": {"max_attempts": 1, "retry_on": []},
        "tolerance": {"mode": "none"},
    }


def _build_profiles() -> dict[tuple[str, int], dict]:
    exact = {
        "exit_code": {"mode": "exact"},
        "signal": {"mode": "exact"},
        "timeout": {"mode": "exact"},
    }
    exit_checks = ["exit_code", "signal", "timeout"]
    profiles: dict[tuple[str, int], dict] = {}
    profiles[("OracleExitV1", 1)] = {
        "schema_version": "OracleProfileV1",
        "profile_id": "OracleExitV1",
        "profile_version": 1,
        "oracle_family": "generic_s1",
        "extends": [],
        "own_checks": exit_checks,
        "required_checks": exit_checks,
        "comparison": copy.deepcopy(exact),
        "determinism": _base_determinism(),
        "legacy_oracle_compatible": False,
        "scope_note": (
            "Exit code, signal and timeout only (current generic S1 scope). "
            "stdout/stderr are recorded but not judged; file outputs, side "
            "effects and differential checks are not_checked."
        ),
    }
    output_checks = ["stdout_bytes", "stderr_bytes"]
    output_required = exit_checks + output_checks
    output_comparison = copy.deepcopy(exact)
    output_comparison["stdout_bytes"] = _byte_rule()
    output_comparison["stderr_bytes"] = _byte_rule()
    profiles[("OracleOutputV1", 1)] = {
        "schema_version": "OracleProfileV1",
        "profile_id": "OracleOutputV1",
        "profile_version": 1,
        "oracle_family": "generic_s1",
        "extends": ["OracleExitV1"],
        "own_checks": output_checks,
        "required_checks": output_required,
        "comparison": output_comparison,
        "determinism": _base_determinism(),
        "legacy_oracle_compatible": False,
        "scope_note": (
            "Exit code, signal, timeout plus exact raw stdout/stderr byte "
            "comparison. Truncated captures are unsupported, never passed. "
            "File outputs, side effects and differential checks are not_checked."
        ),
    }
    io_comparison = copy.deepcopy(output_comparison)
    io_comparison["file_outputs"] = {
        "mode": "exact_set",
        "path_root": "workdir",
        "allow_undeclared_files": False,
        "forbid_path_traversal": True,
    }
    io_determinism = _base_determinism()
    io_determinism["filesystem"] = {
        "mode": "declared_only",
        "allowed_paths": ["workdir/"],
    }
    profiles[("OracleIOV1", 1)] = {
        "schema_version": "OracleProfileV1",
        "profile_id": "OracleIOV1",
        "profile_version": 1,
        "oracle_family": "generic_s1",
        "extends": ["OracleOutputV1"],
        "own_checks": ["file_outputs"],
        "required_checks": output_required + ["file_outputs"],
        "comparison": io_comparison,
        "determinism": io_determinism,
        "legacy_oracle_compatible": False,
        "scope_note": (
            "Exit code, signal, timeout, exact stdout/stderr bytes and exact "
            "workdir output file set. Path traversal and undeclared files fail. "
            "Side effects and differential checks are not_checked."
        ),
    }
    side_comparison = copy.deepcopy(exact)
    side_comparison["side_effects"] = {
        "mode": "exact_declared_multiset",
        "allowed_kinds": list(SIDE_EFFECT_KINDS),
        "allow_undeclared_effects": False,
    }
    profiles[("OracleSideEffectV1", 1)] = {
        "schema_version": "OracleProfileV1",
        "profile_id": "OracleSideEffectV1",
        "profile_version": 1,
        "oracle_family": "generic_s1",
        "extends": ["OracleExitV1"],
        "own_checks": ["side_effects"],
        "required_checks": exit_checks + ["side_effects"],
        "comparison": side_comparison,
        "determinism": _base_determinism(),
        "legacy_oracle_compatible": False,
        "scope_note": (
            "Exit code, signal, timeout plus the explicitly declared side-effect "
            "multiset. Undeclared effect kinds fail. stdout/stderr, file outputs "
            "and differential checks are not_checked."
        ),
    }
    diff_comparison = copy.deepcopy(exact)
    diff_comparison["differential"] = {
        "mode": "scoped",
        "compare_checks": ["exit_code", "signal", "timeout"],
        "valid_case_relation": "equivalent_to_original",
        "defect_case_relation": ("candidate_matches_expected_and_expected_differs_from_original"),
    }
    profiles[("OracleDifferentialV1", 1)] = {
        "schema_version": "OracleProfileV1",
        "profile_id": "OracleDifferentialV1",
        "profile_version": 1,
        "oracle_family": "generic_s1",
        "extends": ["OracleExitV1"],
        "own_checks": ["differential"],
        "required_checks": exit_checks + ["differential"],
        "comparison": diff_comparison,
        "determinism": _base_determinism(),
        "legacy_oracle_compatible": False,
        "scope_note": (
            "Exit code, signal and timeout plus scoped differential checks: valid "
            "cases must preserve the original observation, invalid/PoC cases "
            "must match the frozen expected candidate and differ from the "
            "original (vacuous scopes are oracle-invalid). stdout/stderr, file "
            "outputs and side effects are not_checked."
        ),
    }
    return profiles


_NORMATIVE_PROFILES = _build_profiles()


def normative_profiles() -> dict[tuple[str, int], dict]:
    return copy.deepcopy(_NORMATIVE_PROFILES)


def get_normative_profile(profile_id: str, version: int = 1) -> dict:
    try:
        return copy.deepcopy(_NORMATIVE_PROFILES[(profile_id, version)])
    except KeyError as exc:
        raise KeyError(f"unknown normative oracle profile {profile_id}@{version}") from exc


def _check_order(check: str) -> int:
    try:
        return ALL_CHECKS.index(check)
    except ValueError:
        return len(ALL_CHECKS)


def closure_checks(profile: dict) -> list[str]:
    """Return the inheritance closure of a profile's own checks, in fixed order."""
    seen: set[str] = set()
    own: set[str] = set()

    def visit(doc: dict, stack: tuple[str, ...]) -> None:
        pid = doc.get("profile_id")
        if pid in stack:
            raise ValueError(f"oracle profile inheritance cycle: {' -> '.join(stack)}")
        if pid in seen:
            return
        seen.add(pid)
        checks = doc.get("own_checks")
        if not isinstance(checks, list):
            raise ValueError("own_checks must be a list")
        for check in checks:
            if check not in ALL_CHECKS:
                raise ValueError(f"unknown oracle check: {check!r}")
            own.add(check)
        for parent in doc.get("extends", []):
            if parent not in PROFILE_IDS:
                raise ValueError(f"unknown inherited oracle profile: {parent!r}")
            key = (parent, 1)
            if key not in _NORMATIVE_PROFILES:
                raise ValueError(f"unknown inherited oracle profile: {parent!r}")
            visit(_NORMATIVE_PROFILES[key], stack + (str(pid),))

    visit(profile, ())
    return sorted(own, key=_check_order)


def required_checks(profile: dict) -> list[str]:
    return closure_checks(profile)


def not_checked_checks(profile: dict) -> list[str]:
    required = set(closure_checks(profile))
    return [check for check in ALL_CHECKS if check not in required]


def _validate_rule_shape(check: str, rule: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(rule, dict):
        return [f"unsupported_comparison_rule:{check}:not_object"]
    if check in ("exit_code", "signal", "timeout"):
        if rule != {"mode": "exact"}:
            errors.append(f"unsupported_comparison_rule:{check}")
        return errors
    if check in ("stdout_bytes", "stderr_bytes"):
        expected_keys = {
            "mode",
            "encoding",
            "max_capture_bytes",
            "truncation_policy",
            "normalization",
            "tolerance",
        }
        if set(rule) != expected_keys:
            errors.append(f"unsupported_comparison_rule:{check}:keys")
            return errors
        if rule["mode"] != "exact_bytes":
            errors.append(f"unsupported_comparison_rule:{check}:mode")
        if rule["encoding"] != "raw_bytes_base64":
            errors.append(f"unsupported_comparison_rule:{check}:encoding")
        max_cap = rule["max_capture_bytes"]
        if (
            isinstance(max_cap, bool)
            or not isinstance(max_cap, int)
            or not (1 <= max_cap <= 1048576)
        ):
            errors.append(f"unsupported_comparison_rule:{check}:max_capture_bytes")
        if rule["truncation_policy"] not in ("unsupported_if_truncated", "fail_if_truncated"):
            errors.append(f"unsupported_comparison_rule:{check}:truncation_policy")
        if rule["normalization"] != "none":
            errors.append(f"unsupported_comparison_rule:{check}:normalization")
        if rule["tolerance"] != "none":
            errors.append(f"unsupported_comparison_rule:{check}:tolerance")
        return errors
    if check == "file_outputs":
        expected = {
            "mode": "exact_set",
            "path_root": "workdir",
            "allow_undeclared_files": False,
            "forbid_path_traversal": True,
        }
        if rule != expected:
            errors.append("unsupported_comparison_rule:file_outputs")
        return errors
    if check == "side_effects":
        if set(rule) != {"mode", "allowed_kinds", "allow_undeclared_effects"}:
            errors.append("unsupported_comparison_rule:side_effects:keys")
            return errors
        if rule["mode"] != "exact_declared_multiset":
            errors.append("unsupported_comparison_rule:side_effects:mode")
        kinds = rule["allowed_kinds"]
        if (
            not isinstance(kinds, list)
            or not kinds
            or len(set(kinds)) != len(kinds)
            or any(kind not in SIDE_EFFECT_KINDS for kind in kinds)
        ):
            errors.append("unsupported_comparison_rule:side_effects:allowed_kinds")
        if rule["allow_undeclared_effects"] is not False:
            errors.append("unsupported_comparison_rule:side_effects:allow_undeclared")
        return errors
    if check == "differential":
        if set(rule) != {"mode", "compare_checks", "valid_case_relation", "defect_case_relation"}:
            errors.append("unsupported_comparison_rule:differential:keys")
            return errors
        if rule["mode"] != "scoped":
            errors.append("unsupported_comparison_rule:differential:mode")
        compare = rule["compare_checks"]
        if (
            not isinstance(compare, list)
            or not compare
            or len(set(compare)) != len(compare)
            or any(item not in DIFFERENTIAL_COMPARE_CHECKS for item in compare)
        ):
            errors.append("unsupported_comparison_rule:differential:compare_checks")
        if rule["valid_case_relation"] != "equivalent_to_original":
            errors.append("unsupported_comparison_rule:differential:valid_relation")
        if rule["defect_case_relation"] != (
            "candidate_matches_expected_and_expected_differs_from_original"
        ):
            errors.append("unsupported_comparison_rule:differential:defect_relation")
        return errors
    errors.append(f"unknown_oracle_check:{check}")
    return errors


def _validate_determinism(profile: dict, closure: list[str]) -> list[str]:
    errors: list[str] = []
    det = profile.get("determinism")
    if not isinstance(det, dict):
        return ["determinism_missing"]
    required_keys = {
        "randomness",
        "clock",
        "timezone",
        "environment",
        "filesystem",
        "retry",
        "tolerance",
    }
    if set(det) != required_keys:
        errors.append("determinism_keys_invalid")
        return errors
    randomness = det.get("randomness")
    if not isinstance(randomness, dict) or randomness.get("mode") != "none":
        mode = randomness.get("mode") if isinstance(randomness, dict) else None
        errors.append(f"unsupported_randomness_policy:{mode}")
    clock = det.get("clock")
    if not isinstance(clock, dict) or clock.get("mode") != "not_observed":
        mode = clock.get("mode") if isinstance(clock, dict) else None
        errors.append(f"unsupported_clock_policy:{mode}")
    if det.get("timezone") not in ("not_observed", "UTC"):
        errors.append("unsupported_timezone_policy")
    environment = det.get("environment")
    if not (
        isinstance(environment, dict)
        and (
            environment == {"mode": "none"}
            or environment == {"mode": "case_declared_only", "inherit_ambient": False}
        )
    ):
        errors.append("unsupported_environment_policy")
    filesystem = det.get("filesystem")
    if "file_outputs" in closure:
        if (
            not isinstance(filesystem, dict)
            or filesystem.get("mode") != "declared_only"
            or not isinstance(filesystem.get("allowed_paths"), list)
        ):
            errors.append("filesystem_policy_required_for_file_outputs")
    elif not (
        isinstance(filesystem, dict)
        and (
            filesystem == {"mode": "not_observed"}
            or (
                filesystem.get("mode") == "declared_only"
                and isinstance(filesystem.get("allowed_paths"), list)
            )
        )
    ):
        errors.append("unsupported_filesystem_policy")
    retry = det.get("retry")
    if not isinstance(retry, dict):
        errors.append("retry_policy_missing")
    else:
        attempts = retry.get("max_attempts")
        retry_on = retry.get("retry_on")
        if isinstance(attempts, bool) or not isinstance(attempts, int) or attempts < 1:
            errors.append("retry_policy_invalid")
        elif attempts > 1:
            errors.append("unsupported_retry_policy")
        if not isinstance(retry_on, list):
            errors.append("retry_on_invalid")
        elif attempts == 1 and retry_on:
            errors.append("retry_on_set_without_retry")
        elif attempts is not None and isinstance(attempts, int) and attempts > 1 and not retry_on:
            errors.append("retry_on_missing")
    tolerance = det.get("tolerance")
    if not (
        isinstance(tolerance, dict)
        and (
            tolerance == {"mode": "none"}
            or (
                tolerance.get("mode") == "declared"
                and isinstance(tolerance.get("description"), str)
                and tolerance.get("description")
            )
        )
    ):
        errors.append("tolerance_policy_invalid")
    elif tolerance.get("mode") == "declared":
        errors.append("unsupported_tolerance_policy")
    return errors


def validate_oracle_profile(profile: dict, *, require_normative: bool = True) -> list[str]:
    """Return semantic errors for one OracleProfileV1 document (fail closed)."""
    errors: list[str] = []
    if not isinstance(profile, dict):
        return ["profile_not_object"]
    if profile.get("schema_version") != "OracleProfileV1":
        errors.append("schema_version_invalid")
    pid = profile.get("profile_id")
    version = profile.get("profile_version")
    if pid not in PROFILE_IDS:
        errors.append("profile_id_invalid")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append("profile_version_invalid")
    if profile.get("oracle_family") != "generic_s1":
        errors.append("oracle_family_invalid")
    if profile.get("legacy_oracle_compatible") is not False:
        errors.append("legacy_oracle_compatibility_forbidden")
    if not isinstance(profile.get("scope_note"), str) or not profile.get("scope_note"):
        errors.append("scope_note_missing")
    extends = profile.get("extends")
    own = profile.get("own_checks")
    if not isinstance(extends, list) or any(item not in PROFILE_IDS for item in extends):
        errors.append("extends_invalid")
        extends = []
    if not isinstance(own, list) or any(item not in ALL_CHECKS for item in own):
        errors.append("own_checks_invalid")
        own = []
    if errors:
        return errors
    try:
        closure = closure_checks(profile)
    except ValueError as exc:
        return errors + [str(exc)]
    if profile.get("required_checks") != closure:
        errors.append("required_checks_not_closure")
    comparison = profile.get("comparison")
    if not isinstance(comparison, dict):
        errors.append("comparison_missing")
    else:
        if set(comparison) != set(closure):
            errors.append("comparison_checks_mismatch")
        for check in closure:
            errors.extend(_validate_rule_shape(check, comparison.get(check)))
    errors.extend(_validate_determinism(profile, closure))
    if require_normative:
        normative = _NORMATIVE_PROFILES.get((pid, version))
        if normative is None:
            errors.append("unregistered_oracle_profile_version")
        elif canonical_json(profile) != canonical_json(normative):
            errors.append("profile_not_normative")
    return errors


def _normative_rule_for(check: str) -> dict:
    owners = {
        "exit_code": ("OracleExitV1", 1),
        "signal": ("OracleExitV1", 1),
        "timeout": ("OracleExitV1", 1),
        "stdout_bytes": ("OracleOutputV1", 1),
        "stderr_bytes": ("OracleOutputV1", 1),
        "file_outputs": ("OracleIOV1", 1),
        "side_effects": ("OracleSideEffectV1", 1),
        "differential": ("OracleDifferentialV1", 1),
    }
    pid, version = owners[check]
    return copy.deepcopy(_NORMATIVE_PROFILES[(pid, version)]["comparison"][check])


def compose_oracle_profiles(profiles: list[dict]) -> dict:
    """Compose profiles: required checks are the union; conflicts fail closed."""
    errors: list[str] = []
    conflicts: list[dict] = []
    merged_rules: dict[str, dict] = {}
    rule_profiles: dict[str, list[str]] = {}
    profile_ids: list[str] = []
    determinism_seen: dict[str, Any] = {}
    filesystem_paths: set[str] = set()
    filesystem_declared = False
    for profile in profiles:
        if not isinstance(profile, dict):
            errors.append("profile_not_object")
            continue
        pid = profile.get("profile_id")
        profile_ids.append(str(pid))
        local_errors = validate_oracle_profile(profile, require_normative=False)
        for err in local_errors:
            errors.append(f"{pid}:{err}")
        try:
            closure = closure_checks(profile)
        except ValueError as exc:
            errors.append(f"{pid}:{exc}")
            continue
        comparison = profile.get("comparison")
        if not isinstance(comparison, dict):
            continue
        for check in closure:
            rule = comparison.get(check)
            rule_profiles.setdefault(check, []).append(str(pid))
            if check in merged_rules and canonical_json(merged_rules[check]) != canonical_json(
                rule
            ):
                conflicts.append(
                    {
                        "check_id": check,
                        "profiles": rule_profiles[check],
                        "detail": "conflicting_rule",
                    }
                )
            else:
                merged_rules.setdefault(check, copy.deepcopy(rule))
        det = profile.get("determinism")
        if isinstance(det, dict):
            for concern in ("randomness", "clock", "timezone", "environment", "retry"):
                value = det.get(concern)
                if concern in determinism_seen and canonical_json(
                    determinism_seen[concern]
                ) != canonical_json(value):
                    conflicts.append(
                        {
                            "concern": concern,
                            "profiles": profile_ids,
                            "detail": "conflicting_determinism_policy",
                        }
                    )
                else:
                    determinism_seen.setdefault(concern, copy.deepcopy(value))
            filesystem = det.get("filesystem")
            if isinstance(filesystem, dict) and filesystem.get("mode") == "declared_only":
                filesystem_declared = True
                for path in filesystem.get("allowed_paths", []):
                    filesystem_paths.add(str(path))
        required = set(closure)
        if "file_outputs" in required and not (
            isinstance(det, dict)
            and isinstance(det.get("filesystem"), dict)
            and det["filesystem"].get("mode") == "declared_only"
        ):
            errors.append(f"{pid}:filesystem_policy_required_for_file_outputs")
    required_checks_ordered = [check for check in ALL_CHECKS if check in merged_rules]
    for check in required_checks_ordered:
        if canonical_json(merged_rules[check]) != canonical_json(_normative_rule_for(check)):
            detail = "conflicting_rule_against_normative"
            if not any(c.get("check_id") == check for c in conflicts):
                conflicts.append(
                    {
                        "check_id": check,
                        "profiles": rule_profiles.get(check, []),
                        "detail": detail,
                    }
                )
    if filesystem_declared and "file_outputs" not in required_checks_ordered:
        errors.append("filesystem_policy_without_file_outputs")
    valid = bool(required_checks_ordered) and not errors and not conflicts
    return {
        "valid": valid,
        "profile_ids": profile_ids,
        "required_checks": required_checks_ordered,
        "not_checked": [c for c in ALL_CHECKS if c not in required_checks_ordered],
        "comparison": {c: merged_rules[c] for c in required_checks_ordered},
        "errors": errors,
        "conflicts": conflicts,
    }


def _bad_b64(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    try:
        base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return True
    return False


def _b64_bytes(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _safe_relative_path(path: Any) -> bool:
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        return False
    parts = path.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _termination_error(term: Any) -> str | None:
    if not isinstance(term, dict) or set(term) != {"exit_code", "signal", "timed_out"}:
        return "termination_invalid"
    exit_code = term["exit_code"]
    signal = term["signal"]
    timed_out = term["timed_out"]
    modes = 0
    if exit_code is not None:
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            return "termination_exit_code_invalid"
        modes += 1
    if signal is not None:
        if not isinstance(signal, str) or not signal:
            return "termination_signal_invalid"
        modes += 1
    if not isinstance(timed_out, bool):
        return "termination_timed_out_invalid"
    if timed_out:
        modes += 1
    if modes != 1:
        return "termination_must_declare_exactly_one_outcome"
    return None


def _validate_expected_files(files: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(files, list):
        return ["files_expectation_invalid"]
    seen: set[str] = set()
    for record in files:
        if not isinstance(record, dict) or set(record) != {"path", "kind", "size", "sha256"}:
            errors.append("file_expectation_record_invalid")
            continue
        path = record["path"]
        if not _safe_relative_path(path):
            errors.append(f"unsafe_expected_file_path:{path!r}")
        if path in seen:
            errors.append(f"duplicate_expected_file_path:{path}")
        seen.add(path)
        kind = record["kind"]
        if kind == "file":
            size = record["size"]
            sha = record["sha256"]
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                errors.append(f"file_expectation_size_invalid:{path}")
            if (
                not isinstance(sha, str)
                or len(sha) != 64
                or any(c not in "0123456789abcdef" for c in sha)
            ):
                errors.append(f"file_expectation_sha_invalid:{path}")
        elif kind == "dir":
            if record["size"] is not None or record["sha256"] is not None:
                errors.append(f"dir_expectation_size_or_sha_not_null:{path}")
        else:
            errors.append(f"file_expectation_kind_invalid:{path}")
    return errors


def _validate_expected_side_effects(effects: Any, allowed_kinds: list[str]) -> list[str]:
    errors: list[str] = []
    if not isinstance(effects, list):
        return ["side_effects_expectation_invalid"]
    seen: set[tuple[str, str]] = set()
    for record in effects:
        if not isinstance(record, dict) or set(record) != {"kind", "target", "count"}:
            errors.append("side_effect_expectation_record_invalid")
            continue
        kind = record["kind"]
        target = record["target"]
        count = record["count"]
        if kind not in SIDE_EFFECT_KINDS:
            errors.append(f"side_effect_kind_invalid:{kind!r}")
        elif kind not in allowed_kinds:
            errors.append(f"side_effect_kind_not_allowed_by_profile:{kind}")
        if not isinstance(target, str) or not target:
            errors.append("side_effect_target_invalid")
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            errors.append("side_effect_count_invalid")
        key = (str(kind), str(target))
        if key in seen:
            errors.append(f"duplicate_side_effect:{kind}:{target}")
        seen.add(key)
    return errors


def validate_case_expectations_coverage(case_set: dict, profile: dict) -> list[str]:
    """Check that frozen case expectations exactly match the profile check scope."""
    errors: list[str] = []
    try:
        closure = closure_checks(profile)
    except ValueError as exc:
        return [str(exc)]
    if not isinstance(case_set, dict) or not isinstance(case_set.get("cases"), list):
        return ["case_set_cases_missing"]
    if not case_set["cases"]:
        return ["case_set_empty"]
    profile_ref = case_set.get("oracle_profile")
    if profile_ref != {
        "profile_id": profile.get("profile_id"),
        "profile_version": profile.get("profile_version"),
        "profile_sha256": oracle_profile_sha256(profile),
    }:
        errors.append("case_set_binds_different_oracle_profile")
    comparison = profile.get("comparison", {})
    required = set(closure)
    if "differential" in required:
        diff_rule = comparison.get("differential", {})
        if not isinstance(diff_rule, dict) or diff_rule.get("compare_checks") is None:
            errors.append("differential_rule_missing")
    for case in case_set["cases"]:
        if not isinstance(case, dict):
            errors.append("case_not_object")
            continue
        cid = case.get("case_id", "?")
        if case.get("category") not in ("valid", "invalid", "poc"):
            errors.append(f"{cid}:category_invalid")
        for side in ("expected_original", "expected_candidate"):
            expected = case.get(side)
            if not isinstance(expected, dict):
                errors.append(f"{cid}:{side}_missing")
                continue
            term_error = _termination_error(expected.get("termination"))
            if term_error:
                errors.append(f"{cid}:{side}:{term_error}")
            for check_name, field in (
                ("stdout_bytes", "stdout_b64"),
                ("stderr_bytes", "stderr_b64"),
            ):
                if check_name in required:
                    if field not in expected:
                        errors.append(f"{cid}:{side}:expectation_missing_{field}")
                    elif _bad_b64(expected[field]):
                        errors.append(f"{cid}:{side}:invalid_{field}_encoding")
                elif field in expected:
                    errors.append(
                        f"{cid}:{side}:{field}_expected_but_oracle_profile_does_not_check_"
                        f"{check_name}"
                    )
            if "file_outputs" in required:
                if "files" not in expected:
                    errors.append(f"{cid}:{side}:expectation_missing_files")
                else:
                    errors.extend(
                        f"{cid}:{side}:{err}" for err in _validate_expected_files(expected["files"])
                    )
            elif "files" in expected:
                errors.append(
                    f"{cid}:{side}:files_expected_but_oracle_profile_does_not_check_file_outputs"
                )
            if "side_effects" in required:
                allowed = comparison.get("side_effects", {}).get("allowed_kinds", [])
                if "side_effects" not in expected:
                    errors.append(f"{cid}:{side}:expectation_missing_side_effects")
                else:
                    errors.extend(
                        f"{cid}:{side}:{err}"
                        for err in _validate_expected_side_effects(
                            expected["side_effects"], allowed
                        )
                    )
            elif "side_effects" in expected:
                errors.append(
                    f"{cid}:{side}:side_effects_expected_but_oracle_profile_does_not_check_"
                    "side_effects"
                )
        if isinstance(case.get("expected_original"), dict) and isinstance(
            case.get("expected_candidate"), dict
        ):
            if "differential" in required:
                rule = comparison.get("differential", {})
                compare = rule.get("compare_checks", []) if isinstance(rule, dict) else []
                orig = case["expected_original"]
                cand = case["expected_candidate"]
                if case.get("category") == "valid":
                    if any(
                        _expected_value(orig, check) != _expected_value(cand, check)
                        for check in compare
                    ):
                        errors.append(f"{cid}:valid_case_expectation_differs_from_original")
                elif case.get("category") in ("invalid", "poc"):
                    if all(
                        _expected_value(orig, check) == _expected_value(cand, check)
                        for check in compare
                    ):
                        errors.append(f"{cid}:differential_scope_vacuous")
    return errors


def _expected_value(expected: dict, check: str) -> Any:
    term = expected.get("termination", {})
    if check == "exit_code":
        return term.get("exit_code")
    if check == "signal":
        return term.get("signal")
    if check == "timeout":
        return term.get("timed_out")
    if check == "stdout_bytes":
        return _b64_bytes(expected.get("stdout_b64", ""))
    if check == "stderr_bytes":
        return _b64_bytes(expected.get("stderr_b64", ""))
    raise ValueError(f"unsupported differential check {check}")


def _expected_check_status(
    profile: dict, expected: dict, observation: dict, check: str
) -> tuple[str, str | None]:
    """Evaluate one expected (original or candidate) check against an observation."""
    comparison = profile["comparison"]
    if check in ("exit_code", "signal", "timeout"):
        term = expected.get("termination", {})
        if check == "exit_code":
            want, got = term.get("exit_code"), observation.get("exit_code")
        elif check == "signal":
            want, got = term.get("signal"), observation.get("signal")
        else:
            want, got = term.get("timed_out"), observation.get("timed_out")
        if want == got:
            return "passed", None
        return "failed", f"{check}: expected {want!r}, observed {got!r}"
    if check in ("stdout_bytes", "stderr_bytes"):
        field = "stdout_b64" if check == "stdout_bytes" else "stderr_b64"
        trunc_field = "stdout_truncated" if check == "stdout_bytes" else "stderr_truncated"
        rule = comparison[check]
        if field not in expected:
            return "unsupported", f"{check}: expectation_missing"
        if _bad_b64(expected[field]):
            return "unsupported", f"{check}: invalid_expected_encoding"
        if observation.get(trunc_field) is True:
            if rule.get("truncation_policy") == "fail_if_truncated":
                return "failed", f"{check}: output_truncated"
            return "unsupported", f"{check}: output_truncated"
        if _bad_b64(observation.get(field)):
            return "unsupported", f"{check}: invalid_observation_encoding"
        want_bytes = _b64_bytes(expected[field])
        got_bytes = _b64_bytes(observation[field])
        max_bytes = rule.get("max_capture_bytes")
        if not isinstance(max_bytes, int) or max_bytes < 1:
            return "unsupported", f"{check}: invalid_capture_limit"
        if len(want_bytes) > max_bytes or len(got_bytes) > max_bytes:
            return "unsupported", f"{check}: output_capture_limit_exceeded"
        if rule.get("mode") != "exact_bytes":
            return "unsupported", f"{check}: unsupported_comparison_mode"
        if want_bytes == got_bytes:
            return "passed", None
        return "failed", f"{check}: byte_mismatch"
    if check == "file_outputs":
        if "files" not in observation or observation["files"] is None:
            return "unsupported", "file_outputs: files_not_observed"
        expected_files = expected.get("files")
        if not isinstance(expected_files, list):
            return "unsupported", "file_outputs: expectation_missing"
        observed_files = observation.get("files")
        if not isinstance(observed_files, list):
            return "unsupported", "file_outputs: observation_invalid"
        expected_map: dict[str, dict] = {}
        for record in expected_files:
            if not isinstance(record, dict) or not _safe_relative_path(record.get("path")):
                return "unsupported", "file_outputs: unsafe_expected_path"
            expected_map[record["path"]] = record
        observed_map: dict[str, dict] = {}
        for record in observed_files:
            if not isinstance(record, dict):
                return "unsupported", "file_outputs: observation_record_invalid"
            path = record.get("path")
            if not _safe_relative_path(path):
                return "failed", f"file_outputs: unsafe_output_path:{path!r}"
            if path in observed_map:
                return "failed", f"file_outputs: duplicate_output_path:{path}"
            observed_map[path] = record
        for path, want in expected_map.items():
            got = observed_map.get(path)
            if got is None:
                return "failed", f"file_outputs: missing:{path}"
            for key in ("kind", "size", "sha256"):
                if want.get(key) != got.get(key):
                    return "failed", f"file_outputs: mismatch:{path}:{key}"
        extra = sorted(set(observed_map) - set(expected_map))
        if extra and not comparison["file_outputs"].get("allow_undeclared_files"):
            return "failed", f"file_outputs: undeclared:{extra[0]}"
        return "passed", None
    if check == "side_effects":
        if "side_effects" not in observation or observation["side_effects"] is None:
            return "unsupported", "side_effects: not_observed"
        expected_effects = expected.get("side_effects")
        if not isinstance(expected_effects, list):
            return "unsupported", "side_effects: expectation_missing"
        observed_effects = observation.get("side_effects")
        if not isinstance(observed_effects, list):
            return "unsupported", "side_effects: observation_invalid"
        rule = comparison["side_effects"]
        allowed = rule.get("allowed_kinds", [])

        def norm(effects: list, *, observed: bool) -> tuple[list[tuple], str | None]:
            out = []
            for record in effects:
                if not isinstance(record, dict):
                    return [], "record_invalid"
                kind = record.get("kind")
                target = record.get("target")
                count = record.get("count")
                if not isinstance(kind, str) or kind not in SIDE_EFFECT_KINDS:
                    return [], f"kind_invalid:{kind!r}"
                if observed and kind not in allowed and not rule.get("allow_undeclared_effects"):
                    return [], f"undeclared_effect_kind:{kind}"
                if not isinstance(target, str) or not target:
                    return [], "target_invalid"
                if isinstance(count, bool) or not isinstance(count, int) or count < 1:
                    return [], "count_invalid"
                out.append((kind, target, count))
            return sorted(out), None

        want, want_err = norm(expected_effects, observed=False)
        if want_err:
            return "unsupported", f"side_effects: expectation_invalid:{want_err}"
        got, got_err = norm(observed_effects, observed=True)
        if got_err:
            return "failed", f"side_effects: {got_err}"
        if want == got:
            return "passed", None
        return "failed", "side_effects: multiset_mismatch"
    raise ValueError(f"unknown oracle check {check!r}")


def _observation_check_value(observation: dict, check: str) -> tuple[Any, bool]:
    if check == "exit_code":
        return observation.get("exit_code"), True
    if check == "signal":
        return observation.get("signal"), True
    if check == "timeout":
        return observation.get("timed_out"), True
    if check in ("stdout_bytes", "stderr_bytes"):
        field = "stdout_b64" if check == "stdout_bytes" else "stderr_b64"
        trunc = "stdout_truncated" if check == "stdout_bytes" else "stderr_truncated"
        if observation.get(trunc) is True or _bad_b64(observation.get(field)):
            return None, False
        return _b64_bytes(observation[field]), True
    raise ValueError(f"unsupported differential check {check!r}")


def _differential_check(
    case: dict, compare_checks: list[str], original: dict, candidate: dict
) -> tuple[str, str | None]:
    category = case.get("category")
    if category == "valid":
        for check in compare_checks:
            orig_val, orig_ok = _observation_check_value(original, check)
            cand_val, cand_ok = _observation_check_value(candidate, check)
            if not (orig_ok and cand_ok):
                return "unsupported", f"differential: uncomparable:{check}"
            if orig_val != cand_val:
                return "failed", f"differential: valid_case_changed:{check}"
        return "passed", None
    expected_orig = case.get("expected_original", {})
    expected_cand = case.get("expected_candidate", {})
    for check in compare_checks:
        try:
            want = _expected_value(expected_cand, check)
        except (ValueError, binascii.Error):
            return "unsupported", f"differential: expected_uncomparable:{check}"
        got, got_ok = _observation_check_value(candidate, check)
        if not got_ok:
            return "unsupported", f"differential: uncomparable:{check}"
        if want != got:
            return "failed", f"differential: candidate_unexpected:{check}"
    differs = False
    for check in compare_checks:
        try:
            a = _expected_value(expected_orig, check)
            b = _expected_value(expected_cand, check)
        except (ValueError, binascii.Error):
            return "unsupported", f"differential: expected_uncomparable:{check}"
        if a != b:
            differs = True
            break
    if not differs:
        return "failed", "differential: scope_vacuous"
    return "passed", None


def project_case_set_execution_records(case_set: dict, profile: dict) -> list[dict]:
    """Project frozen cases into the deterministic RepairCaseSetV1 execution form."""
    closure = closure_checks(profile)
    records: list[dict] = []
    for case in case_set.get("cases", []):
        category = case.get("category")
        kind = "valid_regression" if category == "valid" else "invalid_poc"
        inp = case.get("input", {})
        stdin = inp.get("stdin")
        stdin_ref = None if stdin is None else stdin.get("artifact_ref")
        stdin_sha = None if stdin is None else stdin.get("sha256")
        expected_candidate = case.get("expected_candidate", {})
        term = expected_candidate.get("termination", {})
        expectation: dict[str, Any] = {"exit_code": term.get("exit_code")}
        if "stdout_bytes" in closure:
            expectation["stdout_b64"] = expected_candidate.get("stdout_b64")
        if "stderr_bytes" in closure:
            expectation["stderr_b64"] = expected_candidate.get("stderr_b64")
        if "file_outputs" in closure:
            expectation["files"] = expected_candidate.get("files")
        if "side_effects" in closure:
            expectation["side_effects"] = expected_candidate.get("side_effects")
        records.append(
            {
                "case_id": case.get("case_id"),
                "kind": kind,
                "input": {
                    "argv": list(inp.get("argv", [])),
                    "stdin_artifact_ref": stdin_ref,
                    "stdin_sha256": stdin_sha,
                    "env": dict(inp.get("env", {})),
                },
                "expectation": expectation,
            }
        )
    records.sort(key=lambda item: str(item.get("case_id")))
    return records


def case_set_execution_sha256(case_set: dict, profile: dict) -> str:
    records = project_case_set_execution_records(case_set, profile)
    return domain_sha256(
        "RepairCaseSetV1",
        {"schema_version": "RepairCaseSetV1", "cases": records},
    )


def s1_context_projection_errors(case_set: dict, profile: dict) -> list[str]:
    """Errors blocking projection into the exit-only S1InputContextV1 contract."""
    errors: list[str] = []
    required = closure_checks(profile)
    if required != ["exit_code", "signal", "timeout"]:
        errors.append("oracle_profile_requires_v2_execution")
    for case in case_set.get("cases", []):
        cid = case.get("case_id", "?")
        term = case.get("expected_candidate", {}).get("termination", {})
        if not (
            isinstance(term.get("exit_code"), int)
            and not isinstance(term.get("exit_code"), bool)
            and term.get("signal") is None
            and term.get("timed_out") is False
        ):
            errors.append(f"{cid}:case_expectation_not_projectable_to_s1_context_v1")
    return errors


def _case_ids(case_set: dict) -> list[str]:
    return [
        str(case.get("case_id")) for case in case_set.get("cases", []) if isinstance(case, dict)
    ]


def _not_run_case_results(case_set: dict, detail: str) -> list[dict]:
    return [
        {"case_id": cid, "status": "not_run", "failed_checks": [], "details": [detail]}
        for cid in _case_ids(case_set)
    ]


def _record_base(
    profile: dict,
    contract: dict,
    case_set: dict,
    original_observation: dict | None,
    *,
    contract_sha256: str,
    contract_freeze_sha256: str | None,
    job_request_fingerprint: str | None,
) -> tuple[dict, list[str], list[str]]:
    try:
        closure = closure_checks(profile)
    except (ValueError, KeyError, TypeError):
        closure = []
    try:
        profile_sha = oracle_profile_sha256(profile)
    except (ValueError, TypeError):
        profile_sha = ZERO_SHA
    try:
        case_sha = case_set_sha256(case_set)
    except (ValueError, TypeError):
        case_sha = ZERO_SHA
    try:
        exec_sha = case_set_execution_sha256(case_set, profile)
    except (ValueError, KeyError, TypeError):
        exec_sha = ZERO_SHA
    try:
        obs_sha = (
            oracle_observation_sha256(original_observation)
            if isinstance(original_observation, dict)
            else None
        )
    except (ValueError, TypeError):
        obs_sha = None
    bindings = {
        "job_request_fingerprint": job_request_fingerprint,
        "binary_sha256": _sha_field(contract.get("binary_sha256"))
        or _sha_field(case_set.get("binary_sha256")),
        "contract_sha256": _sha_field(contract_sha256) or ZERO_SHA,
        "contract_freeze_sha256": (
            _sha_field(contract_freeze_sha256) if contract_freeze_sha256 is not None else None
        ),
        "case_set_sha256": case_sha,
        "execution_case_set_sha256": exec_sha,
        "oracle_profile_id": profile.get("profile_id", "OracleExitV1"),
        "oracle_profile_version": profile.get("profile_version", 1),
        "oracle_profile_sha256": profile_sha,
        "original_observation_sha256": obs_sha,
    }
    return bindings, closure, [c for c in ALL_CHECKS if c not in closure]


def _sha_field(value: Any) -> str | None:
    if (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    ):
        return value
    return None


def _dedupe(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item not in out:
            out.append(item)
    return out


def recompute_oracle_validation(
    profile: dict,
    contract: dict,
    case_set: dict,
    original_observation: dict | None,
    *,
    contract_sha256: str,
    contract_freeze_sha256: str | None = None,
    job_request_fingerprint: str | None = None,
    verifier_id: str,
    verifier_version: str,
    validated_at: str,
) -> dict:
    """Independently recompute the oracle-validity precheck record."""
    bindings, closure, not_checked = _record_base(
        profile,
        contract,
        case_set,
        original_observation,
        contract_sha256=contract_sha256,
        contract_freeze_sha256=contract_freeze_sha256,
        job_request_fingerprint=job_request_fingerprint,
    )
    verifier = {"verifier_id": verifier_id, "verifier_version": verifier_version}

    def build(
        status: str,
        reasons: list[str],
        *,
        supported: list[str] | None = None,
        unsupported: list[str] | None = None,
        case_results: list[dict] | None = None,
        contradictions: list[str] | None = None,
    ) -> dict:
        return {
            "schema_version": "OracleValidationRecordV1",
            "status": status,
            "reason_codes": _dedupe(reasons),
            "bindings": bindings,
            "required_checks": closure or [],
            "supported_checks": supported if supported is not None else [],
            "unsupported_checks": unsupported if unsupported is not None else [],
            "not_checked": not_checked,
            "case_results": case_results if case_results is not None else [],
            "contradictions": contradictions or [],
            "verifier": verifier,
            "validated_at": validated_at,
        }

    profile_errors = validate_oracle_profile(profile, require_normative=True)
    if profile_errors:
        return build(
            "invalid",
            ["oracle_invalid"],
            case_results=_not_run_case_results(case_set, "oracle_profile_invalid"),
            contradictions=profile_errors,
        )
    if not isinstance(contract, dict) or not isinstance(case_set, dict):
        return build(
            "invalid",
            ["oracle_invalid"],
            case_results=_not_run_case_results(
                case_set if isinstance(case_set, dict) else {}, "input_invalid"
            ),
            contradictions=["contract_or_case_set_missing"],
        )
    if contract.get("binary_sha256") != case_set.get("binary_sha256"):
        return build(
            "invalid",
            ["oracle_invalid", "oracle_binding_mismatch"],
            case_results=_not_run_case_results(case_set, "oracle_binding_mismatch"),
            contradictions=["contract_binary_sha256 != case_set_binary_sha256"],
        )
    coverage_errors = validate_case_expectations_coverage(case_set, profile)
    if coverage_errors:
        return build(
            "invalid",
            ["oracle_invalid", "oracle_contradictory"],
            case_results=_not_run_case_results(case_set, "oracle_expectations_invalid"),
            contradictions=coverage_errors,
        )
    if not isinstance(original_observation, dict):
        return build(
            "not_run",
            ["oracle_validation_missing"],
            case_results=_not_run_case_results(case_set, "missing_original_observation"),
        )
    binding_errors: list[str] = []
    if original_observation.get("role") != "original":
        binding_errors.append("original_observation.role != original")
    if original_observation.get("binary_sha256") != contract.get("binary_sha256"):
        binding_errors.append("original_observation.binary_sha256 != binary_sha256")
    if original_observation.get("case_set_sha256") != bindings["case_set_sha256"]:
        binding_errors.append("original_observation.case_set_sha256 != case_set_sha256")
    if original_observation.get("oracle_profile_sha256") != bindings["oracle_profile_sha256"]:
        binding_errors.append("original_observation.oracle_profile_sha256 != oracle_profile_sha256")
    if binding_errors:
        return build(
            "not_run",
            ["input_integrity_failed", "oracle_validation_missing"],
            case_results=_not_run_case_results(case_set, "original_observation_binding_mismatch"),
            contradictions=binding_errors,
        )
    obs_cases = original_observation.get("cases")
    if not isinstance(obs_cases, list):
        return build(
            "not_run",
            ["input_integrity_failed"],
            case_results=_not_run_case_results(case_set, "original_observation_cases_invalid"),
            contradictions=["original_observation.cases is not a list"],
        )
    obs_map: dict[str, dict] = {}
    obs_errors: list[str] = []
    for record in obs_cases:
        if not isinstance(record, dict) or not isinstance(record.get("case_id"), str):
            obs_errors.append("original_observation case record invalid")
            continue
        cid = record["case_id"]
        if cid in obs_map:
            obs_errors.append(f"duplicate observation case id: {cid}")
        obs_map[cid] = record
    case_ids = _case_ids(case_set)
    if obs_errors or set(obs_map) != set(case_ids):
        missing = sorted(set(case_ids) - set(obs_map))
        extra = sorted(set(obs_map) - set(case_ids))
        if missing:
            obs_errors.append(f"missing observation cases: {','.join(missing)}")
        if extra:
            obs_errors.append(f"extra observation cases: {','.join(extra)}")
        return build(
            "not_run",
            ["input_integrity_failed", "oracle_validation_missing"],
            case_results=_not_run_case_results(case_set, "observation_case_set_mismatch"),
            contradictions=obs_errors,
        )
    case_results: list[dict] = []
    contradictions: list[str] = []
    unsupported_checks: list[str] = []
    original_mismatch = False
    unsupported_seen = False
    for case in sorted(case_set["cases"], key=lambda item: item["case_id"]):
        cid = case["case_id"]
        observation = obs_map[cid]
        failed: list[str] = []
        details: list[str] = []
        case_unsupported: list[str] = []
        for check in closure:
            if check == "differential":
                continue
            status, detail = _expected_check_status(
                profile, case["expected_original"], observation, check
            )
            if status == "failed":
                failed.append(check)
                if detail:
                    details.append(detail)
            elif status == "unsupported":
                case_unsupported.append(check)
                if detail:
                    details.append(detail)
            else:
                pass
        if failed:
            original_mismatch = True
            case_results.append(
                {
                    "case_id": cid,
                    "status": "mismatched",
                    "failed_checks": failed,
                    "details": details or ["original_observation_mismatch"],
                }
            )
            contradictions.append(f"{cid}: original observation does not match expected_original")
        elif case_unsupported:
            unsupported_seen = True
            unsupported_checks.extend(case_unsupported)
            case_results.append(
                {
                    "case_id": cid,
                    "status": "unsupported",
                    "failed_checks": [],
                    "details": details or ["unsupported_check"],
                }
            )
        else:
            case_results.append(
                {
                    "case_id": cid,
                    "status": "matched",
                    "failed_checks": [],
                    "details": [],
                }
            )
    required_set = list(closure)
    if original_mismatch:
        return build(
            "invalid",
            ["oracle_invalid", "oracle_original_mismatch"],
            supported=required_set,
            unsupported=[],
            case_results=case_results,
            contradictions=contradictions,
        )
    if unsupported_seen:
        unsupported_sorted = [c for c in ALL_CHECKS if c in set(unsupported_checks)]
        return build(
            "unsupported",
            ["oracle_unsupported_check"],
            supported=[c for c in required_set if c not in unsupported_sorted],
            unsupported=unsupported_sorted,
            case_results=case_results,
        )
    return build(
        "valid",
        ["oracle_valid"],
        supported=required_set,
        unsupported=[],
        case_results=case_results,
    )


def recompute_candidate_verification(
    profile: dict,
    contract: dict,
    case_set: dict,
    original_observation: dict,
    candidate_observation: dict,
    oracle_validation_record: dict,
    *,
    candidate_sha256: str,
) -> dict:
    """Independently recompute candidate acceptance from raw observations.

    Returns a structured result whose status is one of
    passed / failed / unsupported / not_run / uncertain. A result is NEVER
    passed unless the oracle-validation record is valid and bound to the same
    frozen inputs, every required check is supported, and every case passes.
    """
    try:
        closure = closure_checks(profile)
    except (ValueError, KeyError, TypeError):
        closure = []
    not_checked = [c for c in ALL_CHECKS if c not in set(closure)]
    profile_sha = oracle_profile_sha256(profile) if isinstance(profile, dict) else ZERO_SHA
    try:
        case_sha = case_set_sha256(case_set)
    except (ValueError, TypeError):
        case_sha = ZERO_SHA
    try:
        exec_sha = case_set_execution_sha256(case_set, profile)
    except (ValueError, KeyError, TypeError):
        exec_sha = ZERO_SHA
    case_ids = _case_ids(case_set) if isinstance(case_set, dict) else []
    bindings = {
        "binary_sha256": (case_set.get("binary_sha256") if isinstance(case_set, dict) else ZERO_SHA)
        or ZERO_SHA,
        "candidate_sha256": candidate_sha256,
        "contract_sha256": (
            oracle_validation_record.get("bindings", {}).get("contract_sha256")
            if isinstance(oracle_validation_record, dict)
            else ZERO_SHA
        )
        or ZERO_SHA,
        "case_set_sha256": case_sha,
        "execution_case_set_sha256": exec_sha,
        "oracle_profile_sha256": profile_sha,
        "oracle_validation_record_sha256": (
            oracle_validation_record_sha256(oracle_validation_record)
            if isinstance(oracle_validation_record, dict)
            else ZERO_SHA
        ),
    }

    def build(
        status: str,
        reasons: list[str],
        *,
        cases: list[dict] | None = None,
        failed_checks: list[str] | None = None,
        unsupported_checks: list[str] | None = None,
    ) -> dict:
        return {
            "status": status,
            "reason_codes": _dedupe(reasons),
            "oracle_validation_status": (
                oracle_validation_record.get("status")
                if isinstance(oracle_validation_record, dict)
                else None
            ),
            "required_checks": list(closure),
            "supported_checks": [c for c in closure if c not in set(unsupported_checks or [])],
            "unsupported_checks": unsupported_checks or [],
            "failed_checks": failed_checks or [],
            "not_checked": not_checked,
            "cases": cases if cases is not None else [],
            "bindings": bindings,
        }

    def inert_cases(detail: str) -> list[dict]:
        return [
            {"case_id": cid, "status": "not_run", "checks": {}, "details": [detail]}
            for cid in case_ids
        ]

    if not isinstance(oracle_validation_record, dict):
        return build("not_run", ["oracle_validation_missing"], cases=inert_cases("missing_record"))
    record_status = oracle_validation_record.get("status")
    if record_status == "invalid":
        return build("not_run", ["oracle_invalid"], cases=inert_cases("oracle_invalid"))
    if record_status == "unsupported":
        return build(
            "unsupported",
            ["oracle_unsupported_check"],
            cases=inert_cases("oracle_unsupported"),
            unsupported_checks=list(oracle_validation_record.get("unsupported_checks", [])),
        )
    if record_status != "valid":
        return build(
            "not_run",
            ["oracle_validation_missing"],
            cases=inert_cases("oracle_not_validated"),
        )
    if validate_oracle_profile(profile, require_normative=True):
        return build("not_run", ["oracle_invalid"], cases=inert_cases("oracle_profile_invalid"))
    record_bindings = oracle_validation_record.get("bindings", {})
    record_errors: list[str] = []
    if record_bindings.get("binary_sha256") != bindings["binary_sha256"]:
        record_errors.append("binary_sha256")
    if record_bindings.get("case_set_sha256") != case_sha:
        record_errors.append("case_set_sha256")
    if record_bindings.get("oracle_profile_sha256") != profile_sha:
        record_errors.append("oracle_profile_sha256")
    if record_bindings.get("oracle_profile_id") != profile.get("profile_id"):
        record_errors.append("oracle_profile_id")
    if record_bindings.get("oracle_profile_version") != profile.get("profile_version"):
        record_errors.append("oracle_profile_version")
    if record_errors:
        return build(
            "uncertain",
            ["oracle_binding_mismatch"],
            cases=inert_cases("oracle_validation_binding_mismatch"),
        )
    if not isinstance(original_observation, dict) or (
        record_bindings.get("original_observation_sha256")
        != oracle_observation_sha256(original_observation)
    ):
        return build(
            "uncertain",
            ["oracle_binding_mismatch"],
            cases=inert_cases("original_observation_binding_mismatch"),
        )
    if not isinstance(candidate_observation, dict):
        return build(
            "not_run",
            ["input_integrity_failed"],
            cases=inert_cases("missing_candidate_observation"),
        )
    integrity: list[str] = []
    if candidate_observation.get("role") != "candidate":
        integrity.append("candidate_observation.role != candidate")
    if candidate_observation.get("binary_sha256") != candidate_sha256:
        integrity.append("candidate_observation.binary_sha256 != candidate_sha256")
    if candidate_observation.get("case_set_sha256") != case_sha:
        integrity.append("candidate_observation.case_set_sha256 != case_set_sha256")
    if candidate_observation.get("oracle_profile_sha256") != profile_sha:
        integrity.append("candidate_observation.oracle_profile_sha256 != oracle_profile_sha256")
    if integrity:
        return build(
            "not_run",
            ["input_integrity_failed"],
            cases=inert_cases("candidate_observation_binding_mismatch"),
        )
    cand_cases = candidate_observation.get("cases")
    if not isinstance(cand_cases, list):
        return build(
            "not_run",
            ["input_integrity_failed"],
            cases=inert_cases("candidate_observation_cases_invalid"),
        )
    cand_map: dict[str, dict] = {}
    for record in cand_cases:
        if not isinstance(record, dict) or not isinstance(record.get("case_id"), str):
            integrity.append("candidate observation case record invalid")
            continue
        cid = record["case_id"]
        if cid in cand_map:
            integrity.append(f"duplicate candidate observation case id: {cid}")
        cand_map[cid] = record
    if integrity or set(cand_map) != set(case_ids):
        return build(
            "not_run",
            ["input_integrity_failed"],
            cases=inert_cases("candidate_observation_case_set_mismatch"),
        )
    orig_map: dict[str, dict] = {}
    for record in original_observation.get("cases", []):
        if isinstance(record, dict) and isinstance(record.get("case_id"), str):
            orig_map[record["case_id"]] = record
    case_results: list[dict] = []
    failed_checks: list[str] = []
    unsupported_checks: list[str] = []
    any_failed = False
    any_unsupported = False
    for case in sorted(case_set["cases"], key=lambda item: item["case_id"]):
        cid = case["case_id"]
        cand_obs = cand_map[cid]
        checks: dict[str, str] = {}
        details: list[str] = []
        for check in closure:
            if check == "differential":
                rule = profile["comparison"]["differential"]
                status, detail = _differential_check(
                    case,
                    list(rule.get("compare_checks", [])),
                    orig_map.get(cid, {}),
                    cand_obs,
                )
            else:
                status, detail = _expected_check_status(
                    profile, case["expected_candidate"], cand_obs, check
                )
            checks[check] = status
            if detail:
                details.append(detail)
        if any(status == "failed" for status in checks.values()):
            case_status = "failed"
            any_failed = True
            failed_checks.extend(c for c, s in checks.items() if s == "failed")
        elif any(status == "unsupported" for status in checks.values()):
            case_status = "unsupported"
            any_unsupported = True
            unsupported_checks.extend(c for c, s in checks.items() if s == "unsupported")
        elif all(status == "passed" for status in checks.values()):
            case_status = "passed"
        else:
            case_status = "not_run"
        case_results.append(
            {
                "case_id": cid,
                "status": case_status,
                "checks": checks,
                "details": details,
            }
        )
    ordered_unsupported = [c for c in ALL_CHECKS if c in set(unsupported_checks)]
    ordered_failed = [c for c in ALL_CHECKS if c in set(failed_checks)]
    if any_failed:
        return build(
            "failed",
            ["oracle_checks_failed"],
            cases=case_results,
            failed_checks=ordered_failed,
            unsupported_checks=ordered_unsupported,
        )
    if any_unsupported:
        return build(
            "unsupported",
            ["oracle_unsupported_check"],
            cases=case_results,
            unsupported_checks=ordered_unsupported,
        )
    if all(item["status"] == "passed" for item in case_results):
        return build("passed", ["oracle_checks_passed"], cases=case_results)
    return build("not_run", ["oracle_validation_missing"], cases=case_results)
