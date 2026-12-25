"""Fixed first-phase invariant/criterion registry (CLJ1-B4, registry_version policy_registry_v1).

Only IDs in this registry can be declared by a PolicyPack. Each ID has a deterministic
projection into RepairContractV1 / CaseSetV3 checks; compiler builds policy_checks that
record source rule IDs, case IDs, output field, value and pass/fail status. Unknown IDs or
unprojectable checks fail closed. No natural-language invariant is accepted as implemented.
"""

from __future__ import annotations

from typing import Any

REGISTRY_VERSION = "policy_registry_v1"

INVARIANTS: dict[str, dict[str, Any]] = {
    "preserve_exit_code_valid": {
        "categories": ["valid"],
        "output_field": "contract.stated_criteria.expected_valid_exit_code",  # noqa: E501
        "description": "valid cases: original==candidate exit and contract expected_valid_exit_code",  # noqa: E501
    },
    "reject_invalid_input": {
        "categories": ["invalid", "poc"],
        "output_field": "contract.stated_criteria.expected_invalid_exit_code",
        "description": "invalid/PoC exit matches expected; at least one differs from original",
    },
}

CRITERIA: dict[str, dict[str, Any]] = {
    "expected_valid_exit_code": {
        "categories": ["valid"],
        "contract_field": "contract.stated_criteria.expected_valid_exit_code",
        "description": "valid cases: original==candidate==stated value",
    },
    "expected_invalid_exit_code": {
        "categories": ["invalid", "poc"],
        "contract_field": "contract.stated_criteria.expected_invalid_exit_code",
        "description": "every invalid/PoC case expected_candidate == stated value; at least one differs from original",  # noqa: E501
    },
}


def validate_policy_registry_ids(policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    intent = policy.get("intent_contract") or {}
    for inv_id in intent.get("required_invariants") or []:
        if inv_id not in INVARIANTS:
            errors.append("unregistered_invariant:" + str(inv_id))
    for crit_id in intent.get("fixed_criteria") or []:
        if crit_id not in CRITERIA:
            errors.append("unregistered_criterion:" + str(crit_id))
    return errors


def infer_targets(category: str) -> tuple[list[str], list[str]]:
    if category == "valid":
        return ["preserve_exit_code_valid"], ["expected_valid_exit_code"]
    return ["reject_invalid_input"], ["expected_invalid_exit_code"]


def _exit(case: dict[str, Any], side: str) -> Any:
    return ((case.get(side) or {}).get("termination") or {}).get("exit_code")


def build_policy_checks(
    policy: dict[str, Any], cases: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate targets, coverage, category rules and non-vacuity.

    Returns (policy_checks, errors). Checks cover every required invariant and criterion.
    """
    intent = policy.get("intent_contract") or {}
    required_invariants = list(intent.get("required_invariants") or [])
    required_criteria = list(intent.get("fixed_criteria") or [])
    errors: list[str] = []
    for inv_id in required_invariants:
        if inv_id not in INVARIANTS:
            errors.append("unregistered_invariant:" + str(inv_id))
    for crit_id in required_criteria:
        if crit_id not in CRITERIA:
            errors.append("unregistered_criterion:" + str(crit_id))
    if errors:
        return [], sorted(set(errors))

    valid_cases = [c for c in cases if c.get("category") == "valid"]
    invalid_cases = [c for c in cases if c.get("category") in ("invalid", "poc")]
    valid_orig = [_exit(c, "expected_original") for c in valid_cases]
    valid_cand = [_exit(c, "expected_candidate") for c in valid_cases]
    inval_orig = [_exit(c, "expected_original") for c in invalid_cases]
    inval_cand = [_exit(c, "expected_candidate") for c in invalid_cases]

    for c in cases:
        targets_i = c.get("target_invariant_ids")
        targets_c = c.get("target_criterion_ids")
        if not targets_i or not targets_c:
            errors.append("case_target_missing:" + str(c.get("case_id")))
            continue
        for tid in targets_i:
            if tid not in INVARIANTS:
                errors.append("unregistered_invariant:" + str(tid))
            elif c.get("category") not in INVARIANTS[tid]["categories"]:
                errors.append("case_target_category_mismatch:" + str(c.get("case_id")))
        for tid in targets_c:
            if tid not in CRITERIA:
                errors.append("unregistered_criterion:" + str(tid))
            elif c.get("category") not in CRITERIA[tid]["categories"]:
                errors.append("case_target_category_mismatch:" + str(c.get("case_id")))

    # coverage: required IDs must be targeted by at least one case of the right category
    for inv_id in required_invariants:
        if not any(inv_id in (c.get("target_invariant_ids") or []) for c in cases):
            errors.append("invariant_uncovered:" + inv_id)
    for crit_id in required_criteria:
        if not any(crit_id in (c.get("target_criterion_ids") or []) for c in cases):
            errors.append("criterion_uncovered:" + crit_id)

    # non-vacuity: at least one invalid/PoC case must discriminate original from candidate
    discriminating = [
        c for c in invalid_cases if _exit(c, "expected_original") != _exit(c, "expected_candidate")
    ]
    if not discriminating:
        errors.append("caseset_vacuous_no_discriminating_invalid_case")
    if any(x is None or isinstance(x, bool) or not isinstance(x, int) for x in valid_cand):
        errors.append("valid_case_candidate_exit_invalid")
    if any(x is None or isinstance(x, bool) or not isinstance(x, int) for x in inval_cand):
        errors.append("invalid_case_candidate_exit_invalid")
    if any(x is None or isinstance(x, bool) or not isinstance(x, int) for x in valid_orig):
        errors.append("valid_case_original_exit_invalid")
    if any(x is None or isinstance(x, bool) or not isinstance(x, int) for x in inval_orig):
        errors.append("invalid_case_original_exit_invalid")
    if any(a != b for a, b in zip(valid_orig, valid_cand, strict=True)):
        errors.append("valid_case_original_candidate_mismatch")

    expected_valid = valid_cand[0] if valid_cand and len(set(valid_cand)) == 1 else None
    expected_invalid = inval_cand[0] if inval_cand and len(set(inval_cand)) == 1 else None
    if valid_cases and expected_valid is None:
        errors.append("valid_case_expectation_conflict")
    if invalid_cases and expected_invalid is None:
        errors.append("invalid_case_expectation_conflict")

    if errors:
        return [], sorted(set(errors))

    checks: list[dict[str, Any]] = []
    for inv_id in required_invariants:
        entry = INVARIANTS[inv_id]
        cat_cases = [
            c
            for c in cases
            if c.get("category") in entry["categories"]
            and inv_id in (c.get("target_invariant_ids") or [])
        ]
        if inv_id == "preserve_exit_code_valid":
            value = expected_valid
            passed = all(
                _exit(c, "expected_original") == _exit(c, "expected_candidate") == value
                for c in valid_cases
            ) and bool(valid_cases)
        elif inv_id == "reject_invalid_input":
            value = expected_invalid
            passed = (
                bool(invalid_cases)
                and all(_exit(c, "expected_candidate") == value for c in invalid_cases)
                and bool(discriminating)
            )
        else:
            errors.append("invariant_projection_unsupported:" + inv_id)
            continue
        checks.append(
            {
                "id": inv_id,
                "kind": "invariant",
                "registry_version": REGISTRY_VERSION,
                "source_rule_ids": sorted(
                    {
                        (c.get("expected_candidate_provenance") or {}).get("rule_id", "")
                        for c in cat_cases
                    }
                    - {""}
                ),
                "case_ids": sorted(c["case_id"] for c in cat_cases),
                "output_field": entry["output_field"],
                "value": value,
                "status": "passed" if passed else "failed",
            }
        )
    for crit_id in required_criteria:
        entry = CRITERIA[crit_id]
        cat_cases = [
            c
            for c in cases
            if c.get("category") in entry["categories"]
            and crit_id in (c.get("target_criterion_ids") or [])
        ]
        if crit_id == "expected_valid_exit_code":
            value = expected_valid
            passed = bool(valid_cases) and all(
                _exit(c, "expected_original") == _exit(c, "expected_candidate") == value
                for c in valid_cases
            )
        elif crit_id == "expected_invalid_exit_code":
            value = expected_invalid
            passed = (
                bool(invalid_cases)
                and all(_exit(c, "expected_candidate") == value for c in invalid_cases)
                and bool(discriminating)
            )
        else:
            errors.append("criterion_projection_unsupported:" + crit_id)
            continue
        checks.append(
            {
                "id": crit_id,
                "kind": "criterion",
                "registry_version": REGISTRY_VERSION,
                "source_rule_ids": sorted(
                    {
                        (c.get("expected_candidate_provenance") or {}).get("rule_id", "")
                        for c in cat_cases
                    }
                    - {""}
                ),
                "case_ids": sorted(c["case_id"] for c in cat_cases),
                "output_field": entry["contract_field"],
                "value": value,
                "status": "passed" if passed else "failed",
            }
        )
    if any(c["status"] != "passed" for c in checks):
        errors.append("policy_check_failed")
    return checks, sorted(set(errors))
