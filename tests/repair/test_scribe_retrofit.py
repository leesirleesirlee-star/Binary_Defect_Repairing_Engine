"""Tests for P1-4 Scribe-style function-retrofit plan validation."""

from __future__ import annotations

import copy

import pytest

from pipeline.repair.scribe_retrofit import (
    SCRIBE_RETROFIT_RECORD_SCHEMA_VERSION,
    SCRIBE_RETROFIT_SCHEMA_VERSION,
    ScribeRetrofitError,
    validate_scribe_retrofit_plan,
)


def _plan() -> dict:
    return {
        "schema_version": SCRIBE_RETROFIT_SCHEMA_VERSION,
        "backend_id": "scribe-backend-poc@1",
        "original_binary_sha256": "1" * 64,
        "unmodified_recompiled_sha256": "2" * 64,
        "patched_recompiled_sha256": "3" * 64,
        "candidate_sha256": "3" * 64,
        "toolchain": {
            "decompiler": {"name": "ghidra", "version": "11.2", "digest": "a" * 64},
            "compiler": {"name": "gcc", "version": "13.2", "digest": "b" * 64},
            "linker": {"name": "ld", "version": "2.41", "digest": "c" * 64},
            "patch": {"name": "scribe-patch", "version": "1.0", "digest": "d" * 64},
        },
        "function_replacement": {
            "function_name": "handle",
            "original_vaddr": "0x401194",
            "original_size": 64,
            "original_sha256": "4" * 64,
            "replacement_sha256": "5" * 64,
            "replacement_size": 64,
            "retrofit_mode": "in_place_same_size",
        },
        "relocation_policy": {
            "mode": "explicit",
            "touched_relocations": ["0x401194:REL32"],
            "added_imports": [],
            "removed_imports": [],
        },
        "abi_policy": {
            "calling_convention": "SysV-x86_64",
            "stack_alignment": 16,
            "preserved_registers": ["rbx", "rbp", "r12"],
            "stack_delta": 0,
        },
        "trace_alignment": {
            "strategy": "trace_level_differential",
            "case_ids": ["case-1", "case-2"],
            "require_unmodified_vs_original_equivalence": True,
        },
    }


def test_valid_plan_binds_artifacts_and_never_claims_verified() -> None:
    out = validate_scribe_retrofit_plan(_plan())
    assert out["schema_version"] == SCRIBE_RETROFIT_RECORD_SCHEMA_VERSION
    assert out["plan_valid"] is True
    assert out["candidate_executed"] is False
    assert out["verified"] is False
    assert out["go_no_go"] == "NOT_EVALUATED"
    assert len(out["plan_sha256"]) == 64
    assert any("no decompilation" in x for x in out["limitations"])


def test_plan_validation_is_deterministic() -> None:
    a = validate_scribe_retrofit_plan(_plan())
    b = validate_scribe_retrofit_plan(copy.deepcopy(_plan()))
    assert a == b


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda p: p.__setitem__("schema_version", "ScribeRetrofitPlanV2"), "unsupported_schema"),
        (lambda p: p.__setitem__("original_binary_sha256", "x" * 64), "invalid_hash"),
        (
            lambda p: p.__setitem__("unmodified_recompiled_sha256", "1" * 64),
            "unmodified_equals_original",
        ),
        (
            lambda p: p.__setitem__("patched_recompiled_sha256", "2" * 64),
            "patched_equals_unmodified",
        ),
        (lambda p: p.__setitem__("candidate_sha256", "2" * 64), "candidate_artifact_mismatch"),
        (lambda p: p.__setitem__("candidate_sha256", "1" * 64), "candidate_artifact_mismatch"),
        (lambda p: p.__setitem__("unknown_key", 1), "invalid_plan"),
        (lambda p: p.pop("abi_policy"), "invalid_plan"),
        (lambda p: p["function_replacement"].__setitem__("replacement_size", 63), "size_mismatch"),
        (
            lambda p: p["function_replacement"].__setitem__("replacement_sha256", "4" * 64),
            "no_change",
        ),
        (
            lambda p: p["function_replacement"].__setitem__("retrofit_mode", "append"),
            "unsupported_retrofit_mode",
        ),
        (lambda p: p["relocation_policy"].__setitem__("mode", "preserve"), "relocation_conflict"),
        (lambda p: p["abi_policy"].__setitem__("stack_delta", 8), "abi_stack_delta"),
        (
            lambda p: p["abi_policy"].__setitem__("stack_alignment", 4),
            "unsupported_stack_alignment",
        ),
        (lambda p: p["trace_alignment"].__setitem__("case_ids", []), "missing_trace_cases"),
        (
            lambda p: p["trace_alignment"].__setitem__("strategy", "single-run"),
            "unsupported_trace_strategy",
        ),
        (
            lambda p: p["trace_alignment"].__setitem__(
                "require_unmodified_vs_original_equivalence", False
            ),
            "trace_equivalence_not_required",
        ),
        (lambda p: p["toolchain"]["compiler"].pop("digest"), "invalid_toolchain"),
        (lambda p: p["toolchain"].__setitem__("extra", {}), "invalid_toolchain"),
    ],
)
def test_invalid_plans_fail_closed(mutate, code) -> None:
    plan = _plan()
    mutate(plan)
    with pytest.raises(ScribeRetrofitError) as exc:
        validate_scribe_retrofit_plan(plan)
    assert exc.value.code == code


def test_import_and_relocation_policy_consistency() -> None:
    plan = _plan()
    plan["relocation_policy"]["mode"] = "preserve"
    plan["relocation_policy"]["touched_relocations"] = []
    plan["relocation_policy"]["added_imports"] = ["memcpy"]
    plan["relocation_policy"]["removed_imports"] = ["strcpy"]
    out = validate_scribe_retrofit_plan(plan)
    assert out["plan_valid"] is True

    plan = _plan()
    plan["relocation_policy"]["added_imports"] = ["memcpy"]
    plan["relocation_policy"]["removed_imports"] = ["memcpy"]
    with pytest.raises(ScribeRetrofitError) as exc:
        validate_scribe_retrofit_plan(plan)
    assert exc.value.code == "conflicting_import_change"


def test_duplicate_or_empty_lists_fail_closed() -> None:
    plan = _plan()
    plan["abi_policy"]["preserved_registers"] = ["rbx", "rbx"]
    with pytest.raises(ScribeRetrofitError) as exc:
        validate_scribe_retrofit_plan(plan)
    assert exc.value.code == "duplicate_register"

    plan = _plan()
    plan["relocation_policy"]["added_imports"] = [""]
    with pytest.raises(ScribeRetrofitError) as exc:
        validate_scribe_retrofit_plan(plan)
    assert exc.value.code == "invalid_import_list"
