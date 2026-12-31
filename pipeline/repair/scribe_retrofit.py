"""P1-4 Scribe-style function-retrofit validation plan (research only).

This module adds a deterministic plan validator for the function-level
decompile -> source patch -> binary-aware recompile -> retrofit workflow
described by Plan 44 P1-4. It validates declared bindings and policy
constraints; it does NOT decompile, recompile, retrofit, execute, compare
traces, or emit a Verified/Go verdict.

The validator is intentionally fail-closed: unknown keys, missing artifact
bindings, same-size violations, undeclared imports/relocations, ABI mismatch
and empty trace plan are rejected with stable error codes.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

SCRIBE_RETROFIT_SCHEMA_VERSION = "ScribeRetrofitPlanV1"
SCRIBE_RETROFIT_RECORD_SCHEMA_VERSION = "ScribeRetrofitValidationV1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

_REQUIRED_KEYS = {
    "schema_version",
    "backend_id",
    "original_binary_sha256",
    "unmodified_recompiled_sha256",
    "patched_recompiled_sha256",
    "candidate_sha256",
    "toolchain",
    "function_replacement",
    "relocation_policy",
    "abi_policy",
    "trace_alignment",
}
_TOOLCHAIN_KEYS = {"decompiler", "compiler", "linker", "patch"}
_REPLACEMENT_KEYS = {
    "function_name",
    "original_vaddr",
    "original_size",
    "original_sha256",
    "replacement_sha256",
    "replacement_size",
    "retrofit_mode",
}
_RELOCATION_KEYS = {"mode", "touched_relocations", "added_imports", "removed_imports"}
_ABI_KEYS = {"calling_convention", "stack_alignment", "preserved_registers", "stack_delta"}
_TRACE_KEYS = {"strategy", "case_ids", "require_unmodified_vs_original_equivalence"}


class ScribeRetrofitError(ValueError):
    """Stable fail-closed error for Scribe retrofit plan validation."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _require_keys(value: Any, expected: set[str], code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ScribeRetrofitError("invalid_plan", "expected object")
    got = set(value)
    if got != expected:
        missing = sorted(expected - got)
        extra = sorted(got - expected)
        raise ScribeRetrofitError(code, f"missing={missing} extra={extra}")
    return value


def _hex64(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise ScribeRetrofitError("invalid_hash", field)
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScribeRetrofitError("invalid_field", field)
    return value


def _int(value: Any, field: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ScribeRetrofitError("invalid_integer", field)
    return value


def _validate_toolchain(toolchain: Any) -> dict[str, dict[str, str]]:
    value = _require_keys(toolchain, _TOOLCHAIN_KEYS, "invalid_toolchain")
    out: dict[str, dict[str, str]] = {}
    for tool in sorted(_TOOLCHAIN_KEYS):
        item = _require_keys(value[tool], {"name", "version", "digest"}, "invalid_toolchain")
        out[tool] = {
            "name": _text(item["name"], f"toolchain.{tool}.name"),
            "version": _text(item["version"], f"toolchain.{tool}.version"),
            "digest": _hex64(item["digest"], f"toolchain.{tool}.digest"),
        }
    return out


def _validate_replacement(value: Any) -> dict[str, Any]:
    item = _require_keys(value, _REPLACEMENT_KEYS, "invalid_function_replacement")
    original_size = _int(item["original_size"], "function_replacement.original_size", minimum=1)
    replacement_size = _int(
        item["replacement_size"], "function_replacement.replacement_size", minimum=1
    )
    mode = _text(item["retrofit_mode"], "function_replacement.retrofit_mode")
    if mode != "in_place_same_size":
        raise ScribeRetrofitError("unsupported_retrofit_mode", mode)
    if original_size > 16 * 1024 * 1024:
        raise ScribeRetrofitError("function_too_large", str(original_size))
    if replacement_size != original_size:
        raise ScribeRetrofitError("size_mismatch", "in_place_same_size requires equal sizes")
    original_sha = _hex64(item["original_sha256"], "function_replacement.original_sha256")
    replacement_sha = _hex64(item["replacement_sha256"], "function_replacement.replacement_sha256")
    if original_sha == replacement_sha:
        raise ScribeRetrofitError("no_change", "replacement equals original")
    vaddr = item["original_vaddr"]
    if isinstance(vaddr, str):
        try:
            vaddr = int(vaddr, 16)
        except ValueError as exc:
            raise ScribeRetrofitError(
                "invalid_integer", "function_replacement.original_vaddr"
            ) from exc
    vaddr = _int(vaddr, "function_replacement.original_vaddr", minimum=1)
    if vaddr + original_size > 0x7FFF_FFFF_FFFF_FFFF:
        raise ScribeRetrofitError("address_overflow", "function_replacement range")
    return {
        "function_name": _text(item["function_name"], "function_replacement.function_name"),
        "original_vaddr": vaddr,
        "original_size": original_size,
        "original_sha256": original_sha,
        "replacement_sha256": replacement_sha,
        "replacement_size": replacement_size,
        "retrofit_mode": mode,
    }


def _validate_relocations(value: Any) -> dict[str, Any]:
    item = _require_keys(value, _RELOCATION_KEYS, "invalid_relocation_policy")
    mode = _text(item["mode"], "relocation_policy.mode")
    if mode not in {"preserve", "explicit"}:
        raise ScribeRetrofitError("unsupported_relocation_mode", mode)
    touched = item["touched_relocations"]
    if not isinstance(touched, list) or any(not isinstance(x, str) or not x for x in touched):
        raise ScribeRetrofitError("invalid_relocation_list", "touched_relocations")
    if mode == "preserve" and touched:
        raise ScribeRetrofitError("relocation_conflict", "preserve mode must not touch relocations")
    added = item["added_imports"]
    removed = item["removed_imports"]
    for name, seq in (("added_imports", added), ("removed_imports", removed)):
        if not isinstance(seq, list) or any(not isinstance(x, str) or not x for x in seq):
            raise ScribeRetrofitError("invalid_import_list", name)
        if len(set(seq)) != len(seq):
            raise ScribeRetrofitError("duplicate_import", name)
    overlap = set(added) & set(removed)
    if overlap:
        raise ScribeRetrofitError("conflicting_import_change", ",".join(sorted(overlap)))
    return {
        "mode": mode,
        "touched_relocations": list(touched),
        "added_imports": list(added),
        "removed_imports": list(removed),
    }


def _validate_abi(value: Any) -> dict[str, Any]:
    item = _require_keys(value, _ABI_KEYS, "invalid_abi_policy")
    stack_delta = item["stack_delta"]
    if isinstance(stack_delta, bool) or not isinstance(stack_delta, int):
        raise ScribeRetrofitError("invalid_abi_policy", "stack_delta must be integer")
    if stack_delta != 0:
        raise ScribeRetrofitError("abi_stack_delta", "retrofit must preserve stack delta")
    stack_alignment = _int(item["stack_alignment"], "abi_policy.stack_alignment", minimum=1)
    if stack_alignment not in {8, 16}:
        raise ScribeRetrofitError("unsupported_stack_alignment", str(stack_alignment))
    preserved = item["preserved_registers"]
    if not isinstance(preserved, list) or any(not isinstance(x, str) or not x for x in preserved):
        raise ScribeRetrofitError("invalid_preserved_registers", "abi_policy")
    if len(set(preserved)) != len(preserved):
        raise ScribeRetrofitError("duplicate_register", "abi_policy")
    return {
        "calling_convention": _text(item["calling_convention"], "abi_policy.calling_convention"),
        "stack_alignment": stack_alignment,
        "preserved_registers": list(preserved),
        "stack_delta": 0,
    }


def _validate_trace(value: Any) -> dict[str, Any]:
    item = _require_keys(value, _TRACE_KEYS, "invalid_trace_alignment")
    strategy = _text(item["strategy"], "trace_alignment.strategy")
    if strategy != "trace_level_differential":
        raise ScribeRetrofitError("unsupported_trace_strategy", strategy)
    cases = item["case_ids"]
    if not isinstance(cases, list) or not cases:
        raise ScribeRetrofitError("missing_trace_cases", "trace_alignment.case_ids")
    if any(not isinstance(x, str) or not x for x in cases) or len(set(cases)) != len(cases):
        raise ScribeRetrofitError("invalid_trace_cases", "trace_alignment.case_ids")
    require_equiv = item["require_unmodified_vs_original_equivalence"]
    if require_equiv is not True:
        raise ScribeRetrofitError(
            "trace_equivalence_not_required", "require_unmodified_vs_original_equivalence"
        )
    return {
        "strategy": strategy,
        "case_ids": list(cases),
        "require_unmodified_vs_original_equivalence": True,
    }


def validate_scribe_retrofit_plan(plan: Any) -> dict[str, Any]:
    """Validate ScribeRetrofitPlanV1 structure and bindings; never executes."""
    p = _require_keys(plan, _REQUIRED_KEYS, "invalid_plan")
    if p["schema_version"] != SCRIBE_RETROFIT_SCHEMA_VERSION:
        raise ScribeRetrofitError("unsupported_schema", str(p["schema_version"]))
    original = _hex64(p["original_binary_sha256"], "original_binary_sha256")
    unmodified = _hex64(p["unmodified_recompiled_sha256"], "unmodified_recompiled_sha256")
    patched = _hex64(p["patched_recompiled_sha256"], "patched_recompiled_sha256")
    candidate = _hex64(p["candidate_sha256"], "candidate_sha256")
    if unmodified == original:
        raise ScribeRetrofitError("unmodified_equals_original", "recompiled artifact binding")
    if patched == unmodified:
        raise ScribeRetrofitError("patched_equals_unmodified", "no patched artifact difference")
    if candidate != patched:
        raise ScribeRetrofitError(
            "candidate_artifact_mismatch", "candidate must bind patched artifact"
        )
    if candidate == original:
        raise ScribeRetrofitError(
            "candidate_equals_original", "candidate must differ from original"
        )
    toolchain = _validate_toolchain(p["toolchain"])
    replacement = _validate_replacement(p["function_replacement"])
    relocations = _validate_relocations(p["relocation_policy"])
    abi = _validate_abi(p["abi_policy"])
    trace = _validate_trace(p["trace_alignment"])
    normalized = {
        "schema_version": SCRIBE_RETROFIT_SCHEMA_VERSION,
        "backend_id": _text(p["backend_id"], "backend_id"),
        "original_binary_sha256": original,
        "unmodified_recompiled_sha256": unmodified,
        "patched_recompiled_sha256": patched,
        "candidate_sha256": candidate,
        "toolchain": toolchain,
        "function_replacement": replacement,
        "relocation_policy": relocations,
        "abi_policy": abi,
        "trace_alignment": trace,
    }
    plan_sha = _sha256_text(json.dumps(normalized, sort_keys=True, separators=(",", ":")))
    return {
        "schema_version": SCRIBE_RETROFIT_RECORD_SCHEMA_VERSION,
        "backend_id": normalized["backend_id"],
        "plan_sha256": plan_sha,
        "plan_valid": True,
        "checks": [
            "schema_fields_exact",
            "artifact_hashes_hex64_distinct_bindings",
            "unmodified_and_patched_recompiled_artifacts_bound",
            "candidate_matches_patched_artifact",
            "toolchain_bindings_present",
            "in_place_same_size_function_replacement",
            "relocation_and_import_policy_consistent",
            "abi_preserved",
            "trace_level_differential_plan_declared",
        ],
        "limitations": [
            "Plan validation only: no decompilation, recompilation, retrofit, execution or "
            "trace comparison is performed.",
            "Trace case results and runtime equivalence are NOT established; independent M3 "
            "validation remains required.",
            "ABI/relocation/import declarations are checked for consistency only; real "
            "object/binary inspection is later work.",
            "Not a Verified/Go/No-Go result; candidate_executed=false, verified=false.",
        ],
        "candidate_executed": False,
        "verified": False,
        "go_no_go": "NOT_EVALUATED",
    }
