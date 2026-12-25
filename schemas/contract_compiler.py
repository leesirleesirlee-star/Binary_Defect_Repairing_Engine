"""Deterministic policy contract compiler and CaseSetV3 semantics (ADR-0020, CL3).

Pure reference implementation for M2 Phase 0-3. It performs no network/model calls, does
not execute guest/verifier code, and fails closed without a valid TrustContext and an
external OracleValidationRecordV1/Original Observation. Production trust root (P0-10)
and M1 independent verification remain external blockers.

Historical ContractInstantiationRecordV1 / RepairContractFreezeV2 functions and
validators remain unchanged for historical canonical vectors/tests only. The
snapshot-bound authoritative path (#448) is instantiate_contract_v2 /
build_contract_freeze_v3 plus the validate_*_v2/v3, snapshot and manifest validators
below; it rejects snapshot-less legacy records/freezes fail-closed.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from typing import Any

import jsonschema

from schemas import oracle_semantics
from schemas.compiler_runtime import (
    FREEZE_V3_SCHEMA,
    FREEZE_V3_VERSION_TAG,
    RECORD_V1_SCHEMA,
    RECORD_V2_SCHEMA,
    RuntimeSnapshotError,
    build_compiler_manifest,
    capture_runtime_snapshot,
    compiler_manifest_reference,
    derive_instantiation_record_v2_id,
    instantiation_record_v2_sha256,
    runtime_snapshot_reference,
)
from schemas.compiler_runtime import (
    validate_compiler_manifest as _validate_compiler_manifest,
)
from schemas.compiler_runtime import (
    validate_compiler_runtime_snapshot as _validate_compiler_runtime_snapshot,
)
from schemas.compiler_runtime import (
    validate_contract_freeze_v3 as _validate_contract_freeze_v3,
)
from schemas.compiler_runtime import (
    validate_instantiation_record_v2 as _validate_instantiation_record_v2,
)
from schemas.compiler_runtime import (
    validate_replay_environment as _validate_replay_environment,
)
from schemas.instantiation_semantics import (
    derive_instantiation_record_id,
    instantiation_record_sha256,
    validate_contract_freeze_v2_semantics,
    validate_instantiation_record_semantics,
)
from schemas.policy_lifecycle_semantics import (
    FIXED_TEMPLATES_GENERATOR_DESCRIPTOR,
    FIXED_TEMPLATES_GENERATOR_SHA256,
    ORACLE_EXIT_PROFILE_SHA256,
    policy_approval_record_sha256,
    policy_pack_sha256,
    repair_intent_sha256,
    schema_errors,
    sha256_json_bytes,
    validate_policy_authorization,
)
from schemas.ws2b0_semantics import validate_repair_contract_semantics

CASESET_V3_SCHEMA = "CaseSetV3"
CASESET_V3_POLICY_VERSION = "CaseSetLifecycleV3"
CASESET_EXECUTION_PREFIX = "RepairCaseSetV1"
COMPILER_VERSION = "contract-compiler-v1"
RULE_SET_VERSION = "policy-rules-v1"
CONTRACT_SCHEMA = "RepairContractV1"
ORACLE_BUNDLE_SCHEMA = "OraclePrecheckBundleV1"
_ATTESTATION_REF_RE = re.compile(r"^var/artifacts/sha256/[a-f0-9]{64}$")
_SHA_RE = re.compile(r"^[a-f0-9]{64}$")
_CASESET_ID_RE = re.compile(r"^cs_[a-f0-9]{16}$")
_ORACLE_EXIT_PROFILE = oracle_semantics.get_normative_profile("OracleExitV1", 1)
_ORACLE_EXIT_REF = {
    "profile_id": "OracleExitV1",
    "profile_version": 1,
    "profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
}

# First-phase contract projection constants. These are the only RepairContractV1
# repair_policy values the compiler emits; policy packs cannot widen them.
FIRST_PHASE_REPAIR_POLICY: dict[str, Any] = {
    "stub": {"arch": "x86-64", "max_bytes": 256, "relocation": "rip_relative"},
    "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
    "segment_permissions": {
        "forbid_wx": True,
        "forbid_new_segments": True,
        "forbid_new_imports": True,
        "forbid_text_relocation": True,
    },
}


class CompilerBlocked(Exception):
    def __init__(self, reason_codes: list[str], *, status: str = "needs_requirements"):
        super().__init__(",".join(reason_codes))
        self.reason_codes = sorted(set(reason_codes))
        self.status = status


def canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA_RE.match(value))


def _canonical_case_input(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": [str(item) for item in (case.get("input") or {}).get("argv", [])],
            "stdin_artifact_ref": (case.get("input") or {}).get("stdin_artifact_ref", None),
            "stdin_sha256": (case.get("input") or {}).get("stdin_sha256", None),
            "env": dict((case.get("input") or {}).get("env") or {}),
        },
        "expectation": {"exit_code": (case.get("expectation") or {}).get("exit_code")},
    }


def execution_case_set_sha256(cases: list[dict[str, Any]]) -> str:
    ordered = sorted(
        (_canonical_case_input(item) for item in cases), key=lambda item: item["case_id"]
    )
    payload = canonical_json({"schema_version": CASESET_EXECUTION_PREFIX, "cases": ordered})
    return _sha_bytes((CASESET_EXECUTION_PREFIX + "\n" + payload).encode("utf-8"))


# ---------------------------------------------------------------------------
# CaseSetV3 hashing / validation / projection
# ---------------------------------------------------------------------------


def _caseset_normalized(doc: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(doc)
    if isinstance(out.get("provenance"), dict):
        out["provenance"].pop("created_at", None)
    return out


def _caseset_id_basis(doc: dict[str, Any]) -> dict[str, Any]:
    out = _caseset_normalized(doc)
    out.pop("case_set_id", None)
    return out


def derive_case_set_id(doc: dict[str, Any]) -> str:
    basis = _caseset_id_basis(doc)
    return "cs_" + domain_sha256_local(CASESET_V3_SCHEMA, basis)[:16]


def domain_sha256_local(domain: str, value: Any) -> str:
    return _sha_bytes((domain + "\n" + canonical_json(value)).encode("utf-8"))


def caseset_v3_sha256(doc: dict[str, Any]) -> str:
    return domain_sha256_local(CASESET_V3_SCHEMA, _caseset_normalized(doc))


def validate_caseset_v3_semantics(doc: dict[str, Any]) -> list[str]:
    errors = ["schema:" + e for e in schema_errors(CASESET_V3_SCHEMA, doc)]
    if errors:
        return errors
    if doc.get("schema_version") != CASESET_V3_SCHEMA:
        errors.append("caseset_schema_version_invalid")
    if doc.get("policy_version") != CASESET_V3_POLICY_VERSION:
        errors.append("caseset_policy_version_invalid")
    version = doc["case_set_version"]
    supersedes = doc["supersedes_case_set_sha256"]
    if version == 1 and supersedes is not None:
        errors.append("caseset_v1_must_not_supersede")
    if version > 1 and supersedes is None:
        errors.append("caseset_v2_requires_predecessor")
    if doc.get("case_set_id") != derive_case_set_id(doc):
        errors.append("case_set_id_mismatch")
    profile = doc["oracle_profile"]
    if profile != _ORACLE_EXIT_REF:
        errors.append("oracle_profile_binding_invalid")
    prov = doc["provenance"]
    if prov["kind"] == "policy_instantiated":
        if prov["created_by"] != "policy_instantiator":
            errors.append("policy_caseset_created_by_invalid")
        for key in (
            "policy_id",
            "policy_version",
            "policy_sha256",
            "approval_record_sha256",
            "generator_id",
            "generator_version",
            "generator_sha256",
        ):
            if prov.get(key) is None:
                errors.append("policy_caseset_missing_" + key)
        if prov.get("generator_id") != FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_id"] or (
            prov.get("generator_sha256") != FIXED_TEMPLATES_GENERATOR_SHA256
        ):
            errors.append("policy_caseset_generator_unregistered")
        if prov["expectation_policy"] != "policy_defined_or_user_supplied":
            errors.append("policy_caseset_expectation_policy_invalid")
        if prov.get("lifecycle_policy_version") != CASESET_V3_POLICY_VERSION:
            errors.append("policy_caseset_lifecycle_version_invalid")
    else:
        if prov.get("policy_id") is not None or prov.get("policy_sha256") is not None:
            errors.append("non_policy_caseset_must_not_bind_policy")
    seen_ids: set[str] = set()
    input_expectations: dict[str, tuple[Any, Any]] = {}
    categories: set[str] = set()
    for case in doc["cases"]:
        cid = case["case_id"]
        if cid in seen_ids:
            errors.append("duplicate_case_id:" + cid)
        seen_ids.add(cid)
        categories.add(case["category"])
        for key in ("expected_original", "expected_candidate"):
            exp = case[key]
            if set(exp.keys()) != {"termination"}:
                errors.append("oracle_exit_scope_violation:" + key)
            term = exp["termination"]
            if term.get("timed_out") is not False or term.get("signal") is not None:
                errors.append("oracle_exit_termination_unsupported:" + key)
            if (
                term.get("exit_code") is None
                or isinstance(term.get("exit_code"), bool)
                or not isinstance(term.get("exit_code"), int)
            ):
                errors.append("oracle_exit_code_invalid:" + key)
        for pkey in ("expected_original_provenance", "expected_candidate_provenance"):
            p = case[pkey]
            if prov["kind"] == "policy_instantiated" and p["source"] != "policy_derived":
                errors.append("policy_instantiated_case_requires_policy_derived")
            if p["source"] == "policy_derived":
                if prov["kind"] != "policy_instantiated":
                    errors.append("policy_derived_in_non_policy_caseset")
                if (
                    p["policy_id"] != prov["policy_id"]
                    or p["policy_version"] != prov["policy_version"]
                    or p["policy_sha256"] != prov["policy_sha256"]
                    or p["generator_id"] != prov["generator_id"]
                    or p["generator_version"] != prov["generator_version"]
                    or p["generator_sha256"] != prov["generator_sha256"]
                ):
                    errors.append("case_policy_provenance_mismatch")
            elif p["source"] == "ai_authored":
                errors.append("ai_authored_forbidden")
        inp = case["input"]
        sig = canonical_json(
            {
                "argv": inp["argv"],
                "stdin": inp["stdin"],
                "env": inp["env"],
                "files": inp["files"],
            }
        )
        pair = (
            case["expected_original"]["termination"]["exit_code"],
            case["expected_candidate"]["termination"]["exit_code"],
        )
        if sig in input_expectations and input_expectations[sig] != pair:
            errors.append("conflicting_case_expectations:" + cid)
        input_expectations[sig] = pair
        for filename in inp["files"]:
            path = filename["path"]
            if path.startswith("/") or ".." in path.split("/") or "\\" in path:
                errors.append("unsafe_case_input_path:" + cid)
    if "valid" not in categories:
        errors.append("minimum_valid_cases_missing")
    if not ({"invalid", "poc"} & categories):
        errors.append("minimum_invalid_or_poc_cases_missing")
    return sorted(set(errors))


def project_caseset_v3_to_s1(caseset: dict[str, Any]) -> list[dict[str, Any]]:
    """Deterministic projection to S1 canonical case objects (all structurally valid)."""
    projected = []
    for case in caseset["cases"]:
        kind = "valid_regression" if case["category"] == "valid" else "invalid_poc"
        inp = case["input"]
        stdin = inp["stdin"]
        projected.append(
            {
                "case_id": case["case_id"],
                "kind": kind,
                "input": {
                    "argv": list(inp["argv"]),
                    "stdin_artifact_ref": stdin["artifact_ref"] if stdin else None,
                    "stdin_sha256": stdin["sha256"] if stdin else None,
                    "env": dict(inp["env"]),
                },
                "expectation": {
                    "exit_code": case["expected_candidate"]["termination"]["exit_code"]
                },
            }
        )
    return projected


def caseset_v3_raw_case_files(caseset: dict[str, Any]) -> list[dict[str, Any]]:
    files = []
    for spec in project_caseset_v3_to_s1(caseset):
        raw_obj = {
            "case_id": spec["case_id"],
            "kind": spec["kind"],
            "input": {"argv": spec["input"]["argv"], "env": spec["input"]["env"]},
            "expectation": spec["expectation"],
        }
        raw = canonical_json(raw_obj).encode("utf-8")
        files.append(
            {
                "case_id": spec["case_id"],
                "kind": spec["kind"],
                "bytes": raw,
                "sha256": _sha_bytes(raw),
                "canonical_case": spec,
            }
        )
    return files


def caseset_v3_execution_sha256(caseset: dict[str, Any]) -> str:
    return execution_case_set_sha256(project_caseset_v3_to_s1(caseset))


# ---------------------------------------------------------------------------
# Policy matching / deterministic compiler
# ---------------------------------------------------------------------------


def validate_policy_pack(
    policy_pack: dict[str, Any],
    approval_record: dict[str, Any],
    trust_context: Any,
    now: str | None = None,
) -> list[str]:
    return validate_policy_authorization(policy_pack, approval_record, trust_context, now)


def _facts_errors(job: dict[str, Any], facts: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if not isinstance(facts, dict) or facts.get("schema_version") != "DeterministicFactsV1":
        return ["deterministic_facts_invalid"]
    job_binary = (job.get("binary") or {}).get("sha256")
    if facts.get("binary_sha256") != job_binary:
        errors.append("facts_binary_sha256_mismatch")
    scope = policy["scope"]
    if facts.get("format") not in scope["input_formats"]:
        errors.append("input_format_out_of_scope")
    if facts.get("architecture") not in scope["architectures"]:
        errors.append("architecture_out_of_scope")
    if facts.get("binary_type") not in scope["binary_types"]:
        errors.append("binary_type_out_of_scope")
    if facts.get("os_abi") not in scope["os_abis"]:
        errors.append("os_abi_out_of_scope")
    if facts.get("defect_class_id") not in scope["defect_class_ids"]:
        errors.append("defect_class_out_of_scope")
    fact_map = facts.get("facts")
    if not isinstance(fact_map, dict):
        errors.append("facts_map_missing")
    else:
        for fact_id in scope["required_facts"]:
            if fact_id not in fact_map:
                errors.append("required_fact_missing:" + fact_id)
    site = facts.get("site_binding")
    if not isinstance(site, dict) or site.get("source") != "analysis_fact":
        errors.append("site_binding_not_deterministic_fact")
    if not isinstance(facts.get("producer"), str) or not facts.get("producer"):
        errors.append("facts_producer_missing")
    if not isinstance(facts.get("version"), str) or not facts.get("version"):
        errors.append("facts_version_missing")
    return sorted(set(errors))


def _scope_match_errors(
    job: dict[str, Any],
    facts: dict[str, Any],
    policy: dict[str, Any],
    approval: dict[str, Any],
    user_intent: dict[str, Any] | None,
    trust_context: Any,
    now: str | None,
) -> list[str]:
    errors = validate_policy_pack(policy, approval, trust_context, now)
    errors.extend(_facts_errors(job, facts, policy))
    request = job.get("request") or {}
    if request.get("repair_backend") not in policy["execution_policy"]["backend_allowlist"]:
        errors.append("repair_backend_out_of_policy")
    if facts.get("risk_tier", "standard") not in policy["auto_freeze_policy"]["allowed_risk_tiers"]:
        errors.append("risk_tier_not_auto_allowed")
    if user_intent is not None:
        intent_errors = validate_intent_shape(user_intent)
        errors.extend(intent_errors)
        if (
            not intent_errors
            and user_intent["intent_code"] not in policy["intent_contract"]["accepted_intent_codes"]
        ):
            errors.append("intent_code_not_accepted")
    return sorted(set(errors))


def validate_intent_shape(intent: Any) -> list[str]:
    if not isinstance(intent, dict):
        return ["intent_invalid"]
    errors = ["schema:" + e for e in schema_errors("RepairIntentV1", intent)]
    if errors:
        return errors
    if intent.get("schema_version") != "RepairIntentV1":
        errors.append("intent_schema_version_invalid")
    return errors


def resolve_policy_pack(
    job: dict[str, Any],
    facts: dict[str, Any],
    policy_registry: list[dict[str, Any]],
    user_intent: dict[str, Any] | None,
    trust_context: Any,
    now: str | None = None,
) -> dict[str, Any]:
    candidates: list[dict[str, Any]] = []
    rejected: list[str] = []
    for bundle in policy_registry or []:
        if not isinstance(bundle, dict):
            rejected.append("policy_registry_entry_invalid")
            continue
        policy = bundle.get("policy_pack")
        approval = bundle.get("approval_record")
        if not isinstance(policy, dict) or not isinstance(approval, dict):
            rejected.append("policy_registry_entry_invalid")
            continue
        reasons = _scope_match_errors(job, facts, policy, approval, user_intent, trust_context, now)
        if reasons:
            rejected.extend(reasons)
        else:
            candidates.append(bundle)
    if len(candidates) == 1:
        selected = candidates[0]
        return {
            "status": "matched",
            "reason_codes": [],
            "selected_policy_pack": selected["policy_pack"],
            "selected_approval_record": selected["approval_record"],
            "matched_policy_ids": [selected["policy_pack"]["policy_id"]],
        }
    if len(candidates) > 1:
        return {
            "status": "ambiguous",
            "reason_codes": ["policy_match_ambiguous"],
            "matched_policy_ids": sorted(b["policy_pack"]["policy_id"] for b in candidates),
        }
    reason_codes = ["no_policy_match"] + sorted(set(rejected))
    if any(r.startswith("input_format_") or r.startswith("architecture_") for r in rejected):
        status = "unsupported"
    else:
        status = "needs_requirements"
    if "trust_root_unavailable" in rejected or "approval_unverified" in rejected:
        status = "manual_review_required"
    return {
        "status": status,
        "reason_codes": reason_codes,
        "matched_policy_ids": [],
        "candidate_rejection_reasons": sorted(set(rejected)),
    }


def _parameter_schema_errors(
    policy: dict[str, Any], parameter_schema: Any, user_intent: dict[str, Any]
) -> list[str]:
    errors: list[str] = []
    if not isinstance(parameter_schema, dict):
        return ["parameter_schema_missing"]
    if sha256_json_bytes(parameter_schema) != policy["intent_contract"]["parameters_schema_sha256"]:
        errors.append("parameter_schema_sha256_mismatch")
    try:
        validator = jsonschema.Draft202012Validator(parameter_schema)
        validator.check_schema(parameter_schema)
        for error in validator.iter_errors(user_intent["parameters"]):
            errors.append("parameter_invalid:" + error.message)
    except jsonschema.SchemaError:
        errors.append("parameter_schema_invalid")
    return sorted(set(errors))


def _resolve_param(value: Any, parameters: dict[str, Any]) -> Any:
    if isinstance(value, str) and value.startswith("$param:"):
        key = value[len("$param:") :]
        if key not in parameters:
            raise CompilerBlocked(["parameter_missing:" + key])
        return parameters[key]
    if isinstance(value, list):
        return [_resolve_param(item, parameters) for item in value]
    if isinstance(value, dict):
        return {key: _resolve_param(item, parameters) for key, item in value.items()}
    return value


def _compile_caseset_v3(
    policy: dict[str, Any],
    approval: dict[str, Any],
    job: dict[str, Any],
    user_intent: dict[str, Any],
    parameters: dict[str, Any],
    case_templates: dict[str, Any],
    generated_at: str,
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    if (
        not isinstance(case_templates, dict)
        or case_templates.get("schema_version") != "PolicyCaseTemplatesV1"
    ):
        raise CompilerBlocked(["case_templates_invalid"])
    if sha256_json_bytes(case_templates) != policy["case_generation"]["case_templates_sha256"]:
        raise CompilerBlocked(["case_templates_sha256_mismatch"])
    templates = case_templates.get("templates")
    if not isinstance(templates, list) or not templates:
        raise CompilerBlocked(["case_templates_missing"])
    cases: list[dict[str, Any]] = []
    seen: set[str] = set()
    for template in templates:
        if not isinstance(template, dict):
            raise CompilerBlocked(["case_template_invalid"])
        tid = template.get("case_template_id")
        rule_id = template.get("rule_id")
        category = template.get("category")
        if not isinstance(tid, str) or not tid or not isinstance(rule_id, str) or not rule_id:
            raise CompilerBlocked(["case_template_invalid"])
        if category not in ("valid", "invalid", "poc"):
            raise CompilerBlocked(["case_template_category_invalid"])
        if tid in seen:
            raise CompilerBlocked(["duplicate_case_template_id"])
        seen.add(tid)
        try:
            argv = [str(item) for item in template.get("argv", [])]
            env = {str(k): str(v) for k, v in (template.get("env") or {}).items()}
            expected_original = _resolve_param(
                copy.deepcopy(template.get("expected_original")), parameters
            )
            expected_candidate = _resolve_param(
                copy.deepcopy(template.get("expected_candidate")), parameters
            )
        except CompilerBlocked:
            raise
        if not argv:
            raise CompilerBlocked(["case_template_argv_missing"])
        base_prov = {
            "source": "policy_derived",
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "rule_id": rule_id,
            "case_template_id": tid,
            "generator_id": FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_id"],
            "generator_version": FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_version"],
            "generator_sha256": FIXED_TEMPLATES_GENERATOR_SHA256,
        }
        original_prov = dict(base_prov)
        candidate_prov = dict(base_prov)
        original_prov["rule_id"] = template.get("original_rule_id", rule_id)
        candidate_prov["rule_id"] = template.get("candidate_rule_id", rule_id)
        cases.append(
            {
                "case_id": tid,
                "category": category,
                "input": {"argv": argv, "stdin": None, "env": env, "files": []},
                "expected_original": expected_original,
                "expected_candidate": expected_candidate,
                "expected_original_provenance": original_prov,
                "expected_candidate_provenance": candidate_prov,
            }
        )
    caseset = {
        "schema_version": CASESET_V3_SCHEMA,
        "case_set_id": "cs_0000000000000000",
        "case_set_version": 1,
        "supersedes_case_set_sha256": None,
        "binary_sha256": job["binary"]["sha256"],
        "oracle_profile": dict(_ORACLE_EXIT_REF),
        "provenance": {
            "kind": "policy_instantiated",
            "created_by": "policy_instantiator",
            "created_at": generated_at,
            "review_record_sha256": None,
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "approval_record_sha256": policy_approval_record_sha256(approval),
            "generator_id": FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_id"],
            "generator_version": FIXED_TEMPLATES_GENERATOR_DESCRIPTOR["generator_version"],
            "generator_sha256": FIXED_TEMPLATES_GENERATOR_SHA256,
            "expectation_policy": "policy_defined_or_user_supplied",
            "lifecycle_policy_version": CASESET_V3_POLICY_VERSION,
        },
        "cases": cases,
        "policy_version": CASESET_V3_POLICY_VERSION,
    }
    caseset["case_set_id"] = derive_case_set_id(caseset)
    errors = validate_caseset_v3_semantics(caseset)
    if errors:
        raise CompilerBlocked(["caseset_invalid"] + errors)
    minimum_valid = policy["case_generation"]["minimum_valid_cases"]
    minimum_invalid = policy["case_generation"]["minimum_invalid_or_poc_cases"]
    valid_count = sum(1 for c in cases if c["category"] == "valid")
    invalid_count = sum(1 for c in cases if c["category"] in ("invalid", "poc"))
    if valid_count < minimum_valid or invalid_count < minimum_invalid:
        raise CompilerBlocked(["case_minimum_coverage_missing"])
    projection = project_caseset_v3_to_s1(caseset)
    return caseset, projection, execution_case_set_sha256(projection)


def _compile_contract(
    job: dict[str, Any],
    policy: dict[str, Any],
    facts: dict[str, Any],
    caseset: dict[str, Any],
    execution_sha: str,
    parameters: dict[str, Any],
) -> bytes:
    ceiling = list(policy["intent_contract"]["allowed_edit_ceiling"])
    min_edits = 1
    max_edits = min(16, max(1, len(ceiling)))
    valid_exit = None
    invalid_exit = None
    for case in caseset["cases"]:
        exit_code = case["expected_original"]["termination"]["exit_code"]
        if case["category"] == "valid" and valid_exit is None:
            valid_exit = exit_code
        if case["category"] in ("invalid", "poc") and invalid_exit is None:
            invalid_exit = exit_code
    stated = {
        "valid_behavior": "Policy "
        + policy["policy_id"]
        + " requires the valid regression cases to terminate as specified.",
        "invalid_behavior": "Policy "
        + policy["policy_id"]
        + " requires invalid/PoC cases to terminate as specified without crashing.",
    }
    if valid_exit is not None:
        stated["expected_valid_exit_code"] = valid_exit
    if invalid_exit is not None:
        stated["expected_invalid_exit_code"] = invalid_exit
    site = copy.deepcopy(facts["site_binding"])
    contract = {
        "schema_version": CONTRACT_SCHEMA,
        "contract_id": "rc_0000000000000000",
        "defect_class": facts["defect_class_id"],
        "binary_sha256": job["binary"]["sha256"],
        "case_set_sha256": execution_sha,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ceiling,
            "min_edits": min_edits,
            "max_edits": max_edits,
        },
        "repair_policy": copy.deepcopy(FIRST_PHASE_REPAIR_POLICY),
        "stated_criteria": stated,
        "site_binding": site,
        "criteria_source": {
            "kind": "documented_process",
            "reference": "policy:" + policy["policy_id"] + "@" + str(policy["policy_version"]),
        },
    }
    basis = copy.deepcopy(contract)
    basis.pop("contract_id")
    contract["contract_id"] = "rc_" + domain_sha256_local(CONTRACT_SCHEMA, basis)[:16]
    schema_errs = schema_errors(CONTRACT_SCHEMA, contract)
    if schema_errs:
        raise CompilerBlocked(["contract_schema_invalid"] + schema_errs)
    sem_errs = validate_repair_contract_semantics(contract)
    if sem_errs:
        raise CompilerBlocked(["contract_semantics_invalid"] + sem_errs)
    raw = canonical_json(contract).encode("utf-8")
    return raw


def instantiate_contract(
    job: dict[str, Any],
    policy_pack: dict[str, Any],
    facts: dict[str, Any],
    user_intent: dict[str, Any] | None,
    *,
    approval_record: dict[str, Any],
    trust_context: Any,
    now: str | None,
    parameter_schema: dict[str, Any],
    case_templates: dict[str, Any],
    generated_at: str | None = None,
    ai_suggestions: dict[str, Any] | None = None,
    input_request_fingerprint: str | None = None,
) -> dict[str, Any]:
    reasons = validate_policy_pack(policy_pack, approval_record, trust_context, now)
    reasons.extend(_facts_errors(job, facts, policy_pack))
    request = job.get("request") or {}
    if request.get("repair_backend") not in policy_pack["execution_policy"]["backend_allowlist"]:
        reasons.append("repair_backend_out_of_policy")
    if (
        facts.get("risk_tier", "standard")
        not in policy_pack["auto_freeze_policy"]["allowed_risk_tiers"]
    ):
        reasons.append("risk_tier_not_auto_allowed")
    if facts.get("architecture") != "x86_64":
        reasons.append("architecture_unsupported_by_first_phase_compiler")
    if user_intent is None:
        reasons.append("intent_missing")
    else:
        intent_errors = validate_intent_shape(user_intent)
        reasons.extend(intent_errors)
        if (
            not intent_errors
            and user_intent["intent_code"]
            not in policy_pack["intent_contract"]["accepted_intent_codes"]
        ):
            reasons.append("intent_code_not_accepted")
    if reasons:
        raise CompilerBlocked(sorted(set(reasons)))
    assert user_intent is not None
    param_errors = _parameter_schema_errors(policy_pack, parameter_schema, user_intent)
    if param_errors:
        raise CompilerBlocked(param_errors)
    generated = generated_at or "2026-12-21T00:00:00Z"
    try:
        datetime.fromisoformat(generated.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CompilerBlocked(["generated_at_invalid"]) from exc
    fingerprint = input_request_fingerprint or (job.get("provenance") or {}).get(
        "request_fingerprint"
    )
    if not _is_sha(fingerprint):
        raise CompilerBlocked(["input_request_fingerprint_invalid"])
    caseset, projection, execution_sha = _compile_caseset_v3(
        policy_pack,
        approval_record,
        job,
        user_intent,
        user_intent["parameters"],
        case_templates,
        generated,
    )
    contract_bytes = _compile_contract(
        job, policy_pack, facts, caseset, execution_sha, user_intent["parameters"]
    )
    contract = json.loads(contract_bytes.decode("utf-8"))
    contract_sha = _sha_bytes(contract_bytes)
    facts_sha = sha256_json_bytes(facts)
    intent_sha = repair_intent_sha256(user_intent)
    compiler_artifact_sha = sha256_json_bytes(
        {
            "compiler_version": COMPILER_VERSION,
            "rule_set_version": RULE_SET_VERSION,
            "repair_policy": FIRST_PHASE_REPAIR_POLICY,
        }
    )
    ai_doc = ai_suggestions if isinstance(ai_suggestions, dict) else None
    record = {
        "schema_version": "ContractInstantiationRecordV1",
        "instantiation_record_id": "cir_0000000000000000",
        "job_id": job["job_id"],
        "binary_sha256": job["binary"]["sha256"],
        "input_request_fingerprint": fingerprint,
        "user_intent_sha256": intent_sha,
        "deterministic_facts": {
            "sha256": facts_sha,
            "producer": facts["producer"],
            "version": facts["version"],
        },
        "policy": {
            "policy_id": policy_pack["policy_id"],
            "policy_version": policy_pack["policy_version"],
            "policy_sha256": policy_pack_sha256(policy_pack),
            "approval_record_sha256": policy_approval_record_sha256(approval_record),
        },
        "ai_suggestions": {
            "sha256": sha256_json_bytes(ai_doc) if ai_doc is not None else None,
            "binding": "non_binding",
        },
        "template_selection": {
            "policy_id": policy_pack["policy_id"],
            "policy_version": policy_pack["policy_version"],
            "matched_rule_ids": sorted(
                {c["expected_original_provenance"]["rule_id"] for c in caseset["cases"]}
            ),
            "unique_match": True,
        },
        "parameters": {
            "mapping": {
                key: "user_intent.parameters." + key for key in sorted(user_intent["parameters"])
            },
            "values": copy.deepcopy(user_intent["parameters"]),
        },
        "compiler": {
            "version": COMPILER_VERSION,
            "artifact_sha256": compiler_artifact_sha,
            "rule_set_version": RULE_SET_VERSION,
        },
        "contract_sha256": contract_sha,
        "case_set_v3_sha256": caseset_v3_sha256(caseset),
        "execution_case_set_sha256": execution_sha,
        "oracle_profile": dict(_ORACLE_EXIT_REF),
        "validation_state": {"status": "passed", "reason_codes": []},
        "audit": {"generated_at": generated},
        "input_hashes": {
            "binary_sha256": job["binary"]["sha256"],
            "deterministic_facts_sha256": facts_sha,
            "user_intent_sha256": intent_sha,
            "parameter_schema_sha256": sha256_json_bytes(parameter_schema),
            "case_templates_sha256": sha256_json_bytes(case_templates),
        },
        "output_hashes": {
            "contract_sha256": contract_sha,
            "case_set_v3_sha256": caseset_v3_sha256(caseset),
            "execution_case_set_sha256": execution_sha,
        },
    }
    record["instantiation_record_id"] = derive_instantiation_record_id(record)
    record_errors = validate_instantiation_record_semantics(
        record,
        {
            "contract_bytes": contract_bytes,
            "case_set_v3_sha256": caseset_v3_sha256(caseset),
            "execution_case_set_sha256": execution_sha,
            "binary_sha256": job["binary"]["sha256"],
            "user_intent_sha256": intent_sha,
            "deterministic_facts": record["deterministic_facts"],
            "policy_pack": policy_pack,
            "approval_record": approval_record,
        },
    )
    if record_errors:
        raise CompilerBlocked(["instantiation_record_invalid"] + record_errors)
    return {
        "status": "auto_freeze_ready",
        "reason_codes": [],
        "job_id": job["job_id"],
        "contract": contract,
        "contract_bytes": contract_bytes,
        "contract_sha256": contract_sha,
        "case_set_v3": caseset,
        "case_set_v3_sha256": caseset_v3_sha256(caseset),
        "execution_case_set_sha256": execution_sha,
        "execution_cases": projection,
        "raw_case_files": caseset_v3_raw_case_files(caseset),
        "instantiation_record": record,
        "instantiation_record_sha256": instantiation_record_sha256(record),
        "deterministic_facts_sha256": facts_sha,
        "user_intent_sha256": intent_sha,
        "input_request_fingerprint": fingerprint,
        "policy_pack": policy_pack,
        "approval_record": approval_record,
        "facts": facts,
        "user_intent": user_intent,
        "oracle_precheck_required": True,
    }


def validate_oracle_precheck_bundle(
    bundle: Any, *, caseset: dict[str, Any] | None = None
) -> list[str]:
    """Validate OraclePrecheckBundleV1 shape, bindings and OracleExitV1 check scope.

    Strict precheck validation only. M2/contract validation never resolves
    guest_provenance.attestation_ref, verifies a Guest attestation artifact, or decides
    that a Guest run happened; a valid bundle is precheck provenance for the M1 handoff,
    not full verification and not a candidate-behaviour proof. Frozen V1/V2 callers may
    still use the legacy raw observation+record pair; strict bundle validation is the
    forward path for staged/M2-precheck consumers.
    """
    if not isinstance(bundle, dict):
        return ["oracle_validation_missing"]
    errors = ["schema:" + e for e in schema_errors(ORACLE_BUNDLE_SCHEMA, bundle)]
    if errors:
        return ["oracle_invalid"] + sorted(set(errors))
    observation = bundle["original_observation"]
    record = bundle["oracle_validation_record"]
    gp = bundle["guest_provenance"]
    errors = []
    errors.extend("observation:" + e for e in schema_errors("OracleObservationV1", observation))
    errors.extend("record:" + e for e in schema_errors("OracleValidationRecordV1", record))
    if errors:
        return ["oracle_invalid"] + sorted(set(errors))
    # attestation_ref is syntax-checked only; M2 cannot verify the Guest execution.
    if not _ATTESTATION_REF_RE.fullmatch(str(gp.get("attestation_ref", ""))):
        errors.append("oracle_guest_attestation_ref_invalid")
    gp_verifier = gp.get("verifier") or {}
    rv = record.get("verifier") or {}
    if rv.get("verifier_id") != gp_verifier.get("verifier_id") or rv.get(
        "verifier_version"
    ) != gp_verifier.get("verifier_version"):
        errors.append("oracle_guest_verifier_mismatch")
    bindings = record["bindings"]
    if observation.get("role") != "original":
        errors.append("oracle_original_observation_role_invalid")
    if observation.get("binary_sha256") != bindings.get("binary_sha256"):
        errors.append("oracle_original_binary_mismatch")
    if observation.get("case_set_sha256") != bindings.get("execution_case_set_sha256"):
        errors.append("oracle_original_case_set_mismatch")
    if observation.get("oracle_profile_sha256") != ORACLE_EXIT_PROFILE_SHA256:
        errors.append("oracle_original_profile_mismatch")
    if (
        bindings.get("oracle_profile_id") != "OracleExitV1"
        or bindings.get("oracle_profile_version") != 1
        or bindings.get("oracle_profile_sha256") != ORACLE_EXIT_PROFILE_SHA256
    ):
        errors.append("oracle_binding_mismatch:oracle_profile")
    if bindings.get("original_observation_sha256") != oracle_semantics.oracle_observation_sha256(
        observation
    ):
        errors.append("oracle_binding_mismatch:original_observation_sha256")
    if bindings.get("contract_freeze_sha256") is not None:
        errors.append("oracle_precheck_must_not_bind_freeze_before_freeze")
    status = record.get("status")
    if status == "not_run":
        errors.append("oracle_not_run")
    elif status == "unsupported":
        errors.append("oracle_unsupported")
    elif status != "valid":
        errors.append("oracle_invalid")
    if "oracle_valid" not in record.get("reason_codes", []):
        errors.append("oracle_valid_reason_missing")
    if record.get("contradictions"):
        errors.append("oracle_contradictory")
    profile = oracle_semantics.get_normative_profile("OracleExitV1", 1)
    required = set(oracle_semantics.required_checks(profile))
    not_checked = set(oracle_semantics.not_checked_checks(profile))
    if set(bundle.get("required_checks") or []) != required:
        errors.append("oracle_bundle_required_checks_mismatch")
    if set(bundle.get("not_checked") or []) != not_checked:
        errors.append("oracle_bundle_not_checked_mismatch")
    if set(record.get("required_checks") or []) != required:
        errors.append("oracle_record_required_checks_mismatch")
    if set(record.get("not_checked") or []) != not_checked:
        errors.append("oracle_record_not_checked_mismatch")
    if caseset is not None:
        expected_cases = {
            c["case_id"]: c["expected_original"]["termination"] for c in caseset.get("cases", [])
        }
        observed = {c["case_id"]: c for c in observation.get("cases", [])}
        if sorted(observed) != sorted(expected_cases):
            errors.append("oracle_original_case_ids_mismatch")
        else:
            for cid, expected in expected_cases.items():
                got = observed[cid]
                if (
                    got.get("exit_code") != expected.get("exit_code")
                    or got.get("signal") != expected.get("signal")
                    or got.get("timed_out") != expected.get("timed_out")
                ):
                    errors.append("oracle_original_case_expectation_mismatch:" + cid)
        results = {r["case_id"]: r for r in record.get("case_results", [])}
        if sorted(results) != sorted(expected_cases):
            errors.append("oracle_case_results_ids_mismatch")
        elif any(r.get("status") != "matched" for r in results.values()):
            errors.append("oracle_case_result_not_matched")
    if errors:
        codes = ["oracle_invalid"] + sorted(set(errors))
        if status == "not_run":
            codes = ["oracle_not_run"] + [e for e in codes if e != "oracle_invalid"]
        elif status == "unsupported":
            codes = ["oracle_unsupported"] + [e for e in codes if e != "oracle_invalid"]
        return sorted(set(codes))
    return []


def _validate_oracle_precheck(
    oracle_precheck: Any,
    *,
    binary_sha256: str,
    contract_sha256: str,
    execution_case_set_sha256_value: str,
) -> tuple[list[str], dict[str, Any] | None]:
    if not isinstance(oracle_precheck, dict):
        return ["oracle_validation_missing"], None
    if any(
        key in oracle_precheck
        for key in ("schema_version", "bundle_version", "guest_provenance", "adapter_id")
    ):
        if oracle_precheck.get("schema_version") != ORACLE_BUNDLE_SCHEMA:
            return ["oracle_precheck_bundle_required"], None
        bundle_errors = validate_oracle_precheck_bundle(oracle_precheck)
        if bundle_errors:
            return bundle_errors, None
        return _validate_oracle_precheck(
            {
                "original_observation": oracle_precheck["original_observation"],
                "oracle_validation_record": oracle_precheck["oracle_validation_record"],
            },
            binary_sha256=binary_sha256,
            contract_sha256=contract_sha256,
            execution_case_set_sha256_value=execution_case_set_sha256_value,
        )
    observation = oracle_precheck.get("original_observation")
    record = oracle_precheck.get("oracle_validation_record")
    errors: list[str] = []
    if not isinstance(observation, dict) or not isinstance(record, dict):
        return ["oracle_validation_missing"], None
    errors.extend("observation:" + e for e in schema_errors("OracleObservationV1", observation))
    errors.extend("record:" + e for e in schema_errors("OracleValidationRecordV1", record))
    if errors:
        return ["oracle_invalid"] + errors, None
    if observation["role"] != "original":
        errors.append("oracle_original_observation_role_invalid")
    if observation["binary_sha256"] != binary_sha256:
        errors.append("oracle_original_binary_mismatch")
    if observation["case_set_sha256"] != execution_case_set_sha256_value:
        errors.append("oracle_original_case_set_mismatch")
    if observation["oracle_profile_sha256"] != ORACLE_EXIT_PROFILE_SHA256:
        errors.append("oracle_original_profile_mismatch")
    if record["status"] != "valid":
        errors.append("oracle_invalid")
    if "oracle_valid" not in record["reason_codes"]:
        errors.append("oracle_valid_reason_missing")
    if record["contradictions"]:
        errors.append("oracle_contradictory")
    bindings = record["bindings"]
    expected_bindings = {
        "binary_sha256": binary_sha256,
        "contract_sha256": contract_sha256,
        "case_set_sha256": execution_case_set_sha256_value,
        "execution_case_set_sha256": execution_case_set_sha256_value,
        "oracle_profile_id": "OracleExitV1",
        "oracle_profile_version": 1,
        "oracle_profile_sha256": ORACLE_EXIT_PROFILE_SHA256,
        "original_observation_sha256": oracle_semantics.oracle_observation_sha256(observation),
    }
    for field, expected in expected_bindings.items():
        if bindings.get(field) != expected:
            errors.append("oracle_binding_mismatch:" + field)
    if bindings.get("contract_freeze_sha256") is not None:
        errors.append("oracle_precheck_must_not_bind_freeze_before_freeze")
    if errors:
        return ["oracle_invalid"] + sorted(set(errors)), None
    return [], {"original_observation": observation, "oracle_validation_record": record}


def build_contract_freeze_v2(
    instantiation_outputs: dict[str, Any],
    oracle_precheck: dict[str, Any] | None,
    *,
    frozen_at: str | None = None,
    trust_context: Any = None,
    now: str | None = None,
) -> dict[str, Any]:
    output = instantiation_outputs
    precheck_errors, precheck = _validate_oracle_precheck(
        oracle_precheck,
        binary_sha256=output["contract"]["binary_sha256"],
        contract_sha256=output["contract_sha256"],
        execution_case_set_sha256_value=output["execution_case_set_sha256"],
    )
    if precheck_errors:
        raise CompilerBlocked(precheck_errors)
    if not isinstance(output.get("instantiation_record"), dict):
        raise CompilerBlocked(["instantiation_record_missing"])
    if validate_instantiation_record_semantics(
        output["instantiation_record"],
        {
            "contract_bytes": output["contract_bytes"],
            "case_set_v3_sha256": output["case_set_v3_sha256"],
            "execution_case_set_sha256": output["execution_case_set_sha256"],
            "binary_sha256": output["contract"]["binary_sha256"],
            "user_intent_sha256": output["user_intent_sha256"],
            "deterministic_facts": output["instantiation_record"]["deterministic_facts"],
            "policy_pack": output["policy_pack"],
            "approval_record": output["approval_record"],
        },
    ):
        raise CompilerBlocked(["instantiation_record_invalid"])
    record = output["instantiation_record"]
    policy = output["policy_pack"]
    approval = output["approval_record"]
    frozen = frozen_at or "2026-12-21T00:00:00Z"
    try:
        datetime.fromisoformat(frozen.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CompilerBlocked(["frozen_at_invalid"]) from exc
    freeze = {
        "schema_version": "RepairContractFreezeV2",
        "authorization_mode": "policy_authorized_auto",
        "contract_sha256": output["contract_sha256"],
        "contract_id": output["contract"]["contract_id"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
        "oracle_profile": dict(_ORACLE_EXIT_REF),
        "requirements_binding": {
            "user_intent_sha256": output["user_intent_sha256"],
            "deterministic_facts_sha256": output["deterministic_facts_sha256"],
        },
        "policy_authorization": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "approval_record_sha256": policy_approval_record_sha256(approval),
            "instantiation_record_sha256": instantiation_record_sha256(record),
        },
        "freeze": {
            "frozen_by": "system:contract-compiler",
            "frozen_at": frozen,
            "approval_kind": "policy_authorized_auto",
            "compiler_version": COMPILER_VERSION,
        },
        "lifecycle_state": "frozen",
        "invalidated": None,
        "supersedes_freeze_sha256": None,
        "policy_version_tag": "ContractFreezeLifecycleV2",
    }
    artifacts = {
        "policy_pack": policy,
        "approval_record": approval,
        "instantiation_record": record,
        "contract_bytes": output["contract_bytes"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
        "oracle_profile": _ORACLE_EXIT_PROFILE,
        "job_id": output["job_id"],
        "input_request_fingerprint": output["input_request_fingerprint"],
        "user_intent_sha256": output["user_intent_sha256"],
        "deterministic_facts": record["deterministic_facts"],
    }
    errors = validate_contract_freeze_v2_semantics(freeze, artifacts, trust_context, now)
    if errors:
        raise CompilerBlocked(["freeze_invalid"] + errors)
    return freeze


def validate_contract_freeze_v2(
    freeze: dict[str, Any],
    all_bound_artifacts: dict[str, Any],
    trust_context: Any,
    now: str | None = None,
) -> list[str]:
    return validate_contract_freeze_v2_semantics(freeze, all_bound_artifacts, trust_context, now)


def validate_instantiation_record(
    record: dict[str, Any], artifacts: dict[str, Any], policy_pack: dict[str, Any]
) -> list[str]:
    extra = dict(artifacts)
    extra.setdefault("policy_pack", policy_pack)
    return validate_instantiation_record_semantics(record, extra)


# ---------------------------------------------------------------------------
# Snapshot-bound authoritative path (#448, ADR-0020 addendum)
#
# Historical instantiate_contract / build_contract_freeze_v2 and their validators above
# remain unchanged for historical canonical vectors and tests. They are NOT accepted by the
# authoritative path below: every output binds CompilerRuntimeSnapshotV1 and
# CompilerManifestV1, and legacy V1 record / V2 freeze are rejected fail-closed.
# ---------------------------------------------------------------------------


def _compiler_identity_from_snapshot(snapshot: dict[str, Any]) -> dict[str, str]:
    compiler = snapshot["hashed_fields"]["compiler"]
    return {
        "compiler_id": compiler["compiler_id"],
        "version": compiler["version"],
        "rule_set_version": compiler["rule_set_version"],
        "manifest_version": compiler["manifest_version"],
        "implementation_sha256": compiler["implementation_sha256"],
    }


def instantiate_contract_v2(
    job: dict[str, Any],
    policy_pack: dict[str, Any],
    facts: dict[str, Any],
    user_intent: dict[str, Any] | None,
    *,
    approval_record: dict[str, Any],
    trust_context: Any,
    now: str | None,
    parameter_schema: dict[str, Any],
    case_templates: dict[str, Any],
    generated_at: str | None = None,
    ai_suggestions: dict[str, Any] | None = None,
    input_request_fingerprint: str | None = None,
    target: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Authoritative snapshot-bound contract instantiation (RecordV2 + ManifestV1).

    The runtime environment is always captured from the real host (no override parameter);
    only the optional compilation `target` declaration may be supplied explicitly. Legacy
    snapshot-less outputs are never produced here.
    """
    # Reuse the unchanged deterministic contract/CaseSetV3 core so contract_sha256,
    # case_set_v3_sha256 and execution_case_set_sha256 stay byte-identical to historical
    # outputs. The V1 record produced by the legacy helper is replaced below and is never
    # returned or accepted by the authoritative path.
    base = instantiate_contract(
        job,
        policy_pack,
        facts,
        user_intent,
        approval_record=approval_record,
        trust_context=trust_context,
        now=now,
        parameter_schema=parameter_schema,
        case_templates=case_templates,
        generated_at=generated_at,
        ai_suggestions=ai_suggestions,
        input_request_fingerprint=input_request_fingerprint,
    )
    if (
        isinstance(target, dict)
        and "arch" in target
        and target.get("arch") != facts.get("architecture")
    ):
        raise CompilerBlocked(["target_arch_facts_mismatch"])
    try:
        snapshot = capture_runtime_snapshot(target=target)
    except RuntimeSnapshotError as exc:
        raise CompilerBlocked(exc.reason_codes) from exc
    record_v1 = base["instantiation_record"]
    generated = record_v1["audit"]["generated_at"]
    input_bindings = {
        "job_id": base["job_id"],
        "binary_sha256": base["contract"]["binary_sha256"],
        "input_request_fingerprint": base["input_request_fingerprint"],
        "user_intent_sha256": base["user_intent_sha256"],
        "deterministic_facts_sha256": base["deterministic_facts_sha256"],
        "policy_id": record_v1["policy"]["policy_id"],
        "policy_version": record_v1["policy"]["policy_version"],
        "policy_sha256": record_v1["policy"]["policy_sha256"],
        "approval_record_sha256": record_v1["policy"]["approval_record_sha256"],
        "parameter_schema_sha256": record_v1["input_hashes"]["parameter_schema_sha256"],
        "case_templates_sha256": record_v1["input_hashes"]["case_templates_sha256"],
    }
    output_bindings = {
        "contract_sha256": base["contract_sha256"],
        "case_set_v3_sha256": base["case_set_v3_sha256"],
        "execution_case_set_sha256": base["execution_case_set_sha256"],
    }
    try:
        manifest = build_compiler_manifest(
            snapshot,
            input_bindings=input_bindings,
            output_bindings=output_bindings,
            generated_at=generated,
        )
    except RuntimeSnapshotError as exc:
        raise CompilerBlocked(exc.reason_codes) from exc
    compiler_identity = _compiler_identity_from_snapshot(snapshot)
    record = {
        "schema_version": RECORD_V2_SCHEMA,
        "instantiation_record_id": "cir2_0000000000000000",
        "job_id": record_v1["job_id"],
        "binary_sha256": record_v1["binary_sha256"],
        "input_request_fingerprint": record_v1["input_request_fingerprint"],
        "user_intent_sha256": record_v1["user_intent_sha256"],
        "deterministic_facts": copy.deepcopy(record_v1["deterministic_facts"]),
        "policy": copy.deepcopy(record_v1["policy"]),
        "ai_suggestions": copy.deepcopy(record_v1["ai_suggestions"]),
        "template_selection": copy.deepcopy(record_v1["template_selection"]),
        "parameters": copy.deepcopy(record_v1["parameters"]),
        "compiler": compiler_identity,
        "runtime_snapshot": runtime_snapshot_reference(snapshot),
        "compiler_manifest": compiler_manifest_reference(manifest),
        "contract_sha256": record_v1["contract_sha256"],
        "case_set_v3_sha256": record_v1["case_set_v3_sha256"],
        "execution_case_set_sha256": record_v1["execution_case_set_sha256"],
        "oracle_profile": copy.deepcopy(record_v1["oracle_profile"]),
        "validation_state": copy.deepcopy(record_v1["validation_state"]),
        "audit": copy.deepcopy(record_v1["audit"]),
        "input_hashes": copy.deepcopy(record_v1["input_hashes"]),
        "output_hashes": copy.deepcopy(record_v1["output_hashes"]),
    }
    record["instantiation_record_id"] = derive_instantiation_record_v2_id(record)
    output = {
        "status": "auto_freeze_ready",
        "reason_codes": [],
        "job_id": base["job_id"],
        "binary_sha256": base["contract"]["binary_sha256"],
        "contract": base["contract"],
        "contract_bytes": base["contract_bytes"],
        "contract_sha256": base["contract_sha256"],
        "case_set_v3": base["case_set_v3"],
        "case_set_v3_sha256": base["case_set_v3_sha256"],
        "execution_case_set_sha256": base["execution_case_set_sha256"],
        "execution_cases": base["execution_cases"],
        "raw_case_files": base["raw_case_files"],
        "runtime_snapshot": snapshot,
        "runtime_snapshot_id": snapshot["snapshot_id"],
        "runtime_snapshot_sha256": snapshot["snapshot_sha256"],
        "compiler_manifest": manifest,
        "compiler_manifest_id": manifest["manifest_id"],
        "compiler_manifest_sha256": manifest["manifest_sha256"],
        "instantiation_record": record,
        "instantiation_record_sha256": instantiation_record_v2_sha256(record),
        "deterministic_facts_sha256": base["deterministic_facts_sha256"],
        "deterministic_facts": copy.deepcopy(record_v1["deterministic_facts"]),
        "input_hashes": copy.deepcopy(record_v1["input_hashes"]),
        "user_intent_sha256": base["user_intent_sha256"],
        "input_request_fingerprint": base["input_request_fingerprint"],
        "policy_pack": base["policy_pack"],
        "approval_record": base["approval_record"],
        "facts": base["facts"],
        "user_intent": base["user_intent"],
        "oracle_precheck_required": True,
    }
    snapshot_errors = _validate_compiler_runtime_snapshot(snapshot)
    if snapshot_errors:
        raise CompilerBlocked(["runtime_snapshot_invalid"] + snapshot_errors)
    manifest_errors = _validate_compiler_manifest(manifest, snapshot, output)
    if manifest_errors:
        raise CompilerBlocked(["compiler_manifest_invalid"] + manifest_errors)
    record_errors = _validate_instantiation_record_v2(record, output)
    if record_errors:
        raise CompilerBlocked(["instantiation_record_invalid"] + record_errors)
    return output


def build_contract_freeze_v3(
    instantiation_outputs: dict[str, Any],
    oracle_precheck: dict[str, Any] | None,
    *,
    frozen_at: str | None = None,
    trust_context: Any = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Authoritative snapshot-bound freeze builder (RepairContractFreezeV3 only).

    Rejects legacy V1 instantiation records, snapshot-less outputs, environment drift,
    manifest/record/snapshot mismatches and invalid Oracle prechecks fail-closed.
    """
    output = instantiation_outputs
    if not isinstance(output, dict):
        raise CompilerBlocked(["authoritative_outputs_invalid"])
    record = output.get("instantiation_record")
    if not isinstance(record, dict):
        raise CompilerBlocked(["instantiation_record_missing"])
    record_version = record.get("schema_version")
    if record_version == RECORD_V1_SCHEMA:
        raise CompilerBlocked(
            ["authoritative_instantiation_record_v2_required", "legacy_v1_record_rejected"]
        )
    if record_version != RECORD_V2_SCHEMA:
        raise CompilerBlocked(["authoritative_instantiation_record_v2_required"])
    if not isinstance(output.get("runtime_snapshot"), dict):
        raise CompilerBlocked(["runtime_snapshot_missing"])
    if not isinstance(output.get("compiler_manifest"), dict):
        raise CompilerBlocked(["compiler_manifest_missing"])
    required_fields = (
        "contract",
        "contract_bytes",
        "contract_sha256",
        "case_set_v3_sha256",
        "execution_case_set_sha256",
        "user_intent_sha256",
        "deterministic_facts_sha256",
        "input_request_fingerprint",
        "policy_pack",
        "approval_record",
        "job_id",
    )
    missing = [field for field in required_fields if field not in output]
    if missing:
        raise CompilerBlocked(
            ["authoritative_outputs_incomplete"]
            + ["missing_output_field:" + field for field in missing]
        )
    contract = output.get("contract")
    if (
        not isinstance(contract, dict)
        or not isinstance(contract.get("contract_id"), str)
        or not isinstance(contract.get("binary_sha256"), str)
    ):
        raise CompilerBlocked(["authoritative_outputs_invalid", "output_contract_invalid"])
    precheck_errors, _precheck = _validate_oracle_precheck(
        oracle_precheck,
        binary_sha256=output["contract"]["binary_sha256"],
        contract_sha256=output["contract_sha256"],
        execution_case_set_sha256_value=output["execution_case_set_sha256"],
    )
    if precheck_errors:
        raise CompilerBlocked(precheck_errors)
    snapshot = output["runtime_snapshot"]
    manifest = output["compiler_manifest"]
    snapshot_errors = _validate_compiler_runtime_snapshot(snapshot)
    if snapshot_errors:
        raise CompilerBlocked(["runtime_snapshot_invalid"] + snapshot_errors)
    manifest_errors = _validate_compiler_manifest(manifest, snapshot, output)
    if manifest_errors:
        raise CompilerBlocked(["compiler_manifest_invalid"] + manifest_errors)
    record_errors = _validate_instantiation_record_v2(record, output)
    if record_errors:
        raise CompilerBlocked(["instantiation_record_invalid"] + record_errors)
    frozen = frozen_at or "2026-12-21T00:00:00Z"
    try:
        datetime.fromisoformat(frozen.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CompilerBlocked(["frozen_at_invalid"]) from exc
    policy = output["policy_pack"]
    approval = output["approval_record"]
    compiler_identity = _compiler_identity_from_snapshot(snapshot)
    freeze = {
        "schema_version": FREEZE_V3_SCHEMA,
        "authorization_mode": "policy_authorized_auto",
        "contract_sha256": output["contract_sha256"],
        "contract_id": output["contract"]["contract_id"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
        "oracle_profile": dict(_ORACLE_EXIT_REF),
        "runtime_snapshot": runtime_snapshot_reference(snapshot),
        "compiler_manifest": compiler_manifest_reference(manifest),
        "compiler": compiler_identity,
        "requirements_binding": {
            "user_intent_sha256": output["user_intent_sha256"],
            "deterministic_facts_sha256": output["deterministic_facts_sha256"],
        },
        "policy_authorization": {
            "policy_id": policy["policy_id"],
            "policy_version": policy["policy_version"],
            "policy_sha256": policy_pack_sha256(policy),
            "approval_record_sha256": policy_approval_record_sha256(approval),
            "instantiation_record_schema_version": RECORD_V2_SCHEMA,
            "instantiation_record_sha256": instantiation_record_v2_sha256(record),
        },
        "freeze": {
            "frozen_by": "system:contract-compiler",
            "frozen_at": frozen,
            "approval_kind": "policy_authorized_auto",
            "compiler_version": compiler_identity["version"],
        },
        "lifecycle_state": "frozen",
        "invalidated": None,
        "supersedes_freeze_sha256": None,
        "policy_version_tag": FREEZE_V3_VERSION_TAG,
    }
    artifacts = {
        **output,
        "contract_bytes": output["contract_bytes"],
        "instantiation_record": record,
        "runtime_snapshot": snapshot,
        "compiler_manifest": manifest,
        "oracle_profile": _ORACLE_EXIT_PROFILE,
        "job_id": output["job_id"],
        "input_request_fingerprint": output["input_request_fingerprint"],
        "user_intent_sha256": output["user_intent_sha256"],
        "deterministic_facts": record["deterministic_facts"],
        "binary_sha256": output["contract"]["binary_sha256"],
        "case_set_v3_sha256": output["case_set_v3_sha256"],
        "execution_case_set_sha256": output["execution_case_set_sha256"],
    }
    errors = _validate_contract_freeze_v3(freeze, artifacts, trust_context, now)
    if errors:
        raise CompilerBlocked(["freeze_invalid"] + errors)
    return freeze


def validate_compiler_runtime_snapshot(snapshot: Any) -> list[str]:
    """Authoritative CompilerRuntimeSnapshotV1 validation (see compiler_runtime)."""
    return _validate_compiler_runtime_snapshot(snapshot)


def validate_compiler_manifest(
    manifest: Any, runtime_snapshot: Any, artifacts: Any = None
) -> list[str]:
    """Authoritative CompilerManifestV1 validation (see compiler_runtime)."""
    return _validate_compiler_manifest(manifest, runtime_snapshot, artifacts)


def validate_instantiation_record_v2(
    record: Any,
    artifacts: Any = None,
    *,
    runtime_snapshot: Any = None,
    compiler_manifest: Any = None,
) -> list[str]:
    """Authoritative ContractInstantiationRecordV2 validation; legacy V1 is rejected."""
    return _validate_instantiation_record_v2(
        record,
        artifacts,
        runtime_snapshot=runtime_snapshot,
        compiler_manifest=compiler_manifest,
    )


def validate_contract_freeze_v3(
    freeze: Any,
    all_bound_artifacts: Any,
    trust_context: Any = None,
    now: str | None = None,
    *,
    runtime_snapshot: Any = None,
    compiler_manifest: Any = None,
) -> list[str]:
    """Authoritative RepairContractFreezeV3 validation; legacy V2 is rejected."""
    return _validate_contract_freeze_v3(
        freeze,
        all_bound_artifacts,
        trust_context,
        now,
        runtime_snapshot=runtime_snapshot,
        compiler_manifest=compiler_manifest,
    )


def validate_replay_environment(runtime_snapshot: Any) -> list[str]:
    """Replay environment gate (see compiler_runtime); non-empty means reject, never PASS."""
    return _validate_replay_environment(runtime_snapshot)
