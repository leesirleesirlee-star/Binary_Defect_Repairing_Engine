"""Reference semantic validation for WS2b-0 schemas (tests/contract reference).

JSON Schema cannot express cross-field equality. These functions are the
machine-checked reference for the normative semantic rules in ADR-0013
sections 2.2 and 2.3; WS2b-1/2/3 runtime services MUST enforce equivalent
checks (and the same negative tests apply).

Scope limit: this module validates structure, cross-field equality and
content-addressed path form only. It deliberately does NOT read files. WS2b-3
MUST re-read every referenced artifact (binary, contract, strategy, case raw
artifacts, stdin) from disk, enforce root containment/regular-file checks,
file size and SHA-256 equality, schema-validate the loaded contract/strategy
and compare contract_id/defect_class/bindings before calling engine,
compliance or guest; any failure is fail-closed (no execution,
verdict_reason_codes includes input_integrity_failed).
"""

from __future__ import annotations

import hashlib
import json

SHA_PREFIX = "var/artifacts/sha256/"


def canonical_json(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_case(case: dict) -> dict:
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": list(case["input"]["argv"]),
            "stdin_artifact_ref": case["input"]["stdin_artifact_ref"],
            "stdin_sha256": case["input"]["stdin_sha256"],
            "env": dict(case["input"]["env"]),
        },
        "expectation": {"exit_code": case["expectation"]["exit_code"]},
    }


def case_canonical_sha(case: dict) -> str:
    return sha_text("RepairCaseCanonicalV1\n" + canonical_json(canonical_case(case)))


def case_set_sha(cases: list[dict]) -> str:
    ordered = sorted((canonical_case(c) for c in cases), key=lambda x: x["case_id"])
    return sha_text(
        "RepairCaseSetV1\n"
        + canonical_json({"schema_version": "RepairCaseSetV1", "cases": ordered})
    )


def context_sha(context: dict) -> str:
    return sha_text("S1InputContextV1\n" + canonical_json(context))


def _check_content_ref(ref: object, sha: object, label: str, errors: list[str]) -> None:
    if not isinstance(ref, str) or not isinstance(sha, str) or ref != SHA_PREFIX + sha:
        errors.append(f"{label}: artifact_ref must be var/artifacts/sha256/<sha>")


def validate_input_context_semantics(context: dict) -> list[str]:
    errors: list[str] = []
    try:
        binary = context["binary"]
        cases = context["cases"]
        contract = context["contract"]
        provenance = context["provenance"]
        strategy = context["strategy"]
        bsha = binary["sha256"]
        csha = cases["case_set_sha256"]
        ksha = contract["sha256"]
        if contract["binary_sha256"] != bsha:
            errors.append("contract.binary_sha256 != binary.sha256")
        if contract["case_set_sha256"] != csha:
            errors.append("contract.case_set_sha256 != cases.case_set_sha256")
        if provenance["binary_sha256"] != bsha:
            errors.append("provenance.binary_sha256 != binary.sha256")
        if provenance["case_set_sha256"] != csha:
            errors.append("provenance.case_set_sha256 != cases.case_set_sha256")
        if provenance["contract_sha256"] != ksha:
            errors.append("provenance.contract_sha256 != contract.sha256")
        if strategy is None:
            if provenance["strategy_sha256"] is not None:
                errors.append("provenance.strategy_sha256 set while strategy is null")
        else:
            if provenance["strategy_sha256"] != strategy["sha256"]:
                errors.append("provenance.strategy_sha256 != strategy.sha256")
            _check_content_ref(strategy["artifact_ref"], strategy["sha256"], "strategy", errors)
        _check_content_ref(binary["artifact_ref"], bsha, "binary", errors)
        _check_content_ref(contract["artifact_ref"], ksha, "contract", errors)
        records = cases["records"]
        ids = []
        for record in records:
            ids.append(record["case_id"])
            raw = record["raw_artifact"]
            _check_content_ref(
                raw["artifact_ref"], raw["sha256"], f"case {record['case_id']}", errors
            )
            if case_canonical_sha(record) != record["canonical_sha256"]:
                errors.append(f"case {record['case_id']}: canonical_sha256 mismatch")
            inp = record["input"]
            stdin_size = inp.get("stdin_size")
            if inp["stdin_artifact_ref"] is None:
                if inp["stdin_sha256"] is not None or stdin_size is not None:
                    errors.append(f"case {record['case_id']}: stdin hash/size without ref")
            else:
                _check_content_ref(
                    inp["stdin_artifact_ref"],
                    inp["stdin_sha256"],
                    f"case {record['case_id']} stdin",
                    errors,
                )
                if (
                    not isinstance(stdin_size, int)
                    or isinstance(stdin_size, bool)
                    or stdin_size < 0
                ):
                    errors.append(f"case {record['case_id']}: stdin_size missing/invalid")
        if sorted(ids) != sorted(cases["valid_case_ids"]):
            errors.append("cases.valid_case_ids != record case_ids")
        if len(set(ids)) != len(ids):
            errors.append("cases.records duplicate case_id")
        if case_set_sha(records) != csha:
            errors.append("cases.case_set_sha256 != canonical case_set_sha(records)")
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"context semantic check failed: {exc}")
    return errors


ENGINE_FAILURE_REASONS = frozenset(
    {"strategy_failed", "strategy_unsupported", "candidate_generation_failed"}
)


def validate_execution_result_semantics(
    result: dict,
    context: dict | None = None,
) -> list[str]:
    errors: list[str] = []
    try:
        bindings = result["bindings"]
        execution = result["execution"]
        proofs = result["proofs"]
        claim = result["claim_status"]
        raw_reasons = result["verdict_reason_codes"]
        reasons = set(raw_reasons)
        if len(raw_reasons) != len(reasons):
            errors.append("verdict_reason_codes must not contain duplicates")
        b_status = proofs["behaviour"]["status"]
        c_status = proofs["compliance"]["status"]
        if b_status == "passed" and bindings["behaviour_proof_sha256"] is None:
            errors.append("behaviour passed requires bindings.behaviour_proof_sha256")
        if c_status == "passed" and bindings["compliance_record_sha256"] is None:
            errors.append("compliance passed requires bindings.compliance_record_sha256")
        if execution["status"] == "not_started":
            if claim != "not_run":
                errors.append("execution not_started requires claim_status=not_run")
            if any(
                bindings[k] is not None
                for k in (
                    "candidate_sha256",
                    "edit_manifest_sha256",
                    "compliance_record_sha256",
                    "behaviour_proof_sha256",
                )
            ):
                errors.append("not_started has candidate/proof bindings")
            if b_status != "not_run" or c_status != "not_run":
                errors.append("not_started requires both proofs not_run")
        if "input_integrity_failed" in reasons:
            if claim != "unverified":
                errors.append("input_integrity_failed requires claim_status=unverified")
            if execution["status"] != "failed":
                errors.append("input_integrity_failed requires execution status=failed")
            if b_status != "not_run" or c_status != "not_run":
                errors.append("input_integrity_failed requires both proofs not_run")
            for key in (
                "candidate_sha256",
                "edit_manifest_sha256",
                "compliance_record_sha256",
                "behaviour_proof_sha256",
            ):
                if bindings[key] is not None:
                    errors.append(f"input_integrity_failed requires bindings.{key}=null")
            if reasons != {"input_integrity_failed"}:
                errors.append("input_integrity_failed must be the only verdict reason code")
        engine_reasons = reasons & ENGINE_FAILURE_REASONS
        if engine_reasons:
            if len(engine_reasons) != 1:
                errors.append("engine failure must carry exactly one engine failure reason")
            if reasons != engine_reasons:
                extra = sorted(reasons - engine_reasons)
                errors.append(
                    "engine failure verdict_reason_codes must contain only its single "
                    f"engine failure reason (extra: {extra})"
                )
            if claim != "unverified":
                errors.append("engine failure requires claim_status=unverified")
            if execution["status"] != "failed":
                errors.append("engine failure requires execution status=failed")
            if b_status != "not_run" or c_status != "not_run":
                errors.append("engine failure requires both proofs not_run")
            for key in (
                "candidate_sha256",
                "edit_manifest_sha256",
                "compliance_record_sha256",
                "behaviour_proof_sha256",
            ):
                if bindings[key] is not None:
                    errors.append(f"engine failure requires bindings.{key}=null")
            if bindings["strategy_sha256"] is None:
                errors.append("engine failure requires bindings.strategy_sha256")
        if claim == "verified":
            if execution["status"] != "completed":
                errors.append("verified requires execution completed")
            if b_status != "passed" or c_status != "passed":
                errors.append("verified requires both proofs passed")
            for key in (
                "strategy_sha256",
                "candidate_sha256",
                "edit_manifest_sha256",
                "compliance_record_sha256",
                "behaviour_proof_sha256",
            ):
                if bindings[key] is None:
                    errors.append(f"verified requires bindings.{key}")
            if "both_proofs_passed" not in reasons:
                errors.append("verified requires reason both_proofs_passed")
            if reasons & {
                "behaviour_missing",
                "behaviour_failed",
                "compliance_missing",
                "compliance_unsupported",
                "compliance_failed",
                "not_executed",
            }:
                errors.append("verified has unresolved failure reason codes")
        elif claim == "not_run":
            if execution["status"] != "not_started":
                errors.append("not_run requires execution not_started")
            if any(
                bindings[k] is not None
                for k in (
                    "candidate_sha256",
                    "edit_manifest_sha256",
                    "compliance_record_sha256",
                    "behaviour_proof_sha256",
                )
            ):
                errors.append("not_run has candidate/proof bindings")
            if b_status != "not_run" or c_status != "not_run":
                errors.append("not_run requires both proofs not_run")
            if "not_executed" not in reasons:
                errors.append("not_run requires reason not_executed")
        elif claim == "unverified":
            if execution["status"] == "completed" and b_status == "passed" and c_status == "passed":
                errors.append("unverified cannot have completed + both proofs passed")
            gap_reasons = {
                "behaviour_missing",
                "behaviour_failed",
                "compliance_missing",
                "compliance_unsupported",
                "compliance_failed",
                "input_integrity_failed",
            } | set(ENGINE_FAILURE_REASONS)
            if not (reasons & gap_reasons):
                errors.append("unverified requires at least one missing/failed proof reason")
            if "both_proofs_passed" in reasons:
                errors.append("unverified cannot carry both_proofs_passed")
        else:
            errors.append(f"unknown claim_status {claim!r}")
        if context is not None:
            if result["job_id"] != context["job_id"]:
                errors.append("job_id != context.job_id")
            if result["intake_mode"] != context["intake_mode"]:
                errors.append("intake_mode != context.intake_mode")
            if result["input_context_sha256"] != context_sha(context):
                errors.append("input_context_sha256 != S1InputContextV1 hash")
            if bindings["binary_sha256"] != context["binary"]["sha256"]:
                errors.append("bindings.binary_sha256 != context binary")
            if bindings["case_set_sha256"] != context["cases"]["case_set_sha256"]:
                errors.append("bindings.case_set_sha256 != context case_set")
            if bindings["contract_sha256"] != context["contract"]["sha256"]:
                errors.append("bindings.contract_sha256 != context contract")
            strategy_sha = (context["strategy"] or {}).get("sha256")
            if bindings["strategy_sha256"] != strategy_sha:
                errors.append("bindings.strategy_sha256 != context strategy")
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"result semantic check failed: {exc}")
    return errors


def validate_repair_contract_semantics(contract: dict) -> list[str]:
    errors: list[str] = []
    try:
        edits = contract["allowed_edits"]
        if edits["min_edits"] > edits["max_edits"]:
            errors.append("allowed_edits.min_edits > max_edits")
        perms = contract["repair_policy"]["segment_permissions"]
        for key in (
            "forbid_wx",
            "forbid_new_segments",
            "forbid_new_imports",
            "forbid_text_relocation",
        ):
            if perms.get(key) is not True:
                errors.append(f"segment_permissions.{key} must be true")
    except (KeyError, TypeError, ValueError) as exc:
        errors.append(f"contract semantic check failed: {exc}")
    return errors
