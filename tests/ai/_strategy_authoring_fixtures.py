"""Synthetic fixture-free builder for Strategy Authoring tests (issue #278).

Builds one unregistered in-envelope ELF64 image, a content-addressed root,
a frozen RepairContractV1, a validated valid/invalid CaseSet, a RepairJobV1,
bounded analysis facts and capability facts. No fixture id, fixture directory,
build source or benchmark tool is used.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

CAS_PREFIX = "var/artifacts/sha256/"
JOB_ID = "tsk_0123456789abcdef"
SITE_ADDRESS = "0x401234"
SITE_VADDR = 0x401234
SITE_HEX = "8b0f"  # mov ecx, dword ptr [rdi] -- a novel non-call site
FUNCTION = "compute_value"
DEFECT_CLASS = "custom-value-guard"
EXPECTED_REJECT_STDERR = "CUSTOM-REJECT-DIAGNOSTIC-9f3a\n"
VALID_EXIT = 0
INVALID_EXIT = 1


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _domain_sha(prefix: str, value: Any) -> str:
    return sha256_bytes((prefix + "\n" + _canonical_json(value)).encode("utf-8"))


def synthetic_in_envelope_elf() -> bytes:
    """Return a structurally valid ELF64 little-endian ET_EXEC x86-64 image."""
    image = bytearray(0x3100)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0x401000,  # e_entry
        0x40,  # e_phoff
        0,  # e_shoff (stripped, no section headers)
        0,
        64,
        56,
        3,
        0,
        0,
        0,
    )
    image[0:64] = header
    phdrs = [
        (1, 5, 0x1000, 0x401000, 0x1000, 0x1000, 0x1000),  # PT_LOAD R-X
        (1, 4, 0x2000, 0x402000, 0x100, 0x100, 0x1000),  # PT_LOAD R--
        (1, 6, 0x3000, 0x403000, 0x100, 0x100, 0x1000),  # PT_LOAD RW-
    ]
    for index, values in enumerate(phdrs):
        p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align = values
        packed = struct.pack(
            "<IIQQQQQQ",
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_vaddr,
            p_filesz,
            p_memsz,
            p_align,
        )
        image[0x40 + index * 56 : 0x40 + (index + 1) * 56] = packed
    site_offset = 0x1000 + (SITE_VADDR - 0x401000)
    instruction = bytes.fromhex(SITE_HEX)
    image[site_offset : site_offset + len(instruction)] = instruction
    return bytes(image)


def elf_facts() -> dict[str, Any]:
    return {
        "recognized": True,
        "class": "ELF64",
        "endianness": "little",
        "machine": "EM_X86_64",
        "type": "ET_EXEC",
        "os_abi": "System V",
        "header_valid": True,
        "program_headers_valid": True,
        "segments_valid": True,
        "truncated": False,
        "section_headers_present": False,
    }


def put_blob(root: Path, data: bytes) -> dict[str, Any]:
    sha = sha256_bytes(data)
    path = root / "var" / "artifacts" / "sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"artifact_ref": CAS_PREFIX + sha, "size": len(data), "sha256": sha}


def _canonical_case(case: dict[str, Any]) -> dict[str, Any]:
    source = case["input"]
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": list(source["argv"]),
            "stdin_artifact_ref": source["stdin_artifact_ref"],
            "stdin_sha256": source["stdin_sha256"],
            "env": dict(source["env"]),
        },
        "expectation": {"exit_code": case["expectation"]["exit_code"]},
    }


def _case_canonical_sha(case: dict[str, Any]) -> str:
    return _domain_sha("RepairCaseCanonicalV1", _canonical_case(case))


def _case_set_sha(records: list[dict[str, Any]]) -> str:
    ordered = sorted(
        (_canonical_case(record) for record in records), key=lambda item: item["case_id"]
    )
    return _domain_sha("RepairCaseSetV1", {"schema_version": "RepairCaseSetV1", "cases": ordered})


def _case_bundle_sha(records: list[dict[str, Any]]) -> str:
    items = []
    for record in records:
        raw = record["raw_artifact"]
        items.append(
            {
                "case_id": record["case_id"],
                "kind": record["kind"],
                "validation_status": record["validation_status"],
                "reason_code": record.get("reason_code"),
                "raw_artifact": {
                    "artifact_ref": raw["artifact_ref"],
                    "size": raw["size"],
                    "sha256": raw["sha256"],
                },
                "raw_sha256": record["raw_sha256"],
                "canonical_sha256": record["canonical_sha256"],
            }
        )
    items.sort(
        key=lambda item: (
            item["case_id"],
            item["raw_sha256"] or "",
            item["canonical_sha256"] or "",
        )
    )
    return _domain_sha(
        "RepairCaseBundleV1", {"schema_version": "RepairCaseBundleV1", "cases": items}
    )


def _evidence_bundle_sha(records: list[dict[str, Any]]) -> str:
    items = [
        {
            "evidence_id": item["evidence_id"],
            "kind": item["kind"],
            "artifact_ref": item["artifact_ref"],
            "size": item["size"],
            "sha256": item["sha256"],
        }
        for item in records
    ]
    items.sort(
        key=lambda item: (
            str(item["evidence_id"] or ""),
            str(item["sha256"] or ""),
            str(item["artifact_ref"] or ""),
        )
    )
    return _domain_sha(
        "RepairEvidenceBundleV1", {"schema_version": "RepairEvidenceBundleV1", "evidence": items}
    )


def _request_fingerprint(job: dict[str, Any]) -> str:
    request = job["request"]
    provenance = job["provenance"]
    payload = {
        "binary_sha256": job["binary"]["sha256"],
        "case_bundle_sha256": job["cases"]["case_bundle_sha256"],
        "evidence_bundle_sha256": provenance["evidence_bundle_sha256"],
        "contract_sha256": provenance["contract_sha256"],
        "repair_backend": request["repair_backend"],
        "execution_backend": request["execution_backend"],
        "backend_params": dict(request.get("backend_params") or {}),
        "admission_policy_version": provenance["admission_policy_version"],
    }
    return _domain_sha("RepairJobRequestV1", payload)


def contract_document(binary_sha256: str, case_set_sha256: str) -> dict[str, Any]:
    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": DEFECT_CLASS,
        "binary_sha256": binary_sha256,
        "case_set_sha256": case_set_sha256,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 96, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 128},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path preserves the original value and exit status",
            "invalid_behavior": "invalid path follows the declared reject plan",
            "expected_valid_exit_code": VALID_EXIT,
            "expected_invalid_exit_code": INVALID_EXIT,
            "expected_invalid_stderr": EXPECTED_REJECT_STDERR,
        },
        "site_binding": {
            "address": SITE_ADDRESS,
            "instruction_hex": SITE_HEX,
            "target": "load_site",
            "function": FUNCTION,
            "source": "analysis_fact",
            "evidence": ["synthetic ELF analysis fact"],
            "operand_map": {"value": "ecx", "source_ptr": "rdi"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "synthetic authoring test contract",
        },
    }


def default_analysis_facts(job: dict[str, Any]) -> dict[str, Any]:
    contract = job.get("contract")
    contract_sha = (
        contract["sha256"]
        if isinstance(contract, dict)
        else (job["provenance"].get("contract_sha256") or "0" * 64)
    )
    return {
        "schema_version": "StrategyAuthoringAnalysisFactsV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": contract_sha,
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "analyzer_version": job["provenance"]["analyzer_version"],
        "sufficient_evidence": True,
        "binary_facts": {
            "class": "ELF64",
            "endianness": "little",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
            "os_abi": "System V",
            "entry": "0x401000",
            "segments": [
                {"vaddr": "0x401000", "filesz": 4096, "memsz": 4096, "flags": "R-X"},
                {"vaddr": "0x402000", "filesz": 256, "memsz": 256, "flags": "R--"},
                {"vaddr": "0x403000", "filesz": 256, "memsz": 256, "flags": "RW-"},
            ],
        },
        "finding": {
            "defect_class": DEFECT_CLASS,
            "cwe": "CWE-999",
            "function": FUNCTION,
            "address": SITE_ADDRESS,
            "instruction": "mov ecx, dword ptr [rdi]",
            "instruction_hex": SITE_HEX,
            "confidence": 0.9,
            "status": "confirmed_by_analysis",
            "evidence": ["site instruction bytes match the contract site binding"],
        },
        "site_window": [
            {
                "address": SITE_ADDRESS,
                "bytes": "8b 0f",
                "mnemonic": "mov",
                "op_str": "ecx, dword ptr [rdi]",
            },
            {"address": "0x401236", "bytes": "90", "mnemonic": "nop", "op_str": ""},
        ],
        "operand_map": {"value": "ecx", "source_ptr": "rdi"},
    }


def analysis_facts_digest(facts: dict[str, Any]) -> str:
    return _domain_sha("StrategyAuthoringAnalysisFactsV1", facts)


def default_capability() -> dict[str, Any]:
    return {
        "schema_version": "StrategyAuthoringCapabilityV1",
        "supported": True,
        "reason_codes": [],
        "repair_backend": "s1",
        "architecture": "x86-64",
        "format": "ELF64",
        "edit_mode": "zero_cave_bounded_patch",
        "zero_cave_available": True,
        "support_matrix_version": "synthetic-s1-support-v1",
        "allowed_reject_atoms": ["write_stream", "skip_site", "branch_error_block", "exit"],
        "allowed_predicate_ops": [
            "and",
            "or",
            "not",
            "lt",
            "le",
            "eq",
            "ne",
            "ge",
            "gt",
            "ult",
            "ule",
            "ugt",
            "uge",
        ],
        "allowed_operand_kinds": ["operand", "constant", "memory"],
        "error_block_recoverable": False,
    }


def default_budgets() -> dict[str, Any]:
    return {
        "max_attempts": 1,
        "timeout_seconds": 5.0,
        "max_prompt_tokens": 20000,
        "max_completion_tokens": 2048,
        "max_total_tokens": 22000,
        "max_response_bytes": 32768,
        "max_artifact_bytes": 65536,
    }


def default_provider() -> dict[str, str]:
    return {"name": "test-double", "requested_model": "synthetic-model-v1"}


def build_authoring_request(
    root: Path,
    *,
    contract_mutator=None,
    case_mutator=None,
    job_mutator=None,
    analysis_mutator=None,
    capability: dict[str, Any] | None = None,
    budgets: dict[str, Any] | None = None,
    provider: dict[str, str] | None = None,
    evidence_bytes: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Create CAS inputs and return (request, job, contract)."""
    binary = synthetic_in_envelope_elf()
    binary_blob = put_blob(root, binary)
    binary_sha = binary_blob["sha256"]
    records: list[dict[str, Any]] = []
    for case_id, kind, argv, exit_code in (
        ("reg-001", "valid_regression", ["--value", "7"], VALID_EXIT),
        ("poc-001", "invalid_poc", ["--value", "0"], INVALID_EXIT),
    ):
        raw_doc = {"case_id": case_id, "argv": argv, "kind": kind}
        raw_bytes = json.dumps(raw_doc, sort_keys=True).encode("utf-8")
        raw_blob = put_blob(root, raw_bytes)
        record: dict[str, Any] = {
            "case_id": case_id,
            "kind": kind,
            "validation_status": "valid",
            "reason_code": None,
            "raw_artifact": raw_blob,
            "raw_sha256": raw_blob["sha256"],
            "canonical_sha256": "",
            "input": {
                "argv": argv,
                "stdin_artifact_ref": None,
                "stdin_sha256": None,
                "env": {},
            },
            "expectation": {"exit_code": exit_code},
        }
        if case_mutator is not None:
            case_mutator(record)
        record["canonical_sha256"] = _case_canonical_sha(record)
        records.append(record)
    valid_records = [r for r in records if r["validation_status"] == "valid"]
    case_bundle = _case_bundle_sha(records)
    case_set = _case_set_sha(valid_records)
    ev_bytes = evidence_bytes if evidence_bytes is not None else b'{"note": "synthetic evidence"}'
    ev_blob = put_blob(root, ev_bytes)
    evidence_records = [
        {
            "evidence_id": "ev-001",
            "kind": "sanitizer_evidence",
            "artifact_ref": ev_blob["artifact_ref"],
            "size": ev_blob["size"],
            "sha256": ev_blob["sha256"],
        }
    ]
    evidence_bundle = _evidence_bundle_sha(evidence_records)
    contract = contract_document(binary_sha, case_set)
    if contract_mutator is not None:
        contract_mutator(contract)
    contract_bytes = (json.dumps(contract, indent=2, sort_keys=True) + "\n").encode("utf-8")
    contract_blob = put_blob(root, contract_bytes)
    job: dict[str, Any] = {
        "schema_version": "RepairJobV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": binary_blob["artifact_ref"],
            "original_name": "unregistered-demo.elf",
            "size": binary_blob["size"],
            "sha256": binary_sha,
            "elf": elf_facts(),
        },
        "cases": {
            "records": records,
            "valid_case_ids": sorted(r["case_id"] for r in valid_records),
            "invalid_case_ids": sorted(
                r["case_id"] for r in records if r["validation_status"] == "invalid"
            ),
            "case_bundle_sha256": case_bundle,
            "case_set_sha256": case_set,
        },
        "evidence": evidence_records,
        "contract": {
            "artifact_ref": contract_blob["artifact_ref"],
            "sha256": contract_blob["sha256"],
            "schema": "RepairContractV1",
            "binary_sha256": binary_sha,
            "case_set_sha256": case_set,
        },
        "request": {
            "repair_backend": "s1",
            "execution_backend": "github-linux",
            "backend_params": {},
        },
        "admission": {
            "status": "accepted",
            "reason_codes": [],
            "policy_version": "RepairJobAdmissionV1",
        },
        "execution": {"status": "not_started"},
        "proofs": {"behaviour": {"status": "not_run"}, "compliance": {"status": "not_run"}},
        "provenance": {
            "binary_sha256": binary_sha,
            "case_bundle_sha256": case_bundle,
            "evidence_bundle_sha256": evidence_bundle,
            "case_set_sha256": case_set,
            "contract_sha256": contract_blob["sha256"],
            "analyzer_version": "synthetic-analyzer-v1",
            "admission_policy_version": "RepairJobAdmissionV1",
            "request_fingerprint": "",
        },
    }
    if job_mutator is not None:
        job_mutator(job)
    job["provenance"]["request_fingerprint"] = _request_fingerprint(job)
    analysis = default_analysis_facts(job)
    if analysis_mutator is not None:
        analysis_mutator(analysis)
    request: dict[str, Any] = {
        "schema_version": "StrategyAuthoringRequestV1",
        "job": job,
        "analysis_facts": analysis,
        "analysis_facts_sha256": analysis_facts_digest(analysis),
        "capability": capability if capability is not None else default_capability(),
        "budgets": budgets if budgets is not None else default_budgets(),
        "provider": provider if provider is not None else default_provider(),
    }
    return request, job, contract


def artifact_from_prompt(call: Any, *, mutate=None) -> dict[str, Any]:
    payload = json.loads(call.user)
    contract = payload["contract"]
    capability = payload["capability"]
    analysis = payload["analysis"]
    operand_names = sorted(analysis["operand_map"])
    primary = operand_names[0]
    predicate = {
        "op": "ne",
        "lhs": {"kind": "operand", "name": primary},
        "rhs": {"kind": "constant", "value": 0},
    }
    available = capability["available_reject_atoms"]
    terminal = "exit" if "exit" in available else "skip_site"
    reject_plan: list[dict[str, Any]] = []
    if "write_stream" in available:
        reject_plan.append(
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"}
        )
    if terminal == "exit":
        reject_plan.append({"action": "exit", "code": 0})
    else:
        reject_plan.append({"action": "skip_site"})
    artifact: dict[str, Any] = {
        "schema_version": 1,
        "strategy_id": "synthetic-strategy-v1",
        "strategy_version": "1",
        "preconditions": {
            "defect_class": contract["defect_class"],
            "site_address": contract["site_binding"]["address"],
            "notes": "predicate rejects the zero value and accepts the original path",
        },
        "guard": {"site": "defect_site", "predicate_ir": predicate},
        "reject_plan": reject_plan,
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [
            {
                "name": "declared-path-invariant",
                "kind": "declared",
                "inputs": {},
                "expect": {},
            }
        ],
        "expected_invariants": [
            "the valid path keeps its original value and exit status",
            "the invalid path follows the declared reject plan",
        ],
        "provenance": {"author": "model", "model": "model-self-claim"},
    }
    if mutate is not None:
        mutate(artifact, payload)
    return artifact


def make_transport(
    *,
    calls: list[Any] | None = None,
    mutate=None,
    response_model: str | None = "provider-reported-model-v1",
    usage: dict[str, Any] | None = None,
    content_override=None,
    raw_response_override=None,
    raises: BaseException | None = None,
) -> Any:
    def transport(call: Any) -> dict[str, Any]:
        if calls is not None:
            calls.append(call)
        if raises is not None:
            raise raises
        if raw_response_override is not None:
            if callable(raw_response_override):
                return raw_response_override(call)
            return raw_response_override
        artifact = artifact_from_prompt(call, mutate=mutate)
        content = content_override if content_override is not None else json.dumps(artifact)
        response: dict[str, Any] = {
            "choices": [{"message": {"content": content}}],
            "usage": usage
            if usage is not None
            else {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        }
        if response_model is not None:
            response["model"] = response_model
        return response

    return transport
