"""Deterministic frozen S1 two-proof world builder for verify gate tests.

The fixture builds one internally consistent generic S1 case from scratch:
minimal ELF with an executable zero cave, RepairContractV1, CaseSetV2,
OracleExitV1, draft/freeze, independent OracleValidationRecordV1 recomputed from
a real original observation, a genuinely passing contract-compliance candidate
and manifest, a synthetic BehaviourProofV1 record (no guest execution) and a
GuestAttestationV1-shaped record.  No ELF is executed.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from pipeline.verify import contract_compliance as cc
from pipeline.verify import two_proof_gate as gate
from schemas import ws2b0_semantics as wsem
from schemas.lifecycle_semantics import (
    contract_draft_sha256,
    contract_freeze_sha256,
    project_case_set_to_s1_cases,
    validate_case_set_semantics,
    validate_contract_draft_semantics,
    validate_contract_freeze_semantics,
)
from schemas.oracle_semantics import (
    case_set_execution_sha256,
    case_set_sha256,
    get_normative_profile,
    not_checked_checks,
    oracle_profile_sha256,
    oracle_validation_record_sha256,
    recompute_candidate_verification,
    recompute_oracle_validation,
)
from schemas.oracle_semantics import required_checks as oracle_required_checks

ROOT = Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "schemas" / "examples"
JOB_ID = "tsk_0123456789abcdef"
REQUEST_FINGERPRINT = "7" * 64
SITE_VADDR = 0x401194
SITE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)
CAVE_VADDR = 0x401220
CAVE_OFFSET = 0x1000 + (CAVE_VADDR - 0x401000)
SITE_INSTRUCTION = "488b00"
STUB_DATA = b"REJECTED\n"
VALIDATED_AT = "2026-12-16T14:00:00Z"
FROZEN_AT = "2026-12-16T14:05:00Z"
NOW = "2026-12-16T14:10:00Z"
EXPECTED_ENVIRONMENT = {
    "image_digest": "sha256:" + "12" * 32,
    "kernel": "6.8.0-test",
    "runtime": "python3.11-runner",
    "runner_version": "test-runner@1.0.0",
}
PROOF_GUEST_RECORD_SHA = "a1" * 32
PROOF_ENVIRONMENT_SHA = "b2" * 32
PROOF_ORIGINAL_OBS_SHA = "c3" * 32
PROOF_CANDIDATE_OBS_SHA = "d4" * 32
PROOF_CASE_PLAN_SHA = "e5" * 32
PROOF_INPUT_MANIFEST_SHA = {"original": "f6" * 32, "candidate": "a7" * 32}
PROOF_RUNNER_SCRIPT_SHA = "b8" * 32
TOOLCHAIN_SHA = "c9" * 32


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _example(name: str) -> dict[str, Any]:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def _json_bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _build_elf() -> bytes:
    image = bytearray(0x2100)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x401090, 0x40, 0, 0, 64, 56, 2, 64, 0, 0
    )
    image[:64] = header
    phdr = struct.Struct("<IIQQQQQQ")
    image[0x40 : 0x40 + 56] = phdr.pack(1, 5, 0x1000, 0x401000, 0x401000, 0x1000, 0x1000, 0x1000)
    image[0x40 + 56 : 0x40 + 112] = phdr.pack(
        1, 6, 0x2000, 0x402000, 0x402000, 0x100, 0x100, 0x1000
    )
    image[SITE_OFFSET : SITE_OFFSET + 5] = bytes.fromhex(SITE_INSTRUCTION) + b"\x90" * 3
    return bytes(image)


def _jmp_to(target: int, from_addr: int) -> bytes:
    return b"\xe9" + struct.pack("<i", target - (from_addr + 5))


def build_world(root: Path) -> dict[str, Any]:
    """Build one verified-ready frozen S1 world under `root`."""
    root.mkdir(parents=True, exist_ok=True)
    original = _build_elf()
    binary_sha = _sha(original)

    profile = _example("OracleProfileV1-OracleExitV1-example.json")
    profile_sha = oracle_profile_sha256(profile)
    case_set = _example("CaseSetV2-example.json")
    case_set["binary_sha256"] = binary_sha
    assert validate_case_set_semantics(case_set, oracle_profile=profile) == []
    case_set_sha = case_set_sha256(case_set)
    exec_sha = case_set_execution_sha256(case_set, profile)
    projection = project_case_set_to_s1_cases(case_set, profile)
    assert projection["case_set_sha256"] == exec_sha

    contract = _example("RepairContractV1-example.json")
    contract["binary_sha256"] = binary_sha
    contract["case_set_sha256"] = exec_sha
    contract["site_binding"] = {
        "address": hex(SITE_VADDR),
        "instruction_hex": SITE_INSTRUCTION,
        "target": "memory_load",
        "function": "main",
        "source": "analysis_fact",
        "evidence": ["synthetic WS3 two-proof gate test fixture"],
        "operand_map": {"destination": "rax"},
    }
    contract["criteria_source"] = {
        "kind": "documented_process",
        "reference": "WS3 two-proof gate test",
    }
    contract["stated_criteria"] = {
        "valid_behavior": "valid path exits 0",
        "invalid_behavior": "invalid path exits 0 after guard",
        "expected_valid_exit_code": 0,
        "expected_invalid_exit_code": 0,
        "expected_invalid_stderr": STUB_DATA.decode("utf-8"),
    }
    contract["allowed_edits"] = {
        "mode": "bounded_patch",
        "edit_names": ["patch_site", "stub_code"],
        "min_edits": 2,
        "max_edits": 2,
    }
    contract["repair_policy"] = {
        "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
        "injection": {"target": "existing_executable_segment_tail", "max_bytes": 128},
        "segment_permissions": {
            "forbid_wx": True,
            "forbid_new_segments": True,
            "forbid_new_imports": True,
            "forbid_text_relocation": True,
        },
    }
    contract_bytes = _json_bytes(contract)
    contract_sha = _sha(contract_bytes)
    strategy_doc = {
        "schema_version": 1,
        "strategy_id": "ws3-two-proof-test",
        "strategy_version": "1",
        "preconditions": {
            "defect_class": contract["defect_class"],
            "site_address": contract["site_binding"]["address"],
            "notes": "synthetic WS3 two-proof gate fixture",
        },
        "guard": {
            "site": "defect_site",
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "rax"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "exit", "code": 0},
        ],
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
            "valid path keeps the original exit status",
            "invalid path follows the declared reject plan",
        ],
        "provenance": {
            "author": "model",
            "model": "test-fixture",
            "prompt_sha256": "0" * 64,
            "response_sha256": "1" * 64,
        },
    }
    strategy_bytes = _json_bytes(strategy_doc)
    strategy_sha = _sha(strategy_bytes)

    replay = original[SITE_OFFSET : SITE_OFFSET + 5]
    stub_code = replay + _jmp_to(SITE_VADDR + 5, CAVE_VADDR + len(replay))
    stub = stub_code + STUB_DATA
    candidate = bytearray(original)
    candidate[SITE_OFFSET : SITE_OFFSET + 5] = b"\xe9" + struct.pack(
        "<i", CAVE_VADDR - (SITE_VADDR + 5)
    )
    candidate[CAVE_OFFSET : CAVE_OFFSET + len(stub)] = stub
    candidate_bytes = bytes(candidate)
    candidate_sha = _sha(candidate_bytes)

    context = {
        "schema_version": "S1InputContextV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": gate.ARTIFACT_PREFIX + binary_sha,
            "original_name": "synthetic.elf",
            "size": len(original),
            "sha256": binary_sha,
        },
        "cases": {
            "case_set_sha256": exec_sha,
            "valid_case_ids": projection["valid_case_ids"],
            "records": projection["records"],
        },
        "contract": {
            "artifact_ref": gate.ARTIFACT_PREFIX + contract_sha,
            "size": len(contract_bytes),
            "sha256": contract_sha,
            "schema": "RepairContractV1",
            "contract_id": contract["contract_id"],
            "defect_class": contract["defect_class"],
            "binary_sha256": binary_sha,
            "case_set_sha256": exec_sha,
        },
        "strategy": {
            "artifact_ref": gate.ARTIFACT_PREFIX + strategy_sha,
            "size": len(strategy_bytes),
            "sha256": strategy_sha,
            "schema": "StrategyArtifactV1",
        },
        "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
        "provenance": {
            "job_request_fingerprint": REQUEST_FINGERPRINT,
            "binary_sha256": binary_sha,
            "case_set_sha256": exec_sha,
            "contract_sha256": contract_sha,
            "strategy_sha256": strategy_sha,
        },
    }
    assert wsem.validate_input_context_semantics(context) == []
    ctx_sha = wsem.context_sha(context)

    manifest = {
        "schema_version": 2,
        "kind": "s1-apply-record",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "strategy_id": "ws3-two-proof-test",
        "strategy_version": "1.0.0",
        "strategy_sha256": strategy_sha,
        "context_sha256": ctx_sha,
        "contract_sha256": contract_sha,
        "binary_sha256": binary_sha,
        "case_set_sha256": exec_sha,
        "site_vaddr": hex(SITE_VADDR),
        "site_instruction": SITE_INSTRUCTION,
        "site_source": "analysis_fact",
        "site_function": "main",
        "site_target": "memory_load",
        "instruction_length": 3,
        "patch_size": 5,
        "cave_vaddr": hex(CAVE_VADDR),
        "cave_path": "zero_cave",
        "stub_code_hex": stub_code.hex(),
        "stub_data_hex": STUB_DATA.hex(),
        "stub_data_len": len(STUB_DATA),
        "limits": {"max_stub_bytes": 128, "max_code_bytes": 256, "max_data_bytes": 64},
        "stub_code_len": len(stub_code),
        "stub_labels": {},
        "reject_atoms": ["write_stream", "exit"],
        "edits": [
            {
                "name": "patch_site",
                "offset": SITE_OFFSET,
                "length": 5,
                "preimage": original[SITE_OFFSET : SITE_OFFSET + 5].hex(),
                "postimage": candidate_bytes[SITE_OFFSET : SITE_OFFSET + 5].hex(),
            },
            {
                "name": "stub_code",
                "offset": CAVE_OFFSET,
                "length": len(stub),
                "preimage": "00" * len(stub),
                "postimage": stub.hex(),
            },
        ],
        "original_sha256": binary_sha,
        "candidate_sha256": candidate_sha,
        "checks": {
            "site_redirect_is_e9_to_cave": True,
            "displaced_instruction_replayed_verbatim": True,
            "no_model_bytes_outside_declared_edits": True,
        },
        "executed_on_host": False,
        "verdict": None,
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    candidate_path = root / "candidate.elf"
    manifest_path = root / "strategy-manifest.json"
    candidate_path.write_bytes(candidate_bytes)
    manifest_path.write_bytes(manifest_bytes)
    cas_root = root / "cas"
    store = cas_root / "var" / "artifacts" / "sha256"
    store.mkdir(parents=True, exist_ok=True)
    (store / binary_sha).write_bytes(original)
    (store / contract_sha).write_bytes(contract_bytes)
    (store / strategy_sha).write_bytes(strategy_bytes)
    compliance_record = cc.check_candidate(
        context=context,
        candidate_path=candidate_path,
        manifest_path=manifest_path,
        artifact_root=cas_root,
    )
    assert compliance_record["status"] == "passed", compliance_record.get("failed")
    compliance_bytes = (
        json.dumps(compliance_record, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    original_observation = _example("OracleObservationV1-original-example.json")
    original_observation["binary_sha256"] = binary_sha
    original_observation["case_set_sha256"] = case_set_sha
    original_observation["oracle_profile_sha256"] = profile_sha
    candidate_observation = _example("OracleObservationV1-candidate-example.json")
    candidate_observation["binary_sha256"] = candidate_sha
    candidate_observation["case_set_sha256"] = case_set_sha
    candidate_observation["oracle_profile_sha256"] = profile_sha

    draft = _example("RepairContractDraftV1-example.json")
    draft["binary_sha256"] = binary_sha
    draft["case_set_sha256"] = case_set_sha
    assert validate_contract_draft_semantics(draft) == []
    draft_sha = contract_draft_sha256(draft)
    freeze = _example("RepairContractFreezeV1-example.json")
    freeze["contract_sha256"] = contract_sha
    freeze["binary_sha256"] = binary_sha
    freeze["case_set_sha256"] = case_set_sha
    freeze["execution_case_set_sha256"] = exec_sha
    freeze["requirements"]["draft_sha256"] = draft_sha
    freeze["oracle_profile"]["profile_sha256"] = profile_sha
    assert (
        validate_contract_freeze_semantics(
            freeze,
            contract_artifact_bytes=contract_bytes,
            contract=contract,
            draft=draft,
            case_set=case_set,
            oracle_profile=profile,
        )
        == []
    )
    freeze_sha = contract_freeze_sha256(freeze)
    record = recompute_oracle_validation(
        profile,
        contract,
        case_set,
        original_observation,
        contract_sha256=contract_sha,
        contract_freeze_sha256=freeze_sha,
        job_request_fingerprint=REQUEST_FINGERPRINT,
        verifier_id="verifier:m3-two-proof-gate",
        verifier_version=gate.GATE_ID,
        validated_at=VALIDATED_AT,
    )
    assert record["status"] == "valid", record.get("reason_codes")
    candidate_eval = recompute_candidate_verification(
        profile,
        contract,
        case_set,
        original_observation,
        candidate_observation,
        record,
        candidate_sha256=candidate_sha,
    )
    assert candidate_eval["status"] == "passed", candidate_eval.get("reason_codes")

    frozen_context = {
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "artifact_kind": "binary_repair",
        "request_fingerprint": REQUEST_FINGERPRINT,
        "contract": contract,
        "contract_bytes": contract_bytes,
        "contract_freeze": freeze,
        "requirements_draft": draft,
        "case_set": case_set,
        "oracle_profile": profile,
        "oracle_validation_record": record,
        "original_observation": original_observation,
        "candidate_observation": candidate_observation,
        "binary_bytes": original,
        "strategy_bytes": strategy_bytes,
        "toolchain_sha256": TOOLCHAIN_SHA,
        "frozen_at": FROZEN_AT,
        "analysis_facts_sha256": None,
        "model_prompt_provenance_sha256": None,
        "capability_profile": None,
        "input_evidence_bundle_sha256": None,
        "expected_guest_environment": dict(EXPECTED_ENVIRONMENT),
        "validated_at": VALIDATED_AT,
        "job_status": "completed",
        "lifecycle_state": "completed",
        "artifact_root": cas_root,
    }
    return {
        "root": root,
        "context": context,
        "frozen_context": frozen_context,
        "context_sha": ctx_sha,
        "binary_sha": binary_sha,
        "contract_sha": contract_sha,
        "strategy_sha": strategy_sha,
        "execution_case_set_sha": exec_sha,
        "case_set_sha": case_set_sha,
        "candidate_sha": candidate_sha,
        "manifest_sha": _sha(manifest_bytes),
        "candidate_path": candidate_path,
        "manifest_path": manifest_path,
        "candidate_bytes": candidate_bytes,
        "manifest_bytes": manifest_bytes,
        "original": original,
        "contract_bytes": contract_bytes,
        "compliance_record": compliance_record,
        "compliance_bytes": compliance_bytes,
        "oracle_validation_record": record,
        "oracle_validation_record_sha": oracle_validation_record_sha256(record),
        "case_set": case_set,
        "contract": contract,
        "profile": profile,
        "cas_root": cas_root,
        "case_ids": [record_item["case_id"] for record_item in context["cases"]["records"]],
    }


def refresh_compliance(
    world: dict[str, Any],
    *,
    candidate_bytes: bytes | None = None,
    manifest_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Re-run the independent compliance checker and persist new bytes/path."""
    root = world["root"]
    cand = candidate_bytes if candidate_bytes is not None else world["candidate_bytes"]
    man = manifest_bytes if manifest_bytes is not None else world["manifest_bytes"]
    candidate_path = root / "candidate-variant.elf"
    manifest_path = root / "manifest-variant.json"
    candidate_path.write_bytes(cand)
    manifest_path.write_bytes(man)
    record = cc.check_candidate(
        context=world["context"],
        candidate_path=candidate_path,
        manifest_path=manifest_path,
        artifact_root=world["cas_root"],
    )
    record_bytes = (json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    return {
        "candidate_path": candidate_path,
        "manifest_path": manifest_path,
        "candidate_bytes": cand,
        "manifest_bytes": man,
        "compliance_record": record,
        "compliance_bytes": record_bytes,
    }


def _oracle_scope() -> dict[str, Any]:
    normative = get_normative_profile("OracleExitV1", 1)
    return {
        "oracle_profile_id": "OracleExitV1",
        "oracle_profile_version": 1,
        "oracle_profile_sha256": oracle_profile_sha256(normative),
        "required_checks": list(oracle_required_checks(normative)),
        "not_checked": list(not_checked_checks(normative)),
    }


def _attestation_constants() -> dict[str, Any]:
    return {
        "guest_record_sha256": PROOF_GUEST_RECORD_SHA,
        "environment_sha256": PROOF_ENVIRONMENT_SHA,
        "original_observations_sha256": PROOF_ORIGINAL_OBS_SHA,
        "candidate_observations_sha256": PROOF_CANDIDATE_OBS_SHA,
        "case_plan_sha256": PROOF_CASE_PLAN_SHA,
        "input_manifest_sha256": dict(PROOF_INPUT_MANIFEST_SHA),
        "runner_script_sha256": PROOF_RUNNER_SCRIPT_SHA,
    }


def make_attestation(
    world: dict[str, Any],
    behaviour_proof: dict[str, Any] | None = None,
    *,
    created_at: str = "2026-12-16T14:05:00Z",
    expires_at: str = "2026-12-16T15:05:00Z",
    authentication: str = "valid-signature",
) -> dict[str, Any]:
    """Build a GuestAttestationV1-shaped record bound to the world's inputs."""
    constants = _attestation_constants()
    authorization_value = (
        "forged"
        if authentication != "valid-signature"
        else hashlib.sha256(
            (world["context_sha"] + world["candidate_sha"] + authentication).encode()
        ).hexdigest()
    )
    environment = {
        **EXPECTED_ENVIRONMENT,
        "process_isolation": "cgroup_v2",
        "network_disabled": True,
        "credentials_isolated": True,
        "host_mounts": False,
        "fresh_snapshot": True,
    }
    backend = {
        "backend_id": "lima-vz-test-double",
        "kind": "lima-vz-disposable-vm",
        "implementation": "guest.lima_backend.LimaGuestBackend",
        "implementation_version": "1",
        "template": "bdre-s1-template",
        "vm_type": "vz",
        "arch": "aarch64",
        "image_digest": EXPECTED_ENVIRONMENT["image_digest"],
        "kernel": EXPECTED_ENVIRONMENT["kernel"],
        "runtime": EXPECTED_ENVIRONMENT["runtime"],
        "runner_version": EXPECTED_ENVIRONMENT["runner_version"],
        "runner_script_sha256": constants["runner_script_sha256"],
        "limactl_version": "2.3.0",
    }
    return {
        "schema_version": "GuestAttestationV1",
        "attestation_level": "config_record",
        "trust_root": "test orchestrator fixture only",
        "created_at": created_at,
        "expires_at": expires_at,
        "environment": environment,
        "guest_backend": backend,
        "sessions": {
            "original": {
                "snapshot_id": "snapshot-original-1",
                "teardown": {"confirmed": True},
            },
            "candidate": {
                "snapshot_id": "snapshot-candidate-1",
                "teardown": {"confirmed": True},
            },
        },
        "bindings": {
            "job_id": world["context"]["job_id"],
            "context_sha256": world["context_sha"],
            "binary_sha256": world["binary_sha"],
            "candidate_sha256": world["candidate_sha"],
            "contract_sha256": world["contract_sha"],
            "case_set_sha256": world["execution_case_set_sha"],
            "strategy_sha256": world["strategy_sha"],
            "environment_sha256": constants["environment_sha256"],
            "guest_record_sha256": constants["guest_record_sha256"],
            "case_plan_sha256": constants["case_plan_sha256"],
            "runner_script_sha256": constants["runner_script_sha256"],
            "input_manifest_sha256": dict(constants["input_manifest_sha256"]),
            "observations_sha256": {
                "original": constants["original_observations_sha256"],
                "candidate": constants["candidate_observations_sha256"],
            },
        },
        "authentication": {
            "scheme": "test-hmac-sha256",
            "key_id": "test-orchestrator-key",
            "value": authorization_value,
        },
    }


def _critical_behaviour_checks() -> list[str]:
    return [
        "oracle_profile_scope_explicit",
        "inputs_independently_validated",
        "job_request_binding_recomputed",
        "guest_execution_completed",
        "guest_record_integrity",
        "guest_environment_attested",
        "guest_snapshots_independent",
        "guest_case_plan_recomputed",
        "guest_input_manifests_recomputed",
        "guest_attestation_structure_valid",
        "guest_attestation_hmac_valid",
        "guest_attestation_expected_environment_matches",
        "guest_attestation_freshness_valid",
        "guest_attestation_record_binding_matches",
        "guest_attestation_bindings_match_expected",
        "guest_attestation_backend_verified",
        "original_observations_integrity",
        "original_observations_structure",
        "candidate_observations_integrity",
        "candidate_observations_structure",
        "observations_cover_frozen_case_set_exactly_once",
        "observations_match_frozen_input_hashes",
        "candidate_cases_satisfy_exit_code_oracle",
    ]


def make_behaviour_proof(
    world: dict[str, Any],
    *,
    status: str = "passed",
    candidate_exit_override: dict[str, int] | None = None,
    missing_proof_checks: bool = False,
    attestation: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Construct a BehaviourProofV1 record bound to the world's frozen inputs."""
    case_ids = world["case_ids"]
    expectations = {
        rec["case_id"]: rec["expectation"]["exit_code"]
        for rec in world["context"]["cases"]["records"]
    }
    if attestation is None:
        attestation = make_attestation(world)
    attestation_sha = gate.guest_attestation_sha256(attestation)
    attestation_level = attestation["attestation_level"]
    backend_id = attestation["guest_backend"]["backend_id"]
    oracle_scope = _oracle_scope()
    critical = _critical_behaviour_checks()
    checks = []
    if not missing_proof_checks:
        for check_id in critical:
            checks.append({"id": check_id, "passed": True, "evidence": "test"})
    case_results = []
    for case_id in case_ids:
        expected_exit = expectations[case_id]
        actual_exit = (
            candidate_exit_override.get(case_id, expected_exit)
            if candidate_exit_override
            else expected_exit
        )
        passed = actual_exit == expected_exit
        if status == "passed":
            checks.extend(
                [
                    {
                        "id": f"case:{case_id}:candidate_no_timeout",
                        "passed": True,
                        "evidence": "timed_out=False",
                    },
                    {
                        "id": f"case:{case_id}:candidate_no_signal",
                        "passed": True,
                        "evidence": "signal=None",
                    },
                    {
                        "id": f"case:{case_id}:candidate_exit_code",
                        "passed": passed,
                        "evidence": f"expected={expected_exit} actual={actual_exit}",
                    },
                ]
            )
        case_results.append(
            {
                "case_id": case_id,
                "expected_exit_code": expected_exit,
                "candidate_exit_code": actual_exit,
                "candidate_signal": None,
                "candidate_timed_out": False,
                "original_exit_code": 0,
                "original_signal": None,
                "original_timed_out": False,
                "passed": passed,
            }
        )
    if status == "failed":
        for check_id in critical:
            checks.append({"id": check_id, "passed": True, "evidence": "test"})
        failing_case = case_ids[-1]
        checks = [
            item for item in checks if item["id"] != "candidate_cases_satisfy_exit_code_oracle"
        ]
        checks.append(
            {
                "id": "candidate_cases_satisfy_exit_code_oracle",
                "passed": False,
                "evidence": "cases=2",
            }
        )
        checks.append(
            {
                "id": f"case:{failing_case}:candidate_exit_code",
                "passed": False,
                "evidence": "expected=1 actual=2",
            }
        )
        checks.append(
            {
                "id": f"case:{failing_case}:candidate_no_timeout",
                "passed": True,
                "evidence": "timed_out=False",
            }
        )
        checks.append(
            {
                "id": f"case:{failing_case}:candidate_no_signal",
                "passed": True,
                "evidence": "signal=None",
            }
        )
        for item in case_results:
            if item["case_id"] == failing_case:
                item["candidate_exit_code"] = expectations[failing_case] + 1
                item["passed"] = False
    failed = [item["id"] for item in checks if not item["passed"]]
    constants = _attestation_constants()
    bindings = {
        "job_id": world["context"]["job_id"],
        "intake_mode": world["context"]["intake_mode"],
        "request_fingerprint": world["context"]["provenance"]["job_request_fingerprint"],
        "context_sha256": world["context_sha"],
        "binary_sha256": world["binary_sha"],
        "original_sha256": world["binary_sha"],
        "contract_sha256": world["contract_sha"],
        "case_set_sha256": world["execution_case_set_sha"],
        "strategy_sha256": world["strategy_sha"],
        "candidate_sha256": world["candidate_sha"],
        "guest_record_sha256": constants["guest_record_sha256"],
        "environment_sha256": constants["environment_sha256"],
        "original_observations_sha256": constants["original_observations_sha256"],
        "candidate_observations_sha256": constants["candidate_observations_sha256"],
        "case_plan_sha256": constants["case_plan_sha256"],
        "input_manifest_sha256": dict(constants["input_manifest_sha256"]),
        "runner_script_sha256": constants["runner_script_sha256"],
        "oracle_profile_id": oracle_scope["oracle_profile_id"],
        "oracle_profile_version": oracle_scope["oracle_profile_version"],
        "oracle_profile_sha256": oracle_scope["oracle_profile_sha256"],
        "attestation_sha256": attestation_sha,
        "attestation_level": attestation_level,
        "backend_id": backend_id,
    }
    scope = {
        "oracle": "candidate_exit_code_only",
        "oracle_profile_id": oracle_scope["oracle_profile_id"],
        "oracle_profile_version": oracle_scope["oracle_profile_version"],
        "oracle_profile_sha256": oracle_scope["oracle_profile_sha256"],
        "required_checks": oracle_scope["required_checks"],
        "not_checked": oracle_scope["not_checked"],
        "checks_candidate_exit_code": True,
        "rejects_candidate_timeout": True,
        "rejects_candidate_signal": True,
        "checks_candidate_stdout": False,
        "checks_candidate_stderr": False,
        "stdout_stderr_recorded_only": True,
        "checks_original_exit_code": False,
        "requires_original_observations": True,
        "requires_frozen_case_set_coverage": True,
        "requires_attested_fresh_guest_snapshots": True,
        "attestation": {
            "required": True,
            "verified": True,
            "mode": "production_attestation",
            "attestation_level": attestation_level,
            "attestation_sha256": attestation_sha,
            "hardware_remote_attestation": False,
            "full_security_proof": False,
        },
        "general_equivalence": False,
    }
    record = {
        "schema_version": "BehaviourProofV1",
        "checker": "behaviour@ws2b-verify-1",
        "status": status,
        "scope": scope,
        "bindings": bindings,
        "checks": checks,
        "failed": failed,
        "reasons": [] if status == "passed" else [f"check_failed:{item}" for item in failed],
        "case_results": case_results,
        "oracle_profile": {
            "profile_id": oracle_scope["oracle_profile_id"],
            "profile_version": oracle_scope["oracle_profile_version"],
            "sha256": oracle_scope["oracle_profile_sha256"],
            "required_checks": oracle_scope["required_checks"],
            "not_checked": oracle_scope["not_checked"],
        },
        "attestation": scope["attestation"],
        "backend": attestation["guest_backend"],
    }
    proof_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return record, proof_bytes


def reference_validator(
    attestation: Any,
    *,
    bindings: dict[str, Any],
    expected: dict[str, Any],
) -> dict[str, Any]:
    """Deterministic test attestation validator; fails closed on bad evidence."""
    if not isinstance(attestation, dict):
        return {
            "trusted": False,
            "reason_codes": ["guest_attestation_untrusted"],
            "errors": ["attestation not object"],
        }
    errors: list[str] = []
    if attestation.get("authentication", {}).get("value") == "forged":
        errors.append("authentication_invalid")
    for key in (
        "context_sha256",
        "binary_sha256",
        "candidate_sha256",
        "environment_sha256",
        "case_plan_sha256",
        "runner_script_sha256",
        "input_manifest_sha256",
        "guest_record_sha256",
    ):
        if attestation.get("bindings", {}).get(key) != bindings.get(key):
            errors.append(f"binding:{key}")
    if attestation.get("bindings", {}).get("observations_sha256") != {
        "original": bindings.get("original_observations_sha256"),
        "candidate": bindings.get("candidate_observations_sha256"),
    }:
        errors.append("binding:observations_sha256")
    return {
        "trusted": not errors,
        "attestation_level": attestation.get("attestation_level"),
        "attestation_sha256": gate.guest_attestation_sha256(attestation),
        "reason_codes": [] if not errors else ["guest_attestation_untrusted"],
        "errors": errors,
    }


def base_gate_kwargs(world: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    """Standard verified-ready keyword arguments for evaluate_two_proof_gate."""
    behaviour_record, behaviour_bytes = make_behaviour_proof(world)
    attestation = make_attestation(world)
    kwargs: dict[str, Any] = {
        "context": world["context"],
        "frozen_context": world["frozen_context"],
        "candidate_path": world["candidate_path"],
        "edit_manifest_path": world["manifest_path"],
        "behaviour_proof_bytes": behaviour_bytes,
        "compliance_record_bytes": world["compliance_bytes"],
        "guest_attestation": attestation,
        "attestation_validator": reference_validator,
        "now": NOW,
        "issued_at": "2026-12-16T14:10:00Z",
    }
    kwargs.update(overrides)
    return kwargs
