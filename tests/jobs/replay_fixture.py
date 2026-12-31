"""Deterministic builder for the frozen read-only hermetic replay fixture.

Test-side only (module:jobs tests). The builder creates the frozen inputs
(synthetic RepairJobV1, StrategyArtifactV1, CAS objects), runs the historical
non-Replay apply once to freeze existing historical result artifacts, and
writes FROZEN_INPUTS.json (HermeticReplayFixtureV2). Replay never applies; the
historical apply lives in tests/jobs/historical_apply_evidence.py and is only
called here to produce/refresh frozen fixture artifacts.

The committed fixture is explicitly fixture_only. It contains no production
OutcomeV2/EvidenceBundle; historical_outcome and historical_evidence are
not_supplied. Tests install synthetic historical OutcomeV2/EvidenceBundle
documents to exercise the read-only compare path.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.jobs import admission, canonical, replay, s1_service
from schemas import outcome_semantics as osem
from schemas import ws2b0_semantics as wsem
from schemas.oracle_semantics import (
    get_normative_profile,
    not_checked_checks,
    oracle_profile_sha256,
)
from tests.jobs import historical_apply_evidence as historical
from tests.repair.elf_builder import synthetic_elf_bytes

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ID = "hermetic-replay-fixture-cwe476-synthetic-v1"
JOB_ID = "tsk_0123456789abcdef"
SITE_VADDR = 0x401194
SITE_FILE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)
STRATEGY_SOURCE = (
    "benchmark/b-line/demo-kit/bline-verified/cwe476-null-deref-stderr-01/strategy-artifact.json"
)
# Pre-read-only #429 apply-based expected hashes; preserved as frozen history.
PRE_READ_ONLY_EXPECTED = {
    "candidate_sha256": "9407dad2f5483e197895db9c6ba536b5ded3058e6b63049ec0c2cdb4a2a4d569",
    "edit_manifest_sha256": "074d6315ea755c4ae0a39616bd9a6ea121b93162f10f4c241f89a8ad65891599",
    "strategy_artifact_sha256": "41f3439f5b35089d46e9806a34e8579d6b3d3ecb37f6482d181ea6159fac8f59",
    "replay_outcome_sha256": "8bcaac8218b3137933af87fba123cf690bdb5abc651dc5424e3fe9a810dbfeeb",
}
ORACLE_PROFILE = get_normative_profile("OracleExitV1", 1)
ORACLE_PROFILE_SHA = oracle_profile_sha256(ORACLE_PROFILE)
ORACLE_REQUIRED_CHECKS = osem.oracle_required_checks(ORACLE_PROFILE)
ORACLE_NOT_CHECKED = not_checked_checks(ORACLE_PROFILE)
FIXED_CONTRACT_FREEZE_SHA = "1" * 64
FIXED_REQUIREMENTS_DRAFT_SHA = "2" * 64
FIXED_ORACLE_VALIDATION_SHA = "3" * 64
FIXED_BEHAVIOUR_PROOF_SHA = "4" * 64
FIXED_COMPLIANCE_PROOF_SHA = "5" * 64
FIXED_VERDICT_SHA = "6" * 64


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _put(root: Path, data: bytes) -> dict[str, Any]:
    sha = _sha(data)
    path = root / "var" / "artifacts" / "sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return {"artifact_ref": f"var/artifacts/sha256/{sha}", "sha256": sha, "size": len(data)}


def _binary() -> bytes:
    image = bytearray(synthetic_elf_bytes())
    image[SITE_FILE_OFFSET : SITE_FILE_OFFSET + 5] = bytes.fromhex("488b009090")
    return bytes(image)


def _contract(binary_sha: str, set_sha: str) -> dict[str, Any]:
    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": binary_sha,
        "case_set_sha256": set_sha,
        "allowed_edits": {
            "mode": "bounded_patch",
            "edit_names": ["patch_site", "stub_code"],
            "min_edits": 2,
            "max_edits": 2,
        },
        "repair_policy": {
            "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 256},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path exits 0",
            "invalid_behavior": "invalid path exits 0 without crashing",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": "NULL-CHECK: skipped\n",
        },
        "site_binding": {
            "address": hex(SITE_VADDR),
            "instruction_hex": "488b00",
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["WS2b-3 synthetic ELF test"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "WS2b-3 test fixture contract",
        },
    }


def _canonical_job_bytes(job: dict[str, Any]) -> bytes:
    return json.dumps(job, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8") + b"\n"


def build_fixture(root: str | Path) -> dict[str, Any]:
    target = Path(root)
    target.mkdir(parents=True, exist_ok=True)
    binary = _binary()
    binary_meta = _put(target, binary)
    cases = []
    case_files = []
    for case_id, kind, argv in (
        ("case-valid", "valid_regression", ["guard", "safe"]),
        ("case-invalid", "invalid_poc", ["guard", "null"]),
    ):
        case = {
            "case_id": case_id,
            "kind": kind,
            "input": {"argv": argv, "env": {}, "stdin_artifact_ref": None, "stdin_sha256": None},
            "expectation": {"exit_code": 0},
        }
        raw = (json.dumps(case, sort_keys=True) + "\n").encode("utf-8")
        raw_meta = _put(target, raw)
        case_files.append(
            {
                "bytes": raw,
                "artifact_ref": raw_meta["artifact_ref"],
                "sha256": raw_meta["sha256"],
            }
        )
        cases.append(case)
    set_sha = canonical.case_set_sha(cases)
    contract = _contract(binary_meta["sha256"], set_sha)
    contract_bytes = (json.dumps(contract, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    contract_meta = _put(target, contract_bytes)
    job = admission.build_general_job(
        job_id=JOB_ID,
        binary_bytes=binary,
        original_name="synthetic.elf",
        binary_ref=binary_meta["artifact_ref"],
        case_files=case_files,
        contract_file={
            "bytes": contract_bytes,
            "artifact_ref": contract_meta["artifact_ref"],
            "sha256": contract_meta["sha256"],
        },
        root=target,
    )
    strategy_source_bytes = (ROOT / STRATEGY_SOURCE).read_bytes()
    strategy = json.loads(strategy_source_bytes)
    strategy["reject_plan"] = [
        {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
        {"action": "exit", "code": 0},
    ]
    strategy_bytes = (json.dumps(strategy, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    strategy_meta = _put(target, strategy_bytes)
    descriptor = {
        "artifact_ref": strategy_meta["artifact_ref"],
        "size": strategy_meta["size"],
        "sha256": strategy_meta["sha256"],
        "schema": "StrategyArtifactV1",
    }
    context = s1_service.prepare_context(job, descriptor, root=target)
    job_bytes = _canonical_job_bytes(job)
    (target / "job.json").write_bytes(job_bytes)
    (target / "strategy-artifact.json").write_bytes(strategy_bytes)

    # Historical non-Replay apply: produces the frozen historical result
    # artifacts once. Replay only reads the resulting bytes.
    outputs = historical.generate_historical_apply(
        target, job, strategy, strategy_bytes, descriptor
    )
    candidate_sha = _sha(outputs["candidate_bytes"])
    manifest_sha = _sha(outputs["manifest_bytes"])
    strategy_artifact_sha = _sha(outputs["strategy_artifact_bytes"])
    if strategy_artifact_sha != descriptor["sha256"]:
        raise AssertionError("historical strategy artifact does not match frozen strategy")
    if (
        candidate_sha != PRE_READ_ONLY_EXPECTED["candidate_sha256"]
        or manifest_sha != PRE_READ_ONLY_EXPECTED["edit_manifest_sha256"]
        or strategy_artifact_sha != PRE_READ_ONLY_EXPECTED["strategy_artifact_sha256"]
    ):
        raise AssertionError("historical apply no longer reproduces pre-read-only expected hashes")
    candidate_meta = _put(target, outputs["candidate_bytes"])
    manifest_meta = _put(target, outputs["manifest_bytes"])
    result_doc = historical.build_historical_result_document(
        job,
        context,
        candidate_sha256=candidate_sha,
        edit_manifest_sha256=manifest_sha,
        strategy_sha256=strategy_artifact_sha,
    )
    result_schema = json.loads(
        (ROOT / "schemas/S1ExecutionResultV1.schema.json").read_text("utf-8")
    )
    schema_errors = [
        error.message
        for error in jsonschema.Draft202012Validator(result_schema).iter_errors(result_doc)
    ]
    semantic_errors = wsem.validate_execution_result_semantics(result_doc, context=context)
    if schema_errors or semantic_errors:
        raise AssertionError(
            "historical S1 result invalid: " + "; ".join(schema_errors[:2] + semantic_errors[:2])
        )
    result_bytes = historical.result_document_bytes(result_doc)
    result_rel = f"var/artifacts/{JOB_ID}/s1-execution-result.json"
    result_path = target / result_rel
    result_path.parent.mkdir(parents=True, exist_ok=True)
    result_path.write_bytes(result_bytes)

    expected = {
        "candidate_sha256": candidate_sha,
        "edit_manifest_sha256": manifest_sha,
        "strategy_artifact_sha256": strategy_artifact_sha,
        "result_sha256": _sha(result_bytes),
    }
    historical_result = {
        "status": "supplied",
        "provenance": {
            "kind": "fixture_historical_apply_evidence_only",
            "generated_by": "tests/jobs/historical_apply_evidence.py (non-Replay)",
            "note": (
                "Frozen output of the pre-read-only apply-based replay fixture generation. "
                "This is fixture-only historical evidence, not production S1ExecutionResultV1, "
                "OutcomeV2 or EvidenceBundle, and makes no verifier claim."
            ),
            "historical_apply_outputs": {
                "candidate": candidate_meta["artifact_ref"],
                "edit_manifest": manifest_meta["artifact_ref"],
                "strategy_artifact": descriptor["artifact_ref"],
            },
        },
        "artifacts": {
            "candidate": {
                "path": candidate_meta["artifact_ref"],
                "sha256": candidate_sha,
                "size": len(outputs["candidate_bytes"]),
            },
            "edit_manifest": {
                "path": manifest_meta["artifact_ref"],
                "sha256": manifest_sha,
                "size": len(outputs["manifest_bytes"]),
            },
            "strategy_artifact": {
                "path": descriptor["artifact_ref"],
                "sha256": strategy_artifact_sha,
                "size": len(outputs["strategy_artifact_bytes"]),
            },
            "result": {
                "path": result_rel,
                "sha256": _sha(result_bytes),
                "size": len(result_bytes),
            },
        },
    }
    fixture: dict[str, Any] = {
        "schema": replay.SCHEMA_FIXTURE,
        "fixture_id": FIXTURE_ID,
        "provenance": {
            "kind": "fixture_only",
            "strategy_source": STRATEGY_SOURCE,
            "strategy_source_sha256": _sha(strategy_source_bytes),
            "derivation": (
                "reject_plan replaced with contract.reject_message write + exit 0; frozen; "
                "synthetic ELF/contract/cases built via public admission"
            ),
            "historical_outcome_status": "not_supplied",
            "pre_read_only_replay": {
                "record_schema": "HermeticReplayRecordV1",
                "status": "applied",
                "replay_outcome_sha256": PRE_READ_ONLY_EXPECTED["replay_outcome_sha256"],
                "note": (
                    "Preserved pre-redesign apply-based replay evidence for audit only. "
                    "Replay V2 never calls apply and does not generate or compare this "
                    "synthetic HermeticReplayOutcomeV1."
                ),
            },
            "notes": [
                "No production persisted RepairJobV1/OutcomeV2 exists in the repo at this commit.",
                (
                    "This fixture proves read-only frozen-artifact replay mechanics, "
                    "not a production outcome."
                ),
                (
                    "Historical result artifacts are frozen fixture-only apply outputs; "
                    "no verification proof ran."
                ),
            ],
        },
        "job": {
            "path": "job.json",
            "file_sha256": _sha(job_bytes),
            "canonical_sha256": _sha(canonical.canonical_json(job).encode("utf-8")),
        },
        "strategy": {
            "path": "strategy-artifact.json",
            "file_sha256": _sha(strategy_bytes),
            "descriptor": descriptor,
        },
        "bindings": {
            "job_id": job["job_id"],
            "binary_sha256": binary_meta["sha256"],
            "contract_sha256": contract_meta["sha256"],
            "case_set_sha256": set_sha,
            "strategy_sha256": _sha(strategy_bytes),
            "context_sha256": wsem.context_sha(context),
        },
        "toolchain_snapshot": replay._runtime_toolchain(),
        "expected": expected,
        "historical_result": historical_result,
        "historical_outcome": {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
            "binding_fields": list(replay.HISTORICAL_BINDING_FIELDS),
        },
        "historical_evidence": {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
        },
        "evidence_bundle_created": False,
        "release_envelope_created": False,
    }
    manifest_path = target / "FROZEN_INPUTS.json"
    manifest_path.write_text(
        json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    loaded = replay._load_fixture(target)
    evaluation = replay._evaluate(loaded)
    if evaluation["status"] != replay.STATUS_NOT_RUN:
        raise AssertionError("fixture-only replay must be not_run until Outcome is supplied")
    if evaluation["components"]["historical_result"]["status"] != replay.STATUS_MATCHED:
        raise AssertionError("frozen historical result did not match")
    return fixture


def _load_fixture_docs(root: str | Path) -> tuple[dict[str, Any], dict[str, Any], bytes]:
    target = Path(root)
    fixture = json.loads((target / "FROZEN_INPUTS.json").read_text(encoding="utf-8"))
    job = json.loads((target / "job.json").read_text(encoding="utf-8"))
    strategy_bytes = (target / "strategy-artifact.json").read_bytes()
    return fixture, job, strategy_bytes


def build_historical_outcome(
    root: str | Path, *, mode: str = "verified"
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Build one synthetic fixture-only OutcomeV2 (and bundle when verified)."""
    fixture, job, _ = _load_fixture_docs(root)
    expected = fixture["expected"]
    result_path = Path(root) / fixture["historical_result"]["artifacts"]["result"]["path"]
    result_doc = json.loads(result_path.read_text(encoding="utf-8"))
    bindings: dict[str, Any] = {
        "binary_sha256": fixture["bindings"]["binary_sha256"],
        "input_evidence_bundle_sha256": None,
        "contract_sha256": fixture["bindings"]["contract_sha256"],
        "contract_freeze_sha256": FIXED_CONTRACT_FREEZE_SHA,
        "requirements_draft_sha256": FIXED_REQUIREMENTS_DRAFT_SHA,
        "case_set_sha256": fixture["bindings"]["case_set_sha256"],
        "execution_case_set_sha256": fixture["bindings"]["case_set_sha256"],
        "oracle_profile_sha256": ORACLE_PROFILE_SHA,
        "oracle_validation_record_sha256": FIXED_ORACLE_VALIDATION_SHA,
        "strategy_sha256": fixture["bindings"]["strategy_sha256"],
        "candidate_sha256": expected["candidate_sha256"],
        "mitigation_artifact_sha256": None,
        "edit_manifest_sha256": expected["edit_manifest_sha256"],
        "behaviour_proof_sha256": None,
        "compliance_proof_sha256": None,
        "backend_specific_proof_sha256": None,
        "verification_evidence_bundle_sha256": None,
        "capability_profile_sha256": None,
    }
    verification: dict[str, Any] = {
        "status": "not_run",
        "oracle_profile": {"profile_id": "OracleExitV1", "profile_version": 1},
        "oracle_validation_status": "valid",
        "oracle_validation_reason_codes": ["oracle_valid"],
        "required_checks": list(ORACLE_REQUIRED_CHECKS),
        "unsupported_checks": [],
        "not_checked": list(ORACLE_NOT_CHECKED),
        "proofs": {
            "behaviour": {"required": True, "status": "not_run"},
            "compliance": {"required": True, "status": "not_run"},
            "backend_specific": {"required": False, "status": "not_run"},
        },
    }
    claim: dict[str, Any] = {
        "status": "unverified",
        "reason_codes": ["candidate_generated", "behaviour_missing", "compliance_missing"],
        "verification_label": None,
        "verified_scope": None,
        "writer": "jobs",
        "signed_by_verify": False,
        "verdict_record_sha256": None,
    }
    mapped_from: dict[str, Any] = {
        "source_schema": "S1ExecutionResultV1",
        "source_sha256": osem.domain_sha256_for("S1ExecutionResultV1", result_doc),
        "source_status": "unverified",
    }
    bundle: dict[str, Any] | None = None
    if mode == "verified":
        bindings["behaviour_proof_sha256"] = FIXED_BEHAVIOUR_PROOF_SHA
        bindings["compliance_proof_sha256"] = FIXED_COMPLIANCE_PROOF_SHA
        bindings["verification_evidence_bundle_sha256"] = "86" * 32
        verification["status"] = "passed"
        verification["proofs"]["behaviour"]["status"] = "passed"
        verification["proofs"]["compliance"]["status"] = "passed"
        claim = {
            "status": "verified",
            "reason_codes": ["candidate_generated", "both_proofs_passed"],
            "verification_label": "BINARY_REPAIR_VERIFIED",
            "verified_scope": {
                "scope_label": "VERIFIED within declared scope",
                "artifact_kind": "binary_repair",
                "capability_profile": None,
                "contract_sha256": bindings["contract_sha256"],
                "contract_freeze_sha256": bindings["contract_freeze_sha256"],
                "case_set_sha256": bindings["case_set_sha256"],
                "execution_case_set_sha256": bindings["execution_case_set_sha256"],
                "oracle_profile": {
                    "profile_id": "OracleExitV1",
                    "profile_version": 1,
                    "sha256": ORACLE_PROFILE_SHA,
                },
                "verification_profiles": ["behaviour", "compliance"],
                "required_checks": list(ORACLE_REQUIRED_CHECKS),
                "unsupported_checks": [],
                "not_checked": list(ORACLE_NOT_CHECKED),
                "excluded_criteria": [],
                "limitations": [
                    "fixture-only historical replay test evidence; no production verifier ran"
                ],
            },
            "writer": "verify",
            "signed_by_verify": True,
            "verdict_record_sha256": FIXED_VERDICT_SHA,
        }
        mapped_from = None
    elif mode != "unverified":
        raise ValueError(f"unsupported historical outcome mode: {mode}")
    outcome: dict[str, Any] = {
        "schema_version": "RepairJobOutcomeV2",
        "artifact_kind": "binary_repair",
        "job": {
            "job_id": fixture["bindings"]["job_id"],
            "intake_mode": "general_upload",
            "request_fingerprint": job["provenance"]["request_fingerprint"],
            "status": "completed",
            "lifecycle_state": "completed",
            "reason_codes": [],
        },
        "bindings": bindings,
        "finding": {"status": "confirmed", "finding_id": None, "reason_codes": []},
        "repair": {"status": "candidate_generated", "reason_codes": []},
        "verification": verification,
        "claim": claim,
        "release": {"status": "not_requested", "release_envelope_sha256": None, "reason_codes": []},
        "mapped_from": mapped_from,
    }
    if mode == "verified":
        bundle = osem.build_verification_evidence_bundle(
            outcome,
            guest_attestation_sha256="7" * 64,
            toolchain_sha256="8" * 64,
            analysis_facts_sha256=None,
            model_prompt_provenance_sha256=None,
            frozen_at="2026-12-21T00:00:00Z",
            verifier_id="fixture-only",
            verifier_version="FixtureOnlyV1",
        )
        bundle_sha = osem.verification_evidence_bundle_sha256(bundle)
        outcome["bindings"]["verification_evidence_bundle_sha256"] = bundle_sha
    semantic_errors = osem.validate_outcome_semantics(outcome)
    if semantic_errors:
        raise AssertionError("historical outcome invalid: " + "; ".join(semantic_errors[:3]))
    if bundle is not None:
        bundle_errors = osem.validate_verification_evidence_bundle_semantics(
            bundle, outcome=outcome
        )
        if bundle_errors:
            raise AssertionError(
                "historical evidence invalid: " + "; ".join(bundle_errors[:3])
            )
    return outcome, bundle


def install_historical_outcome(
    root: str | Path, *, mode: str = "verified"
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Install synthetic historical OutcomeV2/EvidenceBundle and update descriptors."""
    target = Path(root)
    fixture, _, _ = _load_fixture_docs(target)
    outcome, bundle = build_historical_outcome(target, mode=mode)
    outcome_rel = f"var/artifacts/{fixture['bindings']['job_id']}/outcome-v2.json"
    outcome_bytes = _json_bytes(outcome)
    outcome_path = target / outcome_rel
    outcome_path.parent.mkdir(parents=True, exist_ok=True)
    outcome_path.write_bytes(outcome_bytes)
    fixture["historical_outcome"] = {
        "status": "supplied",
        "path": outcome_rel,
        "sha256": _sha(outcome_bytes),
        "size": len(outcome_bytes),
        "binding_fields": list(replay.HISTORICAL_BINDING_FIELDS),
    }
    if bundle is not None:
        evidence_rel = (
            f"var/artifacts/{fixture['bindings']['job_id']}/verification-evidence-bundle.json"
        )
        evidence_bytes = _json_bytes(bundle)
        evidence_path = target / evidence_rel
        evidence_path.write_bytes(evidence_bytes)
        fixture["historical_evidence"] = {
            "status": "supplied",
            "path": evidence_rel,
            "sha256": _sha(evidence_bytes),
            "size": len(evidence_bytes),
        }
    else:
        fixture["historical_evidence"] = {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
        }
    (target / "FROZEN_INPUTS.json").write_text(
        json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return outcome, bundle


def write_fixture_json(root: str | Path, fixture: dict[str, Any]) -> None:
    (Path(root) / "FROZEN_INPUTS.json").write_text(
        json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def install_outcome_documents(
    root: str | Path,
    outcome: Any,
    bundle: Any = None,
) -> None:
    """Write arbitrary Outcome/Evidence documents and bind descriptors to them."""
    target = Path(root)
    fixture, _, _ = _load_fixture_docs(target)
    outcome_rel = f"var/artifacts/{fixture['bindings']['job_id']}/outcome-v2.json"
    outcome_bytes = outcome if isinstance(outcome, bytes) else _json_bytes(outcome)
    outcome_path = target / outcome_rel
    outcome_path.parent.mkdir(parents=True, exist_ok=True)
    outcome_path.write_bytes(outcome_bytes)
    fixture["historical_outcome"] = {
        "status": "supplied",
        "path": outcome_rel,
        "sha256": _sha(outcome_bytes),
        "size": len(outcome_bytes),
        "binding_fields": list(replay.HISTORICAL_BINDING_FIELDS),
    }
    if bundle is None:
        fixture["historical_evidence"] = {
            "status": "not_supplied",
            "path": None,
            "sha256": None,
            "size": None,
        }
    else:
        evidence_rel = (
            f"var/artifacts/{fixture['bindings']['job_id']}/verification-evidence-bundle.json"
        )
        evidence_bytes = bundle if isinstance(bundle, bytes) else _json_bytes(bundle)
        evidence_path = target / evidence_rel
        evidence_path.write_bytes(evidence_bytes)
        fixture["historical_evidence"] = {
            "status": "supplied",
            "path": evidence_rel,
            "sha256": _sha(evidence_bytes),
            "size": len(evidence_bytes),
        }
    write_fixture_json(target, fixture)


if __name__ == "__main__":
    import sys

    out_dir = (
        Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "tests/jobs/fixtures/hermetic_replay"
    )
    built = build_fixture(out_dir)
    print(
        json.dumps(
            {"fixture": str(out_dir), "expected": built["expected"]}, indent=2, sort_keys=True
        )
    )
