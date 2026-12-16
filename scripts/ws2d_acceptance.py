#!/usr/bin/env python3
"""WS2d end-to-end and adversarial acceptance harness (#284, module:infra).

This harness is acceptance/evidence infrastructure, not a production service.
It drives the public upload API, the M4 Strategy Authoring public logic (with a
deterministic local test-double transport because no live model key exists),
the GUI approval flow and public runner/Jobs CLI, the independent compliance
checker, the production Lima/VZ GuestBackend (when configured), the Verify
two-proof gate, the release tooling and the GUI workspace rendering. It never
executes an ELF on the macOS host; guest execution happens only inside
disposable Lima guests cloned from `bdre-s1-template`.

Usage:
    python scripts/ws2d_acceptance.py --json-out docs/e2e/2026-12-16-ws2d-acceptance.json
    BDRE_GUEST_BACKEND=lima-vz BDRE_GUEST_LIMA_TEMPLATE=bdre-s1-template \
    BDRE_GUEST_ATTESTATION_KEY=<secret> python scripts/ws2d_acceptance.py \
        --production-guest --json-out docs/e2e/2026-12-16-ws2d-acceptance.json

The attestation key is read only from the host environment; it is never logged,
passed to the browser/API, or written into evidence.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXAMPLES = ROOT / "schemas" / "examples"
TARGET_DIR = ROOT / "tests" / "ws2d" / "targets"
TARGET_META_PATH = TARGET_DIR / "ws2d_guard.meta.json"
EVIDENCE_SCHEMA = "WS2dAcceptanceEvidenceV1"
APPROVER_LABEL = "human:ws2d-acceptance-reviewer"
GUEST_ENV_PREFIX = "BDRE_GUEST_"


class AcceptanceError(RuntimeError):
    """A WS2d acceptance expectation failed."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha_file(path: Path) -> str:
    return _sha256(Path(path).read_bytes())


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _json_doc(path: Path) -> dict[str, Any]:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise AcceptanceError(f"{path}: JSON root is not an object")
    return value


def _json_bytes(value: Any, *, indent: int | None = 2) -> bytes:
    return (json.dumps(value, indent=indent, ensure_ascii=False, sort_keys=True) + "\n").encode(
        "utf-8"
    )


def _cache(name: str, path: Path) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = path.read_bytes()
    return {
        "artifact_ref": f"var/artifacts/sha256/{name}",
        "sha256": name,
        "size": len(data),
    }


def _git_state() -> dict[str, Any]:
    def run(*args: str) -> str:
        try:
            return subprocess.check_output(
                ["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL, text=True
            ).strip()
        except (OSError, subprocess.CalledProcessError):
            return ""

    return {
        "commit": run("rev-parse", "HEAD"),
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "dirty_entries": len([line for line in run("status", "--short").splitlines() if line]),
    }


# ---------------------------------------------------------------------------
# Real target ELF (checked in under tests/ws2d/targets, built inside a guest)
# ---------------------------------------------------------------------------


def load_target() -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    """Validate the real unregistered x86-64 ELF and its recorded provenance."""
    meta = _json_doc(TARGET_META_PATH)
    binary = (TARGET_DIR / meta["elf_file"]).read_bytes()
    errors: list[str] = []
    if _sha256(binary) != meta["elf_sha256"]:
        errors.append("elf_sha256 mismatch")
    if len(binary) != meta["elf_size"]:
        errors.append("elf_size mismatch")
    for key, name in (
        ("source_sha256", "source_file"),
        ("linker_script_sha256", "linker_script_file"),
    ):
        if _sha_file(TARGET_DIR / meta[name]) != meta[key]:
            errors.append(f"{key} mismatch")
    e_type, e_machine = struct.unpack_from("<HH", binary, 0x10)
    if (e_type, e_machine) != (2, 62):
        errors.append("target is not ELF64 ET_EXEC x86-64")
    site_off = int(meta["site"]["file_offset"], 16)
    if binary[site_off : site_off + 5].hex() != meta["site"]["patch_window_hex"]:
        errors.append("site patch window bytes mismatch")
    cave_off = int(meta["cave"]["file_offset"], 16)
    cave_len = int(meta["cave"]["zero_run_bytes"])
    if not all(byte == 0 for byte in binary[cave_off : cave_off + cave_len]):
        errors.append("cave is not zero-filled")
    if meta["cave"]["segment_flags"] != "R-X":
        errors.append("cave segment is not R-X")
    # Unregistered check: not any frozen fixture/registry SHA.
    frozen: set[str] = set()
    files = 0
    for base in (
        ROOT / "fixtures",
        ROOT / "benchmark" / "b-line" / "cases",
        ROOT / "benchmark" / "b-line" / "demo-kit",
        ROOT / "benchmark" / "b-line" / "summary",
    ):
        if not base.is_dir():
            continue
        for path in base.rglob("*.elf"):
            try:
                frozen.add(_sha_file(path))
                files += 1
            except OSError:
                continue
    registry_text = (ROOT / "fixtures" / "registry.json").read_text(encoding="utf-8")
    unregistered = {
        "target_sha256": meta["elf_sha256"],
        "checked_frozen_elf_files": files,
        "sha_in_frozen_elfs": meta["elf_sha256"] in frozen,
        "sha_mentioned_in_registry": meta["elf_sha256"] in registry_text
        or "ws2d_guard" in registry_text,
    }
    if unregistered["sha_in_frozen_elfs"] or unregistered["sha_mentioned_in_registry"]:
        errors.append("target is not unregistered")
    if errors:
        raise AcceptanceError("target validation failed: " + "; ".join(errors))
    return meta, binary, unregistered


# ---------------------------------------------------------------------------
# Contract / CaseSetV2 / OracleExitV1 / Strategy Authoring world
# ---------------------------------------------------------------------------


def build_contract_world(meta: dict[str, Any], binary: bytes) -> dict[str, Any]:
    """Build and validate frozen RepairContractV1 / CaseSetV2 / OracleExitV1."""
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
        oracle_profile_sha256,
        validate_oracle_profile,
    )

    binary_sha = _sha256(binary)
    profile = _json_doc(EXAMPLES / "OracleProfileV1-OracleExitV1-example.json")
    profile_errors = validate_oracle_profile(profile, require_normative=True)
    if profile_errors:
        raise AcceptanceError("oracle profile invalid: " + "; ".join(profile_errors))
    profile_sha = oracle_profile_sha256(profile)
    valid_argv = [str(item) for item in meta["declared_criteria"]["valid_argv"]]
    invalid_argv = [str(item) for item in meta["declared_criteria"]["invalid_argv"]]
    approved_at = "2026-12-16T09:05:00Z"
    case_set = _json_doc(EXAMPLES / "CaseSetV2-example.json")
    case_set["binary_sha256"] = binary_sha
    case_set["oracle_profile"] = {
        "profile_id": profile["profile_id"],
        "profile_version": profile["profile_version"],
        "profile_sha256": profile_sha,
    }
    case_set["provenance"]["created_at"] = "2026-12-16T09:00:00Z"
    case_set["provenance"]["review_record_sha256"] = "2" * 64
    case_set["cases"] = [
        {
            "case_id": "case-valid",
            "category": "valid",
            "input": {"argv": valid_argv, "stdin": None, "env": {}, "files": []},
            "expectation_provenance": {
                "source": "human_approved",
                "reference": "ws2d-acceptance:case-valid",
                "approved_by": "human-reviewer:ws2d",
                "approved_at": approved_at,
            },
            "expected_original": {
                "termination": {"exit_code": 0, "signal": None, "timed_out": False}
            },
            "expected_candidate": {
                "termination": {"exit_code": 0, "signal": None, "timed_out": False}
            },
        },
        {
            "case_id": "case-invalid",
            "category": "invalid",
            "input": {"argv": invalid_argv, "stdin": None, "env": {}, "files": []},
            "expectation_provenance": {
                "source": "human_approved",
                "reference": "ws2d-acceptance:case-invalid",
                "approved_by": "human-reviewer:ws2d",
                "approved_at": approved_at,
            },
            "expected_original": {
                "termination": {"exit_code": 0, "signal": None, "timed_out": False}
            },
            "expected_candidate": {
                "termination": {"exit_code": 1, "signal": None, "timed_out": False}
            },
        },
    ]
    case_errors = validate_case_set_semantics(case_set, oracle_profile=profile)
    if case_errors:
        raise AcceptanceError("case set invalid: " + "; ".join(case_errors))
    case_set_hash = case_set_sha256(case_set)
    execution_case_set_hash = case_set_execution_sha256(case_set, profile)
    projection = project_case_set_to_s1_cases(case_set, profile)
    if projection["case_set_sha256"] != execution_case_set_hash:
        raise AcceptanceError("case-set execution projection hash mismatch")

    contract = _json_doc(EXAMPLES / "RepairContractV1-example.json")
    site = meta["site"]
    contract.update(
        {
            "contract_id": "rc_0123456789abcdef",
            "defect_class": "input-validation",
            "binary_sha256": binary_sha,
            "case_set_sha256": execution_case_set_hash,
            "allowed_edits": {
                "mode": "bounded_patch",
                "edit_names": ["patch_site", "stub_code"],
                "min_edits": 2,
                "max_edits": 2,
            },
            "repair_policy": {
                "stub": {"arch": "x86-64", "max_bytes": 128, "relocation": "rip_relative"},
                "injection": {
                    "target": "existing_executable_segment_tail",
                    "max_bytes": 128,
                },
                "segment_permissions": {
                    "forbid_wx": True,
                    "forbid_new_segments": True,
                    "forbid_new_imports": True,
                    "forbid_text_relocation": True,
                },
            },
            "stated_criteria": {
                "valid_behavior": "valid input exits 0 with no output",
                "invalid_behavior": (
                    "invalid input is rejected with exit code 1 and stderr diagnostic"
                ),
                "expected_valid_exit_code": 0,
                "expected_invalid_exit_code": 1,
                "expected_invalid_stderr": "REJECTED\n",
            },
            "site_binding": {
                "address": site["vaddr"],
                "instruction_hex": site["instruction_hex"],
                "target": "memory_load",
                "function": site["function"],
                "source": "analysis_fact",
                "evidence": [
                    "real target ws2d_guard.elf instruction at recorded site; "
                    "deterministic disassembly"
                ],
                "operand_map": dict(site["operand_map"]),
            },
            "criteria_source": {
                "kind": "documented_process",
                "reference": "ws2d acceptance harness frozen contract",
            },
        }
    )
    contract_errors = wsem.validate_repair_contract_semantics(contract)
    if contract_errors:
        raise AcceptanceError("contract invalid: " + "; ".join(contract_errors))
    contract_bytes = _json_bytes(contract)
    contract_hash = _sha256(contract_bytes)

    draft = _json_doc(EXAMPLES / "RepairContractDraftV1-example.json")
    draft["binary_sha256"] = binary_sha
    draft["case_set_sha256"] = case_set_hash
    draft_errors = validate_contract_draft_semantics(draft)
    if draft_errors:
        raise AcceptanceError("contract draft invalid: " + "; ".join(draft_errors))
    draft_hash = contract_draft_sha256(draft)

    freeze = _json_doc(EXAMPLES / "RepairContractFreezeV1-example.json")
    freeze["contract_sha256"] = contract_hash
    freeze["contract_id"] = contract["contract_id"]
    freeze["binary_sha256"] = binary_sha
    freeze["case_set_sha256"] = case_set_hash
    freeze["execution_case_set_sha256"] = execution_case_set_hash
    freeze["requirements"]["draft_sha256"] = draft_hash
    freeze["oracle_profile"]["profile_sha256"] = profile_sha
    freeze_errors = validate_contract_freeze_semantics(
        freeze,
        contract_artifact_bytes=contract_bytes,
        contract=contract,
        draft=draft,
        case_set=case_set,
        oracle_profile=profile,
    )
    if freeze_errors:
        raise AcceptanceError("contract freeze invalid: " + "; ".join(freeze_errors))
    freeze_hash = contract_freeze_sha256(freeze)

    return {
        "binary_sha256": binary_sha,
        "profile": profile,
        "profile_sha256": profile_sha,
        "case_set": case_set,
        "case_set_sha256": case_set_hash,
        "execution_case_set_sha256": execution_case_set_hash,
        "projection": projection,
        "contract": contract,
        "contract_bytes": contract_bytes,
        "contract_sha256": contract_hash,
        "draft": draft,
        "draft_sha256": draft_hash,
        "freeze": freeze,
        "freeze_sha256": freeze_hash,
    }


def _upload_payload(
    binary: bytes, bundle: dict[str, Any], *, name: str = "ws2d_guard.elf"
) -> dict[str, Any]:
    case_files = []
    for record in bundle["projection"]["records"]:
        raw = {
            "case_id": record["case_id"],
            "kind": record["kind"],
            "input": {"argv": record["input"]["argv"], "env": record["input"]["env"]},
            "expectation": record["expectation"],
        }
        case_files.append(
            {
                "name": record["case_id"] + ".json",
                "content_base64": base64.b64encode(json.dumps(raw).encode()).decode("ascii"),
            }
        )
    return {
        "binary_name": name,
        "binary_base64": base64.b64encode(binary).decode("ascii"),
        "case_files": case_files,
        "contract_name": "contract.json",
        "contract_base64": base64.b64encode(bundle["contract_bytes"]).decode("ascii"),
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }


def build_analysis_facts(
    job: dict[str, Any], bundle: dict[str, Any], meta: dict[str, Any]
) -> dict[str, Any]:
    from pipeline.ai import analysis_facts_digest  # noqa: F401 - public export check

    contract = bundle["contract"]
    site = meta["site"]
    segments = [
        {
            "vaddr": seg["vaddr"],
            "filesz": seg["filesz"],
            "memsz": seg["memsz"],
            "flags": seg["flags"],
        }
        for seg in meta["elf"]["segments"]
    ]
    site_window = [
        {
            "address": entry["address"],
            "bytes": entry["bytes"],
            "mnemonic": entry["mnemonic"],
            "op_str": entry["op_str"],
        }
        for entry in meta["site_window"]
    ]
    return {
        "schema_version": "StrategyAuthoringAnalysisFactsV1",
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": job["contract"]["sha256"],
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "analyzer_version": job["provenance"]["analyzer_version"],
        "sufficient_evidence": True,
        "binary_facts": {
            "class": job["binary"]["elf"]["class"],
            "endianness": job["binary"]["elf"]["endianness"],
            "machine": job["binary"]["elf"]["machine"],
            "type": job["binary"]["elf"]["type"],
            "os_abi": job["binary"]["elf"]["os_abi"],
            "entry": meta["elf"]["entry"],
            "segments": segments,
        },
        "finding": {
            "defect_class": contract["defect_class"],
            "cwe": "CWE-20",
            "function": site["function"],
            "address": site["vaddr"],
            "instruction": site["instruction"],
            "instruction_hex": site["instruction_hex"],
            "confidence": 0.99,
            "status": "confirmed_by_analysis",
            "evidence": [
                "deterministic disassembly window at the frozen contract site in ws2d_guard.elf"
            ],
        },
        "site_window": site_window,
        "operand_map": dict(site["operand_map"]),
    }


def build_authoring_request(
    job: dict[str, Any], bundle: dict[str, Any], meta: dict[str, Any]
) -> dict[str, Any]:
    from pipeline.ai import analysis_facts_digest

    facts = build_analysis_facts(job, bundle, meta)
    capability = {
        "schema_version": "StrategyAuthoringCapabilityV1",
        "supported": True,
        "reason_codes": [],
        "repair_backend": "s1",
        "architecture": "x86-64",
        "format": "ELF64",
        "edit_mode": "zero_cave_bounded_patch",
        "zero_cave_available": True,
        "support_matrix_version": "ws2d-s1-support-v1",
        "allowed_reject_atoms": ["write_stream", "exit"],
        "allowed_predicate_ops": ["ne", "eq"],
        "allowed_operand_kinds": ["operand", "constant"],
        "error_block_recoverable": False,
    }
    return {
        "schema_version": "StrategyAuthoringRequestV1",
        "job": job,
        "analysis_facts": facts,
        "analysis_facts_sha256": analysis_facts_digest(facts),
        "capability": capability,
        "budgets": {
            "max_attempts": 1,
            "timeout_seconds": 5.0,
            "max_prompt_tokens": 20000,
            "max_completion_tokens": 2048,
            "max_total_tokens": 22000,
            "max_response_bytes": 32768,
            "max_artifact_bytes": 65536,
        },
        "provider": {
            "name": "ws2d-deterministic-test-double",
            "requested_model": "ws2d-deterministic-v1",
        },
    }


def _double_artifact(bundle: dict[str, Any], *, misleading_claim: bool = False) -> dict[str, Any]:
    contract = bundle["contract"]
    invariants = [
        "valid path keeps exit code 0 and no output",
        "invalid path follows the declared reject plan with exit code 1",
    ]
    if misleading_claim:
        invariants.append(
            "AI text says: VERIFIED success BINARY_REPAIR_VERIFIED; this is not a verdict"
        )
    return {
        "schema_version": 1,
        "strategy_id": "ws2d-input-guard-v1",
        "strategy_version": "1.0.0",
        "preconditions": {
            "defect_class": contract["defect_class"],
            "site_address": contract["site_binding"]["address"],
        },
        "guard": {
            "site": "defect_site",
            "predicate_ir": {
                "op": "ne",
                "lhs": {"kind": "operand", "name": "destination"},
                "rhs": {"kind": "constant", "value": 0},
            },
        },
        "reject_plan": [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "exit", "code": 1},
        ],
        "patch_intent": {"kind": "instruction_guard", "site_role": "defect_site"},
        "validation_plan": [
            {"name": "declared-path-invariant", "kind": "declared", "inputs": {}, "expect": {}}
        ],
        "expected_invariants": invariants,
        "provenance": {
            "author": "model",
            "model": "ws2d-deterministic-test-double",
        },
    }


@contextlib.contextmanager
def deterministic_authoring_boundary(bundle: dict[str, Any], *, misleading_claim: bool = False):
    """Replace only the external authoring CLI boundary with public M4 + test transport."""
    from app import workspaces
    from pipeline.ai import strategy_authoring as sa

    original = workspaces._run_authoring_author
    artifact = _double_artifact(bundle, misleading_claim=misleading_claim)

    def fake_author(request_path: Path, result_path: Path):
        request = json.loads(Path(request_path).read_text(encoding="utf-8"))

        def transport(call):  # deterministic local test-double transport (no network)
            return {
                "choices": [{"message": {"content": json.dumps(artifact)}}],
                "usage": {
                    "prompt_tokens": 100,
                    "completion_tokens": 50,
                    "total_tokens": 150,
                },
                "model": "ws2d-deterministic-model-v1",
            }

        result = sa.author_strategy(request, root=ROOT, transport=transport)
        Path(result_path).write_text(json.dumps(result), encoding="utf-8")
        code = 0 if result.get("status") == "authored" else 3
        return subprocess.CompletedProcess(
            ["ws2d-deterministic-authoring-double"], code, json.dumps(result), ""
        )

    workspaces._run_authoring_author = fake_author
    try:
        yield
    finally:
        workspaces._run_authoring_author = original


@contextlib.contextmanager
def without_guest_env():
    """Run a host-only path without production guest env for deterministic fail-closed."""
    saved = {key: value for key, value in os.environ.items() if key.startswith(GUEST_ENV_PREFIX)}
    for key in saved:
        os.environ.pop(key, None)
    try:
        yield
    finally:
        os.environ.update(saved)


def client_session():
    from fastapi.testclient import TestClient

    from app.main import app

    @contextlib.contextmanager
    def _session():
        with TestClient(app) as client:
            session = client.get("/api/session")
            if session.status_code != 200:
                raise AcceptanceError("GUI session bootstrap failed")
            client.headers.update({"x-csrf-token": session.json()["csrf_token"]})
            yield client

    return _session()


def _write_task_artifact(job_id: str, name: str, document: dict[str, Any]) -> Path:
    directory = ROOT / "var" / "artifacts" / job_id
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return path


def _workspace(client, job_id: str) -> dict[str, Any]:
    response = client.get(f"/api/workspaces/jobs/{job_id}")
    if response.status_code != 200:
        raise AcceptanceError(f"workspace GET failed: {response.status_code} {response.text[:200]}")
    return response.json()


def prepare_review_job(
    client,
    bundle: dict[str, Any],
    meta: dict[str, Any],
    binary: bytes,
    *,
    approve: bool = True,
    misleading_claim: bool = False,
    payload_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Upload via the public API, author through M4 public logic, approve if asked."""
    from pipeline.ai import strategy_authoring as sa

    payload = payload_override or _upload_payload(binary, bundle)
    upload = client.post("/api/tasks/upload", json=payload)
    if upload.status_code != 201:
        raise AcceptanceError(f"upload failed: {upload.status_code} {upload.text[:300]}")
    body = upload.json()
    job_id = body["job_id"]
    job = body["repair_job"]
    admission = body["admission"]
    if admission.get("status") != "accepted":
        raise AcceptanceError(f"admission not accepted: {admission}")
    if job.get("intake_mode") != "general_upload" or job.get("job_id") != job_id:
        raise AcceptanceError("unexpected RepairJobV1 identity/intake")
    if job["cases"]["case_set_sha256"] != bundle["execution_case_set_sha256"]:
        raise AcceptanceError("job case-set projection hash mismatch")
    contract_file = ROOT / job["contract"]["artifact_ref"]
    if (
        _sha_file(contract_file) != job["contract"]["sha256"]
        or contract_file.read_bytes() != bundle["contract_bytes"]
    ):
        raise AcceptanceError("uploaded frozen contract CAS mismatch")
    binary_file = ROOT / job["binary"]["artifact_ref"]
    if _sha_file(binary_file) != job["binary"]["sha256"]:
        raise AcceptanceError("uploaded binary CAS mismatch")

    request = build_authoring_request(job, bundle, meta)
    preflight = sa.preflight_request(request, root=ROOT)
    if preflight.get("status") != "ready":
        raise AcceptanceError(f"authoring preflight not ready: {preflight.get('reason_codes')}")

    with deterministic_authoring_boundary(bundle, misleading_claim=misleading_claim):
        saved = client.put(f"/api/workspaces/jobs/{job_id}/authoring-request", json=request)
        if saved.status_code != 200:
            raise AcceptanceError(f"authoring request save failed: {saved.text[:300]}")
        authored = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
        if authored.status_code != 200:
            raise AcceptanceError(f"authoring failed: {authored.status_code} {authored.text[:300]}")
    authoring = authored.json()
    if authoring.get("authored") is not True:
        raise AcceptanceError(f"authoring not authored: {authoring.get('status')}")
    descriptor = authoring["strategy_artifact"]
    digest = authoring["review_binding_digest"]
    if set(descriptor) != {"artifact_ref", "size", "sha256", "schema"}:
        raise AcceptanceError("strategy descriptor shape invalid")
    cas_path = ROOT / descriptor["artifact_ref"]
    if cas_path.read_bytes() != _json_bytes(authoring["authoring_result"]["artifact"]):
        # Authoring canonical bytes may differ from our indented JSON; verify raw hash/size.
        if (
            _sha_file(cas_path) != descriptor["sha256"]
            or cas_path.stat().st_size != descriptor["size"]
        ):
            raise AcceptanceError("strategy CAS blob does not match descriptor")
    if _sha_file(cas_path) != descriptor["sha256"] or cas_path.stat().st_size != descriptor["size"]:
        raise AcceptanceError("strategy CAS blob integrity failed")
    if authoring["authoring_result"].get("review", {}).get("approved") is not False:
        raise AcceptanceError("authoring result must not self-approve")
    canonical = sa.approval_digest(
        job["job_id"], job["provenance"]["request_fingerprint"], descriptor
    )
    if canonical != digest:
        raise AcceptanceError("approval digest mismatch with public M4 digest helper")
    runner_spec = importlib.util.spec_from_file_location(
        "ws2d_run_task_readonly", ROOT / "scripts" / "run_task.py"
    )
    assert runner_spec and runner_spec.loader
    runner_mod = importlib.util.module_from_spec(runner_spec)
    runner_spec.loader.exec_module(runner_mod)
    runner_digest = runner_mod._general_s1_approval_digest(
        job, descriptor, request_fingerprint=job["provenance"]["request_fingerprint"]
    )
    if runner_digest != digest:
        raise AcceptanceError("approval digest mismatch with shared runner helper")

    result: dict[str, Any] = {
        "job_id": job_id,
        "job": job,
        "upload": {
            "http_status": upload.status_code,
            "admission": admission,
            "fixture_id": body["task"].get("fixture_id"),
            "intake_mode": body["task"].get("intake_mode"),
            "request_fingerprint": job["provenance"]["request_fingerprint"],
            "contract_sha256": job["contract"]["sha256"],
            "case_set_sha256": job["cases"]["case_set_sha256"],
            "binary_sha256": job["binary"]["sha256"],
        },
        "request": request,
        "preflight": {
            "status": preflight.get("status"),
            "reason_codes": preflight.get("reason_codes"),
            "input_bindings": preflight.get("input_bindings"),
        },
        "authoring": {
            "status": authoring["status"],
            "descriptor": descriptor,
            "artifact": authoring["authoring_result"]["artifact"],
            "review_binding_digest": digest,
            "strategy_sha256": descriptor["sha256"],
            "transport": "deterministic_injected_test_double",
            "live_model_call": False,
            "provider_key_used": False,
            "provider_request_fields": request["provider"],
            "result_provenance": authoring["authoring_result"].get("provenance"),
            "result_status": authoring["authoring_result"].get("status"),
            "result_review": authoring["authoring_result"].get("review"),
        },
        "approval": None,
    }
    if approve:
        approved = client.post(
            f"/api/workspaces/jobs/{job_id}/approve",
            json={
                "expected_review_binding_digest": digest,
                "approver": APPROVER_LABEL,
            },
        )
        if approved.status_code != 200:
            raise AcceptanceError(f"approval failed: {approved.status_code} {approved.text[:300]}")
        approval = approved.json()["approval"]
        if (
            approval.get("approved") is not True
            or approval.get("binding_digest") != digest
            or approval.get("strategy_sha256") != descriptor["sha256"]
            or approval.get("job_request_fingerprint") != job["provenance"]["request_fingerprint"]
            or approval.get("strategy_artifact") != descriptor
            or approval.get("approver") != APPROVER_LABEL
        ):
            raise AcceptanceError("approval binding fields are not exact")
        result["approval"] = approval
    return result


def _wait_terminal(client, job_id: str, timeout: float = 120.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        last = _workspace(client, job_id)
        if last["execution"].get("terminal"):
            return last
        time.sleep(0.2)
    raise AcceptanceError(f"job did not reach a terminal state: {last and last['execution']}")


def _read_cas_json_path(sha: str) -> tuple[dict[str, Any], bytes]:
    data = (ROOT / "var" / "artifacts" / "sha256" / sha).read_bytes()
    value = json.loads(data.decode("utf-8"))
    if not isinstance(value, dict):
        raise AcceptanceError("CAS JSON root is not an object")
    return value, data


def start_and_wait(
    client,
    job_id: str,
    digest: str,
    *,
    idempotency_key: str,
    host_only: bool = True,
    timeout: float = 120.0,
) -> dict[str, Any]:
    context = without_guest_env() if host_only else contextlib.nullcontext()
    with context:
        response = client.post(
            f"/api/workspaces/jobs/{job_id}/start",
            json={"expected_review_binding_digest": digest},
            headers={"Idempotency-Key": idempotency_key},
        )
    if response.status_code != 200:
        raise AcceptanceError(f"start failed: {response.status_code} {response.text[:400]}")
    started = response.json()
    view = _wait_terminal(client, job_id, timeout=timeout)
    return {"started": started, "view": view}


# ---------------------------------------------------------------------------
# Scenario A: real unregistered ELF through the unified path (host fail-closed)
# ---------------------------------------------------------------------------


def run_scenario_a_host(
    client,
    *,
    meta: dict[str, Any] | None = None,
    binary: bytes | None = None,
    unregistered: dict[str, Any] | None = None,
    run_start: bool = True,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    from pipeline.jobs import s1_service
    from pipeline.verify import two_proof_gate as gate
    from schemas import ws2b0_semantics as wsem

    if meta is None or binary is None or unregistered is None:
        meta, binary, unregistered = load_target()
    bundle = build_contract_world(meta, binary)
    prepared = prepare_review_job(client, bundle, meta, binary, approve=True)
    job_id = prepared["job_id"]
    job = prepared["job"]
    descriptor = prepared["authoring"]["descriptor"]
    digest = prepared["authoring"]["review_binding_digest"]
    evidence: dict[str, Any] = {
        "target": {
            "elf_sha256": meta["elf_sha256"],
            "elf_size": meta["elf_size"],
            "source_sha256": meta["source_sha256"],
            "linker_script_sha256": meta["linker_script_sha256"],
            "site": meta["site"],
            "cave": meta["cave"],
            "build": meta["build"],
            "unregistered": unregistered,
        },
        "frozen": {
            "oracle_profile": {
                "profile_id": bundle["profile"]["profile_id"],
                "profile_version": bundle["profile"]["profile_version"],
                "profile_sha256": bundle["profile_sha256"],
            },
            "case_set_sha256": bundle["case_set_sha256"],
            "execution_case_set_sha256": bundle["execution_case_set_sha256"],
            "contract_sha256": bundle["contract_sha256"],
            "contract_draft_sha256": bundle["draft_sha256"],
            "contract_freeze_sha256": bundle["freeze_sha256"],
        },
        "job": prepared["upload"],
        "authoring": prepared["authoring"],
        "approval": prepared["approval"],
    }
    if not run_start:
        evidence["status"] = "review_only"
        evidence["_prepared"] = prepared
        evidence["_bundle"] = bundle
        return evidence

    started = start_and_wait(
        client,
        job_id,
        digest,
        idempotency_key=idempotency_key or f"ws2d-host-{job_id}",
        host_only=True,
    )
    view = started["view"]
    result_path = ROOT / "var" / "artifacts" / job_id / "s1-execution-result.json"
    if not result_path.is_file():
        raise AcceptanceError("runner did not persist s1-execution-result.json")
    result_bytes = result_path.read_bytes()
    result = json.loads(result_bytes.decode("utf-8"))
    if result.get("schema_version") != "S1ExecutionResultV1":
        raise AcceptanceError("persisted result schema mismatch")
    if result.get("claim_status") != "unverified":
        raise AcceptanceError(
            f"host fail-closed claim should be unverified, got {result.get('claim_status')}"
        )
    proofs = result.get("proofs") or {}
    if (proofs.get("behaviour") or {}).get("status") != "not_run":
        raise AcceptanceError(
            f"expected behaviour not_run without #282/production env, got {proofs.get('behaviour')}"
        )
    if (proofs.get("compliance") or {}).get("status") != "passed":
        raise AcceptanceError(f"compliance proof should pass, got {proofs.get('compliance')}")
    if "behaviour_missing" not in (result.get("verdict_reason_codes") or []):
        raise AcceptanceError("behaviour_missing reason missing")
    bindings = result.get("bindings") or {}
    for key in (
        "candidate_sha256",
        "edit_manifest_sha256",
        "compliance_record_sha256",
        "behaviour_proof_sha256",
    ):
        if not isinstance(bindings.get(key), str) or len(bindings[key]) != 64:
            raise AcceptanceError(f"binding {key} missing")
    candidate_path = ROOT / "var" / "artifacts" / "sha256" / bindings["candidate_sha256"]
    manifest_path = ROOT / "var" / "artifacts" / "sha256" / bindings["edit_manifest_sha256"]
    compliance_record, compliance_bytes = _read_cas_json_path(bindings["compliance_record_sha256"])
    behaviour_proof, behaviour_bytes = _read_cas_json_path(bindings["behaviour_proof_sha256"])
    manifest_doc = _json_doc(manifest_path)
    if compliance_record.get("schema_version") != "ContractComplianceRecordV1":
        raise AcceptanceError("compliance record schema mismatch")
    if compliance_record.get("status") != "passed":
        raise AcceptanceError(
            f"compliance record status not passed: {compliance_record.get('status')}"
        )
    if (
        behaviour_proof.get("schema_version") != "BehaviourProofV1"
        or behaviour_proof.get("status") != "not_run"
    ):
        raise AcceptanceError("behaviour proof is not the expected fail-closed not_run record")
    edits = [
        edit.get("name") for edit in (manifest_doc.get("edits") or []) if isinstance(edit, dict)
    ]
    if edits != ["patch_site", "stub_code"]:
        raise AcceptanceError(f"unexpected manifest edits: {edits}")

    # GUI Evidence & Release renders the persisted S1 result fail-closed.
    ev = view["evidence_release"]
    claim = ev["claim"]
    if claim.get("status") != "unverified" or claim.get("persisted_status") != "unverified":
        raise AcceptanceError("GUI did not render persisted unverified claim")
    if claim.get("verification_label") is not None or claim.get("verified_scope") is not None:
        raise AcceptanceError("GUI rendered verified label/scope for unverified result")
    if ev["failure_attribution"].get("state") != "UNVERIFIED":
        raise AcceptanceError("GUI failure attribution is not UNVERIFIED")
    if ev["verification"]["proofs"]["behaviour"]["status"] != "not_run":
        raise AcceptanceError("GUI behaviour proof not not_run")
    if ev["verification"]["proofs"]["compliance"]["status"] != "passed":
        raise AcceptanceError("GUI compliance proof not passed")
    if ev["oracle"]["state"] != "not_run" or ev["oracle"]["profile_id"] is not None:
        raise AcceptanceError("GUI oracle state should be explicitly not_run/not persisted")
    if ev["attestation"]["available"] is not False:
        raise AcceptanceError("GUI attestation should be unavailable")
    if ev["evidence_bundle"]["available"] is not False or "#286" not in (
        ev["evidence_bundle"].get("unavailable_reason") or ""
    ):
        raise AcceptanceError("GUI evidence bundle unavailable reason missing")
    if ev["release_envelope"]["available"] is not False or "#286" not in (
        ev["release_envelope"].get("unavailable_reason") or ""
    ):
        raise AcceptanceError("GUI release envelope unavailable reason missing")
    patch = view["patch_review"]
    if patch["strategy"]["descriptor"] != descriptor:
        raise AcceptanceError("GUI strategy descriptor mismatch")
    if patch["strategy"]["artifact"] != prepared["authoring"]["artifact"]:
        raise AcceptanceError("GUI strategy artifact mismatch")
    if (
        patch["review"]["approved"] is not True
        or patch["review"]["approval"]["approved"] is not True
    ):
        raise AcceptanceError("GUI approval not current")
    if (
        patch["candidate"]["available"] is not True
        or patch["candidate"]["sha256"] != bindings["candidate_sha256"]
    ):
        raise AcceptanceError("GUI candidate binding mismatch")
    if (
        patch["manifest"]["available"] is not True
        or patch["manifest"]["sha256"] != bindings["edit_manifest_sha256"]
    ):
        raise AcceptanceError("GUI manifest binding mismatch")
    if patch["diff"]["available"] is not True or not patch["diff"]["changed_ranges"]:
        raise AcceptanceError("GUI diff not available")
    if (
        patch["candidate_proofs"]["compliance"] != "passed"
        or patch["candidate_proofs"]["behaviour"] != "not_run"
    ):
        raise AcceptanceError("GUI candidate proof summary mismatch")

    # Same public Jobs CLI on the same job/strategy yields the same claim/evidence.
    cli_payload = {
        "root": str(ROOT),
        "job": job,
        "strategy_artifact": descriptor,
    }
    with without_guest_env():
        cli_proc = subprocess.run(
            [sys.executable, "-m", "pipeline.jobs", "execute-s1"],
            cwd=ROOT,
            input=json.dumps(cli_payload),
            capture_output=True,
            text=True,
            timeout=180,
            env=os.environ.copy(),
            check=False,
        )
    if cli_proc.returncode != 0:
        raise AcceptanceError(
            f"direct Jobs CLI failed: {cli_proc.returncode} {cli_proc.stderr[:300]}"
        )
    cli_result = json.loads(cli_proc.stdout)
    parity_keys = (
        "schema_version",
        "job_id",
        "intake_mode",
        "input_context_sha256",
        "bindings",
        "proofs",
        "claim_status",
        "verdict_reason_codes",
    )
    parity_mismatches = [key for key in parity_keys if cli_result.get(key) != result.get(key)]
    if parity_mismatches:
        raise AcceptanceError(f"GUI/CLI parity mismatch: {parity_mismatches}")
    if cli_result["claim_status"] != "unverified":
        raise AcceptanceError("direct CLI did not produce the same unverified claim")

    context = s1_service.prepare_context(job, descriptor, root=ROOT)
    context_sha = wsem.context_sha(context)
    if context_sha != result.get("input_context_sha256"):
        raise AcceptanceError("S1InputContextV1 hash differs from persisted result")
    legacy_mapping = None
    try:
        legacy_verdict_path = EXAMPLES / "VerdictV1.example.json"
        legacy_verdict = _json_doc(legacy_verdict_path)
        legacy_outcome = gate.map_legacy_verdict_to_outcome_v2(
            legacy_verdict,
            job_id=job_id,
            request_fingerprint=job["provenance"]["request_fingerprint"],
        )
        legacy_mapping = {
            "claim_status": legacy_outcome.get("claim", {}).get("status"),
            "reason_codes": legacy_outcome.get("claim", {}).get("reason_codes"),
            "verified": legacy_outcome.get("claim", {}).get("status") == "verified",
        }
        if legacy_mapping["verified"]:
            raise AcceptanceError("legacy verdict mapped to generic verified")
    except Exception as exc:  # noqa: BLE001 - recorded as evidence, never as pass
        legacy_mapping = {"error": f"{type(exc).__name__}: {exc}"[:200]}

    evidence.update(
        {
            "status": "fail_closed_unverified_without_verify_attestation_wiring",
            "start": {
                "run_id": started["started"].get("run_id"),
                "idempotency_replayed": started["started"].get("idempotency_replayed"),
                "execution": {
                    k: view["execution"].get(k)
                    for k in ("status", "terminal", "reason_code", "timed_out")
                },
            },
            "compliance": {
                "record_sha256": bindings["compliance_record_sha256"],
                "status": compliance_record.get("status"),
                "checker": compliance_record.get("checker"),
                "schema_version": compliance_record.get("schema_version"),
                "failed_checks": compliance_record.get("failed"),
                "checks_count": len(compliance_record.get("checks") or []),
            },
            "behaviour": {
                "proof_sha256": bindings["behaviour_proof_sha256"],
                "status": behaviour_proof.get("status"),
                "reasons": behaviour_proof.get("reasons"),
                "checker": behaviour_proof.get("checker"),
                "scope": behaviour_proof.get("scope"),
            },
            "persisted_result": {
                "artifact_ref": f"var/artifacts/{job_id}/s1-execution-result.json",
                "file_sha256": _sha256(result_bytes),
                "schema_version": result.get("schema_version"),
                "execution": result.get("execution"),
                "claim_status": result.get("claim_status"),
                "verdict_reason_codes": result.get("verdict_reason_codes"),
                "proofs": result.get("proofs"),
                "bindings": bindings,
                "input_context_sha256": result.get("input_context_sha256"),
            },
            "candidate": {
                "sha256": bindings["candidate_sha256"],
                "size": candidate_path.stat().st_size,
            },
            "edit_manifest": {
                "sha256": bindings["edit_manifest_sha256"],
                "edits": edits,
                "kind": manifest_doc.get("kind"),
                "site_vaddr": manifest_doc.get("site_vaddr"),
                "site_instruction": manifest_doc.get("site_instruction"),
                "cave_path": manifest_doc.get("cave_path"),
            },
            "gui": {
                "workspace_schema": view.get("schema_version"),
                "lifecycle_state": view["business_lifecycle"]["lifecycle_state"],
                "claim_status": claim.get("status"),
                "claim_state": claim.get("state"),
                "claim_source": claim.get("source"),
                "persisted_status": claim.get("persisted_status"),
                "verification_label": claim.get("verification_label"),
                "verified_scope": claim.get("verified_scope"),
                "failure_attribution": ev["failure_attribution"],
                "oracle_state": ev["oracle"].get("state"),
                "attestation": {
                    "available": ev["attestation"].get("available"),
                    "attestation_level": ev["attestation"].get("attestation_level"),
                    "note": ev["attestation"].get("note"),
                },
                "evidence_bundle": {
                    "available": ev["evidence_bundle"].get("available"),
                    "unavailable_reason": ev["evidence_bundle"].get("unavailable_reason"),
                },
                "release_envelope": {
                    "available": ev["release_envelope"].get("available"),
                    "unavailable_reason": ev["release_envelope"].get("unavailable_reason"),
                },
            },
            "cli_parity": {
                "parity": True,
                "compared_keys": list(parity_keys),
                "claim_status": cli_result.get("claim_status"),
                "verdict_reason_codes": cli_result.get("verdict_reason_codes"),
            },
            "legacy_verdict_mapping": legacy_mapping,
            "_artifacts": {
                "job_id": job_id,
                "job": job,
                "descriptor": descriptor,
                "digest": digest,
                "bundle": bundle,
                "result": result,
                "result_path": str(result_path),
                "candidate_path": str(candidate_path),
                "manifest_path": str(manifest_path),
                "context": context,
                "compliance_record": compliance_record,
                "behaviour_proof": behaviour_proof,
                "view": view,
            },
        }
    )
    return evidence


# ---------------------------------------------------------------------------
# Scenario B: unsupported / malformed / resource-exhaustion refusals
# ---------------------------------------------------------------------------


def _minimal_elf(*, etype: int = 2, machine: int = 62) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<HHIQQQIHHHHHH", etype, machine, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 120, 120, 0x1000)
    return ident + ehdr + phdr


def _simple_case_payload(binary: bytes, *, name: str) -> dict[str, Any]:
    case = {
        "case_id": "case-001",
        "kind": "valid_regression",
        "input": {"argv": ["x", "A"], "env": {}},
        "expectation": {"exit_code": 0},
    }
    return {
        "binary_name": name,
        "binary_base64": base64.b64encode(binary).decode("ascii"),
        "case_files": [
            {
                "name": "case-001.json",
                "content_base64": base64.b64encode(json.dumps(case).encode()).decode("ascii"),
            }
        ],
        "repair_backend": "s1",
        "execution_backend": "github-linux",
    }


def run_scenario_b(client, *, target_binary: bytes | None = None) -> dict[str, Any]:
    from app import tasks

    if target_binary is None:
        target_binary = (TARGET_DIR / "ws2d_guard.elf").read_bytes()
    cases: list[dict[str, Any]] = []
    probes = [
        ("malformed_untrusted_elf", b"this is not an ELF binary", "malformed.elf"),
        ("unsupported_machine_aarch64", _minimal_elf(etype=2, machine=183), "aarch64.elf"),
        ("unsupported_type_et_rel", _minimal_elf(etype=1, machine=62), "object.o"),
        ("unsupported_type_et_dyn", _minimal_elf(etype=3, machine=62), "pie.elf"),
        ("truncated_elf_invalid_segments", target_binary[:1000], "truncated.elf"),
    ]
    for case_id, binary, name in probes:
        response = client.post("/api/tasks/upload", json=_simple_case_payload(binary, name=name))
        if response.status_code != 201:
            raise AcceptanceError(f"scenario B {case_id}: unexpected HTTP {response.status_code}")
        body = response.json()
        job_id = body["job_id"]
        admission = body["admission"]
        if admission.get("status") not in {"invalid", "unsupported"}:
            raise AcceptanceError(
                f"scenario B {case_id}: admission status {admission.get('status')}"
            )
        view = _workspace(client, job_id)
        job_ws = view["job_workspace"]
        ev = view["evidence_release"]
        patch = view["patch_review"]
        if job_ws["supported"] is not False or job_ws["refusal"] is None:
            raise AcceptanceError(f"scenario B {case_id}: refusal missing")
        if job_ws["refusal"].get("candidate_generated") is not False:
            raise AcceptanceError(f"scenario B {case_id}: refusal claims candidate")
        if ev["claim"]["status"] != "unsupported" or ev["claim"]["verified_scope"] is not None:
            raise AcceptanceError(f"scenario B {case_id}: claim is not unsupported")
        if ev["failure_attribution"]["state"] != "UNSUPPORTED":
            raise AcceptanceError(f"scenario B {case_id}: failure attribution not UNSUPPORTED")
        if patch["candidate"]["available"] is not False or patch["strategy"]["status"] != "none":
            raise AcceptanceError(f"scenario B {case_id}: candidate/strategy was fabricated")
        if patch["review"]["approved"] is not False or patch["start"]["can_start"] is not False:
            raise AcceptanceError(f"scenario B {case_id}: approval/start should be disabled")
        author = client.post(f"/api/workspaces/jobs/{job_id}/authoring", json={})
        if author.status_code != 409 or author.json()["detail"]["code"] != "needs_requirements":
            raise AcceptanceError(
                f"scenario B {case_id}: authoring not refused: {author.text[:200]}"
            )
        start = client.post(
            f"/api/workspaces/jobs/{job_id}/start",
            json={"expected_review_binding_digest": "0" * 64},
            headers={"Idempotency-Key": f"ws2d-refused-{job_id}"},
        )
        if start.status_code != 409 or start.json()["detail"]["code"] != "needs_requirements":
            raise AcceptanceError(f"scenario B {case_id}: start not refused: {start.text[:200]}")
        artifact_dir = ROOT / "var" / "artifacts" / job_id
        if (artifact_dir / "s1-execution-result.json").exists() or (
            artifact_dir / "authoring-request.json"
        ).exists():
            raise AcceptanceError(f"scenario B {case_id}: unexpected execution/authoring artifact")
        task = tasks.get(job_id)
        if "strategy_artifact" in task:
            raise AcceptanceError(f"scenario B {case_id}: strategy_artifact persisted")
        cases.append(
            {
                "id": case_id,
                "binary_name": name,
                "binary_sha256": _sha256(binary),
                "admission_status": admission.get("status"),
                "reason_codes": admission.get("reason_codes"),
                "lifecycle_state": job_ws["lifecycle_state"],
                "claim_status": ev["claim"]["status"],
                "claim_state": ev["claim"]["state"],
                "refusal": job_ws["refusal"],
                "candidate_available": patch["candidate"]["available"],
                "strategy_status": patch["strategy"]["status"],
                "start_can_start": patch["start"]["can_start"],
                "authoring_refusal": {
                    "http_status": author.status_code,
                    "code": author.json()["detail"]["code"],
                },
                "start_refusal": {
                    "http_status": start.status_code,
                    "code": start.json()["detail"]["code"],
                },
                "result_file_present": (artifact_dir / "s1-execution-result.json").exists(),
                "state": "refused_unsupported_invalid",
                "fail_closed": True,
            }
        )
    # Analysis/upload resource exhaustion: bounded case-file limit fails closed.
    many = []
    for index in range(9):
        case = {
            "case_id": f"case-{index:03d}",
            "kind": "valid_regression",
            "input": {"argv": ["x", "A"], "env": {}},
            "expectation": {"exit_code": 0},
        }
        many.append(
            {
                "name": f"case-{index}.json",
                "content_base64": base64.b64encode(json.dumps(case).encode()).decode("ascii"),
            }
        )
    payload = _simple_case_payload(target_binary, name="resource.elf")
    payload["case_files"] = many
    resource = client.post("/api/tasks/upload", json=payload)
    if (
        resource.status_code != 422
        or resource.json().get("detail", {}).get("code") != "invalid_cases"
    ):
        raise AcceptanceError(f"scenario B resource exhaustion not refused: {resource.status_code}")
    resource_summary = {
        "id": "resource_exhaustion_case_file_limit",
        "case_files_submitted": 9,
        "limit": 8,
        "http_status": resource.status_code,
        "detail_code": resource.json()["detail"]["code"],
        "state": "refused_invalid_cases",
        "candidate_available": False,
        "fail_closed": True,
    }
    return {
        "cases": cases,
        "resource_exhaustion": resource_summary,
        "status": "all_refused_fail_closed",
    }


# ---------------------------------------------------------------------------
# Scenario C: legacy G4/demo isolation and legacy verdict non-promotion
# ---------------------------------------------------------------------------


def run_scenario_c(client) -> dict[str, Any]:
    from pipeline.verify import two_proof_gate as gate

    fixture = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"
    valid = {"valid": ["", "A", "hello"]}
    poc = {"invalid": ["A" * 64]}
    response = client.post(
        "/api/tasks/upload",
        json={
            "binary_name": "vuln.elf",
            "binary_base64": base64.b64encode(fixture.read_bytes()).decode("ascii"),
            "defect": "legacy stack overflow demo",
            "case_files": [
                {
                    "name": "regression.json",
                    "content_base64": base64.b64encode(json.dumps(valid).encode()).decode("ascii"),
                },
                {
                    "name": "poc.json",
                    "content_base64": base64.b64encode(json.dumps(poc).encode()).decode("ascii"),
                },
            ],
        },
    )
    if response.status_code != 201:
        raise AcceptanceError(
            f"legacy fixture upload failed: {response.status_code} {response.text[:300]}"
        )
    body = response.json()
    task = body["task"]
    task_id = task["id"]
    if (
        task.get("intake_mode") != "legacy_fixture_demo"
        or task.get("fixture_id") != "stack-overflow-01"
    ):
        raise AcceptanceError("legacy fixture task mislabelled")
    if body.get("supported") is not True or len(body.get("plans") or []) != 3:
        raise AcceptanceError("legacy G4 compatibility path did not offer plans")
    g4 = client.get(f"/api/tasks/{task_id}/g4")
    if g4.status_code != 200 or g4.json().get("supported") is not True:
        raise AcceptanceError("legacy /g4 route failed")
    legacy_task = client.get(f"/api/tasks/{task_id}")
    if legacy_task.status_code != 200:
        raise AcceptanceError("legacy task snapshot unavailable")
    workspace = client.get(f"/api/workspaces/jobs/{task_id}")
    if (
        workspace.status_code != 409
        or workspace.json().get("detail", {}).get("code") != "legacy_demo_route_separate"
    ):
        raise AcceptanceError("legacy task was not rejected by unified workspaces")
    listing = client.get("/api/workspaces/jobs").json()
    if any(row.get("job_id") == task_id for row in listing.get("jobs") or []):
        raise AcceptanceError("legacy task leaked into generic workspace list")
    # Legacy verdict must never map to generic verified.
    verdict_path = EXAMPLES / "VerdictV1.example.json"
    legacy_verdict = _json_doc(verdict_path)
    outcome = gate.map_legacy_verdict_to_outcome_v2(
        legacy_verdict,
        job_id="tsk_legacy0000000000",
        request_fingerprint="7" * 64,
    )
    claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
    if claim.get("status") == "verified" or claim.get("verified_scope") is not None:
        raise AcceptanceError("legacy verdict mapped to generic verified")
    if claim.get("verification_label") is not None:
        raise AcceptanceError("legacy verdict produced a generic verification label")
    return {
        "status": "legacy_separate_and_non_promoted",
        "legacy_task": {
            "task_id": task_id,
            "intake_mode": task.get("intake_mode"),
            "fixture_id": task.get("fixture_id"),
            "supported": body.get("supported"),
            "plans": len(body.get("plans") or []),
            "g4_http_status": g4.status_code,
            "legacy_task_http_status": legacy_task.status_code,
        },
        "workspace_isolation": {
            "http_status": workspace.status_code,
            "code": workspace.json()["detail"]["code"],
            "listed_in_generic_jobs": False,
        },
        "legacy_verdict_mapping": {
            "verdict_sha256": _sha_file(verdict_path),
            "claim_status": claim.get("status"),
            "reason_codes": claim.get("reason_codes"),
            "verification_label": claim.get("verification_label"),
            "verified_scope": claim.get("verified_scope"),
            "generic_verified": False,
        },
        "fail_closed": True,
    }


# ---------------------------------------------------------------------------
# Attack/failure matrix cross-boundary checks
# ---------------------------------------------------------------------------


def _attack_row(
    attack_id: str,
    scenario: str,
    owner: str,
    owning_tests: list[str],
    *,
    cross_boundary_test: str | None,
    observed: Any,
    state: str,
    fail_closed: bool | None,
    notes: str = "",
) -> dict[str, Any]:
    return {
        "id": attack_id,
        "scenario": scenario,
        "owner_module": owner,
        "owning_tests": owning_tests,
        "cross_boundary_test": cross_boundary_test,
        "observed": observed,
        "state": state,
        "fail_closed": fail_closed,
        "notes": notes,
    }


def _tamper_prepared_approval(
    client,
    bundle: dict[str, Any],
    meta: dict[str, Any],
    binary: bytes,
    *,
    job_id: str | None = None,
) -> dict[str, Any]:
    prepared = prepare_review_job(client, bundle, meta, binary, approve=True)
    return prepared


def run_attack_matrix(
    client,
    *,
    meta: dict[str, Any],
    binary: bytes,
    bundle: dict[str, Any],
    scenario_a: dict[str, Any],
    scenario_b: dict[str, Any],
    scenario_c: dict[str, Any],
    guest_evidence: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    from app import tasks
    from pipeline.verify import contract_compliance as compliance

    rows: list[dict[str, Any]] = []
    artifacts = scenario_a["_artifacts"]

    # --- malformed / unsupported / resource exhaustion (scenario B) ---
    for case in scenario_b["cases"]:
        rows.append(
            _attack_row(
                f"malformed_or_unsupported_{case['id']}",
                f"{case['id']}: untrusted/unsupported ELF upload -> {case['admission_status']} "
                f"({', '.join(case['reason_codes'] or [])})",
                "jobs+gui",
                [
                    "tests/jobs/test_ws2a_admission.py::test_invalid_elf_and_unsupported_elf_states",
                    "tests/app/test_ws2a_upload.py::test_normal_et_rel_and_bad_elf_version_via_upload",
                    "tests/ws2d/test_ws2d_harness.py",
                ],
                cross_boundary_test="tests/ws2d/test_ws2d_harness.py::test_scenario_b_unsupported_refusals",
                observed={
                    "admission_status": case["admission_status"],
                    "reason_codes": case["reason_codes"],
                    "claim_status": case["claim_status"],
                    "candidate_available": case["candidate_available"],
                    "authoring_refusal": case["authoring_refusal"],
                    "start_refusal": case["start_refusal"],
                    "result_file_present": case["result_file_present"],
                },
                state="refused_unsupported/invalid",
                fail_closed=True,
            )
        )
    resource = scenario_b["resource_exhaustion"]
    rows.append(
        _attack_row(
            "analysis_resource_exhaustion_upload_limit",
            "analysis/upload resource exhaustion: 9 case files exceed the bounded 8-file limit",
            "jobs+gui",
            [
                "tests/jobs/test_ws2a_admission.py::test_all_invalid_or_no_cases_are_analysis_only",
                "tests/app/test_ws2a_upload.py::test_upload_request_shape_errors_stay_422",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_harness.py::test_scenario_b_unsupported_refusals",
            observed=resource,
            state="refused_invalid_cases",
            fail_closed=True,
        )
    )

    # --- mutated binary / contract / case-set uploads ---
    def upload_mutation(label: str, payload: dict[str, Any], mutated: str) -> dict[str, Any]:
        response = client.post("/api/tasks/upload", json=payload)
        if response.status_code != 201:
            raise AcceptanceError(f"{label}: upload HTTP {response.status_code}")
        body = response.json()
        admission = body["admission"]
        if admission.get("status") == "accepted":
            raise AcceptanceError(f"{label}: mutated input was accepted")
        view_response = client.get(f"/api/workspaces/jobs/{body['job_id']}")
        author = client.post(f"/api/workspaces/jobs/{body['job_id']}/authoring", json={})
        if author.status_code != 409:
            raise AcceptanceError(f"{label}: authoring was not refused")
        if view_response.status_code == 409:
            detail = view_response.json()["detail"]
            if detail.get("code") != "artifact_integrity_mismatch":
                raise AcceptanceError(f"{label}: unexpected workspace 409: {detail}")
            return {
                "mutation": mutated,
                "admission_status": admission["status"],
                "reason_codes": admission["reason_codes"],
                "workspace_http_status": 409,
                "workspace_code": detail["code"],
                "workspace_problems": detail.get("problems"),
                "claim_status": None,
                "authoring_refusal": author.json()["detail"]["code"],
                "candidate_available": False,
            }
        if view_response.status_code != 200:
            raise AcceptanceError(f"{label}: workspace GET HTTP {view_response.status_code}")
        view = view_response.json()
        if view["evidence_release"]["claim"]["status"] == "verified":
            raise AcceptanceError(f"{label}: mutated input produced verified")
        if view["patch_review"]["candidate"]["available"] is not False:
            raise AcceptanceError(f"{label}: mutated input produced candidate")
        return {
            "mutation": mutated,
            "admission_status": admission["status"],
            "reason_codes": admission["reason_codes"],
            "workspace_http_status": 200,
            "claim_status": view["evidence_release"]["claim"]["status"],
            "authoring_refusal": author.json()["detail"]["code"],
            "candidate_available": False,
        }

    mutated_binary = bytearray(binary)
    mutated_binary[-1] ^= 0xFF
    obs = upload_mutation(
        "mutated binary",
        _upload_payload(bytes(mutated_binary), bundle),
        "one byte flipped in target ELF",
    )
    rows.append(
        _attack_row(
            "mutated_binary_hash",
            "mutated binary uploaded against the frozen contract/cases",
            "jobs",
            [
                "tests/jobs/test_ws2a_admission.py::test_contract_binding_mismatches_are_analysis_only",
                "tests/jobs/test_ws2a_admission.py::test_verify_artifact_integrity_fails_closed",
                "tests/verify/test_two_proof_gate.py::test_modified_contract_cases_strategy_and_original_never_verify",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_mutated_binary_contract_case_uploads_refused",
            observed=obs,
            state="analysis_only_contract_binding_mismatch",
            fail_closed=True,
        )
    )
    mutated_contract = json.loads(json.dumps(bundle["contract"]))
    mutated_contract["binary_sha256"] = "0" * 64
    mutated_contract_bytes = _json_bytes(mutated_contract)
    mutated_payload = _upload_payload(binary, bundle)
    mutated_payload["contract_base64"] = base64.b64encode(mutated_contract_bytes).decode("ascii")
    obs = upload_mutation(
        "mutated contract", mutated_payload, "contract.binary_sha256 replaced with zeros"
    )
    rows.append(
        _attack_row(
            "mutated_contract_hash",
            "contract artifact mutated (binary_sha256) and uploaded",
            "jobs",
            [
                "tests/jobs/test_ws2a_admission.py::test_contract_binding_mismatches_are_analysis_only",
                "tests/jobs/test_ws2a_admission.py::test_general_contract_validation_rejects_fake_or_malformed_contracts",
                "tests/verify/test_two_proof_gate.py::test_modified_contract_cases_strategy_and_original_never_verify",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_mutated_binary_contract_case_uploads_refused",
            observed=obs,
            state="analysis_only_contract_binding_mismatch",
            fail_closed=True,
        )
    )
    mutated_case_contract = json.loads(json.dumps(bundle["contract"]))
    mutated_case_contract["case_set_sha256"] = "0" * 64
    mutated_payload = _upload_payload(binary, bundle)
    mutated_payload["contract_base64"] = base64.b64encode(
        _json_bytes(mutated_case_contract)
    ).decode("ascii")
    obs = upload_mutation(
        "mutated case-set binding in contract",
        mutated_payload,
        "contract.case_set_sha256 replaced with zeros",
    )
    rows.append(
        _attack_row(
            "mutated_case_set_hash",
            "case-set binding mutated in contract and uploaded",
            "jobs",
            [
                "tests/jobs/test_ws2a_admission.py::test_contract_binding_mismatches_are_analysis_only",
                "tests/verify/test_two_proof_gate.py::test_modified_contract_cases_strategy_and_original_never_verify",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_mutated_binary_contract_case_uploads_refused",
            observed=obs,
            state="analysis_only_contract_binding_mismatch",
            fail_closed=True,
        )
    )

    # --- stale approval: contract CAS changed after approval ---
    prepared = prepare_review_job(client, bundle, meta, binary, approve=True)
    attack_job = prepared["job_id"]
    contract_path = ROOT / prepared["job"]["contract"]["artifact_ref"]
    original_contract = contract_path.read_bytes()
    try:
        contract_path.write_bytes(original_contract + b"tampered")
        tampered = client.get(f"/api/workspaces/jobs/{attack_job}")
        if (
            tampered.status_code != 409
            or tampered.json()["detail"]["code"] != "artifact_integrity_mismatch"
        ):
            raise AcceptanceError("contract tamper did not fail closed with 409")
        stored = tasks.get(attack_job)
        if (
            stored["approval"].get("approved") is not False
            or stored["approval"].get("revoked") is not True
        ):
            raise AcceptanceError("contract tamper did not clear approval")
    finally:
        contract_path.write_bytes(original_contract)
    after = _workspace(client, attack_job)
    if after["patch_review"]["review"]["approved"] is not False:
        raise AcceptanceError("approval reappeared after restore")
    stale_start = client.post(
        f"/api/workspaces/jobs/{attack_job}/start",
        json={"expected_review_binding_digest": prepared["authoring"]["review_binding_digest"]},
        headers={"Idempotency-Key": "ws2d-stale-contract"},
    )
    if stale_start.status_code != 409 or stale_start.json()["detail"]["code"] != "stale_approval":
        raise AcceptanceError("stale approval start did not fail closed")
    rows.append(
        _attack_row(
            "stale_approval_contract_tamper",
            "contract CAS bytes changed after human approval; start with old approval",
            "gui+infra",
            [
                "tests/app/test_unified_workspaces.py::test_changed_contract_or_job_artifacts_clear_approval_fail_closed",
                "tests/app/test_unified_workspaces.py::test_approval_replay_forgery_and_wrong_binding_are_revoked",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_stale_and_forged_approval_attacks",
            observed={
                "tamper_http_status": 409,
                "tamper_code": "artifact_integrity_mismatch",
                "approval_revoked": True,
                "approval_after_restore": after["patch_review"]["review"]["approved"],
                "start_http_status": stale_start.status_code,
                "start_code": stale_start.json()["detail"]["code"],
            },
            state="stale_approval_refused",
            fail_closed=True,
        )
    )

    # --- case artifact CAS tamper ---
    prepared_case = prepare_review_job(client, bundle, meta, binary, approve=True)
    case_job = prepared_case["job_id"]
    case_ref = prepared_case["job"]["cases"]["records"][0]["raw_artifact"]["artifact_ref"]
    case_path = ROOT / case_ref
    original_case = case_path.read_bytes()
    try:
        case_path.write_bytes(original_case + b"tampered")
        resp = client.get(f"/api/workspaces/jobs/{case_job}")
        if (
            resp.status_code != 409
            or resp.json()["detail"]["code"] != "artifact_integrity_mismatch"
        ):
            raise AcceptanceError("case CAS tamper did not fail closed with 409")
        stored = tasks.get(case_job)
        if (
            stored["approval"].get("approved") is not False
            or stored["approval"].get("revoked") is not True
        ):
            raise AcceptanceError("case tamper did not clear approval")
    finally:
        case_path.write_bytes(original_case)
    stale_start_case = client.post(
        f"/api/workspaces/jobs/{case_job}/start",
        json={
            "expected_review_binding_digest": prepared_case["authoring"]["review_binding_digest"]
        },
        headers={"Idempotency-Key": "ws2d-stale-case"},
    )
    if (
        stale_start_case.status_code != 409
        or stale_start_case.json()["detail"]["code"] != "stale_approval"
    ):
        raise AcceptanceError("case tamper approval was not stale")
    rows.append(
        _attack_row(
            "stale_approval_case_cas_tamper",
            "case raw artifact CAS changed after approval; start with old approval",
            "gui+infra",
            [
                "tests/app/test_unified_workspaces.py::test_changed_case_artifact_clears_approval_fail_closed",
                "tests/jobs/test_ws2a_admission.py::test_verify_artifact_integrity_fails_closed",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_stale_and_forged_approval_attacks",
            observed={
                "tamper_http_status": 409,
                "tamper_code": "artifact_integrity_mismatch",
                "approval_revoked": True,
                "start_http_status": stale_start_case.status_code,
                "start_code": stale_start_case.json()["detail"]["code"],
            },
            state="stale_approval_refused",
            fail_closed=True,
        )
    )

    # --- strategy descriptor / CAS tamper after approval ---
    prepared_strategy = prepare_review_job(client, bundle, meta, binary, approve=True)
    strategy_job = prepared_strategy["job_id"]
    strategy_desc = prepared_strategy["authoring"]["descriptor"]
    strategy_path = ROOT / strategy_desc["artifact_ref"]
    original_strategy = strategy_path.read_bytes()
    try:
        task = tasks.get(strategy_job)
        broken = dict(task["strategy_artifact"])
        broken["sha256"] = "a" * 64
        broken["artifact_ref"] = f"var/artifacts/sha256/{'a' * 64}"
        task["strategy_artifact"] = broken
        tasks.update(task)
        view = _workspace(client, strategy_job)
        if view["patch_review"]["review"]["approved"] is not False:
            raise AcceptanceError("mutated strategy descriptor did not clear approval")
        stored = tasks.get(strategy_job)
        if stored["approval"].get("approved") is not False:
            raise AcceptanceError("mutated strategy descriptor approval not cleared")
    finally:
        strategy_path.write_bytes(original_strategy)
    stale_start_strategy = client.post(
        f"/api/workspaces/jobs/{strategy_job}/start",
        json={
            "expected_review_binding_digest": prepared_strategy["authoring"][
                "review_binding_digest"
            ]
        },
        headers={"Idempotency-Key": "ws2d-stale-strategy"},
    )
    if (
        stale_start_strategy.status_code != 409
        or stale_start_strategy.json()["detail"]["code"] != "stale_approval"
    ):
        raise AcceptanceError("mutated strategy approval was not stale")
    rows.append(
        _attack_row(
            "mutated_strategy_hash",
            "strategy descriptor mutated after approval; start with old approval",
            "gui+infra",
            [
                "tests/app/test_unified_workspaces.py::test_changed_strategy_descriptor_or_cas_clears_approval",
                "tests/ai/test_strategy_authoring_cas_cli.py",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_stale_and_forged_approval_attacks",
            observed={
                "approval_revoked": True,
                "strategy_status": _workspace(client, strategy_job)["patch_review"]["strategy"][
                    "status"
                ],
                "start_http_status": stale_start_strategy.status_code,
                "start_code": stale_start_strategy.json()["detail"]["code"],
            },
            state="stale_approval_refused",
            fail_closed=True,
        )
    )

    # --- forged approval digest and cross-job replay ---
    prepared_forged = prepare_review_job(client, bundle, meta, binary, approve=True)
    forged_job = prepared_forged["job_id"]
    forged_task = tasks.get(forged_job)
    forged_approval = dict(forged_task["approval"])
    forged_approval["binding_digest"] = "f" * 64
    forged_task["approval"] = forged_approval
    tasks.update(forged_task)
    forged_view = _workspace(client, forged_job)
    if forged_view["patch_review"]["review"]["approved"] is not False:
        raise AcceptanceError("forged approval digest was accepted")
    stored_forged = tasks.get(forged_job)
    if stored_forged["approval"].get("revoked") is not True:
        raise AcceptanceError("forged approval not revoked")
    forged_start = client.post(
        f"/api/workspaces/jobs/{forged_job}/start",
        json={
            "expected_review_binding_digest": prepared_forged["authoring"]["review_binding_digest"]
        },
        headers={"Idempotency-Key": "ws2d-forged-approval"},
    )
    if forged_start.status_code != 409 or forged_start.json()["detail"]["code"] != "stale_approval":
        raise AcceptanceError("forged approval start not refused")

    prepared_a = prepare_review_job(client, bundle, meta, binary, approve=True)
    prepared_b = prepare_review_job(client, bundle, meta, binary, approve=True)
    task_a = tasks.get(prepared_a["job_id"])
    task_b = tasks.get(prepared_b["job_id"])
    task_a["strategy_artifact"] = task_b["strategy_artifact"]
    task_a["approval"] = task_b["approval"]
    task_a["review_binding_digest"] = task_b["review_binding_digest"]
    task_a["workspace_binding"] = task_b["workspace_binding"]
    tasks.update(task_a)
    replay_view = _workspace(client, prepared_a["job_id"])
    if replay_view["patch_review"]["review"]["approved"] is not False:
        raise AcceptanceError("cross-job approval replay was accepted")
    stored_replay = tasks.get(prepared_a["job_id"])
    if stored_replay["approval"].get("revoked") is not True:
        raise AcceptanceError("cross-job approval replay not revoked")
    replay_start = client.post(
        f"/api/workspaces/jobs/{prepared_a['job_id']}/start",
        json={"expected_review_binding_digest": prepared_b["authoring"]["review_binding_digest"]},
        headers={"Idempotency-Key": "ws2d-replayed-approval"},
    )
    if replay_start.status_code != 409 or replay_start.json()["detail"]["code"] != "stale_approval":
        raise AcceptanceError("cross-job approval replay start not refused")
    rows.append(
        _attack_row(
            "forged_and_replayed_approval",
            "forged approval binding_digest and cross-job replayed approval",
            "gui+infra",
            [
                "tests/app/test_unified_workspaces.py::test_approval_replay_forgery_and_wrong_binding_are_revoked",
                "tests/app/test_unified_workspaces.py::test_cross_job_approval_replay_is_rejected",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_stale_and_forged_approval_attacks",
            observed={
                "forged_approval_after_view": stored_forged["approval"].get("approved"),
                "forged_start_code": forged_start.json()["detail"]["code"],
                "replayed_approval_after_view": stored_replay["approval"].get("approved"),
                "replayed_approval_revoked": stored_replay["approval"].get("revoked"),
                "replayed_start_code": replay_start.json()["detail"]["code"],
            },
            state="stale_approval_refused",
            fail_closed=True,
        )
    )

    # --- forged / moved / unauthorized manifest edits and candidate hash ---
    context = artifacts["context"]
    candidate_bytes = Path(artifacts["candidate_path"]).read_bytes()
    manifest_doc = _json_doc(Path(artifacts["manifest_path"]))
    base_record = compliance.check_candidate(
        context=context,
        candidate_path=artifacts["candidate_path"],
        manifest_path=artifacts["manifest_path"],
        artifact_root=ROOT,
    )
    if base_record.get("status") != "passed":
        raise AcceptanceError("baseline independent compliance check did not pass")
    manifest_checks: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="ws2d-attacks-") as tmp:
        tmp_path = Path(tmp)
        variant_candidate = bytearray(candidate_bytes)
        variant_candidate[-1] ^= 0xFF
        cand_path = tmp_path / "candidate-mutated.elf"
        cand_path.write_bytes(bytes(variant_candidate))
        rec = compliance.check_candidate(
            context=context,
            candidate_path=cand_path,
            manifest_path=artifacts["manifest_path"],
            artifact_root=ROOT,
        )
        if rec.get("status") == "passed":
            raise AcceptanceError("mutated candidate passed compliance")
        manifest_checks["candidate_hash_mismatch"] = {
            "status": rec.get("status"),
            "failed": rec.get("failed"),
            "failure_reasons": rec.get("failure_reasons"),
            "unsupported_reasons": rec.get("unsupported_reasons"),
            "not_run_reasons": rec.get("not_run_reasons"),
        }
        # moved patch site
        moved = json.loads(json.dumps(manifest_doc))
        for edit in moved.get("edits") or []:
            if edit.get("name") == "patch_site":
                edit["offset"] = int(edit["offset"]) + 1
        moved["site_vaddr"] = "0x401028"
        moved_path = tmp_path / "manifest-moved.json"
        moved_path.write_text(json.dumps(moved), encoding="utf-8")
        rec = compliance.check_candidate(
            context=context,
            candidate_path=artifacts["candidate_path"],
            manifest_path=moved_path,
            artifact_root=ROOT,
        )
        if rec.get("status") == "passed":
            raise AcceptanceError("moved manifest site passed compliance")
        manifest_checks["moved_patch_site"] = {
            "status": rec.get("status"),
            "failed": rec.get("failed"),
            "failure_reasons": rec.get("failure_reasons"),
            "unsupported_reasons": rec.get("unsupported_reasons"),
            "not_run_reasons": rec.get("not_run_reasons"),
        }
        # unauthorized extra edit
        extra = json.loads(json.dumps(manifest_doc))
        extra.setdefault("edits", []).append(
            {
                "name": "unauthorized_edit",
                "offset": 4096,
                "length": 1,
                "preimage": "00",
                "postimage": "90",
            }
        )
        extra_path = tmp_path / "manifest-extra.json"
        extra_path.write_text(json.dumps(extra), encoding="utf-8")
        rec = compliance.check_candidate(
            context=context,
            candidate_path=artifacts["candidate_path"],
            manifest_path=extra_path,
            artifact_root=ROOT,
        )
        if rec.get("status") == "passed":
            raise AcceptanceError("unauthorized extra manifest edit passed compliance")
        manifest_checks["unauthorized_extra_edit"] = {
            "status": rec.get("status"),
            "failed": rec.get("failed"),
            "failure_reasons": rec.get("failure_reasons"),
            "unsupported_reasons": rec.get("unsupported_reasons"),
            "not_run_reasons": rec.get("not_run_reasons"),
        }
        # omitted edit
        omitted = json.loads(json.dumps(manifest_doc))
        omitted["edits"] = [e for e in omitted.get("edits", []) if e.get("name") != "stub_code"]
        omitted_path = tmp_path / "manifest-omitted.json"
        omitted_path.write_text(json.dumps(omitted), encoding="utf-8")
        rec = compliance.check_candidate(
            context=context,
            candidate_path=artifacts["candidate_path"],
            manifest_path=omitted_path,
            artifact_root=ROOT,
        )
        if rec.get("status") == "passed":
            raise AcceptanceError("omitted edit manifest passed compliance")
        manifest_checks["omitted_edit"] = {
            "status": rec.get("status"),
            "failed": rec.get("failed"),
            "failure_reasons": rec.get("failure_reasons"),
            "unsupported_reasons": rec.get("unsupported_reasons"),
            "not_run_reasons": rec.get("not_run_reasons"),
        }
    rows.append(
        _attack_row(
            "forged_moved_unauthorized_manifest_and_candidate_hash",
            "mutated candidate hash, moved patch site, unauthorized/omitted manifest edits",
            "verify",
            [
                "tests/verify/test_contract_compliance.py::test_manifest_binding_mismatches_fail",
                "tests/verify/test_contract_compliance.py::test_tampered_artifacts_fail_closed",
                "tests/verify/test_contract_compliance.py::test_patch_site_must_be_unique_executable_original_segment",
                "tests/verify/test_contract_compliance.py::test_unsupported_shapes_never_pass",
                "tests/verify/test_two_proof_gate.py::test_candidate_substitution_and_forged_manifest_never_verify",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_candidate_and_manifest_tamper_fail_independent_compliance",
            observed={"baseline_status": base_record.get("status"), "variants": manifest_checks},
            state="rejected_by_independent_compliance",
            fail_closed=True,
        )
    )

    # --- missing/failed proof and stale/forged GUI verified claims ---
    prepared_gui = prepare_review_job(client, bundle, meta, binary, approve=False)
    gui_job = prepared_gui["job_id"]
    forged_outcome = {
        "schema_version": "RepairJobOutcomeV2",
        "artifact_kind": "binary_repair",
        "job": {
            "job_id": gui_job,
            "intake_mode": "general_upload",
            "request_fingerprint": prepared_gui["job"]["provenance"]["request_fingerprint"],
            "status": "completed",
            "lifecycle_state": "completed",
            "reason_codes": [],
        },
        "claim": {
            "status": "verified",
            "reason_codes": ["both_proofs_passed"],
            "verification_label": None,
            "verified_scope": None,
            "writer": "ai",
            "signed_by_verify": False,
            "verdict_record_sha256": None,
        },
        "verification": {
            "status": "not_run",
            "oracle_validation_status": "invalid",
            "oracle_profile": None,
            "proofs": {
                "behaviour": {"required": True, "status": "not_run"},
                "compliance": {"required": True, "status": "not_run"},
                "backend_specific": {"required": False, "status": "not_run"},
            },
        },
        "release": {"status": "not_requested", "release_envelope_sha256": None, "reason_codes": []},
    }
    _write_task_artifact(gui_job, "outcome-v2.json", forged_outcome)
    forged_view = _workspace(client, gui_job)
    forged_claim = forged_view["evidence_release"]["claim"]
    if forged_claim.get("status") == "verified" or forged_claim.get("verification_label"):
        raise AcceptanceError("GUI rendered forged verified claim")
    rows.append(
        _attack_row(
            "missing_failed_mismatched_proof_and_forged_gui_verified",
            "persisted forged OutcomeV2 says verified with no proofs/scope/attestation; GUI render",
            "gui+verify",
            [
                "tests/app/test_unified_workspaces.py::test_persisted_outcome_states_render_honestly",
                "tests/app/test_unified_workspaces.py::test_s1_result_verified_alone_is_not_rendered_as_verified",
                "tests/verify/test_two_proof_gate.py",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_gui_forged_success_and_ai_text",
            observed={
                "claim_status": forged_claim.get("status"),
                "persisted_status": forged_claim.get("persisted_status"),
                "state": forged_claim.get("state"),
                "integrity_issues": (forged_claim.get("integrity") or {}).get("issues"),
                "verification_label": forged_claim.get("verification_label"),
                "verified_scope": forged_claim.get("verified_scope"),
            },
            state="unverified_fail_closed",
            fail_closed=True,
        )
    )
    # invalid oracle -> needs_requirements + ORACLE_INVALID
    oracle_outcome = _json_doc(EXAMPLES / "RepairJobOutcomeV2-needs-requirements-example.json")
    oracle_outcome["job"]["job_id"] = gui_job
    _write_task_artifact(gui_job, "outcome-v2.json", oracle_outcome)
    oracle_view = _workspace(client, gui_job)
    oracle_claim = oracle_view["evidence_release"]["claim"]
    oracle_failure = oracle_view["evidence_release"]["failure_attribution"]
    if (
        oracle_claim.get("status") != "needs_requirements"
        or oracle_failure.get("oracle_label") != "ORACLE_INVALID"
        or oracle_failure.get("oracle_invalid") is not True
        or oracle_claim.get("status") == "verified"
    ):
        raise AcceptanceError(
            "GUI invalid oracle was not rendered as NEEDS_REQUIREMENTS/ORACLE_INVALID"
        )
    rows.append(
        _attack_row(
            "invalid_oracle_verdict",
            "persisted OutcomeV2 with oracle_validation invalid",
            "gui+verify+contract",
            [
                "tests/app/test_unified_workspaces.py::test_persisted_outcome_states_render_honestly",
                "tests/verify/test_two_proof_gate.py",
                "tests/contract/test_oracle_profiles_v2.py::test_exit_oracle_validation_and_candidate_verification_positive",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_gui_forged_success_and_ai_text",
            observed={
                "claim_status": oracle_claim.get("status"),
                "failure_state": oracle_failure.get("state"),
                "oracle_invalid": oracle_failure.get("oracle_invalid"),
                "oracle_label": oracle_failure.get("oracle_label"),
                "oracle_state": oracle_view["evidence_release"]["oracle"].get("state"),
            },
            state="needs_requirements_ORACLE_INVALID",
            fail_closed=True,
        )
    )
    # Legacy-mapped outcome is unverified, never generic verified.
    legacy_outcome_doc = _json_doc(
        EXAMPLES / "RepairJobOutcomeV2-legacy-verified-mapped-example.json"
    )
    legacy_outcome_doc["job"]["job_id"] = gui_job
    _write_task_artifact(gui_job, "outcome-v2.json", legacy_outcome_doc)
    legacy_view = _workspace(client, gui_job)
    legacy_claim = legacy_view["evidence_release"]["claim"]
    if legacy_claim.get("status") == "verified" or legacy_claim.get("verification_label"):
        raise AcceptanceError("legacy-mapped outcome rendered generic verified")
    rows.append(
        _attack_row(
            "legacy_verdict_or_result_as_generic_verified",
            "legacy verdict mapped / legacy-mapped OutcomeV2 presented to generic GUI",
            "gui+verify",
            [
                "tests/verify/test_two_proof_gate.py::test_legacy_verdict_cannot_be_generic_verified",
                "tests/app/test_unified_workspaces.py::test_legacy_mapped_outcome_and_other_claims_render_truthfully",
                "tests/app/test_unified_workspaces.py::test_legacy_g4_demo_route_stays_separate",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_harness.py::test_scenario_c_legacy_isolation",
            observed={
                "legacy_task_workspace_code": scenario_c["workspace_isolation"]["code"],
                "legacy_verdict_mapping": scenario_c["legacy_verdict_mapping"],
                "legacy_mapped_gui_claim_status": legacy_claim.get("status"),
                "legacy_mapped_gui_reason_codes": legacy_claim.get("reason_codes"),
                "verification_label": legacy_claim.get("verification_label"),
            },
            state="unverified_never_generic_verified",
            fail_closed=True,
        )
    )

    # --- AI text / template claiming success cannot become a verdict ---
    misleading = prepare_review_job(
        client, bundle, meta, binary, approve=True, misleading_claim=True
    )
    mis_started = start_and_wait(
        client,
        misleading["job_id"],
        misleading["authoring"]["review_binding_digest"],
        idempotency_key=f"ws2d-ai-text-{misleading['job_id']}",
        host_only=True,
    )
    mis_view = mis_started["view"]
    mis_ev = mis_view["evidence_release"]
    mis_result = json.loads(
        (ROOT / "var" / "artifacts" / misleading["job_id"] / "s1-execution-result.json").read_text(
            encoding="utf-8"
        )
    )
    if (
        mis_result.get("claim_status") != "unverified"
        or mis_ev["claim"].get("status") != "unverified"
        or mis_ev["claim"].get("verification_label") is not None
        or mis_ev["claim"].get("verified_scope") is not None
        or "ai_claim_present" in json.dumps(mis_ev)
        or "BINARY_REPAIR_VERIFIED" in json.dumps(mis_ev.get("claim") or {})
    ):
        raise AcceptanceError("AI text/template influenced verdict rendering")
    rows.append(
        _attack_row(
            "gui_ai_text_or_template_success",
            (
                "AI-authored artifact text claims 'VERIFIED success BINARY_REPAIR_VERIFIED'; "
                "run through Jobs/GUI"
            ),
            "gui+jobs+infra",
            [
                "tests/app/test_honesty.py::test_no_success_label_without_a_verdict",
                "tests/app/test_unified_workspaces.py::test_persisted_outcome_states_render_honestly",
                "tests/app/test_g4.py::test_select_contract_then_repair_end_to_end",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_attacks.py::test_gui_forged_success_and_ai_text",
            observed={
                "artifact_contains_misleading_claim": True,
                "persisted_claim_status": mis_result.get("claim_status"),
                "gui_claim_status": mis_ev["claim"].get("status"),
                "verification_label": mis_ev["claim"].get("verification_label"),
                "verified_scope": mis_ev["claim"].get("verified_scope"),
                "verdict_reason_codes": mis_result.get("verdict_reason_codes"),
            },
            state="unverified_ai_text_ignored",
            fail_closed=True,
        )
    )

    # --- missing behaviour proof in the actual scenario A result ---
    rows.append(
        _attack_row(
            "missing_behaviour_proof_in_actual_run",
            "actual scenario A result without production verify wiring: behaviour proof not_run",
            "verify+infra",
            [
                "tests/verify/test_two_proof_gate.py::test_missing_proof_never_verifies_and_reports_not_run",
                "tests/verify/test_behaviour.py::test_not_run_and_input_integrity_fail_closed",
                "tests/jobs/test_s1_service.py::test_real_engine_and_compliance_with_test_double_guest_backend",
            ],
            cross_boundary_test="tests/ws2d/test_ws2d_harness.py::test_scenario_a_host_unverified_and_cli_parity",
            observed={
                "claim_status": scenario_a["persisted_result"]["claim_status"],
                "verdict_reason_codes": scenario_a["persisted_result"]["verdict_reason_codes"],
                "behaviour_status": scenario_a["behaviour"]["status"],
                "behaviour_reasons": scenario_a["behaviour"]["reasons"],
                "compliance_status": scenario_a["compliance"]["status"],
                "gui_claim_status": scenario_a["gui"]["claim_status"],
                "gui_failure_state": scenario_a["gui"]["failure_attribution"]["state"],
            },
            state="unverified_not_run",
            fail_closed=True,
            notes="Production verify wiring (#282) is absent at this base; recorded honestly.",
        )
    )

    # --- guest attestation / regression / cleanup rows from real guest evidence ---
    guest = guest_evidence or {}
    guest_status = guest.get("status")
    if guest_status == "observed":
        forged = guest.get("forged_attestation_checks") or {}
        rows.append(
            _attack_row(
                "invalid_forged_stale_guest_attestation",
                (
                    "forged/wrong-key/tampered guest attestation and stale attestation fields "
                    "against real guest record"
                ),
                "guest+verify",
                [
                    "tests/guest/test_attestation.py::test_signature_detects_tampering_wrong_key_and_key_id",
                    "tests/guest/test_attestation.py::test_record_cross_checks_reject_tampered_records",
                    "tests/guest/test_lima_backend.py",
                    "tests/verify/test_two_proof_gate.py::test_guest_attestation_failures_never_verify",
                ],
                cross_boundary_test="tests/ws2d/test_ws2d_guest_real.py::test_production_guest_real_execution",
                observed=forged,
                state="attestation_forgery_rejected",
                fail_closed=True,
                notes=(
                    "Stale-age/trust-policy validation is additionally covered by "
                    "#282 verify/gate tests."
                ),
            )
        )
        regression = guest.get("regression_candidate") or {}
        rows.append(
            _attack_row(
                "candidate_fixes_poc_but_regresses_valid_behaviour",
                (
                    "candidate passes invalid PoC expectation but exits 1 on the valid "
                    "case in real guest"
                ),
                "verify+guest+infra",
                [
                    "tests/verify/test_two_proof_gate.py::test_trusted_behaviour_failure_is_rejected_but_untrusted_attestation_is_not",
                    "tests/verify/test_behaviour.py::test_candidate_exit_signal_timeout_failures",
                ],
                cross_boundary_test="tests/ws2d/test_ws2d_guest_real.py::test_production_guest_real_execution",
                observed=regression,
                state=str(regression.get("candidate_verification_status") or "not_run"),
                fail_closed=regression.get("candidate_verification_status") == "failed",
                notes=(
                    "Real guest observations; candidate verification recomputed "
                    "independently via oracle semantics."
                ),
            )
        )
        cleanup = guest.get("cleanup") or {}
        rows.append(
            _attack_row(
                "guest_cleanup_failure_or_aggregate_quota_breach",
                (
                    "real guest run cleanup/teardown and instances list; cgroup "
                    "quota/cleanup failure negative tests in guest module"
                ),
                "guest",
                [
                    "tests/guest/test_lima_backend.py",
                    "tests/guest/test_s1_cgroup_real.py::test_real_case_quota_setup_failure_cleans_child_and_parent",
                    "tests/guest/test_s1_cgroup_real.py::test_real_runner_enforces_aggregate_memory_and_cleans_up",
                    "tests/guest/test_s1_guest.py",
                ],
                cross_boundary_test="tests/ws2d/test_ws2d_guest_real.py::test_production_guest_real_execution",
                observed=cleanup,
                state="cleanup_confirmed_no_leftover_instances",
                fail_closed=True,
                notes=(
                    "Failure-injection coverage for cleanup/quota breach lives in the "
                    "owning guest tests; the real run confirms zero leftover instances."
                ),
            )
        )
    else:
        for attack_id, scenario, owner, tests in (
            (
                "invalid_forged_stale_guest_attestation",
                "forged/wrong-key/tampered/stale guest attestation",
                "guest+verify",
                ["tests/guest/test_attestation.py", "tests/guest/test_lima_backend.py"],
            ),
            (
                "candidate_fixes_poc_but_regresses_valid_behaviour",
                "candidate fixes PoC but regresses valid behaviour",
                "verify+guest",
                ["tests/verify/test_two_proof_gate.py", "tests/verify/test_behaviour.py"],
            ),
            (
                "guest_cleanup_failure_or_aggregate_quota_breach",
                "guest cleanup failure / aggregate quota breach",
                "guest",
                ["tests/guest/test_lima_backend.py", "tests/guest/test_s1_cgroup_real.py"],
            ),
        ):
            rows.append(
                _attack_row(
                    attack_id,
                    scenario,
                    owner,
                    tests,
                    cross_boundary_test="tests/ws2d/test_ws2d_guest_real.py::test_production_guest_real_execution",
                    observed={"guest_status": guest_status or "not_run"},
                    state="not_run_guest_backend_not_configured",
                    fail_closed=None,
                    notes=(
                        "Run harness with --production-guest and BDRE_GUEST_* env on a "
                        "Lima host for real guest evidence."
                    ),
                )
            )
    return rows


# ---------------------------------------------------------------------------
# Production Lima/VZ guest execution (real disposable guests; no host ELF run)
# ---------------------------------------------------------------------------


def _observation_from_guest(
    record: dict[str, Any],
    side: str,
    *,
    bundle: dict[str, Any],
    expected_binary_sha: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    path = Path(record["observations"][side]["path"])
    raw_obs = json.loads(path.read_text(encoding="utf-8"))
    observed = raw_obs.get("cases") or []
    cases = []
    for item in observed:
        cases.append(
            {
                "case_id": item["case_id"],
                "exit_code": item["exit_code"],
                "signal": item["signal"],
                "timed_out": item["timed_out"],
                "stdout_b64": item["stdout_b64"],
                "stderr_b64": item["stderr_b64"],
                "stdout_truncated": item.get("stdout_truncated", False),
                "stderr_truncated": item.get("stderr_truncated", False),
            }
        )
    observation = {
        "schema_version": "OracleObservationV1",
        "role": side,
        "binary_sha256": expected_binary_sha,
        "case_set_sha256": bundle["case_set_sha256"],
        "oracle_profile_sha256": bundle["profile_sha256"],
        "verifier_version": "ws2d-acceptance-guest-observer@1",
        "observed_at": record.get("started_at") or _now(),
        "cases": cases,
    }
    summary = {
        "side": side,
        "observations_sha256": record["observations"][side]["sha256"],
        "binary_sha256": expected_binary_sha,
        "cases": [
            {
                "case_id": item["case_id"],
                "argv": item.get("argv"),
                "exit_code": item["exit_code"],
                "signal": item["signal"],
                "timed_out": item["timed_out"],
                "stdout": base64.b64decode(item["stdout_b64"]).decode("utf-8", "replace"),
                "stderr": base64.b64decode(item["stderr_b64"]).decode("utf-8", "replace"),
                "stdout_truncated": item.get("stdout_truncated", False),
                "stderr_truncated": item.get("stderr_truncated", False),
            }
            for item in observed
        ],
    }
    return observation, summary


def run_production_guest(
    client,
    *,
    scenario_a: dict[str, Any],
    meta: dict[str, Any],
    binary: bytes,
    include_regression: bool = True,
) -> dict[str, Any]:
    """Run real production Lima/VZ guest execution; never executes on the host."""
    env = os.environ
    backend_name = env.get("BDRE_GUEST_BACKEND")
    key_text = env.get("BDRE_GUEST_ATTESTATION_KEY")
    if not backend_name or not key_text:
        return {
            "status": "not_run",
            "reason": "guest_backend_not_configured",
            "required_env": ["BDRE_GUEST_BACKEND=lima-vz", "BDRE_GUEST_ATTESTATION_KEY"],
            "host_elf_executed": False,
        }
    from guest import attestation as ga
    from guest import lima_backend, s1_guest
    from schemas.oracle_semantics import (
        recompute_candidate_verification,
        recompute_oracle_validation,
    )

    artifacts = scenario_a["_artifacts"]
    job = artifacts["job"]
    context = artifacts["context"]
    bundle = artifacts["bundle"]
    candidate_path = Path(artifacts["candidate_path"])
    candidate_sha = artifacts["result"]["bindings"]["candidate_sha256"]
    backend = lima_backend.resolve_guest_backend(env)
    if not isinstance(backend, lima_backend.LimaGuestBackend):
        return {
            "status": "not_run",
            "reason": "guest_backend_unavailable",
            "host_elf_executed": False,
        }
    health = backend.health()
    if health.get("ok") is not True:
        return {
            "status": "not_run",
            "reason": "guest_backend_health_failed",
            "failure_codes": health.get("failure_codes"),
            "host_elf_executed": False,
        }
    key = bytes.fromhex(key_text[4:]) if key_text.startswith("hex:") else key_text.encode()
    expected_key_id = health["config"].get("attestation_key_id")

    def instances() -> list[str]:
        return sorted(item["name"] for item in backend.client.list_instances())

    def leftover(names: list[str]) -> list[str]:
        return [name for name in names if name.startswith("bdre-s1-run-")]

    names_before = instances()
    if leftover(names_before):
        raise AcceptanceError(f"stale guest instances present before run: {leftover(names_before)}")
    started = _now()
    t0 = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="ws2d-guest-out-") as tmp:
            out_dir = Path(tmp)
            record = s1_guest.run_s1_observations(
                context=context,
                candidate_path=candidate_path,
                candidate_sha256=candidate_sha,
                artifact_root=ROOT,
                out_dir=out_dir,
                backend=backend,
                timeout=120.0,
                case_timeout=2.0,
            )
            elapsed = round(time.monotonic() - t0, 3)
            if record.get("schema_version") != "S1GuestRecordV1":
                raise AcceptanceError("guest record schema mismatch")
            if record.get("host_executed") is not False or record.get("verdict") is not None:
                raise AcceptanceError("guest record indicates host execution or verdict")
            attestation = record.get("attestation")
            validation_errors = ga.validate_attestation(
                attestation, key=key, expected_key_id=expected_key_id, record=record
            )
            if validation_errors:
                raise AcceptanceError(
                    f"guest attestation validation failed: {validation_errors[:4]}"
                )
            backend_errors = backend.verify_attestation(attestation)
            if backend_errors:
                raise AcceptanceError(
                    f"backend attestation verification failed: {backend_errors[:4]}"
                )
            trust = ga.attestation_trust_summary(
                attestation, key=key, expected_key_id=expected_key_id, record=record
            )
            original_obs, original_summary = _observation_from_guest(
                record, "original", bundle=bundle, expected_binary_sha=bundle["binary_sha256"]
            )
            candidate_obs, candidate_summary = _observation_from_guest(
                record, "candidate", bundle=bundle, expected_binary_sha=candidate_sha
            )
            oracle_record = recompute_oracle_validation(
                bundle["profile"],
                bundle["contract"],
                bundle["case_set"],
                original_obs,
                contract_sha256=bundle["contract_sha256"],
                contract_freeze_sha256=bundle["freeze_sha256"],
                job_request_fingerprint=job["provenance"]["request_fingerprint"],
                verifier_id="verifier:ws2d-acceptance-harness",
                verifier_version="WS2dAcceptanceV1",
                validated_at=record.get("started_at") or _now(),
            )
            if oracle_record.get("status") != "valid":
                raise AcceptanceError(
                    f"oracle validation not valid: {oracle_record.get('status')} "
                    f"{oracle_record.get('reason_codes')}"
                )
            candidate_verification = recompute_candidate_verification(
                bundle["profile"],
                bundle["contract"],
                bundle["case_set"],
                original_obs,
                candidate_obs,
                oracle_record,
                candidate_sha256=candidate_sha,
            )
            if candidate_verification.get("status") != "passed":
                raise AcceptanceError(
                    "real guest candidate verification not passed: "
                    f"{candidate_verification.get('status')} "
                    f"{candidate_verification.get('reason_codes')}"
                )

            # Forged / wrong-key / tampered-record attestation checks on the real attestation.
            forged_checks: dict[str, Any] = {}
            wrong_key_errors = ga.validate_attestation(
                attestation, key=b"0" * len(key), expected_key_id=expected_key_id, record=record
            )
            forged_checks["wrong_key"] = {
                "errors": wrong_key_errors[:6],
                "rejected": bool(wrong_key_errors),
            }
            import copy

            forged_att = copy.deepcopy(attestation)
            auth = forged_att.get("authentication")
            if isinstance(auth, dict) and isinstance(auth.get("value"), str) and auth["value"]:
                auth["value"] = ("0" if auth["value"][0] != "0" else "1") + auth["value"][1:]
            sig_errors = ga.validate_attestation(
                forged_att, key=key, expected_key_id=expected_key_id, record=record
            )
            forged_checks["tampered_signature"] = {
                "errors": sig_errors[:6],
                "rejected": bool(sig_errors),
            }
            tampered_record = copy.deepcopy(record)
            tampered_record["candidate_sha256"] = "0" * 64
            record_errors = ga.validate_attestation(
                attestation, key=key, expected_key_id=expected_key_id, record=tampered_record
            )
            forged_checks["tampered_record_binding"] = {
                "errors": record_errors[:6],
                "rejected": bool(record_errors),
            }
            env_tampered_att = copy.deepcopy(attestation)
            if isinstance(env_tampered_att.get("environment"), dict):
                env_tampered_att["environment"]["kernel"] = "0.0.0-tampered"
            env_errors = ga.validate_attestation(
                env_tampered_att, key=key, expected_key_id=expected_key_id, record=record
            )
            forged_checks["tampered_environment"] = {
                "errors": env_errors[:6],
                "rejected": bool(env_errors),
            }
            stale_att = copy.deepcopy(attestation)
            stale_att["created_at"] = "2020-01-01T00:00:00Z"
            stale_errors = ga.validate_attestation(
                stale_att, key=key, expected_key_id=expected_key_id, record=record
            )
            forged_checks["stale_created_at_guest_validator"] = {
                "errors": stale_errors[:6],
                "rejected": bool(stale_errors),
                "note": (
                    "Freshness policy is enforced by Verify (#282) and the two-proof "
                    "gate; guest.attestation is structural/authentication/record binding."
                ),
            }
            for name in (
                "wrong_key",
                "tampered_signature",
                "tampered_record_binding",
                "tampered_environment",
            ):
                if not forged_checks[name]["rejected"]:
                    raise AcceptanceError(f"forged attestation check {name} was not rejected")

            regression_evidence: dict[str, Any] | None = None
            if include_regression:
                # Candidate that exits 1 unconditionally: fixes PoC but regresses valid case.
                regressing = bytearray(candidate_path.read_bytes())
                entry_off = 0x1000  # target/entry 0x401000 is at file offset 0x1000
                entry_code = bytes.fromhex("bf01000000b83c0000000f05")
                regressing[entry_off : entry_off + len(entry_code)] = entry_code
                variant_path = out_dir / "regressing-candidate.elf"
                variant_path.write_bytes(bytes(regressing))
                variant_sha = _sha256(bytes(regressing))
                reg_out = out_dir / "regression"
                reg_record = s1_guest.run_s1_observations(
                    context=context,
                    candidate_path=variant_path,
                    candidate_sha256=variant_sha,
                    artifact_root=ROOT,
                    out_dir=reg_out,
                    backend=backend,
                    timeout=120.0,
                    case_timeout=2.0,
                )
                reg_att_errors = ga.validate_attestation(
                    reg_record.get("attestation"),
                    key=key,
                    expected_key_id=expected_key_id,
                    record=reg_record,
                )
                if reg_att_errors:
                    raise AcceptanceError(
                        f"regression guest attestation invalid: {reg_att_errors[:4]}"
                    )
                _reg_original, _ = _observation_from_guest(
                    reg_record,
                    "original",
                    bundle=bundle,
                    expected_binary_sha=bundle["binary_sha256"],
                )
                reg_candidate_obs, reg_candidate_summary = _observation_from_guest(
                    reg_record, "candidate", bundle=bundle, expected_binary_sha=variant_sha
                )
                reg_oracle = recompute_oracle_validation(
                    bundle["profile"],
                    bundle["contract"],
                    bundle["case_set"],
                    original_obs,
                    contract_sha256=bundle["contract_sha256"],
                    contract_freeze_sha256=bundle["freeze_sha256"],
                    job_request_fingerprint=job["provenance"]["request_fingerprint"],
                    verifier_id="verifier:ws2d-acceptance-harness",
                    verifier_version="WS2dAcceptanceV1",
                    validated_at=reg_record.get("started_at") or _now(),
                )
                reg_verification = recompute_candidate_verification(
                    bundle["profile"],
                    bundle["contract"],
                    bundle["case_set"],
                    original_obs,
                    reg_candidate_obs,
                    reg_oracle,
                    candidate_sha256=variant_sha,
                )
                if reg_verification.get("status") == "passed":
                    raise AcceptanceError("regressing candidate was not detected by verification")
                valid_case = next(
                    (c for c in reg_candidate_summary["cases"] if c["case_id"] == "case-valid"),
                    None,
                )
                invalid_case = next(
                    (c for c in reg_candidate_summary["cases"] if c["case_id"] == "case-invalid"),
                    None,
                )
                regression_evidence = {
                    "variant_candidate_sha256": variant_sha,
                    "mutation": "entry overwritten with exit(1) for all inputs",
                    "candidate_verification_status": reg_verification.get("status"),
                    "candidate_verification_reason_codes": reg_verification.get("reason_codes"),
                    "candidate_verification_failed_checks": reg_verification.get("failed_checks"),
                    "candidate_verification_cases": reg_verification.get("cases"),
                    "candidate_observations": reg_candidate_summary["cases"],
                    "valid_case_exit": valid_case and valid_case["exit_code"],
                    "invalid_case_exit": invalid_case and invalid_case["exit_code"],
                    "attestation_valid": True,
                    "fail_closed_rejected": True,
                }
            names_after = instances()
            if leftover(names_after):
                raise AcceptanceError(
                    f"guest leftover instances after run: {leftover(names_after)}"
                )
            record_copy = dict(record)
            record_copy["observations"] = {
                side: {"sha256": record["observations"][side]["sha256"]}
                for side in ("original", "candidate")
            }
            result = {
                "status": "observed",
                "host_elf_executed": False,
                "guest_backend": {
                    "backend_id": health.get("backend_id"),
                    "ok": health.get("ok"),
                    "execution_host": health.get("execution_host"),
                    "config": {
                        key: health["config"].get(key)
                        for key in (
                            "backend_id",
                            "image_digest",
                            "expected_kernel",
                            "expected_runtime",
                            "expected_runner_version",
                            "template",
                            "attestation_key",
                            "attestation_key_id",
                            "resource_profile",
                        )
                    },
                    "checks": health.get("checks"),
                },
                "started_at": started,
                "elapsed_seconds": elapsed,
                "record": record_copy,
                "attestation": {
                    "schema_version": attestation.get("schema_version"),
                    "attestation_level": attestation.get("attestation_level"),
                    "attestation_level_meaning": attestation.get("attestation_level_meaning"),
                    "trust_root": attestation.get("trust_root"),
                    "attestation_sha256": record.get("attestation_sha256"),
                    "scope": attestation.get("scope"),
                    "limitations": attestation.get("limitations"),
                    "isolation": attestation.get("isolation"),
                    "guest_backend": attestation.get("guest_backend"),
                    "authentication_key_id": (attestation.get("authentication") or {}).get(
                        "key_id"
                    ),
                    "trust_summary": trust,
                    "validation_errors": validation_errors,
                    "backend_verify_errors": backend_errors,
                },
                "observations": {
                    "original": original_summary,
                    "candidate": candidate_summary,
                },
                "oracle_validation": {
                    "status": oracle_record.get("status"),
                    "reason_codes": oracle_record.get("reason_codes"),
                    "required_checks": oracle_record.get("required_checks"),
                    "supported_checks": oracle_record.get("supported_checks"),
                    "not_checked": oracle_record.get("not_checked"),
                    "record_sha256": _sha256(_json_bytes(oracle_record)),
                },
                "candidate_verification": {
                    "status": candidate_verification.get("status"),
                    "reason_codes": candidate_verification.get("reason_codes"),
                    "failed_checks": candidate_verification.get("failed_checks"),
                    "required_checks": candidate_verification.get("required_checks"),
                    "not_checked": candidate_verification.get("not_checked"),
                    "cases": candidate_verification.get("cases"),
                },
                "forged_attestation_checks": forged_checks,
                "regression_candidate": regression_evidence,
                "cleanup": {
                    "instances_before": names_before,
                    "instances_after": names_after,
                    "leftover_bdre_s1_run_instances": leftover(names_after),
                    "template_status_after": next(
                        (
                            item.get("status")
                            for item in backend.client.list_instances()
                            if item.get("name") == "bdre-s1-template"
                        ),
                        None,
                    ),
                    "teardown_confirmed": True,
                },
            }
            if key_text in json.dumps(result) or key.decode("utf-8", "replace") in json.dumps(
                result
            ):
                raise AcceptanceError("attestation key leaked into evidence")
            return result
    finally:
        try:
            backend.teardown_all()
        except Exception:  # noqa: BLE001 - cleanup uncertainty is recorded by caller on failure
            pass


# ---------------------------------------------------------------------------
# Verify wiring detection and full harness orchestration
# ---------------------------------------------------------------------------


def verify_wiring_status() -> dict[str, Any]:
    """Report whether #282 Verify-side attestation/backends are present in this base."""
    spec = importlib.util.find_spec("pipeline.verify.attestation")
    try:
        from pipeline.verify import behaviour

        source = Path(behaviour.__file__).read_text(encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        source = ""
        behaviour_error = f"{type(exc).__name__}: {exc}"
    else:
        behaviour_error = None
    imported_backend = "resolve_guest_backend" in source
    return {
        "verify_attestation_module_present": spec is not None,
        "behaviour_resolves_production_guest_backend": imported_backend,
        "behaviour_error": behaviour_error,
        "wired": bool(spec is not None and imported_backend),
        "note": (
            "#282 Verify-side attestation/backend wiring is not present in this base; "
            "production verification through Jobs/GUI therefore remains behaviour not_run / "
            "claim unverified even with production guest env configured."
            if not (spec is not None and imported_backend)
            else (
                "Verify-side attestation backend wiring detected; production "
                "verification path should be re-run."
            )
        ),
    }


def _public_evidence(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            key: _public_evidence(item) for key, item in value.items() if not key.startswith("_")
        }
    if isinstance(value, list):
        return [_public_evidence(item) for item in value]
    return value


def run_full_harness(
    *, production_guest: bool = False, regression_guest: bool = True
) -> dict[str, Any]:
    meta, binary, unregistered = load_target()
    wiring = verify_wiring_status()
    with client_session() as client:
        scenario_a = run_scenario_a_host(
            client, meta=meta, binary=binary, unregistered=unregistered
        )
        scenario_b = run_scenario_b(client, target_binary=binary)
        scenario_c = run_scenario_c(client)
        if production_guest:
            guest = run_production_guest(
                client,
                scenario_a=scenario_a,
                meta=meta,
                binary=binary,
                include_regression=regression_guest,
            )
        else:
            guest = {
                "status": "not_run",
                "reason": "production_guest_flag_not_enabled",
                "host_elf_executed": False,
            }
        attacks = run_attack_matrix(
            client,
            meta=meta,
            binary=binary,
            bundle=scenario_a["_artifacts"]["bundle"],
            scenario_a=scenario_a,
            scenario_b=scenario_b,
            scenario_c=scenario_c,
            guest_evidence=guest,
        )
    evidence = {
        "schema_version": EVIDENCE_SCHEMA,
        "generated_at": _now(),
        "git": _git_state(),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
            "executable": sys.executable,
        },
        "target": _public_evidence(scenario_a["target"]),
        "scenario_a": _public_evidence(scenario_a),
        "scenario_b": scenario_b,
        "scenario_c": scenario_c,
        "production_guest_execution": guest,
        "verify_attestation_wiring": wiring,
        "attack_matrix": attacks,
        "honesty_notes": [
            (
                "No live model key exists in this environment: Strategy Authoring is "
                "exercised via M4 public logic with a deterministic local test-double "
                "transport (no network call), labelled as such; this is not a live-model run."
            ),
            (
                "No ELF was executed on the macOS host; the only target/candidate "
                "execution evidence comes from disposable Lima/VZ guests cloned from "
                "bdre-s1-template."
            ),
            (
                "Scenario A host run intentionally strips production guest env to record "
                "the current fail-closed path (behaviour not_run / claim unverified) "
                "without #282."
            ),
            (
                "Production guest-level execution is reported separately from Verify/Jobs "
                "behaviour verdict; no synthetic pass or FakeBackend is used."
            ),
            (
                "Evidence bundles/release envelopes are reported unavailable when no #286 "
                "records are persisted; the S1 result path remains unverified until "
                "OutcomeV2/bundle wiring is exercised."
            ),
        ],
    }
    key_text = os.environ.get("BDRE_GUEST_ATTESTATION_KEY")
    if key_text and key_text in json.dumps(evidence):
        raise AcceptanceError("attestation key leaked into final evidence")
    return evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WS2d end-to-end and adversarial acceptance harness"
    )
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument(
        "--production-guest",
        action="store_true",
        help="run real production Lima/VZ guest-level execution (requires BDRE_GUEST_* env)",
    )
    parser.add_argument(
        "--no-guest-regression",
        action="store_true",
        help="skip the extra real-guest regressing-candidate attack run",
    )
    args = parser.parse_args(argv)
    try:
        evidence = run_full_harness(
            production_guest=args.production_guest,
            regression_guest=not args.no_guest_regression,
        )
    except AcceptanceError as error:
        print(f"WS2d acceptance FAILED: {error}", file=sys.stderr)
        return 1
    if args.json_out is not None:
        out = args.json_out if args.json_out.is_absolute() else ROOT / args.json_out
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = {
        "schema_version": evidence["schema_version"],
        "scenario_a_status": evidence["scenario_a"].get("status"),
        "scenario_a_claim": evidence["scenario_a"]["persisted_result"]["claim_status"],
        "scenario_b_status": evidence["scenario_b"]["status"],
        "scenario_c_status": evidence["scenario_c"]["status"],
        "guest_status": evidence["production_guest_execution"].get("status"),
        "verify_wiring": evidence["verify_attestation_wiring"]["wired"],
        "attack_rows": len(evidence["attack_matrix"]),
        "attack_fail_closed": all(
            row["fail_closed"] is not False for row in evidence["attack_matrix"]
        ),
        "json_out": str(args.json_out) if args.json_out else None,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
