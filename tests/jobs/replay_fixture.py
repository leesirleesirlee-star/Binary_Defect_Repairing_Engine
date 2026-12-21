"""Deterministic builder/validator helper for the frozen hermetic replay fixture.

This helper is test-side only (module:jobs tests). It constructs a synthetic
RepairJobV1 through public admission, freezes a StrategyArtifactV1 derived from
the recorded benchmark S12 artifact, computes the expected replay hashes and
writes the committed FROZEN_INPUTS.json + CAS tree. It does not claim the
fixture is a production Job or that a historical Outcome exists.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any

from pipeline.jobs import admission, canonical, replay, s1_service
from schemas import ws2b0_semantics as wsem
from tests.repair.elf_builder import synthetic_elf_bytes

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_ID = "hermetic-replay-fixture-cwe476-synthetic-v1"
JOB_ID = "tsk_0123456789abcdef"
SITE_VADDR = 0x401194
SITE_FILE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)
STRATEGY_SOURCE = (
    "benchmark/b-line/demo-kit/bline-verified/cwe476-null-deref-stderr-01/strategy-artifact.json"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
            "notes": [
                "No production persisted RepairJobV1/OutcomeV2 exists in the repo at this commit.",
                "This fixture proves frozen-input replay mechanics, not a production outcome.",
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
        "historical_outcome": {
            "sha256": None,
            "status": "not_supplied",
            "binding_fields": list(replay.HISTORICAL_BINDING_FIELDS),
        },
        "expected": {},
        "evidence_bundle_created": False,
        "release_envelope_created": False,
    }
    manifest_path = target / "FROZEN_INPUTS.json"
    manifest_path.write_text(
        json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    probe = Path(tempfile.mkdtemp(prefix="replay-fixture-bootstrap-"))
    record = replay._replay(target, probe / "run", run_index=1, require_expected=False)
    fixture["expected"] = {
        "candidate_sha256": record["outputs"]["candidate_sha256"],
        "edit_manifest_sha256": record["outputs"]["edit_manifest_sha256"],
        "strategy_artifact_sha256": record["outputs"]["strategy_artifact_sha256"],
        "replay_outcome_sha256": record["outcome_sha256"],
    }
    manifest_path.write_text(
        json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    replay._load_fixture(target, require_expected=True)
    return fixture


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
