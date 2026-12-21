"""WS2b-2 tests: independent contract compliance (verify side, no repair import)."""

from __future__ import annotations

import ast
import hashlib
import json
import struct
from pathlib import Path

from pipeline.verify import contract_compliance as cc
from schemas.ws2b0_semantics import (
    case_canonical_sha,
    case_set_sha,
    validate_input_context_semantics,
)
from schemas.ws2b0_semantics import (
    context_sha as semantic_context_sha,
)

ROOT = Path(__file__).resolve().parents[2]
JOB_ID = "tsk_0123456789abcdef"
SITE_VADDR = 0x401194
SITE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)
CAVE_VADDR = 0x401220
CAVE_OFFSET = 0x1000 + (CAVE_VADDR - 0x401000)
SITE_INSTRUCTION = "488b00"
STUB_DATA = b"REJECTED\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_elf(
    *,
    rw_site: bool = False,
    overlap_site: bool = False,
    site_instruction_hex: str = SITE_INSTRUCTION,
    tail_hex: str = "9090",
) -> bytes:
    """Minimal ELF64 image with an R-X zero cave (no section table needed)."""
    image = bytearray(0x2100)
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    header = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, 62, 1, 0x401090, 0x40, 0, 0, 64, 56, 2, 64, 0, 0
    )
    image[:64] = header
    phdr = struct.Struct("<IIQQQQQQ")
    image[0x40 : 0x40 + 56] = phdr.pack(1, 5, 0x1000, 0x401000, 0x401000, 0x1000, 0x1000, 0x1000)
    if overlap_site:
        # A second PT_LOAD maps the same virtual range as the RX segment.
        image[0x40 + 56 : 0x40 + 112] = phdr.pack(
            1, 6, 0x1000, 0x401000, 0x401000, 0x1000, 0x1000, 0x1000
        )
    else:
        image[0x40 + 56 : 0x40 + 112] = phdr.pack(
            1, 6, 0x2000, 0x402000, 0x402000, 0x100, 0x100, 0x1000
        )
    slot = bytes.fromhex(site_instruction_hex + tail_hex)
    if len(slot) > 5:
        raise ValueError("site instruction + tail must fit in 5 bytes")
    slot = slot + b"\x90" * (5 - len(slot))
    site_offset = 0x2000 if rw_site else SITE_OFFSET
    image[site_offset : site_offset + 5] = slot
    return bytes(image)


def _jmp_to(target: int, from_addr: int) -> bytes:
    return b"\xe9" + struct.pack("<i", target - (from_addr + 5))


def _put_artifact(root: Path, data: bytes) -> tuple[str, str, int]:
    sha = _sha(data)
    path = root / "var/artifacts/sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha, "var/artifacts/sha256/" + sha, len(data)


def _make_case(
    tmp_path: Path,
    *,
    contract_mutator=None,
    manifest_mutator=None,
    candidate_mutator=None,
    rw_site: bool = False,
    overlap_site: bool = False,
    site_instruction_hex: str = SITE_INSTRUCTION,
    tail_hex: str = "9090",
    stub_code_override: bytes | None = None,
) -> dict:
    root = tmp_path / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    site_vaddr = 0x402000 if rw_site else SITE_VADDR
    site_offset = 0x2000 if rw_site else SITE_OFFSET
    instruction_len = len(bytes.fromhex(site_instruction_hex))
    original = _build_elf(
        rw_site=rw_site,
        overlap_site=overlap_site,
        site_instruction_hex=site_instruction_hex,
        tail_hex=tail_hex,
    )
    binary_sha, binary_ref, binary_size = _put_artifact(root, original)

    raw = b'{"case":"valid-default"}'
    raw_sha, raw_ref, raw_size = _put_artifact(root, raw)
    case = {
        "case_id": "valid-default",
        "kind": "valid_regression",
        "validation_status": "valid",
        "input": {
            "argv": ["guard", "safe"],
            "stdin_artifact_ref": None,
            "stdin_sha256": None,
            "stdin_size": None,
            "env": {},
        },
        "expectation": {"exit_code": 0},
        "raw_artifact": {"artifact_ref": raw_ref, "size": raw_size, "sha256": raw_sha},
        "canonical_sha256": "",
    }
    case["canonical_sha256"] = case_canonical_sha(case)
    set_sha = case_set_sha([case])

    contract = {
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
            "injection": {"target": "existing_executable_segment_tail", "max_bytes": 128},
            "segment_permissions": {
                "forbid_wx": True,
                "forbid_new_segments": True,
                "forbid_new_imports": True,
                "forbid_text_relocation": True,
            },
        },
        "stated_criteria": {
            "valid_behavior": "valid path exits 0",
            "invalid_behavior": "null path writes diagnostic and exits",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": STUB_DATA.decode("utf-8"),
        },
        "site_binding": {
            "address": hex(site_vaddr),
            "instruction_hex": site_instruction_hex,
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["synthetic WS2b-2 test fixture"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {"kind": "documented_process", "reference": "WS2b-2 test"},
    }
    if contract_mutator is not None:
        contract_mutator(contract)
    contract_bytes = (json.dumps(contract, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    contract_sha, contract_ref, contract_size = _put_artifact(root, contract_bytes)

    strategy_bytes = b'{"schema_version":1,"strategy_id":"ws2b2-test"}'
    strategy_sha, strategy_ref, strategy_size = _put_artifact(root, strategy_bytes)

    context = {
        "schema_version": "S1InputContextV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": binary_ref,
            "original_name": "synthetic.elf",
            "size": binary_size,
            "sha256": binary_sha,
        },
        "cases": {
            "case_set_sha256": set_sha,
            "valid_case_ids": ["valid-default"],
            "records": [case],
        },
        "contract": {
            "artifact_ref": contract_ref,
            "size": contract_size,
            "sha256": contract_sha,
            "schema": "RepairContractV1",
            "contract_id": contract["contract_id"],
            "defect_class": contract["defect_class"],
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
        },
        "strategy": {
            "artifact_ref": strategy_ref,
            "size": strategy_size,
            "sha256": strategy_sha,
            "schema": "StrategyArtifactV1",
        },
        "execution": {"backend": "github-linux", "isolation": "disposable_guest"},
        "provenance": {
            "job_request_fingerprint": "7" * 64,
            "binary_sha256": binary_sha,
            "case_set_sha256": set_sha,
            "contract_sha256": contract_sha,
            "strategy_sha256": strategy_sha,
        },
    }
    assert validate_input_context_semantics(context) == []

    replay = original[site_offset : site_offset + 5]
    default_code = replay + _jmp_to(site_vaddr + 5, CAVE_VADDR + len(replay))
    stub_code = stub_code_override if stub_code_override is not None else default_code
    stub = stub_code + STUB_DATA
    candidate = bytearray(original)
    candidate[site_offset : site_offset + 5] = b"\xe9" + struct.pack(
        "<i", CAVE_VADDR - (site_vaddr + 5)
    )
    candidate[CAVE_OFFSET : CAVE_OFFSET + len(stub)] = stub
    candidate_bytes = bytes(candidate)
    if candidate_mutator is not None:
        candidate_bytes = candidate_mutator(candidate_bytes)
    candidate_sha = _sha(candidate_bytes)

    ctx_sha = semantic_context_sha(context)
    manifest = {
        "schema_version": 2,
        "kind": "s1-apply-record",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "strategy_id": "ws2b2-test",
        "strategy_version": "1.0.0",
        "strategy_sha256": strategy_sha,
        "context_sha256": ctx_sha,
        "contract_sha256": contract_sha,
        "binary_sha256": binary_sha,
        "case_set_sha256": set_sha,
        "site_vaddr": hex(site_vaddr),
        "site_instruction": site_instruction_hex,
        "site_source": "analysis_fact",
        "site_function": "main",
        "site_target": "memory_load",
        "instruction_length": instruction_len,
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
                "offset": site_offset,
                "length": 5,
                "preimage": original[site_offset : site_offset + 5].hex(),
                "postimage": candidate_bytes[site_offset : site_offset + 5].hex(),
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
    if manifest_mutator is not None:
        manifest_mutator(manifest)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    candidate_path = tmp_path / "candidate.elf"
    manifest_path = tmp_path / "strategy-manifest.json"
    candidate_path.write_bytes(candidate_bytes)
    manifest_path.write_bytes(manifest_bytes)
    return {
        "context": context,
        "root": root,
        "candidate": candidate_path,
        "manifest": manifest_path,
        "manifest_obj": manifest,
        "original": original,
        "candidate_bytes": candidate_bytes,
        "contract": contract,
        "contract_sha": contract_sha,
        "binary_sha": binary_sha,
        "strategy_sha": strategy_sha,
        "set_sha": set_sha,
        "ctx_sha": ctx_sha,
    }


def _run(state: dict) -> dict:
    return cc.check_candidate(
        context=state["context"],
        candidate_path=state["candidate"],
        manifest_path=state["manifest"],
        artifact_root=state["root"],
    )


def test_passes_with_independent_recomputation(tmp_path: Path) -> None:
    state = _make_case(tmp_path)
    record = _run(state)
    assert record["status"] == "passed"
    assert record["compliant"] is True
    assert record["checker"] == "contract_compliance@ws2b-2"
    assert record["schema_version"] == "ContractComplianceRecordV1"
    assert record["failed"] == []
    assert record["unsupported_reasons"] == []
    assert record["not_run_reasons"] == []
    b = record["bindings"]
    assert b["binary_sha256"] == _sha(state["original"])
    assert b["contract_sha256"] == state["contract_sha"]
    assert b["candidate_sha256"] == _sha(state["candidate_bytes"])
    assert b["manifest_sha256"] == _sha(state["manifest"].read_bytes())
    assert b["context_sha256"] == state["ctx_sha"]
    assert b["case_set_sha256"] == state["set_sha"]
    assert b["strategy_sha256"] == state["strategy_sha"]
    ids = {item["id"] for item in record["checks"]}
    for expected in (
        "binary_artifact_integrity",
        "contract_artifact_integrity",
        "contract_satisfies_schema",
        "contract_semantics_valid",
        "manifest_context_binding_matches",
        "manifest_candidate_sha256_matches",
        "candidate_reconstructed_from_original_and_manifest",
        "no_changed_bytes_outside_declared_edits",
        "patch_site_is_contract_site_e9_redirect_to_cave",
        "stub_code_in_original_executable_zero_cave",
        "candidate_program_headers_unchanged",
        "candidate_has_no_wx_segment",
        "stub_code_data_split_matches_manifest",
        "reject_message_data_matches_contract",
        "patch_site_in_unique_original_executable_pt_load",
        "site_instruction_complete_relocatable_non_control_flow",
        "site_instruction_fits_patch_window",
        "successor_prefix_complete_and_relocatable",
        "stub_replay_bytes_match_original_site_bytes",
        "stub_returns_to_site_plus_5",
    ):
        assert expected in ids, expected
    assert record["engine_self_report_trusted"] is False
    assert record["engine_declared_checks"]["no_model_bytes_outside_declared_edits"] is True


def test_engine_self_report_is_not_trusted(tmp_path: Path) -> None:
    # Engine claims pass, but actual candidate is changed outside edits and the
    # manifest candidate hash is updated so identity checks still pass.
    def tamper_candidate(data: bytes) -> bytes:
        mutated = bytearray(data)
        mutated[0x1800] ^= 0xFF  # inside R-X segment but outside edits
        return bytes(mutated)

    state = _make_case(tmp_path / "tamper", candidate_mutator=tamper_candidate)
    record = _run(state)
    assert record["status"] == "failed"
    assert record["compliant"] is False
    assert "no_changed_bytes_outside_declared_edits" in record["failed"]
    assert "candidate_reconstructed_from_original_and_manifest" in record["failed"]
    assert record["engine_declared_checks"]["no_model_bytes_outside_declared_edits"] is True
    assert record["engine_self_report_trusted"] is False

    # Conversely, a false engine self-report is not trusted either: the
    # independent checks still pass for a valid candidate.
    def false_claims(manifest):
        manifest["checks"] = {"no_model_bytes_outside_declared_edits": False}

    state2 = _make_case(tmp_path / "claims", manifest_mutator=false_claims)
    record2 = _run(state2)
    assert record2["status"] == "passed"
    assert record2["engine_declared_checks"]["no_model_bytes_outside_declared_edits"] is False


def test_manifest_binding_mismatches_fail(tmp_path: Path) -> None:
    cases = {
        "candidate_sha256": ("candidate_sha256", "0" * 64),
        "context_sha256": ("context_sha256", "1" * 64),
        "contract_sha256": ("contract_sha256", "2" * 64),
        "binary_sha256": ("binary_sha256", "3" * 64),
        "case_set_sha256": ("case_set_sha256", "4" * 64),
        "strategy_sha256": ("strategy_sha256", "5" * 64),
        "original_sha256": ("original_sha256", "6" * 64),
        "job_id": ("job_id", "tsk_ffffffffffffffff"),
        "executed_on_host": ("executed_on_host", True),
        "verdict": ("verdict", "verified"),
    }
    for label, (field, value) in cases.items():

        def mutate(manifest, _field=field, _value=value):
            manifest[_field] = _value

        state = _make_case(tmp_path / label, manifest_mutator=mutate)
        record = _run(state)
        assert record["status"] == "failed", label
        assert record["compliant"] is False, label
        assert record["engine_self_report_trusted"] is False


def test_missing_inputs_are_not_run(tmp_path: Path) -> None:
    state = _make_case(tmp_path)
    rec = cc.check_candidate(
        context=state["context"],
        candidate_path=tmp_path / "missing.elf",
        manifest_path=state["manifest"],
        artifact_root=state["root"],
    )
    assert rec["status"] == "not_run" and rec["compliant"] is False
    assert rec["not_run_reasons"]
    rec = cc.check_candidate(
        context=state["context"],
        candidate_path=state["candidate"],
        manifest_path=None,
        artifact_root=state["root"],
    )
    assert rec["status"] == "not_run"
    rec = cc.check_candidate(
        context=state["context"],
        candidate_path=None,
        manifest_path=state["manifest"],
        artifact_root=state["root"],
    )
    assert rec["status"] == "not_run"
    (state["root"] / state["context"]["binary"]["artifact_ref"]).unlink()
    rec = _run(state)
    assert rec["status"] == "not_run" and rec["compliant"] is False


def test_tampered_artifacts_fail_closed(tmp_path: Path) -> None:
    # Binary bytes replaced at the content-addressed path -> integrity failed.
    state = _make_case(tmp_path / "binary")
    p = state["root"] / state["context"]["binary"]["artifact_ref"]
    p.write_bytes(b"not-an-elf")
    rec = _run(state)
    assert rec["status"] == "failed"
    assert "binary_artifact_integrity" in rec["failed"]

    # Contract relaxed (forbid_wx false) even with matching hashes -> schema/semantic failed.
    def relax(contract):
        contract["repair_policy"]["segment_permissions"]["forbid_wx"] = False

    state2 = _make_case(tmp_path / "contract", contract_mutator=relax)
    rec2 = _run(state2)
    assert rec2["status"] == "failed"
    assert (
        "contract_satisfies_schema" in rec2["failed"]
        or "contract_semantics_valid" in rec2["failed"]
    )
    # Missing contract artifact -> not_run.
    state3 = _make_case(tmp_path / "missing-contract")
    (state3["root"] / state3["context"]["contract"]["artifact_ref"]).unlink()
    rec3 = _run(state3)
    assert rec3["status"] == "not_run"


def test_unsupported_shapes_never_pass(tmp_path: Path) -> None:
    def old_kind(manifest):
        manifest["kind"] = "strategy-apply-record"

    rec = _run(_make_case(tmp_path / "kind", manifest_mutator=old_kind))
    assert rec["status"] == "unsupported" and rec["compliant"] is False

    def injected(manifest):
        manifest["injection"] = {"kind": "new_pt_load"}

    rec = _run(_make_case(tmp_path / "inject", manifest_mutator=injected))
    assert rec["status"] == "unsupported" and rec["compliant"] is False

    def patch6(manifest):
        manifest["patch_size"] = 6

    rec = _run(_make_case(tmp_path / "patch6", manifest_mutator=patch6))
    assert rec["status"] == "unsupported" and rec["compliant"] is False

    def third_edit(manifest):
        manifest["edits"].append(dict(manifest["edits"][0], name="extra_edit"))

    rec = _run(_make_case(tmp_path / "third", manifest_mutator=third_edit))
    assert rec["status"] == "unsupported" and rec["compliant"] is False

    def only_patch(contract):
        contract["allowed_edits"]["edit_names"] = ["patch_site"]

    rec = _run(_make_case(tmp_path / "names", contract_mutator=only_patch))
    assert rec["status"] == "unsupported" and rec["compliant"] is False

    def bad_arch(contract):
        contract["repair_policy"]["stub"]["arch"] = "aarch64"

    # schema rejects aarch64 first -> failed, still never passed
    rec = _run(_make_case(tmp_path / "arch", contract_mutator=bad_arch))
    assert rec["status"] in ("failed", "unsupported") and rec["compliant"] is False


def test_stub_and_contract_data_checks(tmp_path: Path) -> None:
    # Stub exceeds repair_policy.stub.max_bytes.
    def small_stub_limit(contract):
        contract["repair_policy"]["stub"]["max_bytes"] = 8

    rec = _run(_make_case(tmp_path / "stubmax", contract_mutator=small_stub_limit))
    assert rec["status"] == "failed"
    assert "stub_within_contract_bounds" in rec["failed"]

    # Contract expected reject message differs from actual stub data bytes.
    def other_message(contract):
        contract["stated_criteria"]["expected_invalid_stderr"] = "OTHER\n"

    rec = _run(_make_case(tmp_path / "message", contract_mutator=other_message))
    assert rec["status"] == "failed"
    assert "reject_message_data_matches_contract" in rec["failed"]

    # Manifest stub data split disagrees with the declared stub edit.
    def bad_split(manifest):
        manifest["stub_data_hex"] = (b"X" * len(STUB_DATA)).hex()

    rec = _run(_make_case(tmp_path / "split", manifest_mutator=bad_split))
    assert rec["status"] == "failed"
    assert "stub_code_data_split_matches_manifest" in rec["failed"]


def test_no_repair_or_engine_dependency() -> None:
    source = Path(cc.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert not any(name.startswith("pipeline.repair") for name in imported), imported
    assert not any("strategy_engine" in name for name in imported), imported
    assert not any("benchmark" in name for name in imported), imported
    assert any(name.startswith("pipeline.verify") for name in imported)
    for token in ("pipeline.repair", "strategy_engine", "benchmark/b-line"):
        assert token not in source, token


def test_patch_site_must_be_unique_executable_original_segment(tmp_path: Path) -> None:
    # RW-only data segment site (0x402000): contract bytes and E9 replay are
    # self-consistent but the patch location is not executable code.
    rec = _run(_make_case(tmp_path / "rw", rw_site=True))
    assert rec["status"] == "failed"
    assert "patch_site_in_unique_original_executable_pt_load" in rec["failed"]
    # Two PT_LOAD segments map the same patch range: ambiguous mapping fails.
    rec2 = _run(_make_case(tmp_path / "overlap", overlap_site=True))
    assert rec2["status"] == "failed"
    assert "patch_site_in_unique_original_executable_pt_load" in rec2["failed"]
    evidence = next(
        c["evidence"]
        for c in rec2["checks"]
        if c["id"] == "patch_site_in_unique_original_executable_pt_load"
    )
    assert "ambiguous" in str(evidence)


def test_successor_prefix_and_replay_are_independently_verified(tmp_path: Path) -> None:
    # Truncated successor: 48 89 is half of mov rbx, rcx after a 3-byte site.
    rec = _run(_make_case(tmp_path / "trunc", site_instruction_hex="488b00", tail_hex="4889"))
    assert rec["status"] == "failed"
    assert "successor_prefix_complete_and_relocatable" in rec["failed"]
    # Control-flow successor: eb 00 is a short jmp.
    rec2 = _run(_make_case(tmp_path / "branch", site_instruction_hex="488b00", tail_hex="eb00"))
    assert rec2["status"] == "failed"
    assert "successor_prefix_complete_and_relocatable" in rec2["failed"]
    # Helper-level checks for complete but non-relocatable prefixes.
    assert cc.successor_prefix_error(bytes.fromhex("488b0500000000"))
    assert "rip-relative" in cc.successor_prefix_error(bytes.fromhex("488b0500000000"))
    assert "absolute" in cc.successor_prefix_error(bytes.fromhex("8b042500100000"))
    assert cc.successor_prefix_error(bytes.fromhex("4889c3")) is None
    assert cc.successor_prefix_error(bytes.fromhex("4889")) is not None
    assert "control-flow" in cc.successor_prefix_error(bytes.fromhex("eb00"))


def test_stub_replay_and_return_address_must_match(tmp_path: Path) -> None:
    state = _make_case(tmp_path / "base")
    replay = state["original"][SITE_OFFSET : SITE_OFFSET + 5]
    # Replay prefix tampered while the return jump remains valid.
    tampered_replay = b"\x90" * 5 + _jmp_to(SITE_VADDR + 5, CAVE_VADDR + 5)
    rec = _run(_make_case(tmp_path / "replay", stub_code_override=tampered_replay))
    assert rec["status"] == "failed"
    assert "stub_replay_bytes_match_original_site_bytes" in rec["failed"]
    assert "stub_returns_to_site_plus_5" not in rec["failed"]
    # Replay prefix correct but no return jump to site_vaddr + 5.
    no_return = replay + b"\x90" * 5
    rec2 = _run(_make_case(tmp_path / "noreturn", stub_code_override=no_return))
    assert rec2["status"] == "failed"
    assert "stub_returns_to_site_plus_5" in rec2["failed"]
    assert "stub_replay_bytes_match_original_site_bytes" not in rec2["failed"]
    # Direct helper: wrong target, complete decode but not the return address.
    assert (
        cc.stub_return_target_error(
            replay + _jmp_to(SITE_VADDR + 6, CAVE_VADDR + 5), CAVE_VADDR, SITE_VADDR + 5
        )
        is not None
    )
    assert (
        cc.stub_return_target_error(
            replay + _jmp_to(SITE_VADDR + 5, CAVE_VADDR + 5), CAVE_VADDR, SITE_VADDR + 5
        )
        is None
    )


def test_site_instruction_must_be_complete_and_relocatable(tmp_path: Path) -> None:
    # A 5-byte CALL rel32 would pass byte/patch/replay checks if the checker did
    # not independently decode the site instruction.
    rec = _run(_make_case(tmp_path / "call", site_instruction_hex="e800000000", tail_hex=""))
    assert rec["status"] == "failed"
    assert "site_instruction_complete_relocatable_non_control_flow" in rec["failed"]
    assert "original_site_bytes_match_contract" not in rec["failed"]
    rec2 = _run(_make_case(tmp_path / "jmp", site_instruction_hex="e900000000", tail_hex=""))
    assert rec2["status"] == "failed"
    assert "site_instruction_complete_relocatable_non_control_flow" in rec2["failed"]
    # Helper-level coverage of all unsafe site instruction classes.
    for bad in (
        bytes.fromhex("e800000000"),  # call rel32 (control-flow)
        bytes.fromhex("e900000000"),  # jmp rel32 (control-flow)
        bytes.fromhex("eb00"),  # jmp rel8 (control-flow)
        bytes.fromhex("0f05"),  # syscall (OS transfer)
        bytes.fromhex("488b0500000000"),  # rip-relative
        bytes.fromhex("8b042500100000"),  # absolute address
        bytes.fromhex("4889"),  # truncated
        bytes.fromhex("488b0090"),  # two instructions
    ):
        assert cc.site_instruction_error(bad), bad.hex()
    assert cc.site_instruction_error(bytes.fromhex("488b00")) is None


def test_return_jump_must_be_reachable_not_merely_present(tmp_path: Path) -> None:
    state = _make_case(tmp_path / "base")
    replay = state["original"][SITE_OFFSET : SITE_OFFSET + 5]
    return_target = SITE_VADDR + 5
    cave = CAVE_VADDR
    # Entry jumps over a decoy return jump and loops forever: linear decode sees
    # the decoy jmp to return_target, but no path from entry reaches it.
    decoy_code = (
        replay + _jmp_to(cave + 15, cave + 5) + _jmp_to(return_target, cave + 10) + b"\xeb\xfe"
    )
    assert cc.stub_return_target_error(decoy_code, cave, return_target) is not None
    rec = _run(_make_case(tmp_path / "decoy", stub_code_override=decoy_code))
    assert rec["status"] == "failed"
    assert "stub_returns_to_site_plus_5" in rec["failed"]
    assert "stub_replay_bytes_match_original_site_bytes" not in rec["failed"]
    evidence = next(
        c["evidence"] for c in rec["checks"] if c["id"] == "stub_returns_to_site_plus_5"
    )
    assert "reachable" in str(evidence)
    # A reachable conditional branch to the return target is accepted (path
    # exists); control-flow reachability, not mere presence, is the criterion.
    cond_code = (
        replay
        + b"\x74\x05"  # je +5 (conditional jump)
        + b"\x90\x90\x90\x90\x90"  # skipped fallthrough nops
        + _jmp_to(return_target, cave + 12)
    )
    assert cc.stub_return_target_error(cond_code, cave, return_target) is None
    rec2 = _run(_make_case(tmp_path / "cond", stub_code_override=cond_code))
    assert rec2["status"] == "passed"


def test_absolute_zero_displacement_no_base_is_rejected() -> None:
    # no-base SIB addressing with disp=0 ([0]) is still an absolute address;
    # it must be rejected the same way as a non-zero absolute displacement.
    zero_disp_abs = bytes.fromhex("8b042500000000")  # mov eax, dword ptr [0]
    err = cc.site_instruction_error(zero_disp_abs)
    assert err is not None and "absolute" in err
    serr = cc.successor_prefix_error(zero_disp_abs)
    assert serr is not None and "absolute" in serr
    # Control: the earlier non-zero absolute displacement is also rejected, and
    # RIP-relative remains rejected independently.
    assert "absolute" in cc.site_instruction_error(bytes.fromhex("8b042500100000"))
    assert "absolute" in cc.successor_prefix_error(bytes.fromhex("8b042500100000"))
    assert "rip-relative" in cc.site_instruction_error(bytes.fromhex("488b0500000000"))
    assert "rip-relative" in cc.successor_prefix_error(bytes.fromhex("488b0500000000"))
    # No-base SIB with disp=0 must not be accepted as a safe instruction.
    assert cc.site_instruction_error(bytes.fromhex("488b00")) is None
    assert cc.successor_prefix_error(bytes.fromhex("4889c3")) is None
