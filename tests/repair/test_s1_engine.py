"""WS2b-1 tests: S1 engine consumes explicit S1InputContextV1 only."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

from pipeline.repair import s1_engine
from schemas.ws2b0_semantics import (
    case_canonical_sha,
    case_set_sha,
    validate_input_context_semantics,
)

ROOT = Path(__file__).resolve().parents[2]
CASE_DIR = ROOT / "benchmark/b-line/cases/cwe476-null-deref-stderr-01"
ARTIFACT_PATH = (
    ROOT / "benchmark/b-line/demo-kit/bline-verified/cwe476-null-deref-stderr-01/"
    "strategy-artifact.json"
)
JOB_ID = "tsk_0123456789abcdef"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _put_artifact(root: Path, data: bytes) -> tuple[str, str, int]:
    sha = _sha(data)
    path = root / "var/artifacts/sha256" / sha
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha, "var/artifacts/sha256/" + sha, len(data)


SITE_VADDR = 0x401194
SITE_FILE_OFFSET = 0x1000 + (SITE_VADDR - 0x401000)
SITE_INSTRUCTION = "488b00"  # mov rax, [rax]


def _synthetic_binary(
    site_instruction_hex: str = SITE_INSTRUCTION,
    tail_hex: str = "9090",
) -> bytes:
    from tests.repair.elf_builder import synthetic_elf_bytes

    body = bytes.fromhex(site_instruction_hex + tail_hex)
    if len(body) > 5:
        raise ValueError("site instruction + successor bytes must fit in 5 bytes")
    image = bytearray(synthetic_elf_bytes())
    image[SITE_FILE_OFFSET : SITE_FILE_OFFSET + 5] = body + b"\x90" * (5 - len(body))
    return bytes(image)


def _base_contract(
    case_set: str,
    binary_sha: str,
    site_instruction_hex: str = SITE_INSTRUCTION,
) -> dict:
    return {
        "schema_version": "RepairContractV1",
        "contract_id": "rc_0123456789abcdef",
        "defect_class": "null-pointer-dereference",
        "binary_sha256": binary_sha,
        "case_set_sha256": case_set,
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
            "valid_behavior": "valid path prints VALUE=42 and exits 0",
            "invalid_behavior": "null path writes diagnostic and exits 0 without crashing",
            "expected_valid_exit_code": 0,
            "expected_invalid_exit_code": 0,
            "expected_invalid_stderr": "NULL-CHECK: skipped\n",
        },
        "site_binding": {
            "address": hex(SITE_VADDR),
            "instruction_hex": site_instruction_hex,
            "target": "memory_load",
            "function": "main",
            "source": "analysis_fact",
            "evidence": ["synthetic ELF analysis fact for WS2b-1 test"],
            "operand_map": {"destination": "rax"},
        },
        "criteria_source": {
            "kind": "documented_process",
            "reference": "WS2b-1 test fixture contract",
        },
    }


def _build_context(
    tmp_path: Path,
    *,
    contract_mutator=None,
    artifact_mutator=None,
    summary_mutator=None,
    strategy_none: bool = False,
    site_instruction_hex: str = SITE_INSTRUCTION,
    tail_hex: str = "9090",
) -> tuple[dict, dict, Path]:
    root = tmp_path / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    binary = _synthetic_binary(site_instruction_hex, tail_hex)
    binary_sha = _sha(binary)
    binary_sha, binary_ref, binary_size = _put_artifact(root, binary)

    raw_cases = []
    for index, (name, argv, exit_code) in enumerate(
        (
            ("valid-default", ["guard", "safe"], 0),
            ("invalid-null", ["guard", "null"], 0),
        )
    ):
        raw = json.dumps({"case": name, "argv": argv}).encode("utf-8")
        raw_sha, raw_ref, raw_size = _put_artifact(root, raw)
        record = {
            "case_id": name,
            "kind": "valid_regression" if index == 0 else "invalid_poc",
            "validation_status": "valid",
            "input": {
                "argv": argv,
                "stdin_artifact_ref": None,
                "stdin_sha256": None,
                "stdin_size": None,
                "env": {},
            },
            "expectation": {"exit_code": exit_code},
            "raw_artifact": {
                "artifact_ref": raw_ref,
                "size": raw_size,
                "sha256": raw_sha,
            },
            "canonical_sha256": "",
        }
        record["canonical_sha256"] = case_canonical_sha(record)
        raw_cases.append(record)
    set_sha = case_set_sha(raw_cases)

    contract = _base_contract(set_sha, binary_sha, site_instruction_hex)
    if contract_mutator is not None:
        contract_mutator(contract)
    contract_bytes = (json.dumps(contract, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    contract_sha, contract_ref, contract_size = _put_artifact(root, contract_bytes)

    artifact_bytes = ARTIFACT_PATH.read_bytes()
    artifact = json.loads(artifact_bytes.decode("utf-8"))
    # WS2b-1 functional path uses atoms write_stream + exit (no frozen fixture
    # error-block target is present in a general RepairContractV1).
    artifact["reject_plan"] = [
        {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
        {"action": "exit", "code": 0},
    ]
    if artifact_mutator is not None:
        artifact_mutator(artifact)
    artifact_bytes = (json.dumps(artifact, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    strategy_sha, strategy_ref, strategy_size = _put_artifact(root, artifact_bytes)

    summary = {
        "artifact_ref": contract_ref,
        "size": contract_size,
        "sha256": contract_sha,
        "schema": "RepairContractV1",
        "contract_id": contract["contract_id"],
        "defect_class": contract["defect_class"],
        "binary_sha256": binary_sha,
        "case_set_sha256": set_sha,
    }
    if summary_mutator is not None:
        summary_mutator(summary, contract)

    context = {
        "schema_version": "S1InputContextV1",
        "job_id": JOB_ID,
        "intake_mode": "general_upload",
        "binary": {
            "artifact_ref": binary_ref,
            "original_name": "vuln.elf",
            "size": binary_size,
            "sha256": binary_sha,
        },
        "cases": {
            "case_set_sha256": set_sha,
            "valid_case_ids": [record["case_id"] for record in raw_cases],
            "records": raw_cases,
        },
        "contract": summary,
        "strategy": None
        if strategy_none
        else {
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
            "strategy_sha256": None if strategy_none else strategy_sha,
        },
    }
    assert validate_input_context_semantics(context) == []
    return context, artifact, root


def test_apply_strategy_from_explicit_context(tmp_path: Path) -> None:
    context, artifact, root = _build_context(tmp_path)
    out = tmp_path / "out"
    result = s1_engine.apply_strategy(context, artifact, out, artifact_root=root)
    assert result["status"] == "applied"
    assert result["job_id"] == JOB_ID
    assert result["injection"] is None
    assert result["cave_path"] == "zero_cave"
    assert (
        result["context_sha256"]
        == hashlib.sha256(
            (
                "S1InputContextV1\n"
                + json.dumps(context, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            ).encode("utf-8")
        ).hexdigest()
    )
    candidate = (out / "candidate.elf").read_bytes()
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    assert result["candidate_sha256"] == _sha(candidate) == manifest["candidate_sha256"]
    assert manifest["context_sha256"] == result["context_sha256"]
    assert manifest["contract_sha256"] == context["contract"]["sha256"]
    assert manifest["strategy_sha256"] == context["strategy"]["sha256"]
    assert manifest["binary_sha256"] == context["binary"]["sha256"]
    assert manifest["case_set_sha256"] == context["cases"]["case_set_sha256"]
    assert manifest["verdict"] is None
    assert manifest["executed_on_host"] is False
    assert manifest["site_source"] == "analysis_fact"
    assert manifest["site_function"] == "main"
    assert "fixture" not in json.dumps(manifest).lower()
    assert "fixture_id" not in manifest and "case_dir" not in manifest
    assert [edit["name"] for edit in manifest["edits"]] == ["patch_site", "stub_code"]
    assert manifest["checks"]["no_model_bytes_outside_declared_edits"] is True
    assert manifest["checks"]["no_new_segments_and_no_wx"] is True
    assert manifest["checks"]["entry_point_unchanged"] is True
    assert manifest["checks"]["successor_prefix_safe_to_replay"] is True
    assert manifest["checks"]["site_redirect_is_e9_to_cave"] is True
    assert manifest["checks"]["displaced_instruction_replayed_verbatim"] is True
    # only declared edits changed bytes in the candidate
    original = _synthetic_binary()
    changed = {i for i, (a, b) in enumerate(zip(original, candidate, strict=True)) if a != b}
    allowed = set()
    for edit in manifest["edits"]:
        allowed.update(range(edit["offset"], edit["offset"] + edit["length"]))
    assert changed and changed <= allowed
    assert len(candidate) == len(original)
    # output is a valid ELF64 and no W+X segment exists
    from pipeline.repair.elf64 import ELF64, PF_W, PF_X

    candidate_elf = ELF64(candidate, source="<test-candidate>")
    assert candidate_elf.e_entry == ELF64(original, source="<test-original>").e_entry
    assert not any((s.p_flags & PF_W) and (s.p_flags & PF_X) for s in candidate_elf.segments)


def test_context_and_artifact_integrity_fail_closed(tmp_path: Path) -> None:
    context, artifact, root = _build_context(tmp_path)
    # 1) context semantic binding mismatch is rejected before loading files
    bad = copy.deepcopy(context)
    bad["provenance"]["binary_sha256"] = "0" * 64
    with pytest.raises(s1_engine.StrategyError, match="context semantic violation"):
        s1_engine.apply_strategy(bad, artifact, tmp_path / "out1", artifact_root=root)
    # 2) tampered binary bytes at the declared content-addressed path
    binary_path = root / context["binary"]["artifact_ref"]
    original = binary_path.read_bytes()
    binary_path.write_bytes(original[:-1] + bytes([original[-1] ^ 0x01]))
    with pytest.raises(s1_engine.StrategyError, match="actual (size|SHA-256)"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out2", artifact_root=root)
    binary_path.write_bytes(original)
    # 3) missing artifact file
    contract_path = root / context["contract"]["artifact_ref"]
    contract_bytes = contract_path.read_bytes()
    contract_path.unlink()
    with pytest.raises(s1_engine.StrategyError, match="missing"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out3", artifact_root=root)
    contract_path.write_bytes(contract_bytes)
    # 4) artifact argument differs from the frozen strategy bytes
    tampered_artifact = copy.deepcopy(artifact)
    tampered_artifact["strategy_version"] = "9.9.9"
    with pytest.raises(s1_engine.StrategyError, match="does not equal the frozen artifact"):
        s1_engine.apply_strategy(context, tampered_artifact, tmp_path / "out4", artifact_root=root)
    # 5) context without a frozen strategy cannot execute
    context_none, artifact_none, root_none = _build_context(
        tmp_path / "nostrat", strategy_none=True
    )
    with pytest.raises(s1_engine.StrategyError, match="requires a frozen strategy artifact"):
        s1_engine.apply_strategy(
            context_none, artifact_none, tmp_path / "out5", artifact_root=root_none
        )
    # 6) symlink at the content-addressed path is rejected
    link_root = tmp_path / "links"
    (link_root / "var/artifacts/sha256").mkdir(parents=True)
    target = tmp_path / "outside_binary"
    target.write_bytes(_synthetic_binary())
    link = link_root / "var/artifacts/sha256" / context["binary"]["sha256"]
    os.symlink(target, link)
    with pytest.raises(s1_engine.StrategyError, match="symlink|escapes|missing"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out6", artifact_root=link_root)


def test_contract_summary_and_schema_validation(tmp_path: Path) -> None:
    # contract file is valid JSON/schema but its defect_class differs from context summary
    def summary_mutator(summary, contract):
        summary["defect_class"] = "use-after-free"

    context, artifact, root = _build_context(tmp_path / "sum", summary_mutator=summary_mutator)
    with pytest.raises(s1_engine.StrategyError, match="loaded contract defect_class"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out1", artifact_root=root)

    # invalid contract file (forbid_wx relaxed) fails schema+semantics even when hashes match
    def bad_contract(contract):
        contract["repair_policy"]["segment_permissions"]["forbid_wx"] = False

    context2, artifact2, root2 = _build_context(tmp_path / "bad", contract_mutator=bad_contract)
    with pytest.raises(s1_engine.StrategyError, match="schema|semantic"):
        s1_engine.apply_strategy(context2, artifact2, tmp_path / "out2", artifact_root=root2)

    # contract binary/case-set binding must equal context
    def wrong_binding(contract):
        contract["binary_sha256"] = "1" * 64

    context3, artifact3, root3 = _build_context(tmp_path / "bind", contract_mutator=wrong_binding)
    with pytest.raises(
        s1_engine.StrategyError, match="context semantic violation|does not match context"
    ):
        s1_engine.apply_strategy(context3, artifact3, tmp_path / "out3", artifact_root=root3)


def test_unsupported_edit_policies_and_site_mismatch_fail_closed(tmp_path: Path) -> None:
    def max_one(contract):
        contract["allowed_edits"]["min_edits"] = 1
        contract["allowed_edits"]["max_edits"] = 1

    context, artifact, root = _build_context(tmp_path / "max1", contract_mutator=max_one)
    with pytest.raises(s1_engine.StrategyError, match="bounds do not contain"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o1", artifact_root=root)

    def only_patch(contract):
        contract["allowed_edits"]["edit_names"] = ["patch_site"]

    context, artifact, root = _build_context(tmp_path / "onlypatch", contract_mutator=only_patch)
    with pytest.raises(s1_engine.StrategyError, match="exactly patch_site and stub_code"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o2", artifact_root=root)

    def bad_site(contract):
        contract["site_binding"]["instruction_hex"] = "90" * 8

    context, artifact, root = _build_context(tmp_path / "site", contract_mutator=bad_site)
    with pytest.raises(
        s1_engine.StrategyError, match="trailing bytes|site_binding instruction does not match"
    ):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o3", artifact_root=root)


def test_artifact_semantics_fail_closed(tmp_path: Path) -> None:
    def wrong_class(artifact):
        artifact["preconditions"]["defect_class"] = "use-after-free"

    context, artifact, root = _build_context(tmp_path / "class", artifact_mutator=wrong_class)
    with pytest.raises(s1_engine.StrategyError, match="preconditions.defect_class"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o1", artifact_root=root)

    def non_terminal(artifact):
        artifact["reject_plan"] = [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"}
        ]

    context, artifact, root = _build_context(tmp_path / "plan", artifact_mutator=non_terminal)
    with pytest.raises(s1_engine.StrategyError, match="terminal atom"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o2", artifact_root=root)

    def forbidden_key(artifact):
        artifact["verdict"] = "verified"

    context, artifact, root = _build_context(tmp_path / "verdict", artifact_mutator=forbidden_key)
    with pytest.raises(s1_engine.StrategyError, match="schema|forbidden"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o3", artifact_root=root)


def test_stated_criteria_message_required_for_write_stream(tmp_path: Path) -> None:
    def no_message(contract):
        contract["stated_criteria"].pop("expected_invalid_stderr")

    context, artifact, root = _build_context(tmp_path / "nomsg", contract_mutator=no_message)
    with pytest.raises(s1_engine.StrategyError, match="expected_invalid_stderr"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "o", artifact_root=root)


def test_engine_has_no_fixture_directory_interface() -> None:
    source = Path(s1_engine.__file__).read_text(encoding="utf-8")
    for token in ("fixtures/", "fixture-manifest", "fixture_manifest", "case_dir", "vuln.elf"):
        assert token not in source, token
    assert "S1InputContextV1" in source
    assert "RepairContractV1" in source
    assert "schemas/StrategyArtifactV1.schema.json" in source
    assert "benchmark/b-line/strategies" not in source
    params = list(__import__("inspect").signature(s1_engine.apply_strategy).parameters)
    assert params[:3] == ["context", "artifact", "out_dir"]


def test_branch_error_block_without_recoverable_target_fails_closed(
    tmp_path: Path,
) -> None:
    def branch_atom(artifact):
        artifact["reject_plan"] = [
            {"action": "write_stream", "fd": 2, "message_ref": "contract.reject_message"},
            {"action": "branch_error_block"},
        ]

    context, artifact, root = _build_context(tmp_path / "branch", artifact_mutator=branch_atom)
    with pytest.raises(s1_engine.StrategyError, match="could not recover the frozen error block"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out", artifact_root=root)


def test_parent_directory_symlink_escapes_are_rejected(tmp_path: Path) -> None:
    # artifact_root/var -> outside: final file is not a symlink, but the
    # resolved content-addressed store would leave artifact_root.
    context, artifact, root = _build_context(tmp_path / "var-link")
    outside = tmp_path / "outside-var"
    shutil.move(str(root / "var"), str(outside))
    os.symlink(outside, root / "var")
    with pytest.raises(s1_engine.StrategyError, match="symlink|containment|escapes"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out-var", artifact_root=root)
    # artifact_root/var/artifacts -> outside/artifacts: parent symlink at
    # the artifacts level is rejected too.
    context2, artifact2, root2 = _build_context(tmp_path / "art-link")
    outside2 = tmp_path / "outside-artifacts"
    shutil.move(str(root2 / "var" / "artifacts"), str(outside2))
    os.symlink(outside2, root2 / "var" / "artifacts")
    with pytest.raises(s1_engine.StrategyError, match="symlink|containment|escapes"):
        s1_engine.apply_strategy(context2, artifact2, tmp_path / "out-art", artifact_root=root2)


def test_successor_prefix_must_be_complete_and_relocatable(tmp_path: Path) -> None:
    # Truncated successor: 48 89 is the first half of mov rbx, rcx.
    context, artifact, root = _build_context(
        tmp_path / "trunc", site_instruction_hex="488b00", tail_hex="4889"
    )
    with pytest.raises(s1_engine.StrategyError, match="successor prefix"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out-trunc", artifact_root=root)
    # Control-flow successor: eb 00 is a short jmp.
    context, artifact, root = _build_context(
        tmp_path / "branch", site_instruction_hex="488b00", tail_hex="eb00"
    )
    with pytest.raises(s1_engine.StrategyError, match="successor prefix"):
        s1_engine.apply_strategy(context, artifact, tmp_path / "out-branch", artifact_root=root)
    # Direct helper coverage for complete but non-relocatable prefixes
    # (rip-relative and absolute-address forms cannot fit under the 4-byte
    # eviction window of a 5-byte E9, but the validator must reject them if
    # the patch size ever grows).
    with pytest.raises(s1_engine.StrategyError, match="rip-relative"):
        s1_engine.validate_successor_prefix(bytes.fromhex("488b0500000000"))
    with pytest.raises(s1_engine.StrategyError, match="absolute address"):
        s1_engine.validate_successor_prefix(bytes.fromhex("8b042500100000"))
    s1_engine.validate_successor_prefix(bytes.fromhex("4889c3"))  # mov rbx, rax is safe


def _strategy_cas_path(root: Path, context: dict) -> Path:
    return root / "var" / "artifacts" / "sha256" / context["strategy"]["sha256"]


def test_apply_strategy_uses_passed_strategy_bytes_not_mutable_cas(tmp_path: Path) -> None:
    context, artifact, root = _build_context(tmp_path)
    cas_path = _strategy_cas_path(root, context)
    original = cas_path.read_bytes()
    # Replacing the CAS path with invalid JSON would fail if the engine re-read it.
    cas_path.write_bytes(b"{}")
    out = tmp_path / "out"
    result = s1_engine.apply_strategy(
        context,
        artifact,
        out,
        artifact_root=root,
        strategy_bytes=original,
    )
    assert result["status"] == "applied"
    manifest = json.loads((out / "strategy-manifest.json").read_text(encoding="utf-8"))
    assert manifest["strategy_sha256"] == context["strategy"]["sha256"]
    assert (out / "strategy-artifact.json").read_bytes() == original


def test_apply_strategy_rejects_wrong_strategy_bytes_length_or_sha(tmp_path: Path) -> None:
    context, artifact, root = _build_context(tmp_path)
    original = _strategy_cas_path(root, context).read_bytes()
    with pytest.raises(s1_engine.StrategyError, match="length"):
        s1_engine.apply_strategy(
            context,
            artifact,
            tmp_path / "o1",
            artifact_root=root,
            strategy_bytes=original[:-1],
        )
    mutated = bytearray(original)
    mutated[-1] = (mutated[-1] + 1) % 256
    with pytest.raises(s1_engine.StrategyError, match="SHA-256"):
        s1_engine.apply_strategy(
            context,
            artifact,
            tmp_path / "o2",
            artifact_root=root,
            strategy_bytes=bytes(mutated),
        )


def test_apply_strategy_invalid_passed_strategy_bytes_fail_closed(tmp_path: Path) -> None:
    context, artifact, root = _build_context(tmp_path)
    bad_bytes = b"{not-json"
    bad_sha = _sha(bad_bytes)
    cas = root / "var" / "artifacts" / "sha256" / bad_sha
    cas.write_bytes(bad_bytes)
    bad_context = copy.deepcopy(context)
    bad_context["strategy"].update(
        {
            "artifact_ref": "var/artifacts/sha256/" + bad_sha,
            "sha256": bad_sha,
            "size": len(bad_bytes),
        }
    )
    with pytest.raises(s1_engine.StrategyError):
        s1_engine.apply_strategy(
            bad_context,
            artifact,
            tmp_path / "o1",
            artifact_root=root,
            strategy_bytes=bad_bytes,
        )
    wrong_schema = b'{"schema_version":"NotStrategy"}'
    wrong_sha = _sha(wrong_schema)
    (root / "var" / "artifacts" / "sha256" / wrong_sha).write_bytes(wrong_schema)
    bad_context["strategy"].update(
        {
            "artifact_ref": "var/artifacts/sha256/" + wrong_sha,
            "sha256": wrong_sha,
            "size": len(wrong_schema),
        }
    )
    with pytest.raises(s1_engine.StrategyError):
        s1_engine.apply_strategy(
            bad_context,
            artifact,
            tmp_path / "o2",
            artifact_root=root,
            strategy_bytes=wrong_schema,
        )
