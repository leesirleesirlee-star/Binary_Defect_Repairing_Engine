"""Independent legacy ContractV2 compliance tests (verify side, no repair import).

Covers the S1.1 legacy compliance surface implemented in
pipeline/verify/legacy_contract_compliance.py:

  * positive frozen S1.1 evidence (guard manifests and blind site overrides)
    plus synthetic zero-cave candidates;
  * adversarial negative paths: forged/self-consistent manifests, moved sites,
    unauthorized/overlapping/out-of-bounds edits, bounds, segment, permission,
    alignment and file-size violations, tampered original/contract/fixture/
    candidate/manifest/artifact bytes, malformed inputs, invalid operand maps
    and forged rebuild claims;
  * legacy result fields, check IDs and the rebuild diagnostic boundary;
  * import-boundary assertions: no repair, AI, audit or legacy wrapper imports
    and no engine subprocess/importlib path from the verify checker.

No ELF is executed. The frozen benchmark evidence is read read-only.
"""

from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline.verify import legacy_contract_compliance as lc
from pipeline.verify.elf64 import ELF64

ROOT = Path(__file__).resolve().parents[2]
CASES = ROOT / "benchmark/b-line/cases"
REVISION_EVIDENCE = ROOT / "benchmark/b-line/summary/2026-12-14-s11-contract-revision/cases"
S2_EVIDENCE = ROOT / "benchmark/b-line/summary/2026-12-14-s2-blind/cases"
CASE_ID = "cwe476-null-deref-stderr-01"
INJECTION_CASE_ID = "cwe476-null-deref-argv-01"
REVISION_CASES = [
    "cwe476-null-deref-argv-01",
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
]
LEGACY_RESULT_KEYS = {
    "compliant",
    "case_id",
    "candidate_sha256",
    "manifest_sha256",
    "contract_sha256",
    "fixture_manifest_sha256",
    "original_sha256",
    "site_binding",
    "site_vaddr",
    "checks",
    "failed",
    "rebuilt",
    "reconstruct_detail",
}
S2_OPERAND_MAP = {"destination": "rax", "index": "rax", "source": "rbp", "base": "rbp"}
PHDR = struct.Struct("<IIQQQQQQ")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_json(path: Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path: Path, doc: dict) -> Path:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(doc, indent=1), encoding="utf-8")
    return Path(path)


def _copy_case(root: Path, case_id: str = CASE_ID) -> Path:
    target = root / "case"
    shutil.copytree(CASES / case_id, target)
    return target


def _copy_injection_evidence(
    root: Path, case_id: str = INJECTION_CASE_ID
) -> tuple[Path, Path, Path]:
    case_dir = _copy_case(root, case_id)
    out = root / "out"
    out.mkdir(parents=True, exist_ok=True)
    candidate = out / "candidate.elf"
    manifest = out / "edit-manifest.json"
    shutil.copy2(REVISION_EVIDENCE / case_id / "candidate.elf", candidate)
    shutil.copy2(REVISION_EVIDENCE / case_id / "edit-manifest.json", manifest)
    return case_dir, candidate, manifest


def _load_injection(root: Path) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    case_dir, cand_path, man_path = _copy_injection_evidence(root)
    original = (case_dir / "vuln.elf").read_bytes()
    return {
        "case_dir": case_dir,
        "candidate_path": cand_path,
        "manifest_path": man_path,
        "original": original,
        "original_elf": ELF64.from_bytes(original, source="<original>"),
        "candidate": cand_path.read_bytes(),
        "manifest": _read_json(man_path),
    }


def _copy_s2_evidence(root: Path, case_id: str = CASE_ID) -> tuple[Path, Path, Path, Path]:
    case_dir = _copy_case(root, case_id)
    out = root / "out"
    out.mkdir(parents=True, exist_ok=True)
    candidate = out / "candidate.elf"
    manifest = out / "strategy-manifest.json"
    artifact = out / "strategy-artifact.json"
    shutil.copy2(S2_EVIDENCE / case_id / "candidate.elf", candidate)
    shutil.copy2(S2_EVIDENCE / case_id / "strategy-manifest.json", manifest)
    shutil.copy2(S2_EVIDENCE / case_id / "strategy-artifact.json", artifact)
    return case_dir, candidate, manifest, artifact


def _s2_override(manifest: dict, operand_map: object = None) -> dict:
    return {
        "address": manifest["site_vaddr"],
        "bytes": manifest["site_instruction"],
        "operand_map": dict(S2_OPERAND_MAP) if operand_map is None else operand_map,
    }


def _run_variant(
    root: Path,
    base: dict,
    *,
    candidate: bytes | None = None,
    manifest: dict | None = None,
    artifact_path: Path | None = None,
    rebuild: bool = False,
    site_override: dict | None = None,
) -> dict:
    cand_path = base["candidate_path"] if candidate is None else root / "variant-candidate.elf"
    man_path = base["manifest_path"] if manifest is None else root / "variant-manifest.json"
    if candidate is not None:
        cand_path.write_bytes(candidate)
    if manifest is not None:
        _write_json(man_path, manifest)
    return lc.check_candidate(
        case_dir=base["case_dir"],
        candidate_path=cand_path,
        manifest_path=man_path,
        artifact_path=artifact_path,
        rebuild=rebuild,
        site_override=site_override,
    )


def _build_zero_cave_case(
    root: Path,
    *,
    cave_kind: str = "rx",
    stub_len: int = 16,
    data_len: int = 0,
    contract_patch=None,
    cave_nonzero: bool = False,
) -> dict:
    """Build a synthetic zero-cave candidate + manifest from the frozen case."""
    root.mkdir(parents=True, exist_ok=True)
    case_dir = _copy_case(root)
    fixture = _read_json(case_dir / "fixture-manifest.json")
    contract = _read_json(case_dir / "contract.json")
    original = bytearray((case_dir / "vuln.elf").read_bytes())
    elf0 = ELF64.from_bytes(bytes(original))
    site = fixture["defect_site"]
    site_vaddr = int(site["address"], 16)
    site_off = elf0.vaddr_to_offset(site_vaddr, 5)
    binary_changed = False
    if cave_kind == "rx":
        rx = next(
            segment
            for segment in elf0.program_headers
            if segment.p_type == 1 and segment.p_flags & 1
        )
        phdr_off = elf0.e_phoff + rx.index * 56
        struct.pack_into("<Q", original, phdr_off + 32, rx.p_filesz + 0x100)
        struct.pack_into("<Q", original, phdr_off + 40, rx.p_memsz + 0x100)
        cave_off = (rx.p_offset + rx.p_filesz + 15) // 16 * 16
        assert all(byte == 0 for byte in original[cave_off : cave_off + stub_len])
        cave_vaddr = rx.p_vaddr + (cave_off - rx.p_offset)
        binary_changed = True
    else:
        rw = next(
            segment
            for segment in elf0.program_headers
            if segment.p_type == 1 and segment.p_flags & 2 and not segment.p_flags & 1
        )
        segment_bytes = bytes(original[rw.p_offset : rw.p_offset + rw.p_filesz])
        run_start = None
        for index in range(len(segment_bytes) - stub_len + 1):
            if all(byte == 0 for byte in segment_bytes[index : index + stub_len]):
                run_start = index
                break
        assert run_start is not None
        cave_off = rw.p_offset + run_start
        cave_vaddr = rw.p_vaddr + run_start
    if cave_nonzero:
        original[cave_off] = 0x90
    if binary_changed:
        (case_dir / "vuln.elf").write_bytes(bytes(original))
        binary_sha = _sha(bytes(original))
        fixture["binary"]["sha256"] = binary_sha
        contract["binary_sha256"] = binary_sha
    if contract_patch is not None:
        contract_patch(contract)
    _write_json(case_dir / "contract.json", contract)
    _write_json(case_dir / "fixture-manifest.json", fixture)
    contract_bytes = (case_dir / "contract.json").read_bytes()
    fixture_bytes = (case_dir / "fixture-manifest.json").read_bytes()
    code_len = stub_len - data_len
    stub = b"\x90" * code_len + bytes(range(65, 65 + data_len))
    candidate = bytearray(original)
    redirect = b"\xe9" + struct.pack("<i", cave_vaddr - (site_vaddr + 5))
    candidate[site_off : site_off + 5] = redirect
    candidate[cave_off : cave_off + stub_len] = stub
    candidate_bytes = bytes(candidate)
    cand_path = root / "candidate.elf"
    cand_path.write_bytes(candidate_bytes)
    instruction = bytes.fromhex(str(site["bytes"]))
    manifest = {
        "kind": "strategy-apply-record",
        "schema_version": 1,
        "strategy_id": "synthetic-zero-cave",
        "strategy_version": "1.0.0",
        "case_id": case_dir.name,
        "site_vaddr": hex(site_vaddr),
        "site_instruction": instruction.hex(),
        "instruction_length": len(instruction),
        "patch_size": 5,
        "cave_vaddr": hex(cave_vaddr),
        "cave_path": "zero_cave",
        "stub_code_len": code_len,
        "stub_data_len": data_len,
        "stub_code_hex": stub[:code_len].hex(),
        "stub_data_hex": stub[code_len:].hex(),
        "edits": [
            {
                "name": "patch_site",
                "offset": site_off,
                "length": 5,
                "preimage": bytes(original[site_off : site_off + 5]).hex(),
                "postimage": redirect.hex(),
            },
            {
                "name": "stub_code",
                "offset": cave_off,
                "length": stub_len,
                "preimage": bytes(original[cave_off : cave_off + stub_len]).hex(),
                "postimage": stub.hex(),
            },
        ],
        "original_sha256": _sha(bytes(original)),
        "candidate_sha256": _sha(candidate_bytes),
        "contract_sha256": _sha(contract_bytes),
        "fixture_manifest_sha256": _sha(fixture_bytes),
        "checks": {"no_model_bytes_outside_declared_edits": True},
    }
    man_path = root / "manifest.json"
    _write_json(man_path, manifest)
    return {
        "root": root,
        "case_dir": case_dir,
        "candidate_path": cand_path,
        "manifest_path": man_path,
        "manifest": manifest,
        "candidate": candidate_bytes,
        "original": bytes(original),
        "site_off": site_off,
        "cave_off": cave_off,
        "cave_vaddr": cave_vaddr,
    }


# --------------------------------------------------------------------------
# API, import boundary and result vocabulary
# --------------------------------------------------------------------------


def test_check_candidate_signature_is_legacy_compatible() -> None:
    signature = inspect.signature(lc.check_candidate)
    assert list(signature.parameters) == [
        "case_dir",
        "candidate_path",
        "manifest_path",
        "artifact_path",
        "rebuild",
        "site_override",
        "parameters",
    ]
    parameters = signature.parameters
    for name in signature.parameters:
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["artifact_path"].default is None
    assert parameters["rebuild"].default is False
    assert parameters["site_override"].default is None
    assert parameters["parameters"].default is None
    assert parameters["case_dir"].default is inspect.Parameter.empty
    assert parameters["candidate_path"].default is inspect.Parameter.empty
    assert parameters["manifest_path"].default is inspect.Parameter.empty


def test_no_forbidden_imports_or_engine_hooks() -> None:
    source = Path(lc.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    forbidden_prefixes = (
        "pipeline.repair",
        "pipeline.ai",
        "pipeline.audit",
        "benchmark",
        "strategy_engine",
    )
    assert not any(
        name == prefix or name.startswith(prefix + ".")
        for name in imported
        for prefix in forbidden_prefixes
    ), imported
    assert not any(name in ("subprocess", "importlib") for name in imported), imported
    assert any(name.startswith("pipeline.verify") for name in imported), imported
    for token in (
        "pipeline.repair",
        "pipeline.ai",
        "pipeline.audit",
        "benchmark",
        "strategy_engine",
    ):
        assert token not in source, token


def test_legacy_result_shape_and_no_generic_record_translation(tmp_path: Path) -> None:
    base = _load_injection(tmp_path)
    result = _run_variant(tmp_path, base)
    assert LEGACY_RESULT_KEYS <= set(result)
    assert result["compliant"] is True
    assert result["failed"] == []
    assert result["failed"] == [c["id"] for c in result["checks"] if not c["passed"]]
    assert result["rebuilt"] is None
    assert result["checker"] == "legacy_contract_compliance@m3"
    assert result["engine_self_report_trusted"] is False
    assert result["engine_declared_checks"] is None
    assert result["rebuild_diagnostic"] == {
        "requested": False,
        "performed": False,
        "owner": None,
        "reason": "rebuild not requested",
        "affects_compliance": False,
        "artifact_path_provided": False,
        "parameters_provided": False,
    }
    # Legacy vocabulary is deliberately not a ContractComplianceRecordV1.
    assert "status" not in result
    assert "schema_version" not in result
    assert "bindings" not in result
    assert result["site_binding"] == "frozen_fixture"
    assert result["site_vaddr"] == "0x4011f6"
    detail = result["reconstruct_detail"]
    assert detail["phdr_index"] == 7
    assert detail["original_entry"]["p_type"] == 4
    assert detail["original_entry"]["p_flags"] == "R"
    entry_offset = detail["entry_offset"]
    candidate = base["candidate"]
    assert (
        bytes.fromhex(detail["expected_entry"])
        == candidate[entry_offset : entry_offset + lc.PROGRAM_HEADER_SIZE]
    )


def test_frozen_guard_evidence_is_compliant_and_preserves_legacy_check_order() -> None:
    for case_id in REVISION_CASES:
        evidence = REVISION_EVIDENCE / case_id
        old_record = _read_json(evidence / "compliance.json")
        old_ids = [check["id"] for check in old_record["checks"]]
        result = lc.check_candidate(
            case_dir=CASES / case_id,
            candidate_path=evidence / "candidate.elf",
            manifest_path=evidence / "edit-manifest.json",
        )
        assert result["compliant"] is True, (case_id, result["failed"])
        assert result["reconstruct_detail"]["original_entry"]["p_type"] == 4
        new_ids = [check["id"] for check in result["checks"]]
        assert [check_id for check_id in new_ids if check_id in old_ids] == old_ids
        old_results = {check["id"]: check["passed"] for check in old_record["checks"]}
        new_results = {check["id"]: check["passed"] for check in result["checks"]}
        assert all(new_results[check_id] is passed for check_id, passed in old_results.items())


def test_frozen_s2_blind_evidence_with_override_artifact_and_rebuild_diagnostic(
    tmp_path: Path,
) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    manifest = _read_json(manifest_path)
    override = _s2_override(manifest)
    result = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=artifact,
        rebuild=True,
        site_override=override,
        parameters={"bound": 10, "array_bytes": 40, "element_bytes": 4},
    )
    assert result["compliant"] is True, result["failed"]
    assert result["site_binding"] == "blind_localisation_prediction"
    assert result["rebuilt"] is None
    assert result["rebuild_diagnostic"]["requested"] is True
    assert result["rebuild_diagnostic"]["performed"] is False
    assert result["rebuild_diagnostic"]["affects_compliance"] is False
    assert result["rebuild_diagnostic"]["artifact_path_provided"] is True
    assert result["rebuild_diagnostic"]["parameters_provided"] is True
    ids = [check["id"] for check in result["checks"]]
    assert "localised_site_matches_binary_and_manifest" in ids
    assert "site_override_operand_map_valid" in ids
    assert "artifact_sha256_matches_manifest" in ids
    assert "manifest_rebuilt_from_original_contract_artifact_and_equals" not in ids


# --------------------------------------------------------------------------
# Positive zero-cave path and shared caps
# --------------------------------------------------------------------------


def test_zero_cave_positive_and_data_cap(tmp_path: Path) -> None:
    built = _build_zero_cave_case(tmp_path / "plain", cave_kind="rx", stub_len=16, data_len=0)
    result = lc.check_candidate(
        case_dir=built["case_dir"],
        candidate_path=built["candidate_path"],
        manifest_path=built["manifest_path"],
    )
    assert result["compliant"] is True, result["failed"]
    assert result["site_binding"] == "frozen_fixture"
    assert "zero_cave_inside_original_executable_nonwritable_pt_load" in [
        check["id"] for check in result["checks"]
    ]
    assert "stub_code_data_split_matches_manifest" in [check["id"] for check in result["checks"]]
    with_data = _build_zero_cave_case(tmp_path / "data", cave_kind="rx", stub_len=25, data_len=5)
    result2 = lc.check_candidate(
        case_dir=with_data["case_dir"],
        candidate_path=with_data["candidate_path"],
        manifest_path=with_data["manifest_path"],
    )
    assert result2["compliant"] is True, result2["failed"]


def test_zero_cave_rejects_writable_cave_and_over_cap_stub_and_data(tmp_path: Path) -> None:
    rw = _build_zero_cave_case(tmp_path / "rw", cave_kind="rw", stub_len=16, data_len=0)
    result = lc.check_candidate(
        case_dir=rw["case_dir"],
        candidate_path=rw["candidate_path"],
        manifest_path=rw["manifest_path"],
    )
    assert result["compliant"] is False
    assert "zero_cave_inside_original_executable_nonwritable_pt_load" in result["failed"]
    assert "stub_within_contract_bounds" not in result["failed"]

    def cap_stub(contract: dict) -> None:
        contract["allowed_edits"]["injection"]["max_stub_bytes"] = 8

    stub_cap = _build_zero_cave_case(
        tmp_path / "stubcap", stub_len=16, data_len=0, contract_patch=cap_stub
    )
    result2 = lc.check_candidate(
        case_dir=stub_cap["case_dir"],
        candidate_path=stub_cap["candidate_path"],
        manifest_path=stub_cap["manifest_path"],
    )
    assert result2["compliant"] is False
    assert "stub_within_contract_bounds" in result2["failed"]
    assert "stub_data_within_contract_bounds" not in result2["failed"]

    def cap_data(contract: dict) -> None:
        contract["allowed_edits"]["injection"]["max_data_bytes"] = 0

    data_cap = _build_zero_cave_case(
        tmp_path / "datacap", stub_len=25, data_len=5, contract_patch=cap_data
    )
    result3 = lc.check_candidate(
        case_dir=data_cap["case_dir"],
        candidate_path=data_cap["candidate_path"],
        manifest_path=data_cap["manifest_path"],
    )
    assert result3["compliant"] is False
    assert "stub_data_within_contract_bounds" in result3["failed"]
    assert "stub_within_contract_bounds" not in result3["failed"]


def test_zero_cave_rejects_nonzero_cave_and_extra_file_bytes(tmp_path: Path) -> None:
    nonzero = _build_zero_cave_case(tmp_path / "nonzero", cave_nonzero=True)
    result = lc.check_candidate(
        case_dir=nonzero["case_dir"],
        candidate_path=nonzero["candidate_path"],
        manifest_path=nonzero["manifest_path"],
    )
    assert result["compliant"] is False
    assert "stub_code_inside_authorized_region" in result["failed"]
    assert "zero_cave_inside_original_executable_nonwritable_pt_load" not in result["failed"]

    built = _build_zero_cave_case(tmp_path / "tail", cave_kind="rx", stub_len=16)
    candidate = built["candidate"] + b"\x00"
    manifest = json.loads(json.dumps(built["manifest"]))
    manifest["candidate_sha256"] = _sha(candidate)
    result2 = _run_variant(tmp_path / "tail", built, candidate=candidate, manifest=manifest)
    assert result2["compliant"] is False
    assert "no_injection_keeps_binary_size_and_headers" in result2["failed"]


# --------------------------------------------------------------------------
# Moved, unauthorized, overlapping and out-of-bounds edits
# --------------------------------------------------------------------------


def test_moved_patch_site_and_manifest_site_claim_rejected(tmp_path: Path) -> None:
    base = _load_injection(tmp_path / "moved")
    original = base["original"]
    candidate = bytearray(base["candidate"])
    manifest = json.loads(json.dumps(base["manifest"]))
    elf0 = base["original_elf"]
    site_vaddr = int(manifest["site_vaddr"], 16)
    site_off = elf0.vaddr_to_offset(site_vaddr, 5)
    cave_vaddr = int(manifest["cave_vaddr"], 16)
    new_off = site_off + 0x10
    redirect = b"\xe9" + struct.pack("<i", cave_vaddr - (site_vaddr + 5))
    candidate[site_off : site_off + 5] = original[site_off : site_off + 5]
    candidate[new_off : new_off + 5] = redirect
    patch = next(edit for edit in manifest["edits"] if edit["name"] == "patch_site")
    patch["offset"] = new_off
    patch["preimage"] = original[new_off : new_off + 5].hex()
    patch["postimage"] = redirect.hex()
    manifest["candidate_sha256"] = _sha(bytes(candidate))
    result = _run_variant(tmp_path / "moved", base, candidate=bytes(candidate), manifest=manifest)
    assert result["compliant"] is False
    assert "patch_site_is_frozen_site_redirect_to_stub" in result["failed"]

    # Manifest site_vaddr claim moved while the candidate stays at the derived site.
    base2 = _load_injection(tmp_path / "claim")
    manifest2 = json.loads(json.dumps(base2["manifest"]))
    manifest2["site_vaddr"] = "0x401206"
    result2 = _run_variant(tmp_path / "claim", base2, manifest=manifest2)
    assert result2["compliant"] is False
    assert "manifest_site_vaddr_matches_derived_site" in result2["failed"]


def test_unauthorized_overlapping_and_out_of_bounds_edits_rejected(tmp_path: Path) -> None:
    base = _load_injection(tmp_path / "extra")
    original = base["original"]
    candidate = bytearray(base["candidate"])
    manifest = json.loads(json.dumps(base["manifest"]))
    target = 0x1800
    pre_byte = original[target]
    candidate[target] = pre_byte ^ 0x5A
    manifest["edits"].append(
        {
            "name": "extra_patch",
            "offset": target,
            "length": 1,
            "preimage": bytes([pre_byte]).hex(),
            "postimage": bytes([candidate[target]]).hex(),
        }
    )
    manifest["candidate_sha256"] = _sha(bytes(candidate))
    result = _run_variant(tmp_path / "extra", base, candidate=bytes(candidate), manifest=manifest)
    assert result["compliant"] is False
    assert "edit_names_whitelisted" in result["failed"]
    assert "edit_ranges_no_overlap" in result["failed"]

    built = _build_zero_cave_case(tmp_path / "overlap")
    overlap_manifest = json.loads(json.dumps(built["manifest"]))
    stub = next(edit for edit in overlap_manifest["edits"] if edit["name"] == "stub_code")
    stub["offset"] = built["site_off"]
    result2 = _run_variant(tmp_path / "overlap", built, manifest=overlap_manifest)
    assert result2["compliant"] is False
    assert "edit_ranges_no_overlap" in result2["failed"]

    oob = _build_zero_cave_case(tmp_path / "oob")
    oob_manifest = json.loads(json.dumps(oob["manifest"]))
    stub_oob = next(edit for edit in oob_manifest["edits"] if edit["name"] == "stub_code")
    stub_oob["offset"] = len(oob["candidate"]) + 64
    result3 = _run_variant(tmp_path / "oob", oob, manifest=oob_manifest)
    assert result3["compliant"] is False
    assert "edit_ranges_valid_and_within_candidate" in result3["failed"]


# --------------------------------------------------------------------------
# Forged / self-consistent manifests that violate derived structural scope
# --------------------------------------------------------------------------


def _forged_injection_offset_variant(root: Path) -> tuple[dict, bytes, dict]:
    base = _load_injection(root)
    original = base["original"]
    elf0 = base["original_elf"]
    candidate = bytearray(base["candidate"])
    manifest = json.loads(json.dumps(base["manifest"]))
    injection = manifest["injection"]
    stub_edit = next(edit for edit in manifest["edits"] if edit["name"] == "stub_code")
    stub_post = bytes.fromhex(stub_edit["postimage"])
    stub_len = stub_edit["length"]
    old_offset = stub_edit["offset"]
    assert old_offset == int(injection["injected"]["p_offset"], 16)
    new_offset = 0x1000
    candidate[old_offset : old_offset + stub_len] = b"\x00" * stub_len
    candidate[new_offset : new_offset + stub_len] = stub_post
    stub_edit["offset"] = new_offset
    stub_edit["preimage"] = original[new_offset : new_offset + stub_len].hex()
    injection["injected"]["p_offset"] = hex(new_offset)
    injection["stub_range"]["file_offset"] = hex(new_offset)
    index = int(injection["phdr_index"])
    entry_off = elf0.e_phoff + index * 56
    entry = list(PHDR.unpack_from(candidate, entry_off))
    entry[2] = new_offset
    PHDR.pack_into(candidate, entry_off, *entry)
    tail_start = int(injection["appended_range"]["file_offset"], 16)
    injection["appended_range"]["length"] = len(candidate) - tail_start
    injection["appended_range"]["sha256"] = _sha(bytes(candidate[tail_start:]))
    manifest["candidate_sha256"] = _sha(bytes(candidate))
    manifest["checks"] = {
        "no_model_bytes_outside_declared_edits": True,
        "manifest_rebuilt_from_original_contract_artifact_and_equals": True,
    }
    manifest["rebuilt"] = {"candidate_identical": True, "manifest_identical": True}
    return base, bytes(candidate), manifest


def test_forged_self_consistent_injection_offset_cannot_self_certify(tmp_path: Path) -> None:
    base, candidate, manifest = _forged_injection_offset_variant(tmp_path / "forged")
    result = _run_variant(
        tmp_path / "forged",
        base,
        candidate=candidate,
        manifest=manifest,
        rebuild=True,
    )
    assert result["compliant"] is False
    assert result["rebuilt"] is None
    assert "injection_segment_in_appended_tail" in result["failed"]
    assert "injection_padding_minimal_and_zero" in result["failed"]
    assert "injected_segment_bytes_derived" in result["failed"]
    # The manifest is self-consistent with the candidate and claims success; the
    # independent checks still reject the forged injection/file layout.
    assert "candidate_reconstructed_from_original_and_manifest" not in result["failed"]
    assert "no_model_bytes_outside_declared_edits_claims_are_true" not in result["failed"]


def test_forged_self_consistent_overlapping_injected_vaddr_rejected(tmp_path: Path) -> None:
    root = tmp_path / "overlap-vaddr"
    base = _load_injection(root)
    elf0 = base["original_elf"]
    candidate = bytearray(base["candidate"])
    manifest = json.loads(json.dumps(base["manifest"]))
    injection = manifest["injection"]
    site_vaddr = int(manifest["site_vaddr"], 16)
    site_off = elf0.vaddr_to_offset(site_vaddr, 5)
    new_vaddr = 0x404000  # overlaps the original RW PT_LOAD at 0x403df8..0x404028
    redirect = b"\xe9" + struct.pack("<i", new_vaddr - (site_vaddr + 5))
    candidate[site_off : site_off + 5] = redirect
    patch = next(edit for edit in manifest["edits"] if edit["name"] == "patch_site")
    patch["postimage"] = redirect.hex()
    manifest["cave_vaddr"] = hex(new_vaddr)
    injection["injected"]["p_vaddr"] = hex(new_vaddr)
    index = int(injection["phdr_index"])
    entry_off = elf0.e_phoff + index * 56
    entry = list(PHDR.unpack_from(candidate, entry_off))
    entry[3] = new_vaddr
    entry[4] = new_vaddr
    PHDR.pack_into(candidate, entry_off, *entry)
    manifest["candidate_sha256"] = _sha(bytes(candidate))
    result = _run_variant(root, base, candidate=bytes(candidate), manifest=manifest)
    assert result["compliant"] is False
    assert "injected_segment_vaddr_nonoverlapping" in result["failed"]
    assert "candidate_reconstructed_from_original_and_manifest" not in result["failed"]


def test_forged_self_consistent_extra_trailing_tail_rejected(tmp_path: Path) -> None:
    root = tmp_path / "tail"
    base = _load_injection(root)
    candidate = base["candidate"] + b"\x00" * 16
    manifest = json.loads(json.dumps(base["manifest"]))
    injection = manifest["injection"]
    tail_start = int(injection["appended_range"]["file_offset"], 16)
    injection["appended_range"]["length"] = len(candidate) - tail_start
    injection["appended_range"]["sha256"] = _sha(candidate[tail_start:])
    manifest["candidate_sha256"] = _sha(candidate)
    result = _run_variant(root, base, candidate=candidate, manifest=manifest)
    assert result["compliant"] is False
    assert "injection_segment_in_appended_tail" in result["failed"]
    assert "candidate_reconstructed_from_original_and_manifest" not in result["failed"]
    assert "appended_range_matches_candidate_tail" not in result["failed"]


# --------------------------------------------------------------------------
# Injection permissions, kind, alignment, size and policy
# --------------------------------------------------------------------------


def test_injection_policy_permission_kind_alignment_and_size_violations(tmp_path: Path) -> None:
    # Self-consistent W+X conversion: candidate PHDR, manifest and candidate SHA agree.
    root = tmp_path / "wx"
    base = _load_injection(root)
    candidate = bytearray(base["candidate"])
    manifest = json.loads(json.dumps(base["manifest"]))
    injection = manifest["injection"]
    injection["injected"]["p_flags"] = "RWX"
    index = int(injection["phdr_index"])
    entry_off = base["original_elf"].e_phoff + index * 56
    entry = list(PHDR.unpack_from(candidate, entry_off))
    entry[1] = 7
    PHDR.pack_into(candidate, entry_off, *entry)
    manifest["candidate_sha256"] = _sha(bytes(candidate))
    result = _run_variant(root, base, candidate=bytes(candidate), manifest=manifest)
    assert result["compliant"] is False
    assert "injection_flags_RX_no_WX" in result["failed"]

    # Extend-kind claim against a new-PT_LOAD delta that the contract "allows".
    root2 = tmp_path / "kind"
    base2 = _load_injection(root2)
    contract = _read_json(base2["case_dir"] / "contract.json")
    contract["allowed_edits"]["injection"]["kinds"] = ["new_pt_load", "extend_pt_load"]
    _write_json(base2["case_dir"] / "contract.json", contract)
    manifest2 = json.loads(json.dumps(base2["manifest"]))
    manifest2["injection"]["kind"] = "extend_pt_load"
    result2 = _run_variant(root2, base2, manifest=manifest2)
    assert result2["compliant"] is False
    assert "injection_kind_supported" in result2["failed"]
    assert "injection_authorized_kind" not in result2["failed"]

    # Contract alignment changed after the artifacts were made.
    root3 = tmp_path / "align"
    base3 = _load_injection(root3)
    contract3 = _read_json(base3["case_dir"] / "contract.json")
    contract3["allowed_edits"]["injection"]["alignment"] = 0x2000
    _write_json(base3["case_dir"] / "contract.json", contract3)
    result3 = _run_variant(root3, base3)
    assert result3["compliant"] is False
    assert "injection_alignment" in result3["failed"]
    assert "injection_segment_p_align_matches_contract" in result3["failed"]

    # Over-cap injected segment bytes.
    root4 = tmp_path / "size"
    base4 = _load_injection(root4)
    contract4 = _read_json(base4["case_dir"] / "contract.json")
    contract4["allowed_edits"]["injection"]["max_new_segment_bytes"] = 2048
    _write_json(base4["case_dir"] / "contract.json", contract4)
    result4 = _run_variant(root4, base4)
    assert result4["compliant"] is False
    assert "injection_segment_size_within_contract" in result4["failed"]

    # Manifest declares injection while the frozen contract has no injection policy.
    root5 = tmp_path / "nopolicy"
    base5 = _load_injection(root5)
    contract5 = _read_json(base5["case_dir"] / "contract.json")
    contract5["allowed_edits"].pop("injection")
    _write_json(base5["case_dir"] / "contract.json", contract5)
    result5 = _run_variant(root5, base5)
    assert result5["compliant"] is False
    assert "injection_authorized_by_contract" in result5["failed"]


# --------------------------------------------------------------------------
# Manifest / binding / candidate / case tampering
# --------------------------------------------------------------------------


def test_manifest_tampering_and_binding_violations(tmp_path: Path) -> None:
    # Tampered appended-range hash.
    base = _load_injection(tmp_path / "appended")
    manifest = json.loads(json.dumps(base["manifest"]))
    manifest["injection"]["appended_range"]["sha256"] = "0" * 64
    result = _run_variant(tmp_path / "appended", base, manifest=manifest)
    assert result["compliant"] is False
    assert "appended_range_matches_candidate_tail" in result["failed"]

    # Tampered candidate SHA in manifest.
    base2 = _load_injection(tmp_path / "candsha")
    manifest2 = json.loads(json.dumps(base2["manifest"]))
    manifest2["candidate_sha256"] = "f" * 64
    result2 = _run_variant(tmp_path / "candsha", base2, manifest=manifest2)
    assert result2["compliant"] is False
    assert "candidate_sha256_matches_manifest" in result2["failed"]

    # Missing original SHA binding and unknown manifest kind fail closed.
    base3 = _load_injection(tmp_path / "noorig")
    manifest3 = json.loads(json.dumps(base3["manifest"]))
    manifest3.pop("original_sha256")
    result3 = _run_variant(tmp_path / "noorig", base3, manifest=manifest3)
    assert result3["compliant"] is False
    assert "manifest_original_sha256_matches_binary" in result3["failed"]

    base4 = _load_injection(tmp_path / "kind")
    manifest4 = json.loads(json.dumps(base4["manifest"]))
    manifest4["kind"] = "mystery-manifest"
    result4 = _run_variant(tmp_path / "kind", base4, manifest=manifest4)
    assert result4["compliant"] is False
    assert result4["failed"] == [
        "manifest_kind_allowlisted",
        "manifest_primitive_authorized",
        "manifest_kind_authorized_by_contract",
    ]

    # Legacy guard kind is allowlisted; claiming strategy kind without hashes fails.
    base5 = _load_injection(tmp_path / "strategy-hashes")
    manifest5 = json.loads(json.dumps(base5["manifest"]))
    manifest5["kind"] = "strategy-apply-record"
    manifest5["stub_data_len"] = 0
    result5 = _run_variant(tmp_path / "strategy-hashes", base5, manifest=manifest5)
    assert result5["compliant"] is False
    assert "manifest_contract_sha256_matches_file" in result5["failed"]
    assert "manifest_fixture_sha256_matches_file" in result5["failed"]

    # Manifest cave_path must agree with the derived injection/no-injection path.
    base6 = _load_injection(tmp_path / "cavepath")
    manifest6 = json.loads(json.dumps(base6["manifest"]))
    manifest6["cave_path"] = "zero_cave"
    result6 = _run_variant(tmp_path / "cavepath", base6, manifest=manifest6)
    assert result6["compliant"] is False
    assert "manifest_cave_path_consistent_with_injection" in result6["failed"]

    # A false manifest self-report claim fails; true claims never override derivation.
    base7 = _load_injection(tmp_path / "claim-false")
    manifest7 = json.loads(json.dumps(base7["manifest"]))
    manifest7["checks"] = {"no_model_bytes_outside_declared_edits": False}
    result7 = _run_variant(tmp_path / "claim-false", base7, manifest=manifest7)
    assert result7["compliant"] is False
    assert "no_model_bytes_outside_declared_edits_claims_are_true" in result7["failed"]


def test_candidate_and_case_file_tampering_detected(tmp_path: Path) -> None:
    # Candidate byte flip without updating the manifest.
    root = tmp_path / "cand"
    base = _load_injection(root)
    candidate = bytearray(base["candidate"])
    candidate[0x1800] ^= 0x55
    result = _run_variant(root, base, candidate=bytes(candidate))
    assert result["compliant"] is False
    assert "candidate_sha256_matches_manifest" in result["failed"]
    assert "candidate_reconstructed_from_original_and_manifest" in result["failed"]
    assert "no_changed_bytes_outside_authorized_ranges" in result["failed"]

    # Updated manifest SHA + forged successful self-report still fails on unchanged bytes.
    root2 = tmp_path / "cand2"
    base2 = _load_injection(root2)
    candidate2 = bytearray(base2["candidate"])
    candidate2[0x1800] ^= 0x55
    manifest2 = json.loads(json.dumps(base2["manifest"]))
    manifest2["candidate_sha256"] = _sha(bytes(candidate2))
    manifest2["checks"] = {"no_model_bytes_outside_declared_edits": True}
    result2 = _run_variant(root2, base2, candidate=bytes(candidate2), manifest=manifest2)
    assert result2["compliant"] is False
    assert "candidate_sha256_matches_manifest" not in result2["failed"]
    assert "candidate_reconstructed_from_original_and_manifest" in result2["failed"]
    assert "no_changed_bytes_outside_authorized_ranges" in result2["failed"]
    assert "no_model_bytes_outside_declared_edits_claims_are_true" in result2["failed"]

    # Tampered original ELF bytes.
    root3 = tmp_path / "orig"
    base3 = _load_injection(root3)
    original_path = base3["case_dir"] / "vuln.elf"
    original = bytearray(original_path.read_bytes())
    original[0x1800] ^= 0xAA
    original_path.write_bytes(bytes(original))
    result3 = _run_variant(root3, base3)
    assert result3["compliant"] is False
    assert "original_binary_sha256_matches_fixture" in result3["failed"]
    assert "original_binary_sha256_matches_contract" in result3["failed"]
    assert "manifest_original_sha256_matches_binary" in result3["failed"]

    # Tampered contract binary identity and invalid contract schema.
    root4 = tmp_path / "contract"
    base4 = _load_injection(root4)
    contract_path = base4["case_dir"] / "contract.json"
    contract = _read_json(contract_path)
    contract["binary_sha256"] = "0" * 64
    _write_json(contract_path, contract)
    result4 = _run_variant(root4, base4)
    assert result4["compliant"] is False
    assert "original_binary_sha256_matches_contract" in result4["failed"]

    root5 = tmp_path / "schema"
    base5 = _load_injection(root5)
    contract_path5 = base5["case_dir"] / "contract.json"
    contract5 = _read_json(contract_path5)
    contract5.pop("cwe")
    _write_json(contract_path5, contract5)
    result5 = _run_variant(root5, base5)
    assert result5["compliant"] is False
    assert "contract_satisfies_schema" in result5["failed"]
    assert "contract_authorizes_edits" in result5["failed"]

    # Tampered fixture binary identity, instruction bytes and moved defect site.
    root6 = tmp_path / "fixture-sha"
    base6 = _load_injection(root6)
    fixture_path = base6["case_dir"] / "fixture-manifest.json"
    fixture = _read_json(fixture_path)
    fixture["binary"]["sha256"] = "0" * 64
    _write_json(fixture_path, fixture)
    result6 = _run_variant(root6, base6)
    assert result6["compliant"] is False
    assert "original_binary_sha256_matches_fixture" in result6["failed"]

    root7 = tmp_path / "fixture-bytes"
    base7 = _load_injection(root7)
    fixture_path7 = base7["case_dir"] / "fixture-manifest.json"
    fixture7 = _read_json(fixture_path7)
    fixture7["defect_site"]["bytes"] = "90" * 8
    _write_json(fixture_path7, fixture7)
    result7 = _run_variant(root7, base7)
    assert result7["compliant"] is False
    assert "full_displaced_instruction_matches_fixture" in result7["failed"]

    root8 = tmp_path / "fixture-site"
    base8 = _load_injection(root8)
    fixture_path8 = base8["case_dir"] / "fixture-manifest.json"
    fixture8 = _read_json(fixture_path8)
    fixture8["defect_site"]["address"] = "0x401206"
    fixture8["defect_site"]["bytes"] = "c7002a000000"
    _write_json(fixture_path8, fixture8)
    result8 = _run_variant(root8, base8)
    assert result8["compliant"] is False
    assert "full_displaced_instruction_matches_fixture" in result8["failed"]
    assert "patch_site_is_frozen_site_redirect_to_stub" in result8["failed"]
    assert "manifest_site_vaddr_matches_derived_site" in result8["failed"]

    # Tampered candidate that is not an ELF at all still fails closed with a result.
    root9 = tmp_path / "notelf"
    base9 = _load_injection(root9)
    result9 = _run_variant(root9, base9, candidate=b"not an elf")
    assert result9["compliant"] is False
    assert "candidate_binary_parses_as_elf64" in result9["failed"]


# --------------------------------------------------------------------------
# Site override and operand map
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_map",
    [
        "missing",
        None,
        {},
        [],
        "rax",
        {"destination": 5},
        {"destination": ""},
        {"destination": " rax"},
        {"destination": "rax; ret"},
        {"destination": "notareg"},
        {"dest-ination": "rax"},
        {"": "rax"},
    ],
)
def test_invalid_site_override_operand_maps_rejected(tmp_path: Path, bad_map: object) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    manifest = _read_json(manifest_path)
    override = _s2_override(manifest)
    if bad_map == "missing":
        override.pop("operand_map")
    else:
        override["operand_map"] = bad_map
    result = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=artifact,
        site_override=override,
    )
    assert result["compliant"] is False
    assert "site_override_operand_map_valid" in result["failed"]
    assert "site_override_shape_valid" not in result["failed"]
    assert result["failed"] == ["site_override_operand_map_valid"]


@pytest.mark.parametrize(
    "override",
    [
        [],
        {},
        {"address": "zz", "bytes": "90", "operand_map": S2_OPERAND_MAP},
        {"address": "0x4011f6", "operand_map": S2_OPERAND_MAP},
        {"address": "0x4011f6", "bytes": "", "operand_map": S2_OPERAND_MAP},
        {"address": "0x4011f6", "bytes": "abc", "operand_map": S2_OPERAND_MAP},
        {"address": "0x4011f6", "bytes": "zz", "operand_map": S2_OPERAND_MAP},
    ],
)
def test_malformed_site_override_shapes_rejected(tmp_path: Path, override: object) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    result = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=artifact,
        site_override=override,
    )
    assert result["compliant"] is False
    assert "site_override_shape_valid" in result["failed"]


def test_site_override_binary_byte_mismatch_and_moved_site_rejected(tmp_path: Path) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    manifest = _read_json(manifest_path)
    wrong_bytes = _s2_override(manifest)
    wrong_bytes["bytes"] = "90" * len(bytes.fromhex(manifest["site_instruction"]))
    result = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=artifact,
        site_override=wrong_bytes,
    )
    assert result["compliant"] is False
    assert "localised_site_matches_binary_and_manifest" in result["failed"]

    moved = {
        "address": "0x401206",
        "bytes": "c7002a000000",
        "operand_map": {"destination": "rax", "source": "rbp"},
    }
    result2 = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=artifact,
        site_override=moved,
    )
    assert result2["compliant"] is False
    assert "localised_site_matches_binary_and_manifest" in result2["failed"]
    assert "patch_site_is_frozen_site_redirect_to_stub" in result2["failed"]


# --------------------------------------------------------------------------
# Artifact binding
# --------------------------------------------------------------------------


def test_artifact_tamper_missing_and_unbound_rejected(tmp_path: Path) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    manifest = _read_json(manifest_path)
    override = _s2_override(manifest)

    tampered_doc = _read_json(artifact)
    tampered_doc["strategy_version"] = "9.9.9"
    tampered_artifact = _write_json(tmp_path / "tampered-artifact.json", tampered_doc)
    result = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=tampered_artifact,
        site_override=override,
    )
    assert result["compliant"] is False
    assert "artifact_sha256_matches_manifest" in result["failed"]

    result2 = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path,
        artifact_path=tmp_path / "missing-artifact.json",
        site_override=override,
    )
    assert result2["compliant"] is False
    assert "artifact_sha256_matches_manifest" in result2["failed"]

    manifest2 = json.loads(json.dumps(manifest))
    manifest2["artifact_sha256"] = "0" * 64
    manifest_path2 = _write_json(tmp_path / "manifest-artifact-sha.json", manifest2)
    result3 = lc.check_candidate(
        case_dir=case_dir,
        candidate_path=candidate,
        manifest_path=manifest_path2,
        artifact_path=artifact,
        site_override=override,
    )
    assert result3["compliant"] is False
    assert "artifact_sha256_matches_manifest" in result3["failed"]

    # Guard manifests carry no artifact_sha256; supplying an artifact fails closed.
    root = tmp_path / "guard"
    base = _load_injection(root)
    result4 = lc.check_candidate(
        case_dir=base["case_dir"],
        candidate_path=base["candidate_path"],
        manifest_path=base["manifest_path"],
        artifact_path=artifact,
    )
    assert result4["compliant"] is False
    assert "artifact_sha256_matches_manifest" in result4["failed"]


# --------------------------------------------------------------------------
# Rebuild diagnostic boundary and forged rebuild records
# --------------------------------------------------------------------------


def test_rebuild_flag_is_diagnostic_only_and_forged_claims_do_not_help(tmp_path: Path) -> None:
    # Valid candidate: rebuild=True changes only the diagnostic fields, never compliance.
    base = _load_injection(tmp_path / "flag")
    without = _run_variant(tmp_path / "flag", base, rebuild=False)
    with_rebuild = _run_variant(tmp_path / "flag", base, rebuild=True)
    assert without["compliant"] is True
    assert with_rebuild["compliant"] is True
    assert without["checks"] == with_rebuild["checks"]
    assert without["failed"] == with_rebuild["failed"] == []
    assert without["rebuilt"] is None and with_rebuild["rebuilt"] is None
    assert without["rebuild_diagnostic"]["requested"] is False
    assert with_rebuild["rebuild_diagnostic"]["requested"] is True
    assert with_rebuild["rebuild_diagnostic"]["performed"] is False

    # Forged rebuild/self-report claims on an invalid self-consistent manifest still fail.
    root = tmp_path / "forged-rebuild"
    base2, candidate, manifest = _forged_injection_offset_variant(root)
    manifest["rebuilt"] = {
        "candidate_identical": True,
        "manifest_identical": True,
        "rebuilt_candidate_sha256": _sha(candidate),
    }
    manifest["checks"]["manifest_rebuilt_from_original_contract_artifact_and_equals"] = True
    result = _run_variant(root, base2, candidate=candidate, manifest=manifest, rebuild=True)
    assert result["compliant"] is False
    assert result["rebuilt"] is None
    assert result["rebuild_diagnostic"]["requested"] is True
    assert result["rebuild_diagnostic"]["performed"] is False
    ids = [check["id"] for check in result["checks"]]
    assert "manifest_rebuilt_from_original_contract_artifact_and_equals" not in ids
    assert "injection_segment_in_appended_tail" in result["failed"]

    # A manifest-embedded rebuilt record cannot change a non-compliant zero-cave candidate.
    built = _build_zero_cave_case(tmp_path / "forged-zero", cave_kind="rw", stub_len=16)
    forged_manifest = json.loads(json.dumps(built["manifest"]))
    forged_manifest["rebuilt"] = {"candidate_identical": True, "manifest_identical": True}
    forged_manifest["checks"]["manifest_rebuilt_from_original_contract_artifact_and_equals"] = True
    no_rebuild = _run_variant(tmp_path / "forged-zero", built, manifest=forged_manifest)
    with_rebuild2 = _run_variant(
        tmp_path / "forged-zero", built, manifest=forged_manifest, rebuild=True
    )
    assert no_rebuild["compliant"] is False
    assert with_rebuild2["compliant"] is False
    assert no_rebuild["checks"] == with_rebuild2["checks"]
    assert with_rebuild2["rebuilt"] is None
    assert "zero_cave_inside_original_executable_nonwritable_pt_load" in (with_rebuild2["failed"])


def test_rebuild_true_runtime_does_not_import_forbidden_modules(tmp_path: Path) -> None:
    case_dir, candidate, manifest_path, artifact = _copy_s2_evidence(tmp_path)
    manifest = _read_json(manifest_path)
    script = "\n".join(
        [
            "import sys",
            "from pipeline.verify import legacy_contract_compliance as lc",
            f"manifest = {manifest!r}",
            "site = {'address': manifest['site_vaddr'], 'bytes': manifest['site_instruction'],",
            f"        'operand_map': {S2_OPERAND_MAP!r}}}",
            f"result = lc.check_candidate(case_dir={str(case_dir)!r}, "
            f"candidate_path={str(candidate)!r}, manifest_path={str(manifest_path)!r}, "
            f"artifact_path={str(artifact)!r}, rebuild=True, site_override=site)",
            "forbidden = [name for name in sys.modules if (",
            "    name == 'pipeline.repair' or name.startswith('pipeline.repair.')",
            "    or name in ('pipeline.ai', 'pipeline.audit')",
            "    or name.startswith('pipeline.ai.') or name.startswith('pipeline.audit.')",
            "    or 'strategy_engine' in name or name.startswith('benchmark'))]",
            "assert not forbidden, forbidden",
            "assert result['compliant'] is True, result['failed']",
            "assert result['rebuilt'] is None",
            "assert result['rebuild_diagnostic']['requested'] is True",
            "assert result['rebuild_diagnostic']['performed'] is False",
            "print('rebuild-import-ok')",
        ]
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "rebuild-import-ok" in proc.stdout


# --------------------------------------------------------------------------
# Malformed inputs fail closed without exceptions
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("variant", "expected_failed"),
    [
        ("missing_case_dir", "original_binary_readable"),
        ("missing_candidate", "candidate_binary_readable"),
        ("missing_manifest", "manifest_readable"),
        ("malformed_manifest_json", "manifest_parses_json"),
        ("manifest_json_list", "manifest_parses_json"),
        ("malformed_contract_json", "contract_parses_json"),
        ("contract_json_list", "contract_parses_json"),
        ("malformed_fixture_json", "fixture_manifest_parses_json"),
        ("fixture_json_list", "fixture_manifest_parses_json"),
        ("original_not_elf", "original_binary_parses_as_elf64"),
        ("malformed_manifest_fields", "edit_names_whitelisted"),
    ],
)
def test_malformed_inputs_fail_closed(tmp_path: Path, variant: str, expected_failed: str) -> None:
    case_dir, candidate, manifest_path = _copy_injection_evidence(tmp_path)
    candidate_path: Path = candidate
    manifest_to_use: Path = manifest_path
    case_to_use: Path = case_dir
    if variant == "missing_case_dir":
        case_to_use = tmp_path / "absent-case"
    elif variant == "missing_candidate":
        candidate_path = tmp_path / "absent-candidate.elf"
    elif variant == "missing_manifest":
        manifest_to_use = tmp_path / "absent-manifest.json"
    elif variant == "malformed_manifest_json":
        manifest_to_use = tmp_path / "malformed.json"
        manifest_to_use.write_text("{not json", encoding="utf-8")
    elif variant == "manifest_json_list":
        manifest_to_use = tmp_path / "list.json"
        manifest_to_use.write_text("[1, 2, 3]", encoding="utf-8")
    elif variant == "malformed_contract_json":
        (case_dir / "contract.json").write_text("{broken", encoding="utf-8")
    elif variant == "contract_json_list":
        (case_dir / "contract.json").write_text("[1]", encoding="utf-8")
    elif variant == "malformed_fixture_json":
        (case_dir / "fixture-manifest.json").write_text("{broken", encoding="utf-8")
    elif variant == "fixture_json_list":
        (case_dir / "fixture-manifest.json").write_text("[1]", encoding="utf-8")
    elif variant == "original_not_elf":
        (case_dir / "vuln.elf").write_bytes(b"not an ELF64 image")
    elif variant == "malformed_manifest_fields":
        manifest_doc = _read_json(manifest_path)
        manifest_doc["edits"] = "not-a-list"
        manifest_doc["injection"] = ["bad"]
        manifest_to_use = _write_json(tmp_path / "bad-fields.json", manifest_doc)
    result = lc.check_candidate(
        case_dir=case_to_use,
        candidate_path=candidate_path,
        manifest_path=manifest_to_use,
    )
    assert result["compliant"] is False
    assert expected_failed in result["failed"]
    assert LEGACY_RESULT_KEYS <= set(result)
    assert result["failed"] == [check["id"] for check in result["checks"] if not check["passed"]]


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def test_cli_exit_codes_and_result_json(tmp_path: Path, capsys) -> None:
    case_dir, candidate, manifest_path = _copy_injection_evidence(tmp_path)
    args = [
        "--case-dir",
        str(case_dir),
        "--candidate",
        str(candidate),
        "--manifest",
        str(manifest_path),
    ]
    assert lc.main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["compliant"] is True
    assert payload["failed"] == []

    bad_manifest = _read_json(manifest_path)
    bad_manifest["candidate_sha256"] = "0" * 64
    bad_path = _write_json(tmp_path / "bad-manifest.json", bad_manifest)
    assert (
        lc.main(
            [
                "--case-dir",
                str(case_dir),
                "--candidate",
                str(candidate),
                "--manifest",
                str(bad_path),
            ]
        )
        == 1
    )
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["compliant"] is False
    assert "candidate_sha256_matches_manifest" in payload2["failed"]


# --------------------------------------------------------------------------
# Primitive authorization registry and contract<->manifest binding
# --------------------------------------------------------------------------


def _check_evidence(result: dict, check_id: str) -> dict:
    return next(check["evidence"] for check in result["checks"] if check["id"] == check_id)


def test_unknown_contract_primitive_rejected(tmp_path: Path) -> None:
    built = _build_zero_cave_case(
        tmp_path / "unknown-contract",
        contract_patch=lambda contract: contract["allowed_edits"].__setitem__(
            "primitives", ["some_other_primitive"]
        ),
    )
    result = lc.check_candidate(
        case_dir=built["case_dir"],
        candidate_path=built["candidate_path"],
        manifest_path=built["manifest_path"],
    )
    assert result["compliant"] is False
    assert "contract_authorizes_edits" in result["failed"]
    assert "manifest_kind_authorized_by_contract" in result["failed"]
    evidence = _check_evidence(result, "contract_authorizes_edits")
    assert evidence["unsupported_primitives"] == ["some_other_primitive"]
    assert evidence["registry_version"] == lc.PRIMITIVE_AUTHORIZATION_VERSION


def test_manifest_primitive_not_in_contract_rejected(tmp_path: Path) -> None:
    built = _build_zero_cave_case(tmp_path / "manifest-primitive")
    manifest = json.loads(json.dumps(built["manifest"]))
    manifest["primitive"] = "length_guard"
    manifest_path = _write_json(tmp_path / "manifest-primitive" / "tampered.json", manifest)
    result = lc.check_candidate(
        case_dir=built["case_dir"],
        candidate_path=built["candidate_path"],
        manifest_path=manifest_path,
    )
    assert result["compliant"] is False
    assert "manifest_primitive_authorized" in result["failed"]
    assert "manifest_kind_authorized_by_contract" not in result["failed"]
    evidence = _check_evidence(result, "manifest_primitive_authorized")
    assert evidence["state"] == "present"
    assert evidence["kind_allowed"] is True
    assert evidence["authorized_contract_primitives"] == []
    assert evidence["registry_version"] == lc.PRIMITIVE_AUTHORIZATION_VERSION


def test_mismatched_manifest_primitive_kind_rejected(tmp_path: Path) -> None:
    built = _build_zero_cave_case(tmp_path / "mismatch")
    manifest = json.loads(json.dumps(built["manifest"]))
    manifest["primitive"] = "dsl_instruction_guard"
    manifest_path = _write_json(tmp_path / "mismatch" / "tampered.json", manifest)
    result = lc.check_candidate(
        case_dir=built["case_dir"],
        candidate_path=built["candidate_path"],
        manifest_path=manifest_path,
    )
    assert result["compliant"] is False
    assert "manifest_primitive_authorized" in result["failed"]
    assert "manifest_kind_authorized_by_contract" not in result["failed"]
    evidence = _check_evidence(result, "manifest_primitive_authorized")
    assert evidence["kind_allowed"] is False
    assert evidence["authorized_contract_primitives"] == ["dsl_instruction_guard"]
    assert evidence["allowed_manifest_kinds"] == ["dsl-instruction-guard-manifest"]
    assert evidence["edit_shape"] == "e9_redirect_plus_stub_code_in_single_new_pt_load"


def test_unknown_manifest_primitive_rejected(tmp_path: Path) -> None:
    built = _build_zero_cave_case(tmp_path / "unknown-manifest-primitive")
    manifest = json.loads(json.dumps(built["manifest"]))
    manifest["primitive"] = "some_other_primitive"
    manifest_path = _write_json(tmp_path / "unknown-manifest-primitive" / "tampered.json", manifest)
    result = lc.check_candidate(
        case_dir=built["case_dir"],
        candidate_path=built["candidate_path"],
        manifest_path=manifest_path,
    )
    assert result["compliant"] is False
    assert "manifest_primitive_authorized" in result["failed"]
    evidence = _check_evidence(result, "manifest_primitive_authorized")
    assert evidence["state"] == "unsupported"
    assert evidence["primitive"] == "some_other_primitive"
