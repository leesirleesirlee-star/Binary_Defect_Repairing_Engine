"""Multi-class repair tests: audited stubs and the FixPlanV2 apply command.

The plans here are hand-written ``FixPlanV2`` dictionaries, not model output.
Every test is static: no fixture, candidate or stub is executed.  The tests
cover the four multi-class fixtures plus the frozen legacy ``stack-overflow-01``
fixture, whose class identity lives in ``fixtures/registry.json`` and whose
manifest keeps the v1 ``reserved_range`` key spelling.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import struct
from pathlib import Path

import jsonschema
import pytest

from pipeline.repair.apply_plan import ApplyPlanError, apply_plan, main
from pipeline.repair.canonical import manifest_sha256
from pipeline.repair.elf64 import ELF64
from pipeline.repair.stubs import (
    CODE_LIMIT,
    DATA_LIMIT,
    StubError,
    build_stub,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
SCHEMAS = ROOT / "schemas"
NOW = "2026-12-03T18:00:00Z"

# Frozen facts per fixture (read from fixture-manifest.json / registry.json).
V2_CASES: dict[str, dict] = {
    "heap-overflow-01": {
        "defect_class": "heap-buffer-overflow",
        "cwe": "CWE-122",
        "site": "0x401451",
        "primitive": "length_guard",
        "parameters": {"capacity_bytes": 32},
        "target": 0x401060,
    },
    "null-deref-01": {
        "defect_class": "null-pointer-dereference",
        "cwe": "CWE-476",
        "site": "0x401418",
        "primitive": "null_guard",
        "parameters": {},
        "target": 0x401060,
    },
    "use-after-free-01": {
        "defect_class": "use-after-free",
        "cwe": "CWE-416",
        "site": "0x401448",
        "primitive": "bypass_call",
        "parameters": {},
        "target": 0x401466,
    },
    "format-string-01": {
        "defect_class": "uncontrolled-format-string",
        "cwe": "CWE-134",
        "site": "0x401417",
        "primitive": "format_literalize",
        "parameters": {"literal_format": "%s"},
        "target": 0x401080,
    },
}

LEGACY_CASE: dict = {
    "defect_class": "stack-buffer-overflow",
    "cwe": "CWE-121",
    "site": "0x401194",
    "primitive": "length_guard",
    "parameters": {"capacity_bytes": 32},
    "target": 0x401060,
}

SUMMARY_KEYS = {
    "candidate_written",
    "candidate",
    "candidate_sha256",
    "manifest",
    "manifest_sha256",
    "manifest_file_sha256",
    "candidate_record",
    "candidate_record_sha256",
    "fixture_sha256",
    "fixture_unchanged",
    "self_check",
    "verdict",
    "executed_on_host",
}

RECORD_KEYS = {
    "plan_id",
    "fixture_id",
    "original_sha256",
    "candidate_sha256",
    "manifest_file_sha256",
    "manifest_sha256",
    "applied_edits",
    "created_at",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _case(fixture_id: str) -> dict:
    return LEGACY_CASE if fixture_id == "stack-overflow-01" else V2_CASES[fixture_id]


def _plan(fixture_id: str, **overrides: object) -> dict:
    """Return a hand-written, schema-valid FixPlanV2 for ``fixture_id``."""
    case = _case(fixture_id)
    directory = FIXTURES / fixture_id
    primitive = overrides.pop("primitive", case["primitive"])
    parameters = overrides.pop("parameters", case["parameters"])
    site = overrides.pop("site", case["site"])
    plan: dict = {
        "schema_version": 2,
        "plan_id": f"plan-{fixture_id}-test",
        "fixture_id": fixture_id,
        "defect_class": case["defect_class"],
        "cwe": case["cwe"],
        "contract_sha256": _sha256((directory / "contract.json").read_bytes()),
        "model": {
            "provider": "test",
            "name": "handwritten-plan",
            "prompt_sha256": "0" * 64,
        },
        "diagnosis": {
            "function": "handle",
            "address": site,
            "instruction": "call at the frozen defect site",
            "cwe": case["cwe"],
            "confidence": 0.9,
            "evidence": [f"fixtures/{fixture_id}/fixture-manifest.json"],
        },
        "root_cause": "The frozen defect call passes an unchecked argument.",
        "primitive": {
            "name": primitive,
            "site_address": site,
            "parameters": parameters,
        },
        "stub_sketch": {
            "language": "asm",
            "source": "audited primitive sequence",
            "estimated_size_bytes": 96,
        },
        "valid_path": "The guard tail-jumps to the original call target.",
        "invalid_path": "The guard writes the contract message and exits 1.",
        "stated_criteria_coverage": [
            {
                "criterion": "invalid_response",
                "how": "the reject path writes the frozen message bytes to fd 2",
            }
        ],
        "assumptions": ["The fixture metadata is frozen."],
        "uncertainties": [],
        "verification_proposal": [
            "Replay the edit manifest and decode the stub with capstone.",
        ],
    }
    plan.update(overrides)
    return plan


def _write_plan(path: Path, plan: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    return path


def _copy_fixture(fixture_id: str, target: Path) -> Path:
    """Copy only the runtime documents (never ``build/``) into a temp fixture."""
    target.mkdir()
    for name in ("fixture-manifest.json", "contract.json", "vuln.elf"):
        shutil.copy2(FIXTURES / fixture_id / name, target / name)
    return target


def _edit_manifest_schema() -> dict:
    return json.loads((SCHEMAS / "EditManifestV2.schema.json").read_text(encoding="utf-8"))


def _validate_manifest(manifest: dict) -> None:
    jsonschema.Draft202012Validator(_edit_manifest_schema()).validate(manifest)


def _changed_offsets(before: bytes, after: bytes) -> set[int]:
    assert len(before) == len(after)
    return {
        index
        for index, (old, new) in enumerate(zip(before, after, strict=True))
        if old != new
    }


def _assert_only_recorded_edits(
    original: bytes, candidate: bytes, manifest: dict
) -> None:
    changed = _changed_offsets(original, candidate)
    covered: set[int] = set()
    for edit in manifest["edits"]:
        offset = int(edit["file_offset"], 16)
        size = edit["size"]
        covered.update(range(offset, offset + size))
        assert candidate[offset : offset + size] == bytes.fromhex(edit["patch_bytes"])
        assert original[offset : offset + size] == bytes.fromhex(edit["original_bytes"])
    assert changed <= covered
    assert changed


def _assert_manifest(
    manifest: dict,
    result: dict,
    fixture_id: str,
    primitive: str,
    candidate_bytes: bytes,
    original_bytes: bytes,
) -> None:
    _validate_manifest(manifest)
    case = _case(fixture_id)
    assert manifest["schema_version"] == 2
    assert manifest["dry_run"] is False
    assert manifest["fixture_id"] == fixture_id
    assert manifest["defect_class"] == case["defect_class"]
    assert manifest["primitive"] == primitive
    assert manifest["original"]["sha256"] == _sha256(original_bytes)
    assert manifest["original"]["type"] == "ET_EXEC"
    assert manifest["contract"]["sha256"] == _sha256(
        (FIXTURES / fixture_id / "contract.json").read_bytes()
    )
    assert manifest["verdict"] is None
    assert manifest["created_at"] == NOW
    assert manifest["preview"]["candidate_written"] is True
    assert (
        manifest["preview"]["candidate_sha256_if_applied"]
        == result["candidate_sha256"]
        == _sha256(candidate_bytes)
    )
    assert manifest["manifest_sha256"] == manifest_sha256(manifest)
    assert all(manifest["invariants"].values())
    assert manifest["limits"]["code_bytes"] <= CODE_LIMIT
    assert manifest["limits"]["data_bytes"] <= DATA_LIMIT
    assert isinstance(manifest["warnings"], list)


def _assert_site_and_stub(
    original: bytes,
    candidate: bytes,
    manifest: dict,
    primitive: str,
    target: int,
) -> ELF64:
    original_elf = ELF64(original, source="<original>")
    candidate_elf = ELF64(candidate, source="<candidate>")
    assert candidate_elf.e_entry == original_elf.e_entry
    site = fixture_site = int(manifest["patch_site"]["vaddr"], 16)
    assert fixture_site == int(_case(manifest["fixture_id"])["site"], 16)
    site_offset = original_elf.vaddr_to_offset(site, 5)
    patched = candidate[site_offset : site_offset + 5]

    if primitive == "bypass_call":
        assert patched == b"\x90" * 5
        assert manifest["stub"] is None
        assert manifest["cave"] is None
        return candidate_elf

    assert patched[0] == 0xE8
    displacement = struct.unpack("<i", patched[1:])[0]
    entry = site + 5 + displacement
    cave = int(manifest["cave"]["vaddr"], 16)
    stub = manifest["stub"]
    assert entry == cave == int(stub["entry_vaddr"], 16)
    assert cave % 16 == 0
    blob = bytes.fromhex(stub["blob"])
    assert len(blob) == stub["code_size"] + stub["data_size"]
    assert stub["blob_sha256"] == _sha256(blob)
    cave_offset = original_elf.vaddr_to_offset(entry, len(blob))
    assert candidate[cave_offset : cave_offset + len(blob)] == blob
    assert int(stub["data_vaddr"], 16) == entry + stub["code_size"]
    assert int(manifest["cave"]["data_vaddr"], 16) == entry + stub["code_size"]
    assert manifest["limits"] == {
        "code_bytes": stub["code_size"],
        "data_bytes": stub["data_size"],
    }
    # The stub's own tail jump reaches the original target.
    code = blob[: stub["code_size"]]
    tail_jmp = code.rfind(b"\xe9")
    assert tail_jmp >= 0
    rel = struct.unpack_from("<i", code, tail_jmp + 1)[0]
    assert entry + tail_jmp + 5 + rel == target
    return candidate_elf


def _apply(
    fixture_id: str, plan: dict, tmp_path: Path, *, now: str = NOW
) -> tuple[dict, dict, dict, bytes, bytes, Path]:
    plan_path = _write_plan(tmp_path / f"{fixture_id}.plan.json", plan)
    out = tmp_path / "out"
    result = apply_plan(FIXTURES / fixture_id, plan_path, out, now=now)
    candidate = (out / "candidate.elf").read_bytes()
    original = (FIXTURES / fixture_id / "vuln.elf").read_bytes()
    manifest = json.loads((out / "edit-manifest.json").read_text(encoding="utf-8"))
    record = json.loads((out / "candidate-v2.json").read_text(encoding="utf-8"))
    return result, manifest, record, candidate, original, out


def _decode_stub(manifest: dict) -> list[tuple[str, str]]:
    capstone = pytest.importorskip("capstone")
    stub = manifest["stub"]
    blob = bytes.fromhex(stub["blob"])
    code_size = stub["code_size"]
    entry = int(stub["entry_vaddr"], 16)
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [
        (instruction.mnemonic, instruction.op_str)
        for instruction in decoder.disasm(blob[:code_size], entry)
    ]


# ---------------------------------------------------------------------------
# stubs.py
# ---------------------------------------------------------------------------
HEAP_MESSAGE = b"ERROR: heap copy exceeds destination capacity\n"
NULL_MESSAGE = b"ERROR: null destination pointer\n"
ENTRY = 0x401C00
TARGET = 0x401060


def test_length_guard_layout_and_message() -> None:
    stub = build_stub(
        "length_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401451,
        target_vaddr=TARGET,
        parameters={"capacity_bytes": 32},
        message=HEAP_MESSAGE,
    )
    assert stub.code_size <= CODE_LIMIT
    assert stub.data_size == len(HEAP_MESSAGE) <= DATA_LIMIT
    assert stub.data_vaddr == ENTRY + stub.code_size
    assert stub.entry_vaddr == ENTRY
    assert stub.blob[stub.code_size :] == HEAP_MESSAGE
    assert stub.labels["message"] == stub.data_vaddr
    assert stub.total_size == stub.code_size + stub.data_size
    assert stub.blob == build_stub(
        "length_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401451,
        target_vaddr=TARGET,
        parameters={"capacity_bytes": 32},
        message=HEAP_MESSAGE,
    ).blob


def test_length_guard_decodes_with_capacity_compare() -> None:
    stub = build_stub(
        "length_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401451,
        target_vaddr=TARGET,
        parameters={"capacity_bytes": 32},
        message=HEAP_MESSAGE,
    )
    decoded = _decode_stub(
        {
            "stub": {
                "entry_vaddr": f"0x{ENTRY:x}",
                "blob": stub.blob.hex(),
                "code_size": stub.code_size,
            }
        }
    )
    assert decoded[0] == ("xor", "eax, eax")
    assert ("cmp", "byte ptr [rsi + rax], 0") in decoded
    assert ("cmp", "eax, 0x20") in decoded
    assert decoded[-1] == ("jmp", f"0x{TARGET:x}")
    assert sum(1 for mnemonic, _ in decoded if mnemonic == "syscall") == 2
    assert ("ud2", "") in decoded
    assert all(mnemonic != "call" for mnemonic, _ in decoded)


def test_length_guard_capacity_controls_the_compare() -> None:
    def blob_for(capacity: int) -> bytes:
        return build_stub(
            "length_guard",
            entry_vaddr=ENTRY,
            site_vaddr=0x401451,
            target_vaddr=TARGET,
            parameters={"capacity_bytes": capacity},
            message=HEAP_MESSAGE,
        ).blob

    assert b"\x83\xf8\x10" in blob_for(16)  # cmp eax, 16
    assert b"\x83\xf8\x20" in blob_for(32)  # cmp eax, 32
    assert blob_for(16) != blob_for(32)


@pytest.mark.parametrize("capacity", [0, -1, 256, True, "32", None])
def test_length_guard_rejects_bad_capacity(capacity: object) -> None:
    with pytest.raises(StubError, match="capacity_bytes"):
        build_stub(
            "length_guard",
            entry_vaddr=ENTRY,
            site_vaddr=0x401451,
            target_vaddr=TARGET,
            parameters={"capacity_bytes": capacity},
            message=HEAP_MESSAGE,
        )


def test_null_guard_decodes_test_rdi() -> None:
    stub = build_stub(
        "null_guard",
        entry_vaddr=ENTRY,
        site_vaddr=0x401418,
        target_vaddr=TARGET,
        parameters={"capacity_bytes": 32},
        message=NULL_MESSAGE,
    )
    assert stub.blob[stub.code_size :] == NULL_MESSAGE
    decoded = _decode_stub(
        {
            "stub": {
                "entry_vaddr": f"0x{ENTRY:x}",
                "blob": stub.blob.hex(),
                "code_size": stub.code_size,
            }
        }
    )
    assert decoded[0] == ("test", "rdi, rdi")
    assert any(mnemonic in {"jne", "jnz"} for mnemonic, _ in decoded)
    assert decoded[-1] == ("jmp", f"0x{TARGET:x}")
    assert ("ud2", "") in decoded


def test_format_literalize_decodes_rip_relative_literal() -> None:
    stub = build_stub(
        "format_literalize",
        entry_vaddr=ENTRY,
        site_vaddr=0x401417,
        target_vaddr=0x401080,
        parameters={},
        message=None,
    )
    assert stub.blob[stub.code_size :] == b"%s\x00"
    assert stub.data_size == 3
    decoded = _decode_stub(
        {
            "stub": {
                "entry_vaddr": f"0x{ENTRY:x}",
                "blob": stub.blob.hex(),
                "code_size": stub.code_size,
            }
        }
    )
    assert [mnemonic for mnemonic, _ in decoded] == ["mov", "lea", "xor", "jmp"]
    assert decoded[0] == ("mov", "rdx, rsi")
    assert decoded[1][0] == "lea" and decoded[1][1].startswith("rsi, [rip")
    assert decoded[2] == ("xor", "eax, eax")
    assert decoded[3] == ("jmp", "0x401080")
    # The RIP-relative displacement points exactly at the literal bytes.
    displacement = struct.unpack_from("<i", stub.blob, 3 + 3)[0]
    assert ENTRY + 3 + 7 + displacement == stub.data_vaddr


def test_format_literalize_custom_literal_and_limit() -> None:
    stub = build_stub(
        "format_literalize",
        entry_vaddr=ENTRY,
        site_vaddr=0x401417,
        target_vaddr=0x401080,
        parameters={},
        message=None,
        literal_format="%.3s",
    )
    assert stub.blob[stub.code_size :] == b"%.3s\x00"
    empty = build_stub(
        "format_literalize",
        entry_vaddr=ENTRY,
        site_vaddr=0x401417,
        target_vaddr=0x401080,
        parameters={},
        message=None,
        literal_format="",
    )
    assert empty.blob[empty.code_size :] == b"%s\x00"
    with pytest.raises(StubError, match="literal_format"):
        build_stub(
            "format_literalize",
            entry_vaddr=ENTRY,
            site_vaddr=0x401417,
            target_vaddr=0x401080,
            parameters={},
            message=None,
            literal_format=7,
        )
    with pytest.raises(StubError, match=r"data .* exceeds"):
        build_stub(
            "format_literalize",
            entry_vaddr=ENTRY,
            site_vaddr=0x401417,
            target_vaddr=0x401080,
            parameters={},
            message=None,
            literal_format="a" * DATA_LIMIT,
        )


def test_bypass_call_has_no_stub() -> None:
    stub = build_stub(
        "bypass_call",
        entry_vaddr=ENTRY,
        site_vaddr=0x401448,
        target_vaddr=0x401466,
        parameters={},
        message=None,
    )
    assert stub.blob == b""
    assert stub.code_size == 0
    assert stub.data_size == 0
    assert stub.labels == {}


def test_unknown_primitive_is_rejected() -> None:
    with pytest.raises(StubError, match="unsupported primitive"):
        build_stub(
            "stack_clash",
            entry_vaddr=ENTRY,
            site_vaddr=0x401451,
            target_vaddr=TARGET,
            parameters={},
            message=None,
        )


def test_guard_requires_message_and_enforces_data_limit() -> None:
    for primitive in ("length_guard", "null_guard"):
        with pytest.raises(StubError, match="message"):
            build_stub(
                primitive,
                entry_vaddr=ENTRY,
                site_vaddr=0x401451,
                target_vaddr=TARGET,
                parameters={"capacity_bytes": 32},
                message=None,
            )
        with pytest.raises(StubError, match=r"data .* exceeds"):
            build_stub(
                primitive,
                entry_vaddr=ENTRY,
                site_vaddr=0x401451,
                target_vaddr=TARGET,
                parameters={"capacity_bytes": 32},
                message=b"x" * (DATA_LIMIT + 1),
            )


# ---------------------------------------------------------------------------
# apply_plan.py: the four v2 fixtures
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("fixture_id", sorted(V2_CASES))
def test_apply_plan_v2_fixture(tmp_path: Path, fixture_id: str) -> None:
    case = V2_CASES[fixture_id]
    result, manifest, record, candidate, original, out = _apply(
        fixture_id, _plan(fixture_id), tmp_path
    )

    assert SUMMARY_KEYS <= set(result)
    assert result["candidate_written"] is True
    assert result["verdict"] is None
    assert result["executed_on_host"] is False
    assert result["self_check"] == "checks_passed"
    assert result["fixture_unchanged"] is True
    assert result["fixture_sha256"] == _sha256(original)
    assert result["candidate_sha256"] == _sha256(candidate)
    assert result["manifest_sha256"] == manifest["manifest_sha256"]
    assert result["manifest_file_sha256"] == _sha256(
        (out / "edit-manifest.json").read_bytes()
    )
    assert result["candidate_record_sha256"] == _sha256(
        (out / "candidate-v2.json").read_bytes()
    )
    assert sorted(path.name for path in out.iterdir()) == [
        "candidate-v2.json",
        "candidate.elf",
        "edit-manifest.json",
    ]

    _assert_manifest(manifest, result, fixture_id, case["primitive"], candidate, original)
    _assert_site_and_stub(
        original, candidate, manifest, case["primitive"], case["target"]
    )
    _assert_only_recorded_edits(original, candidate, manifest)

    assert set(record) == RECORD_KEYS
    assert record["plan_id"] == f"plan-{fixture_id}-test"
    assert record["fixture_id"] == fixture_id
    assert record["original_sha256"] == result["fixture_sha256"]
    assert record["candidate_sha256"] == result["candidate_sha256"]
    assert record["manifest_sha256"] == manifest["manifest_sha256"]
    assert record["manifest_file_sha256"] == result["manifest_file_sha256"] == _sha256(
        (out / "edit-manifest.json").read_bytes()
    )
    assert record["manifest_file_sha256"] != record["manifest_sha256"]
    assert record["created_at"] == NOW
    assert len(record["applied_edits"]) == len(manifest["edits"])


@pytest.mark.parametrize("fixture_id", sorted(V2_CASES))
def test_candidate_stub_decodes_with_capstone(tmp_path: Path, fixture_id: str) -> None:
    case = V2_CASES[fixture_id]
    _result, manifest, _record, candidate, original, _out = _apply(
        fixture_id, _plan(fixture_id), tmp_path
    )
    primitive = case["primitive"]
    if primitive == "bypass_call":
        # No stub at all: the candidate site is exactly five NOPs.
        original_elf = ELF64(original)
        site = int(manifest["patch_site"]["vaddr"], 16)
        offset = original_elf.vaddr_to_offset(site, 5)
        assert candidate[offset : offset + 5] == b"\x90" * 5
        assert manifest["stub"] is None
        return

    decoded = _decode_stub(manifest)
    if primitive == "length_guard":
        assert decoded[-1] == ("jmp", f"0x{case['target']:x}")
        assert ("cmp", "byte ptr [rsi + rax], 0") in decoded
        assert ("cmp", "eax, 0x20") in decoded
        assert sum(1 for mnemonic, _ in decoded if mnemonic == "syscall") == 2
        assert ("ud2", "") in decoded
    elif primitive == "null_guard":
        assert decoded[0] == ("test", "rdi, rdi")
        assert decoded[-1] == ("jmp", f"0x{case['target']:x}")
        assert any(mnemonic in {"jne", "jnz"} for mnemonic, _ in decoded)
        assert ("ud2", "") in decoded
    else:  # format_literalize
        assert decoded[-1] == ("jmp", f"0x{case['target']:x}")
        assert [mnemonic for mnemonic, _ in decoded] == ["mov", "lea", "xor", "jmp"]
        stub = manifest["stub"]
        blob = bytes.fromhex(stub["blob"])
        assert blob[stub["code_size"] :] == b"%s\x00"


def test_apply_plan_legacy_stack_fixture(tmp_path: Path) -> None:
    """The frozen v1 fixture binds through the registry and the v1 range shape."""
    result, manifest, record, candidate, original, _out = _apply(
        "stack-overflow-01", _plan("stack-overflow-01"), tmp_path
    )
    _assert_manifest(
        manifest, result, "stack-overflow-01", "length_guard", candidate, original
    )
    _validate_manifest(manifest)
    assert manifest["defect_class"] == "stack-buffer-overflow"
    # The v1 reserved range starts at 0x401211; the stub is placed at the first
    # 16-byte boundary, exactly as the v2 ranges already are.
    assert manifest["cave"]["vaddr"] == "0x401220"
    assert manifest["patch_site"]["target_vaddr"] == "0x401060"
    blob = bytes.fromhex(manifest["stub"]["blob"])
    code_size = manifest["stub"]["code_size"]
    assert blob[code_size:] == b"ERROR: input exceeds destination capacity\n"
    assert b"\x83\xf8\x20" in blob[:code_size]  # cmp eax, 32
    _assert_site_and_stub(original, candidate, manifest, "length_guard", 0x401060)
    _assert_only_recorded_edits(original, candidate, manifest)
    assert record["plan_id"] == "plan-stack-overflow-01-test"
    assert record["fixture_id"] == "stack-overflow-01"


# ---------------------------------------------------------------------------
# trusted binding and refusal paths
# ---------------------------------------------------------------------------
def _bad_fixture_id(plan: dict) -> None:
    plan["fixture_id"] = "null-deref-01"


def _bad_defect_class(plan: dict) -> None:
    plan["defect_class"] = "stack-buffer-overflow"


def _bad_cwe(plan: dict) -> None:
    plan["cwe"] = "CWE-121"


def _bad_contract_hash(plan: dict) -> None:
    plan["contract_sha256"] = "0" * 64


def _bad_primitive(plan: dict) -> None:
    plan["primitive"] = {
        "name": "null_guard",
        "site_address": plan["primitive"]["site_address"],
        "parameters": {},
    }


def _bad_site(plan: dict) -> None:
    plan["primitive"]["site_address"] = "0x401452"


def _bad_capacity(plan: dict) -> None:
    plan["primitive"]["parameters"] = {"capacity_bytes": 16}


@pytest.mark.parametrize(
    ("mutate", "pattern"),
    [
        (_bad_fixture_id, "fixture_id"),
        (_bad_defect_class, "defect_class"),
        (_bad_cwe, "cwe"),
        (_bad_contract_hash, "contract_sha256"),
        (_bad_primitive, "not allowed by the contract"),
        (_bad_site, "!= fixture defect site"),
        (_bad_capacity, "contradicts the frozen fixture"),
    ],
    ids=[
        "fixture-id",
        "defect-class",
        "cwe",
        "contract-hash",
        "primitive",
        "site",
        "capacity",
    ],
)
def test_binding_refusals(tmp_path: Path, mutate, pattern: str) -> None:
    plan = copy.deepcopy(_plan("heap-overflow-01"))
    mutate(plan)
    plan_path = _write_plan(tmp_path / "bad.plan.json", plan)
    out = tmp_path / "out"
    with pytest.raises(ApplyPlanError, match=pattern):
        apply_plan(
            FIXTURES / "heap-overflow-01", plan_path, out, now=NOW
        )
    assert not (out / "candidate.elf").exists()
    assert not (out / "edit-manifest.json").exists()


def test_plan_schema_validation_refuses_unknown_field(tmp_path: Path) -> None:
    plan = _plan("null-deref-01")
    plan["not_a_plan_field"] = True
    plan_path = _write_plan(tmp_path / "schema-bad.plan.json", plan)
    with pytest.raises(ApplyPlanError, match="FixPlanV2 validation failed"):
        apply_plan(
            FIXTURES / "null-deref-01",
            plan_path,
            tmp_path / "out",
            now=NOW,
        )


def test_tampered_fixture_binary_is_refused(tmp_path: Path) -> None:
    fixture_dir = _copy_fixture("heap-overflow-01", tmp_path / "heap")
    elf = ELF64.from_path(fixture_dir / "vuln.elf")
    offset = elf.vaddr_to_offset(0x401C00, 1)
    data = bytearray((fixture_dir / "vuln.elf").read_bytes())
    data[offset] ^= 0x01
    (fixture_dir / "vuln.elf").write_bytes(bytes(data))
    plan_path = _write_plan_with_fixture("heap-overflow-01", tmp_path, fixture_dir)
    with pytest.raises(ApplyPlanError, match="frozen manifest sha256"):
        apply_plan(fixture_dir, plan_path, tmp_path / "out", now=NOW)


def _write_plan_with_fixture(
    fixture_id: str, tmp_path: Path, fixture_dir: Path
) -> Path:
    """Write a plan whose contract hash matches a copied fixture directory."""
    plan = _plan(fixture_id)
    plan["contract_sha256"] = _sha256((fixture_dir / "contract.json").read_bytes())
    return _write_plan(tmp_path / "copied.plan.json", plan)


@pytest.mark.parametrize("side", ["contract", "manifest"])
def test_primitive_must_be_allowed_by_both_documents(
    tmp_path: Path, side: str
) -> None:
    fixture_dir = _copy_fixture("heap-overflow-01", tmp_path / "heap")
    if side == "contract":
        path = fixture_dir / "contract.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document["allowed_edits"]["primitives"] = ["null_guard"]
        pattern = "not allowed by the contract"
    else:
        path = fixture_dir / "fixture-manifest.json"
        document = json.loads(path.read_text(encoding="utf-8"))
        document["repair"]["primitives"] = ["null_guard"]
        pattern = "not allowed by the fixture repair metadata"
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")
    plan_path = _write_plan_with_fixture("heap-overflow-01", tmp_path, fixture_dir)
    with pytest.raises(ApplyPlanError, match=pattern):
        apply_plan(fixture_dir, plan_path, tmp_path / "out", now=NOW)
    assert not (tmp_path / "out" / "candidate.elf").exists()


def test_reserved_range_overflow_is_refused(tmp_path: Path) -> None:
    fixture_dir = _copy_fixture("heap-overflow-01", tmp_path / "heap")
    manifest_path = fixture_dir / "fixture-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["reserved_range"]["end"] = "0x401c10"
    manifest["reserved_range"]["size"] = 16
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    plan_path = _write_plan_with_fixture("heap-overflow-01", tmp_path, fixture_dir)
    with pytest.raises(ApplyPlanError, match="does not fit the reserved range"):
        apply_plan(fixture_dir, plan_path, tmp_path / "out", now=NOW)
    assert not (tmp_path / "out" / "candidate.elf").exists()


def test_nonzero_reserved_range_is_refused(tmp_path: Path) -> None:
    fixture_dir = _copy_fixture("heap-overflow-01", tmp_path / "heap")
    manifest_path = fixture_dir / "fixture-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["reserved_range"]["start"] = "0x401400"
    manifest["reserved_range"]["size"] = 0x1000
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    plan_path = _write_plan_with_fixture("heap-overflow-01", tmp_path, fixture_dir)
    with pytest.raises(ApplyPlanError, match="not zero-filled"):
        apply_plan(fixture_dir, plan_path, tmp_path / "out", now=NOW)


def test_reapply_gives_identical_candidate_and_refuses_overwrite(
    tmp_path: Path,
) -> None:
    plan_path = _write_plan(tmp_path / "plan.json", _plan("format-string-01"))
    first = apply_plan(
        FIXTURES / "format-string-01", plan_path, tmp_path / "first", now=NOW
    )
    second = apply_plan(
        FIXTURES / "format-string-01", plan_path, tmp_path / "second", now=NOW
    )
    assert first["candidate_sha256"] == second["candidate_sha256"]
    assert first["manifest_sha256"] == second["manifest_sha256"]
    assert first["manifest_file_sha256"] == second["manifest_file_sha256"]
    assert first["candidate_record_sha256"] == second["candidate_record_sha256"]
    assert (tmp_path / "first" / "candidate.elf").read_bytes() == (
        tmp_path / "second" / "candidate.elf"
    ).read_bytes()
    assert (tmp_path / "first" / "edit-manifest.json").read_bytes() == (
        tmp_path / "second" / "edit-manifest.json"
    ).read_bytes()
    with pytest.raises(ApplyPlanError, match="refusing to overwrite"):
        apply_plan(
            FIXTURES / "format-string-01", plan_path, tmp_path / "first", now=NOW
        )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def test_cli_writes_artifacts_and_prints_summary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan_path = _write_plan(tmp_path / "plan.json", _plan("null-deref-01"))
    code = main(
        [
            "--fixture-dir",
            str(FIXTURES / "null-deref-01"),
            "--plan",
            str(plan_path),
            "--out-dir",
            str(tmp_path / "cli-out"),
            "--now",
            NOW,
        ]
    )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert SUMMARY_KEYS == set(summary)
    assert summary["candidate_written"] is True
    assert summary["executed_on_host"] is False
    assert summary["verdict"] is None
    assert (tmp_path / "cli-out" / "candidate.elf").is_file()


def test_cli_reports_refusal_as_json_exit_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan("null-deref-01")
    plan["contract_sha256"] = "0" * 64
    plan_path = _write_plan(tmp_path / "bad-plan.json", plan)
    code = main(
        [
            "--fixture-dir",
            str(FIXTURES / "null-deref-01"),
            "--plan",
            str(plan_path),
            "--out-dir",
            str(tmp_path / "out"),
            "--now",
            NOW,
        ]
    )
    assert code == 2
    payload = json.loads(capsys.readouterr().out)
    assert "error" in payload
    assert "contract_sha256" in payload["error"]
    assert not (tmp_path / "out" / "candidate.elf").exists()
