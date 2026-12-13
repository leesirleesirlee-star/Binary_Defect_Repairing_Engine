"""Tests for the multi-class verifier (``pipeline/verify/multiclass.py``).

Nothing here executes an ELF and nothing imports ``pipeline.repair``.  A
candidate is assembled from the frozen fixture with plain byte operations: the
site redirect is written at ``defect_site.address`` and a hand-assembled stub is
copied into the fixture's reserved range.  The stub byte sequences below are
hardcoded test data derived from section 5 of
``docs/interfaces/multiclass-v2.md``; they are test-built candidates, not M5
output.  The dynamic-path tests use synthetic ``ObservationV1`` documents built
from each case's frozen ``expected_candidate``.  They are clearly synthetic and
prove the comparison code, not that a guest ever ran the binary.
"""

from __future__ import annotations

import base64
import json
import struct
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

from pipeline.verify.canonical import argv_sha256, sha256_hex, verdict_sha256
from pipeline.verify.checks import VerifierError
from pipeline.verify.elf64 import E_ENTRY_OFFSET, ELF64
from pipeline.verify.multiclass import (
    MulticlassInputs,
    validate_verdict,
    verify_candidate,
)
from pipeline.verify.verdict import main

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
NOW = "2026-12-03T12:00:00Z"
CAVE_VADDR = 0x401C00
VERDICT_SCHEMA = json.loads(
    (ROOT / "schemas" / "VerdictV1.schema.json").read_text(encoding="utf-8")
)
PASS, FAIL, NOT_RUN = "pass", "fail", "not_run"
VERIFIED = "verified_against_stated_criteria"

#: Hardcoded test stubs, one per primitive, all placed at 0x401c00.
#:
#: * heap-overflow-01 (length_guard, capacity 32, message 46 bytes):
#:   ``31c0`` xor eax,eax; ``803c0600`` cmp byte [rsi+rax],0; ``7438`` je valid;
#:   ``ffc0`` inc eax; ``83f820`` cmp eax,32; ``72f3`` jb scan; then the
#:   write(2, message, 46) reject path and ``e9 rel32`` to strcpy@plt (0x401060).
#: * null-deref-01 (null_guard, message 32 bytes): ``4885ff`` test rdi,rdi;
#:   ``750c`` jne valid; the write(2, message, 32) reject path; ``e9 rel32`` to
#:   strcpy@plt (0x401060).
#: * format-string-01 (format_literalize, literal "%s\\0"):
#:   ``4889f2`` mov rdx,rsi; ``488d3507000000`` lea rsi,[rip+7];
#:   ``31c0`` xor eax,eax; ``e96ff4ffff`` jmp fprintf@plt (0x401080); data "%s\\0".
#: * use-after-free-01 (bypass_call): the site becomes five ``90`` bytes, no stub.
STUB_SPECS: dict[str, dict[str, Any]] = {
    "heap-overflow-01": {
        "primitive": "length_guard",
        "site_patch": "e8aa070000",
        "code_hex": (
            "31c0803c06007438ffc083f82072f3bf02000000488d352a000000ba2e000000"
            "b8010000000f0585c07e074801c629c275eeb8e7000000bf010000000f050f0b"
            "e91bf4ffff"
        ),
        "data_hex": (
            "4552524f523a206865617020636f707920657863656564732064657374696e"
            "6174696f6e2063617061636974790a"
        ),
        "code_size": 69,
        "data_size": 46,
        "target": 0x401060,
        "target_symbol": "strcpy@plt",
    },
    "null-deref-01": {
        "primitive": "null_guard",
        "site_patch": "e8c9070000",
        "code_hex": (
            "4885ff750cbf02000000488d351f000000ba20000000b8010000000f05b8e7"
            "000000bf010000000f050f0be930f4ffff"
        ),
        "data_hex": "4552524f523a206e756c6c2064657374696e6174696f6e20706f696e7465720a",
        "code_size": 48,
        "data_size": 32,
        "target": 0x401060,
        "target_symbol": "strcpy@plt",
    },
    "format-string-01": {
        "primitive": "format_literalize",
        "site_patch": "e8e4070000",
        "code_hex": "4889f2488d350700000031c0e96ff4ffff",
        "data_hex": "257300",
        "code_size": 17,
        "data_size": 3,
        "target": 0x401080,
        "target_symbol": "fprintf@plt",
    },
    "use-after-free-01": {
        "primitive": "bypass_call",
        "site_patch": "9090909090",
        "code_hex": None,
        "data_hex": None,
        "code_size": 0,
        "data_size": 0,
        "target": 0x401475,
        "target_symbol": "release",
    },
}
FIXTURE_IDS = tuple(STUB_SPECS)


# ---------------------------------------------------------------------------
# Test-data helpers (bytes only; no repair import, no execution)
# ---------------------------------------------------------------------------
def _documents(fixture_id: str) -> dict[str, Any]:
    directory = FIXTURES / fixture_id
    contract_bytes = (directory / "contract.json").read_bytes()
    return {
        "contract": json.loads(contract_bytes),
        "cases": json.loads((directory / "cases" / "cases.json").read_bytes()),
        "fixture_manifest": json.loads(
            (directory / "fixture-manifest.json").read_bytes()
        ),
        "original_bytes": (directory / "vuln.elf").read_bytes(),
        "contract_sha256": sha256_hex(contract_bytes),
    }


def _offset_to_vaddr(elf: ELF64, offset: int, size: int) -> int:
    for segment in elf.load_segments():
        if (
            segment.p_offset <= offset
            and offset + size <= segment.p_offset + segment.p_filesz
        ):
            return segment.p_vaddr + (offset - segment.p_offset)
    raise AssertionError(f"offset 0x{offset:x} is not file-backed")


def _rel32(next_vaddr: int, target: int) -> bytes:
    """Encode a rel32 branch displacement (test byte math, not an assembler)."""
    return struct.pack("<i", target - next_vaddr)


def _assemble(
    fixture_id: str,
    *,
    code_hex: str | None = None,
    data_hex: str | None = None,
    site_patch_hex: str | None = None,
    declared_site_patch_hex: str | None = None,
    primitive: str | None = None,
    extra_edits: list[tuple[int, bytes]] | None = None,
    preview_sha: str | None | object = "auto",
) -> dict[str, Any]:
    """Build candidate bytes and a matching EditManifestV2 from a fixture."""
    docs = _documents(fixture_id)
    spec = STUB_SPECS[fixture_id]
    code_hex = spec["code_hex"] if code_hex is None else code_hex
    data_hex = spec["data_hex"] if data_hex is None else data_hex
    actual_site_hex = spec["site_patch"] if site_patch_hex is None else site_patch_hex
    declared_site_hex = (
        actual_site_hex if declared_site_patch_hex is None else declared_site_patch_hex
    )
    primitive = spec["primitive"] if primitive is None else primitive
    original = docs["original_bytes"]
    fixture = docs["fixture_manifest"]
    elf = ELF64.from_bytes(original, source=fixture_id)
    site_vaddr = int(fixture["defect_site"]["address"], 16)
    site_offset = elf.vaddr_to_offset(site_vaddr, 5)
    candidate = bytearray(original)
    candidate[site_offset:site_offset + 5] = bytes.fromhex(actual_site_hex)
    edits = [
        {
            "name": "patch_site",
            "purpose": "redirect the defect call to the stub",
            "vaddr": f"0x{site_vaddr:x}",
            "file_offset": f"0x{site_offset:x}",
            "size": 5,
            "original_bytes": original[site_offset:site_offset + 5].hex(),
            "patch_bytes": declared_site_hex,
        }
    ]

    cave: dict[str, Any] | None = None
    stub: dict[str, Any] | None = None
    code = bytes.fromhex(code_hex) if code_hex else b""
    data = bytes.fromhex(data_hex) if data_hex else b""
    if code:
        blob = code + data
        cave_offset = elf.vaddr_to_offset(CAVE_VADDR, len(blob))
        candidate[cave_offset:cave_offset + len(blob)] = blob
        data_vaddr = CAVE_VADDR + len(code)
        cave = {
            "vaddr": f"0x{CAVE_VADDR:x}",
            "file_offset": f"0x{cave_offset:x}",
            "segment_index": 1,
            "segment_flags": "R-X",
            "total_size": len(blob),
            "code_size": len(code),
            "data_size": len(data),
            "data_vaddr": f"0x{data_vaddr:x}",
            "fill": "00",
            "reserved_end": fixture["reserved_range"]["end"],
        }
        stub = {
            "entry_vaddr": f"0x{CAVE_VADDR:x}",
            "blob": blob.hex(),
            "blob_sha256": sha256_hex(blob),
            "code_size": len(code),
            "data_size": len(data),
            "data_vaddr": f"0x{data_vaddr:x}",
            "labels": {},
        }
        edits.append(
            {
                "name": "cave_stub",
                "purpose": "place the primitive stub and its data",
                "vaddr": f"0x{CAVE_VADDR:x}",
                "file_offset": f"0x{cave_offset:x}",
                "size": len(blob),
                "original_bytes": original[cave_offset:cave_offset + len(blob)].hex(),
                "patch_bytes": blob.hex(),
            }
        )
    elif data:
        raise AssertionError("test stub data requires test stub code")

    for offset, payload in extra_edits or []:
        candidate[offset:offset + len(payload)] = payload
        vaddr = _offset_to_vaddr(elf, offset, len(payload))
        edits.append(
            {
                "name": f"extra_{offset:x}",
                "purpose": "test edit",
                "vaddr": f"0x{vaddr:x}",
                "file_offset": f"0x{offset:x}",
                "size": len(payload),
                "original_bytes": original[offset:offset + len(payload)].hex(),
                "patch_bytes": payload.hex(),
            }
        )

    candidate_bytes = bytes(candidate)
    if preview_sha == "auto":
        preview_sha = sha256_hex(candidate_bytes)
    manifest = {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": fixture_id,
        "defect_class": fixture["defect_class"],
        "plan_id": "test-plan-multiclass-verifier",
        "primitive": primitive,
        "original": {
            "path": f"fixtures/{fixture_id}/vuln.elf",
            "sha256": sha256_hex(original),
            "size": len(original),
            "entry": fixture["elf"]["entry"],
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "contract": {"sha256": docs["contract_sha256"]},
        "patch_site": {
            "vaddr": f"0x{site_vaddr:x}",
            "file_offset": f"0x{site_offset:x}",
            "size": 5,
            "segment_index": 1,
            "segment_flags": "R-X",
            "original_bytes": original[site_offset:site_offset + 5].hex(),
            "patch_bytes": declared_site_hex,
            "target": spec["target_symbol"],
            "target_vaddr": f"0x{spec['target']:x}",
            "purpose": "redirect the defect call to the stub",
        },
        "cave": cave,
        "stub": stub,
        "edits": edits,
        "invariants": {
            "entry_unchanged": True,
            "no_new_segment": True,
            "no_wx": True,
            "reserved_range_respected": True,
            "rx_unchanged_outside_edits": True,
        },
        "preview": {
            "candidate_written": True,
            "candidate_sha256_if_applied": preview_sha,
        },
        "limits": {"code_bytes": len(code), "data_bytes": len(data)},
        "warnings": [],
        "verdict": None,
    }
    return {
        "contract": docs["contract"],
        "cases": docs["cases"],
        # #108: V0 binds the raw corpus bytes to the fixture manifest's cases
        # sha256; without them a verified verdict is impossible.
        "cases_bytes": (FIXTURES / fixture_id / "cases" / "cases.json").read_bytes(),
        "fixture_manifest": fixture,
        "original_bytes": original,
        "candidate_bytes": candidate_bytes,
        "manifest": manifest,
        "contract_sha256": docs["contract_sha256"],
    }


def _rebind(kwargs: dict[str, Any], candidate_bytes: bytes) -> dict[str, Any]:
    """Return kwargs with new candidate bytes and a matching preview hash."""
    rebound = dict(kwargs)
    rebound["candidate_bytes"] = candidate_bytes
    manifest = json.loads(json.dumps(kwargs["manifest"]))
    manifest["preview"]["candidate_sha256_if_applied"] = sha256_hex(candidate_bytes)
    rebound["manifest"] = manifest
    return rebound


def _verify(kwargs: dict[str, Any]) -> dict[str, Any]:
    return verify_candidate(**kwargs, now=NOW)


def _observations(
    fixture_id: str,
    candidate_sha: str,
    *,
    mutate: Callable[[str, dict[str, Any]], None] | None = None,
    drop: tuple[str, ...] = (),
    started_at: str = "2026-12-03T00:00:00Z",
) -> dict[str, Any]:
    """Build a synthetic ObservationV1 from each case's expected_candidate."""
    cases = json.loads((FIXTURES / fixture_id / "cases" / "cases.json").read_bytes())
    observed = []
    for case in cases["cases"]:
        if case["id"] in drop:
            continue
        expected = case["expected_candidate"]
        entry = {
            "id": case["id"],
            "argv_sha256": argv_sha256(case["argv"]),
            "exit_code": expected.get("exit_code"),
            "signal": expected.get("signal"),
            "stdout_b64": base64.b64encode(
                expected.get("stdout", "").encode("utf-8")
            ).decode("ascii"),
            "stderr_b64": base64.b64encode(
                expected.get("stderr", "").encode("utf-8")
            ).decode("ascii"),
            "duration_ms": 1,
            "timed_out": False,
        }
        if mutate is not None:
            mutate(case["id"], entry)
        observed.append(entry)
    return {
        "schema_version": 1,
        "binary": {"path": "candidate.elf", "sha256": candidate_sha},
        "environment": {
            "uname": "Linux synthetic verifier test (no guest)",
            "kernel": "synthetic",
            "libc": "synthetic",
        },
        "guest": {"note": "synthetic observations; no binary was executed"},
        "started_at": started_at,
        "cases": observed,
    }


def _with_observations(
    fixture_id: str,
    kwargs: dict[str, Any],
    *,
    mutate: Callable[[str, dict[str, Any]], None] | None = None,
    drop: tuple[str, ...] = (),
) -> dict[str, Any]:
    result = dict(kwargs)
    result["observations"] = _observations(
        fixture_id,
        sha256_hex(kwargs["candidate_bytes"]),
        mutate=mutate,
        drop=drop,
    )
    return result


def _status(verdict: dict[str, Any], criterion_id: str) -> str:
    return next(row["status"] for row in verdict["criteria"] if row["id"] == criterion_id)


def _required(verdict: dict[str, Any], criterion_id: str) -> bool:
    return next(row["required"] for row in verdict["criteria"] if row["id"] == criterion_id)


def _notes_contain(verdict: dict[str, Any], needle: str) -> bool:
    return any(needle in note for note in verdict["limitations"])


def _schema_errors(verdict: dict[str, Any]) -> list[Any]:
    return sorted(Draft202012Validator(VERDICT_SCHEMA).iter_errors(verdict), key=str)


def _assert_schema_valid(verdict: dict[str, Any]) -> None:
    errors = _schema_errors(verdict)
    assert not errors, [str(error) for error in errors]


# ---------------------------------------------------------------------------
# The hardcoded test data matches the frozen interface and contract
# ---------------------------------------------------------------------------
def test_stub_test_data_matches_frozen_interface() -> None:
    for fixture_id, spec in STUB_SPECS.items():
        code = bytes.fromhex(spec["code_hex"]) if spec["code_hex"] else b""
        data = bytes.fromhex(spec["data_hex"]) if spec["data_hex"] else b""
        assert len(code) == spec["code_size"], fixture_id
        assert len(data) == spec["data_size"], fixture_id
        assert len(bytes.fromhex(spec["site_patch"])) == 5, fixture_id
    # The guard data is exactly the frozen contract message, not invented text.
    contract = _documents("heap-overflow-01")["contract"]
    heap_data = bytes.fromhex(STUB_SPECS["heap-overflow-01"]["data_hex"])
    assert heap_data == contract["stated_criteria"]["invalid_stderr"].encode("utf-8")
    null_contract = _documents("null-deref-01")["contract"]
    null_data = bytes.fromhex(STUB_SPECS["null-deref-01"]["data_hex"])
    assert null_data == null_contract["stated_criteria"]["invalid_stderr"].encode("utf-8")
    # The format stub ends with the frozen literal plus its NUL.
    assert bytes.fromhex(STUB_SPECS["format-string-01"]["data_hex"]) == b"%s\x00"


# ---------------------------------------------------------------------------
# Static-only path: V0/V1/V4 pass, V2/V3 not_run, verdict unverified
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("fixture_id", FIXTURE_IDS)
def test_correct_candidate_without_observations_is_unverified(fixture_id: str) -> None:
    kwargs = _assemble(fixture_id)
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "unverified"
    assert {
        row["id"]: row["status"] for row in verdict["criteria"]
    } == {
        "V0-identity": PASS,
        "V1-structure": PASS,
        "V2-valid-behaviour": NOT_RUN,
        "V3-invalid-response": NOT_RUN,
        "V4-static-certificate": PASS,
        "V5-reapply": NOT_RUN,
    }
    assert _required(verdict, "V5-reapply") is False
    for row in verdict["criteria"]:
        if row["status"] == NOT_RUN:
            assert row["evidence_sha256"] is None
        else:
            assert row["evidence_sha256"] is not None
    assert _notes_contain(verdict, "V2-valid-behaviour not_run: no guest observations")
    assert _notes_contain(verdict, "V3-invalid-response not_run: no guest observations")
    assert verdict["coverage"]["cases_run"] == 0
    assert verdict["coverage"]["cases_total"] == len(kwargs["cases"]["cases"])
    assert verdict["original_sha256"] == sha256_hex(kwargs["original_bytes"])
    assert verdict["candidate_sha256"] == sha256_hex(kwargs["candidate_bytes"])
    assert verdict["contract_sha256"] == kwargs["contract_sha256"]
    assert verdict["produced_at"] == NOW
    assert verdict["produced_by"] == "pipeline.verify.multiclass"


# ---------------------------------------------------------------------------
# Dynamic path: synthetic observations that match expected_candidate
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("fixture_id", FIXTURE_IDS)
def test_correct_candidate_with_synthetic_observations_is_verified(
    fixture_id: str,
) -> None:
    """Synthetic observations only exercise the comparison code, not a guest."""
    kwargs = _assemble(fixture_id)
    kwargs = _with_observations(fixture_id, kwargs)
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == VERIFIED
    assert all(row["status"] == PASS for row in verdict["criteria"] if row["required"])
    assert _status(verdict, "V2-valid-behaviour") == PASS
    assert _status(verdict, "V3-invalid-response") == PASS
    assert verdict["coverage"]["cases_run"] == verdict["coverage"]["cases_total"]
    assert verdict["coverage"]["unmeasured"] == ["V5-reapply"]


def test_verify_candidate_accepts_dataclass_and_mapping_inputs() -> None:
    kwargs = _assemble("null-deref-01")
    from_mapping = verify_candidate(kwargs, now=NOW)
    from_dataclass = verify_candidate(MulticlassInputs(**kwargs), now=NOW)
    assert from_mapping["verdict"] == "unverified"
    assert verdict_sha256(from_mapping) == verdict_sha256(from_dataclass)


def test_verdict_sha256_is_reproducible_and_excludes_produced_at() -> None:
    kwargs = _assemble("format-string-01")
    first = verify_candidate(**kwargs, now="2026-12-03T12:00:00Z")
    second = verify_candidate(**kwargs, now="2027-01-01T00:00:00Z")
    assert first["produced_at"] != second["produced_at"]
    assert verdict_sha256(first) == verdict_sha256(second)


# ---------------------------------------------------------------------------
# V0 - corpus hash binding (optional raw cases bytes)
# ---------------------------------------------------------------------------
def test_cases_bytes_bind_the_corpus_to_the_fixture_manifest() -> None:
    kwargs = _assemble("null-deref-01")
    cases_bytes = (FIXTURES / "null-deref-01" / "cases" / "cases.json").read_bytes()
    kwargs["cases_bytes"] = cases_bytes
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == PASS
    evidence = next(row for row in verdict["criteria"] if row["id"] == "V0-identity")
    assert evidence["evidence_sha256"] is not None


def test_tampered_cases_bytes_fail_v0() -> None:
    kwargs = _assemble("null-deref-01")
    kwargs["cases_bytes"] = b'{"tampered": true}'
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == FAIL
    assert verdict["verdict"] == "rejected"


def test_verified_requires_the_corpus_binding() -> None:
    """#108: parsed cases alone cannot produce verified; the raw bytes must bind."""
    fixture_id = "heap-overflow-01"
    kwargs = _with_observations(fixture_id, _assemble(fixture_id))
    bound = _verify(kwargs)
    assert bound["verdict"] == VERIFIED
    del kwargs["cases_bytes"]
    unbound = _verify(kwargs)
    assert _status(unbound, "V0-identity") == NOT_RUN
    assert unbound["verdict"] == "unverified"
    assert _notes_contain(unbound, "cases bytes were not supplied")


def test_tampered_cases_turn_a_verified_candidate_into_rejected() -> None:
    """#108 tamper demo: same candidate, corpus bytes changed after verification."""
    fixture_id = "format-string-01"
    kwargs = _with_observations(fixture_id, _assemble(fixture_id))
    verdict = _verify(kwargs)
    assert verdict["verdict"] == VERIFIED
    tampered = dict(kwargs, cases_bytes=b'{"tampered": true}')
    rejected = _verify(tampered)
    assert _status(rejected, "V0-identity") == FAIL
    assert rejected["verdict"] == "rejected"
    assert _notes_contain(rejected, "cases bytes do not match the fixture manifest")


def test_verdict_records_the_bound_cases_sha256() -> None:
    kwargs = _assemble("null-deref-01")
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["cases_sha256"] == sha256_hex(kwargs["cases_bytes"])
    evidence = next(row for row in verdict["criteria"] if row["id"] == "V0-identity")
    assert evidence["evidence_sha256"] is not None


def test_verdict_records_the_fixture_revision() -> None:
    kwargs = _assemble("heap-overflow-01")
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["fixture_revision"] is None  # frozen fixture predates the field
    fixture_manifest = json.loads(json.dumps(kwargs["fixture_manifest"]))
    fixture_manifest["revision"] = 3
    revised = _verify(dict(kwargs, fixture_manifest=fixture_manifest))
    _assert_schema_valid(revised)
    assert revised["fixture_revision"] == 3


def test_validate_verdict_raises_on_malformed_input() -> None:
    """#108 review: validation raises; the write boundary emits a separate doc."""
    malformed = {
        "schema_version": 1,
        "verdict": "verified_against_stated_criteria",
        "original_sha256": "not-a-hash",
        "criteria": [],
    }
    with pytest.raises(VerifierError):
        validate_verdict(malformed)


def test_validate_verdict_passes_a_well_formed_verdict_through() -> None:
    kwargs = _with_observations("format-string-01", _assemble("format-string-01"))
    verdict = _verify(kwargs)
    assert validate_verdict(verdict) is None


# ---------------------------------------------------------------------------
# V5 - optional reapply comparison
# ---------------------------------------------------------------------------
def test_matching_reapply_is_v5_pass_but_not_required() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["reapply_bytes"] = kwargs["candidate_bytes"]
    verdict = _verify(kwargs)
    assert _status(verdict, "V5-reapply") == PASS
    assert _required(verdict, "V5-reapply") is False
    assert verdict["verdict"] == "unverified"  # still no observations


def test_failed_reapply_is_reported_next_to_a_verified_verdict() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations("heap-overflow-01", kwargs)
    kwargs["reapply_bytes"] = b"a different re-applied candidate"
    verdict = _verify(kwargs)
    assert _status(verdict, "V5-reapply") == FAIL
    assert verdict["verdict"] == VERIFIED
    assert _notes_contain(verdict, "optional check(s) failed: V5-reapply")
    assert _notes_contain(verdict, "verifier-computed reapply hash")


def test_caller_supplied_reapply_hash_is_not_accepted() -> None:
    """#108: a pure caller-supplied V5 hash can never be a pass."""
    kwargs = _assemble("heap-overflow-01")
    with pytest.raises(TypeError):
        _verify(dict(kwargs, reapply_sha256="0" * 64))


def test_reapply_passes_only_when_the_verifier_hashes_matching_bytes() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["reapply_bytes"] = kwargs["candidate_bytes"]
    verdict = _verify(kwargs)
    assert _status(verdict, "V5-reapply") == PASS
    assert _required(verdict, "V5-reapply") is False


# ---------------------------------------------------------------------------
# Guard removed / NOPed candidate
# ---------------------------------------------------------------------------
def test_nop_site_with_redirect_manifest_is_rejected() -> None:
    spec = STUB_SPECS["heap-overflow-01"]
    kwargs = _assemble(
        "heap-overflow-01",
        site_patch_hex="90" * 5,
        declared_site_patch_hex=spec["site_patch"],
    )
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "patch_site_patch_bytes_match")


def test_nop_site_with_honest_manifest_fails_the_static_certificate() -> None:
    kwargs = _assemble("heap-overflow-01", site_patch_hex="90" * 5)
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == PASS
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "site_is_five_byte_e8")


def test_guard_less_candidate_with_zeroed_cave_is_rejected() -> None:
    kwargs = _assemble("heap-overflow-01")
    candidate = bytearray(kwargs["candidate_bytes"])
    cave = kwargs["manifest"]["cave"]
    blob_size = kwargs["manifest"]["stub"]["code_size"] + kwargs["manifest"]["stub"][
        "data_size"
    ]
    offset = int(cave["file_offset"], 16)
    candidate[offset:offset + blob_size] = bytes(blob_size)
    kwargs = _rebind(kwargs, bytes(candidate))
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "stub_blob_matches_candidate")


# ---------------------------------------------------------------------------
# Tampered structure
# ---------------------------------------------------------------------------
def test_entry_point_change_is_rejected() -> None:
    kwargs = _assemble("null-deref-01")
    candidate = bytearray(kwargs["candidate_bytes"])
    candidate[E_ENTRY_OFFSET] ^= 0x01
    kwargs = _rebind(kwargs, bytes(candidate))
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "entry_unchanged")


def test_wx_segment_change_is_rejected() -> None:
    kwargs = _assemble("null-deref-01")
    candidate = bytearray(kwargs["candidate_bytes"])
    elf = ELF64.from_bytes(bytes(candidate), source="candidate")
    # PT_LOAD 3 is the R-X text segment; p_flags lives at offset 4 of a
    # 56-byte ELF64 program header.
    text_load = next(
        segment
        for segment in elf.load_segments()
        if segment.executable and not segment.writable
    )
    flags_offset = elf.e_phoff + text_load.index * 56 + 4
    candidate[flags_offset] = text_load.p_flags | 0x02
    kwargs = _rebind(kwargs, bytes(candidate))
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "no_wx_segments")


def test_byte_outside_declared_edits_is_rejected() -> None:
    kwargs = _assemble("format-string-01")
    candidate = bytearray(kwargs["candidate_bytes"])
    candidate[0x2000] ^= 0x5A
    kwargs = _rebind(kwargs, bytes(candidate))
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "changed_bytes_covered_by_edits")


def test_edit_outside_site_and_reserved_range_is_rejected() -> None:
    original = _documents("heap-overflow-01")["original_bytes"]
    payload = bytes([original[0x2000] ^ 0x55])
    kwargs = _assemble("heap-overflow-01", extra_edits=[(0x2000, payload)])
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == PASS
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "edits_inside_site_or_reserved_range")


# ---------------------------------------------------------------------------
# Manifest that does not replay
# ---------------------------------------------------------------------------
def test_manifest_edit_that_does_not_replay_is_rejected() -> None:
    kwargs = _assemble("heap-overflow-01")
    manifest = json.loads(json.dumps(kwargs["manifest"]))
    blob_hex = manifest["edits"][-1]["patch_bytes"]
    manifest["edits"][-1]["patch_bytes"] = ("00" + blob_hex[2:])
    kwargs = dict(kwargs)
    kwargs["manifest"] = manifest
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "edit_postimages_match_candidate")
    assert _notes_contain(verdict, "applied_edits_reproduce_candidate")


def test_wrong_original_preimage_is_rejected() -> None:
    kwargs = _assemble("null-deref-01")
    manifest = json.loads(json.dumps(kwargs["manifest"]))
    manifest["edits"][0]["original_bytes"] = "00" * 5
    kwargs = dict(kwargs)
    kwargs["manifest"] = manifest
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "edit_preimages_match_original")


# ---------------------------------------------------------------------------
# Static certificate: required stub evidence missing is fail (#108);
# contradictory evidence also fails.
# ---------------------------------------------------------------------------
def test_length_guard_without_capacity_compare_is_v4_fail() -> None:
    message = _documents("heap-overflow-01")["contract"]["stated_criteria"][
        "invalid_stderr"
    ].encode("utf-8")
    code = b"\x90" * 10 + b"\xe9" + _rel32(CAVE_VADDR + 15, 0x401060)
    kwargs = _assemble(
        "heap-overflow-01", code_hex=code.hex(), data_hex=message.hex()
    )
    kwargs = _with_observations("heap-overflow-01", kwargs)
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "capacity_comparison_present")


def test_null_guard_without_test_rdi_is_v4_fail() -> None:
    message = _documents("null-deref-01")["contract"]["stated_criteria"][
        "invalid_stderr"
    ].encode("utf-8")
    code = b"\xe9" + _rel32(CAVE_VADDR + 5, 0x401060)
    kwargs = _assemble("null-deref-01", code_hex=code.hex(), data_hex=message.hex())
    kwargs = _with_observations("null-deref-01", kwargs)
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "test_rdi_rdi_present")


def test_v4_fails_without_a_readable_candidate() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["candidate_bytes"] = b"not an ELF"
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"


def test_length_guard_message_mismatch_is_rejected() -> None:
    message = bytearray(
        _documents("heap-overflow-01")["contract"]["stated_criteria"][
            "invalid_stderr"
        ].encode("utf-8")
    )
    message[0] = ord("B")
    kwargs = _assemble("heap-overflow-01", data_hex=bytes(message).hex())
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "message_matches_contract_invalid_stderr")


def test_format_literal_mismatch_is_rejected() -> None:
    kwargs = _assemble("format-string-01", data_hex="585800")  # "XX\0"
    verdict = _verify(kwargs)
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "literal_matches_at_data_vaddr")


def test_bypass_call_that_still_calls_release_is_rejected() -> None:
    original_site = _documents("use-after-free-01")["fixture_manifest"]["defect_site"][
        "bytes"
    ]
    kwargs = _assemble("use-after-free-01", site_patch_hex=original_site)
    verdict = _verify(kwargs)
    assert _status(verdict, "V1-structure") == PASS
    assert _status(verdict, "V4-static-certificate") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "site_bytes_are_five_nops")


# ---------------------------------------------------------------------------
# Dynamic comparisons: binding and V2/V3 failures
# ---------------------------------------------------------------------------
def test_observations_bound_to_a_different_candidate_reject() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations("heap-overflow-01", kwargs)
    kwargs["observations"]["binary"]["sha256"] = "0" * 64
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "candidate_matches_observations")


def test_manifest_contract_hash_mismatch_rejects() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["manifest"] = dict(kwargs["manifest"], contract={"sha256": "0" * 64})
    verdict = _verify(kwargs)
    assert _status(verdict, "V0-identity") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "manifest_contract_matches")


def test_valid_stdout_mismatch_rejects_in_v2() -> None:
    def mutate(case_id: str, observed: dict[str, Any]) -> None:
        if case_id == "valid-5":
            observed["stdout_b64"] = base64.b64encode(b"wrong\n").decode("ascii")

    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations("heap-overflow-01", kwargs, mutate=mutate)
    verdict = _verify(kwargs)
    assert _status(verdict, "V2-valid-behaviour") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "mismatch on valid-5")


def test_invalid_stderr_mismatch_rejects_in_v3() -> None:
    def mutate(case_id: str, observed: dict[str, Any]) -> None:
        if case_id == "invalid-32":
            observed["stderr_b64"] = base64.b64encode(b"not the message\n").decode(
                "ascii"
            )

    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations("heap-overflow-01", kwargs, mutate=mutate)
    verdict = _verify(kwargs)
    assert _status(verdict, "V3-invalid-response") == FAIL
    assert verdict["verdict"] == "rejected"
    assert _notes_contain(verdict, "mismatch on invalid-32")


def test_use_after_free_invalid_case_must_match_expected_candidate() -> None:
    """The v2 invalid case exits 0 and prints twice; the legacy rule would reject."""

    def mutate(case_id: str, observed: dict[str, Any]) -> None:
        if case_id == "invalid-32":
            observed.update(exit_code=1, stdout_b64="", stderr_b64="")

    kwargs = _assemble("use-after-free-01")
    kwargs = _with_observations("use-after-free-01", kwargs, mutate=mutate)
    verdict = _verify(kwargs)
    assert _status(verdict, "V3-invalid-response") == FAIL
    assert verdict["verdict"] == "rejected"


def test_missing_observation_case_makes_v3_not_run_and_unverified() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations(
        "heap-overflow-01", kwargs, drop=("invalid-64",)
    )
    verdict = _verify(kwargs)
    assert _status(verdict, "V3-invalid-response") == NOT_RUN
    assert verdict["verdict"] == "unverified"
    assert _notes_contain(verdict, "no observation for invalid-64")


# ---------------------------------------------------------------------------
# Unsupported / error envelopes
# ---------------------------------------------------------------------------
def test_out_of_scope_manifest_schema_is_unsupported() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["manifest"] = dict(kwargs["manifest"], schema_version=1)
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "unsupported"
    assert all(row["status"] == NOT_RUN for row in verdict["criteria"])
    assert all(row["evidence_sha256"] is None for row in verdict["criteria"])
    assert _notes_contain(verdict, "EditManifestV2")


def test_fixture_id_mismatch_is_unsupported() -> None:
    kwargs = _assemble("null-deref-01")
    kwargs["manifest"] = dict(kwargs["manifest"], fixture_id="another-fixture")
    verdict = _verify(kwargs)
    assert verdict["verdict"] == "unsupported"
    assert _notes_contain(verdict, "fixture_id")


def test_unknown_primitive_is_unsupported() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["manifest"] = dict(kwargs["manifest"], primitive="magic_guard")
    verdict = _verify(kwargs)
    assert verdict["verdict"] == "unsupported"
    assert _notes_contain(verdict, "no static certificate")


def test_contract_v1_on_the_multiclass_api_is_unsupported() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs["contract"] = dict(kwargs["contract"], schema_version=1)
    verdict = _verify(kwargs)
    assert verdict["verdict"] == "unsupported"
    assert _notes_contain(verdict, "schema_version is not 2")


def test_invalid_observations_document_is_unsupported() -> None:
    kwargs = _assemble("heap-overflow-01")
    kwargs = _with_observations("heap-overflow-01", kwargs)
    del kwargs["observations"]["environment"]
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "unsupported"


def test_internal_failure_yields_error_envelope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import pipeline.verify.multiclass as multiclass_module

    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("synthetic multiclass verifier failure")

    monkeypatch.setattr(multiclass_module, "_check_identity", boom)
    kwargs = _assemble("heap-overflow-01")
    verdict = _verify(kwargs)
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "error"
    assert all(row["status"] == NOT_RUN for row in verdict["criteria"])
    # Review blocker 2: an error document must not swallow the caller's case count.
    assert verdict["coverage"]["cases_total"] == len(kwargs["cases"]["cases"])
    assert _notes_contain(verdict, "RuntimeError: synthetic multiclass verifier failure")


# ---------------------------------------------------------------------------
# CLI dispatch
# ---------------------------------------------------------------------------
def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _cli_args(
    tmp_path: Path,
    fixture_id: str,
    *,
    with_observations: bool = False,
    with_fixture_dir: bool = True,
) -> list[str]:
    kwargs = _assemble(fixture_id)
    manifest = _write_json(tmp_path / "manifest.json", kwargs["manifest"])
    candidate = tmp_path / "candidate.elf"
    candidate.write_bytes(kwargs["candidate_bytes"])
    args = [
        "--contract", str(FIXTURES / fixture_id / "contract.json"),
        "--cases", str(FIXTURES / fixture_id / "cases" / "cases.json"),
        "--manifest", str(manifest),
        "--original-elf", str(FIXTURES / fixture_id / "vuln.elf"),
        "--candidate-elf", str(candidate),
        "--now", NOW,
        "--out", str(tmp_path / "verdict.json"),
    ]
    if with_fixture_dir:
        args.extend(["--fixture-dir", str(FIXTURES / fixture_id)])
    if with_observations:
        observations = _observations(fixture_id, sha256_hex(kwargs["candidate_bytes"]))
        args.extend(
            [
                "--observations",
                str(_write_json(tmp_path / "observations.json", observations)),
            ]
        )
    return args


def test_cli_multiclass_without_observations_is_unverified(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _cli_args(tmp_path, "null-deref-01", with_observations=False)
    assert main(args) == 1
    verdict = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == "unverified"
    assert _status(verdict, "V0-identity") == PASS
    assert _status(verdict, "V1-structure") == PASS
    assert _status(verdict, "V4-static-certificate") == PASS
    summary = json.loads(capsys.readouterr().out)
    assert summary["verdict"] == "unverified"
    assert summary["verdict_sha256"] == verdict_sha256(verdict)


def test_cli_multiclass_with_synthetic_observations_exits_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _cli_args(tmp_path, "format-string-01", with_observations=True)
    assert main(args) == 0
    verdict = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    _assert_schema_valid(verdict)
    assert verdict["verdict"] == VERIFIED
    assert json.loads(capsys.readouterr().out)["verdict"] == VERIFIED


def test_cli_dispatches_on_contract_schema_two_without_fixture_dir(
    tmp_path: Path,
) -> None:
    args = _cli_args(
        tmp_path, "heap-overflow-01", with_observations=False, with_fixture_dir=False
    )
    assert main(args) == 1
    verdict = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    assert verdict["produced_by"] == "pipeline.verify.multiclass"
    assert verdict["verdict"] == "unverified"


def test_cli_write_boundary_emits_a_separate_error_document(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A malformed verdict is never written as a VerdictV1 (ADR-0010)."""
    import pipeline.verify.multiclass as multiclass_module

    malformed = {
        "schema_version": 1,
        "verdict": "verified_against_stated_criteria",
        "original_sha256": "0" * 64,
        "criteria": [],
    }
    monkeypatch.setattr(
        multiclass_module, "verify_candidate", lambda *args, **kwargs: malformed
    )
    args = _cli_args(tmp_path, "null-deref-01", with_observations=False)
    assert main(args) == 2
    payload = json.loads((tmp_path / "verdict.json").read_text(encoding="utf-8"))
    assert payload["status"] == "error"
    assert "error" in payload
    assert "criteria" not in payload  # not a VerdictV1
    err = json.loads(capsys.readouterr().err.strip().splitlines()[-1])
    assert err["status"] == "error"


def test_cli_legacy_path_still_requires_observations(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = [
        "--contract", str(FIXTURES / "stack-overflow-01" / "contract.json"),
        "--cases", str(FIXTURES / "stack-overflow-01" / "cases" / "cases.json"),
        "--out", str(tmp_path / "verdict.json"),
    ]
    with pytest.raises(SystemExit) as excinfo:
        main(args)
    assert excinfo.value.code == 2
    assert "--observations" in capsys.readouterr().err
    assert not (tmp_path / "verdict.json").exists()
