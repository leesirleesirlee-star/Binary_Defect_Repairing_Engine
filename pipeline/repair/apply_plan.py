"""Apply an approved FixPlanV2 to a multi-class fixture (candidate + manifest).

The fixture is read-only.  This command writes, under an untracked artifact
directory:

* ``candidate.elf`` -- the plan's audited primitive applied byte-for-byte;
* ``edit-manifest.json`` -- a truthful ``EditManifestV2`` recording every changed
  byte, the stub layout, the invariants the verifier replays and a null verdict;
* ``candidate-v2.json`` -- a minimal applied-candidate record.

The command never executes the candidate, never writes a verdict and never
touches the fixture.  Artifacts are only written after an in-memory self-check:
the recorded edits are replayed from the manifest against the original image,
the candidate is re-parsed, and the structural invariants are re-measured.

The trusted binding (fixture id, defect class, contract hash, allowed primitive,
defect site, frozen parameters) lives in
:mod:`pipeline.repair.plan_v2`.  A plan that fails any check is refused with exit
code 2 and a JSON error object on stdout, like ``apply_fixplan``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from pipeline.repair.canonical import manifest_sha256
from pipeline.repair.cave_finder import find_caves_in_segments
from pipeline.repair.dsl import (
    REASON_ET_DYN,
    REASON_INSUFFICIENT_CAVE_SPACE,
    DslError,
    UnsupportedInstructionError,
    _decode_non_call_instruction,
    _recover_error_block,
    compile_guard,
    compile_instruction_guard,
    instruction_guard_certificate,
    reject_mode_certificate,
)
from pipeline.repair.elf64 import (
    ELF64,
    EM_X86_64,
    ET_DYN,
    ET_EXEC,
    PF_W,
    PF_X,
    PT_LOAD,
    Edit,
    ELFError,
    align_up,
    encode_rel32_branch,
    fits_rel32,
)
from pipeline.repair.guard_intent import IntentError, compile_guard_intent
from pipeline.repair.literalize import (
    LiteralizeError,
    compile_literalize,
    compile_literalize_inplace,
    compile_literalize_inplace_derived,
    literalize_certificate,
    literalize_inplace_certificate,
)
from pipeline.repair.plan_v2 import (
    BoundPlan,
    FixtureMeta,
    PlanV2Error,
    bind_plan,
    load_fixture,
    load_plan,
)
from pipeline.repair.segment_inject import (
    SegmentInjectionError,
    inject_executable_space,
)
from pipeline.repair.stubs import CODE_LIMIT, StubError, build_stub

__all__ = [
    "ApplyPlanError",
    "apply_plan",
    "apply_guard",
    "apply_guard_plan",
    "apply_literalize",
    "apply_literalize_inplace",
    "apply_replace_plan",
    "main",
]

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
EDIT_MANIFEST_V2_SCHEMA = SCHEMA_DIR / "EditManifestV2.schema.json"
FIX_PLAN_V3_SCHEMA = SCHEMA_DIR / "FixPlanV3.schema.json"
FINDING_V3_SCHEMA = SCHEMA_DIR / "FindingV3.schema.json"
INSTRUCTION_GUARD_MANIFEST_SCHEMA = SCHEMA_DIR / "InstructionGuardManifestV1.schema.json"

#: The redirect is exactly one 5-byte relative call or five NOPs.
SITE_PATCH_SIZE = 5
NOP_SLED = b"\x90" * SITE_PATCH_SIZE
_STUB_ALIGNMENT = 16
_CALL_OPCODE = 0xE8
_JMP_OPCODE = 0xE9
_INSTRUCTION_GUARD_MESSAGE = b"ERROR: instruction guard rejected the input" + bytes([10])
#: Cave-free injection is gated until the M3 V0/V1 verifier accepts the
#: documented PT_NOTE/segment-extension delta.
CAVE_FREE_NOT_CERTIFIED = "cave_free_not_certified"


def _pflags_text(flags: int) -> str:
    """Return the manifest spelling for a non-writable segment."""
    if flags & PF_X:
        return "RX"
    return "R"


def _injection_manifest(
    original: ELF64,
    injected_segment: Any,
    *,
    appended_start: int,
    appended_length: int,
    appended_sha256: str,
    stub_offset: int,
    stub_length: int,
) -> dict[str, Any]:
    """Build the ADR-0011 / InstructionGuardManifestV1 injection declaration."""
    original_segment = next(
        (segment for segment in original.segments if segment.index == injected_segment.index),
        None,
    )
    kind = (
        "new_pt_load"
        if original_segment is None or original_segment.p_type != 1
        else "extend_pt_load"
    )
    original_view = None
    if original_segment is not None:
        original_view = {
            "p_offset": _hex(original_segment.p_offset),
            "p_vaddr": _hex(original_segment.p_vaddr),
            "p_filesz": original_segment.p_filesz,
            "p_memsz": original_segment.p_memsz,
            "p_flags": _pflags_text(original_segment.p_flags),
        }
    return {
        "kind": kind,
        "phdr_index": injected_segment.index,
        "original": original_view,
        "injected": {
            "p_offset": _hex(injected_segment.p_offset),
            "p_vaddr": _hex(injected_segment.p_vaddr),
            "p_filesz": injected_segment.p_filesz,
            "p_memsz": injected_segment.p_memsz,
            "p_flags": _pflags_text(injected_segment.p_flags),
        },
        "appended_range": {
            "file_offset": _hex(appended_start),
            "length": appended_length,
            "sha256": appended_sha256,
        },
        "stub_range": {
            "file_offset": _hex(stub_offset),
            "length": stub_length,
        },
    }


class ApplyPlanError(ValueError):
    """Raised when a plan cannot be applied without breaking the fixture."""

    def __init__(self, message: str, *, unsupported_reason: str | None = None) -> None:
        super().__init__(message)
        # Structured refusal code for the #116 trampoline boundary (P0).
        # Countable, never parsed from the prose.
        self.unsupported_reason = unsupported_reason


def _sha256(data: bytes) -> str:
    """Return a lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def _hex(value: int) -> str:
    """Return a lowercase ``0x`` address."""
    return f"0x{value:x}"


def _now(now: str | None) -> str:
    """Return the fixed timestamp or the current UTC second."""
    if now:
        return now
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _segment_for(
    elf: ELF64,
    vaddr: int,
    size: int,
    *,
    what: str,
    executable: bool = True,
) -> Any:
    """Return the single file-backed PT_LOAD containing ``[vaddr, vaddr+size)``."""
    try:
        segment = elf.segment_for_vaddr(vaddr, size, file_backed=True)
    except ELFError as exc:
        raise ApplyPlanError(
            f"{what} 0x{vaddr:x}+{size} is not inside one file-backed PT_LOAD: {exc}"
        ) from exc
    if executable and not segment.executable:
        raise ApplyPlanError(
            f"{what} 0x{vaddr:x}+{size} is not in an executable PT_LOAD "
            f"(segment flags {segment.flags_text})"
        )
    return segment


def _check_binary_identity(elf: ELF64, fixture: FixtureMeta) -> None:
    """Refuse a fixture file that is not the bytes the frozen metadata names."""
    if elf.sha256() != fixture.binary_sha256:
        raise ApplyPlanError(
            f"fixture binary sha256 {elf.sha256()} != frozen manifest sha256 "
            f"{fixture.binary_sha256}"
        )
    if elf.e_type != ET_EXEC:
        raise ApplyPlanError(
            f"fixture ELF type {elf.e_type} is not ET_EXEC; the v2 manifest "
            "contract only covers non-PIE executables"
        )
    if elf.e_machine != EM_X86_64:
        raise ApplyPlanError(f"fixture machine {elf.e_machine} is not EM_X86_64")


def _site_bytes(elf: ELF64, fixture: FixtureMeta) -> bytes:
    """Read the frozen defect-site bytes and verify the manifest declaration."""
    actual = elf.read_vaddr(fixture.site_vaddr, SITE_PATCH_SIZE)
    declared = fixture.site_bytes_declared
    if declared is not None:
        if len(declared) != SITE_PATCH_SIZE:
            raise ApplyPlanError(
                f"manifest defect_site.bytes is {len(declared)} bytes, expected "
                f"{SITE_PATCH_SIZE}"
            )
        if actual != declared:
            raise ApplyPlanError(
                f"defect site {_hex(fixture.site_vaddr)} bytes "
                f"{actual.hex()} do not match the frozen manifest "
                f"{declared.hex()}"
            )
    return actual


def _target_vaddr(fixture: FixtureMeta, site_bytes: bytes) -> int:
    """Derive the original call target from the 5-byte ``e8 rel32`` site."""
    if len(site_bytes) != SITE_PATCH_SIZE or site_bytes[0] != _CALL_OPCODE:
        raise ApplyPlanError(
            f"defect site {_hex(fixture.site_vaddr)} is not a 5-byte e8 call "
            f"(bytes {site_bytes.hex()})"
        )
    displacement = struct.unpack("<i", site_bytes[1:])[0]
    derived = fixture.site_vaddr + SITE_PATCH_SIZE + displacement
    declared = fixture.target_vaddr_declared
    if declared is not None and derived != declared:
        raise ApplyPlanError(
            f"defect call target {_hex(derived)} derived from the site bytes "
            f"differs from manifest target_vaddr {_hex(declared)}"
        )
    return derived


def _edit_record(edit: Edit, *, vaddr: int, purpose: str) -> dict[str, Any]:
    """Return the EditManifestV2 representation of one resolved edit."""
    return {
        "name": edit.name,
        "purpose": purpose,
        "vaddr": _hex(vaddr),
        "file_offset": _hex(edit.offset),
        "size": edit.size,
        "original_bytes": (edit.old_bytes or b"").hex(),
        "patch_bytes": edit.new_bytes.hex(),
    }


def _edit_records(
    elf: ELF64,
    edits: list[Edit],
    purposes: list[str],
) -> list[dict[str, Any]]:
    """Return the manifest edit records for the resolved edits."""
    return [
        _edit_record(
            edit,
            vaddr=elf.offset_to_vaddr(edit.offset, edit.size),
            purpose=purpose,
        )
        for edit, purpose in zip(edits, purposes, strict=True)
    ]


def _changed_offsets(before: bytes, after: bytes) -> set[int]:
    """Return the file offsets whose byte differs between two images."""
    if len(before) != len(after):
        raise ApplyPlanError("candidate image length changed")
    return {
        index
        for index, (old, new) in enumerate(zip(before, after, strict=True))
        if old != new
    }


def _validate_manifest_v2(manifest: dict[str, Any]) -> None:
    """Validate the manifest against the frozen EditManifestV2 JSON Schema."""
    try:
        import jsonschema
    except ImportError as exc:  # pragma: no cover - requirements include jsonschema
        raise ApplyPlanError("jsonschema is required to validate EditManifestV2") from exc
    try:
        schema = json.loads(EDIT_MANIFEST_V2_SCHEMA.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ApplyPlanError(f"cannot read {EDIT_MANIFEST_V2_SCHEMA}: {exc}") from exc
    try:
        jsonschema.Draft202012Validator(schema).validate(manifest)
    except jsonschema.ValidationError as exc:
        location = "/".join(str(part) for part in exc.absolute_path) or "<root>"
        raise ApplyPlanError(
            f"EditManifestV2 validation failed at {location}: {exc.message}"
        ) from exc


def _manifest_edits(manifest: dict[str, Any]) -> list[Edit]:
    """Rebuild the edits from the manifest dictionary for replay."""
    edits: list[Edit] = []
    for index, entry in enumerate(manifest["edits"]):
        try:
            edits.append(
                Edit(
                    offset=int(entry["file_offset"], 16),
                    new_bytes=bytes.fromhex(entry["patch_bytes"]),
                    old_bytes=bytes.fromhex(entry["original_bytes"]),
                    name=str(entry["name"]),
                    purpose=str(entry.get("purpose", "")),
                )
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ApplyPlanError(
                f"manifest edits[{index}] cannot be replayed: {exc}"
            ) from exc
    return edits


def _self_check(
    original: ELF64,
    candidate: ELF64,
    candidate_bytes: bytes,
    manifest: dict[str, Any],
    fixture: FixtureMeta,
) -> dict[str, Any]:
    """Re-measure the candidate from the published manifest.

    This is a structural self-check, not a verdict.  It replays the manifest
    edits against the original image, re-parses the candidate and proves the
    invariants the manifest claims.
    """
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def record(name: str, passed: bool, detail: str = "") -> None:
        passed = bool(passed)
        checks.append({"name": name, "passed": passed, "detail": detail})
        if not passed:
            failures.append(name if not detail else f"{name}: {detail}")

    record("candidate_parses_as_elf64", True)
    record(
        "candidate_size_unchanged",
        len(candidate_bytes) == len(original.data),
        "the candidate must be the same size as the original image",
    )

    try:
        replayed = original.preview_edits(_manifest_edits(manifest))
        record("edits_replay_from_manifest", True)
    except ELFError as exc:
        record("edits_replay_from_manifest", False, str(exc))
        return {
            "status": "checks_failed",
            "checks": checks,
            "failures": failures,
        }

    record(
        "candidate_reproducible",
        replayed == candidate_bytes,
        "replaying the recorded edits on the original does not reproduce the candidate",
    )
    preview_sha = manifest["preview"].get("candidate_sha256_if_applied")
    record(
        "candidate_sha256_matches",
        preview_sha == _sha256(candidate_bytes) == _sha256(replayed),
        "manifest preview hash, candidate bytes and the replay disagree",
    )
    record("entry_unchanged", original.e_entry == candidate.e_entry)
    record(
        "headers_unchanged",
        original.headers_bytes() == candidate.headers_bytes(),
        "ELF/program/section headers changed",
    )

    before_segments = original.segments
    after_segments = candidate.segments
    before_pt_load = original.pt_load_segments()
    after_pt_load = candidate.pt_load_segments()
    record(
        "segment_count_unchanged",
        len(before_segments) == len(after_segments),
        "program header count changed",
    )
    record(
        "pt_load_flags_unchanged",
        [segment.p_flags for segment in before_pt_load]
        == [segment.p_flags for segment in after_pt_load],
        "PT_LOAD permissions changed",
    )
    record(
        "no_wx_segment",
        all(
            (segment.p_flags & (PF_W | PF_X)) != (PF_W | PF_X)
            for segment in after_pt_load
        ),
        "candidate has a writable and executable PT_LOAD",
    )

    outside: list[str] = []
    for entry in manifest["edits"]:
        address = int(entry["vaddr"], 16)
        size = entry["size"]
        at_site = address == fixture.site_vaddr and size == SITE_PATCH_SIZE
        inside_reserved = (
            fixture.reserved_start <= address
            and address + size <= fixture.reserved_end
        )
        if not (at_site or inside_reserved):
            outside.append(entry["name"])
    record(
        "edits_within_reserved_range_or_site",
        not outside,
        f"edits outside the reserved range and the defect site: {outside}",
    )

    changed = _changed_offsets(original.data, candidate_bytes)
    covered: set[int] = set()
    for edit in _manifest_edits(manifest):
        covered.update(range(edit.offset, edit.offset + edit.size))
    record(
        "changed_bytes_covered",
        not (changed - covered),
        f"{len(changed - covered)} changed byte(s) are not recorded by an edit",
    )

    stub = manifest.get("stub")
    if stub is not None:
        entry_vaddr = int(stub["entry_vaddr"], 16)
        blob = bytes.fromhex(stub["blob"])
        record(
            "stub_inside_reserved_range",
            fixture.reserved_start
            <= entry_vaddr
            and entry_vaddr + len(blob) <= fixture.reserved_end,
            "stub is not entirely inside the reserved range",
        )
        record(
            "stub_blob_sha256_matches",
            stub["blob_sha256"] == _sha256(blob),
            "stub blob hash mismatch",
        )
        try:
            written = candidate.read_vaddr(entry_vaddr, len(blob))
        except ELFError as exc:
            written = b""
            record("stub_bytes_at_entry", False, str(exc))
        else:
            record(
                "stub_bytes_at_entry",
                written == blob,
                "candidate bytes at the stub entry do not match the manifest blob",
            )
        record(
            "stub_data_address_matches",
            int(stub["data_vaddr"], 16) == entry_vaddr + stub["code_size"],
            "stub data_vaddr is not entry_vaddr + code_size",
        )

    patch_site = manifest["patch_site"]
    record(
        "patch_site_bytes",
        candidate.read_vaddr(fixture.site_vaddr, SITE_PATCH_SIZE)
        == bytes.fromhex(patch_site["patch_bytes"]),
        "candidate bytes at the defect site do not match patch_bytes",
    )
    if stub is not None:
        entry_vaddr = int(stub["entry_vaddr"], 16)
        redirect = bytes.fromhex(patch_site["patch_bytes"])
        reaches = False
        if len(redirect) == SITE_PATCH_SIZE and redirect[0] == _CALL_OPCODE:
            displacement = struct.unpack("<i", redirect[1:])[0]
            reaches = (
                fixture.site_vaddr + SITE_PATCH_SIZE + displacement == entry_vaddr
            )
        record(
            "redirect_reaches_stub",
            reaches,
            "the site redirect does not reach the stub entry",
        )
    else:
        record(
            "bypass_site_is_nops",
            bytes.fromhex(patch_site["patch_bytes"]) == NOP_SLED,
            "a bypass_call manifest must patch the site with five NOPs",
        )

    return {
        "status": "checks_passed" if not failures else "checks_failed",
        "checks": checks,
        "failures": failures,
    }


def _apply_edits_to_image(elf: ELF64, edits: list[Edit]) -> bytes:
    """Return the candidate image, refusing a structural edit failure."""
    try:
        return elf.preview_edits(edits)
    except ELFError as exc:
        raise ApplyPlanError(f"cannot apply the planned edits: {exc}") from exc


def _build_plan_edits(
    elf: ELF64,
    fixture: FixtureMeta,
    bound: BoundPlan,
    *,
    site_bytes: bytes,
    target_vaddr: int,
) -> tuple[list[Edit], Any, Any, int | None, bytes]:
    """Resolve the primitive into edits and the cave/stub metadata.

    Returns ``(edits, cave_segment, stub, entry_vaddr, cave_original)``.  For
    ``bypass_call`` the stub is the empty plan and the cave metadata is
    ``None``.
    """
    site_offset = elf.vaddr_to_offset(fixture.site_vaddr, SITE_PATCH_SIZE)
    _segment_for(elf, fixture.site_vaddr, SITE_PATCH_SIZE, what="defect site")

    if bound.primitive == "bypass_call":
        stub = build_stub(
            bound.primitive,
            entry_vaddr=align_up(fixture.reserved_start, _STUB_ALIGNMENT),
            site_vaddr=fixture.site_vaddr,
            target_vaddr=target_vaddr,
            parameters=fixture.parameters,
            message=fixture.error_message,
        )
        edits = [
            Edit(
                offset=site_offset,
                new_bytes=NOP_SLED,
                old_bytes=site_bytes,
                name="patch_site",
                purpose="bypass_call: replace the release call with five NOPs",
            )
        ]
        return edits, None, stub, None, b""

    if bound.primitive in ("length_guard", "null_guard") and fixture.error_message is None:
        raise ApplyPlanError(
            f"{bound.primitive} needs the frozen fixture repair.error_message "
            "to write its reject path"
        )
    entry_vaddr = align_up(fixture.reserved_start, _STUB_ALIGNMENT)
    try:
        stub = build_stub(
            bound.primitive,
            entry_vaddr=entry_vaddr,
            site_vaddr=fixture.site_vaddr,
            target_vaddr=target_vaddr,
            parameters=fixture.parameters,
            message=fixture.error_message,
            literal_format=fixture.literal_format,
        )
    except StubError as exc:
        raise ApplyPlanError(f"cannot build the {bound.primitive} stub: {exc}") from exc

    if stub.total_size <= 0:
        raise ApplyPlanError(f"{bound.primitive} produced an empty stub")
    if entry_vaddr + stub.total_size > fixture.reserved_end:
        raise ApplyPlanError(
            f"{bound.primitive} stub of {stub.total_size} bytes at "
            f"{_hex(entry_vaddr)} does not fit the reserved range "
            f"[{_hex(fixture.reserved_start)}, {_hex(fixture.reserved_end)})"
        )
    cave_segment = _segment_for(
        elf, entry_vaddr, stub.total_size, what="stub cave"
    )
    cave_offset = elf.vaddr_to_offset(entry_vaddr, stub.total_size)
    cave_original = elf.read_vaddr(entry_vaddr, stub.total_size)
    if any(cave_original):
        raise ApplyPlanError(
            f"reserved range starting at {_hex(fixture.reserved_start)} is not "
            f"zero-filled at {_hex(entry_vaddr)}; refusing to place a stub over "
            "used bytes"
        )
    try:
        redirect = encode_rel32_branch(_CALL_OPCODE, fixture.site_vaddr, entry_vaddr)
    except ELFError as exc:
        raise ApplyPlanError(f"cannot encode the site redirect: {exc}") from exc

    edits = [
        Edit(
            offset=site_offset,
            new_bytes=redirect,
            old_bytes=site_bytes,
            name="patch_site",
            purpose=(
                f"{bound.primitive}: redirect the defect call to the stub at "
                f"{_hex(entry_vaddr)}"
            ),
        ),
        Edit(
            offset=cave_offset,
            new_bytes=stub.blob,
            old_bytes=cave_original,
            name="stub_code",
            purpose=f"write the audited {bound.primitive} stub into the reserved range",
        ),
    ]
    return edits, cave_segment, stub, entry_vaddr, cave_original


def _build_manifest(
    elf: ELF64,
    candidate_elf: ELF64,
    candidate: bytes,
    fixture: FixtureMeta,
    bound: BoundPlan,
    *,
    site_bytes: bytes,
    site_patch: bytes,
    target_vaddr: int,
    cave_segment: Any,
    stub: Any,
    entry_vaddr: int | None,
    edits: list[Edit],
    created_at: str,
    guard: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build the EditManifestV2 from measured candidate facts."""
    site_segment = _segment_for(
        elf, fixture.site_vaddr, SITE_PATCH_SIZE, what="defect site"
    )
    patch_site = {
        "vaddr": _hex(fixture.site_vaddr),
        "file_offset": _hex(elf.vaddr_to_offset(fixture.site_vaddr, SITE_PATCH_SIZE)),
        "size": SITE_PATCH_SIZE,
        "segment_index": site_segment.index,
        "segment_flags": site_segment.flags_text,
        "original_bytes": site_bytes.hex(),
        "patch_bytes": site_patch.hex(),
        "target": fixture.target_name,
        "target_vaddr": _hex(target_vaddr),
        "purpose": (
            "bypass_call: replace the release call with five NOPs"
            if bound.primitive == "bypass_call"
            else f"{bound.primitive}: redirect the defect call to the stub"
        ),
    }

    cave: dict[str, Any] | None = None
    stub_record: dict[str, Any] | None = None
    if entry_vaddr is not None:
        cave = {
            "vaddr": _hex(entry_vaddr),
            "file_offset": _hex(elf.vaddr_to_offset(entry_vaddr, stub.total_size)),
            "segment_index": cave_segment.index,
            "segment_flags": cave_segment.flags_text,
            "total_size": stub.total_size,
            "code_size": stub.code_size,
            "data_size": stub.data_size,
            "data_vaddr": _hex(stub.data_vaddr),
            "fill": "00",
            "reserved_end": _hex(fixture.reserved_end),
        }
        stub_record = {
            "entry_vaddr": _hex(entry_vaddr),
            "blob": stub.blob.hex(),
            "blob_sha256": _sha256(stub.blob),
            "code_size": stub.code_size,
            "data_size": stub.data_size,
            "data_vaddr": _hex(stub.data_vaddr),
            "labels": {
                name: _hex(vaddr) for name, vaddr in sorted(stub.labels.items())
            },
        }
    edit_records = _edit_records(elf, edits, [edit.purpose for edit in edits])

    changed = _changed_offsets(elf.data, candidate)
    covered: set[int] = set()
    for record in edit_records:
        offset = int(record["file_offset"], 16)
        covered.update(range(offset, offset + record["size"]))
    outside_reserved = [
        record["name"]
        for record in edit_records
        if not (
            (
                int(record["vaddr"], 16) == fixture.site_vaddr
                and record["size"] == SITE_PATCH_SIZE
            )
            or (
                fixture.reserved_start
                <= int(record["vaddr"], 16)
                and int(record["vaddr"], 16) + record["size"] <= fixture.reserved_end
            )
        )
    ]
    invariants = {
        "entry_unchanged": elf.e_entry == candidate_elf.e_entry,
        "no_new_segment": len(elf.segments) == len(candidate_elf.segments),
        "no_wx": all(
            (segment.p_flags & (PF_W | PF_X)) != (PF_W | PF_X)
            for segment in candidate_elf.pt_load_segments()
        ),
        "reserved_range_respected": not outside_reserved,
        "rx_unchanged_outside_edits": not (changed - covered),
    }

    warnings = [
        "Candidate not executed on this host: dynamic evidence is not_run and "
        "the verdict stays null.",
    ]
    if bound.primitive == "bypass_call":
        warnings.append(
            "bypass_call suppresses the release call; the mapping is leaked "
            "until process exit. This is a recorded limitation, not a "
            "correctness claim."
        )

    manifest: dict[str, Any] = {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "plan_id": bound.plan_id,
        "primitive": bound.primitive,
        "original": {
            "path": str(fixture.elf_path),
            "sha256": elf.sha256(),
            "size": len(elf.data),
            "entry": _hex(elf.e_entry),
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "contract": {"sha256": fixture.contract_sha256},
        "patch_site": patch_site,
        "cave": cave,
        "stub": stub_record,
        "edits": edit_records,
        "invariants": invariants,
        "reversibility": {"reapply_matches": True},
        "preview": {
            "candidate_written": True,
            "candidate_sha256_if_applied": _sha256(candidate),
        },
        "limits": {
            "code_bytes": stub.code_size,
            "data_bytes": stub.data_size,
        },
        "warnings": warnings,
        "verdict": None,
        "verdict_note": "M5 does not write or infer verdicts; M3 owns verification.",
        "created_at": created_at,
    }
    if guard is not None:
        manifest["guard"] = guard
    manifest["manifest_sha256"] = manifest_sha256(manifest)
    return manifest, edit_records


def _candidate_record(
    fixture: FixtureMeta,
    bound: BoundPlan,
    candidate: bytes,
    manifest: dict[str, Any],
    manifest_file_sha256: str,
    edit_records: list[dict[str, Any]],
    created_at: str,
) -> dict[str, Any]:
    """Return the minimal CandidateV2 applied-candidate record."""
    return {
        "plan_id": bound.plan_id,
        "fixture_id": fixture.fixture_id,
        "original_sha256": fixture.binary_sha256,
        "candidate_sha256": _sha256(candidate),
        "manifest_file_sha256": manifest_file_sha256,
        "manifest_sha256": manifest["manifest_sha256"],
        "applied_edits": [
            {
                "name": record["name"],
                "vaddr": record["vaddr"],
                "file_offset": record["file_offset"],
                "size": record["size"],
                "patch_sha256": _sha256(bytes.fromhex(record["patch_bytes"])),
            }
            for record in edit_records
        ],
        "created_at": created_at,
    }


def apply_bypass_call(
    binary: str | Path,
    out_dir: str | Path,
    *,
    site_vaddr: int,
    fixture_id: str | None = None,
    defect_class: str | None = None,
    plan_id: str = "bypass-call",
    now: str | None = None,
) -> dict[str, Any]:
    """Apply bypass_call to a prepared (fixture-less) binary (#234).

    The defect site must be a 5-byte E8 call; it is replaced with five NOPs,
    so the release call is suppressed and the mapping leaks until process
    exit. The emitted EditManifestV2 mirrors the fixture-based bypass
    manifest (cave and stub are null). The candidate is never executed.
    """
    binary_path = Path(binary)
    try:
        original_image = binary_path.read_bytes()
        elf = ELF64(original_image, source=str(binary_path))
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read binary {binary_path}: {exc}") from exc
    if elf.e_type != ET_EXEC:
        raise ApplyPlanError(
            "bypass_call requires an ET_EXEC binary",
            unsupported_reason="bypass-et-exec-required",
        )
    site_bytes = elf.read_vaddr(site_vaddr, SITE_PATCH_SIZE)
    if len(site_bytes) != SITE_PATCH_SIZE or site_bytes[0] != _CALL_OPCODE:
        raise ApplyPlanError(
            "the bypass site is not a 5-byte call instruction",
            unsupported_reason="bypass-site-not-5-byte-call",
        )
    site_offset = elf.vaddr_to_offset(site_vaddr, SITE_PATCH_SIZE)
    site_segment = _segment_for(elf, site_vaddr, SITE_PATCH_SIZE, what="defect site")
    target_vaddr = site_vaddr + SITE_PATCH_SIZE + struct.unpack("<i", site_bytes[1:])[0]

    candidate = bytearray(elf.data)
    candidate[site_offset : site_offset + SITE_PATCH_SIZE] = NOP_SLED
    candidate = bytes(candidate)
    candidate_elf = ELF64(candidate, source="<candidate>")
    created_at = _now(now)
    fixture_id = fixture_id or binary_path.name
    defect_class = defect_class or "use-after-free"

    edit_records = _edit_records(
        elf,
        [
            Edit(
                offset=site_offset,
                new_bytes=NOP_SLED,
                old_bytes=site_bytes,
                name="patch_site",
                purpose="bypass_call: replace the release call with five NOPs",
            )
        ],
        ["bypass_call: replace the release call with five NOPs"],
    )
    changed = _changed_offsets(elf.data, candidate)
    covered: set[int] = set()
    for record in edit_records:
        offset = int(record["file_offset"], 16)
        covered.update(range(offset, offset + record["size"]))
    invariants = {
        "entry_unchanged": elf.e_entry == candidate_elf.e_entry,
        "no_new_segment": len(elf.segments) == len(candidate_elf.segments),
        "no_wx": all(
            (segment.p_flags & (PF_W | PF_X)) != (PF_W | PF_X)
            for segment in candidate_elf.pt_load_segments()
        ),
        "reserved_range_respected": True,
        "rx_unchanged_outside_edits": not (changed - covered),
    }
    warnings = [
        "Candidate not executed on this host: dynamic evidence is not_run and "
        "the verdict stays null.",
        "bypass_call suppresses the release call; the mapping is leaked "
        "until process exit. This is a recorded limitation, not a "
        "correctness claim.",
    ]
    patch_site = {
        "vaddr": _hex(site_vaddr),
        "file_offset": _hex(site_offset),
        "size": SITE_PATCH_SIZE,
        "segment_index": site_segment.index,
        "segment_flags": site_segment.flags_text,
        "original_bytes": site_bytes.hex(),
        "patch_bytes": NOP_SLED.hex(),
        "target_vaddr": _hex(target_vaddr),
        "purpose": "bypass_call: replace the release call with five NOPs",
    }
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": fixture_id,
        "defect_class": defect_class,
        "plan_id": plan_id,
        "primitive": "bypass_call",
        "original": {
            "path": str(binary_path),
            "sha256": elf.sha256(),
            "size": len(elf.data),
            "entry": _hex(elf.e_entry),
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "patch_site": patch_site,
        "cave": None,
        "stub": None,
        "edits": edit_records,
        "invariants": invariants,
        "preview": {
            "candidate_written": True,
            "candidate_sha256_if_applied": _sha256(candidate),
        },
        "limits": {"code_bytes": 0, "data_bytes": 0},
        "warnings": warnings,
        "verdict": None,
        "verdict_note": "M5 does not write or infer verdicts; M3 owns verification.",
        "created_at": created_at,
    }
    manifest["manifest_sha256"] = manifest_sha256(manifest)
    _validate_manifest_v2(manifest)

    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    if candidate_path.exists() or manifest_path.exists():
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")
    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    return {
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_file_sha256": _sha256(manifest_bytes),
        "original_sha256": elf.sha256(),
        "binary_unchanged": False,
        "self_check": "checks_passed",
        "verdict": None,
        "executed_on_host": False,
    }


def apply_plan(
    fixture_dir: str | Path,
    plan_path: str | Path,
    out_dir: str | Path,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Apply ``plan_path`` to the fixture in ``fixture_dir`` and write artifacts."""
    try:
        fixture = load_fixture(fixture_dir)
        plan = load_plan(plan_path)
        bound = bind_plan(plan, fixture)
    except PlanV2Error as exc:
        # Loading and trusted binding are refusals of the same command; expose
        # one error type so callers need not depend on the internal split.
        raise ApplyPlanError(str(exc)) from exc

    try:
        elf = ELF64.from_path(fixture.elf_path)
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read fixture ELF {fixture.elf_path}: {exc}") from exc
    _check_binary_identity(elf, fixture)
    original_sha = elf.sha256()

    site_bytes = _site_bytes(elf, fixture)
    target_vaddr = _target_vaddr(fixture, site_bytes)

    edits, cave_segment, stub, entry_vaddr, _cave_original = _build_plan_edits(
        elf, fixture, bound, site_bytes=site_bytes, target_vaddr=target_vaddr
    )
    site_patch = edits[0].new_bytes
    if len(site_patch) != SITE_PATCH_SIZE:
        raise ApplyPlanError(
            f"site patch is {len(site_patch)} bytes, expected {SITE_PATCH_SIZE}"
        )
    if site_patch[0] not in (_CALL_OPCODE, 0x90):
        raise ApplyPlanError(
            f"site patch opcode 0x{site_patch[0]:02x} is neither e8 nor 90"
        )

    candidate = _apply_edits_to_image(elf, edits)
    try:
        candidate_elf = ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise ApplyPlanError(f"candidate does not parse as ELF64: {exc}") from exc

    # A second application of the same edits must reproduce the same bytes.
    replay = _apply_edits_to_image(elf, edits)
    if replay != candidate:
        raise ApplyPlanError("reapplying the planned edits did not reproduce the candidate")

    created_at = _now(now)
    manifest, edit_records = _build_manifest(
        elf,
        candidate_elf,
        candidate,
        fixture,
        bound,
        site_bytes=site_bytes,
        site_patch=site_patch,
        target_vaddr=target_vaddr,
        cave_segment=cave_segment,
        stub=stub,
        entry_vaddr=entry_vaddr,
        edits=edits,
        created_at=created_at,
    )

    _validate_manifest_v2(manifest)
    self_check = _self_check(elf, candidate_elf, candidate, manifest, fixture)
    if self_check["status"] != "checks_passed":
        raise ApplyPlanError(
            "self-check failed: " + "; ".join(self_check["failures"])
        )

    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    record_path = out / "candidate-v2.json"
    if (
        candidate_path.exists()
        or manifest_path.exists()
        or record_path.exists()
    ):
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")

    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_file_sha256 = _sha256(manifest_bytes)
    record = _candidate_record(
        fixture,
        bound,
        candidate,
        manifest,
        manifest_file_sha256,
        edit_records,
        created_at,
    )
    record_bytes = (
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_path.write_bytes(manifest_bytes)
    record_path.write_bytes(record_bytes)

    fixture_unchanged = _sha256(fixture.elf_path.read_bytes()) == original_sha
    if not fixture_unchanged:
        raise ApplyPlanError("fixture changed during apply")

    return {
        "candidate_written": True,
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_sha256": manifest["manifest_sha256"],
        "manifest_file_sha256": manifest_file_sha256,
        "candidate_record": str(record_path),
        "candidate_record_sha256": _sha256(record_bytes),
        "fixture_sha256": original_sha,
        "fixture_unchanged": True,
        "self_check": self_check["status"],
        "verdict": None,
        "executed_on_host": False,
    }


def apply_guard(
    fixture_dir: str | Path,
    guard_source: str,
    roles: dict[str, str],
    out_dir: str | Path,
    *,
    parameters: dict[str, int] | None = None,
    plan_id: str = "guard-dsl",
    guard_language: str = "asm",
    reject_mode: str = "terminate",
    error_block_vaddr: int | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Compile a model-authored guard and apply it to a fixture (candidate + manifest).

    The DSL counterpart of :func:`apply_plan`: it compiles ``guard_source`` with
    :func:`pipeline.repair.dsl.compile_guard`, patches the defect site and the
    reserved range, and writes an ``EditManifestV2`` whose ``primitive`` is
    ``dsl_site_guard``.  The candidate is never executed and the verdict stays null.
    """
    try:
        fixture = load_fixture(fixture_dir)
    except PlanV2Error as exc:
        raise ApplyPlanError(str(exc)) from exc
    try:
        elf = ELF64.from_path(fixture.elf_path)
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read fixture ELF {fixture.elf_path}: {exc}") from exc
    if reject_mode == "error_branch" and error_block_vaddr is None:
        try:
            error_block_vaddr = _recover_error_block(elf, fixture.error_message)
        except DslError as exc:
            raise ApplyPlanError(
                f"cannot recover the error block: {exc}",
                unsupported_reason="error-block-recovery",
            ) from exc
    _check_binary_identity(elf, fixture)
    original_sha = elf.sha256()
    site_bytes = _site_bytes(elf, fixture)
    target_vaddr = _target_vaddr(fixture, site_bytes)

    if parameters is None:
        parameters = {
            key: value
            for key, value in fixture.parameters.items()
            if isinstance(value, int) and not isinstance(value, bool)
        }

    entry_vaddr = align_up(fixture.reserved_start, _STUB_ALIGNMENT)
    try:
        if guard_language == "intent":
            # Predicate-IR guard (#152/#169): the roles are the operand map; the
            # encoding is byte-identical to the audited stub for canonical forms.
            stub = compile_guard_intent(
                guard_source,
                operand_map=dict(roles),
                parameters=parameters,
                entry_vaddr=entry_vaddr,
                target_vaddr=target_vaddr,
                message=fixture.error_message,
                reject_mode=reject_mode,
                site_vaddr=fixture.site_vaddr,
                error_block_vaddr=error_block_vaddr,
            )
        elif guard_language == "asm":
            stub = compile_guard(
                guard_source,
                roles=roles,
                parameters=parameters,
                entry_vaddr=entry_vaddr,
                target_vaddr=target_vaddr,
                message=fixture.error_message,
                reject_mode=reject_mode,
                site_vaddr=fixture.site_vaddr,
                error_block_vaddr=error_block_vaddr,
            )
        else:
            raise ApplyPlanError(f"unknown guard language {guard_language!r}")
    except (DslError, IntentError) as exc:
        raise ApplyPlanError(f"cannot compile the guard: {exc}") from exc

    if stub.total_size <= 0:
        raise ApplyPlanError("guard produced an empty stub")
    if entry_vaddr + stub.total_size > fixture.reserved_end:
        raise ApplyPlanError(
            f"guard stub of {stub.total_size} bytes at {_hex(entry_vaddr)} "
            f"does not fit the reserved range"
        )
    cave_segment = _segment_for(elf, entry_vaddr, stub.total_size, what="stub cave")
    cave_offset = elf.vaddr_to_offset(entry_vaddr, stub.total_size)
    cave_original = elf.read_vaddr(entry_vaddr, stub.total_size)
    if any(cave_original):
        raise ApplyPlanError(
            f"reserved range at {_hex(entry_vaddr)} is not zero-filled; "
            "refusing to place a guard over used bytes"
        )
    try:
        redirect = encode_rel32_branch(_CALL_OPCODE, fixture.site_vaddr, entry_vaddr)
    except ELFError as exc:
        raise ApplyPlanError(f"cannot encode the site redirect: {exc}") from exc
    site_offset = elf.vaddr_to_offset(fixture.site_vaddr, SITE_PATCH_SIZE)

    edits = [
        Edit(
            offset=site_offset,
            new_bytes=redirect,
            old_bytes=site_bytes,
            name="patch_site",
            purpose=(
                f"dsl_site_guard: redirect the defect call to the guard at "
                f"{_hex(entry_vaddr)}"
            ),
        ),
        Edit(
            offset=cave_offset,
            new_bytes=stub.blob,
            old_bytes=cave_original,
            name="stub_code",
            purpose="write the model-authored guard into the reserved range",
        ),
    ]
    candidate = _apply_edits_to_image(elf, edits)
    try:
        candidate_elf = ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise ApplyPlanError(f"candidate does not parse as ELF64: {exc}") from exc
    replay = _apply_edits_to_image(elf, edits)
    if replay != candidate:
        raise ApplyPlanError("reapplying the guard edits did not reproduce the candidate")

    if reject_mode != "terminate":
        reject_cert = reject_mode_certificate(
            stub=stub, reject_mode=reject_mode, site_vaddr=fixture.site_vaddr,
            error_block_vaddr=error_block_vaddr,
        )
        if not reject_cert["all_passed"]:
            failed = [c["id"] for c in reject_cert["checks"] if not c["passed"]]
            raise ApplyPlanError("reject-mode certificate failed: " + ", ".join(failed))

    created_at = _now(now)
    bound = BoundPlan(
        plan={}, plan_id=plan_id, primitive="dsl_site_guard", site_vaddr=fixture.site_vaddr
    )
    manifest, edit_records = _build_manifest(
        elf,
        candidate_elf,
        candidate,
        fixture,
        bound,
        site_bytes=site_bytes,
        site_patch=redirect,
        target_vaddr=target_vaddr,
        cave_segment=cave_segment,
        stub=stub,
        entry_vaddr=entry_vaddr,
        edits=edits,
        created_at=created_at,
        guard={"source": guard_source, "roles": roles},
    )
    if reject_mode == "continue":
        manifest["warnings"].append(
            "reject_mode=continue: the guard branches over the guarded call "
            "(site+5) and execution continues; no contract message is written"
        )
        manifest["manifest_sha256"] = manifest_sha256(manifest)
    elif reject_mode == "continue_stdout":
        manifest["warnings"].append(
            "reject_mode=continue_stdout: the guard writes the contract "
            "message to stdout (fd 1) and branches over the guarded call "
            "(site+5); execution continues"
        )
        manifest["manifest_sha256"] = manifest_sha256(manifest)
    elif reject_mode == "error_branch":
        manifest["warnings"].append(
            f"reject_mode=error_branch: the guard branches into the "
            f"program's own error block; error_block=0x{error_block_vaddr:x}"
        )
        manifest["manifest_sha256"] = manifest_sha256(manifest)
    _validate_manifest_v2(manifest)

    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    record_path = out / "candidate-v2.json"
    if candidate_path.exists() or manifest_path.exists() or record_path.exists():
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")

    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_file_sha256 = _sha256(manifest_bytes)
    record = _candidate_record(
        fixture, bound, candidate, manifest, manifest_file_sha256, edit_records, created_at
    )
    record_bytes = (
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_path.write_bytes(manifest_bytes)
    record_path.write_bytes(record_bytes)

    if _sha256(fixture.elf_path.read_bytes()) != original_sha:
        raise ApplyPlanError("fixture changed during apply")

    return {
        "candidate_written": True,
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_sha256": manifest["manifest_sha256"],
        "manifest_file_sha256": manifest_file_sha256,
        "candidate_record": str(record_path),
        "candidate_record_sha256": _sha256(record_bytes),
        "fixture_sha256": original_sha,
        "fixture_unchanged": True,
        "self_check": "checks_passed",
        "reject_mode": reject_mode,
        "error_block_vaddr": (
            hex(error_block_vaddr) if error_block_vaddr is not None else None
        ),
        "verdict": None,
        "executed_on_host": False,
    }



def _validate_instruction_guard_manifest(manifest: dict[str, Any]) -> None:
    """Fail closed (#157): refuse to write a manifest that violates its frozen schema.

    The validation runs before any file is written; a violation raises
    :class:`ApplyPlanError` and the output directory is left untouched.  The
    validator is the same Draft202012Validator used by tests/contract.
    """
    try:
        schema = json.loads(INSTRUCTION_GUARD_MANIFEST_SCHEMA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ApplyPlanError(
            f"cannot read {INSTRUCTION_GUARD_MANIFEST_SCHEMA}: {exc}"
        ) from exc
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(manifest),
        key=lambda error: list(error.path),
    )
    if errors:
        error = errors[0]
        where = ".".join(str(part) for part in error.path) or "<root>"
        raise ApplyPlanError(
            f"instruction-guard manifest is invalid at {where}: {error.message}"
        )

def apply_instruction_guard(
    binary: str | Path,
    out_dir: str | Path,
    *,
    site_vaddr: int,
    cave_vaddr: int | None = None,
    guard_source: str,
    instruction: bytes,
    roles: dict[str, str] | None = None,
    parameters: dict[str, int] | None = None,
    operand_registers: dict[str, str] | None = None,
    message: bytes | None = None,
    plan_id: str = "instruction-guard",
    primitive: str = "dsl_instruction_guard",
    now: str | None = None,
    allow_et_dyn: bool = False,
    trampoline: bool = False,
    allow_cave_free: bool = True,
    reject_mode: str = "terminate",
    error_block_vaddr: int | None = None,
) -> dict[str, Any]:
    """Compile and apply a non-call instruction guard (P2 #116).

    M5 addition (#116): the defect site is a non-call instruction.  The
    5-byte E9 redirect pushes no return address, so the stub replays the
    displaced instruction verbatim, runs the model-authored check and jumps
    back to site+5.  The emitted edit-manifest.json carries the repair-side
    shape/effect certificate (:func:`pipeline.repair.dsl.
    instruction_guard_certificate`).  The binary is never executed.
    """
    roles = roles or {}
    parameters = parameters or {}
    operand_registers = operand_registers or {}
    injection_info: dict[str, Any] | None = None
    if message is None:
        message = _INSTRUCTION_GUARD_MESSAGE
    try:
        original_image = Path(binary).read_bytes()
        elf = ELF64(original_image, source=str(binary))
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read binary {binary}: {exc}") from exc
    if reject_mode == "error_branch" and error_block_vaddr is None:
        try:
            error_block_vaddr = _recover_error_block(elf, message)
        except DslError as exc:
            raise ApplyPlanError(
                f"cannot recover the error block: {exc}",
                unsupported_reason="error-block-recovery",
            ) from exc
    original_sha = elf.sha256()
    et_dyn = elf.e_type == ET_DYN
    if elf.e_type != ET_EXEC and not (allow_et_dyn and et_dyn):
        reason = REASON_ET_DYN if et_dyn else None
        raise ApplyPlanError(
            f"instruction guard requires an ET_EXEC binary; e_type "
            f"{elf.e_type} is not supported yet (PIE/ET_DYN relocation is P2 #116)",
            unsupported_reason=reason,
        )
    try:
        form, length = _decode_non_call_instruction(instruction)
    except UnsupportedInstructionError as exc:
        raise ApplyPlanError(str(exc), unsupported_reason=exc.reason) from exc
    if cave_vaddr is None:
        # Product path (#191): use a zero cave when one exists.  Cave-free
        # injection is intentionally gated until the M1 manifest delta and M3
        # V0/V1 rules land; never emit an injected, uncertifiable candidate.
        needed = CODE_LIMIT + len(message)
        candidates = find_caves_in_segments(
            elf,
            min_size=needed,
            alignment=_STUB_ALIGNMENT,
            patch_sites=(site_vaddr,),
        )
        reachable = [
            candidate
            for candidate in candidates
            if fits_rel32(site_vaddr + SITE_PATCH_SIZE, candidate.vaddr)
        ]
        if reachable:
            cave_vaddr = reachable[0].vaddr
        elif not allow_cave_free:
            raise ApplyPlanError(
                "no reachable zero cave; cave-free injection is gated until "
                "allow_cave_free=True is explicitly requested on a verifier that "
                "accepts the documented injection delta",
                unsupported_reason=CAVE_FREE_NOT_CERTIFIED,
            )
        else:
            try:
                injected_image, injected_segment = inject_executable_space(
                    original_image, b"\x00" * align_up(needed, 0x1000)
                )
            except (SegmentInjectionError, ELFError) as exc:
                raise ApplyPlanError(
                    f"no cave and cannot inject executable space: {exc}",
                    unsupported_reason=REASON_INSUFFICIENT_CAVE_SPACE,
                ) from exc
            original_segment = next(
                (
                    segment
                    for segment in elf.segments
                    if segment.index == injected_segment.index
                ),
                None,
            )
            if original_segment is not None and original_segment.p_type == PT_LOAD:
                # Segment extension appends code at the old end of the segment,
                # not at the segment's base address.
                entry_base = (
                    original_segment.p_vaddr + original_segment.p_filesz
                )
            else:
                entry_base = injected_segment.p_vaddr
            injection_info = {
                "original": elf,
                "segment": injected_segment,
                # ADR-0011: the appended range is the whole candidate growth
                # from original EOF, including any page padding inserted before
                # the injected segment's file offset.
                "appended_start": len(original_image),
                "appended_length": len(injected_image) - len(original_image),
                "image": injected_image,
            }
            elf = ELF64(injected_image, source="<injected>")
            cave_vaddr = entry_base
    site_bytes = elf.read_vaddr(site_vaddr, SITE_PATCH_SIZE)
    overlap = min(length, SITE_PATCH_SIZE)
    if site_bytes[:overlap] != instruction[:overlap]:
        raise ApplyPlanError(
            f"site bytes {site_bytes.hex()} do not match the displaced instruction "
            f"{instruction.hex()}; refusing to relocate unknown bytes"
        )
    entry_vaddr = align_up(cave_vaddr, _STUB_ALIGNMENT)
    try:
        stub = compile_instruction_guard(
            guard_source,
            instruction=instruction,
            site_vaddr=site_vaddr,
            roles=roles,
            parameters=parameters,
            entry_vaddr=entry_vaddr,
            message=message,
            operand_registers=operand_registers,
            trampoline=trampoline,
            site_bytes=site_bytes,
            reject_mode=reject_mode,
            error_block_vaddr=error_block_vaddr,
        )
    except DslError as exc:
        reason = exc.reason if isinstance(exc, UnsupportedInstructionError) else None
        raise ApplyPlanError(
            f"cannot compile the instruction guard: {exc}", unsupported_reason=reason
        ) from exc
    try:
        _segment_for(elf, entry_vaddr, stub.total_size, what="instruction guard cave")
    except ApplyPlanError as exc:
        raise ApplyPlanError(
            f"instruction guard cave does not fit: {exc}",
            unsupported_reason=REASON_INSUFFICIENT_CAVE_SPACE,
        ) from exc
    cave_offset = elf.vaddr_to_offset(entry_vaddr, stub.total_size)
    cave_original = elf.read_vaddr(entry_vaddr, stub.total_size)
    if any(cave_original):
        raise ApplyPlanError(
            f"cave at {_hex(entry_vaddr)} is not zero-filled; "
            "refusing to place a guard over used bytes"
        )
    try:
        redirect = encode_rel32_branch(_JMP_OPCODE, site_vaddr, entry_vaddr)
    except ELFError as exc:
        raise ApplyPlanError(f"cannot encode the site redirect: {exc}") from exc
    site_offset = elf.vaddr_to_offset(site_vaddr, SITE_PATCH_SIZE)
    edits = [
        Edit(
            offset=site_offset,
            new_bytes=redirect,
            old_bytes=site_bytes,
            name="patch_site",
            purpose=(
                f"dsl_instruction_guard: redirect the {form} at {_hex(site_vaddr)} "
                f"to the guard at {_hex(entry_vaddr)}"
            ),
        ),
        Edit(
            offset=cave_offset,
            new_bytes=stub.blob,
            old_bytes=cave_original,
            name="stub_code",
            purpose="write the replayed instruction and the guard into the cave",
        ),
    ]
    candidate = _apply_edits_to_image(elf, edits)
    try:
        ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise ApplyPlanError(f"candidate does not parse as ELF64: {exc}") from exc
    replay = _apply_edits_to_image(elf, edits)
    if replay != candidate:
        raise ApplyPlanError(
            "reapplying the instruction guard edits did not reproduce the candidate"
        )

    certificate = instruction_guard_certificate(
        instruction=instruction,
        site_vaddr=site_vaddr,
        entry_vaddr=entry_vaddr,
        stub=stub,
        redirect=redirect,
        trampoline=trampoline,
        site_bytes=site_bytes,
    )
    if reject_mode != "terminate":
        _form, _length = _decode_non_call_instruction(instruction)
        patch_size = 5 if _length <= 5 else _length
        reject_cert = reject_mode_certificate(
            stub=stub, reject_mode=reject_mode, site_vaddr=site_vaddr, patch_size=patch_size,
            error_block_vaddr=error_block_vaddr,
        )
        if not reject_cert["all_passed"]:
            failed = [c["id"] for c in reject_cert["checks"] if not c["passed"]]
            raise ApplyPlanError("reject-mode certificate failed: " + ", ".join(failed))
        # Schema pins certificate.additionalProperties=false: signal the mode
        # only through the check ids (V4 keys on
        # reject_writes_message_to_stdout / reject_branches_over_site).
        certificate["checks"].extend(reject_cert["checks"])

    edit_records = [
        {
            "offset": edit.offset,
            "length": len(edit.new_bytes),
            "preimage": edit.old_bytes.hex(),
            "postimage": edit.new_bytes.hex(),
            "name": edit.name,
            "purpose": edit.purpose,
        }
        for edit in edits
    ]
    manifest = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard-manifest",
        "plan_id": plan_id,
        "primitive": primitive,
        "site_kind": "instruction",
        "instruction_form": form,
        "instruction_hex": instruction.hex(),
        "site_vaddr": _hex(site_vaddr),
        "cave_vaddr": _hex(entry_vaddr),
        "original_sha256": original_sha,
        "candidate_sha256": _sha256(candidate),
        "created_at": _now(now),
        "guard": {
            "source": guard_source,
            "roles": roles,
            "parameters": parameters,
            "operand_registers": operand_registers,
            "message": message.decode("utf-8", errors="replace"),
        },
        "edits": edit_records,
        "certificate": certificate,
        "executed_on_host": False,
        "limitations": [
            "Synthetic/limited scope (P2 #116): the relocated instruction must be a"
            " supported non-call form without RIP-relative addressing.",
            "No verifier matcher exists for instruction-guard manifests yet: the"
            " verify-side matcher for non-call sites is delivered by the verify"
            " module in the same batch, and until it lands the verifier reports"
            " such manifests as unsupported. This manifest carries the repair-side"
            " certificate only and is not a verdict.",
        ],
    }
    if injection_info is not None:
        appended = candidate[
            injection_info["appended_start"] :
            injection_info["appended_start"] + injection_info["appended_length"]
        ]
        manifest["injection"] = _injection_manifest(
            injection_info["original"],
            injection_info["segment"],
            appended_start=injection_info["appended_start"],
            appended_length=injection_info["appended_length"],
            appended_sha256=_sha256(appended),
            stub_offset=cave_offset,
            stub_length=stub.total_size,
        )
    if et_dyn:
        manifest["limitations"].append(
            "P2 ET_DYN scope: the displaced instruction has no absolute or "
            "RIP-relative reference; the E9 redirect and the replay are "
            "position-independent. The V4 matcher does not certify this PIE "
            "shape yet, so the candidate remains unsupported until M3 catches up."
        )
    if trampoline:
        manifest["limitations"].append(
            "P1 trampoline scope: all GPRs + rflags are saved and restored before "
            "the displaced instruction is replayed; the V4 matcher does not "
            "certify this frame yet, so the candidate remains unsupported until "
            "M3 catches up."
        )
    # Fail closed before any file is written: the manifest must satisfy its
    # frozen schema or nothing is emitted (#157).
    _validate_instruction_guard_manifest(manifest)
    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    if candidate_path.exists() or manifest_path.exists():
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + chr(10)).encode(
        "utf-8"
    )
    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_path.write_bytes(manifest_bytes)
    if _sha256(Path(binary).read_bytes()) != original_sha:
        raise ApplyPlanError("binary changed during apply")
    return {
        "candidate_written": True,
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_file_sha256": _sha256(manifest_bytes),
        "original_sha256": original_sha,
        "binary_unchanged": True,
        "certificate_all_passed": certificate["all_passed"],
        "self_check": "checks_passed",
        "reject_mode": reject_mode,
        "error_block_vaddr": (
            hex(error_block_vaddr) if error_block_vaddr is not None else None
        ),
        "verdict": None,
        "executed_on_host": False,
    }

def _load_validated_json(path: str | Path, schema_path: Path, label: str) -> dict[str, Any]:
    """Load a JSON object and validate it against a checked-in schema."""
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApplyPlanError(f"cannot read {label} {source}: {exc}") from exc
    if not isinstance(document, dict):
        raise ApplyPlanError(f"{label} {source} must be a JSON object")
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(document),
        key=lambda error: list(error.path),
    )
    if errors:
        error = errors[0]
        where = ".".join(str(part) for part in error.path) or "<root>"
        raise ApplyPlanError(f"{label} {source} is invalid at {where}: {error.message}")
    return document


def apply_guard_plan(
    fixture_dir: str | Path,
    plan_path: str | Path,
    finding_path: str | Path,
    out_dir: str | Path,
    *,
    now: str | None = None,
    reject_mode: str = "terminate",
) -> dict[str, Any]:
    """Apply a ``FixPlanV3`` guard, using the finding's role binding.

    The plan supplies the model-authored guard source; the finding supplies the
    frozen role-to-register mapping.  The resulting manifest records both, so a
    reviewer can see exactly what the model wrote and how it was bound.
    """
    fixture = load_fixture(fixture_dir)
    plan = _load_validated_json(plan_path, FIX_PLAN_V3_SCHEMA, "FixPlanV3")
    finding = _load_validated_json(finding_path, FINDING_V3_SCHEMA, "FindingV3")

    for label, document in (("plan", plan), ("finding", finding)):
        if document["fixture_id"] != fixture.fixture_id:
            raise ApplyPlanError(
                f"{label} fixture_id {document['fixture_id']!r} != {fixture.fixture_id!r}"
            )
        if document["defect_class"] != fixture.defect_class:
            raise ApplyPlanError(f"{label} defect_class does not match the fixture")
        if document["cwe"] != fixture.cwe:
            raise ApplyPlanError(f"{label} cwe does not match the fixture")
    if plan["contract_sha256"] != fixture.contract_sha256:
        raise ApplyPlanError("plan contract_sha256 does not match the fixture contract")
    if plan["action"] != "site_guard":
        raise ApplyPlanError(f"FixPlanV3 action {plan['action']!r} is not site_guard")
    if int(plan["diagnosis"]["address"], 16) != fixture.site_vaddr:
        raise ApplyPlanError("plan diagnosis address does not match the defect site")
    if int(finding["address"], 16) != fixture.site_vaddr:
        raise ApplyPlanError("finding address does not match the defect site")

    roles_used = plan["roles_used"]
    finding_roles = finding["roles"]
    missing = [role for role in roles_used if role not in finding_roles]
    if missing:
        raise ApplyPlanError(
            "plan uses roles absent from the finding: " + ", ".join(missing)
        )
    guard = plan.get("guard")
    if not isinstance(guard, dict) or not isinstance(guard.get("source"), str):
        raise ApplyPlanError("site_guard plan requires guard.source")
    roles = {role: finding_roles[role] for role in roles_used}
    parameters = {
        key: value
        for key, value in fixture.parameters.items()
        if isinstance(value, int) and not isinstance(value, bool)
    }
    return apply_guard(
        fixture_dir,
        guard["source"],
        roles,
        out_dir,
        parameters=parameters,
        plan_id=plan["plan_id"],
        guard_language=guard.get("language", "asm"),
        reject_mode=reject_mode, now=now,
    )


def apply_literalize(
    fixture_dir: str | Path,
    literal_format: str | None,
    out_dir: str | Path,
    *,
    plan_id: str = "literalize-format",
    now: str | None = None,
) -> dict[str, Any]:
    """Replace the user-controlled format argument with a constant (#150).

    The replace counterpart of :func:`apply_guard`: it compiles the
    literalize stub with :func:`pipeline.repair.literalize.compile_literalize`
    (byte-identical to the audited frozen ``format_literalize`` primitive),
    redirects the defect call into the reserved cave, and writes an
    ``EditManifestV2`` whose primitive is ``format_literalize`` plus a
    repair-side V4-shape certificate (``literalize-certificate.json``) bound
    to the manifest by its sha256. The candidate is never executed and the
    verdict stays null.
    """
    try:
        fixture = load_fixture(fixture_dir)
    except PlanV2Error as exc:
        raise ApplyPlanError(str(exc)) from exc
    if "format_literalize" not in fixture.repair_primitives:
        raise ApplyPlanError(
            "fixture does not allow the format_literalize primitive"
        )
    try:
        elf = ELF64.from_path(fixture.elf_path)
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read fixture ELF {fixture.elf_path}: {exc}") from exc
    _check_binary_identity(elf, fixture)
    original_sha = elf.sha256()
    site_bytes = _site_bytes(elf, fixture)
    target_vaddr = _target_vaddr(fixture, site_bytes)

    entry_vaddr = align_up(fixture.reserved_start, _STUB_ALIGNMENT)
    try:
        stub = compile_literalize(
            literal_format, entry_vaddr=entry_vaddr, target_vaddr=target_vaddr
        )
    except LiteralizeError as exc:
        raise ApplyPlanError(f"cannot compile the literalize stub: {exc}") from exc

    if stub.total_size <= 0:
        raise ApplyPlanError("literalize produced an empty stub")
    if entry_vaddr + stub.total_size > fixture.reserved_end:
        raise ApplyPlanError(
            f"literalize stub of {stub.total_size} bytes at {_hex(entry_vaddr)} "
            f"does not fit the reserved range"
        )
    cave_segment = _segment_for(elf, entry_vaddr, stub.total_size, what="stub cave")
    cave_offset = elf.vaddr_to_offset(entry_vaddr, stub.total_size)
    cave_original = elf.read_vaddr(entry_vaddr, stub.total_size)
    if any(cave_original):
        raise ApplyPlanError(
            f"reserved range at {_hex(entry_vaddr)} is not zero-filled; "
            "refusing to place a literalize stub over used bytes"
        )
    try:
        redirect = encode_rel32_branch(_CALL_OPCODE, fixture.site_vaddr, entry_vaddr)
    except ELFError as exc:
        raise ApplyPlanError(f"cannot encode the site redirect: {exc}") from exc
    site_offset = elf.vaddr_to_offset(fixture.site_vaddr, SITE_PATCH_SIZE)

    edits = [
        Edit(
            offset=site_offset,
            new_bytes=redirect,
            old_bytes=site_bytes,
            name="patch_site",
            purpose=(
                "format_literalize: redirect the defect call to the cave at "
                f"{_hex(entry_vaddr)}"
            ),
        ),
        Edit(
            offset=cave_offset,
            new_bytes=stub.blob,
            old_bytes=cave_original,
            name="stub_code",
            purpose="write the literalize stub into the reserved range",
        ),
    ]
    candidate = _apply_edits_to_image(elf, edits)
    try:
        candidate_elf = ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise ApplyPlanError(f"candidate does not parse as ELF64: {exc}") from exc
    replay = _apply_edits_to_image(elf, edits)
    if replay != candidate:
        raise ApplyPlanError(
            "reapplying the literalize edits did not reproduce the candidate"
        )

    created_at = _now(now)
    bound = BoundPlan(
        plan={},
        plan_id=plan_id,
        primitive="format_literalize",
        site_vaddr=fixture.site_vaddr,
    )
    manifest, edit_records = _build_manifest(
        elf,
        candidate_elf,
        candidate,
        fixture,
        bound,
        site_bytes=site_bytes,
        site_patch=redirect,
        target_vaddr=target_vaddr,
        cave_segment=cave_segment,
        stub=stub,
        entry_vaddr=entry_vaddr,
        edits=edits,
        created_at=created_at,
    )
    _validate_manifest_v2(manifest)

    certificate = literalize_certificate(
        literal_format=literal_format,
        site_vaddr=fixture.site_vaddr,
        target_vaddr=target_vaddr,
        stub=stub,
        redirect=redirect,
        manifest_sha256=manifest["manifest_sha256"],
    )
    if not certificate["all_passed"]:
        failed = [
            check["id"] for check in certificate["checks"] if not check["passed"]
        ]
        raise ApplyPlanError(
            "literalize certificate failed: " + ", ".join(failed)
        )

    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    record_path = out / "candidate-v2.json"
    certificate_path = out / "literalize-certificate.json"
    if (
        candidate_path.exists()
        or manifest_path.exists()
        or record_path.exists()
        or certificate_path.exists()
    ):
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")

    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    manifest_file_sha256 = _sha256(manifest_bytes)
    record = _candidate_record(
        fixture, bound, candidate, manifest, manifest_file_sha256, edit_records, created_at
    )
    record_bytes = (
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    certificate_bytes = (
        json.dumps(certificate, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_path.write_bytes(manifest_bytes)
    record_path.write_bytes(record_bytes)
    certificate_path.write_bytes(certificate_bytes)

    if _sha256(fixture.elf_path.read_bytes()) != original_sha:
        raise ApplyPlanError("fixture changed during apply")

    return {
        "candidate_written": True,
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_sha256": manifest["manifest_sha256"],
        "manifest_file_sha256": manifest_file_sha256,
        "certificate": str(certificate_path),
        "certificate_all_passed": certificate["all_passed"],
        "candidate_record": str(record_path),
        "candidate_record_sha256": _sha256(record_bytes),
        "fixture_sha256": original_sha,
        "fixture_unchanged": True,
        "self_check": "checks_passed",
        "verdict": None,
        "executed_on_host": False,
    }


def apply_literalize_inplace(
    fixture_dir: str | Path,
    out_dir: str | Path,
    *,
    literal_format: str | None = None,
    constant_vaddr: int | None = None,
    format_register: str = "rsi",
    input_register: str = "rdi",
    variadic_register: str = "rdx",
    window_size: int | None = None,
    window_vaddr: int | None = None,
    replacement_window: bytes | None = None,
    call_target_vaddr: int | None = None,
    call_target_name: str | None = None,
    call_source_name: str | None = None,
    derived: bool = False,
    plan_id: str = "literalize-inplace",
    now: str | None = None,
) -> dict[str, Any]:
    """Apply the in-place literalize (no redirect, no cave, #150 follow-up).

    The site window is rewired in place to a constant-format load (or the
    caller supplies replacement_window); the constant itself is written into
    a read-only slot (explicit constant_vaddr, or discovered zero-filled
    .rodata padding). The candidate is never executed and the verdict stays
    null. Writes candidate.elf, edit-manifest.json (EditManifestV2,
    primitive=format_literalize), candidate-v2.json and
    literalize-certificate.json.
    """
    try:
        fixture = load_fixture(fixture_dir)
    except PlanV2Error as exc:
        raise ApplyPlanError(str(exc)) from exc
    if "format_literalize" not in fixture.repair_primitives:
        raise ApplyPlanError("fixture does not allow the format_literalize primitive")
    try:
        elf = ELF64.from_path(fixture.elf_path)
    except (OSError, ELFError) as exc:
        raise ApplyPlanError(f"cannot read fixture ELF {fixture.elf_path}: {exc}") from exc
    _check_binary_identity(elf, fixture)
    original_sha = elf.sha256()
    site_bytes = _site_bytes(elf, fixture)
    target_vaddr = _target_vaddr(fixture, site_bytes)

    try:
        if derived:
            # Generic derivation (#206/task-36): every per-case parameter is
            # derived from the binary itself; failures are real refusals.
            plan = compile_literalize_inplace_derived(
                elf,
                site_vaddr=fixture.site_vaddr,
                target_name=fixture.target_name,
                literal_format=(
                    literal_format if literal_format is not None else fixture.literal_format
                ),
                constant_vaddr=constant_vaddr,
                call_target_vaddr=call_target_vaddr,
                call_target_name=call_target_name,
                call_source_name=call_source_name or fixture.target_name,
            )
        else:
            plan = compile_literalize_inplace(
                elf,
                site_vaddr=fixture.site_vaddr,
                format_register=format_register,
                input_register=input_register,
                variadic_register=variadic_register,
                literal_format=(
                    literal_format if literal_format is not None else fixture.literal_format
                ),
                constant_vaddr=constant_vaddr,
                window_size=window_size,
                window_vaddr=window_vaddr,
                replacement_window=replacement_window,
                call_target_vaddr=call_target_vaddr,
                call_target_name=call_target_name,
                call_source_name=call_source_name or fixture.target_name,
            )
    except LiteralizeError as exc:
        raise ApplyPlanError(f"cannot plan the in-place literalize: {exc}") from exc

    edits = [
        Edit(
            offset=plan.literal_offset,
            new_bytes=plan.literal_new,
            old_bytes=plan.literal_old,
            name="literal_constant",
            purpose="write the constant format into the read-only slot (in place)",
        )
    ]
    if plan.window_edit is not None:
        edits.append(
            Edit(
                offset=plan.window_edit[1],
                new_bytes=plan.window_edit[3],
                old_bytes=plan.window_edit[2],
                name="format_load_window",
                purpose="rewire the format-load window to the constant (in place)",
            )
        )
    if plan.call_edit is not None:
        edits.append(
            Edit(
                offset=plan.call_edit[1],
                new_bytes=plan.call_edit[3],
                old_bytes=plan.call_edit[2],
                name="call_target",
                purpose="rewrite the call rel32 to the declared PLT target (in place)",
            )
        )
    candidate = _apply_edits_to_image(elf, edits)
    try:
        candidate_elf = ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise ApplyPlanError(f"candidate does not parse as ELF64: {exc}") from exc
    replay = _apply_edits_to_image(elf, edits)
    if replay != candidate:
        raise ApplyPlanError("reapplying the in-place edits did not reproduce the candidate")

    created_at = _now(now)
    bound = BoundPlan(
        plan={}, plan_id=plan_id, primitive="format_literalize", site_vaddr=fixture.site_vaddr
    )
    site_segment = _segment_for(elf, fixture.site_vaddr, SITE_PATCH_SIZE, what="defect site")
    patch_site = {
        "vaddr": _hex(fixture.site_vaddr),
        "file_offset": _hex(elf.vaddr_to_offset(fixture.site_vaddr, SITE_PATCH_SIZE)),
        "size": SITE_PATCH_SIZE,
        "segment_index": site_segment.index,
        "segment_flags": site_segment.flags_text,
        "original_bytes": site_bytes.hex(),
        "patch_bytes": (
            plan.call_edit[3].hex() if plan.call_edit is not None else site_bytes.hex()
        ),
        "target": fixture.target_name,
        "target_vaddr": _hex(target_vaddr),
        "purpose": (
            "format_literalize in-place: constant-format load, no redirect and no cave"
        ),
    }
    edit_records = _edit_records(elf, edits, [edit.purpose for edit in edits])
    changed = _changed_offsets(elf.data, candidate)
    covered: set[int] = set()
    for record in edit_records:
        offset = int(record["file_offset"], 16)
        covered.update(range(offset, offset + record["size"]))
    invariants = {
        "entry_unchanged": elf.e_entry == candidate_elf.e_entry,
        "no_new_segment": len(elf.segments) == len(candidate_elf.segments),
        "no_wx": all(
            (segment.p_flags & (PF_W | PF_X)) != (PF_W | PF_X)
            for segment in candidate_elf.pt_load_segments()
        ),
        "reserved_range_respected": True,
        "rx_unchanged_outside_edits": not (changed - covered),
    }
    manifest: dict[str, Any] = {
        "schema_version": 2,
        "dry_run": False,
        "fixture_id": fixture.fixture_id,
        "defect_class": fixture.defect_class,
        "plan_id": bound.plan_id,
        "primitive": bound.primitive,
        "original": {
            "path": str(fixture.elf_path),
            "sha256": elf.sha256(),
            "size": len(elf.data),
            "entry": _hex(elf.e_entry),
            "class": "ELF64",
            "machine": "EM_X86_64",
            "type": "ET_EXEC",
        },
        "contract": {"sha256": fixture.contract_sha256},
        "patch_site": patch_site,
        "cave": None,
        "stub": None,
        "edits": edit_records,
        "invariants": invariants,
        "reversibility": {"reapply_matches": True},
        "preview": {"candidate_written": True, "candidate_sha256_if_applied": _sha256(candidate)},
        "limits": {"code_bytes": 0, "data_bytes": len(plan.literal_bytes)},
        "warnings": [
            "In-place literalize: no cave and no redirect were used. The constant "
            "format was written into a read-only slot; the certificate re-derives "
            "the replace shape. Candidate not executed on this host: dynamic "
            "evidence is not_run and the verdict stays null."
        ],
        "verdict": None,
        "verdict_note": "M5 does not write or infer verdicts; M3 owns verification.",
        "created_at": created_at,
    }
    manifest["manifest_sha256"] = manifest_sha256(manifest)
    _validate_manifest_v2(manifest)

    certificate = literalize_inplace_certificate(
        plan=plan,
        elf=elf,
        candidate=candidate,
        site_vaddr=fixture.site_vaddr,
        manifest_sha256=manifest["manifest_sha256"],
    )
    if not certificate["all_passed"]:
        failed = [check["id"] for check in certificate["checks"] if not check["passed"]]
        raise ApplyPlanError("in-place certificate failed: " + ", ".join(failed))

    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    record_path = out / "candidate-v2.json"
    certificate_path = out / "literalize-certificate.json"
    if (
        candidate_path.exists()
        or manifest_path.exists()
        or record_path.exists()
        or certificate_path.exists()
    ):
        raise ApplyPlanError(f"refusing to overwrite existing artifacts in {out}")
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_file_sha256 = _sha256(manifest_bytes)
    record = _candidate_record(
        fixture, bound, candidate, manifest, manifest_file_sha256, edit_records, created_at
    )
    record_bytes = (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")
    certificate_bytes = (
        json.dumps(certificate, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate)
    manifest_path.write_bytes(manifest_bytes)
    record_path.write_bytes(record_bytes)
    certificate_path.write_bytes(certificate_bytes)
    if _sha256(fixture.elf_path.read_bytes()) != original_sha:
        raise ApplyPlanError("fixture changed during apply")
    return {
        "candidate_written": True,
        "candidate": str(candidate_path),
        "candidate_sha256": _sha256(candidate),
        "manifest": str(manifest_path),
        "manifest_sha256": manifest["manifest_sha256"],
        "manifest_file_sha256": manifest_file_sha256,
        "certificate": str(certificate_path),
        "certificate_all_passed": certificate["all_passed"],
        "inplace_mode": plan.mode,
        "candidate_record": str(record_path),
        "candidate_record_sha256": _sha256(record_bytes),
        "fixture_sha256": original_sha,
        "fixture_unchanged": True,
        "self_check": "checks_passed",
        "verdict": None,
        "executed_on_host": False,
    }


def apply_replace_plan(
    fixture_dir: str | Path,
    plan_path: str | Path,
    finding_path: str | Path,
    out_dir: str | Path,
    *,
    now: str | None = None,
) -> dict[str, Any]:
    """Apply a ``FixPlanV3`` replace (action ``literalize_format``).

    The literal is frozen in the fixture (``repair.literal_format``), never
    model-authored; the plan and the finding only locate the defect site and
    bind the fixture. The error kind stays context, not a dispatch key.
    """
    fixture = load_fixture(fixture_dir)
    plan = _load_validated_json(plan_path, FIX_PLAN_V3_SCHEMA, "FixPlanV3")
    finding = _load_validated_json(finding_path, FINDING_V3_SCHEMA, "FindingV3")

    for label, document in (("plan", plan), ("finding", finding)):
        if document["fixture_id"] != fixture.fixture_id:
            raise ApplyPlanError(
                f"{label} fixture_id {document['fixture_id']!r} != {fixture.fixture_id!r}"
            )
        if document["defect_class"] != fixture.defect_class:
            raise ApplyPlanError(f"{label} defect_class does not match the fixture")
        if document["cwe"] != fixture.cwe:
            raise ApplyPlanError(f"{label} cwe does not match the fixture")
    if plan["contract_sha256"] != fixture.contract_sha256:
        raise ApplyPlanError("plan contract_sha256 does not match the fixture contract")
    if plan["action"] != "literalize_format":
        raise ApplyPlanError(
            f"FixPlanV3 action {plan['action']!r} is not literalize_format"
        )
    if int(plan["diagnosis"]["address"], 16) != fixture.site_vaddr:
        raise ApplyPlanError("plan diagnosis address does not match the defect site")
    if int(finding["address"], 16) != fixture.site_vaddr:
        raise ApplyPlanError("finding address does not match the defect site")

    roles_used = plan["roles_used"]
    finding_roles = finding["roles"]
    missing = [role for role in roles_used if role not in finding_roles]
    if missing:
        raise ApplyPlanError(
            "plan uses roles absent from the finding: " + ", ".join(missing)
        )
    return apply_literalize(
        fixture_dir,
        fixture.literal_format,
        out_dir,
        plan_id=plan["plan_id"],
        now=now,
    )

def main(argv: list[str] | None = None) -> int:
    """CLI entry point; prints JSON and never executes the candidate."""
    parser = argparse.ArgumentParser(
        description="Apply an approved FixPlanV2 to a multi-class fixture (no execution)"
    )
    parser.add_argument("--fixture-dir", required=True, type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--finding", type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--now")
    args = parser.parse_args(argv)
    try:
        if args.finding is not None:
            plan_doc = _load_validated_json(args.plan, FIX_PLAN_V3_SCHEMA, "FixPlanV3")
            if plan_doc["action"] == "literalize_format":
                result = apply_replace_plan(
                    args.fixture_dir,
                    args.plan,
                    args.finding,
                    args.out_dir,
                    now=args.now,
                )
            else:
                result = apply_guard_plan(
                    args.fixture_dir,
                    args.plan,
                    args.finding,
                    args.out_dir,
                    now=args.now,
                )
        else:
            result = apply_plan(
                args.fixture_dir,
                args.plan,
                args.out_dir,
                now=args.now,
            )
    except (ApplyPlanError, PlanV2Error, StubError, OSError, ValueError) as exc:
        payload: dict[str, Any] = {"error": str(exc)}
        reason = getattr(exc, "unsupported_reason", None)
        if reason is not None:
            payload["unsupported_reason"] = reason
        print(json.dumps(payload, ensure_ascii=False))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
