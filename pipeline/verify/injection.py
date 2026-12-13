"""V0/V1 support for one documented executable-space injection (#202).

ADR-0011 permits exactly one structural edit when the binary has no usable RX
cave: either convert one non-``PT_LOAD`` program header to an RX ``PT_LOAD`` or
extend one existing executable ``PT_LOAD``.  The manifest declares the delta;
this module re-derives every fact from the original and candidate bytes.  An
absent declaration leaves the old strict identity/structure checks unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from pipeline.verify.canonical import hex_int, sha256_hex
from pipeline.verify.elf64 import ELF64, PT_LOAD

PT_NOTE = 4


class InjectionError(ValueError):
    """The declared injection is malformed or does not match the bytes."""


@dataclass(frozen=True)
class SegmentView:
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_filesz: int
    p_memsz: int

    @classmethod
    def from_segment(cls, segment: Any) -> SegmentView:
        return cls(
            p_type=int(segment.p_type),
            p_flags=int(segment.p_flags),
            p_offset=int(segment.p_offset),
            p_vaddr=int(segment.p_vaddr),
            p_filesz=int(segment.p_filesz),
            p_memsz=int(segment.p_memsz),
        )

    @classmethod
    def from_doc(cls, doc: dict[str, Any] | None) -> SegmentView | None:
        if doc is None:
            return None
        return cls(
            p_type=-1,
            p_flags=_flags(doc["p_flags"]),
            p_offset=hex_int(doc["p_offset"], "injection.p_offset"),
            p_vaddr=hex_int(doc["p_vaddr"], "injection.p_vaddr"),
            p_filesz=int(doc["p_filesz"]),
            p_memsz=int(doc["p_memsz"]),
        )

    def same_mapping(self, other: SegmentView) -> bool:
        return (
            self.p_type == other.p_type
            and self.p_flags == other.p_flags
            and self.p_offset == other.p_offset
            and self.p_vaddr == other.p_vaddr
            and self.p_filesz == other.p_filesz
            and self.p_memsz == other.p_memsz
        )


def _flags(value: str) -> int:
    if value == "R":
        return 4
    if value == "RX":
        return 5
    raise InjectionError(f"unsupported injection flag set {value!r}")


@dataclass(frozen=True)
class InjectionDecl:
    kind: str
    phdr_index: int
    original: SegmentView | None
    injected: SegmentView
    appended_offset: int
    appended_length: int
    appended_sha256: str
    stub_offset: int
    stub_length: int

    @classmethod
    def from_manifest(cls, manifest: dict[str, Any]) -> InjectionDecl | None:
        raw = manifest.get("injection")
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise InjectionError("injection must be an object")
        kind = raw.get("kind")
        if kind not in {"new_pt_load", "extend_pt_load"}:
            raise InjectionError(f"unsupported injection kind {kind!r}")
        appended = raw["appended_range"]
        stub = raw["stub_range"]
        return cls(
            kind=kind,
            phdr_index=int(raw["phdr_index"]),
            original=SegmentView.from_doc(raw.get("original")),
            injected=SegmentView.from_doc(raw["injected"]),
            appended_offset=hex_int(appended["file_offset"], "appended.file_offset"),
            appended_length=int(appended["length"]),
            appended_sha256=str(appended["sha256"]),
            stub_offset=hex_int(stub["file_offset"], "stub.file_offset"),
            stub_length=int(stub["length"]),
        )


@dataclass(frozen=True)
class InjectionResult:
    checks: dict[str, bool]
    injected: SegmentView
    decl: InjectionDecl

    @property
    def ok(self) -> bool:
        return all(self.checks.values())


def _page_range(start: int, size: int) -> tuple[int, int]:
    page = 0x1000
    return start // page * page, ((start + size + page - 1) // page) * page


def _overlaps_original(elf: ELF64, decl: InjectionDecl) -> bool:
    start, end = _page_range(decl.injected.p_vaddr, decl.injected.p_memsz)
    for index, segment in enumerate(elf.program_headers):
        if index == decl.phdr_index:
            continue
        if segment.p_vaddr == 0 or segment.p_memsz == 0:
            continue
        other_start, other_end = _page_range(segment.p_vaddr, segment.p_memsz)
        if start < other_end and other_start < end:
            return True
    return False


def _same_except_index(original: ELF64, candidate: ELF64, index: int) -> bool:
    original_headers = original.program_headers
    candidate_headers = candidate.program_headers
    if len(original_headers) != len(candidate_headers):
        return False
    for current, (before, after) in enumerate(
        zip(original_headers, candidate_headers, strict=False)
    ):
        if current == index:
            continue
        if SegmentView.from_segment(before) != SegmentView.from_segment(after):
            return False
    return True


def validate_injection(
    original: ELF64,
    candidate: ELF64,
    manifest: dict[str, Any],
    original_bytes: bytes,
    candidate_bytes: bytes,
) -> InjectionResult | None:
    """Return None when no injection is declared; otherwise re-derive the delta."""
    decl = InjectionDecl.from_manifest(manifest)
    if decl is None:
        return None

    if not (0 <= decl.phdr_index < len(original.program_headers)):
        raise InjectionError("injection.phdr_index is outside the original PHDR table")
    if decl.original is None:
        raise InjectionError("injection.original is required")
    before = SegmentView.from_segment(original.program_headers[decl.phdr_index])
    after = SegmentView.from_segment(candidate.program_headers[decl.phdr_index])
    injected = decl.injected

    checks: dict[str, bool] = {
        "injection_declared": True,
        "injection_single_phdr_delta": _same_except_index(
            original, candidate, decl.phdr_index
        ),
        "injection_header_unchanged": (
            original.header_without_entry() == candidate.header_without_entry()
            and original.section_header_bytes() == candidate.section_header_bytes()
        ),
        "injection_rx_only": injected.p_flags == 5,
        "injection_page_aligned": (
            injected.p_offset % 0x1000 == 0 and injected.p_vaddr % 0x1000 == 0
        ),
        "injection_size_consistent": (
            injected.p_filesz == injected.p_memsz and injected.p_filesz > 0
        ),
        "injection_no_overlap": not _overlaps_original(original, decl),
        "injection_candidate_fields": after.same_mapping(
            SegmentView(
                p_type=PT_LOAD,
                p_flags=injected.p_flags,
                p_offset=injected.p_offset,
                p_vaddr=injected.p_vaddr,
                p_filesz=injected.p_filesz,
                p_memsz=injected.p_memsz,
            )
        ),
        "injection_original_fields": (
            decl.original is not None
            and (
                before.p_flags == decl.original.p_flags
                and before.p_offset == decl.original.p_offset
                and before.p_vaddr == decl.original.p_vaddr
                and before.p_filesz == decl.original.p_filesz
                and before.p_memsz == decl.original.p_memsz
            )
        ),
    }
    if decl.kind == "new_pt_load":
        checks["injection_new_load"] = (
            before.p_type == PT_NOTE and after.p_type == PT_LOAD
        )
        checks["injection_load_count"] = (
            len(candidate.load_segments()) == len(original.load_segments()) + 1
        )
    else:
        checks["injection_extension_only"] = (
            before.p_type == PT_LOAD
            and after.p_type == PT_LOAD
            and before.p_flags == 5
            and after.p_flags == 5
            and after.p_offset == before.p_offset
            and after.p_vaddr == before.p_vaddr
            and after.p_filesz > before.p_filesz
            and after.p_memsz > before.p_memsz
        )
        checks["injection_load_count"] = (
            len(candidate.load_segments()) == len(original.load_segments())
        )

    start = decl.appended_offset
    end = start + decl.appended_length
    growth = len(candidate_bytes) - len(original_bytes)
    checks["injection_appended_at_eof"] = start == len(original_bytes)
    checks["injection_appended_length_matches"] = (
        decl.appended_length == growth and growth > 0
    )
    checks["injection_appended_end_at_candidate_eof"] = end == len(candidate_bytes)
    checks["injection_segment_covers_appended"] = (
        injected.p_offset <= end
        and injected.p_offset + injected.p_filesz == end
    )
    if decl.kind == "new_pt_load":
        checks["injection_segment_offset"] = injected.p_offset >= start
    else:
        checks["injection_segment_offset"] = (
            injected.p_offset == before.p_offset
            and start == before.p_offset + before.p_filesz
            and injected.p_filesz
            == before.p_filesz + decl.appended_length
            and injected.p_memsz
            == before.p_memsz + decl.appended_length
        )
    checks["injection_stub_inside_segment"] = (
        injected.p_offset <= decl.stub_offset
        and decl.stub_offset + decl.stub_length
        <= injected.p_offset + injected.p_filesz
    )
    appended = candidate_bytes[start:end]
    checks["injection_appended_hash"] = (
        len(appended) == decl.appended_length
        and sha256_hex(appended) == decl.appended_sha256
    )
    checks["injection_stub_inside_appended"] = (
        start <= decl.stub_offset
        and decl.stub_offset + decl.stub_length <= end
    )
    outside = bytearray(appended)
    if checks["injection_stub_inside_appended"]:
        rel_start = decl.stub_offset - start
        outside[rel_start:rel_start + decl.stub_length] = b"\x00" * decl.stub_length
    checks["injection_appended_zero_outside_stub"] = all(byte == 0 for byte in outside)
    return InjectionResult(checks=checks, injected=injected, decl=decl)
