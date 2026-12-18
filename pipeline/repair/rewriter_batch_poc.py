"""P1-3 follow-up: batch E9 trampoline rewrite for multiple 5-byte call sites.

Chains the single-site PoC over a bounded list of disjoint 5-byte E8 call
sites so each site gets its own appended RX trampoline, while binding the final
candidate to the original source and recording per-step source/candidate hashes
and every edit. It remains research-only: no execution, no behavioural proof,
no independent verification and no verified verdict.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pipeline.repair.elf64 import ELF64, PF_W, PF_X, ELFError
from pipeline.repair.rewriter_backend_poc import (
    REWRITE_BACKEND_ID,
    RewriterBackendError,
    rewrite_call_site_with_trampoline,
)

BATCH_SCHEMA_VERSION = "TrampolineRewriteBatchV1"
MAX_BATCH_SITES = 8


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_sites(sites: Any) -> list[dict[str, Any]]:
    if not isinstance(sites, list) or not sites:
        raise RewriterBackendError("invalid_sites", "sites must be a non-empty list")
    if len(sites) > MAX_BATCH_SITES:
        raise RewriterBackendError(
            "too_many_sites", f"{len(sites)} sites exceed max {MAX_BATCH_SITES}"
        )
    out: list[dict[str, Any]] = []
    seen: set[int] = set()
    for index, raw in enumerate(sites):
        if not isinstance(raw, dict) or not (
            set(raw) == {"site_vaddr"} or set(raw) == {"site_vaddr", "expected_site_bytes"}
        ):
            raise RewriterBackendError("invalid_sites", f"site #{index} shape mismatch")
        site_vaddr = raw.get("site_vaddr")
        if not isinstance(site_vaddr, int) or isinstance(site_vaddr, bool) or site_vaddr <= 0:
            raise RewriterBackendError("invalid_sites", f"site #{index}: site_vaddr invalid")
        if site_vaddr in seen:
            raise RewriterBackendError("duplicate_site", hex(site_vaddr))
        seen.add(site_vaddr)
        expected = raw.get("expected_site_bytes")
        if expected is not None and not isinstance(expected, bytes):
            raise RewriterBackendError("invalid_sites", f"site #{index}: expected_site_bytes")
        out.append({"site_vaddr": site_vaddr, "expected_site_bytes": expected})
    return out


def rewrite_call_sites_with_trampolines(
    image: bytes, sites: list[dict[str, Any]]
) -> dict[str, Any]:
    """Rewrite up to MAX_BATCH_SITES 5-byte call sites via E9 trampolines."""

    if not isinstance(image, (bytes, bytearray, memoryview)):
        raise RewriterBackendError("invalid_elf", "image must be bytes-like")
    original = bytes(image)
    parsed = _parse_sites(sites)
    try:
        original_elf = ELF64(original, source="<original>")
    except (ELFError, TypeError, ValueError) as exc:
        raise RewriterBackendError("invalid_elf", str(exc)) from exc

    current = original
    site_records: list[dict[str, Any]] = []
    trampoline_records: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    edits: list[dict[str, Any]] = []
    steps: list[dict[str, str]] = []
    for spec in parsed:
        step = rewrite_call_site_with_trampoline(
            current,
            site_vaddr=spec["site_vaddr"],
            expected_site_bytes=spec["expected_site_bytes"],
        )
        record = step["record"]
        steps.append(
            {
                "source_sha256": record["source"]["sha256"],
                "candidate_sha256": record["candidate"]["sha256"],
            }
        )
        site_records.append(record["site"])
        trampoline_records.append(record["trampoline"])
        segments.append(record["injected_segment"])
        edits.extend(record["edits"])
        current = step["candidate_bytes"]

    try:
        final_elf = ELF64(current, source="<candidate>")
    except ELFError as exc:
        raise RewriterBackendError("candidate_invalid", str(exc)) from exc
    if final_elf.e_entry != original_elf.e_entry:
        raise RewriterBackendError("entry_changed", "entry changed across batch")
    for site in site_records:
        offset = int(site["file_offset"])
        if current[offset : offset + 5] != bytes.fromhex(site["redirect_bytes"]):
            raise RewriterBackendError("batch_verify_failed", f"site {site['vaddr']}")
    for trampoline in trampoline_records:
        offset = int(trampoline["file_offset"])
        if current[offset : offset + 10] != bytes.fromhex(trampoline["bytes"]):
            raise RewriterBackendError("batch_verify_failed", f"trampoline {trampoline['vaddr']}")
    for segment in segments:
        flags = segment["flags"]
        if "X" not in flags or "W" in flags:
            raise RewriterBackendError("injected_segment_not_rx", flags)
    for segment in final_elf.pt_load_segments():
        if segment.p_flags & PF_W and segment.p_flags & PF_X:
            raise RewriterBackendError("injected_segment_not_rx", f"segment {segment.index}")

    record_out: dict[str, Any] = {
        "schema_version": BATCH_SCHEMA_VERSION,
        "backend_id": REWRITE_BACKEND_ID,
        "source": {
            "kind": "elf_bytes",
            "sha256": _sha256(original),
            "byte_length": len(original),
        },
        "candidate": {"sha256": _sha256(current), "byte_length": len(current)},
        "sites": site_records,
        "trampolines": trampoline_records,
        "injected_segments": segments,
        "steps": steps,
        "edits": edits,
        "invariants": {
            "elf_parses": True,
            "entry_unchanged": True,
            "no_wx_segment": True,
            "all_sites_redirected": True,
            "all_trampolines_ok": True,
            "original_calls_preserved": True,
            "candidate_executed": False,
            "verified": False,
        },
        "limitations": [
            "Research-only batch rewrite PoC for up to 8 disjoint 5-byte E8 call sites; "
            "no function-level CFG/relocation rewriting and no guarantee for other shapes.",
            "Each site consumes one injectable executable-space unit (dead PT_NOTE or "
            "EOF-adjacent executable PT_LOAD); exceeding available space fails closed.",
            "Chaining rewrites builds one new RX segment per site; no execution, behaviour "
            "equivalence proof, independent verification or verdict is claimed.",
            "Does not use or emit a capability profile, job or outcome record; integration "
            "with capability admission and independent validation remains later work.",
        ],
    }
    return {"candidate_bytes": current, "record": record_out}
