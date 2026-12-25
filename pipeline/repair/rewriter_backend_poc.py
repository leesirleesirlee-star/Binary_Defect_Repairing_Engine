"""P1-3 binary rewriter backend PoC: E9 trampoline for a 5-byte call site.

This is a time-boxed, research-only backend PoC (never a verdict writer and
never executed here). Given an ELF64 x86-64 ET_EXEC image and a 5-byte E8 call
site, it appends an RX trampoline using the existing cave-free segment
injection helper (PT_NOTE -> PT_LOAD or executable-PT_LOAD extension), rewrites
the call site to an E9 jump into the trampoline, and re-encodes the displaced
call to its original target plus an E9 jump back to the instruction after the call site.

It returns candidate bytes and a deterministic rewrite record. It does not
prove behavioural equivalence, does not run the candidate, and does not claim
verified status; those require separate independent verification.
"""

from __future__ import annotations

import hashlib
from typing import Any

from pipeline.repair.elf64 import (
    ELF64,
    PF_W,
    PF_X,
    ELFError,
    encode_rel32_branch,
    fits_rel32,
)
from pipeline.repair.segment_inject import (
    SegmentInjectionError,
    inject_executable_space,
)

REWRITE_RECORD_SCHEMA_VERSION = "TrampolineRewriteV1"
REWRITE_BACKEND_ID = "rewriter-backend-poc@1"
CALL_SITE_SIZE = 5
TRAMPOLINE_SIZE = 10


class RewriterBackendError(ValueError):
    """Rewriter PoC refused the input with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rewrite_call_site_with_trampoline(
    image: bytes,
    *,
    site_vaddr: int,
    expected_site_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Rewrite one 5-byte call site through an injected E9 trampoline.

    Returns {"candidate_bytes": bytes, "record": TrampolineRewriteV1 dict}.
    Raises RewriterBackendError on unsupported or malformed input.
    """

    try:
        original_elf = ELF64(image, source="<original>")
    except (ELFError, TypeError, ValueError) as exc:
        raise RewriterBackendError("invalid_elf", str(exc)) from exc
    if not original_elf.is_executable_type:
        raise RewriterBackendError(
            "unsupported_elf_type", "only ELF64 x86-64 ET_EXEC is supported by this PoC"
        )
    if not isinstance(site_vaddr, int) or isinstance(site_vaddr, bool) or site_vaddr <= 0:
        raise RewriterBackendError("invalid_site_address", str(site_vaddr))
    try:
        site_offset = original_elf.vaddr_to_offset(site_vaddr, CALL_SITE_SIZE)
    except ELFError as exc:
        raise RewriterBackendError("site_not_mapped", str(exc)) from exc
    if site_offset < 0 or site_offset + CALL_SITE_SIZE > len(image):
        raise RewriterBackendError("site_out_of_bounds", hex(site_vaddr))
    original_site = image[site_offset : site_offset + CALL_SITE_SIZE]
    if expected_site_bytes is not None and original_site != expected_site_bytes:
        raise RewriterBackendError(
            "site_bytes_mismatch",
            f"expected {expected_site_bytes.hex()} got {original_site.hex()}",
        )
    if original_site[0] != 0xE8:
        raise RewriterBackendError("site_not_call_rel32", f"site opcode 0x{original_site[0]:02x}")
    rel32 = int.from_bytes(original_site[1:5], "little", signed=True)
    original_target = (site_vaddr + CALL_SITE_SIZE + rel32) & 0xFFFFFFFFFFFFFFFF

    # Inject placeholder trampoline bytes of the fixed size; the resulting
    # segment geometry is independent of the code bytes.
    placeholder = b"\x90" * TRAMPOLINE_SIZE
    try:
        injected_image, injected_segment = inject_executable_space(image, placeholder)
    except (SegmentInjectionError, ELFError) as exc:
        raise RewriterBackendError("no_injectable_executable_space", str(exc)) from exc
    trampoline_vaddr = injected_segment.p_vaddr + injected_segment.p_filesz - TRAMPOLINE_SIZE
    trampoline_offset = injected_segment.p_offset + injected_segment.p_filesz - TRAMPOLINE_SIZE
    back_target = site_vaddr + CALL_SITE_SIZE
    if not fits_rel32(trampoline_vaddr + TRAMPOLINE_SIZE, back_target):
        raise RewriterBackendError(
            "rel32_out_of_range",
            f"trampoline 0x{trampoline_vaddr:x} cannot jump back to 0x{back_target:x}",
        )
    if not fits_rel32(trampoline_vaddr + CALL_SITE_SIZE, original_target):
        raise RewriterBackendError(
            "rel32_out_of_range",
            f"trampoline 0x{trampoline_vaddr:x} cannot call original target 0x{original_target:x}",
        )
    displaced_call = encode_rel32_branch(0xE8, trampoline_vaddr, original_target)
    trampoline = displaced_call + encode_rel32_branch(0xE9, trampoline_vaddr + 5, back_target)
    if len(trampoline) != TRAMPOLINE_SIZE:
        raise RewriterBackendError("trampoline_size_invalid", str(len(trampoline)))
    if not fits_rel32(site_vaddr + CALL_SITE_SIZE, trampoline_vaddr):
        raise RewriterBackendError(
            "rel32_out_of_range",
            f"site 0x{site_vaddr:x} cannot jump to trampoline 0x{trampoline_vaddr:x}",
        )
    redirect = encode_rel32_branch(0xE9, site_vaddr, trampoline_vaddr)

    candidate = bytearray(injected_image)
    candidate[site_offset : site_offset + CALL_SITE_SIZE] = redirect
    candidate[trampoline_offset : trampoline_offset + TRAMPOLINE_SIZE] = trampoline
    candidate_bytes = bytes(candidate)

    try:
        candidate_elf = ELF64(candidate_bytes, source="<candidate>")
    except ELFError as exc:
        raise RewriterBackendError("candidate_invalid", str(exc)) from exc
    if candidate_elf.e_entry != original_elf.e_entry:
        raise RewriterBackendError("entry_changed", "ELF entry point changed")
    if candidate_bytes[site_offset : site_offset + CALL_SITE_SIZE] != redirect:
        raise RewriterBackendError("site_redirect_failed", "site bytes mismatch")
    if candidate_bytes[trampoline_offset : trampoline_offset + TRAMPOLINE_SIZE] != trampoline:
        raise RewriterBackendError("trampoline_verify_failed", "trampoline bytes mismatch")

    injected_flags = injected_segment.p_flags
    wx_absent = not (injected_flags & PF_W and injected_flags & PF_X)
    if not (injected_flags & PF_X) or not wx_absent:
        raise RewriterBackendError("injected_segment_not_rx", hex(injected_flags))

    record: dict[str, Any] = {
        "schema_version": REWRITE_RECORD_SCHEMA_VERSION,
        "backend_id": REWRITE_BACKEND_ID,
        "source": {
            "kind": "elf_bytes",
            "sha256": _sha256(image),
            "byte_length": len(image),
        },
        "candidate": {
            "sha256": _sha256(candidate_bytes),
            "byte_length": len(candidate_bytes),
        },
        "site": {
            "vaddr": hex(site_vaddr),
            "file_offset": site_offset,
            "original_bytes": original_site.hex(),
            "original_call_target": hex(original_target),
            "redirect_bytes": redirect.hex(),
            "redirect_target": hex(trampoline_vaddr),
        },
        "trampoline": {
            "vaddr": hex(trampoline_vaddr),
            "file_offset": trampoline_offset,
            "bytes": trampoline.hex(),
            "original_site_bytes": original_site.hex(),
            "displaced_call_bytes": displaced_call.hex(),
            "displaced_call_target": hex(original_target),
            "jump_back_target": hex(back_target),
        },
        "injected_segment": {
            "index": injected_segment.index,
            "type": "PT_LOAD",
            "vaddr": hex(injected_segment.p_vaddr),
            "offset": injected_segment.p_offset,
            "filesz": injected_segment.p_filesz,
            "memsz": injected_segment.p_memsz,
            "flags": ("R" if injected_flags & 4 else "")
            + ("W" if injected_flags & 2 else "")
            + ("X" if injected_flags & 1 else ""),
        },
        "edits": [
            {
                "name": "patch_site",
                "offset": site_offset,
                "length": CALL_SITE_SIZE,
                "preimage": original_site.hex(),
                "postimage": redirect.hex(),
            },
            {
                "name": "trampoline_code",
                "offset": trampoline_offset,
                "length": TRAMPOLINE_SIZE,
                "preimage": "00" * TRAMPOLINE_SIZE,
                "postimage": trampoline.hex(),
            },
        ],
        "invariants": {
            "elf_parses": True,
            "entry_unchanged": True,
            "no_wx_segment": True,
            "site_redirect_ok": True,
            "trampoline_bytes_ok": True,
            "original_call_preserved": True,
            "candidate_executed": False,
            "verified": False,
        },
        "limitations": [
            "Research-only rewrite PoC for a 5-byte E8 call site; no function-level "
            "CFG/relocation rewriting and no guarantee for other instruction shapes.",
            "Requires injectable executable space (dead PT_NOTE or EOF-adjacent executable "
            "PT_LOAD); otherwise fails closed.",
            "The trampoline re-encodes the displaced E8 call to its original target (rel32 "
            "checked from the trampoline address) and jumps back to site+5; no execution, "
            "behaviour equivalence proof, independent verification or verdict is claimed.",
            "Callee observes return address trampoline_vaddr+5, not original site_vaddr+5; "
            "return-address-sensitive code, unwind metadata, shadow-stack/CET and stackwalker "
            "behavior are not established (see docs/repair/REWRITER_BACKEND_POC.md review).",
            "Does not use or emit a capability profile, job or outcome record; integration "
            "with capability admission and independent validation remains later work.",
        ],
    }
    return {"candidate_bytes": candidate_bytes, "record": record}
