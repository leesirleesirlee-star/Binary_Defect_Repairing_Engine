"""Generate the P0 #116 capability-boundary report for the non-call whitelist.

Static only: the script decodes synthetic instruction fragments and buckets
every refusal under its structured ``unsupported_reason`` code.  It writes the
auditable corpus and the human-readable report under
``docs/repair/experiments/116-p0-boundary/`` and never executes an ELF.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pipeline.repair.dsl import (
    REASON_INSUFFICIENT_CAVE_SPACE,
    REASON_TRUNCATED,
    UnsupportedInstructionError,
    _decode_non_call_instruction,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "repair" / "experiments" / "116-p0-boundary"

#: Static fragment corpus, labeled synthetic-only.  Every fragment is a
#: decode-level sample; the ELF-level refusals are listed separately.
CORPUS = [
    ("div rcx", "f7f1"),
    ("idiv rcx (REX.W)", "48f7f9"),
    ("imul eax, ebx (0F AF)", "0fafc3"),
    ("imul ebx, eax, 4 (6B ib)", "6bc304"),
    ("imul ebx, eax, 1024 (69 id, 6 bytes)", "69c300040000"),
    ("mov [rbx], al (88)", "8803"),
    ("mov ebx, eax (89)", "89c3"),
    ("mov al, [rbx] (8A)", "8a03"),
    ("mov eax, [rbx] (8B)", "8b03"),
    ("mov rax, [rbx+disp32] (REX.W 8B, 7 bytes)", "488b8304000000"),
    ("mov eax, [rip+disp32] (rip-relative)", "8b0500000000"),
    ("mov [rip+disp32], eax (rip-relative)", "890500000000"),
    ("jmp rel32 (branch)", "e900000000"),
    ("ret (return)", "c3"),
    ("truncated div form", "f7"),
    ("REX prefix alone", "48"),
    ("SIB form without the SIB byte", "8b04"),
    ("nop (not in the whitelist)", "90"),
    ("inc eax (FF opcode, not in the whitelist)", "ffc0"),
    ("trailing bytes after a decoded form", "488bf99090"),
]


def main() -> int:
    rows = []
    for name, hexed in CORPUS:
        raw = bytes.fromhex(hexed)
        try:
            form, length = _decode_non_call_instruction(raw)
            if len(raw) != length:
                reason = REASON_TRUNCATED
            elif length > 5:
                reason = REASON_INSUFFICIENT_CAVE_SPACE
            else:
                reason = None
            rows.append(
                {
                    "name": name,
                    "bytes": hexed,
                    "status": "supported" if reason is None else "unsupported",
                    "form": form,
                    "length": length,
                    "site_budget_ok": reason is None,
                    "unsupported_reason": reason,
                }
            )
        except UnsupportedInstructionError as exc:
            rows.append(
                {
                    "name": name,
                    "bytes": hexed,
                    "status": "unsupported",
                    "form": None,
                    "length": None,
                    "site_budget_ok": None,
                    "unsupported_reason": exc.reason,
                }
            )
    reason_counts: dict[str, int] = {}
    supported = 0
    for row in rows:
        if row["status"] == "supported":
            supported += 1
        reason = row["unsupported_reason"]
        if reason is not None:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
    report = {
        "evidence_level": "static-only",
        "generated_at": datetime.now(UTC).replace(microsecond=0).isoformat() + "Z",
        "corpus_size": len(rows),
        "supported": supported,
        "unsupported": len(rows) - supported,
        "reason_counts": reason_counts,
        "elf_level_refusals": [
            {
                "reason": "et_dyn_not_supported",
                "trigger": "apply_instruction_guard on a non-ET_EXEC binary",
                "status": "P2 #116 future work",
            },
            {
                "reason": "insufficient_cave_space",
                "trigger": (
                    "cave outside a file-backed executable PT_LOAD or an "
                    "overlong displaced form"
                ),
                "status": "P0 counted, P1/P2 future work",
            },
        ],
        "rows": rows,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "corpus.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    lines = [
        "evidence-level: static-only",
        "# Non-call instruction guard boundary report (P0 #116)",
        "",
        "The decode/compile path now returns a structured `unsupported_reason`",
        "for every refusal.  This corpus is synthetic-only (no ELF executed) and",
        "is the baseline for the P1/P2 trampoline iterations.",
        "",
        "## Supported forms (closed whitelist, unchanged by P0)",
        "",
        "| form | bytes | length | fits 5-byte site budget |",
        "|---|---:|---:|---:|",
    ]
    for row in rows:
        if row["status"] == "supported":
            lines.append(
                f"| {row['name']} | `{row['bytes']}` | {row['length']} | "
                f"{row['site_budget_ok']} |"
            )
    lines += [
        "",
        "## Refusal codes (countable)",
        "",
        "| unsupported_reason | count |",
        "|---|---:|",
    ]
    for reason, count in sorted(reason_counts.items()):
        lines.append(f"| `{reason}` | {count} |")
    lines += [
        "",
        f"Corpus: {len(rows)} fragments; supported {supported}; "
        f"unsupported {len(rows) - supported}.",
        "",
        "## ELF-level refusals (apply_plan)",
        "",
        "| unsupported_reason | trigger | status |",
        "|---|---|---|",
        "| `et_dyn_not_supported` | non-ET_EXEC binary | P2 #116 |",
        "| `insufficient_cave_space` | overlong form or no file-backed R-X cave | counted now |",
        "",
        "## P1 status (compiler-internal, gated)",
        "",
        "- `asm64.instruction_guard_prologue()` emits `pushfq` + 15 pushes",
        "  (24 bytes); `instruction_guard_epilogue()` emits the reverse 15 pops",
        "  + `popfq` (24 bytes).  `rsp` is preserved by the balanced stack.",
        "- The frame restores context BEFORE replay, so the displaced",
        "  instruction's own register writes and flags persist.",
        "- Limitation: while the frame is active `rsp` points at the saved",
        "  context; a guard that addresses the stack through `rsp` is refused",
        "  with `rsp_relative_guard` (use `rbp`-relative addressing).",
        "- Default compile path remains replay-first for the current V4 matcher;",
        "  `trampoline=True` is the explicit P1 path until M3 catches up",
        "  (M1 correction 3).  CODE_LIMIT overflow returns",
        "  `code_limit_exceeded`, never truncation.",
        "",
        "## P1 constraints (M1 review of the trampoline plan)",
        "",
        "1. Full save/restore of ALL GPRs + rflags, not only the guard-touched set.",
        "2. Full save/restore + guard + displaced instruction must be <= CODE_LIMIT",
        "   (256 bytes); overflow is an explicit `unsupported`, never truncation.",
        "3. Certificate sequencing: uncertifiable until the M3 V4 matcher catches up;",
        "   keep `unsupported` and do not claim verified before then.",
        "",
        "P0 adds no instruction support; every previously passing case still",
        "passes and every refusal now carries a reason code.",
        "",
    ]
    (OUT / "report.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"out": str(OUT), "reason_counts": reason_counts}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
