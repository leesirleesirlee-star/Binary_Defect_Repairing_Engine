"""Old mnemonic DSL vs new guard-intent IR: static comparison evidence.

This script compares the two authoring surfaces for three frozen predicates
(null check, length check, overflow-style sum check).  It never executes an ELF
and writes only under ``docs/repair/experiments/guard-intent-compare/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.repair.dsl import DslError, compile_guard
from pipeline.repair.guard_intent import IntentError, compile_guard_intent

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "repair" / "experiments" / "guard-intent-compare"
ENTRY = 0x401C00
TARGET = 0x401060
MESSAGE = b"ERROR: input exceeds destination capacity\n"
MACHINE_TOKENS = {
    "mov", "lea", "xor", "add", "sub", "cmp", "test", "inc", "dec",
    "jmp", "je", "jne", "jz", "jnz", "jb", "jae", "ja", "jbe",
    "jl", "jle", "jg", "jge", "nop", "call", "ret", "syscall",
    "push", "pop",
}


def _machine_tokens(text: str) -> int:
    return sum(
        1
        for word in text.replace("(", " ").replace(")", " ").split()
        if word.rstrip(",") in MACHINE_TOKENS
    )


def _compile_old(source: str, roles: dict[str, str], parameters: dict[str, int]) -> dict[str, Any]:
    try:
        stub = compile_guard(
            source,
            roles=roles,
            parameters=parameters,
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
        )
        return {"status": "compiled", "size": stub.code_size, "blob_hex": stub.blob.hex()}
    except DslError as exc:
        return {"status": "unsupported", "reason": str(exc)}


def _compile_new(
    source: str, operand_map: dict[str, str], parameters: dict[str, int]
) -> dict[str, Any]:
    try:
        stub = compile_guard_intent(
            source,
            operand_map=operand_map,
            parameters=parameters,
            entry_vaddr=ENTRY,
            target_vaddr=TARGET,
            message=MESSAGE,
        )
        return {"status": "compiled", "size": stub.code_size, "blob_hex": stub.blob.hex()}
    except IntentError as exc:
        return {"status": "unsupported", "reason": str(exc)}


def main() -> int:
    rows = [
        {
            "id": "null-check",
            "old_source": "test {destination}, {destination}\njnz .valid\n",
            "old_roles": {"destination": "rdi"},
            "new_source": "(guard (destination) (!= destination 0))",
            "operand_map": {"destination": "rdi"},
            "parameters": {},
            "old_template": "null_guard",
        },
        {
            "id": "length-check",
            "old_source": (
                "xor eax, eax\n"
                ".scan:\n"
                "cmp byte ptr [{source}+rax], 0\n"
                "je .valid\n"
                "inc eax\n"
                "cmp eax, {capacity_bytes}\n"
                "jb .scan\n"
            ),
            "old_roles": {"source": "rsi"},
            "new_source": "(guard (size) (<= size capacity_bytes))",
            "operand_map": {"size": "rsi"},
            "parameters": {"capacity_bytes": 32},
            "old_template": "length_guard",
        },
        {
            "id": "overflow-style-sum",
            "old_source": None,
            "old_roles": {},
            "new_source": "(guard (a b) (< (+ a b) capacity_bytes))",
            "operand_map": {"a": "rdi", "b": "rsi"},
            "parameters": {"capacity_bytes": 64},
            "old_template": None,
        },
    ]
    results = []
    for row in rows:
        if row["old_source"] is None:
            old = {"status": "unsupported", "reason": "no closed mnemonic form for the predicate"}
        else:
            old = _compile_old(row["old_source"], row["old_roles"], row["parameters"])
        new = _compile_new(row["new_source"], row["operand_map"], row["parameters"])
        parity = (
            old.get("status") == "compiled"
            and new.get("status") == "compiled"
            and old.get("blob_hex") == new.get("blob_hex")
        )
        # Byte parity through the engine encoder is the meaningful comparison;
        # sizes alone are not enough.
        results.append(
            {
                "id": row["id"],
                "old": old,
                "new": new,
                "old_machine_tokens": (
                    _machine_tokens(row["old_source"]) if row["old_source"] else None
                ),
                "new_machine_tokens": _machine_tokens(row["new_source"]),
                "byte_parity": parity,
                "old_size": old.get("size"),
                "new_size": new.get("size"),
            }
        )
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "compare.json").write_text(
        json.dumps({"evidence_level": "static-only", "rows": results}, indent=2, sort_keys=True)
        + "\n",
        encoding="utf-8",
    )
    (OUT / "SUMMARY.md").write_text(
        "\n".join(
            [
                "evidence-level: static-only",
                "# Guard intent IR vs mnemonic DSL — comparison",
                "",
                "| case | old | new | machine tokens | parity | old/new size |",
                "|---|---|---|---|---|---|---|",
            ]
            + [
                f"| {row['id']} | {row['old']['status']} | {row['new']['status']} | "
                f"{row['old_machine_tokens']}/{row['new_machine_tokens']} | "
                f"{row['byte_parity']} | {row['old_size']}/{row['new_size']} |"
                for row in results
            ]
            + [
                "",
                "The new surface carries zero machine-encoding tokens; the old",
                "surface carries mnemonic names. Both compile through the same",
                "deterministic encoder. Reg-vs-reg compare (the spec's",
                "`(< (+ a b) a)` example) remains an asm64 encoder gap and is",
                "reported as unsupported, not silently rewritten.",
                "",
                "This is data for M1's DSL authoring-surface decision.",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    print(json.dumps({"out": str(OUT), "rows": results}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
