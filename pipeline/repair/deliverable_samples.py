"""Generate M5 sample deliverables for M3 fixture freezing (#116).

All samples are SYNTHETIC-ONLY: built on `tests/repair/elf_builder.py`, never a
real B-line fixture, never executed.  They exist so M3 can freeze the manifest
shape and so M1 can decide the gating questions; they are not corpus evidence.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pipeline.repair.apply_plan import apply_instruction_guard
from pipeline.repair.asm64 import (
    instruction_guard_epilogue,
    instruction_guard_prologue,
)
from pipeline.repair.dsl import (
    compile_instruction_guard,
    instruction_guard_certificate,
)
from pipeline.repair.elf64 import encode_rel32_branch
from tests.repair.elf_builder import (
    PATCH_SITE_VADDR,
    RESERVED_START,
    synthetic_elf_bytes,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "repair" / "experiments" / "116-deliverables"
SITE = PATCH_SITE_VADDR
ENTRY = 0x401220
MESSAGE = b"ERROR: store index outside the destination capacity\n"
GUARD = "cmp {index}, {capacity_bytes}\njae .reject"
PARAMETERS = {"capacity_bytes": 32}

# Eight store-kind template shapes.  Synthetic-only; names describe the memory
# shape, not a real fixture identity.
TEMPLATES = [
    ("stack-array-store", "stack-buffer-overflow", "89 44 85 d0", "mov [rbp+rax*4-0x30], eax"),
    ("stack-struct-store", "stack-buffer-overflow", "48 89 54 c5 d0", "mov [rbp+rax*8-0x30], rdx"),
    ("heap-array-store", "heap-buffer-overflow", "89 0c 87", "mov [rdi+rax*4], ecx"),
    ("heap-struct-store", "heap-buffer-overflow", "48 89 34 c7", "mov [rdi+rax*8], rsi"),
    ("memcpy-byte-store", "heap-buffer-overflow", "88 04 07", "mov [rdi+rax], al"),
    ("heap-stride-store", "heap-buffer-overflow", "89 0c 47", "mov [rdi+rax*2], ecx"),
    ("stack-byte-store", "stack-buffer-overflow", "88 44 05 f0", "mov [rbp+rax-0x10], al"),
    ("heap-indexed-store", "heap-buffer-overflow", "89 14 47", "mov [rdx+rax*2], edx"),
]


def _image(instruction: bytes, *, et_dyn: bool = False) -> bytes:
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=SITE))
    offset = 0x1000 + (SITE - 0x401000)
    image[offset : offset + 5] = instruction + b"\x90" * (5 - len(instruction))
    if et_dyn:
        image[16:18] = b"\x03\x00"
    return bytes(image)


def _write_store_sample(
    name: str, defect_class: str, hexed: str, asm: str, index: int
) -> None:
    instruction = bytes.fromhex(hexed)
    sample = OUT / "store-kind-samples" / f"{index:02d}-{name}"
    sample.mkdir(parents=True, exist_ok=True)
    binary = sample / "synthetic-base.elf"
    binary.write_bytes(_image(instruction))
    apply_instruction_guard(
        binary,
        sample / "artifacts",
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source=GUARD,
        instruction=instruction,
        operand_registers={"index": "rax"},
        parameters=PARAMETERS,
        message=MESSAGE,
        plan_id=f"sample-{name}",
        trampoline=True,
    )
    manifest = json.loads(
        (sample / "artifacts" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    (sample / "SPEC.json").write_text(
        json.dumps(
            {
                "template": name,
                "defect_class": defect_class,
                "synthetic_only": True,
                "instruction_hex": hexed,
                "instruction_asm": asm,
                "site_vaddr": f"0x{SITE:x}",
                "cave_vaddr": f"0x{RESERVED_START:x}",
                "guard_intent": GUARD.replace("\n", " "),
                "operand_binding": {"index": "rax"},
                "parameters": PARAMETERS,
                "manifest": "artifacts/edit-manifest.json",
                "candidate": "artifacts/candidate.elf",
                "candidate_sha256": manifest["candidate_sha256"],
                "certificate_all_passed": manifest["certificate"]["all_passed"],
                "freeze_requirements": [
                    "real fixture contract + cases at the site",
                    "site bytes NOP-padded to 5 or a documented instruction",
                    "zero-filled RX cave >= manifest cave total_size",
                    "semantic operand binding for index/capacity from analysis",
                ],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    binary.unlink()  # keep only candidate + manifest + spec


def _p1_sample() -> None:
    sample = OUT / "p1-trampoline"
    sample.mkdir(parents=True, exist_ok=True)
    instruction = bytes.fromhex("48f7f9")  # idiv rcx
    stub = compile_instruction_guard(
        "test {operand}, {operand}\njz .reject",
        instruction=instruction,
        site_vaddr=SITE,
        roles={},
        parameters={},
        entry_vaddr=ENTRY,
        message=b"ERROR: division by zero" + bytes([10]),
        operand_registers={"operand": "rcx"},
        trampoline=True,
    )
    certificate = instruction_guard_certificate(
        instruction=instruction,
        site_vaddr=SITE,
        entry_vaddr=ENTRY,
        stub=stub,
        redirect=encode_rel32_branch(0xE9, SITE, ENTRY),
        trampoline=True,
    )
    payload = {
        "synthetic_only": True,
        "layout": "save all GPRs + rflags -> guard -> restore -> replay -> return",
        "prologue_hex": instruction_guard_prologue().hex(),
        "epilogue_hex": instruction_guard_epilogue().hex(),
        "prologue_bytes": len(instruction_guard_prologue()),
        "epilogue_bytes": len(instruction_guard_epilogue()),
        "stub_code_size": stub.code_size,
        "stub_total_size": stub.total_size,
        "stub_blob_hex": stub.blob.hex(),
        "tags": dict(stub.labels),
        "certificate": certificate,
        "restore_before_replay": True,
        "rsp_policy": "balanced push/pop; rsp is not restored from a saved slot",
    }
    (sample / "sample.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _p2_sample() -> None:
    instruction = bytes.fromhex("89 0c 87")  # mov [rdi+rax*4], ecx
    sample = OUT / "p2-sudo-pie-sample"
    sample.mkdir(parents=True, exist_ok=True)
    binary = sample / "synthetic-pie-base.elf"
    binary.write_bytes(_image(instruction, et_dyn=True))
    apply_instruction_guard(
        binary,
        sample / "artifacts",
        site_vaddr=SITE,
        cave_vaddr=RESERVED_START,
        guard_source=GUARD,
        instruction=instruction,
        operand_registers={"index": "rax"},
        parameters=PARAMETERS,
        message=MESSAGE,
        plan_id="sample-p2-pie",
        allow_et_dyn=True,
        trampoline=True,
    )
    manifest = json.loads(
        (sample / "artifacts" / "edit-manifest.json").read_text(encoding="utf-8")
    )
    (sample / "SPEC.json").write_text(
        json.dumps(
            {
                "synthetic_only": True,
                "why_not_sudo": (
                    "the vendored sudo binary is ET_EXEC non-PIE and has no exact "
                    "faulting instruction; this is a synthetic ET_DYN shape only"
                ),
                "instruction_hex": instruction.hex(),
                "instruction_asm": "mov [rdi+rax*4], ecx",
                "et_dyn": True,
                "relocation_rules": [
                    "E9 redirect is relative and base-independent",
                    "replay contains no absolute address and no RIP-relative operand",
                    "no relocation entry is rewritten; absolute/RIP forms stay unsupported",
                    "no PT_LOAD/segment/header mutation",
                ],
                "candidate_sha256": manifest["candidate_sha256"],
                "certificate_all_passed": manifest["certificate"]["all_passed"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    binary.unlink()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for index, (name, defect_class, hexed, asm) in enumerate(TEMPLATES, start=1):
        _write_store_sample(name, defect_class, hexed, asm, index)
    _p1_sample()
    _p2_sample()

    template_lines = [
        "# Eight store-kind template specifications (synthetic samples)",
        "",
        "These are **generic shapes**, not a mapping to the five recorded",
        "manifest store cases or the three absent template instances.  The",
        "frozen corpus has no authoritative case->template name table.",
        "Each row has a synthetic candidate + manifest under",
        "`store-kind-samples/<nn>-<name>/`; M3 can freeze the manifest shape, but",
        "the real fixture still needs contract/cases/provenance from M1/M4.",
        "",
        "Common guard intent: `cmp {index}, {capacity_bytes}` then `jae .reject`;",
        "`index` binds to `rax`, `capacity_bytes = 32` (placeholder).",
        "",
        "| # | template | defect class | instruction | shape |",
        "|---|---|---|---|---|",
    ]
    for index, (name, defect_class, hexed, asm) in enumerate(TEMPLATES, start=1):
        template_lines.append(
            f"| {index} | `{name}` | {defect_class} | `{hexed}` | `{asm}` |"
        )
    template_lines += [
        "",
        "## Freeze requirements per template",
        "",
        "- real contract + frozen cases at the exact site;",
        "- site bytes NOP-padded to the 5-byte redirect or a documented",
        "  instruction-splitting design;",
        "- zero-filled RX cave >= manifest `cave.total_size`;",
        "- analysis-provided semantic binding for `index` and `capacity_bytes`;",
        "- manifest must be validated against `InstructionGuardManifestV1`.",
        "",
    ]
    (OUT / "STORE-KIND-TEMPLATES.md").write_text(
        "\n".join(template_lines), encoding="utf-8"
    )

    p1 = json.loads((OUT / "p1-trampoline" / "sample.json").read_text(encoding="utf-8"))
    p1_lines = [
        "# P1 full save/restore trampoline sample (synthetic-only)",
        "",
        "Layout:",
        "",
        "```text",
        "pushfq + 15 pushes (all GPRs except rsp)",
        "model-authored guard (may clobber registers)",
        "restore 15 pops + popfq",
        "replay displaced instruction (NOP-padded)",
        "E9 back to site+5",
        "```",
        "",
        f"- prologue ({p1['prologue_bytes']} bytes): `{p1['prologue_hex']}`",
        f"- epilogue ({p1['epilogue_bytes']} bytes): `{p1['epilogue_hex']}`",
        f"- stub code size: {p1['stub_code_size']} bytes",
        f"- certificate all_passed: {p1['certificate']['all_passed']}",
        "- restore-before-replay: true (instruction writes/flags persist)",
        "- rsp: balanced push/pop, not restored from a saved slot",
        "",
        "Gating: `compile_instruction_guard(trampoline=True)` only; default stays",
        "replay-first until the M3 V4 matcher certifies the frame.",
        "",
    ]
    (OUT / "P1-TRAMPOLINE-SAMPLE.md").write_text("\n".join(p1_lines), encoding="utf-8")

    p2 = json.loads((OUT / "p2-sudo-pie-sample" / "SPEC.json").read_text(encoding="utf-8"))
    p2_lines = [
        "# P2 ET_DYN / PIE relocation rules (synthetic sample)",
        "",
        "The vendored sudo binary is ET_EXEC non-PIE with no exact faulting",
        "instruction, so this is a synthetic ET_DYN shape, not the sudo fixture.",
        "",
        "## Rules implemented",
        "",
        "1. E9 site redirect is relative and base-independent.",
        "2. Replay contains no absolute address and no RIP-relative operand;",
        "   absolute/RIP forms stay `rip_relative_instruction`/unsupported.",
        "3. No relocation entry is rewritten and no PT_LOAD/header is mutated.",
        "4. ET_DYN is gated behind `allow_et_dyn=True` until the V4 matcher",
        "   certifies the PIE shape.",
        "",
        "## Sample",
        "",
        f"- instruction: `{p2['instruction_asm']}` (`{p2['instruction_hex']}`)",
        f"- candidate sha256: `{p2['candidate_sha256']}`",
        f"- certificate all_passed: {p2['certificate_all_passed']}",
        "",
    ]
    (OUT / "P2-PIE-RELOCATION.md").write_text("\n".join(p2_lines), encoding="utf-8")

    decisions = [
        "# M1 decisions for #116 P3 freeze",
        "",
        "Decided by M1 on 2026-12-13 in issue #116 (comment 7669649035).",
        "",
        "1. **ET_DYN/PIE is in P3 scope, gated.** Only no-absolute /",
        "   no-RIP-relative store shapes; `allow_et_dyn=True` stays default-off",
        "   until the M3 matcher certifies the PIE shape.",
        "2. **Acceptance rule:** static compile + schema-valid manifest +",
        "   repair-side certificate.  V4/guest stays `not_run`/`unverified` until",
        "   the M3 matcher and a real site exist; no verified claim.",
        "3. **Gating flip:** after the M3 V4 matcher accepts the P1 frame and the",
        "   P2 ET_DYN shape on synthetic AND real prepared cases.",
        "4. **sudo source/licence/exact site:** M1/M4 provide; M5 must not invent",
        "   one.  Until a real site + licence exist, sudo stays `unsupported`.",
        "",
    ]
    (OUT / "M1-DECISIONS.md").write_text("\n".join(decisions), encoding="utf-8")

    applied = [
        "# Decisions applied to the #116 branch",
        "",
        "| decision | implementation |",
        "|---|---|",
        "| ET_DYN gated in P3 | `apply_instruction_guard(allow_et_dyn=False)`",
        "  default; true only for no-absolute/no-RIP store shapes; synthetic PIE",
        "  test in `tests/repair/test_instruction_guard_et_dyn.py` |",
        "| static acceptance | `InstructionGuardManifestV1` schema validation +",
        "  repair-side certificate; V4/guest untouched |",
        "| gating flip | `trampoline=False` and `allow_et_dyn=False` defaults;",
        "  flip only after M3 accepts synthetic AND real prepared cases |",
        "| sudo | `benchmark/b-line/cases-cve/CVE-2021-3156` stays unsupported;",
        "  no exact site invented |",
        "",
        "No new mechanism, no schema change, no cross-module edit, no verdict.",
        "",
    ]
    (OUT / "DECISIONS-APPLIED.md").write_text("\n".join(applied), encoding="utf-8")
    lines = [
        "# #116 M5 sample deliverables (synthetic-only)",
        "",
        f"generated_at: {datetime.now(UTC).replace(microsecond=0).isoformat()}Z",
        "",
        "Every sample is built on `tests/repair/elf_builder.py`; none is a real",
        "B-line fixture and none was executed.  Freeze only the manifest shape;",
        "the real fixture still needs a contract, cases and provenance from M1/M4.",
        "",
        "## Contents",
        "",
        "- `store-kind-samples/`: eight template specs, each with candidate.elf,",
        "  edit-manifest.json and SPEC.json.",
        "- `p1-trampoline/sample.json`: full save/restore stub + certificate.",
        "- `p2-sudo-pie-sample/`: synthetic ET_DYN store patch + relocation rules.",
        "- `CASE-MAPPING-PROPOSAL.md`: M3 freeze response for the five recorded",
        "  store cases and the three absent instances.",
        "",
        "## M1 decisions (2026-12-13)",
        "",
        "1. ET_DYN/PIE enters P3 scope, gated and default-off.",
        "2. Acceptance is static compile + schema-valid manifest + repair-side",
        "   certificate; V4/guest stays not_run/unverified.",
        "3. Gating flips only after M3 accepts synthetic AND real prepared cases.",
        "4. sudo source/licence/exact site is M1/M4-owned; stays unsupported.",
        "",
        "See `M1-DECISIONS.md` and `DECISIONS-APPLIED.md`.",
        "",
    ]
    (OUT / "README.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"out": str(OUT), "templates": len(TEMPLATES)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
