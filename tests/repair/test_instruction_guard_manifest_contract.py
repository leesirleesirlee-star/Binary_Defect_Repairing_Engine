"""Contract tests for InstructionGuardManifestV1, owned by the repair module.

The schema itself ships in the contract slice (PR #153); these tests exercise
the consumer contract: the document emitted by
pipeline.repair.apply_plan.apply_instruction_guard must satisfy the frozen
schema, and the mistakes that would let a candidate sneak through must be
schema errors. Located in tests/repair so the repair PR stays single-module.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

from pipeline.repair.apply_plan import apply_instruction_guard
from tests.repair.elf_builder import PATCH_SITE_VADDR, RESERVED_START, synthetic_elf_bytes

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads(
    (ROOT / "schemas" / "InstructionGuardManifestV1.schema.json").read_text(encoding="utf-8")
)


def _emitted(tmp_path: Path) -> dict:
    image = bytearray(synthetic_elf_bytes(patch_site_vaddr=PATCH_SITE_VADDR))
    offset = 0x1000 + (PATCH_SITE_VADDR - 0x401000)
    image[offset : offset + 5] = bytes.fromhex("48f7f9") + bytes([0x90, 0x90])  # idiv rcx
    binary = tmp_path / "synthetic.elf"
    binary.write_bytes(bytes(image))
    apply_instruction_guard(
        binary,
        tmp_path / "out",
        site_vaddr=PATCH_SITE_VADDR,
        cave_vaddr=RESERVED_START,
        guard_source="test {operand}, {operand}" + chr(10) + "jz .reject",
        instruction=bytes.fromhex("48f7f9"),
        operand_registers={"operand": "rcx"},
        message=b"ERROR: division by zero" + bytes([10]),
    )
    return json.loads((tmp_path / "out" / "edit-manifest.json").read_text(encoding="utf-8"))


def test_instruction_guard_manifest_emit_validates(tmp_path: Path) -> None:
    manifest = _emitted(tmp_path)
    Draft202012Validator(SCHEMA).validate(manifest)


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (
            lambda doc: doc.update({"executed_on_host": True}),
            "executed_on_host must stay false",
        ),
        (
            lambda doc: doc["certificate"].update({"kind": "forged-kind"}),
            "unknown certificate.kind",
        ),
        (
            lambda doc: doc.update({"edits": doc["edits"][:1]}),
            "fewer than two edits",
        ),
    ],
)
def test_instruction_guard_manifest_negatives_are_rejected(
    tmp_path: Path, mutate, reason: str
) -> None:
    manifest = _emitted(tmp_path)
    mutate(manifest)
    with pytest.raises(ValidationError, match="."):
        Draft202012Validator(SCHEMA).validate(manifest)
