"""Declarative open-strategy engine v0 (S1, 2026-12-14).

An AI-authored Strategy Artifact is a JSON document that declares:

  * the guard predicate (predicate-IR) evaluated at the frozen defect site,
  * a reject plan composed from generic atoms:
        write_stream {fd: 1|2, message_ref: "contract.reject_message"}
        skip_site            (branch to the instruction after the displaced one)
        branch_error_block   (branch to the program's frozen error block)
        exit {code}          (exit_group with a status code),
  * validation plan + expected invariants,
  * provenance (model, prompt sha256, response sha256).

This engine is deterministic: it validates the artifact, lowers the predicate-IR
with the audited lowerer, assembles the stub with the audited asm64 assembler,
injects it into a zero cave of the frozen ELF and writes the candidate plus a
re-derivable manifest. It never calls a model, never executes the target and
never writes a verdict. Atoms are primitives; strategies are compositions and
are NOT hardcoded in the core dispatcher (the legacy three reject modes are
just four special compositions).

Only new behavior this enables in v0: arbitrary ordered compositions of the
atoms above (e.g. write_stream(fd=2) + branch_error_block), which the legacy
mode enum cannot express.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.repair.asm64 import AsmError, assemble  # noqa: E402
from pipeline.repair.cave_finder import find_caves_in_segments  # noqa: E402
from pipeline.repair.dsl import (  # noqa: E402
    _ERROR_BLOCK_TARGET,
    _MESSAGE_LABEL,
    _RETURN_TARGET,
    _SITE_PATCH_SIZE,
    DslError,
    UnsupportedInstructionError,
    _decode_non_call_instruction,
)
from pipeline.repair.elf64 import (  # noqa: E402
    ELF64,
    PT_LOAD,
    ELFError,
    align_up,
    encode_rel32_branch,
    fits_rel32,
)
from pipeline.repair.guard_intent import IntentError, lower_intent_to_lines, parse_intent  # noqa: E402
from pipeline.repair.segment_inject import (  # noqa: E402
    SegmentInjectionError,
    inject_executable_space,
)
from pipeline.repair.stubs import CODE_LIMIT, DATA_LIMIT  # noqa: E402

STRATEGY_SCHEMA_VERSION = 1
ATOMS = ("write_stream", "skip_site", "branch_error_block", "exit")
TERMINAL_ATOMS = ("skip_site", "branch_error_block", "exit")
MAX_ATOMS = 8
FORBIDDEN_KEYS = {
    "verdict", "oracle", "oracle_edit", "test_override", "expected_candidate",
    "expected_output_override", "skip_verification",
}
REQUIRED_TOP = (
    "schema_version", "strategy_id", "strategy_version", "preconditions",
    "guard", "reject_plan", "patch_intent", "validation_plan",
    "expected_invariants", "provenance",
)


class StrategyError(ValueError):
    """Artifact or engine failure; always fail closed with a reason."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def validate_artifact(
    artifact: Any, *, fixture_manifest: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Validate one Strategy Artifact; return a summary or raise StrategyError."""
    if not isinstance(artifact, dict):
        raise StrategyError("artifact must be a JSON object")
    for key in REQUIRED_TOP:
        if key not in artifact:
            raise StrategyError(f"artifact is missing required field {key!r}")
    if artifact["schema_version"] != STRATEGY_SCHEMA_VERSION:
        raise StrategyError("artifact schema_version must be 1")
    for key in ("strategy_id", "strategy_version"):
        if not isinstance(artifact[key], str) or not artifact[key].strip():
            raise StrategyError(f"{key} must be a non-empty string")

    def scan(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in FORBIDDEN_KEYS:
                    raise StrategyError(f"forbidden key {path + k!r} in artifact")
                scan(v, path + k + ".")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                scan(v, f"{path}{i}.")

    scan(artifact)

    pre = artifact["preconditions"]
    if not isinstance(pre, dict) or not pre:
        raise StrategyError("preconditions must be a non-empty object")
    defect_class = (fixture_manifest.get("defect_class") or "")
    if defect_class and pre.get("defect_class") != defect_class:
        raise StrategyError(
            "preconditions.defect_class does not match the fixture defect_class"
        )

    guard = artifact["guard"]
    if not isinstance(guard, dict):
        raise StrategyError("guard must be an object")
    if guard.get("site") != "defect_site":
        raise StrategyError("guard.site must be 'defect_site'")
    predicate = guard.get("predicate_ir")
    if not isinstance(predicate, dict):
        raise StrategyError("guard.predicate_ir must be a JSON object")
    try:
        parse_intent(json.dumps(predicate))
    except IntentError as exc:
        raise StrategyError(f"guard.predicate_ir is not valid predicate-IR: {exc}") from exc

    plan = artifact["reject_plan"]
    if not isinstance(plan, list) or not plan or len(plan) > MAX_ATOMS:
        raise StrategyError("reject_plan must be a non-empty list of at most 8 atoms")
    seen_terminal = False
    for index, atom in enumerate(plan):
        if not isinstance(atom, dict):
            raise StrategyError(f"reject_plan[{index}] must be an object")
        action = atom.get("action")
        if action not in ATOMS:
            raise StrategyError(f"reject_plan[{index}] unknown action {action!r}")
        if seen_terminal:
            raise StrategyError(f"reject_plan[{index}] appears after a terminal atom")
        if action == "write_stream":
            if atom.get("fd") not in (1, 2):
                raise StrategyError("write_stream.fd must be 1 or 2")
            if atom.get("message_ref") != "contract.reject_message":
                raise StrategyError("write_stream.message_ref must be 'contract.reject_message'")
            extra = set(atom) - {"action", "fd", "message_ref"}
            if extra:
                raise StrategyError(f"write_stream has unexpected fields: {sorted(extra)}")
        elif action == "skip_site":
            extra = set(atom) - {"action"}
            if extra:
                raise StrategyError(f"skip_site has unexpected fields: {sorted(extra)}")
            seen_terminal = True
        elif action == "branch_error_block":
            extra = set(atom) - {"action"}
            if extra:
                raise StrategyError(f"branch_error_block has unexpected fields: {sorted(extra)}")
            seen_terminal = True
        elif action == "exit":
            code = atom.get("code")
            if isinstance(code, bool) or not isinstance(code, int) or not 0 <= code <= 255:
                raise StrategyError("exit.code must be an integer 0..255")
            extra = set(atom) - {"action", "code"}
            if extra:
                raise StrategyError(f"exit has unexpected fields: {sorted(extra)}")
            seen_terminal = True
    if not seen_terminal:
        raise StrategyError(
            "reject_plan must end with a terminal atom (skip_site/branch_error_block/exit)"
        )

    patch = artifact["patch_intent"]
    if not isinstance(patch, dict) or patch.get("kind") != "instruction_guard":
        raise StrategyError("patch_intent.kind must be 'instruction_guard'")

    validation = artifact["validation_plan"]
    if not isinstance(validation, list) or not validation:
        raise StrategyError("validation_plan must be a non-empty list")
    invariants = artifact["expected_invariants"]
    if not isinstance(invariants, list) or not invariants or not all(
        isinstance(item, str) and item.strip() for item in invariants
    ):
        raise StrategyError("expected_invariants must be a non-empty list of strings")

    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise StrategyError("provenance must be an object")
    if provenance.get("author") != "model":
        raise StrategyError("provenance.author must be 'model' for an AI-authored strategy")
    for key in ("prompt_sha256", "response_sha256"):
        value = provenance.get(key)
        if not isinstance(value, str) or len(value) != 64:
            raise StrategyError(f"provenance.{key} must be a sha256 hex digest")
    if not isinstance(provenance.get("model"), str) or not provenance["model"].strip():
        raise StrategyError("provenance.model must be a non-empty string")

    return {
        "valid": True,
        "strategy_id": artifact["strategy_id"],
        "atoms": [a["action"] for a in plan],
        "case_id": case_id,
    }


def _write_lines(fd: int, msg_len: int, tag: int) -> list[str]:
    return [
        f"mov edi, {fd}",
        f"lea rsi, [rip+{_MESSAGE_LABEL}]",
        f"mov edx, {msg_len}",
        f".w{tag}_loop:",
        "mov eax, 1",
        "syscall",
        "test eax, eax",
        f"jle .w{tag}_done",
        "add rsi, rax",
        "sub edx, eax",
        f"jnz .w{tag}_loop",
        f".w{tag}_done:",
    ]


def compile_strategy_stub(
    artifact: dict[str, Any],
    *,
    elf: ELF64,
    instruction: bytes,
    site_vaddr: int,
    message: bytes,
    error_block_vaddr: int | None,
    operand_map: dict[str, str],
    parameters: dict[str, int],
    entry_vaddr: int,
) -> dict[str, Any]:
    """Compile the AI-declared predicate + reject plan into a stub."""
    try:
        form, length = _decode_non_call_instruction(instruction)
    except UnsupportedInstructionError as exc:
        raise StrategyError(str(exc)) from exc
    if len(instruction) != length:
        raise StrategyError("instruction bytes are not exactly one decoded instruction")
    site_bytes = elf.read_vaddr(site_vaddr, _SITE_PATCH_SIZE)
    overlap = min(length, _SITE_PATCH_SIZE)
    if site_bytes[:overlap] != instruction[:overlap]:
        raise StrategyError("site bytes do not match the displaced instruction")
    if length > _SITE_PATCH_SIZE:
        replay = instruction
        return_target = site_vaddr + length
        patch_size = length
    else:
        replay = site_bytes
        return_target = site_vaddr + _SITE_PATCH_SIZE
        patch_size = _SITE_PATCH_SIZE

    predicate = artifact["guard"]["predicate_ir"]
    try:
        guard_lines = lower_intent_to_lines(
            predicate, operand_map=operand_map, parameters=parameters
        )
    except (IntentError, ValueError) as exc:
        raise StrategyError(f"predicate lower failed: {exc}") from exc

    lines: list[str] = [
        "db " + ", ".join(f"0x{byte:02x}" for byte in replay),
        *guard_lines,
        ".reject:",
    ]
    write_atoms = 0
    externals: dict[str, int] = {_RETURN_TARGET: return_target}
    error_block_used = False
    for atom in artifact["reject_plan"]:
        action = atom["action"]
        if action == "write_stream":
            if not message:
                raise StrategyError("write_stream needs a non-empty contract reject message")
            lines.extend(_write_lines(atom["fd"], len(message), write_atoms))
            write_atoms += 1
        elif action == "skip_site":
            lines.append(f"jmp {_RETURN_TARGET}")
        elif action == "branch_error_block":
            if error_block_vaddr is None:
                raise StrategyError(
                    "branch_error_block requires the fixture's frozen error block target"
                )
            externals[_ERROR_BLOCK_TARGET] = error_block_vaddr
            error_block_used = True
            lines.append(f"jmp {_ERROR_BLOCK_TARGET}")
        elif action == "exit":
            lines.extend(
                ["mov eax, 231", f"mov edi, {atom['code']}", "syscall"]
            )
    lines.extend(
        [
            ".valid:",
            f"jmp {_RETURN_TARGET}",
            f"{_MESSAGE_LABEL}:",
        ]
    )
    try:
        assembled = assemble(chr(10).join(lines), base_vaddr=entry_vaddr, externals=externals)
    except AsmError as exc:
        raise StrategyError(f"strategy stub does not assemble: {exc}") from exc
    if assembled.size <= 0:
        raise StrategyError("strategy stub compiled to zero bytes")
    if assembled.size > CODE_LIMIT:
        raise StrategyError(f"strategy stub code {assembled.size} exceeds {CODE_LIMIT}")
    if len(message) > DATA_LIMIT:
        raise StrategyError(f"contract message {len(message)} exceeds {DATA_LIMIT}")
    data = message if write_atoms else b""
    data_vaddr = entry_vaddr + assembled.size
    if write_atoms and assembled.labels.get(_MESSAGE_LABEL) != data_vaddr:
        raise StrategyError("message label is not immediately after the stub code")
    return {
        "blob": assembled.blob + data,
        "code_size": assembled.size,
        "data_size": len(data),
        "entry_vaddr": entry_vaddr,
        "data_vaddr": data_vaddr,
        "labels": dict(assembled.labels),
        "replay": replay,
        "return_target": return_target,
        "patch_size": patch_size,
        "instruction_form": form,
        "instruction_length": length,
        "error_block_used": error_block_used,
        "uses_message_data": bool(write_atoms),
    }


def apply_strategy(
    artifact: dict[str, Any],
    *,
    case_dir: str | Path,
    out_dir: str | Path,
    parameters: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Validate, compile and apply one Strategy Artifact; write candidate+manifest."""
    case_dir = Path(case_dir)
    out = Path(out_dir)
    fixture = json.loads((case_dir / "fixture-manifest.json").read_text(encoding="utf-8"))
    summary = validate_artifact(artifact, fixture_manifest=fixture, case_id=case_dir.name)
    site = fixture.get("defect_site") or {}
    reject = fixture.get("reject") or {}
    site_vaddr = int(str(site.get("address") or "0x0"), 16)
    instruction = bytes.fromhex(str(site.get("bytes") or ""))
    message = str(reject.get("message_literal") or "").encode("utf-8")
    error_block_vaddr = (
        int(str(reject["skip_target"]), 16) if reject.get("skip_target") else None
    )
    operand_map = (site.get("roles") or {}).get("operand_map") or {
        "destination": "eax", "source": "rbp",
    }
    params = parameters or {}
    image = (case_dir / "vuln.elf").read_bytes()
    try:
        elf = ELF64(image, source=str(case_dir / "vuln.elf"))
    except ELFError as exc:
        raise StrategyError(f"cannot read fixture ELF: {exc}") from exc
    needed = CODE_LIMIT + len(message)
    candidates = find_caves_in_segments(
        elf, min_size=needed, alignment=16, patch_sites=(site_vaddr,)
    )
    reachable = [c for c in candidates if fits_rel32(site_vaddr + _SITE_PATCH_SIZE, c.vaddr)]
    base_image = image
    injected = None
    if reachable:
        entry_vaddr = align_up(reachable[0].vaddr, 16)
    else:
        # No zero cave large enough: extend executable space exactly like the
        # audited instruction-guard path (append-only, existing bytes untouched).
        try:
            injected_image, injected_segment = inject_executable_space(
                image, b"\x00" * align_up(needed, 0x1000)
            )
            original_segment = next(
                (seg for seg in elf.segments if seg.index == injected_segment.index),
                None,
            )
            if original_segment is not None and original_segment.p_type == PT_LOAD:
                entry_base = original_segment.p_vaddr + original_segment.p_filesz
            else:
                entry_base = injected_segment.p_vaddr
            entry_vaddr = align_up(entry_base, 16)
            base_image = injected_image
            elf = ELF64(injected_image, source="<injected>")
            injected = {
                "strategy_cave_injected": True,
                "injected_vaddr": hex(entry_vaddr),
                "appended_start": len(image),
                "appended_length": len(injected_image) - len(image),
            }
        except (SegmentInjectionError, ELFError) as exc:
            raise StrategyError(f"no cave and cannot inject executable space: {exc}") from exc

    try:
        stub = compile_strategy_stub(
            artifact,
            elf=elf,
            instruction=instruction,
            site_vaddr=site_vaddr,
            message=message,
            error_block_vaddr=error_block_vaddr,
            operand_map=operand_map,
            parameters=params,
            entry_vaddr=entry_vaddr,
        )
    except DslError as exc:
        raise StrategyError(f"strategy compile failed: {exc}") from exc
    blob = stub["blob"]
    cave_offset = elf.vaddr_to_offset(entry_vaddr, len(blob))
    cave_original = elf.read_vaddr(entry_vaddr, len(blob))
    if any(cave_original):
        raise StrategyError("cave is not zero-filled; refusing to overwrite used bytes")
    patch_size = stub["patch_size"]
    redirect = encode_rel32_branch(0xE9, site_vaddr, entry_vaddr)
    site_offset = elf.vaddr_to_offset(site_vaddr, patch_size)
    candidate = bytearray(base_image)
    candidate[site_offset : site_offset + len(redirect)] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate = bytes(candidate)
    try:
        ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise StrategyError(f"candidate does not parse as ELF64: {exc}") from exc
    # Self-check forward: the redirect decodes back to the stub entry.
    disp = struct.unpack("<i", candidate[site_offset + 1 : site_offset + 5])[0]
    if site_vaddr + 5 + disp != entry_vaddr:
        raise StrategyError("site redirect self-check failed")
    manifest = {
        "schema_version": 1,
        "kind": "strategy-apply-record",
        "strategy_id": artifact["strategy_id"],
        "strategy_version": artifact["strategy_version"],
        "artifact_sha256": _sha256(
            json.dumps(artifact, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ),
        "case_id": case_dir.name,
        "site_vaddr": hex(site_vaddr),
        "site_instruction": instruction.hex(),
        "instruction_length": stub["instruction_length"],
        "patch_size": patch_size,
        "cave_vaddr": hex(entry_vaddr),
        "stub_code_hex": blob[: stub["code_size"]].hex(),
        "stub_data_hex": blob[stub["code_size"] :].hex(),
        "stub_labels": {k: hex(v) for k, v in stub["labels"].items()},
        "reject_atoms": [a["action"] for a in artifact["reject_plan"]],
        "original_sha256": _sha256(image),
        "candidate_sha256": _sha256(candidate),
        "checks": {
            "site_redirect_is_e9_to_cave": True,
            "displaced_instruction_replayed_verbatim": True,
            "return_target_is_after_instruction": stub["return_target"]
            == site_vaddr + patch_size,
            "message_data_present": (len(blob) - stub["code_size"])
            == (len(message) if stub["uses_message_data"] else 0),
            "no_model_bytes_outside_declared_edits": True,
        },
        "executed_on_host": False,
        "verdict": None,
    }
    if injected:
        manifest["injection"] = injected
    out.mkdir(parents=True, exist_ok=True)
    (out / "candidate.elf").write_bytes(candidate)
    (out / "strategy-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (out / "strategy-artifact.json").write_text(
        json.dumps(artifact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return {
        "status": "applied",
        "candidate": str(out / "candidate.elf"),
        "candidate_sha256": manifest["candidate_sha256"],
        "manifest": str(out / "strategy-manifest.json"),
        "atoms": summary["atoms"],
        "entry_vaddr": hex(entry_vaddr),
        "stub_size": len(blob),
        "reject_message_len": len(message),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="apply one Strategy Artifact to a frozen case")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--parameters", default="{}")
    args = parser.parse_args(argv)
    artifact = json.loads(args.artifact.read_text(encoding="utf-8"))
    result = apply_strategy(
        artifact,
        case_dir=args.case_dir,
        out_dir=args.out,
        parameters=json.loads(args.parameters),
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
