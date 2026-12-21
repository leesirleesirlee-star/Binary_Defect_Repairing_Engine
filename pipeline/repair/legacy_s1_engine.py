"""Package-owned legacy S1.1 Strategy Artifact engine adapter (M5, module:repair).

This module owns a behaviour-preserving extraction of the historical S1.1
contract-aware strategy engine. It is the explicit legacy fixture/replay
surface: it consumes ContractV2, a fixture manifest and a fixture case
directory, and preserves the historical public API, CLI flags, result fields,
deterministic candidate bytes and manifest JSON.

It is deliberately separate from the generic S1 engine
(pipeline.repair.s1_engine), which consumes RepairContractV1 /
S1InputContextV1 / StrategyArtifactV1. Do not alias one to the other or
synthesize one contract shape from the other.

Changes over the historical v0.1 engine (behaviour-preserving extraction):
  * the legacy StrategyArtifactV1 schema is loaded from a package-owned copy
    (legacy_s1_strategy_artifact_v1.schema.json) rather than an external path;
  * StrategyError carries a stable machine-readable ``code`` attribute for the
    structured facade CLI; exception type and messages are unchanged;
  * module import has no dependency on external tool directories and never
    imports the verify module.

The engine still reads and enforces the frozen contract's allowed_edits,
including the optional, explicitly authorized "injection" policy; an existing
zero cave is always preferred; injection only happens when the contract
authorizes it and only within its audited bounds; otherwise the engine fails
closed. It validates binary SHA256, full displaced instruction bytes, and binds
contract / fixture / artifact SHA256 plus computed edit checks into the
manifest. It never calls a model, never executes the target, never writes a
verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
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
    PF_R,
    PF_W,
    PF_X,
    PROGRAM_HEADER_SIZE,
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
STRATEGY_SCHEMA_PATH = (
    Path(__file__).resolve().with_name("legacy_s1_strategy_artifact_v1.schema.json")
)
CONTRACT_SCHEMA_PATH = ROOT / "schemas/ContractV2.schema.json"
ATOMS = ("write_stream", "skip_site", "branch_error_block", "exit")
TERMINAL_ATOMS = ("skip_site", "branch_error_block", "exit")
MAX_ATOMS = 8
FORBIDDEN_KEYS = {
    "verdict",
    "oracle",
    "oracle_edit",
    "test_override",
    "expected_candidate",
    "expected_output_override",
    "skip_verification",
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

__all__ = [
    "ATOMS",
    "CODE_LIMIT",
    "CONTRACT_SCHEMA_PATH",
    "DATA_LIMIT",
    "ERROR_CODES",
    "FORBIDDEN_KEYS",
    "MAX_ATOMS",
    "ROOT",
    "STRATEGY_SCHEMA_PATH",
    "STRATEGY_SCHEMA_VERSION",
    "StrategyError",
    "TERMINAL_ATOMS",
    "apply_strategy",
    "compile_strategy_stub",
    "enforce_stub_bounds",
    "main",
    "validate_artifact",
    "validate_contract",
]

# Stable machine-readable StrategyError codes for the structured facade CLI.
ERROR_CODES = (
    "strategy_error",
    "invalid_contract",
    "invalid_artifact",
    "forbidden_artifact_key",
    "precondition_mismatch",
    "binary_sha_mismatch",
    "invalid_fixture_elf",
    "site_override_invalid",
    "site_override_mismatch",
    "no_applicable_patch_path",
    "injection_failed",
    "injection_kind_not_authorized",
    "injection_policy_violation",
    "unsupported_instruction",
    "invalid_site_instruction",
    "site_instruction_mismatch",
    "predicate_lower_failed",
    "missing_reject_message",
    "missing_error_block",
    "stub_bounds_exceeded",
    "stub_assemble_failed",
    "stub_compile_failed",
    "zero_cave_not_usable",
    "cave_not_zero_filled",
    "candidate_invalid_elf",
    "candidate_self_check_failed",
    "candidate_edit_range_violation",
)


class StrategyError(ValueError):
    """Artifact or engine failure; always fail closed with a reason."""

    # Default stable code; raised engine errors override it with a specific code.
    code = "strategy_error"


def _error(code: str, message: str) -> StrategyError:
    """Build a StrategyError with a stable code and the historical message."""
    exc = StrategyError(message)
    exc.code = code
    return exc


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_contract(contract: dict[str, Any]) -> None:
    schema = json.loads(CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(contract), key=lambda e: list(e.path)
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise _error(
            "invalid_contract",
            f"contract does not satisfy ContractV2 schema at {where}: {first.message}",
        )


def validate_artifact(
    artifact: Any, *, fixture_manifest: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Validate one Strategy Artifact strictly (recursive schema + semantics)."""
    if not isinstance(artifact, dict):
        raise _error("invalid_artifact", "artifact must be a JSON object")
    schema = json.loads(STRATEGY_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(artifact), key=lambda e: list(e.path)
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise _error("invalid_artifact", f"artifact schema violation at {where}: {first.message}")

    def scan(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in FORBIDDEN_KEYS:
                    raise _error(
                        "forbidden_artifact_key", f"forbidden key {path + k!r} in artifact"
                    )
                scan(v, path + k + ".")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                scan(v, f"{path}{i}.")

    scan(artifact)

    pre = artifact["preconditions"]
    defect_class = fixture_manifest.get("defect_class") or ""
    if defect_class and pre.get("defect_class") != defect_class:
        raise _error(
            "precondition_mismatch",
            "preconditions.defect_class does not match the fixture defect_class",
        )
    if artifact["guard"].get("site") != "defect_site":
        raise _error("invalid_artifact", "guard.site must be 'defect_site'")
    try:
        parse_intent(json.dumps(artifact["guard"]["predicate_ir"]))
    except IntentError as exc:
        raise _error(
            "invalid_artifact", f"guard.predicate_ir is not valid predicate-IR: {exc}"
        ) from exc
    plan = artifact["reject_plan"]
    seen_terminal = False
    for index, atom in enumerate(plan):
        action = atom["action"]
        if action not in ATOMS:
            raise _error("invalid_artifact", f"reject_plan[{index}] unknown action {action!r}")
        if seen_terminal:
            raise _error("invalid_artifact", f"reject_plan[{index}] appears after a terminal atom")
        if action == "write_stream":
            if atom.get("fd") not in (1, 2):
                raise _error("invalid_artifact", "write_stream.fd must be 1 or 2")
            if atom.get("message_ref") != "contract.reject_message":
                raise _error(
                    "invalid_artifact",
                    "write_stream.message_ref must be 'contract.reject_message'",
                )
        elif action in TERMINAL_ATOMS:
            seen_terminal = True
    if not seen_terminal:
        raise _error(
            "invalid_artifact",
            "reject_plan must end with a terminal atom (skip_site/branch_error_block/exit)",
        )
    provenance = artifact["provenance"]
    for key in ("prompt_sha256", "response_sha256"):
        if not _HEX64.match(str(provenance.get(key) or "")):
            raise _error(
                "invalid_artifact", f"provenance.{key} must be a lowercase sha256 hex digest"
            )
    return {
        "valid": True,
        "strategy_id": artifact["strategy_id"],
        "atoms": [a["action"] for a in plan],
        "case_id": case_id,
    }


def _zero_cave_usable(elf: ELF64, vaddr: int, size: int) -> bool:
    """True when [vaddr, vaddr+size) lies in an original executable, non-writable PT_LOAD."""
    for segment in elf.segments:
        if segment.p_type != PT_LOAD:
            continue
        if segment.p_vaddr <= vaddr and vaddr + size <= segment.p_vaddr + segment.p_filesz:
            return bool(segment.p_flags & PF_X) and not bool(segment.p_flags & PF_W)
    return False


def enforce_stub_bounds(
    contract: dict[str, Any], stub_code_len: int, stub_data_len: int
) -> dict[str, int]:
    """Per-case stub/data caps; applied on BOTH zero-cave and injection paths."""
    allowed = contract.get("allowed_edits") or {}
    policy = allowed.get("injection") or {}
    max_code = int(policy.get("max_stub_bytes", allowed.get("max_stub_bytes", CODE_LIMIT)))
    max_data = int(policy.get("max_data_bytes", allowed.get("max_data_bytes", DATA_LIMIT)))
    if stub_code_len > max_code:
        raise _error(
            "stub_bounds_exceeded",
            f"strategy stub code {stub_code_len} bytes exceeds "
            f"the contract max_stub_bytes {max_code}",
        )
    if stub_data_len > max_data:
        raise _error(
            "stub_bounds_exceeded",
            f"strategy stub data {stub_data_len} bytes exceeds "
            f"the contract max_data_bytes {max_data}",
        )
    return {"max_stub_bytes": max_code, "max_data_bytes": max_data}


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
    """Compile the AI-declared predicate + reject plan into a stub (never executes)."""
    try:
        form, length = _decode_non_call_instruction(instruction)
    except UnsupportedInstructionError as exc:
        raise _error("unsupported_instruction", str(exc)) from exc
    if len(instruction) != length:
        raise _error(
            "invalid_site_instruction",
            "instruction bytes are not exactly one decoded instruction",
        )
    site_bytes = elf.read_vaddr(site_vaddr, length)
    if site_bytes != instruction:
        raise _error(
            "site_instruction_mismatch",
            "full displaced instruction bytes do not match the fixture manifest",
        )
    if length > _SITE_PATCH_SIZE:
        replay = instruction
        return_target = site_vaddr + length
        patch_size = length
    else:
        replay = elf.read_vaddr(site_vaddr, _SITE_PATCH_SIZE)
        return_target = site_vaddr + _SITE_PATCH_SIZE
        patch_size = _SITE_PATCH_SIZE

    predicate = artifact["guard"]["predicate_ir"]
    try:
        guard_lines = lower_intent_to_lines(
            predicate, operand_map=operand_map, parameters=parameters
        )
    except (IntentError, ValueError) as exc:
        raise _error("predicate_lower_failed", f"predicate lower failed: {exc}") from exc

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
                raise _error(
                    "missing_reject_message",
                    "write_stream needs a non-empty contract reject message",
                )
            lines.extend(_write_lines(atom["fd"], len(message), write_atoms))
            write_atoms += 1
        elif action == "skip_site":
            lines.append(f"jmp {_RETURN_TARGET}")
        elif action == "branch_error_block":
            if error_block_vaddr is None:
                raise _error(
                    "missing_error_block",
                    "branch_error_block requires the fixture's frozen error block target",
                )
            externals[_ERROR_BLOCK_TARGET] = error_block_vaddr
            error_block_used = True
            lines.append(f"jmp {_ERROR_BLOCK_TARGET}")
        elif action == "exit":
            lines.extend(["mov eax, 231", f"mov edi, {atom['code']}", "syscall"])
    lines.extend([".valid:", f"jmp {_RETURN_TARGET}", f"{_MESSAGE_LABEL}:"])
    try:
        assembled = assemble(chr(10).join(lines), base_vaddr=entry_vaddr, externals=externals)
    except AsmError as exc:
        raise _error("stub_assemble_failed", f"strategy stub does not assemble: {exc}") from exc
    if assembled.size <= 0:
        raise _error("stub_assemble_failed", "strategy stub compiled to zero bytes")
    if assembled.size > CODE_LIMIT:
        raise _error(
            "stub_bounds_exceeded",
            f"strategy stub code {assembled.size} exceeds {CODE_LIMIT}",
        )
    if len(message) > DATA_LIMIT:
        raise _error(
            "stub_bounds_exceeded",
            f"contract message {len(message)} exceeds {DATA_LIMIT}",
        )
    data = message if write_atoms else b""
    data_vaddr = entry_vaddr + assembled.size
    if write_atoms and assembled.labels.get(_MESSAGE_LABEL) != data_vaddr:
        raise _error("stub_assemble_failed", "message label is not immediately after the stub code")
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


def _pflags(flags: int) -> str:
    return (
        ("R" if flags & PF_R else "")
        + ("W" if flags & PF_W else "")
        + ("X" if flags & PF_X else "")
    )


def _injection_view(injected: Any, original_segment: Any) -> dict[str, Any]:
    kind = (
        "new_pt_load"
        if original_segment is None or original_segment.p_type != PT_LOAD
        else "extend_pt_load"
    )
    original_view = None
    if original_segment is not None:
        original_view = {
            "p_offset": hex(original_segment.p_offset),
            "p_vaddr": hex(original_segment.p_vaddr),
            "p_filesz": original_segment.p_filesz,
            "p_memsz": original_segment.p_memsz,
            "p_flags": _pflags(original_segment.p_flags),
        }
    return {
        "kind": kind,
        "phdr_index": injected.index,
        "original": original_view,
        "injected": {
            "p_offset": hex(injected.p_offset),
            "p_vaddr": hex(injected.p_vaddr),
            "p_filesz": injected.p_filesz,
            "p_memsz": injected.p_memsz,
            "p_flags": _pflags(injected.p_flags),
        },
    }


def _check_injection_policy(
    *,
    contract: dict[str, Any],
    injection: dict[str, Any],
    original_elf: ELF64,
    candidate_elf: ELF64,
    candidate: bytes,
    stub: dict[str, Any],
) -> tuple[bool, str]:
    policy = (contract.get("allowed_edits") or {}).get("injection")
    if not policy or not policy.get("allowed"):
        return False, "contract does not authorize executable-space injection"
    if injection["kind"] not in policy.get("kinds", []):
        return False, f"injection kind {injection['kind']!r} is not authorized"
    if policy.get("max_injected_segment_count", 0) != 1:
        return False, "policy must allow exactly one injected executable segment"
    injected = injection["injected"]
    flags = injected["p_flags"]
    if flags != policy.get("flags", "RX") or flags != "RX":
        return False, f"injected segment flags {flags!r} must be RX"
    if injected["p_filesz"] > policy.get("max_new_segment_bytes", 0):
        return False, "injected segment exceeds max_new_segment_bytes"
    if injected["p_memsz"] > policy.get("max_new_segment_bytes", 0):
        return False, "injected segment memsz exceeds max_new_segment_bytes"
    alignment = policy.get("alignment", 0x1000)
    if (
        int(str(injected["p_offset"]), 16) % alignment
        or int(str(injected["p_vaddr"]), 16) % alignment
    ):
        return False, "injected segment is not aligned to the contract alignment"
    if original_elf.e_entry != candidate_elf.e_entry:
        return False, "entry point changed"
    if stub["code_size"] > policy.get("max_stub_bytes", 0):
        return False, "stub code exceeds max_stub_bytes"
    if stub["data_size"] > policy.get("max_data_bytes", 0):
        return False, "stub data exceeds max_data_bytes"
    for segment in candidate_elf.segments:
        if segment.p_flags & PF_W and segment.p_flags & PF_X:
            return False, "candidate contains a W+X segment"
    orig_loads = [
        (s.index, s.p_offset, s.p_vaddr, s.p_filesz, s.p_memsz, s.p_flags)
        for s in original_elf.segments
        if s.p_type == PT_LOAD
    ]
    cand_loads = [
        (s.index, s.p_offset, s.p_vaddr, s.p_filesz, s.p_memsz, s.p_flags)
        for s in candidate_elf.segments
        if s.p_type == PT_LOAD
    ]
    if injection["kind"] == "new_pt_load":
        if cand_loads[: len(orig_loads)] != orig_loads or len(cand_loads) != len(orig_loads) + 1:
            return False, "new_pt_load must add exactly one PT_LOAD and keep the original loads"
    else:
        return False, "extend_pt_load is not used by this case"
    return True, "ok"


def apply_strategy(
    artifact: dict[str, Any],
    *,
    case_dir: str | Path,
    out_dir: str | Path,
    parameters: dict[str, int] | None = None,
    site_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate, compile and apply one Strategy Artifact; write candidate+manifest.

    site_override (S2 blind track) supplies a localised site {"address": hex,
    "bytes": hex, "operand_map": {...}} instead of the frozen fixture defect_site.
    The override is verified against the binary bytes; the frozen contract is
    still enforced for injection/binary identity, and the manifest records
    site_source = blind_localisation_prediction.
    """
    case_dir = Path(case_dir)
    out = Path(out_dir)
    fixture_bytes = (case_dir / "fixture-manifest.json").read_bytes()
    fixture = json.loads(fixture_bytes)
    contract_bytes = (case_dir / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    validate_contract(contract)
    summary = validate_artifact(artifact, fixture_manifest=fixture, case_id=case_dir.name)
    site = fixture.get("defect_site") or {}
    reject = fixture.get("reject") or {}
    message = str(reject.get("message_literal") or "").encode("utf-8")
    error_block_vaddr = int(str(reject["skip_target"]), 16) if reject.get("skip_target") else None
    params = parameters or {}
    image = (case_dir / "vuln.elf").read_bytes()
    image_sha = _sha256(image)
    if (fixture.get("binary") or {}).get("sha256") != image_sha:
        raise _error(
            "binary_sha_mismatch",
            "binary SHA256 does not match fixture-manifest.binary.sha256",
        )
    if contract.get("binary_sha256") and contract["binary_sha256"] != image_sha:
        raise _error("binary_sha_mismatch", "binary SHA256 does not match contract.binary_sha256")
    try:
        original_elf = ELF64(image, source=str(case_dir / "vuln.elf"))
    except ELFError as exc:
        raise _error("invalid_fixture_elf", f"cannot read fixture ELF: {exc}") from exc
    if site_override is not None:
        if not isinstance(site_override, dict) or not site_override.get("address"):
            raise _error("site_override_invalid", "site_override must supply an address")
        site_vaddr = int(str(site_override["address"]), 16)
        instruction = bytes.fromhex(str(site_override.get("bytes") or ""))
        if not instruction:
            raise _error("site_override_invalid", "site_override must supply the instruction bytes")
        raw_site = original_elf.read_vaddr(site_vaddr, len(instruction))
        if raw_site != instruction:
            raise _error(
                "site_override_mismatch",
                "site_override bytes do not match the binary at its address",
            )
        operand_map = dict(site_override.get("operand_map") or {})
        if not operand_map:
            raise _error("site_override_invalid", "site_override must supply operand_map")
        site_source = "blind_localisation_prediction"
    else:
        site_vaddr = int(str(site.get("address") or "0x0"), 16)
        instruction = bytes.fromhex(str(site.get("bytes") or ""))
        operand_map = (site.get("roles") or {}).get("operand_map") or {
            "destination": "eax",
            "source": "rbp",
        }
        site_source = "frozen_fixture"

    # Program-owned error path recovery (for example Juliet fixtures whose
    # fixture reject is null but whose contract names the ERROR diagnostic).
    if not message:
        invalid_text = str((contract.get("stated_criteria") or {}).get("invalid_response") or "")
        found = re.search(r"ERROR:[^,\n]+", invalid_text)
        if found:
            cleaned = found.group(0).strip()
            for separator in (" on ", " to ", " then "):
                cleaned = cleaned.split(separator)[0].strip()
            message = (cleaned + "\n").encode("utf-8")
    if error_block_vaddr is None and message:
        try:
            from pipeline.repair.dsl import _recover_error_block

            error_block_vaddr = _recover_error_block(original_elf, message)
        except Exception:  # noqa: BLE001 - recovery is optional; atoms fail closed
            error_block_vaddr = None

    policy = (contract.get("allowed_edits") or {}).get("injection")
    if policy:
        needed = int(policy.get("max_stub_bytes", CODE_LIMIT)) + int(
            policy.get("max_data_bytes", DATA_LIMIT)
        )
    else:
        needed = CODE_LIMIT + len(message)
    candidates = find_caves_in_segments(
        original_elf, min_size=needed, alignment=16, patch_sites=(site_vaddr,)
    )
    reachable = [
        c
        for c in candidates
        if fits_rel32(site_vaddr + _SITE_PATCH_SIZE, c.vaddr)
        and _zero_cave_usable(original_elf, align_up(c.vaddr, 16), needed)
    ]
    working_elf = original_elf
    base_image = image
    cave_path = "zero_cave"
    injection_delta = None
    if reachable:
        entry_vaddr = align_up(reachable[0].vaddr, 16)
    else:
        if not policy or not policy.get("allowed"):
            raise _error(
                "no_applicable_patch_path",
                "no zero cave large enough for the stub and the frozen contract does not authorize "
                "executable-space injection; refusing to apply",
            )
        try:
            injected_image, injected_segment = inject_executable_space(
                image, b"\x00" * align_up(needed, 0x1000)
            )
        except (SegmentInjectionError, ELFError) as exc:
            raise _error("injection_failed", f"authorized injection failed: {exc}") from exc
        original_segment = next(
            (seg for seg in original_elf.segments if seg.index == injected_segment.index), None
        )
        if original_segment is not None and original_segment.p_type == PT_LOAD:
            entry_base = original_segment.p_vaddr + original_segment.p_filesz
        else:
            entry_base = injected_segment.p_vaddr
        entry_vaddr = align_up(entry_base, 16)
        injection_view = _injection_view(injected_segment, original_segment)
        if injection_view["kind"] not in policy.get("kinds", []):
            raise _error(
                "injection_kind_not_authorized",
                "engine selected an injection kind the contract does not authorize: "
                + injection_view["kind"],
            )
        if injection_view["injected"]["p_filesz"] > policy.get("max_new_segment_bytes", 0):
            raise _error(
                "injection_policy_violation",
                "injected segment would exceed the contract max_new_segment_bytes",
            )
        base_image = injected_image
        working_elf = ELF64(injected_image, source="<injected>")
        cave_path = "authorized_injection"
        injection_delta = {
            "injection": injection_view,
            "appended_start": len(image),
            "appended_length": len(injected_image) - len(image),
        }

    try:
        stub = compile_strategy_stub(
            artifact,
            elf=original_elf,
            instruction=instruction,
            site_vaddr=site_vaddr,
            message=message,
            error_block_vaddr=error_block_vaddr,
            operand_map=operand_map,
            parameters=params,
            entry_vaddr=entry_vaddr,
        )
    except DslError as exc:
        raise _error("stub_compile_failed", f"strategy compile failed: {exc}") from exc
    limits = enforce_stub_bounds(contract, stub["code_size"], stub["data_size"])
    if cave_path == "zero_cave" and not _zero_cave_usable(
        original_elf, entry_vaddr, len(stub["blob"])
    ):
        raise _error(
            "zero_cave_not_usable",
            "zero cave is not fully inside an original executable, non-writable PT_LOAD",
        )
    if injection_delta is not None:
        ok, reason = _check_injection_policy(
            contract=contract,
            injection=injection_delta["injection"],
            original_elf=original_elf,
            candidate_elf=working_elf,
            candidate=base_image,
            stub=stub,
        )
        if not ok:
            raise _error("injection_policy_violation", "injection policy check failed: " + reason)

    blob = stub["blob"]
    cave_offset = working_elf.vaddr_to_offset(entry_vaddr, len(blob))
    cave_original = working_elf.read_vaddr(entry_vaddr, len(blob))
    if any(cave_original):
        raise _error(
            "cave_not_zero_filled",
            "cave is not zero-filled; refusing to overwrite used bytes",
        )
    patch_size = stub["patch_size"]
    redirect = encode_rel32_branch(0xE9, site_vaddr, entry_vaddr)
    site_offset = working_elf.vaddr_to_offset(site_vaddr, patch_size)
    candidate = bytearray(base_image)
    candidate[site_offset : site_offset + len(redirect)] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate = bytes(candidate)
    try:
        ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise _error("candidate_invalid_elf", f"candidate does not parse as ELF64: {exc}") from exc
    disp = int.from_bytes(candidate[site_offset + 1 : site_offset + 5], "little", signed=True)
    if site_vaddr + 5 + disp != entry_vaddr:
        raise _error("candidate_self_check_failed", "site redirect self-check failed")

    edits: list[dict[str, Any]] = [
        {
            "name": "patch_site",
            "offset": site_offset,
            "length": len(redirect),
            "preimage": bytes(working_elf.read_vaddr(site_vaddr, len(redirect))).hex(),
            "postimage": redirect.hex(),
        },
        {
            "name": "stub_code",
            "offset": cave_offset,
            "length": len(blob),
            "preimage": bytes(cave_original).hex(),
            "postimage": blob.hex(),
        },
    ]
    allowed_ranges = [
        (site_offset, site_offset + len(redirect)),
        (cave_offset, cave_offset + len(blob)),
    ]
    if injection_delta is not None:
        phdr_offset = (
            original_elf.e_phoff + injection_delta["injection"]["phdr_index"] * PROGRAM_HEADER_SIZE
        )
        allowed_ranges.append((phdr_offset, phdr_offset + PROGRAM_HEADER_SIZE))
        allowed_ranges.append((injection_delta["appended_start"], len(candidate)))
    outside = 0
    for offset, (old_byte, new_byte) in enumerate(zip(base_image, candidate, strict=False)):
        if old_byte != new_byte and not any(lo <= offset < hi for lo, hi in allowed_ranges):
            outside += 1
    if outside:
        raise _error(
            "candidate_edit_range_violation",
            f"candidate changes {outside} bytes outside the declared edit/injection ranges",
        )
    original_site = original_elf.read_vaddr(site_vaddr, len(instruction))
    if original_site != instruction:
        raise _error(
            "site_instruction_mismatch",
            "full displaced instruction bytes do not match fixture manifest",
        )

    injection_manifest = None
    if injection_delta is not None:
        appended = candidate[injection_delta["appended_start"] :]
        injection_manifest = dict(injection_delta["injection"])
        injection_manifest.update(
            {
                "appended_range": {
                    "file_offset": hex(injection_delta["appended_start"]),
                    "length": len(appended),
                    "sha256": _sha256(appended),
                },
                "stub_range": {
                    "file_offset": hex(cave_offset),
                    "length": len(blob),
                },
            }
        )

    checks = {
        "site_redirect_is_e9_to_cave": (
            candidate[site_offset] == 0xE9 and site_vaddr + 5 + disp == entry_vaddr
        ),
        "displaced_instruction_replayed_verbatim": (
            stub["replay"][: len(instruction)] == instruction
        ),
        "return_target_is_after_instruction": stub["return_target"] == site_vaddr + patch_size,
        "message_data_present": (
            len(blob) - stub["code_size"] == (len(message) if stub["uses_message_data"] else 0)
        ),
        "no_model_bytes_outside_declared_edits": outside == 0,
    }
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
        "cave_path": cave_path,
        "stub_code_hex": blob[: stub["code_size"]].hex(),
        "stub_data_hex": blob[stub["code_size"] :].hex(),
        "stub_data_len": stub["data_size"],
        "limits": limits,
        "stub_code_len": stub["code_size"],
        "stub_labels": {k: hex(v) for k, v in stub["labels"].items()},
        "reject_atoms": [a["action"] for a in artifact["reject_plan"]],
        "edits": edits,
        "original_sha256": image_sha,
        "contract_sha256": _sha256(contract_bytes),
        "fixture_manifest_sha256": _sha256(fixture_bytes),
        "candidate_sha256": _sha256(candidate),
        "checks": checks,
        "executed_on_host": False,
        "verdict": None,
    }
    if injection_manifest is not None:
        manifest["injection"] = injection_manifest
    if site_override is not None:
        manifest["site_source"] = site_source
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
        "cave_path": cave_path,
        "injection": manifest.get("injection"),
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
