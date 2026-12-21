"""S1 engine with explicit S1InputContextV1 input (WS2b-1, M5 module:repair).

The engine compiles one frozen StrategyArtifactV1 against a RepairContractV1 and
one explicit S1InputContextV1. It never reads a case or fixture directory, never
calls a model, never executes the target and never writes a verdict.

Supported subset of RepairContractV1 in WS2b-1 (fail closed otherwise):
  * zero-cave executable-space patch only; no new segments and no injection
    (RepairContractV1 fixes forbid_new_segments=true and the engine does not
    implement injection into an existing tail);
  * exactly two declared edits: patch_site + stub_code; allowed_edits must
    authorize both and its bounds must contain 2;
  * stub total bytes <= repair_policy.stub.max_bytes, x86-64, RIP-relative;
  * reject message = contract.stated_criteria.expected_invalid_stderr;
  * branch_error_block uses the error block recovered from the frozen
    diagnostic and binary, or fails closed when it cannot be recovered.

All referenced artifacts are loaded from content-addressed
var/artifacts/sha256/<sha> paths under artifact_root and verified for path
containment, regular file, declared size and SHA-256 before use.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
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
    _validate_successor_prefix,
)
from pipeline.repair.elf64 import (  # noqa: E402
    ELF64,
    PF_W,
    PF_X,
    PT_LOAD,
    ELFError,
    align_up,
    encode_rel32_branch,
    fits_rel32,
)
from pipeline.repair.guard_intent import IntentError, lower_intent_to_lines, parse_intent  # noqa: E402
from pipeline.repair.stubs import CODE_LIMIT, DATA_LIMIT  # noqa: E402
from schemas.ws2b0_semantics import (  # noqa: E402
    context_sha,
    validate_input_context_semantics,
    validate_repair_contract_semantics,
)

STRATEGY_SCHEMA_PATH = ROOT / "schemas/StrategyArtifactV1.schema.json"
CONTRACT_SCHEMA_PATH = ROOT / "schemas/RepairContractV1.schema.json"
CONTEXT_SCHEMA_PATH = ROOT / "schemas/S1InputContextV1.schema.json"
ATOMS = ("write_stream", "skip_site", "branch_error_block", "exit")
TERMINAL_ATOMS = ("skip_site", "branch_error_block", "exit")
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
_ARTIFACT_PREFIX = "var/artifacts/sha256/"


class StrategyError(ValueError):
    """Artifact, context or engine failure; always fail closed with a reason."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_schema(doc: Any, schema_path: Path, label: str) -> None:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path)
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise StrategyError(f"{label} does not satisfy its schema at {where}: {first.message}")


def _load_content_addressed(
    artifact_root: Path,
    *,
    ref: Any,
    sha: Any,
    size: Any,
    label: str,
) -> bytes:
    """Load one artifact_ref with full path containment, size and SHA-256 checks.

    Every path component under the resolved artifact_root (var, artifacts,
    sha256 and the file) must be a real non-symlink entry, and the final
    resolved path must stay inside artifact_root. Checking only the final file
    is insufficient: a parent symlink such as artifact_root/var -> /outside
    would otherwise move the content-addressed store outside the root.
    """
    if not isinstance(ref, str) or not isinstance(sha, str) or not _HEX64.match(sha):
        raise StrategyError(f"{label}: artifact_ref/sha256 is malformed")
    if ref != _ARTIFACT_PREFIX + sha:
        raise StrategyError(f"{label}: artifact_ref must be {_ARTIFACT_PREFIX}<sha256>")
    if (
        len(PurePosixPath(ref).parts) != 4
        or PurePosixPath(ref).parts[:3] != ("var", "artifacts", "sha256")
        or PurePosixPath(ref).parts[3] != sha
    ):
        raise StrategyError(f"{label}: artifact_ref must be var/artifacts/sha256/<sha256>")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise StrategyError(f"{label}: declared size is missing or invalid")
    root = Path(artifact_root).resolve()
    current = root
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise StrategyError(f"{label}: artifact path contains a symlink ({part})")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise StrategyError(f"{label}: artifact is missing: {exc}") from exc
    expected = root.joinpath("var", "artifacts", "sha256", sha)
    if resolved != expected or not resolved.is_relative_to(root):
        raise StrategyError(f"{label}: artifact escapes artifact_root containment")
    if resolved.parent != root / "var" / "artifacts" / "sha256":
        raise StrategyError(f"{label}: artifact escapes the content-addressed store")
    if not resolved.is_file():
        raise StrategyError(f"{label}: artifact is not a regular file")
    data = resolved.read_bytes()
    if len(data) != size:
        raise StrategyError(f"{label}: actual size {len(data)} != declared size {size}")
    if _sha256(data) != sha:
        raise StrategyError(f"{label}: actual SHA-256 != declared sha256")
    return data


def validate_context(context: Any) -> dict[str, Any]:
    if not isinstance(context, dict):
        raise StrategyError("context must be a JSON object")
    _validate_schema(context, CONTEXT_SCHEMA_PATH, "context")
    errors = validate_input_context_semantics(context)
    if errors:
        raise StrategyError("context semantic violation: " + "; ".join(errors))
    return context


def validate_contract(contract: Any) -> dict[str, Any]:
    if not isinstance(contract, dict):
        raise StrategyError("contract must be a JSON object")
    _validate_schema(contract, CONTRACT_SCHEMA_PATH, "contract")
    errors = validate_repair_contract_semantics(contract)
    if errors:
        raise StrategyError("contract semantic violation: " + "; ".join(errors))
    return contract


def validate_artifact(artifact: Any, *, contract: dict[str, Any]) -> dict[str, Any]:
    """Validate one Strategy Artifact strictly (schema + semantics)."""
    if not isinstance(artifact, dict):
        raise StrategyError("artifact must be a JSON object")
    _validate_schema(artifact, STRATEGY_SCHEMA_PATH, "artifact")

    def scan(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in FORBIDDEN_KEYS:
                    raise StrategyError(f"forbidden key {path + key!r} in artifact")
                scan(value, path + key + ".")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                scan(value, f"{path}{index}.")

    scan(artifact)
    pre = artifact["preconditions"]
    if pre.get("defect_class") != contract["defect_class"]:
        raise StrategyError("preconditions.defect_class does not match contract.defect_class")
    if artifact["guard"].get("site") != "defect_site":
        raise StrategyError("guard.site must be 'defect_site'")
    try:
        parse_intent(json.dumps(artifact["guard"]["predicate_ir"]))
    except IntentError as exc:
        raise StrategyError(f"guard.predicate_ir is not valid predicate-IR: {exc}") from exc
    plan = artifact["reject_plan"]
    seen_terminal = False
    for index, atom in enumerate(plan):
        action = atom["action"]
        if action not in ATOMS:
            raise StrategyError(f"reject_plan[{index}] unknown action {action!r}")
        if seen_terminal:
            raise StrategyError(f"reject_plan[{index}] appears after a terminal atom")
        if action == "write_stream":
            if atom.get("fd") not in (1, 2):
                raise StrategyError("write_stream.fd must be 1 or 2")
            if atom.get("message_ref") != "contract.reject_message":
                raise StrategyError("write_stream.message_ref must be 'contract.reject_message'")
        elif action in TERMINAL_ATOMS:
            seen_terminal = True
    if not seen_terminal:
        raise StrategyError(
            "reject_plan must end with a terminal atom (skip_site/branch_error_block/exit)"
        )
    provenance = artifact["provenance"]
    for key in ("prompt_sha256", "response_sha256"):
        if not _HEX64.match(str(provenance.get(key) or "")):
            raise StrategyError(f"provenance.{key} must be a lowercase sha256 hex digest")
    return {
        "valid": True,
        "strategy_id": artifact["strategy_id"],
        "atoms": [atom["action"] for atom in plan],
    }


def _zero_cave_usable(elf: ELF64, vaddr: int, size: int) -> bool:
    """True when [vaddr, vaddr+size) lies in an original executable, non-writable PT_LOAD."""
    for segment in elf.segments:
        if segment.p_type != PT_LOAD:
            continue
        if segment.p_vaddr <= vaddr and vaddr + size <= segment.p_vaddr + segment.p_filesz:
            return bool(segment.p_flags & PF_X) and not bool(segment.p_flags & PF_W)
    return False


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


def validate_successor_prefix(prefix: bytes) -> None:
    """Reject a clobbered successor prefix that cannot be replayed safely.

    Reuses the repository's proven successor-eviction validation: the prefix
    must be complete instructions, contain no control-flow / OS-transfer and no
    RIP-relative or absolute-address operand. Fail closed on any violation.
    """
    if not prefix:
        return
    try:
        _validate_successor_prefix(prefix)
    except DslError as exc:
        raise StrategyError(f"successor prefix is not safe to replay: {exc}") from exc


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
    """Compile the declared predicate + reject plan into a stub (never executes)."""
    try:
        form, length = _decode_non_call_instruction(instruction)
    except UnsupportedInstructionError as exc:
        raise StrategyError(str(exc)) from exc
    if len(instruction) != length:
        raise StrategyError("instruction bytes are not exactly one decoded instruction")
    site_bytes = elf.read_vaddr(site_vaddr, length)
    if site_bytes != instruction:
        raise StrategyError(
            "instruction bytes do not match the contract site_binding at its address"
        )
    if length > _SITE_PATCH_SIZE:
        replay = instruction
        return_target = site_vaddr + length
        patch_size = length
    else:
        replay = elf.read_vaddr(site_vaddr, _SITE_PATCH_SIZE)
        return_target = site_vaddr + _SITE_PATCH_SIZE
        patch_size = _SITE_PATCH_SIZE
        if length < _SITE_PATCH_SIZE:
            # E9 overwrites 5 bytes: bytes after the displaced instruction are
            # evicted with it and must be complete, relocatable instructions.
            validate_successor_prefix(replay[length:])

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
                raise StrategyError(
                    "write_stream needs a non-empty contract "
                    "stated_criteria.expected_invalid_stderr"
                )
            lines.extend(_write_lines(atom["fd"], len(message), write_atoms))
            write_atoms += 1
        elif action == "skip_site":
            lines.append(f"jmp {_RETURN_TARGET}")
        elif action == "branch_error_block":
            if error_block_vaddr is None:
                raise StrategyError(
                    "branch_error_block requires a recoverable frozen error block target"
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


def _load_context_inputs(
    context: dict[str, Any],
    artifact: Any,
    *,
    artifact_root: Path,
    strategy_bytes: bytes | None = None,
) -> tuple[bytes, dict[str, Any], dict[str, Any], str, str]:
    """Validate context/contract/artifact and load verified content-addressed bytes."""
    validate_context(context)
    if context["strategy"] is None:
        raise StrategyError("apply_strategy requires a frozen strategy artifact in the context")
    binary_bytes = _load_content_addressed(
        artifact_root,
        ref=context["binary"]["artifact_ref"],
        sha=context["binary"]["sha256"],
        size=context["binary"]["size"],
        label="binary",
    )
    contract_bytes = _load_content_addressed(
        artifact_root,
        ref=context["contract"]["artifact_ref"],
        sha=context["contract"]["sha256"],
        size=context["contract"]["size"],
        label="contract",
    )
    if strategy_bytes is not None:
        if not isinstance(strategy_bytes, (bytes, bytearray)):
            raise StrategyError("strategy_bytes must be immutable bytes")
        strategy_bytes = bytes(strategy_bytes)
        if len(strategy_bytes) != context["strategy"]["size"]:
            raise StrategyError("strategy_bytes length does not match context strategy size")
        if _sha256(strategy_bytes) != context["strategy"]["sha256"]:
            raise StrategyError("strategy_bytes SHA-256 does not match context strategy sha256")
    else:
        strategy_bytes = _load_content_addressed(
            artifact_root,
            ref=context["strategy"]["artifact_ref"],
            sha=context["strategy"]["sha256"],
            size=context["strategy"]["size"],
            label="strategy",
        )
    try:
        contract = json.loads(contract_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StrategyError(f"contract artifact is not valid JSON: {exc}") from exc
    validate_contract(contract)
    summary = context["contract"]
    for key in ("contract_id", "defect_class", "binary_sha256", "case_set_sha256"):
        if contract[key] != summary[key]:
            raise StrategyError(f"loaded contract {key} does not match context summary")
    if contract["binary_sha256"] != context["binary"]["sha256"]:
        raise StrategyError("loaded contract binary_sha256 does not match context binary")
    if contract["case_set_sha256"] != context["cases"]["case_set_sha256"]:
        raise StrategyError("loaded contract case_set_sha256 does not match context case set")
    if context["strategy"].get("schema") != "StrategyArtifactV1":
        raise StrategyError("context strategy schema must be StrategyArtifactV1")
    try:
        loaded_artifact = json.loads(strategy_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StrategyError(f"strategy artifact is not valid JSON: {exc}") from exc
    if loaded_artifact != artifact:
        raise StrategyError("artifact argument does not equal the frozen artifact bytes in context")
    summary_artifact = validate_artifact(artifact, contract=contract)
    return (
        binary_bytes,
        contract,
        summary_artifact,
        context_sha(context),
        context["strategy"]["sha256"],
    )


def apply_strategy(
    context: dict[str, Any],
    artifact: dict[str, Any],
    out_dir: str | Path,
    *,
    artifact_root: str | Path | None = None,
    parameters: dict[str, int] | None = None,
    strategy_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Validate, compile and apply one Strategy Artifact for an explicit context.

    context must satisfy S1InputContextV1; artifact must equal the frozen
    StrategyArtifactV1 stored at context.strategy.artifact_ref. Writes
    candidate.elf, strategy-manifest.json and strategy-artifact.json into
    out_dir. Never executes candidate and never emits a verdict.
    """
    root = Path(artifact_root) if artifact_root is not None else ROOT
    (binary_bytes, contract, summary, ctx_sha, artifact_sha) = _load_context_inputs(
        context,
        artifact,
        artifact_root=root,
        strategy_bytes=strategy_bytes,
    )
    params = parameters or {}
    out = Path(out_dir)
    image = binary_bytes
    image_sha = _sha256(image)
    if image_sha != context["binary"]["sha256"]:
        raise StrategyError("binary SHA-256 does not match context")

    allowed = contract["allowed_edits"]
    edit_names = set(allowed["edit_names"])
    if edit_names != {"patch_site", "stub_code"}:
        raise StrategyError(
            "RepairContractV1 allowed_edits must authorize exactly patch_site and stub_code"
        )
    if not (allowed["min_edits"] <= 2 <= allowed["max_edits"]):
        raise StrategyError(
            "RepairContractV1 allowed_edits bounds do not contain the two edits the engine emits"
        )

    stub_policy = contract["repair_policy"]["stub"]
    if stub_policy["arch"] != "x86-64" or stub_policy["relocation"] != "rip_relative":
        raise StrategyError("unsupported repair_policy.stub arch/relocation")
    stub_max = int(stub_policy["max_bytes"])
    if stub_max <= 0:
        raise StrategyError("repair_policy.stub.max_bytes must be positive")

    site_binding = contract["site_binding"]
    site_vaddr = int(site_binding["address"], 16)
    instruction = bytes.fromhex(site_binding["instruction_hex"])
    if not instruction:
        raise StrategyError("contract site_binding.instruction_hex is empty")
    operand_map = dict(
        site_binding.get("operand_map")
        or {
            "destination": "eax",
            "source": "rbp",
        }
    )
    if not operand_map:
        raise StrategyError("contract site_binding.operand_map must not be empty")
    site_source = site_binding["source"]

    try:
        original_elf = ELF64(image, source="<context-binary>")
    except ELFError as exc:
        raise StrategyError(f"cannot read context binary ELF: {exc}") from exc
    try:
        _decode_non_call_instruction(instruction)
    except UnsupportedInstructionError as exc:
        raise StrategyError(str(exc)) from exc
    if original_elf.read_vaddr(site_vaddr, len(instruction)) != instruction:
        raise StrategyError("contract site_binding instruction does not match the binary bytes")
    if original_elf.e_entry <= 0:
        raise StrategyError("context binary has no entry point")

    criteria = contract["stated_criteria"]
    message = str(criteria.get("expected_invalid_stderr") or "").encode("utf-8")
    uses_write = any(atom["action"] == "write_stream" for atom in artifact["reject_plan"])
    if uses_write and not message:
        raise StrategyError(
            "write_stream requires contract.stated_criteria.expected_invalid_stderr"
        )
    error_block_vaddr = None
    if any(atom["action"] == "branch_error_block" for atom in artifact["reject_plan"]):
        if not message:
            raise StrategyError(
                "branch_error_block requires contract.stated_criteria.expected_invalid_stderr"
            )
        try:
            from pipeline.repair.dsl import _recover_error_block

            error_block_vaddr = _recover_error_block(original_elf, message)
        except Exception:  # noqa: BLE001 - recovery is optional; atom fails closed
            error_block_vaddr = None
        if error_block_vaddr is None:
            raise StrategyError("could not recover the frozen error block from the binary")

    # Zero-cave path only (WS2b-1 declares no new-segment/injection support).
    needed = stub_max
    candidates = find_caves_in_segments(
        original_elf, min_size=needed, alignment=16, patch_sites=(site_vaddr,)
    )
    reachable = [
        cave
        for cave in candidates
        if fits_rel32(site_vaddr + _SITE_PATCH_SIZE, cave.vaddr)
        and _zero_cave_usable(original_elf, align_up(cave.vaddr, 16), needed)
    ]
    if not reachable:
        raise StrategyError(
            "no usable zero cave large enough for the contract stub budget; "
            "WS2b-1 supports zero-cave strategies only and refuses new segments/injection"
        )
    entry_vaddr = align_up(reachable[0].vaddr, 16)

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
        raise StrategyError(f"strategy compile failed: {exc}") from exc
    blob = stub["blob"]
    if len(blob) > stub_max:
        raise StrategyError(
            f"stub blob {len(blob)} bytes exceeds contract repair_policy.stub.max_bytes {stub_max}"
        )

    cave_offset = original_elf.vaddr_to_offset(entry_vaddr, len(blob))
    cave_original = original_elf.read_vaddr(entry_vaddr, len(blob))
    if any(cave_original):
        raise StrategyError("cave is not zero-filled; refusing to overwrite used bytes")
    patch_size = stub["patch_size"]
    redirect = encode_rel32_branch(0xE9, site_vaddr, entry_vaddr)
    site_offset = original_elf.vaddr_to_offset(site_vaddr, patch_size)
    candidate = bytearray(image)
    candidate[site_offset : site_offset + len(redirect)] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate = bytes(candidate)
    try:
        candidate_elf = ELF64(candidate, source="<candidate>")
    except ELFError as exc:
        raise StrategyError(f"candidate does not parse as ELF64: {exc}") from exc
    disp = int.from_bytes(candidate[site_offset + 1 : site_offset + 5], "little", signed=True)
    if site_vaddr + 5 + disp != entry_vaddr:
        raise StrategyError("site redirect self-check failed")

    edits: list[dict[str, Any]] = [
        {
            "name": "patch_site",
            "offset": site_offset,
            "length": len(redirect),
            "preimage": bytes(original_elf.read_vaddr(site_vaddr, len(redirect))).hex(),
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
    outside = 0
    for offset, (old_byte, new_byte) in enumerate(zip(image, candidate, strict=False)):
        if old_byte != new_byte and not any(lo <= offset < hi for lo, hi in allowed_ranges):
            outside += 1
    if outside:
        raise StrategyError(f"candidate changes {outside} bytes outside the declared edit ranges")
    original_site = original_elf.read_vaddr(site_vaddr, len(instruction))
    if original_site != instruction:
        raise StrategyError("displaced instruction bytes do not match contract site_binding")

    # Segment permission checks: no W+X, no new segments, entry unchanged.
    if candidate_elf.e_entry != original_elf.e_entry:
        raise StrategyError("candidate changed the entry point")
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
    if orig_loads != cand_loads:
        raise StrategyError("candidate changed the PT_LOAD layout")
    for segment in candidate_elf.segments:
        if segment.p_flags & PF_W and segment.p_flags & PF_X:
            raise StrategyError("candidate contains a W+X segment")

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
        "successor_prefix_safe_to_replay": True,
        "no_new_segments_and_no_wx": True,
        "entry_point_unchanged": True,
    }
    manifest = {
        "schema_version": 2,
        "kind": "s1-apply-record",
        "job_id": context["job_id"],
        "intake_mode": context["intake_mode"],
        "strategy_id": artifact["strategy_id"],
        "strategy_version": artifact["strategy_version"],
        "strategy_sha256": artifact_sha,
        "context_sha256": ctx_sha,
        "contract_sha256": context["contract"]["sha256"],
        "binary_sha256": image_sha,
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "site_vaddr": hex(site_vaddr),
        "site_instruction": instruction.hex(),
        "site_source": site_source,
        "site_function": site_binding["function"],
        "site_target": site_binding["target"],
        "instruction_length": stub["instruction_length"],
        "patch_size": patch_size,
        "cave_vaddr": hex(entry_vaddr),
        "cave_path": "zero_cave",
        "stub_code_hex": blob[: stub["code_size"]].hex(),
        "stub_data_hex": blob[stub["code_size"] :].hex(),
        "stub_data_len": stub["data_size"],
        "limits": {
            "max_stub_bytes": stub_max,
            "max_code_bytes": CODE_LIMIT,
            "max_data_bytes": DATA_LIMIT,
        },
        "stub_code_len": stub["code_size"],
        "stub_labels": {k: hex(v) for k, v in stub["labels"].items()},
        "reject_atoms": [atom["action"] for atom in artifact["reject_plan"]],
        "edits": edits,
        "original_sha256": image_sha,
        "candidate_sha256": _sha256(candidate),
        "checks": checks,
        "executed_on_host": False,
        "verdict": None,
    }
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
        "cave_path": "zero_cave",
        "injection": None,
        "context_sha256": ctx_sha,
        "contract_sha256": context["contract"]["sha256"],
        "strategy_sha256": artifact_sha,
        "job_id": context["job_id"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="apply one frozen StrategyArtifactV1 to an explicit S1InputContextV1"
    )
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, default=ROOT)
    parser.add_argument("--parameters", default="{}")
    args = parser.parse_args(argv)
    context = json.loads(args.context.read_text(encoding="utf-8"))
    artifact = json.loads(args.artifact.read_text(encoding="utf-8"))
    result = apply_strategy(
        context,
        artifact,
        args.out,
        artifact_root=args.artifact_root,
        parameters=json.loads(args.parameters),
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
