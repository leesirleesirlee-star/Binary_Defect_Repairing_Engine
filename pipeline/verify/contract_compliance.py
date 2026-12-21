"""Independent contract-compliance checker for WS2b S1 candidates (M3 verify).

WS2b-2 promotes the limited S1 compliance checker to pipeline/verify. It is
deliberately independent of pipeline/repair and of the engine's own claims:

  * it never imports the repair package, the legacy strategy engine or any
    repair helper;
  * it re-reads the frozen original binary and RepairContractV1 from
    content-addressed storage and recomputes their actual hashes;
  * it computes the actual candidate/manifest hashes and checks every binding
    (job, intake mode, context, binary, contract, case-set, strategy, candidate);
  * it replays the declared edits onto the original image and requires the
    result to equal the candidate byte-for-byte, with zero changed bytes outside
    the two declared edit ranges;
  * it re-derives patch_site (5-byte E9 to the stub), the zero-cave location,
    stub code/data split, reject-message bytes and ELF invariants (entry point,
    PT_LOAD layout, no W+X, unchanged size) directly from bytes and contract;
  * it independently requires the patch range to map uniquely onto an original
    executable, non-writable, file-backed PT_LOAD (RW-only or ambiguous
    mappings fail);
  * it independently decodes the contract site instruction itself (must be
    exactly one complete, relocatable, non-control-flow/OS-transfer,
    non-RIP-relative/non-absolute instruction) and any successor bytes clobbered
    by the 5-byte E9 (complete instruction boundary; no control-flow/
    OS-transfer/RIP-relative/absolute-address);
  * it verifies the stub starts with the original 5 replay bytes and performs
    a control-flow-graph reachability check proving a direct return jump to
    site_vaddr + 5 is reachable from the stub entry (linear presence of a decoy
    jump is not sufficient);
  * manifest "checks" and other engine self-report fields are recorded only as
    untrusted declarations and never contribute to a passed result.

Declared checker scope (fail closed): manifest schema_version=2,
kind="s1-apply-record", zero-cave strategy apply only, exactly two edits named
patch_site + stub_code, a 5-byte E9 patch, no injection/new segments, and a
RepairContractV1 with bounded_patch patch_site+stub_code, min_edits<=2<=max_edits,
x86-64 RIP-relative stub, forbid_new_segments=true. Inputs outside this scope
return status "unsupported"; missing inputs return "not_run"; a verdict of
"passed" is produced only when every independent check passes.

This is NOT a general binary-compliance verifier (WS3 generalises the checker).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from capstone import (  # noqa: E402
    CS_ARCH_X86,
    CS_GRP_CALL,
    CS_GRP_INT,
    CS_GRP_IRET,
    CS_GRP_JUMP,
    CS_GRP_RET,
    CS_MODE_64,
    Cs,
)
from capstone.x86 import (  # noqa: E402
    X86_OP_IMM,
    X86_OP_MEM,
    X86_REG_INVALID,
    X86_REG_RIP,
)

import schemas.ws2b0_semantics as wsem  # noqa: E402
from pipeline.verify.elf64 import ELF64, PF_W, PF_X, ELFError  # noqa: E402

CHECKER_ID = "contract_compliance@ws2b-2"
RECORD_SCHEMA_VERSION = "ContractComplianceRecordV1"
CONTEXT_SCHEMA_PATH = ROOT / "schemas/S1InputContextV1.schema.json"
CONTRACT_SCHEMA_PATH = ROOT / "schemas/RepairContractV1.schema.json"
ARTIFACT_PREFIX = "var/artifacts/sha256/"
MANIFEST_KIND = "s1-apply-record"
MANIFEST_SCHEMA_VERSION = 2
MAX_CODE_BYTES = 256  # declared checker implementation limit (matches stub limit)
MAX_DATA_BYTES = 64
SUPPORTED_EDIT_NAMES = ["patch_site", "stub_code"]
ALLOWED_ATOMS = ("write_stream", "skip_site", "branch_error_block", "exit")
TERMINAL_ATOMS = ("skip_site", "branch_error_block", "exit")
PATCH_SIZE = 5
CONTROL_FLOW_GROUPS = frozenset({CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET})
OS_TRANSFER_MNEMONICS = frozenset({"syscall", "sysenter", "sysexit", "sysret"})


class _InputMissing(Exception):
    """Required input is absent/unreadable => not_run, never passed."""


class _InputInvalid(Exception):
    """Input is malformed/unsafe => failed, never passed."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _validate_schema(doc: Any, schema_path: Path, label: str) -> list[str]:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path)
    )
    return [
        f"{label} at {'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}" for e in errors
    ]


def _capstone() -> Cs:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return md


def site_instruction_error(instruction: bytes) -> str | None:
    """Independently require the contract site instruction to be relocatable.

    Must decode as exactly one complete instruction and contain no control-flow
    group, OS-transfer mnemonic, RIP-relative operand or absolute-address
    operand. Engine support is not assumed; this mirrors the safety constraints
    on the verify side with Capstone.
    """
    if not instruction:
        return "site instruction is empty"
    md = _capstone()
    insns = list(md.disasm(bytes(instruction), 0))
    if len(insns) != 1 or insns[0].size != len(instruction):
        return "site instruction is not exactly one complete instruction"
    insn = insns[0]
    if insn.groups and (set(insn.groups) & CONTROL_FLOW_GROUPS):
        return "site instruction is control-flow and cannot be relocated"
    if insn.mnemonic in OS_TRANSFER_MNEMONICS:
        return "site instruction is an OS transfer and cannot be relocated"
    for op in insn.operands:
        if op.type == X86_OP_MEM:
            if op.mem.base == X86_REG_RIP:
                return "site instruction has a rip-relative operand"
            if op.mem.base == X86_REG_INVALID:
                return "site instruction has an absolute-address operand"
    return None


def successor_prefix_error(prefix: bytes) -> str | None:
    """Independently validate bytes clobbered by a 5-byte E9 patch.

    The prefix must decode to complete instructions (no partial instruction),
    contain no control-flow / OS-transfer instruction and no RIP-relative or
    absolute-address operand. Returns None when safe, otherwise a reason.
    """
    if not prefix:
        return None
    md = _capstone()
    insns = list(md.disasm(bytes(prefix), 0))
    if not insns or sum(insn.size for insn in insns) != len(prefix):
        return "successor prefix is not instruction-aligned"
    for insn in insns:
        if insn.groups and (set(insn.groups) & CONTROL_FLOW_GROUPS):
            return "successor prefix contains control-flow"
        if insn.mnemonic in OS_TRANSFER_MNEMONICS:
            return "successor prefix contains OS transfer"
        for op in insn.operands:
            if op.type == X86_OP_MEM:
                if op.mem.base == X86_REG_RIP:
                    return "successor prefix contains rip-relative operand"
                if op.mem.base == X86_REG_INVALID:
                    return "successor prefix contains absolute-address operand"
    return None


def site_segment_error(elf: ELF64, vaddr: int, size: int) -> str | None:
    """Return None when [vaddr, vaddr+size) maps uniquely to original X-only PT_LOAD."""
    covering = [
        seg
        for seg in elf.load_segments()
        if seg.p_vaddr <= vaddr and vaddr + size <= seg.p_vaddr + seg.p_memsz
    ]
    if not covering:
        return "patch range is not mapped by any PT_LOAD"
    if len(covering) > 1:
        return f"patch range has ambiguous PT_LOAD mappings ({len(covering)})"
    seg = covering[0]
    if vaddr + size > seg.p_vaddr + seg.p_filesz:
        return "patch range is not file-backed in its PT_LOAD"
    if not (seg.p_flags & PF_X):
        return f"patch range segment #{seg.index} is not executable"
    if seg.p_flags & PF_W:
        return f"patch range segment #{seg.index} is writable (W+X)"
    return None


def stub_return_target_error(code: bytes, cave_vaddr: int, return_target: int) -> str | None:
    """Prove a direct return jump to site_vaddr + 5 is reachable from entry.

    Linear disassembly alone is not enough: a decoy jump can appear after an
    unconditional branch that skips it. Build a small CFG over decoded stub
    instructions starting at cave_vaddr and only accept a reachable direct jmp
    whose immediate target is return_target. Calls, returns, OS transfers and
    indirect jumps are treated as dead ends (fail closed).
    """
    md = _capstone()
    insns = list(md.disasm(bytes(code), cave_vaddr))
    if not insns or sum(insn.size for insn in insns) != len(code):
        return "stub code does not decode to complete instructions"
    by_addr = {insn.address: insn for insn in insns}
    if cave_vaddr not in by_addr:
        return "stub entry does not decode"
    terminal = {
        "ret",
        "retf",
        "iret",
        "iretd",
        "iretq",
        "call",
        "syscall",
        "sysenter",
        "sysexit",
        "sysret",
        "int",
        "int3",
        "into",
        "ud2",
        "hlt",
    }

    def imm_target(insn: Any) -> int | None:
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                return int(op.imm)
        return None

    stack = [cave_vaddr]
    seen: set[int] = set()
    while stack:
        addr = stack.pop()
        if addr in seen:
            continue
        seen.add(addr)
        insn = by_addr.get(addr)
        if insn is None:
            continue
        fallthrough = addr + insn.size
        fall_addr = fallthrough if fallthrough in by_addr else None
        mnemonic = insn.mnemonic
        if mnemonic == "jmp":
            target = imm_target(insn)
            if target == return_target:
                return None
            if target is not None and target in by_addr:
                stack.append(target)
            continue
        if mnemonic in terminal:
            continue
        if insn.groups and (set(insn.groups) & CONTROL_FLOW_GROUPS):
            target = imm_target(insn)
            if target == return_target:
                return None
            if target is not None and target in by_addr:
                stack.append(target)
            if fall_addr is not None:
                stack.append(fall_addr)
            continue
        if fall_addr is not None:
            stack.append(fall_addr)
    return "stub has no reachable direct return jump to site_vaddr + 5"


def _load_artifact(root: Path, *, ref: Any, sha: Any, size: Any, label: str) -> bytes:
    """Independently load one content-addressed artifact with containment checks."""
    if not isinstance(ref, str) or not isinstance(sha, str) or len(sha) != 64:
        raise _InputInvalid(f"{label}: artifact_ref/sha256 is malformed")
    if not all(c in "0123456789abcdef" for c in sha):
        raise _InputInvalid(f"{label}: sha256 is not lowercase hex")
    if ref != ARTIFACT_PREFIX + sha:
        raise _InputInvalid(f"{label}: artifact_ref must be {ARTIFACT_PREFIX}<sha256>")
    parts = PurePosixPath(ref).parts
    if parts != ("var", "artifacts", "sha256", sha):
        raise _InputInvalid(f"{label}: artifact_ref does not have the expected shape")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise _InputInvalid(f"{label}: declared size is missing or invalid")
    base = Path(root).resolve()
    current = base
    for part in ("var", "artifacts", "sha256", sha):
        current = current / part
        if current.is_symlink():
            raise _InputInvalid(f"{label}: artifact path contains a symlink ({part})")
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise _InputMissing(f"{label}: artifact file is missing") from exc
    expected = base.joinpath("var", "artifacts", "sha256", sha)
    if resolved != expected or not resolved.is_relative_to(base):
        raise _InputInvalid(f"{label}: artifact escapes artifact_root containment")
    if resolved.parent != base / "var" / "artifacts" / "sha256":
        raise _InputInvalid(f"{label}: artifact escapes the content-addressed store")
    if not resolved.is_file():
        raise _InputInvalid(f"{label}: artifact is not a regular file")
    data = resolved.read_bytes()
    if len(data) != size:
        raise _InputInvalid(f"{label}: actual size {len(data)} != declared size {size}")
    if _sha256(data) != sha:
        raise _InputInvalid(f"{label}: actual SHA-256 != declared sha256")
    return data


def _empty_bindings() -> dict[str, Any]:
    return {
        "context_sha256": None,
        "binary_sha256": None,
        "contract_sha256": None,
        "case_set_sha256": None,
        "candidate_sha256": None,
        "manifest_sha256": None,
        "strategy_sha256": None,
    }


def _record(
    *,
    context: Any,
    status: str,
    checks: list[dict[str, Any]],
    bindings: dict[str, Any],
    unsupported_reasons: list[str],
    not_run_reasons: list[str],
    engine_declared_checks: Any = None,
    failure_reasons: list[str] | None = None,
) -> dict[str, Any]:
    failed = [item["id"] for item in checks if not item["passed"]]
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "checker": CHECKER_ID,
        "status": status,
        "compliant": status == "passed",
        "job_id": context.get("job_id") if isinstance(context, dict) else None,
        "intake_mode": context.get("intake_mode") if isinstance(context, dict) else None,
        "scope": {
            "manifest_kind": MANIFEST_KIND,
            "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
            "supported_edit_names": list(SUPPORTED_EDIT_NAMES),
            "patch": "5-byte E9 to zero cave",
            "injection": "unsupported (zero-cave only)",
            "max_code_bytes": MAX_CODE_BYTES,
            "max_data_bytes": MAX_DATA_BYTES,
            "general_verifier": False,
        },
        "bindings": bindings,
        "checks": checks,
        "failed": failed,
        "failure_reasons": list(failure_reasons or []),
        "unsupported_reasons": list(unsupported_reasons),
        "not_run_reasons": list(not_run_reasons),
        "engine_declared_checks": engine_declared_checks,
        "engine_self_report_trusted": False,
    }


def check_candidate(
    *,
    context: dict[str, Any],
    candidate_path: str | Path | None,
    manifest_path: str | Path | None,
    artifact_root: str | Path | None = None,
) -> dict[str, Any]:
    """Independently check one S1 candidate against its frozen context/contract."""
    root = Path(artifact_root) if artifact_root is not None else ROOT
    checks: list[dict[str, Any]] = []
    unsupported: list[str] = []
    not_run: list[str] = []
    failure_reasons: list[str] = []
    bindings = _empty_bindings()
    engine_claims: Any = None

    def finish(status: str) -> dict[str, Any]:
        return _record(
            context=context,
            status=status,
            checks=checks,
            bindings=bindings,
            unsupported_reasons=unsupported,
            not_run_reasons=not_run,
            engine_declared_checks=engine_claims,
            failure_reasons=failure_reasons,
        )

    # ---- presence: missing candidate/manifest => not_run, never passed ----
    if candidate_path is None or manifest_path is None:
        not_run.append("candidate_path and manifest_path are required")
        return finish("not_run")
    candidate_file = Path(candidate_path)
    manifest_file = Path(manifest_path)
    if not candidate_file.is_file():
        not_run.append("candidate file is missing")
        return finish("not_run")
    if not manifest_file.is_file():
        not_run.append("manifest file is missing")
        return finish("not_run")
    try:
        candidate = candidate_file.read_bytes()
        manifest_bytes = manifest_file.read_bytes()
    except OSError as exc:
        not_run.append(f"candidate/manifest unreadable: {exc}")
        return finish("not_run")
    bindings["candidate_sha256"] = _sha256(candidate)
    bindings["manifest_sha256"] = _sha256(manifest_bytes)

    # ---- context and manifest structure ----
    if not isinstance(context, dict):
        _check(checks, "context_schema_valid", False, "context must be a JSON object")
        return finish("failed")
    context_schema_errors = _validate_schema(context, CONTEXT_SCHEMA_PATH, "context")
    context_semantic_errors = wsem.validate_input_context_semantics(context)
    _check(checks, "context_schema_valid", not context_schema_errors, context_schema_errors[:2])
    _check(
        checks, "context_semantics_valid", not context_semantic_errors, context_semantic_errors[:2]
    )
    try:
        bindings["context_sha256"] = wsem.context_sha(context)
    except Exception as exc:  # noqa: BLE001
        bindings["context_sha256"] = None
        _check(checks, "context_hash_computable", False, str(exc)[:120])
    if context_schema_errors or context_semantic_errors:
        return finish("failed")
    bindings["case_set_sha256"] = context["cases"]["case_set_sha256"]
    bindings["binary_sha256"] = context["binary"]["sha256"]
    bindings["contract_sha256"] = context["contract"]["sha256"]
    bindings["strategy_sha256"] = context["strategy"]["sha256"] if context.get("strategy") else None

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("manifest must be a JSON object")
        _check(checks, "manifest_parses_json", True)
    except Exception as exc:  # noqa: BLE001
        _check(checks, "manifest_parses_json", False, str(exc)[:160])
        return finish("failed")
    engine_claims = manifest.get("checks")
    if not isinstance(engine_claims, dict):
        engine_claims = None
    if (
        manifest.get("kind") != MANIFEST_KIND
        or manifest.get("schema_version") != MANIFEST_SCHEMA_VERSION
    ):
        unsupported.append(
            f"manifest kind/schema_version {manifest.get('kind')!r}/"
            f"{manifest.get('schema_version')!r} is not {MANIFEST_KIND}/"
            f"{MANIFEST_SCHEMA_VERSION}"
        )
        return finish("unsupported")

    # ---- independent artifact loading: binary + contract ----
    try:
        binary = _load_artifact(
            root,
            ref=context["binary"]["artifact_ref"],
            sha=context["binary"]["sha256"],
            size=context["binary"]["size"],
            label="binary",
        )
    except _InputMissing as exc:
        not_run.append(str(exc))
        return finish("not_run")
    except _InputInvalid as exc:
        _check(checks, "binary_artifact_integrity", False, str(exc)[:160])
        failure_reasons.append(str(exc))
        return finish("failed")
    try:
        contract_bytes = _load_artifact(
            root,
            ref=context["contract"]["artifact_ref"],
            sha=context["contract"]["sha256"],
            size=context["contract"]["size"],
            label="contract",
        )
    except _InputMissing as exc:
        not_run.append(str(exc))
        return finish("not_run")
    except _InputInvalid as exc:
        _check(checks, "contract_artifact_integrity", False, str(exc)[:160])
        failure_reasons.append(str(exc))
        return finish("failed")
    if _sha256(binary) != context["binary"]["sha256"]:
        _check(checks, "binary_artifact_integrity", False, "recomputed sha mismatch")
        failure_reasons.append("binary artifact hash mismatch")
        return finish("failed")
    _check(checks, "binary_artifact_integrity", True, _sha256(binary)[:16])
    _check(checks, "contract_artifact_integrity", True, _sha256(contract_bytes)[:16])

    try:
        contract = json.loads(contract_bytes.decode("utf-8"))
        _check(checks, "contract_parses_json", True)
    except Exception as exc:  # noqa: BLE001
        _check(checks, "contract_parses_json", False, str(exc)[:160])
        return finish("failed")
    contract_schema_errors = _validate_schema(contract, CONTRACT_SCHEMA_PATH, "contract")
    contract_semantic_errors = wsem.validate_repair_contract_semantics(contract)
    _check(
        checks, "contract_satisfies_schema", not contract_schema_errors, contract_schema_errors[:2]
    )
    _check(
        checks,
        "contract_semantics_valid",
        not contract_semantic_errors,
        contract_semantic_errors[:2],
    )
    if contract_schema_errors or contract_semantic_errors:
        failure_reasons.extend(contract_schema_errors[:2] + contract_semantic_errors[:2])
        return finish("failed")

    _check(
        checks,
        "contract_matches_context_summary",
        all(
            contract[key] == context["contract"][key]
            for key in ("contract_id", "defect_class", "binary_sha256", "case_set_sha256")
        ),
        "contract_id/defect_class/binary_sha256/case_set_sha256",
    )
    _check(
        checks,
        "original_binary_sha256_matches_contract",
        _sha256(binary) == contract["binary_sha256"],
        contract["binary_sha256"][:16],
    )
    _check(
        checks,
        "original_binary_sha256_matches_context",
        _sha256(binary) == context["binary"]["sha256"],
        context["binary"]["sha256"][:16],
    )
    _check(
        checks,
        "contract_sha256_matches_context",
        _sha256(contract_bytes) == context["contract"]["sha256"],
        context["contract"]["sha256"][:16],
    )
    _check(
        checks,
        "contract_case_set_matches_context",
        contract["case_set_sha256"] == context["cases"]["case_set_sha256"],
        context["cases"]["case_set_sha256"][:16],
    )

    # ---- manifest identity / bindings (actual hashes recomputed above) ----
    actual = {
        "binary_sha256": _sha256(binary),
        "contract_sha256": _sha256(contract_bytes),
        "candidate_sha256": _sha256(candidate),
        "manifest_sha256": _sha256(manifest_bytes),
        "context_sha256": bindings["context_sha256"],
        "case_set_sha256": context["cases"]["case_set_sha256"],
        "strategy_sha256": bindings["strategy_sha256"],
    }

    def _matches(field: str, key: str) -> bool:
        return manifest.get(field) == actual[key]

    identity_checks = {
        "manifest_job_id_matches": manifest.get("job_id") == context.get("job_id"),
        "manifest_intake_mode_matches": (manifest.get("intake_mode") == context.get("intake_mode")),
        "manifest_context_binding_matches": _matches("context_sha256", "context_sha256"),
        "manifest_binary_binding_matches": _matches("binary_sha256", "binary_sha256"),
        "manifest_contract_binding_matches": _matches("contract_sha256", "contract_sha256"),
        "manifest_case_set_binding_matches": _matches("case_set_sha256", "case_set_sha256"),
        "manifest_strategy_binding_matches": _matches("strategy_sha256", "strategy_sha256"),
        "manifest_original_sha256_matches": _matches("original_sha256", "binary_sha256"),
        "manifest_candidate_sha256_matches": _matches("candidate_sha256", "candidate_sha256"),
        "manifest_declares_no_execution_or_verdict": (
            manifest.get("executed_on_host") is False and manifest.get("verdict") is None
        ),
    }
    for name, passed in identity_checks.items():
        if not _check(checks, name, passed, "independent hash/binding check"):
            failure_reasons.append(name)

    # ---- manifest shape / declared checker scope ----
    allowed = contract["allowed_edits"]
    if allowed.get("mode") != "bounded_patch":
        unsupported.append("contract allowed_edits.mode is not bounded_patch")
    if set(allowed.get("edit_names") or []) != set(SUPPORTED_EDIT_NAMES):
        unsupported.append("contract allowed_edits.edit_names is not exactly patch_site+stub_code")
    if not (int(allowed.get("min_edits", 0)) <= 2 <= int(allowed.get("max_edits", 0))):
        unsupported.append("contract allowed_edits bounds do not contain 2 edits")
    stub_policy = contract["repair_policy"]["stub"]
    if stub_policy.get("arch") != "x86-64" or stub_policy.get("relocation") != "rip_relative":
        unsupported.append(
            "contract repair_policy.stub arch/relocation is outside the checker scope"
        )
    if manifest.get("cave_path") != "zero_cave":
        unsupported.append(f"cave_path {manifest.get('cave_path')!r} is not zero_cave")
    if manifest.get("injection") is not None:
        unsupported.append("manifest declares injection; checker supports zero-cave only")
    if manifest.get("patch_size") != PATCH_SIZE:
        unsupported.append(f"patch_size {manifest.get('patch_size')!r} is not 5-byte E9")
    raw_edits = manifest.get("edits")
    if (
        not isinstance(raw_edits, list)
        or sorted(e.get("name") for e in raw_edits if isinstance(e, dict)) != SUPPORTED_EDIT_NAMES
    ):
        unsupported.append("manifest edits are not exactly patch_site+stub_code")
    raw_atoms = manifest.get("reject_atoms")
    if not isinstance(raw_atoms, list) or not raw_atoms:
        unsupported.append("manifest reject_atoms is missing/empty")
    elif any(atom not in ALLOWED_ATOMS for atom in raw_atoms):
        unsupported.append("manifest reject_atoms contains an unknown atom")
    elif raw_atoms[-1] not in TERMINAL_ATOMS:
        unsupported.append("manifest reject_atoms does not end with a terminal atom")
    if failure_reasons:
        return finish("failed")
    if unsupported:
        return finish("unsupported")

    # ---- independent ELF parsing + site/contract binding ----
    try:
        original_elf = ELF64.from_bytes(binary, source="<original>")
        candidate_elf = ELF64.from_bytes(candidate, source="<candidate>")
        _check(checks, "original_and_candidate_parse_as_elf64", True)
    except (ELFError, ValueError) as exc:
        _check(checks, "original_and_candidate_parse_as_elf64", False, str(exc)[:160])
        failure_reasons.append("ELF parse failure")
        return finish("failed")

    site_binding = contract["site_binding"]
    site_vaddr = int(site_binding["address"], 16)
    instruction = bytes.fromhex(site_binding["instruction_hex"])
    try:
        site_off = original_elf.vaddr_to_offset(site_vaddr, PATCH_SIZE)
        original_site_instruction = original_elf.read_vaddr(site_vaddr, len(instruction))
    except ELFError as exc:
        _check(checks, "contract_site_maps_in_original_binary", False, str(exc)[:160])
        failure_reasons.append("site mapping failure")
        return finish("failed")
    _check(checks, "contract_site_maps_in_original_binary", True, hex(site_vaddr))
    seg_error = site_segment_error(original_elf, site_vaddr, PATCH_SIZE)
    if not _check(
        checks,
        "patch_site_in_unique_original_executable_pt_load",
        seg_error is None,
        seg_error or hex(site_vaddr),
    ):
        failure_reasons.append("patch site executable mapping check failed")
    _check(
        checks,
        "original_site_bytes_match_contract",
        original_site_instruction == instruction,
        instruction.hex(),
    )
    site_error = site_instruction_error(instruction)
    _check(
        checks,
        "site_instruction_complete_relocatable_non_control_flow",
        site_error is None,
        site_error or instruction.hex(),
    )
    _check(
        checks,
        "site_instruction_fits_patch_window",
        len(instruction) <= PATCH_SIZE,
        f"{len(instruction)} bytes",
    )
    if len(instruction) < PATCH_SIZE:
        successor = original_elf.read_vaddr(
            site_vaddr + len(instruction), PATCH_SIZE - len(instruction)
        )
        successor_error = successor_prefix_error(successor)
        _check(
            checks,
            "successor_prefix_complete_and_relocatable",
            successor_error is None,
            successor_error or successor.hex(),
        )
    else:
        _check(checks, "successor_prefix_complete_and_relocatable", True, "no successor bytes")
    manifest_site = {
        "site_vaddr": manifest.get("site_vaddr"),
        "site_instruction": manifest.get("site_instruction"),
        "site_source": manifest.get("site_source"),
        "site_function": manifest.get("site_function"),
        "site_target": manifest.get("site_target"),
        "patch_size": manifest.get("patch_size"),
    }
    expected_site = {
        "site_vaddr": hex(site_vaddr),
        "site_instruction": instruction.hex(),
        "site_source": site_binding["source"],
        "site_function": site_binding["function"],
        "site_target": site_binding["target"],
        "patch_size": PATCH_SIZE,
    }
    _check(
        checks,
        "manifest_site_binding_matches_contract",
        all(manifest_site[k] == expected_site[k] for k in expected_site),
        manifest_site,
    )
    _check(
        checks,
        "manifest_instruction_length_matches_contract",
        manifest.get("instruction_length") == len(instruction),
        manifest.get("instruction_length"),
    )
    _check(
        checks,
        "manifest_cave_vaddr_present",
        isinstance(manifest.get("cave_vaddr"), str) and manifest["cave_vaddr"].startswith("0x"),
        manifest.get("cave_vaddr"),
    )
    cave_vaddr = int(str(manifest.get("cave_vaddr", "0x0")), 16)

    # ---- declared edits: independent range/image validation ----
    edits = raw_edits
    ranges: list[tuple[int, int]] = []
    edits_valid = True
    edit_evidence = []
    parsed_edits: list[dict[str, Any]] = []
    for edit in edits:
        try:
            offset = int(edit["offset"])
            length = int(edit["length"])
            pre = bytes.fromhex(str(edit["preimage"]))
            post = bytes.fromhex(str(edit["postimage"]))
            if (
                length <= 0
                or offset < 0
                or offset + length > len(candidate)
                or len(pre) != length
                or len(post) != length
            ):
                edits_valid = False
            else:
                parsed_edits.append(
                    {
                        "name": edit.get("name"),
                        "offset": offset,
                        "length": length,
                        "pre": pre,
                        "post": post,
                    }
                )
            ranges.append((offset, offset + length))
            edit_evidence.append(f"{edit.get('name')}@{hex(offset)}+{length}")
        except Exception:  # noqa: BLE001
            edits_valid = False
    _check(
        checks,
        "edit_names_whitelisted",
        sorted(e.get("name") for e in edits) == SUPPORTED_EDIT_NAMES,
        str([e.get("name") for e in edits]),
    )
    _check(checks, "edit_ranges_valid_and_within_candidate", edits_valid, edit_evidence)
    ranges_sorted = sorted(ranges)
    _check(
        checks,
        "edit_ranges_no_overlap",
        len(ranges_sorted) == 2
        and not any(
            ranges_sorted[i][1] > ranges_sorted[i + 1][0] for i in range(len(ranges_sorted) - 1)
        ),
        str(ranges_sorted),
    )
    if len(parsed_edits) != 2:
        failure_reasons.append("edits could not be parsed")
        return finish("failed")

    patch_edit = next((e for e in parsed_edits if e["name"] == "patch_site"), None)
    stub_edit = next((e for e in parsed_edits if e["name"] == "stub_code"), None)
    if patch_edit is None or stub_edit is None:
        failure_reasons.append("missing patch_site/stub_code edit")
        return finish("failed")

    # ---- patch_site: 5-byte E9 redirect at contract site to cave ----
    patch_ok = False
    patch_evidence = "invalid"
    try:
        post = patch_edit["post"]
        if post[0] == 0xE9 and patch_edit["length"] == PATCH_SIZE:
            disp = int.from_bytes(post[1:5], "little", signed=True)
            target = site_vaddr + PATCH_SIZE + disp
            patch_ok = (
                patch_edit["offset"] == site_off
                and patch_edit["pre"] == original_elf.read_vaddr(site_vaddr, PATCH_SIZE)
                and target == cave_vaddr
            )
            patch_evidence = f"offset={hex(patch_edit['offset'])} target={hex(target)}"
    except Exception as exc:  # noqa: BLE001
        patch_evidence = str(exc)[:120]
    _check(checks, "patch_site_is_contract_site_e9_redirect_to_cave", patch_ok, patch_evidence)

    # ---- stub_code: inside original executable non-writable zero cave ----
    stub_post = stub_edit["post"]
    stub_off = stub_edit["offset"]
    stub_ok = False
    cave_evidence = "invalid"
    try:
        want_off = original_elf.vaddr_to_offset(cave_vaddr, len(stub_post))
        original_cave = original_elf.read_vaddr(cave_vaddr, len(stub_post))
        cave_segment = None
        for segment in original_elf.load_segments():
            if (
                segment.p_vaddr <= cave_vaddr
                and cave_vaddr + len(stub_post) <= segment.p_vaddr + segment.p_filesz
            ):
                cave_segment = segment
                break
        cave_flags_ok = (
            cave_segment is not None
            and bool(cave_segment.p_flags & PF_X)
            and not bool(cave_segment.p_flags & PF_W)
        )
        stub_ok = (
            stub_off == want_off
            and stub_edit["pre"] == original_cave
            and all(b == 0 for b in original_cave)
            and cave_flags_ok
        )
        cave_evidence = (
            f"offset={hex(stub_off)} expected={hex(want_off)} "
            f"zero_cave={all(b == 0 for b in original_cave)} "
            f"exec_nonwritable={cave_flags_ok}"
        )
    except Exception as exc:  # noqa: BLE001
        cave_evidence = str(exc)[:140]
    _check(checks, "stub_code_in_original_executable_zero_cave", stub_ok, cave_evidence)

    # ---- independent reconstruction and change-set ----
    try:
        reconstructed = bytearray(binary) + b"\x00" * max(0, len(candidate) - len(binary))
        for edit in parsed_edits:
            if binary[edit["offset"] : edit["offset"] + edit["length"]] != edit["pre"]:
                raise ValueError(f"{edit['name']} preimage does not match original bytes")
            reconstructed[edit["offset"] : edit["offset"] + edit["length"]] = edit["post"]
        reconstructed_bytes = bytes(reconstructed)
        _check(checks, "declared_edits_replay_without_error", True)
        _check(
            checks,
            "candidate_reconstructed_from_original_and_manifest",
            reconstructed_bytes == candidate,
            _sha256(reconstructed_bytes)[:16],
        )
    except Exception as exc:  # noqa: BLE001
        _check(checks, "declared_edits_replay_without_error", False, str(exc)[:160])
        _check(checks, "candidate_reconstructed_from_original_and_manifest", False, "replay failed")

    allowed_ranges = [(e["offset"], e["offset"] + e["length"]) for e in parsed_edits]
    if len(candidate) == len(binary):
        outside = sum(
            1
            for offset, (a, b) in enumerate(zip(binary, candidate, strict=True))
            if a != b and not any(lo <= offset < hi for lo, hi in allowed_ranges)
        )
    else:
        outside = -1
    _check(
        checks, "no_changed_bytes_outside_declared_edits", outside == 0, f"outside_bytes={outside}"
    )
    _check(
        checks,
        "candidate_size_unchanged",
        len(candidate) == len(binary),
        f"{len(binary)}->{len(candidate)}",
    )

    # ---- ELF invariants on the actual candidate ----
    _check(
        checks,
        "candidate_entry_point_unchanged",
        candidate_elf.e_entry == original_elf.e_entry,
        hex(original_elf.e_entry),
    )
    orig_loads = [
        (
            s.index,
            s.p_type,
            s.p_flags,
            s.p_offset,
            s.p_vaddr,
            s.p_paddr,
            s.p_filesz,
            s.p_memsz,
            s.p_align,
        )
        for s in original_elf.program_headers
    ]
    cand_loads = [
        (
            s.index,
            s.p_type,
            s.p_flags,
            s.p_offset,
            s.p_vaddr,
            s.p_paddr,
            s.p_filesz,
            s.p_memsz,
            s.p_align,
        )
        for s in candidate_elf.program_headers
    ]
    _check(
        checks,
        "candidate_program_headers_unchanged",
        orig_loads == cand_loads,
        f"{len(orig_loads)}->{len(cand_loads)}",
    )
    _check(
        checks,
        "candidate_has_no_wx_segment",
        not any(
            bool(s.p_flags & PF_W) and bool(s.p_flags & PF_X) for s in candidate_elf.program_headers
        ),
        "all program headers",
    )

    # ---- stub code/data split, replay prefix, return address, bounds ----
    expected_replay = original_elf.read_vaddr(site_vaddr, PATCH_SIZE)
    try:
        stub_code_actual = bytes.fromhex(str(manifest.get("stub_code_hex", "")))
        stub_data_actual = bytes.fromhex(str(manifest.get("stub_data_hex", "")))
        split_ok = (
            stub_code_actual + stub_data_actual == stub_post
            and manifest.get("stub_code_len") == len(stub_code_actual)
            and manifest.get("stub_data_len") == len(stub_data_actual)
        )
    except Exception:  # noqa: BLE001
        stub_code_actual = b""
        stub_data_actual = b""
        split_ok = False
    _check(
        checks,
        "stub_code_data_split_matches_manifest",
        split_ok,
        f"code={len(stub_code_actual)} data={len(stub_data_actual)}",
    )
    _check(
        checks,
        "stub_replay_bytes_match_original_site_bytes",
        stub_post[:PATCH_SIZE] == expected_replay,
        f"first5={stub_post[:PATCH_SIZE].hex()}",
    )
    return_target = site_vaddr + PATCH_SIZE
    return_error = (
        stub_return_target_error(stub_code_actual, cave_vaddr, return_target)
        if split_ok
        else "stub split invalid"
    )
    _check(
        checks,
        "stub_returns_to_site_plus_5",
        return_error is None,
        return_error or hex(return_target),
    )
    try:
        stub_max = int(stub_policy["max_bytes"])
        _check(
            checks,
            "stub_within_contract_bounds",
            len(stub_post) <= stub_max
            and 0 < len(stub_code_actual) <= MAX_CODE_BYTES
            and len(stub_data_actual) <= MAX_DATA_BYTES,
            f"total={len(stub_post)}/{stub_max} code={len(stub_code_actual)}/{MAX_CODE_BYTES} "
            f"data={len(stub_data_actual)}/{MAX_DATA_BYTES}",
        )
    except Exception:  # noqa: BLE001
        _check(checks, "stub_within_contract_bounds", False, "unparseable stub budget")

    expected_message = str(contract["stated_criteria"].get("expected_invalid_stderr") or "").encode(
        "utf-8"
    )
    uses_write = "write_stream" in raw_atoms
    expected_data = expected_message if uses_write else b""
    actual_data = (
        bytes.fromhex(str(manifest.get("stub_data_hex", "")))
        if isinstance(manifest.get("stub_data_hex"), str)
        else None
    )
    data_len = len(actual_data) if actual_data is not None else None
    _check(
        checks,
        "reject_message_data_matches_contract",
        actual_data == expected_data and (uses_write is False or bool(expected_message)),
        f"write_stream={uses_write} data_len={data_len}",
    )
    if not isinstance(raw_atoms, list) or len(raw_atoms) > 8:
        _check(checks, "reject_atoms_shape_valid", False, "atoms missing or >8")
    else:
        seen_terminal = False
        atoms_ok = True
        for atom in raw_atoms:
            if atom not in ALLOWED_ATOMS:
                atoms_ok = False
            if seen_terminal:
                atoms_ok = False
            if atom in TERMINAL_ATOMS:
                seen_terminal = True
        _check(checks, "reject_atoms_shape_valid", atoms_ok and seen_terminal, raw_atoms)

    # ---- status ----
    failed_after = [item["id"] for item in checks if not item["passed"]]
    if failed_after:
        failure_reasons.extend(
            f"check_failed:{name}"
            for name in failed_after
            if f"check_failed:{name}" not in failure_reasons
        )
        status = "failed"
    else:
        status = "passed"
    return finish(status)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="WS2b-2 independent contract compliance for one S1 candidate"
    )
    parser.add_argument("--context", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact-root", type=Path, default=ROOT)
    args = parser.parse_args(argv)
    try:
        context = json.loads(args.context.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(
            json.dumps(
                {"checker": CHECKER_ID, "status": "failed", "error": f"context unreadable: {exc}"}
            )
        )
        return 1
    record = check_candidate(
        context=context,
        candidate_path=args.candidate,
        manifest_path=args.manifest,
        artifact_root=args.artifact_root,
    )
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0 if record["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
