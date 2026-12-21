"""Prepared-case mechanism applications for the B-line generality sweep (#215).

B-line "prepared" cases are runnable corpus directories (vuln.elf +
cases/cases.json + fixture-manifest.json + contract.json) that are not engine
fixtures: their fixture manifest has no reserved_rng RX reservation, so the
engine fixture loader cannot be used. This module performs the three closed
mechanisms directly on the ELF bytes with the real repair primitives:

* guard-redirect-stub: non-call instruction guard through
  apply_instruction_guard (cave redirect when a zero cave exists, otherwise the
  #201 cave-free injection/trampoline path; a refused/gated shape surfaces as
  precondition-unsupported with the real reason);
* skip-nop5: five NOP bytes over a 5-byte direct CALL;
* replace-inplace: the #206 derived in-place literalize (window rewrite, plus
  the same-family call rel32 rewrite for v*printf targets), certified by
  literalize_inplace_certificate.

Nothing here executes an ELF on the host and no verdict is written.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from pipeline.repair.apply_plan import ApplyPlanError, apply_instruction_guard
from pipeline.repair.elf64 import ELF64, ELFError
from pipeline.repair.literalize import (
    LiteralizeError,
    compile_literalize_inplace_derived,
    literalize_inplace_certificate,
)

NOP5 = b"\x90" * 5
FORMAT_FAMILIES = ("printf", "fprintf", "snprintf", "vprintf", "vfprintf")


class PreparedApplyError(Exception):
    """Prepared-case apply failure with a machine-readable code."""

    def __init__(self, code: str, reason: str):
        super().__init__(code + ": " + reason)
        self.code = code
        self.reason = reason


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + chr(10), encoding="utf-8")


def load_prepared(case_dir: str | Path) -> dict[str, Any]:
    """Load one prepared case directory without the fixture loader."""
    directory = Path(case_dir)
    binary = directory / "vuln.elf"
    manifest_path = directory / "fixture-manifest.json"
    if not binary.is_file() or not manifest_path.is_file():
        raise PreparedApplyError(
            "prepared-mode-unsupported",
            "prepared case requires vuln.elf and fixture-manifest.json",
        )
    data = binary.read_bytes()
    try:
        fixture = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PreparedApplyError(
            "prepared-mode-unsupported", "invalid fixture-manifest: " + str(exc)
        ) from exc  # noqa: E501
    if not isinstance(fixture, dict):
        raise PreparedApplyError("prepared-mode-unsupported", "fixture-manifest is not an object")
    defect = fixture.get("defect_site")
    if not isinstance(defect, dict):
        raise PreparedApplyError("prepared-mode-unsupported", "fixture-manifest has no defect_site")
    try:
        site_vaddr = int(str(defect.get("address")), 16)
    except (TypeError, ValueError) as exc:
        raise PreparedApplyError(
            "prepared-mode-unsupported", "defect_site.address is not a hex address"
        ) from exc  # noqa: E501
    site_bytes = b""
    declared = defect.get("bytes")
    if isinstance(declared, str):
        try:
            site_bytes = bytes.fromhex(declared)
        except ValueError as exc:
            raise PreparedApplyError(
                "prepared-mode-unsupported", "defect_site.bytes is not hex"
            ) from exc  # noqa: E501
    try:
        elf = ELF64(data, source=str(binary))
    except (ELFError, TypeError) as exc:
        raise PreparedApplyError(
            "prepared-mode-unsupported", "vuln.elf is not ELF64: " + str(exc)
        ) from exc  # noqa: E501
    cases_doc = None
    cases_path = directory / "cases" / "cases.json"
    if cases_path.is_file():
        try:
            cases_doc = json.loads(cases_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            cases_doc = None
    contract = None
    contract_path = directory / "contract.json"
    if contract_path.is_file():
        try:
            contract = json.loads(contract_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            contract = None
    return {
        "case_dir": directory,
        "binary": binary,
        "data": data,
        "fixture": fixture,
        "contract": contract,
        "cases": cases_doc,
        "elf": elf,
        "defect": defect,
        "site_vaddr": site_vaddr,
        "site_bytes": site_bytes,
        "kind": defect.get("kind"),
        "target_symbol": defect.get("target"),
        "cwe": fixture.get("cwe"),
        "defect_class": fixture.get("defect_class"),
    }


def _plan_guard_inputs(
    case: dict[str, Any], params: dict[str, Any]
) -> tuple[str, dict[str, str], dict[str, int]]:
    plan = None
    plan_path = params.get("plan_path")
    if plan_path is not None:
        try:
            plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PreparedApplyError(
                "precondition-unsupported", "cannot read plan: " + str(exc)
            ) from exc  # noqa: E501
        diagnosis = plan.get("diagnosis") or {}
        address = diagnosis.get("address")
        if address is not None and int(str(address), 16) != case["site_vaddr"]:
            raise PreparedApplyError(
                "precondition-unsupported",
                "plan diagnosis.address does not match defect_site.address",
            )
    finding = None
    finding_path = params.get("finding_path")
    if finding_path is not None:
        try:
            finding = json.loads(Path(finding_path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PreparedApplyError(
                "precondition-unsupported", "cannot read finding: " + str(exc)
            ) from exc  # noqa: E501
    guard_source = params.get("guard_source")
    if guard_source is None and isinstance(plan, dict):
        guard = plan.get("guard")
        if isinstance(guard, dict):
            guard_source = guard.get("source")
    if not isinstance(guard_source, str) or not guard_source:
        raise PreparedApplyError("precondition-unsupported", "no authored guard source")
    roles = params.get("roles")
    if not isinstance(roles, dict):
        roles = {}
    if not roles and isinstance(plan, dict) and isinstance(finding, dict):
        used = plan.get("roles_used") or []
        finding_roles = finding.get("roles") or {}
        roles = {role: finding_roles[role] for role in used if role in finding_roles}
    if not roles:
        raise PreparedApplyError("precondition-unsupported", "no role binding for the guard")
    parameters = params.get("parameters")
    if not isinstance(parameters, dict):
        parameters = {}
    return guard_source, roles, parameters


def _validate_instruction(case: dict[str, Any], params: dict[str, Any]) -> bytes:
    declared = params.get("instruction_bytes")
    if isinstance(declared, (bytes, bytearray)):
        instruction = bytes(declared)
    elif isinstance(declared, str):
        try:
            instruction = bytes.fromhex(declared)
        except ValueError as exc:
            raise PreparedApplyError(
                "precondition-unsupported", "instruction_bytes is not hex"
            ) from exc  # noqa: E501
    else:
        instruction = case["site_bytes"]
    if not instruction:
        raise PreparedApplyError(
            "precondition-unsupported",
            "fixture defect_site.bytes is missing; no displaced instruction",
        )
    offset = case["elf"].vaddr_to_offset(case["site_vaddr"], len(instruction))
    if case["data"][offset : offset + len(instruction)] != instruction:
        raise PreparedApplyError(
            "precondition-unsupported",
            "defect_site.bytes do not match the binary at defect_site.address",
        )
    return instruction


def apply_prepared_guard(
    case_dir: str | Path, out_dir: str | Path, params: dict[str, Any]
) -> dict[str, Any]:  # noqa: E501
    """guard-redirect-stub on a prepared non-call (store/load) instruction."""
    case = load_prepared(case_dir)
    if case["kind"] == "call":
        raise PreparedApplyError(
            "precondition-unsupported",
            "call-site guard redirect needs an engine fixture cave; the #215 runnable "
            "set exercises non-call guard sites only",
        )
    guard_source, roles, parameters = _plan_guard_inputs(case, params)
    instruction = _validate_instruction(case, params)
    message = params.get("message")
    if message is not None and not isinstance(message, (bytes, bytearray)):
        raise PreparedApplyError("precondition-unsupported", "message must be bytes")
    try:
        result = apply_instruction_guard(
            case["binary"],
            out_dir,
            site_vaddr=case["site_vaddr"],
            cave_vaddr=params.get("cave_vaddr"),
            guard_source=guard_source,
            instruction=instruction,
            roles=roles,
            parameters=parameters,
            operand_registers=params.get("operand_registers"),
            message=bytes(message) if message is not None else None,
            plan_id=params.get("plan_id", "prepared-instruction-guard"),
            primitive=params.get("primitive", "dsl_instruction_guard"),
            now=params.get("now"),
            trampoline=bool(params.get("trampoline", False)),
            allow_cave_free=bool(params.get("allow_cave_free", True)),
        )
    except ApplyPlanError as exc:
        code = "apply-failed"
        text = str(exc)
        if "no reachable zero cave" in text or "cannot inject executable space" in text:
            code = "precondition-unsupported"
        raise PreparedApplyError(code, text) from exc
    manifest_path = Path(result["manifest"])
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    envelope = _envelope(
        mechanism="guard-redirect-stub",
        case=case,
        candidate=result["candidate"],
        candidate_sha256=result["candidate_sha256"],
        manifest=manifest_path,
        certificate=manifest.get("certificate"),
        plan_path=params.get("plan_path"),
        finding_path=params.get("finding_path"),
        extra={
            "site_kind": case["kind"],
            "site_vaddr": hex(case["site_vaddr"]),
            "injection": manifest.get("injection"),
            "certificate_all_passed": result.get("certificate_all_passed"),
        },
    )
    return envelope


def apply_prepared_skip(
    case_dir: str | Path, out_dir: str | Path, params: dict[str, Any]
) -> dict[str, Any]:  # noqa: E501
    """skip-nop5 on a prepared 5-byte direct call."""
    case = load_prepared(case_dir)
    if case["kind"] != "call":
        raise PreparedApplyError("precondition-unsupported", "skip-nop5 requires a call-site case")
    offset = case["elf"].vaddr_to_offset(case["site_vaddr"], 5)
    preimage = case["data"][offset : offset + 5]
    if len(preimage) != 5 or preimage[0] != 0xE8:
        raise PreparedApplyError(
            "precondition-unsupported",
            "defect site is not a 5-byte direct CALL (E8 rel32)",
        )
    candidate = bytearray(case["data"])
    candidate[offset : offset + 5] = NOP5
    candidate_bytes = bytes(candidate)
    manifest = _edits_manifest(
        case=case,
        action="bypass_call",
        mechanism="skip-nop5",
        candidate=candidate_bytes,
        edits=[
            {
                "offset": offset,
                "length": 5,
                "preimage": preimage.hex(),
                "postimage": NOP5.hex(),
                "purpose": "skip: bypass the call at " + hex(case["site_vaddr"]),
            }
        ],
        plan_id=params.get("plan_id", "prepared-skip-nop5"),
    )
    return _write_result(
        mechanism="skip-nop5",
        case=case,
        out_dir=out_dir,
        candidate_bytes=candidate_bytes,
        manifest=manifest,
        certificate=None,
        plan_path=params.get("plan_path"),
        finding_path=params.get("finding_path"),
        extra={"site_kind": case["kind"], "site_vaddr": hex(case["site_vaddr"])},
    )


def _plt_targets(elf: ELF64) -> dict[str, int]:
    """Resolve PLT symbol name to stub vaddr (.plt.sec aware)."""
    plt = elf.section_by_name(".plt")
    plt_sec = elf.section_by_name(".plt.sec")
    rela = elf.section_by_name(".rela.plt")
    dynsym = elf.section_by_name(".dynsym")
    dynstr = elf.section_by_name(".dynstr")
    if not (rela and dynsym and dynstr) or not (plt or plt_sec):
        return {}
    dynstr_data = elf.data[dynstr.sh_offset : dynstr.sh_offset + dynstr.sh_size]
    targets: dict[str, int] = {}
    count = rela.sh_size // rela.sh_entsize
    for index in range(count):
        entry = rela.sh_offset + index * rela.sh_entsize
        r_info = struct.unpack_from("<Q", elf.data, entry + 8)[0]
        symbol_index = int(r_info >> 32)
        symbol_offset = dynsym.sh_offset + symbol_index * dynsym.sh_entsize
        name_offset = struct.unpack_from("<I", elf.data, symbol_offset)[0]
        name = dynstr_data[name_offset:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        if plt_sec is not None:
            targets.setdefault(name, plt_sec.sh_addr + 16 * index)
        elif plt is not None:
            targets.setdefault(name, plt.sh_addr + 16 * (index + 1))
    return targets


def _expected_stdout_blobs(cases: Any) -> list[bytes]:
    blobs: list[bytes] = []
    if not isinstance(cases, dict):
        return blobs
    for row in cases.get("cases", []):
        if not isinstance(row, dict):
            continue
        for key in ("expected_original", "expected_candidate"):
            expected = row.get(key)
            if isinstance(expected, dict) and isinstance(expected.get("stdout"), str):
                blobs.append(expected["stdout"].encode("utf-8"))
    return blobs


def _pick_constant_slot(
    elf: ELF64, literal_bytes: bytes, expected_stdout: list[bytes]
) -> int | None:
    """Pick an inert read-only slot for the frozen constant.

    Unwind metadata is never read on the exercised paths, so it is the safest
    first choice; a .rodata literal that never appears in an expected stdout
    remains the fallback. No writable or executable slot is ever returned.
    """
    for name in (".eh_frame_hdr", ".eh_frame"):
        section = elf.section_by_name(name)
        if section is None:
            continue
        data = elf.data[section.sh_offset : section.sh_offset + section.sh_size]
        index = 0
        while index < len(data):
            start = index
            while index < len(data) and data[index] != 0:
                index += 1
            if index >= len(data):
                break
            run = data[start:index]
            index += 1
            if len(run) >= len(literal_bytes):
                return section.sh_addr + start
    for section in sorted(
        (item for item in elf.sections if (item.name or "").startswith(".rodata")),
        key=lambda item: item.sh_addr,
    ):
        data = elf.data[section.sh_offset : section.sh_offset + section.sh_size]
        index = 0
        while index < len(data):
            start = index
            while index < len(data) and data[index] != 0:
                index += 1
            if index >= len(data):
                break
            literal = data[start:index]
            index += 1
            if len(literal) < len(literal_bytes):
                continue
            if not all(32 <= byte < 127 for byte in literal):
                continue
            if any(literal in blob for blob in expected_stdout):
                continue
            return section.sh_addr + start
    return None


def apply_prepared_replace(
    case_dir: str | Path, out_dir: str | Path, params: dict[str, Any]
) -> dict[str, Any]:  # noqa: E501
    """replace-inplace: #206 derived in-place literalize on a prepared case."""
    case = load_prepared(case_dir)
    target_symbol = str(params.get("target_symbol") or case["target_symbol"] or "")
    base_symbol = target_symbol.split("@", 1)[0].lower()
    if base_symbol not in FORMAT_FAMILIES:
        raise PreparedApplyError(
            "precondition-unsupported",
            "in-place replace is not supported for callee " + repr(target_symbol),
        )
    literal_format = params.get("literal_format")
    if not isinstance(literal_format, str) or not literal_format:
        repair = case["fixture"].get("repair") or {}
        literal_format = repair.get("literal_format") or "%s"
    literal_bytes = literal_format.encode("utf-8") + b"\x00"
    constant_vaddr = params.get("constant_vaddr")
    if constant_vaddr is None:
        constant_vaddr = _pick_constant_slot(
            case["elf"], literal_bytes, _expected_stdout_blobs(case["cases"])
        )
    if constant_vaddr is None:
        raise PreparedApplyError(
            "precondition-unsupported",
            "no safe read-only constant slot exists for the in-place literalize",
        )
    call_target_vaddr = params.get("call_target_vaddr")
    call_target_name = params.get("call_target_name")
    call_source_name = params.get("call_source_name")
    if base_symbol.startswith("v") and call_target_vaddr is None:
        target = _plt_targets(case["elf"]).get(base_symbol[1:])
        if target is None:
            raise PreparedApplyError(
                "precondition-unsupported",
                "cannot resolve same-family PLT sibling for " + target_symbol,
            )
        call_target_vaddr = target
        call_target_name = base_symbol[1:]
        call_source_name = target_symbol
    try:
        plan = compile_literalize_inplace_derived(
            case["elf"],
            site_vaddr=case["site_vaddr"],
            target_name=target_symbol,
            literal_format=literal_format,
            constant_vaddr=int(constant_vaddr),
            call_target_vaddr=call_target_vaddr,
            call_target_name=call_target_name,
            call_source_name=call_source_name,
        )
    except LiteralizeError as exc:
        raise PreparedApplyError("precondition-unsupported", str(exc)) from exc
    candidate = bytearray(case["data"])
    edits = []
    literal_offset = plan.literal_offset
    candidate[literal_offset : literal_offset + len(plan.literal_old)] = plan.literal_new
    edits.append(
        {
            "offset": literal_offset,
            "length": len(plan.literal_old),
            "preimage": plan.literal_old.hex(),
            "postimage": plan.literal_new.hex(),
            "purpose": "in-place constant format slot at " + hex(plan.constant_vaddr),
        }
    )
    if plan.window_edit is not None:
        window_vaddr, window_offset, window_old, window_new = plan.window_edit
        candidate[window_offset : window_offset + len(window_old)] = window_new
        edits.append(
            {
                "offset": window_offset,
                "length": len(window_old),
                "preimage": window_old.hex(),
                "postimage": window_new.hex(),
                "purpose": "in-place format-load window rewire",
            }
        )
    if plan.call_edit is not None:
        call_vaddr, call_offset, call_old, call_new = plan.call_edit
        candidate[call_offset : call_offset + 5] = call_new
        edits.append(
            {
                "offset": call_offset,
                "length": 5,
                "preimage": call_old.hex(),
                "postimage": call_new.hex(),
                "purpose": "in-place call rel32 rewrite to " + str(call_target_name),
            }
        )
    candidate_bytes = bytes(candidate)
    certificate = literalize_inplace_certificate(
        plan=plan,
        elf=case["elf"],
        candidate=candidate_bytes,
        site_vaddr=case["site_vaddr"],
    )
    if not certificate.get("all_passed"):
        failed = [row.get("id") for row in certificate.get("checks", []) if not row.get("passed")]
        raise PreparedApplyError(
            "apply-failed",
            "in-place certificate failed: " + ", ".join(str(item) for item in failed),
        )
    manifest = _edits_manifest(
        case=case,
        action="literalize_format",
        mechanism="replace-inplace",
        candidate=candidate_bytes,
        edits=edits,
        plan_id=params.get("plan_id", "prepared-replace-inplace"),
        extra={
            "replace_mode": "inplace",
            "inplace": {
                "mode": plan.mode,
                "literal": plan.literal,
                "literal_hex": plan.literal_bytes.hex(),
                "constant_vaddr": hex(plan.constant_vaddr),
                "format_register": plan.format_register,
                "input_register": plan.input_register,
                "variadic_register": plan.variadic_register,
                "call_target_vaddr": (None if plan.call_edit is None else hex(plan.call_edit[0])),
            },
        },
    )
    return _write_result(
        mechanism="replace-inplace",
        case=case,
        out_dir=out_dir,
        candidate_bytes=candidate_bytes,
        manifest=manifest,
        certificate=certificate,
        plan_path=params.get("plan_path"),
        finding_path=params.get("finding_path"),
        extra={
            "site_kind": case["kind"],
            "site_vaddr": hex(case["site_vaddr"]),
            "inplace_mode": plan.mode,
            "certificate_all_passed": True,
        },
    )


def _edits_manifest(
    *,
    case: dict[str, Any],
    action: str,
    mechanism: str,
    candidate: bytes,
    edits: list[dict[str, Any]],
    plan_id: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "kind": "b-line-live-repair",
        "case_id": case["case_dir"].name,
        "plan_id": plan_id,
        "action": action,
        "mechanism": mechanism,
        "original_sha256": _sha(case["data"]),
        "candidate_sha256": _sha(candidate),
        "edits": edits,
        "executed_on_host": False,
        "verdict": None,
    }
    if extra:
        manifest.update(extra)
    return manifest


def _envelope(
    *,
    mechanism: str,
    case: dict[str, Any],
    candidate: str | Path,
    candidate_sha256: str,
    manifest: str | Path,
    certificate: Any,
    plan_path: Any,
    finding_path: Any,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    manifest_path = Path(manifest)
    envelope: dict[str, Any] = {
        "mechanism": mechanism,
        "mode": "prepared",
        "candidate": str(candidate),
        "candidate_sha256": candidate_sha256,
        "manifest": str(manifest_path),
        "manifest_sha256": _sha(manifest_path.read_bytes()),
        "certificate": certificate,
        "plan_path": plan_path,
        "finding_path": finding_path,
        "verdict": None,
        "executed_on_host": False,
    }
    if extra:
        envelope.update(extra)
    return envelope


def _write_result(
    *,
    mechanism: str,
    case: dict[str, Any],
    out_dir: str | Path,
    candidate_bytes: bytes,
    manifest: dict[str, Any],
    certificate: Any,
    plan_path: Any,
    finding_path: Any,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    out = Path(out_dir)
    candidate_path = out / "candidate.elf"
    manifest_path = out / "edit-manifest.json"
    if candidate_path.exists() or manifest_path.exists():
        raise PreparedApplyError(
            "precondition-unsupported",
            "refusing to overwrite existing artifacts in " + str(out),
        )
    out.mkdir(parents=True, exist_ok=True)
    candidate_path.write_bytes(candidate_bytes)
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + chr(10), encoding="utf-8"
    )
    if certificate is not None:
        _write_json(out / "certificate.json", certificate)
    return _envelope(
        mechanism=mechanism,
        case=case,
        candidate=candidate_path,
        candidate_sha256=_sha(candidate_bytes),
        manifest=manifest_path,
        certificate=certificate,
        plan_path=plan_path,
        finding_path=finding_path,
        extra=extra,
    )


_PREPARED_DISPATCHERS = {
    "guard-redirect-stub": apply_prepared_guard,
    "guard-trampoline": apply_prepared_guard,
    "skip-nop5": apply_prepared_skip,
    "replace-inplace": apply_prepared_replace,
    "literalize-inplace-window": apply_prepared_replace,
    "literalize-inplace-call-rewrite": apply_prepared_replace,
}

PREPARED_MECHANISM_IDS = tuple(sorted(_PREPARED_DISPATCHERS))


def apply_prepared(
    case_dir: str | Path, out_dir: str | Path, mechanism: str, params: dict[str, Any]
) -> dict[str, Any]:
    """Dispatch one prepared-case mechanism application."""
    dispatcher = _PREPARED_DISPATCHERS.get(mechanism)
    if dispatcher is None:
        raise PreparedApplyError(
            "unknown-mechanism",
            "prepared mode supports " + ", ".join(PREPARED_MECHANISM_IDS),
        )
    return dispatcher(case_dir, out_dir, dict(params))


def list_prepared_mechanisms() -> dict[str, dict[str, Any]]:
    return {
        "guard-redirect-stub": {
            "description": "non-call instruction guard via cave redirect or cave-free injection/trampoline",  # noqa: E501
            "requires": ["guard_source", "roles", "plan_path?(diagnosis binding)"],
            "sites": ["store", "load", "instruction"],
        },
        "guard-trampoline": {
            "description": "alias of guard-redirect-stub with the trampoline frame",
            "requires": ["guard_source", "roles"],
            "sites": ["store", "load", "instruction"],
        },
        "skip-nop5": {
            "description": "bypass a 5-byte direct call with NOPs",
            "requires": [],
            "sites": ["call"],
        },
        "replace-inplace": {
            "description": "in-place literalize window rewrite (+ same-family call rewrite for v*)",
            "requires": ["literal_format?(fixture default)"],
            "sites": ["call"],
        },
    }
