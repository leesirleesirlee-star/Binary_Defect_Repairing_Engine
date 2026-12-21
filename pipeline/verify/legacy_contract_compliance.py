"""Independent legacy ContractV2 compliance checker (S1.1 compatibility, verify module).

This module owns the S1.1 legacy compliance surface for the verify package. It
re-derives every compliance fact from the frozen inputs alone:

  * the original ELF bytes in the case directory (vuln.elf);
  * the frozen ContractV2 document;
  * the frozen fixture manifest (binary identity, defect site, fixture hash);
  * the candidate ELF bytes and the legacy edit manifest.

Nothing is trusted from the edit manifest or from any engine self-report. The
declared edits are replayed onto the original image and the result must be
byte-identical to the candidate; the edits are then checked against the edit
scope derived from the frozen contract and the original ELF (frozen defect
site, 5-byte E9 redirect, zero cave or one contract-authorized injected RX
PT_LOAD, per-case stub/data caps, RX/no-W+X permissions, header/size rules,
identity hashes and site/instruction bytes). The manifest is treated as an
untrusted claim: its checks, certificates and rebuild claims never contribute
to a passed result.

Legacy result vocabulary is kept deliberately separate from the generic
ContractComplianceRecordV1: this checker returns the legacy fields
compliant/checks/failed/rebuilt/reconstruct_detail plus the stable binding
fields, and never emits a generic status/passed record.

Rebuild diagnostic boundary: verify never imports the repair package. When
rebuild=True is requested, this checker still decides compliance solely from
its own derivation; it records a rebuild_diagnostic object and leaves
rebuilt=None. The M2 legacy compatibility facade owns any rebuild reproduction
(through M5's public CLI as a subprocess) and any rebuilt diagnostics; rebuild
equality can never change this checker's compliant result.

The checker never executes an ELF and never writes files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify.elf64 import ELF64, PF_R, PF_W, PF_X, PT_LOAD  # noqa: E402

CHECKER_ID = "legacy_contract_compliance@m3"
CONTRACT_SCHEMA_PATH = ROOT / "schemas/ContractV2.schema.json"
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
PROGRAM_HEADER_SIZE = 56
PT_NOTE = 4
PATCH_SIZE = 5
#: Frozen structural stub limits used when a contract carries no injection
#: block. They are verified-side constants, not values read from an engine.
LEGACY_CODE_LIMIT = 256
LEGACY_DATA_LIMIT = 64
STRATEGY_MANIFEST_KIND = "strategy-apply-record"
DSL_INSTRUCTION_GUARD_MANIFEST_KIND = "dsl-instruction-guard-manifest"
ALLOWED_MANIFEST_KINDS = (STRATEGY_MANIFEST_KIND, DSL_INSTRUCTION_GUARD_MANIFEST_KIND)
#: Verifier-owned ContractV2 primitive authorization registry (versioned).
#: Each entry names the supported contract primitive IDs this verifier can
#: authorize and the manifest kinds/edit shape it enforces for them.
PRIMITIVE_AUTHORIZATION_VERSION = "legacy-contract-primitive-map@1"
SUPPORTED_CONTRACT_PRIMITIVES: dict[str, dict[str, Any]] = {
    "dsl_instruction_guard": {
        "manifest_kinds": (DSL_INSTRUCTION_GUARD_MANIFEST_KIND, STRATEGY_MANIFEST_KIND),
        "edit_shape": "e9_redirect_plus_stub_code_single_new_pt_load_or_zero_cave",
    },
    "length_guard": {
        "manifest_kinds": (DSL_INSTRUCTION_GUARD_MANIFEST_KIND, STRATEGY_MANIFEST_KIND),
        "edit_shape": "e9_redirect_plus_stub_code_single_new_pt_load_or_zero_cave",
    },
    "dsl_site_guard": {
        "manifest_kinds": (DSL_INSTRUCTION_GUARD_MANIFEST_KIND, STRATEGY_MANIFEST_KIND),
        "edit_shape": "e9_redirect_plus_stub_code_single_new_pt_load_or_zero_cave",
    },
    "strategy_plan": {
        "manifest_kinds": (STRATEGY_MANIFEST_KIND,),
        "edit_shape": "e9_redirect_plus_stub_code_zero_cave_or_single_new_pt_load",
    },
}
#: Supported manifest-level primitive claims (when the manifest has a
#: top-level "primitive" field), their permitted manifest kinds, and the
#: contract primitives that authorize them. The legacy S1.1 guard evidence
#: claims the edit mechanism dsl_instruction_guard while contracts declare
#: length_guard / dsl_site_guard / dsl_instruction_guard; the mapping records
#: that authorization relation explicitly instead of trusting the claim.
SUPPORTED_EDIT_PRIMITIVES: dict[str, dict[str, Any]] = {
    "dsl_instruction_guard": {
        "manifest_kinds": (DSL_INSTRUCTION_GUARD_MANIFEST_KIND,),
        "contract_primitives": ("dsl_instruction_guard", "length_guard", "dsl_site_guard"),
        "edit_shape": "e9_redirect_plus_stub_code_in_single_new_pt_load",
    },
    "length_guard": {
        "manifest_kinds": (STRATEGY_MANIFEST_KIND,),
        "contract_primitives": ("length_guard",),
        "edit_shape": "e9_redirect_plus_stub_code_zero_cave_or_single_new_pt_load",
    },
    "dsl_site_guard": {
        "manifest_kinds": (STRATEGY_MANIFEST_KIND,),
        "contract_primitives": ("dsl_site_guard",),
        "edit_shape": "e9_redirect_plus_stub_code_zero_cave_or_single_new_pt_load",
    },
    "strategy_plan": {
        "manifest_kinds": (STRATEGY_MANIFEST_KIND,),
        "contract_primitives": ("strategy_plan",),
        "edit_shape": "e9_redirect_plus_stub_code_zero_cave_or_single_new_pt_load",
    },
}
INJECTION_REQUIRED_KEYS = (
    "kind",
    "phdr_index",
    "injected",
    "original",
    "appended_range",
    "stub_range",
)
_RECONSTRUCTED_ENTRY_ALIGN = 0x1000
_OPERAND_ROLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_X86_GPRS = frozenset(
    {
        "rax",
        "rbx",
        "rcx",
        "rdx",
        "rsi",
        "rdi",
        "rbp",
        "rsp",
        "rip",
        "eax",
        "ebx",
        "ecx",
        "edx",
        "esi",
        "edi",
        "ebp",
        "esp",
        "ax",
        "bx",
        "cx",
        "dx",
        "si",
        "di",
        "bp",
        "sp",
        "al",
        "bl",
        "cl",
        "dl",
        "ah",
        "bh",
        "ch",
        "dh",
        "sil",
        "dil",
        "bpl",
        "spl",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
        "r8d",
        "r9d",
        "r10d",
        "r11d",
        "r12d",
        "r13d",
        "r14d",
        "r15d",
        "r8w",
        "r9w",
        "r10w",
        "r11w",
        "r12w",
        "r13w",
        "r14w",
        "r15w",
        "r8b",
        "r9b",
        "r10b",
        "r11b",
        "r12b",
        "r13b",
        "r14b",
        "r15b",
    }
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def _flags_bits(text: str) -> int:
    value = 0
    if "R" in text:
        value |= PF_R
    if "W" in text:
        value |= PF_W
    if "X" in text:
        value |= PF_X
    return value


def _flags_text(flags: int) -> str:
    return (
        ("R" if flags & PF_R else "")
        + ("W" if flags & PF_W else "")
        + ("X" if flags & PF_X else "")
    )


def _hex_bytes(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a hex string")
    text = value.strip()
    if len(text) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", text):
        raise ValueError(f"{field} must be an even-length hex string")
    return bytes.fromhex(text)


def _parse_hex_int(value: Any, field: str = "value") -> int:
    """Parse a manifest/fixture hex address or offset fail-closed."""
    if isinstance(value, bool):
        raise ValueError(f"{field} must be a hex integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{field} must not be empty")
        try:
            return int(text, 16)
        except ValueError as exc:
            raise ValueError(f"{field} is not a hex integer") from exc
    raise ValueError(f"{field} must be a hex integer")


def _as_int(value: Any, field: str = "value") -> int:
    """Accept a JSON integer or decimal integer string; reject booleans."""
    if isinstance(value, bool):
        raise ValueError(f"{field} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"[+-]?[0-9]+", value.strip()):
        return int(value.strip())
    raise ValueError(f"{field} must be an integer")


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def check_contract(contract: dict[str, Any]) -> None:
    """Validate a ContractV2 document against the frozen schema."""
    schema = json.loads(CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(contract),
        key=lambda error: list(error.path),
    )
    if errors:
        first = errors[0]
        where = ".".join(str(part) for part in first.path) or "<root>"
        raise ValueError(f"contract schema violation at {where}: {first.message}")


def _site_override_errors(
    site_override: Any,
) -> tuple[int | None, bytes, str | None, str | None]:
    """Return (site_vaddr, instruction, shape_error, operand_map_error)."""
    if not isinstance(site_override, dict):
        return None, b"", "site_override must be a JSON object", "operand_map is missing"
    site_vaddr: int | None = None
    instruction = b""
    shape_error: str | None = None
    try:
        if "address" not in site_override:
            raise ValueError("site_override must supply an address")
        if "bytes" not in site_override:
            raise ValueError("site_override must supply the instruction bytes")
        site_vaddr = _parse_hex_int(site_override["address"], "site_override.address")
        if site_vaddr < 0:
            raise ValueError("site_override.address must be non-negative")
        instruction = _hex_bytes(site_override["bytes"], "site_override.bytes")
        if not instruction:
            raise ValueError("site_override bytes must be non-empty")
    except Exception as exc:  # noqa: BLE001 - fail closed with a reason
        shape_error = str(exc)[:160]

    operand_error: str | None = None
    try:
        operand_map = site_override.get("operand_map")
        if not isinstance(operand_map, dict) or not operand_map:
            raise ValueError("site_override must supply a non-empty operand_map")
        for name, register in operand_map.items():
            if not isinstance(name, str) or not _OPERAND_ROLE_RE.fullmatch(name):
                raise ValueError(f"invalid operand_map role name {name!r}")
            if not isinstance(register, str) or register != register.strip():
                raise ValueError(f"invalid operand_map register for {name!r}")
            if register.lower() not in _X86_GPRS:
                raise ValueError(f"operand_map {name!r} is not an x86-64 register")
    except Exception as exc:  # noqa: BLE001
        operand_error = str(exc)[:160]

    return site_vaddr, instruction, shape_error, operand_error


def _site_segment_error(elf: ELF64, vaddr: int, size: int) -> str | None:
    """None only when [vaddr, vaddr+size) maps uniquely to original X-only PT_LOAD."""
    covering = [
        segment
        for segment in elf.program_headers
        if segment.p_type == PT_LOAD
        and segment.p_vaddr <= vaddr
        and vaddr + size <= segment.p_vaddr + segment.p_memsz
    ]
    if not covering:
        return f"patch range 0x{vaddr:x}+{size} is not mapped by any PT_LOAD"
    if len(covering) > 1:
        return f"patch range has ambiguous PT_LOAD mappings ({len(covering)})"
    segment = covering[0]
    if vaddr + size > segment.p_vaddr + segment.p_filesz:
        return "patch range is not file-backed in its PT_LOAD"
    if not (segment.p_flags & PF_X):
        return f"patch range segment #{segment.index} is not executable"
    if segment.p_flags & PF_W:
        return f"patch range segment #{segment.index} is writable (W+X)"
    return None


def _reconstruct(
    original: bytes, manifest: dict[str, Any], candidate_len: int
) -> tuple[bytes, dict[str, Any]]:
    """Replay declared edits + injection delta onto the original image."""
    injection = manifest.get("injection")
    original_elf = ELF64.from_bytes(original, source="<original>")
    candidate = bytearray(original) + b"\x00" * max(0, candidate_len - len(original))
    detail: dict[str, Any] = {}
    if injection:
        if not isinstance(injection, dict):
            raise ValueError("injection must be a JSON object")
        phdr_index = _as_int(injection["phdr_index"], "injection.phdr_index")
        if phdr_index < 0:
            raise ValueError("injection.phdr_index must be non-negative")
        entry_offset = original_elf.e_phoff + phdr_index * PROGRAM_HEADER_SIZE
        original_entry = original[entry_offset : entry_offset + PROGRAM_HEADER_SIZE]
        if len(original_entry) != PROGRAM_HEADER_SIZE:
            raise ValueError("injection.phdr_index entry is out of bounds")
        (
            orig_type,
            orig_flags,
            orig_off,
            orig_vaddr,
            orig_paddr,
            orig_filesz,
            orig_memsz,
            orig_align,
        ) = PROGRAM_HEADER.unpack(original_entry)
        detail["original_entry"] = {
            "p_type": orig_type,
            "p_flags": _flags_text(orig_flags),
            "p_offset": hex(orig_off),
            "p_vaddr": hex(orig_vaddr),
            "p_filesz": orig_filesz,
            "p_memsz": orig_memsz,
        }
        injected = injection["injected"]
        if not isinstance(injected, dict):
            raise ValueError("injection.injected must be a JSON object")
        new_flags = _flags_bits(str(injected.get("p_flags", "")))
        new_offset = _parse_hex_int(injected["p_offset"], "injected.p_offset")
        new_vaddr = _parse_hex_int(injected["p_vaddr"], "injected.p_vaddr")
        new_filesz = _as_int(injected["p_filesz"], "injected.p_filesz")
        new_memsz = _as_int(injected["p_memsz"], "injected.p_memsz")
        if new_offset < 0 or new_vaddr < 0 or new_filesz < 0 or new_memsz < 0:
            raise ValueError("injected segment values must be non-negative")
        new_entry = PROGRAM_HEADER.pack(
            PT_LOAD,
            new_flags,
            new_offset,
            new_vaddr,
            new_vaddr,
            new_filesz,
            new_memsz,
            _RECONSTRUCTED_ENTRY_ALIGN,
        )
        detail["expected_entry"] = new_entry.hex()
        candidate[entry_offset : entry_offset + PROGRAM_HEADER_SIZE] = new_entry
        detail["phdr_index"] = phdr_index
        detail["entry_offset"] = entry_offset
    edits = manifest.get("edits")
    if edits is None:
        edits = []
    if not isinstance(edits, list):
        raise ValueError("manifest.edits must be a list")
    for edit in edits:
        if not isinstance(edit, dict):
            raise ValueError("each edit must be a JSON object")
        offset = _as_int(edit["offset"], "edit.offset")
        length = _as_int(edit["length"], "edit.length")
        if offset < 0 or length <= 0:
            raise ValueError(f"edit {edit.get('name')} has an invalid range")
        post = _hex_bytes(edit["postimage"], "edit.postimage")
        pre = _hex_bytes(edit["preimage"], "edit.preimage")
        if len(post) != length or len(pre) != length:
            raise ValueError(f"edit {edit.get('name')} length does not match its images")
        if offset < len(original):
            base = original[offset : offset + length]
        else:
            base = b"\x00" * length
        if base != pre:
            raise ValueError(f"edit {edit.get('name')} preimage does not match the original image")
        candidate[offset : offset + length] = post
    return bytes(candidate), detail


def _edit_ranges(
    manifest: dict[str, Any], candidate_len: int
) -> tuple[list[tuple[int, int]], bool]:
    """Parse and validate declared edit ranges against candidate bounds."""
    edits = manifest.get("edits")
    valid = True
    ranges: list[tuple[int, int]] = []
    if not isinstance(edits, list):
        return [], False
    for edit in edits:
        try:
            if not isinstance(edit, dict):
                raise ValueError("edit is not an object")
            offset = _as_int(edit["offset"], "edit.offset")
            length = _as_int(edit["length"], "edit.length")
            pre = _hex_bytes(edit["preimage"], "edit.preimage")
            post = _hex_bytes(edit["postimage"], "edit.postimage")
            if (
                length <= 0
                or offset < 0
                or offset + length > candidate_len
                or len(pre) != length
                or len(post) != length
            ):
                valid = False
            ranges.append((offset, offset + length))
        except Exception:  # noqa: BLE001 - malformed edit fails closed below
            valid = False
    return ranges, valid


def _range_covered(offset: int, ranges: list[tuple[int, int]]) -> bool:
    return any(start <= offset < end for start, end in ranges)


def _changed_bytes_outside(
    original: bytes,
    candidate: bytes,
    manifest: dict[str, Any],
    injection_present: bool,
    original_elf: ELF64 | None,
) -> int:
    """Count changed original bytes outside declared edits and the PHDR delta."""
    allowed: list[tuple[int, int]] = []
    edits = manifest.get("edits")
    if isinstance(edits, list):
        for edit in edits:
            try:
                if not isinstance(edit, dict):
                    continue
                offset = _as_int(edit["offset"], "edit.offset")
                length = _as_int(edit["length"], "edit.length")
                if offset >= 0 and length > 0:
                    allowed.append((offset, offset + length))
            except Exception:  # noqa: BLE001 - malformed edits are reported elsewhere
                continue
    if injection_present and original_elf is not None:
        try:
            injection = manifest.get("injection")
            index = _as_int(injection.get("phdr_index"), "injection.phdr_index")
            if isinstance(injection, dict) and 0 <= index < len(original_elf.program_headers):
                entry_offset = original_elf.e_phoff + index * PROGRAM_HEADER_SIZE
                allowed.append((entry_offset, entry_offset + PROGRAM_HEADER_SIZE))
        except Exception:  # noqa: BLE001 - malformed injection is reported elsewhere
            pass
    changed = 0
    common = min(len(original), len(candidate))
    for offset in range(common):
        if original[offset] != candidate[offset] and not _range_covered(offset, allowed):
            changed += 1
    if len(candidate) > len(original):
        if not injection_present:
            changed += len(candidate) - len(original)
    elif len(candidate) < len(original):
        changed += len(original) - len(candidate)
    return changed


def _stub_edit(manifest: dict[str, Any]) -> dict[str, Any] | None:
    edits = manifest.get("edits")
    if not isinstance(edits, list):
        return None
    return next(
        (edit for edit in edits if isinstance(edit, dict) and edit.get("name") == "stub_code"),
        None,
    )


def _patch_edit(manifest: dict[str, Any]) -> dict[str, Any] | None:
    edits = manifest.get("edits")
    if not isinstance(edits, list):
        return None
    return next(
        (edit for edit in edits if isinstance(edit, dict) and edit.get("name") == "patch_site"),
        None,
    )


def _injection_parse(manifest: dict[str, Any]) -> dict[str, Any] | None:
    """Return normalized injection fields or None when malformed/absent."""
    injection = manifest.get("injection")
    if not isinstance(injection, dict) or not injection:
        return None
    try:
        injected = injection.get("injected")
        original_view = injection.get("original")
        appended = injection.get("appended_range")
        stub_range = injection.get("stub_range")
        if not isinstance(injected, dict):
            return None
        parsed = {
            "kind": injection.get("kind"),
            "phdr_index": _as_int(injection.get("phdr_index"), "injection.phdr_index"),
            "injected": injected,
            "original": original_view if isinstance(original_view, dict) else {},
            "appended_range": appended if isinstance(appended, dict) else {},
            "stub_range": stub_range if isinstance(stub_range, dict) else {},
            "p_offset": _parse_hex_int(injected.get("p_offset"), "injected.p_offset"),
            "p_vaddr": _parse_hex_int(injected.get("p_vaddr"), "injected.p_vaddr"),
            "p_filesz": _as_int(injected.get("p_filesz"), "injected.p_filesz"),
            "p_memsz": _as_int(injected.get("p_memsz"), "injected.p_memsz"),
            "p_flags": injected.get("p_flags"),
        }
    except Exception:  # noqa: BLE001 - malformed injection is reported by checks
        return None
    return parsed


def _empty_result(
    *,
    case_id: str,
    checks: list[dict[str, Any]],
    candidate_sha256: str | None,
    manifest_sha256: str | None,
    contract_sha256: str | None,
    fixture_manifest_sha256: str | None,
    original_sha256: str | None,
    site_binding: str,
    site_vaddr: str | None,
    reconstruct_detail: dict[str, Any],
    engine_declared_checks: Any,
    rebuild: bool,
    artifact_path: Any,
    parameters: Any,
) -> dict[str, Any]:
    failed = [item["id"] for item in checks if not item["passed"]]
    return {
        "compliant": bool(checks) and all(item["passed"] for item in checks),
        "case_id": case_id,
        "candidate_sha256": candidate_sha256,
        "manifest_sha256": manifest_sha256,
        "contract_sha256": contract_sha256,
        "fixture_manifest_sha256": fixture_manifest_sha256,
        "original_sha256": original_sha256,
        "site_binding": site_binding,
        "site_vaddr": site_vaddr,
        "checks": checks,
        "failed": failed,
        "rebuilt": None,
        "reconstruct_detail": reconstruct_detail,
        "checker": CHECKER_ID,
        "engine_declared_checks": engine_declared_checks,
        "engine_self_report_trusted": False,
        "rebuild_diagnostic": {
            "requested": bool(rebuild),
            "performed": False,
            "owner": "M2 legacy compatibility facade" if rebuild else None,
            "reason": (
                "rebuild reproduction is a diagnostic owned by the M2 compatibility "
                "facade; M3 derives compliance independently and never imports M5"
                if rebuild
                else "rebuild not requested"
            ),
            "affects_compliance": False,
            "artifact_path_provided": artifact_path is not None,
            "parameters_provided": parameters is not None,
        },
    }


def _artifact_binding_check(
    checks: list[dict[str, Any]],
    manifest: dict[str, Any],
    artifact_path: Any,
) -> None:
    """Verify the legacy artifact file against manifest.artifact_sha256."""
    try:
        artifact_doc = json.loads(Path(artifact_path).read_text(encoding="utf-8"))
        if not isinstance(artifact_doc, dict):
            raise ValueError("artifact must be a JSON object")
        canonical = json.dumps(artifact_doc, sort_keys=True, ensure_ascii=False).encode("utf-8")
        actual = _sha256(canonical)
        declared = manifest.get("artifact_sha256")
        if not isinstance(declared, str) or not declared:
            raise ValueError("manifest has no artifact_sha256 binding")
        _check(
            checks,
            "artifact_sha256_matches_manifest",
            declared == actual,
            actual[:16] if declared == actual else f"declared={declared[:16]} actual={actual[:16]}",
        )
    except Exception as exc:  # noqa: BLE001 - fail closed, report reason
        _check(checks, "artifact_sha256_matches_manifest", False, str(exc)[:160])


def check_candidate(
    *,
    case_dir: str | Path,
    candidate_path: str | Path,
    manifest_path: str | Path,
    artifact_path: str | Path | None = None,
    rebuild: bool = False,
    site_override: dict[str, Any] | None = None,
    parameters: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Independently check one legacy ContractV2 candidate against frozen inputs."""
    case_dir = Path(case_dir)
    checks: list[dict[str, Any]] = []
    site_binding = (
        "blind_localisation_prediction" if site_override is not None else "frozen_fixture"
    )

    original: bytes | None = None
    candidate: bytes | None = None
    manifest_bytes: bytes | None = None
    fixture_bytes: bytes | None = None
    contract_bytes: bytes | None = None
    early_errors: list[tuple[str, str]] = []

    try:
        original = (case_dir / "vuln.elf").read_bytes()
    except Exception as exc:  # noqa: BLE001
        early_errors.append(("original_binary_readable", str(exc)[:160]))
    try:
        candidate = Path(candidate_path).read_bytes()
    except Exception as exc:  # noqa: BLE001
        early_errors.append(("candidate_binary_readable", str(exc)[:160]))
    try:
        manifest_bytes = Path(manifest_path).read_bytes()
    except Exception as exc:  # noqa: BLE001
        early_errors.append(("manifest_readable", str(exc)[:160]))
    try:
        contract_bytes = (case_dir / "contract.json").read_bytes()
    except Exception as exc:  # noqa: BLE001
        early_errors.append(("contract_readable", str(exc)[:160]))
    try:
        fixture_bytes = (case_dir / "fixture-manifest.json").read_bytes()
    except Exception as exc:  # noqa: BLE001
        early_errors.append(("fixture_manifest_readable", str(exc)[:160]))

    original_sha = _sha256(original) if original is not None else None
    candidate_sha = _sha256(candidate) if candidate is not None else None
    manifest_sha = _sha256(manifest_bytes) if manifest_bytes is not None else None
    contract_sha = _sha256(contract_bytes) if contract_bytes is not None else None
    fixture_sha = _sha256(fixture_bytes) if fixture_bytes is not None else None

    def early_result(extra_checks: list[tuple[str, str]]) -> dict[str, Any]:
        for check_id, evidence in early_errors + extra_checks:
            _check(checks, check_id, False, evidence)
        return _empty_result(
            case_id=case_dir.name,
            checks=checks,
            candidate_sha256=candidate_sha,
            manifest_sha256=manifest_sha,
            contract_sha256=contract_sha,
            fixture_manifest_sha256=fixture_sha,
            original_sha256=original_sha,
            site_binding=site_binding,
            site_vaddr=None,
            reconstruct_detail={},
            engine_declared_checks=None,
            rebuild=rebuild,
            artifact_path=artifact_path,
            parameters=parameters,
        )

    if early_errors:
        return early_result([])

    assert original is not None and candidate is not None
    assert manifest_bytes is not None and contract_bytes is not None and fixture_bytes is not None

    try:
        original_elf: ELF64 | None = ELF64.from_bytes(original, source="<original>")
    except Exception as exc:  # noqa: BLE001
        return early_result([("original_binary_parses_as_elf64", str(exc)[:160])])

    try:
        contract = json.loads(contract_bytes.decode("utf-8"))
        if not isinstance(contract, dict):
            raise ValueError("contract JSON root must be an object")
    except Exception as exc:  # noqa: BLE001
        return early_result([("contract_parses_json", str(exc)[:160])])
    try:
        fixture = json.loads(fixture_bytes.decode("utf-8"))
        if not isinstance(fixture, dict):
            raise ValueError("fixture manifest JSON root must be an object")
    except Exception as exc:  # noqa: BLE001
        return early_result([("fixture_manifest_parses_json", str(exc)[:160])])
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("edit manifest JSON root must be an object")
    except Exception as exc:  # noqa: BLE001
        return early_result([("manifest_parses_json", str(exc)[:160])])

    engine_declared_checks = (
        manifest.get("checks") if isinstance(manifest.get("checks"), dict) else None
    )

    try:
        candidate_elf: ELF64 | None = ELF64.from_bytes(candidate, source="<candidate>")
    except Exception as exc:  # noqa: BLE001
        candidate_elf = None
        _check(checks, "candidate_binary_parses_as_elf64", False, str(exc)[:160])

    # ---- contract schema and derived authorization -----------------------
    contract_schema_ok = False
    try:
        check_contract(contract)
        contract_schema_ok = True
        _check(checks, "contract_satisfies_schema", True, contract_sha[:16])
    except Exception as exc:  # noqa: BLE001 - fail closed, report reason
        _check(checks, "contract_satisfies_schema", False, str(exc)[:200])
    allowed_cfg = contract.get("allowed_edits")
    allowed_cfg = allowed_cfg if isinstance(allowed_cfg, dict) else {}
    primitives = allowed_cfg.get("primitives")
    contract_primitives = (
        [item for item in primitives if isinstance(item, str)]
        if isinstance(primitives, list)
        else []
    )
    contract_primitive_set = set(contract_primitives)
    unsupported_contract_primitives = sorted(
        primitive
        for primitive in contract_primitive_set
        if primitive not in SUPPORTED_CONTRACT_PRIMITIVES
    )
    contract_authorizes_edits = (
        contract_schema_ok
        and isinstance(primitives, list)
        and len(primitives) >= 1
        and len(contract_primitives) == len(primitives)
        and not unsupported_contract_primitives
    )
    _check(
        checks,
        "contract_authorizes_edits",
        contract_authorizes_edits,
        {
            "registry_version": PRIMITIVE_AUTHORIZATION_VERSION,
            "primitives": primitives if isinstance(primitives, list) else "missing primitives",
            "unsupported_primitives": unsupported_contract_primitives,
            "supported_contract_primitives": sorted(SUPPORTED_CONTRACT_PRIMITIVES),
        },
    )
    manifest_kind = manifest.get("kind")
    is_strategy_manifest = manifest_kind == STRATEGY_MANIFEST_KIND
    _check(
        checks,
        "manifest_kind_allowlisted",
        manifest_kind in ALLOWED_MANIFEST_KINDS,
        str(manifest_kind),
    )
    if "primitive" not in manifest:
        manifest_primitive_ok = True
        manifest_primitive_evidence: Any = {
            "primitive": None,
            "state": "absent",
            "registry_version": PRIMITIVE_AUTHORIZATION_VERSION,
        }
    else:
        manifest_primitive = manifest.get("primitive")
        rule = (
            SUPPORTED_EDIT_PRIMITIVES.get(manifest_primitive)
            if isinstance(manifest_primitive, str)
            else None
        )
        if rule is None:
            manifest_primitive_ok = False
            manifest_primitive_evidence = {
                "primitive": manifest_primitive,
                "state": "unsupported",
                "supported_edit_primitives": sorted(SUPPORTED_EDIT_PRIMITIVES),
                "registry_version": PRIMITIVE_AUTHORIZATION_VERSION,
            }
        else:
            kind_allowed = manifest_kind in rule["manifest_kinds"]
            authorized_contract_primitives = sorted(
                contract_primitive_set & set(rule["contract_primitives"])
            )
            manifest_primitive_ok = kind_allowed and bool(authorized_contract_primitives)
            manifest_primitive_evidence = {
                "primitive": manifest_primitive,
                "state": "present",
                "manifest_kind": manifest_kind,
                "kind_allowed": kind_allowed,
                "authorized_contract_primitives": authorized_contract_primitives,
                "allowed_manifest_kinds": list(rule["manifest_kinds"]),
                "edit_shape": rule["edit_shape"],
                "registry_version": PRIMITIVE_AUTHORIZATION_VERSION,
            }
    _check(
        checks,
        "manifest_primitive_authorized",
        manifest_primitive_ok,
        manifest_primitive_evidence,
    )
    allowed_manifest_kinds = sorted(
        {
            kind
            for primitive in contract_primitive_set
            if primitive in SUPPORTED_CONTRACT_PRIMITIVES
            for kind in SUPPORTED_CONTRACT_PRIMITIVES[primitive]["manifest_kinds"]
        }
    )
    _check(
        checks,
        "manifest_kind_authorized_by_contract",
        manifest_kind in allowed_manifest_kinds,
        {
            "manifest_kind": manifest_kind,
            "allowed_manifest_kinds": allowed_manifest_kinds,
            "contract_primitives": sorted(contract_primitive_set),
            "registry_version": PRIMITIVE_AUTHORIZATION_VERSION,
        },
    )

    # ---- identity hashes -------------------------------------------------
    fixture_binary = fixture.get("binary") if isinstance(fixture.get("binary"), dict) else {}
    _check(
        checks,
        "original_binary_sha256_matches_fixture",
        original_sha == fixture_binary.get("sha256"),
        original_sha[:16],
    )
    _check(
        checks,
        "candidate_sha256_matches_manifest",
        candidate_sha == manifest.get("candidate_sha256"),
        candidate_sha[:16],
    )
    _check(
        checks,
        "manifest_original_sha256_matches_binary",
        manifest.get("original_sha256") == original_sha,
        original_sha[:16],
    )
    contract_binary = contract.get("binary_sha256")
    _check(
        checks,
        "original_binary_sha256_matches_contract",
        isinstance(contract_binary, str) and original_sha == contract_binary,
        contract_binary or "missing",
    )
    declared_contract_sha = manifest.get("contract_sha256")
    _check(
        checks,
        "manifest_contract_sha256_matches_file",
        declared_contract_sha == contract_sha
        or (not is_strategy_manifest and "contract_sha256" not in manifest),
        contract_sha[:16],
    )
    declared_fixture_sha = manifest.get("fixture_manifest_sha256")
    _check(
        checks,
        "manifest_fixture_sha256_matches_file",
        declared_fixture_sha == fixture_sha
        or (not is_strategy_manifest and "fixture_manifest_sha256" not in manifest),
        fixture_sha[:16],
    )

    # ---- site binding and instruction bytes (independent) ----------------
    site_vaddr: int | None = None
    instruction = b""
    site_error = ""
    if site_override is not None:
        site_vaddr, instruction, shape_error, operand_error = _site_override_errors(site_override)
        _check(
            checks,
            "site_override_shape_valid",
            shape_error is None,
            shape_error or f"address={hex(site_vaddr or 0)} bytes={instruction.hex()}",
        )
        _check(
            checks,
            "site_override_operand_map_valid",
            operand_error is None,
            operand_error or "operand_map valid",
        )
        try:
            if shape_error is not None:
                raise ValueError(shape_error)
            assert site_vaddr is not None
            original_site = original_elf.read_vaddr(site_vaddr, len(instruction))
            manifest_instruction_hex = manifest.get("site_instruction") or manifest.get(
                "instruction_hex"
            )
            address_ok = str(manifest.get("site_vaddr", "")).lower() == hex(site_vaddr)
            instruction_ok = str(manifest_instruction_hex or "").lower() == instruction.hex()
            passed = original_site == instruction and address_ok and instruction_ok
            _check(
                checks,
                "localised_site_matches_binary_and_manifest",
                passed,
                instruction.hex()
                if passed
                else (
                    f"binary_match={original_site == instruction} "
                    f"address_match={address_ok} instruction_match={instruction_ok}"
                ),
            )
        except Exception as exc:  # noqa: BLE001
            site_error = str(exc)[:120]
            _check(checks, "localised_site_matches_binary_and_manifest", False, site_error)
    else:
        site = fixture.get("defect_site") if isinstance(fixture.get("defect_site"), dict) else {}
        try:
            if not site:
                raise ValueError("fixture manifest has no defect_site object")
            site_vaddr = _parse_hex_int(site.get("address"), "fixture.defect_site.address")
            if site_vaddr < 0:
                raise ValueError("fixture defect site address must be non-negative")
            instruction = _hex_bytes(site.get("bytes"), "fixture.defect_site.bytes")
            if not instruction:
                raise ValueError("fixture defect site bytes must be non-empty")
        except Exception as exc:  # noqa: BLE001
            site_error = str(exc)[:120]
            site_vaddr = None
            instruction = b""
            _check(checks, "fixture_defect_site_valid", False, site_error)
            _check(checks, "full_displaced_instruction_matches_fixture", False, site_error)
        else:
            try:
                original_site = original_elf.read_vaddr(site_vaddr, len(instruction))
                manifest_instruction_hex = manifest.get("instruction_hex") or manifest.get(
                    "site_instruction"
                )
                passed = original_site == instruction and (
                    str(manifest_instruction_hex or "").lower() == instruction.hex()
                )
                _check(
                    checks,
                    "full_displaced_instruction_matches_fixture",
                    passed,
                    instruction.hex(),
                )
            except Exception as exc:  # noqa: BLE001
                site_error = str(exc)[:120]
                _check(checks, "full_displaced_instruction_matches_fixture", False, site_error)

    # The manifest site address is a claim; the derived site is authoritative.
    manifest_site_ok = False
    try:
        if site_vaddr is None:
            raise ValueError("derived site address is unavailable")
        manifest_site_ok = _parse_hex_int(manifest.get("site_vaddr"), "manifest.site_vaddr") == (
            site_vaddr
        )
    except Exception:  # noqa: BLE001
        manifest_site_ok = False
    _check(
        checks,
        "manifest_site_vaddr_matches_derived_site",
        manifest_site_ok,
        hex(site_vaddr) if site_vaddr is not None else "missing site",
    )

    site_off: int | None = None
    patch_site_ok = False
    patch_site_evidence = "missing site"
    if site_vaddr is not None:
        segment_error = _site_segment_error(original_elf, site_vaddr, PATCH_SIZE)
        patch_site_ok = segment_error is None
        if segment_error is None:
            segment = next(
                seg
                for seg in original_elf.program_headers
                if seg.p_type == PT_LOAD
                and seg.p_vaddr <= site_vaddr
                and site_vaddr + PATCH_SIZE <= seg.p_vaddr + seg.p_filesz
            )
            patch_site_evidence = (
                f"seg#{segment.index} flags={_flags_text(segment.p_flags)} "
                f"vaddr={hex(site_vaddr)}+{PATCH_SIZE}"
            )
            site_off = segment.p_offset + (site_vaddr - segment.p_vaddr)
        else:
            patch_site_evidence = segment_error
            try:
                site_off = original_elf.vaddr_to_offset(site_vaddr, PATCH_SIZE)
            except Exception:  # noqa: BLE001
                site_off = None
    else:
        patch_site_evidence = site_error or "missing site"
    _check(
        checks,
        "patch_site_in_unique_original_executable_pt_load",
        patch_site_ok,
        patch_site_evidence,
    )

    # ---- manifest replay onto original -----------------------------------
    reconstructed: bytes | None = None
    reconstruct_detail: dict[str, Any] = {}
    try:
        reconstructed, reconstruct_detail = _reconstruct(original, manifest, len(candidate))
        _check(checks, "declared_edits_replay_without_error", True)
    except Exception as exc:  # noqa: BLE001
        _check(checks, "declared_edits_replay_without_error", False, str(exc)[:200])
    if reconstructed is not None:
        _check(
            checks,
            "candidate_reconstructed_from_original_and_manifest",
            reconstructed == candidate,
            _sha256(reconstructed)[:16],
        )

    # ---- independent "no undeclared bytes" derivation --------------------
    raw_injection = manifest.get("injection")
    injection_present = bool(raw_injection)
    injection = raw_injection if isinstance(raw_injection, dict) else None
    injection_parsed = _injection_parse(manifest) if injection_present else None
    changed_outside = _changed_bytes_outside(
        original, candidate, manifest, injection_present, original_elf
    )
    if isinstance(engine_declared_checks, dict) and (
        "no_model_bytes_outside_declared_edits" in engine_declared_checks
    ):
        claimed = bool(engine_declared_checks["no_model_bytes_outside_declared_edits"])
        _check(
            checks,
            "no_model_bytes_outside_declared_edits_claims_are_true",
            claimed and changed_outside == 0,
            f"manifest_claim={claimed} independently_changed={changed_outside}",
        )
    _check(
        checks,
        "no_changed_bytes_outside_authorized_ranges",
        changed_outside == 0,
        f"changed_bytes={changed_outside}",
    )

    # ---- derived edit whitelist and region constraints -------------------
    raw_edits = manifest.get("edits")
    edits_is_list = isinstance(raw_edits, list)
    edits_all: list[Any] = raw_edits if edits_is_list else []
    names = [edit.get("name") if isinstance(edit, dict) else None for edit in edits_all]
    _check(
        checks,
        "edit_names_whitelisted",
        edits_is_list
        and len(edits_all) == 2
        and sorted(str(name) for name in names) == ["patch_site", "stub_code"],
        str(names),
    )
    ranges, ranges_valid = _edit_ranges(manifest, len(candidate))
    _check(
        checks,
        "edit_ranges_valid_and_within_candidate",
        ranges_valid and len(ranges) == len(edits_all),
        str(ranges),
    )
    ranges_sorted = sorted(ranges)
    overlap = any(
        ranges_sorted[index][1] > ranges_sorted[index + 1][0]
        for index in range(len(ranges_sorted) - 1)
    )
    _check(
        checks,
        "edit_ranges_no_overlap",
        len(ranges_sorted) == 2 and not overlap,
        str(ranges_sorted),
    )

    cave_vaddr: int | None = None
    try:
        cave_vaddr = _parse_hex_int(manifest.get("cave_vaddr"), "manifest.cave_vaddr")
    except Exception:  # noqa: BLE001 - missing/invalid cave fails the checks below
        cave_vaddr = None

    patch_edit = _patch_edit(manifest)
    stub_edit = _stub_edit(manifest)
    patch_ok = False
    patch_evidence = "missing"
    if patch_edit is not None:
        try:
            if site_off is None or site_vaddr is None:
                raise ValueError("derived site offset is unavailable")
            if cave_vaddr is None:
                raise ValueError("manifest cave_vaddr is missing or invalid")
            offset = _as_int(patch_edit["offset"], "patch_site.offset")
            length = _as_int(patch_edit["length"], "patch_site.length")
            post = _hex_bytes(patch_edit["postimage"], "patch_site.postimage")
            if length != PATCH_SIZE or len(post) != PATCH_SIZE:
                raise ValueError("patch_site must be exactly 5 bytes")
            target = site_vaddr + PATCH_SIZE + int.from_bytes(post[1:5], "little", signed=True)
            patch_ok = offset == site_off and post[0] == 0xE9 and target == cave_vaddr
            patch_evidence = f"offset={hex(offset)} target={hex(target)}"
        except Exception as exc:  # noqa: BLE001
            patch_evidence = str(exc)[:80]
    _check(
        checks,
        "patch_site_is_frozen_site_redirect_to_stub",
        patch_ok,
        patch_evidence,
    )

    stub_ok = False
    stub_evidence = "missing"
    try:
        if stub_edit is None:
            raise ValueError("missing stub_code edit")
        off = _as_int(stub_edit["offset"], "stub_code.offset")
        ln = _as_int(stub_edit["length"], "stub_code.length")
        if ln <= 0:
            raise ValueError("stub_code length must be positive")
        if cave_vaddr is None:
            raise ValueError("manifest cave_vaddr is missing or invalid")
        if injection_present:
            injected0 = injection_parsed["injected"] if injection_parsed else None
            if not isinstance(injected0, dict):
                raise ValueError("injection.injected is missing or invalid")
            seg_off = _parse_hex_int(injected0.get("p_offset"), "injected.p_offset")
            seg_vaddr = _parse_hex_int(injected0.get("p_vaddr"), "injected.p_vaddr")
            seg_filesz = _as_int(injected0.get("p_filesz"), "injected.p_filesz")
            want_off = seg_off + (cave_vaddr - seg_vaddr)
            stub_ok = off == want_off and want_off >= seg_off and off + ln <= seg_off + seg_filesz
            stub_evidence = f"offset={hex(off)} expected={hex(want_off)}"
        else:
            want_off = original_elf.vaddr_to_offset(cave_vaddr, ln)
            original_bytes = original[want_off : want_off + ln]
            zeros = len(original_bytes) == ln and all(byte == 0 for byte in original_bytes)
            stub_ok = off == want_off and zeros
            stub_evidence = f"offset={hex(off)} expected={hex(want_off)} zero_cave={zeros}"
    except Exception as exc:  # noqa: BLE001
        stub_evidence = str(exc)[:120]
    _check(
        checks,
        "stub_code_inside_authorized_region",
        stub_ok,
        stub_evidence,
    )

    # ---- segment / permission / structural rules -------------------------
    originals_segments = list(original_elf.program_headers)
    candidate_segments = list(candidate_elf.program_headers) if candidate_elf is not None else None
    phdr_index: int | None = None
    if injection_present:
        try:
            phdr_index = _as_int(
                injection.get("phdr_index") if isinstance(injection, dict) else None,
                "injection.phdr_index",
            )
        except Exception:  # noqa: BLE001
            phdr_index = None
        try:
            if candidate_elf is None:
                raise ValueError("candidate is not a parsed ELF64")
            if phdr_index is None or not (0 <= phdr_index < len(originals_segments)):
                raise ValueError(f"phdr_index {phdr_index!r} is out of range")
            if len(originals_segments) != len(candidate_segments or []):
                raise ValueError("program header count changed")
            other_equal = all(
                originals_segments[index] == candidate_segments[index]
                for index in range(len(originals_segments))
                if index != phdr_index
            )
            _check(
                checks,
                "program_header_delta_single_authorized_entry",
                other_equal,
                f"phdr_index={phdr_index}",
            )
        except Exception as exc:  # noqa: BLE001 - malformed candidate fails closed
            _check(
                checks,
                "program_header_delta_single_authorized_entry",
                False,
                f"{type(exc).__name__}: {exc}"[:160],
            )
    else:
        try:
            if candidate_elf is None:
                raise ValueError("candidate is not a parsed ELF64")
            headers_ok = originals_segments == candidate_segments
            passed = len(candidate) == len(original) and headers_ok
            _check(
                checks,
                "no_injection_keeps_binary_size_and_headers",
                passed,
                "unchanged"
                if passed
                else (
                    f"size={len(candidate)} original_size={len(original)} "
                    f"headers_equal={headers_ok}"
                ),
            )
        except Exception as exc:  # noqa: BLE001
            _check(
                checks,
                "no_injection_keeps_binary_size_and_headers",
                False,
                f"{type(exc).__name__}: {exc}"[:160],
            )
        cave_ok = False
        cave_evidence = "missing stub edit"
        try:
            if stub_edit is None:
                raise ValueError("missing stub edit")
            stub_bytes = _hex_bytes(stub_edit["postimage"], "stub_code.postimage")
            cave_len = len(stub_bytes)
            if cave_vaddr is None or cave_len <= 0:
                raise ValueError("missing cave address or stub bytes")
            covering = [
                segment
                for segment in originals_segments
                if segment.p_type == PT_LOAD
                and segment.p_vaddr <= cave_vaddr
                and cave_vaddr + cave_len <= segment.p_vaddr + segment.p_memsz
            ]
            if len(covering) != 1:
                raise ValueError(
                    f"cave range maps to {len(covering)} PT_LOAD segments (need exactly 1)"
                )
            segment0 = covering[0]
            if cave_vaddr + cave_len > segment0.p_vaddr + segment0.p_filesz:
                raise ValueError("cave range is not file-backed in its PT_LOAD")
            cave_ok = bool(segment0.p_flags & PF_X) and not bool(segment0.p_flags & PF_W)
            cave_evidence = (
                f"seg#{segment0.index} flags={_flags_text(segment0.p_flags)} "
                f"vaddr={hex(cave_vaddr)}+{cave_len}"
            )
        except Exception as exc:  # noqa: BLE001
            cave_evidence = f"{type(exc).__name__}: {exc}"[:120]
        _check(
            checks,
            "zero_cave_inside_original_executable_nonwritable_pt_load",
            cave_ok,
            cave_evidence,
        )

    # ---- injection delta vs candidate ELF and contract policy ------------
    if injection_present:
        try:
            if injection is None:
                raise ValueError("injection must be a JSON object")
            if candidate_elf is None:
                raise ValueError("candidate is not a parsed ELF64")
            injected = injection.get("injected")
            if not isinstance(injected, dict):
                raise ValueError("injection.injected must be an object")
            injected_parsed = injection_parsed["injected"] if injection_parsed else None
            if not isinstance(injected_parsed, dict):
                raise ValueError("injection fields are missing or invalid")
            parsed = injection_parsed
            assert parsed is not None
            seg = next(
                (s for s in candidate_elf.program_headers if s.index == phdr_index),
                None,
            )
            entry_ok = (
                seg is not None
                and seg.p_type == PT_LOAD
                and seg.p_flags == _flags_bits(str(injected.get("p_flags", "")))
                and seg.p_offset == parsed["p_offset"]
                and seg.p_vaddr == parsed["p_vaddr"]
                and seg.p_filesz == parsed["p_filesz"]
                and seg.p_memsz == parsed["p_memsz"]
            )
            _check(
                checks,
                "injection_phdr_entry_matches_manifest",
                entry_ok,
                hex(seg.p_vaddr) if seg is not None else "missing",
            )
            orig_seg = next(
                (s for s in originals_segments if s.index == phdr_index),
                None,
            )
            orig_view = (
                injection.get("original") if isinstance(injection.get("original"), dict) else {}
            )
            try:
                orig_view_flags = _flags_bits(str(orig_view.get("p_flags", "")))
                orig_view_offset = _parse_hex_int(orig_view["p_offset"], "original.p_offset")
                orig_view_filesz = _as_int(orig_view.get("p_filesz", -1), "original.p_filesz")
                orig_ok = (
                    orig_seg is not None
                    and orig_seg.p_type == PT_NOTE
                    and orig_seg.p_flags == orig_view_flags
                    and orig_seg.p_offset == orig_view_offset
                    and orig_seg.p_filesz == orig_view_filesz
                )
                if "p_vaddr" in orig_view:
                    orig_ok = (
                        orig_ok
                        and orig_seg is not None
                        and orig_seg.p_vaddr
                        == (_parse_hex_int(orig_view["p_vaddr"], "original.p_vaddr"))
                    )
                if "p_memsz" in orig_view:
                    orig_ok = (
                        orig_ok
                        and orig_seg is not None
                        and orig_seg.p_memsz == (_as_int(orig_view["p_memsz"], "original.p_memsz"))
                    )
            except Exception:  # noqa: BLE001
                orig_ok = False
            _check(
                checks,
                "injection_original_segment_matches_manifest",
                orig_ok,
                "PT_NOTE" if orig_seg is not None else "missing",
            )
            appended = (
                injection.get("appended_range")
                if isinstance(injection.get("appended_range"), dict)
                else {}
            )
            try:
                start = _parse_hex_int(appended.get("file_offset", "0x0"), "appended.file_offset")
                length = _as_int(appended.get("length", 0), "appended.length")
                appended_ok = (
                    start == len(original)
                    and length == len(candidate) - len(original)
                    and _sha256(candidate[start : start + length]) == appended.get("sha256")
                )
                append_evidence = f"{hex(start)}+{length}"
            except Exception as exc:  # noqa: BLE001
                appended_ok = False
                append_evidence = str(exc)[:80]
            _check(
                checks,
                "appended_range_matches_candidate_tail",
                appended_ok,
                append_evidence,
            )
            stub_range = (
                injection.get("stub_range") if isinstance(injection.get("stub_range"), dict) else {}
            )
            try:
                stub_off = _parse_hex_int(
                    stub_range.get("file_offset", "0x0"), "stub_range.file_offset"
                )
                stub_len = _as_int(stub_range.get("length", 0), "stub_range.length")
                stub_range_ok = False
                if stub_edit is not None:
                    stub_range_ok = (
                        _as_int(stub_edit.get("offset"), "stub_code.offset") == stub_off
                        and _as_int(stub_edit.get("length"), "stub_code.length") == stub_len
                    )
                stub_range_evidence = f"{hex(stub_off)}+{stub_len}"
            except Exception as exc:  # noqa: BLE001
                stub_range_ok = False
                stub_range_evidence = str(exc)[:80]
            _check(
                checks,
                "stub_range_matches_edits",
                stub_range_ok,
                stub_range_evidence,
            )
            policy = (
                allowed_cfg.get("injection")
                if isinstance(allowed_cfg.get("injection"), dict)
                else None
            )
            if policy:
                kinds = policy.get("kinds") if isinstance(policy.get("kinds"), list) else []
                _check(
                    checks,
                    "injection_authorized_kind",
                    injection.get("kind") in kinds,
                    injection.get("kind"),
                )
                _check(
                    checks,
                    "injection_kind_supported",
                    injection.get("kind") == "new_pt_load",
                    injection.get("kind"),
                )
                no_wx = candidate_elf is not None and not any(
                    segment.p_flags & PF_W and segment.p_flags & PF_X
                    for segment in candidate_elf.program_headers
                )
                _check(
                    checks,
                    "injection_flags_RX_no_WX",
                    injected.get("p_flags") == "RX" and policy.get("flags") == "RX" and no_wx,
                    str(injected.get("p_flags")),
                )
                try:
                    max_new = _as_int(
                        policy.get("max_new_segment_bytes", 0), "policy.max_new_segment_bytes"
                    )
                    size_ok = parsed["p_filesz"] <= max_new and parsed["p_memsz"] <= max_new
                except Exception:  # noqa: BLE001
                    size_ok = False
                _check(
                    checks,
                    "injection_segment_size_within_contract",
                    size_ok,
                    str(parsed["p_filesz"]),
                )
                try:
                    alignment = _as_int(policy.get("alignment", 0), "policy.alignment")
                except Exception:  # noqa: BLE001
                    alignment = 0
                _check(
                    checks,
                    "injection_alignment",
                    alignment > 0
                    and parsed["p_offset"] % alignment == 0
                    and parsed["p_vaddr"] % alignment == 0,
                    hex(alignment),
                )
                _check(
                    checks,
                    "injection_segment_p_align_matches_contract",
                    seg is not None and int(seg.p_align) == alignment,
                    hex(int(seg.p_align)) if seg is not None else "missing",
                )
                _check(
                    checks,
                    "entry_point_unchanged",
                    original_elf.e_entry == candidate_elf.e_entry,
                    hex(original_elf.e_entry),
                )
                orig_loads = [
                    (s.index, s.p_offset, s.p_vaddr, s.p_paddr, s.p_filesz, s.p_memsz, s.p_flags)
                    for s in originals_segments
                    if s.p_type == PT_LOAD
                ]
                cand_loads = (
                    [
                        (
                            s.index,
                            s.p_offset,
                            s.p_vaddr,
                            s.p_paddr,
                            s.p_filesz,
                            s.p_memsz,
                            s.p_flags,
                        )
                        for s in candidate_segments
                        if s.p_type == PT_LOAD
                    ]
                    if candidate_segments is not None
                    else []
                )
                _check(
                    checks,
                    "original_loads_unchanged_single_new_pt_load",
                    cand_loads[: len(orig_loads)] == orig_loads
                    and len(cand_loads) == len(orig_loads) + 1,
                    f"{len(orig_loads)}->{len(cand_loads)}",
                )
                try:
                    max_count = _as_int(
                        policy.get("max_injected_segment_count", 0),
                        "policy.max_injected_segment_count",
                    )
                except Exception:  # noqa: BLE001
                    max_count = 0
                _check(
                    checks,
                    "manifest_declares_authorized_injection",
                    bool(policy.get("allowed")) and len(kinds) >= 1 and max_count >= 1,
                    "policy",
                )
            else:
                _check(
                    checks,
                    "injection_authorized_by_contract",
                    False,
                    "manifest declares injection but contract has no injection policy",
                )

        except Exception as exc:  # noqa: BLE001
            _check(
                checks,
                "injection_delta_checks",
                False,
                f"{type(exc).__name__}: {exc}"[:200],
            )
        parsed = injection_parsed
        # ---- new independent injection structural derivations --------
        shape_ok = (
            isinstance(injection, dict)
            and all(key in injection for key in INJECTION_REQUIRED_KEYS)
            and isinstance(injection.get("injected"), dict)
            and isinstance(injection.get("original"), dict)
            and isinstance(injection.get("appended_range"), dict)
            and isinstance(injection.get("stub_range"), dict)
        )
        _check(
            checks,
            "injection_manifest_shape_valid",
            shape_ok,
            "shape valid" if shape_ok else "missing or malformed injection fields",
        )
        layout_ok = False
        layout_evidence = "missing injection"
        if (
            parsed is not None
            and phdr_index is not None
            and (0 <= phdr_index < len(originals_segments))
        ):
            try:
                layout_ok = (
                    parsed["p_offset"] >= len(original)
                    and parsed["p_filesz"] > 0
                    and parsed["p_memsz"] >= parsed["p_filesz"]
                    and parsed["p_offset"] + parsed["p_filesz"] == len(candidate)
                    and len(candidate) > len(original)
                    and parsed["p_vaddr"] > 0
                )
                layout_evidence = (
                    f"file_offset={hex(parsed['p_offset'])} filesz={parsed['p_filesz']} "
                    f"memsz={parsed['p_memsz']} candidate_size={len(candidate)}"
                )
            except Exception as exc:  # noqa: BLE001
                layout_evidence = str(exc)[:120]
        _check(
            checks,
            "injection_segment_in_appended_tail",
            layout_ok,
            layout_evidence,
        )
        padding_ok = False
        padding_evidence = "missing injection or alignment"
        try:
            if parsed is None:
                raise ValueError("missing injection")
            injection_policy = allowed_cfg.get("injection")
            if not isinstance(injection_policy, dict):
                raise ValueError("contract has no injection policy")
            alignment = _as_int(injection_policy.get("alignment", 0), "policy.alignment")
            if alignment <= 0:
                raise ValueError("contract alignment must be positive")
            expected_offset = _align_up(len(original), alignment)
            pad = (
                candidate[len(original) : parsed["p_offset"]]
                if (parsed["p_offset"] >= len(original))
                else b""
            )
            pad_zero = parsed["p_offset"] >= len(original) and all(byte == 0 for byte in pad)
            padding_ok = parsed["p_offset"] == expected_offset and pad_zero
            padding_evidence = (
                f"p_offset={hex(parsed['p_offset'])} expected={hex(expected_offset)} "
                f"padding_zero={pad_zero}"
            )
        except Exception as exc:  # noqa: BLE001
            padding_evidence = str(exc)[:120]
        _check(
            checks,
            "injection_padding_minimal_and_zero",
            padding_ok,
            padding_evidence,
        )
        vaddr_ok = False
        vaddr_evidence = "missing injection"
        try:
            if parsed is None:
                raise ValueError("missing injection")
            if parsed["p_vaddr"] <= 0 or parsed["p_memsz"] <= 0:
                raise ValueError("injected vaddr/memsz must be positive")
            end = parsed["p_vaddr"] + parsed["p_memsz"]
            overlaps = []
            for segment in originals_segments:
                if phdr_index is not None and segment.index == phdr_index:
                    continue
                if segment.p_memsz <= 0 or segment.p_vaddr == 0:
                    continue
                if parsed["p_vaddr"] < segment.p_vaddr + segment.p_memsz and (
                    segment.p_vaddr < end
                ):
                    overlaps.append(segment.index)
            vaddr_ok = not overlaps
            vaddr_evidence = (
                f"vaddr={hex(parsed['p_vaddr'])} memsz={parsed['p_memsz']} overlaps={overlaps}"
            )
        except Exception as exc:  # noqa: BLE001
            vaddr_evidence = str(exc)[:120]
        _check(
            checks,
            "injected_segment_vaddr_nonoverlapping",
            vaddr_ok,
            vaddr_evidence,
        )
        bytes_ok = False
        bytes_evidence = "missing injection or stub edit"
        try:
            if parsed is None:
                raise ValueError("missing injection")
            if stub_edit is None:
                raise ValueError("missing stub_code edit")
            stub_off = _as_int(stub_edit.get("offset"), "stub_code.offset")
            stub_len = _as_int(stub_edit.get("length"), "stub_code.length")
            stub_post = _hex_bytes(stub_edit.get("postimage"), "stub_code.postimage")
            seg_start = parsed["p_offset"]
            seg_end = parsed["p_offset"] + parsed["p_filesz"]
            if stub_len <= 0 or len(stub_post) != stub_len:
                raise ValueError("stub_code length/image mismatch")
            if stub_off < seg_start or stub_off + stub_len > seg_end:
                raise ValueError("stub_code range is outside the injected segment")
            segment_bytes = candidate[seg_start:seg_end]
            inside_ok = all(
                byte == 0
                for index, byte in enumerate(segment_bytes)
                if not (stub_off - seg_start <= index < stub_off - seg_start + stub_len)
            )
            post_ok = candidate[stub_off : stub_off + stub_len] == stub_post
            bytes_ok = inside_ok and post_ok
            bytes_evidence = (
                f"stub={hex(stub_off)}+{stub_len} segment={hex(seg_start)}+"
                f"{parsed['p_filesz']} zero_outside={inside_ok} postimage={post_ok}"
            )
        except Exception as exc:  # noqa: BLE001
            bytes_evidence = str(exc)[:120]
        _check(
            checks,
            "injected_segment_bytes_derived",
            bytes_ok,
            bytes_evidence,
        )
    else:
        _check(checks, "no_injection_declared", True, "")

    if "cave_path" in manifest:
        cave_path = manifest.get("cave_path")
        _check(
            checks,
            "manifest_cave_path_consistent_with_injection",
            (cave_path == "authorized_injection" and injection_present)
            or (cave_path == "zero_cave" and not injection_present),
            str(cave_path),
        )

    # ---- per-case stub/data caps: shared by zero-cave AND injection paths -
    policy_cfg = (
        allowed_cfg.get("injection") if isinstance(allowed_cfg.get("injection"), dict) else {}
    )
    try:
        max_code = _as_int(
            policy_cfg.get("max_stub_bytes", allowed_cfg.get("max_stub_bytes", LEGACY_CODE_LIMIT)),
            "max_stub_bytes",
        )
    except Exception:  # noqa: BLE001
        max_code = None
    try:
        max_data = _as_int(
            policy_cfg.get("max_data_bytes", allowed_cfg.get("max_data_bytes", LEGACY_DATA_LIMIT)),
            "max_data_bytes",
        )
    except Exception:  # noqa: BLE001
        max_data = None
    stub_post_hex = stub_edit.get("postimage") if isinstance(stub_edit, dict) else ""
    try:
        stub_total = len(_hex_bytes(stub_post_hex, "stub_code.postimage"))
    except Exception:  # noqa: BLE001
        stub_total = -1
    data_raw = manifest.get("stub_data_len")
    data_missing = data_raw is None and is_strategy_manifest
    data_valid = True
    if data_raw is None:
        data_len = 0
    else:
        try:
            data_len = _as_int(data_raw, "stub_data_len")
            if data_len < 0:
                data_valid = False
        except Exception:  # noqa: BLE001
            data_len = 0
            data_valid = False
    if data_raw is None and is_strategy_manifest:
        data_missing = True
    if not data_valid:
        data_missing = True
    code_len = (stub_total - data_len) if (data_raw is not None and data_valid) else stub_total
    _check(
        checks,
        "stub_within_contract_bounds",
        max_code is not None and stub_total >= 0 and 0 < code_len <= max_code,
        f"code={code_len} max={max_code}",
    )
    _check(
        checks,
        "stub_data_within_contract_bounds",
        (not data_missing) and data_valid and max_data is not None and 0 <= data_len <= max_data,
        f"data={data_len} max={max_data}" + (" missing stub_data_len" if data_missing else ""),
    )

    # Manifest stub-code/data split fields must agree with the actual edit.
    if any(
        key in manifest
        for key in ("stub_code_hex", "stub_data_hex", "stub_code_len", "stub_data_len")
    ):
        split_ok = False
        split_evidence = "missing or malformed stub split fields"
        try:
            if stub_total < 0 or data_len < 0 or data_len > stub_total:
                raise ValueError("stub_data_len does not fit the stub postimage")
            code_bytes_len = stub_total - data_len
            if "stub_code_len" in manifest:
                if _as_int(manifest.get("stub_code_len"), "stub_code_len") != code_bytes_len:
                    raise ValueError("stub_code_len does not match the stub image split")
            if "stub_data_hex" in manifest:
                data_bytes = _hex_bytes(manifest.get("stub_data_hex"), "stub_data_hex")
                if len(data_bytes) != data_len:
                    raise ValueError("stub_data_hex length does not match stub_data_len")
                if stub_edit is not None:
                    post = _hex_bytes(stub_edit.get("postimage"), "stub_code.postimage")
                    if data_bytes != post[code_bytes_len:]:
                        raise ValueError("stub_data_hex does not match the stub postimage suffix")
            if "stub_code_hex" in manifest:
                code_bytes = _hex_bytes(manifest.get("stub_code_hex"), "stub_code_hex")
                if len(code_bytes) != code_bytes_len:
                    raise ValueError("stub_code_hex length does not match the stub image split")
                if stub_edit is not None:
                    post = _hex_bytes(stub_edit.get("postimage"), "stub_code.postimage")
                    if code_bytes != post[:code_bytes_len]:
                        raise ValueError("stub_code_hex does not match the stub postimage prefix")
            split_ok = True
            split_evidence = f"code_bytes={code_bytes_len} data_bytes={data_len}"
        except Exception as exc:  # noqa: BLE001
            split_evidence = str(exc)[:160]
        _check(
            checks,
            "stub_code_data_split_matches_manifest",
            split_ok,
            split_evidence,
        )

    # ---- artifact binding (only when the caller supplied an artifact) -----
    if artifact_path is not None:
        _artifact_binding_check(checks, manifest, artifact_path)

    return _empty_result(
        case_id=case_dir.name,
        checks=checks,
        candidate_sha256=candidate_sha,
        manifest_sha256=manifest_sha,
        contract_sha256=contract_sha,
        fixture_manifest_sha256=fixture_sha,
        original_sha256=original_sha,
        site_binding=site_binding,
        site_vaddr=hex(site_vaddr) if site_vaddr is not None else None,
        reconstruct_detail=reconstruct_detail,
        engine_declared_checks=engine_declared_checks,
        rebuild=rebuild,
        artifact_path=artifact_path,
        parameters=parameters,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S1.1 legacy contract compliance check")
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, default=None)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args(argv)
    result = check_candidate(
        case_dir=args.case_dir,
        candidate_path=args.candidate,
        manifest_path=args.manifest,
        artifact_path=args.artifact,
        rebuild=args.rebuild,
    )
    print(json.dumps(result, indent=1))
    return 0 if result["compliant"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
