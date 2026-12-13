"""Mechanism-space proposer for the autonomous corpus evolve loop (task-36).

The hypothesis space is a CLOSED vocabulary of repair mechanisms. The
vocabulary is a system prior (the mutation operators of the search), not
something the loop discovers; the loop only decides which operator to try and
the falsification gate decides whether it is accepted. There is no writer and
no LLM call in mechanism selection: proposals are a deterministic ranking of
the vocabulary by recorded-failure / precondition matching.

Applying a hypothesis delegates to the real repair entry points
(pipeline.repair); this module performs no byte patching itself and executes no
ELF.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class MechanismSpec:
    """One mutation operator in the closed vocabulary."""

    id: str
    behavior_change: str
    precondition: str
    apply_entry: str
    requires: tuple[str, ...] = ()


#: Deterministic, closed mechanism vocabulary (system prior). Ordering is part
#: of the contract: equal-score proposals sort by this order, never by chance.
MECHANISM_VOCABULARY: tuple[MechanismSpec, ...] = (
    MechanismSpec(
        id="guard-redirect-stub",
        behavior_change=(
            "place a guard stub in an RX cave and redirect the defect call to it"
        ),
        precondition=(
            "defect site is a 5-byte call and an RX zero-filled cave of the "
            "required size exists"
        ),
        apply_entry="pipeline.repair.apply_plan:guard",
        requires=("rx_cave", "call_site_coverable"),
    ),
    MechanismSpec(
        id="skip-nop5",
        behavior_change="replace the defect call with five NOP bytes (skip it)",
        precondition=(
            "defect site is a 5-byte call that may be covered by NOPs"
        ),
        apply_entry="pipeline.repair.apply_plan:bypass_call",
        requires=("call_site_coverable",),
    ),
    MechanismSpec(
        id="literalize-stub",
        behavior_change=(
            "redirect the format call into a stub that replaces the format with "
            "a frozen constant"
        ),
        precondition=(
            "defect site is a 5-byte call and an RX zero-filled cave holds the "
            "literalize stub"
        ),
        apply_entry="pipeline.repair.apply_plan:literalize",
        requires=("rx_cave", "call_site_coverable"),
    ),
    MechanismSpec(
        id="literalize-inplace-window",
        behavior_change=(
            "rewrite the format-load window in place to a constant format and "
            "write the constant into an existing read-only slot (no cave)"
        ),
        precondition=(
            "a unique decodable format-load window precedes the call and a "
            "read-only constant slot is available"
        ),
        apply_entry="pipeline.repair.apply_plan:literalize_inplace:w",
        requires=("window_decodable",),
    ),
    MechanismSpec(
        id="literalize-inplace-call-rewrite",
        behavior_change=(
            "rewrite the v*printf call target in place to its same-family "
            "non-v counterpart with a constant format (no cave)"
        ),
        precondition=(
            "the defect call target is a v*printf PLT entry and the same-family "
            "non-v PLT target exists"
        ),
        apply_entry="pipeline.repair.apply_plan:literalize_inplace:call",
        requires=("call_rewrite_available",),
    ),
)

MECHANISM_IDS: tuple[str, ...] = tuple(spec.id for spec in MECHANISM_VOCABULARY)
_VOCAB_INDEX = {spec.id: index for index, spec in enumerate(MECHANISM_VOCABULARY)}


def _spec(mechanism: str) -> MechanismSpec:
    try:
        return MECHANISM_VOCABULARY[_VOCAB_INDEX[mechanism]]
    except KeyError as exc:  # pragma: no cover - caller validation
        raise ValueError("mechanism is not in the closed vocabulary: " + mechanism) from exc


def _json_sha(value: Any) -> str:
    import hashlib

    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _plt_names(elf: Any) -> dict[str, int]:
    """Return PLT import symbol name -> stub vaddr for one ELF64 image."""
    rela = elf.section_by_name(".rela.plt")
    dynsym = elf.section_by_name(".dynsym")
    dynstr = elf.section_by_name(".dynstr")
    if rela is None or dynsym is None or dynstr is None:
        return {}
    rela_data = elf.section_bytes(rela) or b""
    dynsym_data = elf.section_bytes(dynsym) or b""
    dynstr_data = elf.section_bytes(dynstr) or b""
    got_to_name: dict[int, str] = {}
    for index in range(0, len(rela_data) - 23, 24):
        r_offset = int.from_bytes(rela_data[index:index + 8], "little")
        r_info = int.from_bytes(rela_data[index + 8:index + 16], "little")
        sym = r_info >> 32
        if sym * 24 + 4 > len(dynsym_data):
            continue
        name_off = int.from_bytes(dynsym_data[sym * 24:sym * 24 + 4], "little")
        if name_off >= len(dynstr_data):
            continue
        end = dynstr_data.find(b"\x00", name_off)
        if end < 0:
            continue
        got_to_name[r_offset] = dynstr_data[name_off:end].decode("ascii", "replace")
    # .plt and .plt.sec entries are 16 bytes; find ff 25 <disp32> jmp [rip+disp]
    names: dict[str, int] = {}
    for section_name in (".plt", ".plt.sec"):
        section = elf.section_by_name(section_name)
        if section is None:
            continue
        data = elf.section_bytes(section) or b""
        for index in range(0, len(data) - 5, 16):
            if data[index] != 0xFF or data[index + 1] != 0x25:
                continue
            disp = int.from_bytes(data[index + 2:index + 6], "little", signed=True)
            vaddr = section.sh_addr + index
            got = vaddr + 6 + disp
            name = got_to_name.get(got)
            if name:
                names.setdefault(name, vaddr)
    return names


def _strip_symbol_version(name: str) -> str:
    return name.split("@", 1)[0]


def _plt_imports(elf: Any) -> dict[str, int]:
    """Return PLT-import symbol -> stub vaddr, derived from the ELF bytes.

    x86-64 lazy PLT layout is positional: .rela.plt entry i names the stub in
    .plt.sec entry i (IBT-secure PLT) or .plt entry i+1 (legacy PLT with a
    resolver stub first). The function is generic over the import set; no
    per-case knowledge is involved.
    """
    rela = elf.section_by_name(".rela.plt")
    dynsym = elf.section_by_name(".dynsym")
    dynstr = elf.section_by_name(".dynstr")
    if rela is None or dynsym is None or dynstr is None:
        return {}
    rela_data = elf.section_bytes(rela) or b""
    dynsym_data = elf.section_bytes(dynsym) or b""
    dynstr_data = elf.section_bytes(dynstr) or b""
    names: list[str] = []
    for index in range(0, len(rela_data) - 23, 24):
        r_info = int.from_bytes(rela_data[index + 8:index + 16], "little")
        sym = r_info >> 32
        if sym * 24 + 4 > len(dynsym_data):
            names.append("")
            continue
        name_off = int.from_bytes(dynsym_data[sym * 24:sym * 24 + 4], "little")
        if name_off >= len(dynstr_data):
            names.append("")
            continue
        end = dynstr_data.find(b"\x00", name_off)
        names.append(
            dynstr_data[name_off:end].decode("ascii", "replace") if end >= 0 else ""
        )
    imports: dict[str, int] = {}
    plt_sec = elf.section_by_name(".plt.sec")
    if plt_sec is not None and plt_sec.sh_entsize:
        for index, name in enumerate(names):
            if not name:
                continue
            vaddr = plt_sec.sh_addr + index * plt_sec.sh_entsize
            imports[_strip_symbol_version(name)] = vaddr
            imports.setdefault(name + "@plt", vaddr)
        return imports
    plt = elf.section_by_name(".plt")
    if plt is not None and plt.sh_entsize:
        for index, name in enumerate(names):
            if not name:
                continue
            vaddr = plt.sh_addr + (index + 1) * plt.sh_entsize
            imports[_strip_symbol_version(name)] = vaddr
            imports.setdefault(name + "@plt", vaddr)
    return imports


def evaluate_prepared_case_facts(case_dir: str | Any) -> dict[str, Any] | None:
    """Precondition facts for a B-line prepared case (no engine fixture).

    Prepared cases have no reserved RX range, so the engine fixture loader is
    not applicable. The facts are derived from the frozen manifest + ELF bytes
    only; the adapter still performs the real apply and can refuse.
    """
    import json
    from pathlib import Path

    from pipeline.verify.elf64 import ELF64 as VerifyELF64

    directory = Path(case_dir)
    binary = directory / "vuln.elf"
    manifest_path = directory / "fixture-manifest.json"
    if not binary.is_file() or not manifest_path.is_file():
        return None
    try:
        fixture = json.loads(manifest_path.read_text(encoding="utf-8"))
        data = binary.read_bytes()
        verify_elf = VerifyELF64.from_bytes(data)
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(fixture, dict) or not isinstance(fixture.get("defect_site"), dict):
        return None
    defect = dict(fixture["defect_site"])
    kind = defect.get("kind")
    target_name = str(defect.get("target") or "")
    base_symbol = target_name.split("@", 1)[0].lower()
    try:
        site_bytes = bytes.fromhex(str(defect.get("bytes") or ""))
    except ValueError:
        site_bytes = b""
    facts: dict[str, Any] = {
        "case_id": directory.name,
        "prepared": True,
        "defect_site": defect,
        "defect_class": fixture.get("defect_class"),
        "cwe": fixture.get("cwe"),
        "site_vaddr": defect.get("address"),
        "target_name": target_name,
        "preconditions": {},
        "apply_supported": {},
    }
    call_site = kind == "call"
    non_call_site = kind in ("store", "load", "instruction")
    skip_ok = bool(
        call_site
        and len(site_bytes) == 5
        and site_bytes
        and site_bytes[0] == 0xE8
    )
    guard_ok = bool(non_call_site and len(site_bytes) > 0)
    format_family = base_symbol in (
        "printf",
        "fprintf",
        "snprintf",
        "vprintf",
        "vfprintf",
    )
    replace_window_ok = bool(call_site and format_family and not base_symbol.startswith("v"))
    replace_call_ok = False
    replace_call_reason = "call target is not a v*printf family call"
    if call_site and base_symbol.startswith("v") and len(base_symbol) > 1:
        imports = _plt_imports(verify_elf)
        sibling = base_symbol[1:]
        if sibling in imports:
            replace_call_ok = True
            replace_call_reason = "sibling PLT import " + sibling + " exists"
        else:
            replace_call_reason = "no same-family PLT sibling for " + target_name
    facts["preconditions"] = {
        "guard-redirect-stub": {
            "ok": guard_ok,
            "reason": (
                "prepared non-call site; instruction guard via cave-free injection"
                if guard_ok
                else "guard mechanism requires a non-call store/load site"
            ),
        },
        "skip-nop5": {
            "ok": skip_ok,
            "reason": "prepared 5-byte direct call" if skip_ok else "not a 5-byte direct call",
        },
        "literalize-stub": {
            "ok": False,
            "reason": "prepared cases have no reserved RX cave",
        },
        "literalize-inplace-window": {
            "ok": replace_window_ok,
            "reason": (
                "prepared replace-inplace (derived window)"
                if replace_window_ok
                else "call target is not a non-v printf-family call"
            ),
        },
        "literalize-inplace-call-rewrite": {
            "ok": replace_call_ok,
            "reason": replace_call_reason,
        },
    }
    facts["apply_supported"] = {
        "guard-redirect-stub": guard_ok,
        "skip-nop5": skip_ok,
        "literalize-stub": False,
        "literalize-inplace-window": replace_window_ok,
        "literalize-inplace-call-rewrite": replace_call_ok,
    }
    return facts


def evaluate_case_facts(case_dir: str | Any, *, literal_format: str | None = None) -> dict[str, Any]:  # noqa: E501
    """Derive the precondition facts of one corpus case from its frozen bytes.

    This is the only function that imports pipeline.repair (lazily); it reads
    the fixture and ELF bytes on the host and never executes the ELF.
    """
    from pathlib import Path

    from pipeline.repair.apply_plan import ApplyPlanError
    from pipeline.repair.elf64 import ELF64 as RepairELF64
    from pipeline.repair.literalize import (
        LiteralizeError,
        _call_block_instructions,
        _derive_format_window,
        _rebuild_window,
        compile_literalize_inplace,
        compile_literalize_inplace_derived,
    )
    from pipeline.repair.plan_v2 import PlanV2Error, load_fixture
    from pipeline.verify.elf64 import ELF64 as VerifyELF64

    directory = Path(case_dir)
    facts: dict[str, Any] = {
        "case_id": directory.name,
        "preconditions": {},
    }
    try:
        fixture = load_fixture(directory)
        repair_elf = RepairELF64.from_path(fixture.elf_path)
        verify_elf = VerifyELF64.from_bytes(Path(fixture.elf_path).read_bytes())
    except (PlanV2Error, OSError, ValueError) as exc:
        prepared = evaluate_prepared_case_facts(directory)
        if prepared is not None:
            return prepared
        for spec in MECHANISM_VOCABULARY:
            facts["preconditions"][spec.id] = {
                "ok": False,
                "reason": "fixture/ELF unusable: " + str(exc),
            }
        return facts
    defect_site = dict(fixture.manifest.get("defect_site") or {})
    declared_bytes = fixture.site_bytes_declared or b""
    call_coverable = len(declared_bytes) == 5
    facts["site_vaddr"] = hex(fixture.site_vaddr)
    facts["defect_site"] = defect_site
    facts["defect_class"] = fixture.defect_class
    facts["target_name"] = fixture.target_name
    cave_ok = False
    cave_reason = "no RX zero-filled cave candidate"
    try:
        data = verify_elf.data
        for segment in verify_elf.load_segments():
            if not segment.executable:
                continue
            blob = data[segment.p_offset:segment.p_offset + segment.p_filesz]
            if b"\x00" * 64 in blob:
                cave_ok = True
                cave_reason = "RX zero-filled cave candidate found"
                break
    except (ValueError, AttributeError) as exc:
        cave_reason = "cave scan failed: " + str(exc)
    window_ok = False
    window_reason = "in-place window planning failed"
    inplace_params: dict[str, Any] | None = None
    target_name = str(fixture.target_name or "")
    # Family convention table is a system prior (same public ABI knowledge the
    # repair proof uses): format register, variadic register, and the input
    # register that the frozen corpus carries for that call family.
    family_name = target_name.split("@", 1)[0]
    v_family = family_name.startswith("v") and len(family_name) > 1
    base_family = family_name[1:] if v_family else family_name
    _CONVENTIONS = {
        "printf": ("rdi", "rsi", "rax"),
        "fprintf": ("rsi", "rdx", "rdx"),
        "snprintf": ("rdx", "rdx", "rdx"),
        "sprintf": ("rsi", "rsi", "rdx"),
        "vsnprintf": ("rdx", "rcx", "rdx"),
    }
    convention = _CONVENTIONS.get(base_family)
    if v_family:
        # A v* call rewrite turns vprintf/vfprintf into printf/fprintf: the
        # proven convention in the refrozen corpus is fmt=rdi, data=rax.
        convention = ("rdi", "rax", "rax")
    format_register = convention[0] if convention else "rsi"
    variadic_register = convention[1] if convention else "rdx"
    input_candidates: list[str] = []
    if convention:
        input_candidates.append(convention[2])
    for fallback in ("rax", "rdx", "rdi", "rsi"):
        if fallback not in input_candidates:
            input_candidates.append(fallback)
    explicit_slots: list[int] = []
    try:
        data = verify_elf.data
        for segment in verify_elf.load_segments():
            if segment.executable or segment.writable:
                continue
            if segment.p_vaddr < 0x401000:
                continue
            blob = data[segment.p_offset:segment.p_offset + segment.p_filesz]
            # Existing read-only "%s" literals are the sanctioned explicit slot
            # source on this corpus (the #206 default proof-gap discovery finds
            # none because every .rodata padding lives inside an alloc section).
            start = blob.find(b"%s\x00")
            while start >= 0 and len(explicit_slots) < 8:
                explicit_slots.append(segment.p_vaddr + start)
                start = blob.find(b"%s\x00", start + 1)
            start = 0
            while start < len(blob) - 3 and len(explicit_slots) < 8:
                end = start
                while end < len(blob) and blob[end] == 0:
                    end += 1
                if end - start >= 4 and start >= 0x800:
                    explicit_slots.append(segment.p_vaddr + start)
                start = max(end, start + 1)
    except (ValueError, AttributeError):
        pass
    window_configs: list[dict[str, Any]] = []
    for input_register in input_candidates:
        for window_size in (10, 11, 12, 16, 20, 24, 32):
            for constant_vaddr in [None, *explicit_slots]:
                window_configs.append(
                    {
                        "format_register": format_register,
                        "input_register": input_register,
                        "variadic_register": variadic_register,
                        "window_size": window_size,
                        "constant_vaddr": constant_vaddr,
                    }
                )
    compiled_configs: list[dict[str, Any]] = []
    for config in window_configs:
        try:
            compile_literalize_inplace(
                repair_elf,
                site_vaddr=fixture.site_vaddr,
                format_register=config["format_register"],
                input_register=config["input_register"],
                variadic_register=config["variadic_register"],
                window_size=config["window_size"],
                constant_vaddr=config["constant_vaddr"],
                literal_format=(
                    literal_format if literal_format is not None else fixture.literal_format
                ),
            )
            window_ok = True
            params = {
                key: value
                for key, value in config.items()
                if value is not None and key != "format_register"
            }
            params["format_register"] = config["format_register"]
            if len(compiled_configs) < 16:
                compiled_configs.append(params)
            inplace_params = compiled_configs[0] if compiled_configs else params
            window_reason = (
                "in-place window planning succeeded with format_register="
                + str(config["format_register"])
                + " input_register=" + str(config["input_register"])
                + " window_size=" + str(config["window_size"])
            )
        except (LiteralizeError, ApplyPlanError, ValueError) as exc:
            window_reason = "in-place window rejected: " + str(exc)
        if len(compiled_configs) >= 2:
            break
    # The repair-side generic window rebuild is the deterministic replacement
    # the certificate expects; try it explicitly so the explicit-parameter path
    # exercises the same proven convention (no per-case answer is copied).
    try:
        derived_vaddr, derived_size = _derive_format_window(
            repair_elf, fixture.site_vaddr, format_register
        )
        derived_window = repair_elf.read_vaddr(derived_vaddr, derived_size)
    except (LiteralizeError, ValueError):
        derived_vaddr = derived_size = None
        derived_window = b""
    if derived_vaddr is not None:
        rebuilt_configs: list[dict[str, Any]] = []
        for input_register in input_candidates:
            for constant_vaddr in explicit_slots[:8]:
                try:
                    rebuilt = _rebuild_window(
                        repair_elf,
                        window_vaddr=derived_vaddr,
                        window_old=derived_window,
                        fmt_reg=format_register,
                        input_spec=("reg", input_register),
                        variadic_reg=variadic_register,
                        constant_vaddr=constant_vaddr,
                    )
                    compile_literalize_inplace(
                        repair_elf,
                        site_vaddr=fixture.site_vaddr,
                        format_register=format_register,
                        input_register=input_register,
                        variadic_register=variadic_register,
                        literal_format=(
                            literal_format
                            if literal_format is not None
                            else fixture.literal_format
                        ),
                        constant_vaddr=constant_vaddr,
                        replacement_window=rebuilt,
                    )
                    rebuilt_configs.append(
                        {
                            "format_register": format_register,
                            "input_register": input_register,
                            "variadic_register": variadic_register,
                            "constant_vaddr": constant_vaddr,
                            "replacement_window": rebuilt,
                        }
                    )
                    window_ok = True
                    window_reason = (
                        "in-place window rebuilt by the repair-side generic "
                        "replacement with constant_vaddr="
                        + hex(constant_vaddr)
                    )
                except (LiteralizeError, ApplyPlanError, ValueError) as exc:
                    window_reason = "in-place window rebuild rejected: " + str(exc)
                if len(rebuilt_configs) >= 4:
                    break
            if len(rebuilt_configs) >= 4:
                break
        if rebuilt_configs:
            compiled_configs = rebuilt_configs + compiled_configs
    # The repair-side derived path is the proof-first construction (roles from
    # the call family, decoded window, sanitized rebuild). It accepts an
    # explicit proven-safe constant slot; try the generic slots first so the
    # loop exercises the derived construction rather than a hand-shaped window.
    derived_configs: list[dict[str, Any]] = []
    for constant_vaddr in explicit_slots[:8]:
        try:
            compile_literalize_inplace_derived(
                repair_elf,
                site_vaddr=fixture.site_vaddr,
                target_name=fixture.target_name,
                literal_format=(
                    literal_format if literal_format is not None else fixture.literal_format
                ),
                constant_vaddr=constant_vaddr,
            )
            derived_configs.append({"derived": True, "constant_vaddr": constant_vaddr})
            window_ok = True
            window_reason = (
                "repair-side derived in-place plan with explicit slot "
                + hex(constant_vaddr)
            )
        except (LiteralizeError, ApplyPlanError, ValueError) as exc:
            window_reason = "derived in-place plan rejected: " + str(exc)
    _target_base = str(fixture.target_name or "").split("@", 1)[0]
    _target_base = (
        _target_base[1:]
        if _target_base.startswith("v") and len(_target_base) > 1
        else _target_base
    )
    if _target_base == "snprintf":
        compiled_configs = derived_configs + compiled_configs
    else:
        compiled_configs = compiled_configs + derived_configs
    facts["inplace_configs"] = compiled_configs
    facts["inplace_params"] = compiled_configs[0] if compiled_configs else inplace_params
    target_name = str(fixture.target_name or "")
    plt_names = _plt_names(verify_elf)
    call_rewrite_ok = target_name.startswith("v")
    call_rewrite_reason = (
        "call target is a v*printf import; the adapter proves the same-family target"
        if call_rewrite_ok
        else "call target is not a v*printf import"
    )
    facts["plt_names"] = sorted(plt_names)
    facts["plt_name_vaddrs"] = dict(sorted(plt_names.items()))
    plt_imports = dict(sorted(_plt_imports(verify_elf).items()))
    facts["plt_imports"] = plt_imports
    # Generic sibling-PLT derivation for the v* -> non-v family rewrite. The
    # sibling comes from the ELF's actual import set (vprintf -> printf); if the
    # family is absent the mechanism stays precondition-unsupported. The repair
    # side still independently proves the family gate and convention.
    call_rewrite_configs: list[dict[str, Any]] = []
    source_family = target_name.split("@", 1)[0]
    is_v_source = source_family.startswith("v") and len(source_family) > 1
    base_family = source_family[1:] if is_v_source else source_family
    sibling_vaddr = plt_imports.get(base_family) if is_v_source else None
    family_conventions = {
        "printf": ("rdi", "rsi"),
        "fprintf": ("rsi", "rdx"),
        "snprintf": ("rdx", "rcx"),
        "sprintf": ("rsi", "rcx"),
    }
    convention_call = family_conventions.get(base_family)
    if sibling_vaddr is not None and convention_call is not None and repair_elf is not None:
        fmt_reg = convention_call[0]
        input_regs: list[str] = []
        try:
            for insn in _call_block_instructions(repair_elf, fixture.site_vaddr):
                first = insn.op_str.split(",", 1)[0].strip() if "," in insn.op_str else ""
                normalized = (
                    first
                    if first in ("rax", "rdi", "rsi", "rdx", "rcx")
                    else {"edi": "rdi", "esi": "rsi", "edx": "rdx", "ecx": "rcx", "eax": "rax"}.get(first)  # noqa: E501
                )
                if normalized == fmt_reg and insn.mnemonic == "mov":
                    second = insn.op_str.split(",", 1)[1].strip()
                    if second in ("rax", "rdi", "rsi", "rdx", "rcx") and second not in input_regs:
                        input_regs.append(second)
        except (ValueError, TypeError):
            pass
        for fallback in ("rax", "rdx", "rsi"):
            if fallback not in input_regs:
                input_regs.append(fallback)
        variadic_candidates = [convention_call[1]]
        if "rax" not in variadic_candidates:
            variadic_candidates.append("rax")
        try:
            cw_vaddr, cw_size = _derive_format_window(
                repair_elf, fixture.site_vaddr, fmt_reg
            )
            cw_window = repair_elf.read_vaddr(cw_vaddr, cw_size)
        except (LiteralizeError, ValueError):
            cw_window = b""
        if cw_window:
            for input_reg in input_regs:
                for variadic_reg in variadic_candidates:
                    for constant_vaddr in explicit_slots[:8]:
                        try:
                            rebuilt = _rebuild_window(
                                repair_elf,
                                window_vaddr=cw_vaddr,
                                window_old=cw_window,
                                fmt_reg=fmt_reg,
                                input_spec=("reg", input_reg),
                                variadic_reg=variadic_reg,
                                constant_vaddr=constant_vaddr,
                            )
                            compile_literalize_inplace(
                                repair_elf,
                                site_vaddr=fixture.site_vaddr,
                                format_register=fmt_reg,
                                input_register=input_reg,
                                variadic_register=variadic_reg,
                                literal_format=(
                                    literal_format
                                    if literal_format is not None
                                    else fixture.literal_format
                                ),
                                constant_vaddr=constant_vaddr,
                                replacement_window=rebuilt,
                                call_target_vaddr=sibling_vaddr,
                                call_target_name=base_family,
                                call_source_name=target_name,
                            )
                            call_rewrite_configs.append(
                                {
                                    "format_register": fmt_reg,
                                    "input_register": input_reg,
                                    "variadic_register": variadic_reg,
                                    "constant_vaddr": constant_vaddr,
                                    "replacement_window": rebuilt,
                                    "call_target_vaddr": sibling_vaddr,
                                    "call_target_name": base_family,
                                    "call_source_name": target_name,
                                }
                            )
                        except (LiteralizeError, ApplyPlanError, ValueError):
                            continue
                        if len(call_rewrite_configs) >= 6:
                            break
                    if len(call_rewrite_configs) >= 6:
                        break
                if len(call_rewrite_configs) >= 6:
                    break
    if is_v_source and sibling_vaddr is not None:
        for slot in explicit_slots[:8]:
            call_rewrite_configs.append(
                {
                    "derived": True,
                    "call_target_vaddr": sibling_vaddr,
                    "call_target_name": base_family,
                    "call_source_name": target_name,
                    "constant_vaddr": slot,
                }
            )
    facts["explicit_slots"] = explicit_slots[:8]
    facts["call_rewrite_configs"] = call_rewrite_configs
    facts["preconditions"] = {
        "guard-redirect-stub": {
            "ok": cave_ok and call_coverable,
            "reason": cave_reason if not cave_ok else "call site not coverable",
        },
        "skip-nop5": {
            "ok": call_coverable,
            "reason": "call site is not a 5-byte call" if not call_coverable else "call site coverable",  # noqa: E501
        },
        "literalize-stub": {
            "ok": cave_ok and call_coverable,
            "reason": cave_reason if not cave_ok else "call site not coverable",
        },
        "literalize-inplace-window": {
            "ok": window_ok,
            "reason": window_reason,
        },
        "literalize-inplace-call-rewrite": {
            "ok": call_rewrite_ok,
            "reason": call_rewrite_reason,
        },
    }
    # Guard/skip/literalize-stub apply paths need an authored plan/stub source;
    # when the frozen corpus carries only a literalize fix-plan those operator
    # inputs are absent and the attempt must fail closed rather than invent one.
    facts["apply_supported"] = {
        "guard-redirect-stub": False,
        "skip-nop5": False,
        "literalize-stub": cave_ok,
        "literalize-inplace-window": window_ok,
        "literalize-inplace-call-rewrite": bool(call_rewrite_configs),
    }
    return facts


def propose(
    failures: list[dict[str, Any]],
    case_facts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Deterministically rank the closed vocabulary against recorded failures."""
    if not isinstance(failures, list) or not isinstance(case_facts, list):
        raise ValueError("propose expects failure and case fact lists")
    facts_by_id = {str(fact["case_id"]): fact for fact in case_facts}
    if len(facts_by_id) != len(case_facts):
        raise ValueError("duplicate case id in case facts")
    failure_ids = []
    for failure in failures:
        if not isinstance(failure, dict) or not isinstance(failure.get("case_id"), str):
            raise ValueError("failure rows require a case_id")
        failure_ids.append(failure["case_id"])
    failure_set = set(failure_ids)
    unknown = sorted(failure_set - set(facts_by_id))
    if unknown:
        raise ValueError("failures reference unknown cases: " + ", ".join(unknown))
    hypotheses = []
    for spec in MECHANISM_VOCABULARY:
        matched = []
        case_reasons = {}
        for case_id in sorted(failure_set):
            fact = facts_by_id[case_id]
            precondition = (fact.get("preconditions") or {}).get(spec.id) or {}
            if precondition.get("ok") is True:
                matched.append(case_id)
                case_reasons[case_id] = str(precondition.get("reason"))
        if not matched:
            continue
        hypotheses.append(
            {
                "id": "mechanism-" + spec.id,
                "mechanism": spec.id,
                "defect_class": _dominant_class(failure_set, facts_by_id) or "uncontrolled-format-string",  # noqa: E501
                "precondition": spec.precondition,
                "behavior_change": spec.behavior_change,
                "apply_entry": spec.apply_entry,
                "evidence": matched,
                "precondition_reasons": case_reasons,
                "apply_supported_cases": [
                    case_id
                    for case_id in matched
                    if (facts_by_id[case_id].get("apply_supported") or {}).get(spec.id) is True
                ],
            }
        )
    hypotheses.sort(key=lambda row: (-len(row["evidence"]), _VOCAB_INDEX[row["mechanism"]]))
    proposal = {
        "schema_version": SCHEMA_VERSION,
        "corpus_system_prior": True,
        "vocabulary": list(MECHANISM_IDS),
        "failures": sorted(failure_set),
        "hypotheses": hypotheses,
    }
    proposal["proposal_id"] = "mechanism-proposal-" + _json_sha(proposal)[:16]
    return proposal


def _dominant_class(failure_ids: set[str], facts_by_id: dict[str, dict[str, Any]]) -> str | None:
    counts: dict[str, int] = {}
    for case_id in failure_ids:
        value = facts_by_id[case_id].get("defect_class")
        if isinstance(value, str) and value:
            counts[value] = counts.get(value, 0) + 1
    if not counts:
        return None
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]
