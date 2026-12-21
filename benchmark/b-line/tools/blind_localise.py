"""S2 blind-localisation track: hidden defect site, AI multi-hypothesis + evidence.

The localiser receives only public/frozen inputs: the binary, the contract with
all hex addresses in free text redacted, the frozen cases and the target
function.  It NEVER reads fixture-manifest.defect_site/roles/repair fields.
The candidate universe is derived deterministically from the binary: every
memory-access instruction in the target function symbol (or all executable
code when the symbol is absent).  The model ranks up to three hypotheses with
evidence; an evaluator (run_blind_track.py) compares the hypotheses with the
hidden ground truth, which is never placed in a prompt.

The module also builds the blind repair prompt for the localised site; repair
uses the existing contract-aware engine with an explicit site_override that was
verified against the binary bytes.
"""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from typing import Any

import jsonschema
from capstone import CS_AC_WRITE, CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = ROOT / "benchmark/b-line/strategies/blind-localisation-v1.schema.json"
SYSTEM = """You are the Blind Defect Localiser of a binary-repair system. The defect
site is HIDDEN: you are not told which instruction is defective. You receive the
frozen contract (free-text addresses redacted), the frozen cases, the target
function disassembly and a deterministic candidate list of every memory-access
instruction in the target function. You do NOT write machine code, do not edit
files and do not decide the repair verdict.

Your job: rank up to THREE candidate sites (hypotheses) that could be the
defect site, best first, each with concrete evidence drawn from the contract,
the cases and the disassembly (for example: missing bound check, unchecked
pointer load before a store, presence of a bounds-checked sibling function,
which input controls the index/pointer, which observable behaviour the repair
must change). Evidence must cite instruction addresses from the disassembly or
specific contract/case facts. Do not invent addresses: each hypothesis must
name a candidate_id from the candidate list, its exact address and instruction.

Output strict JSON only:
{
  "schema_version": 1,
  "case_id": "<case id>",
  "hypotheses": [
    {"rank": 1, "candidate_id": "<c00N>", "address": "0x...",
     "instruction": "<exact instruction text from the candidate>",
     "confidence": 0.0..1.0, "evidence": ["...", "..."]},
    ... up to 3 ...
  ],
  "notes": "<optional short note>"
}
No keys named verdict, oracle, expected_candidate or override are allowed."""

_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")


def _redact(value: Any) -> Any:
    """Replace every hex address in free-text with <addr> (blind prompt only)."""
    if isinstance(value, str):
        return _HEX_RE.sub("<addr>", value)
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    return value


def _load_elf(data: bytes):
    return ELFFile(io.BytesIO(data))


def _function_ranges(
    elf, data: bytes, target_function: str
) -> tuple[list[dict[str, int]], dict[str, Any]]:
    """Locate the target function: ELF symbol if present, else ALL executable
    file-backed PT_LOAD segments (no silent single-segment truncation)."""
    symbols: dict[str, tuple[int, int]] = {}
    for section_name in (".symtab", ".dynsym"):
        try:
            section = elf.get_section_by_name(section_name)
        except Exception:  # noqa: BLE001
            section = None
        if section is None:
            continue
        for symbol in section.iter_symbols():
            try:
                if symbol["st_info"]["type"] == "STT_FUNC" and symbol.name:
                    symbols.setdefault(
                        symbol.name, (int(symbol["st_value"]), int(symbol["st_size"]))
                    )
            except Exception:  # noqa: BLE001
                continue
    match = symbols.get(target_function)
    if match and match[0] > 0 and match[1] > 0:
        addr, size = match
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = int(segment["p_vaddr"])
            if start <= addr < start + int(segment["p_filesz"]):
                offset = int(segment["p_offset"]) + (addr - start)
                if offset + size > len(data):
                    raise ValueError("target function extends past EOF")
                return (
                    [{"address": addr, "size": size, "file_offset": offset}],
                    {
                        "name": target_function,
                        "address": addr,
                        "size": size,
                        "symbol_source": "elf_symbol",
                    },
                )
        raise ValueError("target function symbol is not inside a file-backed PT_LOAD")
    ranges: list[dict[str, int]] = []
    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD":
            continue
        if not (int(segment["p_flags"]) & 0x1):
            continue
        if int(segment["p_filesz"]) <= 0:
            continue
        offset = int(segment["p_offset"])
        size = int(segment["p_filesz"])
        if offset + size > len(data):
            raise ValueError("executable PT_LOAD extends past EOF")
        ranges.append({"address": int(segment["p_vaddr"]), "size": size, "file_offset": offset})
    if not ranges:
        raise ValueError("no executable file-backed PT_LOAD found for blind localisation")
    info = {
        "name": target_function,
        "symbol_source": "rx_fallback",
        "segments": [{"address": hex(r["address"]), "size": r["size"]} for r in ranges],
    }
    return ranges, info


def _reg_name(insn, reg_id: int) -> str:
    try:
        return insn.reg_name(reg_id)
    except Exception:  # noqa: BLE001
        return ""


def _candidate_fields(insn, instructions: list[dict[str, Any]]) -> dict[str, Any] | None:
    mem_index = None
    mem_operand = None
    for index, operand in enumerate(insn.operands):
        if operand.type == X86_OP_MEM:
            mem_index = index
            mem_operand = operand
            break
    if mem_index is None or insn.mnemonic in {"lea", "nop", "endbr64"}:
        return None
    text = (insn.mnemonic + " " + insn.op_str).strip()
    base_reg = _reg_name(insn, mem_operand.mem.base)
    index_reg = _reg_name(insn, mem_operand.mem.index)
    access = int(getattr(insn.operands[mem_index], "access", 0) or 0)
    writes = bool(access & CS_AC_WRITE)
    reads = bool(access & 0x1)
    mem_access = "store" if writes and not reads else ("read_write" if writes else "load")
    first_reg = ""
    if insn.operands and insn.operands[0].type == X86_OP_REG:
        first_reg = _reg_name(insn, insn.operands[0].reg)
    if mem_access == "load":
        destination = first_reg or index_reg or base_reg
    else:
        destination = index_reg or first_reg or base_reg
    operand_map: dict[str, str] = {}
    if destination:
        operand_map["destination"] = destination
    if index_reg:
        operand_map["index"] = index_reg
    if base_reg:
        operand_map["source"] = base_reg
        operand_map["base"] = base_reg
    if not operand_map:
        return None
    return {
        "address": hex(insn.address),
        "instruction": text,
        "bytes": bytes(insn.bytes).hex(),
        "length": int(insn.size),
        "mem_access": mem_access,
        "memory": {
            "base": base_reg or None,
            "index": index_reg or None,
            "scale": int(mem_operand.mem.scale),
            "displacement": int(mem_operand.mem.disp),
        },
        "operand_map": operand_map,
        "size": int(insn.size),
        "mnemonic": insn.mnemonic,
    }


def extract_candidates(case_dir: str | Path) -> dict[str, Any]:
    """Derive the disassembly + candidate memory-access instructions from bytes."""
    case_dir = Path(case_dir)
    contract = json.loads((case_dir / "contract.json").read_text(encoding="utf-8"))
    data = (case_dir / "vuln.elf").read_bytes()
    elf = _load_elf(data)
    target_function = str(contract.get("target_function") or "")
    ranges, function = _function_ranges(elf, data, target_function)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    instructions: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    for rng in ranges:
        code = data[rng["file_offset"] : rng["file_offset"] + rng["size"]]
        for insn in md.disasm(code, rng["address"]):
            text = (insn.mnemonic + " " + insn.op_str).strip()
            instructions.append(
                {
                    "address": hex(insn.address),
                    "bytes": bytes(insn.bytes).hex(),
                    "text": text,
                }
            )
            fields = _candidate_fields(insn, instructions)
            if fields is None:
                continue
            fields.pop("size", None)
            fields.pop("mnemonic", None)
            before = [i["text"] for i in instructions[-3:-1]]
            candidate = {"candidate_id": f"c{len(candidates) + 1:03d}"}
            candidate.update(fields)
            candidate["context_before"] = before
            candidates.append(candidate)
    texts = {i["address"]: i["text"] for i in instructions}
    ordered = [i["address"] for i in instructions]
    index_of = {addr: idx for idx, addr in enumerate(ordered)}
    for candidate in candidates:
        idx = index_of[candidate["address"]]
        after = [texts[ordered[j]] for j in range(idx + 1, min(idx + 4, len(ordered)))]
        candidate["context_after"] = after
    return {
        "case_id": case_dir.name,
        "target_function": function,
        "disassembly": instructions,
        "candidates": candidates,
    }


def repair_parameters(contract: dict) -> dict[str, int]:
    """Map contract criteria parameters to the engine parameter names."""
    criteria = (contract.get("stated_criteria") or {}).get("parameters") or {}
    bound = criteria.get("capacity_elements") or criteria.get("max_valid_index")
    if (
        isinstance(bound, int)
        and "max_valid_index" in criteria
        and "capacity_elements" not in criteria
    ):
        bound = bound + 1
    return {
        "bound": int(bound) if isinstance(bound, int) else 10,
        "array_bytes": int(criteria.get("capacity_bytes") or 40),
        "element_bytes": int(criteria.get("element_size") or 4),
    }


def case_bundle(case_dir: str | Path) -> dict[str, Any]:
    """Public blind inputs: contract (addresses redacted), cases, binary analysis."""
    case_dir = Path(case_dir)
    contract = json.loads((case_dir / "contract.json").read_text(encoding="utf-8"))
    cases_doc = json.loads((case_dir / "cases" / "cases.json").read_text(encoding="utf-8"))
    ext = extract_candidates(case_dir)
    valid_cases = [
        {"argv": c.get("argv"), "stdin": c.get("stdin"), "expected": c.get("expected_candidate")}
        for c in (cases_doc.get("cases") or [])
        if c.get("kind") == "valid"
    ]
    invalid_cases = [
        {
            "argv": c.get("argv"),
            "stdin": c.get("stdin"),
            "expected_original": c.get("expected_original"),
            "expected_candidate": c.get("expected_candidate"),
        }
        for c in (cases_doc.get("cases") or [])
        if c.get("kind") == "invalid"
    ]
    public_contract = {
        "fixture_id": contract.get("fixture_id"),
        "defect_class": contract.get("defect_class"),
        "cwe": contract.get("cwe"),
        "target_function": contract.get("target_function"),
        "stated_criteria": _redact(contract.get("stated_criteria")),
        "allowed_edits": _redact(contract.get("allowed_edits")),
        "environment_assumptions": _redact(contract.get("environment_assumptions")),
        "binary_sha256": contract.get("binary_sha256"),
        "criteria_source": contract.get("criteria_source"),
    }
    return {
        "case_id": case_dir.name,
        "contract": public_contract,
        "valid_cases": valid_cases,
        "invalid_cases": invalid_cases,
        "target_function": ext["target_function"],
        "disassembly": ext["disassembly"],
        "candidates": ext["candidates"],
        "repair_parameters": repair_parameters(contract),
    }


def build_localise_prompt(
    bundle: dict,
    previous_error: str | None = None,
    memory_hints: str | None = None,
) -> str:
    facts = {
        "case_id": bundle["case_id"],
        "defect_class": bundle["contract"].get("defect_class"),
        "cwe": bundle["contract"].get("cwe"),
        "target_function": bundle["target_function"],
        "contract": bundle["contract"],
        "valid_cases": bundle["valid_cases"],
        "invalid_cases": bundle["invalid_cases"],
        "disassembly": bundle["disassembly"],
        "candidates": bundle["candidates"],
        "note": "The defect site is hidden. Candidate sites are every memory-access "
        "instruction in the target function, derived deterministically from the "
        "binary. Rank up to three hypotheses with evidence.",
    }
    user = "Localise the defect site for this frozen case.\n\n" + json.dumps(
        facts, ensure_ascii=False, indent=1
    )
    if memory_hints:
        user += (
            "\n\nExperience memory hints (from OTHER frozen training cases; hints "
            "only, the current binary/contract/cases are authoritative):\n" + memory_hints
        )
    if previous_error:
        user += (
            "\n\nYour previous answer was rejected by the validator with:\n"
            + previous_error[:1200]
            + "\nFix it and return one complete JSON object."
        )
    return user


def validate_localisation(doc: Any, bundle: dict, *, case_id: str | None = None) -> dict[str, Any]:
    """Strict validation; hypotheses must reference real candidates only."""
    if not isinstance(doc, dict):
        raise ValueError("localisation output must be a JSON object")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(doc),
        key=lambda e: list(e.path),
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise ValueError(f"localisation schema violation at {where}: {first.message}")
    allowed_keys = {"schema_version", "case_id", "hypotheses", "notes"}
    extra = set(doc) - allowed_keys
    if extra:
        raise ValueError(f"unexpected keys in localisation output: {sorted(extra)}")
    if case_id is not None and doc.get("case_id") != case_id:
        raise ValueError("localisation case_id does not match the requested case")
    by_id = {c["candidate_id"]: c for c in bundle["candidates"]}
    by_address = {c["address"].lower(): c for c in bundle["candidates"]}
    seen: set[str] = set()
    hypotheses = doc.get("hypotheses") or []
    if not 1 <= len(hypotheses) <= 3:
        raise ValueError("localisation must contain 1..3 hypotheses")
    for expected_rank, hyp in enumerate(hypotheses, start=1):
        if hyp.get("rank") != expected_rank:
            raise ValueError("hypothesis ranks must be 1..n in order")
        cid = hyp.get("candidate_id")
        if cid in seen:
            raise ValueError("duplicate candidate_id in hypotheses")
        seen.add(cid)
        candidate = by_id.get(cid)
        if candidate is None:
            raise ValueError(f"candidate_id {cid!r} is not in the candidate list")
        if str(hyp.get("address", "")).lower() != candidate["address"].lower():
            raise ValueError("hypothesis address does not match its candidate")
        if hyp.get("instruction") != candidate["instruction"]:
            raise ValueError("hypothesis instruction does not match its candidate")
        if by_address.get(str(hyp.get("address", "")).lower()) is None:
            raise ValueError("hypothesis address is not a candidate address")
        evidence = hyp.get("evidence") or []
        if not evidence or any(not str(e).strip() for e in evidence):
            raise ValueError("every hypothesis needs non-empty evidence")
    return doc


def score_localisation(hypotheses: list[dict], truth_address: str) -> dict[str, Any]:
    """Evaluate hypotheses against the hidden ground truth (evaluator only)."""
    truth = str(truth_address).lower()
    predicted = [str(h.get("address", "")).lower() for h in hypotheses]
    truth_rank = None
    for index, address in enumerate(predicted, start=1):
        if address == truth:
            truth_rank = index
            break
    return {
        "truth_address": truth,
        "truth_rank": truth_rank,
        "top1_hit": truth_rank == 1,
        "top3_hit": truth_rank is not None and truth_rank <= 3,
        "predicted_count": len(predicted),
    }


def repair_site(bundle: dict, hypothesis: dict) -> dict[str, Any]:
    """Turn one accepted hypothesis into the engine/compliance site_override."""
    candidate = next(
        (c for c in bundle["candidates"] if c["candidate_id"] == hypothesis.get("candidate_id")),
        None,
    )
    if candidate is None:
        raise ValueError("hypothesis does not reference a candidate")
    operand_map = dict(candidate.get("operand_map") or {})
    return {
        "address": candidate["address"],
        "bytes": candidate["bytes"],
        "instruction": candidate["instruction"],
        "operand_map": operand_map,
        "mem_access": candidate["mem_access"],
        "candidate_id": candidate["candidate_id"],
        "source": "blind_localisation_prediction",
    }


def build_repair_prompt(
    bundle: dict,
    site: dict,
    previous_error: str | None = None,
    memory_hints: str | None = None,
) -> str:
    """Prompt the Strategy Author to repair at the LOCAlised site (not hidden truth)."""
    contract = bundle["contract"]
    stated = contract.get("stated_criteria") or {}
    allowed = contract.get("allowed_edits") or {}
    injection = allowed.get("injection") or {}
    max_stub = injection.get("max_stub_bytes", allowed.get("max_stub_bytes"))
    invalid_text = str(stated.get("invalid_response") or "")
    invalid_stderr = str(stated.get("invalid_stderr") or "")
    found = re.search(r"ERROR:[^,\n]+", invalid_text)
    if found:
        cleaned = found.group(0).strip()
        for separator in (" on ", " to ", " then "):
            cleaned = cleaned.split(separator)[0].strip()
        message_hint = cleaned + "\n"
    elif invalid_stderr:
        message_hint = invalid_stderr.strip() + "\n"
    else:
        message_hint = None
    facts = {
        "case_id": bundle["case_id"],
        "defect_class": contract.get("defect_class"),
        "cwe": contract.get("cwe"),
        "target_function": bundle["target_function"],
        "disassembly": bundle["disassembly"],
        "schema_hints": {
            "strategy_id": "prefer lowercase [a-z0-9._-], must start alphanumeric",
            "preconditions_allowed_keys": [
                "defect_class",
                "cwe",
                "site_kind",
                "site_address",
                "site_instruction",
                "defect_meaning",
                "reject_channel",
                "reject_message_ref",
                "error_block_target",
                "notes",
                "description",
            ],
            "validation_plan_item_keys": [
                "name",
                "id",
                "kind",
                "inputs",
                "expect",
                "purpose",
                "description",
            ],
            "note": "Unknown keys in preconditions/validation_plan or uppercase-only "
            "invalid identifiers are rejected by the strict schema.",
        },
        "stub_budget": {
            "max_stub_bytes": max_stub,
            "conciseness": "Keep the Artifact compact: <= 3 validation_plan entries, short "
            "expected_invariants, minimal extra prose; every extra byte counts."
            " The compiled stub (replayed instruction + predicate code + reject "
            "atoms + message data) must fit max_stub_bytes; the contract caps "
            "are audited. A compact guard reading the 32-bit index local from "
            'the frame via operand {"kind":"memory","base":"source",'
            '"offset":<int>} (the frame offset is visible in the disassembly) '
            "often fits where a wider register guard does not.",
        },
        "program_error_block": {
            "available": True if (message_hint or invalid_text) else False,
            "note": "branch_error_block jumps to the program's own error block, which "
            "is recovered deterministically from the binary/frozen reject data "
            "and produces the program's own diagnostic/exit behaviour. Add "
            "write_stream only for contract diagnostic bytes the error block does "
            "NOT already print (see invalid_cases expected_candidate); never emit "
            "the same diagnostic twice.",
        },
        "localized_site": {
            "candidate_id": site["candidate_id"],
            "address": site["address"],
            "instruction": site["instruction"],
            "bytes": site["bytes"],
            "mem_access": site["mem_access"],
            "operand_map": site["operand_map"],
            "note": "Site predicted by the blind localiser from binary/contract/cases; "
            "the hidden ground truth is not shown. The patch redirects this "
            "instruction to the guard stub; the stub replays the instruction "
            "and must branch to reject_plan when the predicate is false.",
        },
        "operand_semantics": {
            "names": sorted(site["operand_map"].keys()),
            "meaning": "predicate-IR operand names are bound by the site operand_map; "
            "'destination' is the guarded value/register, 'index' is the "
            "index register when present, 'source'/'base' is the frame or "
            "base register.",
        },
        "parameters": bundle["repair_parameters"],
        "contract": {
            "allowed_edits": contract.get("allowed_edits"),
            "reject_message": message_hint,
            "stated_criteria": contract.get("stated_criteria"),
        },
        "valid_cases": bundle["valid_cases"],
        "invalid_cases": bundle["invalid_cases"],
    }
    header = "Author the Strategy Artifact for the localised site of this frozen case."
    user = header + "\n\n" + json.dumps(facts, ensure_ascii=False, indent=1)
    if memory_hints:
        user += (
            "\n\nExperience memory hints (from OTHER frozen training cases; hints "
            "only, the current contract/cases are authoritative):\n" + memory_hints
        )
    if previous_error:
        user += "\n\nYour previous attempt was rejected:\n" + previous_error[:1200]
    return user
