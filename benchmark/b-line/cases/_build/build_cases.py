#!/usr/bin/env python3
"""Build frozen B-line Juliet case records from guest evidence (deterministic)."""

# ruff: noqa: E501
# The long lines in this builder are frozen contract/criterion strings copied
# verbatim from benchmark/b-line/cases/*/contract.json; rewrapping them would
# change the frozen text, so the file-wide line-length rule is suppressed here
# (dict/list layout is still ruff-format clean).

from __future__ import annotations

import base64
import hashlib
import json
import shutil
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

BLINE = Path(__file__).resolve().parents[2]
CASES = BLINE / "cases"
BUILT_AT = "2026-12-13T00:00:00Z"
JV = "1.3"
JZIP = "ada9d7e1c323d283446df3f55bdee0d00bda1fed786785fe98764d58688f38eb"
JURL = "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip"
NL = chr(10)

CWE_CLASS = {
    "CWE-121": "stack-buffer-overflow",
    "CWE-122": "heap-buffer-overflow",
    "CWE-125": "buffer-over-read",
    "CWE-134": "uncontrolled-format-string",
    "CWE-416": "use-after-free",
    "CWE-476": "null-pointer-dereference",
}

PARAM_IDS = [
    "juliet-cwe121-CWE129_fgets-01",
    "juliet-cwe121-CWE129_fscanf-01",
    "juliet-cwe122-c_CWE129_fgets-01",
    "juliet-cwe122-c_CWE129_fscanf-01",
    "juliet-cwe125-CWE129_fgets-01",
    "juliet-cwe125-CWE129_fscanf-01",
    "juliet-cwe134-char_console_printf-01",
    "juliet-cwe134-char_console_fprintf-01",
    "juliet-cwe134-char_console_snprintf-01",
    "juliet-cwe134-char_console_vprintf-01",
    "juliet-cwe134-char_console_vfprintf-01",
    "juliet-cwe134-char_environment_printf-01",
    "juliet-cwe134-char_environment_fprintf-01",
    "juliet-cwe134-char_environment_snprintf-01",
    "juliet-cwe134-char_environment_vprintf-01",
    "juliet-cwe134-char_environment_vfprintf-01",
]

FORMAT_REG = {
    "printf": "rdi",
    "fprintf": "rsi",
    "snprintf": "rdx",
    "vprintf": "rdi",
    "vfprintf": "rsi",
    "vsnprintf": "rdx",
}
RISKY = (
    "memcpy",
    "memmove",
    "strcpy",
    "strncpy",
    "free",
    "printf",
    "fprintf",
    "snprintf",
    "vprintf",
    "vfprintf",
    "puts",
    "printLine",
    "printIntLine",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    return sha(Path(path).read_bytes())


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def dec64(text):
    return base64.b64decode(text or "")


def parse_objdump(text):
    instructions = []
    marks = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("/") and ":" in stripped:
            tail = stripped.rsplit(":", 1)[1].strip()
            try:
                marks.append(int(tail))
            except ValueError:
                pass
            continue
        tokens = stripped.split()
        if len(tokens) < 2 or not tokens[0].endswith(":"):
            continue
        addr = tokens[0][:-1]
        if not addr or not all(c in "0123456789abcdef" for c in addr):
            continue
        index = 1
        raw = []
        while (
            index < len(tokens)
            and len(tokens[index]) == 2
            and all(c in "0123456789abcdef" for c in tokens[index])
        ):
            raw.append(tokens[index])
            index += 1
        if index >= len(tokens):
            continue
        instructions.append(
            {
                "address": addr,
                "bytes": "".join(raw),
                "mnemonic": tokens[index],
                "operands": " ".join(tokens[index + 1 :]),
                "marks": list(marks),
            }
        )
        marks = []
    return instructions


def bad_disasm(static_case, fn):
    entry = static_case["disassembly"].get(fn + "_bad", {})
    if entry.get("missing"):
        return [], ""
    text = entry["objdump"]["stdout"]
    return parse_objdump(text), text


def find_call(instructions, candidates):
    for instruction in instructions:
        if instruction["mnemonic"] != "call":
            continue
        for name in candidates:
            if "<" + name in instruction["operands"]:
                return instruction, name
    return None, None


def line_instruction(instructions, line_number):
    for instruction in instructions:
        if line_number in instruction["marks"]:
            return instruction
    return None


def store_instruction(instructions, line_number):
    """Return the memory store marked with ``line_number`` (not the index load).

    A source line such as ``buffer[data] = 1`` is attributed by the compiler to
    several instructions: the index load, the sign extend and the store itself.
    ``line_instruction`` returns the first of them, which is the load, so a
    store-kind site must select the instruction whose destination is memory and
    whose source is the immediate (issue #211).  The last such mark is the
    actual store; falling back to ``None`` keeps the caller's "unresolved"
    path rather than recording a load as a store.
    """
    stores = [
        instruction
        for instruction in instructions
        if line_number in instruction["marks"]
        and instruction["mnemonic"].startswith("mov")
        and instruction["operands"].startswith("$")
        and "(" in instruction["operands"]
    ]
    return stores[-1] if stores else None


def source_lines(source_path, keyword):
    lines = Path(source_path).read_text(encoding="utf-8", errors="replace").splitlines()
    return [(number, line.strip()) for number, line in enumerate(lines, 1) if keyword in line]


def _elf_static(elf_path):
    """Static ELF facts used to resolve the call that the bad path really runs."""
    handle = open(str(elf_path), "rb")
    elf = ELFFile(handle)
    symtab = elf.get_section_by_name(".symtab")
    dynsym = elf.get_section_by_name(".dynsym")
    funcs = {}
    for sym in symtab.iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] and sym.name:
            funcs.setdefault(sym.name, (int(sym["st_value"]), int(sym["st_size"])))
    plt_names = []
    rela = elf.get_section_by_name(".rela.plt")
    if rela is not None:
        for rel in rela.iter_relocations():
            plt_names.append(dynsym.get_symbol(rel["r_info_sym"]).name.split("@")[0])
    plt_section = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
    return {
        "handle": handle,
        "elf": elf,
        "funcs": funcs,
        "plt_names": plt_names,
        "plt_start": int(plt_section["sh_addr"]) if plt_section is not None else None,
        "text": elf.get_section_by_name(".text"),
        "md": Cs(CS_ARCH_X86, CS_MODE_64),
    }


def _plt_target_name(tools, target):
    start = tools["plt_start"]
    if start is None or target < start or (target - start) % 16:
        return None
    # .plt.sec has no reserved entry: entry i sits at start + 16*i and
    # matches .rela.plt index i.
    index = (target - start) // 16
    if 0 <= index < len(tools["plt_names"]):
        return tools["plt_names"][index]
    return None


def _local_callee(tools, target):
    for name, (addr, size) in tools["funcs"].items():
        if name in ("_start", "main"):
            continue
        if addr <= target < addr + max(size, 1):
            return name
    return None


def _calls(tools, address, size):
    text = tools["text"]
    offset = address - int(text["sh_addr"])
    code = text.data()[offset:offset + size]
    calls = []
    for insn in tools["md"].disasm(code, address):
        if insn.mnemonic == "call" and insn.op_str.startswith("0x"):
            calls.append((insn.address, int(insn.op_str, 16)))
    return calls


def resolve_bad_format_call(elf_path, bad_symbol):
    """Resolve the printf-family call the bad path actually executes.

    The environment vprintf/vfprintf variants call a local badVaSink clone:
    the defect site is the PLT call inside that callee, never the first
    printf-family call of any other clone. Prefer that bad sink; fall back
    to a direct call in _bad for the inline sinks (console/environment
    printf/fprintf/snprintf).
    """
    tools = _elf_static(elf_path)
    try:
        if bad_symbol not in tools["funcs"]:
            return None
        bad_addr, bad_size = tools["funcs"][bad_symbol]
        direct = []
        sink_callee = None
        for _addr, target in _calls(tools, bad_addr, bad_size):
            name = _plt_target_name(tools, target)
            if name in FORMAT_REG:
                direct.append((_addr, name))
            local = _local_callee(tools, target)
            if local is not None and "sink" in local.lower() and "bad" in local.lower():
                sink_callee = local
        if sink_callee is not None and sink_callee in tools["funcs"]:
            addr, size = tools["funcs"][sink_callee]
            for call_addr, target in _calls(tools, addr, size):
                name = _plt_target_name(tools, target)
                if name in FORMAT_REG:
                    return {"address": call_addr, "target": name,
                            "callee": sink_callee, "direct": False}
        if direct:
            return {"address": direct[0][0], "target": direct[0][1],
                    "callee": bad_symbol, "direct": True}
        return None
    finally:
        tools["handle"].close()

def build_site(case, entry, static_case):
    fn = case["testcase_function"]
    instructions, _ = bad_disasm(static_case, fn)
    site = {
        "kind": "unresolved",
        "function": fn + "_bad",
        "confidence": "unresolved",
        "reason": None,
    }
    source_path = BLINE / "juliet" / entry["vendored_path"]
    if case["engine_cwe"] == "CWE-134":
        resolved = resolve_bad_format_call(BLINE / entry["binary_rel"], fn + "_bad")
        if resolved is not None:
            text_section = _elf_static(BLINE / entry["binary_rel"])
            try:
                offset = resolved["address"] - int(text_section["text"]["sh_addr"])
                raw = text_section["text"].data()[offset:offset + 5]
            finally:
                text_section["handle"].close()
            name = resolved["target"]
            site.update(
                {
                    "kind": "call",
                    "address": "0x" + format(resolved["address"], "x"),
                    "bytes": raw.hex(),
                    "target": name + "@plt",
                    "instruction": "call 0x" + format(resolved["address"], "x") + " <" + name + "@plt>",
                    "resolved_in": resolved["callee"],
                    "resolved_via": "direct" if resolved["direct"] else "bad-sink-callee",
                    "roles": {
                        "format_argument_register": FORMAT_REG[name],
                        "format_data_source": "stdin line 2 (console) or ADD env var (environment)",
                    },
                    "confidence": "auto-bad-path-clone",
                }
            )
            return site
        instruction, name = find_call(instructions, tuple(FORMAT_REG))
        if instruction is not None:
            site.update(
                {
                    "kind": "call",
                    "address": "0x" + instruction["address"],
                    "bytes": instruction["bytes"],
                    "target": name + "@plt",
                    "instruction": instruction["mnemonic"] + " " + instruction["operands"],
                    "roles": {
                        "format_argument_register": FORMAT_REG[name],
                        "format_data_source": "stdin line 2 (console) or ADD env var (environment)",
                    },
                    "confidence": "auto-call",
                }
            )
        else:
            site["reason"] = "no printf-family call found in _bad disassembly"
        return site
    keys = ["buffer[data] = 1", "printIntLine(buffer[data])"]
    store_kind = case["engine_cwe"] in ("CWE-121", "CWE-122")
    for key in keys:
        for number, _text in source_lines(source_path, key):
            instruction = store_instruction(instructions, number) if store_kind else None
            if instruction is None:
                instruction = line_instruction(instructions, number)
            if instruction is not None:
                site.update(
                    {
                        "kind": "store" if store_kind else "load",
                        "address": "0x" + instruction["address"],
                        "bytes": instruction["bytes"],
                        "instruction": instruction["mnemonic"] + " " + instruction["operands"],
                        "roles": {
                            "base": "buffer",
                            "index": "data",
                            "bound": 10,
                            "element": "int",
                            "array_bytes": 40,
                        },
                        "source_line": number,
                        "confidence": "auto-source-line",
                    }
                )
                return site
    site["reason"] = "could not map the indexed access source line to an instruction"
    return site


def build_unsupported_site(case, entry, static_case):
    site = build_site(case, entry, static_case)
    if site["kind"] != "unresolved":
        return site
    fn = case["testcase_function"]
    instructions, _ = bad_disasm(static_case, fn)
    instruction, name = find_call(instructions, RISKY)
    if instruction is not None:
        return {
            "kind": "call",
            "function": fn + "_bad",
            "address": "0x" + instruction["address"],
            "bytes": instruction["bytes"],
            "target": name,
            "confidence": "auto-call-analysis-only",
            "roles": {"inferred": "analysis-only; fixture is unsupported for the case model"},
        }
    source_path = BLINE / "juliet" / entry["vendored_path"]
    for number, text in source_lines(source_path, "FLAW"):
        instruction = line_instruction(instructions, number)
        if instruction is not None:
            return {
                "kind": "memory-access",
                "function": fn + "_bad",
                "address": "0x" + instruction["address"],
                "bytes": instruction["bytes"],
                "instruction": instruction["mnemonic"] + " " + instruction["operands"],
                "confidence": "manual-source-annotation-only",
                "evidence_line": text,
                "roles": {"inferred": "analysis-only; fixture is unsupported for the case model"},
            }
    return site


def contract_for(case, site):
    cwe = case["engine_cwe"]
    if cwe in ("CWE-121", "CWE-122", "CWE-125"):
        is_read = cwe == "CWE-125"
        criteria = {
            "parameters": {
                "capacity_elements": 10,
                "element_size": 4,
                "capacity_bytes": 40,
                "max_valid_index": 9,
                "input_channel": "stdin line 2 (line 1 is consumed by goodB2G)",
                "index_conversion": "atoi (fgets) / %d (fscanf)",
            },
            "valid_domain": "index values 0..9 supplied on stdin line 2",
            "valid_behavior": "return from bad() without any out-of-bounds access; exit 0 after printing the 10-element buffer (write cases) or the in-range element (read case)",
            "forbidden_behavior": "any read of buffer outside [0, 10)"
            if is_read
            else "any write of buffer outside [0, 10)",
            "invalid_response": "print ERROR: Array index is out-of-bounds on stdout and exit 0, the frozen goodB2G validation behaviour; no crash",
            "invalid_stderr": "",
        }
        primitives = ["dsl_site_guard"] if is_read else ["length_guard"]
    else:
        criteria = {
            "parameters": {
                "input_channel": "stdin line 2 (console) or ADD environment variable (environment)",
                "forbidden_bytes": "printf conversion directives produced by the input",
            },
            "valid_domain": "input bytes containing no print-format conversion directive",
            "valid_behavior": "print the input bytes literally, exit 0, no crash",
            "forbidden_behavior": "interpret any input byte as a printf conversion directive",
            "invalid_response": "print the input bytes literally (format literalized), exit 0, no crash",
            "invalid_stderr": "",
        }
        primitives = ["format_literalize"]
    return {
        "schema_version": 2,
        "fixture_id": case["case_id"],
        "defect_class": CWE_CLASS[cwe],
        "cwe": cwe,
        "target_function": case["testcase_function"] + "_bad",
        "stated_criteria": criteria,
        "allowed_edits": {
            "primitives": primitives,
            "redirect": "one 5-byte relative redirect at the frozen defect site (or an equivalent input-bound / literal-format guard)",
            "added_code": "at most 256 bytes in verified-unused RX space",
            "added_data": "at most 64 bytes in the same RX space, RIP-relative references only",
            "forbidden": [
                "new segment",
                "new dynamic import or PLT/GOT entry",
                "text relocation",
                "W+X permission",
                "change to the entry point",
                "change to the valid-path output",
            ],
        },
        "environment_assumptions": [
            "Linux x86-64, non-PIE ELF64 ET_EXEC, glibc",
            "guest runs with no network and no credentials",
            "argv=[] and stdin exactly as frozen in cases/cases.json",
            "environment variants: case-level env override as frozen in cases/cases.json (B-line extension; repo guest/run_cases.py does not read env)",
        ],
        "binary_sha256": case["binary_sha256"],
        "criteria_source": "human_frozen",
        "diagnostic_hypothesis": {
            "statement": "The _bad branch consumes input on stdin line 2 / env and uses it without a class guard, triggering the defect for out-of-domain input.",
            "status": "confirmed",
            "note": "Guest oracle calibration: the invalid case triggers the defect, the valid case does not.",
        },
    }


def candidate_prefix(unit):
    marker = "Calling bad()..."
    for calibration_case in unit["cases"]:
        if calibration_case["case"]["kind"] != "valid":
            continue
        text = dec64(calibration_case["run_a"]["stdout_b64"]).decode("utf-8", "replace")
        index = text.find(marker)
        if index >= 0:
            return text[: index + len(marker)] + NL
    return ""


def _valid_bad_sink_output(unit):
    """The bytes the bad sink emits on the frozen valid run, verbatim.

    The console sinks strip the fgets trailing newline and the snprintf
    sink prints through printLine (adding one); taking the observed valid
    bad-phase bytes keeps the frozen expectation on the real sink
    semantics instead of assuming a newline policy.
    """
    marker = "Calling bad()..."
    finished = "Finished bad()" + NL
    for calibration_case in unit["cases"]:
        if calibration_case["case"]["kind"] != "valid":
            continue
        text = dec64(calibration_case["run_a"]["stdout_b64"]).decode("utf-8", "replace")
        index = text.find(marker)
        if index < 0:
            continue
        rest = text[index + len(marker):]
        if rest.startswith(NL):
            rest = rest[len(NL):]
        if rest.endswith(finished):
            rest = rest[: -len(finished)]
        return rest
    return None


def _valid_case_spec(unit):
    for calibration_case in unit["cases"]:
        if calibration_case["case"]["kind"] == "valid":
            return calibration_case["case"]
    return None


def _invalid_data_text(spec):
    if spec.get("env"):
        return spec["env"].get("ADD", "")
    raw = dec64(spec.get("stdin_b64")).decode("utf-8")
    parts = raw.split(NL)
    data = parts[1] if len(parts) > 1 else ""
    return data.rstrip(chr(13))


def _benign_data_text(unit):
    valid = _valid_case_spec(unit)
    if valid is None:
        return None
    return _invalid_data_text(valid)


def expected_invalid_stdout(unit, spec, entry):
    prefix = candidate_prefix(unit)
    if entry["engine_cwe"] == "CWE-134":
        # Environment variants read the same ADD value in the good phase, so
        # the unchanged good-phase prefix also carries the invalid data.
        if spec.get("env"):
            benign_prefix = _benign_data_text(unit)
            data_prefix = _invalid_data_text(spec)
            if benign_prefix:
                prefix = prefix.replace(benign_prefix, data_prefix)
        sink_output = _valid_bad_sink_output(unit)
        benign = _benign_data_text(unit)
        data = _invalid_data_text(spec)
        if sink_output is not None and benign is not None and benign in sink_output:
            return prefix + sink_output.replace(benign, data, 1) + "Finished bad()" + NL
        return prefix + data + "Finished bad()" + NL
    return prefix + "ERROR: Array index is out-of-bounds" + NL + "Finished bad()" + NL


def write_supported(unit, entry, static_case):
    case_id = unit["unit_id"]
    case = {
        "case_id": case_id,
        "engine_cwe": entry["engine_cwe"],
        "juliet_cwe": entry["juliet_cwe"],
        "defect_class": entry["defect_class"],
        "testcase_function": entry["testcase_function"],
        "binary_sha256": unit["binary_sha256"],
    }
    directory = CASES / case_id
    for sub in ("cases", "site/target", "oracle"):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(BLINE / entry["binary_rel"], directory / "vuln.elf")
    site = build_site(case, entry, static_case)
    frozen = []
    for calibration_case in unit["cases"]:
        spec = calibration_case["case"]
        observed = calibration_case["run_a"]
        item = {
            "id": spec["id"],
            "kind": spec["kind"],
            "argv": spec.get("argv", []),
            "stdin": dec64(spec.get("stdin_b64")).decode("utf-8"),
        }
        if spec.get("env"):
            item["env"] = spec["env"]
        if spec["kind"] == "valid":
            expected = {
                "exit_code": observed["exit_code"],
                "stdout": dec64(observed["stdout_b64"]).decode("utf-8", "replace"),
                "stderr": dec64(observed["stderr_b64"]).decode("utf-8", "replace"),
            }
            item["expected_original"] = dict(expected)
            item["expected_candidate"] = dict(expected)
        else:
            item["expected_original"] = (
                {"signal": observed["signal"]}
                if observed["signal"]
                else {"crash_or_undefined": True}
            )
            item["expected_candidate"] = {
                "exit_code": 0,
                "stdout": expected_invalid_stdout(unit, spec, entry),
                "stderr": "",
            }
        frozen.append(item)
    cases_payload = {"schema_version": 1, "fixture_id": case_id, "cases": frozen}
    cases_bytes = (json.dumps(cases_payload, indent=2) + NL).encode("utf-8")
    (directory / "cases" / "cases.json").write_bytes(cases_bytes)
    cases_sha = sha(cases_bytes)
    contract = contract_for(case, site)
    (directory / "contract.json").write_text(json.dumps(contract, indent=2) + NL, encoding="utf-8")
    _, raw_text = bad_disasm(static_case, entry["testcase_function"])
    function_entry = static_case.get("function_table", {}).get(
        entry["testcase_function"] + "_bad", {}
    )
    manifest = {
        "schema_version": 2,
        "fixture_id": case_id,
        "defect_class": CWE_CLASS[entry["engine_cwe"]],
        "cwe": entry["engine_cwe"],
        "title": "Juliet 1.3 " + entry["testcase_function"] + " (targeted B-line re-selection)",
        "built_at": BUILT_AT,
        "provenance": {
            "kind": "external-corpus-juliet",
            "suite": "NIST Juliet Test Suite for C/C++",
            "version": JV,
            "zip_url": JURL,
            "zip_sha256": JZIP,
            "juliet_cwe": entry["juliet_cwe"],
            "juliet_source_rel": entry["source_rel"],
            "juliet_source_sha256": entry["sha256"],
            "parameterization": entry.get("parameterization", {}).get("channel"),
            "note": "Standalone INCLUDEMAIN build of the Juliet test case; not regenerated by fixtures/_builder.",
        },
        "binary": {
            "path": "vuln.elf",
            "sha256": case["binary_sha256"],
            "size": (BLINE / entry["binary_rel"]).stat().st_size,
        },
        "elf": {"class": "ELF64", "machine": "EM_X86_64", "type": "ET_EXEC", "little_endian": True},
        "functions": {
            entry["testcase_function"] + "_bad": {
                "address": "0x" + format(function_entry.get("value", 0), "x"),
                "size": function_entry.get("size", 0),
            }
        },
        "defect_site": site,
        "parameters": contract["stated_criteria"]["parameters"],
        "repair": {
            "primitives": contract["allowed_edits"]["primitives"],
            "source": "contract.allowed_edits.primitives",
            "note": "Not in fixtures/registry.json; the B-line runner must pass primitives explicitly.",
        },
        "reserved_range": {
            "available": False,
            "reason": "Juliet ELF has no frozen reserved RX tail; a candidate may only reuse verified-unused padding in existing RX space",
        },
        "cases": {"path": "cases/cases.json", "sha256": cases_sha},
        "poc": {"path": "cases/cases.json", "note": "invalid cases are the PoC inputs"},
        "observations": {
            "original": "guest_calibrated",
            "path": "oracle/original.observation.json",
            "calibration": "oracle/calibration.json",
            "note": "Produced by the oracle calibration in the Lima guest; host never executed the ELF.",
        },
        "reproducible": True,
    }
    (directory / "fixture-manifest.json").write_text(
        json.dumps(manifest, indent=2) + NL, encoding="utf-8"
    )
    excerpt = []
    if site.get("address"):
        needle = site["address"].lower().replace("0x", "")
        for line in raw_text.splitlines():
            if needle and needle in line:
                excerpt.append(line.rstrip())
                break
    site_payload = {
        "schema_version": 1,
        "fixture_id": case_id,
        "defect_site": site,
        "objdump_evidence": {
            "tool": "x86_64-linux-gnu-objdump -dSl",
            "where": "Lima guest",
            "excerpt": excerpt,
            "raw_disassembly_file": "site/_bad.disassembly.txt",
        },
    }
    (directory / "site" / "target" / "roles.json").write_text(
        json.dumps(site_payload, indent=2) + NL, encoding="utf-8"
    )
    (directory / "site" / "_bad.disassembly.txt").write_text(raw_text, encoding="utf-8")
    observations = {
        "schema_version": 1,
        "fixture_id": case_id,
        "binary": {"path": "vuln.elf", "sha256": case["binary_sha256"]},
        "environment": {
            "where": "Lima guest (limactl shell binaryrepair), x86_64 under qemu binfmt",
            "host_executed_elf": False,
        },
        "runs": [],
    }
    table = []
    for calibration_case in unit["cases"]:
        spec = calibration_case["case"]
        table.append(
            {
                "id": spec["id"],
                "kind": spec["kind"],
                "exit_code": calibration_case["run_a"]["exit_code"],
                "signal": calibration_case["run_a"]["signal"],
                "deterministic": calibration_case["deterministic"],
            }
        )
        observations["runs"].append(
            {
                "case": spec,
                "run_a": calibration_case["run_a"],
                "run_b": calibration_case["run_b"],
                "deterministic": calibration_case["deterministic"],
            }
        )
    (directory / "oracle" / "original.observation.json").write_text(
        json.dumps(observations, indent=2) + NL, encoding="utf-8"
    )
    calibration_payload = {
        "schema_version": 1,
        "fixture_id": case_id,
        "runs_per_case": 2,
        "all_deterministic": all(row["deterministic"] for row in table),
        "runs": observations["runs"],
    }
    (directory / "oracle" / "calibration.json").write_text(
        json.dumps(calibration_payload, indent=2) + NL, encoding="utf-8"
    )
    notes = [
        "# " + case_id,
        "",
        "Juliet 1.3 test case: " + entry["source_rel"],
        "",
        "- engine CWE: " + entry["engine_cwe"] + " (Juliet " + entry["juliet_cwe"] + ")",
        "- defect class: " + CWE_CLASS[entry["engine_cwe"]],
        "- binary sha256: " + case["binary_sha256"],
        "- parameterization: " + str(entry.get("parameterization", {}).get("channel")),
        "",
        "## Defect site",
        "",
        "- confidence: " + str(site.get("confidence")),
        "- kind: " + str(site.get("kind")),
        "- address: " + str(site.get("address")),
        "- bytes: " + str(site.get("bytes")),
        "- target: " + str(site.get("target")),
        "- instruction: " + str(site.get("instruction")),
        "- roles: " + json.dumps(site.get("roles")),
        "",
        "Raw guest objdump: site/_bad.disassembly.txt",
        "",
        "## Guest oracle (original binary, calibrated twice)",
        "",
        "| case | kind | exit | signal | deterministic |",
        "|------|------|------|--------|---------------|",
    ]
    for row in table:
        notes.append(
            "| "
            + row["id"]
            + " | "
            + row["kind"]
            + " | "
            + str(row["exit_code"])
            + " | "
            + str(row["signal"])
            + " | "
            + str(row["deterministic"])
            + " |"
        )
    notes.append("")
    (directory / "notes.md").write_text(NL.join(notes) + NL, encoding="utf-8")
    return case_id, entry, site


def write_unsupported(entry, static_case, old_case):
    case_id = entry["case_id"]
    directory = CASES / case_id
    (directory / "site" / "target").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(BLINE / entry["binary_rel"], directory / "vuln.elf")
    case = {
        "case_id": case_id,
        "engine_cwe": entry["engine_cwe"],
        "juliet_cwe": entry["juliet_cwe"],
        "defect_class": entry["defect_class"],
        "testcase_function": entry["testcase_function"],
        "binary_sha256": sha_file(BLINE / entry["binary_rel"]),
    }
    site = build_unsupported_site(case, entry, static_case)
    _, raw_text = bad_disasm(static_case, entry["testcase_function"])
    reason = (
        "Juliet 1.3 hardcoded variant: bad() uses compile-time constants and main() runs good() then bad() "
        "unconditionally. The binary has no argv/stdin/env channel that selects or suppresses the bad branch, "
        "so a CaseSetV1 valid case (an input that does not reach bad()) cannot be constructed honestly; "
        "the case set is not frozen."
    )
    evidence = {"host_executed_elf": False, "where": "Lima guest"}
    if old_case:
        evidence["runs"] = old_case["runs"]
        evidence["determinism"] = old_case["determinism"]
        evidence["parameterization"] = old_case["parameterization"]
    payload = {
        "schema_version": 1,
        "fixture_id": case_id,
        "status": "unsupported",
        "unsupported_reason": reason,
        "evidence": evidence,
        "defect_site_analysis": site,
        "objdump_evidence": {
            "tool": "x86_64-linux-gnu-objdump -dSl",
            "where": "Lima guest",
            "raw_disassembly_file": "site/_bad.disassembly.txt",
        },
    }
    (directory / "unsupported.json").write_text(
        json.dumps(payload, indent=2) + NL, encoding="utf-8"
    )
    (directory / "site" / "target" / "roles.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "fixture_id": case_id,
                "defect_site": site,
                "status": "analysis-only (fixture unsupported for the case model)",
            },
            indent=2,
        )
        + NL,
        encoding="utf-8",
    )
    (directory / "site" / "_bad.disassembly.txt").write_text(raw_text, encoding="utf-8")
    notes = [
        "# " + case_id + " (UNSUPPORTED)",
        "",
        "Juliet 1.3 test case: " + entry["source_rel"],
        "",
        "**Status: unsupported.** " + reason,
        "",
        "## Defect site (analysis only)",
        "",
        "- confidence: " + str(site.get("confidence")),
        "- kind: " + str(site.get("kind")),
        "- address: " + str(site.get("address")),
        "- bytes: " + str(site.get("bytes")),
        "- target: " + str(site.get("target")),
        "- instruction: " + str(site.get("instruction")),
        "",
        "## Guest probe evidence",
        "",
        "- determinism of two empty runs: " + json.dumps((old_case or {}).get("determinism")),
        "- argv/stdin invariance probe: " + json.dumps((old_case or {}).get("parameterization")),
        "",
    ]
    (directory / "notes.md").write_text(NL.join(notes) + NL, encoding="utf-8")
    return case_id, entry, site


def main():
    calibration = load("/tmp/calibration.json")
    static = load("/tmp/static_v3.json")
    old_oracle = load("/tmp/oracle.json")
    selection = load(BLINE / "juliet" / "selection.json")
    by_id = {case["case_id"]: case for case in selection["cases"]}
    static_by_id = {case["case_id"]: case for case in static["cases"]}
    old_by_id = {case["case_id"]: case for case in old_oracle["cases"]}
    CASES.mkdir(exist_ok=True)
    records = []
    for unit in calibration["units"]:
        case_id = unit["unit_id"]
        if case_id not in PARAM_IDS:
            continue
        case_id, entry, site = write_supported(unit, by_id[case_id], static_by_id[case_id])
        records.append(
            {
                "case_id": case_id,
                "status": "supported",
                "engine_cwe": entry["engine_cwe"],
                "juliet_cwe": entry["juliet_cwe"],
                "defect_class": entry["defect_class"],
                "parameterization": entry.get("parameterization", {}).get("channel"),
                "juliet_source_rel": entry["source_rel"],
                "vuln_elf_sha256": sha_file(CASES / case_id / "vuln.elf"),
                "contract_sha256": sha_file(CASES / case_id / "contract.json"),
                "cases_sha256": sha_file(CASES / case_id / "cases" / "cases.json"),
                "fixture_manifest_sha256": sha_file(CASES / case_id / "fixture-manifest.json"),
                "defect_site_kind": site.get("kind"),
                "defect_site_address": site.get("address"),
                "defect_site_confidence": site.get("confidence"),
            }
        )
    for case_id, entry in sorted(by_id.items()):
        if case_id in PARAM_IDS:
            continue
        case_id, entry, site = write_unsupported(
            entry, static_by_id[case_id], old_by_id.get(case_id)
        )
        records.append(
            {
                "case_id": case_id,
                "status": "unsupported",
                "engine_cwe": entry["engine_cwe"],
                "juliet_cwe": entry["juliet_cwe"],
                "defect_class": entry["defect_class"],
                "parameterization": None,
                "juliet_source_rel": entry["source_rel"],
                "vuln_elf_sha256": sha_file(CASES / case_id / "vuln.elf"),
                "unsupported_reason": "hardcoded Juliet variant: no argv/stdin/env channel selects the bad branch",
                "defect_site_kind": site.get("kind"),
                "defect_site_address": site.get("address"),
                "defect_site_confidence": site.get("confidence"),
            }
        )
    supported = [record for record in records if record["status"] == "supported"]
    unsupported = [record for record in records if record["status"] == "unsupported"]
    manifest = {
        "schema_version": 1,
        "corpus": "b-line-juliet",
        "built_at": BUILT_AT,
        "generated_by": "benchmark/b-line/cases/_build/build_cases.py",
        "note": "Frozen B-line Juliet case records; supported cases are guest-calibrated with argv/stdin/env parameterization.",
        "counts": {
            "total": len(records),
            "supported": len(supported),
            "unsupported": len(unsupported),
        },
        "parameterization_counts": {
            "stdin": sum(1 for record in supported if record["parameterization"] == "stdin"),
            "env": sum(1 for record in supported if record["parameterization"] == "env"),
        },
        "records": records,
    }
    (CASES / "manifest.json").write_text(json.dumps(manifest, indent=2) + NL, encoding="utf-8")
    readme = [
        "# B-line Juliet cases (frozen)",
        "",
        "Built deterministically by _build/build_cases.py from guest evidence",
        "(Lima guest only; the host never executes an ELF).",
        "",
        "- supported records: "
        + str(len(supported))
        + " (stdin: "
        + str(manifest["parameterization_counts"]["stdin"])
        + ", env: "
        + str(manifest["parameterization_counts"]["env"])
        + ")",
        "- unsupported records (hardcoded variants, structural reason): " + str(len(unsupported)),
        "",
        "Per record: vuln.elf, contract.json, cases/cases.json, fixture-manifest.json,",
        "site/target/roles.json, site/_bad.disassembly.txt, oracle/original.observation.json,",
        "oracle/calibration.json, notes.md. Unsupported records carry unsupported.json",
        "instead of contract.json/cases.",
        "",
        "cases/cases.json follows CaseSetV1 plus one B-line extension: an optional per-case",
        "env object (Lead-approved; repo guest/run_cases.py does not read it, the B-line",
        "driver must apply env overrides in the guest).",
        "",
        "Hashes of every file are recorded in manifest.json; calibration runs each case",
        "twice and requires identical exit/signal/stdout/stderr.",
    ]
    (CASES / "README.md").write_text(NL.join(readme) + NL, encoding="utf-8")
    print("supported:", len(supported), "unsupported:", len(unsupported))
    print("parameterization:", manifest["parameterization_counts"])
    for record in records:
        print(
            " ",
            record["status"],
            record["case_id"],
            record["defect_site_kind"],
            record["defect_site_confidence"],
        )


if __name__ == "__main__":
    main()
