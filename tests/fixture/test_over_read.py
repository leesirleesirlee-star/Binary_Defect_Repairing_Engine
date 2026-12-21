"""Build-fact tests for the CWE-125 over-read fixture.

They prove the checked-in ELF is exactly what the checked-in listing produces,
that the contract binds to the binary bytes, that the handle body is the
mmap/mprotect/read/puts construction the class description claims, that the
reserved R-X range is untouched, that the human-authored guard template
compiles through the DSL, and that the committed hashes agree.

The fixture is never executed on this host; dynamic evidence belongs to the
guest under guest/.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures"
FIXTURE_ID = "over-read-01"
FIXTURE = FIXTURES / FIXTURE_ID
BUILDER_PATH = FIXTURES / "_builder" / "build.py"


def _load_builder():
    spec = importlib.util.spec_from_file_location("fixture_builder", BUILDER_PATH)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def builder():
    return _load_builder()


def _manifest() -> dict:
    return json.loads((FIXTURE / "fixture-manifest.json").read_text(encoding="utf-8"))


def _contract() -> dict:
    return json.loads((FIXTURE / "contract.json").read_text(encoding="utf-8"))


def _vaddr_bytes(data: bytes, vaddr: int, size: int) -> bytes:
    from io import BytesIO

    with BytesIO(data) as fh:
        elf = ELFFile(fh)
        for segment in elf.iter_segments():
            if segment["p_type"] != "PT_LOAD":
                continue
            start = int(segment["p_vaddr"])
            end = start + int(segment["p_filesz"])
            if start <= vaddr and vaddr + size <= end:
                offset = int(segment["p_offset"]) + (vaddr - start)
                return data[offset : offset + size]
    raise AssertionError(f"vaddr {vaddr:#x} is not file-backed")


def _handle_instructions(manifest: dict) -> list:
    binary = (FIXTURE / "vuln.elf").read_bytes()
    function = manifest["functions"]["handle"]
    start = int(function["address"], 16)
    body = _vaddr_bytes(binary, start, function["size"])
    return list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, start))


def test_builder_output_is_current_and_deterministic(builder) -> None:
    assert builder.build(FIXTURE, check_only=True) == _manifest()


def test_contract_binds_to_the_built_binary() -> None:
    manifest = _manifest()
    contract = _contract()
    binary = (FIXTURE / "vuln.elf").read_bytes()
    assert hashlib.sha256(binary).hexdigest() == manifest["binary"]["sha256"]
    assert contract["binary_sha256"] == manifest["binary"]["sha256"]
    assert contract["defect_class"] == manifest["defect_class"] == "buffer-over-read"
    assert contract["cwe"] == manifest["cwe"] == "CWE-125"
    assert contract["fixture_id"] == manifest["fixture_id"] == FIXTURE_ID
    assert contract["stated_criteria"]["invalid_stderr"] == manifest["repair"]["error_message"]


def test_reserved_range_is_zero_and_holds_no_function() -> None:
    manifest = _manifest()
    binary = (FIXTURE / "vuln.elf").read_bytes()
    start = int(manifest["reserved_range"]["start"], 16)
    end = int(manifest["reserved_range"]["end"], 16)
    assert end - start == manifest["reserved_range"]["size"]
    assert _vaddr_bytes(binary, start, end - start) == b"\x00" * (end - start)
    function = manifest["functions"]["handle"]
    assert int(function["address"], 16) + function["size"] <= start


def test_handle_body_is_mmap_mprotect_read_puts_without_stores() -> None:
    manifest = _manifest()
    instructions = _handle_instructions(manifest)
    mnemonics = [insn.mnemonic for insn in instructions]

    # Three syscalls: mmap(9), mprotect(10), read(0), in that order.
    assert mnemonics.count("syscall") == 3
    eax_writes: list[int] = []
    for index, insn in enumerate(instructions):
        if insn.mnemonic != "syscall":
            continue
        for previous in reversed(instructions[:index]):
            if previous.mnemonic == "mov" and previous.op_str.startswith("eax, "):
                eax_writes.append(int(previous.op_str.split(", ", 1)[1], 0))
                break
            if previous.mnemonic == "xor" and previous.op_str == "eax, eax":
                eax_writes.append(0)
                break
        else:  # pragma: no cover - the listing always sets eax
            pytest.fail("a syscall runs without setting eax")
    assert eax_writes == [9, 10, 0]

    # mmap: three RW anonymous pages, fd=-1, offset=0 (rax=9, rdi=0, rsi=0x3000,
    # rdx=3, r10=0x22, r8=-1, r9=0).
    rendered = {(insn.mnemonic, insn.op_str) for insn in instructions}
    assert ("mov", "esi, 0x3000") in rendered
    assert ("mov", "edx, 3") in rendered
    assert ("mov", "r10d, 0x22") in rendered
    assert ("mov", "r8, 0xffffffffffffffff") in rendered
    # mprotect: page three (base+0x2000) becomes PROT_NONE.
    assert ("lea", "rdi, [r12 + 0x2000]") in rendered
    assert ("mov", "esi, 0x1000") in rendered
    # read: 32 bytes into the buffer ending exactly at the second page boundary.
    assert ("lea", "rsi, [r12 + 0x1fe0]") in rendered
    assert ("mov", "edx, 0x20") in rendered

    calls = [insn for insn in instructions if insn.mnemonic == "call"]
    assert len(calls) == 1
    assert calls[0].op_str == manifest["symbols"]["puts@plt"]
    assert manifest["defect_site"]["target"] == "puts@plt"

    # No store: the only instruction that may name memory is lea (address math,
    # not a dereference); there is no memory-destination instruction at all.
    memory_users = {insn.mnemonic for insn in instructions if "[" in insn.op_str}
    assert memory_users == {"lea"}

    # Three pushes keep rsp 16-byte aligned at the call (SysV AMD64): at the
    # call instruction rsp must be congruent to 0 modulo 16.
    before_call = instructions[: instructions.index(calls[0])]
    assert [insn.mnemonic for insn in before_call if insn.mnemonic in ("push", "pop")] == [
        "push",
        "push",
        "push",
    ]


def test_defect_site_bytes_and_target_match_the_manifest() -> None:
    manifest = _manifest()
    binary = (FIXTURE / "vuln.elf").read_bytes()
    site = manifest["defect_site"]
    address = int(site["address"], 16)
    raw = bytes.fromhex(site["bytes"])
    assert _vaddr_bytes(binary, address, len(raw)) == raw
    assert raw[0] == 0xE8
    target = address + len(raw) + int.from_bytes(raw[1:5], "little", signed=True)
    assert hex(target) == site["target_vaddr"]
    assert site["target"] == "puts@plt"
    assert manifest["symbols"]["puts@plt"] == site["target_vaddr"]


def test_guard_template_compiles_through_the_dsl() -> None:
    from pipeline.repair.dsl import compile_guard

    manifest = _manifest()
    contract = _contract()
    template = json.loads((FIXTURE / "cases" / "template-guard.json").read_text(encoding="utf-8"))
    assert template["roles_used"] == ["destination"]
    assert template["roles"] == {"destination": "rdi"}
    assert "{capacity_bytes}" in template["guard_source"]

    message = contract["stated_criteria"]["invalid_stderr"].encode("utf-8")
    entry = int(manifest["reserved_range"]["start"], 16)
    stub = compile_guard(
        template["guard_source"],
        roles=template["roles"],
        parameters={
            key: value
            for key, value in manifest["parameters"].items()
            if isinstance(value, int) and not isinstance(value, bool)
        },
        entry_vaddr=entry,
        target_vaddr=int(manifest["symbols"]["puts@plt"], 16),
        message=message,
    )
    assert 0 < stub.code_size <= 256
    assert stub.data_size == len(message)
    assert stub.blob.endswith(message)
    assert stub.data_vaddr == entry + stub.code_size
    assert stub.total_size <= manifest["reserved_range"]["size"]


def test_corpus_matches_the_frozen_contract() -> None:
    manifest = _manifest()
    cases = json.loads((FIXTURE / "cases" / "cases.json").read_text(encoding="utf-8"))
    poc = (FIXTURE / "cases" / "poc.txt").read_text(encoding="utf-8")
    assert (
        manifest["cases"]["sha256"]
        == hashlib.sha256((FIXTURE / "cases" / "cases.json").read_bytes()).hexdigest()
    )
    assert (
        manifest["poc"]["sha256"]
        == hashlib.sha256((FIXTURE / "cases" / "poc.txt").read_bytes()).hexdigest()
    )
    assert poc == "A" * 32
    indexed = {case["id"]: case for case in cases["cases"]}
    assert indexed["invalid-32"]["stdin"] == poc
    assert indexed["invalid-32"]["expected_original"] == {"signal": "SIGSEGV"}
    assert (
        indexed["invalid-32"]["expected_candidate"]["stderr"]
        == (manifest["repair"]["error_message"])
    )
    for case in cases["cases"]:
        assert case["argv"] == [""]  # main only requires argc == 2
    # The template is demo input, never a manifest-declared build artifact.
    assert "template-guard" not in json.dumps(manifest)


def test_sha256sums_lists_the_committed_artifacts() -> None:
    sums = {}
    for line in (FIXTURE / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    assert set(sums) == {
        "vuln.elf",
        "cases/cases.json",
        "cases/poc.txt",
        "build/handle.s",
        "fixture-manifest.json",
    }
    for name, digest in sums.items():
        assert hashlib.sha256((FIXTURE / name).read_bytes()).hexdigest() == digest
