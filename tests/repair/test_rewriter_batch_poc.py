"""Tests for P1-3 batch E9 trampoline rewrite follow-up."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from pipeline.repair.elf64 import ELF64, PF_X
from pipeline.repair.rewriter_backend_poc import RewriterBackendError
from pipeline.repair.rewriter_batch_poc import (
    BATCH_SCHEMA_VERSION,
    rewrite_call_sites_with_trampolines,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "stack-overflow-01" / "vuln.elf"


def _two_call_sites() -> tuple[int, bytes, int, bytes]:
    data = FIXTURE.read_bytes()
    elf = ELF64(data)
    found: list[tuple[int, bytes]] = []
    for segment in elf.pt_load_segments():
        if not (segment.p_flags & PF_X):
            continue
        begin = segment.p_offset
        end = begin + segment.p_filesz
        for offset in range(begin, end - 5):
            if data[offset] == 0xE8:
                vaddr = segment.p_vaddr + (offset - segment.p_offset)
                found.append((vaddr, data[offset : offset + 5]))
                if len(found) >= 2:
                    break
        if len(found) >= 2:
            break
    assert len(found) == 2
    return found[0][0], found[0][1], found[1][0], found[1][1]


def test_batch_rewrite_redirects_two_sites_deterministically() -> None:
    data = FIXTURE.read_bytes()
    first, first_bytes, second, second_bytes = _two_call_sites()
    result = rewrite_call_sites_with_trampolines(
        data,
        [
            {"site_vaddr": first, "expected_site_bytes": first_bytes},
            {"site_vaddr": second, "expected_site_bytes": second_bytes},
        ],
    )
    candidate = result["candidate_bytes"]
    record = result["record"]
    assert record["schema_version"] == BATCH_SCHEMA_VERSION
    assert record["backend_id"] == "rewriter-backend-poc@1"
    assert record["source"] == {
        "kind": "elf_bytes",
        "sha256": hashlib.sha256(data).hexdigest(),
        "byte_length": len(data),
    }
    assert record["candidate"] == {
        "sha256": hashlib.sha256(candidate).hexdigest(),
        "byte_length": len(candidate),
    }
    assert len(record["sites"]) == 2
    assert len(record["trampolines"]) == 2
    assert len(record["injected_segments"]) == 2
    assert len(record["steps"]) == 2
    assert len(record["edits"]) == 4
    assert record["invariants"] and all(
        record["invariants"][key]
        for key in (
            "elf_parses",
            "entry_unchanged",
            "no_wx_segment",
            "all_sites_redirected",
            "all_trampolines_ok",
            "original_calls_preserved",
        )
    )
    assert record["invariants"]["candidate_executed"] is False
    assert record["invariants"]["verified"] is False
    assert record["limitations"]
    assert record["steps"][0]["source_sha256"] == record["source"]["sha256"]
    assert record["steps"][-1]["candidate_sha256"] == record["candidate"]["sha256"]
    for index, site in enumerate(record["sites"]):
        redirect = bytes.fromhex(site["redirect_bytes"])
        assert redirect[0] == 0xE9
        target = int(site["vaddr"], 16) + 5 + int.from_bytes(redirect[1:], "little", signed=True)
        trampoline = record["trampolines"][index]
        assert target == int(trampoline["vaddr"], 16)
        original_bytes = first_bytes if index == 0 else second_bytes
        original_vaddr = first if index == 0 else second
        original_target = (
            original_vaddr + 5 + int.from_bytes(original_bytes[1:], "little", signed=True)
        )
        assert trampoline["original_site_bytes"] == original_bytes.hex()
        displaced_call = bytes.fromhex(trampoline["displaced_call_bytes"])
        assert displaced_call[0] == 0xE8
        assert trampoline["displaced_call_target"] == hex(original_target)
        assert (
            int(trampoline["vaddr"], 16)
            + 5
            + int.from_bytes(displaced_call[1:], "little", signed=True)
        ) == original_target
        offset = int(trampoline["file_offset"])
        assert candidate[offset : offset + 10] == bytes.fromhex(trampoline["bytes"])
        assert candidate[int(site["file_offset"]) : int(site["file_offset"]) + 5] == redirect
    parsed = ELF64(candidate)
    assert parsed.e_entry == ELF64(data).e_entry
    dumped = json.dumps(record)
    assert "fixtures/" not in dumped
    assert "stack-overflow-01" not in dumped
    again = rewrite_call_sites_with_trampolines(
        data,
        [
            {"site_vaddr": first, "expected_site_bytes": first_bytes},
            {"site_vaddr": second, "expected_site_bytes": second_bytes},
        ],
    )
    assert again["candidate_bytes"] == candidate
    assert again["record"] == record


def test_batch_rewrite_refusals_fail_closed() -> None:
    data = FIXTURE.read_bytes()
    first, first_bytes, second, second_bytes = _two_call_sites()

    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(data, [])
    assert err.value.code == "invalid_sites"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(data, [{"site_vaddr": first}] * 9)
    assert err.value.code == "too_many_sites"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(data, [{"site_vaddr": first}, {"site_vaddr": first}])
    assert err.value.code == "duplicate_site"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(data, [{"site_vaddr": first, "extra": 1}])
    assert err.value.code == "invalid_sites"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(data, [{"site_vaddr": "0x401194"}])
    assert err.value.code == "invalid_sites"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(
            data,
            [
                {"site_vaddr": first, "expected_site_bytes": b"\x90" * 5},
                {"site_vaddr": second, "expected_site_bytes": second_bytes},
            ],
        )
    assert err.value.code == "site_bytes_mismatch"
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(
            data,
            [
                {"site_vaddr": first, "expected_site_bytes": first_bytes},
                {"site_vaddr": first + 1},
            ],
        )
    assert err.value.code in {"site_not_call_rel32", "site_not_mapped"}
    with pytest.raises(RewriterBackendError) as err:
        rewrite_call_sites_with_trampolines(b"BAD!" + data[4:], [{"site_vaddr": first}])
    assert err.value.code == "invalid_elf"
