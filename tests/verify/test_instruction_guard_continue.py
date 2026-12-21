"""V4 continue-shape re-derivation for the non-call instruction guard (#223).

The site instruction is replayed, the guard either returns to site+patch_size
(valid) or branches there without writing a message (continue). V4 re-derives
the cave/redirect shape from the candidate bytes; terminate certificates keep
their frozen matcher.
"""

from __future__ import annotations

import json
import struct

from pipeline.verify.canonical import sha256_hex
from pipeline.verify.multiclass import verify_candidate
from tests.verify.test_instruction_guard_matcher import (
    CAVE,
    MESSAGE,
    NOW,
    SITE,
    SITE_BYTES,
    _build_case,
    _status,
)


def _continue_manifest_and_candidate(base: tuple) -> tuple[dict, bytes, dict]:
    image, _candidate, manifest, contract, fixture, cases = base
    site_offset = 0x1000 + (SITE - 0x401000)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    skip_target = SITE + 5
    replay = SITE_BYTES
    test = b"\x48\x85\xc9"
    jnz_offset = len(replay) + len(test)
    reject_offset = jnz_offset + 6
    valid_offset = reject_offset + 5
    jnz = b"\x0f\x85" + struct.pack("<i", (CAVE + valid_offset) - (CAVE + jnz_offset + 6))
    reject = b"\xe9" + struct.pack("<i", skip_target - (CAVE + reject_offset + 5))
    valid = b"\xe9" + struct.pack("<i", skip_target - (CAVE + valid_offset + 5))
    blob = replay + test + jnz + reject + valid
    redirect = b"\xe9" + struct.pack("<i", CAVE - (SITE + 5))
    candidate = bytearray(image)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    manifest = json.loads(json.dumps(manifest))
    manifest["candidate_sha256"] = sha256_hex(candidate_bytes)
    for edit in manifest["edits"]:
        if edit["name"] == "stub_code":
            edit["length"] = len(blob)
            edit["postimage"] = blob.hex()
    manifest["guard"]["message"] = ""
    manifest["certificate"] = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard",
        "checks": [
            {
                "id": "reject_branches_over_site",
                "passed": True,
                "evidence": blob.hex(),
            }
        ],
        "all_passed": True,
    }
    return (
        manifest,
        candidate_bytes,
        {
            "contract": contract,
            "cases": cases,
            "cases_bytes": (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode(),
            "fixture_manifest": fixture,
            "original_bytes": image,
            "now": NOW,
        },
    )


def test_continue_instruction_guard_v4_re_derives_from_candidate_bytes(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _continue_manifest_and_candidate(base)
    verdict = verify_candidate(
        manifest=manifest,
        candidate_bytes=candidate,
        **extra,
    )
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_retargeted_instruction_reject_e9_is_v4_fail_and_rejected(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _continue_manifest_and_candidate(base)
    tampered = bytearray(candidate)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    # The reject E9 starts at replay+test+jnz = 14; patch its rel32 target.
    tampered[cave_offset + 15 : cave_offset + 19] = (0).to_bytes(4, "little", signed=True)
    tampered_bytes = bytes(tampered)
    manifest["candidate_sha256"] = sha256_hex(tampered_bytes)
    verdict = verify_candidate(
        manifest=manifest,
        candidate_bytes=tampered_bytes,
        **extra,
    )
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def _stdout_manifest_and_candidate(base: tuple) -> tuple[dict, bytes, dict]:
    image, _candidate, manifest, contract, fixture, cases = base
    site_offset = 0x1000 + (SITE - 0x401000)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    skip_target = SITE + 5
    replay = SITE_BYTES
    test = b"\x48\x85\xc9"
    jnz_offset = len(replay) + len(test)
    write = bytes.fromhex("bf01000000") + bytes.fromhex("b801000000") + bytes.fromhex("0f05")
    reject_offset = jnz_offset + 6 + len(write)
    valid_offset = reject_offset + 5
    jnz = b"\x0f\x85" + struct.pack("<i", (CAVE + valid_offset) - (CAVE + jnz_offset + 6))
    reject = b"\xe9" + struct.pack("<i", skip_target - (CAVE + reject_offset + 5))
    valid = b"\xe9" + struct.pack("<i", skip_target - (CAVE + valid_offset + 5))
    message = MESSAGE
    code = replay + test + jnz + write + reject + valid
    blob = code + message
    redirect = b"\xe9" + struct.pack("<i", CAVE - (SITE + 5))
    candidate = bytearray(image)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    manifest = json.loads(json.dumps(manifest))
    manifest["candidate_sha256"] = sha256_hex(candidate_bytes)
    for edit in manifest["edits"]:
        if edit["name"] == "stub_code":
            edit["length"] = len(blob)
            edit["postimage"] = blob.hex()
    manifest["guard"]["message"] = message.decode("utf-8")
    manifest["certificate"] = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard",
        "checks": [
            {
                "id": "reject_writes_message_to_stdout",
                "passed": True,
                "evidence": blob.hex(),
            },
            {
                "id": "reject_branches_over_site",
                "passed": True,
                "evidence": reject.hex(),
            },
        ],
        "all_passed": True,
    }
    return (
        manifest,
        candidate_bytes,
        {
            "contract": contract,
            "cases": cases,
            "cases_bytes": (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode(),
            "fixture_manifest": fixture,
            "original_bytes": image,
            "now": NOW,
        },
    )


def test_continue_stdout_instruction_guard_v4_passes(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _stdout_manifest_and_candidate(base)
    verdict = verify_candidate(manifest=manifest, candidate_bytes=candidate, **extra)
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_continue_stdout_instruction_fd2_is_v4_fail_and_rejected(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _stdout_manifest_and_candidate(base)
    tampered = bytearray(candidate)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    # mov edi,1 starts after replay+test+jnz = 14; immediate at +15.
    tampered[cave_offset + 15] = 2
    tampered_bytes = bytes(tampered)
    manifest["candidate_sha256"] = sha256_hex(tampered_bytes)
    verdict = verify_candidate(manifest=manifest, candidate_bytes=tampered_bytes, **extra)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"


def test_continue_stdout_instruction_tampered_message_is_v4_fail(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _stdout_manifest_and_candidate(base)
    tampered = bytearray(candidate)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    code_bytes = 5 + 3 + 6 + len(bytes.fromhex("bf01000000b8010000000f05")) + 5 + 5
    tampered[cave_offset + code_bytes] ^= 0x20
    tampered_bytes = bytes(tampered)
    manifest["candidate_sha256"] = sha256_hex(tampered_bytes)
    verdict = verify_candidate(manifest=manifest, candidate_bytes=tampered_bytes, **extra)
    assert _status(verdict, "V4-static-certificate") == "fail"


def _error_manifest_and_candidate(base: tuple) -> tuple[dict, bytes, dict]:
    image, _candidate, manifest, contract, fixture, cases = base
    site_offset = 0x1000 + (SITE - 0x401000)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    return_target = SITE + 5
    error_block = 0x401060
    replay = SITE_BYTES
    test = b"\x48\x85\xc9"
    jnz_offset = len(replay) + len(test)
    jnz = b"\x0f\x85" + struct.pack("<i", 0)
    reject_offset = jnz_offset + 6
    valid_offset = reject_offset + 5
    jnz = b"\x0f\x85" + struct.pack("<i", (CAVE + valid_offset) - (CAVE + jnz_offset + 6))
    reject = b"\xe9" + struct.pack("<i", error_block - (CAVE + reject_offset + 5))
    valid = b"\xe9" + struct.pack("<i", return_target - (CAVE + valid_offset + 5))
    code = replay + test + jnz + reject + valid
    blob = code
    redirect = b"\xe9" + struct.pack("<i", CAVE - (SITE + 5))
    candidate = bytearray(image)
    candidate[site_offset : site_offset + 5] = redirect
    candidate[cave_offset : cave_offset + len(blob)] = blob
    candidate_bytes = bytes(candidate)
    manifest = json.loads(json.dumps(manifest))
    manifest["candidate_sha256"] = sha256_hex(candidate_bytes)
    for edit in manifest["edits"]:
        if edit["name"] == "stub_code":
            edit["length"] = len(blob)
            edit["postimage"] = blob.hex()
    manifest["guard"]["message"] = ""
    manifest["certificate"] = {
        "schema_version": 1,
        "kind": "dsl-instruction-guard",
        "checks": [
            {
                "id": "reject_branches_to_error_block",
                "passed": True,
                "evidence": hex(error_block),
            },
            {
                "id": "no_message_no_syscall",
                "passed": True,
                "evidence": blob.hex(),
            },
        ],
        "all_passed": True,
    }
    return (
        manifest,
        candidate_bytes,
        {
            "contract": contract,
            "cases": cases,
            "cases_bytes": (json.dumps(cases, indent=2, sort_keys=True) + "\n").encode(),
            "fixture_manifest": fixture,
            "original_bytes": image,
            "now": NOW,
        },
    )


def test_error_branch_instruction_guard_v4_passes(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _error_manifest_and_candidate(base)
    verdict = verify_candidate(manifest=manifest, candidate_bytes=candidate, **extra)
    assert _status(verdict, "V4-static-certificate") == "pass"


def test_error_branch_instruction_tampered_e9_fails_v4(tmp_path) -> None:
    base = _build_case(tmp_path)
    manifest, candidate, extra = _error_manifest_and_candidate(base)
    tampered = bytearray(candidate)
    cave_offset = 0x1000 + (CAVE - 0x401000)
    # reject E9 starts at replay+test+jnz = 14; retarget rel32 at +15..19.
    tampered[cave_offset + 15 : cave_offset + 19] = (0).to_bytes(4, "little", signed=True)
    tampered_bytes = bytes(tampered)
    manifest["candidate_sha256"] = sha256_hex(tampered_bytes)
    verdict = verify_candidate(manifest=manifest, candidate_bytes=tampered_bytes, **extra)
    assert _status(verdict, "V4-static-certificate") == "fail"
    assert verdict["verdict"] == "rejected"
