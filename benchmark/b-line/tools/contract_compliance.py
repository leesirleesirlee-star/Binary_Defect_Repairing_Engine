"""S1.1 contract-compliance + independent rebuild checks for repair candidates.

Given a frozen case (vuln.elf, fixture-manifest.json, contract.json), one
candidate binary and its manifest (the audited instruction-guard manifest or
the open-strategy manifest), this module independently re-derives every fact:

  original binary SHA256 -> contract SHA256 -> fixture SHA256 -> artifact SHA256
  -> displaced instruction bytes -> declared edits -> ELF segment delta
  -> reconstructed candidate SHA256 -> (guest + oracle verdict lives elsewhere)

Nothing is taken on trust from the manifest: edits are replayed onto the
original image, the injected program header entry is derived from the declared
injected/ original views, the appended range hash is recomputed, the injection
policy of the frozen contract is enforced, and the candidate must be
byte-identical to the reconstruction. The module never executes the target and
never writes a verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.repair.elf64 import (  # noqa: E402
    ELF64,
    PF_R,
    PF_W,
    PF_X,
    PROGRAM_HEADER_SIZE,
    PT_LOAD,
)
from pipeline.repair.stubs import CODE_LIMIT, DATA_LIMIT  # noqa: E402

CONTRACT_SCHEMA_PATH = ROOT / "schemas/ContractV2.schema.json"
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
PT_NOTE = 4


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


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
    return ("R" if flags & PF_R else "") + ("W" if flags & PF_W else "") + (
        "X" if flags & PF_X else ""
    )


def _check(checks: list[dict[str, Any]], check_id: str, passed: bool, evidence: Any = "") -> bool:
    checks.append({"id": check_id, "passed": bool(passed), "evidence": evidence})
    return bool(passed)


def check_contract(contract: dict[str, Any]) -> None:
    schema = json.loads(CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(
        jsonschema.Draft202012Validator(schema).iter_errors(contract),
        key=lambda e: list(e.path),
    )
    if errors:
        first = errors[0]
        where = ".".join(str(p) for p in first.path) or "<root>"
        raise ValueError(f"contract schema violation at {where}: {first.message}")


def _reconstruct(
    original: bytes, manifest: dict[str, Any], candidate_len: int
) -> tuple[bytes, dict[str, Any]]:
    """Replay declared edits + injection delta onto the original image."""
    injection = manifest.get("injection")
    original_elf = ELF64(original)
    candidate = bytearray(original) + b"\x00" * max(0, candidate_len - len(original))
    detail: dict[str, Any] = {}
    if injection:
        phdr_index = int(injection["phdr_index"])
        entry_offset = original_elf.e_phoff + phdr_index * PROGRAM_HEADER_SIZE
        original_entry = original[entry_offset : entry_offset + PROGRAM_HEADER_SIZE]
        (orig_type, orig_flags, orig_off, orig_vaddr, orig_paddr, orig_filesz,
         orig_memsz, orig_align) = PROGRAM_HEADER.unpack(original_entry)
        detail["original_entry"] = {
            "p_type": orig_type,
            "p_flags": _flags_text(orig_flags),
            "p_offset": hex(orig_off),
            "p_vaddr": hex(orig_vaddr),
            "p_filesz": orig_filesz,
            "p_memsz": orig_memsz,
        }
        injected = injection["injected"]
        new_flags = _flags_bits(str(injected.get("p_flags", "")))
        new_entry = PROGRAM_HEADER.pack(
            PT_LOAD,
            new_flags,
            int(str(injected["p_offset"]), 16),
            int(str(injected["p_vaddr"]), 16),
            int(str(injected["p_vaddr"]), 16),
            int(injected["p_filesz"]),
            int(injected["p_memsz"]),
            0x1000,
        )
        detail["expected_entry"] = new_entry.hex()
        candidate[entry_offset : entry_offset + PROGRAM_HEADER_SIZE] = new_entry
        detail["phdr_index"] = phdr_index
        detail["entry_offset"] = entry_offset
    for edit in manifest.get("edits") or []:
        offset = int(edit["offset"])
        length = int(edit["length"])
        post = bytes.fromhex(str(edit["postimage"]))
        pre = bytes.fromhex(str(edit["preimage"]))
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
    case_dir = Path(case_dir)
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    original = (case_dir / "vuln.elf").read_bytes()
    candidate = Path(candidate_path).read_bytes()
    fixture_bytes = (case_dir / "fixture-manifest.json").read_bytes()
    fixture = json.loads(fixture_bytes)
    contract_bytes = (case_dir / "contract.json").read_bytes()
    contract = json.loads(contract_bytes)
    checks: list[dict[str, Any]] = []
    try:
        check_contract(contract)
        _check(checks, "contract_satisfies_schema", True, _sha256(contract_bytes)[:16])
    except Exception as exc:  # noqa: BLE001 - fail closed, report reason
        _check(checks, "contract_satisfies_schema", False, str(exc)[:200])

    original_sha = _sha256(original)
    candidate_sha = _sha256(candidate)
    _check(checks, "original_binary_sha256_matches_fixture",
           original_sha == (fixture.get("binary") or {}).get("sha256"),
           original_sha[:16])
    _check(checks, "candidate_sha256_matches_manifest",
           candidate_sha == manifest.get("candidate_sha256"), candidate_sha[:16])
    _check(checks, "manifest_original_sha256_matches_binary",
           manifest.get("original_sha256") in (None, original_sha), original_sha[:16])
    is_strategy_manifest = manifest.get("kind") == "strategy-apply-record"
    contract_binary = contract.get("binary_sha256")
    _check(checks, "original_binary_sha256_matches_contract",
           isinstance(contract_binary, str) and original_sha == contract_binary,
           contract_binary or "missing")
    actual_contract_sha = _sha256(contract_bytes)
    actual_fixture_sha = _sha256(fixture_bytes)
    _check(checks, "manifest_contract_sha256_matches_file",
           (manifest.get("contract_sha256") == actual_contract_sha)
           or (not is_strategy_manifest and "contract_sha256" not in manifest),
           actual_contract_sha[:16])
    _check(checks, "manifest_fixture_sha256_matches_file",
           (manifest.get("fixture_manifest_sha256") == actual_fixture_sha)
           or (not is_strategy_manifest and "fixture_manifest_sha256" not in manifest),
           actual_fixture_sha[:16])

    if site_override is not None:
        # S2 blind track: the site is the localiser prediction, verified against
        # the binary bytes; the frozen fixture defect_site is NOT consulted here.
        site_vaddr = int(str(site_override["address"]), 16)
        instruction = bytes.fromhex(str(site_override["bytes"]))
        original_site = ELF64(original).read_vaddr(site_vaddr, len(instruction))
        manifest_instruction_hex = (manifest.get("site_instruction")
                                    or manifest.get("instruction_hex"))
        _check(checks, "localised_site_matches_binary_and_manifest",
               original_site == instruction
               and str(manifest.get("site_vaddr", "")).lower() == hex(site_vaddr)
               and str(manifest_instruction_hex or "").lower() == instruction.hex(),
               instruction.hex())
    else:
        site = fixture.get("defect_site") or {}
        site_vaddr = int(str(site.get("address")), 16)
        instruction = bytes.fromhex(str(site.get("bytes")))
        manifest_instruction_hex = (manifest.get("instruction_hex")
                                    or manifest.get("site_instruction"))
        original_site = ELF64(original).read_vaddr(site_vaddr, len(instruction))
        _check(checks, "full_displaced_instruction_matches_fixture",
               original_site == instruction
               and str(manifest_instruction_hex or "").lower() == instruction.hex(),
               instruction.hex())

    reconstructed = None
    reconstruct_detail: dict[str, Any] = {}
    try:
        reconstructed, reconstruct_detail = _reconstruct(original, manifest, len(candidate))
        _check(checks, "declared_edits_replay_without_error", True)
    except Exception as exc:  # noqa: BLE001
        _check(checks, "declared_edits_replay_without_error", False, str(exc)[:200])
    if reconstructed is not None:
        _check(checks, "candidate_reconstructed_from_original_and_manifest",
               reconstructed == candidate,
               _sha256(reconstructed)[:16])
    checks_manifest = manifest.get("checks") or {}
    if "no_model_bytes_outside_declared_edits" in checks_manifest:
        _check(checks, "no_model_bytes_outside_declared_edits_claims_are_true",
               bool(checks_manifest["no_model_bytes_outside_declared_edits"]),
               "manifest claim")

    # ---- declared edit whitelist and region constraints (independent) ----
    site_off = ELF64(original).vaddr_to_offset(site_vaddr, 5)
    cave_vaddr = int(str(manifest.get("cave_vaddr", "0x0")), 16)
    edits_all = manifest.get("edits") or []
    names = [e.get("name") for e in edits_all]
    _check(checks, "edit_names_whitelisted",
           len(edits_all) == 2 and sorted(names) == ["patch_site", "stub_code"], str(names))
    ranges = []
    valid_ranges = True
    for e in edits_all:
        try:
            off = int(e["offset"])
            ln = int(e["length"])
            pre = bytes.fromhex(str(e["preimage"]))
            post = bytes.fromhex(str(e["postimage"]))
            if ln <= 0 or off < 0 or off + ln > len(candidate) or len(pre) != ln or len(post) != ln:
                valid_ranges = False
            ranges.append((off, off + ln))
        except Exception:  # noqa: BLE001
            valid_ranges = False
    _check(checks, "edit_ranges_valid_and_within_candidate", valid_ranges, str(ranges))
    ranges_sorted = sorted(ranges)
    overlap = any(
        ranges_sorted[i][1] > ranges_sorted[i + 1][0] for i in range(len(ranges_sorted) - 1)
    )
    _check(checks, "edit_ranges_no_overlap",
           len(ranges_sorted) == 2 and not overlap, str(ranges_sorted))
    patch_edit = next((e for e in edits_all if e.get("name") == "patch_site"), None)
    stub_edit_any = next((e for e in edits_all if e.get("name") == "stub_code"), None)
    patch_ok = False
    patch_evidence = "missing"
    if patch_edit is not None:
        try:
            off = int(patch_edit["offset"])
            ln = int(patch_edit["length"])
            post = bytes.fromhex(str(patch_edit["postimage"]))
            target = (site_vaddr + 5 + int.from_bytes(post[1:5], "little", signed=True)
                      if ln == 5 else None)
            patch_ok = off == site_off and ln == 5 and post[0] == 0xE9 and target == cave_vaddr
            shown = hex(target) if target is not None else None
            patch_evidence = f"offset={hex(off)} target={shown}"
        except Exception as exc:  # noqa: BLE001
            patch_evidence = str(exc)[:80]
    _check(checks, "patch_site_is_frozen_site_redirect_to_stub", patch_ok, patch_evidence)
    stub_ok = False
    stub_evidence = "missing"
    injection_pre = manifest.get("injection")
    orig_elf0 = ELF64(original)
    try:
        if stub_edit_any is not None:
            off = int(stub_edit_any["offset"])
            ln = int(stub_edit_any["length"])
            if injection_pre:
                injected0 = injection_pre["injected"]
                seg_off = int(str(injected0["p_offset"]), 16)
                seg_vaddr = int(str(injected0["p_vaddr"]), 16)
                want_off = seg_off + (cave_vaddr - seg_vaddr)
                stub_ok = (off == want_off and want_off >= seg_off
                           and off + ln <= seg_off + int(injected0["p_filesz"]))
                stub_evidence = f"offset={hex(off)} expected={hex(want_off)}"
            else:
                want_off = orig_elf0.vaddr_to_offset(cave_vaddr, ln)
                original_bytes = original[want_off:want_off + ln]
                zeros = len(original_bytes) == ln and all(b == 0 for b in original_bytes)
                stub_ok = off == want_off and zeros
                stub_evidence = f"offset={hex(off)} expected={hex(want_off)} zero_cave={zeros}"
    except Exception as exc:  # noqa: BLE001
        stub_evidence = str(exc)[:80]
    _check(checks, "stub_code_inside_authorized_region", stub_ok, stub_evidence)
    try:
        orig_segs_all = [(s.index, s.p_type, s.p_flags, s.p_offset, s.p_vaddr, s.p_filesz,
                          s.p_memsz, s.p_align) for s in ELF64(original).segments]
        cand_segs_all = [(s.index, s.p_type, s.p_flags, s.p_offset, s.p_vaddr, s.p_filesz,
                          s.p_memsz, s.p_align) for s in ELF64(candidate).segments]
        if injection_pre:
            idx_pre = int(injection_pre.get("phdr_index", -1))
            _check(checks, "program_header_delta_single_authorized_entry",
                   len(orig_segs_all) == len(cand_segs_all)
                   and all(a == b for i, (a, b) in enumerate(
                       zip(orig_segs_all, cand_segs_all, strict=False))
                           if i != idx_pre),
                   f"phdr_index={idx_pre}")
        else:
            _check(checks, "no_injection_keeps_binary_size_and_headers",
                   len(candidate) == len(original) and orig_segs_all == cand_segs_all,
                   "unchanged")
            cave_ok = False
            cave_evidence = "missing stub edit"
            try:
                stub_bytes = (bytes.fromhex(str(stub_edit_any["postimage"]))
                              if stub_edit_any else b"")
                cave_len = len(stub_bytes)
                for seg0 in orig_elf0.segments:
                    if seg0.p_type != PT_LOAD:
                        continue
                    in_vaddr = (seg0.p_vaddr <= cave_vaddr
                                and cave_vaddr + cave_len <= seg0.p_vaddr + seg0.p_filesz)
                    in_file = (seg0.p_offset + (cave_vaddr - seg0.p_vaddr)
                               + cave_len <= seg0.p_offset + seg0.p_filesz)
                    if in_vaddr and in_file:
                        cave_ok = (bool(seg0.p_flags & PF_X)
                                   and not bool(seg0.p_flags & PF_W))
                        cave_evidence = (f"seg#{seg0.index} flags={_flags_text(seg0.p_flags)}"
                                         f" vaddr={hex(cave_vaddr)}+{cave_len}")
                        break
            except Exception as exc:  # noqa: BLE001
                cave_evidence = f"{type(exc).__name__}: {exc}"[:120]
            _check(checks, "zero_cave_inside_original_executable_nonwritable_pt_load",
                   cave_ok, cave_evidence)
    except Exception as exc:  # noqa: BLE001 - malformed candidate fails closed
        _check(checks, "program_header_delta_single_authorized_entry", False,
               f"{type(exc).__name__}: {exc}"[:160])

    # ---- injection delta vs. candidate ELF and contract policy -----------
    injection = manifest.get("injection")
    policy = (contract.get("allowed_edits") or {}).get("injection")
    if injection:
        try:
            cand_elf = ELF64(candidate)
            orig_elf = ELF64(original)
            injected = injection["injected"]
            seg = next(
                (s for s in cand_elf.segments if s.index == int(injection["phdr_index"])),
                None,
            )
            _check(checks, "injection_phdr_entry_matches_manifest",
                   seg is not None
                   and seg.p_type == PT_LOAD
                   and seg.p_flags == _flags_bits(str(injected["p_flags"]))
                   and seg.p_offset == int(str(injected["p_offset"]), 16)
                   and seg.p_vaddr == int(str(injected["p_vaddr"]), 16)
                   and seg.p_filesz == int(injected["p_filesz"])
                   and seg.p_memsz == int(injected["p_memsz"]),
                   hex(seg.p_vaddr) if seg else "missing")
            orig_seg = next(
                (s for s in orig_elf.segments if s.index == int(injection["phdr_index"])), None
            )
            orig_view = injection.get("original") or {}
            _check(checks, "injection_original_segment_matches_manifest",
                   orig_seg is not None
                   and orig_seg.p_type == PT_NOTE
                   and orig_seg.p_flags == _flags_bits(str(orig_view.get("p_flags", "")))
                   and orig_seg.p_offset == int(str(orig_view.get("p_offset")), 16)
                   and orig_seg.p_filesz == int(orig_view.get("p_filesz", -1)),
                   "PT_NOTE" if orig_seg is not None else "missing")
            appended = injection.get("appended_range") or {}
            start = int(str(appended.get("file_offset", "0x0")), 16)
            length = int(appended.get("length", 0))
            _check(checks, "appended_range_matches_candidate_tail",
                   start == len(original) and length == len(candidate) - len(original)
                   and _sha256(candidate[start : start + length]) == appended.get("sha256"),
                   f"{hex(start)}+{length}")
            stub_range = injection.get("stub_range") or {}
            stub_off = int(str(stub_range.get("file_offset", "0x0")), 16)
            stub_len = int(stub_range.get("length", 0))
            stub_edit = next(
                (e for e in (manifest.get("edits") or []) if e.get("name") == "stub_code"), None
            )
            _check(checks, "stub_range_matches_edits",
                   stub_edit is not None and int(stub_edit["offset"]) == stub_off
                   and int(stub_edit["length"]) == stub_len,
                   f"{hex(stub_off)}+{stub_len}")
            if policy:
                _check(checks, "injection_authorized_kind",
                       injection.get("kind") in policy.get("kinds", []), injection.get("kind"))
                _check(checks, "injection_flags_RX_no_WX",
                       injected.get("p_flags") == "RX"
                       and policy.get("flags") == "RX"
                       and not any(s.p_flags & PF_W and s.p_flags & PF_X
                                   for s in cand_elf.segments),
                       str(injected.get("p_flags")))
                _check(checks, "injection_segment_size_within_contract",
                       int(injected["p_filesz"]) <= int(policy.get("max_new_segment_bytes", 0))
                       and int(injected["p_memsz"]) <= int(policy.get("max_new_segment_bytes", 0)),
                       str(injected["p_filesz"]))
                alignment = int(policy.get("alignment", 0))
                _check(checks, "injection_alignment",
                       alignment > 0 and int(str(injected["p_offset"]), 16) % alignment == 0
                       and int(str(injected["p_vaddr"]), 16) % alignment == 0,
                       hex(alignment))
                _check(checks, "injection_segment_p_align_matches_contract",
                       seg is not None and int(seg.p_align) == alignment,
                       hex(int(seg.p_align)) if seg is not None else "missing")
                _check(checks, "entry_point_unchanged", orig_elf.e_entry == cand_elf.e_entry,
                       hex(orig_elf.e_entry))
                orig_loads = [(s.index, s.p_offset, s.p_vaddr, s.p_filesz, s.p_memsz, s.p_flags)
                              for s in orig_elf.segments if s.p_type == PT_LOAD]
                cand_loads = [(s.index, s.p_offset, s.p_vaddr, s.p_filesz, s.p_memsz, s.p_flags)
                              for s in cand_elf.segments if s.p_type == PT_LOAD]
                _check(checks, "original_loads_unchanged_single_new_pt_load",
                       cand_loads[: len(orig_loads)] == orig_loads
                       and len(cand_loads) == len(orig_loads) + 1,
                       f"{len(orig_loads)}->{len(cand_loads)}")
                _check(checks, "manifest_declares_authorized_injection",
                       bool(policy.get("allowed")) and len(policy.get("kinds", [])) >= 1
                       and int(policy.get("max_injected_segment_count", 0)) >= 1,
                       "policy")
            else:
                _check(checks, "injection_authorized_by_contract", False,
                       "manifest declares injection but contract has no injection policy")
        except Exception as exc:  # noqa: BLE001
            _check(checks, "injection_delta_checks", False, f"{type(exc).__name__}: {exc}"[:200])
    else:
        _check(checks, "no_injection_declared", True, "")

    # ---- per-case stub/data caps: shared by zero-cave AND injection paths ----
    allowed_cfg = contract.get("allowed_edits") or {}
    policy_cfg = allowed_cfg.get("injection") or {}
    max_code = int(policy_cfg.get("max_stub_bytes", allowed_cfg.get("max_stub_bytes", CODE_LIMIT)))
    max_data = int(policy_cfg.get("max_data_bytes", allowed_cfg.get("max_data_bytes", DATA_LIMIT)))
    stub_post = next((e["postimage"] for e in (manifest.get("edits") or [])
                      if e.get("name") == "stub_code"), "")
    data_raw = manifest.get("stub_data_len")
    data_missing = data_raw is None and is_strategy_manifest
    data_len = int(data_raw) if data_raw is not None else 0
    try:
        stub_total = len(bytes.fromhex(str(stub_post)))
    except ValueError:
        stub_total = -1
    code_len = (stub_total - data_len) if data_raw is not None else stub_total
    _check(checks, "stub_within_contract_bounds",
           0 < code_len <= max_code, f"code={code_len} max={max_code}")
    _check(checks, "stub_data_within_contract_bounds",
           (not data_missing) and 0 <= data_len <= max_data,
           f"data={data_len} max={max_data}" + (" missing stub_data_len" if data_missing else ""))

    rebuilt = None
    if rebuild and artifact_path is not None and manifest.get("kind") == "strategy-apply-record":
        try:
            import importlib.util

            spec = importlib.util.spec_from_file_location(
                "strategy_engine_rebuild", ROOT / "benchmark/b-line/tools/strategy_engine.py"
            )
            engine = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(engine)
            artifact = json.loads(Path(artifact_path).read_text(encoding="utf-8"))
            with tempfile.TemporaryDirectory(prefix="s11-rebuild-") as tmp:
                result = engine.apply_strategy(
                    artifact, case_dir=case_dir, out_dir=Path(tmp) / "apply",
                    parameters=parameters or {"bound": 10, "array_bytes": 40,
                                              "element_bytes": 4},
                    site_override=site_override,
                )
                rebuilt_candidate = Path(result["candidate"]).read_bytes()
                rebuilt_manifest = json.loads(
                    (Path(tmp) / "apply" / "strategy-manifest.json").read_text(encoding="utf-8")
                )
            rebuilt = {
                "candidate_identical": rebuilt_candidate == candidate,
                "manifest_identical": rebuilt_manifest == manifest,
                "rebuilt_candidate_sha256": _sha256(rebuilt_candidate),
                "rebuilt_manifest_sha256": _sha256(
                    json.dumps(rebuilt_manifest, sort_keys=True).encode()
                ),
            }
            _check(checks, "manifest_rebuilt_from_original_contract_artifact_and_equals",
                   rebuilt["candidate_identical"] and rebuilt["manifest_identical"],
                   rebuilt["rebuilt_candidate_sha256"][:16])
        except Exception as exc:  # noqa: BLE001
            _check(checks, "manifest_rebuilt_from_original_contract_artifact_and_equals",
                   False, f"{type(exc).__name__}: {exc}"[:200])

    compliant = all(item["passed"] for item in checks)
    return {
        "compliant": compliant,
        "case_id": case_dir.name,
        "candidate_sha256": candidate_sha,
        "manifest_sha256": _sha256_file(Path(manifest_path)),
        "contract_sha256": _sha256(contract_bytes),
        "fixture_manifest_sha256": _sha256(fixture_bytes),
        "original_sha256": original_sha,
        "site_binding": ("blind_localisation_prediction" if site_override
                         else "frozen_fixture"),
        "site_vaddr": hex(site_vaddr),
        "checks": checks,
        "failed": [c["id"] for c in checks if not c["passed"]],
        "rebuilt": rebuilt,
        "reconstruct_detail": reconstruct_detail,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="S1.1 contract compliance check")
    parser.add_argument("--case-dir", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, default=None)
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args(argv)
    result = check_candidate(
        case_dir=args.case_dir, candidate_path=args.candidate,
        manifest_path=args.manifest, artifact_path=args.artifact, rebuild=args.rebuild,
    )
    print(json.dumps(result, indent=1))
    return 0 if result["compliant"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
