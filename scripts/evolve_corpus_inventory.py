#!/usr/bin/env python3
"""SE-00/06B read-only V2 corpus inventory and readiness validator.

Scans the existing candidate corpus metadata (fixtures/, fixtures/registry.json,
benchmark/b-line/manifest.json, benchmark/b-line/cases*, cases-cve and
benchmark/b-line/cve metadata) and produces a deterministic JSON or Markdown
inventory. It reports what the repository actually declares or contains; it
does not fabricate licenses, provenance, oracle versions, custody records,
sealed labels, splits or expected outputs.

Safety / boundaries:
- read-only: only writes the caller-supplied --out path (or stdout if omitted);
- never opens sealed-label or expected-output files;
- input_sha256 is the SHA-256 of the case-definition file bytes (cases/cases.json),
  without parsing or exporting expected values; contract_sha256 is the SHA-256 of
  contract.json bytes; binary_sha256_actual is computed from the binary file;
- no formal run, provider call, guest execution or repository data change;
- missing license/provenance/oracle_version/sealed custody/split metadata is
  reported as a gap, never synthesized;
- SE-00 minima are >=2 binary families x >=2 defect classes and >=40
  sealed_final_test cases. The binary-family minimum counts ONLY explicit
  binary_family_id metadata; product/CVE families, conservative fallback
  families and a-line pending families are reported separately and never counted;
- sealed custody is reported only from validated declared SE-00 manifest/custody
  evidence supplied via --se00-manifest/--se00-custody (or declared per-case
  split fields); when absent it is explicit unknown/absent with an honest reason;
- split counts/fields are populated only from declared per-case split fields or
  a validated declared canonical SE-00 manifest; no split/custody is invented;
- family resolution uses explicit family metadata when present, else product
  identity (CVE cases), else a conservative binary-SHA/case-identity fallback
  that is flagged as non-explicit; conflicting metadata is reported as
  ambiguous_family instead of guessed;
- no V2 readiness, SUPPORTED, admission, release or acceptance claim is made;
- every reported gap/error blocks readiness; no gap is silently non-blocking
  (non_blocking_gaps is always empty with explicit policy); every inventory
  case must receive exactly one declared/manifest split; unmanifested or
  unregistered cases never count as prepared/supported; when a declared SE-00
  manifest is supplied every inventory case must be covered by it;
- declared SE-00 manifest per-case binary_sha256/contract_sha256/input_sha256
  hashes are byte-bound to the actual rescan binary/contract/cases.json file
  digests; mismatch or missing actual bytes fail closed;
- declared-evidence/custody evaluation requires an explicit now (--now or
  collect_inventory(now=...)); no wall-clock default is used and omitted now
  fails closed (CLI exit 2);
- CVE target_binary paths are restricted to safe relative paths contained in
  the case directory; absolute, .. and symlink escapes and sealed-label paths
  are rejected and never opened; sealed label/expected-output files are never
  opened on any path;
- metadata conflicts (oracle_version, defect_class, family) stay unresolved
  (no values[0] guess) and block readiness; provenance counts only actual
  source reference/hash or structured provenance, never todo_reason/poc/nvd
  candidate metadata or build-script presence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "EvolveCorpusInventoryV1"
SE00_MIN_BINARY_FAMILIES = 2
SE00_MIN_DEFECT_CLASSES = 2
SE00_MIN_SEALED_FINAL_TEST_CASES = 40
KNOWN_SPLITS = ("fit", "validation", "sealed_final_test")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CWE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_LICENSE_LINE = re.compile(r"^\s*[-*]?\s*license\s*:\s*(.+?)\s*$", re.IGNORECASE)
_SEALED_PATH_MARKERS = (
    "sealed_labels",
    "sealed-labels",
    "sealed_label",
    "sealed-label",
    "expected_output",
    "expected-output",
    "expected_label",
    "expected-label",
)

_FAMILY_KEYS = ("binary_family_id", "binary_family", "program_family", "family")
_LICENSE_KEYS = ("license", "licenses", "spdx", "spdx_id")
_ORACLE_KEYS = ("oracle_version",)
_RESERVED_METADATA_NAMES = ("_builder",)
SE00_MANIFEST_SCHEMA_VERSION = "EvolutionCorpusManifestV2"
SE00_SPLIT_HASH_DOMAIN = "EvolutionCorpusSplitV1\n"
SE00_MANIFEST_HASH_DOMAIN = "EvolutionCorpusManifestV2\n"
SE00_MANIFEST_KEYS = (
    "schema_version",
    "corpus_id",
    "protocol_sha256",
    "cases",
    "splits",
    "split_sha256",
    "custody",
    "manifest_sha256",
)
SE00_CASE_KEYS = (
    "case_id",
    "binary_family_id",
    "binary_sha256",
    "defect_class",
    "license",
    "contract_sha256",
    "input_sha256",
    "provenance",
    "prepared",
    "supported",
    "unsupported_reason",
    "oracle_version",
)
SE00_PROVENANCE_KEYS = ("source_kind", "source_ref", "source_sha256")
SE00_ACCESS_LOG_KEYS = ("actor", "action", "reason", "timestamp")
SE00_CUSTODY_KEYS = (
    "split",
    "split_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
)
_DECLARED_SPLIT_KEYS = ("split", "se00_split", "corpus_split", "inventory_split")
_EXPLICIT_FAMILY_BASIS = "explicit"
_PRODUCT_FAMILY_BASIS = "product"
_FALLBACK_FAMILY_BASES = ("binary_sha_conservative", "case_identity_conservative")
_A_LINE_PENDING_BASIS = "corpus_declared_homologous_static_only"


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _read_json(path: Path, root: Path, errors: list[dict[str, str]]) -> Any | None:
    if _is_sealed_path(path):
        return None
    if not path.exists() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        errors.append({"path": _rel(path, root), "error": f"{type(exc).__name__}: {exc}"})
        return None


def _read_text(path: Path, root: Path, errors: list[dict[str, str]]) -> str | None:
    if _is_sealed_path(path):
        return None
    if not path.exists() or not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        errors.append({"path": _rel(path, root), "error": f"{type(exc).__name__}: {exc}"})
        return None


def _sha256_file(path: Path, root: Path, errors: list[dict[str, str]]) -> str | None:
    if _is_sealed_path(path):
        return None
    if not path.exists() or not path.is_file():
        return None
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError as exc:
        errors.append({"path": _rel(path, root), "error": f"{type(exc).__name__}: {exc}"})
        return None


def _nonempty_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _as_hex(value: Any) -> str | None:
    text = _nonempty_str(value)
    if text and _HEX64.match(text):
        return text
    return None


def _is_sealed_path(path: Path) -> bool:
    for part in path.parts:
        low = part.lower()
        if any(marker in low for marker in _SEALED_PATH_MARKERS):
            return True
    return False


def _safe_child(base: Path, relative: Any) -> Path | None:
    """Return base/relative only when it stays inside base and is not sealed."""
    text = _nonempty_str(relative)
    if not text:
        return None
    candidate = Path(text)
    if candidate.is_absolute() or ".." in candidate.parts or _is_sealed_path(candidate):
        return None
    try:
        base_resolved = base.resolve()
        target = base / candidate
        resolved = target.resolve(strict=False)
    except OSError:
        return None
    if resolved != base_resolved and base_resolved not in resolved.parents:
        return None
    if _is_sealed_path(resolved):
        return None
    return target


def _normalize_cwe(value: Any) -> list[str]:
    if isinstance(value, str):
        text = value.strip().upper()
        return [text] if _CWE.match(text) else []
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_normalize_cwe(item))
        return out
    return []


def _metadata_dicts(pairs: list[tuple[str, Any]]) -> list[tuple[str, dict]]:
    return [(label, value) for label, value in pairs if isinstance(value, dict)]


def _unique_evidence(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def compute_se00_split_sha256(split: str, cases: list[dict[str, Any]]) -> str:
    """Canonical SE-00 split SHA-256 (same domain/format as #485)."""
    if split not in KNOWN_SPLITS:
        raise ValueError(f"unknown split {split!r}")
    ordered = sorted(cases, key=lambda case: case["case_id"])
    return hashlib.sha256(
        (SE00_SPLIT_HASH_DOMAIN + _canonical_json({"split": split, "cases": ordered})).encode(
            "utf-8"
        )
    ).hexdigest()


def compute_se00_manifest_sha256(manifest: dict[str, Any]) -> str:
    """Canonical SE-00 manifest SHA-256 (same domain/format as #485)."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    body = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    return hashlib.sha256(
        (SE00_MANIFEST_HASH_DOMAIN + _canonical_json(body)).encode("utf-8")
    ).hexdigest()


def _parse_iso_dt(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed


def _resolve_now(now: Any) -> tuple[datetime | None, str | None]:
    """Resolve an explicit evaluation time; never fall back to wall-clock now."""
    if now is None:
        return None, ("explicit now is required for deterministic declared-evidence evaluation")
    if isinstance(now, datetime):
        if now.tzinfo is None or now.utcoffset() is None:
            return None, "now must be timezone-aware"
        return now, None
    parsed = _parse_iso_dt(now)
    if parsed is None:
        return None, "now must be a timezone-aware ISO-8601 string"
    return parsed, None


def _collect_declared_split(case: dict[str, Any], metas: list[tuple[str, dict]]) -> None:
    found: list[tuple[str, str]] = []
    for label, meta in metas:
        for key in _DECLARED_SPLIT_KEYS:
            if key not in meta:
                continue
            value = meta[key]
            if value is None:
                continue
            if isinstance(value, str) and value in KNOWN_SPLITS:
                found.append((f"{label}:{key}", value))
            else:
                _add_gap(case, "invalid_declared_split")
    values = sorted({value for _, value in found})
    if len(values) > 1:
        _add_gap(case, "split_conflict")
        return
    if len(values) == 1:
        case["split"] = values[0]
        case["split_source"] = (
            found[0][0] if len(found) == 1 else ",".join(label for label, _ in found)
        )


def _manifest_case_errors(case: Any, index: int) -> list[dict[str, str]]:
    errs: list[dict[str, str]] = []

    def add(code: str, detail: str) -> None:
        errs.append({"code": code, "detail": f"cases[{index}]: {detail}"})

    if not isinstance(case, dict) or set(case) != set(SE00_CASE_KEYS):
        add("invalid_case", f"keys must be exactly {list(SE00_CASE_KEYS)}")
        return errs
    for key in ("case_id", "binary_family_id", "defect_class", "license", "oracle_version"):
        if not _nonempty_str(case.get(key)):
            add("invalid_case", f"{key} must be a non-empty string")
    for key in ("binary_sha256", "contract_sha256", "input_sha256"):
        if not _as_hex(case.get(key)):
            add("invalid_case", f"{key} must be 64 lowercase hex")
    provenance = case.get("provenance")
    if (
        not isinstance(provenance, dict)
        or set(provenance) != set(SE00_PROVENANCE_KEYS)
        or not _nonempty_str(provenance.get("source_kind"))
        or not _nonempty_str(provenance.get("source_ref"))
        or not _as_hex(provenance.get("source_sha256"))
    ):
        add("invalid_provenance", "provenance must have source_kind/source_ref/source_sha256")
    prepared = case.get("prepared")
    supported = case.get("supported")
    if not isinstance(prepared, bool) or not isinstance(supported, bool):
        add("invalid_support_status", "prepared/supported must be booleans")
    elif supported and not prepared:
        add("invalid_support_status", "supported requires prepared=true")
    elif supported and case.get("unsupported_reason") is not None:
        add("invalid_support_status", "supported requires unsupported_reason=null")
    elif not supported and not _nonempty_str(case.get("unsupported_reason")):
        add("invalid_support_status", "unsupported requires a non-empty unsupported_reason")
    return errs


def _validate_manifest_payload(
    raw: Any,
    rel_path: str,
    cases_by_id: dict[str, dict[str, Any]],
    external_custody: list[Any] | None,
    external_custody_source: str | None,
    now_dt: datetime | None,
    checked_at: str | None,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, list[str]]]:
    errors: list[dict[str, str]] = []
    structural_errors: list[dict[str, str]] = []
    manifest_info: dict[str, Any] = {
        "supplied": True,
        "path": rel_path,
        "schema_version": None,
        "valid": False,
        "structural_valid": False,
        "split_mapping_applied": False,
        "errors": errors,
        "split_counts": {split: 0 for split in KNOWN_SPLITS},
        "mapped_case_ids": [],
        "unknown_case_ids": [],
        "case_ids": [],
        "unmanifested_inventory_case_ids": [],
        "coverage_valid": False,
        "custody_source": None,
        "checked_at": checked_at,
        "reason": None,
    }
    default_custody = {
        "present": False,
        "declared": False,
        "valid": False,
        "expired": None,
        "access_log_empty": None,
        "split_sha_verified": False,
        "source": None,
        "checked_at": checked_at,
        "reason": "no declared SE-00 manifest or custody evidence supplied",
        "custody_person": None,
        "split_sha256": None,
        "timestamp": None,
        "expiry": None,
        "errors": [],
    }
    if not isinstance(raw, dict) or set(raw) != set(SE00_MANIFEST_KEYS):
        structural_errors.append(
            {
                "code": "invalid_manifest",
                "detail": f"manifest keys must be exactly {list(SE00_MANIFEST_KEYS)}",
            }
        )
        errors.extend(structural_errors)
        manifest_info["reason"] = "declared SE-00 manifest invalid: invalid_manifest"
        default_custody["reason"] = "declared SE-00 manifest invalid; custody not trusted"
        default_custody["errors"] = [
            {**item, "detail": "manifest invalid"} for item in structural_errors
        ]
        return manifest_info, default_custody, {split: [] for split in KNOWN_SPLITS}
    manifest_info["schema_version"] = raw.get("schema_version")
    if raw.get("schema_version") != SE00_MANIFEST_SCHEMA_VERSION:
        structural_errors.append(
            {
                "code": "invalid_schema",
                "detail": f"schema_version must be {SE00_MANIFEST_SCHEMA_VERSION}",
            }
        )
    if not _nonempty_str(raw.get("corpus_id")):
        structural_errors.append({"code": "invalid_manifest", "detail": "corpus_id required"})
    for key in ("protocol_sha256", "manifest_sha256"):
        if not _as_hex(raw.get(key)):
            structural_errors.append(
                {"code": "invalid_manifest_hash", "detail": f"{key} must be 64 lowercase hex"}
            )
    raw_cases = raw.get("cases")
    manifest_cases: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_cases, list) or not raw_cases:
        structural_errors.append(
            {"code": "invalid_cases", "detail": "cases must be a non-empty list"}
        )
    else:
        for index, case in enumerate(raw_cases):
            case_errors = _manifest_case_errors(case, index)
            structural_errors.extend(case_errors)
            if isinstance(case, dict) and _nonempty_str(case.get("case_id")):
                cid = _nonempty_str(case.get("case_id")) or ""
                if cid in manifest_cases:
                    structural_errors.append(
                        {"code": "duplicate_case_id", "detail": f"duplicate manifest case_id {cid}"}
                    )
                else:
                    manifest_cases[cid] = case
    manifest_info["case_ids"] = sorted(manifest_cases)
    coverage_errors: list[dict[str, str]] = []
    if isinstance(raw_cases, list) and raw_cases:
        missing_inventory = sorted(set(cases_by_id) - set(manifest_cases))
    else:
        missing_inventory = sorted(cases_by_id)
    manifest_info["unmanifested_inventory_case_ids"] = missing_inventory
    manifest_info["coverage_valid"] = bool(
        isinstance(raw_cases, list) and raw_cases and not missing_inventory
    )
    if isinstance(raw_cases, list) and raw_cases and missing_inventory:
        coverage_errors.append(
            {
                "code": "inventory_case_not_in_manifest",
                "detail": "inventory cases absent from declared SE-00 manifest: "
                + ", ".join(missing_inventory[:5]),
            }
        )
    for cid, mcase in manifest_cases.items():
        inv_case = cases_by_id.get(cid)
        if inv_case is None:
            continue
        for field, actual_key, mismatch_code, missing_code in (
            (
                "binary_sha256",
                "binary_sha256_actual",
                "manifest_binary_sha256_mismatch",
                "manifest_actual_binary_missing",
            ),
            (
                "contract_sha256",
                "contract_sha256",
                "manifest_contract_sha256_mismatch",
                "manifest_actual_contract_missing",
            ),
            (
                "input_sha256",
                "input_sha256",
                "manifest_input_sha256_mismatch",
                "manifest_actual_input_missing",
            ),
        ):
            actual = inv_case.get(actual_key)
            if actual is None:
                structural_errors.append(
                    {
                        "code": missing_code,
                        "detail": f"case {cid}: actual {actual_key} file digest missing",
                    }
                )
            elif mcase.get(field) != actual:
                structural_errors.append(
                    {
                        "code": mismatch_code,
                        "detail": f"case {cid}: {field} does not match actual file digest",
                    }
                )
    raw_splits = raw.get("splits")
    declared_splits: dict[str, list[str]] = {split: [] for split in KNOWN_SPLITS}
    split_lists_ok = isinstance(raw_splits, dict) and set(raw_splits) == set(KNOWN_SPLITS)
    if not split_lists_ok:
        structural_errors.append(
            {
                "code": "invalid_splits",
                "detail": f"splits keys must be exactly {list(KNOWN_SPLITS)}",
            }
        )
    else:
        for split in KNOWN_SPLITS:
            values = raw_splits.get(split)
            if not isinstance(values, list) or not values:
                structural_errors.append(
                    {"code": "invalid_splits", "detail": f"split {split} must be a non-empty list"}
                )
                continue
            if not all(isinstance(item, str) and item for item in values):
                structural_errors.append(
                    {"code": "invalid_splits", "detail": f"split {split} ids must be strings"}
                )
                continue
            declared_splits[split] = list(values)
        all_ids: list[str] = []
        for split in KNOWN_SPLITS:
            all_ids.extend(declared_splits[split])
        if len(all_ids) != len(set(all_ids)):
            structural_errors.append(
                {"code": "duplicate_split_assignment", "detail": "case ids repeat across splits"}
            )
        unknown_manifest = sorted(set(all_ids) - set(manifest_cases))
        if unknown_manifest:
            structural_errors.append(
                {
                    "code": "unknown_case_reference",
                    "detail": f"split ids not in cases: {unknown_manifest[:5]}",
                }
            )
        unassigned_manifest = sorted(set(manifest_cases) - set(all_ids))
        if unassigned_manifest:
            structural_errors.append(
                {
                    "code": "unassigned_case",
                    "detail": f"cases not in any split: {unassigned_manifest[:5]}",
                }
            )
        unknown_inventory = sorted(cid for cid in manifest_cases if cid not in cases_by_id)
        manifest_info["unknown_case_ids"] = unknown_inventory
        if unknown_inventory:
            structural_errors.append(
                {
                    "code": "se00_manifest_unknown_case",
                    "detail": "manifest case ids not present in inventory: "
                    + ", ".join(unknown_inventory[:5]),
                }
            )
        for split in KNOWN_SPLITS:
            for cid in declared_splits[split]:
                existing = cases_by_id.get(cid)
                if existing is not None and existing.get("split") not in (None, split):
                    structural_errors.append(
                        {
                            "code": "split_conflict",
                            "detail": (
                                f"case {cid} declares split {existing.get('split')} "
                                f"but manifest assigns {split}"
                            ),
                        }
                    )
    raw_split_hashes = raw.get("split_sha256")
    split_hashes_ok = isinstance(raw_split_hashes, dict) and set(raw_split_hashes) == set(
        KNOWN_SPLITS
    )
    if not split_hashes_ok:
        structural_errors.append(
            {
                "code": "invalid_split_hash",
                "detail": f"split_sha256 keys must be exactly {list(KNOWN_SPLITS)}",
            }
        )
    elif split_lists_ok and all(declared_splits[s] for s in KNOWN_SPLITS):
        for split in KNOWN_SPLITS:
            provided = raw_split_hashes.get(split)
            if not _as_hex(provided):
                structural_errors.append(
                    {"code": "invalid_split_hash", "detail": f"split_sha256.{split} must be 64 hex"}
                )
                continue
            try:
                expected = compute_se00_split_sha256(
                    split,
                    [
                        manifest_cases[cid]
                        for cid in declared_splits[split]
                        if cid in manifest_cases
                    ],
                )
            except (KeyError, ValueError, TypeError):
                structural_errors.append(
                    {
                        "code": "invalid_split_hash",
                        "detail": f"cannot compute split hash for {split}",
                    }
                )
                continue
            if provided != expected:
                structural_errors.append(
                    {
                        "code": "split_hash_mismatch",
                        "detail": f"split_sha256 mismatch for {split}",
                    }
                )
    if isinstance(raw.get("manifest_sha256"), str) and _as_hex(raw.get("manifest_sha256")):
        try:
            expected_manifest = compute_se00_manifest_sha256(raw)
        except (TypeError, ValueError):
            expected_manifest = None
        if expected_manifest != raw.get("manifest_sha256"):
            structural_errors.append(
                {
                    "code": "manifest_hash_mismatch",
                    "detail": "manifest_sha256 does not match canonical body",
                }
            )
    structural_valid = not structural_errors
    manifest_info["structural_valid"] = structural_valid
    # Determine custody candidate before trusting anything.
    manifest_custody = raw.get("custody")
    custody_source = None
    custody_candidate: list[Any] | None = None
    if isinstance(manifest_custody, list) and manifest_custody:
        custody_candidate = manifest_custody
        custody_source = f"se00_manifest:{rel_path}.custody"
        if external_custody is not None and external_custody != manifest_custody:
            structural_errors.append(
                {
                    "code": "se00_custody_conflict",
                    "detail": "manifest custody differs from --se00-custody",
                }
            )
            structural_valid = False
    elif external_custody is not None:
        custody_candidate = external_custody
        custody_source = external_custody_source
    # Apply split mapping only when structural checks pass.
    if structural_valid:
        for split in KNOWN_SPLITS:
            for cid in declared_splits[split]:
                case = cases_by_id[cid]
                case["split"] = split
                case["split_source"] = f"se00_manifest:{rel_path}"
                if case.get("source") == "benchmark_aline":
                    _add_gap(case, "a_line_split_requires_decision")
        manifest_info["split_mapping_applied"] = True
        manifest_info["split_counts"] = {
            split: len(declared_splits[split]) for split in KNOWN_SPLITS
        }
        manifest_info["mapped_case_ids"] = sorted(
            cid for split in KNOWN_SPLITS for cid in declared_splits[split]
        )
    else:
        manifest_info["split_counts"] = {split: 0 for split in KNOWN_SPLITS}
        manifest_info["split_mapping_applied"] = False
    # Custody validation (only if manifest structural checks pass; else not trusted).
    custody_errors: list[dict[str, str]] = []
    custody_info = dict(default_custody)
    if structural_valid and custody_candidate is not None:
        custody_errors, custody_info = _validate_custody_records(
            custody_candidate,
            split_hashes=raw.get("split_sha256") if split_hashes_ok else None,
            now_dt=now_dt,
            checked_at=checked_at,
            source=custody_source,
        )
    elif structural_valid:
        custody_errors = [
            {
                "code": "invalid_custody",
                "detail": "manifest custody missing and no --se00-custody supplied",
            }
        ]
        custody_info["errors"] = custody_errors
        custody_info["reason"] = "declared manifest has no custody records; custody not verified"
    else:
        custody_errors = [
            {
                "code": "manifest_invalid",
                "detail": "manifest failed canonical/structural validation; custody not trusted",
            }
        ]
        custody_info["errors"] = custody_errors
        custody_info["reason"] = "declared SE-00 manifest invalid; sealed custody not verified"
    all_errors = (
        list(structural_errors)
        + [err for err in coverage_errors if err not in structural_errors]
        + [err for err in custody_errors if err not in structural_errors]
    )
    manifest_info["custody_source"] = custody_info.get("source")
    manifest_info["valid"] = structural_valid and not custody_errors and not coverage_errors
    manifest_info["errors"] = all_errors
    if not structural_valid:
        manifest_info["reason"] = "declared SE-00 manifest invalid: " + ", ".join(
            sorted({item["code"] for item in structural_errors})
        )
    elif coverage_errors or custody_errors:
        parts: list[str] = []
        if coverage_errors:
            parts.append(
                "inventory coverage incomplete: "
                + ", ".join(sorted({item["code"] for item in coverage_errors}))
            )
        if custody_errors:
            parts.append(
                "custody invalid: " + ", ".join(sorted({item["code"] for item in custody_errors}))
            )
        manifest_info["reason"] = (
            "declared manifest structural split mapping valid but " + "; ".join(parts)
        )
    else:
        manifest_info["reason"] = (
            "declared SE-00 manifest valid; split mapping, inventory coverage and custody verified"
        )
    return manifest_info, custody_info, declared_splits


def _validate_custody_records(
    records: Any,
    *,
    split_hashes: dict[str, Any] | None,
    now_dt: datetime | None,
    checked_at: str | None,
    source: str | None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    errors: list[dict[str, str]] = []
    info: dict[str, Any] = {
        "present": False,
        "declared": False,
        "valid": False,
        "expired": None,
        "access_log_empty": None,
        "split_sha_verified": False,
        "source": source,
        "checked_at": checked_at,
        "reason": None,
        "custody_person": None,
        "split_sha256": None,
        "timestamp": None,
        "expiry": None,
        "errors": errors,
    }
    if not isinstance(records, list) or not records:
        errors.append({"code": "invalid_custody", "detail": "custody must be a non-empty list"})
        info["reason"] = "declared custody evidence invalid: invalid_custody"
        return errors, info
    if len(records) != len(KNOWN_SPLITS):
        errors.append(
            {"code": "invalid_custody", "detail": "custody must have exactly one record per split"}
        )
    by_split: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict) or set(record) != set(SE00_CUSTODY_KEYS):
            errors.append(
                {
                    "code": "invalid_custody",
                    "detail": f"custody[{index}] keys must match canonical fields",
                }
            )
            continue
        split = record.get("split")
        if split not in KNOWN_SPLITS:
            errors.append({"code": "invalid_custody", "detail": f"custody[{index}] unknown split"})
            continue
        if split in by_split:
            errors.append({"code": "invalid_custody", "detail": f"duplicate custody split {split}"})
            continue
        by_split[split] = record
        if not _as_hex(record.get("split_sha256")):
            errors.append(
                {
                    "code": "invalid_custody",
                    "detail": f"custody[{split}].split_sha256 must be 64 hex",
                }
            )
        elif split_hashes is not None:
            if record.get("split_sha256") != split_hashes.get(split):
                errors.append(
                    {
                        "code": "split_hash_mismatch",
                        "detail": f"custody[{split}].split_sha256 mismatch",
                    }
                )
        elif _as_hex(record.get("split_sha256")):
            info["split_sha_verified"] = False
        for key in ("custody_person", "reason"):
            if not _nonempty_str(record.get(key)):
                errors.append(
                    {"code": "invalid_custody", "detail": f"custody[{split}].{key} required"}
                )
        access_log = record.get("access_log")
        if not isinstance(access_log, list):
            errors.append(
                {
                    "code": "invalid_access_log",
                    "detail": f"custody[{split}].access_log must be a list",
                }
            )
        else:
            for entry_index, entry in enumerate(access_log):
                if not isinstance(entry, dict) or set(entry) != set(SE00_ACCESS_LOG_KEYS):
                    errors.append(
                        {
                            "code": "invalid_access_log",
                            "detail": f"custody[{split}].access_log[{entry_index}] keys invalid",
                        }
                    )
                    continue
                for key in ("actor", "action", "reason"):
                    if not _nonempty_str(entry.get(key)):
                        errors.append(
                            {
                                "code": "invalid_access_log",
                                "detail": (
                                    f"custody[{split}].access_log[{entry_index}].{key} required"
                                ),
                            }
                        )
                if _parse_iso_dt(entry.get("timestamp")) is None:
                    errors.append(
                        {
                            "code": "invalid_access_log",
                            "detail": (
                                f"custody[{split}].access_log[{entry_index}].timestamp invalid"
                            ),
                        }
                    )
            if split == "sealed_final_test":
                if not access_log:
                    errors.append(
                        {
                            "code": "sealed_custody_access_log_empty",
                            "detail": "sealed_final_test custody access_log must be non-empty",
                        }
                    )
                info["access_log_empty"] = not access_log
        timestamp = _parse_iso_dt(record.get("timestamp"))
        expiry = _parse_iso_dt(record.get("expiry"))
        if timestamp is None:
            errors.append(
                {"code": "invalid_timestamp", "detail": f"custody[{split}].timestamp invalid"}
            )
        if expiry is None:
            errors.append({"code": "invalid_expiry", "detail": f"custody[{split}].expiry invalid"})
        elif timestamp is not None and expiry <= timestamp:
            errors.append(
                {
                    "code": "invalid_expiry",
                    "detail": f"custody[{split}].expiry must be after timestamp",
                }
            )
        if split == "sealed_final_test":
            if isinstance(record.get("split_sha256"), str):
                info["split_sha256"] = record.get("split_sha256")
            if timestamp is not None:
                info["timestamp"] = record.get("timestamp")
            if expiry is not None:
                info["expiry"] = record.get("expiry")
            info["custody_person"] = record.get("custody_person")
            if expiry is not None and now_dt is not None and expiry <= now_dt:
                info["expired"] = True
                errors.append(
                    {
                        "code": "sealed_custody_expired",
                        "detail": f"sealed_final_test custody expired at {record.get('expiry')}",
                    }
                )
            else:
                info["expired"] = False
    if set(by_split) != set(KNOWN_SPLITS):
        errors.append(
            {
                "code": "invalid_custody",
                "detail": "custody must cover exactly fit/validation/sealed_final_test",
            }
        )
    info["declared"] = "sealed_final_test" in by_split
    info["split_sha_verified"] = split_hashes is not None and not any(
        err["code"] == "split_hash_mismatch" for err in errors
    )
    info["valid"] = not errors
    info["present"] = bool(info["valid"] and info["declared"])
    if info["present"]:
        info["reason"] = "declared sealed custody evidence present and valid"
    elif info["expired"]:
        info["reason"] = "declared sealed custody expired"
    elif info.get("access_log_empty"):
        info["reason"] = "declared sealed custody access_log empty"
    elif errors:
        info["reason"] = "declared custody evidence invalid: " + ", ".join(
            sorted({err["code"] for err in errors})
        )
    else:
        info["reason"] = "no declared custody evidence supplied or validated"
    info["errors"] = errors
    return errors, info


def _load_custody_file(
    path_value: Any, root: Path
) -> tuple[list[Any] | None, str | None, list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    if path_value is None:
        return None, None, errors
    path = Path(path_value)
    if not path.is_absolute():
        path = root / path
    rel = _rel(path, root)
    if _is_sealed_path(path):
        return (
            None,
            rel,
            [
                {
                    "code": "invalid_custody",
                    "detail": f"sealed-label/expected-output path may not be opened: {rel}",
                }
            ],
        )
    if not path.is_file():
        return None, rel, [{"code": "invalid_custody", "detail": f"custody file not found: {rel}"}]
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return (
            None,
            rel,
            [
                {
                    "code": "invalid_custody",
                    "detail": f"unreadable custody file {rel}: {type(exc).__name__}: {exc}",
                }
            ],
        )
    if isinstance(raw, dict) and set(raw) == {"custody"}:
        raw = raw["custody"]
    if not isinstance(raw, list):
        return (
            None,
            rel,
            [
                {
                    "code": "invalid_custody",
                    "detail": "custody file must be a list or {custody:[...]}",
                }
            ],
        )
    return raw, rel, errors


def _scan_declared_evidence(
    root: Path,
    cases: list[dict[str, Any]],
    se00_manifest_path: Any,
    se00_custody_path: Any,
    now: Any,
) -> dict[str, Any]:
    by_id = {case["case_id"]: case for case in cases}
    default_manifest = {
        "supplied": False,
        "path": None,
        "schema_version": None,
        "valid": False,
        "structural_valid": False,
        "split_mapping_applied": False,
        "errors": [],
        "split_counts": {split: 0 for split in KNOWN_SPLITS},
        "mapped_case_ids": [],
        "unknown_case_ids": [],
        "case_ids": [],
        "unmanifested_inventory_case_ids": [],
        "coverage_valid": False,
        "custody_source": None,
        "checked_at": None,
        "reason": "no declared SE-00 manifest supplied",
    }
    default_custody = {
        "present": False,
        "declared": False,
        "valid": False,
        "expired": None,
        "access_log_empty": None,
        "split_sha_verified": False,
        "source": None,
        "checked_at": None,
        "reason": "no declared SE-00 manifest or custody evidence supplied",
        "custody_person": None,
        "split_sha256": None,
        "timestamp": None,
        "expiry": None,
        "errors": [],
    }
    if se00_manifest_path is None and se00_custody_path is None:
        return {"manifest": default_manifest, "custody": default_custody}
    now_dt, now_error = _resolve_now(now)
    if now_error is not None:
        return {
            "manifest": {
                **default_manifest,
                "errors": [{"code": "invalid_now", "detail": now_error}],
                "reason": "invalid now; declared evidence not evaluated",
            },
            "custody": {
                **default_custody,
                "errors": [{"code": "invalid_now", "detail": now_error}],
                "reason": "invalid now; declared evidence not evaluated",
            },
        }
    checked_at = now_dt.isoformat() if now_dt is not None else None
    external_custody, external_source, external_errors = _load_custody_file(se00_custody_path, root)
    if se00_manifest_path is not None:
        mpath = Path(se00_manifest_path)
        if not mpath.is_absolute():
            mpath = root / mpath
        rel = _rel(mpath, root)
        if _is_sealed_path(mpath):
            err = [
                {
                    "code": "invalid_manifest",
                    "detail": f"sealed-label/expected-output path may not be opened: {rel}",
                }
            ]
            return {
                "manifest": {
                    **default_manifest,
                    "supplied": True,
                    "path": rel,
                    "errors": err,
                    "reason": "declared SE-00 manifest path forbidden",
                },
                "custody": {
                    **default_custody,
                    "source": None,
                    "checked_at": checked_at,
                    "errors": [{"code": "manifest_invalid", "detail": "manifest path forbidden"}],
                    "reason": "declared SE-00 manifest path forbidden; sealed custody not verified",
                },
            }
        if not mpath.is_file():
            err = [{"code": "invalid_manifest", "detail": f"manifest file not found: {rel}"}]
            return {
                "manifest": {
                    **default_manifest,
                    "supplied": True,
                    "path": rel,
                    "errors": err,
                    "reason": "declared SE-00 manifest unreadable/missing",
                },
                "custody": {
                    **default_custody,
                    "source": None,
                    "checked_at": checked_at,
                    "errors": [{"code": "manifest_invalid", "detail": "manifest missing"}],
                    "reason": "declared SE-00 manifest missing; sealed custody not verified",
                },
            }
        try:
            raw = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            err = [
                {
                    "code": "invalid_manifest",
                    "detail": f"unreadable manifest {rel}: {type(exc).__name__}",
                }
            ]
            return {
                "manifest": {
                    **default_manifest,
                    "supplied": True,
                    "path": rel,
                    "errors": err,
                    "reason": "declared SE-00 manifest unreadable",
                },
                "custody": {
                    **default_custody,
                    "checked_at": checked_at,
                    "errors": [{"code": "manifest_invalid", "detail": "manifest unreadable"}],
                    "reason": "declared SE-00 manifest unreadable; sealed custody not verified",
                },
            }
        manifest_info, custody_info, _ = _validate_manifest_payload(
            raw,
            rel,
            by_id,
            external_custody if not external_errors else None,
            external_source,
            now_dt,
            checked_at,
        )
        if external_errors:
            manifest_info["errors"] = list(manifest_info["errors"]) + list(external_errors)
            manifest_info["valid"] = False
            custody_info["errors"] = list(custody_info["errors"]) + list(external_errors)
            custody_info["present"] = False
            custody_info["valid"] = False
            custody_info["reason"] = "declared --se00-custody file invalid"
        return {"manifest": manifest_info, "custody": custody_info}
    # custody-only input (no manifest): shape/expiry/access-log validated; split hash unverified
    if external_errors:
        return {
            "manifest": {**default_manifest, "checked_at": checked_at},
            "custody": {
                **default_custody,
                "source": external_source,
                "checked_at": checked_at,
                "errors": external_errors,
                "reason": "declared custody evidence invalid: "
                + ", ".join(sorted({err["code"] for err in external_errors})),
            },
        }
    custody_errors, custody_info = _validate_custody_records(
        external_custody,
        split_hashes=None,
        now_dt=now_dt,
        checked_at=checked_at,
        source=external_source,
    )
    custody_info["split_sha_verified"] = False
    if custody_info["present"]:
        custody_info["reason"] = (
            "declared sealed custody evidence present; split hash unverified (no manifest)"
        )
    return {
        "manifest": {**default_manifest, "checked_at": checked_at},
        "custody": custody_info,
    }


def _family_metrics(cases: list[dict[str, Any]]) -> dict[str, Any]:
    explicit_cases = [
        case
        for case in cases
        if case["family_basis"] == _EXPLICIT_FAMILY_BASIS and case["binary_family_id"]
    ]
    product_cases = [
        case
        for case in cases
        if case["family_basis"] == _PRODUCT_FAMILY_BASIS and case["binary_family_id"]
    ]
    fallback_cases = [
        case
        for case in cases
        if case["family_basis"] in _FALLBACK_FAMILY_BASES and case["binary_family_id"]
    ]
    a_line_cases = [
        case
        for case in cases
        if case["binary_family_id"]
        and (
            case["family_basis"] == _A_LINE_PENDING_BASIS or case.get("source") == "benchmark_aline"
        )
    ]
    other_cases = [
        case
        for case in cases
        if case["binary_family_id"]
        and case not in explicit_cases
        and case not in product_cases
        and case not in fallback_cases
        and case not in a_line_cases
    ]

    def uniq(items: list[dict[str, Any]]) -> list[str]:
        return sorted({str(item["binary_family_id"]) for item in items})

    explicit_families = uniq(explicit_cases)
    product_families = uniq(product_cases)
    fallback_families = uniq(fallback_cases)
    a_line_families = uniq(a_line_cases)
    other_families = uniq(other_cases)
    return {
        "resolved_families": sorted(
            {case["binary_family_id"] for case in cases if case["binary_family_id"]}
        ),
        "explicit_families": explicit_families,
        "product_families": product_families,
        "fallback_families": fallback_families,
        "a_line_pending_families": a_line_families,
        "other_families": other_families,
        "explicit_family_count": len(explicit_families),
        "product_family_count": len(product_families),
        "fallback_family_count": len(fallback_families),
        "a_line_pending_family_count": len(a_line_families),
        "other_family_count": len(other_families),
        "explicit_family_case_count": len(explicit_cases),
        "product_family_case_count": len(product_cases),
        "fallback_family_case_count": len(fallback_cases),
        "a_line_pending_family_case_count": len(a_line_cases),
        "other_family_case_count": len(other_cases),
    }


def _global_gaps(
    cases: list[dict[str, Any]],
    split_counts: dict[str, int],
    custody_info: dict[str, Any],
    manifest_info: dict[str, Any],
    family_metrics: dict[str, Any],
) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    sealed_count = split_counts.get("sealed_final_test", 0)
    if sealed_count == 0:
        gaps.append(
            {
                "code": "sealed_final_test_missing",
                "detail": "no declared split metadata mapped; sealed_final_test cases = 0",
            }
        )
    if sealed_count < SE00_MIN_SEALED_FINAL_TEST_CASES:
        gaps.append(
            {
                "code": "sealed_target_shortfall",
                "minimum": SE00_MIN_SEALED_FINAL_TEST_CASES,
                "actual": sealed_count,
                "shortfall": SE00_MIN_SEALED_FINAL_TEST_CASES - sealed_count,
            }
        )
    if not custody_info.get("present"):
        gaps.append(
            {
                "code": "sealed_custody_missing",
                "detail": custody_info.get("reason")
                or "no declared sealed custody evidence validated",
            }
        )
    elif not custody_info.get("split_sha_verified"):
        gaps.append(
            {
                "code": "sealed_custody_split_hash_unverified",
                "detail": (
                    "custody supplied without a declared manifest; "
                    "sealed split hash could not be verified"
                ),
            }
        )
    if manifest_info.get("supplied") and manifest_info.get("errors"):
        gaps.append(
            {
                "code": "se00_manifest_invalid",
                "error_codes": sorted({err["code"] for err in manifest_info["errors"]}),
                "detail": manifest_info.get("reason") or "declared SE-00 manifest invalid",
            }
        )
    if custody_info.get("errors") and not custody_info.get("present"):
        gaps.append(
            {
                "code": "sealed_custody_invalid",
                "error_codes": sorted({err["code"] for err in custody_info["errors"]}),
                "detail": custody_info.get("reason") or "declared custody evidence invalid",
            }
        )
    defect_count = len({_defect_key(case) for case in cases if _defect_key(case) != "UNRESOLVED"})
    if defect_count < SE00_MIN_DEFECT_CLASSES:
        gaps.append(
            {
                "code": "defect_classes_minimum_unmet",
                "count": defect_count,
                "minimum": SE00_MIN_DEFECT_CLASSES,
                "detail": "resolved defect classes below the SE-00 minimum",
            }
        )
    unmanifested_ids = list(manifest_info.get("unmanifested_inventory_case_ids") or [])
    if unmanifested_ids:
        gaps.append(
            {
                "code": "inventory_case_not_in_manifest",
                "count": len(unmanifested_ids),
                "case_ids": unmanifested_ids[:10],
                "detail": "inventory cases absent from declared SE-00 manifest",
            }
        )
    if family_metrics["explicit_family_count"] < SE00_MIN_BINARY_FAMILIES:
        gaps.append(
            {
                "code": "binary_families_explicit_minimum_unmet",
                "count": family_metrics["explicit_family_count"],
                "minimum": SE00_MIN_BINARY_FAMILIES,
                "fallback_family_count": family_metrics["fallback_family_count"],
                "product_family_count": family_metrics["product_family_count"],
                "a_line_pending_family_count": family_metrics["a_line_pending_family_count"],
                "detail": "only explicit binary_family_id families count toward the SE-00 minimum",
            }
        )
    prepared_supported = sum(1 for case in cases if case["prepared"] and case["supported"])
    if prepared_supported < SE00_MIN_SEALED_FINAL_TEST_CASES:
        gaps.append(
            {
                "code": "prepared_supported_candidate_shortfall",
                "detail": (
                    "not a sealed assignment; upper bound of prepared+supported candidates "
                    f"is {prepared_supported} < {SE00_MIN_SEALED_FINAL_TEST_CASES}"
                ),
                "actual": prepared_supported,
                "shortfall": SE00_MIN_SEALED_FINAL_TEST_CASES - prepared_supported,
            }
        )
    counter = Counter(gap for case in cases for gap in case["gaps"])
    for gap, count in sorted(counter.items()):
        gaps.append({"code": gap, "count": count})
    return gaps


def _new_case(case_id: str, source: str, case_dir: Path, root: Path) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "source": source,
        "case_dir": _rel(case_dir, root),
        "metadata_files": [],
        "binary_path": None,
        "binary_sha256": None,
        "binary_sha256_actual": None,
        "binary_sha256_declared": None,
        "binary_sha256_declared_values": [],
        "binary_sha256_verified": False,
        "binary_family_id": None,
        "family_basis": None,
        "family_ambiguous": False,
        "family_candidates": [],
        "defect_class": None,
        "defect_class_candidates": [],
        "defect_class_ambiguous": False,
        "cwe": [],
        "source_provenance": [],
        "provenance_present": False,
        "license_present": False,
        "license_evidence": [],
        "poc_license": None,
        "contract_path": None,
        "contract_sha256": None,
        "input_path": None,
        "input_sha256": None,
        "oracle_version": None,
        "oracle_version_candidates": [],
        "oracle_artifacts_present": False,
        "prepared": False,
        "supported": False,
        "unsupported_reason": None,
        "split": None,
        "split_source": None,
        "gaps": [],
        "notes": [],
    }


def _add_gap(case: dict[str, Any], gap: str) -> None:
    if gap not in case["gaps"]:
        case["gaps"].append(gap)


def _inspect_binary(
    case: dict[str, Any],
    root: Path,
    candidates: list[Path],
    declared_shas: list[Any],
    errors: list[dict[str, str]],
) -> bool:
    existing: Path | None = None
    for candidate in candidates:
        if candidate is None or _is_sealed_path(candidate):
            continue
        if candidate.is_file():
            existing = candidate
            break
    declared: list[str] = []
    for value in declared_shas:
        sha = _as_hex(value)
        if sha and sha not in declared:
            declared.append(sha)
    actual = _sha256_file(existing, root, errors) if existing else None
    case["binary_path"] = _rel(existing, root) if existing else None
    case["binary_sha256_actual"] = actual
    case["binary_sha256_declared_values"] = declared
    if declared:
        case["binary_sha256_declared"] = declared[0]
    if len(declared) > 1:
        _add_gap(case, "binary_sha_conflict")
    if existing is None:
        _add_gap(case, "missing_binary")
        case["binary_sha256"] = declared[0] if len(declared) == 1 else None
        if not declared:
            _add_gap(case, "missing_binary_sha")
        return False
    if actual is None:
        _add_gap(case, "unreadable_binary")
        case["binary_sha256"] = declared[0] if len(declared) == 1 else None
        return False
    case["binary_sha256"] = actual
    if not declared:
        _add_gap(case, "binary_sha_not_declared")
        return True
    if len(declared) == 1 and declared[0] == actual:
        case["binary_sha256_verified"] = True
        return True
    case["binary_sha256_verified"] = False
    if len(declared) == 1:
        _add_gap(case, "binary_sha_mismatch")
    return True


def _inspect_contract_input(
    case: dict[str, Any],
    case_dir: Path,
    root: Path,
    errors: list[dict[str, str]],
) -> None:
    contract = case_dir / "contract.json"
    if contract.is_file():
        case["contract_path"] = _rel(contract, root)
        case["contract_sha256"] = _sha256_file(contract, root, errors)
        if case["contract_sha256"] is None:
            _add_gap(case, "unreadable_contract")
        else:
            case["metadata_files"].append(_rel(contract, root))
    else:
        _add_gap(case, "missing_contract_sha")
    cases_file = case_dir / "cases" / "cases.json"
    if cases_file.is_file():
        case["input_path"] = _rel(cases_file, root)
        case["input_sha256"] = _sha256_file(cases_file, root, errors)
        if case["input_sha256"] is None:
            _add_gap(case, "unreadable_input")
        else:
            case["metadata_files"].append(_rel(cases_file, root))
    else:
        _add_gap(case, "missing_input_sha")
    case["oracle_artifacts_present"] = (case_dir / "oracle").is_dir() or (
        case_dir / "observations-original.json"
    ).is_file()


def _collect_license(
    case: dict[str, Any],
    metas: list[tuple[str, dict]],
    case_dir: Path,
    root: Path,
    errors: list[dict[str, str]],
    extra_evidence: list[str],
) -> None:
    evidence = list(extra_evidence)
    for label, meta in metas:
        for key in _LICENSE_KEYS:
            if key not in meta:
                continue
            value = meta[key]
            if isinstance(value, str) and value.strip():
                evidence.append(f"{label}:{key}={value.strip()}")
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and item.strip():
                        evidence.append(f"{label}:{key}={item.strip()}")
        poc = meta.get("poc")
        if isinstance(poc, dict) and _nonempty_str(poc.get("license")):
            case["poc_license"] = _nonempty_str(poc.get("license"))
    if case_dir.is_dir():
        for path in sorted(case_dir.iterdir()):
            if path.is_file() and path.name.lower().startswith(("license", "licence", "copying")):
                evidence.append(f"license_file:{_rel(path, root)}")
        readme = case_dir / "README.md"
        if readme.is_file():
            text = _read_text(readme, root, errors)
            if text:
                for line in text.splitlines():
                    match = _LICENSE_LINE.match(line)
                    if match:
                        evidence.append(f"readme:{_rel(readme, root)}:license={match.group(1)}")
    case["license_evidence"] = _unique_evidence(evidence)
    case["license_present"] = bool(case["license_evidence"])
    if not case["license_present"]:
        _add_gap(case, "missing_license")


def _collect_provenance(
    case: dict[str, Any],
    metas: list[tuple[str, dict]],
    case_dir: Path,
    root: Path,
    evidence_extra: list[str],
) -> None:
    evidence = list(evidence_extra)
    for label, meta in metas:
        provenance = meta.get("provenance")
        if isinstance(provenance, dict) and provenance:
            evidence.append(f"{label}:provenance")
        source = meta.get("source")
        if isinstance(source, dict) and (
            _as_hex(source.get("sha256")) or _nonempty_str(source.get("path"))
        ):
            evidence.append(f"{label}:source")
        source_ref = _nonempty_str(meta.get("source_ref"))
        source_sha = _as_hex(meta.get("source_sha256"))
        if source_ref and source_sha:
            evidence.append(f"{label}:source_ref+sha256")
        elif source_ref or source_sha:
            evidence.append(f"{label}:source_reference")
    # Exclude candidate/generic metadata: todo_reason, poc, nvd, cve, product,
    # build-script presence etc. are NOT provenance evidence.
    case["source_provenance"] = _unique_evidence(evidence)
    case["provenance_present"] = bool(case["source_provenance"])
    if not case["provenance_present"]:
        _add_gap(case, "missing_provenance")


def _collect_oracle(case: dict[str, Any], metas: list[tuple[str, dict]]) -> None:
    values: list[str] = []
    for _label, meta in metas:
        for key in _ORACLE_KEYS:
            value = _nonempty_str(meta.get(key))
            if value and value not in values:
                values.append(value)
    case["oracle_version_candidates"] = list(values)
    if len(values) > 1:
        # Conflicting metadata stays unresolved; never guess values[0].
        case["oracle_version"] = None
        _add_gap(case, "oracle_version_conflict")
    elif values:
        case["oracle_version"] = values[0]
    else:
        case["oracle_version"] = None
        _add_gap(case, "missing_oracle_version")


def _collect_defect(case: dict[str, Any], metas: list[tuple[str, dict]]) -> None:
    defect_values: list[str] = []
    cwe_values: set[str] = set()
    for _label, meta in metas:
        raw_defect = meta.get("defect_class")
        if isinstance(raw_defect, dict):
            for key in ("engine_class", "defect_class", "class"):
                value = _nonempty_str(raw_defect.get(key))
                if value and value not in defect_values:
                    defect_values.append(value)
            cwe_values.update(_normalize_cwe(raw_defect.get("cwe")))
            cwe_values.update(_normalize_cwe(raw_defect.get("cve_recorded_cwe")))
        else:
            value = _nonempty_str(raw_defect)
            if value and value not in defect_values:
                defect_values.append(value)
        for key in ("cwe", "engine_cwe", "juliet_cwe", "cwe_id", "cwe_ids"):
            cwe_values.update(_normalize_cwe(meta.get(key)))
    case["defect_class_candidates"] = list(defect_values)
    if len(defect_values) > 1:
        # Conflicting defect_class metadata stays unresolved; never guess values[0].
        case["defect_class"] = None
        case["defect_class_ambiguous"] = True
        _add_gap(case, "defect_class_conflict")
    elif defect_values:
        case["defect_class"] = defect_values[0]
    case["cwe"] = sorted(cwe_values)
    if not case["defect_class"] and not case["cwe"] and not case["defect_class_ambiguous"]:
        _add_gap(case, "missing_defect_class")


def _resolve_family(
    case: dict[str, Any],
    metas: list[tuple[str, dict]],
    products: list[tuple[str, str]],
) -> None:
    explicit: list[tuple[str, str, str]] = []
    for label, meta in metas:
        for key in _FAMILY_KEYS:
            value = _nonempty_str(meta.get(key))
            if value:
                explicit.append((label, key, value))
    explicit_values = sorted({value for _, _, value in explicit})
    if len(explicit_values) > 1:
        case["family_ambiguous"] = True
        case["family_candidates"] = explicit_values
        _add_gap(case, "ambiguous_family")
        return
    if len(explicit_values) == 1:
        case["binary_family_id"] = explicit_values[0]
        case["family_basis"] = "explicit"
        case["family_candidates"] = explicit_values
        return
    product_values = sorted({value for _, value in products})
    if len(product_values) > 1:
        case["family_ambiguous"] = True
        case["family_candidates"] = product_values
        _add_gap(case, "ambiguous_family")
        return
    if len(product_values) == 1:
        case["binary_family_id"] = product_values[0]
        case["family_basis"] = "product"
        case["family_candidates"] = product_values
        return
    if case["binary_sha256"]:
        case["binary_family_id"] = "binary:" + case["binary_sha256"]
        case["family_basis"] = "binary_sha_conservative"
        case["family_candidates"] = [case["binary_family_id"]]
        _add_gap(case, "family_not_explicit")
        return
    case["binary_family_id"] = "case:" + case["case_id"]
    case["family_basis"] = "case_identity_conservative"
    case["family_candidates"] = [case["binary_family_id"]]
    _add_gap(case, "family_not_explicit")


def _collect_products(metas: list[tuple[str, dict]]) -> list[tuple[str, str]]:
    products: list[tuple[str, str]] = []
    for label, meta in metas:
        value = _nonempty_str(meta.get("product"))
        if value:
            products.append((label, value))
    return products


def _scan_fixtures(root: Path, errors: list[dict[str, str]]) -> list[dict[str, Any]]:
    base = root / "fixtures"
    if not base.is_dir():
        errors.append({"path": "fixtures", "error": "source directory missing"})
        return []
    registry_path = base / "registry.json"
    registry = _read_json(registry_path, root, errors)
    registry_entries: dict[str, dict] = {}
    if isinstance(registry, dict) and isinstance(registry.get("fixtures"), list):
        for entry in registry["fixtures"]:
            if isinstance(entry, dict) and _nonempty_str(entry.get("fixture_id")):
                registry_entries[_nonempty_str(entry["fixture_id"]) or ""] = entry
    dirs = sorted(
        path
        for path in base.iterdir()
        if path.is_dir()
        and path.name not in _RESERVED_METADATA_NAMES
        and not path.name.startswith(".")
    )
    fixture_ids = sorted(set(registry_entries) | {path.name for path in dirs})
    cases: list[dict[str, Any]] = []
    for fixture_id in fixture_ids:
        case_dir = base / fixture_id
        case = _new_case(fixture_id, "fixtures", case_dir, root)
        registry_entry = registry_entries.get(fixture_id)
        if registry_entry is None:
            _add_gap(case, "missing_registry_entry")
        if not case_dir.is_dir():
            _add_gap(case, "missing_case_dir")
        manifest_path = case_dir / "fixture-manifest.json"
        err_before = len(errors)
        manifest = _read_json(manifest_path, root, errors) if case_dir.is_dir() else None
        contract_path = case_dir / "contract.json"
        contract = _read_json(contract_path, root, errors) if case_dir.is_dir() else None
        if len(errors) > err_before:
            _add_gap(case, "unreadable_metadata")
        metas = _metadata_dicts(
            [
                ("fixture-manifest.json", manifest),
                ("contract.json", contract),
                ("fixtures/registry.json", registry_entry),
            ]
        )
        if manifest_path.is_file():
            case["metadata_files"].append(_rel(manifest_path, root))
        if contract_path.is_file():
            case["metadata_files"].append(_rel(contract_path, root))
        if registry_path.is_file():
            case["metadata_files"].append(_rel(registry_path, root))
        binary_paths: list[Path] = []
        declared_shas: list[Any] = []
        if isinstance(manifest, dict):
            binary = manifest.get("binary")
            if isinstance(binary, dict):
                raw_binary_path = binary.get("path")
                safe_binary = _safe_child(case_dir, raw_binary_path)
                if safe_binary is not None:
                    binary_paths.append(safe_binary)
                elif _nonempty_str(raw_binary_path):
                    _add_gap(case, "invalid_binary_path")
                declared_shas.append(binary.get("sha256"))
        if isinstance(contract, dict):
            declared_shas.append(contract.get("binary_sha256"))
        binary_paths.append(case_dir / "vuln.elf")
        _inspect_binary(
            case,
            root,
            [path for path in binary_paths if path is not None],
            declared_shas,
            errors,
        )
        _inspect_contract_input(case, case_dir, root, errors)
        _collect_license(case, metas, case_dir, root, errors, [])
        _collect_provenance(case, metas, case_dir, root, [])
        _collect_oracle(case, metas)
        _collect_defect(case, metas)
        _resolve_family(case, metas, _collect_products(metas))
        _collect_declared_split(case, metas)
        explicit_unsupported = None
        evidence = registry_entry.get("evidence") if isinstance(registry_entry, dict) else None
        if evidence == "static_only":
            explicit_unsupported = (
                "registry evidence=static_only: no audited repair primitive; analysis-only fixture"
            )
        if isinstance(manifest, dict) and manifest.get("status") == "unsupported":
            explicit_unsupported = (
                _nonempty_str(manifest.get("unsupported_reason")) or explicit_unsupported
            )
        if registry_entry is None:
            explicit_unsupported = (
                "fixture is not registered in fixtures/registry.json; "
                "unregistered cases do not count as prepared/supported"
            )
        prepared = (
            registry_entry is not None
            and case["binary_sha256_actual"] is not None
            and case["contract_sha256"] is not None
            and case["input_sha256"] is not None
            and isinstance(manifest, dict)
            and isinstance(contract, dict)
        )
        supported = prepared and explicit_unsupported is None
        case["prepared"] = prepared
        case["supported"] = supported
        case["unsupported_reason"] = explicit_unsupported
        if not prepared:
            _add_gap(case, "not_prepared")
        if not supported and explicit_unsupported:
            _add_gap(case, "unsupported")
        cases.append(case)
    return cases


def _scan_bline(root: Path, errors: list[dict[str, str]]) -> list[dict[str, Any]]:
    base = root / "benchmark" / "b-line"
    if not base.is_dir():
        errors.append({"path": "benchmark/b-line", "error": "source directory missing"})
        return []
    manifest_path = base / "manifest.json"
    manifest = _read_json(manifest_path, root, errors)
    if not isinstance(manifest, dict):
        manifest = {}
    sources = manifest.get("sources") if isinstance(manifest.get("sources"), dict) else {}
    juliet_source = sources.get("juliet") if isinstance(sources, dict) else None
    juliet_license = None
    if isinstance(juliet_source, dict) and _nonempty_str(juliet_source.get("license")):
        juliet_license = _nonempty_str(juliet_source.get("license"))
    juliet_entries: dict[str, dict] = {}
    if isinstance(manifest.get("juliet_cases"), list):
        for entry in manifest["juliet_cases"]:
            if isinstance(entry, dict) and _nonempty_str(entry.get("case_id")):
                juliet_entries[_nonempty_str(entry["case_id"]) or ""] = entry
    cases_dir = base / "cases"
    dirs: dict[str, Path] = {}
    if cases_dir.is_dir():
        for path in sorted(cases_dir.iterdir()):
            if path.is_dir() and not path.name.startswith("_"):
                dirs[path.name] = path
    case_ids = sorted(set(juliet_entries) | set(dirs))
    cases: list[dict[str, Any]] = []
    for case_id in case_ids:
        case_dir = dirs.get(case_id, cases_dir / case_id)
        case = _new_case(case_id, "benchmark_bline", case_dir, root)
        entry = juliet_entries.get(case_id)
        if entry is None:
            _add_gap(case, "not_in_manifest")
        if not case_dir.is_dir():
            _add_gap(case, "missing_case_dir")
        manifest_mf = case_dir / "fixture-manifest.json"
        manifest_contract = case_dir / "contract.json"
        unsupported_path = case_dir / "unsupported.json"
        err_before = len(errors)
        fixture_manifest = _read_json(manifest_mf, root, errors) if case_dir.is_dir() else None
        contract = _read_json(manifest_contract, root, errors) if case_dir.is_dir() else None
        unsupported = _read_json(unsupported_path, root, errors) if case_dir.is_dir() else None
        if len(errors) > err_before:
            _add_gap(case, "unreadable_metadata")
        if manifest_mf.is_file():
            case["metadata_files"].append(_rel(manifest_mf, root))
        if manifest_contract.is_file():
            case["metadata_files"].append(_rel(manifest_contract, root))
        if unsupported_path.is_file():
            case["metadata_files"].append(_rel(unsupported_path, root))
        if manifest_path.is_file():
            case["metadata_files"].append(_rel(manifest_path, root))
        manifest_entry = entry if isinstance(entry, dict) else {}
        metas = _metadata_dicts(
            [
                (f"benchmark/b-line/manifest.json:juliet_cases[{case_id}]", manifest_entry),
                ("fixture-manifest.json", fixture_manifest),
                ("contract.json", contract),
            ]
        )
        binary_paths: list[Path] = []
        declared_shas: list[Any] = []
        if isinstance(fixture_manifest, dict):
            binary = fixture_manifest.get("binary")
            if isinstance(binary, dict):
                raw_binary_path = binary.get("path")
                safe = _safe_child(case_dir, raw_binary_path)
                if safe:
                    binary_paths.append(safe)
                elif _nonempty_str(raw_binary_path):
                    _add_gap(case, "invalid_binary_path")
                declared_shas.append(binary.get("sha256"))
        if isinstance(manifest_entry.get("binary"), dict):
            binary = manifest_entry["binary"]
            raw_binary_path = binary.get("path")
            safe = _safe_child(base, raw_binary_path)
            if safe:
                binary_paths.append(safe)
            elif _nonempty_str(raw_binary_path):
                _add_gap(case, "invalid_binary_path")
            declared_shas.append(binary.get("sha256"))
        if isinstance(contract, dict):
            declared_shas.append(contract.get("binary_sha256"))
        binary_paths.append(case_dir / "vuln.elf")
        _inspect_binary(
            case,
            root,
            [path for path in binary_paths if path is not None],
            declared_shas,
            errors,
        )
        _inspect_contract_input(case, case_dir, root, errors)
        extra_license: list[str] = []
        is_juliet = bool(entry) and (
            _nonempty_str(manifest_entry.get("corpus")) is not None or case_id.startswith("juliet-")
        )
        if is_juliet and juliet_license:
            extra_license.append(
                "corpus_license:benchmark/b-line/manifest.json:sources.juliet.license="
                + juliet_license
            )
        _collect_license(case, metas, case_dir, root, errors, extra_license)
        _collect_provenance(case, metas, case_dir, root, [])
        _collect_oracle(case, metas)
        _collect_defect(case, metas)
        _resolve_family(case, metas, _collect_products(metas))
        _collect_declared_split(case, metas)
        manifest_status = _nonempty_str(manifest_entry.get("status"))
        unsupported_status = None
        unsupported_reason = None
        if isinstance(unsupported, dict):
            unsupported_status = _nonempty_str(unsupported.get("status"))
            unsupported_reason = _nonempty_str(unsupported.get("unsupported_reason"))
        if isinstance(fixture_manifest, dict) and fixture_manifest.get("status") == "unsupported":
            unsupported_status = "unsupported"
            unsupported_reason = unsupported_reason or _nonempty_str(
                fixture_manifest.get("unsupported_reason")
            )
        if manifest_status == "compiled" and unsupported_status == "unsupported":
            _add_gap(case, "status_conflict")
        elif manifest_status == "unsupported":
            unsupported_status = "unsupported"
        is_unsupported = unsupported_status == "unsupported"
        unmanifested = entry is None
        if unmanifested and unsupported_reason is None:
            unsupported_reason = (
                "case is not listed in benchmark/b-line/manifest.json juliet_cases; "
                "unmanifested cases do not count as prepared/supported"
            )
        prepared = (
            not is_unsupported
            and not unmanifested
            and case["binary_sha256_actual"] is not None
            and case["contract_sha256"] is not None
            and case["input_sha256"] is not None
            and isinstance(fixture_manifest, dict)
            and isinstance(contract, dict)
        )
        supported = prepared and not is_unsupported
        case["prepared"] = prepared
        case["supported"] = supported
        case["unsupported_reason"] = (
            unsupported_reason if (is_unsupported or unmanifested) else None
        )
        if not prepared:
            _add_gap(case, "not_prepared")
        if not supported:
            _add_gap(case, "unsupported")
        cases.append(case)
    return cases


def _scan_cve(
    root: Path, errors: list[dict[str, str]]
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    base = root / "benchmark" / "b-line"
    manifest_path = base / "manifest.json"
    manifest = _read_json(manifest_path, root, errors) if manifest_path.is_file() else None
    if not isinstance(manifest, dict):
        manifest = {}
    candidates: dict[str, dict] = {}
    if isinstance(manifest.get("cve_candidates"), list):
        for entry in manifest["cve_candidates"]:
            if isinstance(entry, dict) and _nonempty_str(entry.get("cve")):
                candidates[_nonempty_str(entry["cve"]).upper()] = entry
    spec_path = base / "cve" / "candidates-spec.json"
    spec = _read_json(spec_path, root, errors) if spec_path.is_file() else None
    spec_by_cve: dict[str, dict] = {}
    if isinstance(spec, list):
        for entry in spec:
            if isinstance(entry, dict) and _nonempty_str(entry.get("cve")):
                spec_by_cve[_nonempty_str(entry["cve"]).upper()] = entry
    poc_path = base / "cve" / "poc-evidence.json"
    poc_data = _read_json(poc_path, root, errors) if poc_path.is_file() else None
    poc_by_cve: dict[str, dict] = {}
    if isinstance(poc_data, dict) and isinstance(poc_data.get("records"), list):
        for entry in poc_data["records"]:
            if isinstance(entry, dict) and _nonempty_str(entry.get("cve")):
                poc_by_cve[_nonempty_str(entry["cve"]).upper()] = entry
    nvd_path = base / "cve" / "nvd-cve-2.0.json"
    nvd_data = _read_json(nvd_path, root, errors) if nvd_path.is_file() else None
    nvd_by_cve: dict[str, dict] = {}
    if isinstance(nvd_data, dict) and isinstance(nvd_data.get("records"), list):
        for entry in nvd_data["records"]:
            if isinstance(entry, dict) and _nonempty_str(entry.get("cve")):
                nvd_by_cve[_nonempty_str(entry["cve"]).upper()] = entry
    cases_cve = base / "cases-cve"
    dirs: dict[str, Path] = {}
    if cases_cve.is_dir():
        for path in sorted(cases_cve.iterdir()):
            if path.is_dir() and path.name.upper().startswith("CVE-"):
                dirs[path.name.upper()] = path
    cves = sorted(
        set(candidates) | set(spec_by_cve) | set(poc_by_cve) | set(nvd_by_cve) | set(dirs)
    )
    out: list[dict[str, Any]] = []
    for cve in cves:
        case_dir = dirs.get(cve, cases_cve / cve)
        candidate = candidates.get(cve) or {}
        spec_entry = spec_by_cve.get(cve) or {}
        poc_entry = poc_by_cve.get(cve) or {}
        nvd_entry = nvd_by_cve.get(cve) or {}
        case_id = cve
        contract_path = case_dir / "contract.json"
        err_before = len(errors)
        contract = _read_json(contract_path, root, errors) if case_dir.is_dir() else None
        site_path = case_dir / "site-info.json"
        site_info = _read_json(site_path, root, errors) if case_dir.is_dir() else None
        unsupported_path = case_dir / "unsupported.md"
        unsupported_text = (
            _read_text(unsupported_path, root, errors) if unsupported_path.is_file() else None
        )
        metadata_error = len(errors) > err_before
        if isinstance(contract, dict) and _nonempty_str(contract.get("fixture_id")):
            case_id = _nonempty_str(contract["fixture_id"]) or cve
        elif isinstance(site_info, dict) and _nonempty_str(site_info.get("fixture_id")):
            case_id = _nonempty_str(site_info["fixture_id"]) or cve
        case = _new_case(case_id, "benchmark_cve", case_dir, root)
        case["cve"] = cve
        if metadata_error:
            _add_gap(case, "unreadable_metadata")
        metadata_entries: list[tuple[str, Any]] = [
            (f"benchmark/b-line/manifest.json:cve_candidates[{cve}]", candidate),
            ("benchmark/b-line/cve/candidates-spec.json", spec_entry),
            ("benchmark/b-line/cve/poc-evidence.json", poc_entry),
            ("benchmark/b-line/cve/nvd-cve-2.0.json", nvd_entry),
            ("contract.json", contract),
            ("site-info.json", site_info),
        ]
        metas = _metadata_dicts(metadata_entries)
        for label, value in metadata_entries:
            if isinstance(value, dict) and value:
                path = label.split(":", 1)[0]
                if (root / path).is_file():
                    case["metadata_files"].append(path)
        if case_dir.is_dir():
            for name in ("contract.json", "site-info.json", "unsupported.md"):
                if (case_dir / name).is_file():
                    case["metadata_files"].append(_rel(case_dir / name, root))
        binary_paths: list[Path] = []
        declared_shas: list[Any] = []
        if isinstance(contract, dict):
            declared_shas.append(contract.get("binary_sha256"))
            raw_target = contract.get("target_binary")
            target_path: Any = None
            if isinstance(raw_target, dict):
                target_path = raw_target.get("path")
                if target_path is None:
                    _add_gap(case, "invalid_target_binary_path")
            elif isinstance(raw_target, str):
                target_path = raw_target
            elif raw_target is not None:
                _add_gap(case, "invalid_target_binary_path")
            if target_path is not None:
                safe_target = _safe_child(case_dir, target_path)
                if safe_target is not None:
                    binary_paths.append(safe_target)
                elif (
                    not isinstance(target_path, str)
                    or target_path.strip()
                    or isinstance(raw_target, dict)
                ):
                    _add_gap(case, "invalid_target_binary_path")
        binary_paths.append(case_dir / "vuln.elf")
        _inspect_binary(
            case,
            root,
            [path for path in binary_paths if path is not None],
            declared_shas,
            errors,
        )
        _inspect_contract_input(case, case_dir, root, errors)
        _collect_license(case, metas, case_dir, root, errors, [])
        _collect_provenance(case, metas, case_dir, root, [])
        _collect_oracle(case, metas)
        _collect_defect(case, metas)
        _resolve_family(case, metas, _collect_products(metas))
        _collect_declared_split(case, metas)
        unsupported_reason = None
        repair_status = None
        if isinstance(site_info, dict):
            repair_status = _nonempty_str(site_info.get("repair_status"))
        if isinstance(contract, dict):
            repair_status = _nonempty_str(contract.get("repair_status")) or repair_status
            unsupported_reason = _nonempty_str(contract.get("repair_status_reason"))
        if isinstance(site_info, dict):
            unsupported_reason = unsupported_reason or _nonempty_str(
                site_info.get("repair_status_reason")
            )
        if unsupported_text:
            lines = [
                line.strip()
                for line in unsupported_text.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            if lines and unsupported_reason is None:
                unsupported_reason = " ".join(lines[:2])[:500]
        candidate_status = _nonempty_str(candidate.get("status")) or _nonempty_str(
            spec_entry.get("status")
        )
        todo_reason = _nonempty_str(candidate.get("todo_reason"))
        is_built = (
            contract is not None
            and case["binary_sha256_actual"] is not None
            and case["input_sha256"] is not None
        )
        is_unsupported = repair_status in ("unsupported", "rejected", "failed") or bool(
            unsupported_path.is_file()
        )
        cve_registered = bool(candidate or spec_entry or poc_entry or nvd_entry)
        if not cve_registered:
            _add_gap(case, "unregistered_cve")
            if unsupported_reason is None:
                unsupported_reason = (
                    "CVE case is not registered in CVE candidate/spec/poc/nvd metadata; "
                    "unregistered cases do not count as prepared/supported"
                )
        prepared = is_built and not unsupported_path.is_file() and cve_registered
        supported = prepared and not is_unsupported
        if not is_built and unsupported_reason is None:
            parts = ["candidate not built"]
            if candidate_status:
                parts.append("status=" + candidate_status)
            if todo_reason:
                parts.append(todo_reason)
            unsupported_reason = "; ".join(parts)
        if unsupported_path.is_file() and not is_built:
            prepared = False
        case["prepared"] = prepared
        case["supported"] = supported
        case["unsupported_reason"] = (
            unsupported_reason if (is_unsupported or not cve_registered or not is_built) else None
        )
        if not prepared:
            _add_gap(case, "not_prepared")
        if not supported:
            _add_gap(case, "unsupported")
        out.append(case)
    counts = {
        "manifest_candidates": len(candidates),
        "spec_candidates": len(spec_by_cve),
        "poc_records": len(poc_by_cve),
        "nvd_records": len(nvd_by_cve),
        "case_dirs": len(dirs),
    }
    return out, counts


def _defect_key(case: dict[str, Any]) -> str:
    if case.get("defect_class_ambiguous"):
        return "UNRESOLVED"
    if case["defect_class"]:
        return str(case["defect_class"])
    if case["cwe"]:
        return "/".join(case["cwe"])
    return "UNRESOLVED"


def collect_inventory(
    repo_root: str | Path,
    *,
    se00_manifest_path: str | Path | None = None,
    se00_custody_path: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Scan repository metadata read-only and return inventory + readiness.

    Declared SE-00 split/custody evidence is read only when explicitly supplied
    (se00_manifest_path / se00_custody_path) or declared in per-case metadata
    fields; nothing is invented when it is absent. Per-case/global split counts,
    sealed custody presence and the explicit-family minimum are computed only
    from validated declarations. When declared manifest/custody evidence is
    supplied, an explicit now is required (ValueError otherwise; no wall-clock
    fallback). Every reported gap/error blocks readiness; every inventory case
    must have exactly one split; unmanifested/unregistered cases never count as
    prepared/supported; supplied manifest per-case hashes must match actual
    binary/contract/cases.json bytes and cover all inventory cases.
    """
    root = Path(repo_root).resolve()
    declared_requested = se00_manifest_path is not None or se00_custody_path is not None
    if now is not None or declared_requested:
        _, now_error = _resolve_now(now)
        if now_error is not None:
            raise ValueError(now_error)
    errors: list[dict[str, str]] = []
    cases: list[dict[str, Any]] = []
    cases.extend(_scan_fixtures(root, errors))
    cases.extend(_scan_bline(root, errors))
    cve_cases, cve_counts = _scan_cve(root, errors)
    cases.extend(cve_cases)
    cases.sort(key=lambda case: (case["source"], case["case_id"]))
    for case in cases:
        case["metadata_files"] = _unique_evidence(case["metadata_files"])
    declared = _scan_declared_evidence(root, cases, se00_manifest_path, se00_custody_path, now)
    manifest_info = declared["manifest"]
    custody_info = declared["custody"]
    if manifest_info.get("supplied"):
        manifest_case_ids = set(manifest_info.get("case_ids") or [])
        for case in cases:
            if case["case_id"] not in manifest_case_ids:
                _add_gap(case, "not_in_se00_manifest")
                case["prepared"] = False
                case["supported"] = False
                if not case.get("unsupported_reason"):
                    case["unsupported_reason"] = (
                        "case is not registered in the declared SE-00 manifest; "
                        "unmanifested cases do not count as prepared/supported"
                    )
    for case in cases:
        if case["split"] is None:
            _add_gap(case, "missing_split")
    split_counts = {
        split: sum(1 for case in cases if case["split"] == split) for split in KNOWN_SPLITS
    }
    sealed_custody_present = bool(custody_info.get("present"))
    family_metrics = _family_metrics(cases)
    families = family_metrics["resolved_families"]
    defect_keys = sorted({_defect_key(case) for case in cases if _defect_key(case) != "UNRESOLVED"})
    family_counts = Counter(case["binary_family_id"] for case in cases if case["binary_family_id"])
    defect_counts = Counter(
        _defect_key(case) for case in cases if _defect_key(case) != "UNRESOLVED"
    )
    prepared_supported = [case for case in cases if case["prepared"] and case["supported"]]
    prepared_supported_families = sorted(
        {case["binary_family_id"] for case in prepared_supported if case["binary_family_id"]}
    )
    prepared_supported_defects = sorted(
        {_defect_key(case) for case in prepared_supported if _defect_key(case) != "UNRESOLVED"}
    )
    gap_counter = Counter(gap for case in cases for gap in case["gaps"])
    metadata_complete = [
        case
        for case in cases
        if case["binary_sha256_verified"]
        and case["contract_sha256"]
        and case["input_sha256"]
        and case["license_present"]
        and case["provenance_present"]
        and case["oracle_version"]
        and case["binary_family_id"]
        and case["family_basis"] not in ("binary_sha_conservative", "case_identity_conservative")
        and _defect_key(case) != "UNRESOLVED"
        and case["prepared"]
        and case["supported"]
    ]
    source_counts = Counter(case["source"] for case in cases)
    prepared_count = sum(1 for case in cases if case["prepared"])
    supported_count = sum(1 for case in cases if case["supported"])
    summary = {
        "total_cases": len(cases),
        "cases_by_source": dict(sorted(source_counts.items())),
        "prepared_cases": prepared_count,
        "supported_cases": supported_count,
        "prepared_supported_cases": len(prepared_supported),
        "metadata_complete_supported_cases": len(metadata_complete),
        "distinct_family_count": len(families),
        "resolved_family_count": len(families),
        "explicit_family_count": family_metrics["explicit_family_count"],
        "product_family_count": family_metrics["product_family_count"],
        "fallback_family_count": family_metrics["fallback_family_count"],
        "a_line_pending_family_count": family_metrics["a_line_pending_family_count"],
        "other_family_count": family_metrics["other_family_count"],
        "explicit_family_case_count": family_metrics["explicit_family_case_count"],
        "product_family_case_count": family_metrics["product_family_case_count"],
        "fallback_family_case_count": family_metrics["fallback_family_case_count"],
        "a_line_pending_family_case_count": family_metrics["a_line_pending_family_case_count"],
        "other_family_case_count": family_metrics["other_family_case_count"],
        "family_not_explicit_case_count": gap_counter.get("family_not_explicit", 0),
        "distinct_defect_class_count": len(defect_keys),
        "prepared_supported_distinct_family_count": len(prepared_supported_families),
        "prepared_supported_distinct_defect_class_count": len(prepared_supported_defects),
        "distinct_binary_sha256_count": len(
            {case["binary_sha256_actual"] for case in cases if case["binary_sha256_actual"]}
        ),
        "binary_sha_verified_cases": sum(1 for case in cases if case["binary_sha256_verified"]),
        "contract_sha_available_cases": sum(
            1 for case in cases if case["contract_sha256"] is not None
        ),
        "input_sha_available_cases": sum(1 for case in cases if case["input_sha256"] is not None),
        "license_present_cases": sum(1 for case in cases if case["license_present"]),
        "provenance_present_cases": sum(1 for case in cases if case["provenance_present"]),
        "oracle_version_present_cases": sum(
            1 for case in cases if case["oracle_version"] is not None
        ),
        "oracle_artifacts_present_cases": sum(
            1 for case in cases if case["oracle_artifacts_present"]
        ),
        "sealed_final_test_cases": split_counts["sealed_final_test"],
        "split_counts": split_counts,
        "cases_with_split": sum(1 for case in cases if case["split"] in KNOWN_SPLITS),
        "cases_missing_split": sum(1 for case in cases if case["split"] is None),
        "manifest_case_count": len(manifest_info.get("case_ids") or []),
        "unmanifested_inventory_case_ids": list(
            manifest_info.get("unmanifested_inventory_case_ids") or []
        ),
        "sealed_custody_present": sealed_custody_present,
        "se00_manifest_supplied": bool(manifest_info.get("supplied")),
        "se00_manifest_valid": bool(manifest_info.get("valid")),
        "se00_manifest_split_mapping_applied": bool(manifest_info.get("split_mapping_applied")),
    }
    checks = {
        "binary_families": {
            "count": family_metrics["explicit_family_count"],
            "minimum": SE00_MIN_BINARY_FAMILIES,
            "met": family_metrics["explicit_family_count"] >= SE00_MIN_BINARY_FAMILIES,
            "basis": "explicit_family_metadata_only",
            "explicit_family_count": family_metrics["explicit_family_count"],
            "product_family_count": family_metrics["product_family_count"],
            "fallback_family_count": family_metrics["fallback_family_count"],
            "a_line_pending_family_count": family_metrics["a_line_pending_family_count"],
            "other_family_count": family_metrics["other_family_count"],
            "resolved_family_count": len(families),
            "explicit_family_case_count": family_metrics["explicit_family_case_count"],
            "product_family_case_count": family_metrics["product_family_case_count"],
            "fallback_family_case_count": family_metrics["fallback_family_case_count"],
            "a_line_pending_family_case_count": family_metrics["a_line_pending_family_case_count"],
        },
        "defect_classes": {
            "count": len(defect_keys),
            "minimum": SE00_MIN_DEFECT_CLASSES,
            "met": len(defect_keys) >= SE00_MIN_DEFECT_CLASSES,
        },
        "sealed_final_test_cases": {
            "count": split_counts["sealed_final_test"],
            "minimum": SE00_MIN_SEALED_FINAL_TEST_CASES,
            "shortfall": max(
                0, SE00_MIN_SEALED_FINAL_TEST_CASES - split_counts["sealed_final_test"]
            ),
            "met": split_counts["sealed_final_test"] >= SE00_MIN_SEALED_FINAL_TEST_CASES,
        },
        "sealed_custody_present": sealed_custody_present,
        "metadata_complete_supported_cases": len(metadata_complete),
    }
    global_gaps = _global_gaps(cases, split_counts, custody_info, manifest_info, family_metrics)
    blocking: list[str] = []
    if not checks["binary_families"]["met"]:
        blocking.append(
            "explicit binary family minimum not met "
            f"({family_metrics['explicit_family_count']}/{SE00_MIN_BINARY_FAMILIES} explicit; "
            f"{family_metrics['fallback_family_case_count']} fallback cases, "
            f"{family_metrics['product_family_count']} product families, "
            f"{family_metrics['a_line_pending_family_count']} a-line pending families)"
        )
    if not checks["defect_classes"]["met"]:
        blocking.append("defect_classes below SE-00 minimum")
    if not checks["sealed_final_test_cases"]["met"]:
        blocking.append(
            "sealed_final_test cases below SE-00 target "
            f"({split_counts['sealed_final_test']}/{SE00_MIN_SEALED_FINAL_TEST_CASES})"
        )
    if not sealed_custody_present:
        blocking.append(
            "sealed custody not present/validated: " + (custody_info.get("reason") or "missing")
        )
    if manifest_info.get("supplied") and manifest_info.get("errors"):
        blocking.append(
            "declared SE-00 manifest invalid: "
            + ", ".join(sorted({err["code"] for err in manifest_info["errors"]}))
        )
    if sealed_custody_present and not custody_info.get("split_sha_verified"):
        blocking.append(
            "sealed custody split hash unverified (custody input without declared manifest)"
        )
    if gap_counter.get("split_conflict"):
        blocking.append(f"declared split conflict on {gap_counter['split_conflict']} cases")
    if gap_counter.get("invalid_declared_split"):
        blocking.append(f"invalid declared split on {gap_counter['invalid_declared_split']} cases")
    if gap_counter.get("a_line_split_requires_decision"):
        blocking.append(
            "a-line cases carry declared/manifest split but a-line inclusion is "
            "pending M1/Owner decision"
        )
    if gap_counter.get("missing_oracle_version"):
        blocking.append(f"missing oracle_version on {gap_counter['missing_oracle_version']} cases")
    if gap_counter.get("oracle_version_conflict"):
        blocking.append(
            f"oracle_version conflict/unresolved on {gap_counter['oracle_version_conflict']} cases"
        )
    if gap_counter.get("defect_class_conflict"):
        blocking.append(
            f"defect_class conflict/unresolved on {gap_counter['defect_class_conflict']} cases"
        )
    if gap_counter.get("missing_license"):
        blocking.append(f"missing license on {gap_counter['missing_license']} cases")
    if gap_counter.get("family_not_explicit"):
        blocking.append(
            f"explicit binary family metadata missing on {gap_counter['family_not_explicit']} cases"
        )
    if gap_counter.get("ambiguous_family"):
        blocking.append(f"ambiguous family on {gap_counter['ambiguous_family']} cases")
    if gap_counter.get("missing_contract_sha"):
        blocking.append(f"missing contract SHA on {gap_counter['missing_contract_sha']} cases")
    if gap_counter.get("missing_input_sha"):
        blocking.append(f"missing input SHA on {gap_counter['missing_input_sha']} cases")
    if gap_counter.get("missing_provenance"):
        blocking.append(f"missing provenance on {gap_counter['missing_provenance']} cases")
    if gap_counter.get("missing_binary"):
        blocking.append(f"missing binary on {gap_counter['missing_binary']} cases")
    if gap_counter.get("binary_sha_mismatch") or gap_counter.get("binary_sha_conflict"):
        blocking.append("binary SHA mismatch/conflict on one or more cases")
    if gap_counter.get("status_conflict"):
        blocking.append(f"manifest/case status conflict on {gap_counter['status_conflict']} cases")
    if gap_counter.get("not_prepared"):
        blocking.append(f"not prepared cases: {gap_counter['not_prepared']}")
    if gap_counter.get("unsupported"):
        blocking.append(f"unsupported cases: {gap_counter['unsupported']}")
    if errors:
        blocking.append(f"unreadable metadata errors: {len(errors)}")
    # Universal fail-closed policy: EVERY reported global gap and case gap code
    # must appear in blocking_gaps; nothing is silently non-blocking. Additional
    # human-readable entries are above; these code-bearing entries guarantee
    # coverage of every gap/error without a non-blocking exemption.
    for gap in global_gaps:
        code = gap["code"]
        if "error_codes" in gap:
            gap_text = ", ".join(gap["error_codes"])
        elif "detail" in gap:
            gap_text = str(gap["detail"])
        elif "case_ids" in gap:
            gap_text = ", ".join(gap["case_ids"][:5])
        elif "actual" in gap:
            gap_text = f"actual={gap['actual']} minimum={gap.get('minimum')}"
        elif "count" in gap:
            gap_text = f"count={gap['count']}"
        else:
            gap_text = str(gap)
        blocking.append(f"{code}: {gap_text}")
    all_cases_one_split = all(case.get("split") in KNOWN_SPLITS for case in cases)
    if not all_cases_one_split:
        blocking.append("not every inventory case has exactly one split")
    if not manifest_info.get("supplied"):
        blocking.append("no declared SE-00 manifest supplied; corpus coverage cannot be ready")
    elif not manifest_info.get("coverage_valid"):
        blocking.append("declared SE-00 manifest does not cover every inventory case")
    v2_ready = bool(
        not blocking
        and all_cases_one_split
        and not global_gaps
        and not errors
        and manifest_info.get("supplied")
        and manifest_info.get("valid")
        and manifest_info.get("coverage_valid")
    )
    readiness = {
        "status": "READY" if v2_ready else "NOT_READY",
        "v2_ready": v2_ready,
        "se_00_minima": checks,
        "split_metadata_present": any(split_counts.values()),
        "all_cases_have_exactly_one_split": all_cases_one_split,
        "cases_with_split": summary["cases_with_split"],
        "cases_missing_split": summary["cases_missing_split"],
        "manifest_coverage": {
            "supplied": bool(manifest_info.get("supplied")),
            "valid": bool(manifest_info.get("valid")),
            "coverage_valid": bool(manifest_info.get("coverage_valid")),
            "manifest_case_count": summary["manifest_case_count"],
            "unmanifested_inventory_case_ids": summary["unmanifested_inventory_case_ids"],
        },
        "sealed_custody_present": sealed_custody_present,
        "se00_manifest_supplied": bool(manifest_info.get("supplied")),
        "se00_manifest_valid": bool(manifest_info.get("valid")),
        "sealed_custody_reason": custody_info.get("reason"),
        "global_gaps_blocking": True,
        "blocking_gaps": blocking,
        "non_blocking_gaps": [],
        "non_blocking_policy": (
            "all reported gaps/errors block readiness; no gap has a non-blocking "
            "justification; unmanifested/unregistered cases and missing splits never count"
        ),
        "non_claims": [
            "inventory/readiness evidence only; no V2 acceptance or completion claim",
            "no SUPPORTED or admission claim",
            "no formal experiment, provider call or guest execution",
            "no sealed labels or expected outputs opened; "
            "no license/custody/oracle data fabricated",
        ],
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "read_only": True,
        "repo_root": str(root),
        "se_00_minima": {
            "binary_families": SE00_MIN_BINARY_FAMILIES,
            "defect_classes": SE00_MIN_DEFECT_CLASSES,
            "sealed_final_test_cases": SE00_MIN_SEALED_FINAL_TEST_CASES,
        },
        "summary": summary,
        "readiness": readiness,
        "se00_manifest": manifest_info,
        "sealed_custody": custody_info,
        "global_gaps": global_gaps,
        "cases": cases,
        "counts_by_family": dict(sorted(family_counts.items())),
        "counts_by_defect_class": dict(sorted(defect_counts.items())),
        "metadata_errors": errors,
        "cve_metadata_counts": cve_counts,
        "safety": {
            "sealed_labels_opened": False,
            "expected_outputs_parsed": False,
            "custody_fabricated": False,
            "license_fabricated": False,
            "oracle_version_fabricated": False,
            "formal_run_executed": False,
            "provider_calls": False,
            "guest_execution": False,
            "repo_data_writes": False,
        },
        "notes": [
            "family minimum counts only explicit binary_family_id metadata; product/CVE "
            "families, conservative fallback families and a-line pending families are "
            "reported separately and never counted toward the minimum",
            "per-case split is populated only from declared metadata fields or a validated "
            "caller-supplied declared SE-00 manifest; no split is invented",
            "sealed custody is reported present only from validated declared SE-00 "
            "manifest/custody evidence; absent evidence is explicit unknown/absent",
            "input SHA is SHA-256 of cases/cases.json bytes; contents/expected values "
            "are not parsed or exported",
            "contract SHA is SHA-256 of contract.json bytes; binary SHA is computed "
            "from the binary file",
            "license/provenance evidence is declared metadata, README/license files or "
            "the Juliet corpus license; never inferred",
            "declared manifest/custody input is metadata-only; no sealed expected labels "
            "were opened",
            "every reported gap/error blocks readiness; non_blocking_gaps is empty; every "
            "inventory case must receive exactly one split and supplied manifest coverage "
            "must include every inventory case",
            "declared SE-00 manifest per-case binary_sha256/contract_sha256/input_sha256 "
            "hashes are compared with actual rescan binary/contract/cases.json digests; "
            "mismatch or missing actual file fails closed",
            "declared-evidence/custody evaluation requires explicit now; no wall-clock "
            "default is used or recorded",
            "provenance counts only structured provenance or actual source reference/hash; "
            "todo_reason/poc/nvd/generic candidate metadata and build-script presence are excluded",
            "CVE target_binary and other binary paths are restricted to safe relative paths "
            "inside the case directory; absolute/../symlink escapes and sealed-label paths "
            "are rejected and never opened",
            "conflicting oracle_version/defect_class metadata stays unresolved and blocks "
            "readiness; no values[0] guess is made",
        ],
    }


def render_json(inventory: dict[str, Any]) -> str:
    return json.dumps(inventory, indent=2, sort_keys=False, ensure_ascii=False)


def _md_bool(value: Any) -> str:
    return "yes" if value else "no"


def render_markdown(inventory: dict[str, Any]) -> str:
    summary = inventory["summary"]
    readiness = inventory["readiness"]
    checks = readiness["se_00_minima"]
    manifest = inventory.get("se00_manifest", {})
    custody = inventory.get("sealed_custody", {})
    lines: list[str] = []
    lines.append("# SE-00/06B V2 corpus inventory and readiness report")
    lines.append("")
    lines.append("**No V2 readiness, SUPPORTED, admission, release or acceptance claim.**")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- total_cases: {summary['total_cases']}")
    lines.append(f"- cases_by_source: {summary['cases_by_source']}")
    for key in (
        "prepared_cases",
        "supported_cases",
        "prepared_supported_cases",
        "metadata_complete_supported_cases",
        "distinct_family_count",
        "explicit_family_count",
        "product_family_count",
        "fallback_family_count",
        "a_line_pending_family_count",
        "resolved_family_count",
        "fallback_family_case_count",
        "family_not_explicit_case_count",
        "distinct_defect_class_count",
        "distinct_binary_sha256_count",
        "binary_sha_verified_cases",
        "contract_sha_available_cases",
        "input_sha_available_cases",
        "license_present_cases",
        "provenance_present_cases",
        "oracle_version_present_cases",
        "oracle_artifacts_present_cases",
        "sealed_final_test_cases",
        "sealed_custody_present",
    ):
        if key in summary:
            lines.append(f"- {key}: {summary[key]}")
    lines.append(f"- split_counts: {summary['split_counts']}")
    lines.append("")
    lines.append("## SE-00 minima")
    lines.append("")
    lines.append("| Check | Actual | Minimum | Met | Notes |")
    lines.append("|---|---:|---:|---|---|")
    bf = checks["binary_families"]
    lines.append(
        f"| binary_families | {bf['count']} | {bf['minimum']} | "
        f"{str(bf['met']).lower()} | explicit only; resolved={bf['resolved_family_count']}, "
        f"fallback={bf['fallback_family_count']} families/"
        f"{bf['fallback_family_case_count']} cases, "
        f"product={bf['product_family_count']} families, "
        f"a-line pending={bf['a_line_pending_family_count']} families |"
    )
    for key in ("defect_classes", "sealed_final_test_cases"):
        check = checks[key]
        note = ""
        if key == "sealed_final_test_cases":
            note = "not a sealed assignment; upper-bound inventory only"
        lines.append(
            f"| {key} | {check['count']} | {check['minimum']} | "
            f"{str(check['met']).lower()} | "
            f"{note} |"
        )
    custody_md = _md_bool(readiness["sealed_custody_present"])
    lines.append(
        f"| sealed_custody_present | {custody_md} | true | {custody_md} | "
        f"{custody.get('reason') or '-'} |"
    )
    lines.append("")
    lines.append("## Declared SE-00 manifest / split / custody evidence")
    lines.append("")
    if manifest.get("supplied"):
        lines.append(
            f"- manifest_supplied: true; path: {manifest.get('path')}; "
            f"valid: {_md_bool(manifest.get('valid'))}; "
            f"structural_valid: {_md_bool(manifest.get('structural_valid'))}; "
            f"split_mapping_applied: {_md_bool(manifest.get('split_mapping_applied'))}"
        )
        lines.append(f"- declared_split_counts: {manifest.get('split_counts')}")
        if manifest.get("mapped_case_ids"):
            lines.append(f"- mapped_case_ids: {manifest.get('mapped_case_ids')}")
        if manifest.get("errors"):
            lines.append(f"- manifest_errors: {manifest.get('errors')}")
        lines.append(f"- manifest_reason: {manifest.get('reason')}")
    else:
        lines.append(
            "- manifest_supplied: false (no declared --se00-manifest supplied); "
            "per-case split is populated only from declared metadata fields, otherwise null"
        )
    lines.append(
        f"- sealed_custody: present={_md_bool(custody.get('present'))}, "
        f"declared={_md_bool(custody.get('declared'))}, valid={_md_bool(custody.get('valid'))}, "
        f"expired={custody.get('expired')}, access_log_empty={custody.get('access_log_empty')}, "
        f"split_sha_verified={_md_bool(custody.get('split_sha_verified'))}, "
        f"source={custody.get('source')}, reason={custody.get('reason')}"
    )
    if custody.get("errors"):
        lines.append(f"- custody_errors: {custody.get('errors')}")
    lines.append("")
    lines.append("## Readiness")
    lines.append("")
    lines.append(f"Readiness: **{readiness['status']}**")
    lines.append("")
    lines.append(f"- status: **{readiness['status']}**")
    lines.append(f"- v2_ready: {readiness['v2_ready']}")
    lines.append(f"- split_metadata_present: {readiness['split_metadata_present']}")
    lines.append(f"- sealed_custody_present: {custody_md}")
    lines.append("## Blocking gaps")
    lines.append("")
    lines.append("- blocking_gaps:")
    for item in readiness["blocking_gaps"]:
        lines.append(f"  - {item}")
    lines.append("- non_claims:")
    for item in readiness["non_claims"]:
        lines.append(f"  - {item}")
    lines.append("")
    lines.append("## Global gaps")
    lines.append("")
    for gap in inventory["global_gaps"]:
        lines.append(f"- {gap}")
    lines.append("")
    lines.append("## Cases")
    lines.append("")
    lines.append(
        "| Case | Source | Family | Split | Basis | Prepared | Supported | "
        "Binary SHA verified | License | Provenance | Oracle version | Gaps |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for case in inventory["cases"]:
        lines.append(
            f"| {case['case_id']} | {case['source']} | {case['binary_family_id'] or '-'} | "
            f"{case['split'] or '-'} | {case['family_basis'] or '-'} | "
            f"{_md_bool(case['prepared'])} | {_md_bool(case['supported'])} | "
            f"{_md_bool(case['binary_sha256_verified'])} | "
            f"{_md_bool(case['license_present'])} | {_md_bool(case['provenance_present'])} | "
            f"{case['oracle_version'] or '-'} | {', '.join(case['gaps']) or '-'} |"
        )
    lines.append("")
    lines.append("## Family resolution basis")
    lines.append("")
    basis_by_family: dict[str, str] = {}
    for case in inventory["cases"]:
        if case["binary_family_id"]:
            basis_by_family.setdefault(case["binary_family_id"], case["family_basis"] or "")
    for family, basis in sorted(basis_by_family.items()):
        lines.append(f"- {family} ({basis or '-'})")
    lines.append("")
    lines.append("## Metadata errors")
    lines.append("")
    if inventory["metadata_errors"]:
        for err in inventory["metadata_errors"]:
            lines.append(f"- {err}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    for note in inventory["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only SE-00 V2 corpus inventory/readiness scan. Optional declared "
            "SE-00 manifest/custody metadata can populate splits/custody only when "
            "valid; nothing is invented when absent."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Repository root to scan (default: parent of scripts/).",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    parser.add_argument(
        "--out", default=None, help="Optional output file path; writes only this path."
    )
    parser.add_argument(
        "--se00-manifest",
        default=None,
        help=(
            "Optional declared canonical SE-00 corpus manifest JSON "
            "(EvolutionCorpusManifestV2) for split/custody scan."
        ),
    )
    parser.add_argument(
        "--se00-custody",
        default=None,
        help=(
            "Optional declared custody JSON list (or {custody:[...]}); "
            "used with a manifest or as custody-only evidence."
        ),
    )
    parser.add_argument(
        "--now",
        default=None,
        help=(
            "Explicit timezone-aware ISO-8601 evaluation time for deterministic "
            "declared manifest/custody evidence evaluation (required when "
            "--se00-manifest or --se00-custody is supplied; no wall-clock default)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[1]
    if not root.is_dir():
        print(f"error: repo root is not a directory: {root}", file=sys.stderr)
        return 2
    declared_requested = args.se00_manifest is not None or args.se00_custody is not None
    if declared_requested and args.now is None:
        print(
            "error: --now is required when --se00-manifest or --se00-custody is supplied",
            file=sys.stderr,
        )
        return 2
    try:
        inventory = collect_inventory(
            root,
            se00_manifest_path=args.se00_manifest,
            se00_custody_path=args.se00_custody,
            now=args.now,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    text = render_json(inventory) if args.format == "json" else render_markdown(inventory)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
