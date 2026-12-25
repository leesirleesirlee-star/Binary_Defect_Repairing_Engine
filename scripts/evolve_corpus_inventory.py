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
  sealed_final_test cases; sealed custody is currently absent unless a declared
  SE-00 corpus manifest/custody metadata file is found (none exists on main);
- family resolution uses explicit family metadata when present, else product
  identity (CVE cases), else a conservative binary-SHA/case-identity fallback
  that is flagged as non-explicit; conflicting metadata is reported as
  ambiguous_family instead of guessed;
- no V2 readiness, SUPPORTED, admission, release or acceptance claim is made.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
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

_FAMILY_KEYS = ("binary_family_id", "binary_family", "program_family", "family")
_LICENSE_KEYS = ("license", "licenses", "spdx", "spdx_id")
_ORACLE_KEYS = ("oracle_version",)
_RESERVED_METADATA_NAMES = ("_builder",)


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _read_json(path: Path, root: Path, errors: list[dict[str, str]]) -> Any | None:
    if not path.exists() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        errors.append({"path": _rel(path, root), "error": f"{type(exc).__name__}: {exc}"})
        return None


def _read_text(path: Path, root: Path, errors: list[dict[str, str]]) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        errors.append({"path": _rel(path, root), "error": f"{type(exc).__name__}: {exc}"})
        return None


def _sha256_file(path: Path, root: Path, errors: list[dict[str, str]]) -> str | None:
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


def _safe_child(base: Path, relative: Any) -> Path | None:
    text = _nonempty_str(relative)
    if not text:
        return None
    candidate = Path(text)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    return base / candidate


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
        "oracle_artifacts_present": False,
        "prepared": False,
        "supported": False,
        "unsupported_reason": None,
        "split": None,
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
        if candidate is not None and candidate.is_file():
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
        if isinstance(source, dict) and (_as_hex(source.get("sha256")) or source.get("path")):
            evidence.append(f"{label}:source")
        if meta.get("cve") and (meta.get("nvd") or meta.get("poc") or meta.get("product")):
            evidence.append(f"{label}:cve/product/nvd-or-poc")
        if meta.get("nvd") or meta.get("poc") or meta.get("todo_reason"):
            evidence.append(f"{label}:candidate-metadata")
    if case_dir.is_dir() and (case_dir / "build.sh").is_file():
        evidence.append(f"build_script:{_rel(case_dir / 'build.sh', root)}")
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
    if len(values) > 1:
        _add_gap(case, "oracle_version_conflict")
    if values:
        case["oracle_version"] = values[0]
    else:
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
    if len(defect_values) > 1:
        _add_gap(case, "defect_class_conflict")
    if defect_values:
        case["defect_class"] = defect_values[0]
    case["cwe"] = sorted(cwe_values)
    if not case["defect_class"] and not case["cwe"]:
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
                binary_paths.append(
                    _safe_child(case_dir, binary.get("path")) or case_dir / "vuln.elf"
                )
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
        prepared = (
            case["binary_sha256_actual"] is not None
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
                safe = _safe_child(case_dir, binary.get("path"))
                if safe:
                    binary_paths.append(safe)
                declared_shas.append(binary.get("sha256"))
        if isinstance(manifest_entry.get("binary"), dict):
            binary = manifest_entry["binary"]
            safe = _safe_child(base, binary.get("path"))
            if safe:
                binary_paths.append(safe)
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
        prepared = (
            not is_unsupported
            and case["binary_sha256_actual"] is not None
            and case["contract_sha256"] is not None
            and case["input_sha256"] is not None
            and isinstance(fixture_manifest, dict)
            and isinstance(contract, dict)
        )
        supported = prepared and not is_unsupported
        case["prepared"] = prepared
        case["supported"] = supported
        case["unsupported_reason"] = unsupported_reason if is_unsupported else None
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
            target_binary = contract.get("target_binary")
            if _nonempty_str(target_binary):
                binary_paths.append(case_dir / _nonempty_str(target_binary))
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
        prepared = is_built and not unsupported_path.is_file()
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
        case["unsupported_reason"] = unsupported_reason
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
    if case["defect_class"]:
        return str(case["defect_class"])
    if case["cwe"]:
        return "/".join(case["cwe"])
    return "UNRESOLVED"


def _global_gaps(cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    gaps: list[dict[str, Any]] = []
    sealed_found = [case for case in cases if case["split"] == "sealed_final_test"]
    if not sealed_found:
        gaps.append(
            {
                "code": "sealed_final_test_missing",
                "detail": "no split metadata found; sealed_final_test cases = 0",
            }
        )
        gaps.append({"code": "sealed_custody_missing", "detail": "no SE-00 custody metadata found"})
        gaps.append(
            {
                "code": "sealed_target_shortfall",
                "minimum": SE00_MIN_SEALED_FINAL_TEST_CASES,
                "actual": 0,
                "shortfall": SE00_MIN_SEALED_FINAL_TEST_CASES,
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


def collect_inventory(repo_root: str | Path) -> dict[str, Any]:
    """Scan repository metadata read-only and return inventory + readiness."""
    root = Path(repo_root).resolve()
    errors: list[dict[str, str]] = []
    cases: list[dict[str, Any]] = []
    cases.extend(_scan_fixtures(root, errors))
    cases.extend(_scan_bline(root, errors))
    cve_cases, cve_counts = _scan_cve(root, errors)
    cases.extend(cve_cases)
    cases.sort(key=lambda case: (case["source"], case["case_id"]))
    for case in cases:
        case["metadata_files"] = _unique_evidence(case["metadata_files"])
    families = sorted({case["binary_family_id"] for case in cases if case["binary_family_id"]})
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
    split_counts = {split: 0 for split in KNOWN_SPLITS}
    sealed_custody_present = False
    for split in KNOWN_SPLITS:
        split_counts[split] = sum(1 for case in cases if case["split"] == split)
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
        "sealed_custody_present": sealed_custody_present,
    }
    checks = {
        "binary_families": {
            "count": len(families),
            "minimum": SE00_MIN_BINARY_FAMILIES,
            "met": len(families) >= SE00_MIN_BINARY_FAMILIES,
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
    blocking: list[str] = []
    if not checks["binary_families"]["met"]:
        blocking.append("binary_families below SE-00 minimum")
    if not checks["defect_classes"]["met"]:
        blocking.append("defect_classes below SE-00 minimum")
    if not checks["sealed_final_test_cases"]["met"]:
        blocking.append(
            "sealed_final_test cases below SE-00 target "
            f"({split_counts['sealed_final_test']}/{SE00_MIN_SEALED_FINAL_TEST_CASES})"
        )
    if not sealed_custody_present:
        blocking.append("sealed custody record missing")
    if gap_counter.get("missing_oracle_version"):
        blocking.append(f"missing oracle_version on {gap_counter['missing_oracle_version']} cases")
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
    v2_ready = not blocking
    readiness = {
        "status": "READY" if v2_ready else "NOT_READY",
        "v2_ready": v2_ready,
        "se_00_minima": checks,
        "split_metadata_present": any(split_counts.values()),
        "sealed_custody_present": sealed_custody_present,
        "blocking_gaps": blocking,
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
        "global_gaps": _global_gaps(cases),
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
            "family fallback (binary SHA or case identity) is conservative and "
            "flagged as family_not_explicit",
            "input SHA is SHA-256 of cases/cases.json bytes; contents/expected values "
            "are not parsed or exported",
            "contract SHA is SHA-256 of contract.json bytes; binary SHA is computed "
            "from the binary file",
            "license/provenance evidence is declared metadata, README/license files or "
            "the Juliet corpus license; never inferred",
            "sealed_final_test split/custody metadata is absent on main; no sealed "
            "labels were opened",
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
    lines: list[str] = []
    lines.append("# SE-00/06B V2 corpus inventory and readiness report")
    lines.append("")
    lines.append(
        "**Read-only evidence only; no V2 acceptance, SUPPORTED, admission, release, "
        "formal run or provider claim.**"
    )
    lines.append("")
    lines.append(f"- Schema: {inventory['schema_version']}")
    lines.append(f"- Repository root: {inventory['repo_root']}")
    lines.append(f"- Total candidate cases: {summary['total_cases']}")
    lines.append(
        f"- Readiness: **{readiness['status']}** (v2_ready={_md_bool(readiness['v2_ready'])})"
    )
    lines.append("")
    lines.append("## SE-00 minima checks")
    lines.append("")
    lines.append("| Check | Actual | Minimum | Met | Shortfall |")
    lines.append("|---|---:|---:|---|---:|")
    for key in ("binary_families", "defect_classes", "sealed_final_test_cases"):
        item = checks[key]
        lines.append(
            f"| {key} | {item['count']} | {item['minimum']} | "
            f"{_md_bool(item['met'])} | {item.get('shortfall', '-')} |"
        )
    custody = _md_bool(readiness["sealed_custody_present"])
    lines.append(f"| sealed_custody_present | {custody} | true | {custody} | - |")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    for key in (
        "cases_by_source",
        "prepared_cases",
        "supported_cases",
        "prepared_supported_cases",
        "metadata_complete_supported_cases",
        "distinct_family_count",
        "distinct_defect_class_count",
        "prepared_supported_distinct_family_count",
        "prepared_supported_distinct_defect_class_count",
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
        lines.append(f"- {key}: {summary[key]}")
    lines.append(f"- split_counts: {summary['split_counts']}")
    lines.append(f"- cve_metadata_counts: {inventory['cve_metadata_counts']}")
    lines.append("")
    lines.append("## Blocking gaps")
    lines.append("")
    for item in readiness["blocking_gaps"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Global gaps")
    lines.append("")
    lines.append("| Code | Count / actual | Detail |")
    lines.append("|---|---:|---|")
    for gap in inventory["global_gaps"]:
        actual = gap.get("count", gap.get("actual", "-"))
        detail = gap.get("detail", "")
        if "shortfall" in gap:
            detail = (detail + " shortfall=" + str(gap["shortfall"])).strip()
        lines.append(f"| {gap['code']} | {actual} | {detail} |")
    lines.append("")
    lines.append("## Counts by binary family")
    lines.append("")
    lines.append("| Family | Basis | Cases |")
    lines.append("|---|---|---:|")
    basis_by_family: dict[str, str] = {}
    for case in inventory["cases"]:
        if case["binary_family_id"]:
            basis_by_family.setdefault(case["binary_family_id"], case["family_basis"] or "")
    for family, count in inventory["counts_by_family"].items():
        lines.append(f"| {family} | {basis_by_family.get(family, '')} | {count} |")
    lines.append("")
    lines.append("## Counts by defect class")
    lines.append("")
    lines.append("| Defect class / CWE key | Cases |")
    lines.append("|---|---:|")
    for defect, count in inventory["counts_by_defect_class"].items():
        lines.append(f"| {defect} | {count} |")
    lines.append("")
    lines.append("## Unreadable metadata")
    lines.append("")
    if inventory["metadata_errors"]:
        for error in inventory["metadata_errors"]:
            lines.append(f"- {error['path']}: {error['error']}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Per-case inventory")
    lines.append("")
    lines.append(
        "| Case | Source | Family | Defect/CWE | Binary SHA | Contract SHA | Input SHA | "
        "License | Provenance | Oracle | Prepared | Supported | Gaps |"
    )
    lines.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for case in inventory["cases"]:
        binary = (
            "verified"
            if case["binary_sha256_verified"]
            else (
                "present"
                if case["binary_sha256_actual"]
                else ("declared" if case["binary_sha256"] else "missing")
            )
        )
        defect = case["defect_class"] or ("/".join(case["cwe"]) if case["cwe"] else "UNRESOLVED")
        gaps = ", ".join(case["gaps"]) if case["gaps"] else "-"
        family = case["binary_family_id"] or (
            "AMBIGUOUS" if case["family_ambiguous"] else "unresolved"
        )
        contract_state = "present" if case["contract_sha256"] else "missing"
        input_state = "present" if case["input_sha256"] else "missing"
        lines.append(
            f"| {case['case_id']} | {case['source']} | {family} | {defect} | {binary} | "
            f"{contract_state} | {input_state} | {_md_bool(case['license_present'])} | "
            f"{_md_bool(case['provenance_present'])} | {case['oracle_version'] or 'missing'} | "
            f"{_md_bool(case['prepared'])} | {_md_bool(case['supported'])} | {gaps} |"
        )
    lines.append("")
    lines.append("## Safety / non-claims")
    lines.append("")
    for key, value in inventory["safety"].items():
        lines.append(f"- {key}: {value}")
    lines.append("")
    for note in inventory["notes"]:
        lines.append(f"- {note}")
    lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only SE-00/06B V2 corpus inventory and readiness validator. "
            "Writes only the caller-supplied --out path (or stdout)."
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    root = Path(args.repo_root).resolve() if args.repo_root else Path(__file__).resolve().parents[1]
    if not root.is_dir():
        print(f"error: repo root is not a directory: {root}", file=sys.stderr)
        return 2
    inventory = collect_inventory(root)
    text = render_json(inventory) if args.format == "json" else render_markdown(inventory)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
