#!/usr/bin/env python3
"""Offline read-only V2 readiness lint and prereg technical-field checker.

Self-contained stdlib only: no network, no provider/guest/corpus writes, no
imports of unmerged PR modules. Reads six caller-supplied JSON documents:
manifest (targets + input SHA bindings), case inventory, license register,
oracle register, custody tracker, expanded candidates. Emits deterministic
JSON + Markdown reports with input file SHAs, per-case eligible/pending/excluded
classification and reasons, and a self-binding report SHA-256.

License vocabulary is closed: verified_license | license_missing |
license_ambiguous | restricted. verified_license requires explicit evidence
source + SHA-256; absent entries are license_missing (pending); duplicate or
conflicted entries are license_ambiguous; restricted always wins. Nothing is
inferred from names, notes or file layout.

Sealed cases count only real custody evidence (status evidence/verified/recorded
with explicit source + SHA-256); plan/planned-only custody is pending and never
counts. Expanded candidates are checked per item against the manifest target
(minimum 20); the tool never fills expected counts or invents candidates.

--now is required: expiry for oracle/custody evidence is always enforced against the
supplied UTC time (never skipped); oracle binding must be strict
case:<case_id>|corpus:<corpus_id>|manifest:<manifest_id> and is checked per case.

Strict failure policy: malformed/unknown-schema input, missing required fields,
bad/zero/degenerate hashes, duplicate case ids, split conflicts, input SHA
tamper, unknown custody/candidate items and zero denominators fail closed with
exit 2 and no output files. --strict adds exit 1 when readiness is NOT_READY.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
MANIFEST_KIND = "V2ReadinessManifestV1"
INVENTORY_KIND = "V2CaseInventoryV1"
LICENSE_KIND = "V2LicenseRegisterV1"
ORACLE_KIND = "V2OracleRegisterV1"
CUSTODY_KIND = "V2CustodyTrackerV1"
CANDIDATES_KIND = "V2ExpandedCandidatesV1"
PENDING_EVIDENCE = "PENDING_EVIDENCE"
UNASSIGNED_SPLIT = "unassigned"
REPORT_KIND = "V2ReadinessLintReportV1"
KNOWN_SPLITS = ("fit", "validation", "sealed_final_test")
LICENSE_CLASSES = (
    "verified_license",
    "license_missing",
    "license_ambiguous",
    "restricted",
)
LICENSE_INPUT_STATUSES = frozenset(
    {
        "verified_license",
        "license_missing",
        "license_ambiguous",
        "restricted",
        "pending",
        "unknown",
        "missing",
    }
)
ORACLE_VALIDITIES = ("valid", "expired", "revoked")
REAL_CUSTODY_STATUSES = frozenset({"evidence", "verified", "recorded"})
PLAN_CUSTODY_STATUSES = frozenset({"plan", "planned"})
CUSTODY_STATUSES = REAL_CUSTODY_STATUSES | PLAN_CUSTODY_STATUSES
HEX64 = re.compile(r"^[0-9a-f]{64}$")
REPORT_JSON_NAME = "evolve-readiness-report.json"
REPORT_MD_NAME = "evolve-readiness-report.md"
INPUT_ROLES = (
    "inventory",
    "license_register",
    "oracle_register",
    "custody_tracker",
    "expanded_candidates",
)


class LintError(ValueError):
    """Fail-closed lint error with a stable code prefix."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _fail(code: str, detail: str = "") -> None:
    raise LintError(code, detail)


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_json(value: Any) -> str:
    return _sha256_bytes(_canonical_bytes(value))


def _pretty_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".v2-readiness-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, path)
    except Exception:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _require_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail("invalid_type", f"{label} must be an object")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        _fail("invalid_type", f"{label} must be a list")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail("missing_required_field", f"{label} must be a non-empty string")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        _fail("invalid_int", f"{label} must be an int >= {minimum}")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        _fail("invalid_bool", f"{label} must be a boolean")
    return value


def _is_degenerate_hash(value: str) -> bool:
    """Reject only all-zero placeholder hashes; real repeated test hashes are allowed."""
    return set(value) == {"0"}


def _require_sha256(value: Any, label: str, *, allow_zero: bool = False) -> str:
    if value is None:
        _fail("missing_required_field", f"{label} is required")
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        _fail("invalid_hash", f"{label} must be 64 lowercase hex")
    if not allow_zero and _is_degenerate_hash(value):
        _fail("degenerate_hash", f"{label} is a zero/degenerate placeholder hash")
    return value


def _require_utc(value: Any, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        _fail("invalid_timestamp", f"{label} must be UTC YYYY-MM-DDTHH:MM:SSZ")
    return value


def _require_schema(document: Any, label: str, expected_kind: str) -> dict[str, Any]:
    doc = _require_dict(document, label)
    if type(doc.get("schema_version")) is not int or doc.get("schema_version") != SCHEMA_VERSION:
        _fail("unknown_schema", f"{label}.schema_version must be {SCHEMA_VERSION}")
    if doc.get("kind") != expected_kind:
        _fail("unknown_schema", f"{label}.kind must be {expected_kind}")
    return doc


def _require_corpus(document: dict[str, Any], label: str, corpus_id: str) -> None:
    value = _require_str(document.get("corpus_id"), f"{label}.corpus_id")
    if value != corpus_id:
        _fail("corpus_id_mismatch", f"{label}.corpus_id {value!r} != {corpus_id!r}")


def _load_json(path: Path, label: str) -> tuple[Any, bytes, str]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        _fail("input_unreadable", f"{label}: {exc}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail("input_not_utf8", f"{label}: {exc}")
    try:
        document = json.loads(
            text, parse_constant=lambda item: _fail("invalid_json_constant", item)
        )
    except json.JSONDecodeError as exc:
        _fail("invalid_json", f"{label}: {exc}")
    return document, raw, _sha256_bytes(raw)


def _validate_manifest(document: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    doc = _require_schema(document, "manifest", MANIFEST_KIND)
    manifest_id = _require_str(doc.get("manifest_id"), "manifest.manifest_id")
    corpus_id = _require_str(doc.get("corpus_id"), "manifest.corpus_id")
    protocol_sha = _require_sha256(doc.get("protocol_sha256"), "manifest.protocol_sha256")
    inputs_raw = _require_dict(doc.get("input_sha256"), "manifest.input_sha256")
    inputs: dict[str, str] = {}
    for role in INPUT_ROLES:
        if role not in inputs_raw:
            _fail("missing_required_field", f"manifest.input_sha256.{role} required")
        inputs[role] = _require_sha256(inputs_raw.get(role), f"manifest.input_sha256.{role}")
    targets_raw = _require_dict(doc.get("targets"), "manifest.targets")
    min_total_cases = _require_int(
        targets_raw.get("min_total_cases"), "targets.min_total_cases", minimum=0
    )
    if min_total_cases < 1:
        _fail("zero_denominator", "targets.min_total_cases must be >= 1")
    targets = {
        "min_total_cases": min_total_cases,
        "min_fit_cases": _require_int(
            targets_raw.get("min_fit_cases"), "targets.min_fit_cases", minimum=0
        ),
        "min_validation_cases": _require_int(
            targets_raw.get("min_validation_cases"), "targets.min_validation_cases", minimum=0
        ),
        "min_sealed_cases": _require_int(
            targets_raw.get("min_sealed_cases"), "targets.min_sealed_cases", minimum=0
        ),
        "min_binary_families": _require_int(
            targets_raw.get("min_binary_families"), "targets.min_binary_families", minimum=1
        ),
        "expanded_candidates_per_item": _require_int(
            targets_raw.get("expanded_candidates_per_item"),
            "targets.expanded_candidates_per_item",
            minimum=0,
        ),
    }
    if targets["expanded_candidates_per_item"] < 20:
        _fail(
            "expanded_candidates_minimum_invalid",
            "targets.expanded_candidates_per_item must be >= 20",
        )
    if targets_raw.get("required_license_status") not in (None, "verified_license"):
        _fail(
            "invalid_manifest_target",
            "targets.required_license_status must be verified_license",
        )
    if doc.get("policy_status") not in (None, "TBD_POLICY", "DECIDED"):
        _fail("invalid_manifest_target", "manifest.policy_status must be TBD_POLICY or DECIDED")
    evidence_context = doc.get("evidence_context")
    if evidence_context is not None:
        evidence_context = _require_dict(evidence_context, "manifest.evidence_context")
    return doc, {
        "manifest_id": manifest_id,
        "corpus_id": corpus_id,
        "protocol_sha256": protocol_sha,
        "input_sha256": inputs,
        "targets": targets,
        "policy_status": doc.get("policy_status"),
        "evidence_context": evidence_context,
    }


def _require_sha256_or_pending(value: Any, label: str, *, allow_pending: bool) -> tuple[str, bool]:
    if allow_pending and value == PENDING_EVIDENCE:
        return value, True
    return _require_sha256(value, label), False


def _validate_inventory(
    document: Any, corpus_id: str, *, allow_pending: bool = False
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]]]:
    doc = _require_schema(document, "inventory", INVENTORY_KIND)
    _require_corpus(doc, "inventory", corpus_id)
    splits_raw = _require_dict(doc.get("splits"), "inventory.splits")
    allowed_splits = list(KNOWN_SPLITS) + ([UNASSIGNED_SPLIT] if allow_pending else [])
    if set(splits_raw) != set(allowed_splits):
        _fail("split_conflict", f"inventory.splits keys must be exactly {allowed_splits}")
    splits: dict[str, list[str]] = {}
    seen_split_ids: set[str] = set()
    for split in allowed_splits:
        ids = _require_list(splits_raw.get(split), f"inventory.splits.{split}")
        parsed: list[str] = []
        for index, cid in enumerate(ids):
            value = _require_str(cid, f"inventory.splits.{split}[{index}]")
            if value in seen_split_ids:
                _fail("split_conflict", f"case {value!r} appears in multiple splits")
            seen_split_ids.add(value)
            parsed.append(value)
        splits[split] = parsed
    cases_raw = _require_list(doc.get("cases"), "inventory.cases")
    if not cases_raw:
        _fail("zero_denominator", "inventory.cases must be non-empty")
    cases: list[dict[str, Any]] = []
    seen_cases: set[str] = set()
    for index, row in enumerate(cases_raw):
        label = f"inventory.cases[{index}]"
        item = _require_dict(row, label)
        case_id = _require_str(item.get("case_id"), f"{label}.case_id")
        if case_id in seen_cases:
            _fail("duplicate_case_id", case_id)
        seen_cases.add(case_id)
        binary_sha, binary_pending = _require_sha256_or_pending(
            item.get("binary_sha256"), f"{label}.binary_sha256", allow_pending=allow_pending
        )
        contract_sha, contract_pending = _require_sha256_or_pending(
            item.get("contract_sha256"), f"{label}.contract_sha256", allow_pending=allow_pending
        )
        family_value = item.get("family")
        family_pending = allow_pending and family_value == PENDING_EVIDENCE
        family = (
            PENDING_EVIDENCE if family_pending else _require_str(family_value, f"{label}.family")
        )
        cases.append(
            {
                "case_id": case_id,
                "binary_sha256": binary_sha,
                "binary_pending": binary_pending,
                "contract_sha256": contract_sha,
                "contract_pending": contract_pending,
                "oracle_version": _require_str(
                    item.get("oracle_version"), f"{label}.oracle_version"
                ),
                "family": family,
                "family_pending": family_pending,
                "split": _require_str(item.get("split"), f"{label}.split"),
                "license_id": _require_str(item.get("license_id"), f"{label}.license_id"),
                "oracle_id": _require_str(item.get("oracle_id"), f"{label}.oracle_id"),
            }
        )
        if cases[-1]["split"] not in allowed_splits:
            _fail("split_conflict", f"{label}.split unknown: {cases[-1]['split']!r}")
    split_assignment: dict[str, str] = {}
    for split in allowed_splits:
        for cid in splits[split]:
            split_assignment[cid] = split
    for case in cases:
        cid = case["case_id"]
        if cid not in split_assignment:
            _fail("split_conflict", f"case {cid!r} missing from inventory.splits")
        if split_assignment[cid] != case["split"]:
            _fail(
                "split_conflict",
                f"case {cid!r} split {case['split']!r} != declared {split_assignment[cid]!r}",
            )
    unknown_split_ids = sorted(seen_split_ids - seen_cases)
    if unknown_split_ids:
        _fail("split_conflict", f"inventory.splits references unknown cases {unknown_split_ids}")
    return doc, cases, splits


def _validate_license_register(document: Any, corpus_id: str) -> dict[str, Any]:
    doc = _require_schema(document, "license_register", LICENSE_KIND)
    _require_corpus(doc, "license_register", corpus_id)
    raw_entries = _require_list(doc.get("licenses"), "license_register.licenses")
    by_id: dict[str, list[dict[str, Any]]] = {}
    restricted_ids: set[str] = set()
    for index, row in enumerate(raw_entries):
        label = f"license_register.licenses[{index}]"
        entry = _require_dict(row, label)
        license_id = _require_str(entry.get("license_id"), f"{label}.license_id")
        status_raw = entry.get("status")
        if status_raw is None:
            status = "license_missing"
        else:
            status = _require_str(status_raw, f"{label}.status")
            if status not in LICENSE_INPUT_STATUSES:
                _fail("invalid_license_status", f"{label}.status invalid: {status!r}")
        restricted = entry.get("restricted", False)
        restricted = _require_bool(restricted, f"{label}.restricted")
        evidence = entry.get("evidence")
        clean_evidence: list[dict[str, str]] = []
        if evidence is not None:
            items = _require_list(evidence, f"{label}.evidence")
            for eidx, erow in enumerate(items):
                elabel = f"{label}.evidence[{eidx}]"
                eitem = _require_dict(erow, elabel)
                clean_evidence.append(
                    {
                        "source": _require_str(eitem.get("source"), f"{elabel}.source"),
                        "sha256": _require_sha256(eitem.get("sha256"), f"{elabel}.sha256"),
                    }
                )
        clean = {
            "license_id": license_id,
            "status": status,
            "restricted": restricted,
            "evidence": clean_evidence,
            "conflict": entry.get("conflict", False),
        }
        if clean["conflict"] is not False and clean["conflict"] is not True:
            _fail("invalid_type", f"{label}.conflict must be boolean")
        if restricted:
            restricted_ids.add(license_id)
        by_id.setdefault(license_id, []).append(clean)
    return {"by_id": by_id, "restricted_ids": restricted_ids}


def _classify_license(register: dict[str, Any], license_id: str) -> dict[str, Any]:
    entries = register["by_id"].get(license_id)
    if not entries:
        return {"status": "license_missing", "reason": "license_missing", "evidence": []}
    restricted = license_id in register["restricted_ids"] or any(
        entry["status"] == "restricted" for entry in entries
    )
    if restricted:
        return {"status": "restricted", "reason": "license_restricted", "evidence": []}
    statuses = {entry["status"] for entry in entries}
    conflict = len(entries) > 1 or any(entry.get("conflict") is True for entry in entries)
    if "license_ambiguous" in statuses or conflict or len(statuses) > 1:
        return {"status": "license_ambiguous", "reason": "license_ambiguous", "evidence": []}
    entry = entries[0]
    status = entry["status"]
    if status in ("license_missing", "pending", "unknown", "missing"):
        return {"status": "license_missing", "reason": "license_missing", "evidence": []}
    if status == "verified_license":
        if not entry["evidence"]:
            return {
                "status": "license_missing",
                "reason": "verification_evidence_missing",
                "evidence": [],
            }
        return {
            "status": "verified_license",
            "reason": "verified_license_evidence_present",
            "evidence": entry["evidence"],
        }
    _fail("invalid_license_status", f"unhandled license status {status!r}")
    return {}


ORACLE_BINDING_KINDS = ("case", "corpus", "manifest")
ORACLE_BINDING_TARGET = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _parse_oracle_binding(
    binding: Any, *, case_ids: set[str], corpus_id: str, manifest_id: str
) -> dict[str, str]:
    """Strict binding format: case:<case_id> | corpus:<corpus_id> | manifest:<manifest_id>.

    Malformed/unknown-prefix bindings and unknown targets fail closed. Explicit
    case bindings are additionally checked per consuming case in _oracle_status.
    """
    value = _require_str(binding, "oracle.binding")
    if value.count(":") != 1:
        _fail("invalid_oracle_binding", f"binding must be kind:target, got {value!r}")
    kind, target = value.split(":", 1)
    if kind not in ORACLE_BINDING_KINDS or not ORACLE_BINDING_TARGET.fullmatch(target):
        _fail("invalid_oracle_binding", f"binding must be case/corpus/manifest:<id>, got {value!r}")
    if kind == "case":
        if target not in case_ids:
            _fail(
                "oracle_binding_unknown_target",
                f"binding case target {target!r} is not an inventory case",
            )
    elif kind == "corpus":
        if target != corpus_id:
            _fail("oracle_binding_mismatch", f"binding corpus {target!r} != {corpus_id!r}")
    elif kind == "manifest":
        if target != manifest_id:
            _fail("oracle_binding_mismatch", f"binding manifest {target!r} != {manifest_id!r}")
    return {"kind": kind, "target": target, "value": value}


def _validate_oracle_register(
    document: Any,
    corpus_id: str,
    *,
    case_ids: set[str],
    manifest_id: str,
) -> dict[str, dict[str, Any]]:
    doc = _require_schema(document, "oracle_register", ORACLE_KIND)
    _require_corpus(doc, "oracle_register", corpus_id)
    raw_entries = _require_list(doc.get("oracles"), "oracle_register.oracles")
    by_id: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(raw_entries):
        label = f"oracle_register.oracles[{index}]"
        entry = _require_dict(row, label)
        oracle_id = _require_str(entry.get("oracle_id"), f"{label}.oracle_id")
        if oracle_id in by_id:
            _fail("duplicate_oracle_id", oracle_id)
        validity = _require_str(entry.get("validity"), f"{label}.validity")
        if validity not in ORACLE_VALIDITIES:
            _fail("invalid_oracle_validity", f"{label}.validity invalid: {validity!r}")
        clean = {
            "oracle_id": oracle_id,
            "producer": _require_str(entry.get("producer"), f"{label}.producer"),
            "version": _require_str(entry.get("version"), f"{label}.version"),
            "artifact_sha256": _require_sha256(
                entry.get("artifact_sha256"), f"{label}.artifact_sha256"
            ),
            "validity": validity,
            "source": _require_str(entry.get("source"), f"{label}.source"),
            "binding": _require_str(entry.get("binding"), f"{label}.binding"),
            "binding_parsed": _parse_oracle_binding(
                entry.get("binding"),
                case_ids=case_ids,
                corpus_id=corpus_id,
                manifest_id=manifest_id,
            ),
            "expires_at": _require_utc(entry.get("expires_at"), f"{label}.expires_at")
            if entry.get("expires_at") is not None
            else None,
        }
        by_id[oracle_id] = clean
    return by_id


def _validate_custody(
    document: Any, corpus_id: str, cases_by_id: dict[str, dict[str, Any]]
) -> dict[str, list[dict[str, Any]]]:
    doc = _require_schema(document, "custody_tracker", CUSTODY_KIND)
    _require_corpus(doc, "custody_tracker", corpus_id)
    raw_entries = _require_list(doc.get("records"), "custody_tracker.records")
    by_case: dict[str, list[dict[str, Any]]] = {}
    seen_record_ids: set[str] = set()
    for index, row in enumerate(raw_entries):
        label = f"custody_tracker.records[{index}]"
        entry = _require_dict(row, label)
        record_id = _require_str(entry.get("record_id"), f"{label}.record_id")
        if record_id in seen_record_ids:
            _fail("duplicate_custody_record", record_id)
        seen_record_ids.add(record_id)
        case_id = _require_str(entry.get("case_id"), f"{label}.case_id")
        if case_id not in cases_by_id:
            _fail("unknown_custody_case", case_id)
        split = _require_str(entry.get("split"), f"{label}.split")
        if split not in KNOWN_SPLITS:
            _fail("invalid_custody_record", f"{label}.split invalid")
        if split != cases_by_id[case_id]["split"]:
            _fail("custody_split_mismatch", f"{label}.split != case split")
        status = _require_str(entry.get("status"), f"{label}.status")
        if status not in CUSTODY_STATUSES:
            _fail("invalid_custody_status", f"{label}.status invalid: {status!r}")
        custody_person = _require_str(entry.get("custody_person"), f"{label}.custody_person")
        timestamp = _require_utc(entry.get("timestamp"), f"{label}.timestamp")
        expiry = (
            _require_utc(entry.get("expiry"), f"{label}.expiry")
            if entry.get("expiry") is not None
            else None
        )
        evidence: dict[str, str] | None = None
        raw_evidence = entry.get("evidence")
        if raw_evidence is not None:
            ev = _require_dict(raw_evidence, f"{label}.evidence")
            evidence = {
                "source": _require_str(ev.get("source"), f"{label}.evidence.source"),
                "sha256": _require_sha256(ev.get("sha256"), f"{label}.evidence.sha256"),
            }
        if status in REAL_CUSTODY_STATUSES and evidence is None:
            _fail(
                "custody_evidence_required",
                f"{label} status {status!r} requires evidence source+sha256",
            )
        access_log = entry.get("access_log")
        if access_log is not None:
            log = _require_list(access_log, f"{label}.access_log")
            for lidx, lrow in enumerate(log):
                litem = _require_dict(lrow, f"{label}.access_log[{lidx}]")
                _require_str(litem.get("actor"), f"{label}.access_log[{lidx}].actor")
                _require_str(litem.get("action"), f"{label}.access_log[{lidx}].action")
                _require_utc(litem.get("timestamp"), f"{label}.access_log[{lidx}].timestamp")
        by_case.setdefault(case_id, []).append(
            {
                "record_id": record_id,
                "case_id": case_id,
                "split": split,
                "status": status,
                "custody_person": custody_person,
                "timestamp": timestamp,
                "expiry": expiry,
                "evidence": evidence,
            }
        )
    return by_case


def _custody_for_case(records: list[dict[str, Any]], now: str | None) -> dict[str, Any]:
    if not records:
        return {"status": "missing", "reason": "sealed_custody_missing", "evidence": None}
    real: list[dict[str, Any]] = []
    for record in records:
        if record["status"] not in REAL_CUSTODY_STATUSES:
            continue
        if now is not None and record.get("expiry") is not None and now >= record["expiry"]:
            continue
        real.append(record)
    if real:
        chosen = sorted(real, key=lambda item: item["record_id"])[0]
        return {
            "status": "verified",
            "reason": "sealed_custody_evidence_valid",
            "evidence": chosen["evidence"],
        }
    if all(record["status"] in PLAN_CUSTODY_STATUSES for record in records):
        return {
            "status": "plan_only",
            "reason": "sealed_custody_plan_only_not_evidence",
            "evidence": None,
        }
    return {"status": "pending", "reason": "sealed_custody_evidence_invalid", "evidence": None}


def _validate_candidates(
    document: Any, corpus_id: str, cases: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    doc = _require_schema(document, "expanded_candidates", CANDIDATES_KIND)
    _require_corpus(doc, "expanded_candidates", corpus_id)
    raw_items = _require_list(doc.get("items"), "expanded_candidates.items")
    case_ids = {case["case_id"] for case in cases}
    by_item: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(raw_items):
        label = f"expanded_candidates.items[{index}]"
        item = _require_dict(row, label)
        item_id = _require_str(item.get("item_id"), f"{label}.item_id")
        if item_id not in case_ids:
            _fail("unknown_candidate_item", item_id)
        if item_id in by_item:
            _fail("duplicate_candidate_item", item_id)
        candidates = _require_list(item.get("candidates"), f"{label}.candidates")
        seen_candidates: set[str] = set()
        clean_candidates: list[dict[str, Any]] = []
        for cidx, c_row in enumerate(candidates):
            clabel = f"{label}.candidates[{cidx}]"
            c_item = _require_dict(c_row, clabel)
            candidate_id = _require_str(c_item.get("candidate_id"), f"{clabel}.candidate_id")
            if candidate_id in seen_candidates:
                _fail("duplicate_candidate_id", f"{item_id}:{candidate_id}")
            seen_candidates.add(candidate_id)
            clean = {"candidate_id": candidate_id}
            for hash_field in ("content_sha256", "binary_sha256"):
                if hash_field in c_item:
                    clean[hash_field] = _require_sha256(
                        c_item.get(hash_field), f"{clabel}.{hash_field}"
                    )
            clean_candidates.append(clean)
        by_item[item_id] = {"count": len(clean_candidates)}
    return by_item


def _oracle_status(
    case: dict[str, Any], oracles: dict[str, dict[str, Any]], now: str, manifest: dict[str, Any]
) -> dict[str, Any]:
    entry = oracles.get(case["oracle_id"])
    if entry is None:
        return {"ok": False, "reason": "oracle_missing"}
    binding = entry["binding_parsed"]
    if binding["kind"] == "case" and binding["target"] != case["case_id"]:
        _fail(
            "oracle_binding_mismatch",
            f"oracle {case['oracle_id']!r} bound to case:{binding['target']} != {case['case_id']}",
        )
    if binding["kind"] == "corpus" and binding["target"] != manifest["corpus_id"]:
        _fail("oracle_binding_mismatch", f"oracle {case['oracle_id']!r} corpus binding mismatch")
    if binding["kind"] == "manifest" and binding["target"] != manifest["manifest_id"]:
        _fail("oracle_binding_mismatch", f"oracle {case['oracle_id']!r} manifest binding mismatch")
    if entry["version"] != case["oracle_version"]:
        return {"ok": False, "reason": "oracle_version_mismatch"}
    if entry["validity"] != "valid":
        return {"ok": False, "reason": f"oracle_not_valid:{entry['validity']}"}
    if now is not None and entry.get("expires_at") is not None and now >= entry["expires_at"]:
        return {"ok": False, "reason": "oracle_expired_at_now"}
    return {"ok": True, "reason": "oracle_valid"}


def build_report(
    *,
    manifest: dict[str, Any],
    inputs_meta: dict[str, dict[str, Any]],
    inventory: dict[str, Any],
    cases: list[dict[str, Any]],
    licenses: dict[str, Any],
    oracles: dict[str, dict[str, Any]],
    custody: dict[str, list[dict[str, Any]]],
    candidates: dict[str, dict[str, Any]],
    now: str | None,
) -> dict[str, Any]:
    targets = manifest["targets"]
    required_candidates = targets["expanded_candidates_per_item"]
    case_reports: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    for case in sorted(cases, key=lambda item: item["case_id"]):
        license_info = _classify_license(licenses, case["license_id"])
        oracle_info = _oracle_status(case, oracles, now, manifest)
        custody_info = {"status": "not_applicable", "reason": "not_sealed_split", "evidence": None}
        if case["split"] == "sealed_final_test":
            custody_info = _custody_for_case(custody.get(case["case_id"], []), now)
        candidate_info = candidates.get(case["case_id"])
        candidate_count = 0 if candidate_info is None else candidate_info["count"]
        pending: list[str] = []
        excluded: list[str] = []
        if case.get("binary_pending"):
            pending.append("binary_sha_missing")
        if case.get("contract_pending"):
            pending.append("contract_sha_missing")
        if case.get("family_pending"):
            pending.append("family_not_explicit")
        if case["split"] == UNASSIGNED_SPLIT:
            pending.append("split_unassigned")
        if case["oracle_version"] == PENDING_EVIDENCE:
            pending.append("oracle_version_missing")
        if license_info["status"] == "restricted":
            excluded.append("license_restricted")
        elif license_info["status"] != "verified_license":
            pending.append(str(license_info["reason"]))
        if not oracle_info["ok"]:
            pending.append(str(oracle_info["reason"]))
        if case["split"] == "sealed_final_test" and custody_info["status"] != "verified":
            pending.append(str(custody_info["reason"]))
        if candidate_info is None:
            pending.append(f"expanded_candidates_missing:{required_candidates}")
        elif candidate_count < required_candidates:
            pending.append(f"expanded_candidates_shortfall:{candidate_count}/{required_candidates}")
        if excluded:
            eligibility = "excluded"
        elif pending:
            eligibility = "pending"
        else:
            eligibility = "eligible"
        case_reports.append(
            {
                "case_id": case["case_id"],
                "split": case["split"],
                "family": case["family"],
                "binary_sha256": case["binary_sha256"],
                "contract_sha256": case["contract_sha256"],
                "oracle_id": case["oracle_id"],
                "oracle_version": case["oracle_version"],
                "license_id": case["license_id"],
                "license_status": license_info["status"],
                "license_reason": license_info["reason"],
                "oracle_status": "valid" if oracle_info["ok"] else "invalid",
                "oracle_reason": oracle_info["reason"],
                "custody_status": custody_info["status"],
                "custody_reason": custody_info["reason"],
                "candidates_count": candidate_count,
                "candidates_required": required_candidates,
                "candidates_met": candidate_count >= required_candidates,
                "eligibility": eligibility,
                "reasons": sorted(excluded + pending),
                "binary_pending": bool(case.get("binary_pending")),
                "contract_pending": bool(case.get("contract_pending")),
                "family_pending": bool(case.get("family_pending")),
            }
        )
    split_counts = {split: 0 for split in (list(KNOWN_SPLITS) + [UNASSIGNED_SPLIT])}
    for case in cases:
        split_counts[case["split"]] += 1
    families = sorted({case["family"] for case in cases if not case.get("family_pending")})
    family_counts: dict[str, int] = {}
    for case in cases:
        if case.get("family_pending"):
            continue
        family_counts[case["family"]] = family_counts.get(case["family"], 0) + 1
    sealed_raw = [case for case in cases if case["split"] == "sealed_final_test"]
    sealed_verified = [
        case
        for case in cases
        if case["split"] == "sealed_final_test"
        and _custody_for_case(custody.get(case["case_id"], []), now)["status"] == "verified"
    ]
    if len(cases) < targets["min_total_cases"]:
        gaps.append(
            {
                "code": "total_cases_shortfall",
                "actual": len(cases),
                "required": targets["min_total_cases"],
            }
        )
    if split_counts["fit"] < targets["min_fit_cases"]:
        gaps.append(
            {
                "code": "fit_cases_shortfall",
                "actual": split_counts["fit"],
                "required": targets["min_fit_cases"],
            }
        )
    if split_counts["validation"] < targets["min_validation_cases"]:
        gaps.append(
            {
                "code": "validation_cases_shortfall",
                "actual": split_counts["validation"],
                "required": targets["min_validation_cases"],
            }
        )
    if len(sealed_verified) < targets["min_sealed_cases"]:
        gaps.append(
            {
                "code": "sealed_final_test_shortfall",
                "actual_verified": len(sealed_verified),
                "actual_raw": len(sealed_raw),
                "required": targets["min_sealed_cases"],
            }
        )
    if len(families) < targets["min_binary_families"]:
        gaps.append(
            {
                "code": "binary_family_shortfall",
                "actual": len(families),
                "required": targets["min_binary_families"],
            }
        )
    for case in sorted(cases, key=lambda item: item["case_id"]):
        candidate_info = candidates.get(case["case_id"])
        count = 0 if candidate_info is None else candidate_info["count"]
        if count < required_candidates:
            gaps.append(
                {
                    "code": "expanded_candidates_shortfall",
                    "item_id": case["case_id"],
                    "actual": count,
                    "required": required_candidates,
                }
            )
    for case_report in case_reports:
        for reason in case_report["reasons"]:
            if reason.startswith("sealed_custody_plan_only"):
                gaps.append(
                    {
                        "code": "sealed_custody_plan_only_not_evidence",
                        "case_id": case_report["case_id"],
                    }
                )
    grouped_pending = {
        "binary_sha_missing": sum(1 for c in cases if c.get("binary_pending")),
        "contract_sha_missing": sum(1 for c in cases if c.get("contract_pending")),
        "family_not_explicit": sum(1 for c in cases if c.get("family_pending")),
        "oracle_version_missing": sum(1 for c in cases if c["oracle_version"] == PENDING_EVIDENCE),
        "split_assignment_missing": sum(1 for c in cases if c["split"] == UNASSIGNED_SPLIT),
    }
    for code, actual in grouped_pending.items():
        if actual:
            gaps.append({"code": code, "actual": actual, "required": len(cases)})
    gaps.sort(key=lambda gap: (gap["code"], json.dumps(gap, sort_keys=True)))
    eligible = [c["case_id"] for c in case_reports if c["eligibility"] == "eligible"]
    pending = [c["case_id"] for c in case_reports if c["eligibility"] == "pending"]
    excluded = [c["case_id"] for c in case_reports if c["eligibility"] == "excluded"]
    readiness = (
        "READY"
        if not gaps and not pending and not excluded and len(eligible) == len(case_reports)
        else "NOT_READY"
    )
    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": REPORT_KIND,
        "authority": "offline-read-only-lint",
        "manifest_id": manifest["manifest_id"],
        "corpus_id": manifest["corpus_id"],
        "protocol_sha256": manifest["protocol_sha256"],
        "policy_status": manifest.get("policy_status"),
        "evidence_context": manifest.get("evidence_context"),
        "now": now,
        "inputs": {role: dict(inputs_meta[role]) for role in sorted(inputs_meta)},
        "manifest_input_sha256": dict(manifest["input_sha256"]),
        "targets": dict(targets),
        "counts": {
            "total_cases": len(cases),
            "splits": split_counts,
            "families": families,
            "family_counts": family_counts,
            "sealed_final_test_cases": len(sealed_raw),
            "sealed_final_test_verified_cases": len(sealed_verified),
            "candidate_items": len(candidates),
            "candidate_counts": {cid: candidates[cid]["count"] for cid in sorted(candidates)},
            "license_status_counts": {
                key: sum(1 for c in case_reports if c["license_status"] == key)
                for key in sorted(LICENSE_CLASSES)
            },
            "oracle_status_counts": {
                "valid": sum(1 for c in case_reports if c["oracle_status"] == "valid"),
                "invalid": sum(1 for c in case_reports if c["oracle_status"] == "invalid"),
            },
        },
        "denominators": {
            "total_cases": len(cases),
            "eligible": len(eligible),
            "pending": len(pending),
            "excluded": len(excluded),
            "sealed_verified": len(sealed_verified),
            "families": len(families),
        },
        "eligibility": {"eligible": eligible, "pending": pending, "excluded": excluded},
        "cases": case_reports,
        "gaps": gaps,
        "readiness": readiness,
        "claims": {
            "read_only": True,
            "offline": True,
            "stdlib_only": True,
            "not_a_gate": True,
            "not_approval": True,
            "no_expected_number_filling": True,
            "no_pending_to_eligible_promotion": True,
            "license_classes_only": list(LICENSE_CLASSES),
            "sealed_plan_is_not_evidence": True,
        },
    }
    report["report_sha256"] = _sha256_json(report)
    return report


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# V2 Readiness Lint Report")
    lines.append("")
    lines.append(f"- report_sha256: {report['report_sha256']}")
    lines.append(f"- manifest_id: {report['manifest_id']}")
    lines.append(f"- corpus_id: {report['corpus_id']}")
    lines.append(f"- protocol_sha256: {report['protocol_sha256']}")
    lines.append(f"- readiness: {report['readiness']}")
    lines.append(f"- policy_status: {report['policy_status']}")
    lines.append(f"- now: {report['now']}")
    lines.append("")
    lines.append("## Input files (SHA-256)")
    lines.append("")
    lines.append("| role | sha256 | bytes |")
    lines.append("|---|---|---|")
    for role in sorted(report["inputs"]):
        item = report["inputs"][role]
        lines.append(f"| {role} | {item['sha256']} | {item['bytes']} |")
    lines.append("")
    lines.append("## Targets and denominators")
    lines.append("")
    lines.append(f"- targets: {json.dumps(report['targets'], sort_keys=True)}")
    lines.append(f"- denominators: {json.dumps(report['denominators'], sort_keys=True)}")
    lines.append(f"- split counts: {json.dumps(report['counts']['splits'], sort_keys=True)}")
    lines.append(f"- families: {json.dumps(report['counts']['family_counts'], sort_keys=True)}")
    lines.append("")
    if report.get("evidence_context") is not None:
        lines.append("## Evidence context (caller-supplied snapshot facts)")
        lines.append("")
        lines.append("```json")
        lines.append(
            json.dumps(report["evidence_context"], indent=2, sort_keys=True, ensure_ascii=False)
        )
        lines.append("```")
        lines.append("")
    lines.append("## Gaps")
    lines.append("")
    if report["gaps"]:
        for gap in report["gaps"]:
            lines.append(f"- {json.dumps(gap, sort_keys=True)}")
    else:
        lines.append("- none")
    lines.append("")
    lines.append("## Cases")
    lines.append("")
    header = (
        "| case_id | split | family | license | oracle | custody | candidates | "
        "eligibility | reasons |"
    )
    lines.append(header)
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for case in report["cases"]:
        reasons = ", ".join(case["reasons"]) if case["reasons"] else "none"
        left = (
            f"| {case['case_id']} | {case['split']} | {case['family']} | "
            f"{case['license_status']} | "
        )
        right = (
            f"{case['oracle_status']} | {case['custody_status']} | "
            f"{case['candidates_count']}/{case['candidates_required']} | "
            f"{case['eligibility']} | {reasons} |"
        )
        lines.append(left + right)
    lines.append("")
    lines.append("## Eligibility summary")
    lines.append("")
    for key in ("eligible", "pending", "excluded"):
        lines.append(f"- {key}: {json.dumps(report['eligibility'][key])}")
    lines.append("")
    lines.append("## Claims")
    lines.append("")
    lines.append(f"- {json.dumps(report['claims'], sort_keys=True)}")
    lines.append("")
    return "\n".join(lines)


def _output_paths(out: str) -> tuple[Path, Path]:
    path = Path(out)
    if path.suffix == ".json":
        return path, path.with_suffix(".md")
    if path.suffix == ".md":
        return path.with_suffix(".json"), path
    return path / REPORT_JSON_NAME, path / REPORT_MD_NAME


def run(args: argparse.Namespace) -> tuple[dict[str, Any], str]:
    now = _require_utc(args.now, "--now")
    manifest_raw, raw_manifest, sha_manifest = _load_json(Path(args.manifest), "manifest")
    manifest_doc, manifest = _validate_manifest(manifest_raw)
    loaded: dict[str, Any] = {}
    inputs_meta: dict[str, dict[str, Any]] = {
        "manifest": {"sha256": sha_manifest, "bytes": len(raw_manifest)}
    }
    paths = {
        "inventory": args.inventory,
        "license_register": args.license_register,
        "oracle_register": args.oracle_register,
        "custody_tracker": args.custody_tracker,
        "expanded_candidates": args.expanded_candidates,
    }
    for role, path_value in paths.items():
        document, raw, sha = _load_json(Path(path_value), role)
        expected = manifest["input_sha256"][role]
        if sha != expected:
            _fail("input_sha256_mismatch", f"{role}: actual {sha} != manifest {expected}")
        loaded[role] = document
        inputs_meta[role] = {"sha256": sha, "bytes": len(raw)}
    corpus_id = manifest["corpus_id"]
    allow_pending = bool(getattr(args, "allow_pending_evidence", False))
    inventory_doc, cases, _splits = _validate_inventory(
        loaded["inventory"], corpus_id, allow_pending=allow_pending
    )
    licenses = _validate_license_register(loaded["license_register"], corpus_id)
    cases_by_id = {case["case_id"]: case for case in cases}
    oracles = _validate_oracle_register(
        loaded["oracle_register"],
        corpus_id,
        case_ids=set(cases_by_id),
        manifest_id=manifest["manifest_id"],
    )
    custody = _validate_custody(loaded["custody_tracker"], corpus_id, cases_by_id)
    candidates = _validate_candidates(loaded["expanded_candidates"], corpus_id, cases)
    report = build_report(
        manifest=manifest,
        inputs_meta=inputs_meta,
        inventory=inventory_doc,
        cases=cases,
        licenses=licenses,
        oracles=oracles,
        custody=custody,
        candidates=candidates,
        now=now,
    )
    markdown = render_markdown(report)
    return report, markdown


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", "--readiness-manifest", dest="manifest", required=True)
    parser.add_argument("--inventory", "--cases", dest="inventory", required=True)
    parser.add_argument("--license-register", "--licenses", dest="license_register", required=True)
    parser.add_argument("--oracle-register", "--oracles", dest="oracle_register", required=True)
    parser.add_argument("--custody-tracker", "--custody", dest="custody_tracker", required=True)
    parser.add_argument(
        "--expanded-candidates", "--expanded", dest="expanded_candidates", required=True
    )
    parser.add_argument("--out", default=None)
    parser.add_argument(
        "--now",
        required=True,
        help="required UTC YYYY-MM-DDTHH:MM:SSZ for oracle/custody expiry checks",
    )
    parser.add_argument("--strict", action="store_true")
    parser.add_argument(
        "--allow-pending-evidence",
        "--audit-pending",
        dest="allow_pending_evidence",
        action="store_true",
        help="audit mode: accept explicit PENDING_EVIDENCE hashes/family/split for absent evidence",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_arguments(parser)
    args = parser.parse_args(argv)
    try:
        report, markdown = run(args)
    except (LintError, OSError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}, sort_keys=True))
        return 2
    if args.out:
        json_path, md_path = _output_paths(args.out)
        _write_atomic(json_path, _pretty_bytes(report))
        _write_atomic(md_path, markdown.encode("utf-8"))
    print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False))
    if args.strict and report["readiness"] != "READY":
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
