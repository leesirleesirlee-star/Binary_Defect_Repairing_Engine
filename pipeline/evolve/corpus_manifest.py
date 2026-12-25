"""SE-00 evolution corpus manifest, split isolation, fit view and custody records.

This library makes the formal V2 corpus contract machine-verifiable before any
formal experiment: case identity/metadata, binary-family and binary-SHA split
isolation, a fit-only proposer view that cannot expose validation or sealed
facts, per-split SHA-256 hashes, and hash-bound custody/access/unlock records.

It is a validation and view-projection layer only: it does not create corpora,
open sealed holdouts, execute any experiment, call providers, or write an
acceptance record. Unlock events are validated separately from the manifest so
that unlocking does not mutate the frozen manifest hash.

Field contract (schema_version = EvolutionCorpusManifestV2):
- each case has exactly: case_id, binary_family_id, binary_sha256,
  defect_class, license, contract_sha256, input_sha256, provenance,
  prepared, supported, unsupported_reason, oracle_version;
- provenance has exactly: source_kind, source_ref, source_sha256;
- splits has exactly: fit, validation, sealed_final_test (all non-empty lists
  of case ids; every case is assigned exactly once; overlap and unknown ids are
  rejected);
- the same binary_sha256 or binary_family_id may not cross between
  sealed_final_test and fit/validation; fit and validation may share families;
- split_sha256 has exactly one SHA-256 per split over
  SHA-256("EvolutionCorpusSplitV1\n" + canonical_json({"split": split, "cases": sorted_cases}));
- custody has exactly one record per split with split, split_sha256,
  custody_person, access_log, reason, timestamp, expiry; timestamps are
  timezone-qualified ISO-8601 and expiry must be after timestamp;
- manifest_sha256 = SHA-256("EvolutionCorpusManifestV2\n" + canonical_json(manifest
  without manifest_sha256));
- unlock events (validated by validate_unlock_event/validate_unlock_events, not
  stored inside the manifest) target sealed_final_test only, must match the
  sealed split hash and sealed custody person, carry non-empty access_log,
  reason, timestamp and expiry, must occur within the custody window, and at
  most one sealed unlock event is allowed (one-time unlock);
- build_fit_only_view returns only fit-case facts (plus corpus/protocol/manifest
  commitments and fit count); it never exposes validation/sealed case ids,
  hashes, families, licenses, provenance, custody or unlock facts.

Custody records are hash-bound audit records; this module does not implement
cryptographic signatures, a production trust root, or key custody. Stable error
codes are carried by CorpusManifestError.code.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from datetime import datetime
from typing import Any

from pipeline.evolve.gate import EvolveError

SCHEMA_VERSION = "EvolutionCorpusManifestV2"
MANIFEST_HASH_DOMAIN = "EvolutionCorpusManifestV2\n"
SPLIT_HASH_DOMAIN = "EvolutionCorpusSplitV1\n"
FIT_VIEW_SCHEMA_VERSION = "EvolutionFitCorpusViewV1"
SPLITS = ("fit", "validation", "sealed_final_test")
SEALED_SPLIT = "sealed_final_test"

CASE_KEYS = (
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
PROVENANCE_KEYS = ("source_kind", "source_ref", "source_sha256")
ACCESS_LOG_ENTRY_KEYS = ("actor", "action", "reason", "timestamp")
CUSTODY_RECORD_KEYS = (
    "split",
    "split_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
)
UNLOCK_EVENT_KEYS = (
    "event_id",
    "split",
    "split_sha256",
    "custody_person",
    "access_log",
    "reason",
    "timestamp",
    "expiry",
)

_BODY_KEYS = {"schema_version", "corpus_id", "protocol_sha256", "cases", "splits", "custody"}
_MANIFEST_KEYS = _BODY_KEYS | {"split_sha256", "manifest_sha256"}
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class CorpusManifestError(EvolveError):
    """Raised when an SE-00 corpus manifest, split, custody or unlock check fails."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _canonical(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _digest(domain: str, value: Any) -> str:
    return hashlib.sha256((domain + _canonical(value)).encode("utf-8")).hexdigest()


def _exact_keys(value: Any, keys: tuple[str, ...] | set[str], code: str, what: str) -> dict:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise CorpusManifestError(code, f"{what} keys must be exactly {sorted(keys)}")
    return value


def _nonempty_str(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CorpusManifestError(code, f"{field} must be a non-empty string")
    return value


def _slug(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not _SLUG.match(value):
        raise CorpusManifestError(code, f"{field} is not a valid identifier")
    return value


def _hex64(value: Any, code: str, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise CorpusManifestError(code, f"{field} must be 64 lowercase hex")
    return value


def _bool(value: Any, code: str, field: str) -> bool:
    if not isinstance(value, bool):
        raise CorpusManifestError(code, f"{field} must be boolean")
    return value


def _parse_timestamp(value: Any, code: str, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise CorpusManifestError(code, f"{field} must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise CorpusManifestError(code, f"{field} is not valid ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CorpusManifestError(code, f"{field} must carry a timezone offset")
    return parsed


def _parse_now(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() is None:
            raise CorpusManifestError("invalid_now", "now must be timezone-aware")
        return value
    return _parse_timestamp(value, "invalid_now", "now")


def _validate_provenance(value: Any) -> None:
    _exact_keys(value, PROVENANCE_KEYS, "invalid_provenance", "provenance")
    _nonempty_str(value["source_kind"], "invalid_provenance", "provenance.source_kind")
    _nonempty_str(value["source_ref"], "invalid_provenance", "provenance.source_ref")
    _hex64(value["source_sha256"], "invalid_provenance", "provenance.source_sha256")


def _validate_case(case: Any) -> dict[str, Any]:
    _exact_keys(case, CASE_KEYS, "invalid_case", "case")
    _slug(case["case_id"], "invalid_case", "case_id")
    _slug(case["binary_family_id"], "invalid_case", "binary_family_id")
    _hex64(case["binary_sha256"], "invalid_case", "binary_sha256")
    _slug(case["defect_class"], "invalid_case", "defect_class")
    _nonempty_str(case["license"], "invalid_case", "license")
    _hex64(case["contract_sha256"], "invalid_case", "contract_sha256")
    _hex64(case["input_sha256"], "invalid_case", "input_sha256")
    _validate_provenance(case["provenance"])
    _nonempty_str(case["oracle_version"], "invalid_case", "oracle_version")
    prepared = _bool(case["prepared"], "invalid_support_status", "prepared")
    supported = _bool(case["supported"], "invalid_support_status", "supported")
    reason = case["unsupported_reason"]
    if supported:
        if reason is not None:
            raise CorpusManifestError(
                "invalid_support_status", "supported=true requires unsupported_reason=null"
            )
        if not prepared:
            raise CorpusManifestError(
                "invalid_support_status", "prepared=false cannot be supported=true"
            )
    else:
        _nonempty_str(reason, "invalid_support_status", "unsupported_reason")
    return copy.deepcopy(case)


def _validate_cases(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise CorpusManifestError("invalid_cases", "cases must be a non-empty list")
    validated: list[dict[str, Any]] = []
    seen: set[str] = set()
    for case in value:
        cleaned = _validate_case(case)
        cid = cleaned["case_id"]
        if cid in seen:
            raise CorpusManifestError("duplicate_case_id", f"duplicate case_id {cid}")
        seen.add(cid)
        validated.append(cleaned)
    sha_family: dict[str, str] = {}
    for case in validated:
        sha = case["binary_sha256"]
        family = case["binary_family_id"]
        previous = sha_family.get(sha)
        if previous is not None and previous != family:
            raise CorpusManifestError(
                "binary_family_mismatch",
                f"binary_sha256 {sha} maps to multiple families ({previous}, {family})",
            )
        sha_family[sha] = family
    return validated


def _validate_splits(cases: list[dict[str, Any]], splits: Any) -> dict[str, list[str]]:
    if not isinstance(splits, dict) or set(splits) != set(SPLITS):
        raise CorpusManifestError(
            "invalid_splits", "splits must contain fit, validation, sealed_final_test"
        )
    case_by_id = {case["case_id"]: case for case in cases}
    assigned: dict[str, str] = {}
    cleaned: dict[str, list[str]] = {}
    for split in SPLITS:
        ids = splits[split]
        if not isinstance(ids, list) or not ids:
            raise CorpusManifestError("invalid_splits", f"splits.{split} must be a non-empty list")
        seen: set[str] = set()
        out: list[str] = []
        for case_id in ids:
            if not isinstance(case_id, str) or not case_id:
                raise CorpusManifestError("invalid_splits", f"splits.{split} ids must be non-empty")
            if case_id in seen:
                raise CorpusManifestError(
                    "duplicate_split_assignment", f"duplicate {case_id} in splits.{split}"
                )
            seen.add(case_id)
            if case_id not in case_by_id:
                raise CorpusManifestError(
                    "unknown_case_reference", f"splits.{split} references unknown case {case_id}"
                )
            if case_id in assigned:
                raise CorpusManifestError(
                    "split_overlap",
                    f"case {case_id} appears in both {assigned[case_id]} and {split}",
                )
            assigned[case_id] = split
            out.append(case_id)
        cleaned[split] = out
    missing = sorted(set(case_by_id) - set(assigned))
    if missing:
        raise CorpusManifestError("unassigned_case", f"cases missing from splits: {missing}")
    by_split = {split: [case_by_id[case_id] for case_id in cleaned[split]] for split in SPLITS}
    sealed = by_split[SEALED_SPLIT]
    sealed_bins = {case["binary_sha256"] for case in sealed}
    sealed_families = {case["binary_family_id"] for case in sealed}
    for other in ("fit", "validation"):
        other_cases = by_split[other]
        bin_overlap = sorted(sealed_bins & {case["binary_sha256"] for case in other_cases})
        if bin_overlap:
            raise CorpusManifestError(
                "binary_split_leakage",
                f"same binary_sha256 crosses {other} and {SEALED_SPLIT}: {bin_overlap}",
            )
        family_overlap = sorted(
            sealed_families & {case["binary_family_id"] for case in other_cases}
        )
        if family_overlap:
            raise CorpusManifestError(
                "family_split_leakage",
                f"same binary_family_id crosses {other} and {SEALED_SPLIT}: {family_overlap}",
            )
    return cleaned


def compute_split_sha256(split: str, cases: list[dict[str, Any]]) -> str:
    """Compute the canonical SHA-256 for one split and its (sorted) cases."""
    if split not in SPLITS:
        raise CorpusManifestError("invalid_split", f"unknown split {split!r}")
    if not isinstance(cases, list):
        raise CorpusManifestError("invalid_split", "cases must be a list")
    ordered = sorted(copy.deepcopy(cases), key=lambda case: case["case_id"])
    return _digest(SPLIT_HASH_DOMAIN, {"split": split, "cases": ordered})


def compute_manifest_sha256(manifest: dict[str, Any]) -> str:
    """Compute the canonical manifest SHA-256 excluding manifest_sha256."""
    if not isinstance(manifest, dict):
        raise CorpusManifestError("invalid_manifest", "manifest must be an object")
    body = copy.deepcopy(manifest)
    body.pop("manifest_sha256", None)
    return _digest(MANIFEST_HASH_DOMAIN, body)


def _validate_access_log(value: Any, *, allow_empty: bool, field: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise CorpusManifestError("invalid_access_log", f"{field} must be a list")
    if not value and not allow_empty:
        raise CorpusManifestError("invalid_access_log", f"{field} must not be empty")
    cleaned: list[dict[str, Any]] = []
    for entry in value:
        _exact_keys(entry, ACCESS_LOG_ENTRY_KEYS, "invalid_access_log", f"{field} entry")
        for key in ("actor", "action", "reason"):
            _nonempty_str(entry[key], "invalid_access_log", f"{field}.{key}")
        _parse_timestamp(entry["timestamp"], "invalid_access_log", f"{field}.timestamp")
        cleaned.append(copy.deepcopy(entry))
    return cleaned


def _validate_custody(
    custody: Any,
    cases_by_id: dict[str, dict[str, Any]],
    splits: dict[str, list[str]],
    split_sha256: dict[str, str],
) -> list[dict[str, Any]]:
    if not isinstance(custody, list) or len(custody) != len(SPLITS):
        raise CorpusManifestError(
            "invalid_custody", "custody must have exactly one record per split"
        )
    seen: set[str] = set()
    records: dict[str, dict[str, Any]] = {}
    for record in custody:
        _exact_keys(record, CUSTODY_RECORD_KEYS, "invalid_custody", "custody record")
        split = record["split"]
        if split not in SPLITS:
            raise CorpusManifestError("invalid_custody", f"unknown custody split {split!r}")
        if split in seen:
            raise CorpusManifestError("duplicate_custody", f"duplicate custody record for {split}")
        seen.add(split)
        _hex64(record["split_sha256"], "invalid_custody", "custody.split_sha256")
        if record["split_sha256"] != split_sha256[split]:
            raise CorpusManifestError(
                "split_hash_mismatch", f"custody split_sha256 mismatch for {split}"
            )
        _nonempty_str(record["custody_person"], "invalid_custody", "custody_person")
        _nonempty_str(record["reason"], "invalid_custody", "reason")
        _validate_access_log(record["access_log"], allow_empty=True, field="custody.access_log")
        timestamp = _parse_timestamp(record["timestamp"], "invalid_timestamp", "custody.timestamp")
        expiry = _parse_timestamp(record["expiry"], "invalid_expiry", "custody.expiry")
        if expiry <= timestamp:
            raise CorpusManifestError("invalid_expiry", "custody expiry must be after timestamp")
        records[split] = copy.deepcopy(record)
    if seen != set(SPLITS):
        raise CorpusManifestError("invalid_custody", "missing custody records")
    return [records[split] for split in SPLITS]


def _validate_meta(body: dict[str, Any]) -> None:
    if body.get("schema_version") != SCHEMA_VERSION:
        raise CorpusManifestError("invalid_schema", f"schema_version must be {SCHEMA_VERSION}")
    _slug(body["corpus_id"], "invalid_corpus_id", "corpus_id")
    _hex64(body["protocol_sha256"], "invalid_protocol_sha256", "protocol_sha256")


def _split_hashes(cases: list[dict[str, Any]], splits: dict[str, list[str]]) -> dict[str, str]:
    case_by_id = {case["case_id"]: case for case in cases}
    return {
        split: compute_split_sha256(split, [case_by_id[case_id] for case_id in splits[split]])
        for split in SPLITS
    }


def seal_corpus_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate and seal a corpus manifest, returning a canonical new artifact.

    Cases, split id lists and custody records are canonicalized into a stable
    order before hashing. Existing split_sha256/manifest_sha256 values are
    verified if present; the input object is never mutated. Split overlap,
    binary/family leakage, bad custody/timestamps and hash mismatches fail closed.
    """
    if not isinstance(manifest, dict):
        raise CorpusManifestError("invalid_manifest", "manifest must be an object")
    allowed = _MANIFEST_KEYS
    if not set(manifest).issubset(allowed) or not _BODY_KEYS.issubset(set(manifest)):
        raise CorpusManifestError("invalid_manifest", "manifest keys mismatch")
    body = copy.deepcopy(manifest)
    existing_split = body.pop("split_sha256", None)
    existing_manifest = body.pop("manifest_sha256", None)
    _validate_meta(body)
    cases = _validate_cases(body["cases"])
    splits = _validate_splits(cases, body["splits"])
    sorted_cases = sorted(cases, key=lambda case: case["case_id"])
    sorted_splits = {split: sorted(splits[split]) for split in SPLITS}
    split_hashes = _split_hashes(sorted_cases, sorted_splits)
    if existing_split is not None:
        if not isinstance(existing_split, dict) or set(existing_split) != set(SPLITS):
            raise CorpusManifestError("invalid_split_hash", "split_sha256 keys mismatch")
        for split in SPLITS:
            _hex64(existing_split[split], "invalid_split_hash", f"split_sha256.{split}")
        if existing_split != split_hashes:
            raise CorpusManifestError("split_hash_mismatch", "split_sha256 does not match cases")
    body["cases"] = sorted_cases
    body["splits"] = sorted_splits
    body["split_sha256"] = split_hashes
    cases_by_id = {case["case_id"]: case for case in sorted_cases}
    body["custody"] = _validate_custody(body["custody"], cases_by_id, sorted_splits, split_hashes)
    manifest_digest = compute_manifest_sha256(body)
    if existing_manifest is not None:
        if not isinstance(existing_manifest, str) or not _HEX64.match(existing_manifest):
            raise CorpusManifestError("invalid_manifest_hash", "manifest_sha256 must be 64 hex")
        if existing_manifest != manifest_digest:
            raise CorpusManifestError("manifest_hash_mismatch", "manifest SHA-256 mismatch")
    body["manifest_sha256"] = manifest_digest
    return validate_corpus_manifest(body)


def validate_corpus_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate a sealed corpus manifest: fields, splits, leakage, hashes, custody."""
    if not isinstance(manifest, dict) or set(manifest) != _MANIFEST_KEYS:
        raise CorpusManifestError("invalid_manifest", "sealed manifest keys mismatch")
    _validate_meta(manifest)
    _hex64(manifest["manifest_sha256"], "invalid_manifest_hash", "manifest_sha256")
    cases = _validate_cases(manifest["cases"])
    splits = _validate_splits(cases, manifest["splits"])
    expected_splits = _split_hashes(cases, splits)
    split_sha = manifest["split_sha256"]
    if not isinstance(split_sha, dict) or set(split_sha) != set(SPLITS):
        raise CorpusManifestError("invalid_split_hash", "split_sha256 keys mismatch")
    for split in SPLITS:
        _hex64(split_sha[split], "invalid_split_hash", f"split_sha256.{split}")
        if split_sha[split] != expected_splits[split]:
            raise CorpusManifestError("split_hash_mismatch", f"split_sha256 mismatch for {split}")
    _validate_custody(
        manifest["custody"], {case["case_id"]: case for case in cases}, splits, expected_splits
    )
    expected_manifest = compute_manifest_sha256(manifest)
    if manifest["manifest_sha256"] != expected_manifest:
        raise CorpusManifestError("manifest_hash_mismatch", "manifest SHA-256 mismatch")
    return copy.deepcopy(manifest)


def build_fit_only_view(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return a fit-only proposer view that cannot expose validation/sealed facts.

    The manifest is fully validated first. Only fit cases (with their fit-case
    fields) and corpus/protocol/manifest commitments plus the fit count are
    exposed. Validation/sealed case ids, binary hashes, families, classes,
    licenses, provenance, custody records and unlock events are absent.
    """
    validated = validate_corpus_manifest(manifest)
    case_by_id = {case["case_id"]: case for case in validated["cases"]}
    fit_cases = [copy.deepcopy(case_by_id[cid]) for cid in sorted(validated["splits"]["fit"])]
    return {
        "schema_version": FIT_VIEW_SCHEMA_VERSION,
        "split": "fit",
        "corpus_id": validated["corpus_id"],
        "manifest_sha256": validated["manifest_sha256"],
        "protocol_sha256": validated["protocol_sha256"],
        "case_count": len(fit_cases),
        "cases": fit_cases,
    }


def corpus_scale_facts(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return machine-readable scale facts (counts/families/classes) per split."""
    validated = validate_corpus_manifest(manifest)
    case_by_id = {case["case_id"]: case for case in validated["cases"]}
    split_facts: dict[str, dict[str, Any]] = {}
    for split in SPLITS:
        split_cases = [case_by_id[cid] for cid in validated["splits"][split]]
        split_facts[split] = {
            "case_count": len(split_cases),
            "distinct_binary_sha256_count": len({case["binary_sha256"] for case in split_cases}),
            "binary_families": sorted({case["binary_family_id"] for case in split_cases}),
            "defect_classes": sorted({case["defect_class"] for case in split_cases}),
        }
    return {
        "corpus_id": validated["corpus_id"],
        "protocol_sha256": validated["protocol_sha256"],
        "total_cases": len(validated["cases"]),
        "splits": split_facts,
    }


def validate_unlock_event(
    manifest: dict[str, Any], event: dict[str, Any], *, now: str | datetime | None = None
) -> dict[str, Any]:
    """Validate one sealed_final_test unlock event against manifest/custody."""
    validated = validate_corpus_manifest(manifest)
    if not isinstance(event, dict) or set(event) != set(UNLOCK_EVENT_KEYS):
        raise CorpusManifestError("invalid_unlock_event", "unlock event keys mismatch")
    _slug(event["event_id"], "invalid_unlock_event", "event_id")
    if event["split"] != SEALED_SPLIT:
        raise CorpusManifestError(
            "unlock_split_forbidden", "only sealed_final_test may be unlocked"
        )
    _hex64(event["split_sha256"], "invalid_unlock_event", "split_sha256")
    if event["split_sha256"] != validated["split_sha256"][SEALED_SPLIT]:
        raise CorpusManifestError("split_hash_mismatch", "unlock sealed split hash mismatch")
    custody = {record["split"]: record for record in validated["custody"]}
    sealed_custody = custody[SEALED_SPLIT]
    if event["custody_person"] != sealed_custody["custody_person"]:
        raise CorpusManifestError(
            "unlock_custody_mismatch", "unlock custody_person must match sealed custody record"
        )
    _nonempty_str(event["reason"], "invalid_unlock_event", "reason")
    _validate_access_log(event["access_log"], allow_empty=False, field="unlock.access_log")
    timestamp = _parse_timestamp(event["timestamp"], "invalid_timestamp", "unlock.timestamp")
    expiry = _parse_timestamp(event["expiry"], "invalid_expiry", "unlock.expiry")
    if expiry <= timestamp:
        raise CorpusManifestError("invalid_expiry", "unlock expiry must be after timestamp")
    custody_timestamp = _parse_timestamp(
        sealed_custody["timestamp"], "invalid_timestamp", "custody.timestamp"
    )
    custody_expiry = _parse_timestamp(sealed_custody["expiry"], "invalid_expiry", "custody.expiry")
    if timestamp < custody_timestamp:
        raise CorpusManifestError(
            "unlock_before_custody", "unlock timestamp precedes custody timestamp"
        )
    if timestamp > custody_expiry:
        raise CorpusManifestError(
            "unlock_after_custody_expiry", "unlock timestamp is after custody expiry"
        )
    if expiry > custody_expiry:
        raise CorpusManifestError(
            "unlock_expiry_exceeds_custody", "unlock expiry exceeds sealed custody expiry"
        )
    if now is not None:
        now_dt = _parse_now(now)
        if now_dt < timestamp:
            raise CorpusManifestError("unlock_not_yet_valid", "unlock event is not yet valid")
        if now_dt >= expiry:
            raise CorpusManifestError("unlock_expired", "unlock event has expired")
    return copy.deepcopy(event)


def validate_unlock_events(
    manifest: dict[str, Any],
    unlock_events: list[dict[str, Any]],
    *,
    now: str | datetime | None = None,
) -> list[dict[str, Any]]:
    """Validate a list of unlock events; at most one sealed unlock is allowed."""
    if not isinstance(unlock_events, list):
        raise CorpusManifestError("invalid_unlock_event", "unlock_events must be a list")
    if len(unlock_events) > 1:
        raise CorpusManifestError(
            "duplicate_unlock", "sealed_final_test may be unlocked at most once"
        )
    seen_ids: set[str] = set()
    validated: list[dict[str, Any]] = []
    for event in unlock_events:
        checked = validate_unlock_event(manifest, event, now=now)
        event_id = checked["event_id"]
        if event_id in seen_ids:
            raise CorpusManifestError("duplicate_unlock", f"duplicate unlock event {event_id}")
        seen_ids.add(event_id)
        validated.append(checked)
    return validated
