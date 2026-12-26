#!/usr/bin/env python3
"""SE-01 live gate-input hardening and single deterministic gate orchestrator.

This module is the single live path for: validate gate inputs -> derive
mandatory cases -> validate verifier evidence -> evaluate gate -> apply gate to
ledger (sole ledger writer) -> emit deterministic ledger, gate-result and
run-manifest. The historical replay demo is a separate script
(scripts/evolve_history_demo.py) and is never used as a live default.

Mandatory override caveat (#483 standalone): the parent PR #483 head still
exposes operator --mandatory/--mandatory-results flags (an empty mandatory
list can bypass sweep fail-to-pass evidence at that standalone head) and must
merge with #489 (or be rebased onto it). This #489 live path accepts no
operator mandatory override: mandatory cases are always derived from sweep
failures (and optional prereg binding to the same set); legacy --mandatory
and --mandatory-results flags are undefined and rejected by argparse.

Schema (all files are JSON; SHA-256 hex strings are lowercase 64-hex; commit is
lowercase 40-hex; schema_version is integer 1):

Result/manifest document (baseline, candidate, heldout, sweep, validation,
sealed):
  {
    "schema_version": 1,
    "commit": "<40hex>",
    "oracle_version": "<non-empty>",
    "candidate_sha256": "<64hex>",        # required on candidate; if present on
                                          # other inputs it must equal candidate
    "oracle_sha256": "<64hex>",           # optional; if present on multiple
                                          # inputs all values must match
    "binary_sha256": "<64hex>",           # optional default for cases
    "contract_sha256": "<64hex>",         # optional default for cases
    "cases": [
      {"id": "<non-empty>", "defect_class": "<non-empty>",
       "binary_sha256": "<64hex>", "contract_sha256": "<64hex>",
       "repaired": true|false}            # required baseline/candidate;
                                          # optional-but-typed on heldout/
                                          # validation/sealed
    ]
  }
Role extras:
  - heldout: top-level "heldout_id" non-empty; cases non-empty.
  - sweep: each case requires "result" in verified/rejected/unsupported/
    crashed and "input_sha256" <64hex; optional argv list[str] and stdin str.
  - validation/sealed: optional "split" must equal the role name; cases may be
    empty but the key must be a list.
  - baseline/candidate/heldout/sweep: cases non-empty.

Prereg (optional, binds sweep-derived mandatory cases):
  {"schema_version": 1, "commit": 40hex, "oracle_version": "...",
   "mandatory_cases": [
     {"id": "mandatory-<sweep-case-id>", "from_sweep_case": "<sweep-case-id>",
      "kind": "fail_to_pass", "input_sha256": 64hex, "defect_class": "..."}
   ]}
Every prereg mandatory case must match a failing sweep case and the canonical
sweep-derived mandatory set exactly (no missing/extra rows).

Verifier evidence (mandatory results only; raw-artifact content bound):
  {"schema_version": 1, "candidate_sha256": 64hex,
   "commit": 40hex (optional, must match), "oracle_version": "..." (optional),
   "verifier_id": "<non-empty verifier identity, no demo/offline/permissive/
                     dummy/placeholder/fake/self-declared markers>",
   "verifier_version": "<non-empty verifier version>",
   "verdict_sha256": 64hex NON-DEGENERATE canonical SHA-256 of raw_verdict,
   "raw_verdict": {
     "schema_version": 1, "kind": "EvolveVerifierRawVerdictV1" (optional),
     "verifier_id": same, "verifier_version": same,
     "candidate_sha256": 64hex (same as candidate), "commit"/"oracle_version"
       optional and must match when present,
     "cases": [raw verdict per mandatory case, each REQUIRED to contain
       case_id, candidate_sha256, verdict, verifier_id, verifier_version,
       evidence_refs (non-empty list of non-empty strings); optional commit/
       oracle_version/input_sha256 are validated when present],
   },
   "total": N, "verified": n, "rejected": n, "unsupported": n,
   "unmeasured": n, "no_verdict": n,
   "cases": [
     {"case_id": "mandatory-...", "candidate_sha256": 64hex,
      "verdict": "verified|rejected|unsupported|unmeasured|no_verdict|not_run",
      "verdict_sha256": 64hex NON-DEGENERATE canonical SHA-256 of this row's
        raw_verdict, "raw_verdict": the same raw verdict object as in the
        artifact cases, "verified": bool (optional, must match verdict),
      optional verifier_id/verifier_version must match top-level}
   ]}
  Self-declared-only rows (no raw_verdict / missing top-level verdict_sha256 /
  degenerate or mismatched hashes / missing raw case fields, identity or
  evidence_refs) fail closed. Top-level raw_verdict canonical content hash
  must equal verdict_sha256; per-row raw_verdict canonical hash must equal
  row verdict_sha256 and the per-row raw object must equal the corresponding
  raw artifact case; raw artifact cases must exactly match mandatory cases.
  not_run is normalized to the no_verdict denominator category. Denominator
  accounting must satisfy verified+rejected+unsupported+unmeasured+no_verdict
  == total == len(cases), and declared counts must equal actual row counts.
  Only verdict == "verified" maps to a True mandatory result; every other
  verdict maps to False so the gate rejects (not_run/unsupported/unmeasured
  are never treated as success and never dropped).

Verifier attestation residual (M1-owned decision): raw-artifact content
binding (canonical SHA-256 over raw verdict content plus verifier identity,
per-case raw fields and evidence references) is the strongest binding
implemented here without a production verifier attestation/key trust root.
It is NOT cryptographic attestation and does not establish verifier honesty
or an M1-owned trust root; the signed/attested verifier-artifact requirement
remains an M1/verify decision. No fake attestation is emitted.

Gate/ledger/manifest orchestration is deterministic: no timestamps or absolute
paths are written into artifacts; same inputs and prior ledger produce
byte-identical gate-result.json, ledger.json and gate-manifest.json.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.evolve.gate import (  # noqa: E402
    EvolveError,
    apply_gate,
    evaluate_gate,
    extract_mandatory_cases,
    new_ledger,
)

SCHEMA_VERSION = 1
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SWEEP_RESULTS = ("verified", "rejected", "unsupported", "crashed")
SWEEP_FAILURE_RESULTS = ("rejected", "unsupported", "crashed")
VERDICTS = ("verified", "rejected", "unsupported", "unmeasured", "no_verdict", "not_run")
VERDICT_CATEGORY = {
    "verified": "verified",
    "rejected": "rejected",
    "unsupported": "unsupported",
    "unmeasured": "unmeasured",
    "no_verdict": "no_verdict",
    "not_run": "no_verdict",
}
DENOMINATOR_KEYS = ("verified", "rejected", "unsupported", "unmeasured", "no_verdict")
RAW_VERDICT_KIND = "EvolveVerifierRawVerdictV1"
RAW_VERDICT_KINDS = (RAW_VERDICT_KIND, "evolve-verifier-raw-verdict")
RAW_CASE_REQUIRED_FIELDS = (
    "case_id",
    "candidate_sha256",
    "verdict",
    "verifier_id",
    "verifier_version",
    "evidence_refs",
)
VERIFIER_IDENTITY_FORBIDDEN_MARKERS = (
    "demo",
    "offline",
    "permissive",
    "dummy",
    "placeholder",
    "fake",
    "self-declared",
    "self_declared",
)
ROLE_NAMES = ("baseline", "candidate", "heldout", "sweep", "validation", "sealed")
GATE_MANIFEST_KIND = "evolve-gate-manifest"
LIVE_MODE = "live-gate"
NONCLAIMS = (
    "live gate input/orchestration only; not an M1 approval or merge claim",
    "no model self-training, reward model, or autonomous promotion",
    "no SUPPORTED/Release/Trust Root/Verified/P0-09/P0-10/Gate claim",
    "historical demo replay is separate and not valid live gate evidence",
    (
        "verifier evidence is raw-artifact content-hash bound (raw_verdict + "
        "per-case raw_verdict + verifier identity + evidence references); this is "
        "not cryptographic attestation or an M1-owned trust root, whose decision "
        "remains open"
    ),
)


def _fail(message: str) -> None:
    raise EvolveError(message)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _pretty_bytes(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _sha256_document(value: Any) -> str:
    return _sha256_bytes(_canonical_bytes(value))


def _write_json_atomic(path: Path, payload: Any) -> None:
    data = _pretty_bytes(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".evolve-gate-", dir=str(path.parent))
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


def _reject_json_constant(constant: str) -> Any:
    raise EvolveError("json_constant_not_allowed:" + constant)


def load_json_document(path: str | Path, label: str = "input") -> tuple[Any, bytes]:
    """Load a JSON document strictly (UTF-8, no NaN/Infinity); return (doc, raw)."""
    source = Path(path)
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise EvolveError(f"{label}_unreadable:{source}:{exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvolveError(f"{label}_not_utf8:{source}") from exc
    try:
        document = json.loads(text, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise EvolveError(f"{label}_invalid_json:{source}:{exc}") from exc
    return document, raw


def _require_nonempty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        _fail(f"{label}_invalid")
    return value


def _require_hex(value: Any, label: str, length: int = 64) -> str:
    pattern = HEX40 if length == 40 else HEX64
    if not isinstance(value, str) or not pattern.fullmatch(value):
        _fail(f"{label}_invalid_sha256" if length == 64 else f"{label}_invalid_commit")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        _fail(f"{label}_must_be_boolean")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        _fail(f"{label}_invalid")
    return value


def _is_degenerate_hex(value: str) -> bool:
    if len(set(value)) == 1:
        return True
    for period in (2, 4, 8, 16, 32):
        if len(value) % period == 0 and value == value[:period] * (len(value) // period):
            return True
    return False


def _require_nondegenerate_sha256(value: Any, label: str, length: int = 64) -> str:
    digest = _require_hex(value, label, length)
    if _is_degenerate_hex(digest):
        _fail(f"{label}_degenerate")
    return digest


def _require_verifier_identity(value: Any, label: str) -> str:
    identity = _require_nonempty_str(value, label)
    lowered = identity.lower()
    for marker in VERIFIER_IDENTITY_FORBIDDEN_MARKERS:
        if marker in lowered:
            _fail(f"{label}_forbidden_marker:{marker}")
    return identity


def _validate_evidence_refs(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or not value:
        _fail(f"{label}_invalid")
    refs: list[str] = []
    for index, ref in enumerate(value):
        if not isinstance(ref, str) or not ref.strip():
            _fail(f"{label}_invalid:{index}")
        if len(ref) > 512:
            _fail(f"{label}_too_long:{index}")
        if HEX64.fullmatch(ref) and _is_degenerate_hex(ref):
            _fail(f"{label}_degenerate_hash:{index}")
        refs.append(ref)
    return refs


def _validate_raw_verdict_case(
    raw_case: Any,
    label: str,
    *,
    expected_candidate: str,
    verifier_id: str,
    verifier_version: str,
    expected_commit: str | None,
    expected_oracle_version: str | None,
    evidence_commit: str | None,
    evidence_oracle_version: str | None,
) -> dict[str, Any]:
    if not isinstance(raw_case, dict):
        _fail(f"{label}_not_an_object")
    for field in RAW_CASE_REQUIRED_FIELDS:
        if field not in raw_case:
            _fail(f"{label}_missing_field:{field}")
    _require_nonempty_str(raw_case.get("case_id"), f"{label}_case_id")
    candidate = _require_hex(raw_case.get("candidate_sha256"), f"{label}_candidate_sha256")
    if candidate != expected_candidate:
        _fail(f"candidate_sha256_mismatch:{label}")
    verdict = raw_case.get("verdict")
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        _fail(f"{label}_verdict_invalid:{verdict!r}")
    raw_vid = _require_verifier_identity(raw_case.get("verifier_id"), f"{label}_verifier_id")
    raw_vver = _require_verifier_identity(
        raw_case.get("verifier_version"), f"{label}_verifier_version"
    )
    if raw_vid != verifier_id or raw_vver != verifier_version:
        _fail(f"{label}_identity_mismatch")
    _validate_evidence_refs(raw_case.get("evidence_refs"), f"{label}_evidence_refs")
    if "commit" in raw_case:
        raw_commit = _require_hex(raw_case.get("commit"), f"{label}_commit", 40)
        if expected_commit is not None and raw_commit != expected_commit:
            _fail(f"commit_mismatch:{label}")
        if evidence_commit is not None and raw_commit != evidence_commit:
            _fail(f"commit_mismatch:{label}")
    if "oracle_version" in raw_case:
        raw_oracle = _require_nonempty_str(
            raw_case.get("oracle_version"), f"{label}_oracle_version"
        )
        if expected_oracle_version is not None and raw_oracle != expected_oracle_version:
            _fail(f"oracle_version_mismatch:{label}")
        if evidence_oracle_version is not None and raw_oracle != evidence_oracle_version:
            _fail(f"oracle_version_mismatch:{label}")
    if "input_sha256" in raw_case:
        _require_hex(raw_case.get("input_sha256"), f"{label}_input_sha256")
    return copy.deepcopy(raw_case)


def _validate_raw_verdict_artifact(
    raw: Any,
    *,
    expected_candidate: str,
    verifier_id: str,
    verifier_version: str,
    expected_commit: str | None,
    expected_oracle_version: str | None,
    evidence_commit: str | None,
    evidence_oracle_version: str | None,
) -> dict[str, Any]:
    label = "verifier_raw_verdict"
    if not isinstance(raw, dict):
        _fail(f"{label}_not_an_object")
    if type(raw.get("schema_version")) is not int or raw.get("schema_version") != SCHEMA_VERSION:
        _fail(f"{label}_schema_version_invalid")
    if "kind" in raw and raw.get("kind") not in RAW_VERDICT_KINDS:
        _fail(f"{label}_kind_invalid:{raw.get('kind')}")
    raw_vid = _require_verifier_identity(raw.get("verifier_id"), f"{label}_verifier_id")
    raw_vver = _require_verifier_identity(raw.get("verifier_version"), f"{label}_verifier_version")
    if raw_vid != verifier_id or raw_vver != verifier_version:
        _fail(f"{label}_identity_mismatch")
    raw_candidate = _require_hex(raw.get("candidate_sha256"), f"{label}_candidate_sha256")
    if raw_candidate != expected_candidate:
        _fail(f"candidate_sha256_mismatch:{label}")
    if "commit" in raw:
        raw_commit = _require_hex(raw.get("commit"), f"{label}_commit", 40)
        if expected_commit is not None and raw_commit != expected_commit:
            _fail(f"commit_mismatch:{label}")
        if evidence_commit is not None and raw_commit != evidence_commit:
            _fail(f"commit_mismatch:{label}")
    if "oracle_version" in raw:
        raw_oracle = _require_nonempty_str(raw.get("oracle_version"), f"{label}_oracle_version")
        if expected_oracle_version is not None and raw_oracle != expected_oracle_version:
            _fail(f"oracle_version_mismatch:{label}")
        if evidence_oracle_version is not None and raw_oracle != evidence_oracle_version:
            _fail(f"oracle_version_mismatch:{label}")
    cases = raw.get("cases")
    if not isinstance(cases, list):
        _fail(f"{label}_cases_not_a_list")
    raw_cases: dict[str, dict[str, Any]] = {}
    for index, raw_case in enumerate(cases):
        clean = _validate_raw_verdict_case(
            raw_case,
            f"{label}.cases[{index}]",
            expected_candidate=expected_candidate,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            expected_commit=expected_commit,
            expected_oracle_version=expected_oracle_version,
            evidence_commit=evidence_commit,
            evidence_oracle_version=evidence_oracle_version,
        )
        case_id = clean["case_id"]
        if case_id in raw_cases:
            _fail(f"{label}_duplicate_case_id:{case_id}")
        raw_cases[case_id] = clean
    return {
        "cases": raw_cases,
        "verifier_id": raw_vid,
        "verifier_version": raw_vver,
        "candidate_sha256": raw_candidate,
        "sha256": _sha256_document(raw),
    }


def _validate_result_document(document: Any, role: str) -> dict[str, Any]:
    """Validate one baseline/candidate/heldout/sweep/validation/sealed manifest."""
    if role not in ROLE_NAMES:
        _fail(f"unknown_role:{role}")
    if not isinstance(document, dict):
        _fail(f"{role}_not_an_object")
    if (
        type(document.get("schema_version")) is not int
        or document.get("schema_version") != SCHEMA_VERSION
    ):
        _fail(f"{role}_schema_version_invalid")
    commit = _require_hex(document.get("commit"), f"{role}_commit", 40)
    oracle_version = _require_nonempty_str(document.get("oracle_version"), f"{role}_oracle_version")
    candidate_sha = None
    if "candidate_sha256" in document:
        candidate_sha = _require_hex(document.get("candidate_sha256"), f"{role}_candidate_sha256")
    oracle_sha = None
    if "oracle_sha256" in document:
        oracle_sha = _require_hex(document.get("oracle_sha256"), f"{role}_oracle_sha256")
    default_binary = None
    if "binary_sha256" in document:
        default_binary = _require_hex(document.get("binary_sha256"), f"{role}_binary_sha256")
    default_contract = None
    if "contract_sha256" in document:
        default_contract = _require_hex(document.get("contract_sha256"), f"{role}_contract_sha256")
    split_value = None
    if "split" in document:
        split_value = _require_nonempty_str(document.get("split"), f"{role}_split")
        if role in ("validation", "sealed") and split_value != role:
            _fail(f"{role}_split_mismatch:{split_value}")
    if role == "heldout":
        _require_nonempty_str(document.get("heldout_id"), "heldout_id")
    cases = document.get("cases")
    if not isinstance(cases, list):
        _fail(f"{role}_cases_not_a_list")
    if role in ("baseline", "candidate", "heldout", "sweep") and not cases:
        _fail(f"{role}_cases_empty")
    normalized: dict[str, dict[str, Any]] = {}
    for index, raw_case in enumerate(cases):
        if not isinstance(raw_case, dict):
            _fail(f"{role}_case_not_an_object:{index}")
        case_id = _require_nonempty_str(raw_case.get("id"), f"{role}_case_id")
        if case_id in normalized:
            _fail(f"{role}_duplicate_case_id:{case_id}")
        defect_class = _require_nonempty_str(raw_case.get("defect_class"), f"{role}_defect_class")
        binary_value = raw_case.get("binary_sha256", default_binary)
        if binary_value is None:
            _fail(f"{role}_case_binary_sha256_missing:{case_id}")
        binary_sha = _require_hex(binary_value, f"{role}_case_binary_sha256")
        if default_binary is not None and raw_case.get("binary_sha256") is not None:
            if raw_case.get("binary_sha256") != default_binary:
                _fail(f"{role}_case_binary_sha256_conflict:{case_id}")
        contract_value = raw_case.get("contract_sha256", default_contract)
        if contract_value is None:
            _fail(f"{role}_case_contract_sha256_missing:{case_id}")
        contract_sha = _require_hex(contract_value, f"{role}_case_contract_sha256")
        if default_contract is not None and raw_case.get("contract_sha256") is not None:
            if raw_case.get("contract_sha256") != default_contract:
                _fail(f"{role}_case_contract_sha256_conflict:{case_id}")
        if role in ("baseline", "candidate"):
            _require_bool(raw_case.get("repaired"), f"{role}_case_repaired:{case_id}")
        elif "repaired" in raw_case:
            _require_bool(raw_case.get("repaired"), f"{role}_case_repaired:{case_id}")
        if role == "sweep":
            result = raw_case.get("result")
            if result not in SWEEP_RESULTS:
                _fail(f"sweep_case_result_invalid:{case_id}")
            _require_hex(raw_case.get("input_sha256"), f"sweep_case_input_sha256:{case_id}")
            if "argv" in raw_case:
                argv = raw_case.get("argv")
                if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
                    _fail(f"sweep_case_argv_invalid:{case_id}")
            if "stdin" in raw_case and not isinstance(raw_case.get("stdin"), str):
                _fail(f"sweep_case_stdin_invalid:{case_id}")
        normalized[case_id] = {
            "id": case_id,
            "defect_class": defect_class,
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
            "repaired": raw_case.get("repaired") if "repaired" in raw_case else None,
        }
    return {
        "role": role,
        "commit": commit,
        "oracle_version": oracle_version,
        "candidate_sha256": candidate_sha,
        "oracle_sha256": oracle_sha,
        "split": split_value,
        "cases": normalized,
        "ids": set(normalized),
    }


def _assert_disjoint(left: str, right: str, left_ids: set[str], right_ids: set[str]) -> None:
    overlap = sorted(left_ids & right_ids)
    if overlap:
        _fail(f"split_overlap:{left}:{right}:" + ",".join(overlap))


def _check_case_binding(
    binding: dict[str, dict[str, str]],
    role: str,
    cases: dict[str, dict[str, Any]],
) -> None:
    for case_id, case in cases.items():
        expected = binding.get(case_id)
        if expected is None:
            binding[case_id] = {
                "defect_class": case["defect_class"],
                "binary_sha256": case["binary_sha256"],
                "contract_sha256": case["contract_sha256"],
            }
            continue
        for field, error in (
            ("defect_class", "defect_class_mismatch"),
            ("binary_sha256", "binary_sha256_mismatch"),
            ("contract_sha256", "contract_sha256_mismatch"),
        ):
            if case[field] != expected[field]:
                _fail(f"{error}:{role}:{case_id}")


def _validate_prereg_binding(
    prereg: dict[str, Any],
    *,
    bundle_commit: str | None = None,
    bundle_oracle: str | None = None,
    bundle_candidate_sha: str | None = None,
    sweep: dict[str, Any],
) -> list[dict[str, Any]]:
    """Validate prereg and return canonical sweep-derived mandatory cases."""
    if not isinstance(prereg, dict):
        _fail("prereg_not_an_object")
    if (
        type(prereg.get("schema_version")) is not int
        or prereg.get("schema_version") != SCHEMA_VERSION
    ):
        _fail("prereg_schema_version_invalid")
    commit = _require_hex(prereg.get("commit"), "prereg_commit", 40)
    oracle = _require_nonempty_str(prereg.get("oracle_version"), "prereg_oracle_version")
    if bundle_commit is not None and commit != bundle_commit:
        _fail(f"commit_mismatch:prereg:{commit}")
    if bundle_oracle is not None and oracle != bundle_oracle:
        _fail(f"oracle_version_mismatch:prereg:{oracle}")
    if "candidate_sha256" in prereg:
        candidate_sha = _require_hex(prereg.get("candidate_sha256"), "prereg_candidate_sha256")
        if bundle_candidate_sha is not None and candidate_sha != bundle_candidate_sha:
            _fail(f"candidate_sha256_mismatch:prereg:{candidate_sha}")
    mandatory_raw = None
    if "mandatory_cases" in prereg:
        mandatory_raw = prereg.get("mandatory_cases")
    elif "cases" in prereg:
        mandatory_raw = prereg.get("cases")
    else:
        _fail("prereg_mandatory_cases_missing")
    if not isinstance(mandatory_raw, list):
        _fail("prereg_mandatory_cases_not_a_list")
    sweep_meta = _validate_result_document(sweep, "sweep")
    sweep_cases = sweep_meta["cases"]
    sweep_mandatory = extract_mandatory_cases(sweep)
    derived_by_id = {row["id"]: row for row in sweep_mandatory}
    prereg_ids: list[str] = []
    for index, record in enumerate(mandatory_raw):
        if not isinstance(record, dict):
            _fail(f"prereg_mandatory_not_an_object:{index}")
        from_case = record.get("from_sweep_case")
        record_id = record.get("id")
        if from_case is None and isinstance(record_id, str) and record_id.startswith("mandatory-"):
            from_case = record_id[len("mandatory-") :]
        if not isinstance(from_case, str) or not from_case:
            _fail(f"prereg_mandatory_from_sweep_case_invalid:{index}")
        canonical_id = "mandatory-" + from_case
        if record_id is not None and record_id != canonical_id:
            _fail(f"prereg_mandatory_case_substitution:{record_id}:{canonical_id}")
        if canonical_id in prereg_ids:
            _fail(f"prereg_duplicate_mandatory_id:{canonical_id}")
        prereg_ids.append(canonical_id)
        if from_case not in sweep_cases:
            _fail(f"prereg_mandatory_unknown_sweep_case:{from_case}")
        raw_sweep_case = next(
            (
                case
                for case in sweep.get("cases", [])
                if isinstance(case, dict) and case.get("id") == from_case
            ),
            None,
        )
        if raw_sweep_case is None or raw_sweep_case.get("result") not in SWEEP_FAILURE_RESULTS:
            _fail(f"prereg_mandatory_not_failing_sweep_case:{from_case}")
        if record.get("kind") is not None and record.get("kind") != "fail_to_pass":
            _fail(f"prereg_mandatory_kind_invalid:{canonical_id}")
        if "input_sha256" in record and record.get("input_sha256") != raw_sweep_case.get(
            "input_sha256"
        ):
            _fail(f"prereg_mandatory_input_sha256_mismatch:{canonical_id}")
        if "defect_class" in record and record.get("defect_class") != raw_sweep_case.get(
            "defect_class"
        ):
            _fail(f"prereg_mandatory_defect_class_mismatch:{canonical_id}")
        if "reason" in record and record.get("reason") != raw_sweep_case.get("result"):
            _fail(f"prereg_mandatory_reason_mismatch:{canonical_id}")
        if canonical_id not in derived_by_id:
            _fail(f"prereg_mandatory_not_derived_from_sweep:{canonical_id}")
    expected_ids = sorted(derived_by_id)
    if sorted(prereg_ids) != expected_ids:
        missing = sorted(set(expected_ids) - set(prereg_ids))
        extra = sorted(set(prereg_ids) - set(expected_ids))
        details = []
        if missing:
            details.append("missing=" + ",".join(missing))
        if extra:
            details.append("unexpected=" + ",".join(extra))
        _fail("prereg_mandatory_coverage_mismatch:" + ";".join(details))
    return sweep_mandatory


def derive_mandatory_cases(
    sweep: dict[str, Any], prereg: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Derive mandatory cases from sweep; optional prereg binds the same set.

    A caller-supplied arbitrary mandatory JSON is not accepted by the live CLI;
    mandatory cases always originate from sweep failures (and, when supplied,
    must be pre-registered identically in the prereg manifest).
    """
    _validate_result_document(sweep, "sweep")
    mandatory = extract_mandatory_cases(sweep)
    if prereg is not None:
        _validate_prereg_binding(prereg, sweep=sweep)
    return mandatory


def validate_gate_inputs(
    *,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    heldout: dict[str, Any],
    sweep: dict[str, Any],
    validation: dict[str, Any],
    sealed: dict[str, Any],
    prereg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate all gate inputs and cross-file bindings; return normalized bundle."""
    docs = {
        "baseline": baseline,
        "candidate": candidate,
        "heldout": heldout,
        "sweep": sweep,
        "validation": validation,
        "sealed": sealed,
    }
    metas = {role: _validate_result_document(doc, role) for role, doc in docs.items()}
    commit = metas["candidate"]["commit"]
    oracle_version = metas["candidate"]["oracle_version"]
    for role in ROLE_NAMES:
        if metas[role]["commit"] != commit:
            _fail(f"commit_mismatch:{role}:{metas[role]['commit']}")
        if metas[role]["oracle_version"] != oracle_version:
            _fail(f"oracle_version_mismatch:{role}:{metas[role]['oracle_version']}")
    candidate_sha = metas["candidate"]["candidate_sha256"]
    if candidate_sha is None:
        _fail("candidate_candidate_sha256_missing")
    for role in ROLE_NAMES:
        if role != "candidate" and metas[role]["candidate_sha256"] is not None:
            if metas[role]["candidate_sha256"] != candidate_sha:
                _fail(f"candidate_sha256_mismatch:{role}:{metas[role]['candidate_sha256']}")
    oracle_shas = {
        role: metas[role]["oracle_sha256"]
        for role in ROLE_NAMES
        if metas[role]["oracle_sha256"] is not None
    }
    if len(set(oracle_shas.values())) > 1:
        first_role = next(role for role in ROLE_NAMES if role in oracle_shas)
        _fail("oracle_sha256_mismatch:" + first_role + ":" + str(oracle_shas[first_role]))
    oracle_sha = next(iter(oracle_shas.values())) if oracle_shas else None
    heldout_ids = metas["heldout"]["ids"]
    if not heldout_ids:
        _fail("heldout_cases_empty")
    for role in ("baseline", "candidate"):
        ids = metas[role]["ids"]
        if ids != heldout_ids:
            missing = sorted(heldout_ids - ids)
            extra = sorted(ids - heldout_ids)
            details = []
            if missing:
                details.append("missing=" + ",".join(missing))
            if extra:
                details.append("unexpected=" + ",".join(extra))
            _fail(f"case_id_set_mismatch:{role}:" + ";".join(details))
    sweep_ids = metas["sweep"]["ids"]
    validation_ids = metas["validation"]["ids"]
    sealed_ids = metas["sealed"]["ids"]
    _assert_disjoint("heldout", "sweep", heldout_ids, sweep_ids)
    _assert_disjoint("heldout", "validation", heldout_ids, validation_ids)
    _assert_disjoint("heldout", "sealed", heldout_ids, sealed_ids)
    _assert_disjoint("sweep", "validation", sweep_ids, validation_ids)
    _assert_disjoint("sweep", "sealed", sweep_ids, sealed_ids)
    _assert_disjoint("validation", "sealed", validation_ids, sealed_ids)
    binding: dict[str, dict[str, str]] = {}
    for role in ("baseline", "candidate", "heldout"):
        _check_case_binding(binding, role, metas[role]["cases"])
    for role in ("sweep", "validation", "sealed"):
        _check_case_binding(binding, role, metas[role]["cases"])
    mandatory = derive_mandatory_cases(sweep, None)
    if prereg is not None:
        mandatory = _validate_prereg_binding(
            prereg,
            bundle_commit=commit,
            bundle_oracle=oracle_version,
            bundle_candidate_sha=candidate_sha,
            sweep=sweep,
        )
    mandatory_ids = {str(row["id"]) for row in mandatory}
    for role, ids in (
        ("heldout", heldout_ids),
        ("validation", validation_ids),
        ("sealed", sealed_ids),
    ):
        _assert_disjoint("mandatory", role, mandatory_ids, ids)
    for row in mandatory:
        from_case = row.get("from_sweep_case")
        if from_case not in sweep_ids:
            _fail(f"mandatory_case_unknown_sweep_case:{row.get('id')}")
    all_case_ids = heldout_ids | sweep_ids | validation_ids | sealed_ids | mandatory_ids
    return {
        "docs": docs,
        "metas": metas,
        "commit": commit,
        "oracle_version": oracle_version,
        "candidate_sha256": candidate_sha,
        "oracle_sha256": oracle_sha,
        "splits": {
            "heldout": sorted(heldout_ids),
            "sweep": sorted(sweep_ids),
            "validation": sorted(validation_ids),
            "sealed": sorted(sealed_ids),
            "mandatory": sorted(mandatory_ids),
        },
        "mandatory": mandatory,
        "all_case_ids": all_case_ids,
        "binding": binding,
        "heldout_classes": sorted(
            {meta["defect_class"] for meta in metas["heldout"]["cases"].values()}
        ),
    }


def validate_verifier_evidence(
    evidence: Any,
    *,
    mandatory: list[dict[str, Any]],
    expected_candidate_sha256: str,
    known_case_ids: set[str] | None = None,
    expected_commit: str | None = None,
    expected_oracle_version: str | None = None,
) -> dict[str, Any]:
    """Validate mandatory verifier evidence bound to a raw verdict artifact.

    Self-declared rows are not accepted: evidence must include verifier
    identity, a raw verdict artifact (raw_verdict) whose canonical content
    SHA-256 equals the required top-level verdict_sha256, and per-case raw
    verdict objects whose canonical SHA-256 equals each row's verdict_sha256.
    Per-case raw verdicts must carry the mandatory case id, candidate hash,
    verdict, verifier identity and non-empty evidence references. Zero or
    degenerate SHA-256 values are rejected. This is raw-artifact content
    binding, not cryptographic attestation or an M1-owned trust root; the
    attestation/trust-root decision remains M1-owned and is documented as a
    residual open decision (no fake attestation is emitted).
    """
    mandatory_ids: list[str] = []
    for row in mandatory:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
            _fail("mandatory_case_invalid")
        mandatory_ids.append(row["id"])
    if len(set(mandatory_ids)) != len(mandatory_ids):
        _fail("mandatory_case_ids_not_unique")
    expected_candidate = _require_hex(expected_candidate_sha256, "expected_candidate_sha256")
    zero = {key: 0 for key in DENOMINATOR_KEYS}
    zero["total"] = 0
    if evidence is None:
        if mandatory_ids:
            _fail(
                "verifier_evidence_required: missing verifier evidence file for mandatory cases "
                + ",".join(sorted(mandatory_ids))
            )
        return {
            "provided": False,
            "rows": [],
            "mandatory_results": {},
            "denominator": zero,
            "candidate_sha256": expected_candidate,
            "verifier_id": None,
            "verifier_version": None,
            "verdict_sha256": None,
            "raw_verdict_sha256": None,
            "raw": None,
        }
    if not isinstance(evidence, dict):
        _fail("verifier_evidence_not_an_object")
    if (
        type(evidence.get("schema_version")) is not int
        or evidence.get("schema_version") != SCHEMA_VERSION
    ):
        _fail("verifier_evidence_schema_version_invalid")
    if "kind" in evidence and evidence.get("kind") not in (
        "evolve-verifier-evidence",
        "verifier-evidence",
        "EvolveVerifierEvidenceV1",
    ):
        _fail(f"verifier_evidence_kind_invalid:{evidence.get('kind')}")
    top_candidate = _require_hex(
        evidence.get("candidate_sha256"), "verifier_evidence_candidate_sha256"
    )
    if top_candidate != expected_candidate:
        _fail(f"candidate_sha256_mismatch:verifier_evidence:{top_candidate}")
    evidence_commit: str | None = None
    if "commit" in evidence:
        evidence_commit = _require_hex(evidence.get("commit"), "verifier_evidence_commit", 40)
        if expected_commit is not None and evidence_commit != expected_commit:
            _fail(f"commit_mismatch:verifier_evidence:{evidence_commit}")
    evidence_oracle: str | None = None
    if "oracle_version" in evidence:
        evidence_oracle = _require_nonempty_str(
            evidence.get("oracle_version"), "verifier_evidence_oracle_version"
        )
        if expected_oracle_version is not None and evidence_oracle != expected_oracle_version:
            _fail(f"oracle_version_mismatch:verifier_evidence:{evidence_oracle}")
    verifier_id = _require_verifier_identity(
        evidence.get("verifier_id"), "verifier_evidence_verifier_id"
    )
    verifier_version = _require_verifier_identity(
        evidence.get("verifier_version"), "verifier_evidence_verifier_version"
    )
    if evidence.get("verdict_sha256") is None:
        _fail(
            "verifier_evidence_verdict_sha256_missing: top-level verdict_sha256 over the "
            "raw_verdict artifact content is required"
        )
    top_verdict_sha = _require_nondegenerate_sha256(
        evidence.get("verdict_sha256"), "verifier_evidence_verdict_sha256"
    )
    if "raw_verdict" not in evidence or evidence.get("raw_verdict") is None:
        _fail(
            "verifier_raw_verdict_required: self-declared verifier rows are not accepted; "
            "raw_verdict artifact content is required"
        )
    raw_artifact = evidence.get("raw_verdict")
    raw_info = _validate_raw_verdict_artifact(
        raw_artifact,
        expected_candidate=expected_candidate,
        verifier_id=verifier_id,
        verifier_version=verifier_version,
        expected_commit=expected_commit,
        expected_oracle_version=expected_oracle_version,
        evidence_commit=evidence_commit,
        evidence_oracle_version=evidence_oracle,
    )
    if raw_info["sha256"] != top_verdict_sha:
        _fail(
            "verifier_verdict_sha256_mismatch:top_level: verdict_sha256 does not match "
            "raw_verdict canonical content"
        )
    declared: dict[str, int] = {}
    for key in ("total",) + DENOMINATOR_KEYS:
        if key not in evidence:
            _fail(f"verifier_evidence_denominator_missing:{key}")
        declared[key] = _require_int(evidence.get(key), f"verifier_evidence_{key}")
    cases = evidence.get("cases")
    if not isinstance(cases, list):
        _fail("verifier_evidence_cases_not_a_list")
    seen: set[str] = set()
    rows: list[dict[str, Any]] = []
    actual = {key: 0 for key in DENOMINATOR_KEYS}
    for index, raw_row in enumerate(cases):
        if not isinstance(raw_row, dict):
            _fail(f"verifier_evidence_row_not_an_object:{index}")
        case_id = _require_nonempty_str(raw_row.get("case_id"), "verifier_evidence_case_id")
        if case_id in seen:
            _fail(f"duplicate_verifier_case_id:{case_id}")
        seen.add(case_id)
        row_candidate = _require_hex(
            raw_row.get("candidate_sha256"), f"verifier_evidence_row_candidate_sha256:{case_id}"
        )
        if row_candidate != expected_candidate:
            _fail(f"candidate_sha256_mismatch:verifier_evidence_row:{case_id}")
        verdict = raw_row.get("verdict")
        if not isinstance(verdict, str) or verdict not in VERDICTS:
            _fail(f"verifier_verdict_invalid:{case_id}:{verdict!r}")
        row_verdict_sha = _require_nondegenerate_sha256(
            raw_row.get("verdict_sha256"), f"verifier_evidence_verdict_sha256:{case_id}"
        )
        for identity_field, expected_identity in (
            ("verifier_id", verifier_id),
            ("verifier_version", verifier_version),
        ):
            if identity_field in raw_row:
                row_identity = _require_verifier_identity(
                    raw_row.get(identity_field), f"verifier_evidence_row_{identity_field}:{case_id}"
                )
                if row_identity != expected_identity:
                    _fail(f"verifier_identity_mismatch:{case_id}")
        if "raw_verdict" not in raw_row or raw_row.get("raw_verdict") is None:
            _fail(
                f"verifier_raw_verdict_row_required:{case_id}: per-case raw_verdict object "
                "is required"
            )
        raw_case = _validate_raw_verdict_case(
            raw_row.get("raw_verdict"),
            f"verifier_evidence_row_raw_verdict:{case_id}",
            expected_candidate=expected_candidate,
            verifier_id=verifier_id,
            verifier_version=verifier_version,
            expected_commit=expected_commit,
            expected_oracle_version=expected_oracle_version,
            evidence_commit=evidence_commit,
            evidence_oracle_version=evidence_oracle,
        )
        if raw_case["case_id"] != case_id:
            _fail(f"verifier_raw_verdict_case_id_mismatch:{case_id}")
        if raw_case["verdict"] != verdict:
            _fail(f"verifier_raw_verdict_verdict_mismatch:{case_id}")
        artifact_case = raw_info["cases"].get(case_id)
        if artifact_case is None:
            _fail(f"verifier_raw_verdict_case_missing:{case_id}")
        if _sha256_document(raw_case) != _sha256_document(artifact_case):
            _fail(f"verifier_raw_verdict_row_mismatch:{case_id}")
        raw_case_sha = _sha256_document(raw_case)
        if _is_degenerate_hex(raw_case_sha):
            _fail(f"verifier_raw_verdict_degenerate:{case_id}")
        if row_verdict_sha != raw_case_sha:
            _fail(
                f"verifier_verdict_sha256_mismatch:{case_id}: row verdict_sha256 does not "
                "match raw verdict content"
            )
        if "verified" in raw_row:
            verified = raw_row.get("verified")
            if type(verified) is not bool:
                _fail(f"non_boolean_verifier_result:{case_id}")
            if verified != (verdict == "verified"):
                _fail(f"verifier_verified_field_mismatch:{case_id}")
        if "oracle_version" in raw_row:
            row_oracle = _require_nonempty_str(
                raw_row.get("oracle_version"), f"verifier_evidence_row_oracle_version:{case_id}"
            )
            if expected_oracle_version is not None and row_oracle != expected_oracle_version:
                _fail(f"oracle_version_mismatch:verifier_evidence_row:{case_id}")
        if "input_sha256" in raw_row:
            _require_hex(
                raw_row.get("input_sha256"), f"verifier_evidence_row_input_sha256:{case_id}"
            )
        category = VERDICT_CATEGORY[verdict]
        actual[category] += 1
        rows.append(
            {
                "case_id": case_id,
                "candidate_sha256": row_candidate,
                "verdict": verdict,
                "category": category,
                "verdict_sha256": row_verdict_sha,
                "raw_verdict_sha256": raw_case_sha,
                "verifier_id": verifier_id,
                "verifier_version": verifier_version,
                "evidence_refs": list(raw_case["evidence_refs"]),
            }
        )
    supplied = set(seen)
    expected = set(mandatory_ids)
    missing = sorted(expected - supplied)
    if missing:
        _fail("missing_verifier_case_id: " + ",".join(missing))
    extra = sorted(supplied - expected)
    if extra:
        known = known_case_ids or set()
        unknown = sorted(case_id for case_id in extra if case_id not in known)
        unexpected = sorted(case_id for case_id in extra if case_id in known)
        if unknown:
            _fail("unknown_verifier_case_id: " + ",".join(unknown))
        _fail("unexpected_verifier_case_id: " + ",".join(unexpected))
    raw_case_ids = set(raw_info["cases"])
    if raw_case_ids != supplied:
        missing_raw = sorted(supplied - raw_case_ids)
        extra_raw = sorted(raw_case_ids - supplied)
        if missing_raw:
            _fail("verifier_raw_verdict_case_missing:" + ",".join(missing_raw))
        _fail("verifier_raw_verdict_case_unexpected:" + ",".join(extra_raw))
    if sum(declared[key] for key in DENOMINATOR_KEYS) != declared["total"]:
        _fail(
            "denominator_accounting_mismatch:sum "
            + str(sum(declared[key] for key in DENOMINATOR_KEYS))
            + " != total "
            + str(declared["total"])
        )
    if declared["total"] != len(rows):
        _fail(
            "denominator_accounting_mismatch:total "
            + str(declared["total"])
            + " != rows "
            + str(len(rows))
        )
    for key in DENOMINATOR_KEYS:
        if declared[key] != actual[key]:
            _fail(
                "denominator_accounting_mismatch:"
                + key
                + " declared="
                + str(declared[key])
                + " actual="
                + str(actual[key])
            )
    mandatory_results = {
        case_id: next(row["verdict"] == "verified" for row in rows if row["case_id"] == case_id)
        for case_id in mandatory_ids
    }
    denominator = {key: declared[key] for key in DENOMINATOR_KEYS}
    denominator["total"] = declared["total"]
    return {
        "provided": True,
        "rows": rows,
        "mandatory_results": mandatory_results,
        "denominator": denominator,
        "candidate_sha256": top_candidate,
        "verifier_id": verifier_id,
        "verifier_version": verifier_version,
        "verdict_sha256": top_verdict_sha,
        "raw_verdict_sha256": raw_info["sha256"],
        "raw": evidence,
    }


def _validate_proposal(proposal: Any) -> None:
    if not isinstance(proposal, dict):
        _fail("proposal_not_an_object")
    if "schema_version" in proposal and proposal.get("schema_version") != SCHEMA_VERSION:
        _fail("proposal_schema_version_invalid")
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list):
        _fail("proposal_hypotheses_not_a_list")
    seen: set[str] = set()
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            _fail(f"proposal_hypothesis_not_an_object:{index}")
        skill_id = _require_nonempty_str(hypothesis.get("id"), f"proposal_hypothesis_id:{index}")
        if skill_id in seen:
            _fail(f"proposal_duplicate_hypothesis_id:{skill_id}")
        seen.add(skill_id)
        if "defect_class" in hypothesis and hypothesis.get("defect_class") is not None:
            _require_nonempty_str(
                hypothesis.get("defect_class"), f"proposal_hypothesis_defect_class:{skill_id}"
            )
    if "routes" in proposal and not isinstance(proposal.get("routes"), list):
        _fail("proposal_routes_not_a_list")


def _parse_number(value: Any, label: str) -> float:
    if type(value) is bool or not isinstance(value, (int, float)):
        _fail(f"{label}_invalid")
    try:
        number = float(value)
    except (OverflowError, ValueError):
        _fail(f"{label}_overflow")
    if not math.isfinite(number):
        _fail(f"{label}_not_finite")
    if number < 0:
        _fail(f"{label}_negative")
    return number


def validate_gate_options(
    options: dict[str, Any] | None, *, bundle: dict[str, Any]
) -> dict[str, Any]:
    """Validate optional gate parameters; reject unknown classes/overflow."""
    if options is None:
        options = {}
    if not isinstance(options, dict):
        _fail("gate_options_not_an_object")
    allowed = {
        "cost",
        "cost_budget",
        "evidence_mode",
        "min_sample_per_class",
        "non_inferiority_eps",
        "ci_alpha",
        "bootstrap_replicates",
        "bootstrap_seed",
        "per_class_eps",
        "per_class_min_sample",
        "min_improvement_cases",
        "min_improvement_rate",
    }
    unknown = sorted(set(options) - allowed)
    if unknown:
        _fail("gate_options_unknown:" + ",".join(unknown))
    normalized: dict[str, Any] = {}
    for key in ("cost", "cost_budget"):
        if options.get(key) is not None:
            normalized[key] = _parse_number(options[key], key)
    if "evidence_mode" in options:
        normalized["evidence_mode"] = _require_bool(options.get("evidence_mode"), "evidence_mode")
    if options.get("min_sample_per_class") is not None:
        normalized["min_sample_per_class"] = _require_int(
            options.get("min_sample_per_class"), "min_sample_per_class", minimum=1
        )
    if options.get("non_inferiority_eps") is not None:
        value = _parse_number(options.get("non_inferiority_eps"), "non_inferiority_eps")
        if value > 1:
            _fail("non_inferiority_eps_out_of_range")
        normalized["non_inferiority_eps"] = value
    if options.get("ci_alpha") is not None:
        value = _parse_number(options.get("ci_alpha"), "ci_alpha")
        if not 0 < value < 1:
            _fail("ci_alpha_out_of_range")
        normalized["ci_alpha"] = value
    if options.get("bootstrap_replicates") is not None:
        normalized["bootstrap_replicates"] = _require_int(
            options.get("bootstrap_replicates"), "bootstrap_replicates", minimum=1
        )
    if options.get("bootstrap_seed") is not None:
        value = options.get("bootstrap_seed")
        if type(value) is not int:
            _fail("bootstrap_seed_invalid")
        normalized["bootstrap_seed"] = value
    known_classes = set(bundle.get("heldout_classes") or [])
    for key in ("per_class_eps", "per_class_min_sample"):
        if options.get(key) is not None:
            mapping = options.get(key)
            if not isinstance(mapping, dict):
                _fail(f"{key}_not_an_object")
            for class_key, value in mapping.items():
                if not isinstance(class_key, str) or not class_key:
                    _fail(f"{key}_class_invalid")
                if class_key not in known_classes:
                    _fail(f"unknown_defect_class:{key}:{class_key}")
                if key == "per_class_eps":
                    number = _parse_number(value, f"per_class_eps:{class_key}")
                    if number > 1:
                        _fail(f"per_class_eps_out_of_range:{class_key}")
                else:
                    _require_int(value, f"per_class_min_sample:{class_key}", minimum=1)
            normalized[key] = dict(mapping)
    if options.get("min_improvement_cases") is not None:
        normalized["min_improvement_cases"] = _require_int(
            options.get("min_improvement_cases"), "min_improvement_cases", minimum=1
        )
    if options.get("min_improvement_rate") is not None:
        value = _parse_number(options.get("min_improvement_rate"), "min_improvement_rate")
        if not 0 < value <= 1:
            _fail("min_improvement_rate_out_of_range")
        normalized["min_improvement_rate"] = value
    return normalized


GATE_ONLY_AUTHORITY = "gate_decision_record_not_critic"
GATE_ONLY_MODE = "gate_only"
CRITIC_SOURCE_BINDING_KIND = "CriticSourceBindingV1"
CRITIC_SOURCE_RECORD_BODY_KEYS = frozenset(
    {
        "schema_version",
        "proposal_id",
        "proposal_sha256",
        "judge_id",
        "judge_version",
        "prompt_sha256",
        "mode",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
        "judge_called",
        "verdict",
        "visible_inputs",
        "sealed_visible",
        "authority",
    }
)
CRITIC_SOURCE_ALLOWED_FIELDS = (
    "source_proposal_id",
    "source_proposal_sha256",
    "source_critic_record_id",
    "source_critic_record_sha256",
    "source_fit_evidence_sha256",
    "source_output_sha256",
    "source_judge_id",
    "source_judge_version",
    "source_prompt_sha256",
)
CRITIC_SOURCE_BINDING_BASE_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        *CRITIC_SOURCE_ALLOWED_FIELDS,
        "critic_record_body_sha256",
        "critic_record_envelope_sha256",
        "gate_proposal_sha256",
    }
)
CRITIC_HASH_DOMAIN_KEYS = (
    "critic_record_body_sha256",
    "critic_record_envelope_sha256",
    "gate_proposal_sha256",
    "gate_history_entry_sha256",
)


def _critic_source_output(record: dict[str, Any]) -> dict[str, Any]:
    if "output" in record:
        output = record.get("output")
    elif "raw_verdict" in record:
        output = record.get("raw_verdict")
    else:
        _fail("critic_record_output_required")
    if not isinstance(output, dict):
        _fail("critic_raw_output_invalid")
    return copy.deepcopy(output)


def _critic_source_body(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in record.items()
        if key not in ("record_id", "output", "raw_verdict")
    }


def build_critic_source_binding(
    source_critic_record: dict[str, Any],
    *,
    gate_proposal_sha256: str,
    gate_history_entry_sha256: str | None = None,
    raw_output: Any | None = None,
) -> dict[str, Any]:
    """Build CriticSourceBindingV1 from a validated source critic record.

    Hash domains are deliberately separated:
    - critic_record_body_sha256 = source critic body hash (excludes record_id,
      output/raw_verdict); equals source_critic_record_id and record_id.
    - critic_record_envelope_sha256 = full source critic envelope hash (includes
      record_id and raw output/raw_verdict); equals source_critic_record_sha256.
    - gate_proposal_sha256 = accepted gate payload hash (entry.proposal_sha256).
    - gate_history_entry_sha256 = hash of the accepted history entry core
      (entry without decision and critic_record keys; includes payload).
    """
    if not isinstance(source_critic_record, dict):
        _fail("critic_source_record_not_an_object")
    if any(
        key.startswith("source_") or key == "critic_source_binding" for key in source_critic_record
    ):
        _fail("critic_source_record_contains_source_fields")
    missing = sorted(CRITIC_SOURCE_RECORD_BODY_KEYS - set(source_critic_record))
    if missing:
        _fail("critic_source_record_missing_fields:" + ",".join(missing))
    body = _critic_source_body(source_critic_record)
    unknown = sorted(set(body) - CRITIC_SOURCE_RECORD_BODY_KEYS)
    if unknown:
        _fail("critic_source_record_unknown_fields:" + ",".join(unknown))
    if source_critic_record.get("schema_version") != SCHEMA_VERSION:
        _fail("critic_source_record_schema_version_invalid")
    record_id = _require_hex(source_critic_record.get("record_id"), "critic_source_record_id")
    body_hash = _sha256_document(body)
    if record_id != body_hash:
        _fail("critic_source_record_body_sha256_mismatch")
    proposal_id = _require_nonempty_str(
        source_critic_record.get("proposal_id"), "critic_source_proposal_id"
    )
    proposal_sha = _require_hex(
        source_critic_record.get("proposal_sha256"), "critic_source_proposal_sha256"
    )
    fit_sha = _require_hex(
        source_critic_record.get("fit_evidence_sha256"), "critic_source_fit_evidence_sha256"
    )
    _require_hex(source_critic_record.get("input_sha256"), "critic_source_input_sha256")
    prompt_sha = _require_hex(
        source_critic_record.get("prompt_sha256"), "critic_source_prompt_sha256"
    )
    _require_hex(source_critic_record.get("output_sha256"), "critic_source_output_sha256")
    output = (
        copy.deepcopy(raw_output)
        if raw_output is not None
        else _critic_source_output(source_critic_record)
    )
    if not isinstance(output, dict):
        _fail("critic_raw_output_invalid")
    output_sha = _sha256_document(output)
    if source_critic_record.get("output_sha256") != output_sha:
        _fail("critic_source_output_sha256_mismatch")
    judge_id = _require_nonempty_str(source_critic_record.get("judge_id"), "critic_source_judge_id")
    judge_version = _require_nonempty_str(
        source_critic_record.get("judge_version"), "critic_source_judge_version"
    )
    _require_nonempty_str(source_critic_record.get("mode"), "critic_source_mode")
    _require_nonempty_str(source_critic_record.get("authority"), "critic_source_authority")
    judge_called = source_critic_record.get("judge_called")
    if type(judge_called) is not bool:
        _fail("critic_source_judge_called_invalid")
    verdict = source_critic_record.get("verdict")
    if not isinstance(verdict, dict):
        _fail("critic_source_verdict_invalid")
    visible = source_critic_record.get("visible_inputs")
    if not isinstance(visible, list) or not all(isinstance(item, str) and item for item in visible):
        _fail("critic_source_visible_inputs_invalid")
    sealed_visible = source_critic_record.get("sealed_visible")
    if type(sealed_visible) is not bool or sealed_visible is not False:
        _fail("critic_source_sealed_visible_forbidden")
    if "hidden_truth_included" in source_critic_record and (
        source_critic_record.get("hidden_truth_included") is not False
    ):
        _fail("critic_source_hidden_truth_included_forbidden")
    gate_sha = _require_hex(gate_proposal_sha256, "critic_source_gate_proposal_sha256")
    envelope_sha = _sha256_document(source_critic_record)
    binding: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": CRITIC_SOURCE_BINDING_KIND,
        "source_proposal_id": proposal_id,
        "source_proposal_sha256": proposal_sha,
        "source_critic_record_id": record_id,
        "source_critic_record_sha256": envelope_sha,
        "source_fit_evidence_sha256": fit_sha,
        "source_output_sha256": output_sha,
        "source_judge_id": judge_id,
        "source_judge_version": judge_version,
        "source_prompt_sha256": prompt_sha,
        "critic_record_body_sha256": record_id,
        "critic_record_envelope_sha256": envelope_sha,
        "gate_proposal_sha256": gate_sha,
    }
    if gate_history_entry_sha256 is not None:
        binding["gate_history_entry_sha256"] = _require_hex(
            gate_history_entry_sha256, "critic_source_gate_history_entry_sha256"
        )
    return binding


def validate_critic_source_binding(
    critic_record: dict[str, Any],
    *,
    entry_proposal_sha256: str | None = None,
    entry_core_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate CriticSourceBindingV1 + source data inside a gate-bound envelope."""
    if not isinstance(critic_record, dict):
        _fail("critic_record_not_an_object")
    unknown_source = sorted(
        key
        for key in critic_record
        if key.startswith("source_")
        and key not in {*CRITIC_SOURCE_ALLOWED_FIELDS, "source_critic_record"}
    )
    if unknown_source:
        _fail("critic_source_unknown_fields:" + ",".join(unknown_source))
    missing_source = sorted(
        field
        for field in (*CRITIC_SOURCE_ALLOWED_FIELDS, "source_critic_record")
        if field not in critic_record
    )
    if missing_source:
        _fail("critic_source_missing_fields:" + ",".join(missing_source))
    nested = critic_record.get("source_critic_record")
    if not isinstance(nested, dict):
        _fail("critic_source_record_not_an_object")
    gate_sha = _require_hex(critic_record.get("proposal_sha256"), "critic_record_proposal_sha256")
    if entry_proposal_sha256 is not None and gate_sha != _require_hex(
        entry_proposal_sha256, "entry_proposal_sha256"
    ):
        _fail("critic_source_gate_proposal_sha256_mismatch")
    binding_present = critic_record.get("critic_source_binding")
    if not isinstance(binding_present, dict):
        _fail("critic_source_binding_required")
    allowed_binding_keys = set(CRITIC_SOURCE_BINDING_BASE_KEYS) | {"gate_history_entry_sha256"}
    unknown_binding = sorted(set(binding_present) - allowed_binding_keys)
    if unknown_binding:
        _fail("critic_source_binding_unknown_fields:" + ",".join(unknown_binding))
    missing_binding = sorted(CRITIC_SOURCE_BINDING_BASE_KEYS - set(binding_present))
    if missing_binding:
        _fail("critic_source_binding_missing_fields:" + ",".join(missing_binding))
    history_sha = binding_present.get("gate_history_entry_sha256")
    output = _critic_source_output(critic_record)
    expected = build_critic_source_binding(
        nested,
        gate_proposal_sha256=gate_sha,
        gate_history_entry_sha256=history_sha if isinstance(history_sha, str) else None,
        raw_output=output,
    )
    if history_sha is None:
        _fail("critic_source_binding_missing_fields:gate_history_entry_sha256")
    if binding_present != expected:
        _fail("critic_source_binding_mismatch")
    if entry_core_sha256 is not None and history_sha != _require_hex(
        entry_core_sha256, "entry_core_sha256"
    ):
        _fail("critic_source_gate_history_entry_sha256_mismatch")
    for field in CRITIC_SOURCE_ALLOWED_FIELDS:
        if critic_record.get(field) != binding_present[field]:
            _fail(f"critic_source_field_mismatch:{field}")
    envelope_body = {
        key: value
        for key, value in critic_record.items()
        if key not in ("record_id", "output", "raw_verdict")
    }
    if critic_record.get("record_id") != _sha256_document(envelope_body):
        _fail("critic_record_envelope_sha256_mismatch")
    if critic_record.get("output_sha256") != _sha256_document(output):
        _fail("critic_record_output_sha256_mismatch")
    if critic_record.get("output_sha256") != expected["source_output_sha256"]:
        _fail("critic_record_output_sha256_not_source")
    if "output" in nested or "raw_verdict" in nested:
        nested_output = _critic_source_output(nested)
        if _sha256_document(nested_output) != expected["source_output_sha256"]:
            _fail("critic_source_output_sha256_mismatch")
        if output != nested_output:
            _fail("critic_record_output_mismatch_source")
    for field, expected_value in (
        ("judge_id", expected["source_judge_id"]),
        ("judge_version", expected["source_judge_version"]),
        ("prompt_sha256", expected["source_prompt_sha256"]),
        ("fit_evidence_sha256", expected["source_fit_evidence_sha256"]),
    ):
        if critic_record.get(field) != expected_value:
            _fail(f"critic_source_field_mismatch:{field}")
    return copy.deepcopy(binding_present)


def _build_accepted_critic_provenance(
    *,
    proposal: dict[str, Any],
    proposal_sha256: str,
    entry_reasons: list[str],
    gate_payload: dict[str, Any],
    critic_record: dict[str, Any] | None,
    critic_raw_output: Any | None = None,
    critic_source_binding: dict[str, Any] | None = None,
    gate_history_entry_sha256: str | None = None,
) -> dict[str, Any]:
    """Build the canonical gate-bound critic_record provenance envelope.

    The accepted gate payload is the merged/gate proposal whose canonical hash
    is entry.proposal_sha256. When a real critic record is supplied (#497), it
    binds the original pre-merge proposal; the envelope re-binds
    proposal_sha256 to the accepted gate payload (required by #490/#495) while
    preserving the actual critic record id, canonical physical hash, source
    proposal hash/id and raw output under source_* fields/output. For the
    standalone #489 gate-only path, a clearly marked non-critic gate provenance
    record is emitted. No fake critic approval is claimed.
    """
    if critic_record is None:
        raw_output = {
            "stage": "gate",
            "accepted": True,
            "reasons": list(entry_reasons),
            "proposal_id": proposal.get("proposal_id"),
            "proposal_sha256": proposal_sha256,
            "gate_sha256": _sha256_document(gate_payload),
        }
        body: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "authority": GATE_ONLY_AUTHORITY,
            "mode": GATE_ONLY_MODE,
            "judge_id": "gate:evolve-gate",
            "judge_version": "1",
            "judge_called": False,
            "proposal_id": proposal.get("proposal_id"),
            "proposal_sha256": proposal_sha256,
            "source_proposal_id": proposal.get("proposal_id"),
            "source_proposal_sha256": proposal_sha256,
            "visible_inputs": ["gate_inputs"],
            "sealed_visible": False,
            "hidden_truth_included": False,
            "output": raw_output,
            "output_sha256": _sha256_document(raw_output),
            "verdict": {"ok": True, "reason": "gate accepted", "stage": "gate"},
        }
        critic_body = {key: value for key, value in body.items() if key != "output"}
        record_id = _sha256_document(critic_body)
        return {"record_id": record_id, **copy.deepcopy(body)}
    else:
        if not isinstance(critic_record, dict):
            _fail("critic_record_not_an_object")
        if any(
            key.startswith("source_") or key in ("critic_source_binding",) for key in critic_record
        ):
            _fail("critic_record_input_contains_source_fields")
        raw_output = (
            _critic_source_output(critic_record)
            if ("output" in critic_record or "raw_verdict" in critic_record)
            else None
        )
        if critic_raw_output is not None:
            raw_output = copy.deepcopy(critic_raw_output)
        if raw_output is None:
            _fail("critic_record_output_required")
        if not isinstance(raw_output, dict):
            _fail("critic_raw_output_invalid")
        premature_output_sha = _sha256_document(raw_output)
        _require_hex(critic_record.get("record_id"), "critic_record_record_id")
        if "output_sha256" in critic_record:
            declared_output_sha = _require_hex(
                critic_record.get("output_sha256"), "critic_record_output_sha256"
            )
            if declared_output_sha != premature_output_sha:
                _fail("critic_record_output_sha256_mismatch")
        for flag in ("sealed_visible", "hidden_truth_included"):
            if flag in critic_record:
                value = critic_record.get(flag)
                if type(value) is not bool:
                    _fail(f"critic_record_{flag}_invalid")
                if value is not False:
                    _fail(f"critic_record_{flag}_forbidden")
        if not isinstance(critic_record.get("verdict"), dict):
            _fail("critic_record_verdict_invalid")
        derived_binding = build_critic_source_binding(
            critic_record,
            gate_proposal_sha256=proposal_sha256,
            gate_history_entry_sha256=gate_history_entry_sha256,
            raw_output=raw_output,
        )
        if critic_source_binding is not None:
            if not isinstance(critic_source_binding, dict):
                _fail("critic_source_binding_not_an_object")
            allowed_keys = set(CRITIC_SOURCE_BINDING_BASE_KEYS) | {"gate_history_entry_sha256"}
            unknown = sorted(set(critic_source_binding) - allowed_keys)
            if unknown:
                _fail("critic_source_binding_unknown_fields:" + ",".join(unknown))
            base_expected = {
                key: value
                for key, value in derived_binding.items()
                if key != "gate_history_entry_sha256"
            }
            base_supplied = {
                key: value
                for key, value in critic_source_binding.items()
                if key != "gate_history_entry_sha256"
            }
            if base_supplied != base_expected:
                _fail("critic_source_binding_mismatch")
            if "gate_history_entry_sha256" in critic_source_binding and (
                critic_source_binding["gate_history_entry_sha256"]
                != derived_binding.get("gate_history_entry_sha256")
            ):
                _fail("critic_source_gate_history_entry_sha256_mismatch")
        binding = derived_binding
        if "gate_history_entry_sha256" not in binding:
            _fail("critic_source_gate_history_entry_sha256_required")
        output_sha = binding["source_output_sha256"]
        verdict = critic_record.get("verdict")
        if not isinstance(verdict, dict):
            _fail("critic_record_verdict_invalid")
        body = {
            "schema_version": SCHEMA_VERSION,
            "authority": critic_record.get("authority"),
            "mode": critic_record.get("mode"),
            "judge_id": binding["source_judge_id"],
            "judge_version": binding["source_judge_version"],
            "judge_called": critic_record.get("judge_called"),
            "proposal_id": proposal.get("proposal_id"),
            "proposal_sha256": proposal_sha256,
            "source_proposal_id": binding["source_proposal_id"],
            "source_proposal_sha256": binding["source_proposal_sha256"],
            "source_critic_record_id": binding["source_critic_record_id"],
            "source_critic_record_sha256": binding["source_critic_record_sha256"],
            "source_fit_evidence_sha256": binding["source_fit_evidence_sha256"],
            "source_output_sha256": binding["source_output_sha256"],
            "source_judge_id": binding["source_judge_id"],
            "source_judge_version": binding["source_judge_version"],
            "source_prompt_sha256": binding["source_prompt_sha256"],
            "source_critic_record": copy.deepcopy(critic_record),
            "critic_source_binding": copy.deepcopy(binding),
            "prompt_sha256": binding["source_prompt_sha256"],
            "fit_evidence_sha256": binding["source_fit_evidence_sha256"],
            "input_sha256": _require_hex(
                critic_record.get("input_sha256"), "critic_record_input_sha256"
            ),
            "visible_inputs": copy.deepcopy(critic_record.get("visible_inputs")),
            "sealed_visible": False,
            "hidden_truth_included": False,
            "output": raw_output,
            "output_sha256": output_sha,
            "verdict": copy.deepcopy(verdict),
        }
        critic_body = {key: value for key, value in body.items() if key != "output"}
        record_id = _sha256_document(critic_body)
        envelope = {"record_id": record_id, **copy.deepcopy(body)}
        validate_critic_source_binding(
            envelope,
            entry_proposal_sha256=proposal_sha256,
            entry_core_sha256=gate_history_entry_sha256,
        )
        return envelope


def _attach_accepted_gate_provenance(
    ledger: dict[str, Any],
    *,
    proposal: dict[str, Any],
    gate_payload: dict[str, Any],
    verifier: dict[str, Any],
    critic_record: dict[str, Any] | None,
    critic_raw_output: Any | None = None,
    critic_source_binding: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Attach canonical payload/critic_record/decision provenance to accepted entry."""
    if (
        not isinstance(ledger, dict)
        or not isinstance(ledger.get("history"), list)
        or not ledger["history"]
    ):
        _fail("accepted_history_missing")
    history = ledger["history"]
    entry = history[-1]
    if not isinstance(entry, dict) or entry.get("accepted") is not True or "gate" not in entry:
        _fail("accepted_history_entry_missing")
    proposal_sha256 = _sha256_document(proposal)
    if entry.get("proposal_sha256") != proposal_sha256:
        _fail("accepted_history_proposal_sha256_mismatch")
    if entry.get("gate") != gate_payload:
        _fail("accepted_history_gate_payload_mismatch")
    reasons = entry.get("reasons")
    if not isinstance(reasons, list) or not all(isinstance(item, str) for item in reasons):
        _fail("accepted_history_reasons_invalid")
    entry["payload"] = copy.deepcopy(proposal)
    entry_core = {
        key: value for key, value in entry.items() if key not in ("decision", "critic_record")
    }
    gate_history_entry_sha256 = _sha256_document(entry_core)
    critic = _build_accepted_critic_provenance(
        proposal=proposal,
        proposal_sha256=proposal_sha256,
        entry_reasons=reasons,
        gate_payload=gate_payload,
        critic_record=critic_record,
        critic_raw_output=critic_raw_output,
        critic_source_binding=critic_source_binding,
        gate_history_entry_sha256=gate_history_entry_sha256,
    )
    critic_sha = _sha256_document(critic)
    binding = critic.get("critic_source_binding")
    hash_domains = None
    if isinstance(binding, dict):
        hash_domains = {key: binding[key] for key in CRITIC_HASH_DOMAIN_KEYS}
    evidence: dict[str, Any] = {
        "gate_accepted": True,
        "gate_sha256": _sha256_document(gate_payload),
        "payload_sha256": proposal_sha256,
        "proposal_sha256": proposal_sha256,
        "source_proposal_sha256": critic["source_proposal_sha256"],
        "source_critic_record_id": critic.get("source_critic_record_id"),
        "source_critic_record_sha256": critic.get("source_critic_record_sha256"),
        "critic_record_sha256": critic_sha,
        "verifier_evidence": {
            "verifier_id": verifier.get("verifier_id"),
            "verifier_version": verifier.get("verifier_version"),
            "verdict_sha256": verifier.get("verdict_sha256"),
            "raw_verdict_sha256": verifier.get("raw_verdict_sha256"),
            "denominator": dict(verifier.get("denominator") or {}),
            "mandatory_results": {
                str(key): bool(value)
                for key, value in sorted((verifier.get("mandatory_results") or {}).items())
            },
        },
    }
    if isinstance(binding, dict):
        evidence.update(
            {
                "source_proposal_id": binding["source_proposal_id"],
                "source_fit_evidence_sha256": binding["source_fit_evidence_sha256"],
                "source_output_sha256": binding["source_output_sha256"],
                "source_judge_id": binding["source_judge_id"],
                "source_judge_version": binding["source_judge_version"],
                "source_prompt_sha256": binding["source_prompt_sha256"],
                "source_binding": copy.deepcopy(binding),
                "hash_domains": copy.deepcopy(hash_domains),
            }
        )
    decision: dict[str, Any] = {
        "stage": "gate",
        "accepted": True,
        "reasons": list(reasons),
        "gate": copy.deepcopy(gate_payload),
        "payload": copy.deepcopy(proposal),
        "payload_sha256": proposal_sha256,
        "critic_record": copy.deepcopy(critic),
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": critic_sha,
        "source_proposal_sha256": proposal_sha256,
        "merged_stats": {
            "hypotheses": len(proposal.get("hypotheses", []))
            if isinstance(proposal.get("hypotheses"), list)
            else 0,
            "routes": len(proposal.get("routes", []))
            if isinstance(proposal.get("routes"), list)
            else 0,
        },
        "evidence": evidence,
    }
    if isinstance(binding, dict):
        decision["critic_source_binding"] = copy.deepcopy(binding)
    entry["critic_record"] = copy.deepcopy(critic)
    entry["decision"] = decision
    provenance_summary: dict[str, Any] = {
        "emitted": True,
        "decision_stage": "gate",
        "payload_sha256": proposal_sha256,
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": critic_sha,
        "source_proposal_sha256": critic["source_proposal_sha256"],
        "source_critic_record_id": critic.get("source_critic_record_id"),
        "source_critic_record_sha256": critic.get("source_critic_record_sha256"),
    }
    if isinstance(binding, dict):
        provenance_summary["critic_source_binding"] = copy.deepcopy(binding)
        provenance_summary["hash_domains"] = copy.deepcopy(hash_domains)
        provenance_summary["gate_history_entry_sha256"] = gate_history_entry_sha256
    return provenance_summary


def _input_digest(raw_inputs: dict[str, bytes] | None, role: str, document: Any) -> dict[str, Any]:
    if raw_inputs is not None and role in raw_inputs:
        data = raw_inputs[role]
    else:
        data = _canonical_bytes(document)
    return {"sha256": _sha256_bytes(data), "bytes": len(data)}


def build_gate_manifest(
    *,
    bundle: dict[str, Any],
    verifier: dict[str, Any],
    proposal: dict[str, Any],
    gate_payload: dict[str, Any],
    ledger: dict[str, Any],
    ledger_bytes: bytes,
    gate_bytes: bytes,
    gate_options: dict[str, Any],
    raw_inputs: dict[str, bytes] | None = None,
    prereg: dict[str, Any] | None = None,
    manifest_extras: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build deterministic gate/ledger/input manifest; no timestamps/paths."""
    inputs: dict[str, Any] = {}
    for role in ROLE_NAMES:
        inputs[role] = _input_digest(raw_inputs, role, bundle["docs"][role])
    inputs["proposal"] = _input_digest(raw_inputs, "proposal", proposal)
    if verifier["provided"]:
        inputs["verifier_evidence"] = _input_digest(
            raw_inputs, "verifier_evidence", verifier["raw"]
        )
    else:
        inputs["verifier_evidence"] = {"present": False, "sha256": None, "bytes": 0}
    if prereg is not None:
        inputs["prereg"] = _input_digest(raw_inputs, "prereg", prereg)
    else:
        inputs["prereg"] = {"present": False, "sha256": None, "bytes": 0}
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": GATE_MANIFEST_KIND,
        "mode": LIVE_MODE,
        "commit": bundle["commit"],
        "oracle_version": bundle["oracle_version"],
        "candidate_sha256": bundle["candidate_sha256"],
        "inputs": inputs,
        "splits": bundle["splits"],
        "case_binding": {
            case_id: dict(bundle["binding"][case_id]) for case_id in sorted(bundle["binding"])
        },
        "mandatory_cases": sorted(str(row["id"]) for row in bundle["mandatory"]),
        "verifier_evidence": {
            "present": bool(verifier["provided"]),
            "verifier_id": verifier.get("verifier_id"),
            "verifier_version": verifier.get("verifier_version"),
            "verdict_sha256": verifier.get("verdict_sha256"),
            "raw_verdict_sha256": verifier.get("raw_verdict_sha256"),
            "evidence_binding": (
                "raw_verdict canonical content sha256 + per-case raw_verdict sha256 + "
                "verifier identity + evidence_refs; not cryptographic attestation or "
                "M1 trust root"
            ),
            "denominator": dict(verifier["denominator"]),
            "mandatory_results": {
                str(key): bool(value)
                for key, value in sorted(verifier["mandatory_results"].items())
            },
        },
        "gate_options": {key: gate_options[key] for key in sorted(gate_options)},
        "gate": {
            "accepted": bool(gate_payload.get("accepted")),
            "result_sha256": _sha256_bytes(gate_bytes),
        },
        "ledger": {
            "ledger_id": ledger.get("ledger_id"),
            "revision": ledger.get("revision"),
            "sha256": _sha256_bytes(ledger_bytes),
        },
        "proposal_sha256": _sha256_document(proposal),
        "nonclaims": list(NONCLAIMS),
    }
    if manifest_extras is not None:
        manifest["bridge"] = manifest_extras
    return manifest


def orchestrate_gate(
    *,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    heldout: dict[str, Any],
    sweep: dict[str, Any],
    validation: dict[str, Any],
    sealed: dict[str, Any],
    proposal: dict[str, Any],
    verifier_evidence: dict[str, Any] | None = None,
    prereg: dict[str, Any] | None = None,
    ledger: dict[str, Any] | None = None,
    ledger_id: str = "evolve-gate",
    gate_options: dict[str, Any] | None = None,
    out_dir: str | Path | None = None,
    raw_inputs: dict[str, bytes] | None = None,
    critic_record: dict[str, Any] | None = None,
    critic_raw_output: Any | None = None,
    critic_source_binding: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
    manifest_extras: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate hard gate inputs, evaluate gate, and let the gate write the ledger.

    Returns a dict with gate, ledger, manifest, mandatory and verifier evidence.
    All hard validation fails before any ledger/output write. The gate module's
    apply_gate is the sole ledger writer in this live path.
    """
    bundle = validate_gate_inputs(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        validation=validation,
        sealed=sealed,
        prereg=prereg,
    )
    verifier = validate_verifier_evidence(
        verifier_evidence,
        mandatory=bundle["mandatory"],
        expected_candidate_sha256=bundle["candidate_sha256"],
        known_case_ids=bundle["all_case_ids"],
        expected_commit=bundle["commit"],
        expected_oracle_version=bundle["oracle_version"],
    )
    _validate_proposal(proposal)
    normalized_options = validate_gate_options(gate_options, bundle=bundle)
    gate = evaluate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        mandatory=bundle["mandatory"],
        mandatory_results=verifier["mandatory_results"],
        **normalized_options,
    )
    if gate.accepted:
        denominator = verifier["denominator"]
        if denominator["verified"] != denominator["total"] or denominator["total"] != len(
            bundle["mandatory"]
        ):
            _fail("denominator_accounting_guard: accepted gate without full verified denominator")
        if not all(
            verifier["mandatory_results"].get(str(row["id"])) is True for row in bundle["mandatory"]
        ):
            _fail("mandatory_guard: accepted gate with non-verified mandatory result")
    if ledger is None:
        next_ledger = new_ledger(ledger_id)
    else:
        next_ledger = ledger
    next_ledger = apply_gate(
        next_ledger,
        gate=gate,
        proposal=proposal,
        heldout_id=str(heldout.get("heldout_id")),
        participation=participation,
    )
    gate_payload = gate.as_dict()
    accepted_provenance: dict[str, Any] | None = None
    if gate.accepted:
        accepted_provenance = _attach_accepted_gate_provenance(
            next_ledger,
            proposal=proposal,
            gate_payload=gate_payload,
            verifier=verifier,
            critic_record=critic_record,
            critic_raw_output=critic_raw_output,
            critic_source_binding=critic_source_binding,
        )
    gate_bytes = _pretty_bytes(gate_payload)
    ledger_bytes = _pretty_bytes(next_ledger)
    manifest = build_gate_manifest(
        bundle=bundle,
        verifier=verifier,
        proposal=proposal,
        gate_payload=gate_payload,
        ledger=next_ledger,
        ledger_bytes=ledger_bytes,
        gate_bytes=gate_bytes,
        gate_options=normalized_options,
        raw_inputs=raw_inputs,
        prereg=prereg,
        manifest_extras=manifest_extras,
    )
    if accepted_provenance is not None:
        manifest["accepted_provenance"] = accepted_provenance
    if out_dir is not None:
        output = Path(out_dir)
        _write_json_atomic(output / "gate-result.json", gate_payload)
        _write_json_atomic(output / "ledger.json", next_ledger)
        _write_json_atomic(output / "gate-manifest.json", manifest)
    return {
        "gate": gate_payload,
        "ledger": next_ledger,
        "manifest": manifest,
        "mandatory": bundle["mandatory"],
        "verifier_evidence": verifier,
    }


def _parse_cli_json_or_file(value: str | None, label: str) -> Any:
    if value is None:
        return None
    text = value.strip()
    candidate_path = Path(value)
    if candidate_path.is_file():
        document, _raw = load_json_document(candidate_path, label)
        return document
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except json.JSONDecodeError as exc:
        raise EvolveError(f"{label}_invalid_json_or_file:{value}:{exc}") from exc


def _parse_cli_float(value: str | None, label: str) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise EvolveError(f"{label}_invalid:{value}") from exc


def add_gate_arguments(parser: argparse.ArgumentParser, *, require_proposal: bool = True) -> None:
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--heldout", required=True)
    parser.add_argument("--sweep", required=True)
    parser.add_argument("--validation", required=True)
    parser.add_argument("--sealed", required=True)
    parser.add_argument("--verifier-evidence", default="")
    parser.add_argument("--prereg", default="")
    parser.add_argument("--proposal", required=require_proposal)
    parser.add_argument("--ledger", default="var/evolve/ledger.json")
    parser.add_argument("--out", default="var/evolve")
    parser.add_argument("--cost", default=None)
    parser.add_argument("--cost-budget", default=None)
    parser.add_argument("--evidence-mode", action="store_true")
    parser.add_argument("--min-sample-per-class", type=int, default=None)
    parser.add_argument("--non-inferiority-eps", default=None)
    parser.add_argument("--ci-alpha", default=None)
    parser.add_argument("--bootstrap-replicates", type=int, default=None)
    parser.add_argument("--bootstrap-seed", type=int, default=None)
    parser.add_argument("--per-class-eps", default=None)
    parser.add_argument("--per-class-min-sample", default=None)
    parser.add_argument("--min-improvement-cases", type=int, default=None)
    parser.add_argument("--min-improvement-rate", default=None)


def gate_options_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """Extract validated gate options from CLI arguments (shared by live CLIs)."""
    options: dict[str, Any] = {}
    if getattr(args, "cost", None) is not None:
        options["cost"] = _parse_cli_float(args.cost, "cost")
    if getattr(args, "cost_budget", None) is not None:
        options["cost_budget"] = _parse_cli_float(args.cost_budget, "cost_budget")
    if getattr(args, "evidence_mode", False):
        options["evidence_mode"] = True
    for arg_name, key in (
        ("min_sample_per_class", "min_sample_per_class"),
        ("bootstrap_replicates", "bootstrap_replicates"),
        ("bootstrap_seed", "bootstrap_seed"),
        ("min_improvement_cases", "min_improvement_cases"),
    ):
        value = getattr(args, arg_name, None)
        if value is not None:
            options[key] = value
    for arg_name, key in (
        ("non_inferiority_eps", "non_inferiority_eps"),
        ("ci_alpha", "ci_alpha"),
        ("min_improvement_rate", "min_improvement_rate"),
    ):
        value = getattr(args, arg_name, None)
        if value is not None:
            options[key] = _parse_cli_float(value, key)
    for arg_name, key in (
        ("per_class_eps", "per_class_eps"),
        ("per_class_min_sample", "per_class_min_sample"),
    ):
        value = getattr(args, arg_name, None)
        if value is not None:
            parsed = _parse_cli_json_or_file(value, key)
            options[key] = parsed
    return options


def run_gate_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """CLI adapter: load files, run the single live orchestrator, return gate."""
    documents: dict[str, Any] = {}
    raw_inputs: dict[str, bytes] = {}
    for role, attribute in (
        ("baseline", "baseline"),
        ("candidate", "candidate"),
        ("heldout", "heldout"),
        ("sweep", "sweep"),
        ("validation", "validation"),
        ("sealed", "sealed"),
    ):
        document, raw = load_json_document(getattr(args, attribute), role)
        documents[role] = document
        raw_inputs[role] = raw
    proposal, proposal_raw = load_json_document(args.proposal, "proposal")
    raw_inputs["proposal"] = proposal_raw
    verifier_evidence = None
    if getattr(args, "verifier_evidence", ""):
        verifier_evidence, raw = load_json_document(args.verifier_evidence, "verifier_evidence")
        raw_inputs["verifier_evidence"] = raw
    prereg = None
    if getattr(args, "prereg", ""):
        prereg, raw = load_json_document(args.prereg, "prereg")
        raw_inputs["prereg"] = raw
    ledger = None
    ledger_path = Path(getattr(args, "ledger", "var/evolve/ledger.json"))
    if ledger_path.is_file():
        ledger, _raw = load_json_document(ledger_path, "ledger")
    options = gate_options_from_args(args)
    result = orchestrate_gate(
        baseline=documents["baseline"],
        candidate=documents["candidate"],
        heldout=documents["heldout"],
        sweep=documents["sweep"],
        validation=documents["validation"],
        sealed=documents["sealed"],
        proposal=proposal,
        verifier_evidence=verifier_evidence,
        prereg=prereg,
        ledger=ledger,
        ledger_id=ledger_path.stem,
        gate_options=options,
        out_dir=getattr(args, "out", "var/evolve"),
        raw_inputs=raw_inputs,
    )
    return result["gate"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_gate_arguments(parser)
    args = parser.parse_args(argv)
    try:
        gate = run_gate_from_args(args)
        print(json.dumps(gate, indent=2, sort_keys=True))
        return 0
    except (OSError, EvolveError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
