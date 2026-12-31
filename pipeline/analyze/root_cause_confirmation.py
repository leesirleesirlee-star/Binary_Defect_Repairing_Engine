"""P1-5 independent root-cause confirmation validator (research only).

Validates a RootCauseConfirmationV1 record that turns an unverified root-cause
hypothesis into one of HYPOTHESIS / CONFIRMED / REFUTED / UNCERTAIN using
declared falsification checks and an independent reproduction record. This
module does not generate hypotheses, run symbolic/fuzz/dynamic tools, read
hidden truth, execute a candidate or emit a repair verdict.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

ROOT_CAUSE_CONFIRMATION_SCHEMA_VERSION = "RootCauseConfirmationV1"
ROOT_CAUSE_CONFIRMATION_RECORD_SCHEMA_VERSION = "RootCauseConfirmationRecordV1"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

_REQUIRED = {
    "schema_version",
    "case_id",
    "finding_id",
    "hypothesis_id",
    "binary_sha256",
    "root_cause_artifact_sha256",
    "evidence_pack_sha256",
    "hypothesis_author",
    "minimal_reproduction",
    "falsification_checks",
    "independent_reproduction",
}
_REPRO_KEYS = {"input_sha256", "observed_exit", "observed_signal", "reproduced_by"}
_CHECK_KEYS = {"check_id", "kind", "outcome", "evidence_sha256", "note"}
_INDEP_KEYS = {
    "reproducer_id",
    "independent",
    "input_sha256",
    "observed_exit",
    "observed_signal",
    "outcome",
    "evidence_sha256",
}
_CHECK_KINDS = {"static", "dynamic", "symbolic", "differential"}
_CHECK_OUTCOMES = {"not_falsified", "falsified", "not_run", "inconclusive"}
_REPRO_OUTCOMES = {"reproduced", "not_reproduced", "inconclusive"}


class RootCauseConfirmationError(ValueError):
    """Stable fail-closed error for root-cause confirmation validation."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _keys(value: Any, expected: set[str], code: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RootCauseConfirmationError("invalid_record", "expected object")
    got = set(value)
    if got != expected:
        raise RootCauseConfirmationError(
            code, f"missing={sorted(expected - got)} extra={sorted(got - expected)}"
        )
    return value


def _hex(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        raise RootCauseConfirmationError("invalid_hash", field)
    return value


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RootCauseConfirmationError("invalid_field", field)
    return value


def _int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RootCauseConfirmationError("invalid_integer", field)
    return value


def _validate_repro(value: Any) -> dict[str, Any]:
    item = _keys(value, _REPRO_KEYS, "invalid_minimal_reproduction")
    signal = item["observed_signal"]
    if signal is not None and not isinstance(signal, str):
        raise RootCauseConfirmationError("invalid_field", "observed_signal")
    return {
        "input_sha256": _hex(item["input_sha256"], "minimal_reproduction.input_sha256"),
        "observed_exit": _int(item["observed_exit"], "minimal_reproduction.observed_exit"),
        "observed_signal": signal,
        "reproduced_by": _text(item["reproduced_by"], "minimal_reproduction.reproduced_by"),
    }


def _validate_checks(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise RootCauseConfirmationError("missing_falsification_checks", "falsification_checks")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for idx, raw in enumerate(value):
        item = _keys(raw, _CHECK_KEYS, "invalid_falsification_check")
        check_id = _text(item["check_id"], f"falsification_checks[{idx}].check_id")
        if check_id in seen:
            raise RootCauseConfirmationError("duplicate_check_id", check_id)
        seen.add(check_id)
        kind = item["kind"]
        if kind not in _CHECK_KINDS:
            raise RootCauseConfirmationError("invalid_check_kind", str(kind))
        outcome = item["outcome"]
        if outcome not in _CHECK_OUTCOMES:
            raise RootCauseConfirmationError("invalid_check_outcome", str(outcome))
        out.append(
            {
                "check_id": check_id,
                "kind": kind,
                "outcome": outcome,
                "evidence_sha256": _hex(
                    item["evidence_sha256"], f"falsification_checks[{idx}].evidence_sha256"
                ),
                "note": _text(item["note"], f"falsification_checks[{idx}].note"),
            }
        )
    return out


def _validate_independent(value: Any, author: str, repro: dict[str, Any]) -> dict[str, Any]:
    item = _keys(value, _INDEP_KEYS, "invalid_independent_reproduction")
    if item["independent"] is not True:
        raise RootCauseConfirmationError("not_independent", "independent must be true")
    reproducer = _text(item["reproducer_id"], "independent_reproduction.reproducer_id")
    if reproducer == author or reproducer == repro["reproduced_by"]:
        raise RootCauseConfirmationError("reproducer_not_independent", "reproducer identity")
    input_sha = _hex(item["input_sha256"], "independent_reproduction.input_sha256")
    if input_sha != repro["input_sha256"]:
        raise RootCauseConfirmationError("input_mismatch", "minimal vs independent input")
    exit_code = _int(item["observed_exit"], "independent_reproduction.observed_exit")
    signal = item["observed_signal"]
    if signal is not None and not isinstance(signal, str):
        raise RootCauseConfirmationError(
            "invalid_field", "independent_reproduction.observed_signal"
        )
    if (exit_code, signal) != (repro["observed_exit"], repro["observed_signal"]):
        raise RootCauseConfirmationError("observation_mismatch", "exit/signal mismatch")
    outcome = item["outcome"]
    if outcome not in _REPRO_OUTCOMES:
        raise RootCauseConfirmationError("invalid_reproduction_outcome", str(outcome))
    return {
        "reproducer_id": reproducer,
        "independent": True,
        "input_sha256": input_sha,
        "observed_exit": exit_code,
        "observed_signal": signal,
        "outcome": outcome,
        "evidence_sha256": _hex(
            item["evidence_sha256"], "independent_reproduction.evidence_sha256"
        ),
    }


def validate_root_cause_confirmation(record: Any) -> dict[str, Any]:
    """Validate root-cause confirmation evidence and compute a closed status."""
    p = _keys(record, _REQUIRED, "invalid_record")
    if p["schema_version"] != ROOT_CAUSE_CONFIRMATION_SCHEMA_VERSION:
        raise RootCauseConfirmationError("unsupported_schema", str(p["schema_version"]))
    author = _text(p["hypothesis_author"], "hypothesis_author")
    repro = _validate_repro(p["minimal_reproduction"])
    if repro["reproduced_by"] == author:
        raise RootCauseConfirmationError(
            "reproducer_not_independent", "minimal reproduction author"
        )
    checks = _validate_checks(p["falsification_checks"])
    independent = _validate_independent(p["independent_reproduction"], author, repro)

    if independent["outcome"] == "not_reproduced":
        status = "REFUTED"
    elif any(c["outcome"] == "falsified" for c in checks):
        status = "REFUTED"
    elif independent["outcome"] == "inconclusive" or any(
        c["outcome"] in {"not_run", "inconclusive"} for c in checks
    ):
        status = "UNCERTAIN"
    else:
        status = "CONFIRMED"

    normalized = {
        "schema_version": ROOT_CAUSE_CONFIRMATION_SCHEMA_VERSION,
        "case_id": _text(p["case_id"], "case_id"),
        "finding_id": _text(p["finding_id"], "finding_id"),
        "hypothesis_id": _text(p["hypothesis_id"], "hypothesis_id"),
        "binary_sha256": _hex(p["binary_sha256"], "binary_sha256"),
        "root_cause_artifact_sha256": _hex(
            p["root_cause_artifact_sha256"], "root_cause_artifact_sha256"
        ),
        "evidence_pack_sha256": _hex(p["evidence_pack_sha256"], "evidence_pack_sha256"),
        "hypothesis_author": author,
        "minimal_reproduction": repro,
        "falsification_checks": checks,
        "independent_reproduction": independent,
    }
    record_sha = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "schema_version": ROOT_CAUSE_CONFIRMATION_RECORD_SCHEMA_VERSION,
        "record_sha256": record_sha,
        "case_id": normalized["case_id"],
        "finding_id": normalized["finding_id"],
        "hypothesis_id": normalized["hypothesis_id"],
        "status": status,
        "root_cause_confirmed": status == "CONFIRMED",
        "repair_verified": False,
        "candidate_executed": False,
        "checks": [
            "schema_fields_exact",
            "artifact_and_evidence_hashes_hex64",
            "falsification_checks_well_formed",
            "independent_reproducer_distinct",
            "independent_reproduction_input_and_observation_bound",
            "closed_status_derived",
        ],
        "limitations": [
            "Validator only: does not run fuzz/symbolic/dynamic tools or read evidence "
            "bytes.",
            "CONFIRMED is bounded to the declared reproducer, input and checks; it is "
            "not a repair verdict or general vulnerability proof.",
            "Repair verification remains separate; candidate execution/Verified status is "
            "not established.",
        ],
        "normalized": normalized,
    }
