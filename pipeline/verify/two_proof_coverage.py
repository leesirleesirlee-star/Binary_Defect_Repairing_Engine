"""Publish the per-case generic two-proof coverage matrix (M3 verify).

The committed snapshot under `pipeline/verify/coverage/` is generated
deterministically from the frozen B-line corpus metadata:

* `benchmark/b-line/cases/manifest.json` (44 records / 19 supported /
  25 unsupported);
* `benchmark/b-line/summary/evidence-index.json` (canonical denominators,
  closed-mechanism 17-case gate facts and S1.1 independent-compliance coverage);
* the canonical nested 17-case gate `cases-index.json` / `gate-result.json`.

Legacy evidence is reported strictly as **historic** evidence:

* the 17-case closed-mechanism gate is behaviour-only on its 17-case runnable
  set and is *not* a generic two-proof claim;
* S1.1 independent ContractV2 compliance covers 8 of 19 supported cases; the
  remaining 11 are behaviour-only under earlier contracts;
* no legacy `VerdictV1` / `ContractV2` / S1.1 record is counted as a current
  generic `BehaviourProofV1` + `ContractComplianceRecordV1` + verified
  `RepairJobOutcomeV2` claim.  Current generic two-proof coverage is currently
  **0 verified cases**; every supported case is `not_run` for generic proofs
  with `unknown` generic support (no generic RepairContractV1/CaseSetV2
  admission is recorded) and every unsupported case is explicitly
  `unsupported`.

The publisher accepts an optional list of current generic evidence entries
(shape: `{"case_id", "outcome", "verdict_record"}`).  Only a complete,
contract-valid, verifier-signed `RepairJobOutcomeV2` with
`claim.status == "verified"` and a matching `VerifierVerdictRecordV1` may
raise current coverage; legacy records and forged/partial outcomes are counted
as rejected and never inflate the matrix.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.verify import two_proof_gate as gate  # noqa: E402
from schemas import outcome_semantics as osem  # noqa: E402

COVERAGE_SCHEMA_VERSION = "TwoProofCoverageMatrixV1"
GENERIC_EVIDENCE_SCHEMA_VERSION = "CurrentGenericTwoProofEvidenceV1"
GENERIC_EVIDENCE_DATA_SCHEMA_VERSION = "CurrentGenericTwoProofEvidenceEntryV1"
COVERAGE_RELATIVE_PATH = "pipeline/verify/coverage/current_two_proof_coverage.json"
GENERIC_EVIDENCE_RELATIVE_PATH = "pipeline/verify/coverage/current_generic_evidence.json"
MANIFEST_RELATIVE_PATH = "benchmark/b-line/cases/manifest.json"
EVIDENCE_INDEX_RELATIVE_PATH = "benchmark/b-line/summary/evidence-index.json"
GATE_DIR_RELATIVE_PATH = "benchmark/b-line/summary/2026-12-13-universality/2026-12-13-universality"
GATE_CASES_INDEX_RELATIVE_PATH = GATE_DIR_RELATIVE_PATH + "/cases-index.json"
GATE_RESULT_RELATIVE_PATH = GATE_DIR_RELATIVE_PATH + "/gate-result.json"

_EXPECTED_DENOMINATORS = {
    "manifest_total": 44,
    "manifest_supported": 19,
    "manifest_unsupported": 25,
    "distinct_binaries_total": 43,
    "distinct_binaries_supported": 18,
    "gate_run_cases": 17,
    "gate_verified_cases": 17,
    "compliance_covered_cases": 8,
    "compliance_behaviour_only_cases": 11,
    "compliance_active_files": 20,
}


class CoverageError(ValueError):
    """Frozen source evidence is inconsistent; publish nothing."""


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CoverageError(f"{label} unreadable: {exc}") from exc
    if not isinstance(doc, dict):
        raise CoverageError(f"{label} must be a JSON object")
    return doc


def _load_generic_evidence(
    root: Path,
    generic_records: list[dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Return (valid_entries, rejected_entries, source_hash)."""
    source_path = root / GENERIC_EVIDENCE_RELATIVE_PATH
    if generic_records is None:
        if not source_path.is_file():
            return [], [], "absent"
        doc = _read_json(source_path, "current generic evidence")
        if doc.get("schema_version") != GENERIC_EVIDENCE_SCHEMA_VERSION:
            raise CoverageError("current generic evidence schema_version invalid")
        raw_records = doc.get("records")
        if not isinstance(raw_records, list):
            raise CoverageError("current generic evidence records must be a list")
        source_hash = _sha256_file(source_path)
    else:
        raw_records = list(generic_records)
        source_hash = "inline"
    valid: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for index, entry in enumerate(raw_records):
        if not isinstance(entry, dict):
            rejected.append({"index": index, "reason": "entry_not_object"})
            continue
        case_id = entry.get("case_id")
        outcome = entry.get("outcome")
        record = entry.get("verdict_record")
        reasons: list[str] = []
        if not isinstance(case_id, str) or not case_id:
            reasons.append("case_id_missing")
        if not isinstance(outcome, dict):
            reasons.append("outcome_not_object")
        if reasons:
            rejected.append({"index": index, "case_id": case_id, "reason": reasons[0]})
            continue
        if outcome.get("schema_version") != "RepairJobOutcomeV2":
            reasons.append("not_repair_job_outcome_v2")
        mapped_from = outcome.get("mapped_from")
        if isinstance(mapped_from, dict) and mapped_from.get("source_schema") == ("VerdictV1"):
            reasons.append("legacy_verdict_not_generic_proof")
        errors = osem.validate_outcome_semantics(outcome)
        if errors:
            reasons.append("outcome_semantics_invalid")
        claim = outcome.get("claim") if isinstance(outcome.get("claim"), dict) else {}
        if claim.get("status") != "verified":
            reasons.append("claim_not_verified")
        if not isinstance(record, dict):
            reasons.append("verdict_record_missing")
        else:
            record_errors = gate.validate_verifier_verdict_record(record, outcome)
            if record_errors:
                reasons.append("verdict_record_invalid")
        if reasons:
            rejected.append(
                {
                    "index": index,
                    "case_id": case_id,
                    "reason": reasons[0],
                    "reasons": reasons,
                }
            )
            continue
        valid.append({"case_id": case_id, "outcome": outcome, "verdict_record": record})
    return valid, rejected, source_hash


def build_coverage_matrix(
    root: Path | str = ROOT,
    *,
    generic_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build the deterministic per-case two-proof coverage matrix."""
    base = Path(root)
    manifest_path = base / MANIFEST_RELATIVE_PATH
    index_path = base / EVIDENCE_INDEX_RELATIVE_PATH
    gate_index_path = base / GATE_CASES_INDEX_RELATIVE_PATH
    gate_result_path = base / GATE_RESULT_RELATIVE_PATH

    manifest = _read_json(manifest_path, "B-line manifest")
    evidence_index = _read_json(index_path, "evidence-index")
    gate_index = _read_json(gate_index_path, "gate cases-index")
    gate_result = _read_json(gate_result_path, "gate-result")

    manifest_sha = _sha256_file(manifest_path)
    index_manifest = (
        evidence_index.get("manifest") if isinstance(evidence_index.get("manifest"), dict) else {}
    )
    if index_manifest.get("sha256") != manifest_sha:
        raise CoverageError("manifest SHA-256 does not match evidence-index")
    records = manifest.get("records")
    if not isinstance(records, list) or not records:
        raise CoverageError("manifest records missing")
    manifest_counts = manifest.get("counts") if isinstance(manifest.get("counts"), dict) else {}
    if manifest_counts.get("total") != len(records):
        raise CoverageError("manifest total does not match record count")
    supported = [record for record in records if record.get("status") == "supported"]
    unsupported = [record for record in records if record.get("status") == "unsupported"]
    if len(supported) != manifest_counts.get("supported") or len(unsupported) != (
        manifest_counts.get("unsupported")
    ):
        raise CoverageError("manifest supported/unsupported counts drift")
    distinct_total = len({record.get("vuln_elf_sha256") for record in records})
    distinct_supported = len({record.get("vuln_elf_sha256") for record in supported})
    manifest_case_ids = {record.get("case_id") for record in records}
    supported_ids = sorted(record["case_id"] for record in supported)

    index_counts = (
        index_manifest.get("counts") if isinstance(index_manifest.get("counts"), dict) else {}
    )
    gate_index_block = (
        evidence_index.get("gate") if isinstance(evidence_index.get("gate"), dict) else {}
    )
    compliance_block = (
        evidence_index.get("compliance")
        if isinstance(evidence_index.get("compliance"), dict)
        else {}
    )

    gate_cases = gate_index.get("cases")
    if not isinstance(gate_cases, list):
        raise CoverageError("gate cases-index cases missing")
    gate_verified_ids = sorted(
        case["case_id"]
        for case in gate_cases
        if isinstance(case, dict) and case.get("outcome") == "verified"
    )
    gate_run_ids = sorted(
        case["case_id"]
        for case in gate_cases
        if isinstance(case, dict) and case.get("outcome") != "unsupported"
    )
    missing_gate_cases = sorted(set(supported_ids) - set(gate_run_ids))
    gate_decision = gate_result.get("decision")
    gate_accepted = (
        isinstance(gate_result.get("gate"), dict) and gate_result["gate"].get("accepted") is True
    )
    compliance_covered = compliance_block.get("covered_cases")
    compliance_behaviour_only = compliance_block.get("behaviour_only_cases")
    if not isinstance(compliance_covered, list) or not isinstance(compliance_behaviour_only, list):
        raise CoverageError("compliance coverage lists missing")
    compliance_covered_ids = sorted(compliance_covered)
    compliance_behaviour_only_ids = sorted(compliance_behaviour_only)
    runs_with_compliance = compliance_block.get("runs_with_compliance")
    if not isinstance(runs_with_compliance, list):
        raise CoverageError("runs_with_compliance missing")
    active_compliance_files = compliance_block.get("active_compliance_files")

    historical = {
        "manifest": {
            "path": MANIFEST_RELATIVE_PATH,
            "sha256": manifest_sha,
            "total": len(records),
            "supported": len(supported),
            "unsupported": len(unsupported),
            "distinct_binaries_total": distinct_total,
            "distinct_binaries_supported": distinct_supported,
            "supported_by_class": index_manifest.get("supported_by_class"),
        },
        "closed_mechanism_gate": {
            "canonical_path": GATE_DIR_RELATIVE_PATH,
            "scope": gate_index_block.get("scope"),
            "run_cases": len(gate_run_ids),
            "verified_cases": len(gate_verified_ids),
            "accepted": bool(gate_accepted),
            "decision": gate_decision,
            "baseline_rate": gate_index_block.get("baseline_rate"),
            "candidate_rate": gate_index_block.get("candidate_rate"),
            "supported_cases_missing_from_gate": missing_gate_cases,
            "is_generic_two_proof": False,
            "is_behaviour_only": True,
            "statement": (
                "17/17 verified on the closed-mechanism 17-case runnable set "
                "(behaviour oracle only); excludes the two post-gate CWE-476 "
                "supported cases; not a 19-case or generic two-proof claim."
            ),
        },
        "s11_independent_compliance": {
            "standard": compliance_block.get("standard"),
            "supported_total": len(supported),
            "covered_case_count": len(compliance_covered_ids),
            "behaviour_only_case_count": len(compliance_behaviour_only_ids),
            "active_compliance_files": active_compliance_files,
            "runs_with_compliance": runs_with_compliance,
            "covered_cases": compliance_covered_ids,
            "behaviour_only_cases": compliance_behaviour_only_ids,
            "is_generic_two_proof": False,
            "statement": (
                "S1.1 ContractV2 independent compliance covers 8 of 19 supported "
                "cases across six active evidence runs; the other 11 have "
                "behaviour-only evidence under earlier contracts."
            ),
        },
        "legacy_vocabulary_isolated": True,
        "legacy_evidence_is_not_generic_proof": True,
        "legacy_records_counted_as_current_generic_proof": 0,
    }
    observed = {
        "manifest_total": len(records),
        "manifest_supported": len(supported),
        "manifest_unsupported": len(unsupported),
        "distinct_binaries_total": distinct_total,
        "distinct_binaries_supported": distinct_supported,
        "gate_run_cases": len(gate_run_ids),
        "gate_verified_cases": len(gate_verified_ids),
        "compliance_covered_cases": len(compliance_covered_ids),
        "compliance_behaviour_only_cases": len(compliance_behaviour_only_ids),
        "compliance_active_files": active_compliance_files,
    }
    for key, expected in _EXPECTED_DENOMINATORS.items():
        if observed[key] != expected:
            raise CoverageError(
                f"denominator drift for {key}: observed {observed[key]!r} != recorded {expected!r}"
            )
    if (
        index_counts.get("total") != len(records)
        or index_counts.get("supported") != len(supported)
        or index_counts.get("unsupported") != len(unsupported)
    ):
        raise CoverageError("evidence-index manifest counts drift")
    if gate_index_block.get("verified_cases") != len(gate_verified_ids) or (
        gate_index_block.get("run_cases") != len(gate_run_ids)
    ):
        raise CoverageError("evidence-index gate counts drift")
    if compliance_block.get("covered_case_count") != len(compliance_covered_ids) or (
        compliance_block.get("behaviour_only_case_count") != len(compliance_behaviour_only_ids)
    ):
        raise CoverageError("evidence-index compliance counts drift")
    if set(compliance_covered_ids) & set(compliance_behaviour_only_ids):
        raise CoverageError("compliance covered and behaviour-only lists overlap")
    if sorted(compliance_covered_ids + compliance_behaviour_only_ids) != supported_ids:
        raise CoverageError("compliance lists do not partition supported cases")
    if sorted(gate_verified_ids) != sorted(gate_run_ids):
        raise CoverageError("gate cases-index has non-verified runnable cases")
    if not set(gate_run_ids) <= set(supported_ids):
        raise CoverageError("gate cases are not a subset of supported cases")
    if sorted(set(supported_ids) - set(gate_run_ids)) != sorted(
        gate_index_block.get("supported_cases_missing_from_gate", [])
    ):
        raise CoverageError("gate missing supported cases drift")

    valid_entries, rejected_entries, generic_source_hash = _load_generic_evidence(
        base,
        generic_records,
    )
    valid_by_case: dict[str, dict[str, Any]] = {}
    for entry in valid_entries:
        case_id = entry["case_id"]
        if case_id not in manifest_case_ids:
            rejected_entries.append(
                {
                    "case_id": case_id,
                    "reason": "case_id_not_in_manifest",
                }
            )
            continue
        if case_id in valid_by_case:
            rejected_entries.append(
                {
                    "case_id": case_id,
                    "reason": "duplicate_case_id",
                }
            )
            continue
        valid_by_case[case_id] = entry

    rows: list[dict[str, Any]] = []
    for record in sorted(records, key=lambda item: str(item.get("case_id"))):
        case_id = record["case_id"]
        status = record["status"]
        gate_status = (
            "verified"
            if case_id in gate_verified_ids
            else ("not_in_gate" if status == "supported" else "not_applicable")
        )
        compliance_status = (
            "compliant"
            if case_id in compliance_covered_ids
            else ("not_covered" if status == "supported" else "not_applicable")
        )
        if case_id in gate_verified_ids:
            behaviour_class = "closed_mechanism_gate_behaviour_only"
        elif case_id in compliance_covered_ids:
            behaviour_class = "s11_legacy_evidence"
        elif case_id in compliance_behaviour_only_ids:
            behaviour_class = "behaviour_only_legacy"
        else:
            behaviour_class = "none_recorded"
        legacy_evidence = {
            "is_historic_only": True,
            "is_generic_two_proof": False,
            "vocabulary_isolated": True,
            "closed_mechanism_gate": {
                "status": gate_status,
                "scope": (
                    "behaviour_only_17_case_closed_mechanism_gate"
                    if gate_status == "verified"
                    else ("not_in_17_case_gate" if status == "supported" else "not_applicable")
                ),
            },
            "s11_independent_compliance": {
                "status": compliance_status,
                "scope": (
                    "ContractV2_legacy_independent_compliance"
                    if compliance_status == "compliant"
                    else (
                        "behaviour_only_no_s11_compliance"
                        if status == "supported"
                        else "not_applicable"
                    )
                ),
            },
            "behaviour_evidence_class": behaviour_class,
            "counted_as_current_generic_proof": False,
        }
        if case_id in valid_by_case:
            current = {
                "generic_support": "supported_by_registered_generic_evidence",
                "generic_support_reason": "verified_outcome_recorded",
                "behaviour_proof": {"status": "passed", "reason_codes": [], "proof_sha256": None},
                "compliance_proof": {"status": "passed", "reason_codes": [], "proof_sha256": None},
                "two_proof_claim_status": "verified",
                "two_proof_verified": True,
                "verified_scope": valid_by_case[case_id]["outcome"]["claim"].get("verified_scope"),
                "reason_codes": list(
                    valid_by_case[case_id]["outcome"]["claim"].get("reason_codes", [])
                ),
                "evidence_source": "current_generic_evidence",
            }
        elif status == "supported":
            current = {
                "generic_support": "unknown",
                "generic_support_reason": (
                    "no_generic_repair_contract_v1_case_set_admission_recorded"
                ),
                "behaviour_proof": {
                    "status": "not_run",
                    "reason_codes": [
                        "no_current_generic_behaviour_proof",
                        "legacy_result_not_generic_proof",
                    ],
                    "proof_sha256": None,
                },
                "compliance_proof": {
                    "status": "not_run",
                    "reason_codes": [
                        "no_current_generic_compliance_record",
                        "legacy_result_not_generic_proof",
                    ],
                    "proof_sha256": None,
                },
                "two_proof_claim_status": "unverified",
                "two_proof_verified": False,
                "verified_scope": None,
                "reason_codes": [
                    "behaviour_missing",
                    "compliance_missing",
                    "legacy_result_not_generic_proof",
                ],
                "evidence_source": "none_current",
            }
        else:
            current = {
                "generic_support": "unsupported",
                "generic_support_reason": "manifest_record_is_unsupported",
                "behaviour_proof": {
                    "status": "unsupported",
                    "reason_codes": ["unsupported_environment"],
                    "proof_sha256": None,
                },
                "compliance_proof": {
                    "status": "unsupported",
                    "reason_codes": ["unsupported_environment"],
                    "proof_sha256": None,
                },
                "two_proof_claim_status": "unsupported",
                "two_proof_verified": False,
                "verified_scope": None,
                "reason_codes": ["unsupported_environment"],
                "evidence_source": "none_current",
            }
        rows.append(
            {
                "case_id": case_id,
                "defect_class": record.get("defect_class"),
                "cwe": record.get("engine_cwe"),
                "binary_sha256": record.get("vuln_elf_sha256"),
                "manifest_status": status,
                "legacy_evidence": legacy_evidence,
                "current_generic": current,
            }
        )

    supported_rows = [row for row in rows if row["manifest_status"] == "supported"]
    unsupported_rows = [row for row in rows if row["manifest_status"] == "unsupported"]
    current = {
        "generic_evidence_records_valid": len(valid_by_case),
        "generic_evidence_records_rejected": len(rejected_entries),
        "rejected_generic_evidence": rejected_entries,
        "manifest_cases_total": len(rows),
        "supported_cases_total": len(supported_rows),
        "unsupported_cases_total": len(unsupported_rows),
        "verified_cases": sum(1 for row in rows if row["current_generic"]["two_proof_verified"]),
        "supported_verified_cases": sum(
            1 for row in supported_rows if row["current_generic"]["two_proof_verified"]
        ),
        "behaviour_passed_cases": sum(
            1 for row in rows if row["current_generic"]["behaviour_proof"]["status"] == "passed"
        ),
        "compliance_passed_cases": sum(
            1 for row in rows if row["current_generic"]["compliance_proof"]["status"] == "passed"
        ),
        "behaviour_not_run_cases": sum(
            1 for row in rows if row["current_generic"]["behaviour_proof"]["status"] == "not_run"
        ),
        "compliance_not_run_cases": sum(
            1 for row in rows if row["current_generic"]["compliance_proof"]["status"] == "not_run"
        ),
        "generic_support_unknown_cases": sum(
            1 for row in rows if row["current_generic"]["generic_support"] == "unknown"
        ),
        "generic_support_unsupported_cases": sum(
            1 for row in rows if row["current_generic"]["generic_support"] == "unsupported"
        ),
        "legacy_records_counted_as_generic_proof": 0,
        "coverage_denominator": (
            "current generic two-proof coverage on the 44-record B-line manifest: "
            "0 verified of 44 (0 of 19 supported legacy cases)"
        ),
        "note": (
            "Legacy VerdictV1 / closed-mechanism gate / S1.1 ContractV2 evidence "
            "is historic only and never inflates current generic two-proof coverage."
        ),
    }
    if current["verified_cases"] != len(valid_by_case):
        raise CoverageError("verified case count does not match valid generic evidence")
    sources = {
        MANIFEST_RELATIVE_PATH: manifest_sha,
        EVIDENCE_INDEX_RELATIVE_PATH: _sha256_file(index_path),
        GATE_CASES_INDEX_RELATIVE_PATH: _sha256_file(gate_index_path),
        GATE_RESULT_RELATIVE_PATH: _sha256_file(gate_result_path),
        "current_generic_evidence": generic_source_hash,
    }
    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "generator": "pipeline.verify.two_proof_coverage.build_coverage_matrix",
        "source_hashes": sources,
        "historic_denominators": historical,
        "current_generic_two_proof": current,
        "legacy_vs_current_boundary": {
            "legacy_evidence_never_counts_as_generic_verified": True,
            "legacy_vocabulary": (
                "VerdictV1 verified_against_stated_criteria / S1.1 compliant are "
                "historic labels, never translated to generic OutcomeV2 verified"
            ),
            "current_generic_required_proofs": ["behaviour", "compliance"],
            "current_generic_guest_attestation_required": True,
            "current_generic_verifier_claim_required": (
                "writer=verify, signed_by_verify=true, verdict_record_sha256 bound"
            ),
        },
        "cases": rows,
    }


def canonical_snapshot_text(matrix: dict[str, Any]) -> str:
    return json.dumps(matrix, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Publish or check the per-case generic two-proof coverage matrix"
    )
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    root = args.root.resolve()
    out_path = args.out if args.out is not None else root / COVERAGE_RELATIVE_PATH
    try:
        matrix = build_coverage_matrix(root)
    except CoverageError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    text = canonical_snapshot_text(matrix)
    if args.write:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(
            json.dumps(
                {
                    "ok": True,
                    "written": str(out_path),
                    "verified_cases": matrix["current_generic_two_proof"]["verified_cases"],
                }
            )
        )
        return 0
    if args.check:
        try:
            current = out_path.read_text(encoding="utf-8")
        except OSError as exc:
            print(json.dumps({"ok": False, "error": f"snapshot unreadable: {exc}"}))
            return 1
        if current != text:
            print(json.dumps({"ok": False, "error": "coverage snapshot drift"}))
            return 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "verified_cases": matrix["current_generic_two_proof"]["verified_cases"],
                    "cases": len(matrix["cases"]),
                }
            )
        )
        return 0
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
