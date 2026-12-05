"""Assemble and validate an ``AuditReportV1`` (issue #9).

The contract-v2 mode adds one field, ``defect_class``, to the report. The
published ``AuditReportV1`` schema is frozen and closed (``additionalProperties:
false``), and it is owned by M1, so this module does not edit it. A report that
carries ``defect_class`` is validated against an in-memory copy of that schema
which adds exactly one optional property and keeps every other constraint; v1
reports (no ``defect_class``) are unchanged and still validate against the
published schema. A future ``AuditReportV2`` schema can absorb the field without
touching the v1 documents.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import jsonschema

_ROOT = Path(__file__).resolve().parents[2]
_SCHEMA = _ROOT / "schemas" / "AuditReportV1.schema.json"


def load_schema() -> dict:
    return json.loads(_SCHEMA.read_text(encoding="utf-8"))


def _schema_with_defect_class() -> dict:
    """Return a copy of AuditReportV1 with the additive ``defect_class`` field."""
    schema = copy.deepcopy(load_schema())
    schema["properties"]["defect_class"] = {
        "type": "string",
        "pattern": "^[a-z0-9][a-z0-9-]*$",
    }
    return schema


def build_report(
    *,
    report_id: str,
    date: str,
    fixture_sha256: str,
    contract_sha256: str,
    corpus_sha256: str,
    provider: str,
    model_name: str,
    temperature: float,
    prompt_sha256: str,
    runs: list[dict],
    selected_plan: dict,
    reviewer_scores: dict,
    correctness_established: bool,
    decision: str,
    rationale: str,
    limitations: list[str],
    defect_class: str | None = None,
) -> dict:
    """Return a schema-valid ``AuditReportV1`` document.

    ``runs`` entries carry the reviewer-filled ``score`` / ``critical_errors`` /
    ``usable`` / ``notes`` alongside the harness facts. ``defect_class`` is the
    additive contract-v2 field; when it is ``None`` the returned document is the
    plain v1 report with no extra keys.
    """
    report = {
        "schema_version": 1,
        "report_id": report_id,
        "date": date,
        "fixture_sha256": fixture_sha256,
        "contract_sha256": contract_sha256,
        "corpus_sha256": corpus_sha256,
        "model": {"provider": provider, "name": model_name, "temperature": temperature},
        "prompt_sha256": prompt_sha256,
        "runs": runs,
        "selected_plan": selected_plan,
        "reviewer_scores": reviewer_scores,
        "correctness_established": correctness_established,
        "decision": decision,
        "rationale": rationale,
        "limitations": limitations,
    }
    if defect_class is None:
        jsonschema.validate(report, load_schema())
    else:
        report["defect_class"] = defect_class
        jsonschema.validate(report, _schema_with_defect_class())
    return report
