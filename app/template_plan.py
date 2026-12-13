"""Deterministic human-authored ``FixPlanV2`` template for a frozen fixture.

The console needs a runnable plan for a schema-2 registry fixture even when no
AI proposal exists.  The project's G2 fallback branch (``change_scope``) allows a
human-authored patch in that situation, provided the report says so.  This module
builds that plan from the frozen contract and manifest plus the deterministic
analysis finding: it selects the fixture's declared default primitive and its
frozen parameters, exactly like ``scripts/demo_multiclass.py``.

It is deliberately **not** a model call:

* the plan's ``model`` block names a human-authored template, never a provider;
* the plan file lives under ``var/plans/`` and is deterministic for a frozen
  contract;
* the console labels the card as a template that was not audited by G2.

This module is pure data plus file writing.  It does not import a pipeline module,
never executes an ELF and never computes a verdict.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
PLAN_ROOT = ROOT / "var" / "plans"
PLAN_SCHEMA_PATH = ROOT / "schemas" / "FixPlanV2.schema.json"

#: Display provenance shown next to the plan card and the run/outcome surfaces.
PROVENANCE_ZH = "模板方案（由冻结契约生成，非 AI 提案，未做 G2 审计）"
PROVENANCE_EN = (
    "Template plan (built from the frozen contract; not an AI proposal; "
    "not audited by G2)"
)
ORIGIN = "human_template"
LIMITATION = "plan origin: human template; no AI audit"

#: The ``model`` block the schema requires, filled honestly for a human template.
TEMPLATE_MODEL = {
    "provider": "human-authored-template",
    "name": "frozen-contract-template-v1",
    "prompt_sha256": hashlib.sha256(
        b"human-authored template plan; no model prompt"
    ).hexdigest(),
}
_ESTIMATED_STUB_BYTES = 128


class TemplatePlanError(ValueError):
    """The frozen fixture cannot yield a schema-valid template plan."""


def plan_relative_path(fixture_id: str, contract_sha256: str) -> str:
    """Repo-relative plan path: ``var/plans/<fixture_id>-<contract sha8>.json``."""
    return f"var/plans/{fixture_id}-{contract_sha256[:8]}.json"


def canonical_sha256(plan: dict[str, Any]) -> str:
    """Hash of the canonical JSON of a plan (matches the live-mode convention)."""
    encoded = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _validate(plan: dict[str, Any]) -> None:
    """Refuse to publish a plan that does not match the frozen schema."""
    try:
        schema = json.loads(PLAN_SCHEMA_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise TemplatePlanError(f"cannot read the FixPlanV2 schema: {error}") from error
    try:
        jsonschema.Draft202012Validator(schema).validate(plan)
    except jsonschema.ValidationError as error:
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        raise TemplatePlanError(
            f"template plan does not match FixPlanV2 at {location}: {error.message}"
        ) from error


def _primitive_parameters(
    primitive: str, parameters: dict[str, Any], manifest: dict[str, Any]
) -> dict[str, Any]:
    """Frozen primitive parameters, never invented numbers."""
    if primitive == "length_guard":
        return {"capacity_bytes": parameters["capacity_bytes"]}
    if primitive == "null_guard":
        return {"pointer_register": "rdi"}
    if primitive == "format_literalize":
        repair = manifest.get("repair") if isinstance(manifest.get("repair"), dict) else {}
        literal = parameters.get("literal_format") or repair.get("literal_format") or "%s"
        return {"literal_format": literal}
    return {}


def build_template_plan(
    *,
    fixture_id: str,
    defect_class: str,
    cwe: str,
    contract: dict[str, Any],
    manifest: dict[str, Any],
    finding: dict[str, Any],
    contract_bytes: bytes,
) -> dict[str, Any]:
    """Build one deterministic ``FixPlanV2`` from the frozen metadata and finding."""
    repair = manifest.get("repair")
    if not isinstance(repair, dict) or not isinstance(repair.get("default_primitive"), str):
        raise TemplatePlanError("fixture manifest has no repair.default_primitive")
    primitive = repair["default_primitive"]
    criteria = contract.get("stated_criteria")
    if not isinstance(criteria, dict) or not isinstance(criteria.get("parameters"), dict):
        raise TemplatePlanError("fixture contract has no stated_criteria.parameters")
    parameters = criteria["parameters"]
    defect_site = manifest.get("defect_site")
    if not isinstance(defect_site, dict) or not isinstance(defect_site.get("address"), str):
        raise TemplatePlanError("fixture manifest has no defect_site.address")
    evidence = [str(item) for item in (finding.get("evidence") or []) if str(item)]
    if not evidence:
        raise TemplatePlanError("analysis finding has no evidence string")
    function = finding.get("function")
    address = finding.get("address")
    instruction = finding.get("instruction")
    if not all(isinstance(value, str) and value for value in (function, address, instruction)):
        raise TemplatePlanError("analysis finding is missing function/address/instruction")
    contract_sha256 = hashlib.sha256(contract_bytes).hexdigest()
    if primitive == "bypass_call":
        valid_how = "the suppressed call no longer runs; execution continues on the frozen path"
        estimated_size = 0
    else:
        valid_how = "the valid path tail-jumps to the original callee"
        estimated_size = _ESTIMATED_STUB_BYTES
    coverage = [
        {"criterion": "invalid_response", "how": f"{primitive} enforces the frozen response"},
        {"criterion": "valid_behavior", "how": valid_how},
    ]
    for key in ("capacity_bytes", "max_valid_input_bytes"):
        if key in parameters:
            coverage.append(
                {"criterion": key, "how": f"frozen parameter {key}={parameters[key]}"}
            )
    hypothesis = contract.get("diagnostic_hypothesis")
    statement = hypothesis.get("statement") if isinstance(hypothesis, dict) else None
    return {
        "schema_version": 2,
        "plan_id": f"template-{fixture_id}-{contract_sha256[:8]}",
        "fixture_id": fixture_id,
        "defect_class": defect_class,
        "cwe": cwe,
        "contract_sha256": contract_sha256,
        "model": dict(TEMPLATE_MODEL),
        "diagnosis": {
            "function": function,
            "address": address,
            "instruction": instruction,
            "cwe": str(finding.get("cwe") or cwe),
            "confidence": 1.0,
            "evidence": evidence,
        },
        "root_cause": str(statement or criteria.get("forbidden_behavior") or ""),
        "primitive": {
            "name": primitive,
            "site_address": defect_site["address"],
            "parameters": _primitive_parameters(primitive, parameters, manifest),
        },
        # Frozen template path: deterministic dsl-v1 "asm" stub keeps the
        # calibration byte-identical; the autonomous path authors "intent".
        "stub_sketch": {
            "language": "asm",
            "source": (
                f"{primitive} realized deterministically by the audited primitive library"
            ),
            "estimated_size_bytes": estimated_size,
        },
        "valid_path": str(criteria.get("valid_behavior") or ""),
        "invalid_path": str(criteria.get("invalid_response") or ""),
        "stated_criteria_coverage": coverage,
        "assumptions": [
            "Human-authored deterministic template: built from the frozen contract, "
            "manifest and analysis finding; not a model proposal.",
            "Linux x86-64 non-PIE, as frozen by the fixture contract.",
            "The candidate is built but not executed on this host.",
        ],
        "uncertainties": [
            "Not audited by G2; the audit stage is skipped with template_plan_no_ai_audit.",
            "No guest observation on this host; dynamic criteria are not_run.",
        ],
        "verification_proposal": [
            "V0 identity, V1 structure and the V4 static certificate offline",
            "guest observations for V2/V3 when a Linux guest is available",
        ],
    }


def write_plan(plan: dict[str, Any], relative_path: str) -> str:
    """Write the plan and return its file SHA-256; the path must stay in var/plans."""
    _validate(plan)
    path = (ROOT / relative_path).resolve()
    root = PLAN_ROOT.resolve()
    if root not in path.parents:
        raise TemplatePlanError("template plan path must stay inside var/plans")
    payload = (json.dumps(plan, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()
