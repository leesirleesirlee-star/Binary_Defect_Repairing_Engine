"""Build the G2 fix-plan prompts from structured, source-free inputs.

``build_prompt`` is the frozen v1 builder: it accepts only ``ContractV1`` and
``DisassemblyViewV1`` dicts plus a fixed defect description and a PoC record.

``build_prompt_v2`` is the multi-class builder: it accepts ``ContractV2``,
``FindingV2``, ``DisassemblyViewV1`` and a PoC record. It never accepts a file
path, the fixture manifest (which records the build-only assembly listing path)
or a free-form string. Both builders reject any input that carries source
markers, and both hash the assembled prompt so a changed prompt is a new version.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_SYSTEM_PROMPT = _ROOT / "prompts" / "fix-plan.v1.md"
_SYSTEM_PROMPT_V2 = _ROOT / "prompts" / "fix-plan.v2.md"
_SYSTEM_PROMPT_V3 = _ROOT / "prompts" / "fix-plan.v3.md"
_FIXPLAN_SCHEMA = _ROOT / "schemas" / "FixPlanV1.schema.json"
_FIXPLAN_SCHEMA_V2 = _ROOT / "schemas" / "FixPlanV2.schema.json"
_FIXPLAN_SCHEMA_V3 = _ROOT / "schemas" / "FixPlanV3.schema.json"

# One paragraph; no source text, no source path. Frozen with the prompt version.
DEFECT_DESCRIPTION = (
    "A CWE-121 stack buffer overflow: the function `handle` copies an "
    "attacker-controlled argument into a 32-byte stack buffer with an unbounded "
    "`strcpy`, so inputs of 32 bytes or more overwrite the saved frame."
)

_SOURCE_MARKERS = (
    "vuln.c",
    "#include",
    "__attribute__",
    "static void",
    "char buf[",
    "char buf [",
    "fixtures/",
    "build/",
)


def load_system_prompt() -> str:
    """Return the versioned system prompt (role text only)."""
    return _SYSTEM_PROMPT.read_text(encoding="utf-8").strip()


def load_system_prompt_v2() -> str:
    """Return the ContractV2 / FixPlanV2 system prompt (role text only)."""
    return _SYSTEM_PROMPT_V2.read_text(encoding="utf-8").strip()


def load_system_prompt_v3() -> str:
    """Return the FixPlanV3 guard-authoring system prompt (role text only)."""
    return _SYSTEM_PROMPT_V3.read_text(encoding="utf-8").strip()


def _assert_no_source(text: str) -> None:
    for marker in _SOURCE_MARKERS:
        if marker in text:
            raise ValueError(f"source material detected in prompt input: {marker!r}")


def build_prompt(contract: dict, view: dict, poc: dict) -> dict:
    """Return ``{"system", "user", "prompt_sha256"}`` for the model.

    ``contract`` is a ContractV1 document, ``view`` a DisassemblyViewV1 document
    and ``poc`` a ``{"input": ..., "observed_output": ...}`` record. No path or
    free-form string is accepted, so source cannot ride in.
    """
    system = load_system_prompt()
    fixplan_schema = json.loads(_FIXPLAN_SCHEMA.read_text(encoding="utf-8"))

    user_payload = {
        "defect_description": DEFECT_DESCRIPTION,
        "proof_of_concept": poc,
        "contract": {
            "stated_criteria": contract.get("stated_criteria", {}),
            "allowed_edits": contract.get("allowed_edits", {}),
            "diagnostic_hypothesis": contract.get("diagnostic_hypothesis"),
        },
        "disassembly_view": view,
        "output_schema": fixplan_schema,
        "instruction": (
            "Propose exactly one repair plan as JSON that validates against "
            "output_schema. Do not claim the binary was executed, tested or fixed."
        ),
    }
    user = json.dumps(user_payload, indent=2)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}


def build_prompt_v2(contract: dict, finding: dict, view: dict, poc: dict) -> dict:
    """Return ``{"system", "user", "prompt_sha256"}`` for a multi-class fixture.

    ``contract`` is a ContractV2 document, ``finding`` a FindingV2 document,
    ``view`` a DisassemblyViewV1 document and ``poc`` a ``{"input": ...,
    "observed_output": ...}`` record. Only structured documents are accepted; the
    fixture manifest is deliberately not an input because it records the
    build-only assembly listing path. The payload is dumped with sorted keys, so
    the same inputs always produce the same ``prompt_sha256``.
    """
    if not isinstance(contract, dict):
        raise TypeError("contract must be a mapping")
    if not isinstance(finding, dict):
        raise TypeError("finding must be a mapping")

    system = load_system_prompt_v2()
    fixplan_schema = json.loads(_FIXPLAN_SCHEMA_V2.read_text(encoding="utf-8"))

    allowed_edits = contract.get("allowed_edits", {})
    primitives = (
        allowed_edits.get("primitives", []) if isinstance(allowed_edits, dict) else []
    )
    allowed_primitives = list(primitives) if isinstance(primitives, list) else []

    user_payload = {
        "defect_class": contract.get("defect_class") or finding.get("defect_class"),
        "cwe": contract.get("cwe") or finding.get("cwe"),
        "target_function": contract.get("target_function") or finding.get("function"),
        "stated_criteria": contract.get("stated_criteria", {}),
        "allowed_edits": allowed_edits,
        "allowed_primitives": allowed_primitives,
        "diagnostic_hypothesis": contract.get("diagnostic_hypothesis"),
        "finding": finding,
        "disassembly_view": view,
        "proof_of_concept": poc,
        "output_schema": fixplan_schema,
        "instruction": (
            "Propose exactly one repair plan as JSON that validates against "
            "output_schema. Select exactly one primitive from allowed_primitives "
            "and set its name, site_address and parameters; do not emit raw "
            "machine code or byte edits. Cite the defect site address from "
            "finding.address. Do not claim the binary was executed, tested or "
            "fixed. If no allowed primitive fits, say so in uncertainties "
            "instead of inventing a patch."
        ),
    }
    user = json.dumps(user_payload, indent=2, sort_keys=True)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}


def build_prompt_v3(contract: dict, finding: dict, view: dict, poc: dict) -> dict:
    """Return ``{"system", "user", "prompt_sha256"}`` for a guard-authoring model.

    ``contract`` is a ContractV2 document, ``finding`` a FindingV2/V3 document,
    ``view`` a DisassemblyViewV1 document and ``poc`` a
    ``{"input": ..., "observed_output": ...}`` record.  The model authors a
    guard program over roles; the payload carries the role *names*, never their
    register binding, and the FixPlanV3 schema.  Only structured documents are
    accepted and the payload is dumped with sorted keys for a stable hash.
    """
    if not isinstance(contract, dict):
        raise TypeError("contract must be a mapping")
    if not isinstance(finding, dict):
        raise TypeError("finding must be a mapping")

    system = load_system_prompt_v3()
    fixplan_schema = json.loads(_FIXPLAN_SCHEMA_V3.read_text(encoding="utf-8"))

    roles = finding.get("roles") if isinstance(finding.get("roles"), dict) else {}
    roles_available = [role for role in ("destination", "source", "size") if role in roles]
    if not roles_available:
        roles_available = ["destination", "source"]

    user_payload = {
        "defect_class": contract.get("defect_class") or finding.get("defect_class"),
        "cwe": contract.get("cwe") or finding.get("cwe"),
        "target_function": contract.get("target_function") or finding.get("function"),
        "stated_criteria": contract.get("stated_criteria", {}),
        "allowed_edits": contract.get("allowed_edits", {}),
        "diagnostic_hypothesis": contract.get("diagnostic_hypothesis"),
        "finding": finding,
        "roles_available": roles_available,
        "disassembly_view": view,
        "proof_of_concept": poc,
        "output_schema": fixplan_schema,
        "instruction": (
            "Author exactly one repair as a guard program in the dsl-v1 dialect. "
            "Reference the arguments only by role ({destination}, {source}, {size}); "
            "never write a register name that holds an argument, a raw byte string, "
            "a syscall, a call or a ret. Accept by branching to .valid; reject by "
            "falling off the end or jumping to .reject. Use action=site_guard and "
            "fill in guard, roles_used, accept and reject. Cite the defect site "
            "address from finding.address. Do not claim the binary was executed, "
            "tested or fixed."
        ),
    }
    user = json.dumps(user_payload, indent=2, sort_keys=True)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}


def build_prompt_v3_derived(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
) -> dict:
    """Return the A-phase guard-authoring prompt (no human contract).

    The model authors a guard from the derived inputs only: the finding
    (defect site + roles), the crash localisation, the corpus cases and the
    disassembly view. Unlike :func:`build_prompt_v3`, this carries no
    human-authored ``stated_criteria`` / ``allowed_edits``.
    """
    if not isinstance(finding, dict):
        raise TypeError("finding must be a mapping")
    if not isinstance(localisation, dict):
        raise TypeError("localisation must be a mapping")

    system = load_system_prompt_v3()
    fixplan_schema = json.loads(_FIXPLAN_SCHEMA_V3.read_text(encoding="utf-8"))

    roles = finding.get("roles") if isinstance(finding.get("roles"), dict) else {}
    roles_available = [role for role in ("destination", "source", "size") if role in roles]
    if not roles_available:
        roles_available = ["destination", "source"]

    user_payload = {
        "defect_class": finding.get("defect_class"),
        "cwe": finding.get("cwe"),
        "target_function": finding.get("function"),
        "finding": finding,
        "localisation": localisation,
        "cases": cases,
        "roles_available": roles_available,
        "disassembly_view": view,
        "output_schema": fixplan_schema,
        "instruction": (
            "Author exactly one repair as a guard program in the dsl-v1 dialect. "
            "Use only the derived roles ({destination}, {source}, {size}), the "
            "localisation and the cases below; no human contract is provided. "
            "Never write a register name that holds an argument, a raw byte "
            "string, a syscall, a call or a ret. Accept by branching to .valid; "
            "reject by falling off the end or jumping to .reject. Use "
            "action=site_guard and fill in guard, roles_used, accept and reject. "
            "Cite the defect site from finding.address and the crash from "
            "localisation.crash_pc."
        ),
    }
    user = json.dumps(user_payload, indent=2, sort_keys=True)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}

