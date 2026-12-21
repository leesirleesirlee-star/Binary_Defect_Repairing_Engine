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

#: Closed repair mechanism -> FixPlanV3 action (#162). The router/sanitizer now
#: emit exactly three mechanisms (guard | skip | replace); per-class presets such
#: as arithmetic_guard / divisor_guard / init_guard do not exist: a non-memory
#: predicate is a guard the AI writes (docs/plan/23-generality-path.md).
PRIMITIVE_TO_ACTION: dict[str, str] = {
    "guard": "site_guard",
    "skip": "bypass_call",
    "replace": "literalize_format",
}


def required_action(primitive: str | None) -> str:
    """Map a router/sanitizer mechanism to the FixPlanV3 action it requires.

    ``None`` (no sanitizer-derived mechanism, e.g. a human-contract caller) and
    any unknown mechanism fall back to ``site_guard`` — byte-identical to the
    pre-evolve behaviour. The router only emits known primitives, so a mismatch
    at validation time is a real authoring defect, never a fallback.
    """
    if primitive is None:
        return "site_guard"
    return PRIMITIVE_TO_ACTION.get(primitive, "site_guard")


def validate_primitive(plan: dict | None, primitive: str | None) -> dict:
    """Deterministic pre-check: the plan ``action`` must equal the router's
    required action. Run before compile/guest; a mismatch is a cheap, actionable
    rejection. The B-line live sweep hit 10 ``rejected_primitive_mismatch``
    cases precisely because this constraint was never enforced.
    """
    expected = required_action(primitive)
    actual = (plan or {}).get("action")
    return {"ok": actual == expected, "expected": expected, "actual": actual}


# One paragraph; no source text, no source path. Generic on purpose: the
# autonomous path must not carry the first fixture's specifics (#163).
DEFECT_DESCRIPTION = (
    "A binary defect at the declared site: an attacker-influenced value or "
    "buffer reaches a forbidden state (an out-of-bounds write or read, a null "
    "access, a divide by zero, or the like). The repair must reject exactly "
    "the inputs that reach that state, without changing the behaviour for "
    "inputs that do not."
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
            "Author exactly one repair with action=site_guard. Write the guard as a "
            "predicate-IR intent: set guard.language to \"intent\" and put in "
            "guard.source a JSON predicate over semantic operands. Operands are "
            "referenced by role name only ({destination}, {source}, {size}) or by the "
            "declared parameter names; never write a register name, a raw byte "
            "string, a syscall, a call or a ret. A relation node is {\"op\": "
            "\"lt\"|\"le\"|\"eq\"|\"ne\"|\"ge\"|\"gt\", \"lhs\": <operand>, \"rhs\": "
            "<operand>}; combine nodes with {\"op\": \"and\"|\"or\", \"lhs\": ..., "
            "\"rhs\": ...} and {\"op\": \"not\", \"child\": ...}. Operands are {\"kind\": "
            "\"operand\", \"name\": \"destination\"}, {\"kind\": \"constant\", "
            "\"value\": N}, {\"kind\": \"parameter\", \"name\": \"capacity_bytes\"} or "
            "{\"kind\": \"memory\", \"base\": \"source\", \"offset\": N}. A true "
            "predicate accepts (the original call proceeds); a false predicate rejects "
            "(the engine writes the contract message to fd 2 and exits 1). Fill in "
            "Set guard.reject to 'error_branch' when the contract expects the program's own "
            "error path (its own stdout error line, then continue) after rejecting the guarded "
            "operation - the engine recovers that block from the binary; set 'continue_stdout' "
            "when the engine itself must print the error line on stdout and keep running; set "
            "'continue' when it must keep running with no error line; otherwise 'terminate'. "
            "Fill in guard, roles_used, accept and reject. Cite the defect site address from "
            "finding.address. Do not claim the binary was executed, tested or fixed."
        ),
    }
    user = json.dumps(user_payload, indent=2, sort_keys=True)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}


def _derived_instruction(action: str) -> str:
    """The per-action instruction for the derived (no-contract) prompt."""
    if action == "bypass_call":
        return (
            "Produce exactly one repair plan with action=bypass_call: skip the "
            "defect call at finding.address (the deallocation or the unsafe "
            "call). Do not author a guard program. Cite the defect site from "
            "finding.address and the crash from localisation.crash_pc. Do not "
            "claim the binary was executed, tested or fixed."
        )
    if action == "literalize_format":
        return (
            "Produce exactly one repair plan with action=literalize_format: "
            "replace the user-controlled format argument at finding.address with "
            "a constant format string. Do not author a guard program. Cite the "
            "defect site from finding.address. Do not claim the binary was "
            "executed, tested or fixed."
        )
    return (
        "Author exactly one repair with action=site_guard. Write the guard as a "
        "predicate-IR intent: set guard.language to \"intent\" and put in "
        "guard.source a JSON predicate over semantic operands. Use only the "
        "derived roles ({destination}, {source}, {size}), the localisation and "
        "the cases below; no human contract is provided. Operands are referenced "
        "by role name only or by the declared parameter names; never write a "
        "register name, a raw byte string, a syscall, a call or a ret. A relation "
        "node is {\"op\": \"lt\"|\"le\"|\"eq\"|\"ne\"|\"ge\"|\"gt\", \"lhs\": "
        "<operand>, \"rhs\": <operand>}; combine nodes with {\"op\": \"and\"|\"or\", "
        "\"lhs\": ..., \"rhs\": ...} and {\"op\": \"not\", \"child\": ...}. Operands "
        "are {\"kind\": \"operand\", \"name\": \"destination\"}, {\"kind\": "
        "\"constant\", \"value\": N}, {\"kind\": \"parameter\", \"name\": "
        "\"capacity_bytes\"} or {\"kind\": \"memory\", \"base\": \"source\", "
        "\"offset\": N}. A true predicate accepts (the original call proceeds); a "
        "false predicate rejects (the engine writes the contract message to fd 2 "
        "and exits 1). Fill in guard, roles_used, accept and reject. Cite the "
        "defect site from finding.address and the crash from localisation.crash_pc. "
        "Do not claim the binary was executed, tested or fixed."
    )


def build_prompt_v3_derived(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    static_signals: dict | None = None,
) -> dict:
    """Return the A-phase guard-authoring prompt (no human contract).

    The model authors a guard from the derived inputs only: the finding
    (defect site + roles), the crash localisation, the corpus cases and the
    disassembly view. Unlike :func:`build_prompt_v3`, this carries no
    human-authored ``stated_criteria`` / ``allowed_edits``.

    ``static_signals`` is an opt-in additive input for no-signal (L4) defects:
    the caller pre-computes the static localisation signals (format-string and
    integer-index candidates) and passes them here; they are embedded under
    ``static_signals`` so the model can use them to localise semantically where
    no crash was captured. ``None`` (default) injects nothing and the prompt is
    byte-identical to the pre-L4 behaviour.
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
    action = required_action(finding.get("primitive"))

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
        "instruction": _derived_instruction(action),
    }
    if static_signals is not None:
        user_payload["static_signals"] = static_signals
    user = json.dumps(user_payload, indent=2, sort_keys=True)

    _assert_no_source(system + user)
    prompt_sha256 = hashlib.sha256((system + "\n\n" + user).encode("utf-8")).hexdigest()
    return {"system": system, "user": user, "prompt_sha256": prompt_sha256}




def build_prompt_from_sanitizer(
    finding: dict,
    view: dict,
    cases: list,
    localisation: dict,
    *,
    attention_points: list[dict] | None = None,
) -> dict:
    """Assemble the expert prompt directly from a parsed sanitizer report.

    This is the missing "report -> prompt" wiring: the sanitizer finding
    (error kind, defect class, repair move) is embedded into the derived
    FixPlanV3 prompt together with the disassembly, cases and localisation.
    The prompt intentionally carries no human-authored contract.

    ``attention_points`` is an additive, opt-in parameter for the evolve loop
    (P0-A, #129; M4 review): a list of ledger-derived attention-point objects
    injected under ``attention_points`` in the user payload. It defaults to
    ``None`` and an empty list injects nothing, so callers that never opt in
    get a prompt byte-identical to the pre-evolve builder. Injected objects
    are covered by the final source-marker check below.
    """
    if not isinstance(finding, dict):
        raise TypeError("sanitizer finding must be a mapping")
    if not isinstance(localisation, dict):
        raise TypeError("localisation must be a mapping")
    defect_class = finding.get("defect_class")
    cwe = finding.get("cwe")
    primitive = finding.get("primitive")
    if not isinstance(defect_class, str) or not isinstance(cwe, str):
        raise ValueError("sanitizer finding has no supported defect_class/cwe")

    role_map = {
        "null-pointer-dereference": {"destination": "rdi"},
        "heap-buffer-overflow": {"destination": "rdi", "source": "rsi"},
        "stack-buffer-overflow": {"destination": "rdi", "source": "rsi"},
        "buffer-over-read": {"destination": "rdi"},
        "use-after-free": {"destination": "rdi", "source": "rsi"},
        "double-free": {"destination": "rdi", "source": "rsi"},
        "uncontrolled-format-string": {"destination": "rdi", "source": "rsi"},
    }.get(defect_class, {"destination": "rdi"})

    derived_finding = {
        "defect_class": defect_class,
        "cwe": cwe,
        "function": localisation.get("function") or "handle",
        "address": localisation.get("primary_call_site") or localisation.get("call_site"),
        "instruction": localisation.get("instruction") or "call",
        "confidence": finding.get("confidence", 0.0),
        "status": "confirmed_by_sanitizer",
        "evidence": list(finding.get("evidence") or []),
        "roles": role_map,
        "roles_used": sorted(role_map),
        "sanitizer": finding.get("sanitizer"),
        "error_kind": finding.get("error_kind"),
        "repair_move": finding.get("repair_move"),
        "primitive": primitive,
    }
    prompt = build_prompt_v3_derived(derived_finding, view, cases, localisation)
    payload = json.loads(prompt["user"])
    payload["sanitizer_finding"] = finding
    payload["assembly_note"] = (
        "This payload was assembled automatically from a sanitizer report by "
        "build_prompt_from_sanitizer; no human contract was used."
    )
    if attention_points is not None:
        # Additive evolve injection (P0-A, #129): an empty list injects nothing,
        # so the opt-out prompt stays byte-identical to the pre-evolve builder.
        if not isinstance(attention_points, list):
            raise TypeError("attention_points must be a list of objects or None")
        for point in attention_points:
            if not isinstance(point, dict):
                raise TypeError("attention_points entries must be objects")
        if attention_points:
            payload["attention_points"] = list(attention_points)
    user = json.dumps(payload, indent=2, sort_keys=True)
    prompt_material = prompt["system"] + chr(10) + chr(10) + user
    # The sanitizer finding is injected after build_prompt_v3_derived already ran
    # its source check, and a raw Valgrind/ASan report can carry source
    # file:line references, so the final prompt must be re-checked before use.
    # Ledger attention points are re-checked by the same assertion: gate-approved
    # skill text must never carry source material into the prompt.
    _assert_no_source(prompt_material)
    prompt_sha256 = hashlib.sha256(prompt_material.encode("utf-8")).hexdigest()
    return {
        "system": prompt["system"],
        "user": user,
        "prompt_sha256": prompt_sha256,
        "sanitizer_finding": finding,
    }

