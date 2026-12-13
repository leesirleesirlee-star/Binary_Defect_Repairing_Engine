"""Console guard card for schema-3 (FixPlanV3) model-authored plans (#97).

The console never compiles a guard and never executes an ELF. This module
renders only what persisted documents say: for a schema-3 task the console
shows a guard card with the action, the model-authored guard source, the
roles the guard binds, and - when a persisted "guard-stub.json" record exists -
the compiled stub bytes with its disassembly. Absent facts stay "missing".

The approval wording on the card is the fixed, honest phrase
"model-authored, machine-checked, not yet guest-verified". A plan document is
never a success: template plans and AI plans render no guard card and no
success label anywhere in these fragments; success remains the property of a
persisted verdict (see app.render).

Pure rendering only: no pipeline imports, no filesystem access, no network.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from html import escape
from typing import Any

from app import template_plan
from app.render import MISSING, _text

GUARD_APPROVAL_WORDING = "model-authored, machine-checked, not yet guest-verified"
GUARD_STATUS = "not_yet_guest_verified"


def is_schema3_plan(plan: Any) -> bool:
    """Return True when the plan document is a FixPlanV3 guard plan."""
    return isinstance(plan, Mapping) and plan.get("schema_version") == 3


def _is_template_plan(plan: Any) -> bool:
    if not isinstance(plan, Mapping):
        return False
    model = plan.get("model")
    return (
        isinstance(model, Mapping)
        and model.get("provider") == template_plan.TEMPLATE_MODEL["provider"]
    )


def render_plan_note(plan: Any) -> str:
    """One-line provenance/status note for a plan; never a success label.

    A schema-3 guard plan gets the guard approval wording; a template plan
    gets the template provenance (not an AI proposal, not G2-audited). Any
    other plan is "missing": the console never invents a status for it.
    """
    if is_schema3_plan(plan):
        return GUARD_APPROVAL_WORDING
    if _is_template_plan(plan):
        return template_plan.PROVENANCE_EN
    return MISSING


def guard_card_facts(plan: Any) -> dict[str, Any]:
    """The four card facts of a FixPlanV3 plan; absent fields stay missing.

    "action" and "estimated_size_bytes" are escaped single-line text;
    "guard_source" and "roles_used" stay raw data so the HTML renderer can
    escape them exactly once, in the output context (M1 review, PR #148).
    """
    if not isinstance(plan, Mapping):
        return {
            "action": MISSING,
            "guard_source": MISSING,
            "roles_used": MISSING,
            "estimated_size_bytes": MISSING,
        }
    guard = plan.get("guard")
    guard = guard if isinstance(guard, Mapping) else {}
    source = guard.get("source")
    roles = plan.get("roles_used")
    roles_text = MISSING
    if isinstance(roles, list) and roles and all(isinstance(role, str) for role in roles):
        roles_text = ", ".join(roles)
    if isinstance(source, str) and source:
        if guard.get("language") == "intent":
            # Intent sources are JSON strings (FixPlanV3 schema, #174): pretty-
            # print the predicate so the card is readable; a malformed string
            # is shown verbatim, never hidden.
            try:
                source_text = json.dumps(json.loads(source), indent=2, sort_keys=True)
            except (TypeError, ValueError):
                source_text = source
        else:
            source_text = source
    elif isinstance(source, Mapping):
        # Defensive only: the schema forbids a structured source.
        source_text = json.dumps(source, indent=2, sort_keys=True)
    else:
        source_text = MISSING
    return {
        "action": _text(plan.get("action")),
        "guard_source": source_text,
        "roles_used": roles_text,
        "estimated_size_bytes": _text(guard.get("estimated_size_bytes")),
    }


def compiled_stub_facts(stub: Any) -> dict[str, Any]:
    """Render a persisted compiled-stub record; absence stays missing.

    The record shape is {"bytes_hex": str, "disassembly": [str]}. It is
    written by the runner and read here verbatim; the console never compiles
    a guard and never computes the bytes itself.
    """
    if not isinstance(stub, Mapping):
        return {"bytes_hex": MISSING, "disassembly": MISSING}
    bytes_hex = stub.get("bytes_hex")
    disassembly = stub.get("disassembly")
    if not isinstance(bytes_hex, str) or not bytes_hex:
        bytes_hex = MISSING
    if not isinstance(disassembly, list) or not all(
        isinstance(line, str) for line in disassembly
    ):
        disassembly = MISSING
    else:
        disassembly = "\n".join(disassembly) or MISSING
    return {"bytes_hex": bytes_hex, "disassembly": disassembly}


def render_guard_card(plan: Any, compiled_stub: Any = None) -> str:
    """HTML fragment for the console guard card.

    A schema-3 plan renders the action, the guard source, the bound roles,
    the compiled stub (bytes and disassembly when persisted, "missing"
    otherwise) and the guard approval wording. A non-schema-3 plan (template
    or AI plan) renders only its provenance note: it never renders a guard
    card and never carries a success label.
    """
    if not is_schema3_plan(plan):
        return (
            '<section class="guard-card" data-schema="not-schema-3">'
            f'<p class="plan-note">{escape(str(render_plan_note(plan)), quote=False)}</p>'
            "</section>"
        )
    facts = guard_card_facts(plan)
    stub = compiled_stub_facts(compiled_stub)
    return (
        '<section class="guard-card" data-schema="3">'
        f'<p class="guard-action">action: {facts["action"]}</p>'
        f'<pre class="guard-source">{escape(str(facts["guard_source"]), quote=False)}</pre>'
        f'<p class="guard-roles">roles_used: {escape(str(facts["roles_used"]), quote=False)}</p>'
        f'<pre class="guard-stub-bytes">{escape(str(stub["bytes_hex"]), quote=False)}</pre>'
        f'<pre class="guard-stub-disassembly">{escape(str(stub["disassembly"]), quote=False)}</pre>'
        f'<p class="approval-wording">{GUARD_APPROVAL_WORDING}</p>'
        "</section>"
    )
