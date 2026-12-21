"""Mechanism adapter: one uniform apply entry per repair mechanism.

The corpus loop (task-36) drives every mechanism through one callable
interface: ``mechanism id -> apply -> {candidate, manifest}`` with a
closed vocabulary of mechanism ids. This module is a thin reference table
over the existing apply functions in
:mod:`pipeline.repair.apply_plan`; it adds no repair logic and changes no
existing API.

Failures are never undefined returns: every failure raises
:class:`MechanismApplyError` carrying a machine-readable reason, so the
driver can record ``apply_error`` / ``precondition-unsupported`` honestly.
Every apply function never executes the candidate on the host and never
writes a verdict; the envelope records that honestly.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from pipeline.repair import prepared_apply
from pipeline.repair.apply_plan import (
    ApplyPlanError,
    apply_bypass_call,
    apply_guard,
    apply_literalize,
    apply_literalize_inplace,
    apply_plan,
)

__all__ = [
    "MechanismApplyError",
    "PREPARED_MECHANISM_IDS",
    "apply_mechanism",
    "list_mechanisms",
    "list_prepared_mechanisms",
    "MECHANISM_IDS",
]


class MechanismApplyError(Exception):
    """Uniform apply failure: unknown mechanism, missing precondition or apply error."""

    def __init__(self, code: str, reason: str):
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason


def _require(params: dict[str, Any], names: tuple[str, ...]) -> None:
    missing = [name for name in names if params.get(name) is None]
    if missing:
        raise MechanismApplyError(
            "precondition-unsupported",
            "missing required parameter(s): " + ", ".join(missing),
        )


def _apply_guard(fixture_dir, out_dir, params: dict[str, Any]) -> dict[str, Any]:
    _require(params, ("guard_source", "roles"))
    return apply_guard(
        fixture_dir,
        params["guard_source"],
        params["roles"],
        out_dir,
        parameters=params.get("parameters"),
        plan_id=params.get("plan_id", "guard-redirect-stub"),
        guard_language=params.get("guard_language", "asm"),
        now=params.get("now"),
    )


def _apply_skip(fixture_dir, out_dir, params: dict[str, Any]) -> dict[str, Any]:
    """skip-nop5: a FixPlanV2 bypass_call plan, or a prepared raw-binary bypass (#234).

    Prepared mode: binary + site_vaddr (+ optional fixture_id/defect_class);
    fixture mode: plan_path (FixPlanV2 bypass_call).
    """
    if params.get("site_vaddr") is not None:
        _require(params, ("binary",))
        return apply_bypass_call(
            params["binary"],
            out_dir,
            site_vaddr=params["site_vaddr"],
            fixture_id=params.get("fixture_id"),
            defect_class=params.get("defect_class"),
            plan_id=params.get("plan_id", "bypass-call"),
            now=params.get("now"),
        )
    _require(params, ("plan_path",))
    return apply_plan(fixture_dir, params["plan_path"], out_dir, now=params.get("now"))


def _apply_literalize_stub(fixture_dir, out_dir, params: dict[str, Any]) -> dict[str, Any]:
    return apply_literalize(
        fixture_dir,
        params.get("literal_format"),
        out_dir,
        plan_id=params.get("plan_id", "literalize-stub"),
        now=params.get("now"),
    )


def _apply_inplace(fixture_dir, out_dir, params: dict[str, Any]) -> dict[str, Any]:
    """literalize-inplace-window / literalize-inplace-call-rewrite.

    Per-case parameters are optional: when the caller passes none of the
    derived inputs (constant_vaddr / replacement_window / registers), the
    repair module derives them from the binary alone (#206 proofs); a
    derivation failure surfaces as precondition-unsupported, never a guess.
    """
    # constant_vaddr stays a derived-path parameter (explicit slot, #206
    # sanctioned); window/register parameters switch to the explicit path.
    per_case = any(
        params.get(name) is not None
        for name in (
            "replacement_window",
            "format_register",
            "input_register",
            "variadic_register",
            "window_vaddr",
            "window_size",
        )
    )
    params = dict(params)
    params["derived"] = params.get("derived", not per_case)
    return apply_literalize_inplace(
        fixture_dir,
        out_dir,
        derived=params.get("derived", False),
        literal_format=params.get("literal_format"),
        constant_vaddr=params.get("constant_vaddr"),
        format_register=params.get("format_register", "rsi"),
        input_register=params.get("input_register", "rdi"),
        variadic_register=params.get("variadic_register", "rdx"),
        window_size=params.get("window_size"),
        window_vaddr=params.get("window_vaddr"),
        replacement_window=params.get("replacement_window"),
        call_target_vaddr=params.get("call_target_vaddr"),
        call_target_name=params.get("call_target_name"),
        call_source_name=params.get("call_source_name"),
        plan_id=params.get("plan_id", "literalize-inplace"),
        now=params.get("now"),
    )


def _apply_inplace_call_rewrite(fixture_dir, out_dir, params: dict[str, Any]) -> dict[str, Any]:
    # The call rewrite must stay in the same PLT family; the #206 family
    # gate and the calling-convention proof reject everything else.
    _require(params, ("call_target_vaddr", "call_target_name", "call_source_name"))
    return _apply_inplace(fixture_dir, out_dir, params)


#: mechanism id -> dispatcher.
_DISPATCHERS: dict[str, Callable] = {
    "guard-redirect-stub": _apply_guard,
    "skip-nop5": _apply_skip,
    "literalize-stub": _apply_literalize_stub,
    "literalize-inplace-window": _apply_inplace,
    "literalize-inplace-call-rewrite": _apply_inplace_call_rewrite,
}

MECHANISM_IDS: tuple[str, ...] = tuple(sorted(_DISPATCHERS))


#: id -> {description, requires, apply} for the proposer (task-36).
_METADATA: dict[str, dict[str, Any]] = {
    "guard-redirect-stub": {
        "description": "redirect the defect call to a site-guard stub in the RX cave",
        "requires": ["guard_source", "roles"],
        "apply": "pipeline.repair.apply_plan.apply_guard",
    },
    "skip-nop5": {
        "description": "bypass the dangerous callee with five NOPs (FixPlanV2 bypass_call)",
        "requires": ["plan_path"],
        "apply": "pipeline.repair.apply_plan.apply_plan",
    },
    "literalize-stub": {
        "description": "replace the user format with a constant via a cave stub",
        "requires": ["literal_format"],
        "apply": "pipeline.repair.apply_plan.apply_literalize",
    },
    "literalize-inplace-window": {
        "description": "rewire the decoded format-load window in place (no cave); slot fail-closed",
        "requires": ["literal_format", "constant_vaddr", "replacement_window"],
        "apply": "pipeline.repair.apply_plan.apply_literalize_inplace",
    },
    "literalize-inplace-call-rewrite": {
        "description": (
            "in-place window plus a same-family call rel32 rewrite "
            "(v*printf to *printf)"
        ),
        "requires": ["call_target_vaddr", "call_target_name", "call_source_name"],
        "apply": "pipeline.repair.apply_plan.apply_literalize_inplace",
    },
}


def list_mechanisms() -> dict[str, dict[str, Any]]:
    """Return the mechanism metadata table for the proposer."""
    return {name: dict(_METADATA[name]) for name in MECHANISM_IDS}


def list_prepared_mechanisms() -> dict[str, dict[str, Any]]:
    """Return the prepared-mode mechanism table (B-line corpus, #215)."""
    return prepared_apply.list_prepared_mechanisms()


PREPARED_MECHANISM_IDS: tuple[str, ...] = tuple(
    sorted(list_prepared_mechanisms())
)


def apply_mechanism(
    fixture_dir: str | Path,
    out_dir: str | Path,
    *,
    mechanism: str,
    mode: str = "fixture",
    **params: Any,
) -> dict[str, Any]:
    """Apply one repair mechanism and return a uniform result envelope.

    ``mechanism`` must be one of :data:`MECHANISM_IDS`. Missing
    preconditions raise :class:`MechanismApplyError` with code
    ``precondition-unsupported``; apply failures (including the #206
    family/convention rejections) raise it with code ``apply-failed`` and
    the original message in ``reason``. Success returns the envelope with
    the honest null verdict. The candidate is never executed on the host.
    """
    if mode not in ("fixture", "prepared"):
        raise MechanismApplyError(
            "unknown-mode", "mode must be 'fixture' or 'prepared', got " + repr(mode)
        )
    if mode == "prepared":
        try:
            result = prepared_apply.apply_prepared(
                fixture_dir, out_dir, mechanism, params
            )
        except prepared_apply.PreparedApplyError as exc:
            raise MechanismApplyError(exc.code, exc.reason) from exc
        result["mechanism"] = mechanism
        result["mode"] = "prepared"
        return result
    dispatcher = _DISPATCHERS.get(mechanism)
    if dispatcher is None:
        raise MechanismApplyError(
            "unknown-mechanism",
            "expected one of " + ", ".join(MECHANISM_IDS),
        )
    per_case = any(
        params.get(name) is not None
        for name in (
            "constant_vaddr",
            "replacement_window",
            "format_register",
            "input_register",
            "variadic_register",
            "window_vaddr",
            "window_size",
        )
    )
    derived = bool(params.get("derived")) or (
        mechanism in ("literalize-inplace-window", "literalize-inplace-call-rewrite")
        and not per_case
    )
    try:
        result = dispatcher(fixture_dir, out_dir, params)
    except MechanismApplyError:
        raise
    except (ApplyPlanError, ValueError, OSError) as exc:
        # Derived mode: every failure is a real derivation refusal, bucketed
        # as precondition-unsupported for the loop (#206/task-36).
        code = "precondition-unsupported" if derived else "apply-failed"
        raise MechanismApplyError(code, str(exc)) from exc
    envelope: dict[str, Any] = {
        "mechanism": mechanism,
        "candidate": result.get("candidate"),
        "candidate_sha256": result.get("candidate_sha256"),
        "manifest": result.get("manifest"),
        "manifest_sha256": result.get("manifest_sha256") or result.get("manifest_file_sha256"),
        "certificate": result.get("certificate"),
        "candidate_record": result.get("candidate_record"),
        "inplace_mode": result.get("inplace_mode"),
        "fixture_unchanged": result.get("fixture_unchanged", True),
        "reject_mode": result.get("reject_mode"),
        "verdict": result.get("verdict"),
        "executed_on_host": result.get("executed_on_host", False),
    }
    return envelope
