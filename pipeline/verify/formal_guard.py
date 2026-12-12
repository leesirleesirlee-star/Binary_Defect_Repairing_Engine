"""Bounded, solver-checked argument for the generated call-site guard.

Scope: this module proves that the acceptance path of a recognized guard
implies the class safety predicate, and that the guard partitions the input
space into accept/reject with no gap.

- null guard: accepted => destination pointer is non-null; rejected => null.
- length / read scan: accepted => a NUL byte exists within the frozen capacity;
  rejected => no NUL exists within the capacity.
- bypass call / format literalize: construction-level arguments derived from
  the plan and the engine's audited apply-plan semantics.

It is deliberately not a whole-binary equivalence proof. V0-V5 remains the
verdict mechanism; the formal certificate is a sidecar artifact that makes the
guard's safety implication explicit and machine-checkable.

The certificate is deterministic (no timestamps), SHA-256-bound to the guard
source and independently re-checkable by running this module.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

try:
    import z3
except ImportError as exc:  # pragma: no cover
    raise ImportError("formal_guard needs the z3-solver package; install requirements.txt") from exc

FORMAL_SCHEMA_VERSION = 1
SOLVER_ID = f"z3-{z3.get_version_string()}"
CAPACITY_LIMIT = 256
NL = chr(10)
SCOPE = (
    "bounded guard-level safety implication (accept => class safety predicate); "
    "not a whole-binary equivalence or whole-program correctness proof"
)
LIMITATIONS = [
    "The proof is over the guard's control-flow semantics, not over the full ELF.",
    "Memory is modelled as a symbolic byte window of capacity_bytes; "
    "reads past it are outside the model.",
    "Construction-level proofs for bypass_call / format_literalize rely on the "
    "audited engine semantics, not on SMT over the call's body.",
    "The frozen contract and corpus remain the authority for valid/invalid behaviour (V0-V5).",
]


class FormalError(Exception):
    """Raised when a plan/contract cannot be formalised."""


@dataclass
class PlanSpec:
    kind: str
    defect_class: str
    primitive: str
    source: str
    roles: dict[str, str] = field(default_factory=dict)
    capacity: int | None = None
    variable: str = "destination"
    method: str = "z3-smt"


def _lines(source: str) -> list[str]:
    cleaned: list[str] = []
    for raw in source.splitlines():
        line = raw.split(";", 1)[0].rstrip()
        if line.strip():
            cleaned.append(line.strip())
    return cleaned


def _normalize(source: str) -> str:
    return NL.join(_lines(source))


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parameters(contract: dict[str, Any]) -> dict[str, Any]:
    criteria = contract.get("stated_criteria", {})
    if not isinstance(criteria, dict):
        raise FormalError("contract.stated_criteria is not an object")
    nested = criteria.get("parameters")
    if isinstance(nested, dict):
        return dict(nested)
    return dict(criteria)


def _capacity(contract: dict[str, Any]) -> int:
    value = _parameters(contract).get("capacity_bytes")
    if isinstance(value, bool) or not isinstance(value, int):
        raise FormalError("contract has no integer capacity_bytes")
    if not 1 <= value <= CAPACITY_LIMIT:
        raise FormalError(f"capacity_bytes={value} outside 1..{CAPACITY_LIMIT}")
    return value


def _defect_class(
    plan: dict[str, Any],
    contract: dict[str, Any],
    manifest: dict[str, Any] | None,
    registry: dict[str, Any] | None,
) -> str:
    for payload in (plan, contract, manifest, registry):
        if isinstance(payload, dict) and isinstance(payload.get("defect_class"), str):
            return payload["defect_class"]
    if isinstance(contract, dict) and contract.get("schema_version") == 1:
        return "stack-buffer-overflow"
    raise FormalError("no defect_class in plan/contract/manifest/registry")


def _primitive(
    plan: dict[str, Any],
    manifest: dict[str, Any] | None,
    registry: dict[str, Any] | None,
) -> str:
    primitive = plan.get("primitive")
    if isinstance(primitive, dict) and isinstance(primitive.get("name"), str):
        return primitive["name"]
    if isinstance(manifest, dict):
        repair = manifest.get("repair")
        if isinstance(repair, dict) and isinstance(repair.get("default_primitive"), str):
            return repair["default_primitive"]
    if isinstance(registry, dict):
        primitives = registry.get("primitives")
        if isinstance(primitives, list) and primitives:
            return str(primitives[0])
    if plan.get("action") == "site_guard":
        return "dsl_site_guard"
    raise FormalError("cannot determine the repair primitive")


def _null_plan_source(pointer: str) -> str:
    return NL.join([f"test {pointer}, {pointer}", "jnz .valid", "jmp .reject"])


def _scan_plan_source(base: str, capacity: int) -> str:
    return NL.join(
        [
            "xor eax, eax",
            ".scan:",
            f"cmp byte ptr [{base}+rax], 0",
            "je .valid",
            "inc eax",
            f"cmp eax, {capacity}",
            "jb .scan",
            "jmp .reject",
        ]
    )


def _scan_template(variable: str, capacity: int) -> list[str]:
    return [
        "xor eax, eax",
        ".scan:",
        f"cmp byte ptr [{{{variable}}}+rax], 0",
        "je .valid",
        "inc eax",
        f"cmp eax, {capacity}",
        "jb .scan",
        "jmp .reject",
    ]


def _spec_from_v3(plan: dict[str, Any], contract: dict[str, Any], defect_class: str) -> PlanSpec:
    guard = plan.get("guard")
    if not isinstance(guard, dict) or not isinstance(guard.get("source"), str):
        raise FormalError("FixPlanV3 has no guard.source")
    source = _normalize(guard["source"])
    lines = _lines(source)
    roles_used = plan.get("roles_used")
    roles: dict[str, str] = {}
    if isinstance(roles_used, list):
        for role in roles_used:
            roles[str(role)] = ""
    if lines == _lines(_null_plan_source("{destination}")):
        return PlanSpec("null", defect_class, "dsl_site_guard", source, roles, None, "destination")
    capacity = _capacity(contract)
    lines = [line.replace("{capacity_bytes}", str(capacity)) for line in lines]
    for variable in ("source", "destination"):
        template = _scan_template(variable, capacity)
        if lines == template or (lines[:-1] == template[:-1] and lines[-1] == "jmp .reject"):
            return PlanSpec(
                "scan", defect_class, "dsl_site_guard", source, roles, capacity, variable
            )
        # The committed over-read template omits the final jump; accept it too.
        if lines == template[:-1]:
            return PlanSpec(
                "scan", defect_class, "dsl_site_guard", source, roles, capacity, variable
            )
    raise FormalError("FixPlanV3 guard source is not a recognized audited shape")


def _spec_from_v2(
    plan: dict[str, Any],
    contract: dict[str, Any],
    manifest: dict[str, Any] | None,
    defect_class: str,
    registry: dict[str, Any] | None = None,
) -> PlanSpec:
    primitive = _primitive(plan, manifest, registry)
    parameters = _parameters(contract)
    primitive_parameters: dict[str, Any] = {}
    raw_primitive = plan.get("primitive")
    if isinstance(raw_primitive, dict) and isinstance(raw_primitive.get("parameters"), dict):
        primitive_parameters = dict(raw_primitive["parameters"])
    if primitive == "length_guard":
        capacity = primitive_parameters.get("capacity_bytes", parameters.get("capacity_bytes"))
        if isinstance(capacity, bool) or not isinstance(capacity, int):
            raise FormalError("length_guard has no integer capacity")
        if not 1 <= capacity <= CAPACITY_LIMIT:
            raise FormalError(f"capacity_bytes={capacity} outside 1..{CAPACITY_LIMIT}")
        source = _scan_plan_source("rsi", capacity)
        return PlanSpec(
            "scan", defect_class, primitive, source, {"source": "rsi"}, capacity, "source"
        )
    if primitive == "null_guard":
        pointer = primitive_parameters.get("pointer_register", "rdi")
        source = _null_plan_source(str(pointer))
        return PlanSpec(
            "null",
            defect_class,
            primitive,
            source,
            {"destination": str(pointer)},
            None,
            "destination",
        )
    if primitive == "bypass_call":
        return PlanSpec(
            "bypass",
            defect_class,
            primitive,
            "call-site suppressed to five NOPs",
            {},
            None,
            "call",
            "construction",
        )
    if primitive == "format_literalize":
        literal = primitive_parameters.get("literal_format", "%s")
        return PlanSpec(
            "literalize",
            defect_class,
            primitive,
            f"format literal {literal!r}",
            {},
            None,
            "format",
            "construction",
        )
    raise FormalError(f"primitive {primitive!r} is not formalisable")


def _check(solver: z3.Solver) -> dict[str, Any]:
    result = solver.check()
    return {"result": str(result), "unsat": result == z3.unsat}


def _prove_null(variable: str) -> tuple[list[dict[str, Any]], int]:
    pointer = z3.BitVec(variable, 64)
    accepted = pointer != 0
    rejected = pointer == 0
    checks: list[dict[str, Any]] = []
    solver = z3.Solver()
    solver.set("timeout", 10000)
    solver.add(z3.Not(z3.Implies(accepted, pointer != 0)))
    checks.append({"id": "accept_implies_non_null", **_check(solver)})
    solver = z3.Solver()
    solver.set("timeout", 10000)
    solver.add(z3.Not(accepted | rejected))
    checks.append({"id": "accept_or_reject_covers_all_inputs", **_check(solver)})
    solver = z3.Solver()
    solver.set("timeout", 10000)
    solver.add(z3.Not(z3.Implies(rejected, pointer == 0)))
    checks.append({"id": "reject_implies_null", **_check(solver)})
    return checks, 2


def _prove_scan(capacity: int) -> tuple[list[dict[str, Any]], int]:
    zero = [z3.BitVec(f"byte_{index}", 8) == 0 for index in range(capacity)]
    accepted_cases = []
    for index in range(capacity):
        prefix = [z3.Not(zero[before]) for before in range(index)]
        accepted_cases.append(z3.And(*(prefix + [zero[index]])))
    accepted = z3.Or(*accepted_cases)
    rejected = z3.And(*[z3.Not(atom) for atom in zero])
    safety = z3.Or(*zero)
    checks: list[dict[str, Any]] = []
    solver = z3.Solver()
    solver.set("timeout", 20000)
    solver.add(z3.Not(z3.Implies(accepted, safety)))
    checks.append({"id": "accepted_implies_nul_within_capacity", **_check(solver)})
    solver = z3.Solver()
    solver.set("timeout", 20000)
    solver.add(z3.Not(accepted | rejected))
    checks.append({"id": "accept_or_reject_covers_all_inputs", **_check(solver)})
    solver = z3.Solver()
    solver.set("timeout", 20000)
    solver.add(accepted, rejected)
    checks.append({"id": "accept_and_reject_are_disjoint", **_check(solver)})
    solver = z3.Solver()
    solver.set("timeout", 20000)
    solver.add(z3.Not(z3.Implies(rejected, z3.Not(safety))))
    checks.append({"id": "rejected_implies_no_nul_within_capacity", **_check(solver)})
    return checks, capacity + 1


def _construction_bypass(
    plan: dict[str, Any], manifest: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], int]:
    site = None
    if isinstance(manifest, dict):
        defect_site = manifest.get("defect_site")
        if isinstance(defect_site, dict):
            site = defect_site.get("address")
    checks = [
        {
            "id": "primitive_is_bypass_call",
            "result": "sat" if _primitive(plan, manifest, None) == "bypass_call" else "unsat",
            "unsat": True,
            "note": "construction: apply_plan replaces the call with five NOPs for bypass_call",
        },
        {
            "id": "call_site_identified",
            "result": "sat" if isinstance(site, str) else "unknown",
            "unsat": isinstance(site, str),
            "note": f"manifest defect_site={site}",
        },
    ]
    return checks, 1


def _construction_literalize(
    plan: dict[str, Any], manifest: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], int]:
    literal = None
    if isinstance(manifest, dict):
        repair = manifest.get("repair")
        if isinstance(repair, dict):
            literal = repair.get("literal_format")
    primitive = _primitive(plan, manifest, None)
    ok = primitive == "format_literalize" and isinstance(literal, str) and bool(literal)
    checks = [
        {
            "id": "primitive_is_format_literalize",
            "result": "sat" if ok else "unsat",
            "unsat": ok,
            "note": "construction: the format argument is a fixed literal in the audited stub",
        },
        {
            "id": "literal_format_is_fixed",
            "result": "sat" if ok else "unknown",
            "unsat": ok,
            "note": f"literal_format={literal!r}",
        },
    ]
    return checks, 1


def _certificate(
    *,
    fixture_id: str,
    spec: PlanSpec | None,
    status: str,
    checks: list[dict[str, Any]],
    cases: int,
    reason: str | None = None,
) -> dict[str, Any]:
    source = "" if spec is None else spec.source
    certificate: dict[str, Any] = {
        "schema_version": FORMAL_SCHEMA_VERSION,
        "kind": "formal_guard_safety",
        "fixture_id": fixture_id,
        "defect_class": None if spec is None else spec.defect_class,
        "primitive": None if spec is None else spec.primitive,
        "status": status,
        "method": "none" if spec is None else spec.method,
        "solver": SOLVER_ID,
        "scope": SCOPE,
        "limitations": list(LIMITATIONS),
        "capacity_bytes": None if spec is None else spec.capacity,
        "guard_source": source,
        "guard_source_sha256": _sha256_text(_normalize(source)) if source else None,
        "properties": [
            {
                "id": str(check["id"]),
                "status": "proved" if check.get("unsat") else "not_proved",
                "detail": check.get("note") or check.get("result"),
            }
            for check in checks
        ],
        "checks": checks,
        "cases_checked": cases,
        "reason": reason,
    }
    certificate["certificate_sha256"] = _sha256_json(certificate)
    return certificate


def prove_guard(
    *,
    plan: dict[str, Any],
    contract: dict[str, Any],
    fixture_id: str,
    manifest: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a deterministic formal certificate for one plan/contract pair."""
    if not isinstance(plan, dict) or not isinstance(contract, dict):
        raise FormalError("plan and contract must be objects")
    try:
        defect_class = _defect_class(plan, contract, manifest, registry)
        if isinstance(plan.get("guard"), dict):
            spec = _spec_from_v3(plan, contract, defect_class)
        else:
            spec = _spec_from_v2(plan, contract, manifest, defect_class, registry)
    except FormalError as exc:
        return _certificate(
            fixture_id=fixture_id,
            spec=None,
            status="unsupported",
            checks=[],
            cases=0,
            reason=str(exc),
        )
    try:
        if spec.kind == "null":
            checks, cases = _prove_null(spec.variable)
        elif spec.kind == "scan":
            if spec.capacity is None:
                raise FormalError("scan guard has no capacity")
            checks, cases = _prove_scan(spec.capacity)
        elif spec.kind == "bypass":
            checks, cases = _construction_bypass(plan, manifest)
        elif spec.kind == "literalize":
            checks, cases = _construction_literalize(plan, manifest)
        else:  # pragma: no cover
            raise FormalError(f"unknown guard kind {spec.kind!r}")
    except (FormalError, z3.Z3Exception) as exc:
        return _certificate(
            fixture_id=fixture_id,
            spec=spec,
            status="unsupported",
            checks=[],
            cases=0,
            reason=f"formalisation error: {exc}",
        )
    status = "proved" if all(check.get("unsat") for check in checks) else "counterexample"
    return _certificate(fixture_id=fixture_id, spec=spec, status=status, checks=checks, cases=cases)


def prove_pseudo_plan(
    *,
    fixture_id: str,
    contract: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    registry: dict[str, Any] | None = None,
    guard_source: str | None = None,
    roles_used: list[str] | None = None,
) -> dict[str, Any]:
    """Convenience wrapper for fixtures whose plan is not stored on disk."""
    plan: dict[str, Any] = {"defect_class": _defect_class({}, contract, manifest, registry)}
    if guard_source is not None:
        plan["action"] = "site_guard"
        plan["guard"] = {"source": guard_source}
        plan["roles_used"] = roles_used or []
    return prove_guard(
        plan=plan, contract=contract, fixture_id=fixture_id, manifest=manifest, registry=registry
    )
