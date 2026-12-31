"""Automated proposer (P0-B): sweep failures -> structured hypotheses.

Closed-loop step that reads *recorded* sweep failures (result, optional
reject_reason, failing input) and emits a structured proposal document whose
hypotheses carry the canonical fields the gate consumes:

    {id, defect_class, precondition, behavior_change}

Design constraints:

- Grounded input. The proposer consumes only the recorded sweep document it
  is handed (an in-memory dict). The module performs no filesystem access,
  never reads the held-out suite, and never opens a frozen case document.
  Non-failure rows ("verified" and friends) are ignored, mirroring the
  failure classifier used by extract_mandatory_cases() in gate.py.
- Writer injection. The hypothesis text is written by an injected callable
  (an LLM in production; a stub in tests). The proposer never imports or
  invokes a provider and never touches the network. There is no default
  writer: calling propose() without one is a TypeError, so the path is
  opt-in and fail-closed. offline_placeholder_writer() is provided only as
  a clearly labelled deterministic stand-in for offline wiring tests.
- Validation. Writer output is validated and normalized before it can
  reach the gate: malformed, ungrounded, or duplicated hypotheses raise
  EvolveError instead of leaking into the library.
- Gate-only output. The proposer returns a plain proposal document and
  never writes the ledger; the gate module remains the only ledger writer.
  The proposal carries no revision and no ledger state.
- Determinism. Given the same sweep document and the same writer output,
  the proposal (including its proposal_id) is byte-identical.

Input schema (sweep document, schema_version 1):
    cases[i] = {
        "id": str,                          # required for every case
        "result": str,                      # failure iff rejected|unsupported|crashed
        "reject_reason": str | absent,      # optional; falls back to "result"
        "defect_class": str | absent,       # carried into the writer context
        "input_sha256": str,                # required on failure rows
    }

Output schema (proposal document, schema_version 1):
    {
        "schema_version": 1,
        "proposal_id": "propose-<16 hex chars>",   # deterministic digest
        "hypotheses": [
            {
                "id": str,                 # unique, ^[A-Za-z0-9][A-Za-z0-9._-]*$
                "defect_class": str,       # must match a recorded failure class
                "precondition": str,       # non-empty
                "behavior_change": str,    # non-empty
                "evidence": [str, ...],    # failing sweep case ids it is grounded in
            }
        ],
    }

Routing-table rows ("routes") are intentionally absent: they are an L3
concern and out of scope for the proposer. The gate accepts proposals
without routes.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import EvolveError

SCHEMA_VERSION = 1

# Mirrors the failure classifier of extract_mandatory_cases() in gate.py.
FAILURE_RESULTS = ("rejected", "unsupported", "crashed")

_HYPOTHESIS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

def _scope_validation_error(
    binary_sha: Any, contract_sha: Any, defect_class: Any, *, label: str
) -> str | None:
    """Validate one recorded scope through canonical GateScopeV1; message or None."""
    try:
        canonical_ledger.validate_gate_scope(
            {
                "binary_sha256": binary_sha,
                "contract_sha256": contract_sha,
                "defect_class": defect_class,
            }
        )
    except canonical_ledger.CanonicalContractError:
        if not _is_hex64(binary_sha):
            return f"{label} has an invalid binary_sha256"
        if not _is_hex64(contract_sha):
            return f"{label} has an invalid contract_sha256"
        return f"{label} has an invalid scope"
    return None


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(
        char in "0123456789abcdef" for char in value
    )



def is_sweep_failure(result: Any) -> bool:
    """Return True when a sweep row's result is a recorded failure."""
    return result in FAILURE_RESULTS


@dataclass
class SweepFailure:
    """One recorded failure row, normalized for the writer context."""

    case_id: str
    result: str
    reject_reason: str | None
    defect_class: str | None
    input_sha256: str
    binary_sha256: str | None = None
    contract_sha256: str | None = None

    @property
    def reason(self) -> str:
        """The recorded reject reason, falling back to the result verb."""
        return self.reject_reason or self.result

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "case_id": self.case_id,
            "result": self.result,
            "reject_reason": self.reject_reason,
            "defect_class": self.defect_class,
            "input_sha256": self.input_sha256,
            "reason": self.reason,
        }
        if self.binary_sha256 is not None:
            out["binary_sha256"] = self.binary_sha256
        if self.contract_sha256 is not None:
            out["contract_sha256"] = self.contract_sha256
        return out


@dataclass
class ProposeContext:
    """Canonical, deterministically ordered input handed to the writer."""

    sweep_id: str
    failures: list[SweepFailure] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "sweep_id": self.sweep_id,
            "failures": [failure.as_dict() for failure in self.failures],
        }


@dataclass
class Hypothesis:
    """One validated hypothesis in the canonical gate shape."""

    id: str
    defect_class: str
    precondition: str
    behavior_change: str
    evidence: list[str] = field(default_factory=list)
    binary_sha256: str | None = None
    contract_sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "defect_class": self.defect_class,
            "precondition": self.precondition,
            "behavior_change": self.behavior_change,
            "evidence": list(self.evidence),
        }
        if self.binary_sha256 is not None:
            out["binary_sha256"] = self.binary_sha256
        if self.contract_sha256 is not None:
            out["contract_sha256"] = self.contract_sha256
        return out


HypothesisWriter = Callable[[ProposeContext], list[dict[str, Any]]]


def extract_failures(sweep: dict[str, Any]) -> list[SweepFailure]:
    """Return the recorded failure rows of a sweep, sorted by case id.

    Mirrors the gate's mandatory-case extraction: a row is a failure iff
    its result is one of FAILURE_RESULTS, and every failure row must carry
    the failing input digest.
    """
    if not isinstance(sweep, dict) or not isinstance(sweep.get("cases"), list):
        raise EvolveError("sweep has no cases list")
    if not sweep["cases"]:
        raise EvolveError("sweep is empty")
    seen_ids: set[str] = set()
    failures: dict[str, SweepFailure] = {}
    for case in sweep["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("id"), str) or not case["id"]:
            raise EvolveError("sweep case has no id")
        case_id = case["id"]
        if case_id in seen_ids:
            raise EvolveError(f"sweep duplicate case id {case_id!r}")
        seen_ids.add(case_id)
        if not is_sweep_failure(case.get("result")):
            continue
        input_sha = case.get("input_sha256")
        if not isinstance(input_sha, str) or not input_sha:
            raise EvolveError(f"sweep failure {case_id!r} has no input_sha256")
        reject_reason = case.get("reject_reason")
        if reject_reason is not None and (
            not isinstance(reject_reason, str) or not reject_reason
        ):
            raise EvolveError(f"sweep failure {case_id!r} has a non-string reject_reason")
        defect_class = case.get("defect_class")
        if defect_class is not None and not isinstance(defect_class, str):
            raise EvolveError(f"sweep failure {case_id!r} has a non-string defect_class")
        binary_sha = case.get("binary_sha256")
        contract_sha = case.get("contract_sha256")
        if (binary_sha is None) != (contract_sha is None):
            raise EvolveError(
                f"sweep failure {case_id!r} must provide both binary_sha256 and contract_sha256"
            )
        if binary_sha is not None:
            issue = _scope_validation_error(
                binary_sha,
                contract_sha,
                defect_class,
                label=f"sweep failure {case_id!r}",
            )
            if issue is not None:
                raise EvolveError(issue)
        failures[case_id] = SweepFailure(
            case_id=case_id,
            result=str(case["result"]),
            reject_reason=reject_reason,
            defect_class=defect_class,
            input_sha256=input_sha,
            binary_sha256=binary_sha,
            contract_sha256=contract_sha,
        )
    return [failures[case_id] for case_id in sorted(failures)]


def validate_hypothesis(
    hypothesis: Any,
    *,
    known_classes: set[str],
    known_case_ids: set[str],
) -> Hypothesis:
    """Validate one writer-produced hypothesis against the proposal schema."""
    if not isinstance(hypothesis, dict):
        raise EvolveError("hypothesis is not an object")
    hypothesis_id = hypothesis.get("id")
    if not isinstance(hypothesis_id, str) or not _HYPOTHESIS_ID.fullmatch(hypothesis_id):
        raise EvolveError(f"hypothesis has an invalid id: {hypothesis_id!r}")
    defect_class = hypothesis.get("defect_class")
    if not isinstance(defect_class, str) or not defect_class:
        raise EvolveError(f"hypothesis {hypothesis_id!r} has an invalid defect_class")
    if defect_class not in known_classes:
        raise EvolveError(
            f"hypothesis {hypothesis_id!r} is not grounded in a recorded failure: "
            f"no sweep failure has defect_class {defect_class!r}"
        )
    precondition = hypothesis.get("precondition")
    if not isinstance(precondition, str) or not precondition:
        raise EvolveError(f"hypothesis {hypothesis_id!r} has an invalid precondition")
    behavior_change = hypothesis.get("behavior_change")
    if not isinstance(behavior_change, str) or not behavior_change:
        raise EvolveError(f"hypothesis {hypothesis_id!r} has an invalid behavior_change")
    evidence = hypothesis.get("evidence") or []
    if not isinstance(evidence, list) or not all(isinstance(item, str) for item in evidence):
        raise EvolveError(f"hypothesis {hypothesis_id!r} has invalid evidence")
    unknown = [item for item in evidence if item not in known_case_ids]
    if unknown:
        raise EvolveError(
            f"hypothesis {hypothesis_id!r} cites unknown sweep cases: " + ", ".join(unknown)
        )
    binary_sha = hypothesis.get("binary_sha256")
    contract_sha = hypothesis.get("contract_sha256")
    if (binary_sha is None) != (contract_sha is None):
        raise EvolveError(
            f"hypothesis {hypothesis_id!r} must declare both binary_sha256 and contract_sha256"
        )
    if binary_sha is not None:
        issue = _scope_validation_error(
            binary_sha,
            contract_sha,
            defect_class,
            label=f"hypothesis {hypothesis_id!r}",
        )
        if issue is not None:
            raise EvolveError(issue)
    return Hypothesis(
        id=hypothesis_id,
        defect_class=defect_class,
        precondition=precondition,
        behavior_change=behavior_change,
        evidence=sorted(set(evidence)),
        binary_sha256=binary_sha,
        contract_sha256=contract_sha,
    )


def propose(sweep: dict[str, Any], *, writer: HypothesisWriter) -> dict[str, Any]:
    """Turn recorded sweep failures into a structured proposal for the gate.

    The writer receives the canonical failure context and returns raw
    hypothesis dicts, which are validated, de-duplicated, and sorted by id.
    The result is a plain proposal document: hand it to the gate module,
    which remains the only ledger writer.
    """
    failures = extract_failures(sweep)
    sweep_id = sweep.get("corpus_id", "")
    if not isinstance(sweep_id, str):
        raise EvolveError("sweep corpus_id is not a string")
    context = ProposeContext(sweep_id=sweep_id, failures=failures)
    written = writer(context)
    if not isinstance(written, list):
        raise EvolveError("hypothesis writer did not return a list")
    known_classes = {f.defect_class for f in failures if f.defect_class is not None}
    known_case_ids = {f.case_id for f in failures}
    hypotheses: dict[str, Hypothesis] = {}
    for raw in written:
        hypothesis = validate_hypothesis(
            raw, known_classes=known_classes, known_case_ids=known_case_ids
        )
        if hypothesis.id in hypotheses:
            raise EvolveError(f"duplicate hypothesis id {hypothesis.id!r}")
        hypotheses[hypothesis.id] = hypothesis
    ordered = [hypotheses[key].as_dict() for key in sorted(hypotheses)]
    proposal_id = "propose-" + _sha256_json(
        {"sweep": context.as_dict(), "hypotheses": ordered}
    )[:16]
    return {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": proposal_id,
        "hypotheses": ordered,
    }


def offline_placeholder_writer(context: ProposeContext) -> list[dict[str, Any]]:
    """Deterministic offline placeholder: one hypothesis per defect class.

    This is not a real hypothesis generator: it exists so offline wiring
    and schema tests can run without a provider. Production loops must
    inject an LLM-backed writer instead; nothing gates on this output
    unless the caller explicitly chooses it.
    """
    by_class: dict[str, list[SweepFailure]] = {}
    for failure in context.failures:
        if failure.defect_class is None:
            continue
        by_class.setdefault(failure.defect_class, []).append(failure)
    hypotheses: list[dict[str, Any]] = []
    for defect_class in sorted(by_class):
        rows = by_class[defect_class]
        safe_class = re.sub(r"[^A-Za-z0-9._-]", "-", defect_class)
        hypotheses.append(
            {
                "id": f"skill-{safe_class}-offline-placeholder",
                "defect_class": defect_class,
                "precondition": (
                    f"recorded {rows[0].result} failure(s) for {defect_class} in "
                    f"sweep {context.sweep_id or '(unnamed)'}"
                ),
                "behavior_change": (
                    "offline placeholder: inject an LLM-authored attention point "
                    "for this defect class before any gate run"
                ),
                "evidence": sorted({row.case_id for row in rows}),
            }
        )
    return hypotheses
