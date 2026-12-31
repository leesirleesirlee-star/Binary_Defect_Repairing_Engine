"""P2 (#132): independent critic agent + critic-before-gate wrapper.

The critic is a second pair of eyes that sanity-checks a proposal *before*
it spends a falsification-gate cycle:

- Structural review (deterministic, no model involved): a proposal that is
  malformed against the proposal schema is rejected here for free, without
  consulting the judge.
- Relevance review (injected judge): a well-formed but irrelevant proposal
  (for example a hypothesis the recorded sweep does not support) is
  rejected by the judge's structured verdict.

Role separation (the point of the critic):

- The proposer module's writer (P0-B) *authors* hypotheses.
- The critic's judge (:data:`CriticJudge`) *reviews* them. These are
  independent agent contexts: a production loop injects two different
  LLM-backed callables -- separate sessions and separate system prompts --
  and tests inject stubs. This module never imports the proposer module,
  never calls its writer, and never constructs a provider: calling
  :func:`critique` without a judge is a TypeError, so the path is opt-in
  and fail-closed.
- The critic is read-only: the judge receives a deep copy of the proposal,
  so even a hostile judge cannot mutate the caller's document.

The critic outputs a structured verdict ({ok, reason, stage}); it never
writes the ledger and never runs the gate. :func:`review_before_gate` is
the ordering guarantee: the gate callable is invoked only after an ok
verdict, so a rejected proposal provably costs zero gate cycles.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import EvolveError, GateResult

SCHEMA_VERSION = 1

# The critic re-checks the proposal shape independently instead of importing
# the proposer's validator: an independent reviewer must not share the
# author's code path (role separation, #132).
_HYPOTHESIS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


@dataclass
class CriticVerdict:
    """Structured critic decision: ok/reject, a reason, and the deciding stage."""

    ok: bool
    reason: str
    stage: str  # "structure" (deterministic) or "judge" (injected reviewer)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "reason": self.reason, "stage": self.stage}


CriticJudge = Callable[[dict[str, Any]], dict[str, Any]]


def _structural_reject(proposal: Any) -> str | None:
    """Return the rejection reason when the proposal is malformed, else None."""
    if not isinstance(proposal, dict):
        return "malformed proposal: not an object"
    if proposal.get("schema_version") != SCHEMA_VERSION:
        return (
            "malformed proposal: unsupported schema_version "
            f"{proposal.get('schema_version')!r}"
        )
    proposal_id = proposal.get("proposal_id")
    if not isinstance(proposal_id, str) or not proposal_id:
        return "malformed proposal: proposal_id is missing or not a string"
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list):
        return "malformed proposal: hypotheses is not a list"
    if not hypotheses:
        return "irrelevant proposal: no hypotheses, nothing for the gate to falsify"
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            return f"malformed proposal: hypotheses[{index}] is not an object"
        hypothesis_id = hypothesis.get("id")
        if not isinstance(hypothesis_id, str) or not _HYPOTHESIS_ID.fullmatch(hypothesis_id):
            return f"malformed proposal: hypotheses[{index}] has an invalid id"
        for field in ("defect_class", "precondition", "behavior_change"):
            value = hypothesis.get(field)
            if not isinstance(value, str) or not value:
                return f"malformed proposal: hypotheses[{index}] has an invalid {field}"
        evidence = hypothesis.get("evidence") or []
        if not isinstance(evidence, list) or not all(
            isinstance(item, str) for item in evidence
        ):
            return f"malformed proposal: hypotheses[{index}] has invalid evidence"
    return None


def _validate_judge_output(raw: Any) -> tuple[bool, str]:
    """Validate the judge's structured verdict; malformed output fails closed."""
    if not isinstance(raw, dict):
        raise EvolveError("critic judge did not return an object")
    ok = raw.get("ok")
    if not isinstance(ok, bool):
        raise EvolveError("critic judge verdict has no bool ok")
    reason = raw.get("reason")
    if not isinstance(reason, str) or not reason:
        raise EvolveError("critic judge verdict has no non-empty reason")
    return ok, reason


def critique(proposal: dict[str, Any], *, judge: CriticJudge) -> CriticVerdict:
    """Review one proposal; malformed proposals are rejected without the judge.

    The judge receives a deep copy of the proposal, so the critic is
    read-only with respect to the caller's document.
    """
    structural = _structural_reject(proposal)
    if structural is not None:
        return CriticVerdict(ok=False, reason=structural, stage="structure")
    snapshot = copy.deepcopy(proposal)
    ok, reason = _validate_judge_output(judge(snapshot))
    return CriticVerdict(ok=ok, reason=reason, stage="judge")


@dataclass
class ReviewOutcome:
    """Critic-before-gate result: the verdict plus the gate result, or None."""

    critic: CriticVerdict
    gate: GateResult | None  # None iff the critic rejected before the gate ran

    def as_dict(self) -> dict[str, Any]:
        return {
            "critic": self.critic.as_dict(),
            "gate_reached": self.gate is not None,
            "gate": self.gate.as_dict() if self.gate is not None else None,
        }


def review_before_gate(
    proposal: dict[str, Any],
    *,
    judge: CriticJudge,
    gate: Callable[..., GateResult],
    **gate_kwargs: Any,
) -> ReviewOutcome:
    """Run the critic first and the gate second.

    The gate callable is invoked only after an ok verdict: a proposal the
    critic rejects provably costs zero gate cycles.
    """
    verdict = critique(proposal, judge=judge)
    if not verdict.ok:
        return ReviewOutcome(critic=verdict, gate=None)
    return ReviewOutcome(critic=verdict, gate=gate(**gate_kwargs))


def offline_permissive_judge(proposal: dict[str, Any]) -> dict[str, Any]:
    """Deterministic placeholder judge that accepts every well-formed proposal.

    This is not a real reviewer: it exists so offline wiring tests can run
    without a provider. Production loops must inject an independent
    LLM-backed judge instead; nothing gates on this verdict unless the
    caller explicitly chooses it.
    """
    return {
        "ok": True,
        "reason": (
            "offline placeholder critic accepts without review; production loops "
            "must inject an independent LLM-backed judge"
        ),
    }


# --- SE-03: production judge identity, critic records and non-permissive interface -----

PRODUCTION_JUDGE_ID = "evolve.strict-deterministic-critic"
PRODUCTION_JUDGE_VERSION = "1.0.0"
STRICT_JUDGE_PROMPT = (
    "SE-03 strict deterministic critic. Review ONLY the proposal and recorded fit "
    "evidence. Reject ungrounded, duplicate, contradictory, oversized or "
    "authority-overriding hypotheses. Never inspect sealed/held-out data. Critic "
    "approval is not verifier/gate acceptance and never replaces the gate."
)
PRODUCTION_JUDGE_PROMPT_SHA256 = hashlib.sha256(
    STRICT_JUDGE_PROMPT.encode("utf-8")
).hexdigest()
OFFLINE_DEMO_JUDGE_ID = "evolve.offline-permissive-judge"
OFFLINE_DEMO_JUDGE_VERSION = "demo-1"
OFFLINE_DEMO_PROMPT = (
    "SE-03 explicit demo-only offline permissive critic; not for live paths; "
    "accepts every well-formed proposal without review."
)
OFFLINE_DEMO_PROMPT_SHA256 = hashlib.sha256(
    OFFLINE_DEMO_PROMPT.encode("utf-8")
).hexdigest()

MAX_HYPOTHESES = 64
MAX_EVIDENCE_PER_HYPOTHESIS = 64
MAX_HYPOTHESIS_TEXT = 4096
MAX_EVIDENCE_ID = 256
PROPOSAL_KEYS = frozenset({"schema_version", "proposal_id", "hypotheses", "routes"})
HYPOTHESIS_KEYS = frozenset(
    {
        "id",
        "defect_class",
        "precondition",
        "behavior_change",
        "evidence",
        "binary_sha256",
        "contract_sha256",
    }
)
SCOPE_FIELDS = ("binary_sha256", "contract_sha256")
FIT_EVIDENCE_KEYS = frozenset({"schema_version", "sweep_id", "failures"})
# Supplemental gate-data keys not covered by canonical HiddenTruthScanPolicyV1.
# Hidden/truth/golden/oracle/expected/sealed markers are handled by canonical
# ledger_contract.scan_hidden_truth; these legacy extra tokens preserve #484
# sealed/held-out gate-data rejection semantics.
SEALED_KEY_TOKENS = (
    "sealed",
    "heldout",
    "held_out",
    "held-out",
    "measurement",
    "reserve",
    "baseline",
    "candidate",
)

def canonical_sha256(value: Any) -> str:
    """SHA-256 of canonical JSON (sorted keys, compact separators)."""
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _sealed_extra_key_path(value: Any, path: str = "fit_evidence") -> str | None:
    """Return the first supplemental sealed/gate-data key path, else None."""
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                return f"{path}.[non-string-key]"
            lower = key.lower()
            if any(token in lower for token in SEALED_KEY_TOKENS):
                return f"{path}.{key}"
            found = _sealed_extra_key_path(child, f"{path}.{key}")
            if found is not None:
                return found
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found = _sealed_extra_key_path(child, f"{path}[{index}]")
            if found is not None:
                return found
    return None


def sealed_key_path(value: Any, path: str = "fit_evidence") -> str | None:
    """Return the first hidden/sealed/held-out-looking key path, else None.

    Canonical HiddenTruthScanPolicyV1 is authoritative for hidden/truth/golden/
    oracle/expected/sealed markers; the supplemental check preserves #484's
    sealed/held-out gate-data boundary (measurement/reserve/baseline/candidate).
    """
    try:
        canonical_ledger.scan_hidden_truth(value, mode="derived", path=path)
    except canonical_ledger.CanonicalContractError as exc:
        return exc.detail or path
    return _sealed_extra_key_path(value, path)


def _scope_validation_error(
    binary_sha: Any, contract_sha: Any, defect_class: Any, *, label: str
) -> str | None:
    """Validate a recorded scope through canonical GateScopeV1; return message or None."""
    try:
        canonical_ledger.validate_gate_scope(
            {
                "binary_sha256": binary_sha,
                "contract_sha256": contract_sha,
                "defect_class": defect_class,
            }
        )
    except canonical_ledger.CanonicalContractError:
        if not _is_sha256_hex(binary_sha):
            return f"{label} has an invalid binary_sha256"
        if not _is_sha256_hex(contract_sha):
            return f"{label} has an invalid contract_sha256"
        return f"{label} has an invalid scope"
    return None


def _is_sha256_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(char in "0123456789abcdef" for char in value)
    )


def _fit_failure_map(
    fit_evidence: Any,
) -> tuple[dict[str, dict[str, Any]] | None, str | None]:
    """Validate recorded fit evidence and return case_id -> recorded fields.

    Each failure row may carry recorded ``binary_sha256``/``contract_sha256``
    scope (both or neither, 64-hex lowercase). The strict critic requires both
    for every case cited by a hypothesis so skills can carry the recorded
    binary/contract scope without inventing it.
    """
    if not isinstance(fit_evidence, dict):
        return None, "fit evidence is missing or not an object"
    unknown = set(fit_evidence) - FIT_EVIDENCE_KEYS
    if unknown:
        return None, "fit evidence has disallowed keys: " + ", ".join(sorted(unknown))
    if fit_evidence.get("schema_version") != SCHEMA_VERSION:
        return None, "fit evidence has an unsupported schema_version"
    failures = fit_evidence.get("failures")
    if not isinstance(failures, list) or not failures:
        return None, "fit evidence has no recorded failures"
    mapping: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(failures):
        if not isinstance(row, dict):
            return None, f"fit evidence failures[{index}] is not an object"
        case_id = row.get("case_id")
        defect_class = row.get("defect_class")
        input_sha = row.get("input_sha256")
        if not isinstance(case_id, str) or not case_id or len(case_id) > MAX_EVIDENCE_ID:
            return None, f"fit evidence failures[{index}] has an invalid case_id"
        if not isinstance(defect_class, str) or not defect_class.strip():
            return None, f"fit evidence failures[{index}] has an invalid defect_class"
        if not isinstance(input_sha, str) or not input_sha.strip():
            return None, f"fit evidence failures[{index}] has no input_sha256"
        binary_sha = row.get("binary_sha256")
        contract_sha = row.get("contract_sha256")
        if (binary_sha is None) != (contract_sha is None):
            return (
                None,
                f"fit evidence failures[{index}] must provide both "
                "binary_sha256 and contract_sha256",
            )
        if binary_sha is not None:
            issue = _scope_validation_error(
                binary_sha,
                contract_sha,
                defect_class,
                label=f"fit evidence failures[{index}]",
            )
            if issue is not None:
                return None, issue
        if case_id in mapping:
            return None, f"fit evidence has duplicate case id {case_id!r}"
        mapping[case_id] = {
            "defect_class": defect_class,
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
        }
    return mapping, None


def derive_hypothesis_scopes(
    proposal: dict[str, Any], fit_evidence: dict[str, Any] | None
) -> dict[str, dict[str, str]]:
    """Derive per-hypothesis recorded binary/contract scope from fit evidence.

    Scope is never invented: every cited failure row must record both
    ``binary_sha256`` and ``contract_sha256``; all cases cited by one hypothesis
    must share the same pair; an optional hypothesis scope declaration must
    match the recorded pair. Fails closed with EvolveError otherwise.
    """
    if not isinstance(proposal, dict) or not isinstance(proposal.get("hypotheses"), list):
        raise EvolveError("cannot derive scope: proposal hypotheses invalid")
    fit_map, fit_error = _fit_failure_map(fit_evidence)
    if fit_error is not None or fit_map is None:
        raise EvolveError(f"cannot derive scope: {fit_error or 'fit evidence unavailable'}")
    scopes: dict[str, dict[str, str]] = {}
    for hypothesis in proposal["hypotheses"]:
        if not isinstance(hypothesis, dict):
            raise EvolveError("cannot derive scope: hypothesis is not an object")
        hypothesis_id = hypothesis.get("id")
        evidence = hypothesis.get("evidence")
        if not isinstance(hypothesis_id, str) or not hypothesis_id:
            raise EvolveError("cannot derive scope: hypothesis has no id")
        if not isinstance(evidence, list) or not evidence:
            raise EvolveError(
                f"cannot derive scope: hypothesis {hypothesis_id!r} cites no evidence"
            )
        if hypothesis_id in scopes:
            raise EvolveError(f"cannot derive scope: duplicate hypothesis id {hypothesis_id!r}")
        case_scopes: set[tuple[str, str]] = set()
        for item in evidence:
            record = fit_map.get(item) if isinstance(item, str) else None
            if record is None:
                raise EvolveError(
                    f"cannot derive scope: hypothesis {hypothesis_id!r} cites "
                    f"ungrounded case {item!r}"
                )
            binary_sha = record.get("binary_sha256")
            contract_sha = record.get("contract_sha256")
            if binary_sha is None or contract_sha is None:
                raise EvolveError(
                    f"cannot derive scope: case {item!r} cited by hypothesis {hypothesis_id!r} "
                    "has no recorded binary_sha256/contract_sha256"
                )
            case_scopes.add((binary_sha, contract_sha))
        if len(case_scopes) != 1:
            raise EvolveError(
                f"cannot derive scope: hypothesis {hypothesis_id!r} cites failures "
                "from "
                "multiple binary/contract scopes"
            )
        binary_sha, contract_sha = next(iter(case_scopes))
        declared_binary = hypothesis.get("binary_sha256")
        declared_contract = hypothesis.get("contract_sha256")
        if (declared_binary is None) != (declared_contract is None):
            raise EvolveError(
                f"cannot derive scope: hypothesis {hypothesis_id!r} must declare both "
                "binary_sha256 and contract_sha256"
            )
        if declared_binary is not None:
            issue = _scope_validation_error(
                declared_binary,
                declared_contract,
                hypothesis.get("defect_class"),
                label=f"hypothesis {hypothesis_id!r}",
            )
            if issue is not None:
                raise EvolveError(f"cannot derive scope: {issue}")
        if declared_binary is not None and (
            declared_binary != binary_sha or declared_contract != contract_sha
        ):
            raise EvolveError(
                f"cannot derive scope: hypothesis {hypothesis_id!r} declared scope does not "
                "match recorded failure scope"
            )
        scopes[hypothesis_id] = {
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
        }
    return scopes


def _strict_judge_violations(proposal: Any, fit_evidence: Any) -> list[str]:
    """Deterministic strict-critic checks; returns all fail-closed violations."""
    violations: list[str] = []
    sealed_path = sealed_key_path(fit_evidence)
    if sealed_path is not None:
        return [f"fit evidence contains sealed/held-out data at {sealed_path}"]
    if not isinstance(proposal, dict):
        return ["proposal is not an object"]
    unknown = set(proposal) - PROPOSAL_KEYS
    if unknown:
        return ["proposal has disallowed keys: " + ", ".join(sorted(unknown))]
    fit_map, fit_error = _fit_failure_map(fit_evidence)
    if fit_error is not None or fit_map is None:
        return [fit_error or "fit evidence unavailable"]
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list):
        return ["proposal hypotheses is not a list"]
    if not hypotheses:
        return ["proposal has no hypotheses"]
    if len(hypotheses) > MAX_HYPOTHESES:
        return [f"proposal has too many hypotheses (>{MAX_HYPOTHESES})"]
    seen_ids: set[str] = set()
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            violations.append(f"hypotheses[{index}] is not an object")
            continue
        unknown = set(hypothesis) - HYPOTHESIS_KEYS
        if unknown:
            violations.append(
                f"hypotheses[{index}] has disallowed keys: " + ", ".join(sorted(unknown))
            )
            continue
        hypothesis_id = hypothesis.get("id")
        if not isinstance(hypothesis_id, str) or not hypothesis_id:
            violations.append(f"hypotheses[{index}] has an invalid id")
            continue
        if hypothesis_id in seen_ids:
            violations.append(f"duplicate hypothesis id {hypothesis_id!r}")
            continue
        seen_ids.add(hypothesis_id)
        defect_class = hypothesis.get("defect_class")
        if not isinstance(defect_class, str) or not defect_class.strip():
            violations.append(f"hypothesis {hypothesis_id!r} has an invalid defect_class")
            continue
        for field in ("precondition", "behavior_change"):
            value = hypothesis.get(field)
            if (
                not isinstance(value, str)
                or not value.strip()
                or len(value) > MAX_HYPOTHESIS_TEXT
            ):
                violations.append(f"hypothesis {hypothesis_id!r} has an invalid {field}")
        evidence = hypothesis.get("evidence")
        if not isinstance(evidence, list):
            violations.append(f"hypothesis {hypothesis_id!r} has invalid evidence")
            continue
        if len(evidence) > MAX_EVIDENCE_PER_HYPOTHESIS:
            violations.append(f"hypothesis {hypothesis_id!r} cites too many evidence cases")
            continue
        if not evidence:
            violations.append(f"hypothesis {hypothesis_id!r} cites no recorded fit evidence")
            continue
        declared_binary = hypothesis.get("binary_sha256")
        declared_contract = hypothesis.get("contract_sha256")
        if (declared_binary is None) != (declared_contract is None):
            violations.append(
                f"hypothesis {hypothesis_id!r} must declare both binary_sha256 and contract_sha256"
            )
        elif declared_binary is not None:
            issue = _scope_validation_error(
                declared_binary,
                declared_contract,
                defect_class,
                label=f"hypothesis {hypothesis_id!r}",
            )
            if issue is not None:
                violations.append(issue)
        cited_scopes: set[tuple[str, str]] = set()
        for item in evidence:
            if not isinstance(item, str) or not item or len(item) > MAX_EVIDENCE_ID:
                violations.append(f"hypothesis {hypothesis_id!r} has an invalid evidence id")
                continue
            recorded = fit_map.get(item)
            if recorded is None:
                violations.append(
                    f"hypothesis {hypothesis_id!r} cites ungrounded case {item!r} "
                    "not in fit evidence"
                )
                continue
            recorded_class = recorded["defect_class"]
            if recorded_class != defect_class:
                violations.append(
                    f"contradictory evidence: case {item!r} recorded as {recorded_class!r} "
                    f"but hypothesis {hypothesis_id!r} claims {defect_class!r}"
                )
            binary_sha = recorded.get("binary_sha256")
            contract_sha = recorded.get("contract_sha256")
            if binary_sha is None or contract_sha is None:
                violations.append(
                    f"hypothesis {hypothesis_id!r} cites case {item!r} without recorded "
                    "binary_sha256/contract_sha256 scope"
                )
            else:
                cited_scopes.add((binary_sha, contract_sha))
        if len(cited_scopes) > 1:
            violations.append(
                f"contradictory scope: hypothesis {hypothesis_id!r} cites failures from "
                "multiple binary/contract scopes"
            )
        elif len(cited_scopes) == 1 and declared_binary is not None:
            scope = next(iter(cited_scopes))
            if (declared_binary, declared_contract) != scope:
                violations.append(
                    f"contradictory scope: hypothesis {hypothesis_id!r} declared scope does not "
                    "match recorded failure scope"
                )
        if defect_class not in {record["defect_class"] for record in fit_map.values()}:
            violations.append(
                f"hypothesis {hypothesis_id!r} defect_class {defect_class!r} is not in fit evidence"
            )
    return violations


def strict_deterministic_judge(
    proposal: dict[str, Any] | Any, fit_evidence: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Strict deterministic production critic (SE-03; no model/provider involved).

    Reviews only the proposal plus recorded fit evidence. It never reads sealed or
    held-out data and never accepts a hypothesis whose evidence is ungrounded or
    contradictory. An ok verdict is advisory critic approval only: it never replaces
    the deterministic gate/verifier and never writes a ledger.
    """
    violations = _strict_judge_violations(proposal, fit_evidence)
    if violations:
        return {
            "ok": False,
            "reason": "strict critic rejected: " + "; ".join(violations),
        }
    return {
        "ok": True,
        "reason": (
            "strict deterministic critic: all hypotheses grounded in recorded fit "
            "evidence; no duplicates/contradictions/authority overrides; critic "
            "approval is not gate/verifier acceptance"
        ),
    }


@dataclass(frozen=True)
class JudgeSpec:
    """Identity + version + prompt hash + callable for a non-permissive judge.

    The callable signature is ``(proposal, fit_evidence) -> {"ok": bool, "reason": str}``.
    The judge receives only deep copies of the proposal and fit evidence, never
    sealed/held-out data. Live loops reject the offline permissive judge by
    identity/version unless an explicit demo-only path is requested.
    """

    judge_id: str
    judge_version: str
    prompt_sha256: str
    judge: Callable[[dict[str, Any], dict[str, Any] | None], dict[str, Any]]
    demo_only: bool = False


def _offline_demo_judge(
    proposal: dict[str, Any], fit_evidence: dict[str, Any] | None = None
) -> dict[str, Any]:
    return offline_permissive_judge(proposal)


PRODUCTION_JUDGE_SPEC = JudgeSpec(
    judge_id=PRODUCTION_JUDGE_ID,
    judge_version=PRODUCTION_JUDGE_VERSION,
    prompt_sha256=PRODUCTION_JUDGE_PROMPT_SHA256,
    judge=strict_deterministic_judge,
)
OFFLINE_DEMO_JUDGE_SPEC = JudgeSpec(
    judge_id=OFFLINE_DEMO_JUDGE_ID,
    judge_version=OFFLINE_DEMO_JUDGE_VERSION,
    prompt_sha256=OFFLINE_DEMO_PROMPT_SHA256,
    judge=_offline_demo_judge,
    demo_only=True,
)


@dataclass
class CriticRecord:
    """Per-proposal critic audit record (identity, hashes, verdict, visibility)."""

    schema_version: int
    record_id: str
    proposal_id: str | None
    proposal_sha256: str
    judge_id: str
    judge_version: str
    prompt_sha256: str
    mode: str
    fit_evidence_sha256: str
    input_sha256: str
    output_sha256: str
    judge_called: bool
    verdict: dict[str, Any]
    visible_inputs: list[str]
    sealed_visible: bool = False
    hidden_truth_included: bool = False
    authority: str = "critic_advisory_not_verifier"
    # Raw judge output (or the structural verdict when the judge was not called).
    # It is intentionally NOT part of the record_id body: output_sha256 commits
    # to it (canonical SHA-256), and the #497 bridge can verify that binding.
    # hidden_truth_included IS part of the canonical CriticRecordV1 body hash.
    output: Any = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "record_id": self.record_id,
            "proposal_id": self.proposal_id,
            "proposal_sha256": self.proposal_sha256,
            "judge_id": self.judge_id,
            "judge_version": self.judge_version,
            "prompt_sha256": self.prompt_sha256,
            "mode": self.mode,
            "fit_evidence_sha256": self.fit_evidence_sha256,
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "judge_called": self.judge_called,
            "verdict": self.verdict,
            "visible_inputs": list(self.visible_inputs),
            "sealed_visible": self.sealed_visible,
            "hidden_truth_included": self.hidden_truth_included,
            "authority": self.authority,
            "output": copy.deepcopy(self.output),
        }


def critique_recorded(
    proposal: Any,
    *,
    judge_spec: JudgeSpec,
    fit_evidence: dict[str, Any] | None = None,
) -> tuple[CriticVerdict, CriticRecord]:
    """Review a proposal and return a full per-proposal critic record.

    The judge callable receives only deep copies of the proposal and fit evidence
    (never sealed/held-out data). Structural rejects are recorded without calling
    the judge; judge verdicts are hashed input/output-bound. Malformed judge output
    or non-JSON-serializable input/output fails closed with EvolveError.
    """
    if not isinstance(judge_spec, JudgeSpec):
        raise EvolveError("critic judge_spec must be a JudgeSpec")
    if not isinstance(judge_spec.judge_id, str) or not judge_spec.judge_id:
        raise EvolveError("critic judge_id is missing")
    if not isinstance(judge_spec.judge_version, str) or not judge_spec.judge_version:
        raise EvolveError("critic judge_version is missing")
    if not isinstance(judge_spec.prompt_sha256, str) or not _is_sha256(judge_spec.prompt_sha256):
        raise EvolveError("critic prompt_sha256 is not a 64-hex hash")
    if not callable(judge_spec.judge):
        raise EvolveError("critic judge callable is missing")
    sealed_path = sealed_key_path(fit_evidence)
    if sealed_path is not None:
        raise EvolveError(f"critic input may not include sealed/held-out data: {sealed_path}")
    try:
        proposal_view = copy.deepcopy(proposal)
        fit_view = copy.deepcopy(fit_evidence)
    except Exception as error:  # noqa: BLE001 - fail closed on hostile objects
        raise EvolveError("critic input is not deep-copyable") from error
    try:
        proposal_sha = canonical_sha256(proposal_view)
        fit_sha = canonical_sha256(fit_view)
        input_sha = canonical_sha256({"proposal": proposal_view, "fit_evidence": fit_view})
    except (TypeError, ValueError) as error:
        raise EvolveError("critic input is not JSON-serializable") from error
    structural = _structural_reject(proposal_view)
    judge_called = False
    if structural is not None:
        verdict = CriticVerdict(ok=False, reason=structural, stage="structure")
        output_payload: Any = verdict.as_dict()
        raw_output = copy.deepcopy(output_payload)
        output_sha = canonical_sha256(raw_output)
    else:
        raw = judge_spec.judge(copy.deepcopy(proposal_view), copy.deepcopy(fit_view))
        judge_called = True
        try:
            raw_copy = copy.deepcopy(raw)
            raw_output = copy.deepcopy(raw_copy)
            output_sha = canonical_sha256(raw_copy)
        except (TypeError, ValueError) as error:
            raise EvolveError("critic judge output is not JSON-serializable") from error
        ok, reason = _validate_judge_output(raw_copy)
        verdict = CriticVerdict(ok=ok, reason=reason, stage="judge")
    proposal_id = (
        proposal_view.get("proposal_id") if isinstance(proposal_view, dict) else None
    )
    if not isinstance(proposal_id, str):
        proposal_id = None
    body: dict[str, Any] = {
        "schema_version": 1,
        "proposal_id": proposal_id,
        "proposal_sha256": proposal_sha,
        "judge_id": judge_spec.judge_id,
        "judge_version": judge_spec.judge_version,
        "prompt_sha256": judge_spec.prompt_sha256,
        "mode": "demo" if judge_spec.demo_only else "production",
        "fit_evidence_sha256": fit_sha,
        "input_sha256": input_sha,
        "output_sha256": output_sha,
        "judge_called": judge_called,
        "verdict": verdict.as_dict(),
        "visible_inputs": ["proposal", "fit_evidence"],
        "sealed_visible": False,
        "hidden_truth_included": False,
        "authority": "critic_advisory_not_verifier",
    }
    # Canonical CriticRecordV1 body hash (includes hidden_truth_included;
    # excludes record_id/output). No local record-id hashing.
    record_id = canonical_ledger.critic_record_body_sha256(body)
    record = CriticRecord(
        schema_version=1,
        record_id=record_id,
        proposal_id=proposal_id,
        proposal_sha256=proposal_sha,
        judge_id=judge_spec.judge_id,
        judge_version=judge_spec.judge_version,
        prompt_sha256=judge_spec.prompt_sha256,
        mode="demo" if judge_spec.demo_only else "production",
        fit_evidence_sha256=fit_sha,
        input_sha256=input_sha,
        output_sha256=output_sha,
        judge_called=judge_called,
        verdict=verdict.as_dict(),
        visible_inputs=["proposal", "fit_evidence"],
        sealed_visible=False,
        hidden_truth_included=False,
        authority="critic_advisory_not_verifier",
        output=raw_output,
    )
    # Validate the produced record with the approved canonical CriticRecordV1
    # contract. Demo records are validated structurally (no forced
    # require_approved); production approved verdicts require approved semantics.
    try:
        canonical_ledger.validate_critic_record(
            record.as_dict(),
            require_approved=(not judge_spec.demo_only and verdict.ok),
        )
    except canonical_ledger.CanonicalContractError as exc:
        raise EvolveError(
            f"critic record failed canonical validation: {exc.code}: {exc.detail}"
        ) from exc
    return verdict, record


def _is_sha256(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)
