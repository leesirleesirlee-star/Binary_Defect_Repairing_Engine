"""Proposal merge (#141): failure-signature experience graph.

Pure, opt-in consolidation of near-duplicate hypotheses into skills.
Nothing here writes a ledger: the gate module remains the only ledger
writer, and this module performs no filesystem access at all.

- :func:`failure_signature` derives the deterministic failure signature of
  one hypothesis: "<defect_class>::<sorted word set>" where the word set
  is the stopword-free, case-folded token set of the precondition. True
  near-duplicates ("read length can exceed the destination capacity" vs
  "Read length can exceed destination capacity!") share one signature;
  genuinely different preconditions (or defect classes) do not.
- :func:`merge_hypotheses` clusters hypotheses by failure signature. Each
  cluster becomes one consolidated skill carrying "support" (how many
  hypotheses agree), "evidence" (the union of their cited failing
  cases), "source_ids", the canonical precondition/behavior_change and
  any distinct behavior_change variants. The consolidated skill id is
  content-derived ("consolidated-<class>-<signature digest>"), so the
  same cluster maps to the same id regardless of input order.
- Archiving replaces the flat append-only list: a skill whose evidence
  cases have *all* been repaired is archived with
  status="archived" and archived_reason="all-evidence-cases-repaired".
  A skill with empty evidence or unrepaired cases stays active.
- The returned "stats" block reports the injection compression: before
  the merge every input hypothesis would become one injected attention
  point, after the merge only the active consolidated skills are injected.

Deterministic: the same input (hypotheses + repaired cases) always
produces byte-identical output.

Gate wiring note for the Lead (this round is deliberately unwired): pass
the proposals' hypotheses plus the later sweep's repaired-case map through
merge_hypotheses() and use the returned active skills as the injection
list (the injection path already filters on status == "active"); any
ledger rewrite stays inside the gate module. A malformed hypothesis or a
duplicate id with a different signature raises EvolveError (fail closed).
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from pipeline.evolve import ledger_contract as canonical_ledger
from pipeline.evolve.gate import EvolveError

SCHEMA_VERSION = 1

ARCHIVED_REASON = "all-evidence-cases-repaired"

# Stopwords dropped from the signature word set so wording noise ("the",
# "can", "a", ...) does not split one failure mode into many signatures.
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "been", "by", "can",
        "could", "for", "from", "has", "have", "if", "in", "into", "is",
        "it", "its", "may", "might", "must", "of", "on", "or", "shall",
        "should", "that", "the", "this", "to", "was", "were", "will",
        "with", "would", "about", "above", "after", "again", "below",
        "between", "during", "out", "over", "under", "when", "where",
        "while",
    }
)


def _signature_tokens(precondition: str) -> list[str]:
    """Case-folded, stopword-free, sorted-unique word list of a precondition."""
    tokens = re.findall(r"[a-z0-9]+", precondition.lower())
    kept = sorted({token for token in tokens if token not in _STOPWORDS})
    if kept:
        return kept
    # Degenerate all-stopword/punctuation precondition: fall back to the
    # normalized raw text so distinct strings still get distinct signatures.
    normalized = re.sub(r"[^a-z0-9]+", "", precondition.lower())
    return [normalized or "empty"]


def _signature_for(defect_class: str, precondition: str) -> str:
    return defect_class.strip().lower() + "::" + "+".join(_signature_tokens(precondition))


def _scope_validation_error(
    binary_sha: Any, contract_sha: Any, defect_class: Any, *, label: str
) -> str | None:
    """Validate one hypothesis scope through canonical GateScopeV1; message or None."""
    try:
        canonical_ledger.validate_gate_scope(
            {
                "binary_sha256": binary_sha,
                "contract_sha256": contract_sha,
                "defect_class": defect_class,
            }
        )
    except canonical_ledger.CanonicalContractError:
        if not (isinstance(binary_sha, str) and len(binary_sha) == 64):
            return f"{label} has an invalid binary_sha256"
        if not (isinstance(contract_sha, str) and len(contract_sha) == 64):
            return f"{label} has an invalid contract_sha256"
        return f"{label} has an invalid scope"
    return None


def _validate_hypothesis(row: Any) -> dict[str, Any]:
    """Validate one hypothesis row and normalize its evidence (fail closed)."""
    if not isinstance(row, dict):
        raise EvolveError("hypothesis is not an object")
    hypothesis_id = row.get("id")
    if not isinstance(hypothesis_id, str) or not hypothesis_id:
        raise EvolveError("hypothesis has no id")
    defect_class = row.get("defect_class")
    if not isinstance(defect_class, str) or not defect_class:
        raise EvolveError(f"hypothesis {hypothesis_id!r} has no defect_class")
    precondition = row.get("precondition")
    if not isinstance(precondition, str) or not precondition.strip():
        raise EvolveError(f"hypothesis {hypothesis_id!r} has no precondition")
    behavior_change = row.get("behavior_change")
    if not isinstance(behavior_change, str) or not behavior_change:
        raise EvolveError(f"hypothesis {hypothesis_id!r} has no behavior_change")
    evidence = row.get("evidence") or []
    if not isinstance(evidence, list) or not all(
        isinstance(item, str) and item for item in evidence
    ):
        raise EvolveError(f"hypothesis {hypothesis_id!r} has invalid evidence")
    binary_sha = row.get("binary_sha256")
    contract_sha = row.get("contract_sha256")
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
    normalized: dict[str, Any] = {
        "id": hypothesis_id,
        "defect_class": defect_class,
        "precondition": precondition,
        "behavior_change": behavior_change,
        "evidence": sorted(set(evidence)),
    }
    if binary_sha is not None:
        normalized["binary_sha256"] = binary_sha
        normalized["contract_sha256"] = contract_sha
    return normalized


def _require_scope(row: dict[str, Any]) -> dict[str, str]:
    """Require recorded binary/contract scope on a hypothesis before merge."""
    hypothesis_id = row["id"]
    binary_sha = row.get("binary_sha256")
    contract_sha = row.get("contract_sha256")
    if binary_sha is None or contract_sha is None:
        raise EvolveError(
            f"hypothesis {hypothesis_id!r} has no recorded binary_sha256/contract_sha256 scope"
        )
    issue = _scope_validation_error(
        binary_sha,
        contract_sha,
        row.get("defect_class"),
        label=f"hypothesis {hypothesis_id!r}",
    )
    if issue is not None:
        raise EvolveError(issue)
    return {"binary_sha256": binary_sha, "contract_sha256": contract_sha}


def failure_signature(hypothesis: dict[str, Any]) -> str:
    """Return the deterministic failure signature of one hypothesis.

    The signature is "<lowercased defect_class>::<sorted stopword-free
    precondition word set>". Hypotheses that share a signature describe
    the same failure mode and merge into one consolidated skill.
    """
    row = _validate_hypothesis(hypothesis)
    return _signature_for(row["defect_class"], row["precondition"])


def _consolidated_id(defect_class: str, signature: str) -> str:
    safe_class = re.sub(r"[^A-Za-z0-9._-]", "-", defect_class)
    digest = hashlib.sha256(signature.encode("utf-8")).hexdigest()[:12]
    return f"consolidated-{safe_class}-{digest}"


def _normalize_repaired_cases(
    repaired_cases: dict[str, bool] | list[str] | set[str] | None,
) -> set[str]:
    """Normalize the repaired-case input into a set of repaired case ids."""
    if repaired_cases is None:
        return set()
    if isinstance(repaired_cases, dict):
        if not all(isinstance(key, str) and key for key in repaired_cases):
            raise EvolveError("repaired_cases keys must be non-empty strings")
        if not all(isinstance(value, bool) for value in repaired_cases.values()):
            raise EvolveError("repaired_cases values must be booleans")
        return {key for key, value in repaired_cases.items() if value}
    if isinstance(repaired_cases, (list, set)):
        if not all(isinstance(case_id, str) and case_id for case_id in repaired_cases):
            raise EvolveError("repaired_cases must be a list/set of non-empty case ids")
        return set(repaired_cases)
    raise EvolveError("repaired_cases must be a dict, list, set, or None")


def merge_hypotheses(
    hypotheses: list[Any],
    *,
    repaired_cases: dict[str, bool] | list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Cluster hypotheses by failure signature into consolidated skills.

    Same signature -> one skill (support count + evidence union). A skill
    whose evidence cases have all been repaired is archived with
    status="archived" and archived_reason=ARCHIVED_REASON; other skills
    stay active. The result is a plain document with a "stats" block
    reporting the injected-attention-point compression; it never mutates
    any ledger.
    """
    if not isinstance(hypotheses, list):
        raise EvolveError("hypotheses is not a list")
    repaired = _normalize_repaired_cases(repaired_cases)
    clusters: dict[str, list[dict[str, Any]]] = {}
    seen_ids: dict[str, str] = {}
    for raw in hypotheses:
        row = _validate_hypothesis(raw)
        _require_scope(row)
        signature = _signature_for(row["defect_class"], row["precondition"])
        previous = seen_ids.get(row["id"])
        if previous is not None and previous != signature:
            raise EvolveError(
                f"duplicate hypothesis id {row['id']!r} with different failure signatures"
            )
        seen_ids[row["id"]] = signature
        clusters.setdefault(signature, []).append(row)

    skills: list[dict[str, Any]] = []
    for signature in sorted(clusters):
        members = clusters[signature]
        scopes = {
            (member["binary_sha256"], member["contract_sha256"]) for member in members
        }
        if len(scopes) != 1:
            raise EvolveError(
                "conflicting binary_sha256/contract_sha256 scope for failure "
                f"signature {signature!r}"
            )
        binary_sha, contract_sha = next(iter(scopes))
        canonical = min(
            members,
            key=lambda member: (
                member["id"],
                member["precondition"],
                member["behavior_change"],
            ),
        )
        evidence = sorted({case_id for member in members for case_id in member["evidence"]})
        skill: dict[str, Any] = {
            "id": _consolidated_id(canonical["defect_class"], signature),
            "defect_class": canonical["defect_class"],
            "failure_signature": signature,
            "signature_sha256": hashlib.sha256(signature.encode("utf-8")).hexdigest(),
            "precondition": canonical["precondition"],
            "behavior_change": canonical["behavior_change"],
            "behavior_change_variants": sorted(
                {member["behavior_change"] for member in members}
            ),
            "support": len(members),
            "evidence": evidence,
            "source_ids": sorted({member["id"] for member in members}),
            "binary_sha256": binary_sha,
            "contract_sha256": contract_sha,
            "status": "active",
        }
        if evidence and all(case_id in repaired for case_id in evidence):
            skill["status"] = "archived"
            skill["archived_reason"] = ARCHIVED_REASON
        skills.append(skill)

    active = sum(1 for skill in skills if skill["status"] == "active")
    archived = len(skills) - active
    before = len(seen_ids)
    return {
        "schema_version": SCHEMA_VERSION,
        "skills": skills,
        "stats": {
            "input_hypotheses": before,
            "consolidated_skills": len(skills),
            "active_skills": active,
            "archived_skills": archived,
            "injection_points_before": before,
            "injection_points_after": active,
            "compression_ratio": (
                round(1 - (active / before), 6) if before else 0.0
            ),
        },
    }
