#!/usr/bin/env python3

"""SE-01B single live gate/ledger bridge + critic-record contract.

CriticSourceBindingV1 policy: the gate-bound critic envelope generated from a
validated critic record carries source_proposal_id/source_proposal_sha256,
source_critic_record_id (source critic record body hash), source_critic_record_sha256
(source critic record envelope hash), source_fit_evidence_sha256,
source_output_sha256, source_judge_id/version, source_prompt_sha256, nested
source_critic_record, and critic_source_binding; hash domains are separated as
critic_record_body_sha256, critic_record_envelope_sha256, gate_proposal_sha256,
and gate_history_entry_sha256. Source binding is generated from the validated
critic record return, never from caller-supplied user mappings (user source_*
fields are rejected). F4 policy input: #497 keeps multi-target accepted ledgers
valid (per-skill scope preserved where the installed gate preserves it); #490
single-target snapshot behavior (Option A/B) remains an M1 decision and is not
implemented or changed here.

This bridge accepts plain-JSON SE-03 loop/merge results plus the proposal,
fit-evidence and critic records. It does NOT import unmerged SE-03 modules
(pipeline.evolve.evolution_loop / #484); the JSON contract below is explicit.

Live contract when the bridge is used:
  - The SE-03 loop must defer the gate and return the SE-03B pre-gate result:
    status=pre_gate_ready, stages exactly [propose, critic, merge],
    gate_deferred=true, gate_called=false, ledger_written=false,
    merge_called=true, accepted=false, rejected=false, no gate/gate_result,
    a required non-empty merged object (key presence, never a falsy fallback),
    merge_record matching merged, base_ledger_revision equal to the current
    ledger revision (and optional base_ledger_sha256 matching the ledger),
    plus applicable provenance. Stale/mismatched revisions, merge_record or
    loop_guard fields are rejected before any write. An explicit merge_result
    must equal the loop result's merged object; missing/null/empty merged is
    rejected even when an explicit merge_result is supplied.
  - The bridge itself validates the critic record, proposal/merge provenance,
    and all hardened gate inputs/verifier evidence/denominators, then calls
    the single orchestrator exactly once. Gate.apply_gate writes the ledger
    exactly once; the bridge never calls apply_gate/orchestrate twice.
  - A loop/merge result that already applied or conflicted with gate output is
    rejected (duplicate gate application / conflicting loop gate result).
    A proposal already recorded by the gate in the input ledger is rejected as
    a duplicate gate application. Retired skill reactivation is rejected.
  - Critic verdict must be approved (ok=true, judge_called=true, production
    non-permissive judge, advisory authority only, sealed_visible=false).
    Unapproved/rejected critic records, retired/rejected merged skills, or
    empty active merged sets are rejected before the gate; no ledger write
    occurs on these hard rejects.
  - Gate rejection is a valid bridge outcome: the gate/orchestrator writes a
    rejected ledger revision (reasons/payload/revision preserved) and retires
    regressed active skills per gate semantics; existing history is preserved.

Critic record JSON (SE-03 CriticRecord.as_dict() shape, plain JSON):
  schema_version=1, record_id, proposal_id, proposal_sha256, judge_id,
  judge_version, prompt_sha256, mode, fit_evidence_sha256, input_sha256,
  output_sha256, judge_called, verdict {ok, reason, stage}, visible_inputs
  [proposal, fit_evidence], sealed_visible=false,
  authority="critic_advisory_not_verifier".
  record_id = sha256(canonical JSON of the original record body without
  record_id and without optional raw-output envelope fields).
  proposal/fit/input hashes are recomputed from the supplied JSON; raw critic
  output is REQUIRED for live approval: critic_records[i].output (or alias
  raw_verdict, or explicit/top-level critic_output) must be the raw judge
  output object whose canonical SHA-256 equals output_sha256. Opaque
  output_sha256, missing raw output, or critic_output_verified=false is
  rejected before the gate. Raw judge output must also be semantically a
  judge approval: object with ok=true and the same non-empty reason as the
  approved record verdict; optional stage must be judge (SE-03B raw judge
  output has ok/reason and gets stage=judge from the record), optional
  authority must be the advisory critic authority, rejection markers are
  rejected, and forbidden/sealed keys and text are scanned. The verified
  raw-output hash and full record hash are bound into the bridge manifest.

Loop/merge result JSON:
  - A loop pre-gate result may carry: schema_version, status=pre_gate_ready,
    proposal, fit_evidence, critic_records (or critic_record), merged
    {skills, stats}, merge_record, base_ledger_revision, participation,
    stages ["propose","critic","merge"], gate_deferred=true, gate_called=false,
    ledger_written=false, merge_called=true, accepted=false, rejected=false,
    proposal_sha256, proposal_id, fit_evidence_sha256, judge, provenance/
    gate_proposal. Any gate output / gate-ledger revision / accepted=true or
    stale/mismatched guard/merge_record/provenance is rejected.
  - Or a raw merge result ({skills, stats}) may be passed with explicit
    proposal, fit-evidence and critic-record inputs.
  - Merged skills must carry source_ids/evidence union/signature_sha256
    provenance matching the original proposal hypotheses; every merged skill
    (active and archived) must also carry contract_sha256/binary_sha256 scope
    (64-hex; required by #484 gate fail-closed). Scope is bound to recorded
    fit-evidence failure scopes: every cited evidence case must exist in
    fit_evidence.failures with recorded scope and matching defect_class; a
    hypothesis may cite only one scope; declared proposal-hypothesis scope is
    optional but must match the recorded fit scope when present; each merged
    skill's scope must match all of its source hypotheses' recorded scope. The
    derived hypothesis_scope/skill_scope/active_skill_scope maps are validated
    if supplied in provenance. Active skills are passed to the gate as a
    deterministic merged proposal with scope preserved; archived skills are
    excluded from gate hypotheses (all-archived is rejected). Retired/rejected
    statuses are rejected.

Bridge manifest: the orchestrator emits deterministic gate-result.json,
ledger.json and gate-manifest.json; gate-manifest.json carries a bridge block
with the critic record hash/record, loop guard, participation and merge
provenance. Participation is passed to gate.apply_gate and recorded in the
ledger history entry. No timestamps or absolute paths are emitted.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.evolve.gate import EvolveError  # noqa: E402
from scripts.evolve_gate_orchestrator import (  # noqa: E402
    add_gate_arguments,
    build_critic_source_binding,
    gate_options_from_args,
    load_json_document,
    orchestrate_gate,
)

SCHEMA_VERSION = 1
BRIDGE_KIND = "evolve-gate-bridge"
BRIDGE_MODE = "bridge"
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HYPOTHESIS_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
FORBIDDEN_JUDGE_MARKERS = ("offline", "permissive", "demo")
ADVISORY_AUTHORITY = "critic_advisory_not_verifier"
USER_SOURCE_BINDING_KEYS = frozenset(
    {
        "source_proposal_id",
        "source_proposal_sha256",
        "source_critic_record_id",
        "source_critic_record_sha256",
        "source_fit_evidence_sha256",
        "source_output_sha256",
        "source_judge_id",
        "source_judge_version",
        "source_prompt_sha256",
        "critic_source_binding",
        "source_critic_record",
    }
)


def _reject_user_source_binding_mapping(value: Any, label: str) -> None:
    """CriticSourceBindingV1 is generated from validated record, never user mapping."""
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key in USER_SOURCE_BINDING_KEYS:
                _fail(f"user_source_binding_not_allowed:{label}.{key}")
            _reject_user_source_binding_mapping(child, f"{label}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_user_source_binding_mapping(child, f"{label}[{index}]")


CRITIC_REQUIRED_KEYS = frozenset(
    {
        "schema_version",
        "record_id",
        "proposal_id",
        "proposal_sha256",
        "judge_id",
        "judge_version",
        "prompt_sha256",
        "mode",
        "fit_evidence_sha256",
        "input_sha256",
        "output_sha256",
        "judge_called",
        "verdict",
        "visible_inputs",
        "sealed_visible",
        "authority",
    }
)
CRITIC_OPTIONAL_KEYS = frozenset({"output", "raw_verdict"})
CRITIC_ALLOWED_KEYS = CRITIC_REQUIRED_KEYS | CRITIC_OPTIONAL_KEYS
CRITIC_BODY_KEYS = CRITIC_REQUIRED_KEYS - {"record_id"}
SCOPE_FIELDS = ("contract_sha256", "binary_sha256")
LOOP_STAGES = ["propose", "critic", "merge"]
RAW_OUTPUT_FORBIDDEN_KEY_TOKENS = (
    "patch",
    "shell",
    "command",
    "oracle",
    "expected_candidate",
    "expected_original",
    "test_mutation",
    "import",
    "eval",
    "exec",
    "answer_key",
    "gold",
    "hidden",
    "holdout",
    "heldout",
    "sealed",
    "validation",
)
RAW_OUTPUT_FORBIDDEN_TEXT_PATTERNS = (
    re.compile("(?i)os[.]system"),
    re.compile("(?i)subprocess[.]"),
    re.compile("(?i)__import__"),
    re.compile("(?i)eval[ (]"),
    re.compile("(?i)exec[ (]"),
    re.compile("(?i)rm[ ]+-rf"),
    re.compile("(?i)/bin/(?:sh|bash)"),
    re.compile("(?i)(?:curl|wget)[ ]+https?://"),
    re.compile("(?i)import[ ]+[A-Za-z_][A-Za-z0-9_.]*"),
    re.compile("(?i)patch[_ ]?bytes"),
    re.compile("(?i)byte[_ ]?patch"),
    re.compile("(?i)shell[_ ]?command"),
    re.compile("(?i)verdict[ ]*[:=]"),
    re.compile("(?i)oracle[_ ]?override"),
    re.compile("(?i)hidden[_ ]?expected"),
    re.compile("(?i)test[_ ]?mutation"),
    re.compile("(?i)expected_candidate"),
)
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
LOOP_FORBIDDEN_TOP_KEYS = (
    "baseline",
    "candidate",
    "heldout",
    "held_out",
    "measurement",
    "reserve",
    "gate_kwargs",
    "sealed",
)
LOOP_ALLOWED_STAGES = frozenset({"propose", "critic", "merge"})
RETIRED_STATUSES = frozenset({"retired", "rejected", "unapproved", "inactive", "disabled"})
NONCLAIMS = (
    "SE-01B bridge only; not an M1 approval, merge, release or formal experiment",
    "no provider/network/guest/model call; deterministic JSON processing only",
    "no SUPPORTED/Release/Trust Root/Verified/P0-09/P0-10/Gate claim",
    "critic approval is advisory and never replaces gate/verifier acceptance",
)


def _fail(message: str) -> None:
    raise EvolveError(message)


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return hashlib.sha256(payload).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or not value.strip():
        _fail(f"{label}_invalid")
    return value


def _require_hex(value: Any, label: str, pattern: re.Pattern[str] = HEX64) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        _fail(f"{label}_invalid_sha256")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if type(value) is not bool:
        _fail(f"{label}_must_be_boolean")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        _fail(f"{label}_invalid")
    return value


def _sealed_key_path(value: Any, path: str = "fit_evidence") -> str | None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            if any(token in lowered for token in SEALED_KEY_TOKENS):
                return path + "." + key_text
            found = _sealed_key_path(child, path + "." + key_text)
            if found is not None:
                return found
    elif isinstance(value, list):
        for index, child in enumerate(value):
            found = _sealed_key_path(child, f"{path}[{index}]")
            if found is not None:
                return found
    return None


def _reject_sealed(value: Any, label: str) -> None:
    path = _sealed_key_path(value, label)
    if path is not None:
        _fail(f"sealed_data_not_allowed:{path}")


def _validate_fit_evidence(fit_evidence: Any) -> dict[str, Any]:
    if not isinstance(fit_evidence, dict):
        _fail("fit_evidence_required")
    _reject_sealed(fit_evidence, "fit_evidence")
    if "schema_version" in fit_evidence:
        if (
            type(fit_evidence.get("schema_version")) is not int
            or fit_evidence.get("schema_version") != SCHEMA_VERSION
        ):
            _fail("fit_evidence_schema_version_invalid")
    if "failures" in fit_evidence:
        failures = fit_evidence.get("failures")
        if not isinstance(failures, list):
            _fail("fit_evidence_failures_not_a_list")
        for index, row in enumerate(failures):
            if not isinstance(row, dict):
                _fail(f"fit_evidence_failure_not_an_object:{index}")
            present = [field for field in SCOPE_FIELDS if field in row]
            if present and len(present) != len(SCOPE_FIELDS):
                _fail(f"fit_evidence_failure_scope_incomplete:{index}")
            for field in present:
                _require_hex(row.get(field), f"fit_evidence_failure_{field}:{index}")
    return fit_evidence


def _validate_proposal(proposal: Any) -> dict[str, Any]:
    if not isinstance(proposal, dict):
        _fail("proposal_not_an_object")
    _reject_sealed(proposal, "proposal")
    if proposal.get("schema_version") != SCHEMA_VERSION:
        _fail("proposal_schema_version_invalid")
    proposal_id = _require_str(proposal.get("proposal_id"), "proposal_id")
    hypotheses = proposal.get("hypotheses")
    if not isinstance(hypotheses, list) or not hypotheses:
        _fail("proposal_hypotheses_invalid")
    seen: set[str] = set()
    for index, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            _fail(f"proposal_hypothesis_not_an_object:{index}")
        hypothesis_id = hypothesis.get("id")
        if not isinstance(hypothesis_id, str) or not HYPOTHESIS_ID.fullmatch(hypothesis_id):
            _fail(f"proposal_hypothesis_id_invalid:{index}")
        if hypothesis_id in seen:
            _fail(f"proposal_duplicate_hypothesis_id:{hypothesis_id}")
        seen.add(hypothesis_id)
        for field in ("defect_class", "precondition", "behavior_change"):
            _require_str(hypothesis.get(field), f"proposal_hypothesis_{field}:{hypothesis_id}")
        evidence = hypothesis.get("evidence")
        if (
            not isinstance(evidence, list)
            or not evidence
            or not all(isinstance(item, str) and item for item in evidence)
        ):
            _fail(f"proposal_hypothesis_evidence_invalid:{hypothesis_id}")
        present_scope = [field for field in SCOPE_FIELDS if field in hypothesis]
        if present_scope and len(present_scope) != len(SCOPE_FIELDS):
            _fail(f"proposal_hypothesis_scope_incomplete:{hypothesis_id}")
        for field in present_scope:
            _require_hex(hypothesis.get(field), f"proposal_hypothesis_{field}:{hypothesis_id}")
    if "routes" in proposal and not isinstance(proposal.get("routes"), list):
        _fail("proposal_routes_not_a_list")
    if not isinstance(proposal_id, str) or not proposal_id:
        _fail("proposal_id_invalid")
    return proposal


def _fit_failure_scope_map(fit_evidence: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Map recorded fit-evidence failures to defect class + recorded scope."""
    failures = fit_evidence.get("failures")
    if not isinstance(failures, list) or not failures:
        _fail("fit_evidence_scope_missing: fit evidence must contain failures with recorded scope")
    mapping: dict[str, dict[str, Any]] = {}
    for index, row in enumerate(failures):
        if not isinstance(row, dict):
            _fail(f"fit_evidence_failure_not_an_object:{index}")
        case_id = row.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            _fail(f"fit_evidence_failure_case_id_invalid:{index}")
        defect_class = row.get("defect_class")
        if not isinstance(defect_class, str) or not defect_class.strip():
            _fail(f"fit_evidence_failure_defect_class_invalid:{index}")
        if case_id in mapping:
            _fail(f"fit_evidence_duplicate_case_id:{case_id}")
        present = [field for field in SCOPE_FIELDS if field in row]
        scope: dict[str, str] | None = None
        if present:
            if len(present) != len(SCOPE_FIELDS):
                _fail(f"fit_evidence_failure_scope_incomplete:{index}")
            scope = {
                field: _require_hex(row.get(field), f"fit_evidence_failure_{field}:{index}")
                for field in SCOPE_FIELDS
            }
        mapping[case_id] = {"defect_class": defect_class, "scope": scope}
    return mapping


def _derive_scope_bindings(
    proposal: dict[str, Any], fit_evidence: dict[str, Any]
) -> dict[str, dict[str, str]]:
    """Bind every proposal hypothesis to its recorded fit-evidence scope."""
    fit_map = _fit_failure_scope_map(fit_evidence)
    bindings: dict[str, dict[str, str]] = {}
    for hypothesis in proposal["hypotheses"]:
        hypothesis_id = hypothesis["id"]
        cited: set[tuple[str, str]] = set()
        for case_id in hypothesis["evidence"]:
            row = fit_map.get(case_id)
            if row is None:
                _fail(f"fit_evidence_case_missing:{hypothesis_id}:{case_id}")
            if row["defect_class"] != hypothesis["defect_class"]:
                _fail(f"fit_evidence_defect_class_mismatch:{hypothesis_id}:{case_id}")
            scope = row["scope"]
            if scope is None:
                _fail(
                    f"fit_evidence_scope_missing:{hypothesis_id}:{case_id}: "
                    "cited fit case has no recorded binary_sha256/contract_sha256 scope"
                )
            cited.add((scope["contract_sha256"], scope["binary_sha256"]))
        if len(cited) != 1:
            _fail(f"proposal_hypothesis_scope_conflict:{hypothesis_id}")
        contract_sha, binary_sha = next(iter(cited))
        if "contract_sha256" in hypothesis and (
            hypothesis.get("contract_sha256"),
            hypothesis.get("binary_sha256"),
        ) != (contract_sha, binary_sha):
            _fail(
                f"proposal_hypothesis_scope_mismatch:{hypothesis_id}: "
                "declared scope differs from recorded fit evidence scope"
            )
        bindings[hypothesis_id] = {
            "contract_sha256": contract_sha,
            "binary_sha256": binary_sha,
        }
    return bindings


def _scan_raw_output_forbidden_keys(value: Any, path: str) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            lowered = key_text.lower()
            for token in RAW_OUTPUT_FORBIDDEN_KEY_TOKENS:
                if token in lowered:
                    _fail(f"critic_raw_output_forbidden_key:{path}.{key_text}")
            _scan_raw_output_forbidden_keys(child, path + "." + key_text)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_raw_output_forbidden_keys(child, f"{path}[{index}]")


def _scan_raw_output_forbidden_text(value: Any, path: str) -> None:
    if isinstance(value, str):
        for pattern in RAW_OUTPUT_FORBIDDEN_TEXT_PATTERNS:
            if pattern.search(value):
                _fail(f"critic_raw_output_forbidden_text:{path}:{pattern.pattern}")
    elif isinstance(value, dict):
        for key, child in value.items():
            _scan_raw_output_forbidden_text(child, path + "." + str(key))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _scan_raw_output_forbidden_text(child, f"{path}[{index}]")


def _validate_raw_output_semantics(
    raw: dict[str, Any], *, record: dict[str, Any], label: str
) -> None:
    """Validate raw judge output semantics against the approved record verdict."""
    _reject_sealed(raw, f"critic_raw_output:{label}")
    _scan_raw_output_forbidden_keys(raw, f"critic_raw_output:{label}")
    _scan_raw_output_forbidden_text(raw, f"critic_raw_output:{label}")
    raw_ok = raw.get("ok")
    if type(raw_ok) is not bool or raw_ok is not True:
        _fail(f"critic_raw_output_not_approved:{label}: raw judge output ok must be true")
    raw_reason = raw.get("reason")
    if not isinstance(raw_reason, str) or not raw_reason.strip():
        _fail(f"critic_raw_output_reason_invalid:{label}")
    verdict = record.get("verdict")
    if not isinstance(verdict, dict):
        _fail("critic_verdict_invalid")
    if raw_reason != verdict.get("reason"):
        _fail(
            f"critic_raw_output_verdict_mismatch:{label}: raw judge output reason "
            "differs from record verdict reason"
        )
    if "stage" in raw and raw.get("stage") != "judge":
        _fail(f"critic_raw_output_stage_invalid:{label}: raw judge output stage must be judge")
    if "authority" in raw and raw.get("authority") != ADVISORY_AUTHORITY:
        _fail(f"critic_raw_output_authority_invalid:{label}")
    if "accepted" in raw and raw.get("accepted") is not True:
        _fail(f"critic_raw_output_rejected_marker:{label}:accepted")
    if "rejected" in raw and raw.get("rejected") is not False:
        _fail(f"critic_raw_output_rejected_marker:{label}:rejected")
    rejection_values = {
        "reject",
        "rejected",
        "deny",
        "denied",
        "fail",
        "failed",
        "blocked",
        "unapproved",
        "structure",
    }
    for key in ("verdict", "decision", "status", "result"):
        value = raw.get(key)
        if isinstance(value, str) and value.strip().lower() in rejection_values:
            _fail(f"critic_raw_output_rejected_marker:{label}:{key}")


def _loop_merged_object(loop_result: dict[str, Any]) -> dict[str, Any]:
    """Require a non-empty loop_result.merged object via key presence."""
    if "merged" not in loop_result:
        _fail("loop_result_merged_missing: pre-gate loop result requires a non-empty merged object")
    merged = loop_result.get("merged")
    if not isinstance(merged, dict) or not merged:
        _fail("loop_result_merged_invalid: pre-gate loop result merged must be a non-empty object")
    for alias in ("merge_result", "merge"):
        if alias in loop_result:
            alias_value = loop_result.get(alias)
            if _canonical_hash(alias_value) != _canonical_hash(merged):
                _fail(f"loop_result_merged_alias_conflict:{alias}")
    return merged


def _validate_critic_record(
    record: Any,
    *,
    proposal: dict[str, Any],
    fit_evidence: dict[str, Any],
    loop_result: dict[str, Any] | None = None,
    critic_output: Any = None,
) -> dict[str, Any]:
    if not isinstance(record, dict):
        _fail("critic_record_missing_or_not_an_object")
    keys = set(record)
    missing = sorted(CRITIC_REQUIRED_KEYS - keys)
    if missing:
        _fail("critic_record_missing_fields:" + ",".join(missing))
    extra = sorted(keys - CRITIC_ALLOWED_KEYS)
    if extra:
        _fail("critic_record_unknown_fields:" + ",".join(extra))
    if record.get("schema_version") != SCHEMA_VERSION:
        _fail("critic_record_schema_version_invalid")
    record_id = _require_hex(record.get("record_id"), "critic_record_id")
    judge_id = _require_str(record.get("judge_id"), "critic_judge_id")
    judge_version = _require_str(record.get("judge_version"), "critic_judge_version")
    lowered_identity = (judge_id + " " + judge_version).lower()
    if any(marker in lowered_identity for marker in FORBIDDEN_JUDGE_MARKERS):
        _fail("critic_judge_forbidden_demo_or_permissive:" + judge_id)
    if record.get("mode") != "production":
        _fail(f"critic_mode_not_production:{record.get('mode')}")
    prompt_sha = _require_hex(record.get("prompt_sha256"), "critic_record_prompt_sha256")
    proposal_sha = _require_hex(record.get("proposal_sha256"), "critic_record_proposal_sha256")
    fit_sha = _require_hex(record.get("fit_evidence_sha256"), "critic_record_fit_evidence_sha256")
    input_sha = _require_hex(record.get("input_sha256"), "critic_record_input_sha256")
    output_sha = _require_hex(record.get("output_sha256"), "critic_record_output_sha256")
    judge_called = _require_bool(record.get("judge_called"), "critic_record_judge_called")
    sealed_visible = _require_bool(record.get("sealed_visible"), "critic_record_sealed_visible")
    if sealed_visible is not False:
        _fail("critic_sealed_visible_must_be_false")
    if record.get("authority") != ADVISORY_AUTHORITY:
        _fail(f"critic_authority_invalid:{record.get('authority')}")
    visible = record.get("visible_inputs")
    if visible != ["proposal", "fit_evidence"]:
        _fail("critic_visible_inputs_invalid")
    verdict = record.get("verdict")
    if not isinstance(verdict, dict) or set(verdict) != {"ok", "reason", "stage"}:
        _fail("critic_verdict_invalid")
    if type(verdict.get("ok")) is not bool:
        _fail("critic_verdict_ok_must_be_boolean")
    reason = verdict.get("reason")
    if not isinstance(reason, str) or not reason:
        _fail("critic_verdict_reason_invalid")
    stage = verdict.get("stage")
    if stage not in ("structure", "judge"):
        _fail("critic_verdict_stage_invalid")
    if verdict["ok"] is not True:
        _fail("critic_verdict_not_approved:" + reason)
    if judge_called is not True or stage != "judge":
        _fail(
            "critic_approval_inconsistent: approved record requires "
            "judge_called=true and stage=judge"
        )
    if record.get("proposal_id") != proposal.get("proposal_id"):
        _fail(
            "critic_record_proposal_id_mismatch:"
            + str(record.get("proposal_id"))
            + "!="
            + str(proposal.get("proposal_id"))
        )
    expected_proposal_sha = _canonical_hash(proposal)
    expected_fit_sha = _canonical_hash(fit_evidence)
    expected_input_sha = _canonical_hash({"proposal": proposal, "fit_evidence": fit_evidence})
    if proposal_sha != expected_proposal_sha:
        _fail("critic_record_proposal_sha256_mismatch")
    if fit_sha != expected_fit_sha:
        _fail("critic_record_fit_evidence_sha256_mismatch")
    if input_sha != expected_input_sha:
        _fail("critic_record_input_sha256_mismatch")
    # record_id remains the canonical hash of the original CriticRecord body;
    # optional raw output fields (output/raw_verdict) are an envelope and are
    # deliberately excluded from the record_id body.
    body = {key: record[key] for key in CRITIC_BODY_KEYS}
    if record_id != _canonical_hash(body):
        _fail("critic_record_hash_mismatch")
    raw_candidates: list[tuple[str, Any]] = []
    for field in ("output", "raw_verdict"):
        if field in record:
            raw_candidates.append(("critic_record_" + field, record[field]))
    if critic_output is not None:
        raw_candidates.append(("critic_output", critic_output))
    if not raw_candidates:
        _fail(
            "critic_raw_output_required: raw critic output required for output_sha256 verification"
        )
    raw_output_sha: str | None = None
    raw_checked: tuple[str, dict[str, Any]] | None = None
    for label, raw in raw_candidates:
        if not isinstance(raw, dict):
            _fail(f"critic_raw_output_invalid:{label}")
        raw_sha = _canonical_hash(raw)
        if raw_sha != output_sha:
            _fail(f"critic_output_sha256_mismatch:{label}")
        if raw_output_sha is not None and raw_output_sha != raw_sha:
            _fail("critic_output_conflict: raw critic outputs differ")
        raw_output_sha = raw_sha
        if raw_checked is None:
            raw_checked = (label, raw)
    assert raw_checked is not None
    _validate_raw_output_semantics(raw_checked[1], record=record, label=raw_checked[0])
    output_verified = raw_output_sha == output_sha
    if output_verified is not True:
        _fail("critic_output_sha256_mismatch")
    if loop_result is not None:
        if (
            "proposal_sha256" in loop_result
            and loop_result.get("proposal_sha256") != expected_proposal_sha
        ):
            _fail("loop_result_proposal_sha256_mismatch")
        if "proposal_id" in loop_result and loop_result.get("proposal_id") != proposal.get(
            "proposal_id"
        ):
            _fail("loop_result_proposal_id_mismatch")
        if (
            "fit_evidence_sha256" in loop_result
            and loop_result.get("fit_evidence_sha256") != expected_fit_sha
        ):
            _fail("loop_result_fit_evidence_sha256_mismatch")
        if "demo_only" in loop_result and loop_result.get("demo_only") is not False:
            _fail("loop_result_demo_only_not_allowed")
        judge_block = loop_result.get("judge")
        if judge_block is not None:
            if not isinstance(judge_block, dict):
                _fail("loop_result_judge_invalid")
            for field in ("judge_id", "judge_version", "prompt_sha256", "mode"):
                if field in judge_block and judge_block.get(field) != record.get(field):
                    _fail(f"loop_result_judge_mismatch:{field}")
    return {
        "record": record,
        "record_id": record_id,
        "record_sha256": _canonical_hash(record),
        "proposal_sha256": expected_proposal_sha,
        "fit_evidence_sha256": expected_fit_sha,
        "input_sha256": expected_input_sha,
        "output_sha256": output_sha,
        "raw_output_sha256": raw_output_sha,
        "raw_output": copy.deepcopy(raw_checked[1]),
        "output_verified": output_verified,
        "judge_id": judge_id,
        "judge_version": judge_version,
        "prompt_sha256": prompt_sha,
    }


def _validate_merge_result(
    merge_result: Any,
    *,
    proposal: dict[str, Any],
    proposal_sha256: str,
    scope_bindings: dict[str, dict[str, str]],
) -> dict[str, Any]:
    if not isinstance(merge_result, dict):
        _fail("merge_result_not_an_object")
    _reject_sealed(merge_result, "merge_result")
    if "schema_version" in merge_result:
        if (
            type(merge_result.get("schema_version")) is not int
            or merge_result.get("schema_version") != SCHEMA_VERSION
        ):
            _fail("merge_result_schema_version_invalid")
    skills = merge_result.get("skills")
    if not isinstance(skills, list) or not skills:
        _fail("merge_result_skills_invalid")
    hypothesis_map: dict[str, dict[str, Any]] = {}
    for hypothesis in proposal["hypotheses"]:
        evidence = sorted(set(hypothesis["evidence"]))
        hypothesis_map[hypothesis["id"]] = {
            "defect_class": hypothesis["defect_class"],
            "precondition": hypothesis["precondition"],
            "behavior_change": hypothesis["behavior_change"],
            "evidence": evidence,
        }
    seen_skill_ids: set[str] = set()
    covered_sources: set[str] = set()
    active: list[dict[str, Any]] = []
    archived: list[str] = []
    normalized_skills: list[dict[str, Any]] = []
    scope_map: dict[str, dict[str, str]] = {}
    for index, raw_skill in enumerate(skills):
        if not isinstance(raw_skill, dict):
            _fail(f"merged_skill_not_an_object:{index}")
        skill_id = _require_str(raw_skill.get("id"), f"merged_skill_id:{index}")
        if skill_id in seen_skill_ids:
            _fail(f"merged_duplicate_skill_id:{skill_id}")
        seen_skill_ids.add(skill_id)
        status = raw_skill.get("status")
        if not isinstance(status, str) or not status:
            _fail(f"merged_skill_status_missing:{skill_id}")
        if status in RETIRED_STATUSES:
            _fail(f"retired_or_unapproved_skill:{skill_id}:{status}")
        if status not in ("active", "archived"):
            _fail(f"merged_skill_status_invalid:{skill_id}:{status}")
        defect_class = _require_str(
            raw_skill.get("defect_class"), f"merged_skill_defect_class:{skill_id}"
        )
        precondition = _require_str(
            raw_skill.get("precondition"), f"merged_skill_precondition:{skill_id}"
        )
        behavior_change = _require_str(
            raw_skill.get("behavior_change"), f"merged_skill_behavior_change:{skill_id}"
        )
        source_ids = raw_skill.get("source_ids")
        if (
            not isinstance(source_ids, list)
            or not source_ids
            or not all(isinstance(item, str) and item for item in source_ids)
        ):
            _fail(f"merged_skill_source_ids_invalid:{skill_id}")
        if len(set(source_ids)) != len(source_ids):
            _fail(f"merged_skill_duplicate_source_ids:{skill_id}")
        unknown_sources = sorted(set(source_ids) - set(hypothesis_map))
        if unknown_sources:
            _fail(f"merged_skill_unknown_source_ids:{skill_id}:" + ",".join(unknown_sources))
        already_covered = sorted(set(source_ids) & covered_sources)
        if already_covered:
            _fail(f"merged_skill_source_ids_reused:{skill_id}:" + ",".join(already_covered))
        covered_sources.update(source_ids)
        evidence = raw_skill.get("evidence")
        if (
            not isinstance(evidence, list)
            or not evidence
            or not all(isinstance(item, str) and item for item in evidence)
        ):
            _fail(f"merged_skill_evidence_invalid:{skill_id}")
        if len(set(evidence)) != len(evidence):
            _fail(f"merged_skill_duplicate_evidence:{skill_id}")
        expected_evidence = sorted(
            {item for source in source_ids for item in hypothesis_map[source]["evidence"]}
        )
        if sorted(evidence) != expected_evidence:
            _fail(f"merged_skill_evidence_union_mismatch:{skill_id}")
        source_classes = {hypothesis_map[source]["defect_class"] for source in source_ids}
        if source_classes != {defect_class}:
            _fail(f"merged_skill_source_defect_class_mismatch:{skill_id}")
        source_preconditions = {hypothesis_map[source]["precondition"] for source in source_ids}
        source_behaviors = {hypothesis_map[source]["behavior_change"] for source in source_ids}
        if precondition not in source_preconditions:
            _fail(f"merged_skill_provenance_precondition_mismatch:{skill_id}")
        if behavior_change not in source_behaviors:
            _fail(f"merged_skill_provenance_behavior_change_mismatch:{skill_id}")
        if "behavior_change_variants" in raw_skill:
            variants = raw_skill.get("behavior_change_variants")
            if (
                not isinstance(variants, list)
                or not all(isinstance(item, str) and item for item in variants)
                or sorted(variants) != sorted(source_behaviors)
            ):
                _fail(f"merged_skill_behavior_variants_mismatch:{skill_id}")
        if "support" in raw_skill:
            support = raw_skill.get("support")
            if type(support) is not int or support != len(source_ids):
                _fail(f"merged_skill_support_mismatch:{skill_id}")
        signature = _require_str(
            raw_skill.get("failure_signature"), f"merged_skill_failure_signature:{skill_id}"
        )
        signature_sha = _require_hex(
            raw_skill.get("signature_sha256"), f"merged_skill_signature_sha256:{skill_id}"
        )
        if signature_sha != hashlib.sha256(signature.encode("utf-8")).hexdigest():
            _fail(f"merged_skill_signature_sha256_mismatch:{skill_id}")
        present_scope = [field for field in SCOPE_FIELDS if field in raw_skill]
        if present_scope and len(present_scope) != len(SCOPE_FIELDS):
            _fail(f"merged_skill_scope_incomplete:{skill_id}")
        if not present_scope:
            _fail(f"merged_skill_scope_missing:{skill_id}")
        declared_scope = {
            field: _require_hex(raw_skill.get(field), f"merged_skill_{field}:{skill_id}")
            for field in SCOPE_FIELDS
        }
        source_scopes = {
            (scope_bindings[source]["contract_sha256"], scope_bindings[source]["binary_sha256"])
            for source in source_ids
        }
        if len(source_scopes) != 1:
            _fail(f"merged_skill_scope_conflict:{skill_id}")
        expected_contract, expected_binary = next(iter(source_scopes))
        if (
            declared_scope["contract_sha256"],
            declared_scope["binary_sha256"],
        ) != (expected_contract, expected_binary):
            _fail(
                f"merged_skill_scope_mismatch:{skill_id}: merged skill scope differs "
                "from proposal/fit evidence scope"
            )
        scope_map[skill_id] = declared_scope
        normalized = copy.deepcopy(raw_skill)
        normalized["evidence"] = sorted(evidence)
        normalized["source_ids"] = sorted(source_ids)
        normalized_skills.append(normalized)
        if status == "active":
            active.append(normalized)
        else:
            archived.append(skill_id)
    missing_sources = sorted(set(hypothesis_map) - covered_sources)
    if missing_sources:
        _fail("merged_provenance_missing_source_ids:" + ",".join(missing_sources))
    stats = merge_result.get("stats")
    if stats is not None:
        if not isinstance(stats, dict):
            _fail("merged_stats_invalid")
        expected_stats = {
            "input_hypotheses": len(hypothesis_map),
            "consolidated_skills": len(skills),
            "active_skills": len(active),
            "archived_skills": len(archived),
            "injection_points_before": len(hypothesis_map),
            "injection_points_after": len(active),
        }
        for key, expected in expected_stats.items():
            if key in stats and stats[key] != expected:
                _fail(f"merged_stats_mismatch:{key}")
    if not active:
        _fail("no_active_merged_skills: all merged skills are archived or retired")
    gate_proposal = {
        "schema_version": SCHEMA_VERSION,
        "proposal_id": "merged-"
        + _canonical_hash({"proposal_sha256": proposal_sha256, "skills": active})[:16],
        "hypotheses": copy.deepcopy(active),
        "routes": copy.deepcopy(proposal.get("routes", []))
        if isinstance(proposal.get("routes"), list)
        else [],
    }
    signature_map = {
        str(skill["id"]): str(skill["signature_sha256"]) for skill in normalized_skills
    }
    provenance = {
        "proposal_sha256": proposal_sha256,
        "merged_sha256": _canonical_hash(merge_result),
        "gate_proposal_sha256": _canonical_hash(gate_proposal),
        "gate_proposal_id": gate_proposal["proposal_id"],
        "source_ids": sorted(covered_sources),
        "evidence_union": sorted(
            {item for skill in normalized_skills for item in skill["evidence"]}
        ),
        "active_skill_ids": sorted(str(skill["id"]) for skill in active),
        "archived_skill_ids": sorted(archived),
        "skill_signature_sha256": signature_map,
        "hypothesis_scope": {
            hypothesis_id: dict(scope) for hypothesis_id, scope in sorted(scope_bindings.items())
        },
        "skill_scope": scope_map,
        "active_skill_scope": {
            str(skill["id"]): dict(scope_map[str(skill["id"])]) for skill in active
        },
    }
    return {
        "merge_result": merge_result,
        "skills": normalized_skills,
        "active_skills": active,
        "archived_skill_ids": sorted(archived),
        "gate_proposal": gate_proposal,
        "provenance": provenance,
    }


def _validate_participation(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        _fail("participation_not_an_object")
    normalized: dict[str, Any] = {}
    for case_id in sorted(value):
        if not isinstance(case_id, str) or not case_id:
            _fail("participation_case_id_invalid")
        record = value[case_id]
        if not isinstance(record, dict):
            _fail(f"participation_record_invalid:{case_id}")
        skills = record.get("skills")
        if not isinstance(skills, list) or not all(
            isinstance(skill_id, str) and skill_id for skill_id in skills
        ):
            _fail(f"participation_skills_invalid:{case_id}")
        normalized[case_id] = {"skills": sorted(set(skills))}
    return normalized


def _validate_ledger_state(ledger: Any) -> dict[str, Any]:
    if ledger is None:
        return {
            "revision": 0,
            "history": [],
            "active_skills": [],
            "retired_skills": [],
            "ledger": None,
        }
    if not isinstance(ledger, dict) or "revision" not in ledger:
        _fail("ledger_invalid")
    revision = _require_int(ledger.get("revision"), "ledger_revision")
    history = ledger.get("history", [])
    if not isinstance(history, list):
        _fail("ledger_history_invalid")
    active = ledger.get("active_skills", [])
    retired = ledger.get("retired_skills", [])
    if not isinstance(active, list) or not isinstance(retired, list):
        _fail("ledger_skills_invalid")
    return {
        "revision": revision,
        "history": history,
        "active_skills": active,
        "retired_skills": retired,
        "ledger": ledger,
    }


def _validate_merge_record(
    merge_record: Any,
    *,
    merged: Any,
) -> dict[str, Any]:
    if merge_record is None:
        _fail("loop_result_merge_record_missing")
    if not isinstance(merge_record, dict):
        _fail("loop_result_merge_record_invalid")
    allowed = frozenset(
        {
            "called",
            "ok",
            "reason",
            "merged_sha256",
            "stats",
            "active_skill_ids",
            "archived_skill_ids",
        }
    )
    unknown = sorted(set(merge_record) - allowed)
    if unknown:
        _fail("merge_record_unknown_fields:" + ",".join(unknown))
    required = frozenset(
        {
            "called",
            "ok",
            "merged_sha256",
            "stats",
            "active_skill_ids",
            "archived_skill_ids",
        }
    )
    missing = sorted(required - set(merge_record))
    if missing:
        _fail("merge_record_missing_fields:" + ",".join(missing))
    if type(merge_record.get("called")) is not bool or merge_record.get("called") is not True:
        _fail("merge_record_not_called")
    if type(merge_record.get("ok")) is not bool or merge_record.get("ok") is not True:
        _fail("merge_record_not_ok")
    if "reason" in merge_record and merge_record.get("reason") is not None:
        _fail("merge_record_reason_not_allowed_for_ok")
    if not isinstance(merged, dict):
        _fail("merge_record_merged_missing")
    merged_sha = _require_hex(merge_record.get("merged_sha256"), "merge_record_merged_sha256")
    if merged_sha != _canonical_hash(merged):
        _fail("merge_record_merged_sha256_mismatch")
    merged_skills = merged.get("skills")
    if not isinstance(merged_skills, list) or not merged_skills:
        _fail("merge_record_merged_skills_invalid")
    active_ids: list[str] = []
    archived_ids: list[str] = []
    for index, skill in enumerate(merged_skills):
        if not isinstance(skill, dict):
            _fail(f"merge_record_merged_skill_invalid:{index}")
        skill_id = _require_str(skill.get("id"), f"merge_record_merged_skill_id:{index}")
        if skill.get("status") == "active":
            active_ids.append(skill_id)
        else:
            archived_ids.append(skill_id)
    active_ids.sort()
    archived_ids.sort()
    if merge_record.get("active_skill_ids") != active_ids:
        _fail("merge_record_active_skill_ids_mismatch")
    if merge_record.get("archived_skill_ids") != archived_ids:
        _fail("merge_record_archived_skill_ids_mismatch")
    stats = merge_record.get("stats")
    if not isinstance(stats, dict) or stats != merged.get("stats"):
        _fail("merge_record_stats_mismatch")
    return {
        "merge_record_sha256": _canonical_hash(merge_record),
        "merged_sha256": merged_sha,
        "active_skill_ids": active_ids,
        "archived_skill_ids": archived_ids,
    }


def _validate_loop_guard(
    loop_result: dict[str, Any],
    *,
    ledger_state: dict[str, Any],
    require_deferred_gate: bool,
    merged: Any = None,
) -> dict[str, Any]:
    if not isinstance(loop_result, dict):
        _fail("loop_result_not_an_object")
    for key in LOOP_FORBIDDEN_TOP_KEYS:
        if key in loop_result:
            _fail(f"loop_result_contains_gate_input_or_sealed_data:{key}")
    if "schema_version" not in loop_result:
        _fail("loop_result_schema_version_missing")
    if (
        type(loop_result.get("schema_version")) is not int
        or loop_result.get("schema_version") != SCHEMA_VERSION
    ):
        _fail("loop_result_schema_version_invalid")
    status = loop_result.get("status")
    if status in {
        "rejected",
        "critic_rejected",
        "merge_rejected",
        "conflict",
        "blocked",
    }:
        _fail("loop_result_rejected: proposal was not approved by the loop stage")
    if "status" not in loop_result:
        _fail("loop_result_status_missing")
    if not isinstance(status, str) or status != "pre_gate_ready":
        _fail("loop_result_status_invalid:" + str(status))
    if "rejected" not in loop_result:
        _fail("loop_result_rejected_flag_missing")
    rejected = loop_result.get("rejected")
    if type(rejected) is not bool:
        _fail("loop_result_rejected_flag_invalid")
    if rejected is not False:
        _fail("loop_result_rejected: proposal was not approved by the loop stage")
    gate_deferred = loop_result.get("gate_deferred")
    if "gate_deferred" not in loop_result:
        if require_deferred_gate:
            _fail("deferred_gate_flag_required: loop result must set gate_deferred=true")
        _fail("loop_result_gate_deferred_required: loop result must set gate_deferred=true")
    _require_bool(gate_deferred, "loop_result_gate_deferred")
    if gate_deferred is not True:
        _fail("conflicting_loop_gate_result: gate_deferred is false")
    for key in ("gate", "gate_result", "gate_payload"):
        if key in loop_result and loop_result.get(key) is not None:
            _fail("duplicate_gate_application: loop result already contains gate output")
    if "gate_called" not in loop_result:
        _fail("loop_result_gate_called_missing")
    gate_called = loop_result.get("gate_called")
    _require_bool(gate_called, "loop_result_gate_called")
    if gate_called is not False:
        _fail("duplicate_gate_application: loop result gate_called=true")
    if "ledger_changed" in loop_result:
        changed = _require_bool(loop_result.get("ledger_changed"), "loop_result_ledger_changed")
        if changed is not False:
            _fail("duplicate_gate_application: loop result already changed the ledger")
    if "ledger_written" not in loop_result:
        _fail("loop_result_ledger_written_missing")
    ledger_written = loop_result.get("ledger_written")
    _require_bool(ledger_written, "loop_result_ledger_written")
    if ledger_written is not False:
        _fail("duplicate_gate_application: loop result already wrote the ledger")
    if "merge_called" not in loop_result:
        _fail("loop_result_merge_called_missing")
    merge_called = loop_result.get("merge_called")
    _require_bool(merge_called, "loop_result_merge_called")
    if merge_called is not True:
        _fail("loop_result_merge_not_called")
    stages = loop_result.get("stages")
    if "stages" not in loop_result:
        _fail("loop_result_stages_missing")
    if not isinstance(stages, list) or not all(isinstance(item, str) for item in stages):
        _fail("loop_result_stages_invalid")
    if any(stage in ("gate", "ledger") for stage in stages):
        _fail("duplicate_gate_application: loop stages include gate/ledger")
    unknown_stages = sorted(set(stages) - LOOP_ALLOWED_STAGES)
    if unknown_stages:
        _fail("loop_result_stages_unknown:" + ",".join(unknown_stages))
    if stages != LOOP_STAGES:
        _fail("loop_result_stages_invalid: stages must be exactly " + str(LOOP_STAGES))
    decisions = loop_result.get("decisions")
    if decisions is not None:
        if not isinstance(decisions, list):
            _fail("loop_result_decisions_invalid")
        for decision in decisions:
            if not isinstance(decision, dict):
                _fail("loop_result_decision_invalid")
            stage = decision.get("stage")
            if stage in ("gate", "ledger"):
                _fail("duplicate_gate_application: loop decisions include gate/ledger")
            if decision.get("accepted") is False or stage == "conflict":
                _fail("loop_result_rejected: loop decision indicates rejection")
    if "accepted" not in loop_result:
        _fail("loop_result_accepted_missing")
    accepted = loop_result.get("accepted")
    _require_bool(accepted, "loop_result_accepted")
    if accepted is not False:
        _fail("conflicting_loop_gate_result: loop result accepted=true")
    if "revision" in loop_result:
        revision = _require_int(loop_result.get("revision"), "loop_result_revision")
        if revision != ledger_state["revision"]:
            _fail(
                "conflicting_loop_gate_result: loop revision "
                + str(revision)
                + " != ledger revision "
                + str(ledger_state["revision"])
            )
    if "ledger" in loop_result and loop_result.get("ledger") is not None:
        if ledger_state["ledger"] is None or _canonical_hash(
            loop_result.get("ledger")
        ) != _canonical_hash(ledger_state["ledger"]):
            _fail(
                "conflicting_loop_gate_result: loop result ledger differs from bridge input ledger"
            )
    if "base_ledger_revision" not in loop_result:
        _fail("loop_result_base_ledger_revision_missing")
    base_revision = _require_int(
        loop_result.get("base_ledger_revision"), "loop_result_base_ledger_revision"
    )
    if base_revision != ledger_state["revision"]:
        _fail(
            "stale_base_ledger_revision: loop base_ledger_revision "
            + str(base_revision)
            + " != current ledger revision "
            + str(ledger_state["revision"])
        )
    for field in ("base_ledger_sha256", "base_ledger_sha", "base_ledger_hash", "ledger_sha256"):
        if field not in loop_result:
            continue
        expected_sha = (
            _canonical_hash(ledger_state["ledger"]) if ledger_state["ledger"] is not None else None
        )
        if expected_sha is None:
            _fail(f"stale_base_ledger_sha256: {field} supplied without bridge input ledger")
        stated_sha = _require_hex(loop_result.get(field), f"loop_result_{field}")
        if stated_sha != expected_sha:
            _fail(f"stale_base_ledger_sha256: {field} differs from bridge input ledger")
    merge_summary = _validate_merge_record(loop_result.get("merge_record"), merged=merged)
    return {
        "loop_result_present": True,
        "status": status,
        "gate_deferred": gate_deferred,
        "gate_called": gate_called,
        "ledger_written": ledger_written,
        "merge_called": merge_called,
        "accepted": accepted,
        "rejected": rejected,
        "stages": list(stages),
        "base_ledger_revision": base_revision,
        "base_ledger_revision_checked": True,
        "merge_record_sha256": merge_summary["merge_record_sha256"],
        "merged_sha256": merge_summary["merged_sha256"],
        "require_deferred_gate": require_deferred_gate,
    }


def _select_critic_record(
    *,
    loop_result: dict[str, Any] | None,
    explicit_record: Any,
    proposal: dict[str, Any],
) -> Any:
    loop_records: list[Any] = []
    if loop_result is not None:
        records = loop_result.get("critic_records")
        if records is not None:
            if not isinstance(records, list):
                _fail("loop_result_critic_records_invalid")
            loop_records.extend(records)
        single = loop_result.get("critic_record")
        if single is not None:
            if not isinstance(single, dict):
                _fail("loop_result_critic_record_invalid")
            loop_records.append(single)
    unique: dict[str, Any] = {}
    for item in loop_records:
        if not isinstance(item, dict):
            _fail("loop_result_critic_record_invalid")
        unique[_canonical_hash(item)] = item
    if len(unique) > 1:
        matching = {
            key: value
            for key, value in unique.items()
            if value.get("proposal_sha256") == _canonical_hash(proposal)
            or value.get("proposal_id") == proposal.get("proposal_id")
        }
        if len(matching) != 1:
            _fail("critic_record_ambiguous: loop result contains multiple critic records")
        selected_loop = next(iter(matching.values()))
    elif len(unique) == 1:
        selected_loop = next(iter(unique.values()))
    else:
        selected_loop = None
    if explicit_record is not None:
        if selected_loop is not None and _canonical_hash(explicit_record) != _canonical_hash(
            selected_loop
        ):
            _fail("critic_record_conflict: explicit critic record differs from loop record")
        return explicit_record
    if selected_loop is None:
        _fail("critic_record_missing")
    return selected_loop


def _check_duplicate_and_skill_conflicts(
    *,
    ledger_state: dict[str, Any],
    gate_proposal: dict[str, Any],
    merge_info: dict[str, Any],
) -> None:
    gate_sha = _canonical_hash(gate_proposal)
    for entry in ledger_state["history"]:
        if isinstance(entry, dict) and entry.get("proposal_sha256") == gate_sha:
            _fail(
                "duplicate_gate_application: proposal already recorded in ledger "
                "history at revision " + str(entry.get("revision"))
            )
    active = ledger_state["active_skills"]
    retired = ledger_state["retired_skills"]
    existing_active_ids = {
        skill.get("id") for skill in active if isinstance(skill, dict) and skill.get("id")
    }
    existing_active_signatures = {
        skill.get("signature_sha256")
        for skill in active
        if isinstance(skill, dict) and skill.get("signature_sha256")
    }
    retired_ids = {
        skill.get("id") for skill in retired if isinstance(skill, dict) and skill.get("id")
    }
    retired_signatures = {
        skill.get("signature_sha256")
        for skill in retired
        if isinstance(skill, dict) and skill.get("signature_sha256")
    }
    for skill in merge_info["active_skills"]:
        skill_id = skill.get("id")
        signature = skill.get("signature_sha256")
        if skill_id in existing_active_ids or signature in existing_active_signatures:
            _fail(f"active_skill_conflict:{skill_id}")
        if skill_id in retired_ids or signature in retired_signatures:
            _fail(f"retired_skill_reactivation:{skill_id}")


def _preflight_output(
    out_dir: str | Path | None, ledger: dict[str, Any] | None
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Auto-load existing out-dir ledger; reject overwriting a different ledger."""
    if out_dir is None:
        return ledger, None
    output = Path(out_dir)
    existing_manifest: dict[str, Any] | None = None
    ledger_file = output / "ledger.json"
    manifest_file = output / "gate-manifest.json"
    if ledger_file.is_file():
        existing_ledger, _raw = load_json_document(ledger_file, "existing_output_ledger")
        if ledger is None:
            ledger = existing_ledger
        elif _canonical_hash(ledger) != _canonical_hash(existing_ledger):
            _fail("existing_output_ledger_conflict: out dir ledger differs from input ledger")
    if manifest_file.is_file():
        existing_manifest, _raw = load_json_document(manifest_file, "existing_output_manifest")
        if not isinstance(existing_manifest, dict):
            _fail("existing_output_manifest_invalid")
    return ledger, existing_manifest


def _validate_optional_provenance(
    container: dict[str, Any] | None,
    label: str,
    derived: dict[str, Any],
) -> None:
    if container is None:
        return
    known = frozenset(
        {
            "proposal_sha256",
            "fit_evidence_sha256",
            "merged_sha256",
            "gate_proposal_sha256",
            "gate_proposal_id",
            "source_ids",
            "evidence",
            "evidence_union",
            "signature_sha256",
            "skill_signature_sha256",
            "active_skill_ids",
            "archived_skill_ids",
            "hypothesis_scope",
            "skill_scope",
            "active_skill_scope",
        }
    )
    list_fields = ("source_ids", "active_skill_ids", "archived_skill_ids")
    hash_fields = (
        "proposal_sha256",
        "fit_evidence_sha256",
        "merged_sha256",
        "gate_proposal_sha256",
    )
    for key in ("provenance", "merge_provenance"):
        block = container.get(key)
        if block is None:
            continue
        if not isinstance(block, dict):
            _fail(f"provenance_invalid:{label}.{key}")
        unknown_fields = sorted(set(block) - known)
        if unknown_fields:
            _fail(f"provenance_unknown_fields:{label}.{key}:" + ",".join(unknown_fields))
        if not any(field in block for field in known):
            _fail(f"provenance_invalid:{label}.{key}")
        for field in hash_fields:
            if field in block and block.get(field) != derived.get(field):
                _fail(f"provenance_mismatch:{label}.{key}.{field}")
        if "gate_proposal_id" in block and block.get("gate_proposal_id") != derived.get(
            "gate_proposal_id"
        ):
            _fail(f"provenance_mismatch:{label}.{key}.gate_proposal_id")
        for field in list_fields:
            if field in block:
                value = block.get(field)
                if not isinstance(value, list) or sorted(value) != derived[field]:
                    _fail(f"provenance_mismatch:{label}.{key}.{field}")
        for evidence_key in ("evidence_union", "evidence"):
            if evidence_key not in block:
                continue
            evidence = block.get(evidence_key)
            if not isinstance(evidence, list) or sorted(evidence) != derived["evidence_union"]:
                _fail(f"provenance_mismatch:{label}.{key}.evidence")
        for sig_field in ("signature_sha256", "skill_signature_sha256"):
            if sig_field in block:
                signatures = block.get(sig_field)
                if (
                    not isinstance(signatures, dict)
                    or signatures != derived["skill_signature_sha256"]
                ):
                    _fail(f"provenance_mismatch:{label}.{key}.{sig_field}")
        for scope_field in ("hypothesis_scope", "skill_scope", "active_skill_scope"):
            if scope_field in block:
                scopes = block.get(scope_field)
                if not isinstance(scopes, dict) or scopes != derived.get(scope_field):
                    _fail(f"provenance_mismatch:{label}.{key}.{scope_field}")
    # Top-level provenance/signature fields on the container must also match.
    for sig_field in ("signature_sha256", "skill_signature_sha256"):
        if sig_field in container and isinstance(container.get(sig_field), dict):
            if container.get(sig_field) != derived["skill_signature_sha256"]:
                _fail(f"provenance_mismatch:{label}.{sig_field}")
    for field in hash_fields:
        if field in container and container.get(field) != derived.get(field):
            _fail(f"provenance_mismatch:{label}.{field}")
    if "gate_proposal_id" in container and container.get("gate_proposal_id") != derived.get(
        "gate_proposal_id"
    ):
        _fail(f"provenance_mismatch:{label}.gate_proposal_id")


def _validate_loop_gate_proposal(
    loop_result: dict[str, Any] | None, gate_proposal: dict[str, Any]
) -> None:
    if loop_result is None or "gate_proposal" not in loop_result:
        return
    supplied = loop_result.get("gate_proposal")
    if not isinstance(supplied, dict):
        _fail("loop_result_gate_proposal_invalid")
    if _canonical_hash(supplied) != _canonical_hash(gate_proposal):
        _fail(
            "conflicting_loop_gate_proposal: supplied gate_proposal differs from merge provenance"
        )


def bridge_gate(
    *,
    baseline: dict[str, Any],
    candidate: dict[str, Any],
    heldout: dict[str, Any],
    sweep: dict[str, Any],
    validation: dict[str, Any],
    sealed: dict[str, Any],
    verifier_evidence: dict[str, Any] | None = None,
    prereg: dict[str, Any] | None = None,
    loop_result: dict[str, Any] | None = None,
    merge_result: dict[str, Any] | None = None,
    proposal: dict[str, Any] | None = None,
    critic_record: dict[str, Any] | None = None,
    fit_evidence: dict[str, Any] | None = None,
    participation: dict[str, Any] | None = None,
    critic_output: Any = None,
    ledger: dict[str, Any] | None = None,
    ledger_id: str = "evolve-gate-bridge",
    gate_options: dict[str, Any] | None = None,
    out_dir: str | Path | None = None,
    raw_inputs: dict[str, bytes] | None = None,
    require_deferred_gate: bool = False,
) -> dict[str, Any]:
    """Validate critic/merge/loop records then run the single gate orchestrator once."""
    _reject_user_source_binding_mapping(loop_result, "loop_result")
    _reject_user_source_binding_mapping(merge_result, "merge_result")
    _reject_user_source_binding_mapping(critic_record, "critic_record")
    if loop_result is None and isinstance(merge_result, dict) and "skills" not in merge_result:
        if any(
            key in merge_result
            for key in ("merged", "critic_records", "critic_record", "gate_called", "stages")
        ):
            loop_result = merge_result
            merge_result = None
    if loop_result is None and merge_result is None:
        _fail("loop_result_or_merge_result_required")
    loop_merged: Any = None
    if loop_result is not None:
        loop_merged = _loop_merged_object(loop_result)
        if merge_result is not None and _canonical_hash(loop_merged) != _canonical_hash(
            merge_result
        ):
            _fail("merge_result_conflict: explicit merge result differs from loop result")
    ledger, existing_manifest = _preflight_output(out_dir, ledger)
    ledger_state = _validate_ledger_state(ledger)
    loop_guard: dict[str, Any] | None = None
    loop_proposal: Any = None
    loop_fit: Any = None
    loop_participation: Any = None
    loop_output: Any = None
    if loop_result is not None:
        loop_guard = _validate_loop_guard(
            loop_result,
            ledger_state=ledger_state,
            require_deferred_gate=require_deferred_gate,
            merged=loop_merged,
        )
        loop_proposal = loop_result.get("proposal")
        loop_fit = loop_result.get("fit_evidence")
        loop_participation = loop_result.get("participation")
        if "critic_output" in loop_result:
            loop_output = loop_result.get("critic_output")
        elif "judge_output" in loop_result:
            loop_output = loop_result.get("judge_output")
        elif "raw_verdict" in loop_result:
            loop_output = loop_result.get("raw_verdict")
    if merge_result is None:
        if not isinstance(loop_merged, dict):
            _fail("merge_result_required")
        merge_result = loop_merged
    if proposal is not None and loop_proposal is not None:
        if _canonical_hash(proposal) != _canonical_hash(loop_proposal):
            _fail("proposal_conflict: explicit proposal differs from loop result")
    if proposal is None:
        proposal = loop_proposal
    if proposal is None:
        _fail("proposal_required")
    proposal = _validate_proposal(proposal)
    if fit_evidence is not None and loop_fit is not None:
        if _canonical_hash(fit_evidence) != _canonical_hash(loop_fit):
            _fail("fit_evidence_conflict: explicit fit evidence differs from loop result")
    if fit_evidence is None:
        fit_evidence = loop_fit
    if fit_evidence is None:
        _fail("fit_evidence_required")
    fit_evidence = _validate_fit_evidence(fit_evidence)
    scope_bindings = _derive_scope_bindings(proposal, fit_evidence)
    if participation is not None and loop_participation is not None:
        if _canonical_hash(participation) != _canonical_hash(loop_participation):
            _fail("participation_conflict: explicit participation differs from loop result")
    if participation is None:
        participation = loop_participation
    participation = _validate_participation(participation)
    if critic_output is not None and loop_output is not None:
        if _canonical_hash(critic_output) != _canonical_hash(loop_output):
            _fail("critic_output_conflict: explicit output differs from loop result")
    if critic_output is None:
        critic_output = loop_output
    selected_record = _select_critic_record(
        loop_result=loop_result,
        explicit_record=critic_record,
        proposal=proposal,
    )
    critic = _validate_critic_record(
        selected_record,
        proposal=proposal,
        fit_evidence=fit_evidence,
        loop_result=loop_result,
        critic_output=critic_output,
    )
    merge_info = _validate_merge_result(
        merge_result,
        proposal=proposal,
        proposal_sha256=critic["proposal_sha256"],
        scope_bindings=scope_bindings,
    )
    _validate_loop_gate_proposal(loop_result, merge_info["gate_proposal"])
    provenance_check = dict(merge_info["provenance"])
    provenance_check["fit_evidence_sha256"] = critic["fit_evidence_sha256"]
    _validate_optional_provenance(merge_result, "merge_result", provenance_check)
    _validate_optional_provenance(loop_result, "loop_result", provenance_check)
    gate_proposal_sha = _canonical_hash(merge_info["gate_proposal"])
    if existing_manifest is not None:
        prior_bridge = (
            existing_manifest.get("bridge")
            if isinstance(existing_manifest.get("bridge"), dict)
            else {}
        )
        if (
            existing_manifest.get("proposal_sha256") == gate_proposal_sha
            or prior_bridge.get("critic_record_id") == critic["record_id"]
            or prior_bridge.get("critic_record_hash") == critic["record_id"]
        ):
            _fail(
                "duplicate_gate_application: output dir already contains a bridge gate "
                "manifest for this proposal/critic record"
            )
    _check_duplicate_and_skill_conflicts(
        ledger_state=ledger_state,
        gate_proposal=merge_info["gate_proposal"],
        merge_info=merge_info,
    )
    provenance = dict(merge_info["provenance"])
    provenance.update(
        {
            "critic_record_id": critic["record_id"],
            "critic_record_hash": critic["record_id"],
            "critic_record_sha256": critic["record_sha256"],
            "fit_evidence_sha256": critic["fit_evidence_sha256"],
            "input_sha256": critic["input_sha256"],
            "output_sha256": critic["output_sha256"],
            "loop_result_sha256": _canonical_hash(loop_result) if loop_result is not None else None,
            "merge_result_sha256": _canonical_hash(merge_result),
            "participation_sha256": _canonical_hash(participation)
            if participation is not None
            else None,
        }
    )
    input_digests: dict[str, Any] = {}
    for name, value in (
        ("proposal", proposal),
        ("fit_evidence", fit_evidence),
        ("critic_record", selected_record),
        ("merge_result", merge_result),
        ("loop_result", loop_result),
        ("participation", participation),
    ):
        if value is None:
            input_digests[name] = {"present": False, "sha256": None, "bytes": 0}
        elif raw_inputs is not None and name in raw_inputs:
            raw = raw_inputs[name]
            input_digests[name] = {"present": True, "sha256": _sha256_bytes(raw), "bytes": len(raw)}
        else:
            input_digests[name] = {
                "present": True,
                "sha256": _canonical_hash(value),
                "bytes": len(
                    json.dumps(
                        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                    ).encode("utf-8")
                ),
            }
    bridge_metadata = {
        "schema_version": SCHEMA_VERSION,
        "kind": BRIDGE_KIND,
        "mode": BRIDGE_MODE,
        "critic_record_id": critic["record_id"],
        "critic_record_hash": critic["record_id"],
        "critic_record_body_sha256": critic["record_id"],
        "critic_record_sha256": critic["record_sha256"],
        "critic_record": critic["record"],
        "critic_judge": {
            "judge_id": critic["judge_id"],
            "judge_version": critic["judge_version"],
            "prompt_sha256": critic["prompt_sha256"],
            "mode": "production",
        },
        "critic_output_verified": critic["output_verified"],
        "critic_raw_output_sha256": critic["raw_output_sha256"],
        "provenance": provenance,
        "participation": participation,
        "loop_guard": loop_guard,
        "inputs": {key: input_digests[key] for key in sorted(input_digests)},
        "nonclaims": list(NONCLAIMS),
    }
    critic_source_binding = build_critic_source_binding(
        critic["record"],
        gate_proposal_sha256=_canonical_hash(merge_info["gate_proposal"]),
        raw_output=critic["raw_output"],
    )
    result = orchestrate_gate(
        baseline=baseline,
        candidate=candidate,
        heldout=heldout,
        sweep=sweep,
        validation=validation,
        sealed=sealed,
        proposal=merge_info["gate_proposal"],
        verifier_evidence=verifier_evidence,
        prereg=prereg,
        ledger=ledger,
        ledger_id=ledger_id,
        gate_options=gate_options,
        out_dir=out_dir,
        raw_inputs=raw_inputs,
        participation=participation,
        manifest_extras=bridge_metadata,
        critic_record=critic["record"],
        critic_raw_output=critic["raw_output"],
        critic_source_binding=critic_source_binding,
    )
    return {
        **result,
        "bridge": bridge_metadata,
        "critic_record": critic["record"],
        "critic_record_id": critic["record_id"],
        "critic_record_sha256": critic["record_sha256"],
        "provenance": provenance,
        "participation": participation,
        "loop_guard": loop_guard,
        "gate_proposal": merge_info["gate_proposal"],
    }


def _load_optional(path_value: str | None, label: str, raw_inputs: dict[str, bytes]) -> Any:
    if not path_value:
        return None
    document, raw = load_json_document(path_value, label)
    raw_inputs[label] = raw
    return document


def run_bridge_from_args(args: argparse.Namespace) -> dict[str, Any]:
    """Load plain JSON files and run the bridge."""
    documents: dict[str, Any] = {}
    raw_inputs: dict[str, bytes] = {}
    for role in ("baseline", "candidate", "heldout", "sweep", "validation", "sealed"):
        document, raw = load_json_document(getattr(args, role), role)
        documents[role] = document
        raw_inputs[role] = raw
    proposal = _load_optional(getattr(args, "proposal", ""), "proposal", raw_inputs)
    loop_result = _load_optional(getattr(args, "loop_result", ""), "loop_result", raw_inputs)
    merge_result = _load_optional(getattr(args, "merge_result", ""), "merge_result", raw_inputs)
    critic_record = _load_optional(getattr(args, "critic_record", ""), "critic_record", raw_inputs)
    fit_evidence = _load_optional(getattr(args, "fit_evidence", ""), "fit_evidence", raw_inputs)
    critic_output = _load_optional(getattr(args, "critic_output", ""), "critic_output", raw_inputs)
    participation = _load_optional(getattr(args, "participation", ""), "participation", raw_inputs)
    verifier_evidence = _load_optional(
        getattr(args, "verifier_evidence", ""), "verifier_evidence", raw_inputs
    )
    prereg = _load_optional(getattr(args, "prereg", ""), "prereg", raw_inputs)
    ledger = None
    ledger_path = Path(getattr(args, "ledger", "var/evolve/ledger.json"))
    if ledger_path.is_file():
        ledger, _raw = load_json_document(ledger_path, "ledger")
    return bridge_gate(
        baseline=documents["baseline"],
        candidate=documents["candidate"],
        heldout=documents["heldout"],
        sweep=documents["sweep"],
        validation=documents["validation"],
        sealed=documents["sealed"],
        verifier_evidence=verifier_evidence,
        prereg=prereg,
        loop_result=loop_result,
        merge_result=merge_result,
        proposal=proposal,
        critic_record=critic_record,
        fit_evidence=fit_evidence,
        participation=participation,
        critic_output=critic_output,
        ledger=ledger,
        ledger_id=ledger_path.stem,
        gate_options=gate_options_from_args(args),
        out_dir=getattr(args, "out", "var/evolve"),
        raw_inputs=raw_inputs,
        require_deferred_gate=bool(getattr(args, "require_deferred_gate", False)),
    )


def add_bridge_arguments(parser: argparse.ArgumentParser) -> None:
    add_gate_arguments(parser, require_proposal=False)
    parser.add_argument("--loop-result", default="")
    parser.add_argument("--merge-result", default="")
    parser.add_argument("--critic-record", default="")
    parser.add_argument("--critic-output", default="")
    parser.add_argument("--fit-evidence", default="")
    parser.add_argument("--participation", default="")
    parser.add_argument(
        "--require-deferred-gate",
        action="store_true",
        help="require loop result to explicitly declare gate_deferred=true",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_bridge_arguments(parser)
    args = parser.parse_args(argv)
    try:
        result = run_bridge_from_args(args)
        print(json.dumps(result["gate"], indent=2, sort_keys=True))
        return 0
    except (OSError, EvolveError) as exc:
        print(json.dumps({"status": "error", "reason": str(exc)}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
