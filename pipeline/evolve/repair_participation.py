"""SE-05E RepairJobV1 evolve-participation interface + real persistence (module:evolve).

Closure work: this module defines the RepairJobV1 <-> SE-03/SE-04/SE-05 evolve
participation interface and persists real participation records into the
canonical Experience Memory authority (#487) through its public API. It is
stdlib + pipeline.evolve only (no jobs/scripts/infra imports, no cross-module
imports), no provider/verifier/guest/execution calls, no job runs, and makes no
P0-10/trust-root/acceptance claim.

Interface (all inputs are plain JSON-shaped mappings; RepairJobV1 is validated
locally without importing pipeline.jobs):

persist_repair_participation(*, job, gated_prompt, verifier, plan_application,
store, verification_proof_bytes=None, ledger_sha256=None,
revoked_proof_sha256s=(), now=None, index_path=None) -> dict

1. job - RepairJobV1-shaped descriptor. Required local validation:
   schema_version == "RepairJobV1"; job_id matching ^tsk_[a-f0-9]{16}$;
   binary.sha256 (64-hex); provenance.request_fingerprint,
   provenance.binary_sha256, provenance.contract_sha256 (64-hex) with binary
   binding equal to binary.sha256. No hidden-truth keys are admitted.
2. gated_prompt - the SE-05/SE-05B assembled prompt provenance as plain JSON:
   prompt_sha256 (64-hex) plus evolve_injection_provenance (from #490/#491)
   and/or memory_hints_provenance (SE-04/#495/#502 hint block).
   * evolve_injection_provenance: required bindings when present:
     repair_job_id == job.job_id; prompt_sha256 == prompt_sha256;
     gate_revision int; ledger_revision int; snapshot_sha256 (gate snapshot);
     injection_applied bool; skill_ids/injected_skill_ids list; optional
     fingerprint with binary_sha256/contract_sha256 that must match the job;
     optional ledger_sha256/gate_ledger_sha256. Skills listed while
     injection_applied is false are treated as unused (never entered prompt).
   * memory_hints_provenance: snapshot_sha256 (canonical memory snapshot),
     optional skill_library_sha256, optional ledger_sha256/ledger_revision,
     prompt_hint_ids (hints that entered the prompt), optional
     retrieved_hint_ids/unused_hint_ids, optional prompt_block_sha256 (and
     prompt_block whose hash must match), optional hint_kinds (hint id ->
     episode|skill; default episode). Skill targets require a memory
     snapshot/library binding.
3. verifier - independent verifier verdict/proof binding: job_id,
   request_fingerprint, prompt_sha256, plan_application_sha256, case_id,
   verdict in verified|rejected|unverified; for verified a 64-hex proof_sha256
   and non-empty verification_proof_bytes whose SHA-256 equals it; optional
   proof_ref (default repairjob-verifier-proof). Revoked proof hashes
   (revoked_proof_sha256s or store lifecycle) are rejected.
4. plan_application - plan-applied evidence: job_id, request_fingerprint,
   prompt_sha256, case_id, plan_sha256 (64-hex), applied bool,
   applied_skill_ids/applied_hint_ids. Applied targets must be a subset of
   entered prompt targets.

Adapter design — Port/Protocol dependency inversion (design only; no production wiring here):
- Evolve-side ports are structural typing.Protocol contracts (stdlib typing only, no
  imports of Jobs/infra/M4/M1): RepairJobDescriptorPort (Jobs public API supplies the
  read-only RepairJobV1 JSON descriptor + request fingerprint; never a job run),
  GatedPromptPort (SE-05/SE-05B public helpers supply assembled prompt provenance
  evolve_injection_provenance / memory_hints_provenance as plain JSON), MemoryAuthorityPort
  (canonical ExperienceMemoryStore public APIs: lookup_or_create_participation,
  append_participation, index_snapshot, read_index, repair_partial_index,
  memory_lifecycle_status; #495 retrieval helpers), VerifierVerdictPort (independent
  verifier public verdict + proof bytes; evolve never calls the verifier), and
  ParticipationSinkPort (persist_repair_participation + read/list/validate/rebuild).
- The normal RepairJobV1 Runner adapter (Jobs/M4-owned, out of scope here) depends on
  these ports, not on module internals: Jobs public API constructs the job descriptor;
  the evolve adapter calls the gated prompt builder and runner, collects the verifier
  verdict/proof, then calls persist_repair_participation with the real job id/request
  fingerprint; on restart/crash it recovers from persisted canonical state via
  read_repair_participation/validate/rebuild (canonical store is authority; secondary
  projection is derived). Operator-injected job state, provenance, or verdicts are not
  accepted as authority or flags; this module does not authenticate caller provenance.
  Caller-supplied mappings and proof bytes are re-verified only against the module's
  internal bindings/proof hashes (and, on reads, persisted canonical state/public
  bindings) under a trusted adapter contract; a direct caller controls the mappings it
  supplies. The Jobs/M4 adapter must source them from trusted builders/verifiers.
- Import boundary: pipeline.evolve may_depend_on is empty; all Jobs/AI/verifier coupling
  lives in the adapter/runner module owned by Jobs/M4 and uses only public APIs. This
  PR does not modify modules.json, CODEOWNERS, Jobs, M1 or M4 and claims no production
  wiring, job execution, provider/guest call, or P0-10/trust-root/acceptance result.

Binding & success rules:
- Every persisted record is bound to job_id/request_fingerprint, gate/ledger
  revisions, gate snapshot SHA, memory snapshot/library SHA, gate ledger SHA,
  prompt SHA, plan application SHA, verifier verdict/proof hash, and timestamp
  through deterministic participation ids, canonical participation records and
  the append-only repair-participation index (default
  <store.root>/repair_participation_index.jsonl).
- Only a target that entered the prompt, was applied by the plan, and was
  verified with a valid non-revoked proof is recorded with verified=true and
  can have success=true. Unused targets are never success; unapplied or
  unverified targets are recorded as failure only (verified=false,
  success=false). A canonical proof is only written for verified targets.
- Prompt-hash binding: the full gated prompt_sha256 is bound in the binding
  record, append-only index, verifier, plan and verifier proof; canonical
  participation records (which require canonical retrieval prompt_block hash
  == record prompt_sha256 per #487) carry the SHA-256 of
  memory_hints_provenance.prompt_block, recorded as
  binding.memory_prompt_block_sha256. Both hashes are bound and must match the
  supplied provenance (prompt_block hash is recomputed and checked against
  prompt_block_sha256 when present).
- Idempotent/replay-safe: deterministic participation ids; an existing
  canonical record with identical binding is returned as replayed=true;
  conflicting reuse of an id/record hash raises. The append-only index never
  duplicates an identical participation entry.
- Trust-boundary residuals (see PR residual register for full list): the caller
  selects memory_snapshot_sha256/skill_library_sha256 and supplies gated-prompt
  provenance including gate_snapshot_sha256 and gate_revision; the module validates
  internal consistency against those values but cannot authenticate that the memory
  snapshot/library was built from an accepted ledger or that the gate snapshot/revision
  came from a trusted gate. The trusted adapter contract (#495 strict external anchors,
  build/verify/retrieve) is responsible for that provenance. Caller-supplied verifier
  verdicts/proof bytes are re-verified only against internal proof SHA-256/bindings and
  are not independent verification of external effects. No exactly-once, durable outbox,
  rollback, or TOCTOU-elimination claim: persistence is idempotent via canonical store
  participation identity; execution truth remains with the adapter/runner.
- Fail closed (RepairParticipationError with stable code) on: missing or
  mismatched job/request/prompt/plan/verifier bindings (cross-job/cross-target),
  scope (binary/contract) mismatch, hidden-truth keys, missing/forged/revoked
  proof, applied-but-not-entered targets, missing target in canonical store,
  unknown/expired memory snapshot or skill library, malformed provenance, and
  conflicting participation/index records.

The returned result includes the binding record, per-target canonical
participation summaries (entered/applied/verified/success/unused), success ids,
unused target ids, index path/appended flag, replayed flag, and explicit
non-claims (participation recorded only; no execution/provider/guest calls;
no P0-10/trust-root/acceptance claim).
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pipeline.evolve import experience_memory as canonical

INTERFACE_VERSION = "RepairJobParticipationV1"
RESULT_KIND = "RepairParticipationResultV1"
INDEX_KIND = "RepairParticipationIndexEntryV1"
INDEX_FILE_NAME = "repair_participation_index.jsonl"
BINDING_KIND = "RepairParticipationBindingV1"
BINDING_DIR_NAME = "repair_participation_bindings"
READ_KIND = "RepairParticipationReadV1"
LIST_KIND = "RepairParticipationListV1"
VALIDATION_KIND = "RepairParticipationIndexValidationV1"
REBUILD_KIND = "RepairParticipationProjectionRebuildV1"
SUMMARY_KIND = "RepairParticipationExperimentSummaryV1"
LIFECYCLE_PRECEDENCE = {"revoked": 4, "quarantined": 3, "expired": 2, "stale": 1}
VERDICT_VALUES = ("verified", "rejected", "unverified")
HINT_KINDS = ("episode", "skill")
_JOB_ID = re.compile(r"^tsk_[a-f0-9]{16}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HIDDEN_TRUTH_TOKENS = (
    "sealed",
    "heldout",
    "held_out",
    "held-out",
    "hidden",
    "truth",
    "expected_output",
    "oracle",
    "answer",
)


class RepairParticipationError(ValueError):
    """Fail-closed repair-participation error with a stable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _fail(code: str, detail: str = "") -> None:
    raise RepairParticipationError(code, detail)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_json(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hex(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _HEX64.fullmatch(value):
        _fail("invalid_binding", f"{label} must be 64-hex lowercase")
    return value


def _require_bool(value: Any, label: str) -> bool:
    if not isinstance(value, bool):
        _fail("invalid_binding", f"{label} must be boolean")
    return value


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
        _fail("invalid_binding", f"{label} must be an integer >= {minimum}")
    return value


def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail("invalid_binding", f"{label} must be a non-empty string")
    return value


def _require_utc(value: Any, label: str) -> str:
    if not isinstance(value, str) or not _UTC.fullmatch(value):
        _fail("invalid_timestamp", f"{label} must be UTC YYYY-MM-DDTHH:MM:SSZ")
    return value


def _now_utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _reject_hidden_truth(value: Any, label: str, path: str = "") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            name = str(key).lower()
            if any(token in name for token in _HIDDEN_TRUTH_TOKENS):
                _fail("hidden_truth_forbidden", f"{label}{path}.{key}")
            _reject_hidden_truth(child, label, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            _reject_hidden_truth(child, label, f"{path}[{index}]")


def _str_list(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        _fail("invalid_binding", f"{label} must be a list of non-empty strings")
    if len(set(value)) != len(value):
        _fail("invalid_binding", f"{label} must not contain duplicates")
    return list(value)


def validate_repair_job_descriptor(job: Any) -> dict[str, str]:
    """Validate a RepairJobV1-shaped plain JSON dict locally; return bindings."""
    if not isinstance(job, Mapping):
        _fail("invalid_job", "job must be an object")
    _reject_hidden_truth(job, "job")
    if job.get("schema_version") != "RepairJobV1":
        _fail("invalid_job", "schema_version must be RepairJobV1")
    job_id = job.get("job_id")
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        _fail("invalid_job", "job_id must match ^tsk_[a-f0-9]{16}$")
    binary = job.get("binary")
    if not isinstance(binary, Mapping):
        _fail("invalid_job", "binary must be an object")
    binary_sha = _hex(binary.get("sha256"), "job.binary.sha256")
    provenance = job.get("provenance")
    if not isinstance(provenance, Mapping):
        _fail("invalid_job", "provenance must be an object")
    request_fingerprint = _hex(
        provenance.get("request_fingerprint"), "job.provenance.request_fingerprint"
    )
    prov_binary = _hex(provenance.get("binary_sha256"), "job.provenance.binary_sha256")
    contract = _hex(provenance.get("contract_sha256"), "job.provenance.contract_sha256")
    if prov_binary != binary_sha:
        _fail("scope_mismatch", "job.binary.sha256 != job.provenance.binary_sha256")
    if isinstance(job.get("contract"), Mapping) and "sha256" in job["contract"]:
        contract_field = _hex(job["contract"].get("sha256"), "job.contract.sha256")
        if contract_field != contract:
            _fail("scope_mismatch", "job.contract.sha256 != job.provenance.contract_sha256")
    return {
        "job_id": job_id,
        "request_fingerprint": request_fingerprint,
        "binary_sha256": binary_sha,
        "contract_sha256": contract,
    }


def _normalize_gated_prompt(
    gated_prompt: Any, job: dict[str, str], ledger_sha256_arg: str | None
) -> dict[str, Any]:
    if not isinstance(gated_prompt, Mapping):
        _fail("invalid_gated_prompt", "gated_prompt must be an object")
    _reject_hidden_truth(gated_prompt, "gated_prompt")
    prompt_sha = _hex(gated_prompt.get("prompt_sha256"), "gated_prompt.prompt_sha256")
    evolve = gated_prompt.get("evolve_injection_provenance")
    memory = gated_prompt.get("memory_hints_provenance")
    if evolve is None and memory is None:
        _fail(
            "invalid_gated_prompt",
            "evolve_injection_provenance or memory_hints_provenance required",
        )
    if evolve is not None and not isinstance(evolve, Mapping):
        _fail("invalid_gated_prompt", "evolve_injection_provenance must be an object")
    if memory is not None and not isinstance(memory, Mapping):
        _fail("invalid_gated_prompt", "memory_hints_provenance must be an object")

    gate_snapshot: str | None = None
    gate_revision: int | None = None
    evolve_ledger_revision: int | None = None
    memory_ledger_revision: int | None = None
    skill_ids: list[str] = []
    injected_skill_ids: list[str] = []
    injection_applied = False
    unused: set[str] = set()
    retrieved_ids: set[str] = set()
    evolve_ledger_sha: str | None = None
    if evolve is not None:
        if evolve.get("repair_job_id") != job["job_id"]:
            _fail("cross_job", "evolve_injection_provenance.repair_job_id does not match job")
        if evolve.get("prompt_sha256") != prompt_sha:
            _fail("prompt_sha256_mismatch", "evolve provenance prompt_sha256 mismatch")
        gate_revision = _require_int(evolve.get("gate_revision"), "evolve.gate_revision")
        evolve_ledger_revision = _require_int(
            evolve.get("ledger_revision"), "evolve.ledger_revision"
        )
        gate_snapshot = _hex(evolve.get("snapshot_sha256"), "evolve.snapshot_sha256")
        injection_applied = _require_bool(
            evolve.get("injection_applied"), "evolve.injection_applied"
        )
        skill_ids = _str_list(evolve.get("skill_ids"), "evolve.skill_ids")
        retrieved_ids.update(skill_ids)
        injected_skill_ids = _str_list(
            evolve.get("injected_skill_ids"), "evolve.injected_skill_ids"
        )
        if injected_skill_ids and injected_skill_ids != skill_ids:
            _fail("invalid_gated_prompt", "injected_skill_ids must match skill_ids")
        if not injection_applied:
            if not skill_ids:
                _fail(
                    "invalid_gated_prompt",
                    "injection_applied=false requires an empty skill_ids list",
                )
            unused.update(skill_ids)
            skill_ids = []
        fingerprint = evolve.get("fingerprint")
        if fingerprint is not None:
            if not isinstance(fingerprint, Mapping):
                _fail("invalid_gated_prompt", "evolve.fingerprint must be an object")
            for field, expected in (
                ("binary_sha256", job["binary_sha256"]),
                ("contract_sha256", job["contract_sha256"]),
            ):
                if field in fingerprint and fingerprint.get(field) != expected:
                    _fail("scope_mismatch", f"evolve fingerprint {field} does not match job")
        optional_ledger = evolve.get("ledger_sha256", evolve.get("gate_ledger_sha256"))
        if optional_ledger is not None:
            evolve_ledger_sha = _hex(optional_ledger, "evolve.ledger_sha256")

    memory_snapshot: str | None = None
    memory_library: str | None = None
    memory_ledger_sha: str | None = None
    hint_ids: list[str] = []
    hint_kinds: dict[str, str] = {}
    prompt_block_sha: str | None = None
    prompt_block = ""
    if memory is not None:
        if "repair_job_id" in memory and memory.get("repair_job_id") != job["job_id"]:
            _fail("cross_job", "memory_hints_provenance.repair_job_id does not match job")
        if "prompt_sha256" in memory and memory.get("prompt_sha256") != prompt_sha:
            _fail("prompt_sha256_mismatch", "memory provenance prompt_sha256 mismatch")
        memory_snapshot = _hex(memory.get("snapshot_sha256"), "memory.snapshot_sha256")
        if memory.get("skill_library_sha256") is not None:
            memory_library = _hex(memory.get("skill_library_sha256"), "memory.skill_library_sha256")
        if memory.get("ledger_sha256") is not None:
            memory_ledger_sha = _hex(memory.get("ledger_sha256"), "memory.ledger_sha256")
        if memory.get("ledger_revision") is not None:
            memory_ledger_revision = _require_int(
                memory.get("ledger_revision"), "memory.ledger_revision"
            )
            if (
                evolve_ledger_revision is not None
                and memory_ledger_revision != evolve_ledger_revision
            ):
                _fail("ledger_revision_mismatch", "memory and evolve ledger_revision differ")
        hint_ids = _str_list(memory.get("prompt_hint_ids"), "memory.prompt_hint_ids")
        if memory.get("prompt_block") is not None:
            prompt_block = _require_str(memory.get("prompt_block"), "memory.prompt_block")
            computed = _sha256_bytes(prompt_block.encode("utf-8"))
            declared = memory.get("prompt_block_sha256")
            if declared is not None and _hex(declared, "memory.prompt_block_sha256") != computed:
                _fail("prompt_block_sha256_mismatch", "prompt_block hash mismatch")
            prompt_block_sha = computed
        else:
            prompt_block = ""
            if memory.get("prompt_block_sha256") is not None:
                prompt_block_sha = _hex(
                    memory.get("prompt_block_sha256"), "memory.prompt_block_sha256"
                )
        raw_kinds = memory.get("hint_kinds")
        if raw_kinds is not None:
            if not isinstance(raw_kinds, Mapping):
                _fail("invalid_gated_prompt", "memory.hint_kinds must be an object")
            for hint_id, kind in raw_kinds.items():
                if kind not in HINT_KINDS:
                    _fail("invalid_gated_prompt", f"invalid hint kind for {hint_id!r}")
                hint_kinds[str(hint_id)] = str(kind)
        retrieved = set(_str_list(memory.get("retrieved_hint_ids"), "memory.retrieved_hint_ids"))
        retrieved_ids.update(retrieved)
        retrieved_ids.update(hint_ids)
        skipped = set(_str_list(memory.get("unused_hint_ids"), "memory.unused_hint_ids"))
        for hint_id in retrieved - set(hint_ids):
            unused.add(hint_id)
        for hint_id in skipped:
            if hint_id in hint_ids:
                _fail("invalid_gated_prompt", "a hint cannot be both entered and unused")
            unused.add(hint_id)
        for hint_id in hint_ids:
            if hint_id not in hint_kinds:
                hint_kinds[hint_id] = "episode"

    if gate_revision is None:
        _fail("gate_revision_required", "evolve_injection_provenance.gate_revision required")
    if evolve_ledger_revision is None and memory_ledger_revision is None:
        _fail("ledger_revision_required", "ledger_revision binding required")
    if evolve_ledger_revision is None:
        evolve_ledger_revision = memory_ledger_revision
    if memory is not None and memory_ledger_revision is None:
        memory_ledger_revision = evolve_ledger_revision
    if gate_snapshot is None:
        _fail("gate_snapshot_required", "evolve_injection_provenance.snapshot_sha256 required")

    ledger_candidates = [
        value
        for value in (ledger_sha256_arg, evolve_ledger_sha, memory_ledger_sha)
        if value is not None
    ]
    for value in ledger_candidates:
        _hex(value, "ledger_sha256")
    if not ledger_candidates:
        _fail("ledger_sha256_required", "gate ledger SHA-256 binding required")
    ledger_sha = ledger_candidates[0]
    if any(value != ledger_sha for value in ledger_candidates[1:]):
        _fail("ledger_sha256_mismatch", "ledger_sha256 bindings disagree")

    entries: list[dict[str, str]] = []
    for skill_id in skill_ids:
        if memory_library is None:
            _fail(
                "missing_skill_library_binding",
                "skill participation requires memory_hints_provenance.skill_library_sha256",
            )
        entries.append({"target_kind": "skill", "target_id": skill_id})
    for hint_id in hint_ids:
        kind = hint_kinds[hint_id]
        if kind == "skill" and memory_library is None:
            _fail("missing_skill_library_binding", "skill hint requires skill_library_sha256")
        entries.append({"target_kind": kind, "target_id": hint_id})
    seen_targets: set[tuple[str, str]] = set()
    for entry in entries:
        key = (entry["target_kind"], entry["target_id"])
        if key in seen_targets:
            _fail("duplicate_target", f"duplicate participation target {key}")
        seen_targets.add(key)
    if memory_snapshot is None:
        if entries:
            _fail("memory_snapshot_required", "memory_hints_provenance.snapshot_sha256 required")
        memory_snapshot = gate_snapshot
    if entries and not prompt_block:
        _fail(
            "prompt_block_required",
            "memory_hints_provenance.prompt_block required for entered-prompt participation",
        )
    return {
        "prompt_sha256": prompt_sha,
        "gate_revision": gate_revision,
        "ledger_revision": evolve_ledger_revision,
        "gate_snapshot_sha256": gate_snapshot,
        "memory_snapshot_sha256": memory_snapshot,
        "skill_library_sha256": memory_library,
        "ledger_sha256": ledger_sha,
        "prompt_block_sha256": prompt_block_sha,
        "memory_prompt_block": prompt_block,
        "memory_prompt_block_sha256": prompt_block_sha,
        "entries": entries,
        "unused_ids": sorted(unused),
        "retrieved_ids": sorted(retrieved_ids),
        "hint_ids": hint_ids,
        "skill_ids": skill_ids,
    }


def _normalize_plan(plan: Any, job: dict[str, str], prompt_sha: str) -> dict[str, Any]:
    if not isinstance(plan, Mapping):
        _fail("invalid_plan", "plan_application must be an object")
    _reject_hidden_truth(plan, "plan_application")
    if plan.get("job_id") != job["job_id"]:
        _fail("cross_job", "plan_application.job_id does not match job")
    if plan.get("request_fingerprint") != job["request_fingerprint"]:
        _fail("cross_job", "plan_application.request_fingerprint does not match job")
    if plan.get("prompt_sha256") != prompt_sha:
        _fail("prompt_sha256_mismatch", "plan_application.prompt_sha256 mismatch")
    case_id = _require_str(plan.get("case_id"), "plan_application.case_id")
    plan_sha = _hex(plan.get("plan_sha256"), "plan_application.plan_sha256")
    applied = _require_bool(plan.get("applied"), "plan_application.applied")
    skill_ids = _str_list(plan.get("applied_skill_ids"), "plan_application.applied_skill_ids")
    hint_ids = _str_list(plan.get("applied_hint_ids"), "plan_application.applied_hint_ids")
    if not applied and (skill_ids or hint_ids):
        _fail("invalid_plan", "applied=false cannot list applied targets")
    return {
        "job_id": job["job_id"],
        "request_fingerprint": job["request_fingerprint"],
        "case_id": case_id,
        "plan_sha256": plan_sha,
        "applied": applied,
        "applied_skill_ids": skill_ids,
        "applied_hint_ids": hint_ids,
        "case_binding": _sha256_json(plan),
    }


def _normalize_verifier(
    verifier: Any,
    job: dict[str, str],
    prompt_sha: str,
    plan: dict[str, Any],
    proof_bytes: bytes | None,
    revoked_proof_sha256s: Sequence[str],
) -> dict[str, Any]:
    if not isinstance(verifier, Mapping):
        _fail("invalid_verifier", "verifier must be an object")
    _reject_hidden_truth(verifier, "verifier")
    if verifier.get("job_id") != job["job_id"]:
        _fail("cross_job", "verifier.job_id does not match job")
    if verifier.get("request_fingerprint") != job["request_fingerprint"]:
        _fail("cross_job", "verifier.request_fingerprint does not match job")
    if verifier.get("prompt_sha256") != prompt_sha:
        _fail("prompt_sha256_mismatch", "verifier.prompt_sha256 mismatch")
    if verifier.get("plan_application_sha256") != plan["plan_sha256"]:
        _fail("plan_binding_mismatch", "verifier.plan_application_sha256 mismatch")
    case_id = _require_str(verifier.get("case_id"), "verifier.case_id")
    if case_id != plan["case_id"]:
        _fail("cross_target", "verifier.case_id does not match plan case_id")
    verdict = verifier.get("verdict")
    if verdict not in VERDICT_VALUES:
        _fail("invalid_verifier", "verdict must be verified, rejected, or unverified")
    proof_sha: str | None = None
    proof_ref = verifier.get("proof_ref", "repairjob-verifier-proof")
    if verdict == "verified":
        proof_sha = _hex(verifier.get("proof_sha256"), "verifier.proof_sha256")
        if not isinstance(proof_ref, str) or not proof_ref.strip():
            _fail("invalid_verifier", "proof_ref must be a non-empty string")
        if not isinstance(proof_bytes, bytes) or not proof_bytes:
            _fail("proof_bytes_required", "verified verdict requires verification_proof_bytes")
        if _sha256_bytes(proof_bytes) != proof_sha:
            _fail("proof_hash_mismatch", "verification_proof_bytes do not match proof_sha256")
        revoked = set()
        for item in revoked_proof_sha256s:
            revoked.add(_hex(item, "revoked_proof_sha256s entry"))
        if proof_sha in revoked:
            _fail("revoked_proof", proof_sha)
    else:
        if proof_bytes is not None:
            _fail("invalid_verifier", "proof bytes are only allowed for verdict=verified")
        proof_sha = None
    return {
        "job_id": job["job_id"],
        "request_fingerprint": job["request_fingerprint"],
        "case_id": case_id,
        "verdict": verdict,
        "verified": verdict == "verified",
        "proof_ref": str(proof_ref),
        "proof_sha256": proof_sha,
        "verifier_binding_sha256": _sha256_json(verifier),
    }


def _load_memory_and_check(
    store: Any,
    memory_snapshot_sha: str,
    skill_library_sha: str | None,
    now: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    try:
        snapshot = store.load_snapshot(memory_snapshot_sha)
    except Exception as error:  # noqa: BLE001 - normalize canonical failures
        _fail("unknown_memory_snapshot", str(error))
    expires = snapshot.get("expires_at")
    if isinstance(expires, str) and now >= expires:
        _fail("memory_expired", f"snapshot expired at {expires}")
    library = None
    if skill_library_sha is not None:
        try:
            library = store.load_skill_library(skill_library_sha)
        except Exception as error:  # noqa: BLE001
            _fail("unknown_memory_library", str(error))
        if library.get("source_snapshot_sha256") != memory_snapshot_sha:
            _fail(
                "memory_library_snapshot_mismatch",
                "skill library is not bound to the memory snapshot",
            )
        lib_expires = library.get("expires_at")
        if isinstance(lib_expires, str) and now >= lib_expires:
            _fail("memory_expired", f"skill library expired at {lib_expires}")
    return snapshot, library


def _validate_targets_exist(
    entries: list[dict[str, str]],
    snapshot: Mapping[str, Any],
    library: Mapping[str, Any] | None,
) -> None:
    episode_ids = {
        episode.get("episode_id")
        for episode in snapshot.get("episodes", [])
        if isinstance(episode, Mapping)
    }
    skill_ids = (
        {skill.get("skill_id") for skill in library.get("skills", []) if isinstance(skill, Mapping)}
        if library is not None
        else set()
    )
    for entry in entries:
        if entry["target_kind"] == "episode" and entry["target_id"] not in episode_ids:
            _fail(
                "unknown_participation_target",
                f"episode {entry['target_id']!r} not in snapshot",
            )
        if entry["target_kind"] == "skill" and entry["target_id"] not in skill_ids:
            _fail(
                "unknown_participation_target",
                f"skill {entry['target_id']!r} not in library",
            )


def _participation_id(binding: Mapping[str, Any], target_kind: str, target_id: str) -> str:
    digest = _sha256_json(
        {
            "job_id": binding["job_id"],
            "request_fingerprint": binding["request_fingerprint"],
            "target_kind": target_kind,
            "target_id": target_id,
            "case_id": binding["case_id"],
            "binary_sha256": binding["binary_sha256"],
            "contract_sha256": binding["contract_sha256"],
            "prompt_sha256": binding["prompt_sha256"],
            "memory_prompt_block_sha256": binding["memory_prompt_block_sha256"],
            "gate_revision": binding["gate_revision"],
            "ledger_revision": binding["ledger_revision"],
            "gate_snapshot_sha256": binding["gate_snapshot_sha256"],
            "memory_snapshot_sha256": binding["memory_snapshot_sha256"],
            "skill_library_sha256": binding["skill_library_sha256"],
            "ledger_sha256": binding["ledger_sha256"],
            "plan_application_sha256": binding["plan_application_sha256"],
            "verifier_binding_sha256": binding["verifier_binding_sha256"],
            "verifier_verdict": binding["verifier_verdict"],
            "proof_sha256": binding["proof_sha256"],
        }
    )
    return "part-" + digest[:16]


def _stable_participation_view(record: Mapping[str, Any]) -> dict[str, Any]:
    keys = (
        "snapshot_sha256",
        "skill_library_sha256",
        "target_kind",
        "target_id",
        "case_id",
        "run_id",
        "prompt_sha256",
        "entered_prompt",
        "referenced",
        "affected_plan",
        "applied",
        "verified",
        "verification_proof",
        "success",
        "unused",
    )
    return {key: record.get(key) for key in keys}


def _append_index_entry(index_path: Path, entry: dict[str, Any]) -> bool:
    existing: list[dict[str, Any]] = []
    if index_path.exists():
        try:
            lines = index_path.read_text(encoding="utf-8").splitlines()
        except OSError as error:
            _fail("index_corrupt", f"cannot read index: {error}")
        for line in lines:
            if not line.strip():
                continue
            try:
                existing.append(json.loads(line))
            except ValueError as error:
                raise RepairParticipationError(
                    "index_corrupt", "index contains invalid JSON"
                ) from error
    matches = [
        item for item in existing if item.get("participation_id") == entry["participation_id"]
    ]
    for item in matches:
        if (
            item.get("record_sha256") != entry["record_sha256"]
            or item.get("binding_sha256") != entry["binding_sha256"]
        ):
            _fail("participation_conflict", entry["participation_id"])
        return False
    index_path.parent.mkdir(parents=True, exist_ok=True)
    with index_path.open("a", encoding="utf-8") as handle:
        handle.write(_canonical_json(entry) + "\n")
    return True


def _stable_binding(binding: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in binding.items()
        if key not in {"created_at", "binding_sha256", "binding_id"}
    }


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{id(data)}")
    try:
        with temp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        directory = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temp.exists():
            temp.unlink()


@contextlib.contextmanager
def _projection_lock(index_path: Path) -> Iterator[None]:
    lock_path = index_path.with_name(index_path.name + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _check_lifecycle(store: Any, snapshot_sha: str, library_sha: str | None, now: str) -> None:
    statuses: list[str] = []
    targets: list[dict[str, str]] = [{"snapshot_sha256": snapshot_sha}]
    if library_sha is not None:
        targets.append({"library_sha256": library_sha})
    for target in targets:
        try:
            status = store.memory_lifecycle_status(**target, now=now)["status"]
        except canonical.ExperienceMemoryError as error:
            code = getattr(error, "code", "")
            if "snapshot" in code:
                _fail("unknown_memory_snapshot", str(error))
            if "library" in code:
                _fail("unknown_memory_library", str(error))
            _fail("lifecycle_check_failed", str(error))
        except Exception as error:  # noqa: BLE001
            _fail("lifecycle_check_failed", str(error))
        if status != "active":
            statuses.append(str(status))
    if statuses:
        worst = max(statuses, key=lambda value: LIFECYCLE_PRECEDENCE.get(value, 0))
        _fail(f"memory_{worst}", f"canonical memory lifecycle status is {worst}")


def _map_store_error(error: Exception) -> None:
    code = getattr(error, "code", "canonical_participation_failed")
    detail = str(error)
    if code in {
        "memory_revoked",
        "memory_quarantined",
        "memory_expired",
        "memory_stale",
        "revoked_proof",
        "participation_conflict",
        "proof_hash_mismatch",
    }:
        raise RepairParticipationError(str(code), detail) from error
    if code == "memory_not_active":
        lowered = detail.lower()
        for status in ("revoked", "quarantined", "expired", "stale"):
            if status in lowered:
                raise RepairParticipationError(f"memory_{status}", detail) from error
        raise RepairParticipationError("memory_not_active", detail) from error
    raise RepairParticipationError(str(code), detail) from error


def _stable_record_view(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value for key, value in record.items() if key not in {"created_at", "record_sha256"}
    }


def _write_binding(store: Any, binding_doc: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    directory = Path(store.root) / BINDING_DIR_NAME
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"job-{binding_doc['binding_id']}.json"
    if path.exists():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise RepairParticipationError(
                "binding_corrupt", f"cannot read binding: {error}"
            ) from error
        if (
            existing.get("kind") != BINDING_KIND
            or existing.get("binding_id") != binding_doc["binding_id"]
            or existing.get("binding_sha256") != binding_doc["binding_sha256"]
            or existing.get("planned") != binding_doc["planned"]
            or existing.get("retrieved_ids") != binding_doc["retrieved_ids"]
            or existing.get("entered_ids") != binding_doc["entered_ids"]
            or existing.get("unused_ids") != binding_doc["unused_ids"]
        ):
            _fail("binding_conflict", binding_doc["binding_id"])
        return existing, True
    _write_atomic(path, (_canonical_json(binding_doc) + "\n").encode("utf-8"))
    return binding_doc, False


def _commit_canonical(
    store: Any,
    record: dict[str, Any],
    proof_bytes: bytes | None,
    now: str,
    snapshot_sha: str,
    library_sha: str | None,
) -> tuple[dict[str, Any], bool]:
    pid = record["participation_id"]
    stable_new = _stable_record_view(record)
    target_proof = proof_bytes if record.get("verified") is True else None
    # TOCTOU guard: recheck lifecycle immediately before the canonical commit.
    _check_lifecycle(store, snapshot_sha, library_sha, now)
    if hasattr(store, "lookup_or_create_participation"):
        try:
            result = store.lookup_or_create_participation(
                record, verification_proof_bytes=target_proof, now=now
            )
        except canonical.ExperienceMemoryError as error:
            _map_store_error(error)
        except RepairParticipationError:
            raise
        except Exception as error:  # noqa: BLE001
            raise RepairParticipationError("canonical_commit_failed", str(error)) from error
        stored = result.get("record") if isinstance(result, Mapping) else None
        if not isinstance(stored, Mapping):
            _fail("canonical_commit_failed", "lookup_or_create_participation returned no record")
        if _stable_record_view(stored) != stable_new:
            _fail("participation_conflict", pid)
        return dict(stored), not bool(result.get("created", True))
    lock_path = Path(store.root) / ".repair_participation_canonical.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        try:
            for item in store.read_index():
                if (
                    item.get("record_type") == "participation"
                    and item.get("participation_id") == pid
                ):
                    existing = store.load_participation(pid)
                    if _stable_record_view(existing) != stable_new:
                        _fail("participation_conflict", pid)
                    return existing, True
            try:
                store.append_participation(record, verification_proof_bytes=target_proof)
            except canonical.ExperienceMemoryError as error:
                if getattr(error, "code", "") in {
                    "duplicate_participation",
                    "participation_conflict",
                }:
                    existing = store.load_participation(pid)
                    if _stable_record_view(existing) != stable_new:
                        _fail("participation_conflict", pid)
                    return existing, True
                _map_store_error(error)
            except RepairParticipationError:
                raise
            except Exception as error:  # noqa: BLE001
                raise RepairParticipationError("canonical_commit_failed", str(error)) from error
            return record, False
        finally:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)


def _projection_path(store: Any, index_path: str | Path | None) -> Path:
    return Path(index_path) if index_path is not None else Path(store.root) / INDEX_FILE_NAME


def _binding_dir(store: Any) -> Path:
    return Path(store.root) / BINDING_DIR_NAME


def _projection_entry(record: Mapping[str, Any], binding_doc: Mapping[str, Any]) -> dict[str, Any]:
    binding = binding_doc["binding"]
    return {
        "kind": INDEX_KIND,
        "schema_version": 1,
        "derived": True,
        "participation_id": record["participation_id"],
        "record_sha256": record["record_sha256"],
        "binding_id": binding_doc["binding_id"],
        "binding_sha256": binding_doc["binding_sha256"],
        "job_id": binding["job_id"],
        "request_fingerprint": binding["request_fingerprint"],
        "snapshot_sha256": record["snapshot_sha256"],
        "skill_library_sha256": binding.get("skill_library_sha256"),
        "case_id": record["case_id"],
        "target_kind": record["target_kind"],
        "target_id": record["target_id"],
        "entered_prompt": record["entered_prompt"],
        "referenced": record["referenced"],
        "affected_plan": record["affected_plan"],
        "applied": record["applied"],
        "verified": record["verified"],
        "success": record["success"],
        "unused": record["unused"],
        "verification_proof": record.get("verification_proof"),
        "created_at": record["created_at"],
    }


def _parse_projection(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    entries: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    if not path.exists():
        return entries, issues
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        return entries, [{"code": "corrupt_projection", "detail": str(error)}]
    seen: set[str] = set()
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            issues.append({"code": "corrupt_projection", "line": number, "detail": "blank line"})
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            issues.append({"code": "corrupt_projection", "line": number, "detail": "invalid JSON"})
            continue
        if (
            not isinstance(entry, Mapping)
            or entry.get("kind") != INDEX_KIND
            or entry.get("schema_version") != 1
            or not isinstance(entry.get("participation_id"), str)
        ):
            issues.append({"code": "corrupt_projection", "line": number, "detail": "bad shape"})
            continue
        pid = entry["participation_id"]
        if pid in seen:
            issues.append({"code": "duplicate_projection_entry", "participation_id": pid})
            continue
        seen.add(pid)
        entries.append(dict(entry))
    return entries, issues


def _store_index_records(store: Any) -> list[dict[str, Any]]:
    try:
        if hasattr(store, "index_snapshot"):
            return list(store.index_snapshot())
        return list(store.read_index())
    except canonical.ExperienceMemoryError as error:
        raise RepairParticipationError("canonical_index_corrupt", str(error)) from error
    except RepairParticipationError:
        raise
    except Exception as error:  # noqa: BLE001
        raise RepairParticipationError("canonical_index_corrupt", str(error)) from error


def _canonical_records(store: Any) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for item in _store_index_records(store):
        if item.get("record_type") != "participation":
            continue
        pid = item.get("participation_id")
        if not isinstance(pid, str) or not pid:
            raise RepairParticipationError("canonical_record_corrupt", "bad participation id")
        try:
            record = store.load_participation(pid)
            validation = canonical.validate_participation_record(record)
        except canonical.ExperienceMemoryError as error:
            raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
        except Exception as error:  # noqa: BLE001
            raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
        if not isinstance(validation, Mapping) or validation.get("valid") is not True:
            raise RepairParticipationError("canonical_record_corrupt", pid)
        # Note: the canonical store index entry's record_sha256 is the index
        # chain hash, not the participation record_sha256; the loaded record is
        # validated by canonical.validate_participation_record above.
        record = dict(record)
        record["record_sha256"] = record.get("record_sha256")
        records.append(record)
    return records


def _load_bindings(store: Any) -> dict[str, dict[str, Any]]:
    directory = _binding_dir(store)
    bindings: dict[str, dict[str, Any]] = {}
    if not directory.exists():
        return bindings
    for path in sorted(directory.glob("job-*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise RepairParticipationError("binding_corrupt", f"{path.name}: {error}") from error
        if (
            not isinstance(doc, Mapping)
            or doc.get("kind") != BINDING_KIND
            or doc.get("schema_version") != 1
            or not isinstance(doc.get("binding_id"), str)
            or doc.get("binding_id") != path.stem.removeprefix("job-")
            or not isinstance(doc.get("binding"), Mapping)
            or not isinstance(doc.get("planned"), list)
            or doc.get("binding_sha256") != _sha256_json(_stable_binding(doc["binding"]))
        ):
            raise RepairParticipationError("binding_corrupt", path.name)
        binding = doc["binding"]
        for key in (
            "job_id",
            "request_fingerprint",
            "prompt_sha256",
            "memory_prompt_block_sha256",
            "gate_revision",
            "ledger_revision",
            "gate_snapshot_sha256",
            "memory_snapshot_sha256",
            "ledger_sha256",
            "case_id",
            "plan_application_sha256",
            "verifier_binding_sha256",
            "verifier_verdict",
            "proof_sha256",
            "created_at",
        ):
            if key not in binding:
                raise RepairParticipationError("binding_corrupt", f"{path.name} missing {key}")
        bindings[doc["binding_id"]] = dict(doc)
    return bindings


def _derive_projection(
    records: list[dict[str, Any]], bindings: Mapping[str, Mapping[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    issues: list[dict[str, Any]] = []
    by_pid = {record["participation_id"]: record for record in records}
    bound: set[str] = set()
    entries: list[dict[str, Any]] = []
    for doc in bindings.values():
        binding = doc["binding"]
        for planned in doc["planned"]:
            if not isinstance(planned, Mapping):
                issues.append({"code": "corrupt_binding", "binding_id": doc["binding_id"]})
                continue
            pid = planned.get("participation_id")
            record = by_pid.get(pid) if isinstance(pid, str) else None
            if record is None:
                issues.append(
                    {
                        "code": "orphan_binding",
                        "binding_id": doc["binding_id"],
                        "participation_id": pid,
                    }
                )
                continue
            bound.add(pid)
            expected = {
                "target_kind": planned.get("target_kind"),
                "target_id": planned.get("target_id"),
                "entered_prompt": planned.get("entered_prompt"),
                "applied": planned.get("applied"),
                "verified": planned.get("verified"),
                "success": planned.get("success"),
            }
            actual = {key: record.get(key) for key in expected}
            if (
                actual != expected
                or record.get("snapshot_sha256") != binding.get("memory_snapshot_sha256")
                or record.get("case_id") != binding.get("case_id")
                or record.get("created_at") != binding.get("created_at")
                or record.get("prompt_sha256") != binding.get("memory_prompt_block_sha256")
                or (record.get("verification_proof") or {}).get("proof_sha256")
                != (binding.get("proof_sha256") if record.get("verified") else None)
            ):
                issues.append(
                    {
                        "code": "binding_mismatch",
                        "binding_id": doc["binding_id"],
                        "participation_id": pid,
                    }
                )
                continue
            entries.append(_projection_entry(record, doc))
    for pid in by_pid:
        if pid not in bound:
            issues.append({"code": "orphan_canonical_record", "participation_id": pid})
    return entries, issues


def _write_projection(path: Path, entries: list[dict[str, Any]]) -> None:
    ordered = sorted(entries, key=lambda entry: entry["participation_id"])
    payload = "".join(_canonical_json(entry) + "\n" for entry in ordered)
    _write_atomic(path, payload.encode("utf-8"))


def save_projection_entry(store: Any, index_path: str | Path | None, entry: dict[str, Any]) -> bool:
    """Append a derived projection entry under the projection lock (idempotent)."""
    path = _projection_path(store, index_path)
    with _projection_lock(path):
        entries, issues = _parse_projection(path)
        same = [
            item for item in entries if item.get("participation_id") == entry["participation_id"]
        ]
        if not issues and same:
            if same[0] == entry:
                return False
            issues.append({"code": "stale_projection_entry"})
        if issues:
            records = _canonical_records(store)
            bindings = _load_bindings(store)
            derived, _ = _derive_projection(records, bindings)
            _write_projection(path, derived)
            entries, issues = _parse_projection(path)
            same = [
                item
                for item in entries
                if item.get("participation_id") == entry["participation_id"]
            ]
            if same:
                if same[0] == entry:
                    return False
                _fail("projection_conflict", entry["participation_id"])
        entries.append(entry)
        _write_projection(path, entries)
        return True


def persist_repair_participation(
    *,
    job: Mapping[str, Any],
    gated_prompt: Mapping[str, Any],
    verifier: Mapping[str, Any],
    plan_application: Mapping[str, Any],
    store: Any,
    verification_proof_bytes: bytes | None = None,
    ledger_sha256: str | None = None,
    revoked_proof_sha256s: Sequence[str] = (),
    now: str | None = None,
    index_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist canonical repair participation for one RepairJobV1 (see module docstring)."""
    if (
        store is None
        or not hasattr(store, "append_participation")
        or not hasattr(store, "load_snapshot")
        or not hasattr(store, "memory_lifecycle_status")
    ):
        _fail("invalid_store", "canonical ExperienceMemoryStore required")
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    job_binding = validate_repair_job_descriptor(job)
    gated = _normalize_gated_prompt(gated_prompt, job_binding, ledger_sha256)
    prompt_sha = gated["prompt_sha256"]
    plan = _normalize_plan(plan_application, job_binding, prompt_sha)
    verifier_norm = _normalize_verifier(
        verifier,
        job_binding,
        prompt_sha,
        plan,
        verification_proof_bytes,
        revoked_proof_sha256s,
    )
    # Start-of-persist canonical lifecycle check (only active may be used;
    # precedence revoked > quarantined > expired > stale).
    _check_lifecycle(
        store, gated["memory_snapshot_sha256"], gated["skill_library_sha256"], effective_now
    )
    try:
        snapshot, library = _load_memory_and_check(
            store, gated["memory_snapshot_sha256"], gated["skill_library_sha256"], effective_now
        )
    except canonical.ExperienceMemoryError as error:
        _map_store_error(error)
    except RepairParticipationError:
        raise
    _validate_targets_exist(gated["entries"], snapshot, library)

    entered_skill = set(gated["skill_ids"])
    entered_hint = set(gated["hint_ids"])
    for skill_id in plan["applied_skill_ids"]:
        if skill_id not in entered_skill:
            _fail("applied_target_not_entered", f"skill {skill_id!r} did not enter prompt")
    for hint_id in plan["applied_hint_ids"]:
        if hint_id not in entered_hint:
            _fail("applied_target_not_entered", f"hint {hint_id!r} did not enter prompt")

    stable_binding = {
        "job_id": job_binding["job_id"],
        "request_fingerprint": job_binding["request_fingerprint"],
        "binary_sha256": job_binding["binary_sha256"],
        "contract_sha256": job_binding["contract_sha256"],
        "prompt_sha256": prompt_sha,
        "memory_prompt_block_sha256": gated["memory_prompt_block_sha256"],
        "gate_revision": gated["gate_revision"],
        "ledger_revision": gated["ledger_revision"],
        "gate_snapshot_sha256": gated["gate_snapshot_sha256"],
        "memory_snapshot_sha256": gated["memory_snapshot_sha256"],
        "skill_library_sha256": gated["skill_library_sha256"],
        "ledger_sha256": gated["ledger_sha256"],
        "prompt_block_sha256": gated["prompt_block_sha256"],
        "case_id": plan["case_id"],
        "plan_application_sha256": plan["plan_sha256"],
        "verifier_binding_sha256": verifier_norm["verifier_binding_sha256"],
        "verifier_verdict": verifier_norm["verdict"],
        "proof_sha256": verifier_norm["proof_sha256"],
        "proof_ref": verifier_norm["proof_ref"],
    }
    binding_sha = _sha256_json(stable_binding)
    binding = {**stable_binding, "created_at": effective_now}
    planned_entries: list[dict[str, Any]] = []
    entered_target_ids: list[str] = []
    for entry in gated["entries"]:
        target_kind = entry["target_kind"]
        target_id = entry["target_id"]
        entered_target_ids.append(target_id)
        if target_kind == "skill":
            applied = plan["applied"] and target_id in set(plan["applied_skill_ids"])
        else:
            applied = plan["applied"] and target_id in set(plan["applied_hint_ids"])
        verified = bool(applied and verifier_norm["verified"])
        planned_entries.append(
            {
                "target_kind": target_kind,
                "target_id": target_id,
                "entered_prompt": True,
                "applied": applied,
                "verified": verified,
                "success": bool(True and applied and verified),
                "participation_id": _participation_id(stable_binding, target_kind, target_id),
            }
        )
    binding_doc_base = {
        "kind": BINDING_KIND,
        "schema_version": 1,
        "binding_id": binding_sha,
        "binding_sha256": binding_sha,
        "retrieved_ids": list(gated["retrieved_ids"]),
        "entered_ids": sorted(entered_target_ids),
        "unused_ids": list(gated["unused_ids"]),
        "planned": planned_entries,
        "participation_ids": [entry["participation_id"] for entry in planned_entries],
        "created_at": effective_now,
    }
    # Binding WAL is written BEFORE any canonical append; retries reuse its
    # first-commit created_at (idempotency key excludes created_at).
    existing_binding_dir = _binding_dir(store)
    existing_binding_path = existing_binding_dir / f"job-{binding_sha}.json"
    if existing_binding_path.exists():
        try:
            prior = json.loads(existing_binding_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise RepairParticipationError("binding_corrupt", str(error)) from error
        first_created_at = prior.get("created_at")
        if not isinstance(first_created_at, str) or not _UTC.fullmatch(first_created_at):
            _fail("binding_corrupt", "binding missing created_at")
    else:
        first_created_at = effective_now
    binding = {**stable_binding, "created_at": first_created_at}
    binding_doc = {**binding_doc_base, "binding": binding, "created_at": first_created_at}
    try:
        stored_binding, binding_existed = _write_binding(store, binding_doc)
    except canonical.ExperienceMemoryError as error:
        _map_store_error(error)
    first_created_at = stored_binding["created_at"]
    binding = {**stable_binding, "created_at": first_created_at}
    binding_doc = {**binding_doc_base, "binding": binding, "created_at": first_created_at}

    results: list[dict[str, Any]] = []
    replayed_flags: list[bool] = []
    appended_any = False
    for planned in planned_entries:
        target_kind = planned["target_kind"]
        target_id = planned["target_id"]
        pid = planned["participation_id"]
        applied = bool(planned["applied"])
        verified = bool(planned["verified"])
        referenced = bool(applied)
        proof_sha = verifier_norm["proof_sha256"] if verified else None
        retrieval_binding = {
            "snapshot_sha256": gated["memory_snapshot_sha256"],
            "skill_library_sha256": gated["skill_library_sha256"],
            "query": {"case_id": plan["case_id"]},
            "prompt_block": gated["memory_prompt_block"],
            "prompt_hint_ids": sorted(entered_target_ids),
        }
        record = canonical.record_participation(
            snapshot_sha256=gated["memory_snapshot_sha256"],
            target_kind=target_kind,
            target_id=target_id,
            case_id=plan["case_id"],
            run_id=f"repairjob:{binding['job_id']}:{binding['case_id']}",
            prompt_sha256=gated["memory_prompt_block_sha256"],
            entered_prompt=True,
            referenced=referenced,
            affected_plan=referenced,
            applied=applied,
            verified=verified,
            verification_proof=(
                {"proof_ref": verifier_norm["proof_ref"], "proof_sha256": proof_sha}
                if verified
                else None
            ),
            verification_proof_bytes=verification_proof_bytes if verified else None,
            skill_library_sha256=(
                gated["skill_library_sha256"] if target_kind == "skill" else None
            ),
            created_at=first_created_at,
            participation_id=pid,
            retrieval=retrieval_binding,
            revoked_proof_sha256s=revoked_proof_sha256s,
        )
        try:
            stored_record, replayed = _commit_canonical(
                store,
                record,
                verification_proof_bytes if verified else None,
                effective_now,
                gated["memory_snapshot_sha256"],
                gated["skill_library_sha256"],
            )
        except canonical.ExperienceMemoryError as error:
            _map_store_error(error)
        if _stable_record_view(stored_record) != _stable_record_view(record):
            _fail("participation_conflict", pid)
        if stored_record.get("created_at") != binding_doc.get("created_at"):
            # First canonical commit fixes created_at even under a binding-file
            # race between processes; converge the WAL to the canonical time.
            fixed = stored_record["created_at"]
            binding = {**stable_binding, "created_at": fixed}
            binding_doc = {**binding_doc_base, "binding": binding, "created_at": fixed}
            _write_atomic(
                _binding_dir(store) / f"job-{binding_sha}.json",
                (_canonical_json(binding_doc) + "\n").encode("utf-8"),
            )
        entry = _projection_entry(stored_record, binding_doc)
        try:
            appended = save_projection_entry(store, index_path, entry)
        except canonical.ExperienceMemoryError as error:
            _map_store_error(error)
        appended_any = appended_any or appended
        replayed_flags.append(replayed)
        results.append(
            {
                "participation_id": pid,
                "record_sha256": stored_record["record_sha256"],
                "target_kind": target_kind,
                "target_id": target_id,
                "entered_prompt": bool(stored_record["entered_prompt"]),
                "referenced": bool(stored_record["referenced"]),
                "affected_plan": bool(stored_record["affected_plan"]),
                "applied": bool(stored_record["applied"]),
                "verified": bool(stored_record["verified"]),
                "success": bool(stored_record["success"]),
                "unused": bool(stored_record["unused"]),
                "replayed": replayed,
            }
        )
    success_ids = [item["participation_id"] for item in results if item["success"]]
    projection = _projection_path(store, index_path)
    return {
        "kind": RESULT_KIND,
        "schema_version": 1,
        "interface_version": INTERFACE_VERSION,
        "binding": binding,
        "binding_id": binding_sha,
        "binding_sha256": binding_sha,
        "records": results,
        "success_participation_ids": success_ids,
        "unused_target_ids": list(gated["unused_ids"]),
        "retrieved_target_ids": list(gated["retrieved_ids"]),
        "replayed": bool(binding_existed) and all(replayed_flags),
        "index": {
            "path": str(projection),
            "appended": appended_any,
            "kind": INDEX_KIND,
            "derived": True,
        },
        "claims": {
            "participation_recorded": True,
            "success_requires_entered_applied_verified": True,
            "unused_never_success": True,
            "canonical_store_is_sole_authority": True,
            "secondary_index_is_derived": True,
            "no_provider_call": True,
            "no_verifier_call": True,
            "no_guest_or_execution_call": True,
            "no_job_run": True,
            "no_trust_root_or_p0_10_claim": True,
        },
    }


def validate_repair_participation_index(
    *, store: Any, index_path: str | Path | None = None
) -> dict[str, Any]:
    """Validate the derived secondary projection against canonical records/bindings."""
    path = _projection_path(store, index_path)
    issues: list[dict[str, Any]] = []
    canonical_error: str | None = None
    records: list[dict[str, Any]] = []
    bindings: dict[str, dict[str, Any]] = {}
    try:
        records = _canonical_records(store)
    except RepairParticipationError as error:
        canonical_error = str(error)
        issues.append({"code": "canonical_store_corrupt", "detail": canonical_error})
    try:
        bindings = _load_bindings(store)
    except RepairParticipationError as error:
        issues.append({"code": "corrupt_binding", "detail": str(error)})
    derived: list[dict[str, Any]] = []
    if canonical_error is None:
        derived, derivation_issues = _derive_projection(records, bindings)
        issues.extend(derivation_issues)
    projection, projection_issues = _parse_projection(path)
    issues.extend(projection_issues)
    derived_map = {entry["participation_id"]: entry for entry in derived}
    projection_map: dict[str, dict[str, Any]] = {}
    for entry in projection:
        projection_map.setdefault(entry["participation_id"], entry)
    for pid, expected in derived_map.items():
        if pid not in projection_map:
            issues.append({"code": "missing_projection_entry", "participation_id": pid})
        elif projection_map[pid] != expected:
            issues.append({"code": "stale_projection_entry", "participation_id": pid})
    canonical_ids = {record["participation_id"] for record in records}
    for pid in projection_map:
        if pid in derived_map:
            continue
        if pid in canonical_ids:
            issues.append({"code": "orphan_projection_entry", "participation_id": pid})
        else:
            issues.append({"code": "extra_projection_entry", "participation_id": pid})
    return {
        "kind": VALIDATION_KIND,
        "schema_version": 1,
        "valid": not issues,
        "issues": issues,
        "canonical_participation_count": len(records),
        "binding_count": len(bindings),
        "derived_entry_count": len(derived),
        "projection_entry_count": len(projection),
        "projection_path": str(path),
    }


def rebuild_repair_participation_projection(
    *, store: Any, index_path: str | Path | None = None
) -> dict[str, Any]:
    """Rebuild the derived projection from canonical participation records + binding WAL."""
    path = _projection_path(store, index_path)
    with _projection_lock(path):
        try:
            records = _canonical_records(store)
        except RepairParticipationError as error:
            if hasattr(store, "repair_partial_index"):
                try:
                    store.repair_partial_index()
                except Exception as repair_error:  # noqa: BLE001
                    raise RepairParticipationError(
                        "canonical_index_corrupt", str(repair_error)
                    ) from repair_error
                records = _canonical_records(store)
            else:
                raise RepairParticipationError("canonical_index_corrupt", str(error)) from error
        bindings = _load_bindings(store)
        derived, issues = _derive_projection(records, bindings)
        # Deduplicate defensively by participation_id (canonical authority).
        unique: dict[str, dict[str, Any]] = {}
        for entry in derived:
            unique[entry["participation_id"]] = entry
        _write_projection(path, list(unique.values()))
        return {
            "kind": REBUILD_KIND,
            "schema_version": 1,
            "rebuilt": True,
            "entries": len(unique),
            "canonical_records": len(records),
            "bindings": len(bindings),
            "issues": issues,
            "orphans_ignored": sorted(
                {
                    issue["participation_id"]
                    for issue in issues
                    if issue.get("code") == "orphan_binding"
                }
            ),
            "projection_path": str(path),
        }


def _select_bindings(
    bindings: Mapping[str, Mapping[str, Any]],
    *,
    job_ids: Sequence[str] | None,
    snapshot_sha256: str | None,
    skill_library_sha256: str | None,
    case_id: str | None,
) -> list[dict[str, Any]]:
    allowed_jobs = set(job_ids) if job_ids is not None else None
    selected: list[dict[str, Any]] = []
    for doc in bindings.values():
        binding = doc["binding"]
        if allowed_jobs is not None and binding.get("job_id") not in allowed_jobs:
            continue
        if snapshot_sha256 is not None and binding.get("memory_snapshot_sha256") != snapshot_sha256:
            continue
        if (
            skill_library_sha256 is not None
            and binding.get("skill_library_sha256") != skill_library_sha256
        ):
            continue
        if case_id is not None and binding.get("case_id") != case_id:
            continue
        selected.append(dict(doc))
    return selected


def _verify_record_matches_binding(
    record: Mapping[str, Any], doc: Mapping[str, Any], planned: Mapping[str, Any]
) -> None:
    binding = doc["binding"]
    if record.get("participation_id") != planned.get("participation_id"):
        _fail("binding_mismatch", "participation id mismatch")
    for key in ("target_kind", "target_id", "entered_prompt", "applied", "verified", "success"):
        if record.get(key) != planned.get(key):
            _fail("binding_mismatch", f"{key} mismatch for {record.get('participation_id')}")
    for record_key, binding_key in (
        ("snapshot_sha256", "memory_snapshot_sha256"),
        ("case_id", "case_id"),
    ):
        if record.get(record_key) != binding.get(binding_key):
            _fail("binding_mismatch", f"{record_key} mismatch")
    if record.get("prompt_sha256") != binding.get("memory_prompt_block_sha256"):
        _fail("binding_mismatch", "prompt hash mismatch")
    if record.get("created_at") != binding.get("created_at"):
        _fail("binding_mismatch", "created_at mismatch")
    proof = record.get("verification_proof") or {}
    if record.get("verified") is True:
        if proof.get("proof_sha256") != binding.get("proof_sha256"):
            _fail("binding_mismatch", "proof hash mismatch")
    elif proof:
        _fail("binding_mismatch", "unverified record has proof")


def _selected_canonical(
    records: list[dict[str, Any]],
    bindings: Mapping[str, Mapping[str, Any]],
    selected_bindings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str]]:
    by_pid = {record["participation_id"]: record for record in records}
    selected: list[dict[str, Any]] = []
    missing: list[str] = []
    seen: set[str] = set()
    for doc in selected_bindings:
        for planned in doc["planned"]:
            pid = planned.get("participation_id")
            if not isinstance(pid, str) or pid in seen:
                continue
            record = by_pid.get(pid)
            if record is None:
                missing.append(pid)
                continue
            _verify_record_matches_binding(record, doc, planned)
            seen.add(pid)
            selected.append(record)
    return selected, missing


def read_repair_participation(
    *, store: Any, job_id: str, request_fingerprint: str, index_path: str | Path | None = None
) -> dict[str, Any]:
    """Read canonical participation for one RepairJobV1 (canonical store is authority)."""
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        _fail("invalid_query", "job_id must match ^tsk_[a-f0-9]{16}$")
    _hex(request_fingerprint, "request_fingerprint")
    records = _canonical_records(store)
    bindings = _load_bindings(store)
    selected_bindings = _select_bindings(
        bindings,
        job_ids=[job_id],
        snapshot_sha256=None,
        skill_library_sha256=None,
        case_id=None,
    )
    selected_bindings = [
        doc
        for doc in selected_bindings
        if doc["binding"].get("request_fingerprint") == request_fingerprint
    ]
    selected, missing = _selected_canonical(records, bindings, selected_bindings)
    validation = validate_repair_participation_index(store=store, index_path=index_path)
    unused: set[str] = set()
    for doc in selected_bindings:
        unused.update(str(item) for item in doc.get("unused_ids", []))
    return {
        "kind": READ_KIND,
        "schema_version": 1,
        "job_id": job_id,
        "request_fingerprint": request_fingerprint,
        "records": [dict(record) for record in selected],
        "unused_target_ids": sorted(unused),
        "missing_canonical_participation_ids": sorted(missing),
        "bindings_count": len(selected_bindings),
        "canonical_store_is_sole_authority": True,
        "projection": {
            "valid": validation["valid"],
            "issues": validation["issues"],
            "path": validation["projection_path"],
        },
        "claims": {
            "read_from_canonical_store": True,
            "secondary_index_not_trusted_as_authority": True,
            "no_provider_or_execution_call": True,
            "no_trust_root_or_p0_10_claim": True,
        },
    }


def list_repair_participation(
    *,
    store: Any,
    snapshot_sha256: str,
    skill_library_sha256: str | None = None,
    case_id: str | None = None,
    index_path: str | Path | None = None,
) -> dict[str, Any]:
    """List canonical participation for a memory snapshot/library (+ optional case)."""
    _hex(snapshot_sha256, "snapshot_sha256")
    if skill_library_sha256 is not None:
        _hex(skill_library_sha256, "skill_library_sha256")
    records = _canonical_records(store)
    bindings = _load_bindings(store)
    selected_bindings = _select_bindings(
        bindings,
        job_ids=None,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    selected, missing = _selected_canonical(records, bindings, selected_bindings)
    selected = [
        record
        for record in selected
        if record.get("snapshot_sha256") == snapshot_sha256
        and (case_id is None or record.get("case_id") == case_id)
    ]
    validation = validate_repair_participation_index(store=store, index_path=index_path)
    unused: set[str] = set()
    for doc in selected_bindings:
        unused.update(str(item) for item in doc.get("unused_ids", []))
    return {
        "kind": LIST_KIND,
        "schema_version": 1,
        "snapshot_sha256": snapshot_sha256,
        "skill_library_sha256": skill_library_sha256,
        "case_id": case_id,
        "records": [dict(record) for record in selected],
        "unused_target_ids": sorted(unused),
        "missing_canonical_participation_ids": sorted(missing),
        "bindings_count": len(selected_bindings),
        "projection": {
            "valid": validation["valid"],
            "issues": validation["issues"],
            "path": validation["projection_path"],
        },
        "canonical_store_is_sole_authority": True,
    }


def summarize_participation_for_experiment(
    *,
    store: Any,
    job_ids: Sequence[str] | None = None,
    snapshot_sha256: str | None = None,
    skill_library_sha256: str | None = None,
    case_id: str | None = None,
    index_path: str | Path | None = None,
) -> dict[str, Any]:
    """Stage-distinct experiment summary from canonical records + bindings; no double count."""
    if snapshot_sha256 is not None:
        _hex(snapshot_sha256, "snapshot_sha256")
    if skill_library_sha256 is not None:
        _hex(skill_library_sha256, "skill_library_sha256")
    records = _canonical_records(store)
    bindings = _load_bindings(store)
    selected_bindings = _select_bindings(
        bindings,
        job_ids=job_ids,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    selected, missing = _selected_canonical(records, bindings, selected_bindings)
    selected = [
        record
        for record in selected
        if (snapshot_sha256 is None or record.get("snapshot_sha256") == snapshot_sha256)
        and (case_id is None or record.get("case_id") == case_id)
    ]
    retrieved: set[tuple[str, str, str]] = set()
    unused: set[tuple[str, str, str]] = set()
    for doc in selected_bindings:
        binding = doc["binding"]
        job_key = (str(binding.get("job_id")), str(binding.get("request_fingerprint")))
        for item in doc.get("retrieved_ids", []):
            retrieved.add((*job_key, str(item)))
        for item in doc.get("unused_ids", []):
            unused.add((*job_key, str(item)))
    entered: set[tuple[str, str, str, str]] = set()
    referenced: set[tuple[str, str, str, str]] = set()
    affected: set[tuple[str, str, str, str]] = set()
    applied: set[tuple[str, str, str, str]] = set()
    verified: set[tuple[str, str, str, str]] = set()
    success: set[tuple[str, str, str, str]] = set()
    success_ids: list[str] = []
    for record in selected:
        target_key = (
            str(record.get("target_kind")),
            str(record.get("target_id")),
            str(record.get("case_id")),
        )
        job_key = (str(record.get("run_id")), target_key[0], target_key[1], target_key[2])
        if record.get("entered_prompt") is True:
            entered.add(job_key)
        if record.get("referenced") is True:
            referenced.add(job_key)
        if record.get("affected_plan") is True:
            affected.add(job_key)
        if record.get("applied") is True:
            applied.add(job_key)
        if record.get("verified") is True:
            verified.add(job_key)
        if record.get("success") is True:
            success.add(job_key)
            success_ids.append(str(record.get("participation_id")))
    validation = validate_repair_participation_index(store=store, index_path=index_path)
    counts = {
        "retrieved": len(retrieved),
        "entered": len(entered),
        "referenced": len(referenced),
        "affected_plan": len(affected),
        "applied": len(applied),
        "verified": len(verified),
        "success": len(success),
        "unused": len(unused),
        "canonical_participation_records": len(selected),
        "bindings": len(selected_bindings),
    }
    return {
        "kind": SUMMARY_KIND,
        "schema_version": 1,
        "filters": {
            "job_ids": list(job_ids) if job_ids is not None else None,
            "snapshot_sha256": snapshot_sha256,
            "skill_library_sha256": skill_library_sha256,
            "case_id": case_id,
        },
        "counts": counts,
        "success_participation_ids": sorted(success_ids),
        "unused_target_ids": sorted({item[2] for item in unused}),
        "missing_canonical_participation_ids": sorted(missing),
        "projection": {
            "valid": validation["valid"],
            "issues": validation["issues"],
            "path": validation["projection_path"],
        },
        "any_success": bool(success_ids),
        "claims": {
            "success_only_from_canonical_records": True,
            "empty_is_not_success": True,
            "no_double_count": True,
            "secondary_index_not_trusted_as_authority": True,
            "no_provider_or_execution_call": True,
            "no_trust_root_or_p0_10_claim": True,
        },
    }
