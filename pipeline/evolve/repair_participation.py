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
     injection_applied bool; skill_ids list; injected_skill_ids key is REQUIRED
     and must be present as an explicit list (an explicit empty list is valid)
     exactly equal to skill_ids; optional
     fingerprint with binary_sha256/contract_sha256 that must match the job;
     optional ledger_sha256/gate_ledger_sha256. Semantics: injection_applied=true
     with empty skill_ids/injected_skill_ids (exact empty match) is valid (no
     skills injected); injection_applied=false with empty skill_ids/
     injected_skill_ids is valid (nothing injected, nothing unused);
     injection_applied=false with non-empty skill_ids treats every listed skill
     as unused (never entered prompt). Missing injected_skill_ids key or any
     mismatch between injected_skill_ids and skill_ids (including [] vs
     non-empty, or non-empty vs []) fails invalid_gated_prompt.
   * memory_hints_provenance: snapshot_sha256 (canonical memory snapshot),
     optional skill_library_sha256, optional ledger_sha256/ledger_revision,
     prompt_hint_ids (hints that entered the prompt), optional
     retrieved_hint_ids/unused_hint_ids, optional prompt_block_sha256 (and
     prompt_block whose hash must match), optional hint_kinds (hint id ->
     episode|skill; default episode). Skill targets require a memory
     snapshot/library binding.
3. verifier - independent verifier verdict/proof binding: strict allowlist.
   Semantic identity fields: job_id, request_fingerprint, prompt_sha256,
   plan_application_sha256, case_id (canonical slug), verdict in
   verified|rejected|unverified, proof_sha256 (64-hex for verified), and
   proof_ref (optional). proof_ref is non-semantic for identity: for verified
   verdicts its canonical stored value is derived as
   "verifier-proof:<proof_sha256>" (logical evidence is identified by the proof
   hash; local/temp path or URL variation cannot split/conflict an event); for
   non-verified verdicts it is canonical None. The non-semantic allowlist is
   EXACT and closed: verified_at, checked_at, timestamp, created_at, proof_path,
   proof_file, local_path, artifact_path, verification_path, verifier_run_id,
   host, hostname, cwd, tmp_path. Only these exact names (plus the semantic
   fields listed above) are accepted; they are excluded from identity/binding/
   participation IDs. There is no suffix/token heuristic: arbitrary names such
   as foo_path, random_time, custom_at, evil_host or extra_url are unknown and
   rejected with invalid_verifier, as is every other field not in the allowlist.
   For verified a non-empty verification_proof_bytes whose SHA-256 equals
   proof_sha256 is required. Revoked proof hashes (revoked_proof_sha256s or
   store lifecycle) are rejected.
4. plan_application - plan-applied evidence: job_id, request_fingerprint,
   prompt_sha256, case_id, plan_sha256 (64-hex), applied bool,
   applied_skill_ids/applied_hint_ids. case_id and all target IDs are validated
   as canonical slugs before any WAL/persistence; applied targets must be a
   subset of entered prompt targets. Invalid slugs fail before binding WAL or
   canonical writes; canonical ExperienceMemoryError codes are mapped to
   RepairParticipationError codes, never leaked raw.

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
- Canonical store is the sole authority. Every persisted record is bound to
  job_id/request_fingerprint, gate/ledger revisions, gate snapshot SHA, memory
  snapshot/library SHA, gate ledger SHA, prompt SHA, plan application SHA,
  verifier verdict/proof hash, and timestamp through deterministic
  participation ids, canonical participation records and the append-only
  derived repair-participation index (default
  <store.root>/repair_participation_index.jsonl, never authoritative).
- Canonical record run_id format:
  repairjob:<job_id>:<case_id>:<request_fingerprint>:<binding_sha256>:<library_sha256|none>
  (case_id itself may contain ':'; parsing anchors fixed job/hex fields at both
  ends). The record's participation_id is recomputed from
  (binding_sha256, target_kind, target_id) and checked on every load. Readers,
  list, summarize, validate and rebuild discover canonical participation
  records from the canonical store/index independently of the binding WAL.
- Binding WAL (default <store.root>/repair_participation_bindings/job-<binding_sha256>.json)
  is a non-authoritative recovery/correlation hint only. Each read/list/
  summarize/validate/rebuild cross-checks WAL job_id/request_fingerprint/case_id/
  binding hash/filename/planned participation IDs/record fields against canonical
  records. A tampered/forged WAL (including recomputed hash/ID/filename) fails
  closed for the forged query and makes validation invalid and rebuild reject;
  the original canonical records remain readable. Missing WAL does not erase
  canonical records: readers return the canonical records with explicit
  recovery_issues code binding_wal_missing; corrupt WAL is reported as
  binding_corrupt recovery issue and still does not hide canonical records.
  A missing canonical record is distinct: canonical_participation_missing (never
  a WAL code and never silently treated as an empty success). True
  crash-before-commit WAL-only hints surface orphan_binding and missing ids.
  Per-binding fcntl locks make WAL check/write atomic; concurrent differing
  writers yield binding_conflict with no last-writer-wins.
- Readers/list/summarize accept an explicit trusted now from the adapter
  contract (caller/wall-clock now is accepted only as that adapter-provided
  clock; it is not cryptographic time). History is immutable: revoked/expired/
  quarantined/stale records remain returned (or counted as historical) with
  original canonical fields plus effective lifecycle fields: lifecycle_status,
  lifecycle_effective, effective_success, effective_verified, reuse_allowed,
  lifecycle_reasons, historical_immutable and status booleans. Effective counts/
  success/any_success use active-only effective status; historical_counts and
  historical_success_participation_ids retain raw history. Lifecycle changes
  after commit are valid (validation stays valid and never reports
  canonical_store_corrupt/extra_projection_entry). Duplicate, out-of-order or
  conflicting lifecycle event histories fail closed with lifecycle_event_duplicate/
  lifecycle_event_out_of_order/lifecycle_event_conflict; reuse after revoke
  fails memory_revoked. No state is rewritten on revocation/expiry/quarantine.
- Supported provenance combinations: evolve_injection_provenance + memory_hints_provenance
  (primary supported path); memory-only (no evolve provenance) is rejected
  (gate_revision_required); evolve-only is accepted only when it produces no
  entered memory targets (all skills unused/skipped) and the gate snapshot is
  used as memory snapshot; plans requiring a memory prompt block with no memory
  provenance fail prompt_block_required. No standalone memory-only integration.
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
- Idempotent/replay-safe: deterministic participation ids; verifier identity
  uses only the strict semantic allowlist (exact closed non-semantic allowlist
  verified_at/proof_path/local_path/... excluded; verified proof_ref
  canonicalized to proof hash; unknown fields including *_path/*_time/*_at/
  *_host/*_url rejected invalid_verifier); an existing
  canonical record with identical stable evidence/binding is returned as
  replayed=true; conflicting reuse of an id/record hash raises. Replay writes
  no duplicate canonical record, no duplicate projection entry, and never
  duplicates an identical participation WAL. Changing a real identity field
  (job/request/prompt/plan/case/verdict/proof) yields a distinct event or a
  fail-closed error, never a silent replay. The append-only index never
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
  proof, malformed/unknown verifier fields, unsupported provenance combinations,
  missing/injected-skill-list mismatch, invalid case/target slugs, applied-but-not-
  entered targets, missing target in canonical store, unknown/expired memory
  snapshot or skill library, malformed provenance, lifecycle event conflicts,
  tampered WAL (binding_mismatch), and conflicting participation/index records.
  Recovery issue codes: binding_wal_missing, binding_corrupt, orphan_binding,
  canonical_participation_missing (WAL/recovery vs canonical are distinct).
- Result claims are evidence-based: claims.participation_recorded is true only
  when at least one canonical participation record was actually recorded/returned
  (zero records => false); claims.canonical_store_is_sole_authority is asserted
  only because readers/rebuild/validate derive from canonical records and WAL is
  cross-checked as non-authoritative. API is JSON-shaped and stdlib/evolve only;
  limits: no exactly-once/durable-outbox/rollback claim, no trust-root/P0-10/
  acceptance claim, no provider/verifier/guest/execution call, no authentication
  of caller-supplied provenance beyond internal consistency under the trusted
  adapter contract.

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
_SLUG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
_VERIFIER_SEMANTIC_FIELDS = {
    "job_id",
    "request_fingerprint",
    "prompt_sha256",
    "plan_application_sha256",
    "case_id",
    "verdict",
    "proof_sha256",
    "proof_ref",
}
_VERIFIER_NONSEMANTIC_FIELDS = {
    "verified_at",
    "checked_at",
    "timestamp",
    "created_at",
    "proof_path",
    "proof_file",
    "local_path",
    "artifact_path",
    "verification_path",
    "verifier_run_id",
    "host",
    "hostname",
    "cwd",
    "tmp_path",
}
_VERIFIER_ALLOWED_FIELDS = _VERIFIER_SEMANTIC_FIELDS | _VERIFIER_NONSEMANTIC_FIELDS
_LIFECYCLE_EVENT_STATUSES = ("stale", "expired", "quarantined", "revoked")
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


def _require_slug(value: Any, label: str, code: str = "invalid_field") -> str:
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        _fail(code, f"{label} must be a valid canonical slug")
    return value


def _run_id(
    job_id: str, case_id: str, request_fingerprint: str, binding_sha: str, library_sha: str | None
) -> str:
    # Canonical record run_id binds job/request/case, stable binding digest and
    # the optional skill-library digest; readers derive identity without WAL.
    return (
        f"repairjob:{job_id}:{case_id}:{request_fingerprint}:{binding_sha}:{library_sha or 'none'}"
    )


def _parse_run_id(run_id: Any) -> dict[str, Any]:
    if not isinstance(run_id, str) or not run_id.startswith("repairjob:"):
        _fail("canonical_record_corrupt", "participation run_id is not a repairjob binding")
    parts = run_id.split(":")
    if len(parts) < 3:
        _fail("canonical_record_corrupt", "malformed repairjob run_id")
    job_id = parts[1]
    if not _JOB_ID.fullmatch(job_id):
        _fail("canonical_record_corrupt", "run_id job_id invalid")
    library_token = parts[-1]
    if (
        len(parts) >= 6
        and _HEX64.fullmatch(parts[-2])
        and _HEX64.fullmatch(parts[-3])
        and (library_token == "none" or _HEX64.fullmatch(library_token))
    ):
        binding_sha = parts[-2]
        request_fingerprint = parts[-3]
        case_id = ":".join(parts[2:-3])
        library_sha = None if library_token == "none" else library_token
        if not case_id:
            _fail("canonical_record_corrupt", "run_id case_id empty")
        return {
            "job_id": job_id,
            "case_id": case_id,
            "request_fingerprint": request_fingerprint,
            "binding_sha256": binding_sha,
            "library_sha256": library_sha,
            "legacy": False,
        }
    if len(parts) >= 5 and _HEX64.fullmatch(parts[-1]) and _HEX64.fullmatch(parts[-2]):
        # Compatibility with the earlier v1.2 run_id (no library token).
        binding_sha = parts[-1]
        request_fingerprint = parts[-2]
        case_id = ":".join(parts[2:-2])
        if not case_id:
            _fail("canonical_record_corrupt", "run_id case_id empty")
        return {
            "job_id": job_id,
            "case_id": case_id,
            "request_fingerprint": request_fingerprint,
            "binding_sha256": binding_sha,
            "library_sha256": None,
            "legacy": False,
        }
    case_id = ":".join(parts[2:])
    if not case_id:
        _fail("canonical_record_corrupt", "run_id case_id empty")
    return {
        "job_id": job_id,
        "case_id": case_id,
        "request_fingerprint": None,
        "binding_sha256": None,
        "library_sha256": None,
        "legacy": True,
    }


def _require_nonempty_hex_list(value: Any, label: str) -> list[str]:
    return [_hex(item, f"{label}[{i}]") for i, item in enumerate(value)]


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
        skill_ids = [
            _require_slug(item, "evolve.skill_ids entry", "invalid_gated_prompt")
            for item in skill_ids
        ]
        retrieved_ids.update(skill_ids)
        if "injected_skill_ids" not in evolve or evolve.get("injected_skill_ids") is None:
            _fail(
                "invalid_gated_prompt",
                "evolve.injected_skill_ids key is required (explicit empty list allowed)",
            )
        injected_skill_ids = _str_list(
            evolve.get("injected_skill_ids"), "evolve.injected_skill_ids"
        )
        injected_skill_ids = [
            _require_slug(item, "evolve.injected_skill_ids entry", "invalid_gated_prompt")
            for item in injected_skill_ids
        ]
        if injected_skill_ids != skill_ids:
            _fail(
                "invalid_gated_prompt",
                "injected_skill_ids must exactly match skill_ids (including empty lists)",
            )
        if not injection_applied:
            # Injection skipped: any listed skill IDs are unused (never entered);
            # an empty skill_ids list is valid here (including false+empty exact match).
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
        hint_ids = [
            _require_slug(item, "memory.prompt_hint_ids entry", "invalid_gated_prompt")
            for item in hint_ids
        ]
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
        for item in retrieved:
            _require_slug(item, "memory.retrieved_hint_ids entry", "invalid_gated_prompt")
        retrieved_ids.update(retrieved)
        retrieved_ids.update(hint_ids)
        skipped = set(_str_list(memory.get("unused_hint_ids"), "memory.unused_hint_ids"))
        for item in skipped:
            _require_slug(item, "memory.unused_hint_ids entry", "invalid_gated_prompt")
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
    case_id = _require_slug(plan.get("case_id"), "plan_application.case_id", "invalid_plan")
    plan_sha = _hex(plan.get("plan_sha256"), "plan_application.plan_sha256")
    applied = _require_bool(plan.get("applied"), "plan_application.applied")
    skill_ids = _str_list(plan.get("applied_skill_ids"), "plan_application.applied_skill_ids")
    skill_ids = [
        _require_slug(item, "plan_application.applied_skill_ids entry", "invalid_plan")
        for item in skill_ids
    ]
    hint_ids = _str_list(plan.get("applied_hint_ids"), "plan_application.applied_hint_ids")
    hint_ids = [
        _require_slug(item, "plan_application.applied_hint_ids entry", "invalid_plan")
        for item in hint_ids
    ]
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
    """Validate verifier evidence with an exact closed allowlist.

    Semantic identity fields: job_id, request_fingerprint, prompt_sha256,
    plan_application_sha256, case_id, verdict, proof_sha256 and logical
    proof_ref. Non-semantic fields are accepted only when their exact name is
    in _VERIFIER_NONSEMANTIC_FIELDS (verified_at, proof_path, local_path, ...)
    and are excluded from identity. There is no suffix/token heuristic: all
    other fields, including foo_path/random_time/custom_at/evil_host/extra_url,
    are rejected with invalid_verifier. For verified verdicts canonical
    proof_ref is derived from proof_sha256 so path/URL variation cannot split
    or conflict logical events.
    """
    if not isinstance(verifier, Mapping):
        _fail("invalid_verifier", "verifier must be an object")
    _reject_hidden_truth(verifier, "verifier")
    unknown_fields = sorted(set(verifier) - _VERIFIER_ALLOWED_FIELDS)
    if unknown_fields:
        _fail("invalid_verifier", f"unknown verifier field(s): {unknown_fields}")
    if verifier.get("job_id") != job["job_id"]:
        _fail("cross_job", "verifier.job_id does not match job")
    if verifier.get("request_fingerprint") != job["request_fingerprint"]:
        _fail("cross_job", "verifier.request_fingerprint does not match job")
    if verifier.get("prompt_sha256") != prompt_sha:
        _fail("prompt_sha256_mismatch", "verifier.prompt_sha256 mismatch")
    if verifier.get("plan_application_sha256") != plan["plan_sha256"]:
        _fail("plan_binding_mismatch", "verifier.plan_application_sha256 mismatch")
    case_id = _require_slug(verifier.get("case_id"), "verifier.case_id", "invalid_verifier")
    if case_id != plan["case_id"]:
        _fail("cross_target", "verifier.case_id does not match plan case_id")
    verdict = verifier.get("verdict")
    if verdict not in VERDICT_VALUES:
        _fail("invalid_verifier", "verdict must be verified, rejected, or unverified")
    raw_proof_ref = verifier.get("proof_ref", "repairjob-verifier-proof")
    proof_sha: str | None = None
    if verdict == "verified":
        proof_sha = _hex(verifier.get("proof_sha256"), "verifier.proof_sha256")
        if raw_proof_ref is not None and (
            not isinstance(raw_proof_ref, str) or not raw_proof_ref.strip()
        ):
            _fail("invalid_verifier", "proof_ref must be a non-empty string when present")
        if not isinstance(proof_bytes, bytes) or not proof_bytes:
            _fail("proof_bytes_required", "verified verdict requires verification_proof_bytes")
        if _sha256_bytes(proof_bytes) != proof_sha:
            _fail("proof_hash_mismatch", "verification_proof_bytes do not match proof_sha256")
        for item in revoked_proof_sha256s:
            if _hex(item, "revoked_proof_sha256s entry") == proof_sha:
                _fail("revoked_proof", proof_sha)
        # Stable logical reference: path/local/temp variation cannot change identity.
        proof_ref: str | None = f"verifier-proof:{proof_sha}"
    else:
        if proof_bytes is not None:
            _fail("invalid_verifier", "proof bytes are only allowed for verdict=verified")
        proof_sha = None
        proof_ref = None
    semantic = {
        "job_id": job["job_id"],
        "request_fingerprint": job["request_fingerprint"],
        "case_id": case_id,
        "prompt_sha256": prompt_sha,
        "plan_application_sha256": plan["plan_sha256"],
        "verdict": verdict,
        "proof_sha256": proof_sha,
    }
    return {
        "job_id": job["job_id"],
        "request_fingerprint": job["request_fingerprint"],
        "case_id": case_id,
        "verdict": verdict,
        "verified": verdict == "verified",
        "proof_ref": proof_ref,
        "proof_sha256": proof_sha,
        "verifier_binding_sha256": _sha256_json(semantic),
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


def _participation_id(binding: Mapping[str, Any] | str, target_kind: str, target_id: str) -> str:
    if isinstance(binding, str):
        binding_sha = _hex(binding, "binding_sha256")
    else:
        binding_sha = _sha256_json(_stable_binding(binding))
    # ID binds the stable canonical binding digest + target identity; it can be
    # recomputed from the canonical run_id binding digest + canonical target.
    digest = _sha256_json(
        {"binding_sha256": binding_sha, "target_kind": target_kind, "target_id": target_id}
    )
    return "part-" + digest[:16]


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


def _validate_lifecycle_events(events: Any, *, target_kind: str, target_sha256: str) -> None:
    """Fail closed on duplicate/out-of-order/conflicting lifecycle histories."""
    if not isinstance(events, list):
        _fail("lifecycle_event_invalid", "lifecycle_events must be a list")
    seen_ids: set[str] = set()
    seen_content: set[tuple[Any, ...]] = set()
    last_created: str | None = None
    last_status: str | None = None
    last_content: tuple[Any, ...] | None = None
    revoked_seen = False
    for event in events:
        if not isinstance(event, Mapping):
            _fail("lifecycle_event_invalid", "lifecycle event must be an object")
        if event.get("record_type", "lifecycle") != "lifecycle":
            _fail("lifecycle_event_invalid", "record_type must be lifecycle")
        status = event.get("status")
        if status not in _LIFECYCLE_EVENT_STATUSES:
            _fail("lifecycle_event_invalid", f"invalid lifecycle status {status!r}")
        created_at = event.get("created_at")
        if not isinstance(created_at, str) or not _UTC.fullmatch(created_at):
            _fail("lifecycle_event_invalid", "lifecycle event created_at invalid")
        if target_kind == "snapshot":
            if (
                event.get("snapshot_sha256") != target_sha256
                or event.get("library_sha256") is not None
            ):
                _fail("lifecycle_event_invalid", "snapshot lifecycle event target mismatch")
        elif target_kind == "library":
            if (
                event.get("library_sha256") != target_sha256
                or event.get("snapshot_sha256") is not None
            ):
                _fail("lifecycle_event_invalid", "library lifecycle event target mismatch")
        else:
            _fail("lifecycle_event_invalid", "unknown lifecycle target kind")
        proof = event.get("proof_sha256")
        if proof is not None and (not isinstance(proof, str) or not _HEX64.fullmatch(proof)):
            _fail("lifecycle_event_invalid", "lifecycle proof_sha256 invalid")
        content = (status, event.get("reason_code"), proof, created_at)
        event_id = event.get("record_sha256") or event.get("event_id")
        if isinstance(event_id, str) and event_id:
            if event_id in seen_ids:
                _fail("lifecycle_event_duplicate", event_id)
            seen_ids.add(event_id)
        if content in seen_content:
            _fail("lifecycle_event_duplicate", str(content))
        seen_content.add(content)
        if last_created is not None and created_at < last_created:
            _fail("lifecycle_event_out_of_order", f"{created_at} < {last_created}")
        if revoked_seen:
            _fail("lifecycle_event_conflict", "lifecycle event after revoked event")
        if last_created == created_at and last_status is not None and status != last_status:
            _fail("lifecycle_event_conflict", "same-timestamp conflicting lifecycle statuses")
        if last_created == created_at and last_status == status and last_content != content:
            _fail("lifecycle_event_conflict", "same-timestamp conflicting lifecycle details")
        if status == "revoked":
            revoked_seen = True
        last_created = created_at
        last_status = status
        last_content = content


def _lifecycle_status_for_target(
    store: Any,
    target_kind: str,
    target_sha256: str,
    now: str,
    cache: dict[tuple[str, str], dict[str, Any]],
) -> dict[str, Any]:
    key = (target_kind, target_sha256)
    if key in cache:
        return cache[key]
    kwargs = (
        {"snapshot_sha256": target_sha256}
        if target_kind == "snapshot"
        else {"library_sha256": target_sha256}
    )
    try:
        events = store.lifecycle_events(**kwargs)
    except canonical.ExperienceMemoryError as error:
        raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
    _validate_lifecycle_events(events, target_kind=target_kind, target_sha256=target_sha256)
    try:
        status = store.memory_lifecycle_status(**kwargs, now=now)
    except canonical.ExperienceMemoryError as error:
        code = getattr(error, "code", "")
        if "snapshot" in code:
            _fail("unknown_memory_snapshot", str(error))
        if "library" in code:
            _fail("unknown_memory_library", str(error))
        raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
    if not isinstance(status, Mapping) or status.get("status") not in (
        "active",
        "stale",
        "expired",
        "quarantined",
        "revoked",
    ):
        _fail("lifecycle_event_invalid", "unexpected memory lifecycle status")
    cache[key] = dict(status)
    return cache[key]


def _record_lifecycle(
    store: Any,
    record: Mapping[str, Any],
    now: str,
    cache: dict[tuple[str, str], dict[str, Any]],
    *,
    library_sha256: str | None = None,
) -> dict[str, Any]:
    snapshot_status = _lifecycle_status_for_target(
        store, "snapshot", str(record["snapshot_sha256"]), now, cache
    )
    library_sha = record.get("skill_library_sha256") or library_sha256
    statuses = [snapshot_status]
    if library_sha is not None:
        statuses.append(
            _lifecycle_status_for_target(store, "library", str(library_sha), now, cache)
        )
    worst = max(statuses, key=lambda item: LIFECYCLE_PRECEDENCE.get(str(item.get("status")), 0))
    status = str(worst["status"])
    reasons = []
    for item in statuses:
        for reason in item.get("reasons", []) or []:
            if isinstance(reason, Mapping):
                entry = dict(reason)
                if entry not in reasons:
                    reasons.append(entry)
    return {"status": status, "reasons": reasons, "effective": status == "active"}


def _check_lifecycle(store: Any, snapshot_sha: str, library_sha: str | None, now: str) -> None:
    """Only active snapshots/libraries may be used; invalid event histories fail closed."""
    cache: dict[tuple[str, str], dict[str, Any]] = {}
    statuses: list[str] = []
    snapshot_status = _lifecycle_status_for_target(store, "snapshot", snapshot_sha, now, cache)[
        "status"
    ]
    if snapshot_status != "active":
        statuses.append(str(snapshot_status))
    if library_sha is not None:
        library_status = _lifecycle_status_for_target(store, "library", library_sha, now, cache)[
            "status"
        ]
        if library_status != "active":
            statuses.append(str(library_status))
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


def _binding_lock_path(store: Any, binding_id: str) -> Path:
    directory = _binding_dir(store)
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f".job-{binding_id}.lock"


@contextlib.contextmanager
def _per_binding_lock(store: Any, binding_id: str) -> Iterator[None]:
    path = _binding_lock_path(store, binding_id)
    with path.open("a+b") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _write_binding(store: Any, binding_doc: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Write or verify the non-authoritative binding WAL under a per-binding lock.

    The lock closes the check-then-write race: two concurrent writers for the
    same logical binding cannot both pass the existence check and silently
    overwrite each other; the loser observes the committed hint and fails with
    binding_conflict if it differs.
    """
    directory = _binding_dir(store)
    directory.mkdir(parents=True, exist_ok=True)
    binding_id = binding_doc["binding_id"]
    path = directory / f"job-{binding_id}.json"
    with _per_binding_lock(store, binding_id):
        if path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                raise RepairParticipationError(
                    "binding_corrupt", f"cannot read binding: {error}"
                ) from error
            existing_binding = existing.get("binding", {}) if isinstance(existing, Mapping) else {}
            new_binding = binding_doc.get("binding", {})
            existing_semantic = (
                {k: v for k, v in existing_binding.items() if k != "created_at"}
                if isinstance(existing_binding, Mapping)
                else existing_binding
            )
            new_semantic = (
                {k: v for k, v in new_binding.items() if k != "created_at"}
                if isinstance(new_binding, Mapping)
                else new_binding
            )
            if (
                not isinstance(existing, Mapping)
                or existing.get("kind") != BINDING_KIND
                or existing.get("binding_id") != binding_doc["binding_id"]
                or existing.get("binding_sha256") != binding_doc["binding_sha256"]
                or existing.get("planned") != binding_doc["planned"]
                or existing.get("retrieved_ids") != binding_doc["retrieved_ids"]
                or existing.get("entered_ids") != binding_doc["entered_ids"]
                or existing.get("unused_ids") != binding_doc["unused_ids"]
                or existing_semantic != new_semantic
            ):
                _fail("binding_conflict", binding_id)
            return dict(existing), True
        _write_atomic(path, (_canonical_json(binding_doc) + "\n").encode("utf-8"))
        return binding_doc, False


def _rewrite_binding_created_at(
    store: Any, binding_doc: dict[str, Any], created_at: str
) -> dict[str, Any]:
    """Converge WAL created_at to the canonical first-commit time under lock."""
    binding_id = binding_doc["binding_id"]
    path = _binding_dir(store) / f"job-{binding_id}.json"
    with _per_binding_lock(store, binding_id):
        if not path.exists():
            raise RepairParticipationError("binding_corrupt", "binding disappeared during commit")
        current = json.loads(path.read_text(encoding="utf-8"))
        if current.get("kind") != BINDING_KIND or current.get("binding_id") != binding_id:
            raise RepairParticipationError("binding_conflict", binding_id)
        binding = {**current.get("binding", {}), "created_at": created_at}
        updated = {**current, "binding": binding, "created_at": created_at}
        _write_atomic(path, (_canonical_json(updated) + "\n").encode("utf-8"))
        return updated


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


def _projection_entry(record: Mapping[str, Any], identity: Mapping[str, Any]) -> dict[str, Any]:
    """Derived projection entry from immutable canonical record + canonical run_id identity."""
    return {
        "kind": INDEX_KIND,
        "schema_version": 1,
        "derived": True,
        "participation_id": record["participation_id"],
        "record_sha256": record["record_sha256"],
        "binding_id": identity["binding_sha256"],
        "binding_sha256": identity["binding_sha256"],
        "job_id": identity["job_id"],
        "request_fingerprint": identity["request_fingerprint"],
        "snapshot_sha256": record["snapshot_sha256"],
        "skill_library_sha256": record.get("skill_library_sha256"),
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


def _record_identity(record: Mapping[str, Any]) -> dict[str, Any]:
    identity = _parse_run_id(record.get("run_id"))
    if identity["case_id"] != record.get("case_id"):
        _fail("canonical_record_corrupt", "run_id case_id does not match canonical case_id")
    if not identity["legacy"]:
        expected_pid = _participation_id(
            identity["binding_sha256"], str(record["target_kind"]), str(record["target_id"])
        )
        if expected_pid != record.get("participation_id"):
            _fail(
                "canonical_record_corrupt",
                "participation_id does not match canonical binding/target",
            )
        ident_library = identity.get("library_sha256")
        rec_library = record.get("skill_library_sha256")
        if record.get("target_kind") == "skill":
            if rec_library != ident_library:
                _fail(
                    "canonical_record_corrupt",
                    "run_id library binding does not match canonical skill library",
                )
        elif rec_library is not None:
            _fail(
                "canonical_record_corrupt", "episode record must not carry a skill library binding"
            )
        identity = {
            **identity,
            "library_sha256": ident_library if ident_library is not None else rec_library,
        }
    return identity


def _load_inactive_canonical_record(
    store: Any, participation_id: str, index_entries: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    """Load immutable canonical history for a non-active record with full integrity checks.

    The canonical store's public loader enforces active lifecycle; readers need the
    original immutable record plus effective lifecycle status, so this reconstructs
    the canonical-bound bytes from the store index and validates them against the
    canonical record hash/proof before returning.
    """
    entry = next(
        (
            item
            for item in index_entries
            if item.get("record_type") == "participation"
            and item.get("participation_id") == participation_id
        ),
        None,
    )
    if entry is None:
        _fail("canonical_participation_missing", participation_id)
    required = {
        "record_type",
        "index_seq",
        "prev_record_sha256",
        "record_sha256",
        "participation_id",
        "participation_record_sha256",
        "snapshot_sha256",
        "skill_library_sha256",
        "target_kind",
        "target_id",
        "case_id",
        "run_id",
        "entered_prompt",
        "referenced",
        "affected_plan",
        "applied",
        "verified",
        "success",
        "unused",
        "participation_file",
        "verification_proof_sha256",
        "verification_proof_file",
    }
    if not isinstance(entry, Mapping) or set(entry) != required:
        _fail("canonical_record_corrupt", "participation index entry shape invalid")
    file_meta = entry.get("participation_file")
    if (
        not isinstance(file_meta, Mapping)
        or file_meta.get("path") != f"participation/{participation_id}.json"
    ):
        _fail("canonical_record_corrupt", "participation file path mismatch")
    if not isinstance(file_meta.get("sha256"), str) or not isinstance(
        file_meta.get("byte_length"), int
    ):
        _fail("canonical_record_corrupt", "participation file metadata invalid")
    path = Path(store.root) / str(file_meta["path"])
    try:
        raw = path.read_bytes()
    except OSError as error:
        _fail("canonical_participation_missing", f"{participation_id}: {error}")
    if len(raw) != file_meta["byte_length"] or _sha256_bytes(raw) != file_meta["sha256"]:
        _fail("canonical_record_corrupt", "participation file hash/length mismatch")
    try:
        record = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as error:
        _fail("canonical_record_corrupt", str(error))
    if not isinstance(record, dict):
        _fail("canonical_record_corrupt", "participation JSON is not an object")
    if raw != _canonical_json(record).encode("utf-8") + b"\n":
        _fail("canonical_record_corrupt", "participation JSON not canonical")
    try:
        validation = canonical.validate_participation_record(record)
    except canonical.ExperienceMemoryError as error:
        _fail("canonical_record_corrupt", str(error))
    if not isinstance(validation, Mapping) or validation.get("valid") is not True:
        _fail("canonical_record_corrupt", participation_id)
    if record.get("participation_id") != participation_id:
        _fail("canonical_record_corrupt", "participation id mismatch")
    if entry.get("participation_record_sha256") != record.get("record_sha256"):
        _fail("canonical_record_corrupt", "participation record hash projection mismatch")
    for key in (
        "snapshot_sha256",
        "skill_library_sha256",
        "target_kind",
        "target_id",
        "case_id",
        "run_id",
        "entered_prompt",
        "referenced",
        "affected_plan",
        "applied",
        "verified",
        "success",
        "unused",
    ):
        if entry.get(key) != record.get(key):
            _fail("canonical_record_corrupt", f"participation index {key} mismatch")
    proof = record.get("verification_proof")
    if record.get("verified") is True:
        if not isinstance(proof, Mapping):
            _fail("canonical_record_corrupt", "proof missing")
        proof_hash = proof.get("proof_sha256")
        if entry.get("verification_proof_sha256") != proof_hash:
            _fail("canonical_record_corrupt", "proof hash projection mismatch")
        proof_meta = entry.get("verification_proof_file")
        if (
            not isinstance(proof_meta, Mapping)
            or proof_meta.get("path") != f"proofs/{proof_hash}.bin"
        ):
            _fail("canonical_record_corrupt", "proof file path mismatch")
        try:
            proof_bytes = (Path(store.root) / str(proof_meta["path"])).read_bytes()
        except OSError as error:
            _fail("canonical_record_corrupt", f"proof unreadable: {error}")
        if not proof_bytes or _sha256_bytes(proof_bytes) != proof_hash:
            _fail("canonical_record_corrupt", "verification proof mismatch")
    else:
        if (
            entry.get("verification_proof_sha256") is not None
            or entry.get("verification_proof_file") is not None
        ):
            _fail("canonical_record_corrupt", "unexpected proof projection")
    return dict(record)


def _canonical_records(
    store: Any, *, now: str | None = None, include_lifecycle: bool = True
) -> list[dict[str, Any]]:
    """Discover canonical participation records independently of the binding WAL.

    Records are loaded from the canonical store/index; for records whose lifecycle
    is no longer active (revoked/expired/quarantined/stale) the immutable bytes are
    loaded and validated directly, then enriched with effective lifecycle status.
    """
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    index_entries = _store_index_records(store)
    participation_entries = [
        item for item in index_entries if item.get("record_type") == "participation"
    ]
    records: list[dict[str, Any]] = []
    lifecycle_cache: dict[tuple[str, str], dict[str, Any]] = {}
    lifecycle_codes = {
        "memory_revoked",
        "memory_quarantined",
        "memory_expired",
        "memory_stale",
        "memory_not_active",
    }
    for item in participation_entries:
        pid = item.get("participation_id")
        if not isinstance(pid, str) or not pid:
            raise RepairParticipationError("canonical_record_corrupt", "bad participation id")
        record: dict[str, Any] | None = None
        file_meta = item.get("participation_file")
        if isinstance(file_meta, Mapping):
            rel = file_meta.get("path")
            if isinstance(rel, str) and not (Path(store.root) / rel).exists():
                raise RepairParticipationError(
                    "canonical_participation_missing",
                    f"{pid}: canonical participation file missing",
                )
        try:
            record = dict(store.load_participation(pid, now=effective_now))
        except canonical.ExperienceMemoryError as error:
            code = getattr(error, "code", "")
            if code in lifecycle_codes:
                record = _load_inactive_canonical_record(store, pid, index_entries)
            elif code == "participation_not_found":
                raise RepairParticipationError("canonical_participation_missing", pid) from error
            else:
                raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
        except RepairParticipationError:
            raise
        except Exception as error:  # noqa: BLE001
            raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
        if record is None:
            raise RepairParticipationError("canonical_participation_missing", pid)
        try:
            validation = canonical.validate_participation_record(record)
        except canonical.ExperienceMemoryError as error:
            raise RepairParticipationError("canonical_record_corrupt", str(error)) from error
        if not isinstance(validation, Mapping) or validation.get("valid") is not True:
            raise RepairParticipationError("canonical_record_corrupt", pid)
        identity = _record_identity(record)
        if include_lifecycle:
            lifecycle = _record_lifecycle(
                store,
                record,
                effective_now,
                lifecycle_cache,
                library_sha256=identity.get("library_sha256"),
            )
            record["lifecycle_status"] = lifecycle["status"]
            record["lifecycle_effective"] = lifecycle["effective"]
            record["effective_success"] = bool(lifecycle["effective"] and record.get("success"))
            record["effective_verified"] = bool(lifecycle["effective"] and record.get("verified"))
            record["reuse_allowed"] = lifecycle["effective"]
            record["lifecycle_reasons"] = lifecycle["reasons"]
            record["historical_immutable"] = True
            record["revoked"] = lifecycle["status"] == "revoked"
            record["expired"] = lifecycle["status"] == "expired"
            record["quarantined"] = lifecycle["status"] == "quarantined"
            record["stale"] = lifecycle["status"] == "stale"
        record["_identity"] = identity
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
            or doc.get("binding_sha256") != doc.get("binding_id")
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


def _cross_check_bindings(
    records: Sequence[dict[str, Any]], bindings: Mapping[str, Mapping[str, Any]]
) -> dict[str, Any]:
    """Cross-check non-authoritative WAL claims against canonical record identity/fields."""
    by_pid = {record["participation_id"]: record for record in records}
    by_binding: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        identity = record.get("_identity") or _record_identity(record)
        if identity.get("binding_sha256"):
            by_binding.setdefault(identity["binding_sha256"], []).append(record)
    issues: list[dict[str, Any]] = []
    tampered: set[str] = set()
    orphan_ids: set[str] = set()
    missing_pids: set[str] = set()
    valid_ids: set[str] = set()
    for binding_id, doc in bindings.items():
        binding = doc.get("binding", {})
        planned = doc.get("planned", [])
        planned_pids: list[str] = []
        malformed = False
        for planned_item in planned:
            if not isinstance(planned_item, Mapping) or not isinstance(
                planned_item.get("participation_id"), str
            ):
                malformed = True
                break
            planned_pids.append(planned_item["participation_id"])
        if malformed:
            issues.append(
                {
                    "code": "binding_mismatch",
                    "binding_id": binding_id,
                    "detail": "malformed planned entries",
                }
            )
            tampered.add(binding_id)
            continue
        group = by_binding.get(binding_id, [])
        if not group:
            if records:
                matching_job = any(
                    (record.get("_identity") or _record_identity(record)).get("job_id")
                    == binding.get("job_id")
                    and (record.get("_identity") or _record_identity(record)).get(
                        "request_fingerprint"
                    )
                    == binding.get("request_fingerprint")
                    and record.get("case_id") == binding.get("case_id")
                    for record in records
                )
                if matching_job:
                    # Same canonical job/request/case exists but its records for this
                    # binding are absent: missing canonical record(s), not a WAL error.
                    for pid in planned_pids or [None]:
                        issues.append(
                            {
                                "code": "canonical_participation_missing",
                                "binding_id": binding_id,
                                "participation_id": pid,
                            }
                        )
                        if isinstance(pid, str):
                            missing_pids.add(pid)
                else:
                    # Canonical participation exists for other identities but this WAL
                    # binding has no canonical group: forged/tampered binding.
                    issues.append(
                        {
                            "code": "binding_mismatch",
                            "binding_id": binding_id,
                            "participation_id": planned_pids[0] if planned_pids else None,
                            "detail": (
                                "WAL binding has no canonical group while canonical records exist"
                            ),
                        }
                    )
                    tampered.add(binding_id)
            else:
                # True crash-before-commit orphan hint (no canonical records yet).
                for pid in planned_pids or [None]:
                    issues.append(
                        {
                            "code": "orphan_binding",
                            "binding_id": binding_id,
                            "participation_id": pid,
                        }
                    )
                    if isinstance(pid, str):
                        missing_pids.add(pid)
                orphan_ids.add(binding_id)
            continue
        mismatch = False
        mismatch_pid: str | None = None
        if (
            _sha256_json(_stable_binding(binding)) != binding_id
            or doc.get("binding_id") != binding_id
        ):
            mismatch = True
        group_pids = {record["participation_id"] for record in group}
        if group_pids - set(planned_pids):
            mismatch = True
            mismatch_pid = next(iter(group_pids - set(planned_pids)), None)
        planned_by_pid = {p["participation_id"]: p for p in planned}
        group_by_pid = {r["participation_id"]: r for r in group}
        for pid, planned_item in planned_by_pid.items():
            record = by_pid.get(pid)
            if record is None:
                issues.append(
                    {
                        "code": "canonical_participation_missing",
                        "binding_id": binding_id,
                        "participation_id": pid,
                    }
                )
                missing_pids.add(pid)
                continue
            if pid not in group_by_pid:
                issues.append(
                    {
                        "code": "binding_mismatch",
                        "binding_id": binding_id,
                        "participation_id": pid,
                        "detail": "canonical record binding identity mismatch",
                    }
                )
                tampered.add(binding_id)
                mismatch = True
                mismatch_pid = pid
                continue
            identity = record.get("_identity") or _record_identity(record)
            if (
                identity.get("job_id") != binding.get("job_id")
                or identity.get("request_fingerprint") != binding.get("request_fingerprint")
                or identity.get("case_id") != binding.get("case_id")
                or identity.get("case_id") != record.get("case_id")
                or identity.get("binding_sha256") != binding_id
            ):
                mismatch = True
                mismatch_pid = pid
            expected = {
                "target_kind": planned_item.get("target_kind"),
                "target_id": planned_item.get("target_id"),
                "entered_prompt": planned_item.get("entered_prompt"),
                "applied": planned_item.get("applied"),
                "verified": planned_item.get("verified"),
                "success": planned_item.get("success"),
            }
            actual = {key: record.get(key) for key in expected}
            if actual != expected:
                mismatch = True
                mismatch_pid = pid
            if (
                _participation_id(binding_id, str(record["target_kind"]), str(record["target_id"]))
                != pid
            ):
                mismatch = True
                mismatch_pid = pid
            ident_library = identity.get("library_sha256")
            library_mismatch = (
                ident_library != binding.get("skill_library_sha256")
                if record.get("target_kind") == "skill"
                else (
                    record.get("skill_library_sha256") is not None
                    or ident_library != binding.get("skill_library_sha256")
                )
            )
            if (
                record.get("snapshot_sha256") != binding.get("memory_snapshot_sha256")
                or library_mismatch
                or record.get("case_id") != binding.get("case_id")
                or record.get("created_at") != binding.get("created_at")
                or record.get("prompt_sha256") != binding.get("memory_prompt_block_sha256")
                or (record.get("verification_proof") or {}).get("proof_sha256")
                != (binding.get("proof_sha256") if record.get("verified") else None)
            ):
                mismatch = True
                mismatch_pid = pid
        if mismatch:
            issues.append(
                {
                    "code": "binding_mismatch",
                    "binding_id": binding_id,
                    "participation_id": mismatch_pid,
                }
            )
            tampered.add(binding_id)
        else:
            valid_ids.add(binding_id)
    return {
        "issues": issues,
        "tampered_ids": tampered,
        "orphan_ids": orphan_ids,
        "missing_pids": missing_pids,
        "valid_ids": valid_ids,
    }


def _derive_projection(
    records: list[dict[str, Any]], bindings: Mapping[str, Mapping[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Derive one projection entry per canonical record; WAL is never required."""
    analysis = _cross_check_bindings(records, bindings)
    entries = [
        _projection_entry(record, record.get("_identity") or _record_identity(record))
        for record in records
    ]
    return entries, analysis["issues"]


def _write_projection(path: Path, entries: list[dict[str, Any]]) -> None:
    ordered = sorted(entries, key=lambda entry: entry["participation_id"])
    payload = "".join(_canonical_json(entry) + "\n" for entry in ordered)
    _write_atomic(path, payload.encode("utf-8"))


def save_projection_entry(store: Any, index_path: str | Path | None, entry: dict[str, Any]) -> bool:
    """Append a canonical-derived projection entry under the projection lock (idempotent)."""
    path = _projection_path(store, index_path)
    with _projection_lock(path):
        entries, issues = _parse_projection(path)
        same = [
            item for item in entries if item.get("participation_id") == entry["participation_id"]
        ]
        preexisting_same = False
        if not issues and same:
            if same[0] == entry:
                preexisting_same = True
            else:
                issues.append({"code": "stale_projection_entry"})
        records = _canonical_records(store)
        derived = [
            _projection_entry(record, record.get("_identity") or _record_identity(record))
            for record in records
        ]
        by_pid = {item["participation_id"]: item for item in derived}
        if by_pid.get(entry["participation_id"]) != entry:
            _fail("projection_conflict", entry["participation_id"])
        _write_projection(path, derived)
        entries, issues = _parse_projection(path)
        same = [
            item for item in entries if item.get("participation_id") == entry["participation_id"]
        ]
        if same and same[0] == entry:
            return not preexisting_same
        _fail("projection_conflict", entry["participation_id"])


def _binding_state(store: Any, records: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Load WAL hints; classify missing/corrupt/tampered/orphan without hiding canonical records."""
    recovery: list[dict[str, Any]] = []
    try:
        bindings = _load_bindings(store)
    except RepairParticipationError as error:
        issue = {"code": "binding_corrupt", "detail": str(error)}
        return {
            "bindings": {},
            "analysis": {
                "issues": [issue],
                "tampered_ids": set(),
                "orphan_ids": set(),
                "missing_pids": set(),
                "valid_ids": set(),
            },
            "recovery_issues": [issue],
            "wal_status": "corrupt",
        }
    analysis = _cross_check_bindings(records, bindings)
    canonical_binding_ids = {
        (record.get("_identity") or _record_identity(record)).get("binding_sha256")
        for record in records
    }
    canonical_binding_ids.discard(None)
    if canonical_binding_ids - set(bindings):
        recovery.append(
            {
                "code": "binding_wal_missing",
                "detail": "canonical participation records have no binding WAL hint: "
                + ",".join(sorted(str(x) for x in (canonical_binding_ids - set(bindings)))),
            }
        )
    if analysis["tampered_ids"]:
        wal_status = "tampered"
    elif recovery:
        wal_status = "missing"
    elif bindings:
        wal_status = "present"
    else:
        wal_status = "missing"
    return {
        "bindings": bindings,
        "analysis": analysis,
        "recovery_issues": recovery,
        "wal_status": wal_status,
    }


def _query_binding_tampered(
    state: Mapping[str, Any], *, job_id: str, request_fingerprint: str, canonical_exists: bool
) -> list[str]:
    """Return tampered binding IDs claiming the query job/request."""
    bindings = state["bindings"]
    analysis = state["analysis"]
    hits: list[str] = []
    for binding_id in sorted(analysis["tampered_ids"]):
        doc = bindings.get(binding_id, {})
        binding = doc.get("binding", {}) if isinstance(doc, Mapping) else {}
        if (
            binding.get("job_id") == job_id
            and binding.get("request_fingerprint") == request_fingerprint
        ):
            hits.append(binding_id)
    if canonical_exists:
        for binding_id in sorted(analysis["orphan_ids"]):
            doc = bindings.get(binding_id, {})
            binding = doc.get("binding", {}) if isinstance(doc, Mapping) else {}
            if (
                binding.get("job_id") == job_id
                and binding.get("request_fingerprint") == request_fingerprint
            ):
                hits.append(binding_id)
    return hits


def _selected_records(
    records: Sequence[dict[str, Any]],
    *,
    job_ids: Sequence[str] | None = None,
    request_fingerprint: str | None = None,
    snapshot_sha256: str | None = None,
    skill_library_sha256: str | None = None,
    case_id: str | None = None,
) -> list[dict[str, Any]]:
    allowed_jobs = set(job_ids) if job_ids is not None else None
    selected: list[dict[str, Any]] = []
    for record in records:
        identity = record.get("_identity") or _record_identity(record)
        if allowed_jobs is not None and identity["job_id"] not in allowed_jobs:
            continue
        if request_fingerprint is not None:
            if (
                identity.get("request_fingerprint") is not None
                and identity["request_fingerprint"] != request_fingerprint
            ):
                continue
            if identity.get("legacy"):
                continue
        if snapshot_sha256 is not None and record.get("snapshot_sha256") != snapshot_sha256:
            continue
        effective_library = record.get("skill_library_sha256") or identity.get("library_sha256")
        if (
            skill_library_sha256 is not None
            and effective_library is not None
            and effective_library != skill_library_sha256
        ):
            continue
        if case_id is not None and record.get("case_id") != case_id:
            continue
        selected.append(record)
    return selected


def _public_record(record: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "_identity"}


def _lifecycle_counts(records: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for record in records:
        status = str(record.get("lifecycle_status", "unknown"))
        counts[status] = counts.get(status, 0) + 1
    return counts


def _matching_binding_docs(
    state: Mapping[str, Any],
    *,
    job_ids: Sequence[str] | None = None,
    request_fingerprint: str | None = None,
    snapshot_sha256: str | None = None,
    skill_library_sha256: str | None = None,
    case_id: str | None = None,
) -> list[dict[str, Any]]:
    allowed_jobs = set(job_ids) if job_ids is not None else None
    docs: list[dict[str, Any]] = []
    for _binding_id, doc in state["bindings"].items():
        binding = doc.get("binding", {})
        if allowed_jobs is not None and binding.get("job_id") not in allowed_jobs:
            continue
        if (
            request_fingerprint is not None
            and binding.get("request_fingerprint") != request_fingerprint
        ):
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
        docs.append(dict(doc))
    return docs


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
                "participation_id": _participation_id(binding_sha, target_kind, target_id),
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
        try:
            record = canonical.record_participation(
                snapshot_sha256=gated["memory_snapshot_sha256"],
                target_kind=target_kind,
                target_id=target_id,
                case_id=plan["case_id"],
                run_id=_run_id(
                    binding["job_id"],
                    binding["case_id"],
                    binding["request_fingerprint"],
                    binding_sha,
                    gated["skill_library_sha256"],
                ),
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
        except canonical.ExperienceMemoryError as error:
            _map_store_error(error)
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
            binding_doc = {
                **binding_doc_base,
                "binding": {**stable_binding, "created_at": fixed},
                "created_at": fixed,
            }
            binding_doc = _rewrite_binding_created_at(store, binding_doc, fixed)
            binding = binding_doc["binding"]
        entry = _projection_entry(stored_record, _record_identity(stored_record))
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
            "participation_recorded": bool(results),
            "success_requires_entered_applied_verified": True,
            "unused_never_success": True,
            "canonical_store_is_sole_authority": True,
            "binding_wal_is_non_authoritative": True,
            "secondary_index_is_derived": True,
            "no_provider_call": True,
            "no_verifier_call": True,
            "no_guest_or_execution_call": True,
            "no_job_run": True,
            "no_trust_root_or_p0_10_claim": True,
        },
    }


def validate_repair_participation_index(
    *, store: Any, index_path: str | Path | None = None, now: str | None = None
) -> dict[str, Any]:
    """Validate the derived projection against canonical records; WAL is non-authoritative."""
    path = _projection_path(store, index_path)
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    issues: list[dict[str, Any]] = []
    recovery_issues: list[dict[str, Any]] = []
    canonical_error: str | None = None
    records: list[dict[str, Any]] = []
    state: dict[str, Any] | None = None
    try:
        records = _canonical_records(store, now=effective_now)
    except RepairParticipationError as error:
        canonical_error = str(error)
        if error.code.startswith("lifecycle_event_"):
            code = error.code
        elif error.code == "canonical_participation_missing":
            code = "canonical_participation_missing"
        else:
            code = "canonical_store_corrupt"
        issues.append({"code": code, "detail": canonical_error})
    if canonical_error is None:
        state = _binding_state(store, records)
        issues.extend(state["analysis"]["issues"])
        recovery_issues.extend(state["recovery_issues"])
    derived: list[dict[str, Any]] = []
    if canonical_error is None:
        derived = [
            _projection_entry(record, record.get("_identity") or _record_identity(record))
            for record in records
        ]
    projection, projection_issues = _parse_projection(path)
    issues.extend(projection_issues)
    derived_map = {entry["participation_id"]: entry for entry in derived}
    projection_map: dict[str, dict[str, Any]] = {}
    for entry in projection:
        projection_map.setdefault(entry["participation_id"], entry)
    if canonical_error is None:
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
    lifecycle_counts: dict[str, int] = {}
    for record in records:
        status = str(record.get("lifecycle_status", "unknown"))
        lifecycle_counts[status] = lifecycle_counts.get(status, 0) + 1
    return {
        "kind": VALIDATION_KIND,
        "schema_version": 1,
        "valid": not issues,
        "issues": issues,
        "recovery_issues": recovery_issues,
        "canonical_participation_count": len(records),
        "binding_count": len(state["bindings"]) if state is not None else 0,
        "wal_status": state["wal_status"] if state is not None else "canonical_error",
        "derived_entry_count": len(derived),
        "projection_entry_count": len(projection),
        "projection_path": str(path),
        "lifecycle_counts": lifecycle_counts,
    }


def rebuild_repair_participation_projection(
    *, store: Any, index_path: str | Path | None = None, now: str | None = None
) -> dict[str, Any]:
    """Rebuild the derived projection from canonical records (WAL only cross-checked hint)."""
    path = _projection_path(store, index_path)
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    with _projection_lock(path):
        try:
            records = _canonical_records(store, now=effective_now)
        except RepairParticipationError as error:
            if error.code.startswith("lifecycle_event_"):
                raise
            if hasattr(store, "repair_partial_index"):
                try:
                    store.repair_partial_index()
                except Exception as repair_error:  # noqa: BLE001
                    raise RepairParticipationError(
                        "canonical_index_corrupt", str(repair_error)
                    ) from repair_error
                records = _canonical_records(store, now=effective_now)
            else:
                raise RepairParticipationError("canonical_index_corrupt", str(error)) from error
        state = _binding_state(store, records)
        if state["analysis"]["tampered_ids"]:
            _fail(
                "binding_mismatch",
                "tampered binding WAL cannot be rebuilt into valid state: "
                + ",".join(sorted(state["analysis"]["tampered_ids"])),
            )
        derived = [
            _projection_entry(record, record.get("_identity") or _record_identity(record))
            for record in records
        ]
        unique: dict[str, dict[str, Any]] = {}
        for entry in derived:
            unique[entry["participation_id"]] = entry
        _write_projection(path, list(unique.values()))
        issues = list(state["analysis"]["issues"])
        recovery = list(state["recovery_issues"])
        return {
            "kind": REBUILD_KIND,
            "schema_version": 1,
            "rebuilt": True,
            "entries": len(unique),
            "canonical_records": len(records),
            "bindings": len(state["bindings"]),
            "issues": issues,
            "recovery_issues": recovery,
            "wal_status": state["wal_status"],
            "orphans_ignored": sorted(
                {
                    issue["participation_id"]
                    for issue in issues
                    if issue.get("code") == "orphan_binding" and issue.get("participation_id")
                }
            ),
            "projection_path": str(path),
        }


def read_repair_participation(
    *,
    store: Any,
    job_id: str,
    request_fingerprint: str,
    index_path: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Read canonical participation history + effective lifecycle status for one job."""
    if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
        _fail("invalid_query", "job_id must match ^tsk_[a-f0-9]{16}$")
    _hex(request_fingerprint, "request_fingerprint")
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    records = _canonical_records(store, now=effective_now)
    state = _binding_state(store, records)
    hits = _query_binding_tampered(
        state,
        job_id=job_id,
        request_fingerprint=request_fingerprint,
        canonical_exists=bool(records),
    )
    if hits:
        _fail("binding_mismatch", "tampered binding WAL for job/request: " + ",".join(hits))
    selected = _selected_records(records, job_ids=[job_id], request_fingerprint=request_fingerprint)
    binding_docs = _matching_binding_docs(
        state, job_ids=[job_id], request_fingerprint=request_fingerprint
    )
    unused: set[str] = set()
    for doc in binding_docs:
        unused.update(str(item) for item in doc.get("unused_ids", []))
    validation = validate_repair_participation_index(
        store=store, index_path=index_path, now=effective_now
    )
    return {
        "kind": READ_KIND,
        "schema_version": 1,
        "job_id": job_id,
        "request_fingerprint": request_fingerprint,
        "records": [_public_record(record) for record in selected],
        "unused_target_ids": sorted(unused),
        "missing_canonical_participation_ids": sorted(state["analysis"]["missing_pids"]),
        "bindings_count": len(binding_docs),
        "canonical_participation_count": len(selected),
        "lifecycle_counts": _lifecycle_counts(selected),
        "canonical_store_is_sole_authority": True,
        "wal_status": state["wal_status"],
        "recovery_issues": state["recovery_issues"],
        "binding_issues": state["analysis"]["issues"],
        "projection": {
            "valid": validation["valid"],
            "issues": validation["issues"],
            "path": validation["projection_path"],
        },
        "claims": {
            "read_from_canonical_store": True,
            "wal_is_non_authoritative": True,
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
    now: str | None = None,
) -> dict[str, Any]:
    """List canonical participation history + effective lifecycle status for a snapshot/library."""
    _hex(snapshot_sha256, "snapshot_sha256")
    if skill_library_sha256 is not None:
        _hex(skill_library_sha256, "skill_library_sha256")
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    records = _canonical_records(store, now=effective_now)
    state = _binding_state(store, records)
    selected = _selected_records(
        records,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    binding_docs = _matching_binding_docs(
        state,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    unused: set[str] = set()
    for doc in binding_docs:
        unused.update(str(item) for item in doc.get("unused_ids", []))
    validation = validate_repair_participation_index(
        store=store, index_path=index_path, now=effective_now
    )
    return {
        "kind": LIST_KIND,
        "schema_version": 1,
        "snapshot_sha256": snapshot_sha256,
        "skill_library_sha256": skill_library_sha256,
        "case_id": case_id,
        "records": [_public_record(record) for record in selected],
        "unused_target_ids": sorted(unused),
        "missing_canonical_participation_ids": sorted(state["analysis"]["missing_pids"]),
        "bindings_count": len(binding_docs),
        "canonical_participation_count": len(selected),
        "lifecycle_counts": _lifecycle_counts(selected),
        "canonical_store_is_sole_authority": True,
        "wal_status": state["wal_status"],
        "recovery_issues": state["recovery_issues"],
        "binding_issues": state["analysis"]["issues"],
        "projection": {
            "valid": validation["valid"],
            "issues": validation["issues"],
            "path": validation["projection_path"],
        },
    }


def summarize_participation_for_experiment(
    *,
    store: Any,
    job_ids: Sequence[str] | None = None,
    snapshot_sha256: str | None = None,
    skill_library_sha256: str | None = None,
    case_id: str | None = None,
    index_path: str | Path | None = None,
    now: str | None = None,
) -> dict[str, Any]:
    """Stage-distinct experiment summary from canonical history + effective lifecycle status."""
    if snapshot_sha256 is not None:
        _hex(snapshot_sha256, "snapshot_sha256")
    if skill_library_sha256 is not None:
        _hex(skill_library_sha256, "skill_library_sha256")
    effective_now = _now_utc() if now is None else _require_utc(now, "now")
    records = _canonical_records(store, now=effective_now)
    state = _binding_state(store, records)
    selected = _selected_records(
        records,
        job_ids=job_ids,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    binding_docs = _matching_binding_docs(
        state,
        job_ids=job_ids,
        snapshot_sha256=snapshot_sha256,
        skill_library_sha256=skill_library_sha256,
        case_id=case_id,
    )
    retrieved: set[tuple[str, str, str]] = set()
    unused: set[tuple[str, str, str]] = set()
    for doc in binding_docs:
        binding = doc["binding"]
        job_key = (str(binding.get("job_id")), str(binding.get("request_fingerprint")))
        for item in doc.get("retrieved_ids", []):
            retrieved.add((*job_key, str(item)))
        for item in doc.get("unused_ids", []):
            unused.add((*job_key, str(item)))
    stage_keys = ("entered", "referenced", "affected_plan", "applied", "verified", "success")
    effective: dict[str, set[tuple[str, ...]]] = {key: set() for key in stage_keys}
    historical: dict[str, set[tuple[str, ...]]] = {key: set() for key in stage_keys}
    success_ids: list[str] = []
    historical_success_ids: list[str] = []
    lifecycle_counts: dict[str, int] = {}
    for record in selected:
        identity = record.get("_identity") or _record_identity(record)
        target_key = (
            str(record.get("target_kind")),
            str(record.get("target_id")),
            str(record.get("case_id")),
        )
        job_key = (str(identity.get("job_id")), str(identity.get("request_fingerprint")))
        key = (*job_key, *target_key)
        status = str(record.get("lifecycle_status", "unknown"))
        lifecycle_counts[status] = lifecycle_counts.get(status, 0) + 1
        active = status == "active"
        flags = {
            "entered": record.get("entered_prompt") is True,
            "referenced": record.get("referenced") is True,
            "affected_plan": record.get("affected_plan") is True,
            "applied": record.get("applied") is True,
            "verified": record.get("verified") is True,
            "success": record.get("success") is True,
        }
        for stage, flag in flags.items():
            if flag:
                historical[stage].add(key)
                if active:
                    effective[stage].add(key)
        if record.get("success") is True:
            historical_success_ids.append(str(record.get("participation_id")))
            if active:
                success_ids.append(str(record.get("participation_id")))
    validation = validate_repair_participation_index(
        store=store, index_path=index_path, now=effective_now
    )
    counts = {
        "retrieved": len(retrieved),
        "entered": len(effective["entered"]),
        "referenced": len(effective["referenced"]),
        "affected_plan": len(effective["affected_plan"]),
        "applied": len(effective["applied"]),
        "verified": len(effective["verified"]),
        "success": len(effective["success"]),
        "unused": len(unused),
        "canonical_participation_records": len(selected),
        "bindings": len(binding_docs),
        "historical_success": len(historical["success"]),
    }
    historical_counts = {
        "entered": len(historical["entered"]),
        "referenced": len(historical["referenced"]),
        "affected_plan": len(historical["affected_plan"]),
        "applied": len(historical["applied"]),
        "verified": len(historical["verified"]),
        "success": len(historical["success"]),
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
        "historical_counts": historical_counts,
        "lifecycle_counts": lifecycle_counts,
        "success_participation_ids": sorted(success_ids),
        "historical_success_participation_ids": sorted(historical_success_ids),
        "unused_target_ids": sorted({item[2] for item in unused}),
        "missing_canonical_participation_ids": sorted(state["analysis"]["missing_pids"]),
        "wal_status": state["wal_status"],
        "recovery_issues": state["recovery_issues"],
        "binding_issues": state["analysis"]["issues"],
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
            "wal_is_non_authoritative": True,
            "lifecycle_effective_status_applied": True,
            "no_provider_or_execution_call": True,
            "no_trust_root_or_p0_10_claim": True,
        },
    }
