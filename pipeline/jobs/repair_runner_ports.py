"""Runner-1 extension ports, DTOs and composition seam (M2-26-03, M1 A10).

Additive, pure-stdlib contract module for the Jobs Runner. It defines the
plain-JSON Protocol ports and DTO validators missing from #505
(`ProviderPlanGeneratorPort`, `MemoryHintsPort`, optional
`ParticipationReaderPort`/`VerifierAttestationPort`), their error/timeout
semantics, and a dependency-injection/A1-JSON composition seam.

No imports from `evolve`, `ai`, `verify`, `repair` or `analysis`; no I/O,
network, subprocess, provider, guest, verifier or model calls. Default disabled:
composition documents default to `enabled=false` and disabled bundles never
invoke adapter factories. Concrete adapters are owned by their modules and use
public APIs / the A1 JSON/CLI seam; no `modules.json` change is proposed here.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, TypedDict, runtime_checkable

from pipeline.jobs.repair_runner_contract import RunnerPorts

RUNNER1_PORTS_SCHEMA_VERSION = 1
RUNNER1_ADAPTER_PROTOCOL_VERSION = 1
RUNNER1_ENABLED_DEFAULT = False

PROVIDER_PLAN_REQUEST_KIND = "ProviderPlanRequestV1"
PROVIDER_PLAN_RESULT_KIND = "ProviderPlanResultV1"
MEMORY_HINTS_REQUEST_KIND = "MemoryHintsRequestV1"
MEMORY_HINTS_RESULT_KIND = "MemoryHintsResultV1"
PARTICIPATION_READ_REQUEST_KIND = "ParticipationReadRequestV1"
PARTICIPATION_READ_KIND = "ParticipationReadV1"
PROJECTION_STATUS_KIND = "ProjectionStatusV1"
REBUILD_RESULT_KIND = "RebuildResultV1"
EXPERIMENT_SUMMARY_KIND = "ExperimentSummaryV1"
ATTESTATION_EXPECTATIONS_KIND = "AttestationExpectationsV1"
ATTESTATION_CHECK_KIND = "AttestationCheckV1"
VERIFIER_ATTESTATION_KIND = "VerifierAttestationV1"
COMPOSITION_KIND = "Runner1CompositionV1"

A1_TRANSPORT = "a1_json_cli"
IN_PROCESS_JOBS_TRANSPORT = "in_process_jobs"
ALLOWED_TRANSPORTS = (A1_TRANSPORT, IN_PROCESS_JOBS_TRANSPORT)
A1_COMPOSITION_ENTRY = "a1-json-cli"  # dedicated composition entry; not a module import

HEX64 = re.compile(r"^[0-9a-f]{64}$")
UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
MAX_TIMEOUT_SECONDS = 600
DEFAULT_TIMEOUT_SECONDS = 30
MAX_HINTS = 5
MAX_HINT_CHARS = 5000

# Base ports inherited from #505. Every composition must supply all of them.
BASE_PORT_NAMES: tuple[str, ...] = (
    "prompt_builder",
    "gated_prompt_service",
    "approval",
    "apply",
    "guest_evidence",
    "verifier",
    "participation",
)
BASE_PORT_METHODS: dict[str, tuple[str, ...]] = {
    "prompt_builder": ("build_prompt",),
    "gated_prompt_service": ("gated_prompt",),
    "approval": ("verify_approval",),
    "apply": ("apply",),
    "guest_evidence": ("collect_guest_evidence",),
    "verifier": ("verify",),
    "participation": ("record_participation",),
}
# Additive Runner-1 extension ports (optional; selected explicitly in composition).
EXTENSION_PORT_NAMES: tuple[str, ...] = (
    "provider_plan_generator",
    "memory_hints",
    "participation_reader",
    "verifier_attestation",
)
ALL_PORT_NAMES = BASE_PORT_NAMES + EXTENSION_PORT_NAMES

# Authoritative adapter ownership matrix (M1 A10 decision: jobs owns Protocols/DTOs;
# concrete adapters belong to their owning modules and use public APIs only).
ADAPTER_OWNER_MATRIX: dict[str, dict[str, Any]] = {
    "prompt_builder": {
        "owner_module": "ai",
        "owner": "M4/AI public prompt builder",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "pipeline.ai.prompt public builder (M4-owned; no jobs→ai import)",
    },
    "gated_prompt_service": {
        "owner_module": "evolve",
        "owner": "evolve/infra gated prompt service (#490/#491/#496/#502)",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "gated prompt service public JSON/CLI entry",
    },
    "approval": {
        "owner_module": "jobs",
        "owner": "Jobs/M1 approval authority",
        "required": True,
        "transports": (A1_TRANSPORT, IN_PROCESS_JOBS_TRANSPORT),
        "public_api": "Jobs execution approval public API",
    },
    "apply": {
        "owner_module": "repair",
        "owner": "repair apply authority",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "repair apply public JSON/CLI entry",
    },
    "guest_evidence": {
        "owner_module": "infra",
        "owner": "guest/cloud execution evidence authority",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "guest/cloud evidence public entry or trusted evidence record",
    },
    "verifier": {
        "owner_module": "verify",
        "owner": "M1/verify independent verifier authority",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "independent verifier public JSON/CLI entry",
    },
    "participation": {
        "owner_module": "evolve",
        "owner": "evolve #503 participation writer / #487 canonical store",
        "required": True,
        "transports": (A1_TRANSPORT,),
        "public_api": "persist_repair_participation public API/CLI",
    },
    "provider_plan_generator": {
        "owner_module": "ai",
        "owner": "M4/AI provider plan generator boundary",
        "required": False,
        "transports": (A1_TRANSPORT,),
        "public_api": "M4 provider/plan public API (plan only; no patch/verdict/approval)",
    },
    "memory_hints": {
        "owner_module": "evolve",
        "owner": "evolve/infra memory hints adapter (#495/#502)",
        "required": False,
        "transports": (A1_TRANSPORT,),
        "public_api": "#502/#495 retrieval public API",
    },
    "participation_reader": {
        "owner_module": "evolve",
        "owner": "evolve #503 reader/projection API",
        "required": False,
        "transports": (A1_TRANSPORT,),
        "public_api": "#503 read/validate/rebuild/summarize public API",
    },
    "verifier_attestation": {
        "owner_module": "verify",
        "owner": "M1/verify/M3 future attestation verifier (test-only until P0-10)",
        "required": False,
        "transports": (A1_TRANSPORT,),
        "public_api": "ADR-0021 test-only/verification port; no production trust root",
    },
}

_CALLER_FLAG_KEYS = frozenset(
    {
        "verified",
        "verifier_verified",
        "caller_verified",
        "applied",
        "caller_applied",
        "gate_passed",
        "approved",
        "approval_verified",
        "verified_scope",
        "verified_claim",
        "trust_root",
        "trusted_key",
        "participation_recorded",
        "success_claimed",
        "success",
        "real_provider_override",
        "plan_sha256_override",
        "rollback",
        "reset",
        "reapply",
    }
)
_SENSITIVE_KEY_ALLOWLIST = frozenset(
    {
        "max_tokens",
        "tokens",
        "prompt_tokens",
        "completion_tokens",
        "total_tokens",
        "max_output_tokens",
        "expected_snapshot_sha256",
        "expected_ledger_sha256",
        "expected_ledger_revision",
        "expected_issuer_ids",
        "expected_key_ids",
    }
)
_SENSITIVE_KEY_TOKENS = (
    "secret",
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
    "authorization",
    "cookie",
    "sealed",
    "hidden",
    "truth",
    "oracle",
    "golden",
    "answer",
    "holdout",
    "expected",
)
_SECRET_VALUE_PATTERNS = (
    "-----begin ",
    "bearer ",
    "ghp_",
    "github_pat_",
    "sk-",
    "api_key=",
    "apikey=",
    "password=",
    "secret=",
    "token=",
)
_FORBIDDEN_PROVIDER_MARKERS = (
    "offline",
    "demo",
    "fake",
    "placeholder",
    "permissive",
    "test-double",
    "stub",
)
_CALLER_FLAGS = frozenset(
    {"verified", "applied", "gate_passed", "approved", "approval_verified", "success"}
)
_ATTESTATION_REASON_CODES = frozenset(
    {
        "attestation_valid",
        "attestation_expired",
        "attestation_not_yet_valid",
        "attestation_revoked",
        "attestation_outer_only",
        "attestation_unknown_key",
        "attestation_digest_mismatch",
        "attestation_binding_mismatch",
        "attestation_unsigned",
        "attestation_policy_unavailable",
        "attestation_not_available",
    }
)
_ATTESTATION_TRUST_LEVELS = frozenset({"test_only", "production", "untrusted"})
_ATTESTATION_REVOCATION_STATES = frozenset({"not_revoked", "revoked", "unknown"})


class RunnerPortError(ValueError):
    """Fail-closed port error with stable code and timeout/uncertainty semantics."""

    def __init__(
        self,
        code: str,
        detail: str = "",
        *,
        retryable: bool = False,
        timeout_seconds: float | None = None,
        outcome_uncertain: bool = False,
        port: str | None = None,
    ) -> None:
        self.code = code
        self.detail = detail
        self.retryable = retryable
        self.timeout_seconds = timeout_seconds
        self.outcome_uncertain = outcome_uncertain
        self.port = port
        message = f"{code}: {detail}" if detail else code
        super().__init__(message)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "PortErrorV1",
            "code": self.code,
            "detail": self.detail,
            "retryable": self.retryable,
            "timeout_seconds": self.timeout_seconds,
            "outcome_uncertain": self.outcome_uncertain,
            "port": self.port,
        }


class PortTimeoutError(RunnerPortError):
    """Synchronous port call exceeded its bounded timeout.

    Timeout is not success and not a caller-verifiable outcome. For destructive
    operations (apply/provider side effects) `outcome_uncertain=True`; the Runner
    must quarantine/explicitly reconcile rather than auto-retry or rollback.
    """

    def __init__(
        self,
        port: str,
        timeout_seconds: float,
        detail: str = "",
        *,
        outcome_uncertain: bool = True,
    ) -> None:
        super().__init__(
            "port_timeout",
            detail or f"{port} timed out after {timeout_seconds}s",
            retryable=False,
            timeout_seconds=timeout_seconds,
            outcome_uncertain=outcome_uncertain,
            port=port,
        )


def canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise RunnerPortError("port_invalid_json", str(exc)) from exc


def canonical_sha256(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")


def _sensitive_hit(key: str) -> str | None:
    normalized = _norm_key(key)
    for token in _SENSITIVE_KEY_TOKENS:
        if token in normalized:
            return token
    return None


def _secret_value_hit(value: str) -> bool:
    lowered = value.casefold()
    return any(pattern in lowered for pattern in _SECRET_VALUE_PATTERNS)


def _assert_clean_json(
    value: Any, path: str = "value", *, forbidden_caller_flags: bool = False
) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if not isinstance(key, str):
                raise RunnerPortError("port_invalid_json", f"{path} has non-string key")
            normalized = _norm_key(key)
            if normalized in ("hidden_truth_included", "sealed_visible"):
                if child is not False:
                    raise RunnerPortError("port_secret_or_sealed_forbidden", f"{path}.{key}")
                continue
            hit = None if normalized in _SENSITIVE_KEY_ALLOWLIST else _sensitive_hit(key)
            if hit:
                raise RunnerPortError(
                    "port_secret_or_sealed_forbidden", f"{path}.{key} token {hit}"
                )
            if (
                forbidden_caller_flags
                and normalized in _CALLER_FLAG_KEYS
                and ".stage_counts." not in f"{path}.{key}"
            ):
                raise RunnerPortError(
                    "port_caller_flag_forbidden", f"{path}.{key} is caller-asserted"
                )
            _assert_clean_json(
                child, f"{path}.{key}", forbidden_caller_flags=forbidden_caller_flags
            )
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            _assert_clean_json(
                child, f"{path}[{index}]", forbidden_caller_flags=forbidden_caller_flags
            )
    elif isinstance(value, str):
        if _secret_value_hit(value):
            raise RunnerPortError("port_secret_or_sealed_forbidden", f"{path} secret-like value")
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise RunnerPortError("port_invalid_json", f"{path} non-finite float")
    elif value is not None and not isinstance(value, (bool, int)):
        raise RunnerPortError("port_invalid_json", f"{path} non-JSON type")


def _req_str(value: Any, name: str, *, code: str = "port_invalid_request") -> str:
    if not isinstance(value, str) or not value.strip():
        raise RunnerPortError(code, f"{name} must be a non-empty string")
    return value


def _req_hex(value: Any, name: str, *, code: str = "port_invalid_request") -> str:
    if not _is_hex64(value):
        raise RunnerPortError(code, f"{name} must be 64 lowercase hex")
    return value


def _req_utc(value: Any, name: str, *, code: str = "port_invalid_request") -> str:
    if not isinstance(value, str) or not UTC.fullmatch(value):
        raise RunnerPortError(code, f"{name} must be UTC YYYY-MM-DDTHH:MM:SSZ")
    return value


def _req_int(value: Any, name: str, *, minimum: int = 0, code: str = "port_invalid_request") -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise RunnerPortError(code, f"{name} must be an int >= {minimum}")
    return value


def _req_timeout(value: Any, name: str, *, code: str = "port_invalid_request") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RunnerPortError(code, f"{name} must be a number")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0 or seconds > MAX_TIMEOUT_SECONDS:
        raise RunnerPortError(code, f"{name} must be a finite number in (0, {MAX_TIMEOUT_SECONDS}]")
    return seconds


def _require_keys(
    doc: Any,
    *,
    kind: str,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
    code: str = "port_invalid_request",
) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise RunnerPortError(code, "document must be an object")
    _assert_clean_json(doc, kind, forbidden_caller_flags=True)
    allowed = required | optional
    unknown = sorted(set(doc) - allowed)
    if unknown:
        raise RunnerPortError(code, f"unknown fields: {unknown}")
    missing = sorted(required - set(doc))
    if missing:
        raise RunnerPortError(code, f"missing fields: {missing}")
    return copy.deepcopy(doc)


def _check_kind(doc: dict[str, Any], expected: str, code: str) -> None:
    if doc.get("schema_version") != expected:
        raise RunnerPortError(code, f"schema_version must be {expected}")


# ---------------------------------------------------------------------------
# ProviderPlanGeneratorPort (M4 AI provider/plan boundary)
# ---------------------------------------------------------------------------


class ProviderPlanRequestV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    prompt_sha256: str
    arm: str
    prompt_provenance_sha256: str
    provider_policy_ref: str
    allowed_provider_ids: list[str]
    budget: dict[str, Any]
    attempt: int
    now: str


class ProviderPlanResultV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    prompt_sha256: str
    arm: str
    provider: dict[str, Any]
    real_provider: bool
    plan: Any
    plan_sha256: str
    plan_record_sha256: str
    created_at: str


@runtime_checkable
class ProviderPlanGeneratorPort(Protocol):
    """Runner → M4 AI public plan-generation boundary (single call; no retry/streaming)."""

    def generate_plan(self, request: Mapping[str, Any]) -> dict[str, Any]: ...


_PROVIDER_REQUEST_REQUIRED = frozenset(
    {
        "schema_version",
        "job_id",
        "request_fingerprint",
        "prompt_sha256",
        "arm",
        "prompt_provenance_sha256",
        "provider_policy_ref",
        "allowed_provider_ids",
        "budget",
        "attempt",
        "now",
    }
)
_PROVIDER_RESULT_REQUIRED = frozenset(
    {
        "schema_version",
        "job_id",
        "request_fingerprint",
        "prompt_sha256",
        "arm",
        "provider",
        "real_provider",
        "plan",
        "plan_sha256",
        "plan_record_sha256",
        "created_at",
    }
)


def validate_provider_plan_request(request: Any) -> dict[str, Any]:
    doc = _require_keys(
        request,
        kind=PROVIDER_PLAN_REQUEST_KIND,
        required=_PROVIDER_REQUEST_REQUIRED,
    )
    _check_kind(doc, PROVIDER_PLAN_REQUEST_KIND, "port_invalid_request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_request", "job_id invalid")
    _req_hex(doc["request_fingerprint"], "request_fingerprint")
    _req_hex(doc["prompt_sha256"], "prompt_sha256")
    if doc["arm"] not in ("baseline", "evolve"):
        raise RunnerPortError("port_invalid_request", "arm must be baseline|evolve")
    _req_hex(doc["prompt_provenance_sha256"], "prompt_provenance_sha256")
    _req_str(doc["provider_policy_ref"], "provider_policy_ref")
    providers = doc["allowed_provider_ids"]
    if (
        not isinstance(providers, list)
        or not providers
        or not all(isinstance(item, str) and item.strip() for item in providers)
    ):
        raise RunnerPortError(
            "port_invalid_request", "allowed_provider_ids must be non-empty strings"
        )
    budget = doc["budget"]
    if not isinstance(budget, dict) or set(budget) != {"max_tokens", "max_usd", "timeout_seconds"}:
        raise RunnerPortError(
            "port_invalid_request", "budget must have max_tokens/max_usd/timeout_seconds"
        )
    _req_int(budget["max_tokens"], "budget.max_tokens", minimum=1)
    if (
        isinstance(budget["max_usd"], bool)
        or not isinstance(budget["max_usd"], (int, float))
        or not math.isfinite(float(budget["max_usd"]))
        or budget["max_usd"] < 0
    ):
        raise RunnerPortError(
            "port_invalid_request", "budget.max_usd must be a finite non-negative number"
        )
    _req_timeout(budget["timeout_seconds"], "budget.timeout_seconds")
    _req_int(doc["attempt"], "attempt", minimum=1)
    _req_utc(doc["now"], "now")
    return doc


def validate_provider_plan_result(
    result: Any, request: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    doc = _require_keys(
        result,
        kind=PROVIDER_PLAN_RESULT_KIND,
        required=_PROVIDER_RESULT_REQUIRED,
        code="port_invalid_result",
    )
    _check_kind(doc, PROVIDER_PLAN_RESULT_KIND, "port_invalid_result")
    req = validate_provider_plan_request(request) if request is not None else None
    for key in ("job_id", "request_fingerprint", "prompt_sha256", "arm"):
        if req is not None and doc[key] != req[key]:
            raise RunnerPortError("port_scope_mismatch", f"result.{key} does not bind request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_result", "job_id invalid")
    _req_hex(doc["request_fingerprint"], "request_fingerprint", code="port_invalid_result")
    _req_hex(doc["prompt_sha256"], "prompt_sha256", code="port_invalid_result")
    if doc["arm"] not in ("baseline", "evolve"):
        raise RunnerPortError("port_invalid_result", "arm invalid")
    _req_utc(doc["created_at"], "created_at", code="port_invalid_result")
    if not isinstance(doc["real_provider"], bool):
        raise RunnerPortError("port_invalid_result", "real_provider must be boolean")
    provider = doc["provider"]
    if not isinstance(provider, dict):
        raise RunnerPortError("port_invalid_result", "provider must be an object")
    for key in ("provider_id", "model", "model_version"):
        if key in provider and provider[key] is not None:
            _req_str(provider[key], f"provider.{key}", code="port_invalid_result")
    if not isinstance(provider.get("usage"), dict):
        raise RunnerPortError("port_invalid_result", "provider.usage must be an object")
    if not _is_hex64(doc["plan_sha256"]):
        raise RunnerPortError("port_evidence_forged", "plan_sha256 must be 64-hex")
    if doc["plan_sha256"] != canonical_sha256(doc["plan"]):
        raise RunnerPortError("port_evidence_forged", "plan_sha256 does not bind plan")
    body = {key: value for key, value in doc.items() if key != "plan_record_sha256"}
    if not _is_hex64(doc["plan_record_sha256"]):
        raise RunnerPortError("port_evidence_forged", "plan_record_sha256 must be 64-hex")
    if doc["plan_record_sha256"] != canonical_sha256(body) or doc["plan_record_sha256"] == "0" * 64:
        raise RunnerPortError("port_evidence_forged", "plan_record_sha256 does not bind record")
    if doc["real_provider"] is True:
        identity = " ".join(
            str(provider.get(key, "")) for key in ("provider_id", "model", "model_version")
        ).casefold()
        if not identity.strip() or any(
            marker in identity for marker in _FORBIDDEN_PROVIDER_MARKERS
        ):
            raise RunnerPortError(
                "port_evidence_forged",
                "real_provider=true requires real provider identity (no demo/offline/fake markers)",
            )
        if req is not None and provider.get("provider_id") not in req["allowed_provider_ids"]:
            raise RunnerPortError("port_scope_mismatch", "provider_id not in allowed_provider_ids")
    elif doc["real_provider"] is False:
        identity = " ".join(
            str(provider.get(key, "")) for key in ("provider_id", "model", "model_version")
        ).casefold()
        if not any(marker in identity for marker in _FORBIDDEN_PROVIDER_MARKERS):
            # Offline/placeholder result must be self-identifying; unknown real-looking
            # results with real_provider=false remain non-formal but fail closed.
            raise RunnerPortError(
                "port_evidence_missing",
                "real_provider=false requires explicit offline/demo/placeholder provider marker",
            )
    return doc


# ---------------------------------------------------------------------------
# MemoryHintsPort (evolve/infra #495/#502 hints; advisory only)
# ---------------------------------------------------------------------------


class MemoryHintsRequestV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    binary_sha256: str
    contract_sha256: str
    case_id: str
    defect_class: str
    now: str


class MemoryHintsResultV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    snapshot_sha256: str
    skill_library_sha256: str | None
    ledger_sha256: str
    ledger_revision: int
    prompt_hint_ids: list[str]
    retrieved_hint_ids: list[str]
    unused_hint_ids: list[str]
    hint_kinds: dict[str, str]
    prompt_block: str
    prompt_block_sha256: str
    memory_hints_provenance: dict[str, Any]
    lifecycle_status: str
    now: str


@runtime_checkable
class MemoryHintsPort(Protocol):
    """Runner → #502/#495 retrieval (read-only; hints advisory, no gate authority)."""

    def load_memory_hints(self, request: Mapping[str, Any]) -> dict[str, Any]: ...


_MEMORY_REQUEST_REQUIRED = frozenset(
    {
        "schema_version",
        "job_id",
        "request_fingerprint",
        "binary_sha256",
        "contract_sha256",
        "case_id",
        "defect_class",
        "now",
    }
)
_MEMORY_REQUEST_OPTIONAL = frozenset(
    {
        "timeout_seconds",
        "expected_snapshot_sha256",
        "expected_ledger_sha256",
        "expected_ledger_revision",
        "max_hints",
        "max_hint_chars",
    }
)
_MEMORY_RESULT_REQUIRED = frozenset(
    {
        "schema_version",
        "job_id",
        "request_fingerprint",
        "snapshot_sha256",
        "skill_library_sha256",
        "ledger_sha256",
        "ledger_revision",
        "prompt_hint_ids",
        "retrieved_hint_ids",
        "unused_hint_ids",
        "hint_kinds",
        "prompt_block",
        "prompt_block_sha256",
        "memory_hints_provenance",
        "lifecycle_status",
        "now",
    }
)
_MEMORY_LIFECYCLE_ACTIVE = frozenset({"active"})
_MEMORY_PROVENANCE_FORBIDDEN = frozenset(
    {
        "verified",
        "verified_claim",
        "success",
        "success_claimed",
        "applied",
        "approved",
        "gate_passed",
        "generalisation",
        "generalization",
        "verified_scope",
    }
)


def validate_memory_hints_request(request: Any) -> dict[str, Any]:
    doc = _require_keys(
        request,
        kind=MEMORY_HINTS_REQUEST_KIND,
        required=_MEMORY_REQUEST_REQUIRED,
        optional=_MEMORY_REQUEST_OPTIONAL,
    )
    _check_kind(doc, MEMORY_HINTS_REQUEST_KIND, "port_invalid_request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_request", "job_id invalid")
    for key in ("request_fingerprint", "binary_sha256", "contract_sha256"):
        _req_hex(doc[key], key)
    _req_str(doc["case_id"], "case_id")
    _req_str(doc["defect_class"], "defect_class")
    _req_utc(doc["now"], "now")
    if "timeout_seconds" in doc:
        _req_timeout(doc["timeout_seconds"], "timeout_seconds")
    for key in ("expected_snapshot_sha256", "expected_ledger_sha256"):
        if key in doc and doc[key] is not None:
            _req_hex(doc[key], key)
    if "expected_ledger_revision" in doc and doc["expected_ledger_revision"] is not None:
        _req_int(doc["expected_ledger_revision"], "expected_ledger_revision")
    if "max_hints" in doc:
        _req_int(doc["max_hints"], "max_hints", minimum=1)
        if doc["max_hints"] > MAX_HINTS:
            raise RunnerPortError("port_invalid_request", f"max_hints <= {MAX_HINTS}")
    if "max_hint_chars" in doc:
        _req_int(doc["max_hint_chars"], "max_hint_chars", minimum=1)
        if doc["max_hint_chars"] > MAX_HINT_CHARS:
            raise RunnerPortError("port_invalid_request", f"max_hint_chars <= {MAX_HINT_CHARS}")
    return doc


def validate_memory_hints_result(
    result: Any, request: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    doc = _require_keys(
        result,
        kind=MEMORY_HINTS_RESULT_KIND,
        required=_MEMORY_RESULT_REQUIRED,
        code="port_invalid_result",
    )
    _check_kind(doc, MEMORY_HINTS_RESULT_KIND, "port_invalid_result")
    req = validate_memory_hints_request(request) if request is not None else None
    for key in ("job_id", "request_fingerprint"):
        if req is not None and doc[key] != req[key]:
            raise RunnerPortError("port_scope_mismatch", f"result.{key} does not bind request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_result", "job_id invalid")
    _req_hex(doc["request_fingerprint"], "request_fingerprint", code="port_invalid_result")
    for key in ("snapshot_sha256", "ledger_sha256"):
        _req_hex(doc[key], key, code="port_invalid_result")
    if doc["skill_library_sha256"] is not None:
        _req_hex(doc["skill_library_sha256"], "skill_library_sha256", code="port_invalid_result")
    _req_int(doc["ledger_revision"], "ledger_revision", code="port_invalid_result")
    _req_utc(doc["now"], "now", code="port_invalid_result")
    if doc["lifecycle_status"] not in _MEMORY_LIFECYCLE_ACTIVE:
        raise RunnerPortError(
            "port_lifecycle_inactive",
            "memory hints require active snapshot/library lifecycle "
            "(revoked/expired/stale rejected)",
        )
    if req is not None:
        if (
            req.get("expected_snapshot_sha256") is not None
            and doc["snapshot_sha256"] != req["expected_snapshot_sha256"]
        ):
            raise RunnerPortError(
                "port_scope_mismatch", "snapshot_sha256 does not match request pin"
            )
        if (
            req.get("expected_ledger_sha256") is not None
            and doc["ledger_sha256"] != req["expected_ledger_sha256"]
        ):
            raise RunnerPortError("port_scope_mismatch", "ledger_sha256 does not match request pin")
        if (
            req.get("expected_ledger_revision") is not None
            and doc["ledger_revision"] != req["expected_ledger_revision"]
        ):
            raise RunnerPortError(
                "port_scope_mismatch", "ledger_revision does not match request pin"
            )
    hint_fields = ("prompt_hint_ids", "retrieved_hint_ids", "unused_hint_ids")
    for key in hint_fields:
        value = doc[key]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise RunnerPortError("port_invalid_result", f"{key} must be a list of strings")
        if len(set(value)) != len(value):
            raise RunnerPortError("port_evidence_forged", f"{key} contains duplicates")
    prompt_ids = doc["prompt_hint_ids"]
    retrieved = doc["retrieved_hint_ids"]
    unused = doc["unused_hint_ids"]
    max_prompt_hints = MAX_HINTS
    max_prompt_chars = MAX_HINT_CHARS
    if req is not None:
        max_prompt_hints = min(MAX_HINTS, req.get("max_hints", MAX_HINTS))
        max_prompt_chars = min(MAX_HINT_CHARS, req.get("max_hint_chars", MAX_HINT_CHARS))
    if len(prompt_ids) > max_prompt_hints:
        raise RunnerPortError("port_evidence_forged", f"prompt hints exceed {max_prompt_hints}")
    if not set(prompt_ids) <= set(retrieved):
        raise RunnerPortError("port_evidence_forged", "prompt_hint_ids not subset of retrieved")
    if set(prompt_ids) & set(unused):
        raise RunnerPortError("port_evidence_forged", "prompt and unused hint ids overlap")
    if set(unused) != set(retrieved) - set(prompt_ids):
        raise RunnerPortError(
            "port_evidence_forged", "unused_hint_ids must equal retrieved minus entered"
        )
    kinds = doc["hint_kinds"]
    if not isinstance(kinds, dict) or set(kinds) != set(prompt_ids):
        raise RunnerPortError(
            "port_evidence_forged", "hint_kinds must cover exactly prompt_hint_ids"
        )
    for hint_id, kind in kinds.items():
        if kind not in ("episode", "skill"):
            raise RunnerPortError("port_evidence_forged", f"hint_kinds[{hint_id}] invalid")
    block = doc["prompt_block"]
    if not isinstance(block, str):
        raise RunnerPortError("port_invalid_result", "prompt_block must be a string")
    if len(block) > max_prompt_chars:
        raise RunnerPortError(
            "port_evidence_forged", f"prompt_block exceeds {max_prompt_chars} chars"
        )
    if not _is_hex64(doc["prompt_block_sha256"]):
        raise RunnerPortError("port_evidence_forged", "prompt_block_sha256 must be 64-hex")
    if doc["prompt_block_sha256"] != sha256_text(block):
        raise RunnerPortError(
            "port_evidence_forged", "prompt_block_sha256 does not bind prompt_block"
        )
    provenance = doc["memory_hints_provenance"]
    if not isinstance(provenance, dict):
        raise RunnerPortError("port_evidence_missing", "memory_hints_provenance required")
    for key in provenance:
        if _norm_key(key) in _MEMORY_PROVENANCE_FORBIDDEN:
            raise RunnerPortError(
                "port_caller_flag_forbidden", f"memory provenance forbidden flag {key}"
            )
    if provenance.get("memory_hints_applied") is not True:
        raise RunnerPortError(
            "port_evidence_missing", "memory_hints_provenance.memory_hints_applied required"
        )
    if (
        provenance.get("block_sha256") is not None
        and provenance.get("block_sha256") != doc["prompt_block_sha256"]
    ):
        raise RunnerPortError("port_evidence_forged", "provenance block_sha256 mismatch")
    if provenance.get("hint_ids") is not None and provenance.get("hint_ids") != prompt_ids:
        raise RunnerPortError("port_evidence_forged", "provenance hint_ids mismatch")
    return doc


# ---------------------------------------------------------------------------
# ParticipationReaderPort (evolve #503 read/rebuild/summarize; read-only)
# ---------------------------------------------------------------------------


class ParticipationReadRequestV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    now: str


class ParticipationReadV1(TypedDict):
    schema_version: str
    job_id: str
    request_fingerprint: str
    found: bool
    participation_id: str | None
    canonical_sha256: str | None
    records: list[dict[str, Any]]
    unused_hint_ids: list[str]
    missing_hint_ids: list[str]
    stage_counts: dict[str, int]
    projection_status: dict[str, Any]
    authority: str
    projection_trusted: bool


@runtime_checkable
class ParticipationReaderPort(Protocol):
    """Runner → #503 canonical-store reader/projection maintenance (never authority)."""

    def read(self, request: Mapping[str, Any]) -> dict[str, Any]: ...
    def validate_index(self, request: Mapping[str, Any]) -> dict[str, Any]: ...
    def rebuild_index(self, request: Mapping[str, Any]) -> dict[str, Any]: ...
    def summarize_experiment(self, request: Mapping[str, Any]) -> dict[str, Any]: ...


_PART_READ_REQ_REQUIRED = frozenset({"schema_version", "job_id", "request_fingerprint", "now"})
_PART_READ_REQ_OPTIONAL = frozenset({"timeout_seconds"})
_PART_READ_REQUIRED = frozenset(
    {
        "schema_version",
        "job_id",
        "request_fingerprint",
        "found",
        "participation_id",
        "canonical_sha256",
        "records",
        "unused_hint_ids",
        "missing_hint_ids",
        "stage_counts",
        "projection_status",
        "authority",
        "projection_trusted",
    }
)
_FORBIDDEN_PROJECTION_CLAIMS = frozenset(
    {"verified", "success", "success_claimed", "verified_claim", "authoritative", "applied"}
)


def validate_participation_read_request(request: Any) -> dict[str, Any]:
    doc = _require_keys(
        request,
        kind=PARTICIPATION_READ_REQUEST_KIND,
        required=_PART_READ_REQ_REQUIRED,
        optional=_PART_READ_REQ_OPTIONAL,
        code="port_invalid_request",
    )
    _check_kind(doc, PARTICIPATION_READ_REQUEST_KIND, "port_invalid_request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_request", "job_id invalid")
    _req_hex(doc["request_fingerprint"], "request_fingerprint")
    _req_utc(doc["now"], "now")
    if "timeout_seconds" in doc:
        _req_timeout(doc["timeout_seconds"], "timeout_seconds")
    return doc


def validate_participation_read(
    result: Any, request: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    doc = _require_keys(
        result,
        kind=PARTICIPATION_READ_KIND,
        required=_PART_READ_REQUIRED,
        code="port_invalid_result",
    )
    _check_kind(doc, PARTICIPATION_READ_KIND, "port_invalid_result")
    req = validate_participation_read_request(request) if request is not None else None
    for key in ("job_id", "request_fingerprint"):
        if req is not None and doc[key] != req[key]:
            raise RunnerPortError("port_scope_mismatch", f"result.{key} does not bind request")
    if not isinstance(doc["found"], bool):
        raise RunnerPortError("port_invalid_result", "found must be boolean")
    if doc["projection_trusted"] is not False:
        raise RunnerPortError("port_evidence_forged", "derived projection must not be trusted")
    if doc["authority"] != "canonical_store":
        raise RunnerPortError(
            "port_evidence_missing", "authority must be canonical_store; projection is derived"
        )
    if doc["found"] is True:
        _req_str(doc["participation_id"], "participation_id", code="port_invalid_result")
        _req_hex(doc["canonical_sha256"], "canonical_sha256", code="port_invalid_result")
    else:
        if doc["participation_id"] is not None or doc["canonical_sha256"] is not None:
            raise RunnerPortError("port_evidence_forged", "absent participation must have null ids")
    if not isinstance(doc["records"], list):
        raise RunnerPortError("port_invalid_result", "records must be a list")
    for key in ("unused_hint_ids", "missing_hint_ids"):
        value = doc[key]
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise RunnerPortError("port_invalid_result", f"{key} must be list of strings")
    if not isinstance(doc["stage_counts"], dict) or not all(
        isinstance(k, str) and _req_int(v, f"stage_counts.{k}", code="port_invalid_result") >= 0
        for k, v in doc["stage_counts"].items()
    ):
        raise RunnerPortError("port_invalid_result", "stage_counts invalid")
    projection = doc["projection_status"]
    if not isinstance(projection, dict):
        raise RunnerPortError("port_invalid_result", "projection_status must be an object")
    for key in projection:
        if _norm_key(key) in _FORBIDDEN_PROJECTION_CLAIMS:
            raise RunnerPortError(
                "port_caller_flag_forbidden", f"projection_status forbidden {key}"
            )
    return doc


# ---------------------------------------------------------------------------
# VerifierAttestationPort (optional; ADR-0021 test-only until P0-10/M1/M3)
# ---------------------------------------------------------------------------


class VerifierAttestationV1(TypedDict):
    schema_version: int
    kind: str
    issuer_id: str
    key_id: str
    issued_at: str
    valid_until: str
    revocation_ref: str
    verifier_version: str
    policy_version: str
    job_id: str
    candidate_digest: str
    original_binary_digest: str
    contract_digest: str
    result_digest: str
    environment_ref: str
    signature: str


class AttestationExpectationsV1(TypedDict):
    schema_version: str
    kind: str
    job_id: str
    request_fingerprint: str
    candidate_digest: str
    original_binary_digest: str
    contract_digest: str
    result_digest: str
    environment_ref: str
    expected_issuer_ids: list[str]
    expected_key_ids: list[str]
    trust_policy_ref: str
    now: str


class AttestationCheckV1(TypedDict):
    schema_version: str
    kind: str
    valid: bool
    reason_code: str
    signed_body_sha256: str
    issuer_key_trust: str
    revocation_status: str
    trust_policy_ref: str
    claims: dict[str, Any]


@runtime_checkable
class RevocationLookup(Protocol):
    def lookup(self, revocation_ref: str, *, now: str) -> dict[str, Any]: ...


@runtime_checkable
class VerifierAttestationPort(Protocol):
    """Optional verifier/M3 attestation port (test-only trust boundary until P0-10)."""

    def verify_attestation(
        self,
        attestation: Mapping[str, Any],
        *,
        expected: Mapping[str, Any],
        trust_policy_ref: str,
        now: str,
        revocation_lookup: RevocationLookup,
    ) -> dict[str, Any]: ...

    def attest(self, verdict: Mapping[str, Any], *, key_ref: str) -> dict[str, Any]: ...


_ATTESTATION_REQUIRED = frozenset(
    {
        "schema_version",
        "kind",
        "issuer_id",
        "key_id",
        "issued_at",
        "valid_until",
        "revocation_ref",
        "verifier_version",
        "policy_version",
        "job_id",
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
        "environment_ref",
        "signature",
    }
)
_EXPECTATIONS_REQUIRED = frozenset(
    {
        "schema_version",
        "kind",
        "job_id",
        "request_fingerprint",
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
        "environment_ref",
        "expected_issuer_ids",
        "expected_key_ids",
        "trust_policy_ref",
        "now",
    }
)
_CHECK_REQUIRED = frozenset(
    {
        "schema_version",
        "kind",
        "valid",
        "reason_code",
        "signed_body_sha256",
        "issuer_key_trust",
        "revocation_status",
        "trust_policy_ref",
        "claims",
    }
)


def validate_verifier_attestation(attestation: Any) -> dict[str, Any]:
    doc = _require_keys(
        attestation,
        kind=VERIFIER_ATTESTATION_KIND,
        required=_ATTESTATION_REQUIRED,
        code="port_invalid_request",
    )
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise RunnerPortError("port_invalid_request", "attestation schema_version must be 1")
    if doc["kind"] != VERIFIER_ATTESTATION_KIND:
        raise RunnerPortError("port_invalid_request", "attestation kind invalid")
    for key in (
        "issuer_id",
        "key_id",
        "revocation_ref",
        "verifier_version",
        "policy_version",
        "environment_ref",
        "signature",
    ):
        _req_str(doc[key], key)
    for key in (
        "issued_at",
        "valid_until",
        "job_id",
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
    ):
        if key == "job_id":
            if not isinstance(doc[key], str) or not JOB_ID.fullmatch(doc[key]):
                raise RunnerPortError("port_invalid_request", "job_id invalid")
        elif key in ("issued_at", "valid_until"):
            _req_utc(doc[key], key)
        else:
            _req_hex(doc[key], key)
    if doc["valid_until"] <= doc["issued_at"]:
        raise RunnerPortError("port_invalid_request", "valid_until must be after issued_at")
    return doc


def validate_attestation_expectations(expected: Any) -> dict[str, Any]:
    doc = _require_keys(
        expected,
        kind=ATTESTATION_EXPECTATIONS_KIND,
        required=_EXPECTATIONS_REQUIRED,
    )
    _check_kind(doc, ATTESTATION_EXPECTATIONS_KIND, "port_invalid_request")
    if not isinstance(doc["job_id"], str) or not JOB_ID.fullmatch(doc["job_id"]):
        raise RunnerPortError("port_invalid_request", "job_id invalid")
    _req_hex(doc["request_fingerprint"], "request_fingerprint")
    for key in (
        "candidate_digest",
        "original_binary_digest",
        "contract_digest",
        "result_digest",
    ):
        _req_hex(doc[key], key)
    _req_str(doc["environment_ref"], "environment_ref")
    for key in ("expected_issuer_ids", "expected_key_ids"):
        if (
            not isinstance(doc[key], list)
            or not doc[key]
            or not all(isinstance(item, str) and item for item in doc[key])
        ):
            raise RunnerPortError("port_invalid_request", f"{key} must be non-empty strings")
    _req_str(doc["trust_policy_ref"], "trust_policy_ref")
    _req_utc(doc["now"], "now")
    return doc


def validate_attestation_check(check: Any) -> dict[str, Any]:
    doc = _require_keys(
        check,
        kind=ATTESTATION_CHECK_KIND,
        required=_CHECK_REQUIRED,
        code="port_invalid_result",
    )
    _check_kind(doc, ATTESTATION_CHECK_KIND, "port_invalid_result")
    if not isinstance(doc["valid"], bool):
        raise RunnerPortError("port_invalid_result", "valid must be boolean")
    if doc["reason_code"] not in _ATTESTATION_REASON_CODES:
        raise RunnerPortError("port_invalid_result", "reason_code invalid")
    _req_hex(doc["signed_body_sha256"], "signed_body_sha256", code="port_invalid_result")
    if doc["issuer_key_trust"] not in _ATTESTATION_TRUST_LEVELS:
        raise RunnerPortError("port_invalid_result", "issuer_key_trust invalid")
    if doc["revocation_status"] not in _ATTESTATION_REVOCATION_STATES:
        raise RunnerPortError("port_invalid_result", "revocation_status invalid")
    _req_str(doc["trust_policy_ref"], "trust_policy_ref", code="port_invalid_result")
    claims = doc["claims"]
    if not isinstance(claims, dict):
        raise RunnerPortError("port_invalid_result", "claims must be an object")
    if claims.get("production_trust_root") is not False:
        raise RunnerPortError(
            "port_attestation_trust_unproven",
            "production_trust_root cannot be claimed before P0-10/M1/M3 decision",
        )
    if not isinstance(claims.get("test_only"), bool):
        raise RunnerPortError("port_invalid_result", "claims.test_only must be boolean")
    if doc["valid"] is True:
        if doc["reason_code"] != "attestation_valid":
            raise RunnerPortError("port_evidence_forged", "valid=true requires attestation_valid")
        if doc["revocation_status"] != "not_revoked":
            raise RunnerPortError("port_evidence_forged", "valid=true requires not_revoked")
        if doc["issuer_key_trust"] == "untrusted":
            raise RunnerPortError("port_evidence_forged", "valid=true with untrusted issuer key")
        if claims.get("test_only") is not True or doc["issuer_key_trust"] != "test_only":
            raise RunnerPortError(
                "port_attestation_trust_unproven",
                "valid=true requires test_only trust boundary until P0-10/M1/M3",
            )
    else:
        if doc["reason_code"] == "attestation_valid":
            raise RunnerPortError(
                "port_evidence_forged", "valid=false cannot use attestation_valid"
            )
    return doc


# ---------------------------------------------------------------------------
# Composition seam (A1 JSON/CLI recommended; DI; default disabled)
# ---------------------------------------------------------------------------


class Runner1CompositionV1(TypedDict, total=False):
    schema_version: int
    kind: str
    enabled: bool
    transport: str
    default_timeout_seconds: int
    composition_ref: str
    adapters: dict[str, dict[str, Any]]


@dataclass(frozen=True)
class Runner1ExtensionPorts:
    provider_plan_generator: ProviderPlanGeneratorPort | None = None
    memory_hints: MemoryHintsPort | None = None
    participation_reader: ParticipationReaderPort | None = None
    verifier_attestation: VerifierAttestationPort | None = None


@dataclass(frozen=True)
class Runner1CompositionBundle:
    enabled: bool
    composition_ref: str
    transport: str
    default_timeout_seconds: int
    base_ports: RunnerPorts | None = None
    extensions: Runner1ExtensionPorts = field(default_factory=Runner1ExtensionPorts)
    selected_ports: tuple[str, ...] = ()


_COMPOSITION_REQUIRED = frozenset(
    {
        "schema_version",
        "kind",
        "transport",
        "default_timeout_seconds",
        "composition_ref",
        "adapters",
    }
)
_COMPOSITION_OPTIONAL = frozenset({"enabled"})
_ADAPTER_REQUIRED = frozenset({"adapter_id", "owner_module", "public_api", "transport"})
_ADAPTER_OPTIONAL = frozenset({"adapter_version"})
_BASE_PORT_ATTRS = {
    "prompt_builder": "prompt_builder",
    "gated_prompt_service": "gated_prompt_service",
    "approval": "approval",
    "apply": "apply",
    "guest_evidence": "guest_evidence",
    "verifier": "verifier",
    "participation": "participation",
}
_PROTOCOL_FOR_PORT: dict[str, type] = {
    "prompt_builder": object,
    "gated_prompt_service": object,
    "approval": object,
    "apply": object,
    "guest_evidence": object,
    "verifier": object,
    "participation": object,
    "provider_plan_generator": ProviderPlanGeneratorPort,
    "memory_hints": MemoryHintsPort,
    "participation_reader": ParticipationReaderPort,
    "verifier_attestation": VerifierAttestationPort,
}


def validate_runner1_composition(document: Any) -> dict[str, Any]:
    """Validate an A1 JSON/CLI Runner-1 composition document (default disabled)."""

    doc = _require_keys(
        document,
        kind=COMPOSITION_KIND,
        required=_COMPOSITION_REQUIRED,
        optional=_COMPOSITION_OPTIONAL,
        code="port_invalid_composition",
    )
    if (
        type(doc["schema_version"]) is not int
        or doc["schema_version"] != RUNNER1_PORTS_SCHEMA_VERSION
    ):
        raise RunnerPortError("port_invalid_composition", "schema_version must be 1")
    if doc["kind"] != COMPOSITION_KIND:
        raise RunnerPortError("port_invalid_composition", "kind invalid")
    doc.setdefault("enabled", RUNNER1_ENABLED_DEFAULT)
    if not isinstance(doc["enabled"], bool):
        raise RunnerPortError("port_invalid_composition", "enabled must be boolean")
    if doc["transport"] not in ALLOWED_TRANSPORTS:
        raise RunnerPortError("port_invalid_composition", "transport invalid")
    _req_int(
        doc["default_timeout_seconds"],
        "default_timeout_seconds",
        minimum=1,
        code="port_invalid_composition",
    )
    if doc["default_timeout_seconds"] > MAX_TIMEOUT_SECONDS:
        raise RunnerPortError("port_invalid_composition", "default_timeout_seconds exceeds max")
    _req_str(doc["composition_ref"], "composition_ref", code="port_invalid_composition")
    adapters = doc["adapters"]
    if not isinstance(adapters, dict):
        raise RunnerPortError("port_invalid_composition", "adapters must be an object")
    unknown_ports = sorted(set(adapters) - set(ALL_PORT_NAMES))
    if unknown_ports:
        raise RunnerPortError("port_invalid_composition", f"unknown ports: {unknown_ports}")
    missing = sorted(set(BASE_PORT_NAMES) - set(adapters))
    if missing:
        raise RunnerPortError("port_invalid_composition", f"missing base ports: {missing}")
    seen_adapter_ids: dict[str, str] = {}
    for port, spec in adapters.items():
        if isinstance(spec, Mapping):
            adapter_id = spec.get("adapter_id")
            if isinstance(adapter_id, str):
                if adapter_id in seen_adapter_ids:
                    raise RunnerPortError(
                        "port_duplicate_adapter",
                        f"adapter_id {adapter_id} registered for multiple ports: "
                        f"{seen_adapter_ids[adapter_id]}, {port}",
                    )
                seen_adapter_ids[adapter_id] = port
    if doc["transport"] == IN_PROCESS_JOBS_TRANSPORT:
        for port in adapters:
            if ADAPTER_OWNER_MATRIX[port]["owner_module"] != "jobs":
                raise RunnerPortError(
                    "port_owner_transport_violation",
                    f"in_process_jobs is only allowed for jobs-owned adapters; {port} is "
                    f"{ADAPTER_OWNER_MATRIX[port]['owner_module']}; use {A1_TRANSPORT}",
                )
    for port, spec in adapters.items():
        if not isinstance(spec, dict):
            raise RunnerPortError("port_invalid_composition", f"adapter {port} must be an object")
        _assert_clean_json(spec, f"adapters.{port}", forbidden_caller_flags=True)
        required_keys = _ADAPTER_REQUIRED
        allowed_keys = required_keys | _ADAPTER_OPTIONAL
        if not required_keys <= set(spec) or set(spec) - allowed_keys:
            raise RunnerPortError(
                "port_invalid_composition",
                f"adapter {port} must have keys {sorted(required_keys)} and optional "
                f"{sorted(_ADAPTER_OPTIONAL)}",
            )
        if "adapter_version" in spec:
            version = spec["adapter_version"]
            if type(version) is not int or version != RUNNER1_ADAPTER_PROTOCOL_VERSION:
                raise RunnerPortError(
                    "port_adapter_version_mismatch",
                    f"adapter {port} adapter_version must be {RUNNER1_ADAPTER_PROTOCOL_VERSION}",
                )
        _req_str(spec["adapter_id"], f"adapters.{port}.adapter_id", code="port_invalid_composition")
        owner = ADAPTER_OWNER_MATRIX[port]
        if spec["owner_module"] != owner["owner_module"]:
            raise RunnerPortError(
                "port_owner_mismatch",
                f"adapter {port} owner_module must be {owner['owner_module']}",
            )
        _req_str(spec["public_api"], f"adapters.{port}.public_api", code="port_invalid_composition")
        if (
            spec["transport"] not in owner["transports"]
            or spec["transport"] not in ALLOWED_TRANSPORTS
        ):
            raise RunnerPortError(
                "port_owner_transport_violation",
                f"adapter {port} transport {spec['transport']!r} not allowed for "
                f"{owner['owner_module']}",
            )
        if spec["transport"] == IN_PROCESS_JOBS_TRANSPORT and spec["owner_module"] != "jobs":
            raise RunnerPortError(
                "port_owner_transport_violation",
                f"adapter {port} in_process_jobs requires jobs owner",
            )
    return doc


_ADAPTER_METADATA_MISSING: Any = object()
_EXTENSION_PROTOCOLS: dict[str, type] = {}


def _validate_adapter_instance(
    port: str,
    adapter: Any,
    spec: Mapping[str, Any],
    *,
    expected_version: int = RUNNER1_ADAPTER_PROTOCOL_VERSION,
    require_local_test_only: bool = False,
) -> None:
    """Strict enabled-path adapter validation shared by composer/assembly/fixture.

    Adapter instances must expose explicit ADAPTER_ID and ADAPTER_VERSION metadata
    (sentinel, never silent defaults) matching the composition spec/protocol;
    base ports must implement their required methods and extension ports must
    satisfy their runtime-checkable Protocol.
    """
    if adapter is None:
        raise RunnerPortError("port_adapter_missing", f"factory returned None for {port}")
    if require_local_test_only and getattr(adapter, "LOCAL_TEST_ONLY", False) is not True:
        raise RunnerPortError(
            "port_adapter_invalid",
            f"{port} adapter lacks LOCAL_TEST_ONLY scratch marker; "
            "production adapters belong to owner modules",
        )
    version = getattr(adapter, "ADAPTER_VERSION", _ADAPTER_METADATA_MISSING)
    if version is _ADAPTER_METADATA_MISSING:
        raise RunnerPortError(
            "port_adapter_version_mismatch",
            f"{port} adapter missing explicit ADAPTER_VERSION",
        )
    if type(version) is not int or version != expected_version:
        raise RunnerPortError(
            "port_adapter_version_mismatch",
            f"{port} adapter instance version {version!r} != {expected_version}",
        )
    expected_id = spec.get("adapter_id") if isinstance(spec, Mapping) else None
    adapter_id = getattr(adapter, "ADAPTER_ID", _ADAPTER_METADATA_MISSING)
    if adapter_id is _ADAPTER_METADATA_MISSING:
        raise RunnerPortError("port_adapter_invalid", f"{port} adapter missing explicit ADAPTER_ID")
    if adapter_id != expected_id:
        raise RunnerPortError("port_adapter_invalid", f"{port} adapter id mismatch")
    if port in BASE_PORT_METHODS:
        for method in BASE_PORT_METHODS[port]:
            if not callable(getattr(adapter, method, None)):
                raise RunnerPortError(
                    "port_adapter_invalid", f"{port} adapter missing method {method}"
                )
        return
    protocol = _EXTENSION_PROTOCOLS.get(port)
    if protocol is None or not isinstance(adapter, protocol):
        raise RunnerPortError(
            "port_adapter_invalid", f"{port} adapter does not implement {port} protocol"
        )


_EXTENSION_PROTOCOLS.update(
    {
        "provider_plan_generator": ProviderPlanGeneratorPort,
        "memory_hints": MemoryHintsPort,
        "participation_reader": ParticipationReaderPort,
        "verifier_attestation": VerifierAttestationPort,
    }
)


def compose_runner1_ports(
    document: Any,
    factories: Mapping[str, Any] | None = None,
) -> Runner1CompositionBundle:
    """DI composition seam: default disabled; enabled requires injected factories.

    Pure: callers inject adapter factories (in-process for jobs-owned adapters, or
    A1 JSON/CLI clients for owner-module boundaries). No I/O, subprocess, network
    or concrete domain imports happen here. Disabled documents never invoke
    factories and return an unusable (base_ports=None) bundle.
    """

    doc = validate_runner1_composition(document)
    selected = tuple(port for port in ALL_PORT_NAMES if port in doc["adapters"])
    if doc["enabled"] is not True:
        return Runner1CompositionBundle(
            enabled=False,
            composition_ref=doc["composition_ref"],
            transport=doc["transport"],
            default_timeout_seconds=doc["default_timeout_seconds"],
            base_ports=None,
            extensions=Runner1ExtensionPorts(),
            selected_ports=selected,
        )
    if callable(factories):

        def factory_lookup(_adapter_id: str) -> Any:
            return factories

    elif isinstance(factories, Mapping):
        factory_lookup = factories.get
    else:
        raise RunnerPortError(
            "port_factories_required", "enabled composition requires injected factories"
        )
    built: dict[str, Any] = {}
    for port in selected:
        spec = doc["adapters"][port]
        adapter_id = spec["adapter_id"]
        factory = factory_lookup(adapter_id)
        if not callable(factory):
            raise RunnerPortError(
                "port_factory_missing", f"no factory for adapter {adapter_id} ({port})"
            )
        adapter = factory(copy.deepcopy(spec))
        # Direct public composition validates adapter identity/version/methods/type
        # just as strictly as the external-registry assembly path.
        _validate_adapter_instance(port, adapter, spec)
        built[port] = adapter
    base = RunnerPorts(
        prompt_builder=built["prompt_builder"],
        gated_prompt_service=built["gated_prompt_service"],
        approval=built["approval"],
        apply=built["apply"],
        guest_evidence=built["guest_evidence"],
        verifier=built["verifier"],
        participation=built["participation"],
    )
    extensions = Runner1ExtensionPorts(
        provider_plan_generator=built.get("provider_plan_generator"),
        memory_hints=built.get("memory_hints"),
        participation_reader=built.get("participation_reader"),
        verifier_attestation=built.get("verifier_attestation"),
    )
    return Runner1CompositionBundle(
        enabled=True,
        composition_ref=doc["composition_ref"],
        transport=doc["transport"],
        default_timeout_seconds=doc["default_timeout_seconds"],
        base_ports=base,
        extensions=extensions,
        selected_ports=selected,
    )


__all__ = [
    "ADAPTER_OWNER_MATRIX",
    "A1_COMPOSITION_ENTRY",
    "A1_TRANSPORT",
    "ALL_PORT_NAMES",
    "ATTESTATION_CHECK_KIND",
    "ATTESTATION_EXPECTATIONS_KIND",
    "AttestationCheckV1",
    "AttestationExpectationsV1",
    "BASE_PORT_NAMES",
    "COMPOSITION_KIND",
    "EXTENSION_PORT_NAMES",
    "EXPERIMENT_SUMMARY_KIND",
    "IN_PROCESS_JOBS_TRANSPORT",
    "MEMORY_HINTS_REQUEST_KIND",
    "MEMORY_HINTS_RESULT_KIND",
    "MemoryHintsPort",
    "MemoryHintsRequestV1",
    "MemoryHintsResultV1",
    "PARTICIPATION_READ_KIND",
    "PARTICIPATION_READ_REQUEST_KIND",
    "PROJECTION_STATUS_KIND",
    "PROVIDER_PLAN_REQUEST_KIND",
    "PROVIDER_PLAN_RESULT_KIND",
    "ParticipationReadRequestV1",
    "ParticipationReadV1",
    "ParticipationReaderPort",
    "PortTimeoutError",
    "ProviderPlanGeneratorPort",
    "ProviderPlanRequestV1",
    "ProviderPlanResultV1",
    "REBUILD_RESULT_KIND",
    "RUNNER1_ADAPTER_PROTOCOL_VERSION",
    "RUNNER1_ENABLED_DEFAULT",
    "RUNNER1_PORTS_SCHEMA_VERSION",
    "RevocationLookup",
    "Runner1CompositionBundle",
    "Runner1CompositionV1",
    "Runner1ExtensionPorts",
    "RunnerPortError",
    "VERIFIER_ATTESTATION_KIND",
    "VerifierAttestationPort",
    "VerifierAttestationV1",
    "canonical_json",
    "canonical_sha256",
    "compose_runner1_ports",
    "sha256_text",
    "validate_attestation_check",
    "validate_attestation_expectations",
    "validate_memory_hints_request",
    "validate_memory_hints_result",
    "validate_participation_read",
    "validate_participation_read_request",
    "validate_provider_plan_request",
    "validate_provider_plan_result",
    "validate_runner1_composition",
    "validate_verifier_attestation",
]
