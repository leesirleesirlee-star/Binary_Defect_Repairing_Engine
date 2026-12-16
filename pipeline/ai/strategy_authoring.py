"""Generic Strategy Authoring interface (issue #278, module: ai).

This module implements the versioned, fixture-free path from a frozen
RepairJobV1 to a proposed StrategyArtifactV1:

    immutable RepairJobV1 + frozen RepairContractV1 + validated CaseSet
    + bounded analysis facts + capability/support facts + explicit budgets
        -> proposed StrategyArtifactV1 (schema + semantic validated)
        -> stored in the content-addressed store
        -> provenance (model, prompt/response hashes, tool versions, budgets)
        -> human-review binding (GeneralS1ApprovalV1 digest)

Authoring proposes a strategy only. It never authors a contract, case set,
oracle or verdict, never executes a candidate or any ELF, never imports the
repair engine, verifier or benchmark code, and never reads build-only sources,
hidden holdouts or secrets. Binary-derived strings and tool output are treated
as untrusted data: the prompt is built from an allow-list and every model
response is parsed strictly, bound with trusted provenance and validated.

Public boundary for GUI/Infra (subprocess-safe, no private AI imports):

    python -m pipeline.ai.strategy_authoring author --root ROOT --request REQ.json --out RESULT.json
    python -m pipeline.ai.strategy_authoring preflight --root ROOT --request REQ.json
    python -m pipeline.ai.strategy_authoring approval-digest
    python -m pipeline.ai.strategy_authoring validate-approval --root ROOT

The provider key is read only from the host process environment
(DEEPSEEK_API_KEY) by the default transport; it is never part of the request,
the prompt, the artifact, the result or a CLI argument. Tests and callers may
inject a model transport through author_strategy(transport=...). Retries are
explicit (bounded by budgets.max_attempts) and every attempt, including
failures, is recorded in provenance.

Authoring-request/result shapes and the analysis-facts/capability shapes are
typed Python interfaces defined here so the contract owner can version them in
schemas/ later. The canonical GeneralS1ApprovalV1 digest matches
scripts/run_task.py byte-for-byte.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import re
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jsonschema

from .provider import ProviderError, ProviderTimeoutError, call_chat
from .strategy_prompt import (
    PROMPT_VERSION,
    STRATEGY_SCHEMA_PATH,
    SYSTEM_PROMPT_PATH,
    PromptPolicyError,
    build_authoring_prompt,
    sha256_text,
)

# ---------------------------------------------------------------------------
# Versioned interface constants
# ---------------------------------------------------------------------------

INTERFACE_VERSION = "StrategyAuthoringInterfaceV1"
REQUEST_SCHEMA_VERSION = "StrategyAuthoringRequestV1"
RESULT_SCHEMA_VERSION = "StrategyAuthoringResultV1"
PREFLIGHT_SCHEMA_VERSION = "StrategyAuthoringPreflightV1"
APPROVAL_VALIDATION_SCHEMA_VERSION = "StrategyAuthoringApprovalValidationV1"
ANALYSIS_FACTS_SCHEMA_VERSION = "StrategyAuthoringAnalysisFactsV1"
CAPABILITY_SCHEMA_VERSION = "StrategyAuthoringCapabilityV1"
APPROVAL_SCHEMA_VERSION = "GeneralS1ApprovalV1"

CAS_PREFIX = "var/artifacts/sha256/"
STRATEGY_SCHEMA_NAME = "StrategyArtifactV1"
CONTRACT_SCHEMA_NAME = "RepairContractV1"
JOB_SCHEMA_NAME = "RepairJobV1"

REQUEST_FINGERPRINT_PREFIX = "StrategyAuthoringRequestV1"
ANALYSIS_FACTS_PREFIX = "StrategyAuthoringAnalysisFactsV1"
CAPABILITY_PREFIX = "StrategyAuthoringCapabilityV1"
BUDGETS_PREFIX = "StrategyAuthoringBudgetsV1"
PROVIDER_CONFIG_PREFIX = "StrategyAuthoringProviderConfigV1"
JOB_DOCUMENT_PREFIX = "StrategyAuthoringJobDocumentV1"
CONTRACT_DOCUMENT_PREFIX = "RepairContractCanonicalV1"
CASE_CANONICAL_PREFIX = "RepairCaseCanonicalV1"
CASE_SET_PREFIX = "RepairCaseSetV1"
CASE_BUNDLE_PREFIX = "RepairCaseBundleV1"
EVIDENCE_BUNDLE_PREFIX = "RepairEvidenceBundleV1"
REQUEST_JOB_FINGERPRINT_PREFIX = "RepairJobRequestV1"

MAX_CONTRACT_BYTES = 2 * 1024 * 1024
MAX_STRATEGY_ARTIFACT_BYTES = 1024 * 1024
MAX_ANALYSIS_FACTS_BYTES = 64 * 1024
MAX_ANALYSIS_INSTRUCTIONS = 32
MAX_ANALYSIS_SEGMENTS = 32
MAX_ANALYSIS_EVIDENCE_ITEMS = 16
MAX_ANALYSIS_EVIDENCE_CHARS = 512
MAX_FINDING_EVIDENCE_ITEMS = 16
MAX_FINDING_EVIDENCE_CHARS = 512
MAX_ERRORS = 12
MAX_ERROR_CHARS = 300
MAX_OPERAND_MAP_ENTRIES = 16
MAX_PREDICATE_NODES = 32
MAX_PREDICATE_DEPTH = 16
MAX_ATTEMPTS = 5
MAX_TIMEOUT_SECONDS = 600.0

ATOMS = ("write_stream", "skip_site", "branch_error_block", "exit")
TERMINAL_ATOMS = ("skip_site", "branch_error_block", "exit")
PREDICATE_RELATIONS = frozenset({"lt", "le", "eq", "ne", "ge", "gt", "ult", "ule", "ugt", "uge"})
PREDICATE_COMBINATORS = frozenset({"and", "or", "not"})
PREDICATE_OPS = PREDICATE_COMBINATORS | PREDICATE_RELATIONS
OPERAND_KINDS = frozenset({"operand", "constant", "memory"})

FORBIDDEN_ARTIFACT_KEYS = frozenset(
    {
        "verdict",
        "oracle",
        "oracle_edit",
        "oracle_expectation",
        "test_override",
        "expected_candidate",
        "expected_output",
        "expected_output_override",
        "expected_candidate_exit_code",
        "expected_verdict",
        "skip_verification",
        "claim_status",
        "proof",
        "proofs",
        "approval",
        "approved",
        "contract_override",
        "case_override",
        "verification_override",
        "hidden_holdout",
    }
)

# Closed reason codes (reported as sorted unique strings).
REASON_REQUEST_INVALID = "request_invalid"
REASON_JOB_INVALID = "job_invalid"
REASON_JOB_NOT_ACCEPTED = "job_not_accepted"
REASON_UNSUPPORTED_INTAKE_MODE = "unsupported_intake_mode"
REASON_UNSUPPORTED_SCOPE = "unsupported_scope"
REASON_CONTRACT_MISSING = "contract_missing"
REASON_CONTRACT_NOT_REPAIR_CONTRACT_V1 = "contract_not_repair_contract_v1"
REASON_CONTRACT_INVALID = "contract_invalid"
REASON_CONTRACT_BINDING_MISMATCH = "contract_binding_mismatch"
REASON_CASES_MISSING = "cases_missing"
REASON_CASES_INVALID = "cases_invalid"
REASON_CASES_BINDING_MISMATCH = "cases_binding_mismatch"
REASON_CASES_INCOMPLETE = "cases_incomplete"
REASON_ORACLE_EXPECTATION_UNSUPPORTED = "oracle_expectation_unsupported"
REASON_ORACLE_EXPECTATION_MISMATCH = "oracle_expectation_mismatch"
REASON_ANALYSIS_FACTS_INVALID = "analysis_facts_invalid"
REASON_ANALYSIS_BINDING_MISMATCH = "analysis_binding_mismatch"
REASON_INSUFFICIENT_EVIDENCE = "insufficient_evidence"
REASON_OPERAND_BINDING_MISSING = "operand_binding_missing"
REASON_CAPABILITY_INVALID = "capability_invalid"
REASON_CAPABILITY_UNSUPPORTED = "capability_unsupported"
REASON_INPUT_INTEGRITY_FAILED = "input_integrity_failed"
REASON_PROMPT_CONTENT_REJECTED = "prompt_content_rejected"
REASON_BUDGET_PROMPT_EXCEEDED = "budget_prompt_exceeded"
REASON_BUDGET_TOKENS_EXCEEDED = "budget_tokens_exceeded"
REASON_BUDGET_RESPONSE_EXCEEDED = "budget_response_exceeded"
REASON_BUDGET_ARTIFACT_EXCEEDED = "budget_artifact_exceeded"
REASON_PROVIDER_KEY_MISSING = "provider_key_missing"
REASON_PROVIDER_TIMEOUT = "provider_timeout"
REASON_PROVIDER_HTTP_ERROR = "provider_http_error"
REASON_PROVIDER_ERROR = "provider_error"
REASON_PROVIDER_MALFORMED_RESPONSE = "provider_malformed_response"
REASON_PROVIDER_NON_JSON = "provider_non_json"
REASON_PROVIDER_NON_OBJECT = "provider_non_object"
REASON_FORBIDDEN_CONTENT = "forbidden_content"
REASON_SCHEMA_INVALID = "schema_invalid"
REASON_SEMANTIC_INVALID = "semantic_invalid"
REASON_MODEL_UNABLE_TO_AUTHOR = "model_unable_to_author"
REASON_CAS_ERROR = "cas_error"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_JOB_ID_RE = re.compile(r"^tsk_[a-f0-9]{16}$")
_PROVIDER_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_HEX_RE = re.compile(r"^0x[0-9a-f]+$")
_HEX_BYTES_RE = re.compile(r"^(?:[0-9a-f]{2})+$")
_HEX_BYTES_SPACED_RE = re.compile(r"^[0-9a-f]{2}(?: [0-9a-f]{2})*$")
_FLAGS_RE = re.compile(r"^[R-][W-][X-]$")
_ROOT = Path(__file__).resolve().parents[2]
_SCHEMA_PATHS = {
    JOB_SCHEMA_NAME: _ROOT / "schemas" / "RepairJobV1.schema.json",
    CONTRACT_SCHEMA_NAME: _ROOT / "schemas" / "RepairContractV1.schema.json",
    STRATEGY_SCHEMA_NAME: STRATEGY_SCHEMA_PATH,
}
_SCHEMA_CACHE: dict[str, tuple[dict[str, Any], str]] = {}


# ---------------------------------------------------------------------------
# Errors and internal state
# ---------------------------------------------------------------------------


class StrategyAuthoringError(ValueError):
    """Base error for authoring interface errors; carries a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


class CASError(StrategyAuthoringError):
    """Content-addressed store read/write failure (fail closed)."""


class ApprovalBindingError(StrategyAuthoringError):
    """Invalid approval binding input or descriptor."""


class StrategyValidationError(StrategyAuthoringError):
    """StrategyArtifactV1 failed schema or semantic validation."""

    def __init__(
        self,
        errors: list[str],
        *,
        schema_valid: bool = False,
        semantic_valid: bool = False,
    ) -> None:
        super().__init__("strategy_invalid", "; ".join(errors[:3]) or "invalid artifact")
        self.errors = list(errors)
        self.schema_valid = schema_valid
        self.semantic_valid = semantic_valid


class _StrictJSONError(ValueError):
    """Response/request JSON violated strict parsing rules."""


class _Refusal(Exception):
    """Internal control-flow marker for a structured non-authored result."""

    def __init__(self, status: str, issues: list[dict[str, str]]) -> None:
        super().__init__(issues[0]["message"] if issues else status)
        self.status = status
        self.issues = issues


class _TransportFailure(Exception):
    """Injected/default transport failure with a stable reason code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ModelCall:
    """One explicit model invocation passed to an injected transport.

    The provider credential is intentionally absent: the default transport
    captures it from the host environment, and an injected transport owns its
    own authentication. attempt is 1-based and explicit.
    """

    system: str
    user: str
    provider: str
    requested_model: str
    timeout_seconds: float
    max_output_tokens: int
    attempt: int


ModelTransport = Callable[[ModelCall], Mapping[str, Any]]


def _new_usage() -> dict[str, Any]:
    return {
        "attempts": 0,
        "elapsed_ms": 0,
        "estimated_prompt_tokens": 0,
        "prompt_tokens_reported": None,
        "completion_tokens_reported": None,
        "total_tokens_reported": None,
        "response_bytes": 0,
    }


@dataclass
class _RunState:
    root: Path
    request: Any = None
    request_fingerprint: str | None = None
    bindings: dict[str, Any] | None = None
    provider_config: dict[str, str] | None = None
    budgets: dict[str, Any] | None = None
    job_request_fingerprint: str | None = None
    prompt: dict[str, Any] | None = None
    prompt_meta: dict[str, Any] | None = None
    attempts: list[dict[str, Any]] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    provider_called: bool = False
    actual_model: str | None = None
    provider_response_model: str | None = None
    model_declared_by_model: str | None = None
    response_sha256: str | None = None
    transport_name: str | None = None
    usage: dict[str, Any] = field(default_factory=_new_usage)
    generated_at: str = field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    )


@dataclass
class _Prepared:
    job: dict[str, Any]
    contract: dict[str, Any]
    analysis_facts: dict[str, Any]
    capability: dict[str, Any]
    budgets: dict[str, Any]
    provider: dict[str, str]
    available_reject_atoms: list[str]
    bindings: dict[str, Any]
    prompt: dict[str, Any]


# ---------------------------------------------------------------------------
# Hashing and canonicalization (ADR-0012-compatible)
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> str:
    """Canonical JSON v1: sorted keys, compact separators, UTF-8, no NaN."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _domain_sha(prefix: str, value: Any) -> str:
    return sha256_text(prefix + "\n" + canonical_json(value))


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _canonical_case(case: dict[str, Any]) -> dict[str, Any]:
    source = case.get("input") if isinstance(case.get("input"), dict) else {}
    expectation = case.get("expectation") if isinstance(case.get("expectation"), dict) else {}
    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "input": {
            "argv": [str(item) for item in (source.get("argv") or [])],
            "stdin_artifact_ref": source.get("stdin_artifact_ref"),
            "stdin_sha256": source.get("stdin_sha256"),
            "env": dict(source.get("env") or {}),
        },
        "expectation": {"exit_code": expectation.get("exit_code")},
    }


def case_canonical_sha(case: dict[str, Any]) -> str:
    return _domain_sha(CASE_CANONICAL_PREFIX, _canonical_case(case))


def case_set_sha(cases: list[dict[str, Any]]) -> str:
    ordered = sorted((_canonical_case(item) for item in cases), key=lambda item: item["case_id"])
    return _domain_sha(CASE_SET_PREFIX, {"schema_version": CASE_SET_PREFIX, "cases": ordered})


def _bundle_record(record: dict[str, Any]) -> dict[str, Any]:
    raw = record.get("raw_artifact")
    raw_artifact = (
        {
            "artifact_ref": raw.get("artifact_ref"),
            "size": raw.get("size"),
            "sha256": raw.get("sha256"),
        }
        if isinstance(raw, dict)
        else None
    )
    return {
        "case_id": record["case_id"],
        "kind": record["kind"],
        "validation_status": record["validation_status"],
        "reason_code": record.get("reason_code"),
        "raw_artifact": raw_artifact,
        "raw_sha256": record.get("raw_sha256"),
        "canonical_sha256": record.get("canonical_sha256"),
    }


def case_bundle_sha(records: list[dict[str, Any]]) -> str:
    ordered = sorted(
        (_bundle_record(item) for item in records),
        key=lambda item: (
            item["case_id"],
            item["raw_sha256"] or "",
            item["canonical_sha256"] or "",
        ),
    )
    return _domain_sha(CASE_BUNDLE_PREFIX, {"schema_version": CASE_BUNDLE_PREFIX, "cases": ordered})


def evidence_bundle_sha(records: list[dict[str, Any]]) -> str:
    items = [
        {
            "evidence_id": item.get("evidence_id"),
            "kind": item.get("kind"),
            "artifact_ref": item.get("artifact_ref"),
            "size": item.get("size"),
            "sha256": item.get("sha256"),
        }
        for item in records
    ]
    items.sort(
        key=lambda item: (
            str(item["evidence_id"] or ""),
            str(item["sha256"] or ""),
            str(item["artifact_ref"] or ""),
        )
    )
    return _domain_sha(
        EVIDENCE_BUNDLE_PREFIX, {"schema_version": EVIDENCE_BUNDLE_PREFIX, "evidence": items}
    )


def job_request_fingerprint(job: dict[str, Any]) -> str:
    """Recompute a RepairJobV1 request fingerprint without importing jobs/."""
    request = job["request"]
    provenance = job["provenance"]
    binary = job["binary"]
    cases = job["cases"]
    params = request.get("backend_params")
    normalized_params = dict(params) if isinstance(params, dict) else {}
    payload = {
        "binary_sha256": binary["sha256"],
        "case_bundle_sha256": cases["case_bundle_sha256"],
        "evidence_bundle_sha256": provenance["evidence_bundle_sha256"],
        "contract_sha256": provenance.get("contract_sha256"),
        "repair_backend": request["repair_backend"],
        "execution_backend": request["execution_backend"],
        "backend_params": normalized_params,
        "admission_policy_version": provenance["admission_policy_version"],
    }
    return _domain_sha(REQUEST_JOB_FINGERPRINT_PREFIX, payload)


def analysis_facts_digest(facts: dict[str, Any]) -> str:
    """Canonical digest binding the StrategyAuthoringAnalysisFactsV1 document."""
    return _domain_sha(ANALYSIS_FACTS_PREFIX, facts)


def authoring_request_fingerprint(request: dict[str, Any]) -> str:
    """Canonical fingerprint binding every authoring request field."""
    return _domain_sha(REQUEST_FINGERPRINT_PREFIX, request)


def canonical_artifact_bytes(artifact: dict[str, Any]) -> bytes:
    """Deterministic bytes stored in CAS for one StrategyArtifactV1."""
    return canonical_json(artifact).encode("utf-8")


# ---------------------------------------------------------------------------
# Strict JSON parsing
# ---------------------------------------------------------------------------


def _loads_strict(text: str) -> Any:
    """Parse strict JSON: reject duplicate object keys and NaN/Infinity."""

    def pairs(pairs_list: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs_list:
            if key in result:
                raise _StrictJSONError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(token: str) -> Any:
        raise _StrictJSONError(f"non-JSON numeric constant {token!r}")

    try:
        return json.loads(text, object_pairs_hook=pairs, parse_constant=reject_constant)
    except json.JSONDecodeError as exc:
        raise _StrictJSONError(f"invalid JSON: {exc.msg}") from exc


# ---------------------------------------------------------------------------
# Schemas and strategy artifact validation
# ---------------------------------------------------------------------------


def _load_schema(name: str) -> tuple[dict[str, Any], str]:
    cached = _SCHEMA_CACHE.get(name)
    if cached is not None:
        return cached
    path = _SCHEMA_PATHS[name]
    raw = path.read_bytes()
    schema = json.loads(raw.decode("utf-8"))
    _SCHEMA_CACHE[name] = (schema, _sha256_bytes(raw))
    return schema, _sha256_bytes(raw)


def _schema_errors(document: Any, schema_name: str, *, limit: int = MAX_ERRORS) -> list[str]:
    schema, _digest = _load_schema(schema_name)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
    messages: list[str] = []
    for error in errors[:limit]:
        where = ".".join(str(part) for part in error.path) or "<root>"
        message = str(error.message).replace("\n", " ")[:MAX_ERROR_CHARS]
        messages.append(f"{where}: {message}")
    if len(errors) > limit:
        messages.append(f"<schema>: {len(errors) - limit} more schema error(s)")
    return messages


def _forbidden_key_errors(node: Any, path: str = "") -> list[str]:
    errors: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_ARTIFACT_KEYS:
                errors.append(f"forbidden key {path + key!r} in artifact")
            child = f"{path}{key}."
            errors.extend(_forbidden_key_errors(value, child))
            if len(errors) >= MAX_ERRORS:
                return errors[:MAX_ERRORS]
    elif isinstance(node, list):
        for index, value in enumerate(node):
            errors.extend(_forbidden_key_errors(value, f"{path}{index}."))
            if len(errors) >= MAX_ERRORS:
                return errors[:MAX_ERRORS]
    return errors


def _check_keys(
    value: dict[str, Any],
    *,
    required: set[str],
    optional: set[str],
    path: str,
    errors: list[str],
) -> None:
    missing = sorted(required - set(value))
    if missing:
        errors.append(f"{path}: missing key(s) {', '.join(missing)}")
    unknown = sorted(set(value) - required - optional)
    if unknown:
        errors.append(f"{path}: unknown key(s) {', '.join(unknown)}")


def _validate_operand(
    operand: Any,
    *,
    path: str,
    operand_map: dict[str, Any],
    allowed_kinds: set[str] | None,
    errors: list[str],
) -> str | None:
    if not isinstance(operand, dict):
        errors.append(f"{path}: operand must be an object")
        return None
    kind = operand.get("kind")
    if not isinstance(kind, str):
        errors.append(f"{path}.kind: operand kind must be a string")
        return None
    if kind == "parameter":
        errors.append(f"{path}: parameter operands are not available in this authoring interface")
        return kind
    if kind not in OPERAND_KINDS:
        errors.append(f"{path}.kind: unknown operand kind {kind!r}")
        return kind
    if allowed_kinds is not None and kind not in allowed_kinds:
        errors.append(f"{path}.kind: operand kind {kind!r} is not allowed by capability")
    if kind == "operand":
        _check_keys(operand, required={"kind", "name"}, optional=set(), path=path, errors=errors)
        name = operand.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"{path}.name: operand name must be a non-empty string")
        elif name not in operand_map:
            errors.append(
                f"{path}.name: operand {name!r} is not bound by contract site_binding.operand_map"
            )
    elif kind == "constant":
        _check_keys(operand, required={"kind", "value"}, optional=set(), path=path, errors=errors)
        value = operand.get("value")
        if not _is_int(value):
            errors.append(f"{path}.value: constant value must be an integer")
        elif not -(2**63) <= value <= 2**63 - 1:
            errors.append(f"{path}.value: constant value is outside signed 64-bit range")
    elif kind == "memory":
        _check_keys(
            operand,
            required={"kind", "base"},
            optional={"offset", "size"},
            path=path,
            errors=errors,
        )
        base = operand.get("base")
        if not isinstance(base, str) or not base:
            errors.append(f"{path}.base: memory base must be a non-empty string")
        elif base not in operand_map:
            errors.append(
                f"{path}.base: memory base {base!r} is not bound by "
                "contract site_binding.operand_map"
            )
        offset = operand.get("offset", 0)
        if not _is_int(offset) or not -128 <= offset <= 127:
            errors.append(f"{path}.offset: memory offset must be an integer in -128..127")
        size = operand.get("size", 1)
        if not _is_int(size) or size not in (1, 4, 8):
            errors.append(f"{path}.size: memory size must be 1, 4 or 8")
    return kind


def _predicate_errors(
    node: Any,
    *,
    operand_map: dict[str, Any],
    allowed_ops: set[str] | None,
    allowed_kinds: set[str] | None,
    path: str = "guard.predicate_ir",
) -> list[str]:
    errors: list[str] = []
    counter = [0]

    def walk(current: Any, node_path: str, depth: int) -> None:
        counter[0] += 1
        if counter[0] > MAX_PREDICATE_NODES:
            errors.append(f"guard.predicate_ir: more than {MAX_PREDICATE_NODES} nodes")
            return
        if depth > MAX_PREDICATE_DEPTH:
            errors.append(f"guard.predicate_ir: nesting exceeds {MAX_PREDICATE_DEPTH}")
            return
        if not isinstance(current, dict):
            errors.append(f"{node_path}: predicate node must be an object")
            return
        op = current.get("op")
        if not isinstance(op, str):
            errors.append(f"{node_path}.op: predicate op must be a string")
            return
        if op in ("and", "or"):
            _check_keys(
                current,
                required={"op", "lhs", "rhs"},
                optional=set(),
                path=node_path,
                errors=errors,
            )
            if allowed_ops is not None and op not in allowed_ops:
                errors.append(f"{node_path}.op: operator {op!r} is not allowed by capability")
            walk(current.get("lhs"), f"{node_path}.lhs", depth + 1)
            walk(current.get("rhs"), f"{node_path}.rhs", depth + 1)
            return
        if op == "not":
            _check_keys(
                current, required={"op", "child"}, optional=set(), path=node_path, errors=errors
            )
            if allowed_ops is not None and op not in allowed_ops:
                errors.append(f"{node_path}.op: operator {op!r} is not allowed by capability")
            walk(current.get("child"), f"{node_path}.child", depth + 1)
            return
        if op not in PREDICATE_RELATIONS:
            errors.append(f"{node_path}.op: unknown predicate op {op!r}")
            return
        _check_keys(
            current, required={"op", "lhs", "rhs"}, optional=set(), path=node_path, errors=errors
        )
        if allowed_ops is not None and op not in allowed_ops:
            errors.append(f"{node_path}.op: operator {op!r} is not allowed by capability")
        lhs_kind = _validate_operand(
            current.get("lhs"),
            path=f"{node_path}.lhs",
            operand_map=operand_map,
            allowed_kinds=allowed_kinds,
            errors=errors,
        )
        rhs_kind = _validate_operand(
            current.get("rhs"),
            path=f"{node_path}.rhs",
            operand_map=operand_map,
            allowed_kinds=allowed_kinds,
            errors=errors,
        )
        if lhs_kind is not None and lhs_kind not in ("operand", "memory"):
            errors.append(f"{node_path}.lhs: relation left side must be an operand or memory node")
        if lhs_kind == "memory" and rhs_kind == "memory":
            errors.append(f"{node_path}: memory-to-memory relation is not allowed")

    walk(node, path, 0)
    return errors[:MAX_ERRORS]


def _semantic_errors(
    artifact: dict[str, Any],
    *,
    contract: dict[str, Any],
    capability: dict[str, Any] | None,
    available_atoms: list[str] | None,
) -> list[str]:
    errors: list[str] = []
    preconditions = artifact.get("preconditions")
    if isinstance(preconditions, dict):
        if preconditions.get("defect_class") != contract.get("defect_class"):
            errors.append("preconditions.defect_class does not match contract.defect_class")
        if "site_address" in preconditions:
            actual = preconditions.get("site_address")
            expected = contract["site_binding"]["address"]
            same = False
            if isinstance(actual, str):
                try:
                    same = int(actual, 16) == int(expected, 16)
                except ValueError:
                    same = False
            if not same:
                errors.append(
                    "preconditions.site_address does not match contract.site_binding.address"
                )
    operand_map = contract["site_binding"]["operand_map"]
    allowed_ops = (
        set(capability["allowed_predicate_ops"]) if capability is not None else set(PREDICATE_OPS)
    )
    allowed_kinds = (
        set(capability["allowed_operand_kinds"]) if capability is not None else set(OPERAND_KINDS)
    )
    guard = artifact.get("guard")
    if isinstance(guard, dict):
        errors.extend(
            _predicate_errors(
                guard.get("predicate_ir"),
                operand_map=operand_map,
                allowed_ops=allowed_ops,
                allowed_kinds=allowed_kinds,
            )
        )
    stated = contract.get("stated_criteria") or {}
    message = str(stated.get("expected_invalid_stderr") or "")
    allowed_atoms = (
        set(capability["allowed_reject_atoms"]) if capability is not None else set(ATOMS)
    )
    plan = artifact.get("reject_plan")
    if isinstance(plan, list):
        seen_terminal = False
        for index, atom in enumerate(plan):
            if not isinstance(atom, dict):
                continue
            action = atom.get("action")
            if seen_terminal:
                errors.append(f"reject_plan[{index}] appears after a terminal atom")
            if action == "write_stream":
                if action not in allowed_atoms:
                    errors.append(
                        f"reject_plan[{index}]: action {action!r} is not allowed by capability"
                    )
                if not message:
                    errors.append(
                        "reject_plan write_stream requires non-empty "
                        "contract.stated_criteria.expected_invalid_stderr"
                    )
            elif action in TERMINAL_ATOMS:
                if action not in allowed_atoms:
                    errors.append(
                        f"reject_plan[{index}]: action {action!r} is not allowed by capability"
                    )
                if action == "branch_error_block":
                    if not message:
                        errors.append(
                            "reject_plan branch_error_block requires non-empty "
                            "contract.stated_criteria.expected_invalid_stderr"
                        )
                    if (
                        capability is not None
                        and capability.get("error_block_recoverable") is not True
                    ):
                        errors.append(
                            "reject_plan branch_error_block is not declared recoverable "
                            "by capability"
                        )
                seen_terminal = True
            elif isinstance(action, str):
                errors.append(f"reject_plan[{index}]: unknown action {action!r}")
            if available_atoms is not None and action not in available_atoms:
                errors.append(
                    f"reject_plan[{index}]: atom {action!r} is not available for this "
                    "contract/capability"
                )
        if not seen_terminal:
            errors.append(
                "reject_plan must end with a terminal atom (skip_site/branch_error_block/exit)"
            )
    provenance = artifact.get("provenance")
    if isinstance(provenance, dict):
        if provenance.get("author") != "model":
            errors.append("provenance.author must be 'model'")
        for key in ("prompt_sha256", "response_sha256"):
            if not _is_sha256(provenance.get(key)):
                errors.append(f"provenance.{key} must be a lowercase sha256 hex digest")
        if not isinstance(provenance.get("model"), str) or not provenance.get("model"):
            errors.append("provenance.model must be a non-empty string")
    return errors[:MAX_ERRORS]


def _evaluate_artifact(
    artifact: Any,
    *,
    contract: dict[str, Any],
    capability: dict[str, Any] | None,
    available_atoms: list[str] | None,
) -> tuple[str | None, dict[str, Any]]:
    if not isinstance(artifact, dict):
        return (
            REASON_SCHEMA_INVALID,
            {
                "valid": False,
                "schema_valid": False,
                "semantic_valid": False,
                "errors": ["artifact must be a JSON object"],
            },
        )
    forbidden = _forbidden_key_errors(artifact)
    if forbidden:
        return (
            REASON_FORBIDDEN_CONTENT,
            {
                "valid": False,
                "schema_valid": False,
                "semantic_valid": False,
                "errors": forbidden,
            },
        )
    schema_errors = _schema_errors(artifact, STRATEGY_SCHEMA_NAME)
    if schema_errors:
        return (
            REASON_SCHEMA_INVALID,
            {
                "valid": False,
                "schema_valid": False,
                "semantic_valid": False,
                "errors": schema_errors,
            },
        )
    semantic = _semantic_errors(
        artifact, contract=contract, capability=capability, available_atoms=available_atoms
    )
    if semantic:
        return (
            REASON_SEMANTIC_INVALID,
            {
                "valid": False,
                "schema_valid": True,
                "semantic_valid": False,
                "errors": semantic,
            },
        )
    return None, {
        "valid": True,
        "schema_valid": True,
        "semantic_valid": True,
        "errors": [],
    }


def validate_strategy_artifact(
    artifact: Any,
    *,
    contract: dict[str, Any],
    capability: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure schema + semantic validation for a proposed StrategyArtifactV1.

    Returns {"valid", "schema_valid", "semantic_valid", "errors"}. The caller
    supplies the frozen RepairContractV1 (and optional validated capability
    facts). This performs no I/O and never executes anything.
    """
    if not isinstance(contract, dict):
        raise TypeError("contract must be a mapping")
    available: list[str] | None = None
    if capability is not None:
        if not isinstance(capability, dict):
            raise TypeError("capability must be a mapping or None")
        available = _available_reject_atoms(contract, capability)
    code, validation = _evaluate_artifact(
        artifact, contract=contract, capability=capability, available_atoms=available
    )
    result = dict(validation)
    result["valid"] = code is None
    result["reason_code"] = code
    return result


# ---------------------------------------------------------------------------
# Descriptor and approval binding (GeneralS1ApprovalV1)
# ---------------------------------------------------------------------------


def strategy_descriptor_from_bytes(data: bytes) -> dict[str, Any]:
    """Return the canonical CAS descriptor for StrategyArtifactV1 bytes."""
    sha = _sha256_bytes(bytes(data))
    return {
        "artifact_ref": CAS_PREFIX + sha,
        "size": len(data),
        "sha256": sha,
        "schema": STRATEGY_SCHEMA_NAME,
    }


def validate_strategy_descriptor(descriptor: Any) -> list[str]:
    """Validate the exact {artifact_ref, size, sha256, schema} descriptor."""
    errors: list[str] = []
    if not isinstance(descriptor, dict):
        return ["strategy_artifact descriptor must be an object"]
    if set(descriptor) != {"artifact_ref", "size", "sha256", "schema"}:
        errors.append(
            "strategy_artifact descriptor must contain exactly artifact_ref, size, sha256, schema"
        )
        return errors
    sha = descriptor.get("sha256")
    size = descriptor.get("size")
    if descriptor.get("schema") != STRATEGY_SCHEMA_NAME:
        errors.append("strategy_artifact.schema must be 'StrategyArtifactV1'")
    if not _is_sha256(sha):
        errors.append("strategy_artifact.sha256 must be a lowercase sha256 hex digest")
    elif descriptor.get("artifact_ref") != CAS_PREFIX + sha:
        errors.append("strategy_artifact.artifact_ref must be var/artifacts/sha256/<sha256>")
    if not _is_int(size) or size < 1:
        errors.append("strategy_artifact.size must be a positive integer")
    return errors


def approval_binding_payload(
    job_id: str, job_request_fingerprint_value: str, strategy_descriptor: Any
) -> dict[str, Any]:
    """Return the exact GeneralS1ApprovalV1 payload (without binding_digest)."""
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        raise ApprovalBindingError("invalid_job_id", "job_id must match tsk_<16 hex>")
    if not _is_sha256(job_request_fingerprint_value):
        raise ApprovalBindingError(
            "invalid_request_fingerprint", "request fingerprint must be a sha256 hex digest"
        )
    errors = validate_strategy_descriptor(strategy_descriptor)
    if errors:
        raise ApprovalBindingError("invalid_strategy_descriptor", "; ".join(errors))
    return {
        "schema_version": APPROVAL_SCHEMA_VERSION,
        "job_id": job_id,
        "job_request_fingerprint": job_request_fingerprint_value,
        "strategy_artifact": {
            "artifact_ref": strategy_descriptor["artifact_ref"],
            "size": strategy_descriptor["size"],
            "sha256": strategy_descriptor["sha256"],
            "schema": strategy_descriptor["schema"],
        },
    }


def approval_digest(
    job_id: str, job_request_fingerprint_value: str, strategy_descriptor: Any
) -> str:
    """Canonical GeneralS1ApprovalV1 digest binding job + request + descriptor.

    Matches scripts/run_task.py byte-for-byte:
    sha256("GeneralS1ApprovalV1\n" + canonical_json(payload)).
    """
    payload = approval_binding_payload(job_id, job_request_fingerprint_value, strategy_descriptor)
    return sha256_text(APPROVAL_SCHEMA_VERSION + "\n" + canonical_json(payload))


def review_binding(
    job_id: str, job_request_fingerprint_value: str, strategy_descriptor: Any
) -> dict[str, Any]:
    """Return the approval-binding payload plus its canonical binding_digest."""
    payload = approval_binding_payload(job_id, job_request_fingerprint_value, strategy_descriptor)
    payload["binding_digest"] = approval_digest(
        job_id, job_request_fingerprint_value, strategy_descriptor
    )
    return payload


def validate_approval_binding(
    approval: Any,
    *,
    job_id: str,
    request_fingerprint: str,
    strategy_descriptor: Any,
    review_binding_digest: str | None = None,
) -> list[str]:
    """Pure validation of a human approval record against the frozen binding."""
    errors: list[str] = []
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        errors.append("job_id must match tsk_<16 hex>")
    if not _is_sha256(request_fingerprint):
        errors.append("request_fingerprint must be a lowercase sha256 hex digest")
    errors.extend(validate_strategy_descriptor(strategy_descriptor))
    if errors:
        return errors
    expected = approval_digest(job_id, request_fingerprint, strategy_descriptor)
    if review_binding_digest is not None and review_binding_digest != expected:
        errors.append("review_binding_digest does not match the canonical approval digest")
    if not isinstance(approval, dict):
        errors.append("approval record must be an object")
        return errors
    if approval.get("approved") is not True:
        errors.append("approval.approved must be true")
    if approval.get("binding_digest") != expected:
        errors.append("approval.binding_digest is stale or does not match the canonical digest")
    if approval.get("strategy_sha256") != strategy_descriptor["sha256"]:
        errors.append("approval.strategy_sha256 does not match the strategy descriptor")
    if approval.get("job_request_fingerprint") != request_fingerprint:
        errors.append("approval.job_request_fingerprint does not match the request fingerprint")
    if "job_id" in approval and approval.get("job_id") != job_id:
        errors.append("approval.job_id does not match the job")
    if "strategy_artifact" in approval and approval.get("strategy_artifact") != strategy_descriptor:
        errors.append("approval.strategy_artifact does not match the strategy descriptor")
    if "schema_version" in approval and approval.get("schema_version") != APPROVAL_SCHEMA_VERSION:
        errors.append("approval.schema_version must be 'GeneralS1ApprovalV1'")
    return errors


# ---------------------------------------------------------------------------
# Content-addressed store (no-follow, containment, hash and size checks)
# ---------------------------------------------------------------------------


def _validate_cas_ref_shape(ref: Any, sha: Any, label: str) -> None:
    if not _is_sha256(sha):
        raise CASError("cas_invalid_ref", f"{label}: sha256 is malformed")
    if not isinstance(ref, str) or ref != CAS_PREFIX + sha:
        raise CASError("cas_invalid_ref", f"{label}: artifact_ref must be {CAS_PREFIX}<sha256>")


def _cas_regular_path(root: str | Path, *, ref: Any, sha: Any, label: str) -> Path:
    _validate_cas_ref_shape(ref, sha, label)
    base = Path(root)
    try:
        if not base.exists():
            raise CASError("cas_missing", f"{label}: CAS root is missing")
        if not base.is_dir():
            raise CASError("cas_missing", f"{label}: CAS root is not a directory")
    except OSError as exc:
        raise CASError("cas_missing", f"{label}: cannot inspect CAS root: {exc}") from exc
    root_resolved = base.resolve()
    current = root_resolved
    for part in ("var", "artifacts", "sha256", sha):
        nxt = current / part
        try:
            info = os.lstat(nxt)
        except FileNotFoundError as exc:
            raise CASError("cas_missing", f"{label}: artifact is missing") from exc
        except OSError as exc:
            raise CASError("cas_error", f"{label}: cannot stat artifact: {exc}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise CASError("cas_symlink", f"{label}: artifact path contains a symlink ({part})")
        if part != sha:
            if not stat.S_ISDIR(info.st_mode):
                raise CASError(
                    "cas_not_directory",
                    f"{label}: CAS path component {part} is not a directory",
                )
        elif not stat.S_ISREG(info.st_mode):
            raise CASError("cas_not_regular", f"{label}: artifact is not a regular file")
        current = nxt
    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise CASError("cas_missing", f"{label}: artifact is missing") from exc
    expected = root_resolved / "var" / "artifacts" / "sha256" / sha
    if resolved != expected or not resolved.is_relative_to(root_resolved):
        raise CASError("cas_escape", f"{label}: artifact escapes CAS containment")
    return resolved


def _open_cas_regular(path: Path, label: str) -> int:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise CASError("cas_missing", f"{label}: artifact is missing") from exc
    except OSError as exc:
        raise CASError("cas_error", f"{label}: cannot open artifact: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CASError("cas_not_regular", f"{label}: artifact is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def load_cas_blob(
    root: str | Path,
    *,
    ref: Any,
    sha: Any,
    size: Any = None,
    max_bytes: int | None = None,
    label: str = "artifact",
) -> bytes:
    """Load one content-addressed blob with full containment, hash and size checks."""
    path = _cas_regular_path(root, ref=ref, sha=sha, label=label)
    fd = _open_cas_regular(path, label)
    try:
        info = os.fstat(fd)
        if max_bytes is not None and info.st_size > max_bytes:
            raise CASError("cas_oversize", f"{label}: artifact exceeds size bound")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise CASError("cas_oversize", f"{label}: artifact exceeds size bound")
            chunks.append(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if size is not None:
        if not _is_int(size) or size < 0:
            raise CASError("cas_invalid_ref", f"{label}: declared size is invalid")
        if len(data) != size:
            raise CASError(
                "cas_size_mismatch",
                f"{label}: actual size {len(data)} != declared size {size}",
            )
    if _sha256_bytes(data) != sha:
        raise CASError("cas_hash_mismatch", f"{label}: actual SHA-256 != declared sha256")
    return data


def verify_cas_blob(
    root: str | Path,
    *,
    ref: Any,
    sha: Any,
    size: Any = None,
    label: str = "artifact",
) -> tuple[int, str]:
    """Stream-verify one content-addressed blob without retaining its bytes."""
    path = _cas_regular_path(root, ref=ref, sha=sha, label=label)
    fd = _open_cas_regular(path, label)
    digest = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            total += len(chunk)
            digest.update(chunk)
    finally:
        os.close(fd)
    if size is not None:
        if not _is_int(size) or size < 0:
            raise CASError("cas_invalid_ref", f"{label}: declared size is invalid")
        if total != size:
            raise CASError(
                "cas_size_mismatch", f"{label}: actual size {total} != declared size {size}"
            )
    actual = digest.hexdigest()
    if actual != sha:
        raise CASError("cas_hash_mismatch", f"{label}: actual SHA-256 != declared sha256")
    return total, actual


def _ensure_cas_store_dir(root: str | Path) -> Path:
    base = Path(root)
    try:
        if not base.exists():
            raise CASError("cas_missing", "CAS root is missing")
        if not base.is_dir():
            raise CASError("cas_missing", "CAS root is not a directory")
    except OSError as exc:
        raise CASError("cas_missing", f"cannot inspect CAS root: {exc}") from exc
    root_resolved = base.resolve()
    current = root_resolved
    for part in ("var", "artifacts", "sha256"):
        nxt = current / part
        try:
            info = os.lstat(nxt)
        except FileNotFoundError:
            try:
                os.mkdir(nxt, 0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise CASError("cas_error", f"cannot create CAS directory {part}: {exc}") from exc
            try:
                info = os.lstat(nxt)
            except OSError as exc:
                raise CASError("cas_error", f"cannot stat CAS directory {part}: {exc}") from exc
        except OSError as exc:
            raise CASError("cas_error", f"cannot stat CAS directory {part}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise CASError("cas_symlink", f"CAS path contains a symlink ({part})")
        if not stat.S_ISDIR(info.st_mode):
            raise CASError("cas_not_directory", f"CAS path component {part} is not a directory")
        current = nxt
    return current


def _store_cas_blob(root: str | Path, data: bytes) -> dict[str, Any]:
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("CAS blob data must be bytes")
    payload = bytes(data)
    sha = _sha256_bytes(payload)
    directory = _ensure_cas_store_dir(root)
    ref = CAS_PREFIX + sha
    target = directory / sha

    def existing() -> bool:
        try:
            load_cas_blob(
                root,
                ref=ref,
                sha=sha,
                size=len(payload),
                max_bytes=len(payload),
                label="stored blob",
            )
            return True
        except CASError as exc:
            if exc.code == "cas_missing":
                return False
            raise

    if existing():
        return {"artifact_ref": ref, "size": len(payload), "sha256": sha}
    try:
        fd, temp_name = tempfile.mkstemp(prefix="." + sha + ".", suffix=".tmp", dir=str(directory))
    except OSError as exc:
        raise CASError("cas_error", f"cannot create CAS temp file: {exc}") from exc
    temp_path = Path(temp_name)
    try:
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise CASError("cas_error", f"cannot write CAS blob: {exc}") from exc
        try:
            os.link(temp_path, target)
        except FileExistsError:
            pass
        except OSError as exc:
            raise CASError("cas_error", f"cannot publish CAS blob: {exc}") from exc
    finally:
        try:
            temp_path.unlink()
        except OSError:
            pass
    if not existing():
        raise CASError("cas_error", "CAS blob is missing after publish")
    return {"artifact_ref": ref, "size": len(payload), "sha256": sha}


def store_cas_blob(root: str | Path, data: bytes) -> dict[str, Any]:
    """Store raw bytes at var/artifacts/sha256/<sha>; return content ref fields."""
    return _store_cas_blob(root, data)


def store_strategy_artifact(root: str | Path, artifact: dict[str, Any]) -> dict[str, Any]:
    """Schema-validate, canonicalize and store StrategyArtifactV1; return descriptor."""
    if not isinstance(artifact, dict):
        raise StrategyValidationError(["artifact must be a JSON object"])
    forbidden = _forbidden_key_errors(artifact)
    if forbidden:
        raise StrategyValidationError(forbidden)
    schema_errors = _schema_errors(artifact, STRATEGY_SCHEMA_NAME)
    if schema_errors:
        raise StrategyValidationError(schema_errors)
    data = canonical_artifact_bytes(artifact)
    if len(data) > MAX_STRATEGY_ARTIFACT_BYTES:
        raise StrategyValidationError(
            ["artifact exceeds StrategyArtifactV1 size bound"],
            schema_valid=True,
            semantic_valid=True,
        )
    ref = _store_cas_blob(root, data)
    return {
        "artifact_ref": ref["artifact_ref"],
        "size": ref["size"],
        "sha256": ref["sha256"],
        "schema": STRATEGY_SCHEMA_NAME,
    }


def load_strategy_from_cas(
    root: str | Path,
    descriptor: Any,
    *,
    contract: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Validate descriptor, load blob safely and validate StrategyArtifactV1."""
    errors = validate_strategy_descriptor(descriptor)
    if errors:
        raise StrategyValidationError(errors)
    data = load_cas_blob(
        root,
        ref=descriptor["artifact_ref"],
        sha=descriptor["sha256"],
        size=descriptor["size"],
        max_bytes=MAX_STRATEGY_ARTIFACT_BYTES,
        label="strategy_artifact",
    )
    try:
        artifact = _loads_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, _StrictJSONError) as exc:
        raise StrategyValidationError([f"strategy artifact is not valid JSON: {exc}"]) from exc
    if not isinstance(artifact, dict):
        raise StrategyValidationError(["strategy artifact must be a JSON object"])
    forbidden = _forbidden_key_errors(artifact)
    if forbidden:
        raise StrategyValidationError(forbidden)
    schema_errors = _schema_errors(artifact, STRATEGY_SCHEMA_NAME)
    if schema_errors:
        raise StrategyValidationError(schema_errors)
    if contract is not None:
        if not isinstance(contract, dict):
            raise TypeError("contract must be a mapping or None")
        code, validation = _evaluate_artifact(
            artifact, contract=contract, capability=None, available_atoms=None
        )
        if code is not None:
            raise StrategyValidationError(
                validation["errors"],
                schema_valid=validation["schema_valid"],
                semantic_valid=validation["semantic_valid"],
            )
    return artifact, data


# ---------------------------------------------------------------------------
# Request / analysis / capability validation
# ---------------------------------------------------------------------------


def _issue(code: str, message: str) -> dict[str, str]:
    return {"code": code, "message": str(message).replace("\n", " ")[:MAX_ERROR_CHARS]}


def _available_reject_atoms(contract: dict[str, Any], capability: dict[str, Any]) -> list[str]:
    stated = contract.get("stated_criteria") or {}
    message = str(stated.get("expected_invalid_stderr") or "")
    allowed = capability.get("allowed_reject_atoms")
    allowed_set = set(allowed) if isinstance(allowed, list) else set()
    available: list[str] = []
    for atom in ATOMS:
        if atom not in allowed_set:
            continue
        if atom == "write_stream":
            if message:
                available.append(atom)
        elif atom == "branch_error_block":
            if message and capability.get("error_block_recoverable") is True:
                available.append(atom)
        else:
            available.append(atom)
    return available


def _budget_issues(budgets: Any) -> list[str]:
    if not isinstance(budgets, dict):
        return ["budgets must be an object"]
    expected = {
        "max_attempts",
        "timeout_seconds",
        "max_prompt_tokens",
        "max_completion_tokens",
        "max_total_tokens",
        "max_response_bytes",
        "max_artifact_bytes",
    }
    issues: list[str] = []
    missing = sorted(expected - set(budgets))
    unknown = sorted(set(budgets) - expected)
    if missing:
        issues.append(f"budgets: missing key(s) {', '.join(missing)}")
    if unknown:
        issues.append(f"budgets: unknown key(s) {', '.join(unknown)}")
    attempts = budgets.get("max_attempts")
    if "max_attempts" in budgets and (not _is_int(attempts) or not 1 <= attempts <= MAX_ATTEMPTS):
        issues.append(f"budgets.max_attempts must be an integer in 1..{MAX_ATTEMPTS}")
    timeout = budgets.get("timeout_seconds")
    if "timeout_seconds" in budgets and (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 0 < float(timeout) <= MAX_TIMEOUT_SECONDS
    ):
        issues.append(f"budgets.timeout_seconds must be a number in (0, {MAX_TIMEOUT_SECONDS:g}]")
    for key, upper in (
        ("max_prompt_tokens", 1_000_000),
        ("max_completion_tokens", 1_000_000),
        ("max_total_tokens", 2_000_000),
        ("max_response_bytes", 8_388_608),
        ("max_artifact_bytes", MAX_STRATEGY_ARTIFACT_BYTES),
    ):
        value = budgets.get(key)
        if key in budgets and (not _is_int(value) or not 1 <= value <= upper):
            issues.append(f"budgets.{key} must be an integer in 1..{upper}")
    return issues


def _validate_request_shape(request: Any) -> list[dict[str, str]]:
    if not isinstance(request, dict):
        return [_issue(REASON_REQUEST_INVALID, "authoring request must be a JSON object")]
    expected = {
        "schema_version",
        "job",
        "analysis_facts",
        "analysis_facts_sha256",
        "capability",
        "budgets",
        "provider",
    }
    issues: list[dict[str, str]] = []
    missing = sorted(expected - set(request))
    unknown = sorted(set(request) - expected)
    if missing:
        issues.append(
            _issue(REASON_REQUEST_INVALID, f"request: missing key(s) {', '.join(missing)}")
        )
    if unknown:
        issues.append(
            _issue(REASON_REQUEST_INVALID, f"request: unknown key(s) {', '.join(unknown)}")
        )
    if request.get("schema_version") != REQUEST_SCHEMA_VERSION:
        issues.append(
            _issue(
                REASON_REQUEST_INVALID,
                f"request.schema_version must be {REQUEST_SCHEMA_VERSION!r}",
            )
        )
    if "job" in request and not isinstance(request.get("job"), dict):
        issues.append(_issue(REASON_REQUEST_INVALID, "request.job must be an object"))
    if "analysis_facts" in request and not isinstance(request.get("analysis_facts"), dict):
        issues.append(_issue(REASON_REQUEST_INVALID, "request.analysis_facts must be an object"))
    if "analysis_facts_sha256" in request and not _is_sha256(request.get("analysis_facts_sha256")):
        issues.append(
            _issue(REASON_REQUEST_INVALID, "request.analysis_facts_sha256 must be a sha256 digest")
        )
    if "capability" in request and not isinstance(request.get("capability"), dict):
        issues.append(_issue(REASON_REQUEST_INVALID, "request.capability must be an object"))
    if "provider" in request:
        provider = request.get("provider")
        if not isinstance(provider, dict):
            issues.append(_issue(REASON_REQUEST_INVALID, "request.provider must be an object"))
        else:
            if set(provider) != {"name", "requested_model"}:
                issues.append(
                    _issue(
                        REASON_REQUEST_INVALID,
                        "request.provider must contain exactly name and requested_model",
                    )
                )
            name = provider.get("name")
            if not isinstance(name, str) or not _PROVIDER_NAME_RE.match(name):
                issues.append(_issue(REASON_REQUEST_INVALID, "provider.name is invalid"))
            model = provider.get("requested_model")
            if not isinstance(model, str) or not _MODEL_NAME_RE.match(model):
                issues.append(_issue(REASON_REQUEST_INVALID, "provider.requested_model is invalid"))
    if "budgets" in request:
        for message in _budget_issues(request.get("budgets")):
            issues.append(_issue(REASON_REQUEST_INVALID, message))
    return issues


def _validate_job_document(job: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    schema_errors = _schema_errors(job, JOB_SCHEMA_NAME)
    if schema_errors:
        issues.append(_issue(REASON_JOB_INVALID, "RepairJobV1 schema: " + schema_errors[0]))
        return issues
    if job.get("intake_mode") != "general_upload":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_INTAKE_MODE,
                "generic authoring requires an admitted general_upload RepairJobV1",
            )
        )
    admission = job.get("admission") or {}
    if admission.get("status") != "accepted":
        reasons = ", ".join(admission.get("reason_codes") or []) or "no reason codes"
        issues.append(
            _issue(
                REASON_JOB_NOT_ACCEPTED,
                f"RepairJobV1 admission status is {admission.get('status')!r}: {reasons}",
            )
        )
    contract = job.get("contract")
    provenance = job.get("provenance") or {}
    if contract is None or provenance.get("contract_sha256") is None:
        issues.append(
            _issue(REASON_CONTRACT_MISSING, "frozen RepairContractV1 is missing from the job")
        )
    elif contract.get("schema") != CONTRACT_SCHEMA_NAME:
        issues.append(
            _issue(
                REASON_CONTRACT_NOT_REPAIR_CONTRACT_V1,
                "job contract schema is "
                f"{contract.get('schema')!r}; generic S1 authoring requires RepairContractV1",
            )
        )
    request = job.get("request") or {}
    if request.get("repair_backend") != "s1":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                f"repair_backend {request.get('repair_backend')!r} is not supported by this "
                "authoring interface",
            )
        )
    return issues


def _verify_job_internal_bindings(job: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    try:
        binary = job["binary"]
        cases = job["cases"]
        provenance = job["provenance"]
        contract = job.get("contract")
        if binary["sha256"] != provenance["binary_sha256"]:
            issues.append(_issue(REASON_JOB_INVALID, "binary: provenance binary_sha256 mismatch"))
        if cases["case_bundle_sha256"] != provenance["case_bundle_sha256"]:
            issues.append(
                _issue(
                    REASON_CASES_BINDING_MISMATCH, "cases: provenance case_bundle_sha256 mismatch"
                )
            )
        if cases["case_set_sha256"] != provenance["case_set_sha256"]:
            issues.append(
                _issue(REASON_CASES_BINDING_MISMATCH, "cases: provenance case_set_sha256 mismatch")
            )
        records = cases["records"]
        if not isinstance(records, list):
            raise TypeError("cases.records must be a list")
        if case_bundle_sha(records) != cases["case_bundle_sha256"]:
            issues.append(
                _issue(
                    REASON_CASES_BINDING_MISMATCH,
                    "cases: case_bundle_sha256 does not match the stored records",
                )
            )
        valid_records = [
            record
            for record in records
            if isinstance(record, dict) and record.get("validation_status") == "valid"
        ]
        if case_set_sha(valid_records) != cases["case_set_sha256"]:
            issues.append(
                _issue(
                    REASON_CASES_BINDING_MISMATCH,
                    "cases: case_set_sha256 does not match the valid records",
                )
            )
        evidence = job.get("evidence") or []
        if evidence_bundle_sha(evidence) != provenance["evidence_bundle_sha256"]:
            issues.append(
                _issue(
                    REASON_JOB_INVALID,
                    "evidence: provenance evidence_bundle_sha256 mismatch",
                )
            )
        if contract is not None:
            if contract.get("sha256") != provenance.get("contract_sha256"):
                issues.append(
                    _issue(
                        REASON_CONTRACT_BINDING_MISMATCH,
                        "contract: sha256 != provenance.contract_sha256",
                    )
                )
            if contract.get("binary_sha256") != binary["sha256"]:
                issues.append(
                    _issue(
                        REASON_CONTRACT_BINDING_MISMATCH,
                        "contract: binary_sha256 binding mismatch",
                    )
                )
            if contract.get("case_set_sha256") != cases["case_set_sha256"]:
                issues.append(
                    _issue(
                        REASON_CONTRACT_BINDING_MISMATCH,
                        "contract: case_set_sha256 binding mismatch",
                    )
                )
        computed_fp = job_request_fingerprint(job)
        if computed_fp != provenance["request_fingerprint"]:
            issues.append(
                _issue(
                    REASON_JOB_INVALID,
                    "provenance: request_fingerprint does not match the job fields",
                )
            )
    except (KeyError, TypeError, ValueError) as exc:
        issues.append(_issue(REASON_JOB_INVALID, f"job binding check failed: {exc}"))
    return issues


def _verify_job_artifacts_cas(job: dict[str, Any], root: Path) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []

    def check(ref: Any, sha: Any, size: Any, label: str) -> None:
        try:
            verify_cas_blob(root, ref=ref, sha=sha, size=size, label=label)
        except CASError as exc:
            issues.append(_issue(REASON_INPUT_INTEGRITY_FAILED, f"{label}: {exc.detail}"))

    try:
        binary = job["binary"]
        check(binary.get("artifact_ref"), binary.get("sha256"), binary.get("size"), "binary")
        for record in job["cases"]["records"]:
            case_id = record.get("case_id")
            raw = record.get("raw_artifact") or {}
            check(raw.get("artifact_ref"), raw.get("sha256"), raw.get("size"), f"case {case_id}")
            if record.get("raw_sha256") != raw.get("sha256"):
                issues.append(
                    _issue(
                        REASON_INPUT_INTEGRITY_FAILED,
                        f"case {case_id}: raw_sha256 != raw_artifact.sha256",
                    )
                )
            inp = record.get("input") or {}
            stdin_ref = inp.get("stdin_artifact_ref")
            stdin_sha = inp.get("stdin_sha256")
            if stdin_ref is None:
                if stdin_sha is not None:
                    issues.append(
                        _issue(
                            REASON_INPUT_INTEGRITY_FAILED,
                            f"case {case_id}: stdin_sha256 without ref",
                        )
                    )
            else:
                check(stdin_ref, stdin_sha, None, f"case {case_id} stdin")
        for item in job.get("evidence") or []:
            check(
                item.get("artifact_ref"),
                item.get("sha256"),
                item.get("size"),
                f"evidence {item.get('evidence_id')}",
            )
    except (KeyError, TypeError, AttributeError) as exc:
        issues.append(_issue(REASON_JOB_INVALID, f"job artifact references are malformed: {exc}"))
    return issues


def _load_contract(job: dict[str, Any], root: Path) -> dict[str, Any]:
    summary = job["contract"]
    if summary is None or job["provenance"].get("contract_sha256") is None:
        raise _Refusal(
            "needs_input",
            [_issue(REASON_CONTRACT_MISSING, "frozen RepairContractV1 is missing from the job")],
        )
    if summary.get("schema") != CONTRACT_SCHEMA_NAME:
        raise _Refusal(
            "needs_input",
            [
                _issue(
                    REASON_CONTRACT_NOT_REPAIR_CONTRACT_V1,
                    "job contract schema is "
                    f"{summary.get('schema')!r}; generic S1 authoring requires RepairContractV1",
                )
            ],
        )
    try:
        data = load_cas_blob(
            root,
            ref=summary.get("artifact_ref"),
            sha=summary.get("sha256"),
            size=None,
            max_bytes=MAX_CONTRACT_BYTES,
            label="contract",
        )
    except CASError as exc:
        raise _Refusal(
            "refused",
            [_issue(REASON_INPUT_INTEGRITY_FAILED, f"contract: {exc.detail}")],
        ) from exc
    try:
        contract = _loads_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, _StrictJSONError) as exc:
        raise _Refusal(
            "needs_input",
            [_issue(REASON_CONTRACT_INVALID, f"contract is not valid JSON: {exc}")],
        ) from exc
    if not isinstance(contract, dict):
        raise _Refusal(
            "needs_input", [_issue(REASON_CONTRACT_INVALID, "contract must be a JSON object")]
        )
    schema_errors = _schema_errors(contract, CONTRACT_SCHEMA_NAME)
    if schema_errors:
        raise _Refusal(
            "needs_input",
            [
                _issue(REASON_CONTRACT_INVALID, f"RepairContractV1 schema: {message}")
                for message in schema_errors[:6]
            ],
        )
    allowed = contract["allowed_edits"]
    if allowed["min_edits"] > allowed["max_edits"]:
        raise _Refusal(
            "needs_input",
            [_issue(REASON_CONTRACT_INVALID, "allowed_edits.min_edits > max_edits")],
        )
    perms = contract["repair_policy"]["segment_permissions"]
    for key in (
        "forbid_wx",
        "forbid_new_segments",
        "forbid_new_imports",
        "forbid_text_relocation",
    ):
        if perms.get(key) is not True:
            raise _Refusal(
                "needs_input",
                [_issue(REASON_CONTRACT_INVALID, f"segment_permissions.{key} must be true")],
            )
    binding_issues: list[dict[str, str]] = []
    if contract["binary_sha256"] != job["binary"]["sha256"]:
        binding_issues.append(
            _issue(
                REASON_CONTRACT_BINDING_MISMATCH,
                "contract.binary_sha256 does not match job binary",
            )
        )
    if contract["case_set_sha256"] != job["cases"]["case_set_sha256"]:
        binding_issues.append(
            _issue(
                REASON_CONTRACT_BINDING_MISMATCH,
                "contract.case_set_sha256 does not match job case set",
            )
        )
    if summary.get("binary_sha256") != job["binary"]["sha256"]:
        binding_issues.append(
            _issue(
                REASON_CONTRACT_BINDING_MISMATCH,
                "job contract.binary_sha256 does not match job binary",
            )
        )
    if summary.get("case_set_sha256") != job["cases"]["case_set_sha256"]:
        binding_issues.append(
            _issue(
                REASON_CONTRACT_BINDING_MISMATCH,
                "job contract.case_set_sha256 does not match job case set",
            )
        )
    if binding_issues:
        raise _Refusal("needs_input", binding_issues)
    return contract


def _validate_contract_scope(contract: dict[str, Any]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    allowed = contract["allowed_edits"]
    if set(allowed["edit_names"]) != {"patch_site", "stub_code"}:
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                "contract allowed_edits.edit_names must be exactly patch_site and stub_code",
            )
        )
    if not (allowed["min_edits"] <= 2 <= allowed["max_edits"]):
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                "contract allowed_edits bounds do not contain the two edits the S1 engine emits",
            )
        )
    stub = contract["repair_policy"]["stub"]
    if stub.get("arch") != "x86-64" or stub.get("relocation") != "rip_relative":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE, "contract repair_policy.stub arch/relocation unsupported"
            )
        )
    site = contract["site_binding"]
    operand_map = site.get("operand_map")
    if not isinstance(operand_map, dict) or not operand_map:
        issues.append(
            _issue(
                REASON_OPERAND_BINDING_MISSING,
                "contract site_binding.operand_map is missing or empty; generic authoring "
                "does not assume implicit register bindings",
            )
        )
    else:
        if len(operand_map) > MAX_OPERAND_MAP_ENTRIES:
            issues.append(
                _issue(
                    REASON_OPERAND_BINDING_MISSING,
                    "contract site_binding.operand_map has more than "
                    f"{MAX_OPERAND_MAP_ENTRIES} entries",
                )
            )
        for name, register in operand_map.items():
            if (
                not isinstance(name, str)
                or not name
                or len(name) > 64
                or not isinstance(register, str)
                or not register
                or len(register) > 16
                or not name.isprintable()
                or not register.isprintable()
            ):
                issues.append(
                    _issue(
                        REASON_OPERAND_BINDING_MISSING,
                        "contract site_binding.operand_map entries must be printable "
                        "name->register strings",
                    )
                )
                break
    return issues


def _validate_cases_and_oracle(
    job: dict[str, Any], contract: dict[str, Any]
) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    records = job["cases"]["records"]
    if not records:
        return [_issue(REASON_CASES_MISSING, "RepairJobV1 has no case records")]
    valid_records = [
        record
        for record in records
        if isinstance(record, dict) and record.get("validation_status") == "valid"
    ]
    invalid_records = [
        record
        for record in records
        if isinstance(record, dict) and record.get("validation_status") == "invalid"
    ]
    if len(valid_records) + len(invalid_records) != len(records):
        issues.append(_issue(REASON_CASES_INVALID, "case records have malformed validation_status"))
    if not valid_records:
        issues.append(_issue(REASON_CASES_MISSING, "RepairJobV1 has no valid cases"))
        return issues
    declared_valid = sorted(job["cases"]["valid_case_ids"])
    actual_valid = sorted(record.get("case_id") for record in valid_records)
    if declared_valid != actual_valid:
        issues.append(
            _issue(
                REASON_CASES_BINDING_MISMATCH,
                "valid_case_ids do not match the valid case records",
            )
        )
    declared_invalid = sorted(job["cases"].get("invalid_case_ids") or [])
    actual_invalid = sorted(record.get("case_id") for record in invalid_records)
    if declared_invalid != actual_invalid:
        issues.append(
            _issue(
                REASON_CASES_BINDING_MISMATCH,
                "invalid_case_ids do not match the invalid case records",
            )
        )
    for record in valid_records:
        case_id = record.get("case_id")
        raw = record.get("raw_artifact") or {}
        if record.get("raw_sha256") != raw.get("sha256"):
            issues.append(
                _issue(
                    REASON_CASES_BINDING_MISMATCH,
                    f"case {case_id}: raw_sha256 != raw_artifact.sha256",
                )
            )
        try:
            if case_canonical_sha(record) != record.get("canonical_sha256"):
                issues.append(
                    _issue(
                        REASON_CASES_BINDING_MISMATCH,
                        f"case {case_id}: canonical_sha256 does not match the case content",
                    )
                )
        except (KeyError, TypeError, ValueError) as exc:
            issues.append(
                _issue(REASON_CASES_INVALID, f"case {case_id}: cannot canonicalize case: {exc}")
            )
    kinds = {record.get("kind") for record in valid_records}
    if "valid_regression" not in kinds or "invalid_poc" not in kinds:
        issues.append(
            _issue(
                REASON_CASES_INCOMPLETE,
                "generic S1 authoring requires at least one valid_regression case and one "
                "invalid_poc case with explicit expectations",
            )
        )
    expectations: dict[str, int] = {}
    for record in valid_records:
        case_id = record.get("case_id")
        expectation = record.get("expectation")
        exit_code = expectation.get("exit_code") if isinstance(expectation, dict) else None
        if not _is_int(exit_code):
            issues.append(
                _issue(
                    REASON_ORACLE_EXPECTATION_UNSUPPORTED,
                    f"case {case_id}: expectation.exit_code must be an integer for the "
                    "exit-code oracle scope",
                )
            )
            continue
        expectations[str(case_id)] = exit_code
    stated = contract.get("stated_criteria") or {}
    expected_valid_exit = stated.get("expected_valid_exit_code")
    if _is_int(expected_valid_exit):
        for record in valid_records:
            if record.get("kind") == "valid_regression":
                case_id = str(record.get("case_id"))
                if expectations.get(case_id) != expected_valid_exit:
                    issues.append(
                        _issue(
                            REASON_ORACLE_EXPECTATION_MISMATCH,
                            f"case {case_id}: valid_regression exit_code does not match "
                            "contract stated_criteria.expected_valid_exit_code",
                        )
                    )
    expected_invalid_exit = stated.get("expected_invalid_exit_code")
    if _is_int(expected_invalid_exit):
        for record in valid_records:
            if record.get("kind") == "invalid_poc":
                case_id = str(record.get("case_id"))
                if expectations.get(case_id) != expected_invalid_exit:
                    issues.append(
                        _issue(
                            REASON_ORACLE_EXPECTATION_MISMATCH,
                            f"case {case_id}: invalid_poc exit_code does not match "
                            "contract stated_criteria.expected_invalid_exit_code",
                        )
                    )
    return issues


def _analysis_facts_structure_errors(facts: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(facts, dict):
        return ["analysis_facts must be a JSON object"]
    required = {
        "schema_version",
        "job_id",
        "job_request_fingerprint",
        "binary_sha256",
        "contract_sha256",
        "case_set_sha256",
        "analyzer_version",
        "sufficient_evidence",
        "binary_facts",
        "finding",
        "site_window",
        "operand_map",
    }
    missing = sorted(required - set(facts))
    unknown = sorted(set(facts) - required)
    if missing:
        errors.append(f"analysis_facts: missing key(s) {', '.join(missing)}")
    if unknown:
        errors.append(f"analysis_facts: unknown key(s) {', '.join(unknown)}")
    if missing or unknown:
        return errors
    if facts.get("schema_version") != ANALYSIS_FACTS_SCHEMA_VERSION:
        errors.append(f"analysis_facts.schema_version must be {ANALYSIS_FACTS_SCHEMA_VERSION!r}")
    for key in (
        "job_id",
        "job_request_fingerprint",
        "binary_sha256",
        "contract_sha256",
        "case_set_sha256",
    ):
        value = facts.get(key)
        if not isinstance(value, str) or not value or len(value) > 128:
            errors.append(f"analysis_facts.{key} must be a non-empty bounded string")
    if isinstance(facts.get("job_id"), str) and not _JOB_ID_RE.match(facts["job_id"]):
        errors.append("analysis_facts.job_id must match tsk_<16 hex>")
    for key in ("job_request_fingerprint", "binary_sha256", "contract_sha256", "case_set_sha256"):
        if key in facts and not _is_sha256(facts.get(key)):
            errors.append(f"analysis_facts.{key} must be a sha256 hex digest")
    analyzer_version = facts.get("analyzer_version")
    if (
        not isinstance(analyzer_version, str)
        or not analyzer_version.strip()
        or len(analyzer_version) > 128
    ):
        errors.append("analysis_facts.analyzer_version must be a non-empty bounded string")
    if not isinstance(facts.get("sufficient_evidence"), bool):
        errors.append("analysis_facts.sufficient_evidence must be a boolean")
    try:
        size = len(canonical_json(facts).encode("utf-8"))
        if size > MAX_ANALYSIS_FACTS_BYTES:
            errors.append(f"analysis_facts exceeds {MAX_ANALYSIS_FACTS_BYTES} bytes ({size})")
    except (TypeError, ValueError) as exc:
        errors.append(f"analysis_facts is not canonicalizable: {exc}")

    binary = facts.get("binary_facts")
    if not isinstance(binary, dict):
        errors.append("analysis_facts.binary_facts must be an object")
    else:
        required_binary = {"class", "endianness", "machine", "type", "os_abi", "segments"}
        optional_binary = {"entry"}
        missing_b = sorted(required_binary - set(binary))
        unknown_b = sorted(set(binary) - required_binary - optional_binary)
        if missing_b:
            errors.append(f"binary_facts: missing key(s) {', '.join(missing_b)}")
        if unknown_b:
            errors.append(f"binary_facts: unknown key(s) {', '.join(unknown_b)}")
        for key in ("class", "endianness", "machine", "type", "os_abi"):
            value = binary.get(key)
            if not isinstance(value, str) or not value or len(value) > 64:
                errors.append(f"binary_facts.{key} must be a non-empty bounded string")
        if "entry" in binary and (
            not isinstance(binary.get("entry"), str)
            or not binary["entry"]
            or len(binary["entry"]) > 32
        ):
            errors.append("binary_facts.entry must be a non-empty bounded string when present")
        segments = binary.get("segments")
        if not isinstance(segments, list) or not 1 <= len(segments) <= MAX_ANALYSIS_SEGMENTS:
            errors.append(
                f"binary_facts.segments must be a list of 1..{MAX_ANALYSIS_SEGMENTS} segments"
            )
        else:
            for index, segment in enumerate(segments):
                where = f"binary_facts.segments[{index}]"
                if not isinstance(segment, dict):
                    errors.append(f"{where} must be an object")
                    continue
                _check_keys(
                    segment,
                    required={"vaddr", "filesz", "memsz", "flags"},
                    optional=set(),
                    path=where,
                    errors=errors,
                )
                if not isinstance(segment.get("vaddr"), str) or not _HEX_RE.match(
                    str(segment.get("vaddr"))
                ):
                    errors.append(f"{where}.vaddr must be a lowercase hex address")
                for size_key in ("filesz", "memsz"):
                    if not _is_int(segment.get(size_key)) or segment[size_key] < 0:
                        errors.append(f"{where}.{size_key} must be a non-negative integer")
                if not isinstance(segment.get("flags"), str) or not _FLAGS_RE.match(
                    segment["flags"]
                ):
                    errors.append(f"{where}.flags must match [R-][W-][X-]")

    finding = facts.get("finding")
    if not isinstance(finding, dict):
        errors.append("analysis_facts.finding must be an object")
    else:
        required_finding = {
            "defect_class",
            "function",
            "address",
            "instruction",
            "instruction_hex",
            "status",
            "evidence",
        }
        optional_finding = {"cwe", "confidence"}
        missing_f = sorted(required_finding - set(finding))
        unknown_f = sorted(set(finding) - required_finding - optional_finding)
        if missing_f:
            errors.append(f"finding: missing key(s) {', '.join(missing_f)}")
        if unknown_f:
            errors.append(f"finding: unknown key(s) {', '.join(unknown_f)}")
        for key, limit in (
            ("defect_class", 128),
            ("function", 128),
            ("instruction", 200),
            ("status", 64),
        ):
            value = finding.get(key)
            if not isinstance(value, str) or not value or len(value) > limit:
                errors.append(f"finding.{key} must be a non-empty bounded string")
        if not isinstance(finding.get("address"), str) or not _HEX_RE.match(
            str(finding.get("address"))
        ):
            errors.append("finding.address must be a lowercase hex address")
        instruction_hex = finding.get("instruction_hex")
        if (
            not isinstance(instruction_hex, str)
            or not _HEX_BYTES_RE.match(instruction_hex)
            or len(instruction_hex) > 128
        ):
            errors.append("finding.instruction_hex must be a bounded lowercase hex byte string")
        evidence = finding.get("evidence")
        if not isinstance(evidence, list) or not 1 <= len(evidence) <= MAX_ANALYSIS_EVIDENCE_ITEMS:
            errors.append(
                f"finding.evidence must be a list of 1..{MAX_ANALYSIS_EVIDENCE_ITEMS} strings"
            )
        else:
            for index, item in enumerate(evidence):
                if not isinstance(item, str) or not item or len(item) > MAX_ANALYSIS_EVIDENCE_CHARS:
                    errors.append(
                        f"finding.evidence[{index}] must be a non-empty string of at most "
                        f"{MAX_ANALYSIS_EVIDENCE_CHARS} characters"
                    )
        if "cwe" in finding and (
            not isinstance(finding.get("cwe"), str)
            or not finding["cwe"]
            or len(finding["cwe"]) > 32
        ):
            errors.append("finding.cwe must be a non-empty bounded string when present")
        if "confidence" in finding:
            confidence = finding.get("confidence")
            if (
                isinstance(confidence, bool)
                or not isinstance(confidence, (int, float))
                or not 0 <= float(confidence) <= 1
            ):
                errors.append("finding.confidence must be a number in 0..1 when present")

    site_window = facts.get("site_window")
    if not isinstance(site_window, list) or not 1 <= len(site_window) <= MAX_ANALYSIS_INSTRUCTIONS:
        errors.append(
            f"analysis_facts.site_window must be a list of 1..{MAX_ANALYSIS_INSTRUCTIONS} "
            "instructions"
        )
    else:
        for index, item in enumerate(site_window):
            where = f"site_window[{index}]"
            if not isinstance(item, dict):
                errors.append(f"{where} must be an object")
                continue
            _check_keys(
                item,
                required={"address", "bytes", "mnemonic", "op_str"},
                optional=set(),
                path=where,
                errors=errors,
            )
            if not isinstance(item.get("address"), str) or not _HEX_RE.match(
                str(item.get("address"))
            ):
                errors.append(f"{where}.address must be a lowercase hex address")
            raw_bytes = item.get("bytes")
            if (
                not isinstance(raw_bytes, str)
                or not raw_bytes
                or len(raw_bytes) > 128
                or not (_HEX_BYTES_RE.match(raw_bytes) or _HEX_BYTES_SPACED_RE.match(raw_bytes))
            ):
                errors.append(f"{where}.bytes must be bounded lowercase hex bytes")
            if (
                not isinstance(item.get("mnemonic"), str)
                or not item["mnemonic"]
                or len(item["mnemonic"]) > 32
            ):
                errors.append(f"{where}.mnemonic must be a non-empty bounded string")
            if not isinstance(item.get("op_str"), str) or len(item["op_str"]) > 200:
                errors.append(f"{where}.op_str must be a bounded string")

    operand_map = facts.get("operand_map")
    if not isinstance(operand_map, dict) or not 1 <= len(operand_map) <= MAX_OPERAND_MAP_ENTRIES:
        errors.append(
            "analysis_facts.operand_map must be an object with 1.."
            f"{MAX_OPERAND_MAP_ENTRIES} entries"
        )
    else:
        for name, register in operand_map.items():
            if (
                not isinstance(name, str)
                or not name
                or len(name) > 64
                or not isinstance(register, str)
                or not register
                or len(register) > 16
                or not name.isprintable()
                or not register.isprintable()
            ):
                errors.append(
                    "analysis_facts.operand_map entries must be printable name->register strings"
                )
                break
    return errors[:MAX_ERRORS]


def _validate_analysis_facts(
    facts: Any,
    supplied_sha: Any,
    *,
    job: dict[str, Any],
    contract: dict[str, Any],
) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    structural = _analysis_facts_structure_errors(facts)
    if structural:
        return [_issue(REASON_ANALYSIS_FACTS_INVALID, message) for message in structural]
    try:
        digest = analysis_facts_digest(facts)
    except (TypeError, ValueError) as exc:
        return [_issue(REASON_ANALYSIS_FACTS_INVALID, f"cannot hash analysis_facts: {exc}")]
    if supplied_sha != digest:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis_facts_sha256 does not match the analysis_facts document",
            )
        )
    expected_fields = {
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": job["contract"]["sha256"],
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "analyzer_version": job["provenance"]["analyzer_version"],
    }
    for key, expected in expected_fields.items():
        if facts.get(key) != expected:
            issues.append(
                _issue(
                    REASON_ANALYSIS_BINDING_MISMATCH,
                    f"analysis_facts.{key} does not match the frozen job/contract binding",
                )
            )
    finding = facts["finding"]
    site = contract["site_binding"]
    if finding["defect_class"] != contract["defect_class"]:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis finding defect_class does not match contract.defect_class",
            )
        )
    if finding["function"] != site["function"]:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis finding function does not match contract.site_binding.function",
            )
        )
    if finding["address"] != site["address"]:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis finding address does not match contract.site_binding.address",
            )
        )
    if finding["instruction_hex"] != site["instruction_hex"]:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis finding instruction_hex does not match contract site instruction",
            )
        )
    if facts["operand_map"] != site["operand_map"]:
        issues.append(
            _issue(
                REASON_ANALYSIS_BINDING_MISMATCH,
                "analysis operand_map does not match contract.site_binding.operand_map",
            )
        )
    site_entry = next(
        (
            item
            for item in facts["site_window"]
            if item["address"] == site["address"]
            and item["bytes"].replace(" ", "") == site["instruction_hex"]
        ),
        None,
    )
    if site_entry is None:
        issues.append(
            _issue(
                REASON_INSUFFICIENT_EVIDENCE,
                "analysis site_window does not contain the contract site address and bytes",
            )
        )
    elf = job["binary"]["elf"]
    binary_facts = facts["binary_facts"]
    for key in ("class", "endianness", "machine", "type", "os_abi"):
        if binary_facts.get(key) != elf.get(key):
            issues.append(
                _issue(
                    REASON_ANALYSIS_BINDING_MISMATCH,
                    f"analysis binary_facts.{key} does not match job binary ELF facts",
                )
            )
    if facts["sufficient_evidence"] is not True:
        issues.append(
            _issue(
                REASON_INSUFFICIENT_EVIDENCE,
                "analysis facts declare sufficient_evidence=false; authoring refuses to guess",
            )
        )
    supported_envelope = (
        elf.get("recognized") is True
        and elf.get("class") == "ELF64"
        and elf.get("endianness") == "little"
        and elf.get("machine") == "EM_X86_64"
        and elf.get("type") == "ET_EXEC"
        and elf.get("os_abi") in ("System V", "Linux")
        and elf.get("header_valid") is True
        and elf.get("program_headers_valid") is True
        and elf.get("segments_valid") is True
        and elf.get("truncated") is False
    )
    if not supported_envelope:
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                "binary is outside the declared ELF64 little-endian ET_EXEC x86-64 "
                "support envelope",
            )
        )
    return issues


def _capability_structure_errors(capability: Any) -> list[str]:
    if not isinstance(capability, dict):
        return ["capability must be a JSON object"]
    required = {
        "schema_version",
        "supported",
        "reason_codes",
        "repair_backend",
        "architecture",
        "format",
        "edit_mode",
        "zero_cave_available",
        "support_matrix_version",
        "allowed_reject_atoms",
        "allowed_predicate_ops",
        "allowed_operand_kinds",
        "error_block_recoverable",
    }
    errors: list[str] = []
    missing = sorted(required - set(capability))
    unknown = sorted(set(capability) - required)
    if missing:
        errors.append(f"capability: missing key(s) {', '.join(missing)}")
    if unknown:
        errors.append(f"capability: unknown key(s) {', '.join(unknown)}")
    if missing or unknown:
        return errors
    if capability.get("schema_version") != CAPABILITY_SCHEMA_VERSION:
        errors.append(f"capability.schema_version must be {CAPABILITY_SCHEMA_VERSION!r}")
    supported = capability.get("supported")
    if not isinstance(supported, bool):
        errors.append("capability.supported must be a boolean")
    reasons = capability.get("reason_codes")
    if (
        not isinstance(reasons, list)
        or len(reasons) > 16
        or any(not isinstance(item, str) or not item or len(item) > 256 for item in reasons)
    ):
        errors.append("capability.reason_codes must be a list of at most 16 bounded strings")
    elif supported is True and reasons:
        errors.append("capability.reason_codes must be empty when supported is true")
    for key in (
        "repair_backend",
        "architecture",
        "format",
        "edit_mode",
        "support_matrix_version",
    ):
        value = capability.get(key)
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > 128
            or not value.isprintable()
        ):
            errors.append(f"capability.{key} must be a non-empty bounded printable string")
    for key in ("zero_cave_available", "error_block_recoverable"):
        if not isinstance(capability.get(key), bool):
            errors.append(f"capability.{key} must be a boolean")
    allowed_atoms = capability.get("allowed_reject_atoms")
    if (
        not isinstance(allowed_atoms, list)
        or not allowed_atoms
        or len(set(allowed_atoms)) != len(allowed_atoms)
        or any(atom not in ATOMS for atom in allowed_atoms)
    ):
        errors.append(
            "capability.allowed_reject_atoms must be a non-empty unique subset of "
            + ", ".join(ATOMS)
        )
    allowed_ops = capability.get("allowed_predicate_ops")
    if (
        not isinstance(allowed_ops, list)
        or not allowed_ops
        or len(set(allowed_ops)) != len(allowed_ops)
        or any(op not in PREDICATE_OPS for op in allowed_ops)
    ):
        errors.append(
            "capability.allowed_predicate_ops must be a non-empty unique subset of predicate ops"
        )
    allowed_kinds = capability.get("allowed_operand_kinds")
    if (
        not isinstance(allowed_kinds, list)
        or not allowed_kinds
        or len(set(allowed_kinds)) != len(allowed_kinds)
        or any(kind not in OPERAND_KINDS for kind in allowed_kinds)
    ):
        errors.append(
            "capability.allowed_operand_kinds must be a non-empty unique subset of "
            "operand, constant, memory"
        )
    return errors[:MAX_ERRORS]


def _validate_capability(
    capability: Any, *, job: dict[str, Any], contract: dict[str, Any]
) -> tuple[list[dict[str, str]], list[str]]:
    structural = _capability_structure_errors(capability)
    if structural:
        return [_issue(REASON_CAPABILITY_INVALID, message) for message in structural], []
    assert isinstance(capability, dict)
    issues: list[dict[str, str]] = []
    if capability["supported"] is not True:
        reasons = capability.get("reason_codes") or ["capability.supported is false"]
        issues.append(
            _issue(REASON_CAPABILITY_UNSUPPORTED, "capability unsupported: " + ", ".join(reasons))
        )
        return issues, []
    if capability["repair_backend"] != job["request"]["repair_backend"]:
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                "capability.repair_backend does not match the job repair_backend",
            )
        )
    if capability["architecture"] != "x86-64":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                f"capability.architecture {capability['architecture']!r} is not x86-64",
            )
        )
    if capability["format"] != "ELF64":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                f"capability.format {capability['format']!r} is not ELF64",
            )
        )
    if capability["edit_mode"] != "zero_cave_bounded_patch":
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                f"capability.edit_mode {capability['edit_mode']!r} is not zero_cave_bounded_patch",
            )
        )
    if capability["zero_cave_available"] is not True:
        issues.append(_issue(REASON_UNSUPPORTED_SCOPE, "capability declares no usable zero cave"))
    available = _available_reject_atoms(contract, capability)
    if not any(atom in TERMINAL_ATOMS for atom in available):
        issues.append(
            _issue(
                REASON_UNSUPPORTED_SCOPE,
                "no terminal reject atom is available for this contract and capability",
            )
        )
    return issues, available


def _prompt_meta(prompt: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": PROMPT_VERSION,
        "system_prompt_sha256": prompt["system_prompt_sha256"],
        "user_prompt_sha256": prompt["user_prompt_sha256"],
        "prompt_sha256": prompt["prompt_sha256"],
        "estimated_prompt_tokens": prompt["estimated_prompt_tokens"],
    }


def _prepare_context(request: Any, root: Path, state: _RunState) -> _Prepared:
    shape_issues = _validate_request_shape(request)
    if shape_issues:
        raise _Refusal("refused", shape_issues)
    state.request = request
    try:
        state.request_fingerprint = authoring_request_fingerprint(request)
    except (TypeError, ValueError) as exc:
        raise _Refusal(
            "refused",
            [_issue(REASON_REQUEST_INVALID, f"request is not canonicalizable: {exc}")],
        ) from exc
    provider = request["provider"]
    budgets = request["budgets"]
    state.provider_config = {
        "name": provider["name"],
        "requested_model": provider["requested_model"],
    }
    state.budgets = budgets
    job = request["job"]
    issues = _validate_job_document(job)
    if issues:
        raise _Refusal("needs_input", issues)
    issues = _verify_job_internal_bindings(job)
    if issues:
        raise _Refusal("needs_input", issues)
    issues = _verify_job_artifacts_cas(job, root)
    if issues:
        raise _Refusal("refused", issues)
    contract = _load_contract(job, root)
    issues = _validate_contract_scope(contract)
    if issues:
        raise _Refusal("needs_input", issues)
    issues = _validate_cases_and_oracle(job, contract)
    if issues:
        raise _Refusal("needs_input", issues)
    analysis_facts = request["analysis_facts"]
    issues = _validate_analysis_facts(
        analysis_facts,
        request["analysis_facts_sha256"],
        job=job,
        contract=contract,
    )
    if issues:
        raise _Refusal("needs_input", issues)
    capability = request["capability"]
    issues, available = _validate_capability(capability, job=job, contract=contract)
    if issues:
        raise _Refusal("needs_input", issues)
    bindings = {
        "job_id": job["job_id"],
        "job_request_fingerprint": job["provenance"]["request_fingerprint"],
        "job_document_sha256": _domain_sha(JOB_DOCUMENT_PREFIX, job),
        "binary_sha256": job["binary"]["sha256"],
        "contract_sha256": job["contract"]["sha256"],
        "contract_canonical_sha256": _domain_sha(CONTRACT_DOCUMENT_PREFIX, contract),
        "case_set_sha256": job["cases"]["case_set_sha256"],
        "case_bundle_sha256": job["cases"]["case_bundle_sha256"],
        "evidence_bundle_sha256": job["provenance"]["evidence_bundle_sha256"],
        "analysis_facts_sha256": analysis_facts_digest(analysis_facts),
        "capability_sha256": _domain_sha(CAPABILITY_PREFIX, capability),
        "budgets_sha256": _domain_sha(BUDGETS_PREFIX, budgets),
        "provider_config_sha256": _domain_sha(PROVIDER_CONFIG_PREFIX, provider),
        "analyzer_version": job["provenance"]["analyzer_version"],
        "request_fingerprint": state.request_fingerprint,
    }
    state.bindings = bindings
    state.job_request_fingerprint = job["provenance"]["request_fingerprint"]
    try:
        prompt = build_authoring_prompt(
            interface_version=INTERFACE_VERSION,
            request_schema_version=REQUEST_SCHEMA_VERSION,
            bindings=bindings,
            contract=contract,
            analysis_facts=analysis_facts,
            capability=capability,
            available_reject_atoms=available,
        )
    except PromptPolicyError as exc:
        raise _Refusal("refused", [_issue(REASON_PROMPT_CONTENT_REJECTED, str(exc))]) from exc
    state.prompt = prompt
    state.prompt_meta = _prompt_meta(prompt)
    if prompt["estimated_prompt_tokens"] > budgets["max_prompt_tokens"]:
        raise _Refusal(
            "refused",
            [
                _issue(
                    REASON_BUDGET_PROMPT_EXCEEDED,
                    f"estimated prompt tokens {prompt['estimated_prompt_tokens']} exceed "
                    f"budget {budgets['max_prompt_tokens']}",
                )
            ],
        )
    return _Prepared(
        job=job,
        contract=contract,
        analysis_facts=analysis_facts,
        capability=capability,
        budgets=budgets,
        provider=provider,
        available_reject_atoms=available,
        bindings=bindings,
        prompt=prompt,
    )


# ---------------------------------------------------------------------------
# Result and provenance builders
# ---------------------------------------------------------------------------


def _tool_versions() -> dict[str, Any]:
    schemas: dict[str, str | None] = {}
    for name in (STRATEGY_SCHEMA_NAME, CONTRACT_SCHEMA_NAME, JOB_SCHEMA_NAME):
        try:
            _schema, digest = _load_schema(name)
            schemas[name] = digest
        except (OSError, ValueError):
            schemas[name] = None
    try:
        jsonschema_version = importlib.metadata.version("jsonschema")
    except importlib.metadata.PackageNotFoundError:
        jsonschema_version = "unknown"
    try:
        prompt_file_sha256: str | None = _sha256_bytes(SYSTEM_PROMPT_PATH.read_bytes())
    except OSError:
        prompt_file_sha256 = None
    return {
        "authoring_interface": INTERFACE_VERSION,
        "prompt_version": PROMPT_VERSION,
        "prompt_file_sha256": prompt_file_sha256,
        "python": platform.python_version(),
        "jsonschema": jsonschema_version,
        "schemas": schemas,
    }


def _provenance(state: _RunState) -> dict[str, Any]:
    provider = state.provider_config or {}
    prompt_meta = state.prompt_meta or {
        "version": PROMPT_VERSION,
        "system_prompt_sha256": None,
        "user_prompt_sha256": None,
        "prompt_sha256": None,
        "estimated_prompt_tokens": None,
    }
    return {
        "interface_version": INTERFACE_VERSION,
        "request_schema_version": REQUEST_SCHEMA_VERSION,
        "request_fingerprint": state.request_fingerprint,
        "input_bindings": dict(state.bindings) if state.bindings else None,
        "provider": {
            "name": provider.get("name"),
            "requested_model": provider.get("requested_model"),
            "actual_model": state.actual_model,
            "provider_response_model": state.provider_response_model,
            "model_declared_by_model": state.model_declared_by_model,
            "transport": state.transport_name,
        },
        "prompt": prompt_meta,
        "response_sha256": state.response_sha256,
        "tool_versions": _tool_versions(),
        "budget": {
            "limits": dict(state.budgets) if state.budgets else None,
            "usage": dict(state.usage),
        },
        "attempts": list(state.attempts),
        "tool_calls": list(state.tool_calls),
        "provider_called": state.provider_called,
        "generated_at": state.generated_at,
    }


def _issue_rows(issues: list[dict[str, str]]) -> list[dict[str, str]]:
    return [
        {"code": item["code"], "message": str(item["message"])[:MAX_ERROR_CHARS]}
        for item in issues[:MAX_ERRORS]
    ]


def _build_result(
    state: _RunState,
    status: str,
    issues: list[dict[str, str]],
    *,
    artifact: dict[str, Any] | None = None,
    descriptor: dict[str, Any] | None = None,
    validation: dict[str, Any] | None = None,
    review: dict[str, Any] | None = None,
) -> dict[str, Any]:
    reason_codes = sorted({item["code"] for item in issues})
    return {
        "schema_version": RESULT_SCHEMA_VERSION,
        "interface_version": INTERFACE_VERSION,
        "status": status,
        "reason_codes": reason_codes,
        "errors": _issue_rows(issues),
        "request_fingerprint": state.request_fingerprint,
        "input_bindings": dict(state.bindings) if state.bindings else None,
        "artifact": artifact,
        "strategy_artifact": descriptor,
        "validation": validation,
        "review": review,
        "provenance": _provenance(state),
    }


def _build_preflight(state: _RunState, status: str, issues: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "schema_version": PREFLIGHT_SCHEMA_VERSION,
        "interface_version": INTERFACE_VERSION,
        "status": status,
        "reason_codes": sorted({item["code"] for item in issues}),
        "errors": _issue_rows(issues),
        "request_fingerprint": state.request_fingerprint,
        "input_bindings": dict(state.bindings) if state.bindings else None,
        "provider": dict(state.provider_config) if state.provider_config else None,
        "budgets": dict(state.budgets) if state.budgets else None,
        "prompt": dict(state.prompt_meta) if state.prompt_meta else None,
    }


# ---------------------------------------------------------------------------
# Authoring execution (explicit attempts, explicit failures)
# ---------------------------------------------------------------------------


def _default_transport() -> ModelTransport | None:
    api_key = os.environ.get("DEEPSEEK_API_KEY")
    if not api_key:
        return None

    def _transport(call: ModelCall) -> Mapping[str, Any]:
        return call_chat(
            call.system,
            call.user,
            api_key,
            call.requested_model,
            timeout_seconds=float(call.timeout_seconds),
            max_tokens=int(call.max_output_tokens),
        )

    return _transport


def _safe_error_text(value: Any) -> str:
    text = str(value)
    cleaned = " ".join(text.split())
    return cleaned[:MAX_ERROR_CHARS]


def _sanitize_untrusted_text(value: Any, *, limit: int = MAX_ERROR_CHARS) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(ch if ch.isprintable() or ch == " " else " " for ch in value)
    return " ".join(cleaned.split())[:limit]


def _extract_response(
    response: Any,
) -> tuple[str | None, str | None, Mapping[str, Any] | None, str | None]:
    if not isinstance(response, Mapping):
        return None, None, None, "provider response is not a JSON object"
    choices = response.get("choices")
    if not isinstance(choices, list) or not choices:
        return None, None, None, "provider response has no choices"
    first = choices[0]
    if not isinstance(first, Mapping):
        return None, None, None, "provider response choice is not an object"
    message = first.get("message")
    if not isinstance(message, Mapping):
        return None, None, None, "provider response choice has no message object"
    content = message.get("content")
    if not isinstance(content, str):
        return None, None, None, "provider response message has no string content"
    provider_model = response.get("model")
    if not isinstance(provider_model, str) or not provider_model or len(provider_model) > 256:
        provider_model = None
    raw_usage = response.get("usage")
    usage = raw_usage if isinstance(raw_usage, Mapping) else None
    return content, provider_model, usage, None


def _parse_usage(usage: Mapping[str, Any] | None) -> dict[str, int | None]:
    if not isinstance(usage, Mapping):
        return {"prompt_tokens": None, "completion_tokens": None, "total_tokens": None}

    def read(key: str) -> int | None:
        value = usage.get(key)
        if _is_int(value) and value >= 0:
            return value
        return None

    prompt_tokens = read("prompt_tokens")
    completion_tokens = read("completion_tokens")
    total_tokens = read("total_tokens")
    if total_tokens is None and prompt_tokens is not None and completion_tokens is not None:
        total_tokens = prompt_tokens + completion_tokens
    return {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": total_tokens,
    }


def _usage_within_budget(
    state: _RunState, parsed: dict[str, int | None], budgets: dict[str, Any]
) -> bool:
    prompt_tokens = parsed["prompt_tokens"]
    completion_tokens = parsed["completion_tokens"]
    total_tokens = parsed["total_tokens"]
    if prompt_tokens is not None and prompt_tokens > budgets["max_prompt_tokens"]:
        return False
    if completion_tokens is not None and completion_tokens > budgets["max_completion_tokens"]:
        return False
    if total_tokens is not None:
        prior_total = state.usage["total_tokens_reported"] or 0
        if prior_total + total_tokens > budgets["max_total_tokens"]:
            return False
    return True


def _add_reported_usage(state: _RunState, parsed: dict[str, int | None]) -> None:
    for key, state_key in (
        ("prompt_tokens", "prompt_tokens_reported"),
        ("completion_tokens", "completion_tokens_reported"),
        ("total_tokens", "total_tokens_reported"),
    ):
        value = parsed[key]
        if value is not None:
            state.usage[state_key] = (state.usage[state_key] or 0) + value


def _finish_attempt_timing(state: _RunState, attempt: dict[str, Any], elapsed: float) -> None:
    elapsed_ms = max(0, int(round(elapsed * 1000)))
    attempt["elapsed_ms"] = elapsed_ms
    state.usage["elapsed_ms"] += elapsed_ms


def _fail_attempt(
    state: _RunState,
    attempt: dict[str, Any],
    code: str,
    message: Any,
) -> tuple[str, list[dict[str, str]]]:
    text = _safe_error_text(message)
    attempt["error_code"] = code
    attempt["error"] = text
    state.attempts.append(attempt)
    return code, [_issue(code, text)]


def _bind_artifact_provenance(
    artifact: dict[str, Any],
    *,
    declared_model: str | None,
    provider: dict[str, str],
    provider_model: str | None,
    prompt: dict[str, Any],
    response_sha256: str,
) -> dict[str, Any]:
    actual_model = provider_model or provider["requested_model"]
    artifact["provenance"] = {
        "author": "model",
        "model": actual_model,
        "model_declared_by_model": declared_model,
        "requested_model": provider["requested_model"],
        "provider_response_model": provider_model,
        "prompt_sha256": prompt["prompt_sha256"],
        "response_sha256": response_sha256,
    }
    return artifact


def _run_authoring(
    prepared: _Prepared,
    state: _RunState,
    root: Path,
    transport: ModelTransport,
    transport_name: str,
) -> dict[str, Any]:
    budgets = prepared.budgets
    provider = prepared.provider
    state.transport_name = transport_name
    deadline = time.monotonic() + float(budgets["timeout_seconds"])
    base_prompt = prepared.prompt
    assert base_prompt is not None
    previous_errors: list[str] | None = None
    last_issues: list[dict[str, str]] = []
    last_validation: dict[str, Any] | None = None
    for attempt_number in range(1, int(budgets["max_attempts"]) + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _build_result(
                state,
                "failed",
                [_issue(REASON_PROVIDER_TIMEOUT, "timeout budget exhausted before model call")],
                validation=last_validation,
            )
        if previous_errors:
            try:
                prompt = build_authoring_prompt(
                    interface_version=INTERFACE_VERSION,
                    request_schema_version=REQUEST_SCHEMA_VERSION,
                    bindings=prepared.bindings,
                    contract=prepared.contract,
                    analysis_facts=prepared.analysis_facts,
                    capability=prepared.capability,
                    available_reject_atoms=prepared.available_reject_atoms,
                    previous_errors=previous_errors,
                )
            except PromptPolicyError as exc:
                return _build_result(
                    state,
                    "refused",
                    [_issue(REASON_PROMPT_CONTENT_REJECTED, str(exc))],
                    validation=last_validation,
                )
            if prompt["estimated_prompt_tokens"] > budgets["max_prompt_tokens"]:
                return _build_result(
                    state,
                    "refused",
                    [
                        _issue(
                            REASON_BUDGET_PROMPT_EXCEEDED,
                            f"estimated retry prompt tokens {prompt['estimated_prompt_tokens']} "
                            f"exceed budget {budgets['max_prompt_tokens']}",
                        )
                    ],
                    validation=last_validation,
                )
        else:
            prompt = base_prompt
        state.prompt_meta = _prompt_meta(prompt)
        timeout_for_call = max(0.001, remaining)
        attempt: dict[str, Any] = {
            "attempt": attempt_number,
            "status": "failed",
            "call_kind": "chat_completion",
            "provider": provider["name"],
            "requested_model": provider["requested_model"],
            "prompt_sha256": prompt["prompt_sha256"],
            "system_prompt_sha256": prompt["system_prompt_sha256"],
            "user_prompt_sha256": prompt["user_prompt_sha256"],
            "estimated_prompt_tokens": prompt["estimated_prompt_tokens"],
            "timeout_seconds": round(timeout_for_call, 3),
            "elapsed_ms": 0,
            "response_sha256": None,
            "response_bytes": None,
            "provider_response_model": None,
            "usage": None,
            "error_code": None,
            "error": None,
            "schema_valid": None,
            "semantic_valid": None,
        }
        state.usage["attempts"] += 1
        state.usage["estimated_prompt_tokens"] += prompt["estimated_prompt_tokens"]
        state.provider_called = True
        call = ModelCall(
            system=prompt["system"],
            user=prompt["user"],
            provider=provider["name"],
            requested_model=provider["requested_model"],
            timeout_seconds=timeout_for_call,
            max_output_tokens=int(budgets["max_completion_tokens"]),
            attempt=attempt_number,
        )
        started = time.monotonic()
        try:
            response = transport(call)
        except (TimeoutError, ProviderTimeoutError) as exc:
            elapsed = time.monotonic() - started
            _finish_attempt_timing(state, attempt, elapsed)
            last_issues = _fail_attempt(
                state,
                attempt,
                REASON_PROVIDER_TIMEOUT,
                str(exc) or "provider timeout",
            )[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        except ProviderError as exc:
            elapsed = time.monotonic() - started
            _finish_attempt_timing(state, attempt, elapsed)
            text = str(exc)
            code = (
                REASON_PROVIDER_HTTP_ERROR
                if text.startswith("provider HTTP")
                else REASON_PROVIDER_ERROR
            )
            last_issues = _fail_attempt(state, attempt, code, text)[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        except _TransportFailure as exc:
            elapsed = time.monotonic() - started
            _finish_attempt_timing(state, attempt, elapsed)
            last_issues = _fail_attempt(state, attempt, exc.code, exc.message)[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        except Exception as exc:  # noqa: BLE001 - transport failures are structured records
            elapsed = time.monotonic() - started
            _finish_attempt_timing(state, attempt, elapsed)
            text = f"{type(exc).__name__}: {_safe_error_text(exc)}"
            last_issues = _fail_attempt(state, attempt, REASON_PROVIDER_ERROR, text)[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        elapsed = time.monotonic() - started
        _finish_attempt_timing(state, attempt, elapsed)
        if elapsed > remaining + 0.001:
            last_issues = _fail_attempt(
                state,
                attempt,
                REASON_PROVIDER_TIMEOUT,
                "provider response arrived after the remaining time budget",
            )[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        content, provider_model, usage, malformed = _extract_response(response)
        if malformed is not None or content is None:
            last_issues = _fail_attempt(
                state,
                attempt,
                REASON_PROVIDER_MALFORMED_RESPONSE,
                malformed or "malformed provider response",
            )[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        content_bytes = content.encode("utf-8")
        attempt["response_bytes"] = len(content_bytes)
        state.usage["response_bytes"] += len(content_bytes)
        response_sha = _sha256_bytes(content_bytes)
        attempt["response_sha256"] = response_sha
        attempt["provider_response_model"] = provider_model
        state.response_sha256 = response_sha
        state.provider_response_model = provider_model
        if len(content_bytes) > budgets["max_response_bytes"]:
            msg = (
                f"model response {len(content_bytes)} bytes exceeds budget "
                f"{budgets['max_response_bytes']}"
            )
            attempt["error_code"] = REASON_BUDGET_RESPONSE_EXCEEDED
            attempt["error"] = msg
            state.attempts.append(attempt)
            return _build_result(
                state,
                "failed",
                [_issue(REASON_BUDGET_RESPONSE_EXCEEDED, msg)],
                validation=last_validation,
            )
        parsed_usage = _parse_usage(usage)
        attempt["usage"] = parsed_usage
        within_budget = _usage_within_budget(state, parsed_usage, budgets)
        _add_reported_usage(state, parsed_usage)
        if not within_budget:
            msg = "provider-reported token usage exceeds the explicit token budget"
            attempt["error_code"] = REASON_BUDGET_TOKENS_EXCEEDED
            attempt["error"] = msg
            state.attempts.append(attempt)
            return _build_result(
                state,
                "failed",
                [_issue(REASON_BUDGET_TOKENS_EXCEEDED, msg)],
                validation=last_validation,
            )
        try:
            parsed = _loads_strict(content)
        except _StrictJSONError as exc:
            last_issues = _fail_attempt(state, attempt, REASON_PROVIDER_NON_JSON, exc)[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        if not isinstance(parsed, dict):
            last_issues = _fail_attempt(
                state,
                attempt,
                REASON_PROVIDER_NON_OBJECT,
                "model response JSON is not an object",
            )[1]
            previous_errors = [f"{last_issues[0]['code']}: {last_issues[0]['message']}"]
            continue
        if parsed.get("unable_to_author") is True and set(parsed) <= {"unable_to_author", "reason"}:
            reason = _sanitize_untrusted_text(parsed.get("reason"))
            attempt["status"] = "declined"
            attempt["error_code"] = REASON_MODEL_UNABLE_TO_AUTHOR
            attempt["error"] = reason or "model declined to author a strategy"
            state.attempts.append(attempt)
            message = "model declined to author a strategy: " + (reason or "no reason given")
            return _build_result(
                state,
                "needs_input",
                [_issue(REASON_MODEL_UNABLE_TO_AUTHOR, message)],
                validation=last_validation,
            )
        forbidden = _forbidden_key_errors(parsed)
        if forbidden:
            last_issues = [_issue(REASON_FORBIDDEN_CONTENT, message) for message in forbidden]
            attempt["error_code"] = REASON_FORBIDDEN_CONTENT
            attempt["error"] = forbidden[0]
            attempt["schema_valid"] = False
            attempt["semantic_valid"] = False
            state.attempts.append(attempt)
            last_validation = {
                "valid": False,
                "schema_valid": False,
                "semantic_valid": False,
                "errors": forbidden,
            }
            previous_errors = [f"{REASON_FORBIDDEN_CONTENT}: {entry}" for entry in forbidden]
            continue
        raw_provenance = parsed.get("provenance")
        declared_model = raw_provenance.get("model") if isinstance(raw_provenance, dict) else None
        if not isinstance(declared_model, str):
            declared_model = None
        artifact = dict(parsed)
        _bind_artifact_provenance(
            artifact,
            declared_model=declared_model,
            provider=provider,
            provider_model=provider_model,
            prompt=prompt,
            response_sha256=response_sha,
        )
        code, validation = _evaluate_artifact(
            artifact,
            contract=prepared.contract,
            capability=prepared.capability,
            available_atoms=prepared.available_reject_atoms,
        )
        if code is not None:
            attempt["error_code"] = code
            attempt["error"] = validation["errors"][0] if validation["errors"] else code
            attempt["schema_valid"] = validation["schema_valid"]
            attempt["semantic_valid"] = validation["semantic_valid"]
            state.attempts.append(attempt)
            last_validation = validation
            last_issues = [_issue(code, message) for message in validation["errors"]] or [
                _issue(code, "strategy artifact failed validation")
            ]
            previous_errors = [
                f"{code}: {message}" for message in validation["errors"][:MAX_ERRORS]
            ] or [code]
            continue
        artifact_bytes = canonical_artifact_bytes(artifact)
        if len(artifact_bytes) > budgets["max_artifact_bytes"]:
            msg = (
                f"canonical artifact {len(artifact_bytes)} bytes exceeds budget "
                f"{budgets['max_artifact_bytes']}"
            )
            attempt["error_code"] = REASON_BUDGET_ARTIFACT_EXCEEDED
            attempt["error"] = msg
            attempt["schema_valid"] = True
            attempt["semantic_valid"] = True
            state.attempts.append(attempt)
            return _build_result(
                state,
                "failed",
                [_issue(REASON_BUDGET_ARTIFACT_EXCEEDED, msg)],
                validation=validation,
            )
        try:
            descriptor = store_strategy_artifact(root, artifact)
        except (CASError, StrategyValidationError) as exc:
            text = _safe_error_text(exc)
            attempt["error_code"] = REASON_CAS_ERROR
            attempt["error"] = text
            state.attempts.append(attempt)
            return _build_result(
                state,
                "failed",
                [_issue(REASON_CAS_ERROR, text)],
                validation=validation,
            )
        attempt["status"] = "accepted"
        attempt["schema_valid"] = True
        attempt["semantic_valid"] = True
        state.attempts.append(attempt)
        state.actual_model = provider_model or provider["requested_model"]
        state.provider_response_model = provider_model
        state.model_declared_by_model = declared_model
        state.response_sha256 = response_sha
        state.prompt_meta = _prompt_meta(prompt)
        binding = review_binding(
            prepared.job["job_id"],
            state.job_request_fingerprint or "",
            descriptor,
        )
        review = {"approved": False, "required": True, "binding": binding}
        return _build_result(
            state,
            "authored",
            [],
            artifact=artifact,
            descriptor=descriptor,
            validation=validation,
            review=review,
        )
    return _build_result(
        state,
        "failed",
        last_issues or [_issue(REASON_PROVIDER_ERROR, "authoring attempts exhausted")],
        validation=last_validation,
    )


# ---------------------------------------------------------------------------
# Public Python API
# ---------------------------------------------------------------------------


def preflight_request(request: Any, *, root: str | Path | None = None) -> dict[str, Any]:
    """Validate frozen inputs and build the prompt without calling any model."""
    root_path = Path(root) if root is not None else _ROOT
    state = _RunState(root=root_path)
    try:
        _prepare_context(request, root_path, state)
    except _Refusal as exc:
        return _build_preflight(state, exc.status, exc.issues)
    return _build_preflight(state, "ready", [])


def author_strategy(
    request: Any,
    *,
    root: str | Path | None = None,
    transport: ModelTransport | None = None,
) -> dict[str, Any]:
    """Author one proposed StrategyArtifactV1 from frozen, validated inputs.

    Returns a StrategyAuthoringResultV1-shaped dict. Status is one of
    authored, needs_input, refused or failed; a non-authored status never
    carries a strategy artifact. The default transport reads DEEPSEEK_API_KEY
    from the host environment; tests/callers may inject transport instead.
    """
    root_path = Path(root) if root is not None else _ROOT
    state = _RunState(root=root_path)
    try:
        prepared = _prepare_context(request, root_path, state)
    except _Refusal as exc:
        return _build_result(state, exc.status, exc.issues)
    transport_name = "injected" if transport is not None else "deepseek_chat_completions"
    if transport is None:
        transport = _default_transport()
        if transport is None:
            return _build_result(
                state,
                "failed",
                [
                    _issue(
                        REASON_PROVIDER_KEY_MISSING,
                        "DEEPSEEK_API_KEY is not set in the host process environment",
                    )
                ],
            )
    try:
        return _run_authoring(prepared, state, root_path, transport, transport_name)
    except _Refusal as exc:
        return _build_result(state, exc.status, exc.issues)


def validate_approval_with_cas(
    root: str | Path | None = None,
    *,
    approval: Any,
    job_id: str,
    request_fingerprint: str,
    strategy_descriptor: Any,
    contract: dict[str, Any] | None = None,
    review_binding_digest: str | None = None,
) -> dict[str, Any]:
    """Validate an approval record, and optionally its CAS artifact and contract."""
    errors = validate_approval_binding(
        approval,
        job_id=job_id,
        request_fingerprint=request_fingerprint,
        strategy_descriptor=strategy_descriptor,
        review_binding_digest=review_binding_digest,
    )
    expected_digest: str | None = None
    try:
        expected_digest = approval_digest(job_id, request_fingerprint, strategy_descriptor)
    except ApprovalBindingError:
        expected_digest = None
    cas_verified = False
    schema_valid: bool | None = None
    semantic_valid: bool | None = None
    if root is not None and not validate_strategy_descriptor(strategy_descriptor):
        contract_doc: dict[str, Any] | None = None
        if contract is not None:
            if not isinstance(contract, dict):
                errors.append("contract must be an object")
            else:
                contract_errors = _schema_errors(contract, CONTRACT_SCHEMA_NAME)
                if contract_errors:
                    errors.append("contract: " + contract_errors[0])
                else:
                    contract_doc = contract
        try:
            load_strategy_from_cas(root, strategy_descriptor, contract=contract_doc)
            cas_verified = True
            schema_valid = True
            semantic_valid = True if contract_doc is not None else None
        except CASError as exc:
            errors.append(f"cas: {exc.code}: {exc.detail}")
        except StrategyValidationError as exc:
            cas_verified = True
            schema_valid = exc.schema_valid
            semantic_valid = exc.semantic_valid if exc.schema_valid else None
            errors.extend(exc.errors)
        except (TypeError, ValueError) as exc:
            errors.append(f"strategy artifact: {exc}")
    return {
        "schema_version": APPROVAL_VALIDATION_SCHEMA_VERSION,
        "interface_version": INTERFACE_VERSION,
        "valid": not errors,
        "errors": errors,
        "binding_digest": expected_digest,
        "cas_verified": cas_verified,
        "schema_valid": schema_valid,
        "semantic_valid": semantic_valid,
    }


# ---------------------------------------------------------------------------
# CLI boundary (subprocess-safe for GUI/Infra)
# ---------------------------------------------------------------------------


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=False, sort_keys=True))


def _emit_error(detail: str) -> int:
    _emit({"error": "invalid_request", "detail": _safe_error_text(detail)})
    return 2


def _is_under(path: Path, base: Path) -> bool:
    try:
        path.relative_to(base)
        return True
    except ValueError:
        return False


def _assert_safe_cli_input_path(path: Path) -> Path:
    try:
        resolved = path.resolve()
    except OSError as exc:
        raise StrategyAuthoringError(
            "protected_input_path", f"cannot resolve input path: {exc}"
        ) from exc
    try:
        repo_fixtures = (_ROOT / "fixtures").resolve()
        if _is_under(resolved, repo_fixtures):
            raise StrategyAuthoringError(
                "protected_input_path", "input file must not be inside fixtures/"
            )
    except OSError:
        pass
    parts = [part.lower() for part in resolved.parts]
    for index, part in enumerate(parts):
        if part == "fixtures" and "build" in parts[index + 1 :]:
            raise StrategyAuthoringError(
                "protected_input_path",
                "input file must not be inside a fixtures/**/build/ directory",
            )
    return resolved


def _read_cli_json(path: str | None) -> Any:
    if path is None:
        text = sys.stdin.read()
    else:
        safe_path = _assert_safe_cli_input_path(Path(path))
        text = safe_path.read_text(encoding="utf-8")
    return _loads_strict(text)


def _validate_output_path(
    target: Path,
    *,
    root: Path,
    request_path: str | None = None,
) -> None:
    if request_path is not None:
        try:
            if target.resolve() == Path(request_path).resolve():
                raise StrategyAuthoringError(
                    "protected_output_path", "output path must not overwrite the request file"
                )
        except OSError:
            pass
    try:
        resolved = target.resolve()
    except OSError as exc:
        raise StrategyAuthoringError(
            "protected_output_path", f"cannot resolve output path: {exc}"
        ) from exc
    for protected_root in (_ROOT / "fixtures", root / "fixtures"):
        try:
            if _is_under(resolved, protected_root.resolve()):
                raise StrategyAuthoringError(
                    "protected_output_path",
                    "output path must not be inside a fixtures directory",
                )
        except OSError:
            continue
    if target.is_symlink():
        raise StrategyAuthoringError("protected_output_path", "output path must not be a symlink")


def _write_output_json(
    target: Path,
    payload: dict[str, Any],
    *,
    root: Path,
    request_path: str | None = None,
) -> None:
    _validate_output_path(target, root=root, request_path=request_path)
    parent = target.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StrategyAuthoringError(
            "protected_output_path", f"cannot create output directory: {exc}"
        ) from exc
    if target.exists() and target.is_symlink():
        raise StrategyAuthoringError("protected_output_path", "output path must not be a symlink")
    data = (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode(
        "utf-8"
    )
    try:
        fd, temp_name = tempfile.mkstemp(prefix="." + target.name + ".", dir=str(parent))
    except OSError as exc:
        raise StrategyAuthoringError(
            "protected_output_path", f"cannot create output temp file: {exc}"
        ) from exc
    temp_path = Path(temp_name)
    try:
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_path, target)
        except OSError as exc:
            raise StrategyAuthoringError(
                "protected_output_path", f"cannot write output: {exc}"
            ) from exc
    finally:
        try:
            temp_path.unlink()
        except OSError:
            pass


def _cmd_author_or_preflight(args: argparse.Namespace) -> int:
    try:
        payload = _read_cli_json(args.request)
    except (OSError, UnicodeDecodeError, _StrictJSONError, StrategyAuthoringError) as exc:
        return _emit_error(f"cannot read request: {exc}")
    if not isinstance(payload, dict):
        return _emit_error("request must be a JSON object")
    root = Path(args.root)
    if args.out:
        try:
            _validate_output_path(Path(args.out), root=root, request_path=args.request)
        except StrategyAuthoringError as exc:
            return _emit_error(f"{exc.code}: {exc.detail}")
    if args.command == "preflight":
        result = preflight_request(payload, root=root)
        status = result.get("status")
        exit_code = 0 if status == "ready" else 3
    else:
        result = author_strategy(payload, root=root)
        status = result.get("status")
        exit_code = 0 if status == "authored" else 3
    if args.out:
        try:
            _write_output_json(Path(args.out), result, root=root, request_path=args.request)
        except StrategyAuthoringError as exc:
            return _emit_error(f"{exc.code}: {exc.detail}")
    _emit(result)
    return exit_code


def _cli_request_fingerprint(payload: dict[str, Any]) -> str:
    primary = payload.get("request_fingerprint")
    alias = payload.get("job_request_fingerprint")
    if primary is not None and alias is not None and primary != alias:
        raise ApprovalBindingError(
            "conflicting_fingerprints",
            "request_fingerprint and job_request_fingerprint disagree",
        )
    value = primary if primary is not None else alias
    if value is None:
        raise ApprovalBindingError("missing_fingerprint", "request_fingerprint is required")
    return value


def _cmd_approval_digest(args: argparse.Namespace) -> int:
    try:
        payload = _read_cli_json(args.input)
    except (OSError, UnicodeDecodeError, _StrictJSONError, StrategyAuthoringError) as exc:
        return _emit_error(f"cannot read input: {exc}")
    if not isinstance(payload, dict):
        return _emit_error("input must be a JSON object")
    allowed = {
        "job_id",
        "request_fingerprint",
        "job_request_fingerprint",
        "strategy_artifact",
        "schema_version",
    }
    if set(payload) - allowed:
        return _emit_error("input contains unknown keys")
    if "schema_version" in payload and payload.get("schema_version") != APPROVAL_SCHEMA_VERSION:
        return _emit_error("schema_version must be GeneralS1ApprovalV1 when present")
    try:
        fingerprint = _cli_request_fingerprint(payload)
        result = approval_binding_payload(
            payload["job_id"], fingerprint, payload["strategy_artifact"]
        )
        result["binding_digest"] = approval_digest(
            payload["job_id"], fingerprint, payload["strategy_artifact"]
        )
    except (KeyError, ApprovalBindingError) as exc:
        return _emit_error(f"invalid approval binding input: {exc}")
    _emit(result)
    return 0


def _cmd_validate_approval(args: argparse.Namespace) -> int:
    try:
        payload = _read_cli_json(args.input)
    except (OSError, UnicodeDecodeError, _StrictJSONError, StrategyAuthoringError) as exc:
        return _emit_error(f"cannot read input: {exc}")
    if not isinstance(payload, dict):
        return _emit_error("input must be a JSON object")
    allowed = {
        "job_id",
        "request_fingerprint",
        "job_request_fingerprint",
        "strategy_artifact",
        "approval",
        "review_binding_digest",
        "contract",
    }
    if set(payload) - allowed:
        return _emit_error("input contains unknown keys")
    missing = sorted({"job_id", "strategy_artifact", "approval"} - set(payload))
    if missing:
        return _emit_error(f"input missing key(s) {', '.join(missing)}")
    try:
        fingerprint = _cli_request_fingerprint(payload)
    except ApprovalBindingError as exc:
        return _emit_error(f"invalid approval binding input: {exc}")
    root = Path(args.root) if args.root else None
    result = validate_approval_with_cas(
        root,
        approval=payload["approval"],
        job_id=payload["job_id"],
        request_fingerprint=fingerprint,
        strategy_descriptor=payload["strategy_artifact"],
        contract=payload.get("contract"),
        review_binding_digest=payload.get("review_binding_digest"),
    )
    _emit(result)
    return 0 if result["valid"] else 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m pipeline.ai.strategy_authoring",
        description="Generic Strategy Authoring interface (StrategyArtifactV1)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("author", "preflight"):
        command = sub.add_parser(name)
        command.add_argument("--root", default=str(_ROOT))
        command.add_argument("--request", default=None)
        command.add_argument("--out", default=None)
    digest = sub.add_parser("approval-digest")
    digest.add_argument("--input", default=None)
    validate = sub.add_parser("validate-approval")
    validate.add_argument("--input", default=None)
    validate.add_argument("--root", default=None)
    args = parser.parse_args(argv)
    if args.command in ("author", "preflight"):
        return _cmd_author_or_preflight(args)
    if args.command == "approval-digest":
        return _cmd_approval_digest(args)
    return _cmd_validate_approval(args)


if __name__ == "__main__":
    raise SystemExit(main())
