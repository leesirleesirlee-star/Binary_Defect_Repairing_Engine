#!/usr/bin/env python3
"""SE-02 fit-only LLM proposer adapter for the evolve loop (module: infra).

Purpose
-------
Produce strict, schema-validated SkillHypothesisV1 candidate hypotheses from
fit-only FailureRecordV1 evidence. The adapter is deliberately narrow:

- It calls ONLY the existing public AI provider boundary. The default
  transport imports the public pipeline.ai.call_chat function; tests inject a
  strict callable transport and never make a live provider call. No private
  pipeline.ai modules are imported and no M4-owned file is modified.
- It is fit-only. Inputs are strict FailureRecordSetV1 / FailureRecordV1
  records with split == fit and no validation, sealed, holdout, hidden-oracle
  or expected-candidate data. Unknown keys, forbidden markers and non-fit
  splits are rejected before any provider call.
- Model output is never acceptance. The adapter only emits a candidate
  SkillHypothesisV1 proposal; it never writes patches, executes shell
  commands, produces a verdict, overrides the oracle, mutates tests, imports
  model-provided code, writes the gate ledger or claims verification.
- Every provider attempt is recorded, including timeout, refusal, provider
  error, model mismatch, malformed response, token over-budget, invalid
  schema, forbidden content and failed grounding. There is exactly one
  attempt per invocation (no retry-until-success and no cherry-picking).
- The mechanism baseline arm is untouched (pipeline.evolve.mechanism_proposer)
  and is reported separately from the LLM arm via build_arm_report; the two
  arms are never combined into one aggregate.

Public AI interface finding and M1 API contract request
--------------------------------------------------------
Current main exposes public pipeline.ai.call_chat(system, user, api_key,
model, temperature=0.0, base_url=None, timeout_seconds=120.0,
max_tokens=None) and public ProviderError / ProviderTimeoutError, plus
pipeline.ai.strategy_authoring.author_strategy for the general StrategyArtifact
authoring interface. There is no dedicated public proposer prompt builder,
transport or contract-owned SkillHypothesisV1 schema for SE-02, and
strategy_authoring.author_strategy requires a frozen general_upload job /
RepairContractV1 context that is not the fit-only evolve FailureRecordV1
interface. This adapter therefore defines strict local FailureRecordV1 /
SkillHypothesisV1 schemas and uses only the public call_chat boundary through
an injected callable. M1 API contract request: confirm a public proposal
interface (prompt builder, transport callable, response metadata and
SkillHypothesisV1 schema ownership), preferably under module:contract or the
public pipeline.ai package, before production integration. This PR does not
modify pipeline.ai or any M4 path.

CLI
---
    python scripts/evolve_llm_proposer.py --context FIT_CONTEXT.json --out PROPOSAL.json
    python scripts/evolve_llm_proposer.py --verify PROPOSAL.json

The CLI never accepts an API key argument. The default provider transport
reads DEEPSEEK_API_KEY (and optional DEEPSEEK_MODEL) from the host
environment; a missing key produces a recorded no-call failure, not a crash,
and CI needs no live provider call.

Outputs are SkillHypothesisProposalV1 documents whose hypotheses conform to
SkillHypothesisV1. The proposal is hash-verifiable (proposal_id /
proposal_sha256) and records prompt/system/user/response SHA-256 values and
the actual provider model identity. It is candidate evidence only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.ai import ProviderError, ProviderTimeoutError  # noqa: E402

FAILURE_RECORD_SCHEMA_VERSION = "FailureRecordV1"
FAILURE_RECORD_SET_SCHEMA_VERSION = "FailureRecordSetV1"
PROPOSAL_SCHEMA_VERSION = "SkillHypothesisProposalV1"
HYPOTHESIS_SCHEMA_VERSION = "SkillHypothesisV1"
ARM_REPORT_SCHEMA_VERSION = "ProposerArmReportV1"
ARM_MECHANISM = "mechanism_proposer"
ARM_LLM = "llm_proposer"
PUBLIC_AI_TRANSPORT = "pipeline.ai.call_chat"
INJECTED_TRANSPORT = "injected"
DEFAULT_MODEL = "deepseek-chat"
DEFAULT_TEMPERATURE = 0.0
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TOKENS_LIMIT = 65536
MAX_RECORDS = 100
MAX_HYPOTHESES = 16
MAX_FACT_BYTES = 16384
MAX_METADATA_BYTES = 8192
MAX_TEXT_CHARS = 2000
MAX_FIELD_CHARS = 512
MAX_ERROR_CHARS = 300
HYPOTHESIS_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
CASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/ -]*$")
PROVIDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

_FORBIDDEN_INPUT_KEY_TOKENS = (
    "holdout",
    "sealed",
    "hidden",
    "validation",
    "oracle",
    "expected_candidate",
    "expected_original",
    "gold",
    "answer_key",
    "test_mutation",
    "patch_bytes",
    "patch_content",
    "shell",
    "verdict",
    "arbitrary_import",
    "hidden_test",
)
_FORBIDDEN_ID_MARKERS = (
    "holdout",
    "sealed",
    "hidden",
    "validation",
    "oracle",
    "final_test",
)

# Model response content must not smuggle patch/shell/verdict/oracle/test/code.
_FORBIDDEN_TEXT_PATTERNS = (
    re.compile(r"(?i)os[.]system"),
    re.compile(r"(?i)subprocess[.]"),
    re.compile(r"(?i)__import__"),
    re.compile(r"(?i)eval[ (]"),
    re.compile(r"(?i)exec[ (]"),
    re.compile(r"(?i)rm[ ]+-rf"),
    re.compile(r"(?i)/bin/(?:sh|bash)"),
    re.compile(r"(?i)(?:curl|wget)[ ]+https?://"),
    re.compile(r"(?i)import[ ]+[A-Za-z_][A-Za-z0-9_.]*"),
    re.compile(r"(?i)patch[_ ]?bytes"),
    re.compile(r"(?i)byte[_ ]?patch"),
    re.compile(r"(?i)shell[_ ]?command"),
    re.compile(r"(?i)verdict[ ]*[:=]"),
    re.compile(r"(?i)oracle[_ ]?override"),
    re.compile(r"(?i)hidden[_ ]?expected"),
    re.compile(r"(?i)test[_ ]?mutation"),
    re.compile(r"(?i)expected_candidate"),
)

_SYSTEM_PROMPT = (
    "You are the SE-02 fit-only skill proposer for a binary defect repair "
    "self-evolution loop. You receive ONLY fit-partition FailureRecordV1 "
    "evidence (binary SHA, contract SHA, failure class, verifier failure kind, "
    "relevant binary facts, repair attempt metadata and provider cost budget). "
    "You do not have validation, sealed final test, holdout, hidden oracle or "
    "expected-candidate data. Do NOT request or infer them.\n"
    "Return one JSON object with a single key hypotheses: a non-empty array of "
    "SkillHypothesisV1 candidate content objects. Each hypothesis must have "
    "exactly: id, defect_class, precondition, behavior_change, "
    "expected_invariant, required_capability, evidence_ids, uncertainty, "
    "applicability. Do not include provenance; the adapter binds trusted "
    "provenance from the provider response. evidence_ids must cite only the "
    "given fit case_id values and must match the hypothesis defect_class. "
    "uncertainty is {level: low|medium|high, statement: ...}. applicability is "
    "{partition: fit, scope: ..., constraints: [...]}.\n"
    "STRICTLY FORBIDDEN in any field or output: patch bytes, raw byte patches, "
    "arbitrary shell commands, subprocess/os.system/eval/exec calls, verdicts, "
    "oracle overrides, hidden expected outputs, test mutation, arbitrary "
    "import code or code that executes on the host. You only propose a "
    "candidate skill hypothesis; deterministic schema/binary/contract checks, "
    "an independent critic and the deterministic gate decide anything else. "
    "Return JSON only, with no markdown fence."
)

# Strict schemas. They are local to this infra adapter until M1 agrees a
# contract-owned public schema/public AI proposer interface.
_CONTENT_PROPERTIES: dict[str, Any] = {
    "id": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$", "maxLength": 128},
    "defect_class": {"type": "string", "minLength": 1, "maxLength": 128},
    "precondition": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_CHARS},
    "behavior_change": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_CHARS},
    "expected_invariant": {"type": "string", "minLength": 1, "maxLength": MAX_FIELD_CHARS},
    "required_capability": {"type": "string", "minLength": 1, "maxLength": 128},
    "evidence_ids": {
        "type": "array",
        "minItems": 1,
        "maxItems": 32,
        "uniqueItems": True,
        "items": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
    },
    "uncertainty": {
        "type": "object",
        "additionalProperties": False,
        "required": ["level", "statement"],
        "properties": {
            "level": {"enum": ["low", "medium", "high"]},
            "statement": {"type": "string", "minLength": 1, "maxLength": 1000},
        },
    },
    "applicability": {
        "type": "object",
        "additionalProperties": False,
        "required": ["partition", "scope", "constraints"],
        "properties": {
            "partition": {"const": "fit"},
            "scope": {"type": "string", "minLength": 1, "maxLength": 1000},
            "constraints": {
                "type": "array",
                "minItems": 1,
                "maxItems": 8,
                "items": {"type": "string", "minLength": 1, "maxLength": MAX_FIELD_CHARS},
            },
        },
    },
}
_CONTENT_REQUIRED = [
    "id",
    "defect_class",
    "precondition",
    "behavior_change",
    "expected_invariant",
    "required_capability",
    "evidence_ids",
    "uncertainty",
    "applicability",
]

MODEL_OUTPUT_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "SkillHypothesisModelOutputV1",
    "type": "object",
    "additionalProperties": False,
    "required": ["hypotheses"],
    "properties": {
        "hypotheses": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_HYPOTHESES,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": list(_CONTENT_REQUIRED),
                "properties": _CONTENT_PROPERTIES,
            },
        }
    },
}

FAILURE_RECORD_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "FailureRecordV1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "case_id",
        "split",
        "binary_sha256",
        "contract_sha256",
        "failure_class",
        "verifier_failure_kind",
        "relevant_binary_facts",
        "repair_attempt_metadata",
        "provider_cost_budget",
    ],
    "properties": {
        "schema_version": {"const": FAILURE_RECORD_SCHEMA_VERSION},
        "case_id": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
        "split": {"const": "fit"},
        "binary_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "contract_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "failure_class": {"type": "string", "minLength": 1, "maxLength": 128},
        "verifier_failure_kind": {"type": "string", "minLength": 1, "maxLength": 128},
        "relevant_binary_facts": {"type": "object"},
        "repair_attempt_metadata": {"type": "object"},
        "provider_cost_budget": {
            "type": "object",
            "additionalProperties": False,
            "required": ["max_tokens"],
            "properties": {
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": MAX_TOKENS_LIMIT},
                "max_attempts": {"const": 1},
                "timeout_seconds": {
                    "type": "number",
                    "minimum": 0.1,
                    "maximum": 600.0,
                },
            },
        },
    },
    "$defs": {
        "sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "budget": {
            "type": "object",
            "additionalProperties": False,
            "required": ["max_tokens"],
            "properties": {
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": MAX_TOKENS_LIMIT},
                "max_attempts": {"const": 1},
                "timeout_seconds": {
                    "type": "number",
                    "minimum": 0.1,
                    "maximum": 600.0,
                },
            },
        },
    },
}

FAILURE_RECORD_SET_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "FailureRecordSetV1",
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "corpus_id", "split", "records"],
    "properties": {
        "schema_version": {"const": FAILURE_RECORD_SET_SCHEMA_VERSION},
        "corpus_id": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
        "split": {"const": "fit"},
        "records": {
            "type": "array",
            "minItems": 1,
            "maxItems": MAX_RECORDS,
            "items": {"$ref": "#/$defs/record"},
        },
    },
    "$defs": {"record": FAILURE_RECORD_V1_SCHEMA},
}

_USAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["prompt_tokens", "completion_tokens", "total_tokens"],
    "properties": {
        "prompt_tokens": {"type": ["integer", "null"], "minimum": 0},
        "completion_tokens": {"type": ["integer", "null"], "minimum": 0},
        "total_tokens": {"type": "integer", "minimum": 0},
    },
}

_EVIDENCE_BINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "case_id",
        "binary_sha256",
        "contract_sha256",
        "failure_class",
        "verifier_failure_kind",
    ],
    "properties": {
        "case_id": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
        "binary_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "contract_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "failure_class": {"type": "string", "minLength": 1, "maxLength": 128},
        "verifier_failure_kind": {"type": "string", "minLength": 1, "maxLength": 128},
    },
}

SKILL_HYPOTHESIS_V1_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "SkillHypothesisV1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "arm",
        *_CONTENT_REQUIRED,
        "provenance",
    ],
    "properties": {
        "schema_version": {"const": HYPOTHESIS_SCHEMA_VERSION},
        "arm": {"const": ARM_LLM},
        **_CONTENT_PROPERTIES,
        "provenance": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "arm",
                "transport",
                "input_sha256",
                "model_provider_identity",
                "prompt_sha256",
                "system_prompt_sha256",
                "user_prompt_sha256",
                "response_sha256",
                "usage",
                "token_budget",
                "attempt_index",
                "evidence_bindings",
            ],
            "properties": {
                "arm": {"const": ARM_LLM},
                "transport": {"enum": [PUBLIC_AI_TRANSPORT, INJECTED_TRANSPORT]},
                "input_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "model_provider_identity": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": [
                        "provider",
                        "requested_model",
                        "actual_model",
                        "response_id",
                    ],
                    "properties": {
                        "provider": {"type": "string", "minLength": 1, "maxLength": 128},
                        "requested_model": {"type": "string", "minLength": 1, "maxLength": 128},
                        "actual_model": {"type": "string", "minLength": 1, "maxLength": 128},
                        "response_id": {"type": ["string", "null"], "maxLength": 256},
                    },
                },
                "prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "system_prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "user_prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "response_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
                "usage": _USAGE_SCHEMA,
                "token_budget": {"type": "integer", "minimum": 1, "maximum": MAX_TOKENS_LIMIT},
                "attempt_index": {"const": 1},
                "evidence_bindings": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 32,
                    "items": _EVIDENCE_BINDING_SCHEMA,
                },
            },
        },
    },
}

ATTEMPT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "attempt_index",
        "arm",
        "transport",
        "provider_called",
        "outcome",
        "error_code",
        "error",
        "requested_model",
        "actual_model",
        "provider_response_id",
        "prompt_sha256",
        "system_prompt_sha256",
        "user_prompt_sha256",
        "response_sha256",
        "usage",
        "token_budget",
        "max_tokens",
        "hypotheses_count",
    ],
    "properties": {
        "attempt_index": {"const": 1},
        "arm": {"const": ARM_LLM},
        "transport": {"enum": [PUBLIC_AI_TRANSPORT, INJECTED_TRANSPORT]},
        "provider_called": {"type": "boolean"},
        "outcome": {
            "enum": [
                "accepted",
                "provider_unavailable",
                "provider_timeout",
                "provider_refusal",
                "provider_mismatch",
                "provider_error",
                "malformed_provider_response",
                "token_over_budget",
                "invalid_schema",
                "forbidden_content",
                "invalid_grounding",
            ]
        },
        "error_code": {"type": ["string", "null"], "maxLength": 128},
        "error": {"type": ["string", "null"], "maxLength": MAX_ERROR_CHARS},
        "requested_model": {"type": "string", "minLength": 1, "maxLength": 128},
        "actual_model": {"type": ["string", "null"], "maxLength": 128},
        "provider_response_id": {"type": ["string", "null"], "maxLength": 256},
        "prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "system_prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "user_prompt_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "response_sha256": {"type": ["string", "null"], "pattern": r"^[0-9a-f]{64}$"},
        "usage": {"anyOf": [_USAGE_SCHEMA, {"type": "null"}]},
        "token_budget": {"type": "integer", "minimum": 1, "maximum": MAX_TOKENS_LIMIT},
        "max_tokens": {"type": "integer", "minimum": 1, "maximum": MAX_TOKENS_LIMIT},
        "hypotheses_count": {"type": "integer", "minimum": 0, "maximum": MAX_HYPOTHESES},
    },
}

PROPOSAL_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "SkillHypothesisProposalV1",
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "arm",
        "status",
        "proposal_id",
        "proposal_sha256",
        "input_sha256",
        "corpus_id",
        "split",
        "provider_calls",
        "no_call",
        "attempts",
        "hypotheses",
    ],
    "properties": {
        "schema_version": {"const": PROPOSAL_SCHEMA_VERSION},
        "arm": {"const": ARM_LLM},
        "status": {"enum": ["proposed", "failed"]},
        "proposal_id": {"type": "string", "pattern": r"^propose-[0-9a-f]{16}$"},
        "proposal_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "input_sha256": {"type": "string", "pattern": r"^[0-9a-f]{64}$"},
        "corpus_id": {"type": "string", "pattern": r"^[A-Za-z0-9][A-Za-z0-9._-]*$"},
        "split": {"const": "fit"},
        "provider_calls": {"type": "integer", "minimum": 0, "maximum": 1},
        "no_call": {"type": "boolean"},
        "attempts": {"type": "array", "minItems": 1, "maxItems": 1, "items": ATTEMPT_SCHEMA},
        "hypotheses": {
            "type": "array",
            "maxItems": MAX_HYPOTHESES,
            "items": SKILL_HYPOTHESIS_V1_SCHEMA,
        },
    },
    "allOf": [
        {
            "if": {"properties": {"status": {"const": "proposed"}}, "required": ["status"]},
            "then": {"properties": {"hypotheses": {"minItems": 1}}},
        },
        {
            "if": {"properties": {"status": {"const": "failed"}}, "required": ["status"]},
            "then": {"properties": {"hypotheses": {"maxItems": 0}}},
        },
    ],
}


class ProposerInputError(ValueError):
    """Strict fit-only input validation failure (no provider call made)."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("invalid FailureRecordSetV1: " + "; ".join(self.errors))


@dataclass(frozen=True)
class ProviderCall:
    """Strict call object passed to an injected provider transport."""

    system: str
    user: str
    model: str
    temperature: float
    max_tokens: int
    timeout_seconds: float


ProviderTransport = Callable[[ProviderCall], Mapping[str, Any]]


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _sha256_json(value: Any) -> str:
    return _sha256_text(_canonical_json(value))


def _schema_errors(schema: dict[str, Any], value: Any) -> list[str]:
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(value), key=lambda e: list(e.path))
    return [error.message for error in errors]


def _bounded_walk(
    value: Any,
    *,
    path: str,
    errors: list[str],
    depth: int,
    max_bytes: int,
    forbidden_tokens: tuple[str, ...],
) -> None:
    if depth > 6:
        errors.append(f"{path}: nesting too deep")
        return
    if isinstance(value, dict):
        if len(value) > 64:
            errors.append(f"{path}: too many keys")
        for key, item in value.items():
            if not isinstance(key, str) or not key:
                errors.append(f"{path}: keys must be non-empty strings")
                continue
            lowered = key.lower()
            for token in forbidden_tokens:
                if token in lowered:
                    errors.append(f"{path}.{key}: forbidden key for fit-only input")
                    break
            _bounded_walk(
                item,
                path=f"{path}.{key}",
                errors=errors,
                depth=depth + 1,
                max_bytes=max_bytes,
                forbidden_tokens=forbidden_tokens,
            )
    elif isinstance(value, list):
        if len(value) > 64:
            errors.append(f"{path}: list too long")
        for index, item in enumerate(value):
            _bounded_walk(
                item,
                path=f"{path}[{index}]",
                errors=errors,
                depth=depth + 1,
                max_bytes=max_bytes,
                forbidden_tokens=forbidden_tokens,
            )
    elif isinstance(value, str):
        if len(value) > MAX_FIELD_CHARS:
            errors.append(f"{path}: string too long")
    elif isinstance(value, bool) or value is None:
        pass
    elif isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            errors.append(f"{path}: non-finite number")
    else:
        errors.append(f"{path}: unsupported value type")
    if len(_canonical_json(value)) > max_bytes:
        errors.append(f"{path}: object too large")


def _check_fit_label(value: Any, label: str, errors: list[str]) -> None:
    if not isinstance(value, str) or not value or len(value) > 128:
        errors.append(f"{label}: must be a non-empty string up to 128 chars")
        return
    if any(ord(ch) < 32 for ch in value) or not SAFE_TOKEN_RE.fullmatch(value):
        errors.append(f"{label}: contains unsupported characters")
        return
    lowered = value.lower()
    for marker in _FORBIDDEN_ID_MARKERS:
        if marker in lowered:
            errors.append(f"{label}: forbidden fit-only marker {marker!r}")


def validate_failure_record_set(context: Any) -> list[dict[str, Any]]:
    """Validate a fit-only FailureRecordSetV1 and return sorted normalized records.

    Raises ProposerInputError before any provider call when inputs are not
    strict fit-only FailureRecordV1 records.
    """
    errors = _schema_errors(FAILURE_RECORD_SET_V1_SCHEMA, context)
    if errors:
        raise ProposerInputError(["schema: " + error for error in errors])
    if not isinstance(context, dict):
        raise ProposerInputError(["context must be an object"])
    if context.get("split") != "fit":
        raise ProposerInputError(["split must be fit"])
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, record in enumerate(context.get("records") or []):
        label = f"records[{index}]"
        record_errors: list[str] = []
        if record.get("split") != "fit":
            record_errors.append(f"{label}.split: must be fit")
        if record.get("schema_version") != FAILURE_RECORD_SCHEMA_VERSION:
            record_errors.append(f"{label}.schema_version: must be FailureRecordV1")
        case_id = record.get("case_id")
        if isinstance(case_id, str):
            lowered = case_id.lower()
            for marker in _FORBIDDEN_ID_MARKERS:
                if marker in lowered:
                    record_errors.append(f"{label}.case_id: forbidden fit-only marker {marker!r}")
        if case_id in seen:
            record_errors.append(f"{label}.case_id: duplicate case_id {case_id!r}")
        else:
            seen.add(str(case_id))
        binary_sha = record.get("binary_sha256")
        contract_sha = record.get("contract_sha256")
        if not isinstance(binary_sha, str) or not SHA256_RE.fullmatch(binary_sha):
            record_errors.append(f"{label}.binary_sha256: must be lowercase sha256")
        if not isinstance(contract_sha, str) or not SHA256_RE.fullmatch(contract_sha):
            record_errors.append(f"{label}.contract_sha256: must be lowercase sha256")
        _check_fit_label(record.get("failure_class"), f"{label}.failure_class", record_errors)
        _check_fit_label(
            record.get("verifier_failure_kind"),
            f"{label}.verifier_failure_kind",
            record_errors,
        )
        facts = record.get("relevant_binary_facts")
        metadata = record.get("repair_attempt_metadata")
        if not isinstance(facts, dict):
            record_errors.append(f"{label}.relevant_binary_facts: must be an object")
        else:
            _bounded_walk(
                facts,
                path=f"{label}.relevant_binary_facts",
                errors=record_errors,
                depth=0,
                max_bytes=MAX_FACT_BYTES,
                forbidden_tokens=_FORBIDDEN_INPUT_KEY_TOKENS,
            )
            for binding_key in ("binary_sha256", "contract_sha256"):
                if binding_key in facts and facts[binding_key] != record.get(binding_key):
                    record_errors.append(
                        f"{label}.relevant_binary_facts.{binding_key}: "
                        "does not match record binding"
                    )
            if "case_id" in facts and facts["case_id"] != case_id:
                record_errors.append(
                    f"{label}.relevant_binary_facts.case_id: does not match record case_id"
                )
            if "case_id" in facts and isinstance(facts["case_id"], str):
                lowered_fact_id = facts["case_id"].lower()
                for marker in _FORBIDDEN_ID_MARKERS:
                    if marker in lowered_fact_id:
                        record_errors.append(
                            f"{label}.relevant_binary_facts.case_id: "
                            f"forbidden fit-only marker {marker!r}"
                        )
        if not isinstance(metadata, dict):
            record_errors.append(f"{label}.repair_attempt_metadata: must be an object")
        else:
            _bounded_walk(
                metadata,
                path=f"{label}.repair_attempt_metadata",
                errors=record_errors,
                depth=0,
                max_bytes=MAX_METADATA_BYTES,
                forbidden_tokens=_FORBIDDEN_INPUT_KEY_TOKENS,
            )
        budget = record.get("provider_cost_budget")
        if isinstance(budget, dict):
            if "max_attempts" in budget and budget["max_attempts"] != 1:
                record_errors.append(f"{label}.provider_cost_budget.max_attempts: must be 1")
            if not isinstance(budget.get("max_tokens"), int) or isinstance(
                budget.get("max_tokens"), bool
            ):
                record_errors.append(f"{label}.provider_cost_budget.max_tokens: must be integer")
        if record_errors:
            errors.extend(record_errors)
        records.append(record)
    if errors:
        raise ProposerInputError(errors)
    return sorted(records, key=lambda record: record["case_id"])


def _effective_budget(records: list[dict[str, Any]]) -> tuple[int, float]:
    budgets = [record["provider_cost_budget"] for record in records]
    max_tokens = min(int(budget["max_tokens"]) for budget in budgets)
    timeouts = [float(budget.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)) for budget in budgets]
    return max_tokens, min(timeouts)


def _records_payload(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Canonical fit-only payload for hashing and prompts (no caller extra data)."""
    return [
        {
            "schema_version": record["schema_version"],
            "case_id": record["case_id"],
            "split": "fit",
            "binary_sha256": record["binary_sha256"],
            "contract_sha256": record["contract_sha256"],
            "failure_class": record["failure_class"],
            "verifier_failure_kind": record["verifier_failure_kind"],
            "relevant_binary_facts": record["relevant_binary_facts"],
            "repair_attempt_metadata": record["repair_attempt_metadata"],
            "provider_cost_budget": record["provider_cost_budget"],
        }
        for record in records
    ]


def build_user_prompt(
    records: list[dict[str, Any]], *, max_tokens: int, timeout_seconds: float
) -> str:
    """Build the fit-only user prompt; only validated fit records are included."""
    payload = {
        "schema_version": "SkillHypothesisPromptInputV1",
        "task": "propose strict SkillHypothesisV1 candidates from fit-only FailureRecordV1 records",
        "split": "fit",
        "provider_cost_budget": {
            "max_tokens": max_tokens,
            "max_attempts": 1,
            "timeout_seconds": timeout_seconds,
        },
        "records": _records_payload(records),
        "output_schema": MODEL_OUTPUT_V1_SCHEMA,
    }
    return (
        "Propose SkillHypothesisV1 candidate content for these fit-only records. "
        "Return JSON only conforming to output_schema. Do not emit provenance.\n"
        + _canonical_json(payload)
    )


def _normalize_usage(usage: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(usage, Mapping):
        return None, "usage_missing"
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    total = usage.get("total_tokens")
    for name, value in (("prompt_tokens", prompt), ("completion_tokens", completion)):
        if value is not None and (
            not isinstance(value, int) or isinstance(value, bool) or value < 0
        ):
            return None, f"invalid_{name}"
    if total is None:
        if isinstance(prompt, int) and isinstance(completion, int):
            total = prompt + completion
        else:
            return None, "total_tokens_missing"
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        return None, "invalid_total_tokens"
    if isinstance(prompt, int) and isinstance(completion, int) and total != prompt + completion:
        return None, "inconsistent_token_usage"
    return {
        "prompt_tokens": prompt if isinstance(prompt, int) else None,
        "completion_tokens": completion if isinstance(completion, int) else None,
        "total_tokens": total,
    }, None


def _redact(text: str, secrets: list[str]) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned[:MAX_ERROR_CHARS]


def _error_text(exc: BaseException, secrets: list[str]) -> str:
    return _redact(type(exc).__name__ + ": " + str(exc), secrets)


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout, ProviderTimeoutError)):
        return True
    return "Timeout" in type(exc).__name__


def _default_transport() -> ProviderTransport:
    """Build the public-AI transport wrapper (reads env key at call time)."""

    def transport(call: ProviderCall) -> Mapping[str, Any]:
        import pipeline.ai as public_ai

        call_chat = getattr(public_ai, "call_chat", None)
        if not callable(call_chat):
            raise ProviderError("public pipeline.ai.call_chat is unavailable")
        return call_chat(
            call.system,
            call.user,
            os.environ.get("DEEPSEEK_API_KEY", ""),
            call.model,
            temperature=call.temperature,
            timeout_seconds=call.timeout_seconds,
            max_tokens=call.max_tokens,
        )

    return transport


def _public_ai_key_present() -> bool:
    return bool(os.environ.get("DEEPSEEK_API_KEY"))


def _model_name(model: str | None) -> str:
    resolved = model or os.environ.get("DEEPSEEK_MODEL") or DEFAULT_MODEL
    if not isinstance(resolved, str) or not MODEL_RE.fullmatch(resolved):
        raise ValueError("model name is invalid")
    return resolved


def _check_forbidden_response(content: str) -> list[str]:
    hits: list[str] = []
    for pattern in _FORBIDDEN_TEXT_PATTERNS:
        if pattern.search(content):
            hits.append(pattern.pattern)
    return hits


def _ground_hypotheses(
    raw_hypotheses: list[dict[str, Any]],
    records: list[dict[str, Any]],
    *,
    input_sha256: str,
    prompt_hashes: dict[str, str],
    response_sha256: str,
    usage: dict[str, Any],
    token_budget: int,
    model_identity: dict[str, Any],
    transport_name: str,
) -> list[dict[str, Any]]:
    by_id = {record["case_id"]: record for record in records}
    failure_classes = {record["failure_class"] for record in records}
    seen_ids: set[str] = set()
    grounded: list[dict[str, Any]] = []
    for index, raw in enumerate(raw_hypotheses):
        label = f"hypotheses[{index}]"
        errors: list[str] = []
        hypothesis_id = raw.get("id")
        if hypothesis_id in seen_ids:
            errors.append(f"{label}.id: duplicate id {hypothesis_id!r}")
        else:
            seen_ids.add(str(hypothesis_id))
        defect_class = raw.get("defect_class")
        if defect_class not in failure_classes:
            errors.append(f"{label}.defect_class: no fit failure_class {defect_class!r}")
        evidence_ids = list(raw.get("evidence_ids") or [])
        unknown = [evidence_id for evidence_id in evidence_ids if evidence_id not in by_id]
        if unknown:
            errors.append(f"{label}.evidence_ids: unknown fit case(s) {unknown!r}")
        cited = [by_id[evidence_id] for evidence_id in evidence_ids if evidence_id in by_id]
        if cited and any(record["failure_class"] != defect_class for record in cited):
            errors.append(f"{label}.evidence_ids: cited fit records do not match defect_class")
        if not evidence_ids:
            errors.append(f"{label}.evidence_ids: at least one fit evidence id is required")
        if errors:
            raise _GroundingError("; ".join(errors))
        evidence_bindings = [
            {
                "case_id": record["case_id"],
                "binary_sha256": record["binary_sha256"],
                "contract_sha256": record["contract_sha256"],
                "failure_class": record["failure_class"],
                "verifier_failure_kind": record["verifier_failure_kind"],
            }
            for record in sorted(cited, key=lambda item: item["case_id"])
        ]
        hypothesis = {
            "schema_version": HYPOTHESIS_SCHEMA_VERSION,
            "arm": ARM_LLM,
            **{key: raw[key] for key in _CONTENT_REQUIRED},
            "provenance": {
                "arm": ARM_LLM,
                "transport": transport_name,
                "input_sha256": input_sha256,
                "model_provider_identity": model_identity,
                "prompt_sha256": prompt_hashes["prompt_sha256"],
                "system_prompt_sha256": prompt_hashes["system_prompt_sha256"],
                "user_prompt_sha256": prompt_hashes["user_prompt_sha256"],
                "response_sha256": response_sha256,
                "usage": usage,
                "token_budget": token_budget,
                "attempt_index": 1,
                "evidence_bindings": evidence_bindings,
            },
        }
        grounded.append(hypothesis)
    return sorted(grounded, key=lambda item: item["id"])


class _GroundingError(ValueError):
    pass


def _finalize_proposal(document: dict[str, Any]) -> dict[str, Any]:
    body = {
        key: value
        for key, value in document.items()
        if key not in ("proposal_id", "proposal_sha256")
    }
    digest = _sha256_json(body)
    finalized = dict(body)
    finalized["proposal_sha256"] = digest
    finalized["proposal_id"] = "propose-" + digest[:16]
    return finalized


def _attempt(
    *,
    transport_name: str,
    provider_called: bool,
    outcome: str,
    error_code: str | None,
    error: str | None,
    requested_model: str,
    actual_model: str | None,
    provider_response_id: str | None,
    prompt_hashes: dict[str, str],
    response_sha256: str | None,
    usage: dict[str, Any] | None,
    token_budget: int,
    max_tokens: int,
    hypotheses_count: int = 0,
) -> dict[str, Any]:
    return {
        "attempt_index": 1,
        "arm": ARM_LLM,
        "transport": transport_name,
        "provider_called": provider_called,
        "outcome": outcome,
        "error_code": error_code,
        "error": error,
        "requested_model": requested_model,
        "actual_model": actual_model,
        "provider_response_id": provider_response_id,
        "prompt_sha256": prompt_hashes["prompt_sha256"],
        "system_prompt_sha256": prompt_hashes["system_prompt_sha256"],
        "user_prompt_sha256": prompt_hashes["user_prompt_sha256"],
        "response_sha256": response_sha256,
        "usage": usage,
        "token_budget": token_budget,
        "max_tokens": max_tokens,
        "hypotheses_count": hypotheses_count,
    }


def llm_proposer_adapter(
    context: Any,
    *,
    transport: ProviderTransport | None = None,
    model: str | None = None,
    temperature: float = DEFAULT_TEMPERATURE,
) -> dict[str, Any]:
    """Run one fit-only LLM proposer attempt and return SkillHypothesisProposalV1.

    A strict FailureRecordSetV1 is validated first; invalid/non-fit input raises
    ProposerInputError and makes no provider call. Exactly one provider attempt
    is performed and recorded (success or failure); no retry loop exists.
    """
    records = validate_failure_record_set(context)
    requested_model = _model_name(model)
    max_tokens, timeout_seconds = _effective_budget(records)
    if not isinstance(temperature, (int, float)) or isinstance(temperature, bool):
        raise ValueError("temperature must be a number")
    if temperature < 0 or temperature > 2:
        raise ValueError("temperature must be in 0..2")

    records_payload = _records_payload(records)
    input_sha256 = _sha256_json(records_payload)
    system_prompt = _SYSTEM_PROMPT
    user_prompt = build_user_prompt(records, max_tokens=max_tokens, timeout_seconds=timeout_seconds)
    prompt_hashes = {
        "system_prompt_sha256": _sha256_text(system_prompt),
        "user_prompt_sha256": _sha256_text(user_prompt),
        "prompt_sha256": _sha256_text(system_prompt + "\n" + user_prompt),
    }

    injected = transport is not None
    transport_name = INJECTED_TRANSPORT if injected else PUBLIC_AI_TRANSPORT
    call = ProviderCall(
        system=system_prompt,
        user=user_prompt,
        model=requested_model,
        temperature=float(temperature),
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
    )

    def base_document(
        attempt: dict[str, Any], *, status: str, hypotheses: list[dict[str, Any]]
    ) -> dict[str, Any]:
        return {
            "schema_version": PROPOSAL_SCHEMA_VERSION,
            "arm": ARM_LLM,
            "status": status,
            "proposal_id": "propose-0000000000000000",
            "proposal_sha256": "0" * 64,
            "input_sha256": input_sha256,
            "corpus_id": context["corpus_id"],
            "split": "fit",
            "provider_calls": 1 if attempt["provider_called"] else 0,
            "no_call": not attempt["provider_called"],
            "attempts": [attempt],
            "hypotheses": hypotheses,
        }

    def failure(
        *,
        provider_called: bool,
        outcome: str,
        error_code: str | None,
        error: str | None,
        actual_model: str | None = None,
        provider_response_id: str | None = None,
        response_sha256: str | None = None,
        usage: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        attempt = _attempt(
            transport_name=transport_name,
            provider_called=provider_called,
            outcome=outcome,
            error_code=error_code,
            error=error,
            requested_model=requested_model,
            actual_model=actual_model,
            provider_response_id=provider_response_id,
            prompt_hashes=prompt_hashes,
            response_sha256=response_sha256,
            usage=usage,
            token_budget=max_tokens,
            max_tokens=max_tokens,
        )
        return _finalize_proposal(base_document(attempt, status="failed", hypotheses=[]))

    if not injected and not _public_ai_key_present():
        return failure(
            provider_called=False,
            outcome="provider_unavailable",
            error_code="provider_key_missing",
            error="DEEPSEEK_API_KEY is not set in the host process environment",
        )

    secrets = [os.environ.get("DEEPSEEK_API_KEY", "")]
    actual_transport: ProviderTransport
    if injected:
        if not callable(transport):
            raise TypeError("transport must be callable")
        actual_transport = transport
    else:
        actual_transport = _default_transport()
    try:
        response = actual_transport(call)
    except Exception as exc:  # noqa: BLE001 - every provider failure is a recorded attempt
        outcome = "provider_timeout" if _is_timeout_error(exc) else "provider_error"
        error_code = "provider_timeout" if outcome == "provider_timeout" else "provider_error"
        return failure(
            provider_called=True,
            outcome=outcome,
            error_code=error_code,
            error=_error_text(exc, secrets),
        )

    if not isinstance(response, Mapping):
        return failure(
            provider_called=True,
            outcome="malformed_provider_response",
            error_code="response_not_object",
            error="provider response is not an object",
        )

    response_id = response.get("id")
    if response_id is not None and not isinstance(response_id, str):
        response_id = None
    actual_model = response.get("model")
    if not isinstance(actual_model, str) or not actual_model:
        actual_model = None
    if not isinstance(actual_model, str) or not MODEL_RE.fullmatch(actual_model):
        return failure(
            provider_called=True,
            outcome="provider_mismatch",
            error_code="provider_model_missing_or_invalid",
            error="provider response does not carry a valid actual model identity",
            actual_model=actual_model,
            provider_response_id=response_id,
        )
    if actual_model != requested_model:
        return failure(
            provider_called=True,
            outcome="provider_mismatch",
            error_code="provider_model_mismatch",
            error=f"requested model {requested_model!r} != actual model {actual_model!r}",
            actual_model=actual_model,
            provider_response_id=response_id,
        )
    provider_name = response.get("provider")
    if not isinstance(provider_name, str) or not provider_name:
        provider_name = "deepseek" if not injected else "injected"
    if not PROVIDER_RE.fullmatch(provider_name):
        provider_name = "injected" if injected else "deepseek"
    model_identity = {
        "provider": provider_name,
        "requested_model": requested_model,
        "actual_model": actual_model,
        "response_id": response_id if isinstance(response_id, str) else None,
    }

    choice: Any = None
    choices = response.get("choices")
    if isinstance(choices, list) and choices:
        choice = choices[0]
    refusal = response.get("refusal")
    finish_reason: Any = None
    content: Any = None
    if isinstance(choice, Mapping):
        finish_reason = choice.get("finish_reason")
        message = choice.get("message")
        if isinstance(message, Mapping):
            if isinstance(message.get("content"), str):
                content = message["content"]
            if message.get("refusal") is not None and refusal is None:
                refusal = message.get("refusal")
    if (isinstance(refusal, str) and refusal) or finish_reason in (
        "content_filter",
        "refusal",
    ):
        return failure(
            provider_called=True,
            outcome="provider_refusal",
            error_code="provider_refusal",
            error="provider refused content generation",
            actual_model=actual_model,
            provider_response_id=response_id,
        )
    if not isinstance(content, str) or not content:
        return failure(
            provider_called=True,
            outcome="malformed_provider_response",
            error_code="content_missing",
            error="provider response has no assistant content string",
            actual_model=actual_model,
            provider_response_id=response_id,
        )
    response_sha256 = _sha256_text(content)

    usage, usage_error = _normalize_usage(response.get("usage"))
    if usage is None:
        return failure(
            provider_called=True,
            outcome="malformed_provider_response",
            error_code=usage_error or "usage_invalid",
            error="provider response usage metadata is missing or invalid",
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=None,
        )
    if usage["total_tokens"] > max_tokens:
        return failure(
            provider_called=True,
            outcome="token_over_budget",
            error_code="token_budget_exceeded",
            error=f"usage total {usage['total_tokens']} exceeds budget {max_tokens}",
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=usage,
        )

    forbidden_hits = _check_forbidden_response(content)
    if forbidden_hits:
        return failure(
            provider_called=True,
            outcome="forbidden_content",
            error_code="forbidden_content",
            error="model output contains forbidden content markers",
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=usage,
        )

    try:
        model_doc = json.loads(content)
    except (json.JSONDecodeError, TypeError) as exc:
        return failure(
            provider_called=True,
            outcome="invalid_schema",
            error_code="invalid_json",
            error="model content is not valid JSON: " + _redact(str(exc), secrets),
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=usage,
        )
    schema_errors = _schema_errors(MODEL_OUTPUT_V1_SCHEMA, model_doc)
    if schema_errors:
        return failure(
            provider_called=True,
            outcome="invalid_schema",
            error_code="schema_invalid",
            error=_redact("; ".join(schema_errors), secrets),
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=usage,
        )
    try:
        hypotheses = _ground_hypotheses(
            model_doc["hypotheses"],
            records,
            input_sha256=input_sha256,
            prompt_hashes=prompt_hashes,
            response_sha256=response_sha256,
            usage=usage,
            token_budget=max_tokens,
            model_identity=model_identity,
            transport_name=transport_name,
        )
    except _GroundingError as exc:
        return failure(
            provider_called=True,
            outcome="invalid_grounding",
            error_code="grounding_invalid",
            error=_redact(str(exc), secrets),
            actual_model=actual_model,
            provider_response_id=response_id,
            response_sha256=response_sha256,
            usage=usage,
        )

    attempt = _attempt(
        transport_name=transport_name,
        provider_called=True,
        outcome="accepted",
        error_code=None,
        error=None,
        requested_model=requested_model,
        actual_model=actual_model,
        provider_response_id=response_id,
        prompt_hashes=prompt_hashes,
        response_sha256=response_sha256,
        usage=usage,
        token_budget=max_tokens,
        max_tokens=max_tokens,
        hypotheses_count=len(hypotheses),
    )
    return _finalize_proposal(base_document(attempt, status="proposed", hypotheses=hypotheses))


run_llm_proposer = llm_proposer_adapter
run_llm_proposer_adapter = llm_proposer_adapter


def verify_proposal(document: Any) -> list[str]:
    """Validate proposal schema and recompute proposal_id / proposal_sha256."""
    errors = ["schema: " + error for error in _schema_errors(PROPOSAL_SCHEMA, document)]
    if errors:
        return errors
    if not isinstance(document, dict):
        return ["proposal must be an object"]
    body = {
        key: value
        for key, value in document.items()
        if key not in ("proposal_id", "proposal_sha256")
    }
    digest = _sha256_json(body)
    if document.get("proposal_sha256") != digest:
        errors.append("proposal_sha256 does not match canonical proposal body")
    expected_id = "propose-" + digest[:16]
    if document.get("proposal_id") != expected_id:
        errors.append("proposal_id does not match canonical proposal body")
    attempt = document["attempts"][0]
    provider_calls = 1 if attempt.get("provider_called") else 0
    if document.get("provider_calls") != provider_calls:
        errors.append("provider_calls does not match attempt accounting")
    if document.get("no_call") != (provider_calls == 0):
        errors.append("no_call does not match attempt accounting")
    if document.get("status") == "proposed" and attempt.get("outcome") != "accepted":
        errors.append("proposed status requires accepted attempt outcome")
    if document.get("status") == "failed" and attempt.get("outcome") == "accepted":
        errors.append("failed status cannot have accepted attempt outcome")
    return errors


def build_arm_report(
    *,
    mechanism_proposal: Any | None = None,
    llm_proposal: Any | None = None,
) -> dict[str, Any]:
    """Report mechanism baseline and LLM proposer arms separately (never combined).

    mechanism_proposal is the raw output of pipeline.evolve.mechanism_proposer
    (closed system prior, zero provider calls). llm_proposal is a
    SkillHypothesisProposalV1 from llm_proposer_adapter. Counts and rates stay
    inside each arm; there is no combined denominator or mixed total.
    """
    if mechanism_proposal is None and llm_proposal is None:
        raise ValueError("at least one arm proposal is required")
    arms: dict[str, Any] = {}
    if mechanism_proposal is not None:
        if not isinstance(mechanism_proposal, Mapping):
            raise ValueError("mechanism_proposal must be an object")
        if mechanism_proposal.get("arm") == ARM_LLM:
            raise ValueError("LLM proposal cannot be reported as the mechanism arm")
        hypotheses = mechanism_proposal.get("hypotheses")
        if not isinstance(hypotheses, list):
            raise ValueError("mechanism_proposal.hypotheses must be a list")
        mechanism_ids: list[str] = []
        for row in hypotheses:
            if isinstance(row, Mapping) and isinstance(row.get("mechanism"), str):
                mechanism_ids.append(row["mechanism"])
        arms[ARM_MECHANISM] = {
            "arm": ARM_MECHANISM,
            "source": "closed_system_prior",
            "proposal_schema_version": mechanism_proposal.get("schema_version"),
            "provider_calls": 0,
            "no_call": True,
            "hypothesis_count": len(hypotheses),
            "hypothesis_ids": sorted(
                str(row.get("id"))
                for row in hypotheses
                if isinstance(row, Mapping) and isinstance(row.get("id"), str)
            ),
            "mechanism_ids": sorted(set(mechanism_ids)),
            "acceptance_claimed": False,
        }
    if llm_proposal is not None:
        errors = verify_proposal(llm_proposal)
        if errors:
            raise ValueError("llm_proposal is invalid: " + "; ".join(errors))
        if not isinstance(llm_proposal, Mapping):
            raise ValueError("llm_proposal must be an object")
        if llm_proposal.get("arm") != ARM_LLM:
            raise ValueError("llm_proposal arm must be llm_proposer")
        arms[ARM_LLM] = {
            "arm": ARM_LLM,
            "source": "llm_provider",
            "proposal_schema_version": llm_proposal.get("schema_version"),
            "provider_calls": llm_proposal.get("provider_calls"),
            "no_call": llm_proposal.get("no_call"),
            "status": llm_proposal.get("status"),
            "attempt_outcomes": [
                attempt.get("outcome") for attempt in llm_proposal.get("attempts", [])
            ],
            "hypothesis_count": len(llm_proposal.get("hypotheses", [])),
            "hypothesis_ids": sorted(
                hypothesis.get("id", "") for hypothesis in llm_proposal.get("hypotheses", [])
            ),
            "input_sha256": llm_proposal.get("input_sha256"),
            "proposal_id": llm_proposal.get("proposal_id"),
            "proposal_sha256": llm_proposal.get("proposal_sha256"),
            "acceptance_claimed": False,
        }
    return {
        "schema_version": ARM_REPORT_SCHEMA_VERSION,
        "arms": arms,
        "combined_aggregate": None,
        "note": "arms are reported separately; do not sum or mix mechanism and LLM denominators",
    }


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SE-02 fit-only LLM proposer adapter")
    parser.add_argument("--context", type=Path, help="FailureRecordSetV1 JSON path")
    parser.add_argument("--out", type=Path, help="output SkillHypothesisProposalV1 JSON path")
    parser.add_argument(
        "--model",
        default=None,
        help="requested model (default env or deepseek-chat)",
    )
    parser.add_argument("--verify", type=Path, help="verify an existing proposal JSON")
    args = parser.parse_args(argv)
    if args.verify is not None:
        try:
            document = _load_json(args.verify)
        except (OSError, json.JSONDecodeError) as exc:
            print(
                json.dumps({"status": "error", "error": "cannot_read_proposal", "detail": str(exc)})
            )
            return 2
        errors = verify_proposal(document)
        print(json.dumps({"status": "verified" if not errors else "invalid", "errors": errors}))
        return 0 if not errors else 1
    if args.context is None or args.out is None:
        parser.error("--context and --out are required unless --verify is used")
    try:
        context = _load_json(args.context)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "error": "cannot_read_context", "detail": str(exc)}))
        return 2
    try:
        proposal = llm_proposer_adapter(context, model=args.model)
    except ProposerInputError as exc:
        print(json.dumps({"status": "error", "error": "input_rejected", "errors": exc.errors}))
        return 2
    except ValueError as exc:
        print(json.dumps({"status": "error", "error": "invalid_argument", "detail": str(exc)}))
        return 2
    try:
        _write_json(args.out, proposal)
    except OSError as exc:
        print(json.dumps({"status": "error", "error": "cannot_write_proposal", "detail": str(exc)}))
        return 2
    print(
        json.dumps(
            {
                "status": proposal["status"],
                "proposal_id": proposal["proposal_id"],
                "provider_calls": proposal["provider_calls"],
                "no_call": proposal["no_call"],
                "hypotheses": len(proposal["hypotheses"]),
                "out": str(args.out),
            },
            sort_keys=True,
        )
    )
    return 0 if proposal["status"] == "proposed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
