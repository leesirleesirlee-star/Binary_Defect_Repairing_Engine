"""DeepSeek chat-completions transport for the G2 audit.

The API key stays in the host process environment (``DEEPSEEK_API_KEY``); it is
never written to the prompt, report, repository or a log. Request and response
are hashed so every run is reproducible and auditable.

The transport serves both schema generations. A ContractV2 (or an explicit
``plan_schema_version=2``) builds the multi-class prompt and validates a
``FixPlanV2``; the legacy ContractV1 path is unchanged and still validates a
``FixPlanV1``.

``call_chat`` keeps its legacy raw-JSON-dict return value; callers that need
provider provenance can pass that dict to :func:`extract_response_metadata`,
which pulls the safe request id, model, usage and finish metadata out of the
response envelope without copying headers or credentials. ``run_plan`` records
the same metadata alongside its existing record keys.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import urllib.error
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import jsonschema

from .prompt import build_prompt, build_prompt_v2, build_prompt_v3

_DEEPSEEK_URL = "https://api.deepseek.com/chat/completions"
_ROOT = Path(__file__).resolve().parents[2]
_FIXPLAN_SCHEMAS = {
    1: _ROOT / "schemas" / "FixPlanV1.schema.json",
    2: _ROOT / "schemas" / "FixPlanV2.schema.json",
    3: _ROOT / "schemas" / "FixPlanV3.schema.json",
}


class ProviderError(RuntimeError):
    """Raised when the provider call fails or the response is unusable."""


class ProviderTimeoutError(ProviderError):
    """Raised when the provider call exceeds its wall-clock timeout."""


class _DisallowedPrimitive(ValueError):
    """Raised when a FixPlanV2 selects a primitive the contract does not allow."""


_REQUEST_ID_AVAILABLE = "available"
_REQUEST_ID_NOT_PROVIDED = "not_provided_by_provider"
_SENSITIVE_METADATA_KEYS = frozenset(
    {
        "access_token",
        "api-key",
        "api_key",
        "apikey",
        "authorization",
        "headers",
        "proxy-authorization",
        "secret",
        "x-api-key",
    }
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sanitize_metadata_value(value: Any) -> Any:
    """Copy a JSON-like value while dropping credential-bearing mapping keys."""
    if isinstance(value, Mapping):
        return {
            str(key): _sanitize_metadata_value(item)
            for key, item in value.items()
            if str(key).strip().lower() not in _SENSITIVE_METADATA_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_metadata_value(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _metadata_string(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _metadata_scalar(value: Any) -> int | float | str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        text = value.strip()
        return text or None
    return None


def extract_response_metadata(response: Any) -> dict[str, Any]:
    """Extract safe provider provenance metadata from a raw provider response.

    The helper is pure and tolerant of malformed input. The request id comes
    from the response envelope's top-level ``id`` (preferred) or ``request_id``
    when it is a non-empty string; otherwise ``request_id_status`` is
    ``not_provided_by_provider``. ``usage`` is copied without credential-bearing
    keys; headers and authorization values are never copied. ``timestamp`` falls
    back to ``created`` when the provider supplies only the latter.
    """
    record: Mapping[str, Any] = response if isinstance(response, Mapping) else {}
    provider_request_id: str | None = None
    for key in ("id", "request_id"):
        candidate = _metadata_string(record.get(key))
        if candidate is not None:
            provider_request_id = candidate
            break
    request_id_status = (
        _REQUEST_ID_AVAILABLE
        if provider_request_id is not None
        else _REQUEST_ID_NOT_PROVIDED
    )
    raw_usage = record.get("usage")
    usage = (
        _sanitize_metadata_value(raw_usage)
        if isinstance(raw_usage, Mapping)
        else None
    )
    choices = record.get("choices")
    first_choice = (
        choices[0]
        if isinstance(choices, (list, tuple))
        and choices
        and isinstance(choices[0], Mapping)
        else None
    )
    finish_reason: str | None = None
    if first_choice is not None:
        finish_reason = _metadata_string(first_choice.get("finish_reason"))
    if finish_reason is None:
        finish_reason = _metadata_string(record.get("finish_reason"))
    created = _metadata_scalar(record.get("created"))
    timestamp = _metadata_scalar(record.get("timestamp"))
    if timestamp is None:
        timestamp = _metadata_scalar(record.get("created_at"))
    if timestamp is None:
        timestamp = created
    return {
        "provider_request_id": provider_request_id,
        "request_id_status": request_id_status,
        "model": _metadata_string(record.get("model")),
        "usage": usage,
        "finish_reason": finish_reason,
        "created": created,
        "timestamp": timestamp,
    }


def _legacy_response_fields(response: Any) -> tuple[Any, Any]:
    """Return legacy ``(model, usage)`` values without credential-bearing keys."""
    if not isinstance(response, Mapping):
        return None, None
    return (
        _sanitize_metadata_value(response.get("model")),
        _sanitize_metadata_value(response.get("usage")),
    )


def _redact_secret(text: str, secret: str | None) -> str:
    """Remove a provider secret from an error message before it is raised."""
    if not secret:
        return text
    redacted = text.replace(f"Bearer {secret}", "Bearer [REDACTED]")
    return redacted.replace(secret, "[REDACTED]")


def load_fixplan_schema(version: int = 1) -> dict:
    """Return the frozen FixPlan schema for ``version`` (1, 2 or 3)."""
    try:
        path = _FIXPLAN_SCHEMAS[version]
    except KeyError:
        raise ValueError(f"unsupported FixPlan schema version: {version!r}") from None
    return json.loads(path.read_text(encoding="utf-8"))


def call_chat(
    system: str,
    user: str,
    api_key: str,
    model: str,
    temperature: float = 0.0,
    base_url: str | None = None,
    timeout_seconds: float = 120.0,
    max_tokens: int | None = None,
) -> dict:
    """Send one chat completion and return the raw provider response JSON.

    ``timeout_seconds`` bounds the wall-clock wait for the HTTP exchange and
    ``max_tokens`` caps the completion when supplied. Both default to the
    legacy behaviour so existing callers are unchanged. A timeout raises
    :class:`ProviderTimeoutError` (a :class:`ProviderError` subclass).

    The returned dict is the parsed provider JSON unchanged, including any
    envelope fields such as ``id``; pass it to
    :func:`extract_response_metadata` for safe provenance metadata. HTTP and
    URL failures raise :class:`ProviderError` with any echoed API key redacted.
    """
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "temperature": temperature,
        "response_format": {"type": "json_object"},
        "stream": False,
    }
    if max_tokens is not None:
        body["max_tokens"] = int(max_tokens)
    request = urllib.request.Request(
        base_url or _DEEPSEEK_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
            "User-Agent": "binary-defect-repairing-engine/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = _redact_secret(
            exc.read().decode("utf-8", errors="replace"), api_key
        )
        raise ProviderError(f"provider HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        reason = _redact_secret(str(exc.reason), api_key)
        timed_out = isinstance(exc.reason, (TimeoutError, socket.timeout)) or (
            "timed out" in str(exc.reason)
        )
        if timed_out:
            raise ProviderTimeoutError(f"provider timeout: {reason}") from exc
        raise ProviderError(f"provider unreachable: {reason}") from exc
    except TimeoutError as exc:
        raise ProviderTimeoutError(
            f"provider timeout: {_redact_secret(str(exc), api_key)}"
        ) from exc


def _resolve_schema_version(contract: dict, requested: int | None) -> int:
    """Return the requested FixPlan version, else the contract's schema version."""
    if requested is not None:
        if requested not in _FIXPLAN_SCHEMAS:
            raise ProviderError(f"unsupported FixPlan schema version: {requested!r}")
        return requested
    version = contract.get("schema_version") if isinstance(contract, dict) else None
    return 2 if version == 2 else 1


def _bind_identity(
    plan: dict,
    *,
    contract: dict,
    contract_sha256: str,
    fixture_id: str | None,
    plan_id: str | None,
    provider_name: str,
    model: str,
    prompt_sha256: str,
    response_sha256: str,
    defect_class: str | None = None,
    cwe: str | None = None,
) -> dict:
    """Overwrite the identity fields with trusted values from the toolchain.

    The model cannot know the fixture id, the contract hash, the provider or the
    prompt hash, so it guesses. Binding is the runner's job, not the model's:
    every downstream consumer needs a plan that points at the frozen contract.
    ContractV2 additionally binds the trusted ``defect_class`` and ``cwe``.
    """
    trusted_fixture = fixture_id or (
        contract.get("fixture_id") if isinstance(contract, dict) else None
    )
    if trusted_fixture:
        plan["fixture_id"] = trusted_fixture
    if defect_class:
        plan["defect_class"] = defect_class
    if cwe:
        plan["cwe"] = cwe
    plan["contract_sha256"] = contract_sha256
    plan["plan_id"] = plan_id or ("plan-" + response_sha256[:12])
    plan["model"] = {
        "provider": provider_name,
        "name": model,
        "prompt_sha256": prompt_sha256,
    }
    return plan


def _assert_allowed_primitive(plan: dict, contract: dict) -> None:
    """Raise when a FixPlanV2 selects a primitive the contract does not allow."""
    allowed_edits = contract.get("allowed_edits", {}) if isinstance(contract, dict) else {}
    allowed = (
        allowed_edits.get("primitives", []) if isinstance(allowed_edits, dict) else []
    )
    if not isinstance(allowed, list):
        allowed = []
    primitive = plan.get("primitive") if isinstance(plan, dict) else None
    name = primitive.get("name") if isinstance(primitive, dict) else None
    if name not in allowed:
        raise _DisallowedPrimitive(
            f"primitive {name!r} is not in contract.allowed_edits.primitives"
        )


def run_plan(
    contract: dict,
    view: dict,
    poc: dict,
    api_key: str | None = None,
    model: str | None = None,
    contract_sha256: str | None = None,
    fixture_id: str | None = None,
    plan_id: str | None = None,
    provider_name: str = "deepseek",
    base_url: str | None = None,
    finding: dict | None = None,
    plan_schema_version: int | None = None,
) -> dict:
    """Build the prompt, call the provider, validate the FixPlan, return a record.

    ``plan_schema_version`` forces a schema generation; when it is omitted, a
    contract whose ``schema_version`` is 2 selects FixPlanV2 and every other
    contract selects the legacy FixPlanV1. ContractV2 also requires ``finding``
    (the FindingV2 document); the prompt builder never guesses one. A plan whose
    ``primitive.name`` is not in ``contract.allowed_edits.primitives`` is
    recorded as ``schema_valid: False``.

    The returned record preserves its legacy keys (prompt and response hashes,
    the provider's model id and token usage, ``schema_valid``, ``plan``, ``raw``
    and ``error``) and adds provider provenance: ``provider_request_id``,
    ``request_id_status`` and ``response_metadata`` (the safe metadata dict
    returned by :func:`extract_response_metadata`). A request id absent from
    the provider envelope is recorded as ``not_provided_by_provider``, never
    guessed. Invalid JSON content or a plan that fails the selected FixPlan
    schema is recorded as ``schema_valid: False``, never retried silently here.
    A malformed provider response (including an undecodable HTTP JSON envelope)
    is a record, not an exception: the caller gets schema_valid False, plan
    None, raw None and a short error. HTTP/URL failures still raise
    :class:`ProviderError` as before. Metadata is derived per call from that
    call's single response object, so retries cannot mix provenance.
    """
    api_key = api_key or os.environ.get("DEEPSEEK_API_KEY")
    model = model or os.environ.get("DEEPSEEK_MODEL")
    if not api_key:
        raise ProviderError("DEEPSEEK_API_KEY is not set")
    if not model:
        raise ProviderError("DEEPSEEK_MODEL is not set")
    if not contract_sha256:
        raise ProviderError("contract_sha256 is required to bind the plan")

    version = _resolve_schema_version(contract, plan_schema_version)
    if version == 2:
        if not isinstance(finding, dict):
            raise ProviderError("finding is required to build a FixPlanV2 prompt")
        prompt = build_prompt_v2(contract, finding, view, poc)
    elif version == 3:
        if not isinstance(finding, dict):
            raise ProviderError("finding is required to build a FixPlanV3 prompt")
        prompt = build_prompt_v3(contract, finding, view, poc)
    else:
        prompt = build_prompt(contract, view, poc)
    try:
        response = call_chat(
            prompt["system"], prompt["user"], api_key, model, base_url=base_url
        )
    except (json.JSONDecodeError, UnicodeDecodeError):
        response = None
    metadata = extract_response_metadata(response)
    legacy_model, legacy_usage = _legacy_response_fields(response)
    provider_fields = {
        "provider_request_id": metadata["provider_request_id"],
        "request_id_status": metadata["request_id_status"],
        "response_metadata": metadata,
    }

    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    if not isinstance(content, str):
        return {
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": None,
            "model": legacy_model,
            "usage": legacy_usage,
            "schema_valid": False,
            "plan": None,
            "raw": None,
            "error": "malformed provider response",
            **provider_fields,
        }

    response_sha256 = _sha256(content)

    plan: dict | None = None
    schema_valid = False
    try:
        plan = json.loads(content)
        if isinstance(plan, dict):
            plan = _bind_identity(
                plan,
                contract=contract,
                contract_sha256=contract_sha256,
                fixture_id=fixture_id,
                plan_id=plan_id,
                provider_name=provider_name,
                model=model,
                prompt_sha256=prompt["prompt_sha256"],
                response_sha256=response_sha256,
                defect_class=contract.get("defect_class") if version in (2, 3) else None,
                cwe=contract.get("cwe") if version in (2, 3) else None,
            )
        jsonschema.validate(plan, load_fixplan_schema(version))
        if version == 2:
            _assert_allowed_primitive(plan, contract)
        schema_valid = True
    except (json.JSONDecodeError, jsonschema.ValidationError, _DisallowedPrimitive):
        schema_valid = False

    return {
        "prompt_sha256": prompt["prompt_sha256"],
        "response_sha256": response_sha256,
        "model": legacy_model,
        "usage": legacy_usage,
        "schema_valid": schema_valid,
        "plan": plan,
        "raw": content,
        "error": None,
        **provider_fields,
    }
