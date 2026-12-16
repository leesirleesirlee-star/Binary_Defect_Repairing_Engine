"""DeepSeek chat-completions transport for the G2 audit.

The API key stays in the host process environment (``DEEPSEEK_API_KEY``); it is
never written to the prompt, report, repository or a log. Request and response
are hashed so every run is reproducible and auditable.

The transport serves both schema generations. A ContractV2 (or an explicit
``plan_schema_version=2``) builds the multi-class prompt and validates a
``FixPlanV2``; the legacy ContractV1 path is unchanged and still validates a
``FixPlanV1``.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import urllib.error
import urllib.request
from pathlib import Path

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


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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
        detail = exc.read().decode("utf-8", errors="replace")
        raise ProviderError(f"provider HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)) or "timed out" in str(exc.reason):
            raise ProviderTimeoutError(f"provider timeout: {exc.reason}") from exc
        raise ProviderError(f"provider unreachable: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ProviderTimeoutError(f"provider timeout: {exc}") from exc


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

    The returned record carries the prompt and response hashes, the provider's
    model id and token usage, and a ``schema_valid`` flag. Invalid JSON or a plan
    that fails the selected FixPlan schema is recorded as ``schema_valid: False``,
    never retried silently here. A malformed provider response is a record, not
    an exception: the caller gets schema_valid False, plan None, raw None and a
    short error.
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
    response = call_chat(prompt["system"], prompt["user"], api_key, model, base_url=base_url)

    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        content = None
    if not isinstance(content, str):
        return {
            "prompt_sha256": prompt["prompt_sha256"],
            "response_sha256": None,
            "model": response.get("model") if isinstance(response, dict) else None,
            "usage": response.get("usage") if isinstance(response, dict) else None,
            "schema_valid": False,
            "plan": None,
            "raw": None,
            "error": "malformed provider response",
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
        "model": response.get("model"),
        "usage": response.get("usage"),
        "schema_valid": schema_valid,
        "plan": plan,
        "raw": content,
        "error": None,
    }
