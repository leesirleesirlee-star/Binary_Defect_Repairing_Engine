"""AI prompt builder, provider transport and generic Strategy Authoring (module: ai).

The prompt is assembled only from structured, source-free inputs; the provider
key stays in the host process environment and never reaches the prompt, the
report, the repository or a log.

The generic Strategy Authoring interface (issue #278) lives in
``pipeline.ai.strategy_authoring`` and is exposed both as this public Python
API and as the subprocess-safe CLI ``python -m pipeline.ai.strategy_authoring``.
"""

from .prompt import DEFECT_DESCRIPTION, build_prompt, load_system_prompt
from .provider import (
    ProviderError,
    ProviderTimeoutError,
    call_chat,
    extract_response_metadata,
    load_fixplan_schema,
    run_plan,
)
from .strategy_authoring import (
    analysis_facts_digest,
    approval_binding_payload,
    approval_digest,
    author_strategy,
    authoring_request_fingerprint,
    preflight_request,
    review_binding,
    strategy_descriptor_from_bytes,
    validate_approval_binding,
    validate_approval_with_cas,
    validate_strategy_artifact,
    validate_strategy_descriptor,
)

__all__ = [
    "DEFECT_DESCRIPTION",
    "ProviderError",
    "ProviderTimeoutError",
    "analysis_facts_digest",
    "approval_binding_payload",
    "approval_digest",
    "author_strategy",
    "authoring_request_fingerprint",
    "build_prompt",
    "call_chat",
    "extract_response_metadata",
    "load_fixplan_schema",
    "load_system_prompt",
    "preflight_request",
    "review_binding",
    "run_plan",
    "strategy_descriptor_from_bytes",
    "validate_approval_binding",
    "validate_approval_with_cas",
    "validate_strategy_artifact",
    "validate_strategy_descriptor",
]
